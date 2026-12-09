//! Native engine configs from a plan server, run inside the runner.
//!
//! * Xray protocols: Xray routes. In TUN mode a sing-box TUN (`mixed` stack) captures everything and forwards it to
//!   Xray's loopback SOCKS inbound; sing-box itself only applies app rules (Xray never sees the process).
//! * L3 tunnels: the module's native config. With routing rules, a sing-box TUN front router sends each flow to the
//!   tunnel adapter, the physical adapter or a reject; the tunnel then carries no routes of its own.

use foxy_module::{Engine, Outbound, TrafficMode};
use serde_json::{Value, json};

use crate::assets::{AssetFormat, MissingAsset};
use crate::error::{CoreError, Result};
use crate::model::ModuleData;
use crate::plan::{
    ChainHop, Generated, L3Config, NetworkPlan, PlanServer, PlanSettings, ProxyEndpoint, Slots,
};
use crate::registry;
use crate::routing::missing_srs;
use crate::settings::{Ipv6Mode, L3Routing, PortMode, Scope, TunCore};

pub const TUN_NAME: &str = "foxy-tun";
const TUN_V4: &str = "172.19.0.1/30";
const TUN_V6: &str = "fdfe:dcba:9876::1/126";
/// DNS address inside the TUN subnet; queries to it are answered by Xray's DNS (the resolved DNS servers).
const TUN_DNS: &str = "172.19.0.2";

pub fn generate(server: &PlanServer, settings: &PlanSettings, slots: &Slots) -> Result<Generated> {
    let m = registry::module(&server.protocol)
        .ok_or_else(|| CoreError::UnknownProtocol(server.protocol.clone()))?;
    match m.outbound(&server.data.value)? {
        // Engine per server: a TUN needs one engine, sing-box when it carries the server exactly.
        // Limitation: chains and missing .srs stay on Xray; convert chains when sing-box detours are mapped.
        Outbound::Xray(o) => match m.outbound_sing_box(&server.data.value)? {
            Some(sb)
                if server.resolved.traffic_mode.value == TrafficMode::Tun
                    && server.chain.is_empty()
                    && missing_srs(&server.resolved.routing.value, &settings.geo).is_empty() =>
            {
                sing_box_native(sb, server, settings, slots)
            }
            _ => xray(o, server, settings, slots),
        },
        Outbound::SingBox(o) => sing_box_native(o, server, settings, slots),
        // anything sing-box runs (an L3 server as its endpoint) runs on sing-box, which owns the TUN, whatever the
        // tun core and L3 routing settings say
        Outbound::L3(t) => l3(t, m.l3_sing_box(&server.data.value)?, server, settings, slots),
    }
}

/// The local proxy ports (SOCKS5, HTTP): both are the mixed port in `PortMode::Mixed`.
fn local_ports(s: &PlanSettings) -> (u16, u16) {
    match s.port_mode {
        PortMode::Mixed if s.mixed_port != 0 => (s.mixed_port, s.mixed_port),
        _ => (s.socks_port, s.http_port),
    }
}

/// The local proxy ports other devices can reach: none without `allow_lan`. In TUN mode they are opened only for
/// the LAN (the TUN already carries this device's traffic).
fn lan_ports(s: &PlanSettings) -> Vec<u16> {
    let (socks, http) = local_ports(s);
    match s.allow_lan {
        false => Vec::new(),
        true if socks == http => vec![socks],
        true => vec![socks, http],
    }
}

/// Xray's local SOCKS (also answers HTTP, Xray 1.8.24+) and HTTP inbounds: on loopback, or every address with
/// `allow_lan`; in TUN mode only with `allow_lan`, tagged `lan-in` (the TUN inbound owns `socks-in`).
fn xray_local_inbounds(s: &PlanSettings, tun: bool, sniffing: &Value) -> Vec<Value> {
    if tun && !s.allow_lan {
        return Vec::new();
    }
    let listen = if s.allow_lan { "0.0.0.0" } else { "127.0.0.1" };
    let (socks_port, http_port) = local_ports(s);
    let auth = match &s.proxy_auth {
        Some((u, p)) => json!({ "auth": "password", "accounts": [{ "user": u, "pass": p }], "udp": true }),
        None => json!({ "auth": "noauth", "udp": true }),
    };
    let tag = if tun { "lan-in" } else { "socks-in" };
    let mut v = vec![json!({ "tag": tag, "listen": listen, "port": socks_port, "protocol": "socks", "settings": auth, "sniffing": sniffing })];
    // a mixed port is the SOCKS inbound alone
    if http_port != socks_port {
        let mut http = json!({ "tag": "http-in", "listen": listen, "port": http_port, "protocol": "http", "sniffing": sniffing });
        if let Some((u, p)) = &s.proxy_auth {
            http["settings"] = json!({ "accounts": [{ "user": u, "pass": p }] });
        }
        v.push(http);
    }
    v
}

/// sing-box's local mixed (SOCKS5 + HTTP) inbounds, on loopback or every address with `allow_lan`.
fn sb_local_inbounds(s: &PlanSettings) -> Vec<Value> {
    let listen = if s.allow_lan { "0.0.0.0" } else { "127.0.0.1" };
    let (socks_port, http_port) = local_ports(s);
    let users = sb_users(s);
    let mut v = vec![json!({ "type": "mixed", "tag": "socks-in", "listen": listen, "listen_port": socks_port, "users": users })];
    if http_port != socks_port {
        v.push(json!({ "type": "mixed", "tag": "http-in", "listen": listen, "listen_port": http_port, "users": users }));
    }
    v
}

/// sing-box `users` for the local inbounds (empty = no auth).
fn sb_users(s: &PlanSettings) -> Value {
    s.proxy_auth.as_ref().map_or_else(|| json!([]), |(u, p)| json!([{ "username": u, "password": p }]))
}

/// Settings' sing-box globals: cache file (under the asset dir) and NTP.
fn sb_globals(sb: &mut Value, s: &PlanSettings, slots: &Slots) {
    if s.sing_box.cache_file {
        sb["experimental"]["cache_file"] = json!({ "enabled": true, "path": format!("{}/sing-box-cache.db", slots.asset_dir) });
    }
    if !s.sing_box.ntp_server.is_empty() {
        sb["ntp"] = json!({ "enabled": true, "server": s.sing_box.ntp_server, "server_port": 123 });
    }
}

fn sb_log(s: &PlanSettings) -> &str {
    if s.sing_box.log_level.is_empty() { "warn" } else { &s.sing_box.log_level }
}

/// Binds an outbound to the physical adapter, unless the user named an interface of their own.
fn bind(o: &mut Value, physical_if: &Option<String>) {
    let own = o.pointer("/streamSettings/sockopt/interface").and_then(Value::as_str).is_some_and(|i| !i.is_empty());
    if let (Some(i), false) = (physical_if, own) {
        o["streamSettings"]["sockopt"]["interface"] = i.clone().into();
    }
}

/// Pinned host names are dialled through `dns.hosts`: Xray consults it under `UseIP`, which only replaces the
/// default (`AsIs`); any other strategy the user picked resolves through `dns.hosts` already.
fn use_pinned(o: &mut Value) {
    let ds = o.pointer("/streamSettings/sockopt/domainStrategy").and_then(Value::as_str).unwrap_or("");
    if ds.is_empty() || ds == "AsIs" {
        o["streamSettings"]["sockopt"]["domainStrategy"] = "UseIP".into();
    }
}

/// The `dialerProxy` hops of `proxy` as Xray outbounds tagged `chain-1`…: each dials through the next and the last
/// is bound to the physical adapter. With no chain, `proxy` itself is bound. Returns the hops; `proxy` is the
/// outbound whose host this device dials when there is no chain.
fn chain_outbounds(proxy: &mut Value, chain: &[ChainHop], physical_if: &Option<String>) -> Result<Vec<Value>> {
    let mut hops = Vec::with_capacity(chain.len());
    for (i, h) in chain.iter().enumerate() {
        let m = registry::module(&h.protocol).ok_or_else(|| CoreError::UnknownProtocol(h.protocol.clone()))?;
        let Outbound::Xray(mut o) = m.outbound(&h.data.value)? else {
            return Err(CoreError::Dialer { message: "error-dialer-unsupported", name: String::new(), dialer: h.name.clone() });
        };
        o["tag"] = format!("chain-{}", i + 1).into();
        hops.push(o);
    }
    let last = hops.len();
    // USUB fragment / noises: the outbound that dials the physical network goes through a freedom hop with them
    let mut freedom = None;
    for (i, o) in std::iter::once(&mut *proxy).chain(hops.iter_mut()).enumerate() {
        let Some(f) = o.pointer_mut("/streamSettings/sockopt").and_then(Value::as_object_mut).and_then(|so| so.remove(foxy_module::XRAY_DIAL_FREEDOM)) else { continue };
        if i < last {
            return Err(CoreError::Module(foxy_module::ModuleError::Unsupported("fragment or noises on a server reached through a dialer chain".into())));
        }
        o["streamSettings"]["sockopt"]["dialerProxy"] = "dial-freedom".into();
        let mut fo = json!({ "tag": "dial-freedom", "protocol": "freedom", "settings": f });
        bind(&mut fo, physical_if);
        freedom = Some(fo);
    }
    for (i, o) in std::iter::once(&mut *proxy).chain(hops.iter_mut()).enumerate() {
        if i == last && freedom.is_some() {
            continue; // the freedom hop is the one bound to the adapter
        }
        if i < last {
            o["streamSettings"]["sockopt"]["dialerProxy"] = format!("chain-{}", i + 1).into();
            // Xray resolves a strategy before it hands the dial to the dialer: the name would hit local DNS
            if let Some(Value::Object(so)) = o.pointer_mut("/streamSettings/sockopt") {
                so.remove("domainStrategy");
            }
        } else {
            bind(o, physical_if);
        }
    }
    hops.extend(freedom);
    Ok(hops)
}

fn xray(
    mut proxy: Value,
    server: &PlanServer,
    settings: &PlanSettings,
    slots: &Slots,
) -> Result<Generated> {
    let r = &server.resolved;
    let mode = r.traffic_mode.value;
    let tun = mode == TrafficMode::Tun;
    let geo = &settings.geo;
    let missing: Vec<MissingAsset> = r
        .routing
        .value
        .geo_tags()
        .into_iter()
        .filter(|(k, _)| geo.dat(*k).is_none())
        .map(|(kind, tag)| MissingAsset {
            kind,
            tag,
            format: AssetFormat::Dat,
            source: None,
        })
        .collect();
    if !missing.is_empty() {
        return Err(CoreError::MissingAssets(missing));
    }

    proxy["tag"] = "proxy".into();
    let mut hops = chain_outbounds(&mut proxy, &server.chain, &slots.physical_if)?;
    let host = server_host(server)?;
    let pin = pinned(&host, slots)?;
    if pin.is_some() {
        // the address stays a name (SNI, Host header); Xray dials what `dns.hosts` says
        use_pinned(hops.last_mut().unwrap_or(&mut proxy));
    }
    let mut direct = json!({ "tag": "direct", "protocol": "freedom" });
    bind(&mut direct, &slots.physical_if);
    let mut outbounds = vec![
        proxy,
        direct,
        json!({ "tag": "block", "protocol": "blackhole" }),
    ];
    outbounds.extend(hops);

    let x = &settings.xray;
    let sniffing = json!({ "enabled": x.sniffing, "destOverride": x.dest_override, "routeOnly": x.route_only });
    // Engine per server: in TUN mode Xray runs its own TUN; no sing-box, no local hop. The
    // TUN inbound keeps the `socks-in` tag, so the port-53 rule below and any inbound rules still match it; the
    // LAN ports (allow_lan) come after it as `lan-in`.
    let mut inbounds = Vec::new();
    if tun {
        inbounds.push(xray_tun_inbound(settings, slots, r.ipv6.value, sniffing.clone()));
    }
    inbounds.extend(xray_local_inbounds(settings, tun, &sniffing));

    let mut routing = r.routing.value.to_xray(geo);
    let rules = routing["rules"].as_array_mut().expect("rules array");
    if tun {
        // every DNS query that reaches Xray is answered by Xray's DNS, so none can leave via a direct rule
        outbounds.push(
            json!({ "tag": "dns-out", "protocol": "dns", "settings": { "nonIPQuery": "skip" } }),
        );
        rules.insert(
            0,
            json!({ "type": "field", "inboundTag": ["socks-in"], "port": "53", "outboundTag": "dns-out" }),
        );
    }
    if r.ipv6.value == Ipv6Mode::Block {
        rules.insert(
            0,
            json!({ "type": "field", "ip": ["::/0"], "outboundTag": "block" }),
        );
    }

    let (mut dns_block, direct_dns) = xray_dns(&r.dns.value, &settings.geo);
    if !direct_dns.is_empty() {
        // provider DNS servers queried outside the tunnel
        routing["rules"].as_array_mut().expect("rules").splice(0..0, direct_dns);
    }
    if let Some(ips) = pin {
        dns_block["hosts"][host.as_str()] = json!(ips);
    }
    if r.ipv6.value == Ipv6Mode::Block {
        // without this, IPIfNonMatch resolves AAAA too and the ::/0 block rule drops dual-stack sites
        dns_block["queryStrategy"] = "UseIPv4".into();
        for s in dns_block["servers"].as_array_mut().into_iter().flatten() {
            if let Some(o) = s.as_object_mut() {
                o.remove("queryStrategy");
            }
        }
        outbounds[1]["settings"] = json!({ "domainStrategy": "UseIPv4" });
    }
    let mut policy = json!({ "handshake": x.handshake, "connIdle": x.conn_idle, "uplinkOnly": x.uplink_only, "downlinkOnly": x.downlink_only });
    if let Some(b) = x.buffer_size {
        policy["bufferSize"] = b.into();
    }
    let xray = json!({
        "log": { "loglevel": if x.log_level.is_empty() { "warning" } else { x.log_level.as_str() }, "dnsLog": x.dns_log },
        "policy": { "levels": { "0": policy } },
        "dns": dns_block,
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": routing,
    });

    // Limitation: app (process) rules need sing-box's TUN; on Xray's they don't match (live info says so)
    let (sing_box, tun_name, dns): (Option<String>, _, _) = if tun {
        (None, Some(TUN_NAME.to_string()), vec![TUN_DNS.to_string()])
    } else {
        (None, None, Vec::new())
    };

    Ok(Generated {
        xray: Some(pretty(&xray)),
        sing_box,
        l3: None,
        network: NetworkPlan {
            mode,
            tun: tun_name,
            system_proxy: (mode == TrafficMode::SystemProxy).then(|| ProxyEndpoint {
                host: "127.0.0.1".into(),
                port: local_ports(settings).1,
            }),
            tunnel_routes: Vec::new(),
            lan_ports: lan_ports(settings),
            dns,
            bypass_hosts: unbound_bypass(&host, pin, slots),
            kill_switch: settings.kill_switch,
            ipv6: r.ipv6.value,
            notices: Vec::new(),
        },
    })
}

/// Xray's own TUN inbound (Xray 26.11+). Where the OS hands the TUN over (`tun_fd`, mobile: Xray reads
/// `xray.tun.fd`), the runner builds the interface from `gateway`, `mtu` and `dns`, and Xray only takes it. On
/// desktop Xray creates it (Wintun on Windows), sets these addresses and the DNS, routes everything into it, keeps
/// its own sockets on the physical adapter and, with `strict_route`, blocks DNS and unrouted-IPv6 leaks with WFP
/// (sing-box's strict route did the same).
fn xray_tun_inbound(settings: &PlanSettings, slots: &Slots, ipv6: Ipv6Mode, sniffing: Value) -> Value {
    let mut gateway = vec![TUN_V4];
    if ipv6 != Ipv6Mode::Leave {
        gateway.push(TUN_V6);
    }
    let mobile = slots.tun_fd.is_some();
    let mut t = json!({ "name": TUN_NAME, "mtu": if mobile { 1500 } else { 9000 }, "gateway": gateway, "dns": [TUN_DNS] });
    if !mobile {
        let mut routes = vec!["0.0.0.0/0"];
        if ipv6 != Ipv6Mode::Leave {
            routes.push("::/0");
        }
        t["autoSystemRoutingTable"] = json!(routes);
        t["autoOutboundsInterface"] = slots.physical_if.clone().unwrap_or_else(|| "auto".into()).into();
        if settings.strict_route {
            t["autoSystemWfpBlockLeak"] = json!(["dns", "misconfigtun"]);
        }
    }
    json!({ "tag": "socks-in", "protocol": "tun", "settings": t, "sniffing": sniffing })
}

/// Xray and sing-box sockets are bound to the physical adapter and dial pinned addresses, so they need no bypass
/// route; without a physical binding (none found) the route is the only thing that keeps them out of the TUN.
fn unbound_bypass(host: &str, pin: Option<&Vec<String>>, slots: &Slots) -> Vec<String> {
    match (&slots.physical_if, pin) {
        (Some(_), _) => Vec::new(),
        (None, Some(ips)) => ips.clone(),
        (None, None) => vec![host.to_string()],
    }
}

/// The runner's addresses for a host name ([`Slots::server_ips`]). `None` for an IP literal or a name the runner
/// didn't resolve (the engine resolves it); an empty answer is `DnsFailed`.
fn pinned<'a>(host: &str, slots: &'a Slots) -> Result<Option<&'a Vec<String>>> {
    if host.parse::<std::net::IpAddr>().is_ok() {
        return Ok(None);
    }
    match slots.server_ips.get(host) {
        Some(ips) if ips.is_empty() => Err(CoreError::DnsFailed(host.to_string())),
        other => Ok(other),
    }
}

/// Writes the runner's address into a WireGuard-style config our modules generated: `Endpoint = host:port` (the
/// first address), so the engine never resolves through the tunnel it opens.
fn pin_l3(config: &str, slots: &Slots) -> Result<String> {
    let mut out = String::with_capacity(config.len());
    for line in config.lines() {
        let pin = match line.trim().strip_prefix("Endpoint = ").and_then(|r| r.rsplit_once(':')) {
            Some((h, port)) => {
                let bare = h.trim_start_matches('[').trim_end_matches(']');
                pinned(bare, slots)?.and_then(|v| v.first()).map(|ip| match ip.contains(':') {
                    true => format!("Endpoint = [{ip}]:{port}"),
                    false => format!("Endpoint = {ip}:{port}"),
                })
            }
            None => None,
        };
        out += pin.as_deref().unwrap_or(line);
        out.push('\n');
    }
    Ok(out)
}

/// The host this device dials (the chain's last hop, or the server): the runner pins it to the physical adapter
/// (and pre-resolves a name), so reconnects never need DNS through the tunnel they are opening.
fn server_host(server: &PlanServer) -> Result<String> {
    let (protocol, data) = server.dialed();
    let m = registry::module(protocol).ok_or_else(|| CoreError::UnknownProtocol(protocol.to_string()))?;
    Ok(m.endpoint(&data.value)?.host)
}

struct TunOpts {
    ipv6: Ipv6Mode,
    mtu: u16,
    /// Domain sniffing for sing-box's own rules.
    sniff: bool,
}

/// A sing-box config whose TUN sends everything to `final_tag` unless a rule says otherwise.
fn sing_box_tun(
    settings: &PlanSettings,
    slots: &Slots,
    opts: TunOpts,
    main_outbound: Value,
    final_tag: &str,
    rules: Vec<Value>,
    rule_sets: Vec<Value>,
) -> Value {
    let ipv6 = opts.ipv6;
    let mut address = vec![TUN_V4];
    if ipv6 != Ipv6Mode::Leave {
        address.push(TUN_V6);
    }
    let mut direct = json!({ "type": "direct", "tag": "direct" });
    if let Some(i) = &slots.physical_if {
        direct["bind_interface"] = i.clone().into();
    }
    let mut route_rules = Vec::new();
    if opts.sniff {
        route_rules.push(json!({ "action": "sniff" }));
    }
    if ipv6 == Ipv6Mode::Block {
        route_rules.push(json!({ "ip_version": 6, "action": "reject" }));
    }
    route_rules.extend(rules);
    let mut route = json!({ "rules": route_rules, "final": final_tag });
    match &slots.physical_if {
        Some(i) => route["default_interface"] = i.clone().into(),
        None => route["auto_detect_interface"] = true.into(),
    }
    if !rule_sets.is_empty() {
        route["rule_set"] = rule_sets.into();
    }
    // strict_route off leaks: Windows also asks the physical adapter's DNS (multihomed resolution)
    let mut sb = json!({
        "log": { "level": sb_log(settings) },
        "inbounds": [{ "type": "tun", "tag": "tun-in", "interface_name": TUN_NAME, "address": address,
                       "mtu": opts.mtu, "auto_route": true, "strict_route": settings.strict_route,
                       "stack": if settings.sing_box.stack.is_empty() { "mixed" } else { settings.sing_box.stack.as_str() } }],
        "outbounds": [main_outbound, direct],
        "route": route,
    });
    if settings.allow_lan {
        sb["inbounds"].as_array_mut().expect("inbounds").extend(sb_local_inbounds(settings));
    }
    sb_globals(&mut sb, settings, slots);
    sb
}

/// sing-box DNS servers (1.12+ format) for the resolved list, dialled through `detour`.
/// The host a DNS server address dials (`https://h:p/path` → `h`).
fn dns_host(address: &str) -> &str {
    let rest = address.split_once("://").map_or(address, |(_, r)| r);
    let authority = rest.split('/').next().unwrap_or(rest);
    match authority.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(v6),
        None if authority.matches(':').count() > 1 => authority,
        None => authority.split(':').next().unwrap_or(authority),
    }
}

/// Xray `dns`, and the routing rules that send `direct` provider servers outside the tunnel.
fn xray_dns(dns: &crate::settings::Dns, geo: &crate::assets::GeoAssets) -> (Value, Vec<Value>) {
    let Some(p) = dns.options() else { return (json!({ "servers": dns.servers }), Vec::new()) };
    let mut rules = Vec::new();
    let servers: Vec<Value> = p
        .servers
        .iter()
        .map(|s| {
            let mut o = json!({ "address": s.address });
            if let Some(port) = s.port {
                o["port"] = port.into();
            }
            let list = |ms: &[crate::routing::Matcher]| ms.iter().filter_map(|m| m.to_xray(geo)).map(|(_, v)| v).collect::<Vec<_>>();
            if !s.domains.is_empty() {
                o["domains"] = json!(list(&s.domains));
            }
            if !s.expect_ips.is_empty() {
                o["expectIPs"] = json!(list(&s.expect_ips));
            }
            if s.skip_fallback {
                o["skipFallback"] = true.into();
            }
            if !s.query_strategy.is_empty() {
                o["queryStrategy"] = s.query_strategy.clone().into();
            }
            if let Some(t) = s.timeout_ms {
                o["timeoutMs"] = t.into();
            }
            if s.direct {
                let h = dns_host(&s.address);
                let target = if h.parse::<std::net::IpAddr>().is_ok() { json!({ "ip": [h] }) } else { json!({ "domain": [format!("full:{h}")] }) };
                let mut r = json!({ "type": "field", "inboundTag": ["dns-query"], "outboundTag": "direct" });
                r.as_object_mut().expect("object").extend(target.as_object().expect("object").clone());
                rules.push(r);
            }
            if o.as_object().is_some_and(|o| o.len() == 1) { s.address.clone().into() } else { o }
        })
        .collect();
    let mut d = json!({ "servers": servers, "tag": "dns-query" });
    let mut hosts = serde_json::Map::new();
    for h in &p.hosts {
        if let Some((_, k)) = h.domain.to_xray(geo) {
            let v = if h.addresses.len() == 1 && h.addresses[0].parse::<std::net::IpAddr>().is_err() {
                json!(h.addresses[0])
            } else {
                json!(h.addresses)
            };
            hosts.insert(k, v);
        }
    }
    if !hosts.is_empty() {
        d["hosts"] = hosts.into();
    }
    if !p.query_strategy.is_empty() {
        d["queryStrategy"] = p.query_strategy.clone().into();
    }
    for (k, on) in [("disableCache", p.disable_cache), ("disableFallback", p.disable_fallback), ("disableFallbackIfMatch", p.disable_fallback_if_match)] {
        if on {
            d[k] = true.into();
        }
    }
    (d, rules)
}

/// sing-box `dns` and the rule sets its rules use. Provider options sing-box can't express (expect_ips, fallback,
/// timeouts, hosts other than full domain → IPs) are left out; the import said so.
fn sing_box_dns(dns: &crate::settings::Dns, detour: &str, geo: &crate::assets::GeoAssets, asset_dir: &str, v4_only: bool) -> (Value, Vec<Value>) {
    let opts = dns.options();
    let mut list: Vec<Value> = dns
        .servers
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let tag = format!("dns-{i}");
            let o = opts.and_then(|p| p.servers.get(i));
            let direct = o.is_some_and(|o| o.direct);
            let mut v = if let Some(rest) = s.strip_prefix("https://") {
                let (host, path) = rest.split_once('/').map_or((rest, "/dns-query".to_string()), |(h, p)| (h, format!("/{p}")));
                json!({ "type": "https", "tag": tag, "server": host, "path": path, "detour": detour })
            } else if let Some(host) = s.strip_prefix("tls://") {
                json!({ "type": "tls", "tag": tag, "server": host, "detour": detour })
            } else {
                json!({ "type": "udp", "tag": tag, "server": s.trim_start_matches("udp://"), "detour": detour })
            };
            if direct {
                // the default dialer: outside the tunnel (a detour to an empty direct outbound is an error); a server
                // given by name needs its own resolver
                v.as_object_mut().expect("object").remove("detour");
                if v["server"].as_str().is_some_and(|h| dns_host(h).parse::<std::net::IpAddr>().is_err()) {
                    v["domain_resolver"] = "local".into();
                }
            }
            if let Some(port) = o.and_then(|o| o.port) {
                // a port written into the address moves to server_port
                v["server"] = dns_host(v["server"].as_str().unwrap_or_default()).to_string().into();
                v["server_port"] = port.into();
            }
            v
        })
        .collect();
    list.push(json!({ "type": "local", "tag": "local" }));
    let first = if dns.servers.is_empty() {
        "local".to_string()
    } else {
        "dns-0".to_string()
    };
    let mut d = json!({ "servers": list, "final": first });
    if v4_only {
        // the user's IPv6 Block wins over the provider's strategy
        d["strategy"] = "ipv4_only".into();
    }
    let Some(p) = opts else { return (d, Vec::new()) };
    let strategy = |s: &str| match s {
        _ if v4_only => Some("ipv4_only"),
        "UseIPv4" => Some("ipv4_only"),
        "UseIPv6" => Some("ipv6_only"),
        _ => None,
    };
    let mut rules = Vec::new();
    let mut sets = Vec::new();
    let fixed: serde_json::Map<String, Value> = p
        .hosts
        .iter()
        .filter_map(|h| match &h.domain {
            crate::routing::Matcher::FullDomain(n) if h.addresses.iter().all(|a| a.parse::<std::net::IpAddr>().is_ok()) => {
                Some((n.clone(), json!(h.addresses)))
            }
            _ => None,
        })
        .collect();
    if !fixed.is_empty() {
        rules.push(json!({ "domain": fixed.keys().collect::<Vec<_>>(), "action": "route", "server": "provider-hosts" }));
        d["servers"].as_array_mut().expect("servers").push(json!({ "type": "hosts", "tag": "provider-hosts", "predefined": fixed }));
    }
    for (i, s) in p.servers.iter().enumerate().filter(|(_, s)| !s.domains.is_empty()) {
        let r = crate::routing::Routing {
            rules: vec![crate::routing::Rule { matchers: s.domains.clone(), action: crate::routing::Action::Proxy }],
            ..Default::default()
        };
        let (rs, ss) = r.to_sing_box("-", geo, asset_dir, false);
        sets.extend(ss);
        for mut rule in rs {
            let o = rule.as_object_mut().expect("object");
            o.remove("outbound");
            o.insert("server".into(), format!("dns-{i}").into());
            if let Some(st) = strategy(&s.query_strategy) {
                o.insert("strategy".into(), st.into());
            }
            rules.push(rule);
        }
    }
    if !rules.is_empty() {
        d["rules"] = rules.into();
    }
    if let Some(st) = strategy(&p.query_strategy) {
        d["strategy"] = st.into();
    }
    if p.disable_cache {
        d["disable_cache"] = true.into();
    }
    (d, sets)
}

/// Adds rule sets the DNS rules use that the route doesn't have yet.
fn add_rule_sets(sb: &mut Value, sets: Vec<Value>) {
    if sets.is_empty() {
        return;
    }
    let route = &mut sb["route"];
    if !route["rule_set"].is_array() {
        route["rule_set"] = json!([]);
    }
    let have = route["rule_set"].as_array_mut().expect("array");
    for s in sets {
        if !have.iter().any(|h| h["tag"] == s["tag"]) {
            have.push(s);
        }
    }
}

/// Protocols sing-box runs itself (Hysteria2, TUIC): sing-box routes, captures (TUN) or serves the local proxy.
fn sing_box_native(
    mut proxy: Value,
    server: &PlanServer,
    settings: &PlanSettings,
    slots: &Slots,
) -> Result<Generated> {
    let r = &server.resolved;
    let mode = r.traffic_mode.value;
    let routing = &r.routing.value;
    let missing: Vec<MissingAsset> = missing_srs(routing, &settings.geo)
        .into_iter()
        .map(|(kind, tag)| MissingAsset {
            kind,
            tag,
            format: AssetFormat::Srs,
            source: settings.geo.dat(kind).map(|a| a.sha256.clone()),
        })
        .collect();
    if !missing.is_empty() {
        return Err(CoreError::MissingAssets(missing));
    }
    proxy["tag"] = "proxy".into();
    let endpoint = take_endpoint(&mut proxy, slots);
    let mut carrier = split_carrier(&mut proxy, "proxy");
    // the outbound this device dials: the carrier when there is one
    let dialer = carrier.as_mut().unwrap_or(&mut proxy);
    if let Some(i) = &slots.physical_if {
        dialer["bind_interface"] = i.clone().into();
    }
    let host = server_host(server)?;
    let pin = pinned(&host, slots)?;
    if pin.is_some() {
        dialer["domain_resolver"] = "server-hosts".into();
    }
    let (rules, sets) = routing.to_sing_box("proxy", &settings.geo, &slots.asset_dir, false);
    let mut all_rules = vec![json!({ "protocol": "dns", "action": "hijack-dns" })];
    all_rules.extend(rules);
    if routing.domain_strategy != crate::routing::DomainStrategy::AsIs {
        insert_resolve(&mut all_rules);
    }
    let tun_opts = TunOpts {
        ipv6: r.ipv6.value,
        mtu: 9000,
        sniff: true,
    };
    let mut sb = sing_box_tun(settings, slots, tun_opts, proxy, "proxy", all_rules, sets);
    if let Some(c) = carrier {
        sb["outbounds"].as_array_mut().expect("outbounds").push(c);
    }
    if endpoint {
        to_endpoints(&mut sb, "proxy");
    }
    let (d, dns_sets) = sing_box_dns(&r.dns.value, "proxy", &settings.geo, &slots.asset_dir, r.ipv6.value == Ipv6Mode::Block);
    sb["dns"] = d;
    add_rule_sets(&mut sb, dns_sets);
    if let Some(ips) = pin {
        let hosts = json!({ "type": "hosts", "tag": "server-hosts", "predefined": { host.as_str(): ips } });
        sb["dns"]["servers"].as_array_mut().expect("servers").push(hosts);
    }
    sb["route"]["default_domain_resolver"] = "local".into();
    let tun = mode == TrafficMode::Tun;
    if !tun {
        sb["inbounds"] = sb_local_inbounds(settings).into();
    }
    Ok(Generated {
        xray: None,
        sing_box: Some(pretty(&sb)),
        l3: None,
        network: NetworkPlan {
            mode,
            tun: tun.then(|| TUN_NAME.to_string()),
            lan_ports: lan_ports(settings),
            system_proxy: (mode == TrafficMode::SystemProxy).then(|| ProxyEndpoint {
                host: "127.0.0.1".into(),
                port: local_ports(settings).1,
            }),
            tunnel_routes: Vec::new(),
            dns: if tun {
                vec![TUN_DNS.to_string()]
            } else {
                Vec::new()
            },
            bypass_hosts: unbound_bypass(&host, pin, slots),
            kill_switch: settings.kill_switch,
            ipv6: r.ipv6.value,
            notices: Vec::new(),
        },
    })
}

/// Xray's IPIfNonMatch for sing-box: resolve the destination before the first rule that matches IPs.
fn insert_resolve(rules: &mut Vec<Value>) {
    fn has_ip(v: &Value) -> bool {
        v.get("ip_cidr").is_some()
            || v.get("ip_is_private").is_some()
            || v["rule_set"].as_array().is_some_and(|a| {
                a.iter()
                    .any(|t| t.as_str().is_some_and(|t| t.starts_with("geoip-")))
            })
            || v["rules"].as_array().is_some_and(|a| a.iter().any(has_ip))
    }
    if let Some(i) = rules.iter().position(has_ip) {
        rules.insert(i, json!({ "action": "resolve" }));
    }
}

fn l3(
    t: foxy_module::L3Tunnel,
    // sing-box's endpoint for it: sing-box then carries the tunnel and owns the TUN, with or without rules
    endpoint: Option<Value>,
    server: &PlanServer,
    settings: &PlanSettings,
    slots: &Slots,
) -> Result<Generated> {
    let r = &server.resolved;
    // The server's own DNS (wg-quick `DNS =`) wins over the global default, not over an explicit override.
    let dns = if r.dns.scope == Scope::Global && !t.dns.is_empty() {
        crate::settings::Dns::plain(t.dns.clone())
    } else {
        r.dns.value.clone()
    };
    let host = registry::module(&server.protocol)
        .expect("generated by it")
        .endpoint(&server.data.value)?
        .host;
    let endpoint_runs = endpoint.is_some();
    // an endpoint (OpenVPN) skips a remote that didn't resolve; a native engine needs its endpoint
    let pinned_ips = match pinned(&host, slots) {
        Err(_) if endpoint_runs => None,
        r => r?.cloned(),
    };
    let routing = &r.routing.value;
    let front = endpoint_runs || (!routing.is_empty() && settings.l3_routing == L3Routing::AllRules);
    let config = match t.engine {
        _ if endpoint_runs => String::new(),
        Engine::WireGuardNt | Engine::AmneziaWg => pin_l3(&t.config, slots)?,
        _ => t.config.clone(),
    };
    // the bypass route (WireGuard) and the front router's direct rule use the pinned address
    let host = pinned_ips.and_then(|v| v.into_iter().next()).unwrap_or(host);
    // the tunnel's own addresses (its subnet, its DNS, routed networks) always go into it, whatever the rules say
    let mut inside: Vec<String> = t.addresses.clone();
    inside.extend(dns.servers.iter().filter(|d| d.parse::<std::net::IpAddr>().is_ok()).cloned());
    inside.extend(t.allowed_ips.iter().filter(|a| !a.ends_with("/0")).cloned());
    let mut notices = Vec::new();
    // routes OpenVPN and system VPNs take from the server unless IP rules replace them (`NetworkPlan::tunnel_routes`)
    let own = matches!(t.engine, Engine::WireGuardNt | Engine::AmneziaWg);
    // with the endpoint, sing-box alone carries the tunnel: its sockets are bound, so no bypass routes either
    let (sing_box, tun, routes) = if routing.is_empty() && !endpoint_runs {
        (None, None, if own { t.allowed_ips.clone() } else { Vec::new() })
    } else if front && !endpoint_runs && settings.tun_core == TunCore::Xray {
        return l3_xray(&t, server, settings, slots, config, &inside, &host);
    } else if !front {
        let (routes, loss) = routing.ip_routes(&settings.geo, &t.allowed_ips, &inside);
        if loss.skipped {
            notices.push("notice-l3-ip-only".to_string());
        }
        if loss.coarsened {
            notices.push("notice-l3-ip-coarse".to_string());
        }
        (None, None, routes)
    } else {
        let missing: Vec<MissingAsset> = missing_srs(routing, &settings.geo)
            .into_iter()
            .map(|(kind, tag)| MissingAsset {
                kind,
                tag,
                format: AssetFormat::Srs,
                source: settings.geo.dat(kind).map(|a| a.sha256.clone()),
            })
            .collect();
        if !missing.is_empty() {
            return Err(CoreError::MissingAssets(missing));
        }
        // sing-box runs an OpenVPN / WireGuard it can carry as its own endpoint (no second engine); otherwise desktop binds the exit to the tunnel's adapter, and mobile (one VPN interface) runs the L3
        // engine on the bridge's netstack with the exit as its SOCKS5 server
        let exit = match (&endpoint, &slots.tunnel_if, &slots.l3_bridge) {
            (Some(_), _, _) => json!({ "type": "direct", "tag": "tunnel" }), // replaced by the endpoint below
            (None, Some(i), _) => json!({ "type": "direct", "tag": "tunnel", "bind_interface": i }),
            (None, None, Some(b)) => json!({ "type": "socks", "tag": "tunnel", "server": "127.0.0.1", "server_port": b.port,
                                       "version": "5", "username": b.user, "password": b.pass }),
            (None, None, None) => return Err(CoreError::MissingSlot("l3_bridge")),
        };
        let (user_rules, sets) =
            routing.to_sing_box("tunnel", &settings.geo, &slots.asset_dir, false);
        // the endpoint always goes direct, whatever the user's rules (e.g. private -> direct) say
        // OpenVPN's addresses are pushed at connect time, so this can be empty
        let mut rules = Vec::new();
        if !inside.is_empty() {
            rules.push(json!({ "ip_cidr": inside.clone(), "action": "route", "outbound": "tunnel" }));
        }
        if host.parse::<std::net::IpAddr>().is_ok() {
            rules.insert(
                0,
                json!({ "ip_cidr": [host], "action": "route", "outbound": "direct" }),
            );
        }
        rules.extend(user_rules);
        let has_v6 = t.addresses.iter().any(|a| a.contains(':'))
            && t.allowed_ips.iter().any(|a| a.contains(':'));
        // a v4-only tunnel can't carry v6: reject it fast instead of letting it time out
        let ipv6 = if r.ipv6.value == Ipv6Mode::Route && !has_v6 {
            Ipv6Mode::Block
        } else {
            r.ipv6.value
        };
        let tun_opts = TunOpts {
            ipv6,
            mtu: t.mtu.unwrap_or(1420),
            sniff: true,
        };
        let mut sb = sing_box_tun(settings, slots, tun_opts, exit, "tunnel", rules, sets);
        // sing-box's own lookups (the runner's readiness probe, remote rule sets) go to the tunnel's DNS through the
        // tunnel; flows from the TUN already carry IPs, so this changes no routing (gap 8)
        let (d, dns_sets) = sing_box_dns(&dns, "tunnel", &settings.geo, &slots.asset_dir, ipv6 == Ipv6Mode::Block);
        sb["dns"] = d;
        add_rule_sets(&mut sb, dns_sets);
        // outbound server names (pinned by the runner anyway) never resolve through the tunnel they open
        sb["route"]["default_domain_resolver"] = "local".into();
        if let Some(ep) = &endpoint {
            let mut ep = ep.clone();
            if !take_skipped(&mut ep).is_empty() {
                notices.push("notice-ovpn-skipped".to_string());
            }
            sb["outbounds"].as_array_mut().expect("built above").retain(|o| o["tag"] != "tunnel");
            sb["endpoints"] = json!([sing_box_l3_endpoint(ep, slots)?]);
        }
        (Some(pretty(&sb)), Some(TUN_NAME.to_string()), Vec::new())
    };

    let dns_servers = if tun.is_some() { vec![TUN_DNS.to_string()] } else { dns.servers };
    let lan_ports = if sing_box.is_some() { lan_ports(settings) } else { Vec::new() };
    Ok(Generated {
        xray: None,
        sing_box,
        l3: (!endpoint_runs).then_some(L3Config {
            engine: t.engine,
            config,
        }),
        network: NetworkPlan {
            mode: TrafficMode::Tun,
            tun,
            system_proxy: None,
            // no front router (a bare L3 engine): nothing listens
            lan_ports,
            tunnel_routes: routes,
            // a TUN in front answers DNS itself (the platform's DNS entry must be an address, never a DoH URL)
            dns: dns_servers,
            // sing-box binds its endpoint's sockets to the physical adapter: no bypass route (a /32 to a shared CDN
            // address would also pull other traffic out of the tunnel)
            bypass_hosts: match t.engine {
                _ if endpoint_runs => Vec::new(),
                // every peer's endpoint (the first pinned address, as written into its Endpoint line)
                _ => {
                    let m = registry::module(&server.protocol).expect("generated by it");
                    let mut hosts = m.hosts(&server.data.value)?;
                    if hosts.is_empty() {
                        hosts.push(host.clone()); // system VPNs: the OS resolves, the route still pins the host
                    }
                    hosts
                }
                .into_iter()
                    .map(|h| Ok(pinned(&h, slots)?.and_then(|v| v.first().cloned()).unwrap_or(h)))
                    .collect::<Result<_>>()?,
            },
            kill_switch: settings.kill_switch,
            ipv6: r.ipv6.value,
            notices,
        },
    })
}

/// Routed L3 with the Xray tun core, for what sing-box can't run (AmneziaWG, system VPNs): Xray's own TUN routes
/// (its rules, `.dat` geo files) and its "proxy" is the tunnel on the bridge (mobile) or a freedom outbound bound to
/// the tunnel's adapter (desktop). App rules don't match on Xray's TUN.
fn l3_xray(
    t: &foxy_module::L3Tunnel,
    server: &PlanServer,
    settings: &PlanSettings,
    slots: &Slots,
    config: String,
    inside: &[String],
    host: &str,
) -> Result<Generated> {
    let exit = match (&slots.tunnel_if, &slots.l3_bridge) {
        (Some(i), _) => json!({ "protocol": "freedom", "streamSettings": { "sockopt": { "interface": i } } }),
        (None, Some(b)) => json!({ "protocol": "socks",
            "settings": { "address": "127.0.0.1", "port": b.port, "user": b.user, "pass": b.pass } }),
        (None, None) => return Err(CoreError::MissingSlot("l3_bridge")),
    };
    let mut tun_server = server.clone();
    tun_server.resolved.traffic_mode.value = TrafficMode::Tun;
    let mut g = xray(exit, &tun_server, settings, slots)?;
    let mut x: Value = serde_json::from_str(g.xray.as_deref().expect("xray built it")).expect("our json");
    let rules = x["routing"]["rules"].as_array_mut().expect("rules array");
    // the tunnel's own addresses always go into it and its server always direct, whatever the rules say
    if !inside.is_empty() {
        rules.insert(0, json!({ "type": "field", "ip": inside, "outboundTag": "proxy" }));
    }
    if host.parse::<std::net::IpAddr>().is_ok() {
        rules.insert(0, json!({ "type": "field", "ip": [host], "outboundTag": "direct" }));
    }
    g.xray = Some(pretty(&x));
    g.l3 = Some(L3Config { engine: t.engine, config });
    // Xray's and the L3 engine's sockets are bound (desktop) or protected (mobile)
    g.network.bypass_hosts = Vec::new();
    Ok(g)
}

/// The directives a module's endpoint skipped (`foxy_skipped`, OpenVPN), removed from it: sing-box knows no such key.
fn take_skipped(ep: &mut Value) -> Vec<Value> {
    match ep.as_object_mut().and_then(|o| o.remove("foxy_skipped")) {
        Some(Value::Array(v)) => v,
        _ => Vec::new(),
    }
}

/// An L3 endpoint for the sing-box tun core: tagged `tunnel`, server addresses pinned to the runner's answers, its
/// sockets on the physical adapter.
fn sing_box_l3_endpoint(mut ep: Value, slots: &Slots) -> Result<Value> {
    ep["tag"] = "tunnel".into();
    if let Some(i) = &slots.physical_if {
        ep["bind_interface"] = i.clone().into();
    }
    // OpenVPN servers[].server (a remote that didn't resolve is skipped while one is left), WireGuard peers[].address
    for (list, key) in [("servers", "server"), ("peers", "address")] {
        let Some(items) = ep.get_mut(list).and_then(Value::as_array_mut) else { continue };
        let mut failed = None;
        let mut kept = Vec::new();
        for mut s in items.drain(..) {
            let host = s[key].as_str().unwrap_or_default().to_string();
            // `udp4` / `tcp6`: only that family's addresses
            let family = s["network"].as_str().and_then(|n| n.chars().last()).filter(|c| matches!(c, '4' | '6'));
            let fits = |ip: &&String| family.is_none_or(|f| (f == '6') == ip.contains(':'));
            match pinned(&host, slots) {
                Ok(Some(ips)) => match ips.iter().find(fits) {
                    Some(ip) => {
                        s[key] = ip.clone().into();
                        kept.push(s);
                    }
                    None if list == "servers" => failed = Some(CoreError::DnsFailed(host)),
                    None => return Err(CoreError::DnsFailed(host)),
                },
                Ok(None) => kept.push(s),
                Err(e) if list == "servers" => failed = Some(e),
                Err(e) => return Err(e),
            }
        }
        if kept.is_empty() && let Some(e) = failed {
            return Err(e);
        }
        *items = kept;
    }
    Ok(ep)
}

/// An outbound-only engine config for the real-delay probe: no inbounds, no loopback ports.
#[derive(Clone, PartialEq, Eq)]
pub struct ProbeConfig {
    pub engine: Engine,
    pub config: String,
}

impl std::fmt::Debug for ProbeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ProbeConfig {{ engine: {:?}, config: <redacted> }}",
            self.engine
        )
    }
}

/// The outbound-only config the real-delay probe measures with; `chain` is the server's `dialerProxy` chain.
pub fn probe(protocol: &str, data: &ModuleData, chain: &[ChainHop], physical_if: Option<&str>) -> Result<ProbeConfig> {
    let m =
        registry::module(protocol).ok_or_else(|| CoreError::UnknownProtocol(protocol.into()))?;
    // An L3 tunnel (WireGuard) runs natively, which a throwaway probe can't do, and one the native driver
    // refuses (WireGuard's reserved bytes) has no outbound at all. Their sing-box userspace endpoint can carry a
    // probe, so real delay goes through the server for them too, instead of a TCP connect they never answer.
    let out = match m.outbound(&data.value) {
        Ok(o @ (Outbound::Xray(_) | Outbound::SingBox(_))) => o,
        other => match m.l3_sing_box(&data.value)? {
            Some(mut endpoint) => {
                take_skipped(&mut endpoint);
                // sing-box's endpoint form (the marker `take_endpoint` reads)
                endpoint["endpoint"] = true.into();
                Outbound::SingBox(endpoint)
            }
            None => other?,
        },
    };
    match out {
        Outbound::Xray(mut o) => {
            o["tag"] = "proxy".into();
            let hops = chain_outbounds(&mut o, chain, &physical_if.map(str::to_string))?;
            let mut outbounds = vec![o];
            outbounds.extend(hops);
            let config = json!({ "log": { "loglevel": "none" }, "outbounds": outbounds });
            Ok(ProbeConfig {
                engine: Engine::Xray,
                config: pretty(&config),
            })
        }
        Outbound::SingBox(mut o) => {
            o["tag"] = "proxy".into();
            let endpoint = take_endpoint(&mut o, &Slots::default());
            // Tailscale registers a node: test it by connecting
            if o["type"] == "tailscale" {
                return Err(CoreError::Module(foxy_module::ModuleError::Unsupported(
                    "this protocol is tested by connecting".into(),
                )));
            }
            let mut carrier = split_carrier(&mut o, "proxy");
            if let Some(i) = physical_if {
                carrier.as_mut().unwrap_or(&mut o)["bind_interface"] = i.into();
            }
            let outbounds: Vec<Value> = [Some(o), carrier].into_iter().flatten().collect();
            let mut config = json!({ "log": { "disabled": true }, "outbounds": outbounds });
            if endpoint {
                to_endpoints(&mut config, "proxy");
                // an endpoint is a tunnel, not a proxy: it resolves the probe's host itself, and sing-box's
                // fallback (the system resolver) isn't reachable from an Android app. Ask through the tunnel
                // (no detour: the default route is the endpoint).
                config["dns"] = json!({ "servers": [{ "type": "udp", "tag": "probe-dns", "server": "1.1.1.1" }], "final": "probe-dns" });
            }
            Ok(ProbeConfig {
                engine: Engine::SingBox,
                config: pretty(&config),
            })
        }
        _ => Err(CoreError::Module(foxy_module::ModuleError::Unsupported(
            "real delay needs a proxy protocol; use ICMP or TCP".into(),
        ))),
    }
}

/// A short-lived engine config for a "Fetch through" subscription fetch: one loopback SOCKS5 inbound
/// (password-protected, so no other local process can use it) in front of `server`'s outbound, or a
/// direct outbound pinned to `physical_if` when `server` is `None` (Direct while connected).
pub fn fetch_proxy(
    server: Option<(&str, &ModuleData, &[ChainHop])>,
    physical_if: Option<&str>,
    port: u16,
    user: &str,
    pass: &str,
) -> Result<ProbeConfig> {
    let base = match server {
        Some((protocol, data, chain)) => probe(protocol, data, chain, physical_if)?,
        None => {
            let mut o = json!({ "tag": "proxy", "protocol": "freedom" });
            bind(&mut o, &physical_if.map(str::to_string));
            ProbeConfig { engine: Engine::Xray, config: pretty(&json!({ "log": { "loglevel": "none" }, "outbounds": [o] })) }
        }
    };
    let mut v: Value = serde_json::from_str(&base.config).expect("generated above");
    v["inbounds"] = match base.engine {
        Engine::SingBox => json!([{ "type": "socks", "tag": "fetch-in", "listen": "127.0.0.1", "listen_port": port,
            "users": [{ "username": user, "password": pass }] }]),
        _ => json!([{ "tag": "fetch-in", "listen": "127.0.0.1", "port": port, "protocol": "socks",
            "settings": { "auth": "password", "accounts": [{ "user": user, "pass": pass }], "udp": false } }]),
    };
    Ok(ProbeConfig { engine: base.engine, config: pretty(&v) })
}

/// A module's sing-box value marked `endpoint` (OpenConnect, Tailscale) is an endpoint, not an outbound. Tailscale
/// keeps its node state in the asset folder.
fn take_endpoint(o: &mut Value, slots: &Slots) -> bool {
    let is = o.as_object_mut().and_then(|m| m.remove("endpoint")).is_some();
    if is && o["type"] == "tailscale" && !slots.asset_dir.is_empty() {
        o["state_directory"] = format!("{}/tailscale", slots.asset_dir).into();
    }
    is
}

/// Moves the outbound tagged `tag` into `endpoints` (an endpoint is routed to by its tag like an outbound).
fn to_endpoints(sb: &mut Value, tag: &str) {
    let outs = sb["outbounds"].as_array_mut().expect("outbounds");
    if let Some(i) = outs.iter().position(|o| o["tag"] == tag) {
        let ep = outs.remove(i);
        match sb.get_mut("endpoints").and_then(Value::as_array_mut) {
            Some(e) => e.push(ep),
            None => sb["endpoints"] = json!([ep]),
        }
    }
}

/// A ShadowTLS carrier (the `carrier` object in a module's sing-box outbound) as its own outbound tagged
/// `<tag>-carrier`; the server dials through it (`detour`), so binding and pinning belong to the carrier.
fn split_carrier(o: &mut Value, tag: &str) -> Option<Value> {
    let mut c = o.as_object_mut()?.remove("carrier")?;
    let ct = format!("{tag}-carrier");
    c["tag"] = ct.clone().into();
    o["detour"] = ct.into();
    Some(c)
}

fn pretty(v: &Value) -> String {
    serde_json::to_string_pretty(v).expect("serialisable")
}

#[cfg(test)]
pub(crate) mod tests;
