//! Golden configs. `UPDATE_GOLDEN=1 cargo test` rewrites `crates/core/golden/`; the contract test
//! (`tests/contract.rs`) runs the engines' validators on those files.

use std::path::PathBuf;

use super::*;
use crate::assets::{AssetFormat, AssetRef, GeoAssets, GeoKind, SrsAsset};
use crate::geo::{self, DomainKind, GeoDomain, GeoIp, GeoSite};
use crate::import::{self, tests::SUB};
use crate::model::{ModuleData, ServerId, SubscriptionMeta};
use crate::plan::{ChainHop, PlanServer, PlanSettings, Slots};
use crate::settings::{GlobalSettings, Overrides, resolve};

fn golden_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("golden")
}

/// Tiny geo files with the tags the real subscription uses.
pub fn fixture_geo() -> (GeoAssets, Vec<(String, Vec<u8>)>) {
    let ip = geo::encode_geoip(&[
        GeoIp {
            code: "ir".into(),
            cidrs: vec![
                ("2.144.0.0".parse().unwrap(), 14),
                ("5.22.0.0".parse().unwrap(), 17),
            ],
            reverse: false,
        },
        GeoIp {
            code: "private".into(),
            cidrs: vec![
                ("10.0.0.0".parse().unwrap(), 8),
                ("192.168.0.0".parse().unwrap(), 16),
            ],
            reverse: false,
        },
    ]);
    let site = geo::encode_geosite(&[
        GeoSite {
            code: "private".into(),
            domains: vec![GeoDomain {
                kind: DomainKind::Full,
                value: "localhost".into(),
            }],
        },
        GeoSite {
            code: "category-ir".into(),
            domains: vec![
                GeoDomain {
                    kind: DomainKind::Domain,
                    value: "ir".into(),
                },
                GeoDomain {
                    kind: DomainKind::Full,
                    value: "www.example.ir".into(),
                },
            ],
        },
    ]);
    let mut files = Vec::new();
    let mut geo = GeoAssets::default();
    let ip_ref = AssetRef::of(&ip, AssetFormat::Dat);
    let site_ref = AssetRef::of(&site, AssetFormat::Dat);
    for (kind, tag, dat) in [
        (GeoKind::GeoIp, "ir", &ip),
        (GeoKind::GeoSite, "private", &site),
        (GeoKind::GeoSite, "category-ir", &site),
    ] {
        let (rec, srs) = geo::srs_record(dat, kind, tag).unwrap();
        files.push((rec.asset.file_name(), srs));
        geo.srs.push(SrsAsset {
            kind,
            tag: tag.into(),
            asset: rec.asset,
            cidrs: rec.cidrs,
        });
    }
    files.push((ip_ref.file_name(), ip));
    files.push((site_ref.file_name(), site));
    geo.geoip_dat = Some(ip_ref);
    geo.geosite_dat = Some(site_ref);
    (geo, files)
}

fn settings(geo: GeoAssets) -> PlanSettings {
    let g = GlobalSettings::default();
    PlanSettings {
        kill_switch: true,
        socks_port: g.socks_port,
        http_port: g.http_port,
        allow_lan: false,
        log_level: g.log_level,
        strict_route: true,
        server_resolver: Default::default(),
        port_mode: crate::settings::PortMode::Separate,
        mixed_port: 0,
        proxy_auth: None,
        failover_after: 3,
        xray: Default::default(),
        sing_box: Default::default(),
        // the goldens show the routed L3 front router
        l3_routing: crate::settings::L3Routing::AllRules,
        tun_core: Default::default(),
        keep_logs: Default::default(),
        geo,
        probe_url: String::new(),
    }
}

fn slots() -> Slots {
    Slots {
        physical_if: Some("Ethernet".into()),
        tunnel_if: Some("foxy-wg".into()),
        tun_fd: None,
        asset_dir: "assets".into(),
        l3_bridge: None,
        ..Default::default()
    }
}

/// Every server of the (scrubbed) real subscription, resolved the way a subscription group resolves.
pub fn subscription_servers(global: &GlobalSettings) -> Vec<(String, PlanServer)> {
    let out = import::parse(SUB.as_bytes(), SubscriptionMeta::default()).unwrap();
    let provider = Overrides {
        routing: out.routing.clone(),
        dns: out.dns.clone(),
        ..Default::default()
    };
    out.servers
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let p = PlanServer {
                id: ServerId(i as i64 + 1),
                name: s.name.clone(),
                protocol: s.protocol.to_string(),
                data: ModuleData {
                    version: s.data_version,
                    value: s.data.clone(),
                },
                resolved: resolve(global, &provider, None),
                chain: Vec::new(),
                notices: Vec::new(),
            };
            (format!("sub-{:02}-{}", i + 1, s.protocol), p)
        })
        .collect()
}

fn check_golden(name: &str, ext: &str, content: &str) {
    let path = golden_dir().join(format!("{name}.{ext}"));
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        std::fs::create_dir_all(golden_dir()).unwrap();
        std::fs::write(&path, content).unwrap();
    } else {
        let want = std::fs::read_to_string(&path)
            .unwrap_or_else(|_| panic!("{} missing; run with UPDATE_GOLDEN=1", path.display()));
        assert_eq!(
            want.replace("\r\n", "\n"),
            content,
            "{} differs; run with UPDATE_GOLDEN=1 if intended",
            path.display()
        );
    }
}

fn write_all(name: &str, g: &Generated) {
    if let Some(x) = &g.xray {
        check_golden(name, "xray.json", x);
    }
    if let Some(s) = &g.sing_box {
        check_golden(name, "sing-box.json", s);
    }
    if let Some(l) = &g.l3 {
        // the extension picks the contract check: `.conf` is wg-quick for wireguard-windows
        let ext = match l.engine {
            foxy_module::Engine::AmneziaWg => "awg",
            foxy_module::Engine::SystemVpn => "profile.json",
            _ => "conf",
        };
        check_golden(name, ext, &l.config);
    }
}

#[test]
fn golden_subscription_configs() {
    let (geo, files) = fixture_geo();
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        let dir = golden_dir().join("assets");
        std::fs::create_dir_all(&dir).unwrap();
        for (name, bytes) in &files {
            std::fs::write(dir.join(name), bytes).unwrap();
        }
    }
    let servers = subscription_servers(&GlobalSettings::default());
    assert_eq!(servers.len(), 14);
    for (name, s) in &servers {
        let g =
            generate(s, &settings(geo.clone()), &slots()).unwrap_or_else(|e| panic!("{name}: {e}"));
        match s.protocol.as_str() {
            "vless" => {
                // engine per server: Xray runs its own TUN, no sing-box in front
                assert!(g.xray.is_some() && g.sing_box.is_none() && g.l3.is_none());
                assert_eq!(g.network.tun.as_deref(), Some(TUN_NAME));
            }
            "wireguard" => {
                // the provider's geo rules need the front router; WireGuard runs as its own endpoint (step 6)
                let sb = g.sing_box.as_deref().unwrap();
                assert!(sb.contains("\"endpoints\"") && g.l3.is_none() && g.network.tunnel_routes.is_empty());
            }
            p => panic!("unexpected protocol {p}"),
        }
        write_all(name, &g);
    }
}

#[test]
fn golden_variants() {
    let (geo, _) = fixture_geo();
    let mut global = GlobalSettings::default();
    global.traffic_mode = TrafficMode::LocalProxy;
    global.ipv6 = Ipv6Mode::Block;
    let servers = subscription_servers(&global);
    let vless = &servers
        .iter()
        .find(|(_, s)| s.protocol == "vless")
        .unwrap()
        .1;
    let g = generate(vless, &settings(geo.clone()), &slots()).unwrap();
    assert!(g.sing_box.is_none());
    assert_eq!(g.network.system_proxy, None);
    write_all("variant-vless-local-proxy-ipv6-block", &g);

    let mut wg = servers
        .iter()
        .find(|(_, s)| s.protocol == "wireguard")
        .unwrap()
        .1
        .clone();
    wg.resolved = resolve(&GlobalSettings::default(), &Overrides::default(), None);
    let g = generate(&wg, &settings(GeoAssets::default()), &slots()).unwrap();
    assert!(g.sing_box.as_deref().unwrap().contains("\"wireguard\"") && g.l3.is_none());
    assert_eq!(g.network.dns, [TUN_DNS], "sing-box's TUN answers DNS");
    // real delay for WireGuard: a sing-box userspace endpoint, even with reserved bytes (WARP)
    for reserved in [None, Some(json!([1, 2, 3]))] {
        let mut d = wg.data.clone();
        if let Some(r) = reserved.clone() {
            d.value["reserved"] = r;
        }
        let p = probe(&wg.protocol, &d, &[], Some("Wi-Fi")).unwrap();
        assert_eq!(p.engine, Engine::SingBox);
        let v: Value = serde_json::from_str(&p.config).unwrap();
        let e = &v["endpoints"][0];
        assert_eq!((e["type"].as_str(), e["tag"].as_str(), e["bind_interface"].as_str()), (Some("wireguard"), Some("proxy"), Some("Wi-Fi")));
        assert_eq!(e["peers"][0]["reserved"], reserved.unwrap_or(Value::Null));
    }
    assert!(g.network.tunnel_routes.is_empty(), "sing-box's TUN routes");
    write_all("variant-wireguard-plain", &g);
}

#[test]
fn missing_assets_and_slots_are_errors() {
    let servers = subscription_servers(&GlobalSettings::default());
    let (_, vless) = servers.iter().find(|(_, s)| s.protocol == "vless").unwrap();
    assert!(matches!(
        generate(vless, &settings(GeoAssets::default()), &slots()),
        Err(CoreError::MissingAssets(_))
    ));
    let (_, wg) = servers
        .iter()
        .find(|(_, s)| s.protocol == "wireguard")
        .unwrap();
    let mut no_tunnel = slots();
    no_tunnel.tunnel_if = None;
    let (geo, _) = fixture_geo();
    // sing-box runs WireGuard and OpenVPN as its own endpoint whatever the tun core: no slot needed
    let mut xray_core = settings(geo.clone());
    xray_core.tun_core = crate::settings::TunCore::Xray;
    let g = generate(wg, &xray_core, &no_tunnel).unwrap();
    let sb: serde_json::Value = serde_json::from_str(g.sing_box.as_deref().unwrap()).unwrap();
    assert_eq!(sb["endpoints"][0]["type"], "wireguard");
    assert!(g.l3.is_none() && g.xray.is_none());
    // an OpenVPN option sing-box can't carry yet (an HTTP proxy) is skipped, with a notice
    let (_, ovpn) = usub_servers().into_iter().find(|(n, _)| n == "usub-12-openvpn").unwrap();
    let mut ovpn = ovpn;
    ovpn.data.value["http_proxy"] = serde_json::json!({ "host": "proxy.example.com", "port": 3128 });
    for core in [settings(geo.clone()), xray_core] {
        let g = generate(&ovpn, &core, &no_tunnel).unwrap();
        let sb = g.sing_box.as_deref().unwrap();
        assert!(sb.contains("\"openvpn-client\"") && !sb.contains("foxy_skipped") && g.l3.is_none(), "{sb}");
        assert!(g.network.notices.contains(&"notice-ovpn-skipped".to_string()));
    }
}

#[test]
fn xray_binds_physical_adapter_and_tags() {
    let (geo, _) = fixture_geo();
    let servers = subscription_servers(&GlobalSettings::default());
    let g = generate(&servers[1].1, &settings(geo), &slots()).unwrap();
    let x: Value = serde_json::from_str(g.xray.as_ref().unwrap()).unwrap();
    assert_eq!(x["outbounds"][0]["tag"], "proxy");
    assert_eq!(
        x["outbounds"][0]["streamSettings"]["sockopt"]["interface"],
        "Ethernet"
    );
    assert_eq!(
        x["outbounds"][1]["streamSettings"]["sockopt"]["interface"],
        "Ethernet"
    );
    assert!(
        x["routing"]["rules"][1]["domain"][0]
            .as_str()
            .unwrap()
            .starts_with("ext:")
    );
    // Xray's own TUN keeps its sockets on the physical adapter; no sing-box in front
    assert!(g.sing_box.is_none());
    assert_eq!(x["inbounds"][0]["protocol"], "tun");
    assert_eq!(x["inbounds"][0]["settings"]["autoOutboundsInterface"], "Ethernet");
}

/// One golden config per protocol not in the real subscription (fake credentials).
#[test]
fn golden_other_protocols() {
    use base64::Engine as _;
    let b64 = |s: &str| base64::engine::general_purpose::STANDARD.encode(s);
    let vmess = format!(
        "vmess://{}",
        b64(
            r#"{"v":"2","ps":"VMess","add":"203.0.113.51","port":"443","id":"aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee","aid":"0","scy":"auto","net":"grpc","type":"gun","host":"","path":"svc","tls":"tls","sni":"cdn.example.com","fp":"chrome"}"#
        )
    );
    let ss2022_key = b64("0123456789abcdef");
    let links = [
        ("variant-trojan-ws-tls", "trojan://fake-password@203.0.113.50:443?type=ws&path=%2Fws&host=cdn.example.com&sni=cdn.example.com&fp=chrome#Trojan".to_string()),
        ("variant-vmess-grpc-tls", vmess),
        ("variant-hysteria2-hop-obfs", "hysteria2://fake-auth@203.0.113.54:443,20000-30000/?obfs=salamander&obfs-password=fake-obfs&sni=hy.example.com#HY2".to_string()),
        ("variant-tuic-bbr", "tuic://aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee:fake-password@203.0.113.55:443?congestion_control=bbr&alpn=h3&sni=tuic.example.com#TUIC".to_string()),
        ("variant-shadowsocks-aes", format!("ss://{}@203.0.113.52:8388#SS", b64("aes-256-gcm:fake-password"))),
        ("variant-shadowsocks-2022", format!("ss://2022-blake3-aes-128-gcm:{}@203.0.113.53:8388#SS22", foxy_module::link::encode(&ss2022_key))),
    ];
    for (name, link) in links {
        let out = import::parse(link.as_bytes(), SubscriptionMeta::default()).unwrap();
        assert!(out.skipped.is_empty(), "{name}: {:?}", out.skipped);
        let s = &out.servers[0];
        let p = PlanServer {
            id: ServerId(99),
            name: s.name.clone(),
            protocol: s.protocol.to_string(),
            data: ModuleData {
                version: s.data_version,
                value: s.data.clone(),
            },
            resolved: resolve(&GlobalSettings::default(), &Overrides::default(), None),
            chain: Vec::new(),
            notices: Vec::new(),
        };
        let g = generate(&p, &settings(GeoAssets::default()), &slots()).unwrap();
        write_all(name, &g);
    }
}

#[test]
fn golden_sing_box_with_geo_rules_local_proxy() {
    let (geo, _) = fixture_geo();
    let mut global = GlobalSettings::default();
    global.traffic_mode = TrafficMode::LocalProxy;
    let provider_routing = subscription_servers(&global)[0].1.resolved.clone();
    let link = "hysteria2://fake-auth@203.0.113.56:443/?sni=hy.example.com#HY2";
    let out = import::parse(link.as_bytes(), SubscriptionMeta::default()).unwrap();
    let s = &out.servers[0];
    let p = PlanServer {
        id: ServerId(98),
        name: s.name.clone(),
        protocol: s.protocol.to_string(),
        data: ModuleData {
            version: s.data_version,
            value: s.data.clone(),
        },
        resolved: provider_routing,
        chain: Vec::new(),
        notices: Vec::new(),
    };
    assert!(matches!(
        generate(&p, &settings(GeoAssets::default()), &slots()),
        Err(CoreError::MissingAssets(_))
    ));
    let g = generate(&p, &settings(geo), &slots()).unwrap();
    let sb: Value = serde_json::from_str(g.sing_box.as_ref().unwrap()).unwrap();
    assert_eq!(sb["inbounds"][0]["type"], "mixed");
    assert_eq!(sb["route"]["rule_set"].as_array().unwrap().len(), 3);
    write_all("variant-hysteria2-geo-local-proxy", &g);
}

/// How many servers `fixtures/usub-sub.json` has (every one must import usable).
pub fn fixture_items() -> usize {
    let v: serde_json::Value = serde_json::from_str(include_str!("../../fixtures/usub-sub.json")).unwrap();
    v["servers"]["items"].as_array().unwrap().len()
}

/// Every server of the USUB test subscription (`fixtures/usub-sub.json`), resolved as a subscription group resolves.
pub fn usub_servers() -> Vec<(String, PlanServer)> {
    let body = include_str!("../../fixtures/usub-sub.json");
    let out = import::parse(body.as_bytes(), SubscriptionMeta::default()).unwrap();
    let provider = Overrides {
        routing: out.routing.clone(),
        dns: out.dns.clone(),
        ..Default::default()
    };
    out.servers
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let p = PlanServer {
                id: ServerId(100 + i as i64),
                name: s.name.clone(),
                protocol: s.protocol.to_string(),
                data: ModuleData {
                    version: s.data_version,
                    value: s.data.clone(),
                },
                resolved: resolve(&GlobalSettings::default(), &provider, None),
                chain: Vec::new(),
                notices: Vec::new(),
            };
            (format!("usub-{:02}-{}", i + 1, s.protocol), p)
        })
        .collect()
}

#[test]
fn golden_usub_configs() {
    let (geo, _) = fixture_geo();
    let servers = usub_servers();
    assert_eq!(servers.len(), fixture_items());
    for (name, s) in &servers {
        let g =
            generate(s, &settings(geo.clone()), &slots()).unwrap_or_else(|e| panic!("{name}: {e}"));
        if s.protocol == "openvpn" {
            // sing-box runs every OpenVPN as its own endpoint, whatever the tun core
            assert!(g.l3.is_none() && g.sing_box.as_deref().unwrap().contains("\"openvpn-client\""), "{name}");
            check_golden(name, "sing-box.json", g.sing_box.as_ref().unwrap());
            let mut xray_core = settings(geo.clone());
            xray_core.tun_core = crate::settings::TunCore::Xray;
            let g = generate(s, &xray_core, &slots()).unwrap();
            assert!(g.l3.is_none() && g.xray.is_none() && g.network.bypass_hosts.is_empty(), "{name}");
        } else {
            write_all(name, &g);
        }
    }
}

#[test]
fn system_vpn_and_amneziawg_are_l3() {
    let docs = [
        ("sstp", serde_json::json!({ "kind": "sstp", "host": "203.0.113.60", "username": "u", "password": "p" })),
        ("amneziawg", serde_json::json!({
            "private_key": "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=", "addresses": ["10.8.0.2/32"],
            "peers": [{ "public_key": "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=", "host": "203.0.113.61",
                        "port": 51820, "allowed_ips": ["0.0.0.0/0"] }],
            "obfuscation": { "jc": 4, "h1": "5" } })),
    ];
    for (protocol, value) in docs {
        let p = PlanServer {
            id: ServerId(98),
            name: protocol.into(),
            protocol: protocol.into(),
            data: ModuleData { version: 1, value },
            resolved: resolve(&GlobalSettings::default(), &Overrides::default(), None),
            chain: Vec::new(),
            notices: Vec::new(),
        };
        let g = generate(&p, &settings(GeoAssets::default()), &slots()).unwrap();
        let l3 = g.l3.as_ref().unwrap();
        // a system VPN takes the server's routes
        let own: &[&str] = if protocol == "sstp" { &[] } else { &["0.0.0.0/0"] };
        assert_eq!(g.network.tunnel_routes, own, "{protocol}");
        assert!(g.sing_box.is_none() && g.network.bypass_hosts[0].starts_with("203.0.113."));
        match protocol {
            "sstp" => {
                assert_eq!(l3.engine, foxy_module::Engine::SystemVpn);
                let prof: foxy_module::system_vpn::Profile = serde_json::from_str(&l3.config).unwrap();
                assert_eq!(prof.port(), 443);
            }
            _ => {
                assert_eq!(l3.engine, foxy_module::Engine::AmneziaWg);
                assert!(l3.config.contains("Jc = 4"));
            }
        }
    }
}

/// Gap 8: on the L3 front router every flow's destination is already an IP (TUN traffic), so `ip_cidr` / geoip
/// rule sets match the real address of domain traffic too; sniffing only adds the domain for domain rules. That is
/// Xray's IPIfNonMatch without a lookup, so no `resolve` action or DNS block is needed there.
#[test]
fn front_router_matches_ip_rules_on_the_destination() {
    let text = std::fs::read_to_string(golden_dir().join("usub-12-openvpn.sing-box.json")).unwrap();
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    let rules = v["route"]["rules"].as_array().unwrap();
    assert_eq!(rules[0]["action"], "sniff");
    assert!(rules.iter().all(|r| r["action"] != "resolve"));
    // its DNS is only for sing-box's own lookups, through the tunnel
    let fin = v["dns"]["final"].as_str().unwrap();
    assert!(v["dns"]["servers"].as_array().unwrap().iter().any(|s| s["tag"] == fin && s["detour"] == "tunnel"));
    assert!(text.contains("\"geoip-ir\""));
    assert_eq!(v["inbounds"][0]["type"], "tun");
}

/// `L3Routing::IpOnly` doesn't reach a server sing-box runs: its front router applies every rule.
#[test]
fn ip_only_leaves_sing_box_servers_alone() {
    let (geo, _) = fixture_geo();
    let mut s = settings(geo);
    s.l3_routing = crate::settings::L3Routing::IpOnly;
    let (_, ovpn) = usub_servers().into_iter().find(|(n, _)| n == "usub-12-openvpn").unwrap();
    let g = generate(&ovpn, &s, &slots()).unwrap();
    assert!(g.l3.is_none() && g.network.tun.is_some() && !g.network.notices.contains(&"notice-l3-ip-only".to_string()));
}

/// The runner's addresses are pinned in every engine (the name stays for SNI); an empty answer is DnsFailed.
#[test]
fn server_hosts_are_pinned() {
    let (geo, _) = fixture_geo();
    let (mut checked, mut seen) = (std::collections::BTreeSet::new(), std::collections::BTreeSet::new());
    let mut servers = subscription_servers(&GlobalSettings::default());
    let mut ovpn = registry::module("openvpn").unwrap().template();
    ovpn["remotes"] = serde_json::json!([
        { "host": "vpn.example.com", "port": 1194, "proto": "udp" },
        { "host": "203.0.113.5", "port": 443, "proto": "tcp" },
    ]);
    // sing-box (like OpenVPN) refuses a profile without a CA
    ovpn["ca"] = usub_servers().into_iter().find(|(n, _)| n == "usub-12-openvpn").unwrap().1.data.value["ca"].clone();
    let wg = serde_json::json!({
        "private_key": "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=", "addresses": ["10.8.0.2/32"],
        "peers": [{ "public_key": "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=", "host": "wg.example.com",
                    "port": 51820, "allowed_ips": ["0.0.0.0/0"] }] });
    let mut hy = registry::module("hysteria2").unwrap().template();
    hy["host"] = "hy.example.com".into();
    for (protocol, value) in [("openvpn", ovpn), ("wireguard", wg), ("hysteria2", hy)] {
        servers.push((protocol.into(), PlanServer {
            id: ServerId(97),
            name: protocol.into(),
            protocol: protocol.into(),
            data: ModuleData { version: 1, value },
            resolved: resolve(&GlobalSettings::default(), &Overrides::default(), None),
            chain: Vec::new(),
            notices: Vec::new(),
        }));
    }
    for (_, s) in &mut servers {
        if s.data.value["host"].is_string() {
            s.data.value["host"] = "srv.example.com".into(); // the fixture uses IPs
        }
    }
    for (name, s) in &servers {
        let m = registry::module(&s.protocol).unwrap();
        let host = m.endpoint(&s.data.value).unwrap().host;
        if host.parse::<std::net::IpAddr>().is_ok() {
            continue;
        }
        let mut sl = slots();
        sl.server_ips.insert(host.clone(), vec!["198.51.100.9".into(), "2001:db8::9".into()]);
        let g = generate(s, &settings(geo.clone()), &sl).unwrap_or_else(|e| panic!("{name}: {e}"));
        // the engines' validators see the pinned shapes (contract test)
        match (&g.l3, s.protocol.as_str()) {
            _ if seen.insert(s.protocol.clone()) => write_all(&format!("pinned-{name}"), &g),
            _ => {}
        }
        let text = [&g.xray, &g.sing_box, &g.l3.as_ref().map(|l| l.config.clone())]
            .into_iter()
            .flatten()
            .cloned()
            .collect::<Vec<_>>()
            .join("\n");
        assert!(text.contains("198.51.100.9"), "{name}: not pinned");
        match m.outbound(&s.data.value).unwrap() {
            Outbound::Xray(_) => {
                let x: serde_json::Value = serde_json::from_str(g.xray.as_ref().unwrap()).unwrap();
                assert_eq!(x["dns"]["hosts"][&host][0], "198.51.100.9", "{name}");
                assert_eq!(x["outbounds"][0]["streamSettings"]["sockopt"]["domainStrategy"], "UseIP");
                assert!(g.network.bypass_hosts.is_empty(), "{name}: bound, no bypass route");
                checked.insert("xray");
            }
            Outbound::SingBox(_) => {
                let b: serde_json::Value = serde_json::from_str(g.sing_box.as_ref().unwrap()).unwrap();
                assert_eq!(b["outbounds"][0]["domain_resolver"], "server-hosts", "{name}");
                assert!(g.network.bypass_hosts.is_empty(), "{name}: bound, no bypass route");
                checked.insert("sing-box");
            }
            // sing-box's endpoint: every remote / peer gets an address; OpenVPN keeps each remote's own family
            Outbound::L3(_) if g.l3.is_none() => {
                let b: serde_json::Value = serde_json::from_str(g.sing_box.as_ref().unwrap()).unwrap();
                let e = &b["endpoints"][0];
                let at = |list: &str, key: &str| e[list].as_array().map(|v| v.iter().map(|x| x[key].as_str().unwrap().to_string()).collect::<Vec<_>>());
                let got = at("servers", "server").or_else(|| at("peers", "address")).unwrap();
                assert!(!got.iter().any(|h| h == &host) && got.contains(&"198.51.100.9".to_string()), "{name}: {got:?}");
                assert!(g.network.bypass_hosts.is_empty(), "{name}: bound, no bypass route");
                checked.insert("l3-sing-box");
            }
            Outbound::L3(_) => {
                assert!(g.l3.as_ref().unwrap().config.contains("Endpoint = 198.51.100.9:"), "{name}");
                checked.insert("l3-native");
            }
        }
        sl.server_ips.insert(host.clone(), Vec::new());
        if s.protocol == "openvpn" {
            // a remote that didn't resolve is skipped while another remains
            let c = generate(s, &settings(geo.clone()), &sl).unwrap().sing_box.unwrap();
            assert!(!c.contains("vpn.example.com") && c.contains("203.0.113.5"), "{c}");
            continue;
        }
        assert!(matches!(generate(s, &settings(geo.clone()), &sl), Err(CoreError::DnsFailed(h)) if h == host));
    }
    assert_eq!(checked.len(), 3, "{checked:?}"); // AmneziaWG's native pin: pin_l3_pins_the_endpoint
}

/// Happ `GlobalProxy: false`: unmatched traffic goes direct (Xray last rule; the L3 front router's last rule).
#[test]
fn final_action_direct() {
    let (geo, _) = fixture_geo();
    let mut s = subscription_servers(&GlobalSettings::default()).remove(1).1;
    s.resolved.routing.value.final_action = crate::routing::Action::Direct;
    let g = generate(&s, &settings(geo.clone()), &slots()).unwrap();
    let x: serde_json::Value = serde_json::from_str(g.xray.as_ref().unwrap()).unwrap();
    let last = x["routing"]["rules"].as_array().unwrap().last().unwrap().clone();
    assert_eq!(last, serde_json::json!({ "type": "field", "network": "tcp,udp", "outboundTag": "direct" }));
    write_all("final-direct-xray", &g);
    let mut wg = PlanServer {
        id: ServerId(96),
        name: "wg".into(),
        protocol: "wireguard".into(),
        data: ModuleData { version: 1, value: serde_json::json!({
            "private_key": "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=", "addresses": ["10.8.0.2/32"],
            "peers": [{ "public_key": "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=", "host": "203.0.113.62",
                        "port": 51820, "allowed_ips": ["0.0.0.0/0"] }] }) },
        resolved: resolve(&GlobalSettings::default(), &Overrides::default(), None),
        chain: Vec::new(),
        notices: Vec::new(),
    };
    wg.resolved.routing.value.final_action = crate::routing::Action::Direct;
    let g = generate(&wg, &settings(geo), &slots()).unwrap();
    let b: serde_json::Value = serde_json::from_str(g.sing_box.as_ref().expect("front router")).unwrap();
    assert_eq!(b["route"]["rules"].as_array().unwrap().last().unwrap()["outbound"], "direct");
    write_all("final-direct-wg", &g);
}

/// The full OpenVPN directive set on sing-box's endpoint, with and without rules.
#[test]
fn openvpn_directives_golden() {
    let (geo, _) = fixture_geo();
    let (_, mut s) = usub_servers().into_iter().find(|(_, s)| s.protocol == "openvpn").unwrap();
    let key: String = (0..16).map(|i| format!("{:032x}\n", 0x0123_4567_89ab_cdef_u128 * (i + 1))).collect();
    let key = format!("-----BEGIN OpenVPN Static key V1-----\n{key}-----END OpenVPN Static key V1-----");
    let v = &mut s.data.value;
    v["remotes"] = serde_json::json!([
        { "host": "vpn.example.com", "port": 1194, "proto": "udp", "family": "ipv4" },
        { "host": "vpn.example.com", "port": 443, "proto": "tcp" },
    ]);
    v["control_channel"] = serde_json::json!({ "kind": "tls-auth", "key": key, "direction": 1 });
    v["http_proxy"] = serde_json::json!({ "host": "proxy.example.com", "port": 3128, "auth": "basic",
        "username": "pu", "password": "pp", "agent": "Foxy", "headers": ["X-Test 1"] });
    for (k, val) in [
        ("extra_certs", v["ca"].clone()),
        ("verify_x509_name", "C=US, CN=vpn".into()),
        ("verify_x509_type", "subject".into()),
        ("tls_version_min", "1.2 or-highest".into()),
        ("tls_cert_profile", "preferred".into()),
        ("data_ciphers_fallback", "AES-256-CBC".into()),
        ("compression", "lz4-v2".into()),
        ("reneg_sec", 3600.into()),
        ("hand_window", 30.into()),
        ("tran_window", 60.into()),
        ("tls_timeout", 2.into()),
        ("redirect_gateway", true.into()),
        ("redirect_gateway_flags", serde_json::json!(["def1"])),
        ("routes", serde_json::json!(["10.0.0.0 255.0.0.0"])),
        ("routes_ipv6", serde_json::json!(["2001:db8::/32"])),
        ("pull_filters", serde_json::json!([{ "action": "ignore", "text": "route 192.168" }])),
        ("dns", serde_json::json!(["10.8.0.1"])),
        ("push_peer_info", true.into()),
        ("float", true.into()),
        ("server_poll_timeout", 10.into()),
    ] {
        v[k] = val;
    }
    s.data.version = 2;
    let m = registry::module("openvpn").unwrap();
    assert!(m.validate(&s.data.value).is_empty(), "{:?}", m.validate(&s.data.value));
    // a remote's family picks the runner's address; options sing-box can't carry yet are skipped with a notice
    let mut sl = slots();
    sl.server_ips.insert("vpn.example.com".into(), vec!["2001:db8::1".into(), "198.51.100.1".into()]);
    for routing in [Default::default(), s.resolved.routing.value.clone()] {
        let mut x = s.clone();
        x.resolved.routing.value = routing;
        let g = generate(&x, &settings(geo.clone()), &sl).unwrap();
        let sb: serde_json::Value = serde_json::from_str(g.sing_box.as_deref().unwrap()).unwrap();
        let ep = &sb["endpoints"][0];
        assert_eq!((ep["servers"][0]["server"].as_str(), ep["servers"][1]["server"].as_str()), (Some("198.51.100.1"), Some("2001:db8::1")));
        assert!(ep.get("foxy_skipped").is_none() && ep["route_no_pull"] == true);
        assert!(g.network.notices.contains(&"notice-ovpn-skipped".to_string()));
    }
    let g = generate(&s, &settings(geo), &sl).unwrap();
    check_golden("variant-openvpn-directives", "sing-box.json", g.sing_box.as_ref().unwrap());

    // a remote that didn't resolve is skipped while another is left
    sl.server_ips.insert("vpn.example.com".into(), vec!["2001:db8::1".into()]);
    let g = generate(&s, &settings(fixture_geo().0), &sl).unwrap();
    let sb: serde_json::Value = serde_json::from_str(g.sing_box.as_deref().unwrap()).unwrap();
    assert_eq!(sb["endpoints"][0]["servers"].as_array().unwrap().len(), 1);
}

/// A native engine's (AmneziaWG) `Endpoint = host:port` gets the runner's first address; other lines stay.
#[test]
fn pin_l3_pins_the_endpoint() {
    let mut sl = slots();
    sl.server_ips.insert("a.example".into(), vec!["2001:db8::1".into()]);
    assert_eq!(pin_l3("[Peer]\nEndpoint = a.example:51820\nAllowedIPs = 0.0.0.0/0\n", &sl).unwrap(),
        "[Peer]\nEndpoint = [2001:db8::1]:51820\nAllowedIPs = 0.0.0.0/0\n");
    sl.server_ips.insert("b.example".into(), vec![]);
    assert!(matches!(pin_l3("Endpoint = b.example:1\n", &sl), Err(CoreError::DnsFailed(_))));
}

#[test]
fn fetch_proxy_puts_a_password_socks_inbound_in_front() {
    for (_, s) in usub_servers() {
        let Ok(c) = fetch_proxy(Some((&s.protocol, &s.data, &[])), Some("Wi-Fi"), 4321, "u", "p") else { continue };
        let v: serde_json::Value = serde_json::from_str(&c.config).unwrap();
        let i = &v["inbounds"][0];
        assert_eq!(i["listen"], "127.0.0.1");
        match c.engine {
            Engine::SingBox => {
                assert_eq!((i["listen_port"].as_u64(), &i["users"][0]["password"]), (Some(4321), &"p".into()));
                // Android can't reach sing-box's fallback resolver: a server name must resolve somewhere
                assert_eq!(v["dns"]["final"], "probe-dns");
            }
            _ => assert_eq!((i["port"].as_u64(), &i["settings"]["auth"]), (Some(4321), &"password".into())),
        }
        // the server's outbound, plus its ShadowTLS carrier when it has one
        assert!(v["outbounds"].as_array().unwrap().iter().all(|o| {
            let t = o["tag"].as_str().unwrap();
            t.starts_with("proxy") || t == "dial-freedom"
        }));
    }
    let d: serde_json::Value = serde_json::from_str(&fetch_proxy(None, Some("Wi-Fi"), 1, "u", "p").unwrap().config).unwrap();
    assert_eq!(d["outbounds"][0]["protocol"], "freedom");
    assert_eq!(d["outbounds"][0]["streamSettings"]["sockopt"]["interface"], "Wi-Fi");
}

#[test]
fn dialer_chain_tags_binds_and_pins_the_last_hop() {
    let (geo, _) = fixture_geo();
    let servers = subscription_servers(&GlobalSettings::default());
    let xray: Vec<&PlanServer> = servers
        .iter()
        .map(|(_, s)| s)
        .filter(|s| matches!(registry::module(&s.protocol).unwrap().outbound(&s.data.value), Ok(Outbound::Xray(_))))
        .collect();
    let mut main = xray[0].clone();
    main.data.value["stream"]["interface"] = "Wi-Fi".into();
    main.data.value["stream"]["tcp_fast_open"] = true.into();
    main.data.value["stream"]["keep_alive"] = 30.into();
    let hop = |s: &PlanServer, host: &str| {
        let mut data = s.data.clone();
        data.value["host"] = host.into();
        ChainHop { id: s.id, name: s.name.clone(), protocol: s.protocol.clone(), data }
    };
    main.chain = vec![hop(xray[1], "inner.example.com"), hop(xray[2], "outer.example.com")];
    let mut sl = slots();
    sl.physical_if = None;
    sl.server_ips.insert("outer.example.com".into(), vec!["198.51.100.7".into()]);
    let g = generate(&main, &settings(geo.clone()), &sl).unwrap();
    let x: Value = serde_json::from_str(g.xray.as_ref().unwrap()).unwrap();
    let ob = |tag: &str| x["outbounds"].as_array().unwrap().iter().find(|o| o["tag"] == tag).unwrap().clone();
    let (p, c1, c2) = (ob("proxy"), ob("chain-1"), ob("chain-2"));
    assert_eq!(p["streamSettings"]["sockopt"]["dialerProxy"], "chain-1");
    assert_eq!(p["streamSettings"]["sockopt"]["interface"], "Wi-Fi", "the user's interface stays");
    assert_eq!(p["streamSettings"]["sockopt"]["tcpKeepAliveIdle"], 30);
    assert_eq!(c1["streamSettings"]["sockopt"]["dialerProxy"], "chain-2");
    assert!(c2["streamSettings"]["sockopt"].get("dialerProxy").is_none());
    assert_eq!(c2["streamSettings"]["sockopt"]["domainStrategy"], "UseIP");
    // only the last hop is dialled here: it alone is pinned and bypassed
    assert_eq!(x["dns"]["hosts"]["outer.example.com"][0], "198.51.100.7");
    assert!(x["dns"]["hosts"].get("inner.example.com").is_none());
    assert_eq!(g.network.bypass_hosts, vec!["198.51.100.7".to_string()]);
    let plan = crate::plan::ConnectPlan { servers: vec![main.clone()], settings: settings(geo.clone()), balancer: None };
    assert_eq!(crate::resolver::plan_hosts(&plan), vec!["outer.example.com".to_string()]);
    // with the adapter found, the last hop is bound and the user's interface still wins on the proxy
    let g = generate(&main, &settings(geo.clone()), &slots()).unwrap();
    let x: Value = serde_json::from_str(g.xray.as_ref().unwrap()).unwrap();
    assert_eq!(x["outbounds"][3]["tag"], "chain-1");
    assert_eq!(x["outbounds"][4]["streamSettings"]["sockopt"]["interface"], "Ethernet");
    assert_eq!(x["outbounds"][0]["streamSettings"]["sockopt"]["interface"], "Wi-Fi");
    check_golden("variant-dialer-chain", "xray.json", g.xray.as_ref().unwrap());
    // a user strategy other than AsIs is kept when the host is pinned
    let mut own = xray[0].clone();
    own.data.value["host"] = "outer.example.com".into();
    own.data.value["stream"]["domain_strategy"] = "UseIPv4".into();
    let g = generate(&own, &settings(geo.clone()), &sl).unwrap();
    let x: Value = serde_json::from_str(g.xray.as_ref().unwrap()).unwrap();
    assert_eq!(x["outbounds"][0]["streamSettings"]["sockopt"]["domainStrategy"], "UseIPv4");
    // the probe goes through the chain too
    let p = probe(&main.protocol, &main.data, &main.chain, Some("Ethernet")).unwrap();
    let v: Value = serde_json::from_str(&p.config).unwrap();
    assert_eq!(v["outbounds"].as_array().unwrap().len(), 3);
    assert_eq!(v["outbounds"][0]["streamSettings"]["sockopt"]["dialerProxy"], "chain-1");
}

#[test]
fn allow_lan_opens_the_local_ports_beside_the_tun() {
    let (geo, _) = fixture_geo();
    let servers = subscription_servers(&GlobalSettings::default());
    let mut lan = settings(geo.clone());
    lan.allow_lan = true;
    lan.port_mode = crate::settings::PortMode::Mixed;
    lan.mixed_port = 10900;
    lan.proxy_auth = Some(("u".into(), "p".into()));
    let (mut xray_seen, mut sb_seen) = (false, false);
    for (_, s) in &servers {
        let Ok(g) = generate(s, &lan, &slots()) else { continue };
        assert!(g.network.tun.is_some());
        let off = generate(s, &settings(geo.clone()), &slots()).unwrap();
        assert!(off.network.lan_ports.is_empty());
        if g.xray.is_none() && g.sing_box.is_none() {
            assert!(g.network.lan_ports.is_empty(), "a bare L3 engine runs no proxy");
            continue;
        }
        assert_eq!(g.network.lan_ports, vec![10900]);
        if let Some(x) = &g.xray {
            let x: Value = serde_json::from_str(x).unwrap();
            let i = &x["inbounds"];
            assert_eq!(i[0]["protocol"], "tun");
            assert_eq!(i[1]["tag"], "lan-in");
            assert_eq!(i[1]["listen"], "0.0.0.0");
            assert_eq!(i[1]["port"], 10900);
            assert_eq!(i[1]["settings"]["accounts"][0]["user"], "u");
            let off: Value = serde_json::from_str(off.xray.as_deref().unwrap()).unwrap();
            assert_eq!(off["inbounds"].as_array().unwrap().len(), 1);
            xray_seen = true;
        }
        if let Some(sb) = &g.sing_box {
            let sb: Value = serde_json::from_str(sb).unwrap();
            let i = &sb["inbounds"];
            assert_eq!(i[0]["type"], "tun");
            assert_eq!(i[1]["type"], "mixed");
            assert_eq!(i[1]["listen"], "0.0.0.0");
            assert_eq!(i[1]["listen_port"], 10900);
            assert_eq!(i[1]["users"][0]["username"], "u");
            let off: Value = serde_json::from_str(off.sing_box.as_deref().unwrap()).unwrap();
            assert_eq!(off["inbounds"].as_array().unwrap().len(), 1);
            sb_seen = true;
        }
    }
    assert!(xray_seen && sb_seen);
}

/// A server from its module's template with `host` set (`vless` gets a UUID; it then has a sing-box form).
fn templated(id: i64, protocol: &str, host: &str) -> PlanServer {
    let m = registry::module(protocol).unwrap();
    let mut value = m.template();
    value["host"] = host.into();
    if protocol == "vless" {
        value["id"] = "b831381d-6324-4d53-ad4f-8cda48b30811".into();
    }
    PlanServer {
        id: ServerId(id),
        name: format!("{protocol} {id}"),
        protocol: protocol.into(),
        data: ModuleData { version: m.data_version(), value },
        resolved: resolve(&GlobalSettings::default(), &Overrides::default(), None),
        chain: Vec::new(),
        notices: Vec::new(),
    }
}

fn hop_of(s: &PlanServer) -> ChainHop {
    ChainHop { id: s.id, name: s.name.clone(), protocol: s.protocol.clone(), data: s.data.clone() }
}

fn probe_server(s: &PlanServer) -> ProbeServer {
    ProbeServer { id: s.id, protocol: s.protocol.clone(), data: s.data.clone(), chain: Ok(s.chain.clone()), srs_missing: false }
}

/// The engine `generate` picked: sing-box alone, Xray (with or without a sing-box TUN in front), or neither (L3).
fn connect_engine(g: &Generated) -> Option<Engine> {
    match (&g.xray, &g.sing_box) {
        (Some(_), _) => Some(Engine::Xray),
        (None, Some(_)) => Some(Engine::SingBox),
        _ => None,
    }
}

#[test]
fn probe_and_connect_pick_the_same_engine_in_every_traffic_mode() {
    let (geo, _) = fixture_geo();
    let sb_vless = templated(100, "vless", "sb.example.com");
    assert!(registry::module("vless").unwrap().outbound_sing_box(&sb_vless.data.value).unwrap().is_some(), "the template has a sing-box form");
    let mut all: Vec<PlanServer> = subscription_servers(&GlobalSettings::default()).into_iter().map(|(_, s)| s).collect();
    all.push(sb_vless);
    for mode in [TrafficMode::Tun, TrafficMode::LocalProxy] {
        for s in &all {
            let mut s = s.clone();
            s.resolved.traffic_mode.value = mode;
            let g = generate(&s, &settings(geo.clone()), &slots()).unwrap();
            let p = probe(&s.protocol, &s.data, &s.chain, None).unwrap();
            if let Some(e) = connect_engine(&g) {
                assert_eq!(e, p.engine, "{} in {mode:?}", s.name);
            }
        }
    }
}

#[test]
fn a_chain_runs_on_sing_box_when_every_hop_has_a_sing_box_form() {
    let (geo, _) = fixture_geo();
    let mut main = templated(1, "vless", "exit.example.com");
    main.chain = vec![hop_of(&templated(2, "vless", "inner.example.com")), hop_of(&templated(3, "vless", "outer.example.com"))];
    main.resolved.traffic_mode.value = TrafficMode::LocalProxy;
    let mut sl = slots();
    sl.server_ips.insert("outer.example.com".into(), vec!["198.51.100.7".into()]);
    let g = generate(&main, &settings(geo.clone()), &sl).unwrap();
    assert!(g.xray.is_none());
    let sb: Value = serde_json::from_str(g.sing_box.as_ref().unwrap()).unwrap();
    let ob = |tag: &str| sb["outbounds"].as_array().unwrap().iter().find(|o| o["tag"] == tag).cloned().unwrap();
    let (p, c1, c2) = (ob("proxy"), ob("proxy-chain-1"), ob("proxy-chain-2"));
    assert_eq!((p["detour"].as_str(), c1["detour"].as_str()), (Some("proxy-chain-1"), Some("proxy-chain-2")));
    // only the last hop leaves this device: bound and pinned
    assert!(c2.get("detour").is_none() && p.get("bind_interface").is_none());
    assert_eq!(c2["bind_interface"], "Ethernet");
    assert_eq!(c2["domain_resolver"], "server-hosts");
    assert!(sb["inbounds"].as_array().unwrap().iter().all(|i| i["type"] == "mixed"), "local proxy mode: no TUN");
    // the probe takes the same path
    let p = probe(&main.protocol, &main.data, &main.chain, Some("Wi-Fi")).unwrap();
    assert_eq!(p.engine, Engine::SingBox);
    let v: Value = serde_json::from_str(&p.config).unwrap();
    assert_eq!(v["outbounds"][0]["detour"], "proxy-chain-1");
    assert_eq!(v["outbounds"][2]["bind_interface"], "Wi-Fi");
    // one hop without a sing-box form keeps the whole chain on Xray
    let xray_hop = subscription_servers(&GlobalSettings::default()).into_iter().find(|(_, s)| s.protocol == "vless").unwrap().1;
    main.chain[1] = hop_of(&xray_hop);
    let g = generate(&main, &settings(geo), &sl).unwrap();
    assert!(g.xray.is_some());
    assert_eq!(probe(&main.protocol, &main.data, &main.chain, None).unwrap().engine, Engine::Xray);
}

#[test]
fn probe_plan_groups_by_engine_in_order_of_first_appearance() {
    let subs: Vec<PlanServer> = subscription_servers(&GlobalSettings::default()).into_iter().map(|(_, s)| s).collect();
    let xray_vless = subs.iter().find(|s| s.protocol == "vless").unwrap();
    let wg = subs.iter().find(|s| s.protocol == "wireguard").unwrap();
    let list = [
        templated(1, "sstp", "sstp.example.com"),
        templated(2, "vless", "a.example.com"),
        PlanServer { id: ServerId(3), ..xray_vless.clone() },
        templated(4, "l2tp", "l2tp.example.com"),
        PlanServer { id: ServerId(5), ..wg.clone() },
        templated(6, "amneziawg", "awg.example.com"),
        templated(7, "vless", "b.example.com"),
    ];
    let groups = probe_plan(&list.iter().map(probe_server).collect::<Vec<_>>(), None, true, &ServerIps::new());
    let shape: Vec<(ProbeEngine, Vec<i64>)> = groups.iter().map(|g| (g.engine, g.servers.iter().map(|s| s.id.0).collect())).collect();
    assert_eq!(shape, vec![
        (ProbeEngine::Direct, vec![1, 4]),
        (ProbeEngine::SingBox, vec![2, 5, 7]),
        (ProbeEngine::Xray, vec![3]),
        (ProbeEngine::AmneziaWg, vec![6]),
    ]);
    let direct = &groups[0].servers;
    assert_eq!((direct[0].method, direct[1].method), (Some(LatencyMethod::TcpConnect), Some(LatencyMethod::Icmp)));
    assert_eq!((direct[0].host.as_str(), direct[1].host.as_str()), ("sstp.example.com", "l2tp.example.com"));
    // one config per engine group, every server its own tag
    let sb: Value = serde_json::from_str(groups[1].config.as_ref().unwrap()).unwrap();
    let tags = |k: &str| sb[k].as_array().unwrap().iter().map(|o| o["tag"].as_str().unwrap().to_string()).collect::<Vec<_>>();
    assert_eq!(tags("outbounds"), ["p-2", "p-7"]);
    assert_eq!(tags("endpoints"), ["p-5"], "WireGuard stays on its sing-box endpoint");
    assert_eq!(groups[1].servers.iter().map(|s| s.tag.clone().unwrap()).collect::<Vec<_>>(), ["p-2", "p-5", "p-7"]);
    let x: Value = serde_json::from_str(groups[2].config.as_ref().unwrap()).unwrap();
    assert_eq!(x["outbounds"][0]["tag"], "p-3");
    assert!(groups[3].servers[0].config.as_ref().unwrap().contains("[Interface]"));
    // TCP / ICMP only: no engine at all
    let plain = probe_plan(&list.iter().map(probe_server).collect::<Vec<_>>(), None, false, &ServerIps::new());
    assert_eq!(plain.len(), 1);
    assert_eq!(plain[0].engine, ProbeEngine::Direct);
    assert_eq!(plain[0].servers.iter().map(|s| s.method).collect::<Vec<_>>(), [
        Some(LatencyMethod::TcpConnect), Some(LatencyMethod::TcpConnect), Some(LatencyMethod::TcpConnect),
        Some(LatencyMethod::Icmp), Some(LatencyMethod::Icmp), Some(LatencyMethod::Icmp), Some(LatencyMethod::TcpConnect),
    ]);
    // a chain that can't be built is measured directly, with the reason
    let broken = ProbeServer { chain: Err("missing dialer".into()), ..probe_server(&list[1]) };
    let g = probe_plan(&[broken], None, true, &ServerIps::new());
    assert_eq!((g[0].engine, g[0].servers[0].note.as_deref()), (ProbeEngine::Direct, Some("missing dialer")));
    // a rule set sing-box lacks: the probe follows the connect onto Xray
    let g = probe_plan(&[ProbeServer { srs_missing: true, ..probe_server(&list[1]) }], None, true, &ServerIps::new());
    assert_eq!(g[0].engine, ProbeEngine::Xray);
}

#[test]
fn probes_dial_the_runners_addresses() {
    let ips: ServerIps = [
        ("a.example.com".to_string(), vec!["192.0.2.7".to_string()]),
        ("cp.example.net".to_string(), vec!["192.0.2.9".to_string()]),
        ("dead.example".to_string(), vec![]),
    ].into();
    let sb_server = probe_server(&templated(2, "vless", "a.example.com"));
    let g = probe_plan(std::slice::from_ref(&sb_server), None, true, &ips);
    let v: Value = serde_json::from_str(g[0].config.as_ref().unwrap()).unwrap();
    assert_eq!(v["dns"]["servers"][0]["type"], "hosts");
    assert_eq!(v["dns"]["servers"][0]["predefined"]["a.example.com"][0], "192.0.2.7");
    assert_eq!(v["dns"]["final"], "probe-dns");
    assert!(v["dns"]["servers"][0]["predefined"].get("dead.example").is_none(), "an unresolved name isn't pinned to nothing");
    assert_eq!(g[0].servers[0].hosts, ["a.example.com"]);
    // Xray: dns.hosts, and the dialled outbound looks it up
    let g = probe_plan(&[ProbeServer { srs_missing: true, ..sb_server }], None, true, &ips);
    let v: Value = serde_json::from_str(g[0].config.as_ref().unwrap()).unwrap();
    assert_eq!(v["dns"]["hosts"]["a.example.com"][0], "192.0.2.7");
    assert_eq!(v["outbounds"][0]["streamSettings"]["sockopt"]["domainStrategy"], "UseIP");
}

#[test]
fn a_chained_probe_names_its_hops_after_the_server() {
    let subs: Vec<PlanServer> = subscription_servers(&GlobalSettings::default()).into_iter().map(|(_, s)| s).collect();
    let x: Vec<&PlanServer> = subs.iter().filter(|s| s.protocol == "vless").collect();
    let mut main = PlanServer { id: ServerId(9), ..x[0].clone() };
    main.chain = vec![hop_of(x[1])];
    let groups = probe_plan(&[probe_server(&main), probe_server(&PlanServer { id: ServerId(10), ..x[2].clone() })], None, true, &ServerIps::new());
    let v: Value = serde_json::from_str(groups[0].config.as_ref().unwrap()).unwrap();
    let tags: Vec<&str> = v["outbounds"].as_array().unwrap().iter().map(|o| o["tag"].as_str().unwrap()).collect();
    assert_eq!(tags, ["p-9", "p-9-chain-1", "p-10"]);
    assert_eq!(v["outbounds"][0]["streamSettings"]["sockopt"]["dialerProxy"], "p-9-chain-1");
}

#[test]
fn adapter_dns_keeps_plain_addresses_only() {
    let got = adapter_dns(
        ["https://dns.example/dns-query", "tls://1.1.1.1", "8.8.8.8", "udp://9.9.9.9", "2606:4700:4700::1111", "dns.example"]
            .map(String::from)
            .to_vec(),
    );
    assert_eq!(got, ["8.8.8.8", "9.9.9.9", "2606:4700:4700::1111"]);
}
