//! Everything the Share sheet offers for one server, beyond the module's own exports: the Foxy link (every
//! setting, for Foxy on any device), "Copy as" for other clients, profile files for the system VPNs, Amnezia's
//! `vpn://` key, the details for setting a system VPN up by hand, and the secrets to mask in previews.

use base64::Engine as _;
use foxy_module::{Export, ExportKind, Outbound, ProtocolModule, system_vpn};
use serde::Serialize;
use serde_json::{Map, Value, json};
use std::io::{Read, Write};

pub mod receive;

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// The Share sheet's model for one server.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ShareOptions {
    /// The module's own exports, standard format first (`exports()` order).
    pub exports: Vec<Export>,
    /// `foxy://import?v=1&d=…`: every setting, read only by Foxy.
    pub foxy: String,
    /// The QR payload: the standard format, else the Foxy link. The shell decides whether it fits one QR.
    pub qr: String,
    pub qr_is_foxy: bool,
    /// Profiles for other system-VPN clients (Apple `.mobileconfig`, strongSwan `.sswan`).
    pub profiles: Vec<Export>,
    /// Amnezia's `vpn://` key (AmneziaWG only).
    pub amnezia_key: Option<String>,
    pub copy_as: Vec<CopyAs>,
    /// For setting a system VPN up by hand. Empty for other protocols.
    pub details: Vec<Detail>,
    /// Substrings previews mask while secrets are hidden (see [`mask`]).
    pub secrets: Vec<String>,
    /// A file-name stem for saving (`frankfurt-1`).
    pub file_stem: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum CopyFormat {
    /// One entry for Clash / mihomo's `proxies:` list (YAML).
    Clash,
    /// One sing-box outbound, or endpoint for WireGuard (JSON).
    SingBox,
    /// One Xray outbound (JSON).
    Xray,
}

impl CopyFormat {
    pub fn ext(self) -> &'static str {
        match self {
            CopyFormat::Clash => ".yaml",
            _ => ".json",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CopyAs {
    pub format: CopyFormat,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Detail {
    /// Catalog id of the label.
    pub label: &'static str,
    pub value: String,
    pub secret: bool,
}

/// One line for a group share: the protocol's link, else the Foxy link.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ShareLine {
    pub server: crate::model::ServerId,
    pub name: String,
    pub protocol: String,
    pub line: String,
    pub foxy: bool,
}

/// `text` with every secret replaced by `••••••••`.
pub fn mask(text: &str, secrets: &[String]) -> String {
    secrets
        .iter()
        .filter(|s| s.len() >= 4)
        .fold(text.to_string(), |t, s| t.replace(s.as_str(), "••••••••"))
}

pub fn file_stem(name: &str) -> String {
    let s: String = name
        .chars()
        .map(|c| {
            if c.is_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let s = s
        .split('-')
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join("-");
    if s.is_empty() { "server".into() } else { s }
}

// ---- Foxy link ----

/// `foxy://import?v=1&d=<base64url(deflate(json))>`; the JSON is `{"p": protocol, "v": data version, "n": name, "d": data}`.
pub fn foxy_link(protocol: &str, version: u32, name: &str, data: &Value) -> String {
    let doc = json!({ "p": protocol, "v": version, "n": name, "d": crate::api::without_dialer(protocol, data.clone()) });
    let mut z = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::best());
    z.write_all(doc.to_string().as_bytes()).expect("in memory");
    format!(
        "foxy://import?v=1&d={}",
        B64.encode(z.finish().expect("in memory"))
    )
}

/// A server Foxy link: (protocol, data version, name, data). `None` for anything else (`foxy://import?url=` is a
/// subscription deep link).
pub fn parse_foxy(link: &str) -> Option<(String, u32, Option<String>, Value)> {
    let q = link.trim().strip_prefix("foxy://import?")?;
    let get = |k: &str| {
        q.split('&')
            .find_map(|p| p.strip_prefix(k)?.strip_prefix('='))
    };
    if get("v")? != "1" {
        return None;
    }
    let bytes = B64.decode(get("d")?.trim_end_matches('=')).ok()?;
    let mut json = String::new();
    flate2::read::DeflateDecoder::new(&bytes[..])
        .take(1 << 20)
        .read_to_string(&mut json)
        .ok()?;
    let v: Value = serde_json::from_str(&json).ok()?;
    Some((
        v["p"].as_str()?.to_string(),
        v["v"].as_u64().unwrap_or(1) as u32,
        v["n"]
            .as_str()
            .map(str::to_string)
            .filter(|n| !n.is_empty()),
        // a dialerProxy is a local server id: never one from another device
        crate::api::without_dialer(v["p"].as_str()?, v.get("d")?.clone()),
    ))
}

// ---- the sheet model ----

pub(crate) fn options(
    m: &dyn ProtocolModule,
    version: u32,
    name: &str,
    data: &Value,
) -> foxy_module::Result<ShareOptions> {
    let exports = m
        .exports()
        .iter()
        .map(|k| m.export(*k, data, name))
        .collect::<foxy_module::Result<Vec<_>>>()?;
    let foxy = foxy_link(m.id(), version, name, data);
    let (qr, qr_is_foxy) = match exports.first() {
        Some(e) => (e.text.clone(), false),
        None => (foxy.clone(), true),
    };
    let outbound = m.outbound(data).ok();
    let profile: Option<system_vpn::Profile> = matches!(m.id(), "ikev2" | "l2tp" | "sstp" | "pptp")
        .then(|| serde_json::from_value(data.clone()).ok())
        .flatten();
    let mut secrets: Vec<String> = Vec::new();
    // every Secret field of the form, plus the credential where it is one (OpenVPN's is the username, a system
    // VPN's starts with it)
    for f in m.form().sections.iter().flat_map(|s| &s.fields) {
        if f.kind == foxy_module::FieldKind::Secret
            && let Some(v) = data.pointer(f.key).and_then(Value::as_str)
        {
            secrets.push(v.to_string());
        }
    }
    if profile.is_none()
        && m.id() != "openvpn"
        && let Ok(c) = m.credential(data)
    {
        secrets.push(c.clone());
        secrets.push(
            percent_encoding::utf8_percent_encode(&c, percent_encoding::NON_ALPHANUMERIC)
                .to_string(),
        );
    }
    for e in exports.iter().filter(|e| e.kind == ExportKind::Link) {
        if let Some((_, rest)) = e.text.split_once("://") {
            let rest = rest.split(['?', '#']).next().unwrap_or_default();
            // userinfo (ss's base64, TUIC's uuid:password), or the whole payload (vmess's base64 JSON)
            let secret = match rest.rsplit_once('@') {
                Some((user, _)) => user,
                None if !secrets
                    .iter()
                    .any(|s| s.len() >= 4 && e.text.contains(s.as_str())) =>
                {
                    rest
                }
                None => "",
            };
            secrets.push(secret.to_string());
        }
    }
    let file_stem = file_stem(name);
    let (mut profiles, mut details, mut amnezia_key, mut copy_as) =
        (Vec::new(), Vec::new(), None, Vec::new());
    if let Some(p) = &profile {
        details = system_details(p);
        if p.kind == system_vpn::Kind::Ikev2 {
            profiles.push(Export {
                kind: ExportKind::File,
                text: mobileconfig(p, name),
                file_name: Some(format!("{file_stem}.mobileconfig")),
            });
            if p.ikev2_auth == system_vpn::Ikev2Auth::EapMschapv2 {
                profiles.push(Export {
                    kind: ExportKind::File,
                    text: sswan(p, name),
                    file_name: Some(format!("{file_stem}.sswan")),
                });
            }
        }
    }
    match &outbound {
        Some(Outbound::Xray(o)) => {
            copy_as.extend(xray_to_clash(o, name).map(|text| CopyAs {
                format: CopyFormat::Clash,
                text,
            }));
            copy_as.extend(xray_to_sing_box(o, name).map(|v| CopyAs {
                format: CopyFormat::SingBox,
                text: pretty(&v),
            }));
            let mut x = o.clone();
            x["tag"] = name.into();
            copy_as.push(CopyAs {
                format: CopyFormat::Xray,
                text: pretty(&x),
            });
        }
        Some(Outbound::SingBox(o)) => {
            let mut s = o.clone();
            s["tag"] = name.into();
            copy_as.push(CopyAs {
                format: CopyFormat::SingBox,
                text: pretty(&s),
            });
            copy_as.extend(sing_box_to_clash(o, name).map(|text| CopyAs {
                format: CopyFormat::Clash,
                text,
            }));
        }
        Some(Outbound::L3(t)) if matches!(m.id(), "wireguard" | "amneziawg") => {
            let wg = Wg::parse(&t.config, &t.addresses, &t.allowed_ips);
            if m.id() == "wireguard" {
                copy_as.push(CopyAs {
                    format: CopyFormat::SingBox,
                    text: pretty(&wg.sing_box(name)),
                });
            } else {
                amnezia_key = Some(wg.amnezia_key(name, &t.config, &t.dns, t.mtu));
            }
            // sing-box has no AmneziaWG: mihomo's amnezia-wg-option keeps the obfuscation
            copy_as.push(CopyAs {
                format: CopyFormat::Clash,
                text: wg.clash(name),
            });
        }
        _ => {}
    }
    secrets.retain(|s| s.len() >= 4);
    secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));
    secrets.dedup();
    Ok(ShareOptions {
        exports,
        foxy,
        qr,
        qr_is_foxy,
        profiles,
        amnezia_key,
        copy_as,
        details,
        secrets,
        file_stem,
    })
}

fn pretty(v: &Value) -> String {
    serde_json::to_string_pretty(v).expect("json")
}

// ---- Xray outbound -> sing-box / Clash ----

/// (server, port, credential fields) of an Xray proxy outbound.
fn xray_server(o: &Value) -> Option<(&str, &Value, &Value)> {
    let p = o["protocol"].as_str()?;
    let s = match p {
        "vless" | "vmess" => &o["settings"]["vnext"][0],
        "trojan" | "shadowsocks" => &o["settings"]["servers"][0],
        _ => return None,
    };
    let user = if matches!(p, "vless" | "vmess") {
        &s["users"][0]
    } else {
        s
    };
    Some((p, s, user))
}

fn str_of<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or_default()
}

pub(crate) fn xray_to_sing_box(o: &Value, tag: &str) -> Option<Value> {
    let (p, s, u) = xray_server(o)?;
    let mut out =
        json!({ "type": p, "tag": tag, "server": s["address"], "server_port": s["port"] });
    match p {
        "vless" => {
            out["uuid"] = u["id"].clone();
            if !str_of(u, "flow").is_empty() {
                out["flow"] = u["flow"].clone();
            }
        }
        "vmess" => {
            out["uuid"] = u["id"].clone();
            out["security"] = u["security"].as_str().unwrap_or("auto").into();
            out["alter_id"] = u["alterId"].as_u64().unwrap_or(0).into();
        }
        "trojan" => out["password"] = u["password"].clone(),
        _ => {
            out["method"] = u["method"].clone();
            out["password"] = u["password"].clone();
        }
    }
    let st = &o["streamSettings"];
    match st["network"].as_str().unwrap_or("raw") {
        "raw" | "tcp" => {}
        "ws" => {
            let w = &st["wsSettings"];
            let mut t = json!({ "type": "ws", "path": w["path"] });
            if !str_of(w, "host").is_empty() {
                t["headers"] = json!({ "Host": w["host"] });
            }
            out["transport"] = t;
        }
        "grpc" => {
            out["transport"] =
                json!({ "type": "grpc", "service_name": st["grpcSettings"]["serviceName"] })
        }
        "httpupgrade" => {
            let h = &st["httpupgradeSettings"];
            out["transport"] =
                json!({ "type": "httpupgrade", "path": h["path"], "host": h["host"] });
        }
        _ => return None, // xhttp: sing-box has no such transport
    }
    match st["security"].as_str().unwrap_or("none") {
        "tls" => {
            let t = &st["tlsSettings"];
            let mut tls = json!({ "enabled": true, "server_name": t["serverName"] });
            if let Some(a) = t["alpn"].as_array().filter(|a| !a.is_empty()) {
                tls["alpn"] = a.clone().into();
            }
            if !str_of(t, "fingerprint").is_empty() {
                tls["utls"] = json!({ "enabled": true, "fingerprint": t["fingerprint"] });
            }
            if t["allowInsecure"] == true {
                tls["insecure"] = true.into();
            }
            out["tls"] = tls;
        }
        "reality" => {
            let r = &st["realitySettings"];
            out["tls"] = json!({ "enabled": true, "server_name": r["serverName"],
                "utls": { "enabled": true, "fingerprint": r["fingerprint"].as_str().filter(|f| !f.is_empty()).unwrap_or("chrome") },
                "reality": { "enabled": true, "public_key": r["publicKey"], "short_id": r["shortId"] } });
        }
        _ => {}
    }
    // of sockopt only these travel: the rest is machine-local
    let so = &st["sockopt"];
    if so["tcpFastOpen"] == true {
        out["tcp_fast_open"] = true.into();
    }
    if so["tcpMptcp"] == true {
        out["tcp_multi_path"] = true.into();
    }
    Some(out)
}

pub(crate) fn xray_to_clash(o: &Value, name: &str) -> Option<String> {
    let (p, s, u) = xray_server(o)?;
    let mut e: Vec<(&str, Value)> = vec![
        ("name", name.into()),
        ("type", (if p == "shadowsocks" { "ss" } else { p }).into()),
        ("server", s["address"].clone()),
        ("port", s["port"].clone()),
    ];
    match p {
        "vless" => {
            e.push(("uuid", u["id"].clone()));
            if !str_of(u, "flow").is_empty() {
                e.push(("flow", u["flow"].clone()));
            }
        }
        "vmess" => {
            e.push(("uuid", u["id"].clone()));
            e.push(("alterId", u["alterId"].as_u64().unwrap_or(0).into()));
            e.push(("cipher", u["security"].as_str().unwrap_or("auto").into()));
        }
        "trojan" => e.push(("password", u["password"].clone())),
        _ => {
            e.push(("cipher", u["method"].clone()));
            e.push(("password", u["password"].clone()));
        }
    }
    let st = &o["streamSettings"];
    match st["network"].as_str().unwrap_or("raw") {
        "raw" | "tcp" => e.push(("network", "tcp".into())),
        "ws" => {
            let w = &st["wsSettings"];
            e.push(("network", "ws".into()));
            let mut opts = json!({ "path": w["path"] });
            if !str_of(w, "host").is_empty() {
                opts["headers"] = json!({ "Host": w["host"] });
            }
            e.push(("ws-opts", opts));
        }
        "grpc" => {
            e.push(("network", "grpc".into()));
            e.push((
                "grpc-opts",
                json!({ "grpc-service-name": st["grpcSettings"]["serviceName"] }),
            ));
        }
        "httpupgrade" => {
            let h = &st["httpupgradeSettings"];
            e.push(("network", "ws".into()));
            let mut opts = json!({ "path": h["path"], "v2ray-http-upgrade": true });
            if !str_of(h, "host").is_empty() {
                opts["headers"] = json!({ "Host": h["host"] });
            }
            e.push(("ws-opts", opts));
        }
        _ => return None,
    }
    let sec = st["security"].as_str().unwrap_or("none");
    if p == "shadowsocks" && sec != "none" {
        return None;
    }
    let tls_key = if p == "trojan" { "sni" } else { "servername" };
    match sec {
        "tls" => {
            let t = &st["tlsSettings"];
            if p != "trojan" {
                e.push(("tls", true.into()));
            }
            e.push((tls_key, t["serverName"].clone()));
            if let Some(a) = t["alpn"].as_array().filter(|a| !a.is_empty()) {
                e.push(("alpn", a.clone().into()));
            }
            if !str_of(t, "fingerprint").is_empty() {
                e.push(("client-fingerprint", t["fingerprint"].clone()));
            }
            if t["allowInsecure"] == true {
                e.push(("skip-cert-verify", true.into()));
            }
        }
        "reality" => {
            let r = &st["realitySettings"];
            if p != "trojan" {
                e.push(("tls", true.into()));
            }
            e.push((tls_key, r["serverName"].clone()));
            e.push((
                "client-fingerprint",
                r["fingerprint"]
                    .as_str()
                    .filter(|f| !f.is_empty())
                    .unwrap_or("chrome")
                    .into(),
            ));
            e.push((
                "reality-opts",
                json!({ "public-key": r["publicKey"], "short-id": r["shortId"] }),
            ));
        }
        _ if p == "trojan" => return None, // Clash's trojan always speaks TLS
        _ => {}
    }
    e.push(("udp", true.into()));
    if st["sockopt"]["tcpFastOpen"] == true {
        e.push(("tfo", true.into()));
    }
    if st["sockopt"]["tcpMptcp"] == true {
        e.push(("mptcp", true.into()));
    }
    Some(yaml_entry(&e))
}

pub(crate) fn sing_box_to_clash(o: &Value, name: &str) -> Option<String> {
    let t = &o["tls"];
    let mut e: Vec<(&str, Value)> = vec![
        ("name", name.into()),
        ("type", o["type"].clone()),
        ("server", o["server"].clone()),
        ("port", o["server_port"].clone()),
    ];
    match o["type"].as_str()? {
        "hysteria2" => {
            e.push(("password", o["password"].clone()));
            if let Some(p) = o["server_ports"].as_array() {
                let ports: Vec<String> = p
                    .iter()
                    .filter_map(Value::as_str)
                    .map(|r| r.replace(':', "-"))
                    .collect();
                e.push(("ports", ports.join(",").into()));
            }
            if o["obfs"].is_object() {
                e.push(("obfs", "salamander".into()));
                e.push(("obfs-password", o["obfs"]["password"].clone()));
            }
            for (k, c) in [("up_mbps", "up"), ("down_mbps", "down")] {
                if let Some(v) = o[k].as_u64() {
                    e.push((c, v.into()));
                }
            }
        }
        "tuic" => {
            e.push(("uuid", o["uuid"].clone()));
            e.push(("password", o["password"].clone()));
            e.push(("congestion-controller", o["congestion_control"].clone()));
            e.push(("udp-relay-mode", o["udp_relay_mode"].clone()));
            if o["zero_rtt_handshake"] == true {
                e.push(("reduce-rtt", true.into()));
            }
        }
        _ => return None,
    }
    e.push(("sni", t["server_name"].clone()));
    if let Some(a) = t["alpn"].as_array().filter(|a| !a.is_empty()) {
        e.push(("alpn", a.clone().into()));
    }
    if t["insecure"] == true {
        e.push(("skip-cert-verify", true.into()));
    }
    Some(yaml_entry(&e))
}

// ---- WireGuard ----

#[derive(Default)]
struct Wg {
    private_key: String,
    public_key: String,
    psk: String,
    host: String,
    port: u16,
    keepalive: Option<u64>,
    mtu: Option<u64>,
    addresses: Vec<String>,
    allowed: Vec<String>,
    /// AmneziaWG's keys (Jc, Jmin, Jmax, S1, S2, H1–H4…) as written.
    awg: Vec<(String, String)>,
}

impl Wg {
    fn parse(conf: &str, addresses: &[String], allowed: &[String]) -> Wg {
        let mut w = Wg {
            addresses: addresses.to_vec(),
            allowed: allowed.to_vec(),
            ..Default::default()
        };
        for line in conf.lines() {
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let (k, v) = (k.trim(), v.trim());
            match k.to_ascii_lowercase().as_str() {
                "privatekey" => w.private_key = v.into(),
                "publickey" => w.public_key = v.into(),
                "presharedkey" => w.psk = v.into(),
                "persistentkeepalive" => w.keepalive = v.parse().ok(),
                "mtu" => w.mtu = v.parse().ok(),
                "endpoint" => {
                    if let Some((h, p)) = v.rsplit_once(':') {
                        w.host = h.trim_matches(['[', ']']).into();
                        w.port = p.parse().unwrap_or(51820);
                    }
                }
                "jc" | "jmin" | "jmax" | "s1" | "s2" | "s3" | "s4" | "h1" | "h2" | "h3" | "h4"
                | "i1" | "i2" | "i3" | "i4" | "i5" => w.awg.push((k.to_string(), v.into())),
                _ => {}
            }
        }
        w
    }

    fn sing_box(&self, name: &str) -> Value {
        let mut peer = json!({ "address": self.host, "port": self.port, "public_key": self.public_key, "allowed_ips": self.allowed });
        if !self.psk.is_empty() {
            peer["pre_shared_key"] = self.psk.clone().into();
        }
        if let Some(k) = self.keepalive {
            peer["persistent_keepalive_interval"] = k.into();
        }
        let mut o = json!({ "type": "wireguard", "tag": name, "address": self.addresses, "private_key": self.private_key, "peers": [peer] });
        if let Some(m) = self.mtu {
            o["mtu"] = m.into();
        }
        o
    }

    fn clash(&self, name: &str) -> String {
        let mut e: Vec<(&str, Value)> = vec![
            ("name", name.into()),
            ("type", "wireguard".into()),
            ("server", self.host.clone().into()),
            ("port", self.port.into()),
        ];
        let v4 = self.addresses.iter().find(|a| !a.contains(':'));
        let v6 = self.addresses.iter().find(|a| a.contains(':'));
        if let Some(a) = v4 {
            e.push(("ip", a.split('/').next().unwrap_or(a).into()));
        }
        if let Some(a) = v6 {
            e.push(("ipv6", a.split('/').next().unwrap_or(a).into()));
        }
        e.push(("private-key", self.private_key.clone().into()));
        e.push(("public-key", self.public_key.clone().into()));
        if !self.psk.is_empty() {
            e.push(("pre-shared-key", self.psk.clone().into()));
        }
        e.push(("allowed-ips", self.allowed.clone().into()));
        if let Some(k) = self.keepalive {
            e.push(("persistent-keepalive", k.into()));
        }
        if let Some(m) = self.mtu {
            e.push(("mtu", m.into()));
        }
        if !self.awg.is_empty() {
            let opts: Map<String, Value> = self
                .awg
                .iter()
                .map(|(k, v)| {
                    (
                        k.to_ascii_lowercase(),
                        v.parse::<u64>()
                            .map(Value::from)
                            .unwrap_or_else(|_| v.clone().into()),
                    )
                })
                .collect();
            e.push(("amnezia-wg-option", Value::Object(opts)));
        }
        e.push(("udp", true.into()));
        yaml_entry(&e)
    }

    /// AmneziaVPN's key: `vpn://` + base64url(qCompress(json)), qCompress being a big-endian length and a zlib stream.
    fn amnezia_key(&self, name: &str, conf: &str, dns: &[String], mtu: Option<u16>) -> String {
        let awg: Map<String, Value> = self
            .awg
            .iter()
            .map(|(k, v)| {
                (
                    k.to_uppercase()
                        .replace("JMIN", "Jmin")
                        .replace("JMAX", "Jmax")
                        .replace("JC", "Jc"),
                    Value::from(v.clone()),
                )
            })
            .collect();
        let mut last = awg.clone();
        let client_ip = self
            .addresses
            .first()
            .map(|a| a.split('/').next().unwrap_or(a).to_string())
            .unwrap_or_default();
        for (k, v) in [
            ("config", Value::from(conf)),
            ("hostName", self.host.clone().into()),
            ("port", self.port.into()),
            ("client_ip", client_ip.into()),
            ("client_priv_key", self.private_key.clone().into()),
            (
                "client_pub_key",
                crate::keygen::public_key(&self.private_key)
                    .unwrap_or_default()
                    .into(),
            ),
            ("server_pub_key", self.public_key.clone().into()),
            ("psk_key", self.psk.clone().into()),
            ("allowed_ips", self.allowed.clone().into()),
            (
                "persistent_keep_alive",
                self.keepalive.unwrap_or(25).to_string().into(),
            ),
            (
                "mtu",
                mtu.map(u64::from)
                    .or(self.mtu)
                    .unwrap_or(1280)
                    .to_string()
                    .into(),
            ),
        ] {
            last.insert(k.into(), v);
        }
        let mut container = awg;
        container.insert("last_config".into(), Value::Object(last).to_string().into());
        container.insert("port".into(), self.port.to_string().into());
        container.insert("transport_proto".into(), "udp".into());
        let doc = json!({
            "containers": [{ "awg": container, "container": "amnezia-awg" }],
            "defaultContainer": "amnezia-awg",
            "description": name,
            "dns1": dns.first().cloned().unwrap_or_else(|| "1.1.1.1".into()),
            "dns2": dns.get(1).cloned().unwrap_or_else(|| "1.0.0.1".into()),
            "hostName": self.host,
        });
        let json = doc.to_string();
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
        z.write_all(json.as_bytes()).expect("in memory");
        let mut bytes = (json.len() as u32).to_be_bytes().to_vec();
        bytes.extend(z.finish().expect("in memory"));
        format!("vpn://{}", B64.encode(bytes))
    }
}

// ---- system VPNs ----

fn system_details(p: &system_vpn::Profile) -> Vec<Detail> {
    use system_vpn::{Ikev2Auth, Kind, PppAuth};
    let d = |label: &'static str, value: String| Detail {
        label,
        value,
        secret: false,
    };
    let s = |label: &'static str, value: String| Detail {
        label,
        value,
        secret: true,
    };
    let kind = match p.kind {
        Kind::Ikev2 => "IKEv2",
        Kind::L2tp => "L2TP/IPsec",
        Kind::Sstp => "SSTP",
        Kind::Pptp => "PPTP",
    };
    let mut v = vec![
        d("share-type", kind.into()),
        d("section-server", p.host.clone()),
    ];
    match p.kind {
        Kind::Ikev2 => {
            v.push(d(
                "share-remote-id",
                if p.remote_id.is_empty() {
                    p.host.clone()
                } else {
                    p.remote_id.clone()
                },
            ));
            if !p.local_id.is_empty() {
                v.push(d("field-local-id", p.local_id.clone()));
            }
            v.push(d(
                "share-sign-in",
                match p.ikev2_auth {
                    Ikev2Auth::EapMschapv2 => "EAP-MSCHAPv2".into(),
                    Ikev2Auth::Psk => "PSK".into(),
                },
            ));
        }
        Kind::Sstp => v.push(d("field-port", p.port().to_string())),
        _ => {}
    }
    if !(p.kind == Kind::Ikev2 && p.ikev2_auth == Ikev2Auth::Psk) {
        v.push(d("field-username", p.username.clone()));
        v.push(s("field-password", p.password.clone()));
    }
    if !p.psk.is_empty() {
        v.push(s("field-psk", p.psk.clone()));
    }
    match p.kind {
        Kind::L2tp => v.push(d(
            "field-ppp-auth",
            match p.ppp_auth {
                PppAuth::Mschapv2 => "MS-CHAP v2",
                PppAuth::Chap => "CHAP",
                PppAuth::Pap => "PAP",
            }
            .into(),
        )),
        Kind::Pptp => v.push(d("share-encryption", "MPPE 128-bit".into())),
        _ => {}
    }
    v
}

/// A name-based UUID (SHA-256 truncated, version nibble 8: custom), so the same server exports the same profile.
fn stable_uuid(seed: &str) -> String {
    use sha2::Digest;
    let h = sha2::Sha256::digest(seed.as_bytes());
    let mut b = [0u8; 16];
    b.copy_from_slice(&h[..16]);
    b[6] = (b[6] & 0x0f) | 0x80;
    b[8] = (b[8] & 0x3f) | 0x80;
    let x: String = b.iter().map(|c| format!("{c:02X}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &x[0..8],
        &x[8..12],
        &x[12..16],
        &x[16..20],
        &x[20..32]
    )
}

fn xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// An Apple configuration profile with one IKEv2 VPN payload.
fn mobileconfig(p: &system_vpn::Profile, name: &str) -> String {
    let remote_id = if p.remote_id.is_empty() {
        &p.host
    } else {
        &p.remote_id
    };
    let auth = match p.ikev2_auth {
        system_vpn::Ikev2Auth::EapMschapv2 => format!(
            "<key>AuthenticationMethod</key><string>None</string>\n<key>ExtendedAuthEnabled</key><integer>1</integer>\n<key>AuthName</key><string>{}</string>\n<key>AuthPassword</key><string>{}</string>",
            xml(&p.username),
            xml(&p.password)
        ),
        system_vpn::Ikev2Auth::Psk => format!(
            "<key>AuthenticationMethod</key><string>SharedSecret</string>\n<key>SharedSecret</key><string>{}</string>",
            xml(&p.psk)
        ),
    };
    let local = if p.local_id.is_empty() {
        String::new()
    } else {
        format!(
            "<key>LocalIdentifier</key><string>{}</string>\n",
            xml(&p.local_id)
        )
    };
    let (outer, inner) = (
        stable_uuid(&format!("foxy-profile:{name}:{}", p.host)),
        stable_uuid(&format!("foxy-vpn:{name}:{}", p.host)),
    );
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
<key>PayloadContent</key>
<array>
<dict>
<key>PayloadType</key><string>com.apple.vpn.managed</string>
<key>PayloadIdentifier</key><string>app.foxy.vpn.{inner}</string>
<key>PayloadUUID</key><string>{inner}</string>
<key>PayloadVersion</key><integer>1</integer>
<key>PayloadDisplayName</key><string>{n}</string>
<key>UserDefinedName</key><string>{n}</string>
<key>VPNType</key><string>IKEv2</string>
<key>IKEv2</key>
<dict>
<key>RemoteAddress</key><string>{host}</string>
<key>RemoteIdentifier</key><string>{rid}</string>
{local}{auth}
</dict>
</dict>
</array>
<key>PayloadType</key><string>Configuration</string>
<key>PayloadIdentifier</key><string>app.foxy.profile.{outer}</string>
<key>PayloadUUID</key><string>{outer}</string>
<key>PayloadVersion</key><integer>1</integer>
<key>PayloadDisplayName</key><string>{n}</string>
</dict>
</plist>
"#,
        n = xml(name),
        host = xml(&p.host),
        rid = xml(remote_id),
    )
}

/// A strongSwan for Android profile (EAP only: the app takes no PSK and stores no password in profiles).
fn sswan(p: &system_vpn::Profile, name: &str) -> String {
    let mut remote = json!({ "addr": p.host });
    if !p.remote_id.is_empty() {
        remote["id"] = p.remote_id.clone().into();
    }
    let mut local = json!({ "eap_id": p.username });
    if !p.local_id.is_empty() {
        local["id"] = p.local_id.clone().into();
    }
    pretty(
        &json!({ "uuid": stable_uuid(&format!("foxy-sswan:{name}:{}", p.host)).to_lowercase(), "name": name, "type": "ikev2-eap", "remote": remote, "local": local }),
    )
}

// ---- a minimal YAML writer for one Clash `proxies:` entry ----

fn yaml_entry(fields: &[(&str, Value)]) -> String {
    let mut out = String::new();
    for (i, (k, v)) in fields.iter().enumerate() {
        out.push_str(if i == 0 { "- " } else { "  " });
        yaml_field(&mut out, k, v, 2);
    }
    out.trim_end().to_string()
}

fn yaml_field(out: &mut String, k: &str, v: &Value, indent: usize) {
    match v {
        Value::Object(m) if !m.is_empty() => {
            out.push_str(&format!("{k}:\n"));
            for (ck, cv) in m {
                out.push_str(&" ".repeat(indent + 2));
                yaml_field(out, &yaml_scalar(&Value::from(ck.as_str())), cv, indent + 2);
            }
        }
        Value::Array(a) => {
            let items: Vec<String> = a.iter().map(yaml_scalar).collect();
            out.push_str(&format!("{k}: [{}]\n", items.join(", ")));
        }
        _ => out.push_str(&format!("{k}: {}\n", yaml_scalar(v))),
    }
}

fn yaml_scalar(v: &Value) -> String {
    let Some(s) = v.as_str() else {
        return v.to_string();
    };
    let plain = !s.is_empty()
        && s.trim() == s
        && s.chars()
            .all(|c| c.is_alphanumeric() || " ._/-+=@".contains(c))
        && s.starts_with(|c: char| c.is_alphanumeric() || c == '/' || c == '.')
        && s.parse::<f64>().is_err()
        && !["true", "false", "yes", "no", "on", "off", "null", "y", "n"]
            .contains(&s.to_ascii_lowercase().as_str());
    if plain {
        s.to_string()
    } else {
        Value::from(s).to_string()
    }
}

// ---- multi-part QR ----

/// Characters of base64url payload per part: a part stays under 360 bytes, version 20 at level H.
pub const PART_CHUNK: usize = 320;
/// The most parts a payload may take (about 15 KB); beyond it the payload doesn't fit QR codes.
pub const PART_MAX: usize = 64;

fn part_id(bytes: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(bytes)[..4].iter().map(|b| format!("{b:02x}")).collect()
}

/// `payload` split into `foxy://part?v=1&id=<8 hex of sha256>&i=<1..n>&n=<n>&d=<base64url chunk>` codes, for a
/// payload too large for one QR code. Empty when it would take more than [`PART_MAX`] parts.
pub fn qr_parts(payload: &str) -> Vec<String> {
    let d = B64.encode(payload.as_bytes());
    let id = part_id(payload.as_bytes());
    let chunks: Vec<&str> = d.as_bytes().chunks(PART_CHUNK).map(|c| std::str::from_utf8(c).expect("base64 is ascii")).collect();
    if chunks.len() > PART_MAX {
        return Vec::new();
    }
    let n = chunks.len();
    chunks.iter().enumerate().map(|(i, c)| format!("foxy://part?v=1&id={id}&i={}&n={n}&d={c}", i + 1)).collect()
}

/// Whether a scanned text is one part of a multi-part Foxy QR.
pub fn is_part(text: &str) -> bool {
    text.trim_start().starts_with("foxy://part?")
}

/// What a scanned part did to a [`PartSet`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PartEvent {
    /// `have` of `n` parts are in (a duplicate changes nothing).
    Progress { have: usize, n: usize },
    /// A part of another set: the old parts were dropped and this one starts the new set.
    NewSet { have: usize, n: usize },
    /// Every part is in and the hash matched: the payload (the set is empty again).
    Joined(String),
    /// Every part is in but the hash didn't match: the set was dropped (`qr-parts-mismatch`).
    Mismatch,
    /// A part format version this core doesn't know (`qr-parts-newer`).
    Newer,
    /// Not a well-formed part.
    Invalid,
}

/// Collects the parts of one multi-part Foxy QR in any order.
#[derive(Debug, Default, Clone)]
pub struct PartSet {
    id: String,
    parts: Vec<Option<String>>,
}

impl PartSet {
    /// Parts expected (0 before the first part).
    pub fn n(&self) -> usize {
        self.parts.len()
    }
    pub fn have(&self) -> usize {
        self.parts.iter().filter(|p| p.is_some()).count()
    }
    /// Whether part `i` (1-based) is in.
    pub fn scanned(&self, i: usize) -> bool {
        i >= 1 && self.parts.get(i - 1).is_some_and(Option::is_some)
    }
    pub fn clear(&mut self) {
        *self = Self::default();
    }

    pub fn push(&mut self, text: &str) -> PartEvent {
        let Some(q) = text.trim().strip_prefix("foxy://part?") else { return PartEvent::Invalid };
        let get = |k: &str| q.split('&').find_map(|p| p.strip_prefix(k)?.strip_prefix('='));
        if get("v") != Some("1") {
            return if get("v").is_some() { PartEvent::Newer } else { PartEvent::Invalid };
        }
        let (Some(id), Some(i), Some(n), Some(d)) =
            (get("id"), get("i").and_then(|v| v.parse::<usize>().ok()), get("n").and_then(|v| v.parse::<usize>().ok()), get("d"))
        else {
            return PartEvent::Invalid;
        };
        let well_formed = id.len() == 8 && id.bytes().all(|b| b.is_ascii_hexdigit()) && (1..=PART_MAX).contains(&n) && (1..=n).contains(&i)
            && !d.is_empty() && d.len() <= PART_CHUNK && d.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if !well_formed {
            return PartEvent::Invalid;
        }
        let new = !self.parts.is_empty() && (self.id != id || self.parts.len() != n);
        if self.parts.is_empty() || new {
            self.id = id.to_string();
            self.parts = vec![None; n];
        }
        self.parts[i - 1] = Some(d.to_string());
        let (have, n) = (self.have(), self.n());
        if have < n {
            return if new { PartEvent::NewSet { have, n } } else { PartEvent::Progress { have, n } };
        }
        let joined: String = self.parts.iter().flatten().map(String::as_str).collect();
        let want = std::mem::take(&mut self.id);
        self.clear();
        match B64.decode(joined).ok().and_then(|b| String::from_utf8(b).ok()) {
            Some(text) if part_id(text.as_bytes()) == want.to_ascii_lowercase() => PartEvent::Joined(text),
            _ => PartEvent::Mismatch,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qr_parts_join_in_any_order() {
        let payload = "foxy://import?v=1&d=".to_string() + &"x".repeat(1000) + "é";
        let parts = qr_parts(&payload);
        assert_eq!(parts.len(), 5);
        assert!(parts.iter().all(|p| p.len() < 360 && is_part(p)));
        let mut set = PartSet::default();
        assert_eq!(set.push(&parts[3]), PartEvent::Progress { have: 1, n: 5 });
        assert_eq!(set.push(&parts[3]), PartEvent::Progress { have: 1, n: 5 });
        for p in [&parts[0], &parts[4], &parts[1]] {
            assert!(matches!(set.push(p), PartEvent::Progress { .. }));
        }
        assert!(set.scanned(1) && !set.scanned(3));
        assert_eq!(set.push(&parts[2]), PartEvent::Joined(payload));
        assert_eq!(set.n(), 0);
        // another set drops the old parts
        let other = qr_parts(&"y".repeat(700));
        set.push(&parts[0]);
        assert_eq!(set.push(&other[0]), PartEvent::NewSet { have: 1, n: 3 });
        // a tampered chunk fails the hash
        let mut bad = other.clone();
        let d = bad[1].find("&d=").unwrap() + 3;
        let c = if &bad[1][d..d + 1] == "A" { "B" } else { "A" };
        bad[1].replace_range(d..d + 1, c);
        let mut set = PartSet::default();
        let last = bad.iter().map(|p| set.push(p)).last().unwrap();
        assert_eq!(last, PartEvent::Mismatch);
        assert_eq!(set.push("foxy://part?v=2&id=00000000&i=1&n=1&d=QQ"), PartEvent::Newer);
        assert_eq!(set.push("foxy://part?v=1&id=zz&i=1&n=1&d=QQ"), PartEvent::Invalid);
        assert!(qr_parts(&"z".repeat(16_000)).is_empty());
    }

    #[test]
    fn foxy_link_round_trips() {
        let d = json!({ "host": "h.example", "password": "p" });
        let l = foxy_link("pptp", 1, "Old office", &d);
        assert!(l.starts_with("foxy://import?v=1&d="));
        assert_eq!(
            parse_foxy(&l),
            Some(("pptp".into(), 1, Some("Old office".into()), d))
        );
        assert_eq!(parse_foxy("foxy://import?url=https%3A%2F%2Fx"), None);
    }


    #[test]
    fn yaml_scalars() {
        assert_eq!(yaml_scalar(&"Frankfurt 1".into()), "Frankfurt 1");
        assert_eq!(yaml_scalar(&"xTIB+5/a=".into()), "xTIB+5/a=");
        assert_eq!(yaml_scalar(&"443".into()), "\"443\"");
        assert_eq!(yaml_scalar(&"a: b".into()), "\"a: b\"");
        assert_eq!(yaml_scalar(&"yes".into()), "\"yes\"");
        assert_eq!(yaml_scalar(&443.into()), "443");
    }

    #[test]
    fn reality_vless_converts() {
        let o = json!({ "protocol": "vless", "settings": { "vnext": [{ "address": "fra1.example", "port": 443, "users": [{ "id": "u-u-i-d", "flow": "xtls-rprx-vision", "encryption": "none" }] }] },
            "streamSettings": { "network": "raw", "security": "reality", "realitySettings": { "serverName": "www.microsoft.com", "fingerprint": "chrome", "publicKey": "PBK", "shortId": "6b" } } });
        let s = xray_to_sing_box(&o, "F 1").unwrap();
        assert_eq!(s["tls"]["reality"]["public_key"], "PBK");
        assert_eq!(s["flow"], "xtls-rprx-vision");
        let c = xray_to_clash(&o, "F 1").unwrap();
        assert!(
            c.starts_with("- name: F 1\n  type: vless\n  server: fra1.example\n  port: 443\n"),
            "{c}"
        );
        assert!(
            c.contains("  reality-opts:\n    public-key: PBK\n    short-id: 6b\n"),
            "{c}"
        );
        let x = json!({ "protocol": "vless", "streamSettings": { "network": "xhttp" }, "settings": o["settings"] });
        assert_eq!(xray_to_sing_box(&x, "n"), None);
    }

    #[test]
    fn mask_hides_every_secret() {
        assert_eq!(
            mask("vless://abcd-ef@h:1", &["abcd-ef".into()]),
            "vless://••••••••@h:1"
        );
    }

    #[test]
    fn amnezia_key_decodes() {
        let conf = "[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\nJc = 4\nH1 = 14\n\n[Peer]\nPublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\nEndpoint = ams.example:51820\n";
        let w = Wg::parse(conf, &["10.8.0.2/32".into()], &["0.0.0.0/0".into()]);
        let k = w.amnezia_key("AMS", conf, &[], None);
        let b = B64.decode(k.strip_prefix("vpn://").unwrap()).unwrap();
        let mut json = String::new();
        flate2::read::ZlibDecoder::new(&b[4..])
            .read_to_string(&mut json)
            .unwrap();
        assert_eq!(
            u32::from_be_bytes(b[..4].try_into().unwrap()) as usize,
            json.len()
        );
        let v: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["containers"][0]["awg"]["Jc"], "4");
        assert_eq!(v["hostName"], "ams.example");
        let last: Value =
            serde_json::from_str(v["containers"][0]["awg"]["last_config"].as_str().unwrap())
                .unwrap();
        assert_eq!(last["port"], 51820);
        assert!(
            w.clash("AMS")
                .contains("amnezia-wg-option:\n    h1: 14\n    jc: 4\n")
        );
    }
}
