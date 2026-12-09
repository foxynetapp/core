//! Hysteria2: `hysteria2://` / `hy2://auth@host[:ports]/?obfs=salamander&obfs-password=&sni=&insecure=&pinSHA256=#name`
//! (v2.hysteria.network URI scheme). The port may be a hopping list such as `443,20000-30000`. Runs on sing-box.

use foxy_module::link::{ShareLink, encode};
use foxy_module::{
    Endpoint, Engine, Export, ExportKind, Field, FieldIssue, FieldKind, FormSchema, LatencyMethod,
    ModuleCaps, ModuleError, Outbound, Parsed, ProtocolModule, RawEntry, Result, Section,
    TrafficMode,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// The module's data document (schema version 1).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Hysteria2 {
    pub host: String,
    /// The first port; also used for latency tests.
    pub port: u16,
    /// Extra hopping ranges, `"20000-30000"` or single ports.
    #[serde(default)]
    pub hop_ports: Vec<String>,
    pub password: String,
    #[serde(default)]
    pub sni: String,
    #[serde(default)]
    pub insecure: bool,
    /// Salamander obfuscation password; empty = off.
    #[serde(default)]
    pub obfs_password: String,
    /// The server certificate's SHA-256 (hex), from `pinSHA256`.
    #[serde(default)]
    pub pin_sha256: String,
    #[serde(default)]
    pub up_mbps: Option<u32>,
    #[serde(default)]
    pub down_mbps: Option<u32>,
    /// Seconds between port hops; `None` = 30.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hop_interval: Option<u32>,
    /// Extra CA (PEM) for a private CA.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ca: String,
}

pub struct Hysteria2Module;

impl Hysteria2 {
    fn from_link(link: &str) -> Result<(Self, Option<String>)> {
        let (_, rest) = link
            .split_once("://")
            .ok_or_else(|| ModuleError::invalid("link", "no scheme"))?;
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        let (user, hostports) = authority
            .rsplit_once('@')
            .ok_or_else(|| ModuleError::invalid("auth", "missing"))?;
        let (host, ports) = match hostports.strip_prefix('[') {
            Some(v6) => {
                let (h, p) = v6
                    .split_once(']')
                    .ok_or_else(|| ModuleError::invalid("host", "bad IPv6"))?;
                (h.to_string(), p.trim_start_matches(':').to_string())
            }
            None => match hostports.rsplit_once(':') {
                Some((h, p)) => (h.to_string(), p.to_string()),
                None => (hostports.to_string(), "443".to_string()),
            },
        };
        let mut list = ports.split(',').map(str::trim).filter(|p| !p.is_empty());
        let first = list.next().unwrap_or("443");
        let port: u16 = first
            .split('-')
            .next()
            .unwrap_or(first)
            .parse()
            .map_err(|_| ModuleError::invalid("port", first))?;
        let mut hop_ports: Vec<String> = list.map(str::to_string).collect();
        if first.contains('-') {
            hop_ports.insert(0, first.to_string());
        }
        // reuse the shared decoder for the query and fragment with a plain authority
        let tail = &rest[authority.len()..];
        let l = ShareLink::parse(&format!("hy2://x@h:1{tail}"))?;
        let up = |k| {
            l.get(k).and_then(|v| {
                v.trim_end_matches(|c: char| !c.is_ascii_digit())
                    .parse()
                    .ok()
            })
        };
        if l.get("obfs").is_some_and(|o| o != "salamander") {
            return Err(ModuleError::Unsupported(format!(
                "obfs {}",
                l.get("obfs").unwrap_or_default()
            )));
        }
        let password = percent_encoding::percent_decode_str(user)
            .decode_utf8_lossy()
            .into_owned();
        let h = Self {
            hop_interval: None,
            ca: String::new(),
            host,
            port,
            hop_ports,
            password,
            sni: l.get("sni").unwrap_or_default().into(),
            insecure: matches!(l.get("insecure"), Some("1" | "true")),
            obfs_password: l.get("obfs-password").unwrap_or_default().into(),
            pin_sha256: l
                .get("pinSHA256")
                .unwrap_or_default()
                .replace(':', "")
                .to_ascii_lowercase(),
            up_mbps: up("upmbps"),
            down_mbps: up("downmbps"),
        };
        Ok((h, l.fragment))
    }

    fn validate(&self) -> Vec<FieldIssue> {
        let mut out = Vec::new();
        if self.host.trim().is_empty() {
            out.push(FieldIssue::new("/host", "error-required"));
        }
        if self.port == 0 {
            out.push(FieldIssue::new("/port", "error-port"));
        }
        if self.password.is_empty() {
            out.push(FieldIssue::new("/password", "error-required"));
        }
        let range_ok = |r: &String| {
            let mut it = r.split('-').map(|p| p.parse::<u16>());
            match (it.next(), it.next(), it.next()) {
                (Some(Ok(a)), None, None) => a > 0,
                (Some(Ok(a)), Some(Ok(b)), None) => a > 0 && a <= b,
                _ => false,
            }
        };
        if !self.hop_ports.iter().all(range_ok) {
            out.push(FieldIssue::new("/hop_ports", "error-port-range"));
        }
        if !self.pin_sha256.is_empty()
            && (self.pin_sha256.len() != 64
                || !self.pin_sha256.chars().all(|c| c.is_ascii_hexdigit()))
        {
            out.push(FieldIssue::new("/pin_sha256", "error-sha256-hex"));
        }
        out
    }
}

fn data(v: &Value) -> Result<Hysteria2> {
    serde_json::from_value(v.clone()).map_err(|e| ModuleError::invalid("data", e.to_string()))
}

fn link(d: &Value, name: &str) -> Result<String> {
    let h = data(d)?;
    let host = if h.host.contains(':') {
        format!("[{}]", h.host)
    } else {
        h.host.clone()
    };
    // a range that starts at `port` already carries it (`5000-6000`)
    let range_first = h
        .hop_ports
        .first()
        .is_some_and(|p| p.starts_with(&format!("{}-", h.port)));
    let ports: Vec<String> = if range_first {
        h.hop_ports.clone()
    } else {
        std::iter::once(h.port.to_string())
            .chain(h.hop_ports.iter().cloned())
            .collect()
    };
    let mut q = Vec::new();
    let mut put = |k: &str, v: &str| {
        if !v.is_empty() {
            q.push(format!("{k}={}", encode(v)));
        }
    };
    if !h.obfs_password.is_empty() {
        put("obfs", "salamander");
    }
    put("obfs-password", &h.obfs_password);
    put("sni", &h.sni);
    put("insecure", if h.insecure { "1" } else { "" });
    put("pinSHA256", &h.pin_sha256);
    put(
        "upmbps",
        &h.up_mbps.map(|m| m.to_string()).unwrap_or_default(),
    );
    put(
        "downmbps",
        &h.down_mbps.map(|m| m.to_string()).unwrap_or_default(),
    );
    let mut out = format!(
        "hysteria2://{}@{host}:{}/",
        encode(&h.password),
        ports.join(",")
    );
    if !q.is_empty() {
        out += &format!("?{}", q.join("&"));
    }
    if !name.is_empty() {
        out += &format!("#{}", encode(name));
    }
    Ok(out)
}

impl ProtocolModule for Hysteria2Module {
    fn id(&self) -> &'static str {
        "hysteria2"
    }

    fn label(&self) -> &'static str {
        "protocol-hysteria2"
    }

    fn parse(&self, raw: RawEntry<'_>) -> Option<Result<Parsed>> {
        if let RawEntry::Usub { protocol: "hysteria2", config } = raw {
            return Some(Hysteria2::from_usub(config).map(|x| Parsed {
                name: None,
                data: serde_json::to_value(x).expect("serialisable"),
                notes: Vec::new(),
            }));
        }
        let RawEntry::Link(l) = raw else { return None };
        let lower = l.get(..12).unwrap_or(l).to_ascii_lowercase();
        if !(lower.starts_with("hysteria2://") || lower.starts_with("hy2://")) {
            return None;
        }
        Some(Hysteria2::from_link(l).map(|(h, name)| Parsed {
            name,
            data: serde_json::to_value(h).expect("serialisable"),
            notes: Vec::new(),
        }))
    }

    fn endpoint(&self, d: &Value) -> Result<Endpoint> {
        let h = data(d)?;
        Ok(Endpoint {
            host: h.host,
            port: h.port,
        })
    }

    fn credential(&self, d: &Value) -> Result<String> {
        Ok(data(d)?.password)
    }

    fn exports(&self) -> &'static [ExportKind] {
        &[ExportKind::Link]
    }

    fn export(&self, kind: ExportKind, d: &Value, name: &str) -> Result<Export> {
        {
            let h = data(d)?;
            if h.hop_interval.is_some() || !h.ca.is_empty() {
                return Err(ModuleError::Unsupported("a share link can't carry these options".into()));
            }
        }
        if kind != ExportKind::Link {
            return Err(ModuleError::Unsupported(format!("{kind:?} export")));
        }
        Ok(Export {
            kind,
            text: link(d, name)?,
            file_name: None,
        })
    }

    fn template(&self) -> Value {
        json!({ "host": "", "port": 443, "password": "" })
    }

    fn form(&self) -> FormSchema {
        FormSchema {
            sections: vec![
                Section::new(
                    "server",
                    "section-server",
                    vec![
                        Field::new(
                            "/host",
                            "field-address",
                            FieldKind::Text {
                                pattern: None,
                                max_len: Some(253),
                            },
                        )
                        .required(),
                        Field::new("/port", "field-port", FieldKind::port()).required(),
                        Field::new("/hop_ports", "field-hop-ports", FieldKind::TextList),
                        Field::new("/hop_interval", "field-hop-interval", FieldKind::Integer { min: 5, max: 3600 })
                            .placeholder("ph-hop-interval"),
                        Field::new("/password", "field-password", FieldKind::Secret).required(),
                        Field::new(
                            "/up_mbps",
                            "field-up-mbps",
                            FieldKind::Integer {
                                min: 0,
                                max: 100_000,
                            },
                        ),
                        Field::new(
                            "/down_mbps",
                            "field-down-mbps",
                            FieldKind::Integer {
                                min: 0,
                                max: 100_000,
                            },
                        ),
                    ],
                ),
                Section::new(
                    "security",
                    "section-security",
                    vec![
                        Field::new("/sni", "field-sni", FieldKind::text()),
                        Field::new("/insecure", "field-allow-insecure", FieldKind::Toggle),
                        Field::new(
                            "/pin_sha256",
                            "field-pinned-sha256",
                            FieldKind::Text {
                                pattern: Some("^([0-9a-fA-F]{64})?$"),
                                max_len: Some(64),
                            },
                        ),
                        Field::new("/obfs_password", "field-obfs-password", FieldKind::Secret),
                        Field::new("/ca", "field-tls-ca", FieldKind::Text { pattern: None, max_len: Some(65536) }),
                    ],
                ),
            ],
        }
    }

    fn validate(&self, d: &Value) -> Vec<FieldIssue> {
        match data(d) {
            Ok(h) => h.validate(),
            Err(_) => vec![FieldIssue::new("", "error-data")],
        }
    }

    fn capabilities(&self) -> ModuleCaps {
        ModuleCaps {
            engine: Engine::SingBox,
            traffic_modes: &[
                TrafficMode::Tun,
                TrafficMode::SystemProxy,
                TrafficMode::LocalProxy,
            ],
            latency: &[LatencyMethod::RealDelay, LatencyMethod::Icmp],
            udp: true,
            custom_dns: true,
            routing_rules: true,
            ipv6: true,
        }
    }

    fn outbound(&self, d: &Value) -> Result<Outbound> {
        let h = data(d)?;
        if !h.pin_sha256.is_empty() {
            // sing-box pins public keys, Hysteria pins the certificate: Xray's own Hysteria 2 client pins it
            return h.xray().map(Outbound::Xray);
        }
        let sni = if h.sni.is_empty() {
            h.host.clone()
        } else {
            h.sni.clone()
        };
        let mut o = json!({
            "type": "hysteria2",
            "server": h.host,
            "server_port": h.port,
            "password": h.password,
            "tls": { "enabled": true, "server_name": sni, "insecure": h.insecure, "alpn": ["h3"] },
        });
        if !h.hop_ports.is_empty() {
            o["server_ports"] = h
                .hop_ports
                .iter()
                .map(|p| {
                    if p.contains('-') {
                        p.replace('-', ":")
                    } else {
                        format!("{p}:{p}")
                    }
                })
                .collect();
        }
        if !h.obfs_password.is_empty() {
            o["obfs"] = json!({ "type": "salamander", "password": h.obfs_password });
        }
        if let Some(m) = h.up_mbps {
            o["up_mbps"] = m.into();
        }
        if let Some(m) = h.down_mbps {
            o["down_mbps"] = m.into();
        }
        if let Some(i) = h.hop_interval {
            o["hop_interval"] = format!("{i}s").into();
        }
        if !h.ca.is_empty() {
            o["tls"]["certificate"] = h.ca.clone().into();
        }
        Ok(Outbound::SingBox(o))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(l: &str) -> Parsed {
        Hysteria2Module.parse(RawEntry::Link(l)).unwrap().unwrap()
    }

    #[test]
    fn hopping_obfs_round_trip() {
        let p = parse(
            "hy2://p%40ss@203.0.113.8:443,20000-30000/?obfs=salamander&obfs-password=ob&sni=h.example&insecure=1#HY",
        );
        let h = data(&p.data).unwrap();
        assert_eq!(
            (h.port, h.hop_ports.clone()),
            (443, vec!["20000-30000".to_string()])
        );
        assert_eq!(h.password, "p@ss");
        assert!(Hysteria2Module.validate(&p.data).is_empty());
        let back = Hysteria2Module
            .export(ExportKind::Link, &p.data, "HY")
            .unwrap()
            .text;
        assert_eq!(parse(&back).data, p.data);
        let Outbound::SingBox(o) = Hysteria2Module.outbound(&p.data).unwrap() else {
            panic!()
        };
        assert_eq!(o["server_ports"], json!(["20000:30000"]));
        assert_eq!(o["obfs"]["type"], "salamander");
    }

    #[test]
    fn range_first_and_default_port() {
        let h = data(&parse("hysteria2://a@h.example:5000-6000").data).unwrap();
        assert_eq!((h.port, h.hop_ports), (5000, vec!["5000-6000".to_string()]));
        assert_eq!(
            data(&parse("hysteria2://a@h.example/").data).unwrap().port,
            443
        );
        assert!(
            Hysteria2Module
                .parse(RawEntry::Link("vless://a@h:1"))
                .is_none()
        );
    }
}

impl Hysteria2 {
    /// USUB `Hysteria2`.
    fn from_usub(v: &Value) -> Result<Self> {
        let mut c = foxy_module::usub::Cfg::new(v);
        let host = c.need("address")?;
        let port = c.port("port")?;
        let hop_interval = Some(c.u32("hop_interval")).filter(|s| !matches!(s, 0 | 30));
        let ca = c.str("ca_pem").trim().to_string();
        let obfs_password = match c.str("obfs").as_str() {
            "" => String::new(),
            "salamander" => c.need("obfs_password")?,
            other => return Err(ModuleError::Unsupported(format!("obfs {other}"))),
        };
        let x = Self {
            hop_ports: c.strs("hop_ports"),
            password: c.need("password")?,
            sni: c.str("sni"),
            insecure: c.bool("insecure"),
            obfs_password,
            pin_sha256: c.str("pin_sha256"),
            up_mbps: Some(c.u32("up_mbps")).filter(|n| *n != 0),
            down_mbps: Some(c.u32("down_mbps")).filter(|n| *n != 0),
            hop_interval,
            ca,
            host,
            port,
        };
        if !x.pin_sha256.is_empty() {
            x.xray()?;
        }
        c.finish()?;
        Ok(x)
    }
}

impl Hysteria2 {
    /// Xray's Hysteria 2 client (for a pinned certificate). Port hopping, Salamander and Brutal rates aren't in it.
    fn xray(&self) -> Result<Value> {
        if !self.hop_ports.is_empty() || !self.obfs_password.is_empty() || self.up_mbps.is_some() || self.down_mbps.is_some() {
            return Err(ModuleError::Unsupported(
                "a pinned certificate together with port hopping, Salamander or Brutal rates (no engine here does all of them)".into(),
            ));
        }
        let sni = if self.sni.is_empty() { self.host.clone() } else { self.sni.clone() };
        // Xray 26 removed allowInsecure: the pin is what trusts a self-signed certificate
        let pin = self.pin_sha256.replace(':', "");
        if pin.len() != 64 || !pin.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(ModuleError::invalid("pin_sha256", "not a SHA-256 in hex"));
        }
        let mut tls = json!({ "serverName": sni, "alpn": ["h3"], "pinnedPeerCertSha256": self.pin_sha256 });
        if !self.ca.is_empty() {
            tls["certificates"] = json!([{ "usage": "verify", "certificate": self.ca.lines().collect::<Vec<_>>() }]);
        }
        Ok(json!({
            "protocol": "hysteria",
            "settings": { "version": 2, "address": self.host, "port": self.port },
            "streamSettings": { "network": "hysteria", "hysteriaSettings": { "version": 2, "auth": self.password },
                                "security": "tls", "tlsSettings": tls },
        }))
    }
}
