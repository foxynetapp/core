//! WireGuard. Entries come as wg-quick `.conf` text, `wireguard://` links (v2rayN/Hiddify style) or Xray
//! `wireguard` outbounds (Xray-JSON subscriptions). It always runs on wireguard-nt, from a generated `.conf`.

pub mod conf;

use std::net::IpAddr;

use foxy_module::link::{LinkBuilder, ShareLink, base64_decode};
use foxy_module::{
    Endpoint, Engine, Export, ExportKind, Field, FieldIssue, FieldKind, FormSchema, L3Tunnel,
    LatencyMethod, ModuleCaps, ModuleError, Outbound, Parsed, ProtocolModule, RawEntry, Result,
    Section, TrafficMode,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The module's data document (schema version 1).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct WireGuard {
    pub private_key: String,
    /// Interface addresses, CIDR.
    pub addresses: Vec<String>,
    #[serde(default)]
    pub dns: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u16>,
    pub peers: Vec<Peer>,
    /// Cloudflare-style reserved bytes; wireguard-nt can't send them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reserved: Option<[u8; 3]>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct Peer {
    pub public_key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub preshared_key: String,
    pub host: String,
    pub port: u16,
    pub allowed_ips: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keepalive: Option<u16>,
}

pub struct WireGuardModule;

/// `host:port` or `[v6]:port`.
fn split_endpoint(s: &str) -> Result<(String, u16)> {
    let bad = || ModuleError::invalid("endpoint", "expected host:port");
    let (host, port) = s.trim().rsplit_once(':').ok_or_else(bad)?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    Ok((host.to_string(), port.parse().map_err(|_| bad())?))
}

/// Xray accepts bare addresses; the model always stores CIDR.
fn with_prefix(addr: &str) -> String {
    let addr = addr.trim();
    if addr.contains('/') {
        addr.to_string()
    } else if addr.contains(':') {
        format!("{addr}/128")
    } else {
        format!("{addr}/32")
    }
}

fn list(s: &str) -> Vec<String> {
    s.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

impl WireGuard {
    fn from_xray(o: &Value) -> Result<Self> {
        let s = &o["settings"];
        let strs = |v: &Value| -> Vec<String> {
            v.as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default()
        };
        let peers = s["peers"]
            .as_array()
            .ok_or_else(|| ModuleError::invalid("peers", "missing"))?
            .iter()
            .map(|p| {
                let (host, port) = split_endpoint(p["endpoint"].as_str().unwrap_or_default())?;
                let mut allowed = strs(&p["allowedIPs"]);
                if allowed.is_empty() {
                    allowed = vec!["0.0.0.0/0".into(), "::/0".into()]; // Xray's default
                }
                Ok(Peer {
                    public_key: p["publicKey"].as_str().unwrap_or_default().into(),
                    preshared_key: p["preSharedKey"].as_str().unwrap_or_default().into(),
                    host,
                    port,
                    allowed_ips: allowed,
                    keepalive: p["keepAlive"]
                        .as_u64()
                        .and_then(|k| u16::try_from(k).ok())
                        .filter(|k| *k > 0),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let reserved = match &s["reserved"] {
            Value::Array(a) if a.len() == 3 => {
                let b: Vec<u8> = a
                    .iter()
                    .filter_map(|v| v.as_u64().and_then(|n| u8::try_from(n).ok()))
                    .collect();
                <[u8; 3]>::try_from(b).ok()
            }
            _ => None,
        };
        Ok(Self {
            private_key: s["secretKey"]
                .as_str()
                .ok_or_else(|| ModuleError::invalid("secretKey", "missing"))?
                .into(),
            addresses: strs(&s["address"]).iter().map(|a| with_prefix(a)).collect(),
            dns: Vec::new(),
            mtu: s["mtu"].as_u64().and_then(|m| u16::try_from(m).ok()),
            peers,
            reserved: reserved.filter(|r| *r != [0, 0, 0]),
        })
    }

    fn from_link(link: &str) -> Result<(Self, Option<String>)> {
        let l = ShareLink::parse(link)?;
        let reserved = l
            .get("reserved")
            .map(|r| {
                let b: Vec<u8> = list(r).iter().filter_map(|n| n.parse().ok()).collect();
                <[u8; 3]>::try_from(b)
                    .map_err(|_| ModuleError::invalid("reserved", "expected three bytes"))
            })
            .transpose()?;
        let allowed = l
            .get("allowedips")
            .map(list)
            .unwrap_or_else(|| vec!["0.0.0.0/0".into(), "::/0".into()]);
        let wg = Self {
            private_key: l.user.clone(),
            addresses: list(l.get("address").or(l.get("ip")).unwrap_or_default())
                .iter()
                .map(|a| with_prefix(a))
                .collect(),
            dns: list(l.get("dns").unwrap_or_default()),
            mtu: l.get("mtu").and_then(|m| m.parse().ok()),
            peers: vec![Peer {
                public_key: l
                    .get("publickey")
                    .or(l.get("publicKey"))
                    .unwrap_or_default()
                    .into(),
                preshared_key: l.get("presharedkey").unwrap_or_default().into(),
                host: l.host.clone(),
                port: l.require_port()?,
                allowed_ips: allowed,
                keepalive: l.get("keepalive").and_then(|k| k.parse().ok()),
            }],
            reserved: reserved.filter(|r| *r != [0, 0, 0]),
        };
        Ok((wg, l.fragment))
    }

    fn first_peer(&self) -> Result<&Peer> {
        self.peers
            .first()
            .ok_or_else(|| ModuleError::invalid("peers", "no peer"))
    }

    pub fn validate(&self) -> Vec<FieldIssue> {
        let mut out = Vec::new();
        let key_ok = |k: &str| base64_decode(k).is_some_and(|b| b.len() == 32);
        if !key_ok(&self.private_key) {
            out.push(FieldIssue::new("/private_key", "error-wg-key"));
        }
        if self.addresses.is_empty() {
            out.push(FieldIssue::new("/addresses", "error-required"));
        }
        if !self.addresses.iter().all(|a| is_cidr(a)) {
            out.push(FieldIssue::new("/addresses", "error-cidr"));
        }
        if !self.dns.iter().all(|d| d.parse::<IpAddr>().is_ok()) {
            out.push(FieldIssue::new("/dns", "error-ip"));
        }
        if self.mtu.is_some_and(|m| !(576..=65535).contains(&m)) {
            out.push(FieldIssue::new("/mtu", "error-range"));
        }
        if self.peers.is_empty() {
            out.push(FieldIssue::new("/peers", "error-required"));
        }
        for (i, p) in self.peers.iter().enumerate() {
            if !key_ok(&p.public_key) {
                out.push(FieldIssue::new(
                    format!("/peers/{i}/public_key"),
                    "error-wg-key",
                ));
            }
            if !p.preshared_key.is_empty() && !key_ok(&p.preshared_key) {
                out.push(FieldIssue::new(
                    format!("/peers/{i}/preshared_key"),
                    "error-wg-key",
                ));
            }
            if p.host.trim().is_empty() {
                out.push(FieldIssue::new(
                    format!("/peers/{i}/host"),
                    "error-required",
                ));
            }
            if p.port == 0 {
                out.push(FieldIssue::new(format!("/peers/{i}/port"), "error-port"));
            }
            if p.allowed_ips.is_empty() || !p.allowed_ips.iter().all(|a| is_cidr(a)) {
                out.push(FieldIssue::new(
                    format!("/peers/{i}/allowed_ips"),
                    "error-cidr",
                ));
            }
        }
        out
    }
}

fn is_cidr(s: &str) -> bool {
    let Some((ip, prefix)) = s.split_once('/') else {
        return false;
    };
    let Ok(ip) = ip.parse::<IpAddr>() else {
        return false;
    };
    let max = if ip.is_ipv4() { 32 } else { 128 };
    prefix.parse::<u8>().is_ok_and(|p| p <= max)
}

fn data(v: &Value) -> Result<WireGuard> {
    serde_json::from_value(v.clone()).map_err(|e| ModuleError::invalid("data", e.to_string()))
}

/// The wg-quick `.conf` for sharing and for wireguard-nt.
pub fn to_conf(d: &Value) -> Result<String> {
    Ok(conf::write(&data(d)?))
}

impl ProtocolModule for WireGuardModule {
    fn id(&self) -> &'static str {
        "wireguard"
    }

    fn label(&self) -> &'static str {
        "protocol-wireguard"
    }

    fn parse(&self, raw: RawEntry<'_>) -> Option<Result<Parsed>> {
        let parsed = match raw {
            RawEntry::Link(l) => {
                let lower = l.get(..12).unwrap_or(l).to_ascii_lowercase();
                if !(lower.starts_with("wireguard://") || lower.starts_with("wg://")) {
                    return None;
                }
                WireGuard::from_link(l)
            }
            RawEntry::XrayOutbound(o) if o["protocol"] == "wireguard" => {
                WireGuard::from_xray(o).map(|w| (w, None))
            }
            RawEntry::ConfigText(t) => conf::parse(t)?.map(|w| (w, None)),
            RawEntry::Usub { protocol: "wireguard", config } => {
                let mut c = foxy_module::usub::Cfg::new(config);
                WireGuard::from_usub(&mut c).and_then(|w| c.finish().map(|()| (w, None)))
            }
            _ => return None,
        };
        Some(parsed.map(|(w, name)| Parsed {
            name,
            data: serde_json::to_value(w).expect("serialisable"),
            notes: Vec::new(),
        }))
    }

    fn hosts(&self, d: &Value) -> Result<Vec<String>> {
        Ok(data(d)?.peers.into_iter().map(|p| p.host).collect())
    }

    fn endpoint(&self, d: &Value) -> Result<Endpoint> {
        let w = data(d)?;
        let p = w.first_peer()?;
        Ok(Endpoint {
            host: p.host.clone(),
            port: p.port,
        })
    }

    fn credential(&self, d: &Value) -> Result<String> {
        Ok(data(d)?.private_key)
    }

    fn exports(&self) -> &'static [ExportKind] {
        &[ExportKind::File, ExportKind::Link]
    }

    fn export(&self, kind: ExportKind, d: &Value, name: &str) -> Result<Export> {
        match kind {
            ExportKind::File => {
                let safe: String = name
                    .chars()
                    .map(|c| {
                        if c.is_alphanumeric() || "-_ ".contains(c) {
                            c
                        } else {
                            '_'
                        }
                    })
                    .collect();
                let file = format!("{}.conf", safe.trim()).replace(' ', "-");
                Ok(Export {
                    kind,
                    text: to_conf(d)?,
                    file_name: Some(if file == ".conf" {
                        "wireguard.conf".into()
                    } else {
                        file
                    }),
                })
            }
            ExportKind::Link => Ok(Export {
                kind,
                text: link(d, name)?,
                file_name: None,
            }),
            _ => Err(ModuleError::Unsupported(format!("{kind:?} export"))),
        }
    }

    fn template(&self) -> Value {
        let peer = Peer {
            port: 51820,
            allowed_ips: vec!["0.0.0.0/0".into(), "::/0".into()],
            ..Default::default()
        };
        serde_json::to_value(WireGuard {
            peers: vec![peer],
            ..Default::default()
        })
        .expect("serialisable")
    }
    fn form(&self) -> FormSchema {
        let key = || FieldKind::Text {
            pattern: Some("^[A-Za-z0-9+/]{43}=$"),
            max_len: Some(44),
        };
        // Limitation: the form edits the first peer only; multi-peer configs keep extra peers untouched. Add a peer list page when users ask.
        FormSchema {
            sections: vec![
                Section::new(
                    "interface",
                    "section-interface",
                    vec![
                        Field::new("/private_key", "field-private-key", FieldKind::Secret)
                            .generate(foxy_module::Generate::KeyPair)
                            .hint("hint-private-key")
                            .required(),
                        Field::new("/addresses", "field-addresses", FieldKind::TextList).required(),
                        Field::new("/dns", "field-dns", FieldKind::TextList),
                        Field::new(
                            "/mtu",
                            "field-mtu",
                            FieldKind::Integer {
                                min: 576,
                                max: 65535,
                            },
                        ),
                    ],
                ),
                Section::new(
                    "peer",
                    "section-peer",
                    vec![
                        Field::new(
                            "/peers/0/host",
                            "field-address",
                            FieldKind::Text {
                                pattern: None,
                                max_len: Some(253),
                            },
                        )
                        .required(),
                        Field::new("/peers/0/port", "field-port", FieldKind::port()).required(),
                        Field::new("/peers/0/public_key", "field-public-key", key()).required(),
                        Field::new(
                            "/peers/0/preshared_key",
                            "field-preshared-key",
                            FieldKind::Secret,
                        ),
                        Field::new(
                            "/peers/0/allowed_ips",
                            "field-allowed-ips",
                            FieldKind::TextList,
                        )
                        .required(),
                        Field::new(
                            "/peers/0/keepalive",
                            "field-keepalive",
                            FieldKind::Integer { min: 0, max: 65535 },
                        ),
                    ],
                ),
            ],
        }
    }

    fn validate(&self, d: &Value) -> Vec<FieldIssue> {
        match data(d) {
            Ok(w) => w.validate(),
            Err(_) => vec![FieldIssue::new("", "error-data")],
        }
    }

    fn capabilities(&self) -> ModuleCaps {
        ModuleCaps {
            // sing-box runs every WireGuard as its endpoint
            engine: Engine::SingBox,
            traffic_modes: &[TrafficMode::Tun],
            latency: &[LatencyMethod::Icmp],
            udp: true,
            custom_dns: true,
            routing_rules: true,
            ipv6: true,
        }
    }

    /// sing-box's `wireguard` endpoint carries every field of the model exactly.
    fn l3_sing_box(&self, d: &Value) -> Result<Option<Value>> {
        let w = data(d)?;
        let peers: Vec<Value> = w
            .peers
            .iter()
            .map(|p| {
                let mut v = serde_json::json!({ "address": p.host, "port": p.port, "public_key": p.public_key, "allowed_ips": p.allowed_ips });
                if !p.preshared_key.is_empty() {
                    v["pre_shared_key"] = p.preshared_key.clone().into();
                }
                if let Some(k) = p.keepalive {
                    v["persistent_keepalive_interval"] = k.into();
                }
                if let Some(r) = w.reserved {
                    v["reserved"] = r.to_vec().into();
                }
                v
            })
            .collect();
        let mut e = serde_json::json!({ "type": "wireguard", "address": w.addresses, "private_key": w.private_key, "peers": peers });
        if let Some(m) = w.mtu {
            e["mtu"] = m.into();
        }
        Ok(Some(e))
    }
    fn outbound(&self, d: &Value) -> Result<Outbound> {
        // sing-box runs it as its endpoint (reserved bytes included); this describes the tunnel for the plan and
        // for sharing
        let w = data(d)?;
        let mut allowed: Vec<String> = Vec::new();
        for a in w.peers.iter().flat_map(|p| &p.allowed_ips) {
            if !allowed.contains(a) {
                allowed.push(a.clone());
            }
        }
        Ok(Outbound::L3(L3Tunnel {
            engine: Engine::WireGuardNt,
            config: conf::write(&w),
            addresses: w.addresses.clone(),
            allowed_ips: allowed,
            dns: w.dns.clone(),
            mtu: w.mtu,
        }))
    }
}

fn link(d: &Value, name: &str) -> Result<String> {
    let w = data(d)?;
    if w.peers.len() > 1 {
        return Err(ModuleError::Unsupported(
            "a link carries one peer; share the .conf".into(),
        ));
    }
    let p = w.first_peer()?;
    let reserved = w.reserved.map(|r| r.map(|b| b.to_string()).join(","));
    Ok(
        LinkBuilder::new("wireguard", &w.private_key, &p.host, p.port)
            .param("publickey", &p.public_key)
            .param("presharedkey", &p.preshared_key)
            .param("address", w.addresses.join(","))
            .param("allowedips", p.allowed_ips.join(","))
            .param("dns", w.dns.join(","))
            .param_opt("mtu", w.mtu.map(|m| m.to_string()))
            .param_opt("keepalive", p.keepalive.map(|k| k.to_string()))
            .param_opt("reserved", reserved)
            .build(name),
    )
}

#[cfg(test)]
mod tests;

impl WireGuard {
    /// USUB `WireGuard` (also the inner message of `AmneziaWg`). Fields are taken from `c`; the caller finishes it.
    pub fn from_usub(c: &mut foxy_module::usub::Cfg) -> Result<Self> {
        let mut peers = Vec::new();
        for mut p in c.msgs("peers") {
            let allowed = p.strs("allowed_ips");
            peers.push(Peer {
                public_key: p.need("public_key")?,
                preshared_key: p.str("preshared_key"),
                host: p.need("address")?,
                port: p.port("port")?,
                allowed_ips: if allowed.is_empty() { vec!["0.0.0.0/0".into(), "::/0".into()] } else { allowed },
                keepalive: u16::try_from(p.u64("persistent_keepalive")).ok().filter(|k| *k != 0),
            });
            p.finish()?;
        }
        if peers.is_empty() {
            return Err(ModuleError::invalid("peers", "at least one is required"));
        }
        let reserved = match c.opt_str("reserved_bytes") {
            None => None,
            Some(b) => Some(
                base64_decode(&b)
                    .and_then(|b| <[u8; 3]>::try_from(b).ok())
                    .ok_or_else(|| ModuleError::invalid("reserved_bytes", "exactly 3 bytes"))?,
            ),
        };
        let addresses = c.strs("addresses");
        if addresses.is_empty() {
            return Err(ModuleError::invalid("addresses", "required"));
        }
        Ok(Self {
            private_key: c.need("private_key")?,
            addresses,
            dns: c.strs("dns"),
            mtu: u16::try_from(c.u64("mtu")).ok().filter(|m| *m != 0),
            peers,
            reserved,
        })
    }
}
