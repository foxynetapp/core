//! Hysteria (version 1): `hysteria://host:port?auth=&peer=&insecure=1&upmbps=&downmbps=&alpn=&obfsParam=#name`
//! and USUB `Hysteria`. sing-box only. The document is USUB's message field for field (its own TLS fields).

use foxy_module::link::{LinkBuilder, ShareLink};
use foxy_module::{
    Endpoint, Engine, Export, ExportKind, Field, FieldIssue, FieldKind, FormSchema, LatencyMethod, ModuleCaps,
    ModuleError, Outbound, Parsed, ProtocolModule, RawEntry, Result, Section, TrafficMode,
};
use foxy_xray_common::doc::{data, from_usub};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// The module's data document (schema version 1): USUB `Hysteria`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Hysteria {
    pub address: String,
    pub port: u16,
    /// Extra ports or ranges (`20000-30000`).
    pub hop_ports: Vec<String>,
    /// Seconds; 0 = 30.
    pub hop_interval: u32,
    /// `auth_str`.
    pub password: String,
    pub up_mbps: u32,
    pub down_mbps: u32,
    /// Obfuscation password; empty = none.
    pub obfs: String,
    pub sni: String,
    /// Empty = `["hysteria"]`.
    pub alpn: Vec<String>,
    pub insecure: bool,
    pub ca_pem: String,
    pub recv_window_conn: u64,
    pub recv_window: u64,
    pub disable_mtu_discovery: bool,
}

pub struct HysteriaModule;

impl Hysteria {
    fn from_link(link: &str) -> Result<(Self, Option<String>)> {
        let l = ShareLink::parse(link)?;
        let num = |k: &str| l.get(k).and_then(|v| v.parse().ok()).unwrap_or(0);
        let h = Self {
            address: l.host.clone(),
            port: l.require_port()?,
            password: l.get("auth").unwrap_or_default().into(),
            up_mbps: num("upmbps"),
            down_mbps: num("downmbps"),
            obfs: l.get("obfsParam").unwrap_or_default().into(),
            sni: l.get("peer").unwrap_or_default().into(),
            alpn: l.get("alpn").map(|a| a.split(',').map(str::to_string).collect()).unwrap_or_default(),
            insecure: matches!(l.get("insecure"), Some("1" | "true")),
            hop_ports: l.get("mport").map(|m| m.split(',').map(str::to_string).collect()).unwrap_or_default(),
            ..Default::default()
        };
        if l.get("protocol").is_some_and(|p| p != "udp") {
            return Err(ModuleError::Unsupported(format!("protocol {}", l.get("protocol").unwrap_or_default())));
        }
        Ok((h, l.fragment))
    }

    fn sing_box(&self) -> Result<Value> {
        if self.up_mbps == 0 || self.down_mbps == 0 {
            return Err(ModuleError::invalid("up_mbps", "Hysteria 1 needs both rates"));
        }
        let mut tls = json!({ "enabled": true, "alpn": if self.alpn.is_empty() { vec!["hysteria".to_string()] } else { self.alpn.clone() } });
        let sni = if self.sni.is_empty() && self.address.parse::<std::net::IpAddr>().is_err() { &self.address } else { &self.sni };
        if !sni.is_empty() {
            tls["server_name"] = sni.clone().into();
        }
        if self.insecure {
            tls["insecure"] = true.into();
        }
        if !self.ca_pem.is_empty() {
            tls["certificate"] = self.ca_pem.trim().into();
        }
        let mut o = json!({ "type": "hysteria", "server": self.address, "server_port": self.port,
                            "up_mbps": self.up_mbps, "down_mbps": self.down_mbps, "tls": tls });
        if !self.password.is_empty() {
            o["auth_str"] = self.password.clone().into();
        }
        if !self.obfs.is_empty() {
            o["obfs"] = self.obfs.clone().into();
        }
        if !self.hop_ports.is_empty() {
            o["server_ports"] = self.hop_ports.iter().map(|p| p.replace('-', ":")).collect::<Vec<_>>().into();
            o["hop_interval"] = format!("{}s", if self.hop_interval == 0 { 30 } else { self.hop_interval }).into();
        }
        for (k, v) in [("recv_window_conn", self.recv_window_conn), ("recv_window", self.recv_window)] {
            if v != 0 {
                o[k] = v.into();
            }
        }
        if self.disable_mtu_discovery {
            o["disable_mtu_discovery"] = true.into();
        }
        Ok(o)
    }
}

impl ProtocolModule for HysteriaModule {
    fn id(&self) -> &'static str {
        "hysteria"
    }

    fn label(&self) -> &'static str {
        "protocol-hysteria"
    }

    fn parse(&self, raw: RawEntry<'_>) -> Option<Result<Parsed>> {
        let parsed = match raw {
            RawEntry::Link(l) if l.get(..11)?.eq_ignore_ascii_case("hysteria://") => Hysteria::from_link(l),
            RawEntry::Usub { protocol: "hysteria", config } => from_usub::<Hysteria>(config).map(|h| (h, None)),
            _ => return None,
        };
        Some(parsed.and_then(|(h, name)| {
            h.sing_box()?;
            Ok(Parsed { name, data: serde_json::to_value(h).expect("serialisable"), notes: Vec::new() })
        }))
    }

    fn endpoint(&self, d: &Value) -> Result<Endpoint> {
        let h: Hysteria = data(d)?;
        Ok(Endpoint { host: h.address, port: h.port })
    }

    fn credential(&self, d: &Value) -> Result<String> {
        Ok(data::<Hysteria>(d)?.password)
    }

    fn exports(&self) -> &'static [ExportKind] {
        &[ExportKind::Link]
    }

    fn export(&self, kind: ExportKind, d: &Value, name: &str) -> Result<Export> {
        if kind != ExportKind::Link {
            return Err(ModuleError::Unsupported(format!("{kind:?} export")));
        }
        let h: Hysteria = data(d)?;
        // the format has no user part
        let b = LinkBuilder::new("hysteria", "", &h.address, h.port)
            .param("protocol", "udp")
            .param("auth", &h.password)
            .param("peer", &h.sni)
            .param("insecure", if h.insecure { "1" } else { "" })
            .param("upmbps", h.up_mbps.to_string())
            .param("downmbps", h.down_mbps.to_string())
            .param("alpn", h.alpn.join(","))
            .param("obfsParam", &h.obfs)
            .param("mport", h.hop_ports.join(","));
        Ok(Export { kind, text: b.build(name).replacen("://@", "://", 1), file_name: None })
    }

    fn template(&self) -> Value {
        serde_json::to_value(Hysteria { port: 443, up_mbps: 50, down_mbps: 100, ..Default::default() }).expect("serialisable")
    }

    fn form(&self) -> FormSchema {
        let mbps = FieldKind::Integer { min: 1, max: 100_000 };
        FormSchema {
            sections: vec![
                Section::new(
                    "server",
                    "section-server",
                    vec![
                        Field::new("/address", "field-address", FieldKind::Text { pattern: None, max_len: Some(253) }).required(),
                        Field::new("/port", "field-port", FieldKind::port()).required(),
                        Field::new("/hop_ports", "field-hop-ports", FieldKind::TextList),
                        Field::new("/hop_interval", "field-hop-interval", FieldKind::Integer { min: 0, max: 3600 }),
                        Field::new("/password", "field-password", FieldKind::Secret),
                        Field::new("/up_mbps", "field-up-mbps", mbps.clone()).required(),
                        Field::new("/down_mbps", "field-down-mbps", mbps).required(),
                        Field::new("/obfs", "field-obfs-password", FieldKind::Secret),
                    ],
                ),
                Section::new(
                    "tls",
                    "section-tls",
                    vec![
                        Field::new("/sni", "field-sni", FieldKind::text()).hint("hint-sni"),
                        Field::new("/alpn", "field-alpn", FieldKind::TextList),
                        Field::new("/insecure", "field-allow-insecure", FieldKind::Toggle),
                        Field::new("/ca_pem", "field-tls-ca", FieldKind::Text { pattern: None, max_len: Some(65536) }),
                        Field::new("/recv_window_conn", "field-recv-window-conn", FieldKind::Integer { min: 0, max: i64::MAX }),
                        Field::new("/recv_window", "field-recv-window", FieldKind::Integer { min: 0, max: i64::MAX }),
                        Field::new("/disable_mtu_discovery", "field-disable-mtu-discovery", FieldKind::Toggle),
                    ],
                ),
            ],
        }
    }

    fn validate(&self, d: &Value) -> Vec<FieldIssue> {
        let Ok(h) = data::<Hysteria>(d) else { return vec![FieldIssue::new("", "error-data")] };
        let mut out = Vec::new();
        if h.address.trim().is_empty() {
            out.push(FieldIssue::new("/address", "error-required"));
        }
        if h.port == 0 {
            out.push(FieldIssue::new("/port", "error-port"));
        }
        for (k, v) in [("/up_mbps", h.up_mbps), ("/down_mbps", h.down_mbps)] {
            if v == 0 {
                out.push(FieldIssue::new(k, "error-required"));
            }
        }
        if !h.ca_pem.is_empty() && !h.ca_pem.contains("-----BEGIN ") {
            out.push(FieldIssue::new("/ca_pem", "error-pem"));
        }
        out
    }

    fn capabilities(&self) -> ModuleCaps {
        ModuleCaps {
            engine: Engine::SingBox,
            traffic_modes: &[TrafficMode::Tun, TrafficMode::SystemProxy, TrafficMode::LocalProxy],
            latency: &[LatencyMethod::RealDelay, LatencyMethod::Icmp],
            udp: true,
            custom_dns: true,
            routing_rules: true,
            ipv6: true,
        }
    }

    fn outbound(&self, d: &Value) -> Result<Outbound> {
        Ok(Outbound::SingBox(data::<Hysteria>(d)?.sing_box()?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_round_trips_and_rates_are_required() {
        let l = "hysteria://h.example:443?protocol=udp&auth=pw&peer=s.example&upmbps=50&downmbps=100&obfsParam=ob&mport=20000-30000#H";
        let p = HysteriaModule.parse(RawEntry::Link(l)).unwrap().unwrap();
        let back = HysteriaModule.export(ExportKind::Link, &p.data, "H").unwrap().text;
        assert_eq!(HysteriaModule.parse(RawEntry::Link(&back)).unwrap().unwrap().data, p.data);
        let Outbound::SingBox(o) = HysteriaModule.outbound(&p.data).unwrap() else { panic!() };
        assert_eq!((&o["server_ports"][0], &o["auth_str"], &o["tls"]["alpn"][0]), (&"20000:30000".into(), &"pw".into(), &"hysteria".into()));
        let no_rate = HysteriaModule.parse(RawEntry::Usub { protocol: "hysteria", config: &json!({ "address": "h", "port": 1 }) }).unwrap();
        assert!(matches!(no_rate, Err(ModuleError::Invalid { .. })));
    }
}
