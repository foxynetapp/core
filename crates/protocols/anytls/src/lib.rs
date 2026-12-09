//! AnyTLS: a TLS proxy with traffic padding. `anytls://password@host:port/?sni=&insecure=1#name` (sing-box,
//! mihomo) and USUB `AnyTls`. sing-box only. The document is USUB's message field for field.

use foxy_module::link::{LinkBuilder, ShareLink};
use foxy_module::{
    Endpoint, Engine, Export, ExportKind, Field, FieldIssue, FieldKind, FormSchema, LatencyMethod, ModuleCaps,
    ModuleError, Outbound, Parsed, ProtocolModule, RawEntry, Result, Section, TrafficMode,
};
use foxy_xray_common::doc::{UsubTls, data, from_usub, tls_section};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// The module's data document (schema version 1): USUB `AnyTls`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AnyTls {
    pub address: String,
    pub port: u16,
    pub password: String,
    pub tls: UsubTls,
    /// Seconds; 0 = sing-box's default.
    pub idle_session_check_interval: u32,
    pub idle_session_timeout: u32,
    pub min_idle_session: u32,
}

pub struct AnyTlsModule;

impl AnyTls {
    fn from_link(link: &str) -> Result<(Self, Option<String>)> {
        let l = ShareLink::parse(link)?;
        let a = Self {
            address: l.host.clone(),
            port: l.require_port()?,
            password: l.user.clone(),
            tls: UsubTls {
                server_name: l.get("sni").unwrap_or_default().into(),
                allow_insecure: matches!(l.get("insecure").or(l.get("allowInsecure")), Some("1" | "true")),
                fingerprint: l.get("fp").unwrap_or_default().into(),
                alpn: l.get("alpn").map(|a| a.split(',').map(str::to_string).collect()).unwrap_or_default(),
                ..Default::default()
            },
            ..Default::default()
        };
        Ok((a, l.fragment))
    }

    fn sing_box(&self) -> Result<Value> {
        let mut o = json!({ "type": "anytls", "server": self.address, "server_port": self.port,
                            "password": self.password, "tls": self.tls.sing_box(&self.address)? });
        for (k, v) in [("idle_session_check_interval", self.idle_session_check_interval), ("idle_session_timeout", self.idle_session_timeout)] {
            if v != 0 {
                o[k] = format!("{v}s").into();
            }
        }
        if self.min_idle_session != 0 {
            o["min_idle_session"] = self.min_idle_session.into();
        }
        Ok(o)
    }
}

impl ProtocolModule for AnyTlsModule {
    fn id(&self) -> &'static str {
        "anytls"
    }

    fn label(&self) -> &'static str {
        "protocol-anytls"
    }

    fn parse(&self, raw: RawEntry<'_>) -> Option<Result<Parsed>> {
        let parsed = match raw {
            RawEntry::Link(l) if l.get(..9)?.eq_ignore_ascii_case("anytls://") => AnyTls::from_link(l),
            RawEntry::Usub { protocol: "anytls", config } => from_usub::<AnyTls>(config).map(|a| (a, None)),
            _ => return None,
        };
        Some(parsed.and_then(|(a, name)| {
            a.sing_box()?;
            Ok(Parsed { name, data: serde_json::to_value(a).expect("serialisable"), notes: Vec::new() })
        }))
    }

    fn endpoint(&self, d: &Value) -> Result<Endpoint> {
        let a: AnyTls = data(d)?;
        Ok(Endpoint { host: a.address, port: a.port })
    }

    fn credential(&self, d: &Value) -> Result<String> {
        Ok(data::<AnyTls>(d)?.password)
    }

    fn exports(&self) -> &'static [ExportKind] {
        &[ExportKind::Link]
    }

    fn export(&self, kind: ExportKind, d: &Value, name: &str) -> Result<Export> {
        if kind != ExportKind::Link {
            return Err(ModuleError::Unsupported(format!("{kind:?} export")));
        }
        let a: AnyTls = data(d)?;
        let b = LinkBuilder::new("anytls", &a.password, &a.address, a.port)
            .param("sni", &a.tls.server_name)
            .param("insecure", if a.tls.allow_insecure { "1" } else { "" })
            .param("fp", &a.tls.fingerprint)
            .param("alpn", a.tls.alpn.join(","));
        Ok(Export { kind, text: b.build(name), file_name: None })
    }

    fn template(&self) -> Value {
        serde_json::to_value(AnyTls { port: 443, ..Default::default() }).expect("serialisable")
    }

    fn form(&self) -> FormSchema {
        FormSchema {
            sections: vec![
                Section::new(
                    "server",
                    "section-server",
                    vec![
                        Field::new("/address", "field-address", FieldKind::Text { pattern: None, max_len: Some(253) }).required(),
                        Field::new("/port", "field-port", FieldKind::port()).required(),
                        Field::new("/password", "field-password", FieldKind::Secret).required(),
                        Field::new("/idle_session_check_interval", "field-anytls-check-interval", FieldKind::Integer { min: 0, max: 86400 }),
                        Field::new("/idle_session_timeout", "field-anytls-idle-timeout", FieldKind::Integer { min: 0, max: 86400 }),
                        Field::new("/min_idle_session", "field-anytls-min-idle", FieldKind::Integer { min: 0, max: 64 }),
                    ],
                ),
                tls_section(),
            ],
        }
    }

    fn validate(&self, d: &Value) -> Vec<FieldIssue> {
        let Ok(a) = data::<AnyTls>(d) else { return vec![FieldIssue::new("", "error-data")] };
        let mut out = Vec::new();
        if a.address.trim().is_empty() {
            out.push(FieldIssue::new("/address", "error-required"));
        }
        if a.port == 0 {
            out.push(FieldIssue::new("/port", "error-port"));
        }
        if a.password.is_empty() {
            out.push(FieldIssue::new("/password", "error-required"));
        }
        a.tls.validate("/tls", &mut out);
        if out.is_empty() && a.sing_box().is_err() {
            out.push(FieldIssue::new("/tls/server_name", "error-sing-box-tls"));
        }
        out
    }

    fn capabilities(&self) -> ModuleCaps {
        ModuleCaps {
            engine: Engine::SingBox,
            traffic_modes: &[TrafficMode::Tun, TrafficMode::SystemProxy, TrafficMode::LocalProxy],
            latency: &[LatencyMethod::RealDelay, LatencyMethod::TcpConnect, LatencyMethod::Icmp],
            udp: true,
            custom_dns: true,
            routing_rules: true,
            ipv6: true,
        }
    }

    fn outbound(&self, d: &Value) -> Result<Outbound> {
        Ok(Outbound::SingBox(data::<AnyTls>(d)?.sing_box()?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_and_usub() {
        let p = AnyTlsModule.parse(RawEntry::Link("anytls://pw@a.example:443/?sni=s.example&insecure=1#A")).unwrap().unwrap();
        let l = AnyTlsModule.export(ExportKind::Link, &p.data, "A").unwrap().text;
        assert_eq!(AnyTlsModule.parse(RawEntry::Link(&l)).unwrap().unwrap().data, p.data);
        let Outbound::SingBox(o) = AnyTlsModule.outbound(&p.data).unwrap() else { panic!() };
        assert_eq!((&o["tls"]["server_name"], &o["tls"]["insecure"]), (&"s.example".into(), &true.into()));
        let u = AnyTlsModule
            .parse(RawEntry::Usub { protocol: "anytls", config: &json!({ "address": "a.example", "port": 443, "password": "p", "idle_session_timeout": 30 }) })
            .unwrap()
            .unwrap();
        let Outbound::SingBox(o) = AnyTlsModule.outbound(&u.data).unwrap() else { panic!() };
        assert_eq!((&o["tls"]["server_name"], &o["idle_session_timeout"]), (&"a.example".into(), &"30s".into()));
        assert!(AnyTlsModule.validate(&u.data).is_empty());
        let bad = AnyTlsModule.parse(RawEntry::Usub { protocol: "anytls", config: &json!({ "address": "a", "port": 1, "future": 1 }) }).unwrap();
        assert!(matches!(bad, Err(ModuleError::Unsupported(m)) if m.contains("future")));
    }
}
