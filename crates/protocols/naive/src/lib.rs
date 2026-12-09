//! NaiveProxy: HTTP/2 (or HTTP/3) CONNECT with padding, on Chromium's network stack (cronet). `naive+https://` /
//! `naive+quic://user:pass@host:port#name` (NekoBox) and USUB `Naive`. sing-box only (`with_naive_outbound`;
//! cronet ships for Windows and Android). Cronet does its own TLS: only the server name, a CA and ECH apply.

use foxy_module::link::{LinkBuilder, ShareLink};
use foxy_module::{
    Endpoint, Engine, Export, ExportKind, Field, FieldIssue, FieldKind, FormSchema, LatencyMethod, ModuleCaps,
    ModuleError, Outbound, Parsed, ProtocolModule, RawEntry, Result, Section, TrafficMode,
};
use foxy_xray_common::doc::{UsubTls, data, from_usub, tls_section};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// The module's data document (schema version 1): USUB `Naive`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Naive {
    pub address: String,
    /// 0 = 443.
    pub port: u16,
    pub username: String,
    pub password: String,
    pub extra_headers: BTreeMap<String, String>,
    /// HTTP/3 instead of HTTP/2.
    pub quic: bool,
    /// With `quic`: `bbr`, `bbr2`, `cubic` or `reno`.
    pub quic_congestion_control: String,
    pub udp_over_tcp: bool,
    /// 0 = 1.
    pub insecure_concurrency: u32,
    pub tls: UsubTls,
}

pub struct NaiveModule;

impl Naive {
    fn port(&self) -> u16 {
        if self.port == 0 { 443 } else { self.port }
    }

    fn from_link(link: &str) -> Result<(Self, Option<String>)> {
        let quic = link.get(..11).is_some_and(|p| p.eq_ignore_ascii_case("naive+quic:"));
        let l = ShareLink::parse(link)?;
        let n = Self {
            address: l.host.clone(),
            port: l.port.unwrap_or(443),
            username: l.user.clone(),
            password: l.password.clone().unwrap_or_default(),
            quic,
            insecure_concurrency: l.get("insecure-concurrency").and_then(|c| c.parse().ok()).unwrap_or(0),
            ..Default::default()
        };
        Ok((n, l.fragment))
    }

    fn sing_box(&self) -> Result<Value> {
        let tls = self.tls.sing_box(&self.address)?;
        if let Some(k) = tls.as_object().expect("object").keys().find(|k| !matches!(k.as_str(), "enabled" | "server_name" | "certificate" | "ech")) {
            return Err(ModuleError::Unsupported(format!("tls {k} (NaiveProxy's TLS is Chromium's own)")));
        }
        let mut o = json!({ "type": "naive", "server": self.address, "server_port": self.port(), "tls": tls });
        for (k, v) in [("username", &self.username), ("password", &self.password)] {
            if !v.is_empty() {
                o[k] = v.clone().into();
            }
        }
        if !self.extra_headers.is_empty() {
            o["extra_headers"] = json!(self.extra_headers);
        }
        if self.quic {
            o["quic"] = true.into();
            if !self.quic_congestion_control.is_empty() {
                o["quic_congestion_control"] = self.quic_congestion_control.clone().into();
            }
        } else if !self.quic_congestion_control.is_empty() {
            return Err(ModuleError::invalid("quic_congestion_control", "only with quic"));
        }
        if self.udp_over_tcp {
            o["udp_over_tcp"] = json!({ "enabled": true });
        }
        if self.insecure_concurrency > 1 {
            o["insecure_concurrency"] = self.insecure_concurrency.into();
        }
        Ok(o)
    }
}

impl ProtocolModule for NaiveModule {
    fn id(&self) -> &'static str {
        "naive"
    }

    fn label(&self) -> &'static str {
        "protocol-naive"
    }

    fn parse(&self, raw: RawEntry<'_>) -> Option<Result<Parsed>> {
        let parsed = match raw {
            RawEntry::Link(l) if l.get(..6)?.eq_ignore_ascii_case("naive+") => Naive::from_link(l),
            RawEntry::Usub { protocol: "naive", config } => from_usub::<Naive>(config).map(|n| (Naive { port: n.port(), ..n }, None)),
            _ => return None,
        };
        Some(parsed.and_then(|(n, name)| {
            n.sing_box()?;
            Ok(Parsed { name, data: serde_json::to_value(n).expect("serialisable"), notes: Vec::new() })
        }))
    }

    fn endpoint(&self, d: &Value) -> Result<Endpoint> {
        let n: Naive = data(d)?;
        Ok(Endpoint { port: n.port(), host: n.address })
    }

    fn credential(&self, d: &Value) -> Result<String> {
        let n: Naive = data(d)?;
        Ok(format!("{}:{}", n.username, n.password))
    }

    fn exports(&self) -> &'static [ExportKind] {
        &[ExportKind::Link]
    }

    fn export(&self, kind: ExportKind, d: &Value, name: &str) -> Result<Export> {
        if kind != ExportKind::Link {
            return Err(ModuleError::Unsupported(format!("{kind:?} export")));
        }
        let n: Naive = data(d)?;
        let scheme = if n.quic { "naive+quic" } else { "naive+https" };
        // user:password in the user part (LinkBuilder encodes one value there)
        let base = LinkBuilder::new(scheme, "", &n.address, n.port())
            .param("insecure-concurrency", if n.insecure_concurrency > 1 { n.insecure_concurrency.to_string() } else { String::new() })
            .build(name);
        let userinfo = format!("{}:{}", foxy_module::link::encode(&n.username), foxy_module::link::encode(&n.password));
        let text = base.replacen("://@", &format!("://{userinfo}@"), 1);
        Ok(Export { kind, text, file_name: None })
    }

    fn template(&self) -> Value {
        serde_json::to_value(Naive { port: 443, ..Default::default() }).expect("serialisable")
    }

    fn form(&self) -> FormSchema {
        FormSchema {
            sections: vec![
                Section::new(
                    "server",
                    "section-server",
                    vec![
                        Field::new("/address", "field-address", FieldKind::Text { pattern: None, max_len: Some(253) }).required(),
                        Field::new("/port", "field-port", FieldKind::port()),
                        Field::new("/username", "field-username", FieldKind::text()),
                        Field::new("/password", "field-password", FieldKind::Secret),
                        Field::new("/quic", "field-naive-quic", FieldKind::Toggle),
                        Field::new("/quic_congestion_control", "field-naive-quic-cc", FieldKind::text()),
                        Field::new("/udp_over_tcp", "field-udp-over-tcp", FieldKind::Toggle),
                        Field::new("/insecure_concurrency", "field-naive-concurrency", FieldKind::Integer { min: 0, max: 16 }).hint("hint-naive-concurrency"),
                    ],
                ),
                tls_section(),
            ],
        }
    }

    fn validate(&self, d: &Value) -> Vec<FieldIssue> {
        let Ok(n) = data::<Naive>(d) else { return vec![FieldIssue::new("", "error-data")] };
        let mut out = Vec::new();
        if n.address.trim().is_empty() {
            out.push(FieldIssue::new("/address", "error-required"));
        }
        if n.sing_box().is_err() {
            out.push(FieldIssue::new("/tls/server_name", "error-naive-tls"));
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
        Ok(Outbound::SingBox(data::<Naive>(d)?.sing_box()?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_and_usub() {
        let p = NaiveModule.parse(RawEntry::Link("naive+https://u:p@n.example:443#N")).unwrap().unwrap();
        let l = NaiveModule.export(ExportKind::Link, &p.data, "N").unwrap().text;
        assert_eq!(NaiveModule.parse(RawEntry::Link(&l)).unwrap().unwrap().data, p.data);
        let Outbound::SingBox(o) = NaiveModule.outbound(&p.data).unwrap() else { panic!() };
        assert_eq!((&o["tls"]["server_name"], &o["password"]), (&"n.example".into(), &"p".into()));
        let fp = json!({ "address": "n", "tls": { "fingerprint": "chrome" } });
        assert!(matches!(NaiveModule.parse(RawEntry::Usub { protocol: "naive", config: &fp }).unwrap(), Err(ModuleError::Unsupported(_))));
    }
}
