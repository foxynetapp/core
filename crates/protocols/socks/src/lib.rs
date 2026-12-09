//! SOCKS5 (RFC 1928, username/password RFC 1929): `socks://[base64(user:pass)|user:pass@]host:port#name` (v2rayN),
//! Xray `socks` outbounds and USUB `Socks`. Runs on sing-box when it carries the server exactly, else Xray.
//! `udp` says whether the proxy accepts UDP ASSOCIATE; without it no UDP is sent through the server (USUB §4.3).

use base64::Engine as _;
use foxy_module::link::{LinkBuilder, ShareLink, base64_decode};
use foxy_module::{
    Endpoint, Engine, Export, ExportKind, Field, FieldIssue, FieldKind, FormSchema, LatencyMethod, ModuleCaps,
    ModuleError, Outbound, Parsed, ProtocolModule, RawEntry, Result, Section, TrafficMode,
};
use foxy_xray_common::{Security, Stream, Transport, stream_sections};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// The module's data document (schema version 1).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Socks {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    /// The proxy accepts UDP.
    pub udp: bool,
    pub stream: Stream,
}

pub struct SocksModule;

fn data(v: &Value) -> Result<Socks> {
    serde_json::from_value(v.clone()).map_err(|e| ModuleError::invalid("data", e.to_string()))
}

impl Socks {
    fn from_link(link: &str) -> Result<(Self, Option<String>)> {
        let l = ShareLink::parse(link)?;
        // v2rayN puts base64(user:pass) in the user part
        let (username, password) = match (&l.password, base64_decode(&l.user).and_then(|b| String::from_utf8(b).ok())) {
            (Some(p), _) => (l.user.clone(), p.clone()),
            (None, Some(d)) if d.contains(':') => {
                let (u, p) = d.split_once(':').expect("checked");
                (u.to_string(), p.to_string())
            }
            (None, _) => (l.user.clone(), String::new()),
        };
        let s = Self { host: l.host.clone(), port: l.require_port()?, username, password, udp: l.get("udp") == Some("1"), stream: Stream::default() };
        Ok((s, l.fragment))
    }

    fn from_xray(o: &Value) -> Result<Self> {
        let s = &o["settings"];
        let server = s.get("servers").and_then(|v| v.get(0)).unwrap_or(s);
        let user = server.get("users").and_then(|u| u.get(0)).unwrap_or(server);
        let text = |v: &Value, k: &str| v[k].as_str().unwrap_or_default().to_string();
        Ok(Self {
            host: server["address"].as_str().ok_or_else(|| ModuleError::invalid("host", "missing"))?.into(),
            port: server["port"].as_u64().and_then(|p| u16::try_from(p).ok()).ok_or_else(|| ModuleError::invalid("port", "missing or out of range"))?,
            username: text(user, "user"),
            password: text(user, "pass"),
            // Xray's client always tries UDP; an imported outbound keeps that
            udp: true,
            stream: Stream::from_xray_outbound(o)?,
        })
    }

    fn from_usub(v: &Value) -> Result<Self> {
        let mut c = foxy_module::usub::Cfg::new(v);
        let mut s = Self {
            host: c.need("address")?,
            port: c.port("port")?,
            username: c.str("username"),
            password: c.str("password"),
            udp: c.bool("udp"),
            stream: Stream::from_usub_proxy(None, c.msg("sockopt"))?,
        };
        foxy_xray_common::usub::target_strategy(&mut c, &mut s.stream)?;
        c.finish()?;
        Ok(s)
    }
}

impl ProtocolModule for SocksModule {
    fn id(&self) -> &'static str {
        "socks"
    }

    fn label(&self) -> &'static str {
        "protocol-socks"
    }

    fn parse(&self, raw: RawEntry<'_>) -> Option<Result<Parsed>> {
        let parsed = match raw {
            RawEntry::Link(l) if l.get(..8)?.eq_ignore_ascii_case("socks://") || l.get(..9)?.eq_ignore_ascii_case("socks5://") => {
                Socks::from_link(l)
            }
            RawEntry::XrayOutbound(o) if o["protocol"] == "socks" => Socks::from_xray(o).map(|s| (s, None)),
            RawEntry::Usub { protocol: "socks", config } => Socks::from_usub(config).map(|s| (s, None)),
            _ => return None,
        };
        Some(parsed.map(|(s, name)| Parsed { name, data: serde_json::to_value(s).expect("serialisable"), notes: Vec::new() }))
    }

    fn endpoint(&self, d: &Value) -> Result<Endpoint> {
        let s = data(d)?;
        Ok(Endpoint { host: s.host, port: s.port })
    }

    fn credential(&self, d: &Value) -> Result<String> {
        let s = data(d)?;
        Ok(format!("{}:{}", s.username, s.password))
    }

    fn exports(&self) -> &'static [ExportKind] {
        &[ExportKind::Link]
    }

    fn export(&self, kind: ExportKind, d: &Value, name: &str) -> Result<Export> {
        if kind != ExportKind::Link {
            return Err(ModuleError::Unsupported(format!("{kind:?} export")));
        }
        let s = data(d)?;
        if !s.stream.extra.is_default() {
            return Err(ModuleError::Unsupported("a share link can't carry these dial options".into()));
        }
        let user = if s.username.is_empty() && s.password.is_empty() {
            String::new()
        } else {
            // v2rayN's form: base64(user:pass)
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(format!("{}:{}", s.username, s.password))
        };
        let b = LinkBuilder::new("socks", &user, &s.host, s.port).param("udp", if s.udp { "1" } else { "" });
        Ok(Export { kind, text: b.build(name), file_name: None })
    }

    fn template(&self) -> Value {
        serde_json::to_value(Socks { port: 1080, ..Default::default() }).expect("serialisable")
    }

    fn form(&self) -> FormSchema {
        let mut sections = vec![Section::new(
            "server",
            "section-server",
            vec![
                Field::new("/host", "field-address", FieldKind::Text { pattern: None, max_len: Some(253) }).required(),
                Field::new("/port", "field-port", FieldKind::port()).required(),
                Field::new("/username", "field-username", FieldKind::text()),
                Field::new("/password", "field-password", FieldKind::Secret),
                Field::new("/udp", "field-socks-udp", FieldKind::Toggle).hint("hint-socks-udp"),
            ],
        )];
        sections.extend(stream_sections());
        FormSchema { sections }
    }

    fn validate(&self, d: &Value) -> Vec<FieldIssue> {
        let Ok(s) = data(d) else { return vec![FieldIssue::new("", "error-data")] };
        let mut out = Vec::new();
        if s.host.trim().is_empty() {
            out.push(FieldIssue::new("/host", "error-required"));
        }
        if s.port == 0 {
            out.push(FieldIssue::new("/port", "error-port"));
        }
        if s.password.len() > 255 || s.username.len() > 255 {
            out.push(FieldIssue::new("/password", "error-too-long"));
        }
        s.stream.validate(&mut out);
        out
    }

    fn capabilities(&self) -> ModuleCaps {
        ModuleCaps {
            engine: Engine::Xray,
            traffic_modes: &[TrafficMode::Tun, TrafficMode::SystemProxy, TrafficMode::LocalProxy],
            latency: &[LatencyMethod::RealDelay, LatencyMethod::TcpConnect, LatencyMethod::Icmp],
            udp: true,
            custom_dns: true,
            routing_rules: true,
            ipv6: true,
        }
    }

    fn outbound(&self, d: &Value) -> Result<Outbound> {
        let s = data(d)?;
        let mut server = json!({ "address": s.host, "port": s.port });
        if !s.username.is_empty() || !s.password.is_empty() {
            server["user"] = s.username.into();
            server["pass"] = s.password.into();
        }
        // Limitation: Xray's client can't refuse UDP for one server; sing-box (`network: tcp`) runs a TCP-only
        // proxy, and Xray is only used for it inside a dialer chain
        Ok(Outbound::Xray(s.stream.outbound(json!({ "protocol": "socks", "settings": server, "streamSettings": s.stream.to_xray() }))))
    }

    fn outbound_sing_box(&self, d: &Value) -> Result<Option<Value>> {
        let s = data(d)?;
        if !matches!(s.stream.transport, Transport::Tcp) || !matches!(s.stream.security, Security::None) {
            return Ok(None);
        }
        let Some(stream) = s.stream.to_sing_box() else { return Ok(None) };
        let mut o = json!({ "type": "socks", "server": s.host, "server_port": s.port, "version": "5" });
        if !s.username.is_empty() || !s.password.is_empty() {
            o["username"] = s.username.into();
            o["password"] = s.password.into();
        }
        if !s.udp {
            o["network"] = "tcp".into();
        }
        stream.apply(&mut o);
        Ok(Some(o))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn links_round_trip_and_both_engines() {
        let p = SocksModule.parse(RawEntry::Link("socks://dTpw@203.0.113.5:1080?udp=1#S")).unwrap().unwrap();
        let s = data(&p.data).unwrap();
        assert_eq!((s.username.as_str(), s.password.as_str(), s.udp), ("u", "p", true));
        let l = SocksModule.export(ExportKind::Link, &p.data, "S").unwrap().text;
        assert_eq!(SocksModule.parse(RawEntry::Link(&l)).unwrap().unwrap().data, p.data);
        let sb = SocksModule.outbound_sing_box(&p.data).unwrap().unwrap();
        assert_eq!((sb["version"].as_str(), sb.get("network")), (Some("5"), None));
        let Outbound::Xray(x) = SocksModule.outbound(&p.data).unwrap() else { panic!() };
        assert_eq!(x["settings"]["user"], "u");
    }

    #[test]
    fn usub_without_udp_is_tcp_only() {
        let p = SocksModule
            .parse(RawEntry::Usub { protocol: "socks", config: &json!({ "address": "h", "port": 1080 }) })
            .unwrap()
            .unwrap();
        assert_eq!(SocksModule.outbound_sing_box(&p.data).unwrap().unwrap()["network"], "tcp");
        assert!(SocksModule.validate(&p.data).is_empty());
    }
}
