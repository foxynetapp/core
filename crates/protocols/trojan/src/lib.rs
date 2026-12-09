//! Trojan: `trojan://password@host:port?…#name` and Xray `trojan` outbounds. Links without `security` mean TLS
//! (the original Trojan always runs over TLS).

use foxy_module::link::{LinkBuilder, ShareLink};
use foxy_module::{
    Endpoint, Engine, Export, ExportKind, Field, FieldIssue, FieldKind, FormSchema, LatencyMethod,
    ModuleCaps, ModuleError, Outbound, Parsed, ProtocolModule, RawEntry, Result, Section,
    TrafficMode,
};
use foxy_xray_common::{Mux, Security, Stream, Tls, mux_section, stream_sections};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// The module's data document (schema version 1).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Trojan {
    pub host: String,
    pub port: u16,
    pub password: String,
    #[serde(default)]
    pub stream: Stream,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mux: Option<Mux>,
}

pub struct TrojanModule;

impl Trojan {
    fn from_link(link: &str) -> Result<(Self, Option<String>)> {
        let l = ShareLink::parse(link)?;
        let mut stream = Stream::from_link(&l)?;
        if l.get("security").is_none() {
            let sni = l
                .get("sni")
                .or(l.get("peer"))
                .unwrap_or_default()
                .to_string();
            let allow_insecure = matches!(
                l.get("allowInsecure").or(l.get("insecure")),
                Some("1" | "true")
            );
            stream.security = Security::Tls(Tls {
                sni,
                fingerprint: l.get("fp").unwrap_or_default().into(),
                allow_insecure,
                ..Default::default()
            });
        }
        let t = Self {
            port: l.require_port()?,
            password: l.user.clone(),
            stream,
            mux: Mux::from_link(&l)?,
            host: l.host.clone(),
        };
        Ok((t, l.fragment))
    }

    fn from_xray(o: &Value) -> Result<Self> {
        let s = &o["settings"];
        let server = s.get("servers").and_then(|v| v.get(0)).unwrap_or(s);
        let port = server["port"].as_u64().and_then(|p| u16::try_from(p).ok());
        Ok(Self {
            host: server["address"]
                .as_str()
                .ok_or_else(|| ModuleError::invalid("host", "missing"))?
                .into(),
            port: port.ok_or_else(|| ModuleError::invalid("port", "missing or out of range"))?,
            password: server["password"]
                .as_str()
                .ok_or_else(|| ModuleError::invalid("password", "missing"))?
                .into(),
            stream: Stream::from_xray_outbound(o)?,
            mux: Mux::from_xray(o.get("mux")),
        })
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
        self.stream.validate(&mut out);
        out
    }
}

fn data(v: &Value) -> Result<Trojan> {
    serde_json::from_value(v.clone()).map_err(|e| ModuleError::invalid("data", e.to_string()))
}

fn link(d: &Value, name: &str) -> Result<String> {
    let t = data(d)?;
    if !t.stream.extra.is_default() {
        return Err(ModuleError::Unsupported("a share link can't carry these transport options".into()));
    }
    let b = t
        .stream
        .to_link(LinkBuilder::new("trojan", &t.password, &t.host, t.port));
    Ok(Mux::to_link(&t.mux, b).build(name))
}

impl ProtocolModule for TrojanModule {
    fn id(&self) -> &'static str {
        "trojan"
    }

    fn label(&self) -> &'static str {
        "protocol-trojan"
    }

    fn parse(&self, raw: RawEntry<'_>) -> Option<Result<Parsed>> {
        let parsed = match raw {
            RawEntry::Link(l) if l.get(..9)?.eq_ignore_ascii_case("trojan://") => {
                Trojan::from_link(l)
            }
            RawEntry::Usub { protocol: "trojan", config } => Trojan::from_usub(config).map(|x| (x, None)),
            RawEntry::XrayOutbound(o) if o["protocol"] == "trojan" => {
                Trojan::from_xray(o).map(|t| (t, None))
            }
            _ => return None,
        };
        Some(parsed.map(|(t, name)| Parsed {
            name,
            data: serde_json::to_value(t).expect("serialisable"),
            notes: Vec::new(),
        }))
    }

    fn endpoint(&self, d: &Value) -> Result<Endpoint> {
        let t = data(d)?;
        Ok(Endpoint {
            host: t.host,
            port: t.port,
        })
    }

    fn credential(&self, d: &Value) -> Result<String> {
        Ok(data(d)?.password)
    }

    fn exports(&self) -> &'static [ExportKind] {
        &[ExportKind::Link]
    }

    fn export(&self, kind: ExportKind, d: &Value, name: &str) -> Result<Export> {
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
        let stream = Stream {
            security: Security::Tls(Tls::default()),
            ..Default::default()
        };
        serde_json::to_value(Trojan {
            host: String::new(),
            port: 443,
            password: String::new(),
            stream,
            mux: None,
        })
        .expect("serialisable")
    }

    fn form(&self) -> FormSchema {
        let mut sections = vec![Section::new(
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
                Field::new("/password", "field-password", FieldKind::Secret).required(),
            ],
        )];
        sections.extend(stream_sections());
        sections.push(mux_section());
        FormSchema { sections }
    }

    fn validate(&self, d: &Value) -> Vec<FieldIssue> {
        match data(d) {
            Ok(t) => t.validate(),
            Err(_) => vec![FieldIssue::new("", "error-data")],
        }
    }

    fn capabilities(&self) -> ModuleCaps {
        ModuleCaps {
            engine: Engine::Xray,
            traffic_modes: &[
                TrafficMode::Tun,
                TrafficMode::SystemProxy,
                TrafficMode::LocalProxy,
            ],
            latency: &[
                LatencyMethod::RealDelay,
                LatencyMethod::TcpConnect,
                LatencyMethod::Icmp,
            ],
            udp: true,
            custom_dns: true,
            routing_rules: true,
            ipv6: true,
        }
    }

    fn outbound(&self, d: &Value) -> Result<Outbound> {
        let t = data(d)?;
        let mut o = json!({
            "protocol": "trojan",
            "settings": { "servers": [{ "address": t.host, "port": t.port, "password": t.password }] },
            "streamSettings": t.stream.to_xray(),
        });
        if let Some(m) = &t.mux {
            o["mux"] = m.to_xray();
        }
        Ok(Outbound::Xray(t.stream.outbound(o)))
    }

    fn outbound_sing_box(&self, d: &Value) -> Result<Option<Value>> {
        let v = data(d)?;
        if !Mux::sing_box_compatible(&v.mux) {
            return Ok(None);
        }
        let Some(stream) = v.stream.to_sing_box() else { return Ok(None) };
        let mut o = json!({ "type": "trojan", "server": v.host, "server_port": v.port, "password": v.password });
        stream.apply(&mut o);
        Ok(Some(o))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_defaults_to_tls_and_round_trips() {
        let p = TrojanModule
            .parse(RawEntry::Link(
                "trojan://p%40ss@t.example:443?sni=s.example#T",
            ))
            .unwrap()
            .unwrap();
        let Security::Tls(tls) = &data(&p.data).unwrap().stream.security else {
            panic!()
        };
        assert_eq!(tls.sni, "s.example");
        assert_eq!(data(&p.data).unwrap().password, "p@ss");
        assert!(TrojanModule.validate(&p.data).is_empty());
        let l = TrojanModule
            .export(ExportKind::Link, &p.data, "T")
            .unwrap()
            .text;
        assert_eq!(
            TrojanModule
                .parse(RawEntry::Link(&l))
                .unwrap()
                .unwrap()
                .data,
            p.data
        );
    }

    #[test]
    fn xray_outbound() {
        let o = json!({ "protocol": "trojan", "settings": { "servers": [{ "address": "h", "port": 8443, "password": "x" }] },
                        "streamSettings": { "network": "ws", "security": "tls", "wsSettings": { "path": "/w" },
                                            "tlsSettings": { "serverName": "h" } } });
        let p = TrojanModule
            .parse(RawEntry::XrayOutbound(&o))
            .unwrap()
            .unwrap();
        let Outbound::Xray(out) = TrojanModule.outbound(&p.data).unwrap() else {
            panic!()
        };
        assert_eq!(out["settings"]["servers"][0]["password"], "x");
        assert_eq!(out["streamSettings"]["wsSettings"]["path"], "/w");
        assert!(
            TrojanModule
                .validate(&TrojanModule.template())
                .iter()
                .all(|i| i.message != "error-data")
        );
    }
}

impl Trojan {
    /// USUB `Trojan`.
    fn from_usub(v: &Value) -> Result<Self> {
        let mut c = foxy_module::usub::Cfg::new(v);
        let mut x = Self {
            host: c.need("address")?,
            port: c.port("port")?,
            password: c.need("password")?,
            stream: Stream::from_usub(c.msg("stream"))?,
            mux: Mux::from_usub(c.msg("mux"))?,
        };
        foxy_xray_common::usub::target_strategy(&mut c, &mut x.stream)?;
        c.finish()?;
        Ok(x)
    }
}
