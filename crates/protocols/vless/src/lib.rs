//! VLESS: `vless://uuid@host:port?…#name` (XTLS/Xray-core discussion #716) and Xray `vless` outbounds.

use foxy_module::link::{LinkBuilder, ShareLink};
use foxy_module::{
    Choice, Endpoint, Engine, Export, ExportKind, Field, FieldIssue, FieldKind, FormSchema,
    LatencyMethod, ModuleCaps, ModuleError, Outbound, Parsed, ProtocolModule, RawEntry, Result,
    Section, TrafficMode,
};
use foxy_xray_common::{Mux, Security, Stream, Transport, mux_section, stream_sections};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// The module's data document (schema version 1).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Vless {
    pub host: String,
    pub port: u16,
    /// UUID, or any 1–30 character string Xray maps to a UUID.
    pub id: String,
    #[serde(default)]
    pub flow: String,
    #[serde(default = "none")]
    pub encryption: String,
    #[serde(default)]
    pub stream: Stream,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mux: Option<Mux>,
}

fn none() -> String {
    "none".into()
}

pub struct VlessModule;

impl Vless {
    fn from_link(link: &str) -> Result<(Self, Option<String>)> {
        let l = ShareLink::parse(link)?;
        let v = Self {
            port: l.require_port()?,
            id: l.user.clone(),
            flow: l.get("flow").unwrap_or_default().into(),
            encryption: l.get("encryption").unwrap_or("none").into(),
            stream: Stream::from_link(&l)?,
            mux: Mux::from_link(&l)?,
            host: l.host.clone(),
        };
        Ok((v, l.fragment))
    }

    fn from_xray(o: &Value) -> Result<Self> {
        let s = &o["settings"];
        // Older configs nest the server in `vnext[0].users[0]`; newer ones put the fields on `settings`.
        let (server, user) = match s.get("vnext").and_then(|v| v.get(0)) {
            Some(server) => (
                server,
                server
                    .get("users")
                    .and_then(|u| u.get(0))
                    .unwrap_or(&Value::Null),
            ),
            None => (s, s),
        };
        let host = server["address"]
            .as_str()
            .ok_or_else(|| ModuleError::invalid("host", "missing"))?;
        let port = server["port"].as_u64().and_then(|p| u16::try_from(p).ok());
        Ok(Self {
            host: host.into(),
            port: port.ok_or_else(|| ModuleError::invalid("port", "missing or out of range"))?,
            id: user["id"]
                .as_str()
                .ok_or_else(|| ModuleError::invalid("id", "missing"))?
                .into(),
            flow: user["flow"].as_str().unwrap_or_default().into(),
            encryption: user["encryption"].as_str().unwrap_or("none").into(),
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
        if !is_uuid(&self.id) && !(1..=30).contains(&self.id.chars().count()) {
            out.push(FieldIssue::new("/id", "error-vless-id"));
        }
        if !self.flow.is_empty() {
            let vision_ok = matches!(self.stream.transport, Transport::Tcp)
                && matches!(
                    self.stream.security,
                    Security::Tls(_) | Security::Reality(_)
                );
            if !matches!(
                self.flow.as_str(),
                "xtls-rprx-vision" | "xtls-rprx-vision-udp443"
            ) {
                out.push(FieldIssue::new("/flow", "error-choice"));
            } else if !vision_ok {
                out.push(FieldIssue::new("/flow", "error-vless-flow-transport"));
            }
        }
        self.stream.validate(&mut out);
        out
    }
}

fn link(d: &Value, name: &str) -> Result<String> {
    let v = data(d)?;
    if !v.stream.extra.is_default() {
        return Err(ModuleError::Unsupported("a share link can't carry these transport options".into()));
    }

    let b = LinkBuilder::new("vless", &v.id, &v.host, v.port)
        .param("encryption", &v.encryption)
        .param("flow", &v.flow);
    let b = v.stream.to_link(b);
    Ok(Mux::to_link(&v.mux, b).build(name))
}

fn is_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| {
            if [8, 13, 18, 23].contains(&i) {
                *c == b'-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
}

fn data(v: &Value) -> Result<Vless> {
    serde_json::from_value(v.clone()).map_err(|e| ModuleError::invalid("data", e.to_string()))
}

impl ProtocolModule for VlessModule {
    fn id(&self) -> &'static str {
        "vless"
    }

    fn label(&self) -> &'static str {
        "protocol-vless"
    }

    fn parse(&self, raw: RawEntry<'_>) -> Option<Result<Parsed>> {
        let parsed = match raw {
            RawEntry::Link(l) if l.get(..8)?.eq_ignore_ascii_case("vless://") => {
                Vless::from_link(l)
            }
            RawEntry::Usub { protocol: "vless", config } => Vless::from_usub(config).map(|x| (x, None)),
            RawEntry::XrayOutbound(o) if o["protocol"] == "vless" => {
                Vless::from_xray(o).map(|v| (v, None))
            }
            _ => return None,
        };
        Some(parsed.map(|(v, name)| Parsed {
            name,
            data: serde_json::to_value(v).expect("serialisable"),
            notes: Vec::new(),
        }))
    }

    fn endpoint(&self, d: &Value) -> Result<Endpoint> {
        let v = data(d)?;
        Ok(Endpoint {
            host: v.host,
            port: v.port,
        })
    }

    fn credential(&self, d: &Value) -> Result<String> {
        Ok(data(d)?.id)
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
        serde_json::to_value(Vless {
            host: String::new(),
            port: 443,
            id: String::new(),
            flow: String::new(),
            encryption: none(),
            stream: Stream::default(),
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
                Field::new("/id", "field-uuid", FieldKind::Secret)
                    .required()
                    .generate(foxy_module::Generate::Uuid),
                Field::new(
                    "/flow",
                    "field-flow",
                    FieldKind::Choice(vec![
                        Choice {
                            value: "",
                            label: "flow-none",
                        },
                        Choice {
                            value: "xtls-rprx-vision",
                            label: "flow-vision",
                        },
                        Choice {
                            value: "xtls-rprx-vision-udp443",
                            label: "flow-vision-udp443",
                        },
                    ]),
                ),
                Field::new(
                    "/encryption",
                    "field-vless-encryption",
                    FieldKind::Text {
                        pattern: None,
                        max_len: Some(4096),
                    },
                ),
            ],
        )];
        sections.extend(stream_sections());
        sections.push(mux_section());
        FormSchema { sections }
    }

    fn validate(&self, d: &Value) -> Vec<FieldIssue> {
        match data(d) {
            Ok(v) => v.validate(),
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
        let v = data(d)?;
        let mut user = json!({ "id": v.id, "encryption": v.encryption });
        if !v.flow.is_empty() {
            user["flow"] = v.flow.into();
        }
        let mut o = json!({
            "protocol": "vless",
            "settings": { "vnext": [{ "address": v.host, "port": v.port, "users": [user] }] },
            "streamSettings": v.stream.to_xray(),
        });
        if let Some(m) = &v.mux {
            o["mux"] = m.to_xray();
        }
        Ok(Outbound::Xray(v.stream.outbound(o)))
    }

    fn outbound_sing_box(&self, d: &Value) -> Result<Option<Value>> {
        let v = data(d)?;
        // VLESS encryption and flows other than Vision are Xray's alone
        if v.encryption != "none" || !(v.flow.is_empty() || v.flow == "xtls-rprx-vision") {
            return Ok(None);
        }
        if !Mux::sing_box_compatible(&v.mux) {
            return Ok(None);
        }
        let Some(stream) = v.stream.to_sing_box() else { return Ok(None) };
        let mut o = json!({ "type": "vless", "server": v.host, "server_port": v.port, "uuid": v.id, "packet_encoding": "xudp" });
        if !v.flow.is_empty() {
            o["flow"] = v.flow.clone().into();
        };
        stream.apply(&mut o);
        Ok(Some(o))
    }
}

#[cfg(test)]
mod tests;

impl Vless {
    /// USUB `Vless`.
    fn from_usub(v: &Value) -> Result<Self> {
        let mut c = foxy_module::usub::Cfg::new(v);
        let mut x = Self {
            host: c.need("address")?,
            port: c.port("port")?,
            id: c.need("id")?,
            flow: c.str("flow"),
            encryption: c.opt_str("encryption").unwrap_or_else(none),
            stream: Stream::from_usub(c.msg("stream"))?,
            mux: Mux::from_usub(c.msg("mux"))?,
        };
        foxy_xray_common::usub::target_strategy(&mut c, &mut x.stream)?;
        c.finish()?;
        Ok(x)
    }
}
