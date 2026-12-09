//! TUIC v5: `tuic://uuid:password@host:port?congestion_control=&alpn=&sni=&udp_relay_mode=&allow_insecure=#name`.
//! No canonical spec; field names follow sing-box and mihomo. Runs on sing-box.

use foxy_module::link::{LinkBuilder, ShareLink};
use foxy_module::{
    Choice, Endpoint, Engine, Export, ExportKind, Field, FieldIssue, FieldKind, FormSchema,
    LatencyMethod, ModuleCaps, ModuleError, Outbound, Parsed, ProtocolModule, RawEntry, Result,
    Section, TrafficMode,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// The module's data document (schema version 1).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Tuic {
    pub host: String,
    pub port: u16,
    pub uuid: String,
    pub password: String,
    /// `cubic`, `new_reno` or `bbr`.
    #[serde(default = "cubic")]
    pub congestion_control: String,
    /// `native` or `quic`.
    #[serde(default = "native")]
    pub udp_relay_mode: String,
    #[serde(default)]
    pub sni: String,
    #[serde(default = "h3")]
    pub alpn: Vec<String>,
    #[serde(default)]
    pub insecure: bool,
    #[serde(default)]
    pub zero_rtt: bool,
    /// Seconds; `None` = 10.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heartbeat: Option<u32>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub disable_sni: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub udp_over_stream: bool,
    /// Extra CA (PEM) for a private CA.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ca: String,
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn cubic() -> String {
    "cubic".into()
}
fn native() -> String {
    "native".into()
}
fn h3() -> Vec<String> {
    vec!["h3".into()]
}

pub struct TuicModule;

const CONGESTION: &[(&str, &str)] = &[
    ("cubic", "cc-cubic"),
    ("new_reno", "cc-new-reno"),
    ("bbr", "cc-bbr"),
];
const RELAY: &[(&str, &str)] = &[("native", "udp-relay-native"), ("quic", "udp-relay-quic")];

impl Tuic {
    fn from_link(link: &str) -> Result<(Self, Option<String>)> {
        let l = ShareLink::parse(link)?;
        let alpn: Vec<String> = l
            .get("alpn")
            .map(|a| a.split(',').map(|s| s.trim().to_string()).collect())
            .unwrap_or_else(h3);
        let t = Self {
            heartbeat: None,
            disable_sni: false,
            udp_over_stream: false,
            ca: String::new(),
            host: l.host.clone(),
            port: l.require_port()?,
            uuid: l.user.clone(),
            password: l
                .password
                .clone()
                .ok_or_else(|| ModuleError::invalid("password", "missing"))?,
            congestion_control: l
                .get("congestion_control")
                .or(l.get("congestion"))
                .unwrap_or("cubic")
                .replace("newreno", "new_reno"),
            udp_relay_mode: l.get("udp_relay_mode").unwrap_or("native").into(),
            sni: l.get("sni").unwrap_or_default().into(),
            alpn,
            insecure: matches!(
                l.get("allow_insecure").or(l.get("insecure")),
                Some("1" | "true")
            ),
            zero_rtt: matches!(
                l.get("reduce_rtt").or(l.get("zero_rtt_handshake")),
                Some("1" | "true")
            ),
        };
        Ok((t, l.fragment))
    }

    fn validate(&self) -> Vec<FieldIssue> {
        let mut out = Vec::new();
        if self.host.trim().is_empty() {
            out.push(FieldIssue::new("/host", "error-required"));
        }
        if self.port == 0 {
            out.push(FieldIssue::new("/port", "error-port"));
        }
        if self.uuid.len() != 36 {
            out.push(FieldIssue::new("/uuid", "error-uuid"));
        }
        if self.password.is_empty() {
            out.push(FieldIssue::new("/password", "error-required"));
        }
        if !CONGESTION
            .iter()
            .any(|(c, _)| *c == self.congestion_control)
        {
            out.push(FieldIssue::new("/congestion_control", "error-choice"));
        }
        if !RELAY.iter().any(|(c, _)| *c == self.udp_relay_mode) {
            out.push(FieldIssue::new("/udp_relay_mode", "error-choice"));
        }
        out
    }
}

fn data(v: &Value) -> Result<Tuic> {
    serde_json::from_value(v.clone()).map_err(|e| ModuleError::invalid("data", e.to_string()))
}

fn choice(list: &[(&'static str, &'static str)]) -> FieldKind {
    FieldKind::Choice(
        list.iter()
            .map(|&(value, label)| Choice { value, label })
            .collect(),
    )
}

impl ProtocolModule for TuicModule {
    fn id(&self) -> &'static str {
        "tuic"
    }

    fn label(&self) -> &'static str {
        "protocol-tuic"
    }

    fn parse(&self, raw: RawEntry<'_>) -> Option<Result<Parsed>> {
        if let RawEntry::Usub { protocol: "tuic", config } = raw {
            return Some(Tuic::from_usub(config).map(|x| Parsed {
                name: None,
                data: serde_json::to_value(x).expect("serialisable"),
                notes: Vec::new(),
            }));
        }
        let RawEntry::Link(l) = raw else { return None };
        if !l.get(..7)?.eq_ignore_ascii_case("tuic://") {
            return None;
        }
        Some(Tuic::from_link(l).map(|(t, name)| Parsed {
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
        Ok(data(d)?.uuid)
    }

    fn exports(&self) -> &'static [ExportKind] {
        &[ExportKind::Link]
    }

    fn export(&self, kind: ExportKind, d: &Value, name: &str) -> Result<Export> {
        {
            let t = data(d)?;
            if t.heartbeat.is_some() || t.disable_sni || t.udp_over_stream || !t.ca.is_empty() {
                return Err(ModuleError::Unsupported("a share link can't carry these options".into()));
            }
        }
        if kind != ExportKind::Link {
            return Err(ModuleError::Unsupported(format!("{kind:?} export")));
        }
        let t = data(d)?;
        // user:password in the userinfo; LinkBuilder encodes the user part, so the password goes in by hand
        let user = format!("{}:{}", t.uuid, foxy_module::link::encode(&t.password));
        let mut b = LinkBuilder::new("tuic", "", &t.host, t.port)
            .param("congestion_control", &t.congestion_control)
            .param("udp_relay_mode", &t.udp_relay_mode)
            .param("sni", &t.sni)
            .param("alpn", t.alpn.join(","));
        if t.insecure {
            b = b.param("allow_insecure", "1");
        }
        if t.zero_rtt {
            b = b.param("reduce_rtt", "1");
        }
        let text = b
            .build(name)
            .replacen("tuic://@", &format!("tuic://{user}@"), 1);
        Ok(Export {
            kind,
            text,
            file_name: None,
        })
    }

    fn template(&self) -> Value {
        json!({ "host": "", "port": 443, "uuid": "", "password": "" })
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
                        Field::new("/uuid", "field-uuid", FieldKind::Secret)
                            .required()
                            .generate(foxy_module::Generate::Uuid),
                        Field::new("/password", "field-password", FieldKind::Secret).required(),
                        Field::new(
                            "/congestion_control",
                            "field-congestion",
                            choice(CONGESTION),
                        ),
                        Field::new("/udp_relay_mode", "field-udp-relay", choice(RELAY)),
                        Field::new("/zero_rtt", "field-zero-rtt", FieldKind::Toggle),
                        Field::new("/heartbeat", "field-tuic-heartbeat", FieldKind::Integer { min: 1, max: 3600 })
                            .placeholder("ph-tuic-heartbeat"),
                        Field::new("/udp_over_stream", "field-udp-over-stream", FieldKind::Toggle),
                    ],
                ),
                Section::new(
                    "security",
                    "section-security",
                    vec![
                        Field::new("/sni", "field-sni", FieldKind::text()),
                        Field::new("/alpn", "field-alpn", FieldKind::TextList),
                        Field::new("/insecure", "field-allow-insecure", FieldKind::Toggle),
                        Field::new("/disable_sni", "field-disable-sni", FieldKind::Toggle),
                        Field::new("/ca", "field-tls-ca", FieldKind::Text { pattern: None, max_len: Some(65536) }),
                    ],
                ),
            ],
        }
    }

    fn validate(&self, d: &Value) -> Vec<FieldIssue> {
        match data(d) {
            Ok(t) => t.validate(),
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
        let t = data(d)?;
        let sni = if t.sni.is_empty() {
            t.host.clone()
        } else {
            t.sni.clone()
        };
        let mut o = json!({
            "type": "tuic",
            "server": t.host,
            "server_port": t.port,
            "uuid": t.uuid,
            "password": t.password,
            "congestion_control": t.congestion_control,
            "udp_relay_mode": t.udp_relay_mode,
            "zero_rtt_handshake": t.zero_rtt,
            "tls": { "enabled": true, "server_name": sni, "alpn": t.alpn, "insecure": t.insecure },
        });
        if let Some(h) = t.heartbeat {
            o["heartbeat"] = format!("{h}s").into();
        }
        if t.disable_sni {
            o["tls"]["disable_sni"] = true.into();
        }
        if t.udp_over_stream {
            // sing-box refuses a relay mode next to it: UDP goes over a stream instead
            o["udp_over_stream"] = true.into();
            o.as_object_mut().expect("object").remove("udp_relay_mode");
        }
        if !t.ca.is_empty() {
            o["tls"]["certificate"] = t.ca.clone().into();
        }
        Ok(Outbound::SingBox(o))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_round_trip() {
        let l = "tuic://aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee:p%40ss@203.0.113.9:443?congestion_control=bbr&alpn=h3&sni=t.example&udp_relay_mode=quic#T";
        let p = TuicModule.parse(RawEntry::Link(l)).unwrap().unwrap();
        let t = data(&p.data).unwrap();
        assert_eq!(
            (
                t.password.as_str(),
                t.congestion_control.as_str(),
                t.udp_relay_mode.as_str()
            ),
            ("p@ss", "bbr", "quic")
        );
        assert!(TuicModule.validate(&p.data).is_empty());
        let back = TuicModule
            .export(ExportKind::Link, &p.data, "T")
            .unwrap()
            .text;
        assert_eq!(
            TuicModule
                .parse(RawEntry::Link(&back))
                .unwrap()
                .unwrap()
                .data,
            p.data
        );
        let Outbound::SingBox(o) = TuicModule.outbound(&p.data).unwrap() else {
            panic!()
        };
        assert_eq!(o["tls"]["server_name"], "t.example");
    }
}

impl Tuic {
    /// USUB `Tuic` (v5).
    fn from_usub(v: &Value) -> Result<Self> {
        let mut c = foxy_module::usub::Cfg::new(v);
        let alpn = c.strs("alpn");
        let x = Self {
            host: c.need("address")?,
            port: c.port("port")?,
            uuid: c.need("uuid")?,
            password: c.need("password")?,
            congestion_control: c.opt_str("congestion_control").unwrap_or_else(cubic),
            udp_relay_mode: c.opt_str("udp_relay_mode").unwrap_or_else(native),
            sni: c.str("sni"),
            alpn: if alpn.is_empty() { h3() } else { alpn },
            insecure: c.bool("insecure"),
            zero_rtt: c.bool("zero_rtt"),
            heartbeat: Some(c.u32("heartbeat")).filter(|h| !matches!(h, 0 | 10)),
            disable_sni: c.bool("disable_sni"),
            udp_over_stream: c.bool("udp_over_stream"),
            ca: c.str("ca_pem").trim().to_string(),
        };
        c.finish()?;
        Ok(x)
    }
}
