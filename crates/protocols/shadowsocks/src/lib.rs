//! Shadowsocks: SIP002 `ss://` links (base64url `method:password` or, for 2022 ciphers, percent-encoded), legacy
//! `ss://base64(method:password@host:port)`, and Xray `shadowsocks` outbounds. SIP003 plugins can't run in Xray and
//! are refused with a reason.

use base64::Engine as _;
use foxy_module::link::{ShareLink, base64_decode, encode};
use foxy_module::{
    Choice, Endpoint, Engine, Export, ExportKind, Field, FieldIssue, FieldKind, FormSchema,
    LatencyMethod, ModuleCaps, ModuleError, Outbound, Parsed, ProtocolModule, RawEntry, Result,
    Section, TrafficMode,
};
use foxy_xray_common::doc::UsubShadowTls;
use foxy_xray_common::{Mux, Stream};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Supported ciphers and their Fluent label ids.
pub const METHODS: &[(&str, &str)] = &[
    ("2022-blake3-aes-128-gcm", "ss-method-2022-aes-128"),
    ("2022-blake3-aes-256-gcm", "ss-method-2022-aes-256"),
    ("2022-blake3-chacha20-poly1305", "ss-method-2022-chacha20"),
    ("aes-128-gcm", "ss-method-aes-128-gcm"),
    ("aes-256-gcm", "ss-method-aes-256-gcm"),
    ("chacha20-ietf-poly1305", "ss-method-chacha20"),
    ("xchacha20-ietf-poly1305", "ss-method-xchacha20"),
    ("none", "ss-method-none"),
];

/// The module's data document (schema version 1).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Shadowsocks {
    pub host: String,
    pub port: u16,
    pub method: String,
    pub password: String,
    /// UDP over TCP (`uot` in Xray).
    #[serde(default)]
    pub uot: bool,
    /// UDP-over-TCP version (`None` = 2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uot_version: Option<u32>,
    /// Xray transport and TLS (USUB `stream`); the default is plain TCP.
    #[serde(default)]
    pub stream: Stream,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mux: Option<Mux>,
    /// Carried by ShadowTLS (`host`/`port` are the ShadowTLS server's): sing-box only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shadow_tls: Option<UsubShadowTls>,
}

pub struct ShadowsocksModule;

fn normalise(method: &str) -> String {
    match method.to_ascii_lowercase().as_str() {
        "chacha20-poly1305" => "chacha20-ietf-poly1305".into(),
        "xchacha20-poly1305" => "xchacha20-ietf-poly1305".into(),
        "plain" => "none".into(),
        m => m.into(),
    }
}

impl Shadowsocks {
    fn from_link(link: &str) -> Result<(Self, Option<String>)> {
        let body = &link[5..];
        let (main, fragment) = match body.split_once('#') {
            Some((m, f)) => (
                m,
                Some(
                    percent_encoding::percent_decode_str(f)
                        .decode_utf8_lossy()
                        .into_owned(),
                ),
            ),
            None => (body, None),
        };
        // legacy form: everything before '#' (and '?') is base64
        let no_query = main.split(['?', '/']).next().unwrap_or(main);
        if !no_query.contains('@') {
            let decoded = base64_decode(no_query).and_then(|b| String::from_utf8(b).ok());
            let decoded = decoded.ok_or_else(|| ModuleError::invalid("link", "not base64"))?;
            let (cred, server) = decoded
                .rsplit_once('@')
                .ok_or_else(|| ModuleError::invalid("link", "no server"))?;
            let (method, password) = cred
                .split_once(':')
                .ok_or_else(|| ModuleError::invalid("link", "no method"))?;
            let (host, port) = server
                .rsplit_once(':')
                .ok_or_else(|| ModuleError::invalid("port", "missing"))?;
            let ss = Self {
                host: host.trim_matches(['[', ']']).into(),
                port: port
                    .parse()
                    .map_err(|_| ModuleError::invalid("port", port))?,
                method: normalise(method),
                password: password.into(),
                uot: false,
                uot_version: None,
            stream: Stream::default(),
            mux: None,
            shadow_tls: None,
            };
            return Ok((ss, fragment.filter(|f| !f.is_empty())));
        }
        let l = ShareLink::parse(link)?;
        if let Some(p) = l.get("plugin") {
            return Err(ModuleError::Unsupported(format!(
                "SIP003 plugin {}",
                p.split(';').next().unwrap_or(p)
            )));
        }
        let (method, password) = match &l.password {
            Some(p) => (l.user.clone(), p.clone()),
            None => {
                let decoded = base64_decode(&l.user).and_then(|b| String::from_utf8(b).ok());
                let decoded =
                    decoded.ok_or_else(|| ModuleError::invalid("userinfo", "not base64"))?;
                let (m, p) = decoded
                    .split_once(':')
                    .ok_or_else(|| ModuleError::invalid("userinfo", "no method"))?;
                (m.to_string(), p.to_string())
            }
        };
        let ss = Self {
            host: l.host.clone(),
            port: l.require_port()?,
            method: normalise(&method),
            password,
            uot: matches!(l.get("uot"), Some("1" | "true")),
            uot_version: None,
            stream: Stream::default(),
            mux: None,
            shadow_tls: None,
        };
        Ok((ss, l.fragment))
    }

    fn from_xray(o: &Value) -> Result<Self> {
        let s = &o["settings"];
        let server = s.get("servers").and_then(|v| v.get(0)).unwrap_or(s);
        let port = server["port"].as_u64().and_then(|p| u16::try_from(p).ok());
        let str_of = |k: &str| {
            server[k]
                .as_str()
                .ok_or_else(|| ModuleError::invalid(k, "missing"))
        };
        Ok(Self {
            host: str_of("address")?.into(),
            port: port.ok_or_else(|| ModuleError::invalid("port", "missing or out of range"))?,
            method: normalise(str_of("method")?),
            password: str_of("password")?.into(),
            uot: server["uot"].as_bool().unwrap_or(false),
            uot_version: server["UoTVersion"].as_u64().filter(|v| *v == 1).map(|_| 1),
            stream: Stream::from_xray_outbound(o)?,
            mux: Mux::from_xray(o.get("mux")),
            shadow_tls: None,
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
        if !METHODS.iter().any(|(m, _)| *m == self.method) {
            out.push(FieldIssue::new("/method", "error-choice"));
        }
        if self.method.starts_with("2022-") {
            let want = if self.method.contains("128") { 16 } else { 32 };
            let ok = self
                .password
                .split(':')
                .all(|k| base64_decode(k).is_some_and(|b| b.len() == want));
            if !ok {
                out.push(FieldIssue::new("/password", "error-ss2022-key"));
            }
        } else if self.password.is_empty() && self.method != "none" {
            out.push(FieldIssue::new("/password", "error-required"));
        }
        self.stream.validate(&mut out);
        if self.shadow_tls.is_some() && !self.stream.is_plain() {
            out.push(FieldIssue::new("/stream/transport/type", "error-shadow-tls-stream"));
        }
        out
    }
}

fn data(v: &Value) -> Result<Shadowsocks> {
    serde_json::from_value(v.clone()).map_err(|e| ModuleError::invalid("data", e.to_string()))
}

/// SIP002: base64url userinfo, except 2022 ciphers whose keys are base64 already (percent-encoded `method:password`).
fn link(d: &Value, name: &str) -> Result<String> {
    let s = data(d)?;
    let user = if s.method.starts_with("2022-") {
        format!("{}:{}", encode(&s.method), encode(&s.password))
    } else {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(format!("{}:{}", s.method, s.password))
    };
    let host = if s.host.contains(':') {
        format!("[{}]", s.host)
    } else {
        s.host.clone()
    };
    let mut out = format!("ss://{user}@{host}:{}", s.port);
    if s.uot {
        out += "?uot=1";
    }
    if !name.is_empty() {
        out += &format!("#{}", encode(name));
    }
    Ok(out)
}

impl ProtocolModule for ShadowsocksModule {
    fn id(&self) -> &'static str {
        "shadowsocks"
    }

    fn label(&self) -> &'static str {
        "protocol-shadowsocks"
    }

    fn parse(&self, raw: RawEntry<'_>) -> Option<Result<Parsed>> {
        let parsed = match raw {
            RawEntry::Link(l) if l.get(..5)?.eq_ignore_ascii_case("ss://") => {
                Shadowsocks::from_link(l)
            }
            RawEntry::Usub { protocol: "shadowsocks", config } => Shadowsocks::from_usub(config).map(|x| (x, None)),
            RawEntry::XrayOutbound(o) if o["protocol"] == "shadowsocks" => {
                Shadowsocks::from_xray(o).map(|s| (s, None))
            }
            _ => return None,
        };
        Some(parsed.map(|(s, name)| Parsed {
            name,
            data: serde_json::to_value(s).expect("serialisable"),
            notes: Vec::new(),
        }))
    }

    fn endpoint(&self, d: &Value) -> Result<Endpoint> {
        let s = data(d)?;
        Ok(Endpoint {
            host: s.host,
            port: s.port,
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
        let s = data(d)?;
        if s.shadow_tls.is_some() || !s.stream.is_plain() || s.mux.is_some() || s.uot_version.is_some() {
            return Err(ModuleError::Unsupported("a share link can't carry these options".into()));
        }
        Ok(Export {
            kind,
            text: link(d, name)?,
            file_name: None,
        })
    }

    fn template(&self) -> Value {
        let s = Shadowsocks {
            host: String::new(),
            port: 8388,
            method: "2022-blake3-aes-128-gcm".into(),
            password: String::new(),
            uot: false,
            uot_version: None,
            stream: Stream::default(),
            mux: None,
            shadow_tls: None,
        };
        serde_json::to_value(s).expect("serialisable")
    }

    fn form(&self) -> FormSchema {
        let methods = METHODS
            .iter()
            .map(|&(value, label)| Choice { value, label })
            .collect();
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
                    Field::new("/method", "field-ss-method", FieldKind::Choice(methods)).required(),
                    Field::new("/password", "field-password", FieldKind::Secret).required(),
                    Field::new("/uot", "field-ss-uot", FieldKind::Toggle),
                    Field::new(
                        "/uot_version",
                        "field-uot-version",
                        FieldKind::Choice(vec![Choice { value: "1", label: "uot-version-1" }, Choice { value: "2", label: "uot-version-2" }]),
                    )
                    .when("/uot", &["true"])
                    .placeholder("ph-uot-version"),
                ],
            )];
        sections.extend(foxy_xray_common::stream_sections());
        sections.push(foxy_xray_common::mux_section());
        sections.push(foxy_xray_common::doc::shadow_tls_section());
        FormSchema { sections }
    }

    fn validate(&self, d: &Value) -> Vec<FieldIssue> {
        match data(d) {
            Ok(s) => s.validate(),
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
        let s = data(d)?;
        if let Some(st) = &s.shadow_tls {
            // Xray has no ShadowTLS: the server is sing-box's, with the carrier as its own outbound
            if s.uot {
                return Err(ModuleError::Unsupported("UDP over TCP with ShadowTLS".into()));
            }
            let mut o = json!({ "type": "shadowsocks", "server": s.host, "server_port": s.port, "method": s.method,
                                "password": s.password });
            o["carrier"] = st.sing_box(&s.host, s.port)?;
            return Ok(Outbound::SingBox(o));
        }
        let mut server = json!({ "address": s.host, "port": s.port, "method": s.method, "password": s.password });
        if s.uot {
            server["uot"] = true.into();
            if let Some(v) = s.uot_version {
                server["UoTVersion"] = v.into();
            }
        }
        let mut o = json!({ "protocol": "shadowsocks", "settings": { "servers": [server] } });
        if !s.stream.is_plain() {
            o["streamSettings"] = s.stream.to_xray();
        }
        if let Some(m) = &s.mux {
            o["mux"] = m.to_xray();
        }
        Ok(Outbound::Xray(s.stream.outbound(o)))
    }

    fn outbound_sing_box(&self, d: &Value) -> Result<Option<Value>> {
        let s = data(d)?;
        // Xray's UDP-over-TCP isn't mapped exactly: such servers stay on Xray; ShadowTLS is `outbound`'s
        if s.uot || s.shadow_tls.is_some() || !s.stream.is_plain() || s.mux.is_some() {
            return Ok(None);
        }
        Ok(Some(json!({ "type": "shadowsocks", "server": s.host, "server_port": s.port, "method": s.method,
            "password": s.password })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(l: &str) -> Parsed {
        ShadowsocksModule.parse(RawEntry::Link(l)).unwrap().unwrap()
    }

    #[test]
    fn sip002_legacy_and_2022() {
        // base64url("aes-256-gcm:pass")
        let p = parse("ss://YWVzLTI1Ni1nY206cGFzcw@203.0.113.9:8388#A%20B");
        assert_eq!(data(&p.data).unwrap().method, "aes-256-gcm");
        assert_eq!(p.name.as_deref(), Some("A B"));
        // legacy: base64("chacha20-poly1305:pw@h.example:443")
        let legacy = format!(
            "ss://{}#L",
            base64::engine::general_purpose::STANDARD.encode("chacha20-poly1305:pw@h.example:443")
        );
        let l = data(&parse(&legacy).data).unwrap();
        assert_eq!(
            (l.method.as_str(), l.host.as_str(), l.port),
            ("chacha20-ietf-poly1305", "h.example", 443)
        );
        let key = base64::engine::general_purpose::STANDARD.encode([7u8; 16]);
        let ss22 = format!("ss://2022-blake3-aes-128-gcm:{}@h:1#x", encode(&key));
        let d = parse(&ss22).data;
        assert!(ShadowsocksModule.validate(&d).is_empty());
        for doc in [p.data, d] {
            let back = ShadowsocksModule
                .export(ExportKind::Link, &doc, "n")
                .unwrap()
                .text;
            assert_eq!(parse(&back).data, doc);
        }
    }

    #[test]
    fn plugin_refused_and_bad_key_flagged() {
        let r = ShadowsocksModule
            .parse(RawEntry::Link(
                "ss://YWVzLTI1Ni1nY206cGFzcw@h:1/?plugin=v2ray-plugin%3Bpath%3D%2F",
            ))
            .unwrap();
        assert!(matches!(r, Err(ModuleError::Unsupported(_))));
        let d = parse("ss://2022-blake3-aes-256-gcm:short@h:1").data;
        assert_eq!(
            ShadowsocksModule.validate(&d),
            vec![FieldIssue::new("/password", "error-ss2022-key")]
        );
    }
}

impl Shadowsocks {
    /// USUB `Shadowsocks`.
    fn from_usub(v: &Value) -> Result<Self> {
        let mut c = foxy_module::usub::Cfg::new(v);
        let mut x = Self {
            host: c.need("address")?,
            port: c.port("port")?,
            method: c.need("method")?,
            password: c.need("password")?,
            uot: c.bool("uot"),
            uot_version: match c.u32("uot_version") {
                0 | 2 => None,
                1 => Some(1),
                n => return Err(ModuleError::invalid("uot_version", &n.to_string())),
            },
            stream: Stream::from_usub(c.msg("stream"))?,
            mux: Mux::from_usub(c.msg("mux"))?,
            shadow_tls: c.raw("shadow_tls").map(|v| foxy_xray_common::doc::from_usub(&v)).transpose()?,
        };
        foxy_xray_common::usub::target_strategy(&mut c, &mut x.stream)?;
        if x.shadow_tls.is_some() {
            let mut basic = x.stream.clone();
            basic.extra.target_strategy.clear();
            if !basic.is_plain() {
                return Err(ModuleError::invalid("shadow_tls", "with stream"));
            }
            if x.mux.is_some() || !x.stream.is_plain() {
                return Err(ModuleError::Unsupported(
                    "ShadowTLS with mux or target_strategy (ShadowTLS runs on sing-box, which has neither)".into(),
                ));
            }
        }
        c.finish()?;
        Ok(x)
    }
}
