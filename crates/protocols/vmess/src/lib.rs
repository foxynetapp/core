//! VMess: `vmess://` = base64 of the v2rayN JSON (`v, ps, add, port, id, aid, scy, net, type, host, path, tls, sni,
//! alpn, fp`), and Xray `vmess` outbounds. Legacy alterId > 0 (MD5 auth) is gone from Xray and is refused.
//! `mux` and `mptcp` have no v2rayN key; Foxy writes its own so a link round-trips.

use base64::Engine as _;
use foxy_module::link::base64_decode;
use foxy_module::{
    Choice, Endpoint, Engine, Export, ExportKind, Field, FieldIssue, FieldKind, FormSchema,
    LatencyMethod, ModuleCaps, ModuleError, Outbound, Parsed, ProtocolModule, RawEntry, Result,
    Section, TrafficMode,
};
use foxy_xray_common::{Mux, Security, Stream, Transport, mux_section, stream_sections};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

/// The module's data document (schema version 1).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Vmess {
    pub host: String,
    pub port: u16,
    pub id: String,
    /// `auto`, `aes-128-gcm`, `chacha20-poly1305`, `none`, `zero`.
    #[serde(default = "auto")]
    pub security: String,
    #[serde(default)]
    pub stream: Stream,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mux: Option<Mux>,
    /// VMess experiments (`AuthenticatedLength|NoTerminationSignal`); Xray only.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub experiments: String,
    /// Legacy MD5 header (`alterId` > 0): only sing-box still runs it.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub alter_id: u16,
}

fn is_zero(n: &u16) -> bool {
    *n == 0
}

fn auto() -> String {
    "auto".into()
}

const CIPHERS: &[(&str, &str)] = &[
    ("auto", "vmess-cipher-auto"),
    ("aes-128-gcm", "vmess-cipher-aes-128-gcm"),
    ("chacha20-poly1305", "vmess-cipher-chacha20"),
    ("none", "vmess-cipher-none"),
    ("zero", "vmess-cipher-zero"),
];

pub struct VmessModule;

fn text(v: &Value, k: &str) -> String {
    match &v[k] {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        _ => String::new(),
    }
}

impl Vmess {
    fn from_link(link: &str) -> Result<(Self, Option<String>)> {
        let b =
            base64_decode(&link[8..]).ok_or_else(|| ModuleError::invalid("link", "not base64"))?;
        let j: Value =
            serde_json::from_slice(&b).map_err(|e| ModuleError::invalid("link", e.to_string()))?;
        let alter_id = match text(&j, "aid").as_str() {
            "" => 0,
            a => a.parse::<u16>().map_err(|_| ModuleError::invalid("aid", a))?,
        };
        let net = match text(&j, "net").as_str() {
            "" => "tcp".to_string(),
            n => n.to_string(),
        };
        if net == "tcp" && !matches!(text(&j, "type").as_str(), "" | "none") {
            return Err(ModuleError::Unsupported(format!(
                "raw header type {}",
                text(&j, "type")
            )));
        }
        let (host, path) = (text(&j, "host"), text(&j, "path"));
        let mut s = json!({ "network": net });
        match net.as_str() {
            "ws" => s["wsSettings"] = json!({ "path": path, "host": host }),
            "httpupgrade" => s["httpupgradeSettings"] = json!({ "path": path, "host": host }),
            "grpc" => {
                s["grpcSettings"] = json!({ "serviceName": path, "authority": host, "multiMode": text(&j, "type") == "multi" })
            }
            "xhttp" | "splithttp" => {
                let mode = text(&j, "type");
                s["xhttpSettings"] = json!({ "path": path, "host": host, "mode": if mode.is_empty() || mode == "none" { "auto".into() } else { mode } });
                if let Some(extra) = j.get("extra") {
                    s["xhttpSettings"]["extra"] = extra.clone();
                }
            }
            _ => {}
        }
        if text(&j, "tls") == "tls" {
            s["security"] = "tls".into();
            let sni = text(&j, "sni");
            s["tlsSettings"] = json!({ "serverName": if sni.is_empty() { host.clone() } else { sni }, "fingerprint": text(&j, "fp"),
                                       "alpn": text(&j, "alpn"), "allowInsecure": matches!(text(&j, "allowInsecure").as_str(), "1" | "true") });
        }
        let mut so = serde_json::Map::new();
        if text(&j, "mptcp") == "1" {
            so.insert("tcpMptcp".into(), true.into());
        }
        if text(&j, "tfo") == "1" {
            so.insert("tcpFastOpen".into(), true.into());
        }
        if foxy_xray_common::DOMAIN_STRATEGIES[1..].contains(&text(&j, "ds").as_str()) {
            so.insert("domainStrategy".into(), text(&j, "ds").into());
        }
        if let Ok(k) = text(&j, "ka").parse::<u32>() {
            so.insert("tcpKeepAliveIdle".into(), k.into());
        }
        if !so.is_empty() {
            s["sockopt"] = so.into();
        }
        let port = text(&j, "port")
            .parse()
            .map_err(|_| ModuleError::invalid("port", text(&j, "port")))?;
        let v = Self {
            experiments: String::new(),
            alter_id,
            host: text(&j, "add"),
            port,
            id: text(&j, "id"),
            security: match text(&j, "scy").as_str() {
                "" => auto(),
                c => c.into(),
            },
            stream: Stream::from_xray(Some(&s))?,
            mux: Mux::from_xray(j.get("mux")),
        };
        let name = text(&j, "ps");
        Ok((v, Some(name).filter(|n| !n.is_empty())))
    }

    fn from_xray(o: &Value) -> Result<Self> {
        let s = &o["settings"];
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
        if user["alterId"].as_u64().unwrap_or(0) > 0 {
            return Err(ModuleError::Unsupported(
                "alterId > 0 (legacy VMess auth)".into(),
            ));
        }
        let port = server["port"].as_u64().and_then(|p| u16::try_from(p).ok());
        Ok(Self {
            experiments: user["experiments"].as_str().unwrap_or_default().into(),
            host: server["address"]
                .as_str()
                .ok_or_else(|| ModuleError::invalid("host", "missing"))?
                .into(),
            port: port.ok_or_else(|| ModuleError::invalid("port", "missing or out of range"))?,
            id: user["id"]
                .as_str()
                .ok_or_else(|| ModuleError::invalid("id", "missing"))?
                .into(),
            security: user["security"].as_str().unwrap_or("auto").into(),
            alter_id: user["alterId"].as_u64().and_then(|a| u16::try_from(a).ok()).unwrap_or(0),
            stream: Stream::from_xray_outbound(o)?,
            mux: Mux::from_xray(o.get("mux")),
        })
    }

    fn to_v2rayn(&self, name: &str) -> Result<Value> {
        let mut j = Map::new();
        let mut put = |k: &str, v: String| {
            j.insert(k.into(), v.into());
        };
        put("v", "2".into());
        put("ps", name.into());
        put("add", self.host.clone());
        put("port", self.port.to_string());
        put("id", self.id.clone());
        put("aid", self.alter_id.to_string());
        put("scy", self.security.clone());
        let (net, kind, host, path) = match &self.stream.transport {
            Transport::Tcp => ("tcp", "none".to_string(), String::new(), String::new()),
            Transport::Ws { path, host } => ("ws", "none".into(), host.clone(), path.clone()),
            Transport::HttpUpgrade { path, host } => {
                ("httpupgrade", "none".into(), host.clone(), path.clone())
            }
            Transport::Grpc {
                service_name,
                authority,
                multi_mode,
            } => (
                "grpc",
                if *multi_mode { "multi" } else { "gun" }.into(),
                authority.clone(),
                service_name.clone(),
            ),
            Transport::Xhttp(x) => ("xhttp", x.mode.clone(), x.host.clone(), x.path.clone()),
        };
        put("net", net.into());
        put("type", kind);
        put("host", host);
        put("path", path);
        match &self.stream.security {
            Security::None => put("tls", String::new()),
            Security::Tls(t) => {
                put("tls", "tls".into());
                put("sni", t.sni.clone());
                put("fp", t.fingerprint.clone());
                put("alpn", t.alpn.join(","));
                if t.allow_insecure {
                    put("allowInsecure", "1".into());
                }
                if !t.pinned_sha256.is_empty() {
                    return Err(ModuleError::Unsupported(
                        "pinned certificates in a vmess:// link".into(),
                    ));
                }
            }
            Security::Reality(_) => {
                return Err(ModuleError::Unsupported(
                    "REALITY in a vmess:// link".into(),
                ));
            }
        }
        let so = &self.stream.sockopt;
        if so.mptcp {
            put("mptcp", "1".into());
        }
        if so.tcp_fast_open {
            put("tfo", "1".into());
        }
        if !so.domain_strategy.is_empty() {
            put("ds", so.domain_strategy.clone());
        }
        if let Some(k) = so.keep_alive {
            put("ka", k.to_string());
        }
        if let Transport::Xhttp(_) = &self.stream.transport {
            if let Some(extra) = self.stream.to_xray()["xhttpSettings"].get("extra") {
                j.insert("extra".into(), extra.clone());
            }
        }
        if let Some(m) = &self.mux {
            j.insert("mux".into(), m.to_xray());
        }
        Ok(Value::Object(j))
    }

    fn validate(&self) -> Vec<FieldIssue> {
        let mut out = Vec::new();
        if self.host.trim().is_empty() {
            out.push(FieldIssue::new("/host", "error-required"));
        }
        if self.port == 0 {
            out.push(FieldIssue::new("/port", "error-port"));
        }
        if self.id.is_empty() {
            out.push(FieldIssue::new("/id", "error-required"));
        }
        if !CIPHERS.iter().any(|(c, _)| *c == self.security) {
            out.push(FieldIssue::new("/security", "error-choice"));
        }
        self.stream.validate(&mut out);
        out
    }
}

fn data(v: &Value) -> Result<Vmess> {
    serde_json::from_value(v.clone()).map_err(|e| ModuleError::invalid("data", e.to_string()))
}

impl ProtocolModule for VmessModule {
    fn id(&self) -> &'static str {
        "vmess"
    }

    fn label(&self) -> &'static str {
        "protocol-vmess"
    }

    fn parse(&self, raw: RawEntry<'_>) -> Option<Result<Parsed>> {
        let parsed = match raw {
            RawEntry::Link(l) if l.get(..8)?.eq_ignore_ascii_case("vmess://") => {
                Vmess::from_link(l)
            }
            RawEntry::Usub { protocol: "vmess", config } => Vmess::from_usub(config).map(|x| (x, None)),
            RawEntry::XrayOutbound(o) if o["protocol"] == "vmess" => {
                Vmess::from_xray(o).map(|v| (v, None))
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
        let v = data(d)?;
        if !v.stream.extra.is_default() || !v.experiments.is_empty() {
            return Err(ModuleError::Unsupported("a share link can't carry these options".into()));
        }
        let j = v.to_v2rayn(name)?;
        let text = format!(
            "vmess://{}",
            base64::engine::general_purpose::STANDARD.encode(j.to_string())
        );
        Ok(Export {
            kind,
            text,
            file_name: None,
        })
    }

    fn template(&self) -> Value {
        let v = Vmess {
            experiments: String::new(),
            alter_id: 0,
            host: String::new(),
            port: 443,
            id: String::new(),
            security: auto(),
            stream: Stream::default(),
            mux: None,
        };
        serde_json::to_value(v).expect("serialisable")
    }

    fn form(&self) -> FormSchema {
        let ciphers = CIPHERS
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
                Field::new("/id", "field-uuid", FieldKind::Secret)
                    .required()
                    .generate(foxy_module::Generate::Uuid),
                Field::new(
                    "/security",
                    "field-vmess-cipher",
                    FieldKind::Choice(ciphers),
                ),
                Field::new("/experiments", "field-vmess-experiments", FieldKind::Text { pattern: None, max_len: Some(128) })
                    .hint("hint-vmess-experiments"),
                Field::new("/alter_id", "field-vmess-alter-id", FieldKind::Integer { min: 0, max: 65535 })
                    .hint("hint-vmess-alter-id")
                    .placeholder("ph-zero"),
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
        if v.alter_id > 0 {
            // Xray dropped the MD5 header: sing-box runs it, when the rest converts
            return self.outbound_sing_box(d)?.map(Outbound::SingBox).ok_or_else(|| {
                ModuleError::Unsupported("legacy alterId together with Xray-only options (no engine here does both)".into())
            });
        }
        let mut o = json!({
            "protocol": "vmess",
            "settings": { "vnext": [{ "address": v.host, "port": v.port, "users": [if v.experiments.is_empty() {
                json!({ "id": v.id, "security": v.security })
            } else {
                json!({ "id": v.id, "security": v.security, "experiments": v.experiments })
            }] }] },
            "streamSettings": v.stream.to_xray(),
        });
        if let Some(m) = &v.mux {
            o["mux"] = m.to_xray();
        }
        Ok(Outbound::Xray(v.stream.outbound(o)))
    }

    fn outbound_sing_box(&self, d: &Value) -> Result<Option<Value>> {
        let v = data(d)?;
        if !Mux::sing_box_compatible(&v.mux) || !v.experiments.is_empty() {
            return Ok(None);
        }
        let Some(stream) = v.stream.to_sing_box() else { return Ok(None) };
        let mut o = json!({ "type": "vmess", "server": v.host, "server_port": v.port, "uuid": v.id,
            "security": if v.security.is_empty() { "auto".to_string() } else { v.security.clone() }, "alter_id": v.alter_id,
            "packet_encoding": "xudp" });
        stream.apply(&mut o);
        Ok(Some(o))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link(j: Value) -> String {
        format!(
            "vmess://{}",
            base64::engine::general_purpose::STANDARD.encode(j.to_string())
        )
    }

    #[test]
    fn v2rayn_json_round_trip() {
        let l = link(
            json!({ "v": "2", "ps": "JP 1", "add": "203.0.113.3", "port": 443, "id": "11111111-2222-3333-4444-555555555555",
                             "aid": "0", "scy": "auto", "net": "ws", "type": "none", "host": "cdn.example", "path": "/v",
                             "tls": "tls", "sni": "", "fp": "chrome" }),
        );
        let p = VmessModule.parse(RawEntry::Link(&l)).unwrap().unwrap();
        assert_eq!(p.name.as_deref(), Some("JP 1"));
        let v = data(&p.data).unwrap();
        let Security::Tls(t) = &v.stream.security else {
            panic!()
        };
        assert_eq!(t.sni, "cdn.example", "SNI falls back to the host header");
        assert!(VmessModule.validate(&p.data).is_empty());
        let back = VmessModule
            .export(ExportKind::Link, &p.data, "JP 1")
            .unwrap()
            .text;
        assert_eq!(
            VmessModule
                .parse(RawEntry::Link(&back))
                .unwrap()
                .unwrap()
                .data,
            p.data
        );
    }

    #[test]
    fn legacy_alter_id_runs_on_sing_box() {
        let l = link(json!({ "add": "h", "port": "1", "id": "x", "aid": "64" }));
        let p = VmessModule.parse(RawEntry::Link(&l)).unwrap().unwrap();
        let Outbound::SingBox(o) = VmessModule.outbound(&p.data).unwrap() else { panic!("sing-box") };
        assert_eq!(o["alter_id"], 64);
        let back = VmessModule.export(ExportKind::Link, &p.data, "n").unwrap().text;
        assert_eq!(VmessModule.parse(RawEntry::Link(&back)).unwrap().unwrap().data, p.data);
    }
}

impl Vmess {
    /// USUB `Vmess`.
    fn from_usub(v: &Value) -> Result<Self> {
        let mut c = foxy_module::usub::Cfg::new(v);
        let mut x = Self {
            host: c.need("address")?,
            port: c.port("port")?,
            id: c.need("id")?,
            security: c.opt_str("security").unwrap_or_else(|| "auto".into()),
            stream: Stream::from_usub(c.msg("stream"))?,
            mux: Mux::from_usub(c.msg("mux"))?,
            experiments: c.str("experiments"),
            alter_id: u16::try_from(c.u64("alter_id")).map_err(|_| ModuleError::invalid("alter_id", "out of range"))?,
        };
        foxy_xray_common::usub::target_strategy(&mut c, &mut x.stream)?;
        c.finish()?;
        Ok(x)
    }
}
