//! HTTP and HTTPS proxies (CONNECT, Basic auth): Xray `http` outbounds and USUB `Http`. TCP only. With TLS it is an
//! HTTPS proxy; `h2` in the ALPN runs CONNECT over HTTP/2, which only Xray does. Runs on sing-box when it carries
//! the server exactly, else Xray. No share link: `http(s)://` would be read as a subscription URL.

use std::collections::BTreeMap;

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
pub struct Http {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    /// Extra headers sent with CONNECT.
    pub headers: Vec<Header>,
    /// `security: tls` = an HTTPS proxy.
    pub stream: Stream,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Header {
    pub name: String,
    pub value: String,
}

pub struct HttpModule;

fn data(v: &Value) -> Result<Http> {
    serde_json::from_value(v.clone()).map_err(|e| ModuleError::invalid("data", e.to_string()))
}

fn headers(m: BTreeMap<String, String>) -> Vec<Header> {
    m.into_iter().map(|(name, value)| Header { name, value }).collect()
}

impl Http {
    fn from_xray(o: &Value) -> Result<Self> {
        let s = &o["settings"];
        let server = s.get("servers").and_then(|v| v.get(0)).unwrap_or(s);
        let user = server.get("users").and_then(|u| u.get(0)).unwrap_or(server);
        let text = |v: &Value, k: &str| v[k].as_str().unwrap_or_default().to_string();
        let map: BTreeMap<String, String> = s["headers"]
            .as_object()
            .map(|h| h.iter().filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_string()))).collect())
            .unwrap_or_default();
        Ok(Self {
            host: server["address"].as_str().ok_or_else(|| ModuleError::invalid("host", "missing"))?.into(),
            port: server["port"].as_u64().and_then(|p| u16::try_from(p).ok()).ok_or_else(|| ModuleError::invalid("port", "missing or out of range"))?,
            username: text(user, "user"),
            password: text(user, "pass"),
            headers: headers(map),
            stream: Stream::from_xray_outbound(o)?,
        })
    }

    fn from_usub(v: &Value) -> Result<Self> {
        let mut c = foxy_module::usub::Cfg::new(v);
        let mut h = Self {
            host: c.need("address")?,
            port: c.port("port")?,
            username: c.str("username"),
            password: c.str("password"),
            headers: headers(c.map("headers")),
            stream: Stream::from_usub_proxy(c.msg("tls"), c.msg("sockopt"))?,
        };
        foxy_xray_common::usub::target_strategy(&mut c, &mut h.stream)?;
        c.finish()?;
        Ok(h)
    }

    fn header_map(&self) -> BTreeMap<&str, &str> {
        self.headers.iter().map(|h| (h.name.as_str(), h.value.as_str())).collect()
    }
}

impl ProtocolModule for HttpModule {
    fn id(&self) -> &'static str {
        "http"
    }

    fn label(&self) -> &'static str {
        "protocol-http"
    }

    fn parse(&self, raw: RawEntry<'_>) -> Option<Result<Parsed>> {
        let parsed = match raw {
            RawEntry::XrayOutbound(o) if o["protocol"] == "http" => Http::from_xray(o),
            RawEntry::Usub { protocol: "http", config } => Http::from_usub(config),
            _ => return None,
        };
        Some(parsed.map(|h| Parsed { name: None, data: serde_json::to_value(h).expect("serialisable"), notes: Vec::new() }))
    }

    fn endpoint(&self, d: &Value) -> Result<Endpoint> {
        let h = data(d)?;
        Ok(Endpoint { host: h.host, port: h.port })
    }

    fn credential(&self, d: &Value) -> Result<String> {
        let h = data(d)?;
        Ok(format!("{}:{}", h.username, h.password))
    }

    fn exports(&self) -> &'static [ExportKind] {
        &[]
    }

    fn export(&self, kind: ExportKind, _: &Value, _: &str) -> Result<Export> {
        Err(ModuleError::Unsupported(format!("{kind:?} export")))
    }

    fn template(&self) -> Value {
        serde_json::to_value(Http { port: 8080, ..Default::default() }).expect("serialisable")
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
                Field::new(
                    "/headers",
                    "field-http-headers",
                    FieldKind::List(vec![
                        Field::new("/name", "field-header-name", FieldKind::text()).required(),
                        Field::new("/value", "field-header-value", FieldKind::text()),
                    ]),
                ),
            ],
        )];
        sections.extend(stream_sections());
        FormSchema { sections }
    }

    fn validate(&self, d: &Value) -> Vec<FieldIssue> {
        let Ok(h) = data(d) else { return vec![FieldIssue::new("", "error-data")] };
        let mut out = Vec::new();
        if h.host.trim().is_empty() {
            out.push(FieldIssue::new("/host", "error-required"));
        }
        if h.port == 0 {
            out.push(FieldIssue::new("/port", "error-port"));
        }
        for (i, x) in h.headers.iter().enumerate() {
            let bad = |s: &str| s.contains(|c: char| c.is_control());
            if x.name.trim().is_empty() || bad(&x.name) || bad(&x.value) {
                out.push(FieldIssue::new(format!("/headers/{i}/name"), "error-header"));
            }
        }
        h.stream.validate(&mut out);
        out
    }

    fn capabilities(&self) -> ModuleCaps {
        ModuleCaps {
            engine: Engine::Xray,
            traffic_modes: &[TrafficMode::Tun, TrafficMode::SystemProxy, TrafficMode::LocalProxy],
            latency: &[LatencyMethod::RealDelay, LatencyMethod::TcpConnect, LatencyMethod::Icmp],
            // CONNECT carries TCP only (USUB §4.3)
            udp: false,
            custom_dns: true,
            routing_rules: true,
            ipv6: true,
        }
    }

    fn outbound(&self, d: &Value) -> Result<Outbound> {
        let h = data(d)?;
        let mut settings = json!({ "address": h.host, "port": h.port });
        if !h.username.is_empty() || !h.password.is_empty() {
            settings["user"] = h.username.clone().into();
            settings["pass"] = h.password.clone().into();
        }
        if !h.headers.is_empty() {
            settings["headers"] = json!(h.header_map());
        }
        Ok(Outbound::Xray(h.stream.outbound(json!({ "protocol": "http", "settings": settings, "streamSettings": h.stream.to_xray() }))))
    }

    fn outbound_sing_box(&self, d: &Value) -> Result<Option<Value>> {
        let h = data(d)?;
        let h2 = matches!(&h.stream.security, Security::Tls(t) if t.alpn.iter().any(|a| a == "h2"));
        if h2 || !matches!(h.stream.transport, Transport::Tcp) || matches!(h.stream.security, Security::Reality(_)) {
            return Ok(None);
        }
        let Some(stream) = h.stream.to_sing_box() else { return Ok(None) };
        let mut o = json!({ "type": "http", "server": h.host, "server_port": h.port });
        if !h.username.is_empty() || !h.password.is_empty() {
            o["username"] = h.username.clone().into();
            o["password"] = h.password.clone().into();
        }
        if !h.headers.is_empty() {
            o["headers"] = json!(h.header_map());
        }
        stream.apply(&mut o);
        Ok(Some(o))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn https_proxy_on_both_engines_h2_on_xray_only() {
        let usub = json!({ "address": "p.example", "port": 443, "username": "u", "password": "p",
                           "headers": { "X-Token": "t" }, "tls": { "server_name": "p.example" } });
        let p = HttpModule.parse(RawEntry::Usub { protocol: "http", config: &usub }).unwrap().unwrap();
        assert!(HttpModule.validate(&p.data).is_empty());
        let sb = HttpModule.outbound_sing_box(&p.data).unwrap().unwrap();
        assert_eq!((&sb["tls"]["server_name"], &sb["headers"]["X-Token"]), (&"p.example".into(), &"t".into()));
        let Outbound::Xray(x) = HttpModule.outbound(&p.data).unwrap() else { panic!() };
        assert_eq!((&x["settings"]["pass"], &x["streamSettings"]["security"]), (&"p".into(), &"tls".into()));
        assert_eq!(HttpModule.parse(RawEntry::XrayOutbound(&x)).unwrap().unwrap().data, p.data);
        let mut h2 = usub.clone();
        h2["tls"]["alpn"] = json!(["h2"]);
        let p = HttpModule.parse(RawEntry::Usub { protocol: "http", config: &h2 }).unwrap().unwrap();
        assert!(HttpModule.outbound_sing_box(&p.data).unwrap().is_none());
    }
}
