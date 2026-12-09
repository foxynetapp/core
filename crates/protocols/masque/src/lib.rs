//! MASQUE: IP proxying over HTTP (CONNECT-IP, RFC 9484), including Cloudflare WARP's endpoint: USUB `Masque`, run as
//! Xray's `masque` outbound. HTTP/3 by default, HTTP/2 when asked; Xray never falls back (USUB allows that). No
//! share link. The document is USUB's message field for field.

use std::collections::BTreeMap;

use foxy_module::{
    Endpoint, Engine, Export, ExportKind, Field, FieldIssue, FieldKind, FormSchema, LatencyMethod, ModuleCaps,
    ModuleError, Outbound, Parsed, ProtocolModule, RawEntry, Result, Section, TrafficMode,
};
use foxy_xray_common::doc::{UsubTls, data, from_usub, tls_section};
use foxy_xray_common::{Security, Stream};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// The module's data document (schema version 1): USUB `Masque`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Masque {
    pub address: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    /// URI template; may hold {target} and {ipproto}. Empty = the engine's default.
    pub path: String,
    /// The request's :authority. Empty = `tls.server_name`, else `address`.
    pub host: String,
    pub headers: BTreeMap<String, String>,
    /// 3 (0 = 3) or 2.
    pub http_version: u32,
    /// Xray never falls back to another HTTP version, so this holds whatever it says (USUB allows a fallback,
    /// it doesn't require one).
    pub disable_version_fallback: bool,
    pub tls: UsubTls,
    pub remote_dns: Vec<String>,
    /// 0 = 1280.
    pub mtu: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warp: Option<Warp>,
}

/// USUB `MasqueWarp`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Warp {
    pub private_key: String,
    pub public_key: String,
    pub addresses: Vec<String>,
}

pub struct MasqueModule;

impl Masque {
    fn xray(&self) -> Result<Value> {
        let unsupported = |w: &str| ModuleError::Unsupported(format!("USUB option {w} (not supported by Xray's MASQUE)"));
        if !matches!(self.mtu, 0 | 1280) {
            return Err(unsupported("mtu"));
        }
        let mut tls = self.tls.to_tls();
        match self.http_version {
            0 | 3 => tls.alpn.retain(|a| a != "h2"),
            2 => tls.alpn = vec!["h2".into()],
            _ => return Err(unsupported("http_version 1")),
        }
        if self.warp.is_some() && (!self.username.is_empty() || !self.password.is_empty()) {
            return Err(ModuleError::invalid("username", "not with warp"));
        }
        if self.headers.keys().any(|k| k.eq_ignore_ascii_case("host") || k.eq_ignore_ascii_case("capsule-protocol")) {
            return Err(ModuleError::invalid("headers", "Host and Capsule-Protocol are the protocol's"));
        }
        let mut stream = Stream { security: Security::Tls(tls), ..Default::default() }.to_xray();
        stream["network"] = "masque".into();
        let mut ms = json!({});
        for (k, v) in [("host", &self.host), ("path", &self.path), ("user", &self.username), ("pass", &self.password)] {
            if !v.is_empty() {
                ms[k] = v.clone().into();
            }
        }
        if !self.headers.is_empty() {
            ms["headers"] = json!(self.headers);
        }
        if let Some(w) = &self.warp {
            if w.private_key.is_empty() || w.addresses.is_empty() {
                return Err(ModuleError::invalid("warp", "private_key and addresses are required"));
            }
            if w.public_key.is_empty() {
                return Err(unsupported("warp without public_key (Xray pins the endpoint's key)"));
            }
            ms["warp"] = json!({ "privateKey": w.private_key, "publicKey": w.public_key, "address": w.addresses });
        }
        stream["masqueSettings"] = ms;
        let mut settings = json!({ "address": self.address, "port": self.port });
        if !self.remote_dns.is_empty() {
            settings["remoteDNS"] = self.remote_dns.clone().into();
        }
        Ok(json!({ "protocol": "masque", "settings": settings, "streamSettings": stream }))
    }
}

impl ProtocolModule for MasqueModule {
    fn id(&self) -> &'static str {
        "masque"
    }

    fn label(&self) -> &'static str {
        "protocol-masque"
    }

    fn parse(&self, raw: RawEntry<'_>) -> Option<Result<Parsed>> {
        let RawEntry::Usub { protocol: "masque", config } = raw else { return None };
        Some(from_usub::<Masque>(config).and_then(|m| {
            m.xray()?;
            Ok(Parsed { name: None, data: serde_json::to_value(m).expect("serialisable"), notes: Vec::new() })
        }))
    }

    fn endpoint(&self, d: &Value) -> Result<Endpoint> {
        let m: Masque = data(d)?;
        Ok(Endpoint { host: m.address, port: m.port })
    }

    fn credential(&self, d: &Value) -> Result<String> {
        let m: Masque = data(d)?;
        Ok(m.warp.map(|w| w.private_key).unwrap_or(format!("{}:{}", m.username, m.password)))
    }

    fn exports(&self) -> &'static [ExportKind] {
        &[]
    }

    fn export(&self, kind: ExportKind, _: &Value, _: &str) -> Result<Export> {
        Err(ModuleError::Unsupported(format!("{kind:?} export")))
    }

    fn template(&self) -> Value {
        serde_json::to_value(Masque { port: 443, ..Default::default() }).expect("serialisable")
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
                        Field::new("/username", "field-username", FieldKind::text()),
                        Field::new("/password", "field-password", FieldKind::Secret),
                        Field::new("/path", "field-path", FieldKind::text()).hint("hint-masque-path"),
                        Field::new("/host", "field-host", FieldKind::text()),
                        Field::new("/http_version", "field-masque-http-version", FieldKind::Integer { min: 0, max: 3 }).hint("hint-masque-http-version"),
                        Field::new("/remote_dns", "field-masque-remote-dns", FieldKind::TextList),
                    ],
                ),
                Section::new(
                    "warp",
                    "section-masque-warp",
                    vec![
                        Field::new("/warp/private_key", "field-private-key", FieldKind::Secret),
                        Field::new("/warp/public_key", "field-public-key", FieldKind::text()),
                        Field::new("/warp/addresses", "field-addresses", FieldKind::TextList),
                    ],
                ),
                tls_section(),
            ],
        }
    }

    fn validate(&self, d: &Value) -> Vec<FieldIssue> {
        let Ok(m) = data::<Masque>(d) else { return vec![FieldIssue::new("", "error-data")] };
        let mut out = Vec::new();
        if m.address.trim().is_empty() {
            out.push(FieldIssue::new("/address", "error-required"));
        }
        if m.port == 0 {
            out.push(FieldIssue::new("/port", "error-port"));
        }
        if !m.path.is_empty() && !m.path.starts_with('/') {
            out.push(FieldIssue::new("/path", "error-masque-path"));
        }
        m.tls.validate("/tls", &mut out);
        if out.is_empty() && m.xray().is_err() {
            out.push(FieldIssue::new("/http_version", "error-masque-options"));
        }
        out
    }

    fn capabilities(&self) -> ModuleCaps {
        ModuleCaps {
            engine: Engine::Xray,
            traffic_modes: &[TrafficMode::Tun, TrafficMode::SystemProxy, TrafficMode::LocalProxy],
            latency: &[LatencyMethod::RealDelay, LatencyMethod::Icmp],
            udp: true,
            custom_dns: true,
            routing_rules: true,
            ipv6: true,
        }
    }

    fn outbound(&self, d: &Value) -> Result<Outbound> {
        Ok(Outbound::Xray(data::<Masque>(d)?.xray()?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warp_and_versions() {
        let cfg = json!({ "address": "192.0.2.20", "port": 443, "tls": { "server_name": "masque.example.net" },
                          "warp": { "private_key": "k", "public_key": "p", "addresses": ["172.16.0.2/32", "2001:db8::2/128"] } });
        let p = MasqueModule.parse(RawEntry::Usub { protocol: "masque", config: &cfg }).unwrap().unwrap();
        assert!(MasqueModule.validate(&p.data).is_empty());
        let Outbound::Xray(o) = MasqueModule.outbound(&p.data).unwrap() else { panic!() };
        assert_eq!((&o["streamSettings"]["network"], &o["streamSettings"]["masqueSettings"]["warp"]["address"][1]),
                   (&"masque".into(), &"2001:db8::2/128".into()));
        let mut h1 = cfg.clone();
        h1["http_version"] = 1.into();
        assert!(matches!(MasqueModule.parse(RawEntry::Usub { protocol: "masque", config: &h1 }).unwrap(), Err(ModuleError::Unsupported(_))));
    }
}
