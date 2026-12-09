//! Snell (versions 4 and 6), optionally carried by ShadowTLS: USUB `Snell`. sing-box only, no share link (Surge
//! writes Snell as a config line, not a URL). The document is USUB's message field for field.

use foxy_module::{
    Choice, Endpoint, Engine, Export, ExportKind, Field, FieldIssue, FieldKind, FormSchema, LatencyMethod,
    ModuleCaps, ModuleError, Outbound, Parsed, ProtocolModule, RawEntry, Result, Section, TrafficMode,
};
use foxy_xray_common::doc::{UsubShadowTls, data, from_usub, shadow_tls_section};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// The module's data document (schema version 1): USUB `Snell`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Snell {
    pub address: String,
    pub port: u16,
    /// 4 or 6; 0 = 4.
    pub version: u32,
    pub psk: String,
    pub userkey: String,
    /// `none`, `http` or `tls` (version 4).
    pub obfs_mode: String,
    pub obfs_host: String,
    pub reuse: bool,
    /// Version 6: `default`, `unshaped` or `unsafe-raw`.
    pub mode: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shadow_tls: Option<UsubShadowTls>,
}

pub struct SnellModule;

impl Snell {
    fn sing_box(&self) -> Result<Value> {
        let version = if self.version == 0 { 4 } else { self.version };
        let mut o = json!({ "type": "snell", "server": self.address, "server_port": self.port, "version": version, "psk": self.psk });
        if !self.userkey.is_empty() {
            o["userkey"] = self.userkey.clone().into();
        }
        if self.reuse {
            o["reuse"] = true.into();
        }
        let obfs = !matches!(self.obfs_mode.as_str(), "" | "none");
        match version {
            4 => {
                if !self.mode.is_empty() {
                    return Err(ModuleError::invalid("mode", "only for version 6"));
                }
                if obfs {
                    if !matches!(self.obfs_mode.as_str(), "http" | "tls") {
                        return Err(ModuleError::invalid("obfs_mode", "none, http or tls"));
                    }
                    o["obfs_mode"] = self.obfs_mode.clone().into();
                    if !self.obfs_host.is_empty() {
                        o["obfs_host"] = self.obfs_host.clone().into();
                    }
                }
            }
            6 => {
                if obfs {
                    return Err(ModuleError::Unsupported("obfuscation with Snell 6 (sing-box has none for it)".into()));
                }
                if !matches!(self.mode.as_str(), "" | "default" | "unshaped" | "unsafe-raw") {
                    return Err(ModuleError::invalid("mode", "default, unshaped or unsafe-raw"));
                }
                if !self.mode.is_empty() {
                    o["mode"] = self.mode.clone().into();
                }
            }
            _ => return Err(ModuleError::invalid("version", "4 or 6")),
        }
        if let Some(st) = &self.shadow_tls {
            o["carrier"] = st.sing_box(&self.address, self.port)?;
        }
        Ok(o)
    }
}

impl ProtocolModule for SnellModule {
    fn id(&self) -> &'static str {
        "snell"
    }

    fn label(&self) -> &'static str {
        "protocol-snell"
    }

    fn parse(&self, raw: RawEntry<'_>) -> Option<Result<Parsed>> {
        let RawEntry::Usub { protocol: "snell", config } = raw else { return None };
        Some(from_usub::<Snell>(config).and_then(|s| {
            if s.psk.is_empty() {
                return Err(ModuleError::invalid("psk", "required"));
            }
            s.sing_box()?;
            Ok(Parsed { name: None, data: serde_json::to_value(s).expect("serialisable"), notes: Vec::new() })
        }))
    }

    fn endpoint(&self, d: &Value) -> Result<Endpoint> {
        let s: Snell = data(d)?;
        Ok(Endpoint { host: s.address, port: s.port })
    }

    fn credential(&self, d: &Value) -> Result<String> {
        let s: Snell = data(d)?;
        Ok(format!("{}{}", s.psk, s.userkey))
    }

    fn exports(&self) -> &'static [ExportKind] {
        &[]
    }

    fn export(&self, kind: ExportKind, _: &Value, _: &str) -> Result<Export> {
        Err(ModuleError::Unsupported(format!("{kind:?} export")))
    }

    fn template(&self) -> Value {
        serde_json::to_value(Snell { port: 443, version: 4, ..Default::default() }).expect("serialisable")
    }

    fn form(&self) -> FormSchema {
        let c = |v: &'static str, l: &'static str| Choice { value: v, label: l };
        FormSchema {
            sections: vec![
                Section::new(
                    "server",
                    "section-server",
                    vec![
                        Field::new("/address", "field-address", FieldKind::Text { pattern: None, max_len: Some(253) }).required(),
                        Field::new("/port", "field-port", FieldKind::port()).required(),
                        Field::new("/version", "field-snell-version", FieldKind::Integer { min: 4, max: 6 }),
                        Field::new("/psk", "field-psk", FieldKind::Secret).required(),
                        Field::new("/userkey", "field-snell-userkey", FieldKind::Secret),
                        Field::new("/obfs_mode", "field-snell-obfs", FieldKind::Choice(vec![c("", "obfs-none"), c("http", "obfs-http"), c("tls", "obfs-tls")])),
                        Field::new("/obfs_host", "field-snell-obfs-host", FieldKind::text()),
                        Field::new("/reuse", "field-snell-reuse", FieldKind::Toggle),
                        Field::new("/mode", "field-snell-mode", FieldKind::Choice(vec![c("", "snell-mode-default"), c("unshaped", "snell-mode-unshaped"), c("unsafe-raw", "snell-mode-unsafe-raw")])),
                    ],
                ),
                shadow_tls_section(),
            ],
        }
    }

    fn validate(&self, d: &Value) -> Vec<FieldIssue> {
        let Ok(s) = data::<Snell>(d) else { return vec![FieldIssue::new("", "error-data")] };
        let mut out = Vec::new();
        if s.address.trim().is_empty() {
            out.push(FieldIssue::new("/address", "error-required"));
        }
        if s.port == 0 {
            out.push(FieldIssue::new("/port", "error-port"));
        }
        if s.psk.is_empty() {
            out.push(FieldIssue::new("/psk", "error-required"));
        }
        if let Err(ModuleError::Invalid { field, .. } | ModuleError::Unsupported(field)) = s.sing_box() {
            let key = if field.starts_with("shadow_tls") { format!("/{}", field.replace('.', "/")) } else { "/version".into() };
            out.push(FieldIssue::new(key, "error-snell-options"));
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
        Ok(Outbound::SingBox(data::<Snell>(d)?.sing_box()?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v4_obfs_and_shadow_tls_carrier() {
        let cfg = json!({ "address": "s.example", "port": 443, "psk": "k", "obfs_mode": "tls", "obfs_host": "o.example",
                          "shadow_tls": { "version": 3, "password": "p", "tls": { "server_name": "www.example.org" } } });
        let p = SnellModule.parse(RawEntry::Usub { protocol: "snell", config: &cfg }).unwrap().unwrap();
        assert!(SnellModule.validate(&p.data).is_empty());
        let Outbound::SingBox(o) = SnellModule.outbound(&p.data).unwrap() else { panic!() };
        assert_eq!((&o["version"], &o["obfs_mode"], &o["carrier"]["type"]), (&4.into(), &"tls".into(), &"shadowtls".into()));
        let v6 = json!({ "address": "s", "port": 1, "psk": "k", "version": 6, "obfs_mode": "http" });
        assert!(SnellModule.parse(RawEntry::Usub { protocol: "snell", config: &v6 }).unwrap().is_err());
    }
}
