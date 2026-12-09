//! Helpers for modules whose data document mirrors their USUB message field for field (the sing-box protocols):
//! the USUB config deserialises straight into the document, and a field the document doesn't know refuses the
//! server by name (USUB §4.3). [`UsubTls`] is USUB's `Tls` message with its editor section.

use foxy_module::{Choice, Field, FieldKind, ModuleError, Result, Section};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::Tls;

/// A USUB config (normalised tree) into a document type with `deny_unknown_fields`.
pub fn from_usub<T: DeserializeOwned>(config: &Value) -> Result<T> {
    serde_json::from_value(config.clone()).map_err(|e| {
        let m = e.to_string();
        if m.starts_with("unknown field") {
            ModuleError::Unsupported(format!("USUB option {} (not supported by this app yet)", m.split('`').nth(1).unwrap_or(&m)))
        } else {
            ModuleError::invalid("config", m)
        }
    })
}

/// A stored document of type `T`.
pub fn data<T: DeserializeOwned>(v: &Value) -> Result<T> {
    serde_json::from_value(v.clone()).map_err(|e| ModuleError::invalid("data", e.to_string()))
}

/// USUB `Tls`, field for field.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UsubTls {
    pub server_name: String,
    pub alpn: Vec<String>,
    pub fingerprint: String,
    pub allow_insecure: bool,
    pub pinned_peer_cert_sha256: Vec<String>,
    pub verify_peer_cert_by_name: Vec<String>,
    pub ech_config_list: String,
    pub ech_force_query: String,
    pub ca_pem: Vec<String>,
    pub disable_system_root: bool,
    pub min_version: String,
    pub max_version: String,
    pub cipher_suites: String,
    pub curve_preferences: Vec<String>,
    pub enable_session_resumption: bool,
}

impl UsubTls {
    pub fn to_tls(&self) -> Tls {
        Tls {
            sni: self.server_name.clone(),
            fingerprint: self.fingerprint.clone(),
            alpn: self.alpn.clone(),
            pinned_sha256: self.pinned_peer_cert_sha256.clone(),
            allow_insecure: self.allow_insecure,
            verify_names: self.verify_peer_cert_by_name.clone(),
            ech_config_list: self.ech_config_list.clone(),
            ca: self.ca_pem.iter().map(|p| p.trim()).collect::<Vec<_>>().join("\n"),
            disable_system_root: self.disable_system_root,
            min_version: self.min_version.clone(),
            max_version: self.max_version.clone(),
            cipher_suites: self.cipher_suites.clone(),
            curves: self.curve_preferences.clone(),
            session_resumption: self.enable_session_resumption,
        }
    }

    /// sing-box's `tls` object (`server_name` defaults to `host`), or an error naming why sing-box can't run it.
    pub fn sing_box(&self, host: &str) -> Result<Value> {
        if !matches!(self.ech_force_query.as_str(), "" | "none") {
            return Err(ModuleError::Unsupported("tls.ech_force_query isn't available in sing-box".into()));
        }
        let mut t = self.to_tls();
        if t.sni.is_empty() && host.parse::<std::net::IpAddr>().is_err() {
            t.sni = host.to_string();
        }
        t.to_sing_box().ok_or_else(|| {
            ModuleError::Unsupported("a TLS option sing-box can't do exactly (pinned certificates, accepted names, an extra CA on top of the system roots, curves, session resumption, a DNS-sourced ECH or this fingerprint)".into())
        })
    }

    pub fn validate(&self, prefix: &str, out: &mut Vec<foxy_module::FieldIssue>) {
        if self.pinned_peer_cert_sha256.iter().any(|h| h.len() != 64 || !h.chars().all(|c| c.is_ascii_hexdigit())) {
            out.push(foxy_module::FieldIssue::new(format!("{prefix}/pinned_peer_cert_sha256"), "error-sha256-hex"));
        }
        if self.ca_pem.iter().any(|p| !p.contains("-----BEGIN ")) {
            out.push(foxy_module::FieldIssue::new(format!("{prefix}/ca_pem"), "error-pem"));
        }
    }
}

fn choice(options: &[(&'static str, &'static str)]) -> FieldKind {
    FieldKind::Choice(options.iter().map(|&(value, label)| Choice { value, label }).collect())
}

/// The editor section of a [`UsubTls`] stored at `/tls`.
pub fn tls_section() -> Section {
    Section::new(
        "tls",
        "section-tls",
        vec![
            Field::new("/tls/server_name", "field-sni", FieldKind::text()).hint("hint-sni"),
            Field::new(
                "/tls/fingerprint",
                "field-fingerprint",
                choice(&[
                    ("", "fingerprint-none"),
                    ("chrome", "fingerprint-chrome"),
                    ("firefox", "fingerprint-firefox"),
                    ("safari", "fingerprint-safari"),
                    ("ios", "fingerprint-ios"),
                    ("edge", "fingerprint-edge"),
                    ("random", "fingerprint-random"),
                    ("randomized", "fingerprint-randomized"),
                ]),
            ),
            Field::new("/tls/alpn", "field-alpn", FieldKind::TextList),
            Field::new("/tls/allow_insecure", "field-allow-insecure", FieldKind::Toggle),
            Field::new("/tls/pinned_peer_cert_sha256", "field-pinned-sha256", FieldKind::TextList),
            Field::new("/tls/verify_peer_cert_by_name", "field-tls-verify-names", FieldKind::TextList),
            Field::new("/tls/ech_config_list", "field-tls-ech", FieldKind::text()).hint("hint-tls-ech"),
            Field::new("/tls/ca_pem", "field-tls-ca", FieldKind::TextList),
            Field::new("/tls/disable_system_root", "field-tls-disable-system-root", FieldKind::Toggle),
            Field::new(
                "/tls/min_version",
                "field-tls-min-version",
                choice(&[("", "tls-version-default"), ("1.2", "tls-version-12"), ("1.3", "tls-version-13")]),
            ),
            Field::new(
                "/tls/max_version",
                "field-tls-max-version",
                choice(&[("", "tls-version-default"), ("1.2", "tls-version-12"), ("1.3", "tls-version-13")]),
            ),
            Field::new("/tls/cipher_suites", "field-tls-cipher-suites", FieldKind::text()),
            Field::new("/tls/curve_preferences", "field-tls-curves", FieldKind::TextList),
            Field::new("/tls/enable_session_resumption", "field-tls-session-resumption", FieldKind::Toggle),
        ],
    )
}

/// USUB `ShadowTls`: the carrier under Shadowsocks or Snell. `address`/`port` of the carried server are the
/// ShadowTLS server's.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UsubShadowTls {
    /// 1, 2 or 3; 0 = 3.
    pub version: u32,
    pub password: String,
    /// The handshake with the cover site; `server_name` is required.
    pub tls: UsubTls,
}

impl UsubShadowTls {
    /// sing-box's `shadowtls` outbound (core tags it and points the carried server's `detour` at it).
    pub fn sing_box(&self, host: &str, port: u16) -> Result<Value> {
        let version = if self.version == 0 { 3 } else { self.version };
        if !(1..=3).contains(&version) {
            return Err(ModuleError::invalid("shadow_tls.version", "1, 2 or 3"));
        }
        if self.tls.server_name.is_empty() {
            return Err(ModuleError::invalid("shadow_tls.tls.server_name", "required"));
        }
        if version > 1 && self.password.is_empty() {
            return Err(ModuleError::invalid("shadow_tls.password", "required for versions 2 and 3"));
        }
        let mut o = serde_json::json!({ "type": "shadowtls", "server": host, "server_port": port, "version": version,
                                        "tls": self.tls.sing_box(host)? });
        if version > 1 {
            o["password"] = self.password.clone().into();
        }
        Ok(o)
    }
}

/// The editor fields of a [`UsubShadowTls`] at `/shadow_tls` (shown when it is set).
pub fn shadow_tls_section() -> Section {
    Section::new(
        "shadow_tls",
        "section-shadow-tls",
        vec![
            Field::new("/shadow_tls/version", "field-shadow-tls-version", FieldKind::Integer { min: 0, max: 3 }).hint("hint-shadow-tls-version"),
            Field::new("/shadow_tls/password", "field-password", FieldKind::Secret),
            Field::new("/shadow_tls/tls/server_name", "field-shadow-tls-sni", FieldKind::text()),
            Field::new("/shadow_tls/tls/fingerprint", "field-fingerprint", FieldKind::text()),
            Field::new("/shadow_tls/tls/alpn", "field-alpn", FieldKind::TextList),
        ],
    )
}
