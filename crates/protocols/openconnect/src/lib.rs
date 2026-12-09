//! OpenConnect: Cisco AnyConnect / ocserv, GlobalProtect, Fortinet, F5, Pulse and Juniper SSL VPNs. USUB
//! `OpenConnect`, run as sing-box's `openconnect` endpoint (`with_openconnect`), which core places as the server's
//! exit. No share link. The document is USUB's message field for field.

use foxy_module::{
    Choice, Endpoint, Engine, Export, ExportKind, Field, FieldIssue, FieldKind, FormSchema, LatencyMethod,
    ModuleCaps, ModuleError, Outbound, Parsed, ProtocolModule, RawEntry, Result, Section, TrafficMode,
};
use foxy_xray_common::doc::{data, from_usub};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// The module's data document (schema version 1): USUB `OpenConnect`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OpenConnect {
    pub address: String,
    /// 0 = 443.
    pub port: u16,
    /// `anyconnect` (empty), `gp`, `fortinet`, `f5`, `pulse`, `nc`.
    pub flavor: String,
    pub username: String,
    pub password: String,
    pub auth_group: String,
    pub cert_pem: String,
    pub key_pem: String,
    pub key_password: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token: Option<Token>,
    pub form_entries: Vec<FormEntry>,
    pub server_name: String,
    pub peer_fingerprints: Vec<String>,
    pub ca_pem: String,
    pub insecure: bool,
    pub reported_os: String,
    pub user_agent: String,
    pub version: String,
    pub no_udp: bool,
    /// `stateless` or `all`; empty = the engine's.
    pub compression_mode: String,
    pub compression_disabled: bool,
    pub pfs: bool,
    pub mtu: u32,
    /// Seconds.
    pub dpd_interval: u32,
}

/// USUB `OpenConnectToken`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Token {
    /// `totp`, `hotp`, `stoken` or `oidc`.
    pub mode: String,
    pub secret: String,
    pub pin: String,
    pub password: String,
    pub counter: u64,
}

/// USUB `OpenConnectFormEntry`: a pre-filled answer of the server's login form.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FormEntry {
    pub form_id: String,
    pub name: String,
    pub value: String,
    pub submission_key: String,
    pub promote: bool,
}

pub struct OpenConnectModule;

const FLAVORS: &[&str] = &["", "anyconnect", "gp", "fortinet", "f5", "pulse", "nc"];

impl OpenConnect {
    fn port(&self) -> u16 {
        if self.port == 0 { 443 } else { self.port }
    }

    fn sing_box(&self) -> Result<Value> {
        // every one-line value reaches an HTTP request or a login form: no line breaks or other controls
        let mut one_line: Vec<(&str, &str)> = vec![
            ("username", &self.username), ("password", &self.password), ("auth_group", &self.auth_group),
            ("server_name", &self.server_name), ("reported_os", &self.reported_os), ("user_agent", &self.user_agent),
            ("version", &self.version), ("key_password", &self.key_password),
        ];
        one_line.extend(self.peer_fingerprints.iter().map(|p| ("peer_fingerprints", p.as_str())));
        for e in &self.form_entries {
            one_line.extend([("form_entries", e.form_id.as_str()), ("form_entries", &e.name), ("form_entries", &e.value), ("form_entries", &e.submission_key)]);
        }
        if let Some(t) = &self.token {
            one_line.extend([("token", t.secret.as_str()), ("token", &t.pin), ("token", &t.password)]);
        }
        if let Some((k, _)) = one_line.iter().find(|(_, v)| v.contains(|c: char| c.is_control())) {
            return Err(ModuleError::invalid(*k, "control characters"));
        }
        if !FLAVORS.contains(&self.flavor.as_str()) {
            return Err(ModuleError::invalid("flavor", format!("unknown {}", self.flavor)));
        }
        if !matches!(self.compression_mode.as_str(), "" | "stateless" | "all") {
            return Err(ModuleError::invalid("compression_mode", "stateless or all"));
        }
        let host = if self.address.contains(':') { format!("[{}]", self.address) } else { self.address.clone() };
        let mut o = json!({ "type": "openconnect", "server": format!("{host}:{}", self.port()) });
        let mut put = |k: &str, v: &str| {
            if !v.is_empty() {
                o[k] = v.into();
            }
        };
        put("flavor", &self.flavor);
        put("username", &self.username);
        put("password", &self.password);
        put("auth_group", &self.auth_group);
        put("reported_os", &self.reported_os);
        put("user_agent", &self.user_agent);
        put("version", &self.version);
        put("compression_mode", &self.compression_mode);
        let mut tls = json!({});
        let mut tput = |k: &str, v: Value| {
            tls[k] = v;
        };
        if !self.server_name.is_empty() {
            tput("server_name", self.server_name.clone().into());
        }
        if self.insecure {
            tput("insecure", true.into());
        }
        if !self.peer_fingerprints.is_empty() {
            tput("peer_fingerprint", self.peer_fingerprints.clone().into());
        }
        if !self.ca_pem.is_empty() {
            tput("certificate_authority", self.ca_pem.trim().into());
        }
        if !self.cert_pem.is_empty() {
            tput("client_certificate", self.cert_pem.trim().into());
            tput("client_key", self.key_pem.trim().into());
            if !self.key_password.is_empty() {
                tput("client_key_password", self.key_password.clone().into());
            }
        }
        if tls.as_object().is_some_and(|t| !t.is_empty()) {
            o["tls"] = tls;
        }
        if let Some(t) = &self.token {
            if !matches!(t.mode.as_str(), "totp" | "hotp" | "stoken" | "oidc") {
                return Err(ModuleError::invalid("token.mode", "totp, hotp, stoken or oidc"));
            }
            if t.mode != "oidc" && t.secret.is_empty() {
                return Err(ModuleError::invalid("token.secret", "required"));
            }
            let mut tj = json!({ "mode": t.mode });
            for (k, v) in [("secret", &t.secret), ("pin", &t.pin), ("password", &t.password)] {
                if !v.is_empty() {
                    tj[k] = v.clone().into();
                }
            }
            if t.counter != 0 {
                tj["counter"] = t.counter.into();
            }
            o["token"] = tj;
        }
        if !self.form_entries.is_empty() {
            o["form_entries"] = json!(self.form_entries);
        }
        for (k, b) in [("no_udp", self.no_udp), ("compression_disabled", self.compression_disabled), ("pfs", self.pfs)] {
            if b {
                o[k] = true.into();
            }
        }
        if self.mtu != 0 {
            o["mtu"] = self.mtu.into();
        }
        if self.dpd_interval != 0 {
            o["dpd_interval"] = format!("{}s", self.dpd_interval).into();
        }
        // core places it under `endpoints` as the server's exit
        o["endpoint"] = true.into();
        Ok(o)
    }
}

impl ProtocolModule for OpenConnectModule {
    fn id(&self) -> &'static str {
        "openconnect"
    }

    fn label(&self) -> &'static str {
        "protocol-openconnect"
    }

    fn parse(&self, raw: RawEntry<'_>) -> Option<Result<Parsed>> {
        let RawEntry::Usub { protocol: "openconnect", config } = raw else { return None };
        Some(from_usub::<OpenConnect>(config).map(|o| OpenConnect { port: o.port(), ..o }).and_then(|o| {
            o.sing_box()?;
            Ok(Parsed { name: None, data: serde_json::to_value(o).expect("serialisable"), notes: Vec::new() })
        }))
    }

    fn endpoint(&self, d: &Value) -> Result<Endpoint> {
        let o: OpenConnect = data(d)?;
        Ok(Endpoint { port: o.port(), host: o.address })
    }

    fn credential(&self, d: &Value) -> Result<String> {
        let o: OpenConnect = data(d)?;
        Ok(format!("{}:{}{}", o.username, o.password, o.cert_pem))
    }

    fn exports(&self) -> &'static [ExportKind] {
        &[]
    }

    fn export(&self, kind: ExportKind, _: &Value, _: &str) -> Result<Export> {
        Err(ModuleError::Unsupported(format!("{kind:?} export")))
    }

    fn template(&self) -> Value {
        serde_json::to_value(OpenConnect { port: 443, ..Default::default() }).expect("serialisable")
    }

    fn form(&self) -> FormSchema {
        let flavor = FieldKind::Choice(
            [("", "oc-flavor-anyconnect"), ("gp", "oc-flavor-gp"), ("fortinet", "oc-flavor-fortinet"), ("f5", "oc-flavor-f5"),
             ("pulse", "oc-flavor-pulse"), ("nc", "oc-flavor-nc")]
                .iter()
                .map(|&(value, label)| Choice { value, label })
                .collect(),
        );
        let pem = || FieldKind::Text { pattern: None, max_len: Some(65536) };
        FormSchema {
            sections: vec![
                Section::new(
                    "server",
                    "section-server",
                    vec![
                        Field::new("/address", "field-address", FieldKind::Text { pattern: None, max_len: Some(253) }).required(),
                        Field::new("/port", "field-port", FieldKind::port()),
                        Field::new("/flavor", "field-oc-flavor", flavor),
                        Field::new("/username", "field-username", FieldKind::text()),
                        Field::new("/password", "field-password", FieldKind::Secret),
                        Field::new("/auth_group", "field-oc-auth-group", FieldKind::text()),
                    ],
                ),
                Section::new(
                    "certificate",
                    "section-oc-certificate",
                    vec![
                        Field::new("/cert_pem", "field-client-cert", pem()),
                        Field::new("/key_pem", "field-client-key", pem()),
                        Field::new("/key_password", "field-key-password", FieldKind::Secret),
                        Field::new("/server_name", "field-sni", FieldKind::text()),
                        Field::new("/peer_fingerprints", "field-oc-peer-fingerprints", FieldKind::TextList),
                        Field::new("/ca_pem", "field-tls-ca", pem()),
                        Field::new("/insecure", "field-allow-insecure", FieldKind::Toggle),
                    ],
                ),
                Section::new(
                    "token",
                    "section-oc-token",
                    vec![
                        Field::new("/token/mode", "field-oc-token-mode", FieldKind::text()),
                        Field::new("/token/secret", "field-oc-token-secret", FieldKind::Secret),
                        Field::new("/token/pin", "field-oc-token-pin", FieldKind::Secret),
                        Field::new("/token/password", "field-password", FieldKind::Secret),
                        Field::new("/token/counter", "field-oc-token-counter", FieldKind::Integer { min: 0, max: i64::MAX }),
                        Field::new(
                            "/form_entries",
                            "field-oc-form-entries",
                            FieldKind::List(vec![
                                Field::new("/form_id", "field-oc-form-id", FieldKind::text()),
                                Field::new("/name", "field-header-name", FieldKind::text()).required(),
                                Field::new("/value", "field-header-value", FieldKind::Secret),
                                Field::new("/submission_key", "field-oc-submission-key", FieldKind::text()),
                                Field::new("/promote", "field-oc-promote", FieldKind::Toggle),
                            ]),
                        ),
                    ],
                ),
                Section::new(
                    "session",
                    "section-oc-session",
                    vec![
                        Field::new("/reported_os", "field-oc-reported-os", FieldKind::text()),
                        Field::new("/user_agent", "field-oc-user-agent", FieldKind::text()),
                        Field::new("/version", "field-oc-version", FieldKind::text()),
                        Field::new("/no_udp", "field-oc-no-udp", FieldKind::Toggle),
                        Field::new("/compression_mode", "field-oc-compression", FieldKind::text()),
                        Field::new("/compression_disabled", "field-oc-no-compression", FieldKind::Toggle),
                        Field::new("/pfs", "field-oc-pfs", FieldKind::Toggle),
                        Field::new("/mtu", "field-mtu", FieldKind::Integer { min: 0, max: 9000 }),
                        Field::new("/dpd_interval", "field-oc-dpd", FieldKind::Integer { min: 0, max: 3600 }),
                    ],
                ),
            ],
        }
    }

    fn validate(&self, d: &Value) -> Vec<FieldIssue> {
        let Ok(o) = data::<OpenConnect>(d) else { return vec![FieldIssue::new("", "error-data")] };
        let mut out = Vec::new();
        if o.address.trim().is_empty() {
            out.push(FieldIssue::new("/address", "error-required"));
        }
        if o.cert_pem.is_empty() != o.key_pem.is_empty() {
            out.push(FieldIssue::new("/key_pem", "error-ovpn-cert-key"));
        }
        if let Err(ModuleError::Invalid { field, .. }) = o.sing_box() {
            out.push(FieldIssue::new(format!("/{}", field.replace('.', "/")), "error-choice"));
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

    fn reconnect(&self) -> foxy_module::Reconnect {
        foxy_module::Reconnect::Redial { attempts: Some(5), first_ms: 2000, max_ms: 30_000 }
    }

    fn outbound(&self, d: &Value) -> Result<Outbound> {
        Ok(Outbound::SingBox(data::<OpenConnect>(d)?.sing_box()?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usub_openconnect() {
        let cfg = json!({ "address": "vpn.example.net", "username": "u", "password": "p",
                          "peer_fingerprints": ["sha256:RkFLRQ=="], "token": { "mode": "totp", "secret": "base32:JBSWY3DP" } });
        let p = OpenConnectModule.parse(RawEntry::Usub { protocol: "openconnect", config: &cfg }).unwrap().unwrap();
        assert!(OpenConnectModule.validate(&p.data).is_empty());
        let Outbound::SingBox(o) = OpenConnectModule.outbound(&p.data).unwrap() else { panic!() };
        assert_eq!((&o["server"], &o["endpoint"], &o["token"]["mode"]), (&"vpn.example.net:443".into(), &true.into(), &"totp".into()));
    }
}
