//! SSH port forwarding (direct-tcpip) as a proxy: USUB `Ssh`. TCP only, sing-box only, no share link. The document
//! is USUB's message field for field. Without pinned host keys any key is accepted, which the editor marks.

use foxy_module::{
    Endpoint, Engine, Export, ExportKind, Field, FieldIssue, FieldKind, FormSchema, LatencyMethod, ModuleCaps,
    ModuleError, Outbound, Parsed, ProtocolModule, RawEntry, Result, Section, TrafficMode,
};
use foxy_xray_common::doc::{data, from_usub};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// The module's data document (schema version 1): USUB `Ssh`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Ssh {
    pub address: String,
    /// 0 = 22.
    pub port: u16,
    pub username: String,
    pub password: String,
    /// PEM (OpenSSH or PKCS#8).
    pub private_key: String,
    pub private_key_passphrase: String,
    /// `authorized_keys` lines; empty = any host key.
    pub host_keys: Vec<String>,
    pub host_key_algorithms: Vec<String>,
    pub client_version: String,
    pub ciphers: Vec<String>,
    pub macs: Vec<String>,
    pub kex_algorithms: Vec<String>,
}

pub struct SshModule;

impl Ssh {
    fn port(&self) -> u16 {
        if self.port == 0 { 22 } else { self.port }
    }

    fn sing_box(&self) -> Result<Value> {
        if self.username.is_empty() {
            return Err(ModuleError::invalid("username", "required"));
        }
        let mut o = json!({ "type": "ssh", "server": self.address, "server_port": self.port(), "user": self.username });
        let s = |o: &mut Value, k: &str, v: &str| {
            if !v.is_empty() {
                o[k] = v.into();
            }
        };
        s(&mut o, "password", &self.password);
        s(&mut o, "private_key", self.private_key.trim());
        s(&mut o, "private_key_passphrase", &self.private_key_passphrase);
        s(&mut o, "client_version", &self.client_version);
        for (k, v) in [("host_key", &self.host_keys), ("host_key_algorithms", &self.host_key_algorithms),
                       ("cipher", &self.ciphers), ("mac", &self.macs), ("kex_algorithm", &self.kex_algorithms)] {
            if !v.is_empty() {
                o[k] = v.clone().into();
            }
        }
        Ok(o)
    }
}

impl ProtocolModule for SshModule {
    fn id(&self) -> &'static str {
        "ssh"
    }

    fn label(&self) -> &'static str {
        "protocol-ssh"
    }

    fn parse(&self, raw: RawEntry<'_>) -> Option<Result<Parsed>> {
        let RawEntry::Usub { protocol: "ssh", config } = raw else { return None };
        Some(from_usub::<Ssh>(config).map(|s| Ssh { port: s.port(), ..s }).and_then(|s| {
            s.sing_box()?;
            if s.password.is_empty() && s.private_key.is_empty() {
                return Err(ModuleError::invalid("password", "a password or a private key is required"));
            }
            let notes = if s.host_keys.is_empty() { vec!["no pinned host key: any server key is accepted".into()] } else { Vec::new() };
            Ok(Parsed { name: None, data: serde_json::to_value(s).expect("serialisable"), notes })
        }))
    }

    fn endpoint(&self, d: &Value) -> Result<Endpoint> {
        let s: Ssh = data(d)?;
        Ok(Endpoint { port: s.port(), host: s.address })
    }

    fn credential(&self, d: &Value) -> Result<String> {
        let s: Ssh = data(d)?;
        Ok(format!("{}:{}{}", s.username, s.password, s.private_key))
    }

    fn exports(&self) -> &'static [ExportKind] {
        &[]
    }

    fn export(&self, kind: ExportKind, _: &Value, _: &str) -> Result<Export> {
        Err(ModuleError::Unsupported(format!("{kind:?} export")))
    }

    fn template(&self) -> Value {
        serde_json::to_value(Ssh { port: 22, ..Default::default() }).expect("serialisable")
    }

    fn form(&self) -> FormSchema {
        let pem = FieldKind::Text { pattern: None, max_len: Some(65536) };
        FormSchema {
            sections: vec![
                Section::new(
                    "server",
                    "section-server",
                    vec![
                        Field::new("/address", "field-address", FieldKind::Text { pattern: None, max_len: Some(253) }).required(),
                        Field::new("/port", "field-port", FieldKind::port()),
                        Field::new("/username", "field-username", FieldKind::text()).required(),
                        Field::new("/password", "field-password", FieldKind::Secret),
                        Field::new("/private_key", "field-ssh-private-key", pem),
                        Field::new("/private_key_passphrase", "field-key-password", FieldKind::Secret),
                        Field::new("/host_keys", "field-ssh-host-keys", FieldKind::TextList).hint("hint-ssh-host-keys"),
                    ],
                ),
                Section::new(
                    "algorithms",
                    "section-ssh-algorithms",
                    vec![
                        Field::new("/host_key_algorithms", "field-ssh-host-key-algorithms", FieldKind::TextList),
                        Field::new("/ciphers", "field-ssh-ciphers", FieldKind::TextList),
                        Field::new("/macs", "field-ssh-macs", FieldKind::TextList),
                        Field::new("/kex_algorithms", "field-ssh-kex", FieldKind::TextList),
                        Field::new("/client_version", "field-ssh-client-version", FieldKind::text()),
                    ],
                ),
            ],
        }
    }

    fn validate(&self, d: &Value) -> Vec<FieldIssue> {
        let Ok(s) = data::<Ssh>(d) else { return vec![FieldIssue::new("", "error-data")] };
        let mut out = Vec::new();
        if s.address.trim().is_empty() {
            out.push(FieldIssue::new("/address", "error-required"));
        }
        if s.username.is_empty() {
            out.push(FieldIssue::new("/username", "error-required"));
        }
        if s.password.is_empty() && s.private_key.is_empty() {
            out.push(FieldIssue::new("/password", "error-ssh-auth"));
        }
        if !s.private_key.is_empty() && !s.private_key.contains("-----BEGIN ") {
            out.push(FieldIssue::new("/private_key", "error-pem"));
        }
        out
    }

    fn capabilities(&self) -> ModuleCaps {
        ModuleCaps {
            engine: Engine::SingBox,
            traffic_modes: &[TrafficMode::Tun, TrafficMode::SystemProxy, TrafficMode::LocalProxy],
            latency: &[LatencyMethod::RealDelay, LatencyMethod::TcpConnect, LatencyMethod::Icmp],
            udp: false,
            custom_dns: true,
            routing_rules: true,
            ipv6: true,
        }
    }

    fn outbound(&self, d: &Value) -> Result<Outbound> {
        Ok(Outbound::SingBox(data::<Ssh>(d)?.sing_box()?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usub_ssh() {
        let cfg = json!({ "address": "s.example", "username": "u", "password": "p",
                          "host_keys": ["ssh-ed25519 AAAA"] });
        let p = SshModule.parse(RawEntry::Usub { protocol: "ssh", config: &cfg }).unwrap().unwrap();
        assert!(SshModule.validate(&p.data).is_empty());
        let Outbound::SingBox(o) = SshModule.outbound(&p.data).unwrap() else { panic!() };
        assert_eq!((&o["server_port"], &o["host_key"][0]), (&22.into(), &"ssh-ed25519 AAAA".into()));
        let none = SshModule.parse(RawEntry::Usub { protocol: "ssh", config: &json!({ "address": "s", "username": "u" }) }).unwrap();
        assert!(none.is_err());
    }
}
