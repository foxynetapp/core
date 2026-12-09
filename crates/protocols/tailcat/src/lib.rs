//! Tailcat: a tunnel to the provider's server relayed through DERP servers (USUB `Tailcat`), sing-box's `tailcat`
//! outbound. That outbound exists only from sing-box 1.15; until the engines move to it ([`ENGINE_HAS_TAILCAT`]) a
//! Tailcat server is kept with the reason instead of running.

use foxy_module::{
    Endpoint, Engine, Export, ExportKind, Field, FieldIssue, FieldKind, FormSchema, LatencyMethod, ModuleCaps,
    ModuleError, Outbound, Parsed, ProtocolModule, RawEntry, Result, Section, TrafficMode,
};
use foxy_xray_common::doc::{data, from_usub};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// The pinned sing-box (1.15) has the `tailcat` outbound.
pub const ENGINE_HAS_TAILCAT: bool = true;

const DEFAULT_DERP_MAP: &str = "https://tailcat.dev/derpmap.json";

/// The module's data document (schema version 1): USUB `Tailcat`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Tailcat {
    pub server_public_key: String,
    pub server_disco_key: String,
    /// Empty = a random key.
    pub private_key: String,
    pub pre_shared_key: String,
    /// Empty = Tailcat's public map.
    pub derp_map_url: String,
    /// 0 = any.
    pub derp_region: u32,
}

pub struct TailcatModule;

impl Tailcat {
    fn derp_map(&self) -> &str {
        if self.derp_map_url.is_empty() { DEFAULT_DERP_MAP } else { &self.derp_map_url }
    }

    fn sing_box(&self) -> Result<Value> {
        if self.server_public_key.is_empty() || self.server_disco_key.is_empty() {
            return Err(ModuleError::invalid("server_public_key", "the server's public and disco keys are required"));
        }
        if !self.derp_map().starts_with("https://") {
            return Err(ModuleError::invalid("derp_map_url", "https only"));
        }
        let mut o = json!({ "type": "tailcat", "server_public_key": self.server_public_key, "server_disco_key": self.server_disco_key });
        for (k, v) in [("private_key", &self.private_key), ("pre_shared_key", &self.pre_shared_key), ("derp_map_url", &self.derp_map_url)] {
            if !v.is_empty() {
                o[k] = v.clone().into();
            }
        }
        if self.derp_region != 0 {
            o["derp_region"] = self.derp_region.into();
        }
        Ok(o)
    }
}

impl ProtocolModule for TailcatModule {
    fn id(&self) -> &'static str {
        "tailcat"
    }

    fn label(&self) -> &'static str {
        "protocol-tailcat"
    }

    fn parse(&self, raw: RawEntry<'_>) -> Option<Result<Parsed>> {
        let RawEntry::Usub { protocol: "tailcat", config } = raw else { return None };
        Some(from_usub::<Tailcat>(config).and_then(|t| {
            t.sing_box()?;
            if !ENGINE_HAS_TAILCAT {
                return Err(ModuleError::Unsupported("Tailcat needs the sing-box 1.15 engine, which this app doesn't ship yet".into()));
            }
            Ok(Parsed { name: None, data: serde_json::to_value(t).expect("serialisable"), notes: Vec::new() })
        }))
    }

    /// The DERP map's host: what this device reaches first.
    fn endpoint(&self, d: &Value) -> Result<Endpoint> {
        let t: Tailcat = data(d)?;
        let host = t.derp_map().trim_start_matches("https://").split(['/', ':']).next().unwrap_or_default().to_string();
        Ok(Endpoint { host, port: 443 })
    }

    fn hosts(&self, _: &Value) -> Result<Vec<String>> {
        Ok(Vec::new())
    }

    fn credential(&self, d: &Value) -> Result<String> {
        let t: Tailcat = data(d)?;
        Ok(format!("{}{}", t.server_public_key, t.private_key))
    }

    fn exports(&self) -> &'static [ExportKind] {
        &[]
    }

    fn export(&self, kind: ExportKind, _: &Value, _: &str) -> Result<Export> {
        Err(ModuleError::Unsupported(format!("{kind:?} export")))
    }

    fn template(&self) -> Value {
        serde_json::to_value(Tailcat::default()).expect("serialisable")
    }

    fn form(&self) -> FormSchema {
        FormSchema {
            sections: vec![Section::new(
                "server",
                "section-server",
                vec![
                    Field::new("/server_public_key", "field-tailcat-server-key", FieldKind::text()).required(),
                    Field::new("/server_disco_key", "field-tailcat-disco-key", FieldKind::text()).required(),
                    Field::new("/private_key", "field-private-key", FieldKind::Secret),
                    Field::new("/pre_shared_key", "field-psk", FieldKind::Secret),
                    Field::new("/derp_map_url", "field-tailcat-derp-map", FieldKind::text()),
                    Field::new("/derp_region", "field-tailcat-derp-region", FieldKind::Integer { min: 0, max: 65535 }),
                ],
            )],
        }
    }

    fn validate(&self, d: &Value) -> Vec<FieldIssue> {
        let Ok(t) = data::<Tailcat>(d) else { return vec![FieldIssue::new("", "error-data")] };
        let mut out = Vec::new();
        for (k, v) in [("/server_public_key", &t.server_public_key), ("/server_disco_key", &t.server_disco_key)] {
            if v.is_empty() {
                out.push(FieldIssue::new(k, "error-required"));
            }
        }
        if !t.derp_map().starts_with("https://") {
            out.push(FieldIssue::new("/derp_map_url", "error-https-only"));
        }
        out
    }

    fn capabilities(&self) -> ModuleCaps {
        ModuleCaps {
            engine: Engine::SingBox,
            traffic_modes: &[TrafficMode::Tun, TrafficMode::SystemProxy, TrafficMode::LocalProxy],
            latency: &[LatencyMethod::RealDelay],
            udp: true,
            custom_dns: true,
            routing_rules: true,
            ipv6: true,
        }
    }

    fn outbound(&self, d: &Value) -> Result<Outbound> {
        if !ENGINE_HAS_TAILCAT {
            return Err(ModuleError::Unsupported("Tailcat needs the sing-box 1.15 engine".into()));
        }
        Ok(Outbound::SingBox(data::<Tailcat>(d)?.sing_box()?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usub_tailcat_waits_for_the_engine() {
        let cfg = json!({ "server_public_key": "nodekey:abc", "server_disco_key": "discokey:def", "derp_region": 900 });
        let r = TailcatModule.parse(RawEntry::Usub { protocol: "tailcat", config: &cfg }).unwrap();
        assert_eq!(r.is_ok(), ENGINE_HAS_TAILCAT);
        let t: Tailcat = from_usub(&cfg).unwrap();
        assert_eq!(t.sing_box().unwrap()["derp_region"], 900);
        assert!(TailcatModule.parse(RawEntry::Usub { protocol: "tailcat", config: &json!({}) }).unwrap().is_err());
    }
}
