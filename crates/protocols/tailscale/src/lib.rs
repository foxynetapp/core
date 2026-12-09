//! Tailscale (or a compatible control server such as Headscale): the device joins the provider's network and uses
//! an exit node. USUB `Tailscale`, run as sing-box's `tailscale` endpoint (`with_tailscale`), which core places as
//! the server's exit; its state directory is core's asset folder. No host name is sent: the engine picks one.

use foxy_module::{
    Endpoint, Engine, Export, ExportKind, Field, FieldIssue, FieldKind, FormSchema, LatencyMethod, ModuleCaps,
    ModuleError, Outbound, Parsed, ProtocolModule, RawEntry, Result, Section, TrafficMode,
};
use foxy_xray_common::doc::{data, from_usub};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const DEFAULT_CONTROL: &str = "https://controlplane.tailscale.com";

/// The module's data document (schema version 1): USUB `Tailscale`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Tailscale {
    /// Empty = Tailscale's own.
    pub control_url: String,
    pub auth_key: String,
    /// A node name or IP; empty = only the network's own routes.
    pub exit_node: String,
    pub exit_node_allow_lan_access: bool,
    pub accept_routes: bool,
    pub ephemeral: bool,
}

pub struct TailscaleModule;

impl Tailscale {
    fn control(&self) -> &str {
        if self.control_url.is_empty() { DEFAULT_CONTROL } else { &self.control_url }
    }

    fn sing_box(&self) -> Result<Value> {
        if !self.control().starts_with("https://") {
            return Err(ModuleError::invalid("control_url", "https only"));
        }
        if self.auth_key.is_empty() {
            return Err(ModuleError::invalid("auth_key", "required"));
        }
        let mut o = json!({ "type": "tailscale", "auth_key": self.auth_key, "endpoint": true });
        if !self.control_url.is_empty() {
            o["control_url"] = self.control_url.clone().into();
        }
        if !self.exit_node.is_empty() {
            o["exit_node"] = self.exit_node.clone().into();
        }
        for (k, b) in [("exit_node_allow_lan_access", self.exit_node_allow_lan_access), ("accept_routes", self.accept_routes), ("ephemeral", self.ephemeral)] {
            if b {
                o[k] = true.into();
            }
        }
        Ok(o)
    }
}

impl ProtocolModule for TailscaleModule {
    fn id(&self) -> &'static str {
        "tailscale"
    }

    fn label(&self) -> &'static str {
        "protocol-tailscale"
    }

    fn parse(&self, raw: RawEntry<'_>) -> Option<Result<Parsed>> {
        let RawEntry::Usub { protocol: "tailscale", config } = raw else { return None };
        Some(from_usub::<Tailscale>(config).and_then(|t| {
            t.sing_box()?;
            Ok(Parsed { name: None, data: serde_json::to_value(t).expect("serialisable"), notes: Vec::new() })
        }))
    }

    /// The control server: what this device dials first (the data path goes peer to peer or through DERP).
    fn endpoint(&self, d: &Value) -> Result<Endpoint> {
        let t: Tailscale = data(d)?;
        let rest = t.control().trim_start_matches("https://");
        let authority = rest.split('/').next().unwrap_or(rest);
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) if !h.ends_with(']') || authority.starts_with('[') => (h.to_string(), p.parse().unwrap_or(443)),
            _ => (authority.to_string(), 443),
        };
        Ok(Endpoint { host: host.trim_matches(['[', ']']).to_string(), port })
    }

    fn credential(&self, d: &Value) -> Result<String> {
        Ok(data::<Tailscale>(d)?.auth_key)
    }

    fn exports(&self) -> &'static [ExportKind] {
        &[]
    }

    fn export(&self, kind: ExportKind, _: &Value, _: &str) -> Result<Export> {
        Err(ModuleError::Unsupported(format!("{kind:?} export")))
    }

    fn template(&self) -> Value {
        serde_json::to_value(Tailscale::default()).expect("serialisable")
    }

    fn form(&self) -> FormSchema {
        FormSchema {
            sections: vec![Section::new(
                "server",
                "section-server",
                vec![
                    Field::new("/control_url", "field-ts-control-url", FieldKind::text()).hint("hint-ts-control-url"),
                    Field::new("/auth_key", "field-ts-auth-key", FieldKind::Secret).required(),
                    Field::new("/exit_node", "field-ts-exit-node", FieldKind::text()),
                    Field::new("/exit_node_allow_lan_access", "field-ts-exit-lan", FieldKind::Toggle),
                    Field::new("/accept_routes", "field-ts-accept-routes", FieldKind::Toggle),
                    Field::new("/ephemeral", "field-ts-ephemeral", FieldKind::Toggle),
                ],
            )],
        }
    }

    fn validate(&self, d: &Value) -> Vec<FieldIssue> {
        let Ok(t) = data::<Tailscale>(d) else { return vec![FieldIssue::new("", "error-data")] };
        let mut out = Vec::new();
        if t.auth_key.is_empty() {
            out.push(FieldIssue::new("/auth_key", "error-required"));
        }
        if !t.control().starts_with("https://") {
            out.push(FieldIssue::new("/control_url", "error-https-only"));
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

    fn reconnect(&self) -> foxy_module::Reconnect {
        foxy_module::Reconnect::Redial { attempts: None, first_ms: 2000, max_ms: 60_000 }
    }

    fn outbound(&self, d: &Value) -> Result<Outbound> {
        Ok(Outbound::SingBox(data::<Tailscale>(d)?.sing_box()?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usub_tailscale() {
        let cfg = json!({ "control_url": "https://hs.example.com:8443", "auth_key": "tskey-auth-fake", "exit_node": "100.64.0.1" });
        let p = TailscaleModule.parse(RawEntry::Usub { protocol: "tailscale", config: &cfg }).unwrap().unwrap();
        assert_eq!(TailscaleModule.endpoint(&p.data).unwrap(), Endpoint { host: "hs.example.com".into(), port: 8443 });
        let Outbound::SingBox(o) = TailscaleModule.outbound(&p.data).unwrap() else { panic!() };
        assert_eq!((&o["exit_node"], &o["endpoint"]), (&"100.64.0.1".into(), &true.into()));
        assert!(TailscaleModule.parse(RawEntry::Usub { protocol: "tailscale", config: &json!({}) }).unwrap().is_err());
    }
}
