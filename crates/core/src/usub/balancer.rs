//! USUB balancers (§4.6): a server row that connects through other servers of its subscription. Stored with
//! protocol `balancer` and this document; [`BalancerModule`] keeps the server-shaped API working, and
//! `Core::connect_plan` turns a balancer into its members.

use foxy_module::{
    Endpoint, Engine, Export, ExportKind, FieldIssue, FormSchema, LatencyMethod, ModuleCaps, ModuleError, Outbound,
    Parsed, ProtocolModule, RawEntry, Result, TrafficMode,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The stored document.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Balancer {
    /// `FAILOVER`, `LOWEST_LATENCY`, `ROUND_ROBIN` or `RANDOM`.
    pub strategy: String,
    /// Provider ids of the members, in failover order.
    pub member_ids: Vec<String>,
    pub health_check: HealthCheck,
}

/// Clamped values (DEFAULTS.md); `url` empty = the user's real-delay URL.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct HealthCheck {
    pub url: String,
    pub interval_secs: u32,
    pub timeout_ms: u32,
    pub tolerance_ms: u32,
    pub max_failures: u32,
}

impl Default for HealthCheck {
    fn default() -> Self {
        Self { url: String::new(), interval_secs: 300, timeout_ms: 5000, tolerance_ms: 50, max_failures: 2 }
    }
}

impl Balancer {
    /// USUB `Balancer`: `Err` = the row stays, unusable, with this reason. `member_ids` are checked by the caller.
    pub fn from_usub(v: &Value) -> std::result::Result<(Self, Vec<String>), String> {
        let strategy = match v["strategy"].as_str() {
            Some("BALANCER_STRATEGY_FAILOVER") => "FAILOVER",
            Some("BALANCER_STRATEGY_LOWEST_LATENCY") => "LOWEST_LATENCY",
            Some("BALANCER_STRATEGY_ROUND_ROBIN") => "ROUND_ROBIN",
            Some("BALANCER_STRATEGY_RANDOM") => "RANDOM",
            _ => return Err("needs a newer app (balancer strategy)".into()),
        };
        let mut notes = Vec::new();
        if matches!(strategy, "ROUND_ROBIN" | "RANDOM") {
            notes.push(format!("{} runs as lowest latency (no per-connection spreading in this app)", strategy.to_lowercase().replace('_', " ")));
        }
        let h = &v["health_check"];
        let n = |k: &str, def: u32, lo: u32, hi: u32| h[k].as_u64().map_or(def, |x| (x.min(u64::from(u32::MAX)) as u32).clamp(lo, hi));
        let url = h["url"].as_str().filter(|u| u.starts_with("https://") || u.starts_with("http://")).unwrap_or_default();
        let b = Self {
            strategy: strategy.into(),
            member_ids: v["member_ids"].as_array().into_iter().flatten().filter_map(|m| m.as_str().map(str::to_string)).take(64).collect(),
            health_check: HealthCheck {
                url: url.into(),
                interval_secs: n("interval_secs", 300, 30, 3600),
                timeout_ms: n("timeout_ms", 5000, 1000, 30000),
                tolerance_ms: n("tolerance_ms", 50, 0, 1000),
                max_failures: n("max_failures", 2, 1, 10),
            },
        };
        Ok((b, notes))
    }
}

pub struct BalancerModule;

impl ProtocolModule for BalancerModule {
    fn id(&self) -> &'static str {
        super::BALANCER
    }
    fn label(&self) -> &'static str {
        "protocol-balancer"
    }
    fn parse(&self, _: RawEntry<'_>) -> Option<Result<Parsed>> {
        None
    }
    fn endpoint(&self, _: &Value) -> Result<Endpoint> {
        Ok(Endpoint { host: String::new(), port: 0 })
    }
    fn hosts(&self, _: &Value) -> Result<Vec<String>> {
        Ok(Vec::new())
    }
    fn credential(&self, _: &Value) -> Result<String> {
        Ok(String::new())
    }
    fn exports(&self) -> &'static [ExportKind] {
        &[]
    }
    fn export(&self, kind: ExportKind, _: &Value, _: &str) -> Result<Export> {
        Err(ModuleError::Unsupported(format!("{kind:?} export of a balancer")))
    }
    fn template(&self) -> Value {
        serde_json::to_value(Balancer::default()).expect("serialisable")
    }
    fn form(&self) -> FormSchema {
        FormSchema { sections: Vec::new() }
    }
    fn validate(&self, _: &Value) -> Vec<FieldIssue> {
        Vec::new()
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
    fn outbound(&self, _: &Value) -> Result<Outbound> {
        Err(ModuleError::Unsupported("a balancer connects through its members".into()))
    }
}
