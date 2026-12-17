//! Capability intersection: what the user asked for, what the protocol can do and what the platform implements.
//! Only gaps are reported (never "weak" labels), and a gap never blocks connecting.

use foxy_module::{Engine, LatencyMethod, ModuleCaps, TrafficMode};
use serde::{Deserialize, Serialize};

use crate::settings::{Ipv6Mode, Resolved, Scope};

/// Declared by the platform at init.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformCaps {
    pub engines: Vec<Engine>,
    pub traffic_modes: Vec<TrafficMode>,
    pub latency: Vec<LatencyMethod>,
    pub per_app_routing: bool,
    pub kill_switch: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Feature {
    Engine(Engine),
    TrafficMode(TrafficMode),
    CustomDns,
    RoutingRules,
    AppRules,
    Ipv6,
    KillSwitch,
}

/// One thing that won't be applied. `message` is a Fluent id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CapNote {
    pub feature: Feature,
    pub message: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CapReport {
    pub notes: Vec<CapNote>,
    /// The traffic mode that will actually be used.
    pub traffic_mode: TrafficMode,
    /// The latency method that will actually be used; `None` = no method works here.
    pub latency: Option<LatencyMethod>,
}

pub fn intersect(
    module: &ModuleCaps,
    platform: &PlatformCaps,
    wanted: &Resolved,
    latency: LatencyMethod,
    kill_switch: bool,
) -> CapReport {
    let mut notes = Vec::new();
    let mut note = |feature, message| notes.push(CapNote { feature, message });
    if !platform.engines.contains(&module.engine) {
        note(Feature::Engine(module.engine), "cap-engine-missing");
    }
    let usable =
        |m: &TrafficMode| module.traffic_modes.contains(m) && platform.traffic_modes.contains(m);
    let mode = wanted.traffic_mode.value;
    let traffic_mode = if usable(&mode) {
        mode
    } else {
        note(Feature::TrafficMode(mode), "cap-traffic-mode");
        [
            TrafficMode::Tun,
            TrafficMode::SystemProxy,
            TrafficMode::LocalProxy,
        ]
        .into_iter()
        .find(usable)
        .unwrap_or(mode)
    };
    if wanted.dns.scope != Scope::Global && !module.custom_dns {
        note(Feature::CustomDns, "cap-custom-dns");
    }
    let routing = &wanted.routing.value;
    if !routing.is_empty() && !module.routing_rules {
        note(Feature::RoutingRules, "cap-routing-rules");
    }
    if routing.has_app_rules() && (!platform.per_app_routing || traffic_mode != TrafficMode::Tun) {
        note(Feature::AppRules, "cap-app-rules");
    }
    if wanted.ipv6.value == Ipv6Mode::Route && !module.ipv6 {
        note(Feature::Ipv6, "cap-ipv6");
    }
    if kill_switch && !platform.kill_switch {
        note(Feature::KillSwitch, "cap-kill-switch");
    }
    let works = |m: &LatencyMethod| module.latency.contains(m) && platform.latency.contains(m);
    let latency = if works(&latency) {
        Some(latency)
    } else {
        module.latency.iter().copied().find(works)
    };
    CapReport {
        notes,
        traffic_mode,
        latency,
    }
}

/// The live-info note when the protocol itself can't use the wanted traffic mode (SSTP, WireGuard… always tunnel
/// the whole system). A mode only the platform lacks is not this server's doing, so it gets none.
pub fn ignored_mode(module: &ModuleCaps, wanted: TrafficMode) -> Option<&'static str> {
    match wanted {
        _ if module.traffic_modes.contains(&wanted) => None,
        TrafficMode::LocalProxy => Some("notice-traffic-mode-local"),
        TrafficMode::SystemProxy => Some("notice-traffic-mode-system"),
        TrafficMode::Tun => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::routing::{Action, Matcher, Routing, Rule};
    use crate::settings::{GlobalSettings, Overrides, resolve};

    fn windows() -> PlatformCaps {
        PlatformCaps {
            engines: vec![Engine::Xray, Engine::SingBox, Engine::WireGuardNt],
            traffic_modes: vec![
                TrafficMode::Tun,
                TrafficMode::SystemProxy,
                TrafficMode::LocalProxy,
            ],
            latency: vec![
                LatencyMethod::TcpConnect,
                LatencyMethod::Icmp,
                LatencyMethod::RealDelay,
            ],
            per_app_routing: true,
            kill_switch: true,
        }
    }

    fn wg() -> ModuleCaps {
        ModuleCaps {
            engine: Engine::WireGuardNt,
            traffic_modes: &[TrafficMode::Tun],
            latency: &[LatencyMethod::Icmp],
            udp: true,
            custom_dns: true,
            routing_rules: true,
            ipv6: true,
        }
    }

    #[test]
    fn udp_only_falls_back_to_icmp_and_tun() {
        let mut g = GlobalSettings::default();
        g.traffic_mode = TrafficMode::SystemProxy;
        let r = resolve(&g, &Overrides::default(), None);
        let rep = intersect(&wg(), &windows(), &r, LatencyMethod::TcpConnect, false);
        assert_eq!(rep.latency, Some(LatencyMethod::Icmp));
        assert_eq!(rep.traffic_mode, TrafficMode::Tun);
        assert_eq!(
            rep.notes,
            vec![CapNote {
                feature: Feature::TrafficMode(TrafficMode::SystemProxy),
                message: "cap-traffic-mode"
            }]
        );
    }

    #[test]
    fn tun_only_protocol_notes_the_ignored_mode() {
        assert_eq!(ignored_mode(&wg(), TrafficMode::LocalProxy), Some("notice-traffic-mode-local"));
        assert_eq!(ignored_mode(&wg(), TrafficMode::SystemProxy), Some("notice-traffic-mode-system"));
        assert_eq!(ignored_mode(&wg(), TrafficMode::Tun), None);
        // a proxy protocol can do every mode: a platform without system proxy (Android) is not its doing
        let proxy = ModuleCaps {
            engine: Engine::Xray,
            traffic_modes: &[TrafficMode::Tun, TrafficMode::SystemProxy, TrafficMode::LocalProxy],
            ..wg()
        };
        assert_eq!(ignored_mode(&proxy, TrafficMode::SystemProxy), None);
        assert_eq!(ignored_mode(&proxy, TrafficMode::LocalProxy), None);
    }

    #[test]
    fn app_rules_without_platform_support() {
        let mut g = GlobalSettings::default();
        g.routing = Routing {
            rules: vec![Rule {
                matchers: vec![Matcher::App("a.exe".into())],
                action: Action::Direct,
            }],
            ..Default::default()
        };
        let r = resolve(&g, &Overrides::default(), None);
        let mut p = windows();
        p.per_app_routing = false;
        p.engines.clear();
        let rep = intersect(&wg(), &p, &r, LatencyMethod::Icmp, true);
        let features: Vec<_> = rep.notes.iter().map(|n| n.feature.clone()).collect();
        assert_eq!(
            features,
            vec![Feature::Engine(Engine::WireGuardNt), Feature::AppRules]
        );
    }
}
