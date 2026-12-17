//! Fake-clock tests: `now` is just a number.

use super::*;
use crate::assets::GeoAssets;
use crate::generate::tests::{fixture_geo, subscription_servers};
use crate::plan::PlanSettings;
use crate::settings::{GlobalSettings, LogLevel};

fn slots(physical: Option<&str>) -> Slots {
    Slots {
        physical_if: physical.map(str::to_string),
        tunnel_if: Some("foxy-wg".into()),
        tun_fd: None,
        asset_dir: "a".into(),
        l3_bridge: None,
        ..Default::default()
    }
}

fn settings(geo: GeoAssets) -> PlanSettings {
    PlanSettings {
        kill_switch: false,
        socks_port: 10808,
        http_port: 10809,
        allow_lan: false,
        log_level: LogLevel::Warn,
        strict_route: true,
        server_resolver: Default::default(),
        port_mode: crate::settings::PortMode::Separate,
        mixed_port: 0,
        proxy_auth: None,
        failover_after: 3,
        xray: Default::default(),
        sing_box: Default::default(),
        // the goldens show the routed L3 front router
        l3_routing: crate::settings::L3Routing::AllRules,
        tun_core: Default::default(),
        keep_logs: Default::default(),
        geo,
        probe_url: String::new(),
    }
}

/// `n` VLESS servers without routing rules (no assets needed).
fn plan(n: usize) -> ConnectPlan {
    let servers = subscription_servers(&GlobalSettings::default())
        .into_iter()
        .map(|(_, mut s)| {
            s.resolved =
                crate::settings::resolve(&GlobalSettings::default(), &Default::default(), None);
            s
        })
        .filter(|s| s.protocol == "vless")
        .take(n)
        .collect();
    ConnectPlan {
        servers,
        settings: settings(GeoAssets::default()),
        balancer: None,
    }
}

fn t(ms: u64) -> MonoMs {
    MonoMs(ms)
}

fn started(step: &Step) -> Option<ServerId> {
    step.effects.iter().find_map(|e| match e {
        Effect::Start { server, .. } => Some(*server),
        _ => None,
    })
}

fn has(step: &Step, f: impl Fn(&Effect) -> bool) -> bool {
    step.effects.iter().any(f)
}

fn stops(step: &Step) -> bool {
    has(step, |e| *e == Effect::StopEngines)
}

fn up(s: &mut Session, now: u64) -> Step {
    s.handle(t(now), Input::Fact(Fact::Up))
}

fn fail(s: &mut Session, now: u64, kind: FailKind) -> Step {
    s.handle(
        t(now),
        Input::Fact(Fact::Failed {
            kind,
            detail: "x".into(),
        }),
    )
}

fn state(s: &Session) -> SessionState {
    s.status(t(0)).state
}

#[test]
fn happy_path_and_session_time() {
    let p = plan(1);
    let id = p.servers[0].id;
    let mut s = Session::new(slots(Some("Ethernet")));
    let st = s.handle(t(1000), Input::Start(p));
    assert_eq!(started(&st), Some(id));
    assert_eq!(st.next_wake, Some(t(1000 + HANDSHAKE_MS)));
    assert!(has(&st, |e| matches!(e, Effect::Emit(_))));
    let st = up(&mut s, 3000);
    assert_eq!(st.next_wake, None);
    assert_eq!(state(&s), SessionState::Connected { server: id });
    assert_eq!(s.status(t(10_000)).connected_ms, Some(7000));
    let st = s.handle(t(11_000), Input::Stop);
    assert!(stops(&st));
    assert_eq!(state(&s), SessionState::Disconnected);
    assert_eq!(st.next_wake, None);
}

#[test]
fn handshake_deadline_fails_over_then_errors() {
    let p = plan(2);
    let (a, b) = (p.servers[0].id, p.servers[1].id);
    let mut s = Session::new(slots(Some("Ethernet")));
    s.handle(t(0), Input::Start(p));
    assert!(
        s.handle(t(HANDSHAKE_MS - 1), Input::Wake)
            .effects
            .is_empty()
    );
    let st = s.handle(t(HANDSHAKE_MS), Input::Wake);
    assert!(stops(&st));
    assert_eq!(started(&st), Some(b));
    let st = s.handle(t(2 * HANDSHAKE_MS), Input::Wake);
    assert!(stops(&st) && started(&st).is_none());
    let SessionState::Error { diagnosis } = state(&s) else {
        panic!("{:?}", state(&s))
    };
    assert_eq!(diagnosis.message, "diag-unreachable");
    assert_eq!(diagnosis.server, Some(b));
    let _ = a;
}

/// `n` servers of `protocol` (ikev2 or openvpn), ids 1000+.
fn plan_of(protocol: &str, n: usize) -> ConnectPlan {
    let mut p = plan(1);
    let base = p.servers.pop().unwrap();
    p.servers = (0..n)
        .map(|i| {
            let mut s = base.clone();
            s.id = ServerId(1000 + i as i64);
            s.protocol = protocol.into();
            s.data.value = match protocol {
                "ikev2" => serde_json::json!({ "kind": "ikev2", "host": format!("vpn{i}.example"), "username": "u", "password": "p" }),
                _ => serde_json::json!({ "remotes": [{ "host": format!("vpn{i}.example"), "port": 1194, "proto": "udp" }],
                    "username": "u", "password": "p", "ca": "-----BEGIN CERTIFICATE-----
AAAA
-----END CERTIFICATE-----
" }),
            };
            s
        })
        .collect();
    p
}

/// Fails the running attempt, then checks the next wake is `delay` later and that waking restarts `server`.
fn redial(s: &mut Session, now: u64, delay: u64, server: ServerId) {
    let st = fail(s, now, FailKind::TunnelLost);
    assert!(stops(&st));
    assert_eq!(st.next_wake, Some(t(now + delay)), "delay after a loss at {now}");
    assert!(s.handle(t(now + delay - 1), Input::Wake).effects.is_empty());
    assert_eq!(started(&s.handle(t(now + delay), Input::Wake)), Some(server));
}

#[test]
fn stateless_loss_after_up_is_an_error_without_retry() {
    let p = plan(2);
    let a = p.servers[0].id;
    let mut s = Session::new(slots(Some("Ethernet")));
    s.handle(t(0), Input::Start(p));
    up(&mut s, 100);
    let st = fail(&mut s, 1000, FailKind::TunnelLost);
    assert!(stops(&st) && started(&st).is_none());
    let SessionState::Error { diagnosis } = state(&s) else {
        panic!("{:?}", state(&s))
    };
    assert_eq!((diagnosis.message.as_str(), diagnosis.server), ("diag-tunnel-lost", Some(a)));
}

#[test]
fn ras_redials_three_times_then_fails_over_once_then_errors() {
    let p = plan_of("ikev2", 2);
    let (a, b) = (p.servers[0].id, p.servers[1].id);
    let mut s = Session::new(slots(Some("Ethernet")));
    assert_eq!(started(&s.handle(t(0), Input::Start(p))), Some(a));
    up(&mut s, 100);
    let mut now = 1000;
    for _ in 0..3 {
        redial(&mut s, now, 60_000, a);
        now += 60_000 + 10;
    }
    // fourth loss: the failover pass
    assert_eq!(started(&fail(&mut s, now, FailKind::Unreachable)), Some(b));
    fail(&mut s, now + 1, FailKind::Unreachable);
    assert!(matches!(state(&s), SessionState::Error { .. }));
}

#[test]
fn system_vpn_dial_gets_the_longer_deadline_and_keeps_its_own_error() {
    let p = plan_of("ikev2", 1);
    let mut s = Session::new(slots(Some("Ethernet")));
    assert_eq!(s.handle(t(0), Input::Start(p)).next_wake, Some(t(SYSTEM_VPN_HANDSHAKE_MS)));
    // still dialing after the proxy deadline
    assert!(s.handle(t(HANDSHAKE_MS), Input::Wake).effects.is_empty());
    assert!(matches!(state(&s), SessionState::Connecting { .. }));
    // the runner's own verdict (a sign-in error at its 30 s bound) is what the user sees
    fail(&mut s, 30_000, FailKind::EngineStart);
    let SessionState::Error { diagnosis } = state(&s) else { panic!("{:?}", state(&s)) };
    assert_eq!(diagnosis.message, "diag-engine-start");
}

#[test]
fn openvpn_redials_without_end_after_one_failover_pass() {
    let p = plan_of("openvpn", 2);
    let (a, b) = (p.servers[0].id, p.servers[1].id);
    let mut s = Session::new(slots(Some("Ethernet")));
    s.handle(t(0), Input::Start(p));
    up(&mut s, 100);
    let mut now = 1000;
    for delay in [5_000, 10_000, 20_000] {
        redial(&mut s, now, delay, a);
        now += delay + 10;
    }
    assert_eq!(started(&fail(&mut s, now, FailKind::Unreachable)), Some(b));
    // b fails too: back to a, redialing on (40 s, then capped at 300 s), never Error
    let st = fail(&mut s, now + 1, FailKind::Unreachable);
    assert_eq!(st.next_wake, Some(t(now + 1 + 40_000)));
    now += 1 + 40_000;
    assert_eq!(started(&s.handle(t(now), Input::Wake)), Some(a));
    for delay in [80_000, 160_000, 300_000, 300_000] {
        redial(&mut s, now, delay, a);
        now += delay + 10;
    }
    assert!(matches!(state(&s), SessionState::Connecting { .. }));
    // once up on a, a new outage starts again from 5 s and gets its own failover pass
    up(&mut s, now);
    now += 1;
    for delay in [5_000, 10_000, 20_000] {
        redial(&mut s, now, delay, a);
        now += delay + 10;
    }
    assert_eq!(started(&fail(&mut s, now, FailKind::Unreachable)), Some(b));
}

#[test]
fn stateless_failed_rebind_fails_over() {
    let p = plan(2);
    let b = p.servers[1].id;
    let mut s = Session::new(slots(Some("Ethernet")));
    s.handle(t(0), Input::Start(p));
    up(&mut s, 100);
    s.handle(t(200), Input::Fact(Fact::NetworkChanged { slots: slots(Some("Wi-Fi")) }));
    s.handle(t(200 + SETTLE_MS), Input::Wake);
    assert_eq!(started(&fail(&mut s, 2000, FailKind::Unreachable)), Some(b));
}

#[test]
fn openvpn_alone_redials_forever() {
    let p = plan_of("openvpn", 1);
    let a = p.servers[0].id;
    let mut s = Session::new(slots(Some("Ethernet")));
    s.handle(t(0), Input::Start(p));
    up(&mut s, 100);
    let mut now = 1000;
    for delay in [5_000, 10_000, 20_000, 40_000, 80_000, 160_000, 300_000] {
        redial(&mut s, now, delay, a);
        now += delay + 10;
    }
}

#[test]
fn engine_start_is_not_retried_on_the_same_server() {
    let p = plan_of("ikev2", 2);
    let b = p.servers[1].id;
    let mut s = Session::new(slots(Some("Ethernet")));
    s.handle(t(0), Input::Start(p));
    up(&mut s, 1);
    let st = fail(&mut s, 5, FailKind::EngineStart);
    assert_eq!(started(&st), Some(b));
}

#[test]
fn server_certificate_fails_over_without_redial_then_says_why() {
    let p = plan_of("ikev2", 2);
    let (a, b) = (p.servers[0].id, p.servers[1].id);
    let mut s = Session::new(slots(Some("Ethernet")));
    assert_eq!(started(&s.handle(t(0), Input::Start(p))), Some(a));
    up(&mut s, 1);
    // lost while up: no 60 s redial of a, straight to b
    assert_eq!(started(&fail(&mut s, 5, FailKind::ServerCertificate)), Some(b));
    fail(&mut s, 6, FailKind::ServerCertificate);
    let SessionState::Error { diagnosis } = state(&s) else { panic!("{:?}", state(&s)) };
    assert_eq!(diagnosis.message, "diag-server-certificate");
}

#[test]
fn late_wake_is_resume_not_timeout() {
    let p = plan(2);
    let a = p.servers[0].id;
    let mut s = Session::new(slots(Some("Ethernet")));
    s.handle(t(0), Input::Start(p));
    let st = s.handle(t(HANDSHAKE_MS + 60_000), Input::Wake);
    assert!(stops(&st) && started(&st).is_none());
    assert_eq!(st.next_wake, Some(t(HANDSHAKE_MS + 60_000 + SETTLE_MS)));
    let st = s.handle(t(HANDSHAKE_MS + 60_000 + SETTLE_MS), Input::Wake);
    assert_eq!(started(&st), Some(a), "same server, no failover");
}

#[test]
fn network_changes() {
    let mut s = Session::new(slots(Some("Ethernet")));
    s.handle(t(0), Input::Start(plan(1)));
    up(&mut s, 1);
    // our own adapter appearing: same physical_if, nothing happens
    let st = s.handle(
        t(2),
        Input::Fact(Fact::NetworkChanged {
            slots: slots(Some("Ethernet")),
        }),
    );
    assert!(st.effects.is_empty());
    // roaming: restart after settling, bound to the new adapter
    let st = s.handle(
        t(3),
        Input::Fact(Fact::NetworkChanged {
            slots: slots(Some("Wi-Fi")),
        }),
    );
    assert!(stops(&st));
    assert_eq!(st.next_wake, Some(t(3 + SETTLE_MS)));
    let st = s.handle(t(3 + SETTLE_MS), Input::Wake);
    let Some(Effect::Start { generated, .. }) = st
        .effects
        .iter()
        .find(|e| matches!(e, Effect::Start { .. }))
    else {
        panic!()
    };
    assert!(
        generated
            .xray
            .as_ref()
            .unwrap()
            .contains("\"interface\": \"Wi-Fi\"")
    );
    up(&mut s, 2000);
    // network gone: stop and wait without a deadline, then come back
    let st = s.handle(
        t(3000),
        Input::Fact(Fact::NetworkChanged { slots: slots(None) }),
    );
    assert!(stops(&st));
    assert_eq!(st.next_wake, None);
    assert!(matches!(state(&s), SessionState::Connecting { .. }));
    let st = s.handle(
        t(9000),
        Input::Fact(Fact::NetworkChanged {
            slots: slots(Some("Wi-Fi")),
        }),
    );
    assert_eq!(st.next_wake, Some(t(9000 + SETTLE_MS)));
    assert!(started(&s.handle(t(9000 + SETTLE_MS), Input::Wake)).is_some());
}

#[test]
fn no_network_at_start_waits_and_failed_no_network_never_fails_over() {
    let mut s = Session::new(slots(None));
    let st = s.handle(t(0), Input::Start(plan(2)));
    assert!(started(&st).is_none());
    assert_eq!(st.next_wake, None);
    let st = s.handle(
        t(5),
        Input::Fact(Fact::NetworkChanged {
            slots: slots(Some("Ethernet")),
        }),
    );
    assert_eq!(st.next_wake, Some(t(5 + SETTLE_MS)));
    let first = started(&s.handle(t(5 + SETTLE_MS), Input::Wake)).unwrap();
    let st = fail(&mut s, 2000, FailKind::NoNetwork);
    assert!(started(&st).is_none());
    assert!(
        matches!(state(&s), SessionState::Connecting { attempt: 0, server } if server == first)
    );
}

#[test]
fn assets_gate_the_start() {
    let (geo, _) = fixture_geo();
    let servers = subscription_servers(&GlobalSettings::default());
    let refs: Vec<AssetRef> = geo.all().into_iter().cloned().collect();
    let p = ConnectPlan {
        servers: vec![servers[1].1.clone()],
        settings: settings(geo),
        balancer: None,
    };
    let mut s = Session::new(slots(Some("Ethernet")));
    let st = s.handle(t(0), Input::Start(p.clone()));
    assert_eq!(st.effects[0], Effect::NeedAssets(refs.clone()));
    assert_eq!(st.next_wake, None, "a download in progress has no deadline");
    for r in &refs[..refs.len() - 1] {
        assert!(started(&s.handle(t(1), Input::Fact(Fact::AssetStored(r.clone())))).is_none());
        s.handle(t(1), Input::Fact(Fact::AssetStored(r.clone()))); // duplicates are ignored
    }
    assert!(
        started(&s.handle(
            t(2),
            Input::Fact(Fact::AssetStored(refs.last().unwrap().clone()))
        ))
        .is_some()
    );

    let mut s = Session::new(slots(Some("Ethernet")));
    s.handle(t(0), Input::Start(p));
    s.handle(
        t(1),
        Input::Fact(Fact::AssetFailed {
            asset: refs[0].clone(),
        }),
    );
    let SessionState::Error { diagnosis } = state(&s) else {
        panic!()
    };
    assert_eq!(diagnosis.message, "diag-asset-failed");
}

#[test]
fn stale_facts_are_ignored() {
    let mut s = Session::new(slots(Some("Ethernet")));
    assert!(up(&mut s, 0).effects.is_empty());
    s.handle(t(0), Input::Start(plan(1)));
    up(&mut s, 1);
    fail(&mut s, 2, FailKind::TunnelLost); // now in backoff
    assert!(up(&mut s, 3).effects.is_empty());
    assert!(fail(&mut s, 4, FailKind::TunnelLost).effects.is_empty());
    s.handle(t(5), Input::Stop);
    assert!(fail(&mut s, 6, FailKind::Unreachable).effects.is_empty());
}

#[test]
fn stats_stay_monotonic_across_restarts() {
    let mut s = Session::new(slots(Some("Ethernet")));
    s.handle(t(0), Input::Start(plan_of("openvpn", 1)));
    up(&mut s, 1);
    let st = s.handle(
        t(2),
        Input::Fact(Fact::Stats {
            up_bytes: 100,
            down_bytes: 1000,
        }),
    );
    assert!(has(
        &st,
        |e| matches!(e, Effect::Emit(ev) if ev.down_bytes == 1000)
    ));
    fail(&mut s, 3, FailKind::TunnelLost);
    s.handle(t(5003), Input::Wake);
    up(&mut s, 5004);
    s.handle(
        t(5005),
        Input::Fact(Fact::Stats {
            up_bytes: 5,
            down_bytes: 50,
        }),
    );
    let ev = s.status(t(5006));
    assert_eq!((ev.up_bytes, ev.down_bytes), (105, 1050));
    assert_eq!(ev.connected_ms, Some(5005), "session time spans reconnects");
}

#[test]
fn start_while_connected_switches() {
    let mut s = Session::new(slots(Some("Ethernet")));
    s.handle(t(0), Input::Start(plan(1)));
    up(&mut s, 1);
    let p = plan(2);
    let other = p.servers[1].id;
    let st = s.handle(
        t(5),
        Input::Start(ConnectPlan {
            servers: vec![p.servers[1].clone()],
            settings: p.settings,
            balancer: None,
        }),
    );
    let stop_at = st
        .effects
        .iter()
        .position(|e| *e == Effect::StopEngines)
        .unwrap();
    let start_at = st
        .effects
        .iter()
        .position(|e| matches!(e, Effect::Start { .. }))
        .unwrap();
    assert!(stop_at < start_at);
    assert_eq!(started(&st), Some(other));
    assert_eq!(
        s.status(t(6)).connected_ms,
        None,
        "a new session starts its own clock"
    );
}

#[test]
fn empty_plan_and_udp_diagnosis() {
    let mut s = Session::new(slots(Some("Ethernet")));
    s.handle(
        t(0),
        Input::Start(ConnectPlan {
            servers: vec![],
            settings: settings(GeoAssets::default()),
            balancer: None,
        }),
    );
    assert!(
        matches!(state(&s), SessionState::Error { ref diagnosis } if diagnosis.message == "diag-no-server")
    );

    let (geo, _) = fixture_geo();
    let wg = subscription_servers(&GlobalSettings::default())
        .into_iter()
        .find(|(_, s)| s.protocol == "wireguard")
        .unwrap()
        .1;
    let mut s = Session::new(slots(Some("Ethernet")));
    let st = s.handle(
        t(0),
        Input::Start(ConnectPlan {
            servers: vec![wg],
            settings: settings(geo.clone()),
            balancer: None,
        }),
    );
    for r in geo.all() {
        s.handle(t(1), Input::Fact(Fact::AssetStored(r.clone())));
    }
    let _ = st;
    s.handle(t(1 + HANDSHAKE_MS), Input::Wake);
    let SessionState::Error { diagnosis } = state(&s) else {
        panic!("{:?}", state(&s))
    };
    assert_eq!(diagnosis.message, "diag-udp-blocked");
}

/// Random inputs: never panic, never start without a physical binding, never schedule a wake in the past.
#[test]
fn random_inputs_hold_invariants() {
    let mut seed: u64 = 0x5eed;
    let mut rnd = |n: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % n
    };
    for _ in 0..200 {
        let mut s = Session::new(slots(Some("Ethernet")));
        let mut now = 0u64;
        let mut physical = true;
        for _ in 0..60 {
            now += rnd(20_000);
            let input = match rnd(9) {
                0 => Input::Start(plan(1 + rnd(3) as usize)),
                1 => Input::Stop,
                2 => Input::Wake,
                3 => Input::Resumed,
                4 => Input::Fact(Fact::Up),
                5 => Input::Fact(Fact::Failed {
                    kind: [
                        FailKind::EngineStart,
                        FailKind::TunnelLost,
                        FailKind::Unreachable,
                        FailKind::NoNetwork,
                        FailKind::ServerCertificate,
                    ][rnd(5) as usize],
                    detail: String::new(),
                }),
                6 => {
                    physical = rnd(3) != 0;
                    let name = if rnd(2) == 0 { "Ethernet" } else { "Wi-Fi" };
                    Input::Fact(Fact::NetworkChanged {
                        slots: slots(physical.then_some(name)),
                    })
                }
                7 => Input::Fact(Fact::Stats {
                    up_bytes: rnd(1000),
                    down_bytes: rnd(1000),
                }),
                _ => Input::Wake,
            };
            let st = s.handle(t(now), input);
            if let Some(w) = st.next_wake {
                assert!(w.0 >= now);
            }
            if started(&st).is_some() {
                assert!(physical, "started without a physical adapter");
            }
        }
    }
}

#[test]
fn balancer_health_check_switches_after_misses() {
    let mut p = plan(3);
    p.balancer = Some(crate::plan::PlanBalancer {
        strategy: "FAILOVER".into(),
        url: "https://probe.example/".into(),
        interval_secs: 30,
        timeout_ms: 5000,
        max_failures: 2,
    });
    let ids: Vec<ServerId> = p.servers.iter().map(|s| s.id).collect();
    let mut s = Session::new(slots(Some("Ethernet")));
    s.handle(t(0), Input::Start(p));
    let st = up(&mut s, 10);
    assert_eq!(st.next_wake, Some(t(30_010)), "the first check is one interval after Up");
    let probe = |st: &Step| has(st, |e| matches!(e, Effect::Probe { url, timeout_ms: 5000 } if url == "https://probe.example/"));
    let st = s.handle(t(30_010), Input::Wake);
    assert!(probe(&st));
    // an ok resets; one miss isn't enough
    s.handle(t(30_100), Input::Fact(Fact::ProbeResult { ok: false }));
    s.handle(t(30_200), Input::Fact(Fact::ProbeResult { ok: true }));
    let st = s.handle(t(30_300), Input::Fact(Fact::ProbeResult { ok: false }));
    assert!(!stops(&st));
    let st = s.handle(t(60_010), Input::Wake);
    assert!(probe(&st));
    // the second miss in a row: the next member in list order
    let st = s.handle(t(60_100), Input::Fact(Fact::ProbeResult { ok: false }));
    assert!(stops(&st));
    assert_eq!(started(&st), Some(ids[1]));
    // it fails too: the third one
    let st = fail(&mut s, 61_000, FailKind::Unreachable);
    assert_eq!(started(&st), Some(ids[2]));
    up(&mut s, 62_000);
    assert!(matches!(state(&s), SessionState::Connected { .. }));
    // a stateless member lost while up fails over too (not an error, as for a plain server)
    let st = fail(&mut s, 63_000, FailKind::TunnelLost);
    assert_eq!(started(&st), Some(ids[0]));
    // probe answers outside Up are ignored
    let mut idle = Session::new(slots(Some("Ethernet")));
    assert!(idle.handle(t(0), Input::Fact(Fact::ProbeResult { ok: false })).effects.is_empty());
}

#[test]
fn no_probe_without_a_balancer() {
    let mut s = Session::new(slots(Some("Ethernet")));
    s.handle(t(0), Input::Start(plan(2)));
    assert_eq!(up(&mut s, 10).next_wake, None);
}

#[test]
fn server_notices_reach_live_info_and_the_start_effect() {
    let mut p = plan_of("ikev2", 1);
    p.servers[0].notices = vec!["notice-traffic-mode-local".into()];
    let mut s = Session::new(slots(Some("Ethernet")));
    assert_eq!(s.status(t(0)).traffic_mode, None);
    let st = s.handle(t(0), Input::Start(p));
    let Some(Effect::Start { generated, .. }) = st.effects.iter().find(|e| matches!(e, Effect::Start { .. })) else { panic!() };
    assert_eq!(generated.network.notices.first().map(String::as_str), Some("notice-traffic-mode-local"));
    let now = s.status(t(1));
    assert_eq!(now.notices.first().map(String::as_str), Some("notice-traffic-mode-local"));
    assert_eq!(now.traffic_mode, Some(foxy_module::TrafficMode::Tun));
    s.handle(t(2), Input::Stop);
    let off = s.status(t(3));
    assert!(off.notices.is_empty() && off.traffic_mode.is_none());
}

#[test]
fn error_heading_by_cause() {
    for (reason, heading) in [
        ("diag-unreachable", "ui-error-server"),
        ("diag-server-certificate", "ui-error-server"),
        ("something-new", "ui-error-server"),
        ("diag-engine-start", "ui-error-local"),
        ("diag-plan-failed", "ui-error-local"),
        ("ui-portable-declined", "ui-error-permission"),
        ("ui-service-lost", "ui-error-service"),
        ("ui-set-ks-on", "ui-error-blocked"),
    ] {
        assert_eq!(error_heading(reason), heading, "{reason}");
        for ftl in [include_str!("../../../../i18n/en/ui.ftl"), include_str!("../../../../i18n/fa/ui.ftl")] {
            assert!(ftl.contains(&format!("\n{heading} = ")), "{heading} missing");
        }
    }
}
