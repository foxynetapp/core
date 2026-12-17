//! The connection state machine. It runs inside the runner and never reads a clock: the runner calls
//! `handle(now, input)`, executes the effects, sleeps until `next_wake` and then sends `Input::Wake`.

use serde::{Deserialize, Serialize};

use foxy_module::{Reconnect, TrafficMode};

use crate::assets::AssetRef;
use crate::model::{MonoMs, ServerId};
use crate::plan::{ConnectPlan, Generated, Slots};

#[derive(Debug, Clone, PartialEq)]
pub enum Input {
    Start(ConnectPlan),
    Stop,
    Fact(Fact),
    /// `next_wake` was reached.
    Wake,
    /// The machine slept or hibernated; deadlines may have passed in a jump.
    Resumed,
}

/// What the runner observed.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum Fact {
    /// Engines started and the tunnel carries traffic.
    Up,
    /// A failure while connecting or connected. `detail` (engine text) stays in the service log.
    Failed {
        kind: FailKind,
        detail: String,
    },
    /// The physical network changed (new default adapter, address, or none).
    NetworkChanged {
        slots: Slots,
    },
    Stats {
        up_bytes: u64,
        down_bytes: u64,
    },
    /// The answer to `Effect::Probe` (only an explicit `false` counts as a miss).
    ProbeResult { ok: bool },
    /// An asset the plan references is stored (sent at once for files the runner already holds).
    AssetStored(AssetRef),
    /// An asset couldn't be fetched or failed verification.
    AssetFailed {
        asset: AssetRef,
    },
}

/// Failure classes the session logic decides on (failover, diagnosis).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum FailKind {
    /// The engine refused its config or couldn't start (also: TUN adapter creation failed after retries).
    EngineStart,
    /// The tunnel was up and broke.
    TunnelLost,
    /// No traffic got through (handshake, proxy dial, QUIC reply).
    Unreachable,
    /// The server's host name didn't resolve (the runner's [`crate::plan::Slots::server_ips`]); fails over.
    DnsFailed,
    /// There is no usable physical network.
    NoNetwork,
    /// The server's TLS certificate was refused (expired, not yet valid, wrong name, untrusted or revoked): not
    /// redialled on the same server, since only its operator can fix it; fails over.
    ServerCertificate,
}

/// What the runner must do now.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum Effect {
    /// Start the engines with these configs and apply the network plan.
    Start {
        server: ServerId,
        generated: Box<Generated>,
    },
    /// Stop the engines and undo the network plan (the kill-switch block stays if on).
    StopEngines,
    /// Every asset the plan references; answer each with `AssetStored` (at once if already held) or `AssetFailed`.
    NeedAssets(Vec<AssetRef>),
    /// Forward to the UI.
    Emit(SessionEvent),
    /// A balancer's health check: request `url` through the running tunnel (any 2xx is ok) within `timeout_ms`, then
    /// answer `Fact::ProbeResult`. A runner that can't probe ignores it (no health checks then).
    Probe { url: String, timeout_ms: u32 },
}

#[derive(Debug, Clone, PartialEq)]
pub struct Step {
    pub effects: Vec<Effect>,
    /// Call `handle(.., Wake)` at this time; `None` = only on the next input.
    pub next_wake: Option<MonoMs>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SessionState {
    Disconnected,
    /// Waiting for assets or the engines; `attempt` indexes the plan's server list.
    Connecting {
        server: ServerId,
        attempt: u32,
    },
    Connected {
        server: ServerId,
    },
    /// Every server in the plan failed.
    Error {
        diagnosis: Diagnosis,
    },
}

/// A plain-language finding for "Have a problem?". `message` is a Fluent id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnosis {
    pub message: String,
    pub kind: Option<FailKind>,
    /// The server that failed last; the UI may suggest a TCP server for `diag-udp-blocked`.
    pub server: Option<ServerId>,
}

/// The error card's heading (a Fluent id) for a failure's reason id: a diagnosis, or a shell's own cause (the
/// portable service, the kill-switch block). An unknown id is taken as the server's side.
pub fn error_heading(reason_id: &str) -> &'static str {
    match reason_id {
        "diag-engine-start" | "diag-asset-failed" | "diag-no-server" | "diag-plan-failed" => "ui-error-local",
        "ui-portable-declined" | "ui-portable-no-agent" => "ui-error-permission",
        "ui-portable-failed" | "ui-portable-installed-busy" | "ui-service-lost" => "ui-error-service",
        "ui-set-ks-on" => "ui-error-blocked",
        _ => "ui-error-server",
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionEvent {
    pub state: SessionState,
    pub up_bytes: u64,
    pub down_bytes: u64,
    /// Time connected so far (so a restarted UI can show session time).
    pub connected_ms: Option<u64>,
    /// Fluent ids of notes for the main screen while the session runs (`notice-server-dns-fallback`).
    #[serde(default)]
    pub notices: Vec<String>,
    /// The traffic mode the running attempt uses (after capability fallback); `None` when no session runs.
    #[serde(default)]
    pub traffic_mode: Option<TrafficMode>,
}
/// Handshake deadline: no `Up` by then counts as `Unreachable`.
pub const HANDSHAKE_MS: u64 = 15_000;
/// The deadline for an OS VPN dial (IKEv2, L2TP, SSTP, PPTP). Runners bound each step of these dials at 30 s (L2TP:
/// IPsec, then PPP) and report the OS's own error, which an earlier deadline would hide; this is only the backstop.
pub const SYSTEM_VPN_HANDSHAKE_MS: u64 = 70_000;
/// Wait after a physical network change before restarting (Wi-Fi roaming sends bursts).
pub const SETTLE_MS: u64 = 1_500;
/// An unlimited redial (OpenVPN) still tries the failover list once after this many same-server tries.
const UNLIMITED_TRIES_BEFORE_FAILOVER: u32 = 3;
/// A `Wake` this late means the machine slept: treat it as `Resumed`.
const LATE_WAKE_MS: u64 = 5_000;

#[derive(Debug, Clone, PartialEq)]
enum Phase {
    Idle,
    Error(Diagnosis),
    WaitingAssets(Vec<AssetRef>),
    Starting { deadline: MonoMs },
    Up,
    Backoff { until: MonoMs },
    Settling { until: MonoMs },
    NoNetwork,
}

/// One session. Holds the plan in memory only; dropped on Stop.
///
/// Runner contract: bump an epoch on every `Effect::Start` / `Effect::StopEngines` and drop facts from older
/// epochs before calling `handle` (core can't tell attempts apart). Send `AssetFailed` if the UI pipe drops while
/// assets are pending.
#[derive(Debug)]
pub struct Session {
    slots: Slots,
    plan: Option<ConnectPlan>,
    phase: Phase,
    /// Index into `plan.servers`.
    attempt: usize,
    /// Same-server retries since the last loss.
    tries: u32,
    /// The server that was up last (index into `plan.servers`); its module's [`Reconnect`] decides after a loss.
    home: Option<usize>,
    /// Failover candidates left in the pass after a loss; `Some` while that pass runs.
    pass: Option<Vec<usize>>,
    /// The one failover pass after a loss is spent.
    passed: bool,
    since: Option<MonoMs>,
    banked: (u64, u64),
    run: (u64, u64),
    expected_wake: Option<MonoMs>,
    /// The running attempt's [`crate::plan::NetworkPlan::notices`].
    notices: Vec<String>,
    /// The running attempt's [`crate::plan::NetworkPlan::mode`].
    mode: Option<TrafficMode>,
    /// A balancer's next health check and the misses in a row.
    probe: Option<(MonoMs, u32)>,
}

impl Session {
    pub fn new(slots: Slots) -> Self {
        Self {
            slots,
            plan: None,
            phase: Phase::Idle,
            attempt: 0,
            tries: 0,
            home: None,
            pass: None,
            passed: false,
            since: None,
            banked: (0, 0),
            run: (0, 0),
            expected_wake: None,
            notices: Vec::new(),
            mode: None,
            probe: None,
        }
    }

    /// Current state for a polling pipe.
    pub fn status(&self, now: MonoMs) -> SessionEvent {
        let server = || {
            self.plan
                .as_ref()
                .and_then(|p| p.servers.get(self.attempt))
                .map(|s| s.id)
                .unwrap_or(ServerId(0))
        };
        let state = match &self.phase {
            Phase::Idle => SessionState::Disconnected,
            Phase::Error(d) => SessionState::Error {
                diagnosis: d.clone(),
            },
            Phase::Up => SessionState::Connected { server: server() },
            _ => SessionState::Connecting {
                server: server(),
                attempt: self.attempt as u32,
            },
        };
        let active = !matches!(self.phase, Phase::Idle | Phase::Error(_));
        SessionEvent {
            state,
            up_bytes: self.banked.0 + self.run.0,
            down_bytes: self.banked.1 + self.run.1,
            connected_ms: self
                .since
                .filter(|_| active)
                .map(|s| now.0.saturating_sub(s.0)),
            notices: if active {
                let dns = self.slots.server_dns_fell_back.then(|| "notice-server-dns-fallback".to_string());
                dns.into_iter().chain(self.notices.iter().cloned()).collect()
            } else {
                Vec::new()
            },
            traffic_mode: self.mode.filter(|_| active),
        }
    }

    pub fn handle(&mut self, now: MonoMs, input: Input) -> Step {
        let before = self.status(now);
        let mut fx = Vec::new();
        let input = match (input, self.expected_wake) {
            // a health check's timer stalls in sleep too: while up, a late one is just late
            (Input::Wake, Some(w)) if now.0 > w.0 + LATE_WAKE_MS && self.phase != Phase::Up => Input::Resumed,
            (i, _) => i,
        };
        let stats_only = matches!(input, Input::Fact(Fact::Stats { .. }));
        match input {
            Input::Start(plan) => {
                self.stop_engines(&mut fx);
                *self = Self::new(self.slots.clone());
                if plan.servers.is_empty() {
                    self.phase = Phase::Error(diagnosis("diag-no-server", None, None));
                } else {
                    let assets: Vec<AssetRef> =
                        plan.settings.geo.all().into_iter().cloned().collect();
                    self.plan = Some(plan);
                    if assets.is_empty() {
                        self.start_attempt(now, &mut fx);
                    } else {
                        fx.push(Effect::NeedAssets(assets.clone()));
                        self.phase = Phase::WaitingAssets(assets);
                    }
                }
            }
            Input::Stop => {
                self.stop_engines(&mut fx);
                *self = Self::new(self.slots.clone());
            }
            Input::Fact(f) => self.fact(now, f, &mut fx),
            Input::Wake => self.wake(now, &mut fx),
            Input::Resumed => match self.phase {
                Phase::Starting { .. } | Phase::Up => {
                    self.stop_engines(&mut fx);
                    self.phase = Phase::Settling {
                        until: MonoMs(now.0 + SETTLE_MS),
                    };
                }
                Phase::Backoff { .. } => self.start_attempt(now, &mut fx),
                _ => {}
            },
        }
        // a deadline that passed while another input was handled fires now
        while self.deadline().is_some_and(|d| d <= now) {
            self.wake(now, &mut fx);
        }
        let next_wake = self.deadline();
        self.expected_wake = next_wake;
        let after = self.status(now);
        let bytes = |e: &SessionEvent| (e.up_bytes, e.down_bytes);
        if before.state != after.state || (stats_only && bytes(&before) != bytes(&after)) {
            fx.push(Effect::Emit(after));
        }
        Step {
            effects: fx,
            next_wake,
        }
    }

    fn deadline(&self) -> Option<MonoMs> {
        match self.phase {
            Phase::Starting { deadline } => Some(deadline),
            Phase::Backoff { until } | Phase::Settling { until } => Some(until),
            Phase::Up => self.probe.map(|(at, _)| at),
            _ => None,
        }
    }

    fn wake(&mut self, now: MonoMs, fx: &mut Vec<Effect>) {
        match self.phase {
            Phase::Starting { deadline } if now >= deadline => {
                self.stop_engines(fx);
                self.fail(now, FailKind::Unreachable, fx);
            }
            Phase::Backoff { until } | Phase::Settling { until } if now >= until => {
                self.start_attempt(now, fx)
            }
            Phase::Up => {
                let Some(b) = self.plan.as_ref().and_then(|p| p.balancer.clone()) else { return };
                if let Some((at, misses)) = self.probe
                    && now >= at
                {
                    fx.push(Effect::Probe { url: b.url, timeout_ms: b.timeout_ms });
                    self.probe = Some((MonoMs(now.0 + u64::from(b.interval_secs) * 1000), misses));
                }
            }
            _ => {}
        }
    }

    fn fact(&mut self, now: MonoMs, f: Fact, fx: &mut Vec<Effect>) {
        match f {
            Fact::Up if matches!(self.phase, Phase::Starting { .. }) => {
                self.phase = Phase::Up;
                self.since.get_or_insert(now);
                // one failover pass per outage
                self.passed = false;
                self.home = Some(self.attempt);
                self.pass = None;
                self.tries = 0;
                // with no other member to move to, a check could only end a working tunnel
                self.probe = self
                    .plan
                    .as_ref()
                    .filter(|p| p.servers.len() > 1)
                    .and_then(|p| p.balancer.as_ref())
                    .map(|b| (MonoMs(now.0 + u64::from(b.interval_secs) * 1000), 0));
            }
            Fact::ProbeResult { ok } if self.phase == Phase::Up => {
                let Some((at, misses)) = self.probe else { return };
                let misses = if ok { 0 } else { misses + 1 };
                self.probe = Some((at, misses));
                let max = self.plan.as_ref().and_then(|p| p.balancer.as_ref()).map_or(u32::MAX, |b| b.max_failures.max(1));
                if misses >= max {
                    // the member is down: the first other member that comes up, in list order (§4.6)
                    self.stop_engines(fx);
                    self.probe = None;
                    let len = self.plan.as_ref().map_or(0, |p| p.servers.len());
                    let failed = self.attempt;
                    let mut pass: Vec<usize> = (0..len).filter(|i| *i != failed).collect();
                    if pass.is_empty() {
                        return self.error(FailKind::TunnelLost);
                    }
                    self.home = Some(failed);
                    self.passed = true;
                    self.tries = 0;
                    self.attempt = pass.remove(0);
                    self.pass = Some(pass);
                    self.start_attempt(now, fx);
                }
            }
            Fact::Failed { kind, .. }
                if matches!(self.phase, Phase::Starting { .. } | Phase::Up) =>
            {
                let kind = if self.phase == Phase::Up && kind == FailKind::Unreachable {
                    FailKind::TunnelLost
                } else {
                    kind
                };
                self.stop_engines(fx);
                self.fail(now, kind, fx);
            }
            Fact::NetworkChanged { slots } => {
                let changed = slots.physical_if != self.slots.physical_if;
                self.slots = slots;
                if matches!(
                    self.phase,
                    Phase::Idle | Phase::Error(_) | Phase::WaitingAssets(_)
                ) {
                    return;
                }
                if !self.has_network() {
                    self.stop_engines(fx);
                    self.phase = Phase::NoNetwork;
                } else if changed || self.phase == Phase::NoNetwork {
                    // our own adapters (foxy-tun, foxy-wg) don't change physical_if, so they can't loop here
                    self.stop_engines(fx);
                    self.phase = Phase::Settling {
                        until: MonoMs(now.0 + SETTLE_MS),
                    };
                }
            }
            Fact::Stats {
                up_bytes,
                down_bytes,
            } if self.phase == Phase::Up => self.run = (up_bytes, down_bytes),
            Fact::AssetStored(a) => {
                if let Phase::WaitingAssets(pending) = &mut self.phase {
                    pending.retain(|p| *p != a);
                    if pending.is_empty() {
                        self.start_attempt(now, fx);
                    }
                }
            }
            Fact::AssetFailed { .. } if matches!(self.phase, Phase::WaitingAssets(_)) => {
                self.phase = Phase::Error(diagnosis("diag-asset-failed", None, None));
                self.plan = None;
            }
            _ => {} // stale, or irrelevant in this phase
        }
    }

    fn has_network(&self) -> bool {
        self.slots.physical_if.is_some() || self.slots.tun_fd.is_some()
    }

    /// Stops the engines if they may be running, banking the run's counters.
    fn stop_engines(&mut self, fx: &mut Vec<Effect>) {
        self.probe = None;
        if matches!(self.phase, Phase::Starting { .. } | Phase::Up) {
            fx.push(Effect::StopEngines);
            self.banked = (self.banked.0 + self.run.0, self.banked.1 + self.run.1);
            self.run = (0, 0);
        }
    }

    fn start_attempt(&mut self, now: MonoMs, fx: &mut Vec<Effect>) {
        if !self.has_network() {
            // never start without the physical binding: traffic would loop into the TUN
            self.phase = Phase::NoNetwork;
            return;
        }
        let plan = self.plan.as_ref().expect("active session has a plan");
        let server = &plan.servers[self.attempt];
        match crate::generate::generate(server, &plan.settings, &self.slots) {
            Ok(mut g) => {
                // the server's own notes (a traffic mode it ignores) first: live info shows them, the runner logs them
                g.network.notices.splice(0..0, server.notices.iter().cloned());
                self.notices = g.network.notices.clone();
                self.mode = Some(g.network.mode);
                let wait = match &g.l3 {
                    Some(l3) if l3.engine == foxy_module::Engine::SystemVpn => SYSTEM_VPN_HANDSHAKE_MS,
                    _ => HANDSHAKE_MS,
                };
                fx.push(Effect::Start {
                    server: server.id,
                    generated: Box::new(g),
                });
                self.phase = Phase::Starting {
                    deadline: MonoMs(now.0 + wait),
                };
            }
            Err(crate::error::CoreError::DnsFailed(_)) => self.fail(now, FailKind::DnsFailed, fx),
            Err(_) => self.fail(now, FailKind::EngineStart, fx),
        }
    }

    /// The engines are already stopped. Decides retry, failover, waiting or Error.
    fn fail(&mut self, now: MonoMs, kind: FailKind, fx: &mut Vec<Effect>) {
        if kind == FailKind::NoNetwork {
            self.phase = Phase::NoNetwork;
            return;
        }
        let plan = self.plan.as_ref().expect("active session has a plan");
        let len = plan.servers.len();
        let balanced = plan.balancer.is_some();
        // a loss of the server that was up: its module decides
        if let Some(home) = self.home.filter(|h| *h == self.attempt && self.pass.is_none()) {
            let Some(Reconnect::Redial {
                attempts,
                first_ms,
                max_ms,
            }) = crate::registry::module(&plan.servers[home].protocol).map(|m| m.reconnect())
            else {
                // stateless: a loss while Up is an internal or config error; a failed re-bind (network change,
                // resume) follows first-connect rules
                if self.phase == Phase::Up && !(balanced && len > 1 && !self.passed) {
                    return self.error(kind);
                }
                if self.phase != Phase::Up {
                    self.home = None;
                    return self.fail(now, kind, fx);
                }
                // a balancer member lost while up: the other members, in list order (§4.6)
                self.passed = true;
                self.tries = 0;
                self.pass = Some((0..len).filter(|i| *i != home).collect());
                return self.fail(now, kind, fx);
            };
            let limit = match attempts {
                Some(n) => n,
                None if len > 1 && !self.passed => UNLIMITED_TRIES_BEFORE_FAILOVER,
                None => u32::MAX,
            };
            // a config or certificate refusal is never retried on the same server: straight to the failover pass
            if self.tries < limit && !matches!(kind, FailKind::EngineStart | FailKind::ServerCertificate) {
                let delay = first_ms.saturating_mul(1u64 << self.tries.min(32)).min(max_ms);
                self.phase = Phase::Backoff {
                    until: MonoMs(now.0 + delay),
                };
                self.tries = self.tries.saturating_add(1);
                return;
            }
            self.tries = 0;
            if self.passed || len == 1 {
                return self.error(kind);
            }
            self.passed = true;
            self.pass = Some((0..len).filter(|i| *i != home).collect());
        }
        if let Some(pass) = &mut self.pass {
            // one pass over the failover list after a loss, first-connect rules per candidate
            if pass.is_empty() {
                self.pass = None;
                let home = self.home.expect("a pass follows a loss");
                let unlimited = crate::registry::module(&plan.servers[home].protocol).is_some_and(|m| {
                    matches!(m.reconnect(), Reconnect::Redial { attempts: None, .. })
                });
                if !unlimited {
                    return self.error(kind);
                }
                // unlimited: back to the server that was up, redialing without end
                self.attempt = home;
                self.tries = UNLIMITED_TRIES_BEFORE_FAILOVER;
                return self.fail(now, FailKind::TunnelLost, fx);
            }
            self.attempt = pass.remove(0);
            return self.start_attempt(now, fx);
        }
        self.tries = 0;
        if self.attempt + 1 < len {
            self.attempt += 1;
            return self.start_attempt(now, fx);
        }
        self.error(kind)
    }

    /// Ends the session in Error with a diagnosis for the server tried last.
    fn error(&mut self, kind: FailKind) {
        let plan = self.plan.as_ref().expect("active session has a plan");
        let failed = &plan.servers[self.attempt];
        let udp_only = crate::registry::module(&failed.protocol).is_some_and(|m| {
            !m.capabilities()
                .latency
                .contains(&foxy_module::LatencyMethod::TcpConnect)
        });
        let message = match kind {
            FailKind::EngineStart => "diag-engine-start",
            FailKind::Unreachable if udp_only => "diag-udp-blocked",
            FailKind::TunnelLost => "diag-tunnel-lost",
            FailKind::DnsFailed => "diag-dns-failed",
            FailKind::ServerCertificate => "diag-server-certificate",
            _ => "diag-unreachable",
        };
        self.phase = Phase::Error(diagnosis(message, Some(kind), Some(failed.id)));
        self.plan = None;
    }
}

fn diagnosis(message: &str, kind: Option<FailKind>, server: Option<ServerId>) -> Diagnosis {
    Diagnosis {
        message: message.to_string(),
        kind,
        server,
    }
}

#[cfg(test)]
mod tests;
