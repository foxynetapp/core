//! Speed test behaviour: which targets (a named lookup in settings, on by default, https only), what the shell
//! measures (a typed [`SpeedPlan`]) and how the raw samples become the result. The shell does the requests:
//! through the tunnel when connected, directly otherwise. Nothing is stored.
//!
//! Default target: Cloudflare's public speed test endpoints (`speed.cloudflare.com/__down?bytes=N` and
//! `/__up`), which need no account and set no cookies. The method mirrors Cloudflare's own test: median latency on
//! a warm connection, jitter as the mean difference of consecutive samples, throughput as the 90th percentile of
//! per-request rates over a growing size ladder.

use serde::{Deserialize, Serialize};

use crate::{CoreError, Result, module::FieldIssue};

/// The automatic lookups the user can edit or switch off (Settings > About).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Lookups {
    pub speed_test: bool,
    /// Tried in order; the first whose latency phase answers is used.
    pub speed_targets: Vec<SpeedTarget>,
}

impl Default for Lookups {
    fn default() -> Self {
        Self {
            speed_test: true,
            speed_targets: vec![SpeedTarget {
                name: "Cloudflare".into(),
                down_url: "https://speed.cloudflare.com/__down?bytes={bytes}".into(),
                up_url: "https://speed.cloudflare.com/__up".into(),
            }],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpeedTarget {
    pub name: String,
    /// GET; `{bytes}` is replaced with the size. Latency uses `{bytes}` = 0.
    pub down_url: String,
    /// POST of `bytes` zero bytes.
    pub up_url: String,
}

impl SpeedTarget {
    pub fn down(&self, bytes: u64) -> String {
        self.down_url.replace("{bytes}", &bytes.to_string())
    }
}

/// What the shell runs, in order: latency, download, upload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SpeedPlan {
    pub targets: Vec<SpeedTarget>,
    pub user_agent: String,
    /// Latency phase: this many GETs of `down(0)` on one connection; report each time to first byte.
    pub latency_samples: u32,
    pub request_timeout_ms: u32,
    /// Throughput phases: walk the ladder, moving to the next size while a request finishes under `ramp_ms`
    /// (repeat the size otherwise), until `phase_budget_ms` has passed. A request still running at the budget is
    /// cut and reported with the bytes it moved.
    pub down_sizes: Vec<u64>,
    pub up_sizes: Vec<u64>,
    pub ramp_ms: u32,
    pub phase_budget_ms: u32,
}

/// The raw measurements. `down`/`up`: (bytes, milliseconds) per request.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpeedSamples {
    pub rtt_ms: Vec<u32>,
    pub down: Vec<(u64, u32)>,
    pub up: Vec<(u64, u32)>,
}

/// `None` = that phase produced nothing usable (the card's "timed out" note).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct SpeedResult {
    pub ping_ms: Option<u32>,
    pub jitter_ms: Option<u32>,
    pub down_bps: Option<u64>,
    pub up_bps: Option<u64>,
}

/// The plan's latency GETs and the time each throughput phase runs (shells draw progress from them).
pub const LATENCY_SAMPLES: u32 = 10;
pub const PHASE_BUDGET_MS: u32 = 8000;

/// Catalog id when the speed test is switched off or has no target.
pub const SPEED_OFF: &str = "speed-off";
/// Catalog id for the shell when every target failed.
pub const SPEED_UNREACHABLE: &str = "speed-unreachable";

/// Every target must be https (the named-lookup rule).
pub fn validate(l: &Lookups) -> Vec<FieldIssue> {
    let mut out = Vec::new();
    for (i, t) in l.speed_targets.iter().enumerate() {
        for (field, url) in [("down_url", &t.down_url), ("up_url", &t.up_url)] {
            if !url.starts_with("https://") {
                out.push(FieldIssue::new(
                    format!("/lookups/speed_targets/{i}/{field}"),
                    "error-https-only",
                ));
            }
        }
    }
    out
}

/// Always Cloudflare (no on/off or target choice in Settings): stored `lookups` from older
/// versions, switched off or pointing elsewhere, are ignored.
pub fn plan(_stored: &Lookups, user_agent: String) -> Result<SpeedPlan> {
    let l = &Lookups::default();
    if !l.speed_test || l.speed_targets.is_empty() {
        return Err(CoreError::Invalid(vec![FieldIssue::new(
            "/lookups/speed_test",
            SPEED_OFF,
        )]));
    }
    let issues = validate(l);
    if !issues.is_empty() {
        return Err(CoreError::Invalid(issues));
    }
    const K: u64 = 1000;
    Ok(SpeedPlan {
        targets: l.speed_targets.clone(),
        user_agent,
        latency_samples: LATENCY_SAMPLES,
        request_timeout_ms: 10_000,
        down_sizes: vec![100 * K, K * K, 10 * K * K, 25 * K * K, 100 * K * K],
        up_sizes: vec![100 * K, K * K, 10 * K * K, 25 * K * K],
        ramp_ms: 1000,
        phase_budget_ms: PHASE_BUDGET_MS,
    })
}

pub fn summarise(s: &SpeedSamples) -> SpeedResult {
    // the first sample carries the TLS handshake
    let rtt = if s.rtt_ms.len() > 1 {
        &s.rtt_ms[1..]
    } else {
        &s.rtt_ms[..]
    };
    let ping_ms = median(rtt);
    let jitter_ms = (rtt.len() > 1).then(|| {
        let sum: u64 = rtt.windows(2).map(|w| u64::from(w[0].abs_diff(w[1]))).sum();
        (sum / (rtt.len() as u64 - 1)) as u32
    });
    SpeedResult {
        ping_ms,
        jitter_ms,
        down_bps: p90_bps(&s.down),
        up_bps: p90_bps(&s.up),
    }
}

fn median(v: &[u32]) -> Option<u32> {
    let mut v = v.to_vec();
    v.sort_unstable();
    match v.len() {
        0 => None,
        n if n % 2 == 1 => Some(v[n / 2]),
        n => Some((v[n / 2 - 1] + v[n / 2]) / 2),
    }
}

/// 90th percentile (nearest rank) of per-request bits per second, ignoring requests under 10 ms.
fn p90_bps(samples: &[(u64, u32)]) -> Option<u64> {
    let mut bps: Vec<u64> = samples
        .iter()
        .filter(|(b, ms)| *ms >= 10 && *b > 0)
        .map(|(b, ms)| b * 8 * 1000 / u64::from(*ms))
        .collect();
    if bps.is_empty() {
        return None;
    }
    bps.sort_unstable();
    let rank = (bps.len() * 9).div_ceil(10);
    Some(bps[rank - 1])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summary_math() {
        let s = SpeedSamples {
            rtt_ms: vec![300, 20, 24, 22, 30],
            down: vec![
                (100_000, 5),
                (1_000_000, 100),
                (10_000_000, 800),
                (10_000_000, 1000),
            ],
            up: vec![],
        };
        let r = summarise(&s);
        assert_eq!(r.ping_ms, Some(23)); // median of 20 22 24 30
        assert_eq!(r.jitter_ms, Some(4)); // (4 + 2 + 8) / 3, rounded down
        assert_eq!(r.down_bps, Some(100_000_000)); // p90 of 80, 80, 100 Mb/s (the 5 ms request ignored)
        assert_eq!(r.up_bps, None);
        assert_eq!(summarise(&SpeedSamples::default()), SpeedResult::default());
    }

    #[test]
    fn plan_is_always_cloudflare() {
        let mut l = Lookups::default();
        l.speed_targets[0].up_url = "http://x/up".into();
        l.speed_test = false;
        let p = plan(&l, "Foxy/0".into()).unwrap();
        assert_eq!(p.targets[0].down(0), "https://speed.cloudflare.com/__down?bytes=0");
        assert_eq!(p.targets[0].up_url, "https://speed.cloudflare.com/__up");
    }
}

#[cfg(test)]
mod settings_tests {
    #[test]
    fn stored_settings_without_lookups_get_the_default() {
        let g: crate::settings::GlobalSettings =
            serde_json::from_str(r#"{"kill_switch":true}"#).unwrap();
        assert!(g.kill_switch && g.lookups.speed_test);
        assert_eq!(g.lookups.speed_targets[0].name, "Cloudflare");
    }
}
