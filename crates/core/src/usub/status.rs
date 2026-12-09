//! What a refresh's HTTP status means (USUB §6.9): a status never deletes servers or moves a subscription; it
//! changes what the user sees and when the next refresh runs. Applied to every subscription (USUB or legacy).

use serde::{Deserialize, Serialize};

use crate::io_spec::HttpResponse;
use crate::model::UnixSecs;

/// The last answer's meaning, when it wasn't a body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Answer {
    /// 402: unpaid or expired; renew (problem link, else `renew_url`).
    Expired,
    /// 403: disabled by the provider; refreshed every 6 hours at most.
    Disabled,
    /// 401 (URL token) or 404: not found; after three in a row, no automatic refresh.
    NotFound,
    /// 410: removed for good; no automatic refresh, offer to remove the subscription.
    Gone,
    /// 503: provider maintenance.
    Maintenance,
    /// 429: too many requests (not the user's problem).
    RateLimited,
    /// 408, 421, 5xx, a network error: backing off.
    Unreachable,
}

/// RFC 9457 problem body members a client shows (plain text, cut to their limits).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Problem {
    pub title: String,
    pub detail: String,
    /// One https link on the subscription's host (renew, support, status page).
    pub url: Option<String>,
}

/// The subscription's status bookkeeping.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct HttpState {
    pub answer: Option<Answer>,
    pub problem: Option<Problem>,
    /// 404s (and URL-token 401s) in a row.
    pub not_found: u32,
    /// No automatic refresh until the user acts (three 404s, a 410).
    pub stopped: bool,
    /// The next refresh not before this (backoff, `Retry-After`, the 403 pace).
    pub wait_until: Option<UnixSecs>,
    /// The current backoff step, seconds (0 = none).
    pub backoff: u32,
    /// A 408/421 was retried once already.
    pub retried: bool,
}

const SIX_HOURS: i64 = 6 * 3600;

fn header<'a>(r: &'a HttpResponse, k: &str) -> Option<&'a str> {
    r.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(k)).map(|(_, v)| v.as_str())
}

/// `Retry-After` in seconds, clamped to 1 minute – 24 hours (an HTTP date isn't read: the backoff applies).
fn retry_after(r: &HttpResponse) -> Option<i64> {
    header(r, "retry-after")?.trim().parse::<i64>().ok().map(|s| s.clamp(60, 86_400))
}

fn clean(s: &str, max: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(max).collect::<String>().trim().to_string()
}

/// The problem body (`application/problem+json`, at most 16 KiB); `host` is the subscription URL's host.
pub fn problem(r: &HttpResponse, host: &str) -> Option<Problem> {
    let ct = header(r, "content-type")?.split(';').next()?.trim().to_ascii_lowercase();
    if ct != "application/problem+json" || r.body.len() > 16 << 10 {
        return None;
    }
    let v: serde_json::Value = serde_json::from_slice(&r.body).ok()?;
    let url = v["usub_url"].as_str().filter(|u| {
        u.len() <= 2048 && super::logo::https_host(u).as_deref() == Some(host)
    });
    let p = Problem {
        title: clean(v["title"].as_str().unwrap_or_default(), 80),
        detail: clean(v["detail"].as_str().unwrap_or_default(), 500),
        url: url.map(str::to_string),
    };
    (!p.title.is_empty() || !p.detail.is_empty() || p.url.is_some()).then_some(p)
}

impl HttpState {
    /// A body or a 304: everything back to normal.
    pub fn ok(&mut self) {
        *self = Self::default();
    }

    /// An answer that wasn't a body (`r` = `None` for a network error). `interval` = the refresh interval in
    /// seconds (the backoff's ceiling); `login` = a login subscription (its 401 and 404 follow §10.6 instead).
    pub fn failed(&mut self, r: Option<&HttpResponse>, host: &str, now: UnixSecs, interval: i64, login: bool) {
        let status = r.map_or(0, |r| r.status);
        self.problem = r.and_then(|r| problem(r, host));
        // "three in a row": any other answer breaks the run
        if !matches!(status, 401 | 404) || login {
            self.not_found = 0;
        }
        let backoff = |s: &mut Self| {
            s.backoff = if s.backoff == 0 { 60 } else { (s.backoff.saturating_mul(2)).min(interval.max(60) as u32) };
            let wait = r.and_then(retry_after).unwrap_or(i64::from(s.backoff));
            s.wait_until = Some(UnixSecs(now.0 + wait));
        };
        match status {
            402 => self.answer = Some(Answer::Expired),
            403 => {
                self.answer = Some(Answer::Disabled);
                self.wait_until = Some(UnixSecs(now.0 + SIX_HOURS));
            }
            401 | 404 if !login => {
                self.answer = Some(Answer::NotFound);
                self.not_found += 1;
                self.stopped |= self.not_found >= 3;
            }
            410 => {
                self.answer = Some(Answer::Gone);
                self.stopped = true;
            }
            429 => {
                self.answer = Some(Answer::RateLimited);
                backoff(self);
            }
            503 => {
                self.answer = Some(Answer::Maintenance);
                backoff(self);
            }
            408 | 421 if !self.retried => {
                // once more right away (on a new connection), then the backoff
                self.answer = Some(Answer::Unreachable);
                self.retried = true;
                self.wait_until = Some(now);
            }
            0 | 408 | 421 | 500..=599 => {
                self.answer = Some(Answer::Unreachable);
                backoff(self);
            }
            // other 4xx (a client bug) and a login's 401/404: a refresh error, next interval as usual
            _ => self.answer = None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resp(status: u16, headers: Vec<(&str, &str)>, body: &str) -> HttpResponse {
        HttpResponse { status, headers: headers.into_iter().map(|(a, b)| (a.into(), b.into())).collect(), body: body.into() }
    }

    #[test]
    fn statuses() {
        let mut s = HttpState::default();
        let p = resp(402, vec![("Content-Type", "application/problem+json")],
            r#"{"title":"Expired","detail":"Renew","usub_url":"https://sub.example.com/renew"}"#);
        s.failed(Some(&p), "sub.example.com", UnixSecs(0), 3600, false);
        assert_eq!((s.answer, s.problem.as_ref().unwrap().url.as_deref()), (Some(Answer::Expired), Some("https://sub.example.com/renew")));
        // a link on another host is ignored
        let other = resp(402, vec![("Content-Type", "application/problem+json")], r#"{"title":"x","usub_url":"https://evil.example/x"}"#);
        s.failed(Some(&other), "sub.example.com", UnixSecs(0), 3600, false);
        assert!(s.problem.unwrap().url.is_none());
        // backoff doubles up to the interval; Retry-After is clamped
        let mut b = HttpState::default();
        for (i, want) in [60, 120, 240].into_iter().enumerate() {
            b.failed(Some(&resp(502, vec![], "")), "h", UnixSecs(0), 3600, false);
            assert_eq!(b.backoff, want, "step {i}");
        }
        b.failed(Some(&resp(429, vec![("Retry-After", "5")], "")), "h", UnixSecs(0), 3600, false);
        assert_eq!(b.wait_until, Some(UnixSecs(60)));
        // three 404s stop automatic refreshes; 410 at once; a body resets
        let mut n = HttpState::default();
        for _ in 0..3 {
            n.failed(Some(&resp(404, vec![], "")), "h", UnixSecs(0), 3600, false);
        }
        assert!(n.stopped);
        n.ok();
        assert!(!n.stopped && n.answer.is_none());
        n.failed(Some(&resp(410, vec![], "")), "h", UnixSecs(0), 3600, false);
        assert!(n.stopped);
        let mut l = HttpState::default();
        l.failed(Some(&resp(404, vec![], "")), "h", UnixSecs(0), 3600, true);
        assert_eq!(l.not_found, 0, "a login's 404s are counted by the login");
    }
}
