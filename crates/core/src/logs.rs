//! Log lines for the live viewer, the log files and exports: the level of an engine or runner line, which component
//! wrote it, the files' line format, and redaction of secrets (credentials, user names, UUIDs, keys, tokens, URL
//! userinfo, paths and queries; server hosts on request). Pure text in, text out, so every platform redacts the same
//! way. Runners redact before a line is written or leaves the privileged side.

use serde::{Deserialize, Serialize};

pub use crate::settings::LogLevel;

/// One line as the viewer gets it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogLine {
    pub level: LogLevel,
    pub text: String,
}

/// For the viewer's "minimum level" filter: Debug 0 .. Error 3.
pub fn rank(l: LogLevel) -> u8 {
    match l {
        LogLevel::Trace | LogLevel::Debug => 0,
        LogLevel::Info => 1,
        LogLevel::Warn => 2,
        LogLevel::Error => 3,
    }
}

/// The level of a raw line: the first level word near its start (Xray `[Warning]`, sing-box `WARN[0000]`,
/// Go `level=error`), else Info.
pub fn level(line: &str) -> LogLevel {
    let head: String = line
        .chars()
        .take(64)
        .collect::<String>()
        .to_ascii_lowercase();
    let words = [
        ("debug", LogLevel::Debug),
        ("trace", LogLevel::Debug),
        ("info", LogLevel::Info),
        ("warn", LogLevel::Warn),
        ("error", LogLevel::Error),
        ("fatal", LogLevel::Error),
        ("panic", LogLevel::Error),
    ];
    let first = words
        .iter()
        .filter_map(|(w, l)| word_at(&head, w).map(|i| (i, *l)))
        .min_by_key(|(i, _)| *i);
    match first {
        Some((_, l)) => l,
        None => LogLevel::Info,
    }
}

/// Position of `w` in `s` where it doesn't continue a longer word on its left (`warning` still counts as `warn`).
fn word_at(s: &str, w: &str) -> Option<usize> {
    s.match_indices(w)
        .map(|(i, _)| i)
        .find(|&i| i == 0 || !s.as_bytes()[i - 1].is_ascii_alphabetic())
}

/// Matched anywhere in a key (`userPassword`, `accessToken`, `privatekey`); over-redacting is harmless.
const SECRET_KEYS: &[&str] = &[
    "pass", "pwd", "token", "secret", "psk", "auth", "key", "uuid", "user",
];

/// A word whose next space-separated token is a secret (`user alice`, `Bearer x`, `password hunter2`).
const SECRET_WORDS: &[&str] = &["user", "username", "password", "passwd", "bearer", "basic", "token"];

/// Replaces secrets in `line`: URL userinfo, URL queries and fragments, URL path segments with a digit or 12+
/// characters (subscription tokens), values after pass/pwd/token/secret/psk/auth/key/uuid/user keys, the word after
/// `user`/`password`/`bearer`/`token`, UUIDs, and runs of 32+ base64/hex characters (keys, hashes). Each of `hosts`
/// (server names and their addresses; ASCII case-insensitive, longest first) becomes `<host>`.
pub fn redact(line: &str, hosts: &[&str]) -> String {
    // words before keyed, which would turn `Bearer` itself into `<redacted>`
    let mut s = urls(line);
    s = words(&s);
    s = keyed(&s);
    s = tokens(&s);
    let mut hosts: Vec<&str> = hosts.iter().copied().filter(|h| h.len() >= 3).collect();
    hosts.sort_by_key(|h| std::cmp::Reverse(h.len()));
    for h in hosts {
        s = replace_ignore_case(&s, h, "<host>");
    }
    s
}

fn replace_ignore_case(s: &str, from: &str, to: &str) -> String {
    let (ls, lf) = (s.to_ascii_lowercase(), from.to_ascii_lowercase());
    let mut out = String::with_capacity(s.len());
    let mut at = 0;
    for (i, _) in ls.match_indices(&lf) {
        if i >= at {
            out.push_str(&s[at..i]);
            out.push_str(to);
            at = i + lf.len();
        }
    }
    out.push_str(&s[at..]);
    out
}

/// `scheme://user:pass@host/sub/a1b2?token=x#name` -> `scheme://<redacted>@host/sub/<redacted>?<redacted>`.
fn urls(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find("://") {
        let (head, tail) = rest.split_at(i + 3);
        out.push_str(head);
        let url_end = tail.find(|c: char| c.is_whitespace() || "\"'<>".contains(c)).unwrap_or(tail.len());
        let end = tail[..url_end].find(['/', '?', '#']).unwrap_or(url_end);
        match tail[..end].rfind('@') {
            Some(at) => {
                out.push_str("<redacted>");
                out.push_str(&tail[at..end]);
            }
            None => out.push_str(&tail[..end]),
        }
        let after = &tail[end..url_end];
        let (path, query) = after.split_at(after.find(['?', '#']).unwrap_or(after.len()));
        let segs: Vec<&str> = path.split('/').map(|seg| if seg.len() >= 12 || seg.bytes().any(|b| b.is_ascii_digit()) { "<redacted>" } else { seg }).collect();
        out.push_str(&segs.join("/"));
        if !query.is_empty() {
            out.push_str(&query[..1]);
            out.push_str("<redacted>");
        }
        rest = &tail[url_end..];
    }
    out.push_str(rest);
    out
}

/// `user alice`, `Bearer abc`: the token after one of [`SECRET_WORDS`] and a single space.
fn words(s: &str) -> String {
    let lower = s.to_ascii_lowercase();
    let b = lower.as_bytes();
    let mut cuts: Vec<(usize, usize)> = Vec::new();
    for w in SECRET_WORDS {
        for (i, _) in lower.match_indices(w) {
            let j = i + w.len();
            let whole = (i == 0 || !b[i - 1].is_ascii_alphanumeric()) && j < b.len() && b[j] == b' ';
            if !whole || j + 1 >= b.len() || b[j + 1].is_ascii_whitespace() || b"<=:".contains(&b[j + 1]) {
                continue;
            }
            // a quoted value runs to its closing quote
            let (start, quote) = match b[j + 1] {
                q @ (b'"' | b'\'') => (j + 2, Some(q)),
                _ => (j + 1, None),
            };
            let z = (start..b.len())
                .find(|&k| match quote {
                    Some(q) => b[k] == q,
                    None => b[k].is_ascii_whitespace() || b",;\"'".contains(&b[k]),
                })
                .unwrap_or(b.len());
            if z > start {
                cuts.push((start, z));
            }
        }
    }
    splice(s, cuts)
}

/// Replaces each (start, end) byte range with `<redacted>`; overlapping ranges after the first are skipped.
fn splice(s: &str, mut cuts: Vec<(usize, usize)>) -> String {
    cuts.sort_unstable();
    let mut out = String::with_capacity(s.len());
    let mut at = 0;
    for (a, z) in cuts {
        if a < at {
            continue;
        }
        out.push_str(&s[at..a]);
        out.push_str("<redacted>");
        at = z;
    }
    out.push_str(&s[at..]);
    out
}

/// `password=x`, `"psk": "x"`, `auth-user-pass x`: the value after a secret key, up to a separator.
fn keyed(s: &str) -> String {
    let lower = s.to_ascii_lowercase();
    let b = lower.as_bytes();
    let mut cuts: Vec<(usize, usize)> = Vec::new();
    for key in SECRET_KEYS {
        for (i, _) in lower.match_indices(key) {
            // the rest of a compound key (`password_hash`), a closing quote, then `=` or `:`
            let mut j = i + key.len();
            while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_' || b[j] == b'-') {
                j += 1;
            }
            if j < b.len() && (b[j] == b'"' || b[j] == b'\'') {
                j += 1;
            }
            while j < b.len() && b[j] == b' ' {
                j += 1;
            }
            if j >= b.len() || !(b[j] == b'=' || b[j] == b':') {
                continue;
            }
            j += 1;
            while j < b.len() && b[j] == b' ' {
                j += 1;
            }
            // a quoted value runs to its closing quote (spaces included)
            let quote = (j < b.len() && (b[j] == b'"' || b[j] == b'\'')).then(|| b[j]);
            if quote.is_some() {
                j += 1;
            }
            let start = j;
            while j < b.len()
                && match quote {
                    Some(q) => b[j] != q,
                    None => !(b[j].is_ascii_whitespace() || b",;&}\"'".contains(&b[j])),
                }
            {
                j += 1;
            }
            if j > start {
                cuts.push((start, j));
            }
        }
    }
    splice(s, cuts)
}

fn is_secretish(c: char) -> bool {
    c.is_ascii_alphanumeric() || "+/=_-".contains(c)
}

fn is_uuid(t: &str) -> bool {
    let parts: Vec<&str> = t.split('-').collect();
    parts.len() == 5
        && parts
            .iter()
            .zip([8, 4, 4, 4, 12])
            .all(|(p, n)| p.len() == n && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// UUIDs anywhere, and long key-like runs (both letters and digits, 32+ characters).
fn tokens(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut run = String::new();
    let flush = |run: &mut String, out: &mut String| {
        if is_uuid(run.trim_matches(|c| c == '-' || c == '_')) {
            out.push_str("<uuid>");
        } else if run.len() >= 32
            && run.bytes().any(|b| b.is_ascii_digit())
            && run.bytes().any(|b| b.is_ascii_alphabetic())
        {
            out.push_str("<secret>");
        } else {
            out.push_str(run);
        }
        run.clear();
    };
    for c in s.chars() {
        if is_secretish(c) {
            run.push(c);
        } else {
            flush(&mut run, &mut out);
            out.push(c);
        }
    }
    flush(&mut run, &mut out);
    out
}

/// Who wrote a log line: one file per component in the logs folder, plus the combined `foxy.log`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Component {
    Service,
    Xray,
    SingBox,
    WireGuard,
    AmneziaWg,
    /// Windows' own VPNs (IKEv2, L2TP, SSTP, PPTP).
    Ras,
    Probe,
    Ui,
}

impl Component {
    pub const ALL: [Component; 8] = [
        Component::Service,
        Component::Xray,
        Component::SingBox,
        Component::WireGuard,
        Component::AmneziaWg,
        Component::Ras,
        Component::Probe,
        Component::Ui,
    ];

    /// The file stem (`xray` -> `xray.log`) and the tag in `foxy.log`.
    pub fn name(self) -> &'static str {
        match self {
            Component::Service => "service",
            Component::Xray => "xray",
            Component::SingBox => "sing-box",
            Component::WireGuard => "wireguard",
            Component::AmneziaWg => "amneziawg",
            Component::Ras => "ras",
            Component::Probe => "probe",
            Component::Ui => "ui",
        }
    }
}

/// The component of a line on the service's stderr (ours and the in-process engines'). An indented line (a Go or
/// Rust backtrace) continues `prev`'s.
pub fn classify(line: &str, prev: Component) -> Component {
    let b = line.as_bytes();
    let digits = |r: std::ops::Range<usize>| b.len() >= r.end && b[r].iter().all(u8::is_ascii_digit);
    // indented frames, and the unindented headers of a Go crash, belong to whoever was writing
    if line.starts_with([' ', '\t']) || ["panic:", "fatal error:", "goroutine "].iter().any(|p| line.starts_with(p)) {
        prev
    } else if line.starts_with("amneziawg") || line.starts_with("smoke: foxy-awg") {
        Component::AmneziaWg
    } else if line.starts_with("ras:") || line.starts_with("foxy-ras") {
        Component::Ras
    } else if line.starts_with("wireguard") || line.starts_with("foxy-wg") {
        Component::WireGuard
    } else if digits(0..4) && b.get(4) == Some(&b'/') && digits(5..7) && b.get(7) == Some(&b'/') {
        // Xray: `2026/11/28 07:21:03.123 [Warning] ...`
        Component::Xray
    } else if (b.first().is_some_and(|c| *c == b'+' || *c == b'-') && digits(1..5) && b.get(5) == Some(&b' ') && digits(6..10))
        || ["TRACE[", "DEBUG[", "INFO[", "WARN[", "ERROR[", "FATAL[", "PANIC["].iter().any(|p| line.starts_with(p))
        || line.starts_with("sing-box")
    {
        // sing-box: `+0330 2026-11-28 07:21:03 ERROR ...` or `INFO[0000] ...`
        Component::SingBox
    } else {
        Component::Service
    }
}

/// `2026-11-29T08:15:02.123Z`: the UTC stamp at the start of every log file line.
pub fn stamp(unix_ms: i64) -> String {
    let (secs, ms) = (unix_ms.div_euclid(1000), unix_ms.rem_euclid(1000));
    let (y, m, d) = crate::i18n::civil(secs.div_euclid(86_400));
    let t = secs.rem_euclid(86_400);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{ms:03}Z", t / 3600, t / 60 % 60, t % 60)
}

/// A `foxy.log` line: `<stamp> [<component>] <text>`.
pub fn file_line(unix_ms: i64, c: Component, text: &str) -> String {
    format!("{} [{}] {text}", stamp(unix_ms), c.name())
}

/// The level of a `foxy.log` line, read from the text after the stamp and tag.
pub fn file_line_level(line: &str) -> LogLevel {
    level(line.split_once("] ").map_or(line, |(_, t)| t))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels_of_real_engine_lines() {
        let cases = [
            (
                "2026/11/28 07:21:03.123 [Warning] core: Xray 26.3.27 started",
                LogLevel::Warn,
            ),
            (
                "2026/11/28 07:21:03 [Info] [123] proxy/vless/outbound: tunneling request",
                LogLevel::Info,
            ),
            (
                "+0330 2026-11-28 07:21:03 ERROR [3456 0ms] dns: lookup failed",
                LogLevel::Error,
            ),
            ("DEBUG[0000] router: match rule", LogLevel::Debug),
            (
                "sing-box start failed (try 1): tun: access denied",
                LogLevel::Info,
            ),
        ];
        for (line, want) in cases {
            assert_eq!(level(line), want, "{line}");
        }
        assert!(rank(LogLevel::Error) > rank(LogLevel::Debug));
    }

    #[test]
    fn secrets_are_redacted() {
        let line = "vless://aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee@fra1.example.net:443?pbk=xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg&sid=ab";
        let r = redact(line, &[]);
        assert!(!r.contains("aaaaaaaa") && !r.contains("xTIBA5"), "{r}");
        assert!(r.contains("fra1.example.net"), "{r}");
        assert_eq!(
            redact(line, &["fra1.example.net"])
                .matches("<host>")
                .count(),
            1
        );
        assert_eq!(
            redact("to FRA1.example.net", &["example.net", "fra1.example.net"]),
            "to <host>"
        );

        let cases = [
            (
                "client aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee rejected",
                "client <uuid> rejected",
            ),
            (
                r#"{"password": "hunter2", "port": 443}"#,
                r#"{"password": "<redacted>", "port": 443}"#,
            ),
            (
                "PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=",
                "PrivateKey = <redacted>",
            ),
            ("Password = hunter2", "Password = <redacted>"),
            ("psk=abc;x=1", "psk=<redacted>;x=1"),
            (
                "fetch https://u:p@sub.example/x",
                "fetch https://<redacted>@sub.example/x",
            ),
            ("token: deadbeef", "token: <redacted>"),
            (
                "userPassword=hunter2 accessToken: abc",
                "userPassword=<redacted> accessToken: <redacted>",
            ),
            ("pwd=x passphrase=y", "pwd=<redacted> passphrase=<redacted>"),
            (
                r#"{'password': 'my pass', "psk": "a b"}"#,
                r#"{'password': '<redacted>', "psk": "<redacted>"}"#,
            ),
            (
                "connected to 203.0.113.9:1194 in 120 ms",
                "connected to 203.0.113.9:1194 in 120 ms",
            ),
        ];
        for (line, want) in cases {
            assert_eq!(redact(line, &[]), want, "{line}");
        }
        // a key without a value separator is left alone
        assert_eq!(redact("key exchange done", &[]), "key exchange done");
    }

    /// One case per kind of secret the log files must never hold.
    #[test]
    fn every_kind_of_secret_is_redacted() {
        let cases = [
            // passwords
            ("auth-user-pass: hunter2", "auth-user-pass: <redacted>"),
            ("password hunter2 rejected", "password <redacted> rejected"),
            // private keys (named, bare base64, PEM body)
            ("private_key=yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=", "private_key=<redacted>"),
            ("peer yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk= up", "peer <secret> up"),
            ("MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7", "<secret>"),
            // pre-shared keys
            ("PresharedKey = FpCyhws9cxwWoV4xELtfJvjJN+zQVRPISllRWgeopVE=", "PresharedKey = <redacted>"),
            // UUIDs / user ids
            ("email: aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", "email: <uuid>"),
            ("userId=42abc", "userId=<redacted>"),
            // tokens
            ("Authorization: Bearer abc.def", "Authorization: <redacted> <redacted>"),
            ("access_token=abc&x=1", "access_token=<redacted>&x=1"),
            // subscription URLs: query, fragment and token-like path segments
            (
                "fetch https://sub.example.com/sub/a1b2c3?flag=clash done",
                "fetch https://sub.example.com/sub/<redacted>?<redacted> done",
            ),
            ("GET https://p.example/api/subscribelongtoken", "GET https://p.example/api/<redacted>"),
            ("ss://YWVzOnBhc3M@1.2.3.4:8388#My%20server", "ss://<redacted>@1.2.3.4:8388#<redacted>"),
            ("Creds: user alice", "Creds: user <redacted>"),
            ("username: alice", "username: <redacted>"),
            (r#"password "hunter 2" sent"#, r#"password "<redacted>" sent"#),
            ("user 'alice'", "user '<redacted>'"),
            ("Authorization: Basic dXNlcjpwYXNz", "Authorization: <redacted> <redacted>"),
        ];
        for (line, want) in cases {
            assert_eq!(redact(line, &[]), want, "{line}");
        }
        // what isn't a secret stays readable
        for line in ["https://dns.google/dns-query", "tcp:www.example.com:443 accepted"] {
            assert_eq!(redact(line, &[]), line);
        }
        // redacting twice changes nothing
        let once = redact("https://u:p@h.example/a1?b=c user bob", &[]);
        assert_eq!(redact(&once, &[]), once);
    }

    #[test]
    fn components_stamps_and_file_lines() {
        use Component::*;
        let cases = [
            ("2026/11/28 07:21:03.123 [Warning] core: Xray started", Xray),
            ("+0330 2026-11-28 07:21:03 ERROR dns: lookup failed", SingBox),
            ("INFO[0000] router: match", SingBox),
            ("amneziawg: 2026/11/28 07:21:03 handshake", AmneziaWg),
            ("ras: hanging up a foxy-ras connection", Ras),
            ("[12 ms] start server 0 (epoch 1)", Service),
            ("pipe client ended: broken pipe", Service),
        ];
        for (line, want) in cases {
            assert_eq!(classify(line, Service), want, "{line}");
        }
        for short in ["2026", "2026/11", "", "+"] {
            assert_eq!(classify(short, Service), Service, "{short:?}");
        }
        assert_eq!(classify("panic: runtime error", Xray), Xray);
        assert_eq!(classify("goroutine 1 [running]:", SingBox), SingBox);
        assert_eq!(classify("\tgithub.com/xtls/xray-core/main.go:12", Xray), Xray);
        assert_eq!(stamp(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(stamp(1_795_940_102_123), "2026-11-29T08:15:02.123Z");
        let l = file_line(0, SingBox, "WARN[0001] slow");
        assert_eq!(l, "1970-01-01T00:00:00.000Z [sing-box] WARN[0001] slow");
        assert_eq!(file_line_level(&l), LogLevel::Warn);
        assert_eq!(Component::ALL.len(), 8);
    }
}
