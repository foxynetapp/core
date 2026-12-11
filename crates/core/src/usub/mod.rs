//! USUB, the open subscription standard (`usub.proto`; SPEC.md in https://github.com/foxynetapp/usub): recognising a body, decoding either encoding into
//! one normalised tree ([`decode`]), and turning it into an [`ImportOutcome`] (this file). Each server config goes to
//! its protocol module as [`RawEntry::Usub`] after the account's default credentials are filled in (§4.5).
//!
//! Partial bodies (§6.5) are overlaid on the stored sections by [`merge`] before mapping. `moved_to`, `backups`,
//! `login_url` and `signing` are read into [`UsubState`]; [`sign::check`] decides whether they count (§8.2, §8.3).

pub mod balancer;
pub mod decode;
pub mod login;
pub mod logo;
pub mod schema;
pub mod sign;
pub mod status;

use foxy_module::{ModuleError, RawEntry};
use serde_json::{Map, Value};

use crate::import::{ContainerFormat, ImportOutcome, Imported, Skipped};
use crate::model::{
    AccountState, Announcement, AnnouncementLevel, Display, Logo, ServerStatus, SubscriptionMeta, UnixSecs,
    UsubState,
};
use crate::registry;
use crate::routing::{Action, DomainStrategy, Matcher, Routing, Rule};
use crate::settings::Dns;

pub use decode::Reject;

/// §8.7.
const MAX_SERVERS: usize = 5000;
const MAX_STRING: usize = 4096;
const MAX_URL: usize = 2048;

/// The 25 protocols of the `Server.config` oneof (and their `Credentials` field names).
pub const PROTOCOLS: &[&str] = &[
    "vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic", "wireguard", "amneziawg", "openvpn", "ikev2",
    "l2tp", "sstp", "pptp", "socks", "http", "snell", "naive", "ssh", "anytls", "hysteria", "openconnect",
    "tailscale", "tor", "masque", "tailcat",
];

/// A server row for a balancer (USUB §4.6).
pub const BALANCER: &str = "balancer";

/// The client secrets of each protocol: the fields `account.credentials` fills as one set (§4.5).
const CREDENTIALS: &[(&str, &[&str])] = &[
    ("vless", &["id"]),
    ("vmess", &["id"]),
    ("trojan", &["password"]),
    ("shadowsocks", &["password"]),
    ("hysteria2", &["password"]),
    ("hysteria", &["password"]),
    ("anytls", &["password"]),
    ("tuic", &["uuid", "password"]),
    ("wireguard", &["private_key", "addresses"]),
    ("amneziawg", &["private_key", "addresses"]),
    ("openvpn", &["username", "password", "cert_pem", "key_pem", "key_password", "pkcs12", "pkcs12_password"]),
    ("ikev2", &["local_id", "username", "password", "cert_pem", "key_pem", "psk"]),
    ("l2tp", &["username", "password"]),
    ("sstp", &["username", "password"]),
    ("pptp", &["username", "password"]),
    ("socks", &["username", "password"]),
    ("http", &["username", "password"]),
    ("naive", &["username", "password"]),
    ("masque", &["username", "password"]),
    ("snell", &["psk", "userkey"]),
    ("ssh", &["username", "password", "private_key", "private_key_passphrase"]),
    ("openconnect", &["username", "password", "cert_pem", "key_pem", "key_password", "token"]),
    ("tailscale", &["auth_key"]),
    ("tailcat", &["private_key"]),
];

/// `Some` when `body` is a USUB body (§3.3, §6.3): binary by its first six bytes, JSON by `"format": "usub"`.
pub fn sniff(body: &[u8]) -> Option<Result<Value, Reject>> {
    if decode::is_wire(body) {
        return Some(decode::wire(body, "Subscription"));
    }
    let start = body.iter().position(|b| !b.is_ascii_whitespace() && *b != 0xEF && *b != 0xBB && *b != 0xBF)?;
    if body[start] != b'{' || !body.windows(6).any(|w| w == b"\"usub\"") {
        return None;
    }
    match decode::strict_json(&body[start..]) {
        Ok(v) if v["format"] == "usub" => Some(Ok(decode::normalise_json(&v, "Subscription"))),
        Ok(_) => None,
        Err(e) => {
            // a JSON body whose `format` is usub but that breaks the rules is a USUB body that fails whole
            let loose: Option<Value> = serde_json::from_slice(&body[start..]).ok();
            loose.filter(|v| v["format"] == "usub").map(|_| Err(e))
        }
    }
}

/// The top-level fields that are sections (§4.2): present replaces, absent keeps, `{}` clears.
/// Marks a tree `merge` built from a partial body.
const PARTIAL: &str = "__partial";

pub const SECTIONS: &[&str] = &["brand", "account", "limits", "announcement", "signing", "servers", "routing", "dns"];

/// A partial body (`base` set) overlaid on the state it was built against: `sent` is the `USUB-Base` this client
/// sent and `prev` that state's sections. A full body passes through. A partial body for another state, or one
/// nobody asked for, is refused; the client then fetches a full body (§6.5).
pub fn merge(mut tree: Value, base: Option<(&str, &Value)>) -> Result<Value, Reject> {
    let Some(b) = tree["base"].as_str().filter(|b| !b.is_empty()).map(str::to_string) else { return Ok(tree) };
    let Some((_, prev)) = base.filter(|(s, _)| *s == b) else {
        return Err(Reject("a partial body for another state; a full body is fetched next".into()));
    };
    let o = tree.as_object_mut().expect("a body is an object");
    o.remove("base");
    o.insert(PARTIAL.into(), true.into());
    for k in SECTIONS {
        if !o.contains_key(*k)
            && let Some(v) = prev.get(*k)
        {
            o.insert(k.to_string(), v.clone());
        }
    }
    Ok(tree)
}

/// Plain text only (§8.5): control characters and bidi overrides removed, cut at `max` characters.
fn clean(s: &str, max: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control() && !matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}'))
        .take(max)
        .collect::<String>()
        .trim()
        .to_string()
}

fn text(v: &Value, k: &str, max: usize) -> Option<String> {
    v[k].as_str().map(|s| clean(s, max)).filter(|s| !s.is_empty())
}

/// An https page (`mailto:` too where allowed), at most 2,048 characters (§4.10).
fn page(v: &Value, k: &str, mailto: bool) -> Option<String> {
    let u = v[k].as_str()?.trim();
    let ok = u.len() <= MAX_URL && (u.starts_with("https://") || (mailto && u.starts_with("mailto:")));
    ok.then(|| u.to_string())
}

/// §8.3: move and backup targets are https with a public host name (no IP literal, no localhost).
fn public_https(v: &Value, k: &str) -> Option<String> {
    let u = page(v, k, false)?;
    let authority = u["https://".len()..].split(['/', '?', '#']).next()?;
    let hostport = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = match hostport.strip_prefix('[') {
        Some(rest) => rest.split(']').next()?,
        None => hostport.split(':').next()?,
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    // no IP literal in any spelling (127.1, 0x7f.0.0.1 end in a numeric or hex label), no localhost
    let last = host.rsplit('.').next().unwrap_or_default();
    let numeric = last.chars().all(|c| c.is_ascii_digit()) || last.starts_with("0x");
    let local = last == "localhost" || host.parse::<std::net::IpAddr>().is_ok();
    (!numeric && !local && host.contains('.')).then_some(u)
}

fn secs(v: &Value, k: &str) -> Option<UnixSecs> {
    v[k].as_u64().filter(|n| *n != 0).and_then(|n| i64::try_from(n).ok()).map(UnixSecs)
}

fn country(v: &Value, k: &str) -> Option<String> {
    v[k].as_str().map(str::to_ascii_uppercase).filter(|c| c.len() == 2 && c.chars().all(|c| c.is_ascii_uppercase()))
}

fn valid_id(id: &str) -> bool {
    (1..=64).contains(&id.len()) && id.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// Applies a normalised body to the metadata already read from headers (the body wins, §4.8).
pub fn import(body: &Value, mut meta: SubscriptionMeta) -> Result<ImportOutcome, Reject> {
    if body["format"] != "usub" {
        return Err(Reject("not a USUB body".into()));
    }
    match body["version"].as_u64() {
        Some(1) => {}
        Some(v) if v > 1 => {
            return Err(Reject(format!("the subscription uses USUB version {v}: it needs a newer app")));
        }
        _ => return Err(Reject("the body has no valid USUB version".into())),
    }
    // a partial body reaches this point only through `merge`, which clears `base`
    if body["base"].as_str().is_some_and(|b| !b.is_empty()) {
        return Err(Reject("a partial body arrived without being asked for".into()));
    }
    if let Some((k, why)) = body.as_object().into_iter().flatten().find_map(|(k, v)| {
        v.get(decode::INVALID).map(|w| (k, w))
    }) {
        return Err(Reject(format!("section {k}: {}", why.as_str().unwrap_or_default())));
    }
    let items = body["servers"]["items"].as_array().map(Vec::as_slice).unwrap_or_default();
    if items.len() > MAX_SERVERS {
        return Err(Reject(format!("{} servers (at most {MAX_SERVERS})", items.len())));
    }
    let mut notes = Vec::new();
    read_meta(body, &mut meta, &mut notes);
    let state = UsubState {
        id: body["id"].as_str().unwrap_or_default().chars().take(MAX_STRING).collect(),
        issued_at: body["issued_at"].as_u64().unwrap_or(0),
        revision: body["revision"].as_u64().unwrap_or(0) as u32,
        lang: text(body, "lang", 35).unwrap_or_default(),
        moved_to: public_https(&body["account"], "moved_to"),
        backups: body["account"]["backups"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|b| public_https(&serde_json::json!({ "u": b }), "u"))
            .take(4)
            .collect(),
        login_url: public_https(&body["account"], "login_url"),
        partial: body.get(PARTIAL).is_some(),
        sections: Value::Object(SECTIONS.iter().filter_map(|k| Some((k.to_string(), body.get(*k)?.clone()))).collect()),
        body_keys: body.get("signing").map(|s| {
            s["keys"].as_array().into_iter().flatten().filter_map(|k| k.as_str().map(str::to_string)).collect()
        }),
        ..Default::default()
    };
    let creds = &body["account"]["credentials"];
    let mut out = ImportOutcome {
        format: ContainerFormat::Usub,
        servers: Vec::new(),
        skipped: Vec::new(),
        meta,
        routing: None,
        dns: None,
        notes,
        usub: Some(state),
    };
    let mut ids: Vec<String> = Vec::new();
    for (index, s) in items.iter().enumerate() {
        let skip = |kind: Option<&str>, reason: String| Skipped { index, kind: kind.map(str::to_string), reason };
        if let Some(why) = invalid_in(s) {
            out.skipped.push(skip(None, why));
            continue;
        }
        let id = s["id"].as_str().unwrap_or_default();
        if !valid_id(id) {
            out.skipped.push(skip(None, "the server id is missing or not 1–64 of A–Z, a–z, 0–9, . _ -".into()));
            continue;
        }
        if ids.iter().any(|i| i == id) {
            out.skipped.push(skip(None, format!("the server id {id} is used twice; the later entry is dropped")));
            continue;
        }
        let d = &s["display"];
        let Some(name) = text(d, "name", 128) else {
            out.skipped.push(skip(None, "the server has no display name".into()));
            continue;
        };
        ids.push(id.to_string());
        let mut display = Display {
            description: text(d, "description", 64),
            tags: d["tags"].as_array().into_iter().flatten().filter_map(|t| t.as_str()).map(|t| clean(t, 24)).filter(|t| !t.is_empty()).take(8).collect(),
            entry_country: country(d, "entry_country"),
            city: text(d, "city", 64),
            traffic_multiplier: d["traffic_multiplier"].as_f64().filter(|m| (0.0..=100.0).contains(m)),
            status: match d["status"].as_str() {
                Some("STATUS_RECOMMENDED") => ServerStatus::Recommended,
                Some("STATUS_DEPRECATED") => ServerStatus::Deprecated,
                Some("STATUS_MAINTENANCE") => ServerStatus::Maintenance,
                Some("STATUS_NEW") => ServerStatus::New,
                _ => ServerStatus::Normal,
            },
            status_message: text(d, "status_message", 80),
            status_until: secs(d, "status_until"),
            // 0 is a real value (idle); out of range = not sent
            load_percent: d["load_percent"].as_u64().filter(|p| *p <= 100).map(|p| p as u8),
            unusable: None,
        };
        let exit = country(d, "exit_country");
        if display.entry_country == exit {
            display.entry_country = None;
        }
        // the registry of `requires` tokens is empty in version 1: any token needs a newer app (§4.3)
        if let Some(t) = s["requires"].as_array().and_then(|a| a.first()).and_then(|t| t.as_str()) {
            display.unusable = Some(format!("needs a newer app (feature {})", clean(t, 64)));
        }
        let member = PROTOCOLS.iter().chain([&BALANCER]).copied().find(|p| s.get(*p).is_some());
        let Some(protocol) = member else {
            // no config this client knows: a member from a later revision (§7.2)
            display.unusable = Some("needs a newer app (unknown server type)".into());
            out.servers.push(row(name, "unknown", Value::Object(Map::new()), exit, id, display, None));
            continue;
        };
        if protocol == BALANCER {
            let data = match balancer::Balancer::from_usub(&s[BALANCER]) {
                Ok((b, notes)) => {
                    out.notes.extend(notes.into_iter().map(|n| format!("{name}: {n}")));
                    serde_json::to_value(b).expect("serialisable")
                }
                Err(why) => {
                    display.unusable.get_or_insert(why);
                    s[BALANCER].clone()
                }
            };
            out.servers.push(row(name, BALANCER, data, exit, id, display, None));
            continue;
        }
        let mut config = s[protocol].clone();
        fill(protocol, &mut config, creds);
        let dialer = take_dialer(&mut config);
        let unusable = |why: String| Some(why);
        let parsed = match registry::module(protocol) {
            None => Err(ModuleError::Unsupported(format!("{protocol} isn't supported by this app yet"))),
            Some(m) => m
                .parse(RawEntry::Usub { protocol, config: &config })
                .unwrap_or_else(|| Err(ModuleError::Unsupported(format!("{protocol} isn't supported by this app yet"))))
                .map(|p| (m, p)),
        };
        match parsed {
            Ok((m, p)) if display.unusable.is_none() => {
                out.notes.extend(p.notes.iter().map(|n| format!("{name}: {n}")));
                out.servers.push(Imported {
                    name,
                    protocol: m.id(),
                    data: p.data,
                    data_version: m.data_version(),
                    country: exit,
                    stable_key: Some(id.to_string()),
                    display,
                    dialer,
                });
            }
            Ok(_) => out.servers.push(row(name, protocol, config, exit, id, display, None)),
            // a server without a required secret or with a broken value is skipped (§4.5, §4.1)
            Err(e @ ModuleError::Invalid { .. }) => out.skipped.push(skip(Some(protocol), e.to_string())),
            // the provider asked for something this app can't run: the row stays, with the reason (§4.3)
            Err(e) => {
                display.unusable = unusable(match e {
                    ModuleError::Unsupported(m) => m,
                    other => other.to_string(),
                });
                out.servers.push(row(name, protocol, config, exit, id, display, None));
            }
        }
    }
    check_chains(&mut out, items);
    check_balancers(&mut out);
    if let Some(r) = body.get("routing") {
        let (r, n) = routing(r);
        out.notes.extend(n);
        out.routing = Some(r).filter(|r| !r.is_empty());
    }
    if let Some(d) = body.get("dns") {
        let (d, n) = dns(d);
        out.notes.extend(n);
        out.dns = Some(d).filter(|d| !d.servers.is_empty());
    }
    Ok(out)
}

fn row(name: String, protocol: &str, data: Value, country: Option<String>, id: &str, display: Display, dialer: Option<String>) -> Imported {
    let protocol = PROTOCOLS.iter().chain([&BALANCER, &"unknown"]).copied().find(|p| *p == protocol).unwrap_or("unknown");
    Imported { name, protocol, data, data_version: 1, country, stable_key: Some(id.to_string()), display, dialer }
}

/// §8.6: `dialer_proxy` names a usable, non-balancer server of the same list; chains longer than 3 or with a
/// loop are skipped.
fn check_chains(out: &mut ImportOutcome, items: &[Value]) {
    let target = |id: &str| out.servers.iter().position(|s| s.stable_key.as_deref() == Some(id));
    let mut bad: Vec<(usize, String)> = Vec::new();
    for (i, s) in out.servers.iter().enumerate() {
        let mut seen = vec![i];
        let mut cur = s.dialer.as_deref();
        while let Some(d) = cur {
            let why = match target(d) {
                None => Some(format!("dialer_proxy {d} isn't a server of this subscription")),
                Some(t) if out.servers[t].protocol == BALANCER => Some(format!("dialer_proxy {d} is a balancer")),
                Some(t) if out.servers[t].display.unusable.is_some() => Some(format!("dialer_proxy {d} can't be used here")),
                Some(t) if seen.contains(&t) => Some("the dialer_proxy chain loops".to_string()),
                Some(_) if seen.len() > 3 => Some("the dialer_proxy chain is longer than 3".to_string()),
                Some(t) => {
                    seen.push(t);
                    cur = out.servers[t].dialer.as_deref();
                    None
                }
            };
            if let Some(w) = why {
                bad.push((i, w));
                break;
            }
        }
    }
    for (i, why) in bad.into_iter().rev() {
        let s = out.servers.remove(i);
        let index = items.iter().position(|x| x["id"].as_str() == s.stable_key.as_deref()).unwrap_or(i);
        out.skipped.push(Skipped { index, kind: Some(s.protocol.into()), reason: format!("{}: {why}", s.name) });
    }
}

/// The decoder's reason when anything in `v` was invalid (two members of a oneof, a wrong JSON type).
/// §4.6: members are other, non-balancer servers of the list (unknown, duplicate and balancer ids are dropped with a
/// note); a balancer with no usable member stays, unusable, with the reason.
fn check_balancers(out: &mut ImportOutcome) {
    let usable: Vec<(String, bool)> = out
        .servers
        .iter()
        .filter_map(|s| Some((s.stable_key.clone()?, s.protocol != BALANCER && s.display.unusable.is_none())))
        .collect();
    let kinds: Vec<(String, &str)> = out.servers.iter().filter_map(|s| Some((s.stable_key.clone()?, s.protocol))).collect();
    let mut notes = Vec::new();
    for s in out.servers.iter_mut().filter(|s| s.protocol == BALANCER && s.display.unusable.is_none()) {
        let mut b: balancer::Balancer = serde_json::from_value(s.data.clone()).unwrap_or_default();
        let mut kept: Vec<String> = Vec::new();
        for m in std::mem::take(&mut b.member_ids) {
            let why = match kinds.iter().find(|(k, _)| *k == m) {
                None => Some("isn't a server of this subscription"),
                Some((_, p)) if *p == BALANCER => Some("is a balancer (balancers don't nest)"),
                _ if kept.contains(&m) => Some("is listed twice"),
                _ => None,
            };
            match why {
                Some(w) => notes.push(format!("{}: member {m} {w}; dropped", s.name)),
                None => kept.push(m),
            }
        }
        if !kept.iter().any(|m| usable.iter().any(|(k, ok)| k == m && *ok)) {
            s.display.unusable = Some("no usable member".into());
        }
        b.member_ids = kept;
        s.data = serde_json::to_value(b).expect("serialisable");
    }
    out.notes.extend(notes);
}

fn invalid_in(v: &Value) -> Option<String> {
    match v {
        Value::Object(o) => match o.get(decode::INVALID) {
            Some(w) => Some(w.as_str().unwrap_or_default().to_string()),
            None => o.values().find_map(invalid_in),
        },
        Value::Array(a) => a.iter().find_map(invalid_in),
        _ => None,
    }
}

/// §4.5: a server that carries none of its protocol's credential fields takes the whole default set.
fn fill(protocol: &str, config: &mut Value, creds: &Value) {
    let Some((_, fields)) = CREDENTIALS.iter().find(|(p, _)| *p == protocol) else { return };
    let Some(def) = creds.get(protocol).and_then(Value::as_object) else { return };
    if protocol == "masque" && config.get("warp").is_some() {
        return;
    }
    let target = if protocol == "amneziawg" { &mut config["wireguard"] } else { config };
    if !target.is_object() {
        *target = Value::Object(Map::new());
    }
    if fields.iter().any(|f| target.get(*f).is_some()) {
        return;
    }
    for f in *fields {
        if let Some(v) = def.get(*f) {
            target[*f] = v.clone();
        }
    }
}

/// `sockopt.dialer_proxy` (in `stream` for the Xray family, at the top for SOCKS and HTTP), taken out: core
/// resolves it to a stored server.
fn take_dialer(config: &mut Value) -> Option<String> {
    for at in ["/stream/sockopt", "/sockopt"] {
        if let Some(Value::Object(o)) = config.pointer_mut(at)
            && let Some(Value::String(d)) = o.remove("dialer_proxy")
        {
            return Some(d).filter(|d| !d.is_empty());
        }
    }
    None
}

fn read_meta(b: &Value, meta: &mut SubscriptionMeta, notes: &mut Vec<String>) {
    if let Some(i) = b["refresh_interval_secs"].as_u64().filter(|n| *n != 0) {
        meta.update_interval_secs = Some(i.clamp(600, 604_800) as u32);
    }
    let br = &b["brand"];
    if br.is_object() {
        meta.title = text(br, "name", 64).or(meta.title.take());
        meta.support_url = page(br, "support_url", true).or(meta.support_url.take());
        meta.website_url = page(br, "website_url", false);
        let logo = |l: &Value| {
            let sha = l["sha256"].as_str()?.to_ascii_lowercase();
            let ok = sha.len() == 64 && sha.chars().all(|c| c.is_ascii_hexdigit());
            Some(Logo { url: page(l, "url", false)?, sha256: sha }).filter(|_| ok)
        };
        meta.logo = logo(&br["logo"]);
        meta.logo_dark = logo(&br["logo_dark"]);
    }
    let a = &b["account"];
    if a.is_object() {
        meta.label = text(a, "label", 128);
        meta.plan = text(a, "plan", 128);
        meta.expire = secs(a, "expires_at").or(meta.expire.take());
        meta.state = match a["state"].as_str() {
            Some("ACCOUNT_STATE_EXPIRED") => AccountState::Expired,
            Some("ACCOUNT_STATE_LIMITED") => AccountState::Limited,
            Some("ACCOUNT_STATE_DISABLED") => AccountState::Disabled,
            _ => AccountState::Active,
        };
        meta.state_message = text(a, "message", 200);
        meta.web_page_url = page(a, "panel_url", false).or(meta.web_page_url.take());
        meta.renew_url = page(a, "renew_url", false);

    }
    let l = &b["limits"];
    if l.is_object() {
        let n = |k: &str| l[k].as_u64();
        meta.upload = n("upload_bytes").or(Some(0));
        meta.download = n("download_bytes").or(Some(0));
        meta.total = n("total_bytes").or(Some(0));
        meta.upload_limit = n("upload_limit_bytes").filter(|n| *n != 0);
        meta.download_limit = n("download_limit_bytes").filter(|n| *n != 0);
        meta.traffic_resets_at = secs(l, "traffic_resets_at");
        meta.connected_devices = n("connected_devices").map(|n| n as u32);
        meta.allowed_devices = n("allowed_devices").map(|n| n as u32);
    }
    let an = &b["announcement"];
    if let (Some(id), Some(title)) = (text(an, "id", 64), text(an, "title", 80)) {
        meta.announcement = Some(Announcement {
            id,
            level: match an["level"].as_str() {
                Some("ANNOUNCEMENT_LEVEL_WARNING") => AnnouncementLevel::Warning,
                Some("ANNOUNCEMENT_LEVEL_CRITICAL") => AnnouncementLevel::Critical,
                _ => AnnouncementLevel::Info,
            },
            starts_at: secs(an, "starts_at"),
            ends_at: secs(an, "ends_at"),
            title,
            text: an["text"].as_str().map(|t| t.lines().map(|l| clean(l, 500)).collect::<Vec<_>>().join("\n")).unwrap_or_default().chars().take(500).collect(),
            buttons: an["buttons"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|b| Some((text(b, "label", 24)?, page(b, "url", false)?)))
                .take(2)
                .collect(),
        });
        meta.announce = None;
    } else if an.is_object() && an.as_object().is_some_and(|o| !o.is_empty()) {
        notes.push("the announcement has no id or title; it isn't shown".into());
    }
}

fn matcher(m: &Value) -> Option<Matcher> {
    let o = m.as_object()?;
    let (k, v) = o.iter().next()?;
    let v = v.as_str()?.to_string();
    Some(match k.as_str() {
        "domain" => Matcher::Domain(v),
        "full_domain" => Matcher::FullDomain(v),
        "keyword" => Matcher::Keyword(v),
        "regex" => Matcher::Regex(v),
        "cidr" => Matcher::Cidr(v),
        "geoip" => Matcher::GeoIp(v),
        "geosite" => Matcher::GeoSite(v),
        _ => return None,
    })
}

/// §4.12: provider rules, first match wins, unmatched traffic through the tunnel.
fn routing(r: &Value) -> (Routing, Vec<String>) {
    let mut notes = Vec::new();
    let mut out = Routing {
        domain_strategy: match r["domain_strategy"].as_str().unwrap_or("AsIs") {
            "IPIfNonMatch" => DomainStrategy::IpIfNonMatch,
            "IPOnDemand" => DomainStrategy::IpOnDemand,
            "AsIs" | "" => DomainStrategy::AsIs,
            other => {
                notes.push(format!("routing: unknown domain_strategy {other}, AsIs is used"));
                DomainStrategy::AsIs
            }
        },
        ..Default::default()
    };
    for (i, rule) in r["rules"].as_array().into_iter().flatten().take(2000).enumerate() {
        let action = match rule["action"].as_str() {
            Some("RULE_ACTION_PROXY") => Action::Proxy,
            Some("RULE_ACTION_DIRECT") => Action::Direct,
            Some("RULE_ACTION_BLOCK") => Action::Block,
            // unknown action from a newer revision: the rule is dropped (§7.2)
            _ => {
                notes.push(format!("routing rule {}: unknown action; dropped", i + 1));
                continue;
            }
        };
        let matchers: Vec<Matcher> = rule["matchers"].as_array().into_iter().flatten().take(5000).filter_map(matcher).collect();
        if !matchers.is_empty() {
            out.rules.push(Rule { matchers, action });
        }
    }
    for s in r["rule_sets"].as_array().into_iter().flatten().take(8) {
        let url = page(s, "url", false);
        // proto JSON writes uint64 as a string; 0 = unknown
        let updated_at = s["updated_at"].as_u64().or_else(|| s["updated_at"].as_str().and_then(|t| t.parse().ok())).filter(|t| *t != 0).and_then(|t| i64::try_from(t).ok());
        let sha256 = s["sha256"].as_str().map(str::to_ascii_lowercase).filter(|h| h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit()));
        let version = crate::routing::GeoFileVersion { updated_at, sha256 };
        let (slot, ver) = match s["kind"].as_str() {
            Some("geoip") => (&mut out.geo_files.geoip, &mut out.geo_files.geoip_version),
            Some("geosite") => (&mut out.geo_files.geosite, &mut out.geo_files.geosite_version),
            _ => {
                notes.push("routing: a rule set of unknown kind is ignored".into());
                continue;
            }
        };
        match url {
            Some(u) if slot.is_none() => {
                *slot = Some(u);
                *ver = version;
            }
            Some(_) => notes.push("routing: more than one rule set of a kind; the first is used".into()),
            None => notes.push("routing: a rule set without an https URL is ignored".into()),
        }
    }
    (out, notes)
}

/// §4.13: provider DNS servers. What the engines here can't express yet is reported, never silently dropped.
fn dns(d: &Value) -> (Dns, Vec<String>) {
    use crate::settings::{DnsHost, DnsServer, ProviderDns};
    let mut notes = Vec::new();
    let is_ip = |m: &Matcher| matches!(m, Matcher::Cidr(_) | Matcher::GeoIp(_));
    let strategy = |v: &Value, notes: &mut Vec<String>| match v.as_str().unwrap_or_default() {
        "" | "UseIP" => String::new(),
        s @ ("UseIPv4" | "UseIPv6") => s.to_string(),
        other => {
            notes.push(format!("DNS: query strategy {other} is unknown; the default is used"));
            String::new()
        }
    };
    let mut p = ProviderDns::default();
    for s in d["servers"].as_array().into_iter().flatten().take(32) {
        let Some(addr) = s["address"].as_str().filter(|a| !a.is_empty() && !a.contains(char::is_control)) else { continue };
        let ms = |k: &str| s[k].as_array().into_iter().flatten().take(1000).filter_map(matcher).collect::<Vec<_>>();
        let (domains, wrong): (Vec<_>, Vec<_>) = ms("domains").into_iter().partition(|m| !is_ip(m));
        let (expect_ips, wrong2): (Vec<_>, Vec<_>) = ms("expect_ips").into_iter().partition(|m| is_ip(m));
        if !wrong.is_empty() || !wrong2.is_empty() {
            notes.push(format!("DNS server {addr}: matchers of the wrong kind are dropped"));
        }
        let port = s["port"].as_u64().filter(|p| *p != 0);
        if port.is_some_and(|p| p > 65535) {
            notes.push(format!("DNS server {addr}: port out of range; the scheme's port is used"));
        }
        p.servers.push(DnsServer {
            address: addr.to_string(),
            port: port.and_then(|p| u16::try_from(p).ok()),
            direct: s["via"] == "DNS_VIA_DIRECT",
            domains,
            expect_ips,
            skip_fallback: s["skip_fallback"] == true,
            query_strategy: strategy(&s["query_strategy"], &mut notes),
            timeout_ms: s["timeout_ms"].as_u64().filter(|t| *t != 0).map(|t| t.min(60_000) as u32),
        });
    }
    for h in d["hosts"].as_array().into_iter().flatten().take(1000) {
        let domain = matcher(&h["domain"]).filter(|m| !is_ip(m));
        let addresses: Vec<String> = h["addresses"].as_array().into_iter().flatten().filter_map(Value::as_str)
            .filter(|a| !a.is_empty() && !a.contains(char::is_control)).take(16).map(str::to_string).collect();
        match domain {
            Some(domain) if !addresses.is_empty() => p.hosts.push(DnsHost { domain, addresses }),
            _ => notes.push("DNS: a host entry without a domain or addresses is dropped".into()),
        }
    }
    p.query_strategy = strategy(&d["query_strategy"], &mut notes);
    p.disable_cache = d["disable_cache"] == true;
    p.disable_fallback = d["disable_fallback"] == true;
    p.disable_fallback_if_match = d["disable_fallback_if_match"] == true;
    // what sing-box (Hysteria2, TUIC, WireGuard… and the TUN front) can't express is said once
    let mut xray_only = Vec::new();
    if p.servers.iter().any(|s| !s.expect_ips.is_empty()) {
        xray_only.push("expect_ips");
    }
    if p.servers.iter().any(|s| s.skip_fallback) || p.disable_fallback || p.disable_fallback_if_match {
        xray_only.push("fallback options");
    }
    if p.servers.iter().any(|s| s.timeout_ms.is_some()) {
        xray_only.push("timeout_ms");
    }
    if p.hosts.iter().any(|h| !matches!(h.domain, Matcher::FullDomain(_)) || h.addresses.iter().any(|a| a.parse::<std::net::IpAddr>().is_err())) {
        xray_only.push("hosts other than a full domain to IPs");
    }
    if !xray_only.is_empty() {
        notes.push(format!("DNS: {} apply when Xray runs the connection (sing-box has no equivalent)", xray_only.join(", ")));
    }
    let servers = p.servers.iter().map(|s| s.address.clone()).collect();
    let plain = p.servers.iter().all(|s| *s == DnsServer { address: s.address.clone(), ..Default::default() })
        && p == ProviderDns { servers: p.servers.clone(), ..Default::default() };
    (Dns { servers, provider: (!plain).then_some(p) }, notes)
}

#[cfg(test)]
mod tests;
