//! Abstract routing rules (domain / IP-CIDR / geo / app → Proxy / Direct / Block) and their Xray and sing-box forms.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::assets::{GeoAssets, GeoKind};

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Routing {
    pub domain_strategy: DomainStrategy,
    /// First match wins; unmatched traffic takes `final_action`.
    pub rules: Vec<Rule>,
    /// Where unmatched traffic goes (Happ `GlobalProxy: false` = Direct).
    pub final_action: Action,
    /// Provider geo files the geo rules read instead of the bundled ones (Happ `Geoipurl` / `Geositeurl`, HTTPS
    /// only). Fetched under the asset rules (`Core::due`, role `GeoDatFrom`); no fallback to the bundled files.
    pub geo_files: GeoFiles,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct GeoFiles {
    pub geoip: Option<String>,
    pub geosite: Option<String>,
    pub geoip_version: GeoFileVersion,
    pub geosite_version: GeoFileVersion,
}

/// What the provider says about a geo file's current content. A file is downloaded again only when this asks for it
/// (`Core::due`): no age-based re-checks.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct GeoFileVersion {
    /// Unix seconds of the last content change (USUB `RuleSet.updated_at`, Happ/INCY `LastUpdated`).
    pub updated_at: Option<i64>,
    /// Lower-case hex SHA-256 the file must have (USUB `RuleSet.sha256`).
    pub sha256: Option<String>,
}

impl GeoFileVersion {
    /// Whether a held copy (downloaded for `held_updated_at`, with hash `held_sha256`) must be replaced.
    pub fn wants_update(&self, held_updated_at: Option<i64>, held_sha256: &str) -> bool {
        self.updated_at.is_some_and(|t| held_updated_at.is_none_or(|h| t > h)) || self.sha256.as_deref().is_some_and(|s| s != held_sha256)
    }
}

impl GeoFiles {
    pub fn version(&self, kind: GeoKind) -> &GeoFileVersion {
        match kind {
            GeoKind::GeoIp => &self.geoip_version,
            GeoKind::GeoSite => &self.geosite_version,
        }
    }

    pub fn url(&self, kind: GeoKind) -> Option<&str> {
        match kind {
            GeoKind::GeoIp => self.geoip.as_deref(),
            GeoKind::GeoSite => self.geosite.as_deref(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum DomainStrategy {
    #[default]
    AsIs,
    IpIfNonMatch,
    IpOnDemand,
}

/// Matches when any of its matchers matches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub matchers: Vec<Matcher>,
    pub action: Action,
}

impl Matcher {
    /// As an Xray `domain` (false) or `ip` (true) entry; App and RuleSet matchers have none.
    pub fn to_xray(&self, geo: &GeoAssets) -> Option<(bool, String)> {
        let geo_ref = |kind: GeoKind, t: &str| match geo.dat(kind) {
            Some(a) => format!("ext:{}:{t}", a.file_name()),
            None => format!("{}:{t}", kind.prefix()),
        };
        Some(match self {
            Matcher::Domain(d) => (false, format!("domain:{d}")),
            Matcher::FullDomain(d) => (false, format!("full:{d}")),
            Matcher::Keyword(d) => (false, format!("keyword:{d}")),
            Matcher::Regex(d) => (false, format!("regexp:{d}")),
            Matcher::GeoSite(t) => (false, geo_ref(GeoKind::GeoSite, t)),
            Matcher::Cidr(c) => (true, c.clone()),
            Matcher::GeoIp(t) => (true, geo_ref(GeoKind::GeoIp, t)),
            Matcher::App(_) | Matcher::RuleSet(_) => return None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Matcher {
    /// The domain and its subdomains.
    Domain(String),
    FullDomain(String),
    Keyword(String),
    Regex(String),
    Cidr(String),
    GeoIp(String),
    GeoSite(String),
    /// Process name, e.g. `steam.exe`.
    App(String),
    /// A remote rule set from Settings, by name ([`crate::settings::RuleSet`]). sing-box only: Xray skips it.
    RuleSet(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum Action {
    #[default]
    Proxy,
    Direct,
    Block,
}

impl Routing {
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty() && self.final_action == Action::Proxy
    }

    /// Geo tags the rules need, for asset preparation.
    pub fn geo_tags(&self) -> Vec<(GeoKind, String)> {
        let mut out = Vec::new();
        for m in self.rules.iter().flat_map(|r| &r.matchers) {
            let t = match m {
                Matcher::GeoIp(t) => (GeoKind::GeoIp, t.clone()),
                Matcher::GeoSite(t) => (GeoKind::GeoSite, t.clone()),
                _ => continue,
            };
            if !out.contains(&t) {
                out.push(t);
            }
        }
        out
    }

    pub fn has_app_rules(&self) -> bool {
        self.rules
            .iter()
            .flat_map(|r| &r.matchers)
            .any(|m| matches!(m, Matcher::App(_)))
    }

    /// Reads an Xray `routing` object. Pieces our model can't express are listed in the notes, never dropped silently.
    pub fn from_xray(v: &Value) -> (Self, Vec<String>) {
        let mut notes = Vec::new();
        let domain_strategy = match v["domainStrategy"].as_str().unwrap_or("AsIs") {
            "IPIfNonMatch" => DomainStrategy::IpIfNonMatch,
            "IPOnDemand" => DomainStrategy::IpOnDemand,
            "AsIs" => DomainStrategy::AsIs,
            other => {
                notes.push(format!(
                    "routing: unknown domainStrategy {other}, using AsIs"
                ));
                DomainStrategy::AsIs
            }
        };
        let mut rules = Vec::new();
        for (i, r) in v["rules"].as_array().into_iter().flatten().enumerate() {
            let action = match r["outboundTag"].as_str() {
                Some("direct") => Action::Direct,
                Some("block") => Action::Block,
                Some("proxy") => Action::Proxy,
                other => {
                    notes.push(format!(
                        "routing rule {i}: outbound {other:?} isn't proxy/direct/block; skipped"
                    ));
                    continue;
                }
            };
            let obj = r.as_object().expect("rule objects");
            let extra: Vec<&String> = obj
                .keys()
                .filter(|k| {
                    !matches!(
                        k.as_str(),
                        "domain" | "ip" | "outboundTag" | "type" | "ruleTag"
                    )
                })
                .collect();
            if !extra.is_empty() {
                notes.push(format!(
                    "routing rule {i}: conditions {extra:?} aren't supported; skipped"
                ));
                continue;
            }
            if r.get("domain").is_some() && r.get("ip").is_some() {
                notes.push(format!(
                    "routing rule {i}: domain AND ip in one rule isn't supported; skipped"
                ));
                continue;
            }
            let mut matchers = Vec::new();
            for d in r["domain"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                match domain_matcher(d) {
                    Some(m) => matchers.push(m),
                    None => notes.push(format!(
                        "routing rule {i}: domain matcher {d:?} isn't supported; dropped"
                    )),
                }
            }
            for ip in r["ip"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                match ip.strip_prefix("geoip:") {
                    Some(tag) if !tag.starts_with('!') => {
                        matchers.push(Matcher::GeoIp(tag.to_ascii_lowercase()))
                    }
                    None if !ip.starts_with("ext:") => matchers.push(Matcher::Cidr(ip.to_string())),
                    _ => notes.push(format!(
                        "routing rule {i}: ip matcher {ip:?} isn't supported; dropped"
                    )),
                }
            }
            if !matchers.is_empty() {
                rules.push(Rule { matchers, action });
            }
        }
        (
            Self {
                domain_strategy,
                rules,
                ..Default::default()
            },
            notes,
        )
    }

    /// Xray `routing` object. App matchers are left to the sing-box front (Xray never sees the process).
    pub fn to_xray(&self, geo: &GeoAssets) -> Value {
        let tag = |a: Action| match a {
            Action::Proxy => "proxy",
            Action::Direct => "direct",
            Action::Block => "block",
        };
        let mut rules = Vec::new();
        for r in &self.rules {
            let mut domains = Vec::new();
            let mut ips = Vec::new();
            for m in &r.matchers {
                match m.to_xray(geo) {
                    Some((false, v)) => domains.push(v),
                    Some((true, v)) => ips.push(v),
                    None => {}
                }
            }
            if !domains.is_empty() {
                rules.push(
                    json!({ "type": "field", "domain": domains, "outboundTag": tag(r.action) }),
                );
            }
            if !ips.is_empty() {
                rules.push(json!({ "type": "field", "ip": ips, "outboundTag": tag(r.action) }));
            }
        }
        if self.final_action != Action::Proxy {
            rules.push(json!({ "type": "field", "network": "tcp,udp", "outboundTag": tag(self.final_action) }));
        }
        let strategy = match self.domain_strategy {
            DomainStrategy::AsIs => "AsIs",
            DomainStrategy::IpIfNonMatch => "IPIfNonMatch",
            DomainStrategy::IpOnDemand => "IPOnDemand",
        };
        json!({ "domainStrategy": strategy, "rules": rules })
    }

    /// sing-box `route.rules` and the local `rule_set` entries they use. With `apps_only`, only App matchers are
    /// emitted (the Xray front case); otherwise every rule (the L3 front router).
    pub fn to_sing_box(
        &self,
        proxy_tag: &str,
        geo: &GeoAssets,
        asset_dir: &str,
        apps_only: bool,
    ) -> (Vec<Value>, Vec<Value>) {
        let mut rules = Vec::new();
        let mut rule_sets: Vec<Value> = Vec::new();
        for r in &self.rules {
            let mut alternatives: Vec<Value> = Vec::new();
            let mut push = |k: &str, v: Value| alternatives.push(json!({ k: v }));
            for m in &r.matchers {
                match m {
                    Matcher::App(p) => push("process_name", json!([p])),
                    _ if apps_only => {}
                    Matcher::Domain(d) => push("domain_suffix", json!([d])),
                    Matcher::FullDomain(d) => push("domain", json!([d])),
                    Matcher::Keyword(d) => push("domain_keyword", json!([d])),
                    Matcher::Regex(d) => push("domain_regex", json!([d])),
                    Matcher::Cidr(c) => push("ip_cidr", json!([c])),
                    Matcher::GeoIp(t) if t == "private" => push("ip_is_private", json!(true)),
                    Matcher::RuleSet(name) => {
                        if let Some(r) = geo.remote.iter().find(|r| &r.name == name) {
                            let tag = format!("rs-{name}");
                            if !rule_sets.iter().any(|s| s["tag"] == tag) {
                                let format = if r.url.split(['?', '#']).next().unwrap_or("").ends_with(".json") { "source" } else { "binary" };
                                let mut set = json!({ "type": "remote", "tag": tag, "format": format, "url": r.url });
                                if let Some(h) = r.interval_hours {
                                    set["update_interval"] = format!("{h}h").into();
                                }
                                rule_sets.push(set);
                            }
                            push("rule_set", json!([tag]));
                        }
                    }
                    Matcher::GeoIp(t) | Matcher::GeoSite(t) => {
                        let kind = if matches!(m, Matcher::GeoIp(_)) {
                            GeoKind::GeoIp
                        } else {
                            GeoKind::GeoSite
                        };
                        let tag = format!("{}-{t}", kind.prefix());
                        if let Some(a) = geo.srs(kind, t) {
                            if !rule_sets.iter().any(|s| s["tag"] == tag) {
                                rule_sets.push(json!({ "type": "local", "tag": tag, "format": "binary",
                                                       "path": format!("{asset_dir}/{}", a.file_name()) }));
                            }
                            push("rule_set", json!([tag]));
                        }
                    }
                }
            }
            if alternatives.is_empty() {
                continue;
            }
            let mut rule = if alternatives.len() == 1 {
                alternatives.pop().expect("one")
            } else {
                json!({ "type": "logical", "mode": "or", "rules": alternatives })
            };
            match r.action {
                Action::Block => rule["action"] = "reject".into(),
                a => {
                    rule["action"] = "route".into();
                    rule["outbound"] = if a == Action::Direct {
                        "direct".into()
                    } else {
                        proxy_tag.into()
                    };
                }
            }
            rules.push(rule);
        }
        // the Xray front case leaves the final decision to Xray
        if !apps_only && self.final_action != Action::Proxy {
            let mut last = json!({ "network": ["tcp", "udp"] });
            match self.final_action {
                Action::Block => last["action"] = "reject".into(),
                _ => {
                    last["action"] = "route".into();
                    last["outbound"] = "direct".into();
                }
            }
            rules.push(last);
        }
        (rules, rule_sets)
    }
}

fn domain_matcher(d: &str) -> Option<Matcher> {
    let (kind, value) = d.split_once(':').unwrap_or(("", d));
    let value = value.to_string();
    Some(match kind {
        "domain" => Matcher::Domain(value),
        "full" => Matcher::FullDomain(value),
        "keyword" => Matcher::Keyword(value),
        "regexp" => Matcher::Regex(value),
        "geosite" if !value.contains('@') => Matcher::GeoSite(value.to_ascii_lowercase()),
        // a plain string is a substring match in Xray
        "" => Matcher::Keyword(value),
        _ => return None,
    })
}

/// Xray's `geoip:private`.
const PRIVATE: &[&str] = &[
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
    "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
    "224.0.0.0/3", "::/127", "fc00::/7", "fe80::/10", "ff00::/8",
];

/// Inclusive address ranges of one family (IPv4 values below 2^32), sorted and disjoint.
type Ranges = Vec<(u128, u128)>;

/// `c`'s range, if it is of the family `v4`.
fn cidr_range(c: &str, v4: bool) -> Option<(u128, u128)> {
    let (ip, len) = c.split_once('/').map_or((c, None), |(a, l)| (a, Some(l)));
    let (base, bits) = match ip.parse().ok()? {
        std::net::IpAddr::V4(a) if v4 => (u128::from(u32::from(a)), 32),
        std::net::IpAddr::V6(a) if !v4 => (u128::from(a), 128),
        _ => return None,
    };
    let len: u32 = len.map_or(Some(bits), |l| l.parse().ok())?;
    let host = match bits.checked_sub(len)? {
        128 => u128::MAX,
        h => (1u128 << h) - 1,
    };
    Some((base & !host, (base & !host) | host))
}

fn normalize(mut r: Ranges) -> Ranges {
    r.sort_unstable();
    let mut out: Ranges = Vec::with_capacity(r.len());
    for (a, b) in r {
        match out.last_mut() {
            Some(last) if a <= last.1.saturating_add(1) => last.1 = last.1.max(b),
            _ => out.push((a, b)),
        }
    }
    out
}

fn intersect(x: &Ranges, y: &Ranges) -> Ranges {
    let mut out = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < x.len() && j < y.len() {
        let (a, b) = (x[i].0.max(y[j].0), x[i].1.min(y[j].1));
        if a <= b {
            out.push((a, b));
        }
        if x[i].1 < y[j].1 { i += 1 } else { j += 1 }
    }
    out
}

/// `x` minus `y` (both normalized).
fn subtract(x: &Ranges, y: &Ranges) -> Ranges {
    let mut out = Vec::new();
    for &(mut a, b) in x {
        let mut done = false;
        for &(c, d) in y {
            if d < a || c > b {
                continue;
            }
            if c > a {
                out.push((a, c - 1));
            }
            if d >= b {
                done = true;
                break;
            }
            a = d + 1;
        }
        if !done {
            out.push((a, b));
        }
    }
    out
}

/// The fewest CIDRs covering `r`.
fn to_cidrs(r: &Ranges, v4: bool) -> Vec<String> {
    let bits = if v4 { 32 } else { 128 };
    let mut out = Vec::new();
    for &(mut a, b) in r {
        loop {
            // the largest aligned block at `a` that ends inside [a, b]
            let mut k = a.trailing_zeros().min(bits);
            while k > 0 && (k == 128 || a + ((1u128 << k) - 1) > b) {
                if k == 128 && b == u128::MAX {
                    break;
                }
                k -= 1;
            }
            let last = if k == 128 { u128::MAX } else { a + ((1u128 << k) - 1) };
            out.push(if v4 {
                format!("{}/{}", std::net::Ipv4Addr::from(a as u32), 32 - k)
            } else {
                format!("{}/{}", std::net::Ipv6Addr::from(a), 128 - k)
            });
            if last >= b {
                break;
            }
            a = last + 1;
        }
    }
    out
}

/// Most routes [`Routing::ip_routes`] returns per family. Android hands the VPN's routes to every app watching the
/// network in one binder parcel: about 10,000 routes (`geoip:ir` direct) overflowed it and crashed the app.
pub const MAX_ROUTES_V4: usize = 400;
pub const MAX_ROUTES_V6: usize = 100;

/// Merges `r` across its smallest gaps until it fits in `max` CIDRs: those small direct ranges go through the tunnel
/// instead (the safe direction). Returns whether it had to.
fn coarsen(r: &mut Ranges, v4: bool, max: usize) -> bool {
    let mut k = 0u32;
    let mut changed = false;
    while to_cidrs(r, v4).len() > max && k < 128 {
        k += 1;
        let gap = if k == 128 { u128::MAX } else { 1u128 << k };
        let mut out: Ranges = Vec::with_capacity(r.len());
        for &(a, b) in r.iter() {
            match out.last_mut() {
                Some(last) if a - last.1 - 1 < gap => {
                    last.1 = b;
                    changed = true;
                }
                _ => out.push((a, b)),
            }
        }
        *r = out;
    }
    changed
}

/// What [`Routing::ip_routes`] couldn't apply exactly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IpRoutesLoss {
    /// Domain, app, rule-set or block rules, or a GeoIp tag without ranges.
    pub skipped: bool,
    /// Small direct ranges go through the tunnel to stay under the route limit.
    pub coarsened: bool,
}

impl Routing {
    /// [`crate::settings::L3Routing::IpOnly`]: the ranges inside `within` that go into the tunnel, as CIDRs. IP
    /// rules only (CIDR, private, GeoIp tags whose ranges `geo` has), first match wins, then the final action;
    /// `always` (the tunnel's own subnet and DNS) is in whatever the rules say. At most [`MAX_ROUTES_V4`] /
    /// [`MAX_ROUTES_V6`] routes ([`coarsen`]).
    pub fn ip_routes(&self, geo: &GeoAssets, within: &[String], always: &[String]) -> (Vec<String>, IpRoutesLoss) {
        let mut skipped = self.final_action == Action::Block;
        let mut coarsened = false;
        let mut out = Vec::new();
        for v4 in [true, false] {
            let parse = |l: &mut dyn Iterator<Item = &str>| normalize(l.filter_map(|c| cidr_range(c, v4)).collect());
            let full = if v4 { (0, u32::MAX as u128) } else { (0, u128::MAX) };
            let mut open = vec![full];
            let mut tunnel = Vec::new();
            for r in &self.rules {
                let mut ips: Vec<&str> = Vec::new();
                for m in &r.matchers {
                    match m {
                        Matcher::Cidr(c) => ips.push(c),
                        Matcher::GeoIp(t) if t == "private" => ips.extend(PRIVATE),
                        Matcher::GeoIp(t) => match geo.srs.iter().find(|s| s.kind == GeoKind::GeoIp && &s.tag == t) {
                            Some(s) if !s.cidrs.is_empty() => ips.extend(s.cidrs.iter().map(String::as_str)),
                            _ => skipped = true,
                        },
                        _ => skipped = true,
                    }
                }
                if r.action == Action::Block {
                    skipped = true;
                    continue;
                }
                let hit = intersect(&open, &parse(&mut ips.into_iter()));
                open = subtract(&open, &hit);
                if r.action == Action::Proxy {
                    tunnel.extend(hit);
                }
            }
            if self.final_action != Action::Direct {
                tunnel.extend(open);
            }
            tunnel.extend(parse(&mut always.iter().map(String::as_str)));
            let mut r = intersect(&normalize(tunnel), &parse(&mut within.iter().map(String::as_str)));
            coarsened |= coarsen(&mut r, v4, if v4 { MAX_ROUTES_V4 } else { MAX_ROUTES_V6 });
            out.extend(to_cidrs(&r, v4));
        }
        (out, IpRoutesLoss { skipped, coarsened })
    }
}

/// The asset this routing needs in sing-box form but doesn't have yet.
pub fn missing_srs(routing: &Routing, geo: &GeoAssets) -> Vec<(GeoKind, String)> {
    routing
        .geo_tags()
        .into_iter()
        .filter(|(k, t)| !(*k == GeoKind::GeoIp && t == "private") && geo.srs(*k, t).is_none())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Value {
        json!({ "domainStrategy": "IPIfNonMatch", "rules": [
            { "domain": ["geosite:private", "geosite:category-ir"], "outboundTag": "direct" },
            { "ip": ["10.0.0.0/8", "geoip:ir"], "outboundTag": "direct" },
            { "port": "25", "outboundTag": "block" },
            { "ip": ["1.1.1.1"], "outboundTag": "warp" }
        ]})
    }

    #[test]
    fn xray_in_and_out() {
        let (r, notes) = Routing::from_xray(&sample());
        assert_eq!(notes.len(), 2, "{notes:?}");
        assert_eq!(r.domain_strategy, DomainStrategy::IpIfNonMatch);
        assert_eq!(
            r.rules[0].matchers,
            vec![
                Matcher::GeoSite("private".into()),
                Matcher::GeoSite("category-ir".into())
            ]
        );
        let x = r.to_xray(&GeoAssets::default());
        assert_eq!(
            x["rules"][0]["domain"],
            json!(["geosite:private", "geosite:category-ir"])
        );
        assert_eq!(x["rules"][1]["ip"], json!(["10.0.0.0/8", "geoip:ir"]));
        assert_eq!(Routing::from_xray(&x).0, r);
    }

    #[test]
    fn sing_box_rules() {
        let (mut r, _) = Routing::from_xray(&sample());
        r.rules.push(Rule {
            matchers: vec![Matcher::App("steam.exe".into())],
            action: Action::Block,
        });
        let (rules, sets) = r.to_sing_box("tunnel", &GeoAssets::default(), "/a", true);
        assert_eq!(
            rules,
            vec![json!({ "process_name": ["steam.exe"], "action": "reject" })]
        );
        assert!(sets.is_empty());
        let geo = GeoAssets::with_srs(&[
            (GeoKind::GeoSite, "private"),
            (GeoKind::GeoSite, "category-ir"),
            (GeoKind::GeoIp, "ir"),
        ]);
        assert!(missing_srs(&r, &geo).is_empty());
        assert_eq!(missing_srs(&r, &GeoAssets::default()).len(), 3);
        let (rules, sets) = r.to_sing_box("tunnel", &geo, "/a", false);
        assert_eq!(sets.len(), 3);
        assert_eq!(
            rules[0]["rules"][1],
            json!({ "rule_set": ["geosite-category-ir"] })
        );
        assert_eq!(rules[1]["rules"][0], json!({ "ip_cidr": ["10.0.0.0/8"] }));
        assert_eq!(rules[1]["outbound"], "direct");
        assert_eq!(rules[2]["action"], "reject");
    }

    #[test]
    fn ip_routes() {
        let all = ["0.0.0.0/0".to_string(), "::/0".to_string()];
        let rule = |m: Matcher, action| Rule { matchers: vec![m], action };
        // no rules: everything
        let (r, loss) = Routing::default().ip_routes(&GeoAssets::default(), &all, &[]);
        assert_eq!(r, ["0.0.0.0/0", "::/0"]);
        assert_eq!(loss, IpRoutesLoss::default());
        // 10/8 direct, then 10.1/16 proxy is shadowed (first match wins); a domain rule is not applied
        let routing = Routing {
            rules: vec![
                rule(Matcher::Domain("ir".into()), Action::Direct),
                rule(Matcher::Cidr("10.0.0.0/8".into()), Action::Direct),
                rule(Matcher::Cidr("10.1.0.0/16".into()), Action::Proxy),
                rule(Matcher::Cidr("fc00::/7".into()), Action::Direct),
            ],
            ..Default::default()
        };
        let (r, loss) = routing.ip_routes(&GeoAssets::default(), &all, &["10.66.0.2/32".into()]);
        assert!(loss.skipped && !loss.coarsened);
        assert_eq!(&r[..4], ["0.0.0.0/5", "8.0.0.0/7", "10.66.0.2/32", "11.0.0.0/8"]);
        assert!(!r.iter().any(|c| c.starts_with("10.1.")));
        assert!(r.contains(&"::/1".to_string()) && r.contains(&"fe00::/7".to_string()) && !r.contains(&"fc00::/7".to_string()));
        // final Direct: only the proxy rules, inside `within`; GeoIp from the record's ranges
        let mut geo = GeoAssets::with_srs(&[(GeoKind::GeoIp, "ir")]);
        geo.srs[0].cidrs = vec!["2.144.0.0/14".into(), "5.0.0.0/8".into()];
        let routing = Routing {
            rules: vec![rule(Matcher::GeoIp("ir".into()), Action::Proxy), rule(Matcher::GeoIp("cn".into()), Action::Proxy)],
            final_action: Action::Direct,
            ..Default::default()
        };
        let (r, loss) = routing.ip_routes(&geo, &["0.0.0.0/0".into()], &[]);
        assert_eq!(r, ["2.144.0.0/14", "5.0.0.0/8"]);
        assert!(loss.skipped, "geoip:cn has no ranges");
        // thousands of small direct holes: coarsened under the limit, never a direct range larger than the holes
        geo.srs[0].cidrs = (0..3000u32).map(|i| format!("20.{}.{}.0/25", i / 256, i % 256)).chain(["100.0.0.0/8".to_string()]).collect();
        let routing = Routing { rules: vec![rule(Matcher::GeoIp("ir".into()), Action::Direct)], ..Default::default() };
        let (r, loss) = routing.ip_routes(&geo, &["0.0.0.0/0".into()], &[]);
        assert!(loss.coarsened && r.len() <= MAX_ROUTES_V4, "{}", r.len());
        assert!(r.contains(&"96.0.0.0/6".to_string()) && r.contains(&"101.0.0.0/8".to_string()), "{r:?}");
    }
}

#[cfg(test)]
mod geo_version_tests {
    use super::GeoFileVersion;

    #[test]
    fn wants_update() {
        let v = |t: Option<i64>, h: Option<&str>| GeoFileVersion { updated_at: t, sha256: h.map(str::to_string) };
        assert!(!v(None, None).wants_update(None, "a"), "nothing asked");
        assert!(v(Some(5), None).wants_update(None, "a"), "a version appears");
        assert!(!v(Some(5), None).wants_update(Some(5), "a"));
        assert!(v(Some(6), None).wants_update(Some(5), "a"));
        assert!(!v(Some(4), None).wants_update(Some(5), "a"), "older is ignored");
        assert!(v(None, Some("b")).wants_update(Some(5), "a"), "another hash");
        assert!(!v(None, Some("a")).wants_update(None, "a"));
    }
}
