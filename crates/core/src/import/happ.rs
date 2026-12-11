//! Happ's `routing` header (or `#routing:` body line): `happ://routing/onadd/<base64 JSON>` (also `/add/`), read as
//! the provider routing layer. The site/IP lists become an Xray routing object in `RouteOrder` and go through
//! [`Routing::from_xray`] (same validation as Xray-JSON bodies); `GlobalProxy: false` sends unmatched traffic direct;
//! the remote DNS becomes the provider DNS; geo URLs (HTTPS only) become [`Routing::geo_files`]. Domestic DNS,
//! `DnsHosts` and FakeDNS have no place in our model and are ignored with a note.

use serde_json::{Value, json};

use crate::routing::{Action, Routing};
use crate::settings::Dns;

const MAX_LINK: usize = 256 * 1024;
const MAX_LIST: usize = 10_000;

pub struct HappRouting {
    pub routing: Routing,
    pub dns: Option<Dns>,
    pub notes: Vec<String>,
}

pub fn parse(link: &str) -> Result<HappRouting, String> {
    let link = link.trim();
    if link.len() > MAX_LINK {
        return Err("routing header too large".into());
    }
    // INCY reads the same header; the FoxyNet panel sends it without a scheme (`://routing/onadd/…`)
    let b64 = ["happ://", "incy://", "://"]
        .iter()
        .filter_map(|s| link.strip_prefix(s))
        .find_map(|rest| ["routing/onadd/", "routing/add/"].iter().find_map(|p| rest.strip_prefix(p)))
        .ok_or("not a happ://routing/onadd/ link")?;
    let bytes = foxy_module::link::base64_decode(b64).ok_or("routing header isn't base64")?;
    let v: Value = serde_json::from_slice(&bytes).map_err(|e| format!("routing header isn't JSON: {e}"))?;
    if !v.is_object() {
        return Err("routing header isn't a JSON object".into());
    }
    let mut notes = Vec::new();
    let text = |k: &str| v[k].as_str().map(str::trim).filter(|s| !s.is_empty());
    // Happ writes booleans as strings
    let flag = |k: &str| v[k].as_bool().or_else(|| text(k).map(|s| s.eq_ignore_ascii_case("true")));
    let list = |k: &str, notes: &mut Vec<String>| -> Vec<Value> {
        let all: Vec<Value> = v[k].as_array().into_iter().flatten().filter(|x| x.is_string()).cloned().collect();
        if all.len() > MAX_LIST {
            notes.push(format!("routing: {k} has {} entries; the first {MAX_LIST} are used", all.len()));
        }
        all.into_iter().take(MAX_LIST).collect()
    };

    let order: Vec<&str> = match text("RouteOrder") {
        None => vec!["block", "proxy", "direct"],
        Some(o) => {
            let parts: Vec<&str> = o.split('-').map(str::trim).collect();
            let mut sorted = parts.clone();
            sorted.sort();
            if sorted == ["block", "direct", "proxy"] {
                parts
            } else {
                notes.push(format!("routing: RouteOrder {o:?} isn't an order of block, proxy and direct; using block-proxy-direct"));
                vec!["block", "proxy", "direct"]
            }
        }
    };
    let mut rules = Vec::new();
    for tag in order {
        let key = match tag {
            "block" => "Block",
            "proxy" => "Proxy",
            _ => "Direct",
        };
        let sites = list(&format!("{key}Sites"), &mut notes);
        if !sites.is_empty() {
            rules.push(json!({ "type": "field", "domain": sites, "outboundTag": tag }));
        }
        let ips = list(&format!("{key}Ip"), &mut notes);
        if !ips.is_empty() {
            rules.push(json!({ "type": "field", "ip": ips, "outboundTag": tag }));
        }
    }
    let xray = json!({ "domainStrategy": text("DomainStrategy").unwrap_or("AsIs"), "rules": rules });
    let (mut routing, more) = Routing::from_xray(&xray);
    notes.extend(more);
    if flag("GlobalProxy") == Some(false) {
        routing.final_action = Action::Direct;
    }
    for (key, slot) in [("Geoipurl", &mut routing.geo_files.geoip), ("Geositeurl", &mut routing.geo_files.geosite)] {
        match text(key) {
            Some(u) if u.starts_with("https://") && !u.contains(char::is_whitespace) => *slot = Some(u.to_string()),
            Some(_) => notes.push(format!("routing: {key} isn't an https:// URL; the bundled file is used")),
            None => {}
        }
    }
    // the profile's version (a number, or a string of one): the geo files are downloaded again only when it moves
    let last = v["LastUpdated"].as_i64().or_else(|| text("LastUpdated").and_then(|s| s.parse().ok())).filter(|t| *t > 0);
    routing.geo_files.geoip_version.updated_at = last.filter(|_| routing.geo_files.geoip.is_some());
    routing.geo_files.geosite_version.updated_at = last.filter(|_| routing.geo_files.geosite.is_some());

    let dns = match (text("RemoteDNSType"), text("RemoteDNSDomain"), text("RemoteDNSIP")) {
        (Some(t), Some(d), _) if t.eq_ignore_ascii_case("DoH") && d.starts_with("https://") => Some(d.to_string()),
        (_, _, Some(ip)) if ip.parse::<std::net::IpAddr>().is_ok() => Some(ip.to_string()),
        (None, None, None) => None,
        _ => {
            notes.push("routing: the remote DNS isn't a DoH URL or an IP; ignored".into());
            None
        }
    }
    .map(|s| Dns::plain(vec![s]));
    if text("DomesticDNSDomain").is_some() || text("DomesticDNSIP").is_some() {
        notes.push("routing: domestic DNS is ignored (direct traffic uses the system DNS)".into());
    }
    if v["DnsHosts"].as_object().is_some_and(|o| !o.is_empty()) {
        notes.push("routing: DnsHosts is ignored".into());
    }
    if flag("FakeDNS") == Some(true) {
        notes.push("routing: FakeDNS is ignored".into());
    }
    Ok(HappRouting { routing, dns, notes })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::routing::Matcher;
    use base64::Engine as _;

    /// A scrubbed provider header (example domains and documentation addresses).
    const FIXTURE: &str = r#"{
        "Name": "Example", "GlobalProxy": "false", "RouteOrder": "direct-proxy-block",
        "RemoteDNSType": "DoH", "RemoteDNSDomain": "https://dns.example/dns-query", "RemoteDNSIP": "192.0.2.53",
        "DomesticDNSType": "DoU", "DomesticDNSIP": "198.51.100.53", "DnsHosts": { "a.example": "192.0.2.1" },
        "FakeDNS": "false", "DomainStrategy": "IPIfNonMatch", "UseChunkFiles": "true",
        "Geoipurl": "https://geo.example/geoip.dat", "Geositeurl": "http://geo.example/geosite.dat",
        "DirectSites": ["geosite:category-ir", "domain:example.ir"], "DirectIp": ["geoip:ir", "203.0.113.0/24"],
        "ProxySites": ["full:proxy.example"], "ProxyIp": [], "BlockSites": ["geosite:category-ads-all"], "BlockIp": []
    }"#;

    #[test]
    fn happ_header_to_provider_routing() {
        let link = format!("happ://routing/onadd/{}", base64::engine::general_purpose::STANDARD.encode(FIXTURE));
        let h = parse(&link).unwrap();
        let r = &h.routing;
        assert_eq!(r.final_action, Action::Direct);
        assert_eq!(r.domain_strategy, crate::routing::DomainStrategy::IpIfNonMatch);
        // RouteOrder: direct first, then proxy, then block
        let actions: Vec<Action> = r.rules.iter().map(|x| x.action).collect();
        assert_eq!(actions, [Action::Direct, Action::Direct, Action::Proxy, Action::Block]);
        assert!(r.rules[0].matchers.contains(&Matcher::GeoSite("category-ir".into())));
        assert!(r.rules[1].matchers.contains(&Matcher::Cidr("203.0.113.0/24".into())));
        assert_eq!(r.geo_files.geoip.as_deref(), Some("https://geo.example/geoip.dat"));
        assert_eq!(r.geo_files.geosite, None, "http is refused");
        assert_eq!(h.dns.unwrap().servers, ["https://dns.example/dns-query"]);
        for n in ["Geositeurl", "domestic DNS", "DnsHosts"] {
            assert!(h.notes.iter().any(|x| x.contains(n)), "{n}: {:?}", h.notes);
        }
        assert!(!h.notes.iter().any(|x| x.contains("FakeDNS")));
        assert!(parse("happ://routing/onadd/!!!").is_err());
        assert_eq!(r.geo_files.geoip_version.updated_at, None, "no LastUpdated");
        for (prefix, last) in [("incy://routing/onadd/", r#"1791617400"#), ("://routing/add/", r#""1791617400""#)] {
            let json = format!(r#"{{"Geoipurl":"https://geo.example/g.dat","LastUpdated":{last}}}"#);
            let h = parse(&format!("{prefix}{}", base64::engine::general_purpose::STANDARD.encode(json))).unwrap();
            assert_eq!(h.routing.geo_files.geoip_version.updated_at, Some(1_791_617_400), "{prefix}");
            assert_eq!(h.routing.geo_files.geosite_version.updated_at, None, "no geosite URL");
        }
        assert!(parse("vless://routing/onadd/e30=").is_err());
        assert!(parse("https://example.com").is_err());
    }
}
