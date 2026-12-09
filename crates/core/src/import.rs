//! Container formats: core unpacks a body (or pasted text) into entries and hands each entry to the module that
//! owns it. Nothing is skipped silently: every entry ends up imported or in `skipped` with a reason.

use foxy_module::{ProtocolModule, RawEntry};
use serde::Serialize;
use serde_json::Value;

use crate::meta;
use crate::model::SubscriptionMeta;
use crate::registry;
use crate::routing::Routing;
use crate::settings::Dns;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum ContainerFormat {
    /// A JSON array of full Xray configs (or one config), one server each (v2rayN/Happ/Marzban "JSON" mode).
    XrayJson,
    /// Base64 of newline-separated share links (v2rayN style).
    Base64Links,
    /// Newline-separated share links.
    Links,
    /// Shadowsocks SIP008 online config JSON.
    Sip008,
    /// USUB, the open subscription standard (binary protobuf or JSON; `crate::usub`).
    Usub,
    /// One native config file (wg-quick `.conf`…).
    ConfigText,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Imported {
    pub name: String,
    pub protocol: &'static str,
    pub data: Value,
    pub data_version: u32,
    /// ISO 3166-1 alpha-2 from a flag emoji in the name.
    pub country: Option<String>,
    /// The provider's id for the entry (any string), unique within one import. `None`: the entry has no stable
    /// identity and its row is re-created on every refresh (by design, keys are never derived from content).
    pub stable_key: Option<String>,
    /// Provider display fields (USUB); `display.unusable` keeps a row that can't be connected, with the reason.
    pub display: crate::model::Display,
    /// USUB `sockopt.dialer_proxy`: the provider id of the server this one dials through, resolved to a stored
    /// server after sync.
    pub dialer: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Skipped {
    /// 0-based position of the entry in the container.
    pub index: usize,
    /// Scheme or protocol, when known.
    pub kind: Option<String>,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ImportOutcome {
    pub format: ContainerFormat,
    pub servers: Vec<Imported>,
    pub skipped: Vec<Skipped>,
    pub meta: SubscriptionMeta,
    /// Routing shipped inside the body; becomes the group's routing value.
    pub routing: Option<Routing>,
    pub dns: Option<Dns>,
    /// Things that were adapted rather than taken as-is (plain English, for the import preview and logs).
    pub notes: Vec<String>,
    /// The USUB envelope, for a USUB body.
    pub usub: Option<crate::model::UsubState>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ImportError {
    #[error(
        "not recognised: expected share links, a base64 link list, an Xray JSON config list or a config file"
    )]
    NotRecognised,
    /// A USUB body that fails as a whole (§4.1): a hard limit, a newer major version, a partial body…
    #[error("USUB: {0}")]
    Usub(String),
}

/// Parses a subscription body (with the metadata already read from its headers) or pasted text.
pub(crate) fn parse(body: &[u8], header_meta: SubscriptionMeta) -> Result<ImportOutcome, ImportError> {
    parse_based(body, header_meta, None)
}

/// [`parse`] with the state a USUB partial body may be built against: the `USUB-Base` sent and the stored sections.
pub(crate) fn parse_based(
    body: &[u8],
    header_meta: SubscriptionMeta,
    base: Option<(&str, &Value)>,
) -> Result<ImportOutcome, ImportError> {
    let mut out = parse_body(body, header_meta, base)?;
    // routing in the body wins over Happ's routing header
    if let Some(link) = out.meta.happ_routing.take() {
        match happ::parse(&link) {
            Ok(_) if out.routing.is_some() => {
                out.notes.push("routing: the body carries routing; the routing header is ignored".into())
            }
            Ok(h) => {
                out.routing = Some(h.routing);
                out.dns = out.dns.or(h.dns);
                out.notes.extend(h.notes);
            }
            Err(e) => out.notes.push(format!("routing header ignored: {e}")),
        }
    }
    Ok(out)
}

fn parse_body(body: &[u8], mut header_meta: SubscriptionMeta, base: Option<(&str, &Value)>) -> Result<ImportOutcome, ImportError> {
    // USUB first: a binary body isn't text, and a JSON one must not reach the SIP008 / Xray guesses (§6.3)
    if let Some(v) = crate::usub::sniff(body) {
        let v = v.and_then(|v| crate::usub::merge(v, base)).map_err(|e| ImportError::Usub(e.0))?;
        return crate::usub::import(&v, header_meta).map_err(|e| ImportError::Usub(e.0));
    }
    let text = String::from_utf8_lossy(body);
    let text = text.trim_start_matches('\u{feff}').trim();
    // `[Interface]` also starts with a bracket, so only parsed JSON takes this path
    if let Ok(v) = serde_json::from_str::<Value>(text) {
        if v.get("servers").is_some_and(Value::is_array) && v.get("version").is_some() {
            return Ok(sip008(&v, header_meta));
        }
        return xray_json(&v, header_meta);
    }
    if let Some(sections) = pbk_sections(text) {
        let list = sections.into_iter().map(Entry::Config).collect();
        return Ok(entries(ContainerFormat::ConfigText, list, header_meta));
    }
    if looks_like_config(text) {
        return Ok(entries(
            ContainerFormat::ConfigText,
            vec![Entry::Config(text.to_string())],
            header_meta,
        ));
    }
    let text = meta::split_body_meta(text, &mut header_meta);
    if text.contains("://") {
        return Ok(links(ContainerFormat::Links, &text, header_meta));
    }
    let decoded = foxy_module::link::base64_decode(&text).and_then(|b| String::from_utf8(b).ok());
    match decoded {
        Some(d) if d.contains("://") => {
            let d = meta::split_body_meta(&d, &mut header_meta);
            Ok(links(ContainerFormat::Base64Links, &d, header_meta))
        }
        _ => Err(ImportError::NotRecognised),
    }
}

/// Windows' `rasphone.pbk`: `[Entry name]` sections with `PhoneNumber=` lines, one server per section.
fn pbk_sections(text: &str) -> Option<Vec<String>> {
    let is_header = |l: &str| l.starts_with('[') && l.ends_with(']');
    let first = text.lines().map(str::trim).find(|l| !l.is_empty())?;
    let pbk = is_header(first)
        && !first.eq_ignore_ascii_case("[interface]")
        && text.lines().any(|l| l.trim().to_ascii_lowercase().starts_with("phonenumber="));
    if !pbk {
        return None;
    }
    let mut out: Vec<String> = Vec::new();
    for line in text.lines() {
        if is_header(line.trim()) {
            out.push(String::new());
        }
        if let Some(cur) = out.last_mut() {
            cur.push_str(line);
            cur.push('\n');
        }
    }
    Some(out)
}

/// wg-quick (`[Interface]`) or an OpenVPN client profile (`client` / `remote …` lines).
fn looks_like_config(text: &str) -> bool {
    text.lines()
        .map(str::trim)
        .any(|l| l.eq_ignore_ascii_case("[interface]") || l == "client" || l.starts_with("remote "))
        && !text.contains("://")
}

enum Entry {
    /// A share link, with the provider's id when the container has one (SIP008).
    Link(String, Option<String>),
    Config(String),
    Xray {
        name: Option<String>,
        outbound: Value,
    },
    Skip(Skipped),
}

/// The entries of Xray-JSON configs plus the routing/DNS they carry.
struct XrayParts {
    list: Vec<Entry>,
    routing: Option<Routing>,
    dns: Option<Dns>,
    notes: Vec<String>,
}

fn links(format: ContainerFormat, text: &str, meta: SubscriptionMeta) -> ImportOutcome {
    let list = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| Entry::Link(l.to_string(), None));
    entries(format, list.collect(), meta)
}

const NON_PROXY: &[&str] = &["freedom", "blackhole", "dns", "loopback"];

/// SIP008 online config: each server becomes an `ss://` link for the Shadowsocks module; its `id` is the stable key.
fn sip008(v: &Value, mut meta: SubscriptionMeta) -> ImportOutcome {
    use base64::Engine as _;
    let enc = |s: &str| {
        percent_encoding::utf8_percent_encode(s, percent_encoding::NON_ALPHANUMERIC).to_string()
    };
    let list = v["servers"]
        .as_array()
        .expect("checked")
        .iter()
        .enumerate()
        .map(|(index, s)| {
            let text = |k: &str| s[k].as_str().unwrap_or_default().to_string();
            let (host, port) = (text("server"), s["server_port"].as_u64().unwrap_or(0));
            if host.is_empty() || port == 0 {
                return Entry::Skip(Skipped {
                    index,
                    kind: Some("ss".into()),
                    reason: "server or server_port missing".into(),
                });
            }
            let user = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(format!(
                "{}:{}",
                text("method"),
                text("password")
            ));
            let host = if host.contains(':') {
                format!("[{host}]")
            } else {
                host
            };
            let plugin = match text("plugin").as_str() {
                "" => String::new(),
                p => format!("/?plugin={}", enc(&format!("{p};{}", text("plugin_opts")))),
            };
            let link = format!(
                "ss://{user}@{host}:{port}{plugin}#{}",
                enc(&text("remarks"))
            );
            Entry::Link(link, s["id"].as_str().map(str::to_string))
        })
        .collect();
    if let (Some(u), Some(r)) = (v["bytes_used"].as_u64(), v["bytes_remaining"].as_u64()) {
        meta.download = meta.download.or(Some(u));
        meta.total = meta.total.or(Some(u + r));
    }
    entries(ContainerFormat::Sip008, list, meta)
}

fn xray_json(v: &Value, meta: SubscriptionMeta) -> Result<ImportOutcome, ImportError> {
    let configs: Vec<&Value> = match v {
        Value::Array(a) => a.iter().collect(),
        Value::Object(_) => vec![v],
        _ => return Err(ImportError::NotRecognised),
    };
    if configs.is_empty()
        || !configs
            .iter()
            .all(|c| c.get("outbounds").is_some_and(Value::is_array))
    {
        return Err(ImportError::NotRecognised);
    }
    let parts = xray_configs(&configs);
    let mut out = entries(ContainerFormat::XrayJson, parts.list, meta);
    out.routing = parts.routing;
    out.dns = parts.dns;
    out.notes.extend(parts.notes);
    Ok(out)
}

fn xray_configs(configs: &[&Value]) -> XrayParts {
    let mut list = Vec::new();
    let mut notes = Vec::new();
    let mut routings: Vec<Routing> = Vec::new();
    let mut dnss: Vec<Dns> = Vec::new();
    for (i, c) in configs.iter().enumerate() {
        let name = c["remarks"].as_str().map(str::to_string);
        let proxies: Vec<&Value> = c["outbounds"]
            .as_array()
            .expect("checked")
            .iter()
            .filter(|o| !NON_PROXY.contains(&o["protocol"].as_str().unwrap_or_default()))
            .collect();
        match proxies.as_slice() {
            [one] => list.push(Entry::Xray {
                name,
                outbound: (*one).clone(),
            }),
            [] => list.push(Entry::Skip(Skipped {
                index: i,
                kind: None,
                reason: "no proxy outbound".into(),
            })),
            _ => list.push(Entry::Skip(Skipped {
                index: i,
                kind: proxies[0]["protocol"].as_str().map(str::to_string),
                reason: format!(
                    "{} chained proxy outbounds (dialerProxy chains aren't supported yet)",
                    proxies.len()
                ),
            })),
        }
        if let Some(r) = c.get("routing") {
            let (r, n) = Routing::from_xray(r);
            if !routings.contains(&r) {
                notes.extend(n);
                routings.push(r);
            }
        }
        if let Some(d) = c.get("dns") {
            let d = xray_dns(d);
            if !dnss.contains(&d) {
                dnss.push(d);
            }
        }
    }
    // Subscription servers have no per-server overrides, so per-entry routing/DNS can only become the group value.
    if routings.len() > 1 || dnss.len() > 1 {
        notes.push(
            "entries carry different routing or DNS; the first entry's is used for the whole group"
                .into(),
        );
    }
    XrayParts {
        list,
        routing: routings.into_iter().next().filter(|r| !r.is_empty()),
        dns: dnss.into_iter().next().filter(|d| !d.servers.is_empty()),
        notes,
    }
}

/// Xray `dns.servers` entries are strings or `{ "address": … }` objects.
fn xray_dns(d: &Value) -> Dns {
    let servers = d["servers"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|s| s.as_str().or_else(|| s["address"].as_str()))
        .map(str::to_string)
        .collect();
    Dns::plain(servers)
}

fn entries(format: ContainerFormat, list: Vec<Entry>, meta: SubscriptionMeta) -> ImportOutcome {
    let mut out = ImportOutcome {
        format,
        servers: Vec::new(),
        skipped: Vec::new(),
        meta,
        routing: None,
        dns: None,
        notes: Vec::new(),
        usub: None,
    };
    for (index, entry) in list.into_iter().enumerate() {
        let (raw_name, kind, result) = match &entry {
            Entry::Skip(s) => {
                out.skipped.push(s.clone());
                continue;
            }
            Entry::Link(l, _) => (
                None,
                l.split("://").next().map(str::to_ascii_lowercase),
                dispatch(RawEntry::Link(l)),
            ),
            Entry::Config(t) => (None, None, dispatch(RawEntry::ConfigText(t))),
            Entry::Xray { name, outbound } => (
                name.clone(),
                outbound["protocol"].as_str().map(str::to_string),
                dispatch(RawEntry::XrayOutbound(outbound)),
            ),
        };
        let skip = |reason: String| Skipped {
            index,
            kind: kind.clone(),
            reason,
        };
        match result {
            None => out
                .skipped
                .push(skip("no module for this protocol in this build".into())),
            Some((_, Err(e))) => out.skipped.push(skip(e.to_string())),
            Some((m, Ok(p))) => match m
                .endpoint(&p.data)
                .and_then(|e| Ok((e, m.credential(&p.data)?)))
            {
                Err(e) => out.skipped.push(skip(e.to_string())),
                Ok((ep, cred)) => {
                    out.notes
                        .extend(p.notes.iter().map(|n| format!("#{}: {n}", index + 1)));
                    let name = raw_name
                        .or(p.name)
                        .unwrap_or_else(|| format!("{}:{}", ep.host, ep.port));
                    let provider_id = match &entry {
                        Entry::Link(_, Some(id)) => Some(id.clone()),
                        _ => None,
                    };
                    let _ = cred; // read for validation only: keys never come from content
                    let mut key = provider_id.filter(|id| !id.is_empty());
                    if key.is_some() && out.servers.iter().any(|s| s.stable_key == key) {
                        out.notes.push(format!(
                            "#{}: the provider id is used twice; this entry is re-created on every refresh",
                            index + 1
                        ));
                        key = None;
                    }
                    out.servers.push(Imported {
                        country: country_from_flag(&name),
                        name,
                        protocol: m.id(),
                        data: p.data,
                        data_version: m.data_version(),
                        stable_key: key,
                        display: Default::default(),
                        dialer: None,
                    });
                }
            },
        }
    }
    out
}

type Dispatched = (
    &'static dyn ProtocolModule,
    foxy_module::Result<foxy_module::Parsed>,
);

fn dispatch(raw: RawEntry<'_>) -> Option<Dispatched> {
    if let RawEntry::Link(l) = raw
        && let Some((protocol, version, name, data)) = crate::share::parse_foxy(l)
    {
        let m = registry::module(&protocol)?;
        let parsed = m.migrate(version, data).map(|data| foxy_module::Parsed {
            name,
            data,
            notes: Vec::new(),
        });
        return Some((m, parsed));
    }
    registry::modules()
        .iter()
        .find_map(|m| m.parse(raw).map(|r| (*m, r)))
}

/// A subscription import deep link, for the Add sheet preview. A deep link never imports silently.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeepLink {
    pub url: String,
    pub name: Option<String>,
    /// `usub://`: the Ed25519 key (standard base64) the first body must be signed by (§6.8).
    pub key: Option<String>,
    /// `usub://login`: `url` is a login URL (OAuth metadata, §10.2), not a subscription.
    pub login: bool,
}

/// `foxy://import?url=`, `clash://install-config?url=`, `sing-box://import-remote-profile?url=…#name`,
/// `hiddify://import/<url>#name`, `v2ray(ng)://install-config?url=`. `None` for anything else.
pub fn deep_link(link: &str) -> Option<DeepLink> {
    if link.trim().get(..7).is_some_and(|p| p.eq_ignore_ascii_case("usub://")) {
        return usub_link(link.trim());
    }
    let decode = |s: &str| {
        percent_encoding::percent_decode_str(s)
            .decode_utf8_lossy()
            .into_owned()
    };
    let (scheme, rest) = link.trim().split_once("://")?;
    let (rest, fragment) = match rest.split_once('#') {
        Some((r, f)) => (r, Some(decode(f)).filter(|f| !f.is_empty())),
        None => (rest, None),
    };
    let query = |path: &str| -> Option<(String, Option<String>)> {
        let q = rest.strip_prefix(path)?.strip_prefix('?')?;
        let get = |k: &str| {
            q.split('&')
                .find_map(|p| p.strip_prefix(k)?.strip_prefix('=').map(decode))
        };
        Some((get("url")?, get("name")))
    };
    let (url, name) = match scheme.to_ascii_lowercase().as_str() {
        "foxy" => query("import")?,
        "clash" | "v2ray" | "v2rayng" => query("install-config")?,
        "sing-box" => query("import-remote-profile")?,
        "hiddify" => (decode(rest.strip_prefix("import/")?), None),
        _ => return None,
    };
    url.starts_with("https://").then(|| DeepLink {
        url,
        name: name.or(fragment),
        key: None,
        login: false,
    })
}

/// USUB §6.8: `usub://import?url=<url>[&key=<key>]` and `usub://login?…`. One `url` (https, at most 2,048
/// characters), at most one `key` (32 bytes, base64url or base64), no fragment, at most 4,096 characters; unknown
/// parameters are ignored, other authorities are reserved. `None` = an invalid link.
fn usub_link(link: &str) -> Option<DeepLink> {
    if link.len() > 4096 || link.contains('#') {
        return None;
    }
    let rest = &link["usub://".len()..];
    let (authority, query) = rest.split_once('?')?;
    let login = match authority.trim_end_matches('/').to_ascii_lowercase().as_str() {
        "import" => false,
        "login" => true,
        _ => return None,
    };
    let (mut url, mut key) = (None, None);
    for p in query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = p.split_once('=').unwrap_or((p, ""));
        let v = percent_encoding::percent_decode_str(v).decode_utf8().ok()?.into_owned();
        match k {
            "url" if url.is_none() => url = Some(v),
            "key" if key.is_none() => {
                let raw = crate::usub::decode::b64_any(&v).filter(|b| b.len() == 32)?;
                key = Some(crate::usub::sign::std_b64(&raw));
            }
            "url" | "key" => return None,
            _ => {}
        }
    }
    // a plain https origin: no userinfo (`good.com@evil.com`), ASCII host
    let url = url.filter(|u| u.len() <= 2048 && crate::usub::login::origin(u).is_some())?;
    Some(DeepLink { url, name: None, key, login })
}

/// The first regional-indicator pair in `s`, as an ISO code.
pub fn country_from_flag(s: &str) -> Option<String> {
    let ri = |c: char| {
        (0x1F1E6..=0x1F1FF)
            .contains(&(c as u32))
            .then(|| (b'A' + (c as u32 - 0x1F1E6) as u8) as char)
    };
    let chars: Vec<char> = s.chars().collect();
    chars
        .windows(2)
        .find_map(|w| Some([ri(w[0])?, ri(w[1])?].iter().collect()))
}

mod happ;

#[cfg(test)]
pub(crate) mod tests;
