//! Global settings, group/server overrides, and resolution (server → group → global).
//!
//! Subscription servers have no per-server overrides: callers pass `None` for them.

use foxy_module::{LatencyMethod, TrafficMode};
use serde::{Deserialize, Serialize};

use crate::routing::Routing;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Ipv6Mode {
    /// Send IPv6 through the tunnel.
    Route,
    /// Drop IPv6 while connected (leak protection where the server has no IPv6).
    Block,
    /// Don't touch IPv6.
    Leave,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LogLevel {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
}

impl LogLevel {
    /// The one log level in each core's terms (Settings has a single selector): Xray's `loglevel` (it has no
    /// trace) and sing-box's `log.level`.
    pub fn for_engines(self) -> (&'static str, &'static str) {
        match self {
            LogLevel::Error => ("error", "error"),
            LogLevel::Warn => ("warning", "warn"),
            LogLevel::Info => ("info", "info"),
            LogLevel::Debug => ("debug", "debug"),
            LogLevel::Trace => ("debug", "trace"),
        }
    }
}

/// DNS servers: plain IPs, or URLs the engines understand (`https://…`, `tls://…`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Dns {
    pub servers: Vec<String>,
    /// A provider's DNS options (USUB §4.13); they apply while `servers` is still the provider's list. (Always
    /// written: the plan crosses the pipe as postcard, which can't skip fields.)
    pub provider: Option<ProviderDns>,
}

impl Dns {
    pub fn plain(servers: Vec<String>) -> Self {
        Self { servers, provider: None }
    }

    /// Geo tags the provider options name (DNS server domains and expected IPs, hosts).
    pub fn geo_tags(&self) -> Vec<(crate::assets::GeoKind, String)> {
        use crate::routing::Matcher;
        let Some(p) = self.options() else { return Vec::new() };
        let ms = p.servers.iter().flat_map(|s| s.domains.iter().chain(&s.expect_ips)).chain(p.hosts.iter().map(|h| &h.domain));
        let mut out = Vec::new();
        for m in ms {
            let t = match m {
                Matcher::GeoIp(t) => (crate::assets::GeoKind::GeoIp, t.clone()),
                Matcher::GeoSite(t) => (crate::assets::GeoKind::GeoSite, t.clone()),
                _ => continue,
            };
            if !out.contains(&t) {
                out.push(t);
            }
        }
        out
    }

    /// The provider's options when they still describe `servers` (a list the user edited is plain).
    pub fn options(&self) -> Option<&ProviderDns> {
        self.provider.as_ref().filter(|p| p.servers.iter().map(|s| &s.address).eq(self.servers.iter()))
    }
}

/// USUB `Dns` beyond the addresses.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ProviderDns {
    pub servers: Vec<DnsServer>,
    pub hosts: Vec<DnsHost>,
    /// Empty (= `UseIP`), `UseIPv4` or `UseIPv6`; the user's IPv6 setting still wins.
    pub query_strategy: String,
    pub disable_cache: bool,
    pub disable_fallback: bool,
    pub disable_fallback_if_match: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsServer {
    pub address: String,
    pub port: Option<u16>,
    /// Queried outside the tunnel.
    pub direct: bool,
    /// Domain matchers: used first for these names.
    pub domains: Vec<crate::routing::Matcher>,
    /// IP matchers: an answer outside them tries the next server.
    pub expect_ips: Vec<crate::routing::Matcher>,
    pub skip_fallback: bool,
    pub query_strategy: String,
    pub timeout_ms: Option<u32>,
}

/// A static answer: IPs, or one domain name (an alias).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsHost {
    pub domain: crate::routing::Matcher,
    pub addresses: Vec<String>,
}

/// The overridable settings. `None` = inherit from the parent layer.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Overrides {
    pub dns: Option<Dns>,
    pub routing: Option<Routing>,
    pub traffic_mode: Option<TrafficMode>,
    pub ipv6: Option<Ipv6Mode>,
}

impl Overrides {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct GlobalSettings {
    pub dns: Dns,
    pub routing: Routing,
    pub traffic_mode: TrafficMode,
    pub ipv6: Ipv6Mode,
    pub kill_switch: bool,
    pub socks_port: u16,
    pub http_port: u16,
    /// Let other devices on the LAN use the local proxy ports.
    pub allow_lan: bool,
    pub latency_method: LatencyMethod,
    pub log_level: LogLevel,
    /// Used when neither the user nor the provider set a subscription interval.
    pub subscription_interval_hours: u32,
    /// Named lookups (speed test targets), on by default.
    pub lookups: crate::speedtest::Lookups,
    /// sing-box `strict_route` on every TUN. Off leaks: Windows also asks the physical adapter's DNS servers
    /// (multihomed resolution), and IPv6 can leave outside a tunnel that carries none. Off only for software that
    /// breaks with it (VirtualBox, some hotspot tools).
    pub strict_route: bool,
    /// How the runner resolves server host names before it connects (pinned for the whole attempt, so internal
    /// reconnects never ask the lost tunnel's DNS).
    pub server_resolver: ServerResolver,
    /// What the shell connects to when it starts; `auto_connect_server` is the server id for `Server`.
    pub auto_connect: AutoConnect,
    pub auto_connect_server: String,
    /// The shell registers itself to start with the user session.
    pub start_on_login: bool,
    /// Where a failed connection moves on to ([`Failover::Off`] = stay). Stored `true`/`false` of older versions
    /// read as `SameGroup`/`Off`.
    #[serde(deserialize_with = "failover_compat")]
    pub failover: Failover,
    /// Failed attempts on one server before failover moves on.
    pub failover_after: u32,
    /// With the kill switch on: the local network stays reachable.
    pub kill_switch_lan: bool,
    /// With the kill switch on: block from login until the first connection is up.
    pub kill_switch_at_boot: bool,
    /// One local port for SOCKS5 and HTTP (`mixed_port`), or the two ports.
    pub port_mode: PortMode,
    pub mixed_port: u16,
    /// Local proxy credentials (empty = none); asked of LAN clients when `allow_lan`.
    pub proxy_user: String,
    pub proxy_password: String,
    pub theme: ThemeMode,
    /// A bundled locale (`en`, `fa`…); empty = the system's.
    pub language: String,
    pub keep_on_top: bool,
    /// The URL real-delay latency requests fetch.
    pub latency_url: String,
    /// Keyboard shortcuts by action id (`palette`, `connect`, `add`, `settings`, `speed`, `logs`, `latency`,
    /// `sort`, `save`, `test`), as "Ctrl+K"; empty or missing = not set.
    pub shortcuts: std::collections::BTreeMap<String, String>,
    pub keep_logs: KeepLogs,
    /// Exported logs show public addresses as 203.0.x.x.
    pub mask_ips: bool,
    /// Engine-wide options (each server's own form wins where it sets the same thing).
    pub xray: XrayOptions,
    pub sing_box: SingBoxOptions,
    /// Remote rule sets the routing rules refer to by name (`Matcher::RuleSet`).
    pub rule_sets: Vec<RuleSet>,
    /// How routing rules apply to L3 servers (OpenVPN, WireGuard, system VPNs). Global only.
    pub l3_routing: L3Routing,
    /// The one-time [`L3Routing`] question was answered (or dismissed, which means `IpOnly`).
    pub l3_routing_asked: bool,
    /// The engine in front of routed L3 servers under [`L3Routing::AllRules`].
    pub tun_core: TunCore,
}

/// [`GlobalSettings::l3_routing`] (engine per server).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum L3Routing {
    /// Every rule, through the tun core (costs CPU: every packet passes a userspace stack).
    AllRules,
    /// IP rules become the VPN interface's routes at no cost; domain, app and block rules are not applied.
    #[default]
    IpOnly,
}

/// [`GlobalSettings::tun_core`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum TunCore {
    #[default]
    SingBox,
    Xray,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum AutoConnect {
    #[default]
    Off,
    Last,
    Auto,
    Server,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum Failover {
    #[default]
    Off,
    SameGroup,
    Anywhere,
}

fn failover_compat<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Failover, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Either {
        Old(bool),
        New(Failover),
    }
    Ok(match Either::deserialize(d)? {
        Either::Old(true) => Failover::SameGroup,
        Either::Old(false) => Failover::Off,
        Either::New(f) => f,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum PortMode {
    #[default]
    Mixed,
    Separate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ThemeMode {
    #[default]
    System,
    Dark,
    Light,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum KeepLogs {
    Session,
    #[default]
    Day,
    Week,
}

/// Xray-core globals: `log`, `inbounds[].sniffing`, `policy.levels.0`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct XrayOptions {
    /// `none`, `error`, `warning`, `info`, `debug`.
    pub log_level: String,
    pub dns_log: bool,
    pub sniffing: bool,
    pub dest_override: Vec<String>,
    pub route_only: bool,
    pub handshake: u32,
    pub conn_idle: u32,
    pub uplink_only: u32,
    pub downlink_only: u32,
    /// KB; `None` = Xray's default.
    pub buffer_size: Option<u32>,
}

impl Default for XrayOptions {
    fn default() -> Self {
        Self {
            log_level: "warning".into(),
            dns_log: false,
            sniffing: true,
            dest_override: vec!["http".into(), "tls".into(), "quic".into()],
            route_only: true,
            handshake: 4,
            conn_idle: 300,
            uplink_only: 1,
            downlink_only: 1,
            buffer_size: None,
        }
    }
}

/// sing-box globals: `log.level`, the TUN `stack`, `experimental.cache_file`, `ntp`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SingBoxOptions {
    /// `trace` … `panic`.
    pub log_level: String,
    /// `system`, `gvisor` or `mixed`.
    pub stack: String,
    pub cache_file: bool,
    /// Empty = off.
    pub ntp_server: String,
}

impl Default for SingBoxOptions {
    fn default() -> Self {
        Self { log_level: "warn".into(), stack: "mixed".into(), cache_file: true, ntp_server: String::new() }
    }
}

/// A remote rule set (sing-box binary `.srs` or source `.json`), fetched by the engine and refreshed on its interval.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RuleSet {
    pub name: String,
    pub url: String,
    /// Refresh interval; `None` = manually.
    pub interval_hours: Option<u32>,
}

/// The names rules may use in `Matcher::RuleSet`, lowercase letters, digits, `-`, `_`, `.`.
pub fn rule_set_name_ok(n: &str) -> bool {
    !n.is_empty() && n.len() <= 64 && n.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "-_.".contains(c))
}

impl GlobalSettings {
    /// Every issue `save_settings` refuses, keyed by JSON pointer.
    pub fn validate(&self) -> Vec<foxy_module::FieldIssue> {
        use foxy_module::FieldIssue as I;
        let mut out = crate::speedtest::validate(&self.lookups);
        out.extend(self.server_resolver.validate());
        if self.auto_connect == AutoConnect::Server && self.auto_connect_server.is_empty() {
            out.push(I::new("/auto_connect_server", "error-required"));
        }
        if self.failover != Failover::Off && !(1..=20).contains(&self.failover_after) {
            out.push(I::new("/failover_after", "error-range"));
        }
        let ports: &[(&str, u16)] = match self.port_mode {
            PortMode::Mixed => &[("/mixed_port", self.mixed_port)],
            PortMode::Separate => &[("/socks_port", self.socks_port), ("/http_port", self.http_port)],
        };
        for (k, p) in ports {
            if *p == 0 {
                out.push(I::new(*k, "error-port"));
            }
        }
        if self.port_mode == PortMode::Separate && self.socks_port == self.http_port {
            out.push(I::new("/http_port", "error-port-same"));
        }
        if self.proxy_password.is_empty() != self.proxy_user.is_empty() {
            out.push(I::new(if self.proxy_user.is_empty() { "/proxy_user" } else { "/proxy_password" }, "error-required"));
        }
        if !self.latency_url.starts_with("http://") && !self.latency_url.starts_with("https://") {
            out.push(I::new("/latency_url", "error-url"));
        }
        if !self.language.is_empty() && crate::i18n::catalog(&self.language).is_none() {
            out.push(I::new("/language", "error-choice"));
        }
        let mut names = std::collections::HashSet::new();
        for (i, r) in self.rule_sets.iter().enumerate() {
            if !rule_set_name_ok(&r.name) || !names.insert(r.name.as_str()) {
                out.push(I::new(&format!("/rule_sets/{i}/name"), "error-rule-set-name"));
            }
            if !r.url.starts_with("https://") {
                out.push(I::new(&format!("/rule_sets/{i}/url"), "error-https"));
            }
        }
        for (i, rule) in self.routing.rules.iter().enumerate() {
            for m in &rule.matchers {
                if let crate::routing::Matcher::RuleSet(n) = m
                    && !self.rule_sets.iter().any(|r| &r.name == n)
                {
                    out.push(I::new(&format!("/routing/rules/{i}"), "error-rule-set-missing"));
                }
            }
        }
        out
    }
}

/// mihomo `proxy-server-nameserver`, Hiddify "Direct DNS", sing-box `domain_resolver`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerResolver {
    pub mode: ResolverMode,
    /// The DoH endpoint for `Encrypted` (`https://…`, RFC 8484). Kept when the mode is `System`.
    pub url: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ResolverMode {
    /// The operating system's resolver (the physical network's DNS).
    System,
    /// DNS over HTTPS to `url`; on failure the runner falls back to the system resolver and says so.
    Encrypted,
}

pub const DEFAULT_DOH: &str = "https://1.1.1.1/dns-query";

impl Default for ServerResolver {
    fn default() -> Self {
        Self {
            mode: ResolverMode::System,
            url: DEFAULT_DOH.into(),
        }
    }
}

impl ServerResolver {
    // Limitation: DoH only; accept `tls://` (DoT) once a runner can speak it.
    pub fn validate(&self) -> Vec<foxy_module::FieldIssue> {
        let ok = self
            .url
            .strip_prefix("https://")
            .is_some_and(|r| !r.is_empty() && !r.starts_with('/') && !r.contains(char::is_whitespace));
        if self.mode == ResolverMode::Encrypted && !ok {
            vec![foxy_module::FieldIssue::new("/server_resolver/url", "error-doh-url")]
        } else {
            Vec::new()
        }
    }
}

impl Default for GlobalSettings {
    fn default() -> Self {
        Self {
            dns: Dns {
                servers: vec!["1.1.1.1".into(), "8.8.8.8".into()],
                provider: None,
            },
            routing: Routing::default(),
            traffic_mode: TrafficMode::Tun,
            ipv6: Ipv6Mode::Route,
            kill_switch: false,
            socks_port: 10808,
            http_port: 10809,
            allow_lan: false,
            latency_method: LatencyMethod::RealDelay,
            log_level: LogLevel::Warn,
            subscription_interval_hours: 12,
            lookups: crate::speedtest::Lookups::default(),
            strict_route: true,
            server_resolver: ServerResolver::default(),
            auto_connect: AutoConnect::Off,
            auto_connect_server: String::new(),
            start_on_login: false,
            failover: Failover::Off,
            failover_after: 3,
            kill_switch_lan: true,
            kill_switch_at_boot: false,
            port_mode: PortMode::Mixed,
            mixed_port: 2080,
            proxy_user: String::new(),
            proxy_password: String::new(),
            theme: ThemeMode::System,
            language: String::new(),
            keep_on_top: false,
            latency_url: "https://www.gstatic.com/generate_204".into(),
            shortcuts: [("palette".to_string(), "Ctrl+K".to_string())].into(),
            keep_logs: KeepLogs::Day,
            mask_ips: true,
            xray: XrayOptions::default(),
            sing_box: SingBoxOptions::default(),
            rule_sets: Vec::new(),
            l3_routing: L3Routing::IpOnly,
            l3_routing_asked: false,
            tun_core: TunCore::SingBox,
        }
    }
}

/// The Settings screen's form; keys are JSON pointers into [`GlobalSettings`]. Inline sections are the root page's
/// groups; `Page` fields drill into their own page. Shells draw a few keys themselves: `/auto_connect_server` (a
/// server picker), `/language` (the bundled locales), `/shortcuts` (the shortcut recorder) and `/rule_sets` (rule
/// set rows with their own page).
pub fn form() -> foxy_module::FormSchema {
    use foxy_module::{Choice, Field, FieldKind, FormSchema, Section};
    let c = |v: &[(&'static str, &'static str)]| -> Vec<Choice> { v.iter().map(|&(value, label)| Choice { value, label }).collect() };
    let int = |min, max| FieldKind::Integer { min, max };
    let text = |max| FieldKind::Text { pattern: None, max_len: Some(max) };
    let ov = overrides_form().sections;
    let page = |key: &'static str, label: &'static str, sections: Vec<Section>| Field::new(key, label, FieldKind::Page(sections));
    let mut routing = ov[1].clone();
    routing.fields.push(
        Field::new(
            "/rule_sets",
            "ui-set-rule-sets",
            FieldKind::List(vec![
                Field::new("/name", "ui-set-rs-name", text(64)),
                Field::new("/url", "ui-set-rs-url", text(2048)),
                Field::new("/interval_hours", "ui-set-rs-update", int(0, 720)),
            ]),
        )
        .hint("ui-set-rule-sets-hint"),
    );
    routing.fields.push(
        Field::new("/l3_routing", "ui-set-l3-routing", FieldKind::Choice(c(&[("AllRules", "ui-set-l3-all"), ("IpOnly", "ui-set-l3-ip")])))
            .hint("ui-set-l3-routing-hint")
            .heading("ui-set-l3-heading"),
    );
    routing.fields.push(
        Field::new("/tun_core", "ui-set-tun-core", FieldKind::Choice(c(&[("SingBox", "ui-set-sing-box"), ("Xray", "ui-set-xray")])))
            .hint("ui-set-tun-core-hint"),
    );
    FormSchema {
        sections: vec![
            Section::new(
                "connection",
                "ui-set-connection",
                vec![
                    Field::new(
                        "/auto_connect",
                        "ui-set-auto-connect",
                        FieldKind::Choice(c(&[("Off", "ui-set-off"), ("Last", "ui-set-ac-last"), ("Server", "ui-set-ac-server")])),
                    ),
                    Field::new("/auto_connect_server", "ui-set-ac-server-pick", FieldKind::text()).when("/auto_connect", &["Server"]),
                    Field::new("/start_on_login", "ui-set-start-on-login", FieldKind::Toggle),
                    Field::new(
                        "/failover",
                        "ui-set-failover",
                        FieldKind::Choice(c(&[("Off", "ui-set-off"), ("SameGroup", "ui-set-fo-group"), ("Anywhere", "ui-set-fo-anywhere")])),
                    )
                    .hint("ui-set-failover-hint"),
                    Field::new("/failover_after", "ui-set-failover-after", int(1, 20)).when("/failover", &["SameGroup", "Anywhere"]),
                    Field::new("/kill_switch", "ui-set-kill-switch", FieldKind::Toggle).hint("ui-set-kill-switch-hint"),
                    Field::new("/kill_switch_lan", "ui-set-ks-lan", FieldKind::Toggle).hint("ui-set-ks-lan-hint").when("/kill_switch", &["true"]),
                    Field::new("/kill_switch_at_boot", "ui-set-ks-boot", FieldKind::Toggle).hint("ui-set-ks-boot-hint").when("/kill_switch", &["true"]),
                    Field::new("/strict_route", "ui-set-strict-route", FieldKind::Toggle).hint("ui-set-strict-route-hint"),
                    Field::new(
                        "/server_resolver/mode",
                        "ui-set-server-resolver",
                        FieldKind::Choice(c(&[("System", "ui-set-resolver-system"), ("Encrypted", "ui-set-resolver-encrypted")])),
                    )
                    .hint("ui-set-server-resolver-hint"),
                    Field::new("/server_resolver/url", "ui-set-resolver-url", FieldKind::Text { pattern: Some(r"^https://[^/\s]+"), max_len: Some(256) })
                        .when("/server_resolver/mode", &["Encrypted"]),
                ],
            ),
            Section::new("traffic_mode", "section-traffic-mode", ov[2].fields.clone()),
            Section::new(
                "network",
                "ui-set-network",
                vec![
                    // The override sections are drill rows; inside a Settings page they sit inline, so one tap reaches them.
                    page("/dns", "section-dns", vec![Section { layout: foxy_module::Layout::Inline, ..ov[0].clone() }]),
                    page("/routing", "section-routing", vec![Section { layout: foxy_module::Layout::Inline, ..routing }]),
                    ov[3].fields[0].clone(),
                ],
            ),
            Section::new(
                "proxy",
                "ui-set-proxy",
                vec![
                    Field::new("/port_mode", "ui-set-ports", FieldKind::Choice(c(&[("Mixed", "ui-set-ports-mixed"), ("Separate", "ui-set-ports-separate")]))).hint("ui-set-ports-hint"),
                    Field::new("/mixed_port", "ui-set-mixed-port", FieldKind::port()).when("/port_mode", &["Mixed"]),
                    Field::new("/socks_port", "ui-set-socks-port", FieldKind::port()).when("/port_mode", &["Separate"]),
                    Field::new("/http_port", "ui-set-http-port", FieldKind::port()).when("/port_mode", &["Separate"]),
                    Field::new("/allow_lan", "ui-set-allow-lan", FieldKind::Toggle).hint("ui-set-allow-lan-hint"),
                    Field::new("/proxy_user", "ui-set-proxy-user", text(64)).when("/allow_lan", &["true"]),
                    Field::new("/proxy_password", "ui-set-proxy-password", FieldKind::Secret).when("/allow_lan", &["true"]),
                ],
            ),
            Section::new(
                "interface",
                "ui-set-interface",
                vec![
                    Field::new("/theme", "ui-set-theme", FieldKind::Choice(c(&[("System", "ui-set-theme-system"), ("Dark", "ui-set-theme-dark"), ("Light", "ui-set-theme-light")]))),
                    Field::new("/language", "ui-set-language", FieldKind::text()).hint("ui-set-language-hint"),
                    Field::new("/keep_on_top", "ui-set-keep-on-top", FieldKind::Toggle),
                    Field::new(
                        "/latency_method",
                        "ui-set-latency",
                        FieldKind::Choice(c(&[("TcpConnect", "ui-set-lat-tcp"), ("Icmp", "ui-set-lat-icmp"), ("RealDelay", "ui-set-lat-real")])),
                    )
                    .hint("ui-set-lat-hint"),
                    Field::new("/latency_url", "ui-set-latency-url", text(2048)).when("/latency_method", &["RealDelay"]),
                    page("/shortcuts", "ui-set-keyboard", vec![]),
                ],
            ),
            Section::new(
                "logs",
                "ui-set-logs",
                vec![
                    Field::new(
                        "/log_level",
                        "ui-set-log-level",
                        FieldKind::Choice(c(&[("Error", "ui-set-log-error"), ("Warn", "ui-set-log-warn"), ("Info", "ui-set-log-info"), ("Debug", "ui-set-log-debug"), ("Trace", "ui-set-log-trace")])),
                    )
                    .hint("ui-set-log-level-hint"),
                    Field::new("/keep_logs", "ui-set-keep-logs", FieldKind::Choice(c(&[("Session", "ui-set-keep-session"), ("Day", "ui-set-keep-day"), ("Week", "ui-set-keep-week")]))),
                    Field::new("/mask_ips", "ui-set-mask-ips", FieldKind::Toggle).hint("ui-set-mask-ips-hint"),
                ],
            ),
            Section::new(
                "cores",
                "ui-set-cores",
                vec![
                    page(
                        "/xray",
                        "ui-set-xray",
                        vec![
                            Section::new(
                                "xray-log",
                                "ui-set-x-log",
                                vec![
                                    Field::new("/xray/dns_log", "ui-set-x-dns-log", FieldKind::Toggle),
                                ],
                            )
                            .reference("Xray · configuration", "https://xtls.github.io/en/config/"),
                            Section::new(
                                "xray-sniffing",
                                "ui-set-x-sniffing",
                                vec![
                                    Field::new("/xray/sniffing", "ui-set-x-sniff", FieldKind::Toggle).hint("ui-set-x-sniff-hint"),
                                    Field::new("/xray/dest_override", "ui-set-x-dest", FieldKind::Flags(c(&[("http", "lvl-http"), ("tls", "lvl-tls"), ("quic", "lvl-quic"), ("fakedns", "lvl-fakedns")]))),
                                    Field::new("/xray/route_only", "ui-set-x-route-only", FieldKind::Toggle).hint("ui-set-x-route-only-hint"),
                                ],
                            ),
                            Section::new(
                                "xray-routing",
                                "section-routing",
                                vec![Field::new(
                                    "/routing/domain_strategy",
                                    "field-domain-strategy",
                                    FieldKind::Choice(c(&[("AsIs", "domain-as-is"), ("IpIfNonMatch", "domain-ip-if-non-match"), ("IpOnDemand", "domain-ip-on-demand")])),
                                )
                                .hint("ui-set-x-domain-hint")],
                            ),
                            Section::new(
                                "xray-policy",
                                "ui-set-x-policy",
                                vec![
                                    Field::new("/xray/handshake", "ui-set-x-handshake", int(1, 3600)),
                                    Field::new("/xray/conn_idle", "ui-set-x-conn-idle", int(1, 86400)),
                                    Field::new("/xray/uplink_only", "ui-set-x-uplink", int(0, 3600)),
                                    Field::new("/xray/downlink_only", "ui-set-x-downlink", int(0, 3600)),
                                    Field::new("/xray/buffer_size", "ui-set-x-buffer", int(0, 65536)),
                                ],
                            ),
                        ],
                    ),
                    page(
                        "/sing_box",
                        "ui-set-sing-box",
                        vec![
                            Section::new(
                                "sing-box",
                                "ui-set-sing-box",
                                vec![
                                    Field::new("/sing_box/stack", "ui-set-sb-stack", FieldKind::Choice(c(&[("system", "lvl-system"), ("gvisor", "lvl-gvisor"), ("mixed", "lvl-mixed")]))).hint("ui-set-sb-stack-hint"),
                                    Field::new("/sing_box/cache_file", "ui-set-sb-cache", FieldKind::Toggle).hint("ui-set-sb-cache-hint"),
                                    Field::new("/sing_box/ntp_server", "ui-set-sb-ntp", text(253)).hint("ui-set-sb-ntp-hint"),
                                ],
                            )
                            .reference("sing-box · configuration", "https://sing-box.sagernet.org/configuration/"),
                        ],
                    ),
                ],
            ),
        ],
    }
}

/// The override pages of a server or group; keys are JSON pointers into [`Overrides`]. Each section's `id` is the
/// `Overrides` member it edits: the shell's "Override" switch sets that member (from the inherited value) or clears
/// it to `null` (inherit).
pub fn overrides_form() -> foxy_module::FormSchema {
    use foxy_module::{Choice, Field, FieldKind, FormSchema, Section};
    let c = |v: &[(&'static str, &'static str)]| -> Vec<Choice> {
        v.iter().map(|&(value, label)| Choice { value, label }).collect()
    };
    const XRAY_ROUTING: &str = "https://xtls.github.io/en/config/routing.html";
    FormSchema {
        sections: vec![
            Section::new(
                "dns",
                "section-dns",
                vec![Field::new("/dns/servers", "field-dns-servers", FieldKind::TextList).hint("hint-dns-servers")],
            )
            .page()
            .reference("Xray · DNS", "https://xtls.github.io/en/config/dns.html"),
            Section::new(
                "routing",
                "section-routing",
                vec![
                    Field::new(
                        "/routing/rules",
                        "field-rules",
                        FieldKind::Rules {
                            matchers: c(&[
                                ("Domain", "rule-domain"),
                                ("FullDomain", "rule-full-domain"),
                                ("Keyword", "rule-keyword"),
                                ("Regex", "rule-regex"),
                                ("Cidr", "rule-cidr"),
                                ("GeoIp", "rule-geoip"),
                                ("GeoSite", "rule-geosite"),
                                ("App", "rule-app"),
                                ("RuleSet", "rule-rule-set"),
                            ]),
                            actions: c(&[
                                ("Proxy", "action-proxy"),
                                ("Direct", "action-direct"),
                                ("Block", "action-block"),
                            ]),
                        },
                    )
                    .hint("hint-rules"),
                    Field::new(
                        "/routing/domain_strategy",
                        "field-domain-strategy",
                        FieldKind::Choice(c(&[
                            ("AsIs", "domain-as-is"),
                            ("IpIfNonMatch", "domain-ip-if-non-match"),
                            ("IpOnDemand", "domain-ip-on-demand"),
                        ])),
                    ),
                ],
            )
            .page()
            .reference("Xray · routing", XRAY_ROUTING),
            Section::new(
                "traffic_mode",
                "section-traffic-mode",
                vec![Field::new(
                    "/traffic_mode",
                    "field-traffic-mode",
                    FieldKind::Choice(c(&[
                        ("Tun", "traffic-tun"),
                        ("SystemProxy", "traffic-proxy"),
                        ("LocalProxy", "traffic-local-proxy"),
                    ])),
                )
                .hint("hint-traffic-mode")],
            )
            .page(),
            Section::new(
                "ipv6",
                "section-ipv6",
                vec![Field::new(
                    "/ipv6",
                    "field-ipv6",
                    FieldKind::Choice(c(&[
                        ("Route", "ipv6-route"),
                        ("Block", "ipv6-block"),
                        ("Leave", "ipv6-leave"),
                    ])),
                )],
            )
            .page(),
        ],
    }
}

/// Where a resolved value came from (shown in diagnostics).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Scope {
    Global,
    /// A subscription's provider values (only from [`crate::Core::resolved_for_group`]; servers see them as `Group`).
    Provider,
    Group,
    Server,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Scoped<T> {
    pub value: T,
    pub scope: Scope,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Resolved {
    pub dns: Scoped<Dns>,
    pub routing: Scoped<Routing>,
    pub traffic_mode: Scoped<TrafficMode>,
    pub ipv6: Scoped<Ipv6Mode>,
}

fn pick<T: Clone>(global: &T, group: &Option<T>, server: Option<&Option<T>>) -> Scoped<T> {
    match (server.and_then(Option::as_ref), group) {
        (Some(v), _) => Scoped {
            value: v.clone(),
            scope: Scope::Server,
        },
        (None, Some(v)) => Scoped {
            value: v.clone(),
            scope: Scope::Group,
        },
        (None, None) => Scoped {
            value: global.clone(),
            scope: Scope::Global,
        },
    }
}

/// `server` is `None` for subscription servers.
pub fn resolve(global: &GlobalSettings, group: &Overrides, server: Option<&Overrides>) -> Resolved {
    Resolved {
        dns: pick(&global.dns, &group.dns, server.map(|s| &s.dns)),
        routing: pick(&global.routing, &group.routing, server.map(|s| &s.routing)),
        traffic_mode: pick(
            &global.traffic_mode,
            &group.traffic_mode,
            server.map(|s| &s.traffic_mode),
        ),
        ipv6: pick(&global.ipv6, &group.ipv6, server.map(|s| &s.ipv6)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_form_keys_point_into_settings_and_defaults_validate() {
        let g = GlobalSettings::default();
        assert!(g.validate().is_empty(), "{:?}", g.validate());
        let v = serde_json::to_value(&g).unwrap();
        for f in form().fields() {
            if !matches!(f.kind, foxy_module::FieldKind::Page(_)) {
                assert!(v.pointer(f.key).is_some(), "{} not in GlobalSettings", f.key);
            }
        }
    }

    #[test]
    fn one_log_level_for_every_core() {
        assert_eq!(LogLevel::Warn.for_engines(), ("warning", "warn"));
        assert_eq!(LogLevel::Trace.for_engines(), ("debug", "trace"));
        let keys: Vec<&str> = form().fields().iter().map(|f| f.key).collect();
        assert!(keys.iter().filter(|k| k.ends_with("log_level")).count() == 1);
    }

    #[test]
    fn older_failover_bool_still_reads() {
        let mut v = serde_json::to_value(GlobalSettings::default()).unwrap();
        v["failover"] = true.into();
        assert_eq!(serde_json::from_value::<GlobalSettings>(v).unwrap().failover, Failover::SameGroup);
    }

    #[test]
    fn validation_catches_bad_values() {
        let mut g = GlobalSettings::default();
        g.port_mode = PortMode::Separate;
        g.http_port = g.socks_port;
        g.rule_sets.push(RuleSet { name: "Bad Name".into(), url: "http://x".into(), interval_hours: None });
        g.routing.rules.push(crate::routing::Rule { matchers: vec![crate::routing::Matcher::RuleSet("nope".into())], action: crate::routing::Action::Block });
        g.auto_connect = AutoConnect::Server;
        let keys: Vec<String> = g.validate().into_iter().map(|i| i.field).collect();
        for k in ["/http_port", "/rule_sets/0/name", "/rule_sets/0/url", "/routing/rules/0", "/auto_connect_server"] {
            assert!(keys.iter().any(|x| x == k), "{k} missing in {keys:?}");
        }
    }

    #[test]
    fn rule_set_rules_become_sing_box_remote_sets() {
        let r = Routing { rules: vec![crate::routing::Rule { matchers: vec![crate::routing::Matcher::RuleSet("ads".into())], action: crate::routing::Action::Block }], ..Default::default() };
        let geo = crate::assets::GeoAssets { remote: vec![RuleSet { name: "ads".into(), url: "https://e.org/ads.srs".into(), interval_hours: Some(24) }], ..Default::default() };
        let (rules, sets) = r.to_sing_box("proxy", &geo, "a", false);
        assert_eq!(rules[0]["rule_set"][0], "rs-ads");
        assert_eq!(sets[0]["type"], "remote");
        assert_eq!(sets[0]["format"], "binary");
        assert_eq!(sets[0]["update_interval"], "24h");
    }

    #[test]
    fn overrides_form_keys_point_into_overrides() {
        let full = serde_json::to_value(Overrides {
            dns: Some(Dns::default()),
            routing: Some(Routing::default()),
            traffic_mode: Some(TrafficMode::Tun),
            ipv6: Some(Ipv6Mode::Route),
        })
        .unwrap();
        let form = overrides_form();
        for s in &form.sections {
            assert!(!full[s.id].is_null(), "section {} is not an Overrides member", s.id);
        }
        for f in form.fields() {
            assert!(full.pointer(f.key).is_some(), "{} not in Overrides", f.key);
        }
    }

    #[test]
    fn resolver_setting() {
        let mut r = ServerResolver::default();
        assert_eq!((r.mode, r.url.as_str()), (ResolverMode::System, DEFAULT_DOH));
        r.url = "8.8.8.8".into();
        assert!(r.validate().is_empty(), "System ignores the url");
        r.mode = ResolverMode::Encrypted;
        assert_eq!(r.validate()[0].field, "/server_resolver/url");
        r.url = "https://dns.example/q".into();
        assert!(r.validate().is_empty());
        let full = serde_json::to_value(GlobalSettings::default()).unwrap();
        for f in form().fields() {
            assert!(full.pointer(f.key).is_some(), "{} not in GlobalSettings", f.key);
        }
    }

    #[test]
    fn server_then_group_then_global() {
        let g = GlobalSettings::default();
        let group = Overrides {
            ipv6: Some(Ipv6Mode::Block),
            dns: Some(Dns {
                servers: vec!["9.9.9.9".into()],
                provider: None,
            }),
            ..Default::default()
        };
        let server = Overrides {
            ipv6: Some(Ipv6Mode::Leave),
            ..Default::default()
        };
        let r = resolve(&g, &group, Some(&server));
        assert_eq!(
            (r.ipv6.value, r.ipv6.scope),
            (Ipv6Mode::Leave, Scope::Server)
        );
        assert_eq!(r.dns.scope, Scope::Group);
        assert_eq!(r.traffic_mode.scope, Scope::Global);
        // subscription servers skip the server layer
        let r = resolve(&g, &group, None);
        assert_eq!(r.ipv6.scope, Scope::Group);
    }
}
