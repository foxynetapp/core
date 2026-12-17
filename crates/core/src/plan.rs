//! The typed connect plan the UI sends to the runner, and the runtime slots the runner fills.
//! Typed data only: never native config text, file paths, plugins or scripts.

use foxy_module::{Engine, TrafficMode};
use serde::{Deserialize, Serialize};

use crate::assets::GeoAssets;
use crate::model::{ModuleData, ServerId};
use crate::settings::{Ipv6Mode, LogLevel, Resolved, ServerResolver};

/// Engine versions the generators target.
pub const XRAY_VERSION: &str = "26.11.9";
pub const SING_BOX_VERSION: &str = "1.15.0-alpha.15";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConnectPlan {
    /// `servers[0]` is tried first; the rest is the ranked failover list (empty when failover is off).
    pub servers: Vec<PlanServer>,
    pub settings: PlanSettings,
    /// A USUB balancer's health check (`servers` are its members): probed while connected (§4.6).
    #[serde(default)]
    pub balancer: Option<PlanBalancer>,
}

/// While connected, `url` is probed through the tunnel every `interval_secs`; `max_failures` misses in a row switch
/// to the first other member that comes up, in list order.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlanBalancer {
    pub strategy: String,
    pub url: String,
    pub interval_secs: u32,
    pub timeout_ms: u32,
    pub max_failures: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlanServer {
    pub id: ServerId,
    pub name: String,
    pub protocol: String,
    pub data: ModuleData,
    /// Resolved per server: failover can cross groups with different overrides.
    pub resolved: Resolved,
    /// The servers this one dials through (Xray `dialerProxy`): `chain[0]` carries this server's connection,
    /// `chain[1]` carries `chain[0]`'s… Only the last hop is dialled from this device.
    #[serde(default)]
    pub chain: Vec<ChainHop>,
    /// Fluent ids for live info about settings this server ignores (`notice-traffic-mode-local`).
    #[serde(default)]
    pub notices: Vec<String>,
}

/// One server of a `dialerProxy` chain (at most [`DIALER_DEPTH`]).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChainHop {
    pub id: ServerId,
    pub name: String,
    pub protocol: String,
    pub data: ModuleData,
}

/// The longest `dialerProxy` chain core builds.
pub const DIALER_DEPTH: usize = 3;

impl PlanServer {
    /// The protocol and data of the server this device dials: the chain's last hop, or the server itself.
    pub fn dialed(&self) -> (&str, &ModuleData) {
        match self.chain.last() {
            Some(h) => (&h.protocol, &h.data),
            None => (&self.protocol, &self.data),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlanSettings {
    pub kill_switch: bool,
    pub socks_port: u16,
    pub http_port: u16,
    pub allow_lan: bool,
    pub log_level: LogLevel,
    /// [`crate::settings::GlobalSettings::strict_route`].
    pub strict_route: bool,
    /// How the runner fills [`Slots::server_ips`] ([`crate::resolver`]).
    #[serde(default)]
    pub server_resolver: ServerResolver,
    pub geo: GeoAssets,
    /// Local proxy: one mixed port or the two ports, and optional credentials (user, password).
    #[serde(default)]
    pub port_mode: crate::settings::PortMode,
    #[serde(default)]
    pub mixed_port: u16,
    #[serde(default)]
    pub proxy_auth: Option<(String, String)>,
    /// Failed attempts on one server before the runner moves to the next.
    #[serde(default)]
    pub failover_after: u32,
    #[serde(default)]
    pub xray: crate::settings::XrayOptions,
    #[serde(default)]
    pub sing_box: crate::settings::SingBoxOptions,
    /// [`crate::settings::GlobalSettings::l3_routing`].
    #[serde(default)]
    pub l3_routing: crate::settings::L3Routing,
    /// [`crate::settings::GlobalSettings::tun_core`].
    #[serde(default)]
    pub tun_core: crate::settings::TunCore,
    /// What runners fetch through a server before reporting Up (Settings' real-delay URL).
    #[serde(default)]
    pub probe_url: String,
    /// Settings › Logs › Keep logs: how long the runner keeps rotated log files.
    #[serde(default)]
    pub keep_logs: crate::settings::KeepLogs,
}

/// Runtime OS facts the runner fills in before generating configs.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Slots {
    /// The physical adapter engines bind to, so nothing loops into the TUN.
    pub physical_if: Option<String>,
    /// The L3 tunnel's adapter: the front router's exit binds to it (desktop). Without it the exit is `l3_bridge`.
    pub tunnel_if: Option<String>,
    /// A TUN file descriptor handed over by the OS (mobile).
    pub tun_fd: Option<i32>,
    /// Where the runner keeps assets, named by [`crate::assets::AssetRef::file_name`].
    pub asset_dir: String,
    /// The L3 bridge's SOCKS5 account (mobile, where an app has one VPN interface): the L3 engine runs on a userspace
    /// netstack that serves SOCKS5 on 127.0.0.1, and the front router's exit dials it. A free port and fresh
    /// credentials the runner picks on every Start and network change and gives the bridge, so no other program can
    /// use it. Needed by routed L3 servers (`L3Routing::AllRules`) when there is no `tunnel_if`.
    #[serde(default)]
    pub l3_bridge: Option<Loopback>,
    /// Server host names resolved by the runner at Start and after every engine stop ([`crate::resolver`]), so
    /// engines and their internal reconnects never resolve through a tunnel. A name with an empty list failed to
    /// resolve (`diag-dns-failed`); a name that is absent is left to the engine (runners that don't resolve).
    #[serde(default)]
    pub server_ips: std::collections::BTreeMap<String, Vec<String>>,
    /// The encrypted resolver failed and the system resolver answered instead (`notice-server-dns-fallback`).
    #[serde(default)]
    pub server_dns_fell_back: bool,
}

/// A loopback SOCKS5 account on 127.0.0.1. `Debug` redacts the password.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Loopback {
    pub port: u16,
    pub user: String,
    pub pass: String,
}

impl std::fmt::Debug for Loopback {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Loopback {{ port: {}, user: {:?}, pass: <redacted> }}", self.port, self.user)
    }
}

/// Everything the runner needs for one attempt. `Debug` redacts the configs: they hold credentials.
#[derive(Clone, PartialEq)]
pub struct Generated {
    pub xray: Option<String>,
    pub sing_box: Option<String>,
    pub l3: Option<L3Config>,
    pub network: NetworkPlan,
}

#[derive(Clone, PartialEq, Eq)]
pub struct L3Config {
    pub engine: Engine,
    pub config: String,
}

impl std::fmt::Debug for Generated {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let r = |o: &Option<String>| o.as_ref().map(|_| "<redacted>");
        f.debug_struct("Generated")
            .field("xray", &r(&self.xray))
            .field("sing_box", &r(&self.sing_box))
            .field("l3", &self.l3)
            .field("network", &self.network)
            .finish()
    }
}

impl std::fmt::Debug for L3Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "L3Config {{ engine: {:?}, config: <redacted> }}",
            self.engine
        )
    }
}

/// Platform-neutral network intent for one attempt; the runner applies it through the OS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkPlan {
    pub mode: TrafficMode,
    /// The sing-box TUN adapter's name when one is created.
    pub tun: Option<String>,
    /// HTTP proxy to set as the system proxy (system-proxy mode).
    pub system_proxy: Option<ProxyEndpoint>,
    /// Routes into the L3 tunnel adapter. Empty when a front router decides instead; for OpenVPN and system VPNs,
    /// empty = the routes the server pushes, and non-empty (`L3Routing::IpOnly` rules) replaces them.
    pub tunnel_routes: Vec<String>,
    /// Local proxy ports open to other devices (`allow_lan`), each answering SOCKS5 and HTTP; empty when nothing
    /// listens for the LAN (a bare L3 engine runs no proxy).
    #[serde(default)]
    pub lan_ports: Vec<u16>,
    /// DNS servers to set on the capturing interface.
    pub dns: Vec<String>,
    /// Hosts that must leave through the physical adapter (L3 endpoints).
    pub bypass_hosts: Vec<String>,
    pub kill_switch: bool,
    pub ipv6: Ipv6Mode,
    /// Fluent ids for live info while this attempt runs (`notice-l3-ip-only`: some rules are not applied).
    #[serde(default)]
    pub notices: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyEndpoint {
    pub host: String,
    pub port: u16,
}
