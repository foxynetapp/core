//! Capability vocabulary shared by modules, platforms and core's intersection.

use serde::{Deserialize, Serialize};

/// The engine that runs a protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Engine {
    Xray,
    SingBox,
    WireGuardNt,
    AmneziaWg,
    /// The OS's own VPN stack (RAS, NEVPN…).
    SystemVpn,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TrafficMode {
    /// Whole system through a TUN device.
    Tun,
    SystemProxy,
    /// Local SOCKS/HTTP inbounds only.
    LocalProxy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum LatencyMethod {
    TcpConnect,
    Icmp,
    /// An HTTP request through the outbound (the real-delay probe).
    RealDelay,
}

/// What a protocol supports, independent of the platform.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ModuleCaps {
    pub engine: Engine,
    pub traffic_modes: &'static [TrafficMode],
    /// In order of preference; the first one the platform also supports is the fallback.
    pub latency: &'static [LatencyMethod],
    pub udp: bool,
    pub custom_dns: bool,
    pub routing_rules: bool,
    pub ipv6: bool,
}
