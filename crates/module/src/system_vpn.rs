//! The OS's own VPN types (IKEv2, L2TP, SSTP, PPTP). The four modules store this profile as their data document,
//! and for [`crate::Engine::SystemVpn`] `L3Tunnel.config` is this profile as JSON: runners build the OS
//! connection (Windows RAS entry, Apple NEVPN, NetworkManager) from typed fields, never from text.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    #[default]
    Ikev2,
    L2tp,
    Sstp,
    Pptp,
}

impl Kind {
    /// The server port. Only SSTP's can be changed; the OS stacks fix the others.
    pub fn default_port(self) -> u16 {
        match self {
            Kind::Ikev2 => 500,
            Kind::L2tp => 1701,
            Kind::Sstp => 443,
            Kind::Pptp => 1723,
        }
    }
}

/// How an IKEv2 client proves who it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Ikev2Auth {
    /// Username and password (the only method Windows' client offers without a certificate in the store).
    #[default]
    EapMschapv2,
    /// A pre-shared key (Apple; refused by the Windows runner).
    Psk,
}

/// PPP authentication inside L2TP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PppAuth {
    #[default]
    Mschapv2,
    Chap,
    Pap,
}

/// One system VPN connection. Fields that don't apply to `kind` stay at their defaults.
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Profile {
    #[serde(default)]
    pub kind: Kind,
    pub host: String,
    /// SSTP only; `None` = 443.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    /// IKEv2.
    #[serde(default)]
    pub ikev2_auth: Ikev2Auth,
    /// IKEv2: the server's identity (defaults to `host` where the OS needs one).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub remote_id: String,
    /// IKEv2: the client's identity (Apple only).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub local_id: String,
    /// L2TP's IPsec key, or IKEv2's with `Ikev2Auth::Psk`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub psk: String,
    /// L2TP.
    #[serde(default)]
    pub ppp_auth: PppAuth,
}

impl Profile {
    pub fn port(&self) -> u16 {
        match self.kind {
            Kind::Sstp => self.port.unwrap_or(443),
            k => k.default_port(),
        }
    }
}

impl std::fmt::Debug for Profile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Profile {{ kind: {:?}, host: {:?}, port: {}, credentials: <redacted> }}",
            self.kind,
            self.host,
            self.port()
        )
    }
}
