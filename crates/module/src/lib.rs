//! The contract between foxy-core and its protocol modules.
//!
//! A module owns one protocol: it recognises its entries (share links, entries of container formats, config
//! text), keeps its settings as a versioned JSON document, describes its form, validates, exports, and turns its
//! data into an engine outbound. Core owns everything around that (containers, storage, routing, plans).

pub mod caps;
pub mod form;
pub mod link;
pub mod system_vpn;
pub mod usub;

use serde::Serialize;
use serde_json::Value;

pub use caps::{Engine, LatencyMethod, ModuleCaps, TrafficMode};
pub use form::{Choice, Field, FieldKind, FormSchema, Generate, Layout, Reference, Section, When};

/// One entry handed to modules by core's container parser. A module returns `None` from
/// [`ProtocolModule::parse`] when the entry is not its protocol.
#[derive(Debug, Clone, Copy)]
pub enum RawEntry<'a> {
    /// A share link (`vless://…`, `wireguard://…`).
    Link(&'a str),
    /// One outbound object of an Xray JSON config (an element of `outbounds[]`).
    XrayOutbound(&'a Value),
    /// A native config file's text (wg-quick `.conf`, `.ovpn`…).
    ConfigText(&'a str),
    /// A USUB server config (`Server.config`, one protocol message), as core's normalised tree: proto field names,
    /// enums as names, bytes as base64. `protocol` is the oneof member name (`vless`, `wireguard`…), default
    /// credentials already filled in. Map it with [`usub::Cfg`] so an unmapped field is never dropped silently.
    Usub { protocol: &'a str, config: &'a Value },
}

/// What a module made of an entry.
#[derive(Debug, Clone, PartialEq)]
pub struct Parsed {
    /// Display name, when the entry carries one (link fragment, `remarks`).
    pub name: Option<String>,
    /// The module-owned settings document (includes host and port).
    pub data: Value,
    /// What was adapted or dropped on the way in (plain English, shown in the import preview).
    pub notes: Vec<String>,
}

/// Where a server connects to; derived from module data for core's common columns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
}

/// A module's engine-side piece for one server. Core assembles the full engine documents around it.
#[derive(Debug, Clone, PartialEq)]
pub enum Outbound {
    /// An Xray outbound object without `tag`; core adds the tag and `sockopt.interface`.
    Xray(Value),
    /// A sing-box outbound object without `tag`.
    SingBox(Value),
    /// A layer-3 tunnel run by its own engine.
    L3(L3Tunnel),
}

/// A layer-3 tunnel config plus the facts the network plan needs.
#[derive(Debug, Clone, PartialEq)]
pub struct L3Tunnel {
    pub engine: Engine,
    /// The engine's native config text (wg-quick `.conf` for WireGuard); for `Engine::SystemVpn`, a
    /// [`system_vpn::Profile`] as JSON.
    pub config: String,
    /// Interface addresses (CIDR).
    pub addresses: Vec<String>,
    /// Networks the tunnel carries (CIDR).
    pub allowed_ips: Vec<String>,
    pub dns: Vec<String>,
    pub mtu: Option<u16>,
}

/// A share strategy. The first one a module lists is its standard format (and its QR payload).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub enum ExportKind {
    /// The protocol's share link (`vless://…`).
    Link,
    /// The protocol's native file (wg-quick `.conf`…).
    File,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Export {
    pub kind: ExportKind,
    pub text: String,
    /// Suggested file name for [`ExportKind::File`].
    pub file_name: Option<String>,
}

/// A problem with one field. `field` is the form key; `message` is a Fluent message id from the core catalog.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct FieldIssue {
    pub field: String,
    pub message: &'static str,
}

impl FieldIssue {
    pub fn new(field: impl Into<String>, message: &'static str) -> Self {
        Self {
            field: field.into(),
            message,
        }
    }
}

#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum ModuleError {
    /// The entry is this module's protocol but is malformed. `reason` is plain English for logs and skip notes.
    #[error("invalid {field}: {reason}")]
    Invalid { field: String, reason: String },
    /// The entry uses a feature this module doesn't implement (e.g. an unknown transport).
    #[error("unsupported: {0}")]
    Unsupported(String),
    /// Stored data has a schema version this build can't migrate.
    #[error("cannot migrate data from version {0}")]
    Migration(u32),
}

impl ModuleError {
    pub fn invalid(field: impl Into<String>, reason: impl Into<String>) -> Self {
        Self::Invalid {
            field: field.into(),
            reason: reason.into(),
        }
    }
}

pub type Result<T, E = ModuleError> = std::result::Result<T, E>;

/// In an Xray outbound's `streamSettings.sockopt`: freedom settings (`fragment`, `noises`) core runs as the hop the
/// server dials through (USUB `Sockopt.fragment` / `noises`). Never reaches Xray as such.
pub const XRAY_DIAL_FREEDOM: &str = "foxyDialFreedom";

/// How a session on this protocol recovers after it was up and broke (the official client's behaviour).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Reconnect {
    /// No session with the server to lose: the engine dials per flow (Xray, sing-box) or keeps a connectionless
    /// tunnel whose handshakes it retries by itself (WireGuard). A failure after Up is an internal or config error:
    /// no retry.
    Stateless,
    /// A session that can drop. Retry the same server, `first_ms` then doubling up to `max_ms`; after `attempts`
    /// tries (`None` = until the user stops) the failover list is tried once.
    Redial {
        attempts: Option<u32>,
        first_ms: u64,
        max_ms: u64,
    },
}

/// One protocol. Implementations are stateless and registered in core's compile-time list.
pub trait ProtocolModule: Send + Sync {
    /// Stable id stored with every server row: `"vless"`, `"wireguard"`…
    fn id(&self) -> &'static str;
    /// Fluent message id of the protocol's display name.
    fn label(&self) -> &'static str;
    /// Schema version of this module's data document.
    fn data_version(&self) -> u32 {
        1
    }
    /// Recognise and parse an entry. `None` = not this protocol.
    fn parse(&self, raw: RawEntry<'_>) -> Option<Result<Parsed>>;
    /// Host and port of a stored document.
    fn endpoint(&self, data: &Value) -> Result<Endpoint>;
    /// Every server host the runner resolves before connecting (all remotes, not only the first). Empty = the OS
    /// resolves at dial time (system VPNs).
    fn hosts(&self, data: &Value) -> Result<Vec<String>> {
        Ok(vec![self.endpoint(data)?.host])
    }
    /// The user's credential (UUID, password, private key), used to derive stable server ids.
    fn credential(&self, data: &Value) -> Result<String>;
    /// Share strategies, standard format first.
    fn exports(&self) -> &'static [ExportKind];
    /// One share strategy. Credentials are always included.
    fn export(&self, kind: ExportKind, data: &Value, name: &str) -> Result<Export>;
    /// The starting document for "create manually".
    fn template(&self) -> Value;
    /// The editor form. Field keys are JSON pointers into the data document.
    fn form(&self) -> FormSchema;
    /// All rules: the per-field ones declared in the form again, plus cross-field ones.
    fn validate(&self, data: &Value) -> Vec<FieldIssue>;
    /// What this protocol can honour.
    fn capabilities(&self) -> ModuleCaps;
    /// Recovery after a session was up and broke.
    fn reconnect(&self) -> Reconnect {
        Reconnect::Stateless
    }
    /// The engine piece for a connect.
    fn outbound(&self, data: &Value) -> Result<Outbound>;

    /// The same server as a sing-box outbound (no `tag`), or `None` when sing-box can't run it exactly. Core runs
    /// a server on sing-box only when this converts (engine per server); never lossy.
    fn outbound_sing_box(&self, _data: &Value) -> Result<Option<Value>> {
        Ok(None)
    }
    /// An L3 server as a sing-box endpoint (no `tag`), or `None` unless sing-box runs it exactly: a strict
    /// allow-list, never lossy. Used for routed L3 with the sing-box tun core; everything else keeps its own engine.
    fn l3_sing_box(&self, _data: &Value) -> Result<Option<Value>> {
        Ok(None)
    }
    /// Upgrade a stored document from an older schema version.
    fn migrate(&self, from: u32, data: Value) -> Result<Value> {
        if from == self.data_version() {
            Ok(data)
        } else {
            Err(ModuleError::Migration(from))
        }
    }
}
