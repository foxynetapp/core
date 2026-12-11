//! Groups, servers, subscriptions.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;

use crate::settings::Overrides;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct GroupId(pub i64);

/// Stable for the server's lifetime, also across subscription refreshes (rows are matched by their
/// [`Server::stable_key`] and updated in place).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ServerId(pub i64);

/// Wall-clock seconds since the Unix epoch, passed in by the platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct UnixSecs(pub i64);

/// Monotonic milliseconds, passed in by the runner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct MonoMs(pub u64);

/// The built-in "My servers" group; it always exists and can't be deleted.
pub const MY_SERVERS: GroupId = GroupId(1);

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Group {
    pub id: GroupId,
    pub name: String,
    pub kind: GroupKind,
    pub position: i64,
    pub overrides: Overrides,
    pub auto: AutoGroup,
}

/// The group's "Auto (lowest latency)" pseudo-server ([`crate::api::ConnectTarget::Auto`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AutoGroup {
    /// The server sheet lists the Auto row for this group.
    pub show: bool,
    /// While connected through Auto, re-test the group every this many minutes; `None` = only when connecting.
    pub retest_minutes: Option<u32>,
    /// Switch servers only when another one is faster by at least this much.
    pub switch_ms: u32,
}

impl Default for AutoGroup {
    fn default() -> Self {
        Self { show: true, retest_minutes: Some(5), switch_ms: 30 }
    }
}

/// How a subscription is fetched.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum FetchVia {
    /// Outside the tunnel, on the physical network.
    #[default]
    Direct,
    /// Whatever the system routes through now (the tunnel while connected).
    Current,
    /// Through this server, connected or not.
    Server(ServerId),
}

/// What happens to a deleted group's servers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GroupServers {
    /// Into "My servers" (user groups only).
    MoveToMine,
    Delete,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum GroupKind {
    User,
    Subscription(Subscription),
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Subscription {
    pub url: String,
    /// What the provider sent (headers and body metadata).
    pub meta: SubscriptionMeta,
    /// The user's interval; `None` = the provider's `profile-update-interval`, else the default.
    pub interval_hours: Option<u32>,
    pub last_fetch: Option<UnixSecs>,
    pub last_attempt: Option<UnixSecs>,
    pub etag: Option<String>,
    /// Plain-English reason of the last failed refresh.
    pub last_error: Option<String>,
    /// Routing and DNS shipped in the body. They sit between the user's group overrides and the global default.
    pub provider: Overrides,
    pub fetch_via: FetchVia,
    /// What a USUB body pinned and carried beyond the metadata; `None` for legacy formats.
    pub usub: Option<UsubState>,
    /// A subscription that came from a login (USUB §10): its tokens. Limitation: stored with the group, not in the
    /// OS secure store yet (§8.8 SHOULD); move them there with the platforms' keystore work.
    pub login: Option<crate::usub::login::Login>,
    /// What the last non-body answer meant (USUB §6.9) and when the next refresh may run.
    pub http: crate::usub::status::HttpState,
    /// A refresh just succeeded: the logo fetches may run (`Core::logo_requests`, USUB §4.9).
    pub logo_due: bool,
    /// The declared logo hash whose file failed its checks (the favicon stands in until the provider changes it).
    pub logo_failed: Option<String>,
}

/// The USUB envelope of the last applied body (USUB §4.1).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct UsubState {
    pub id: String,
    pub issued_at: u64,
    pub revision: u32,
    /// BCP 47 tag of the body's strings (text direction).
    pub lang: String,
    /// Ed25519 public keys (standard base64) pinned from a signed body (§8.2); empty = nothing pinned.
    pub pinned_keys: Vec<String>,
    /// The body listed signing keys but no signature came with it: the next fetch asks for the `.sig` file.
    pub want_sig: bool,
    /// From a signed body only (§8.3): where the subscription moved, mirrors to try on network or server errors,
    /// and where its account logs in again.
    pub moved_to: Option<String>,
    pub backups: Vec<String>,
    pub login_url: Option<String>,
    /// The URL before the last signed move (offered as "undo" for 30 days).
    pub moved_from: Option<(String, UnixSecs)>,
    /// The backup being tried after the main URL failed; `None` = the main URL.
    pub backup: Option<usize>,
    /// The sections of the last applied body (normalised tree), the state a partial body is built against (§6.5).
    pub sections: serde_json::Value,
    /// The announcement id the user dismissed (shown again only under a new id, §4.11).
    pub dismissed_announcement: Option<String>,
    /// Keys a body was signed with when they didn't match the pinned ones ("provider key changed", §8.2): the user
    /// may confirm them (`Core::accept_new_key`).
    pub pending_keys: Vec<String>,
    /// The body was a partial one (not stored).
    #[serde(skip)]
    pub partial: bool,
    /// The keys the body's `signing` section listed (not stored: `pinned_keys` is what counts).
    #[serde(skip)]
    pub body_keys: Option<Vec<String>>,
}

/// Provider metadata. Only what the provider sent; nothing is guessed.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SubscriptionMeta {
    pub title: Option<String>,
    pub upload: Option<u64>,
    pub download: Option<u64>,
    /// 0 or missing = unlimited.
    pub total: Option<u64>,
    pub expire: Option<UnixSecs>,
    pub update_interval_hours: Option<u32>,
    pub web_page_url: Option<String>,
    pub support_url: Option<String>,
    /// At most about 200 characters, as sent.
    pub announce: Option<String>,
    /// USUB `refresh_interval_secs`, clamped to 10 min – 7 days; wins over `update_interval_hours`.
    pub update_interval_secs: Option<u32>,
    /// USUB `brand.website_url`.
    pub website_url: Option<String>,
    /// USUB `brand.logo` / `logo_dark`.
    pub logo: Option<Logo>,
    pub logo_dark: Option<Logo>,
    /// USUB `account`: the subscriber's label and plan (display only).
    pub label: Option<String>,
    pub plan: Option<String>,
    pub state: AccountState,
    /// Short reason for a non-active state.
    pub state_message: Option<String>,
    /// Where to renew or buy more.
    pub renew_url: Option<String>,
    /// USUB `limits`: separate per-direction allowances (0 = not metered apart).
    pub upload_limit: Option<u64>,
    pub download_limit: Option<u64>,
    pub traffic_resets_at: Option<UnixSecs>,
    pub connected_devices: Option<u32>,
    /// 0 = unlimited.
    pub allowed_devices: Option<u32>,
    pub announcement: Option<Announcement>,
    /// Happ's `routing` value (`happ://routing/onadd/…`), read into the provider layer by the import; not stored.
    #[serde(skip)]
    pub happ_routing: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Server {
    pub id: ServerId,
    pub group: GroupId,
    pub position: i64,
    pub name: String,
    pub protocol: String,
    pub host: String,
    pub port: u16,
    /// ISO 3166-1 alpha-2, upper case, when known.
    pub country: Option<String>,
    pub data: ModuleData,
    /// Matches a subscription's entries across refreshes. Provider id or a hash of protocol, host, port and credential.
    /// The provider's id (subscription rows); `None` for user groups and entries without one.
    pub stable_key: Option<String>,
    /// Per-server overrides; always empty for subscription servers.
    pub overrides: Overrides,
    /// The protocol's module isn't in this build, or `display.unusable` says why the row can't be used.
    pub inert: bool,
    /// Provider display fields (subscription rows).
    pub display: Display,
}

/// A user server to create or update.
#[derive(Debug, Clone, PartialEq)]
pub struct ServerDraft {
    /// `None` creates a new server.
    pub id: Option<ServerId>,
    pub group: GroupId,
    pub name: String,
    pub protocol: String,
    pub data: Value,
    pub country: Option<String>,
    pub overrides: Overrides,
}

/// A module-owned settings document with its schema version. Serialised as a JSON string, so non-self-describing
/// formats (postcard on the runner pipe) can carry it. `Debug` redacts the document: it holds credentials.
#[derive(Clone, PartialEq)]
pub struct ModuleData {
    pub version: u32,
    pub value: Value,
}

impl std::fmt::Debug for ModuleData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ModuleData {{ version: {}, value: <redacted> }}",
            self.version
        )
    }
}

impl Serialize for ModuleData {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        (self.version, self.value.to_string()).serialize(s)
    }
}

impl<'de> Deserialize<'de> for ModuleData {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let (version, text) = <(u32, String)>::deserialize(d)?;
        let value = serde_json::from_str(&text).map_err(serde::de::Error::custom)?;
        Ok(Self { version, value })
    }
}

/// USUB `Logo`: fetched only during a refresh, from the subscription's own host, checked against `sha256`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Logo {
    pub url: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum AccountState {
    #[default]
    Active,
    Expired,
    /// Traffic used up.
    Limited,
    Disabled,
}

/// USUB `Announcement`: at most one per subscription; dismissed ids stay dismissed.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Announcement {
    pub id: String,
    pub level: AnnouncementLevel,
    pub starts_at: Option<UnixSecs>,
    pub ends_at: Option<UnixSecs>,
    pub title: String,
    pub text: String,
    /// At most 2; each opens an https page.
    pub buttons: Vec<(String, String)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum AnnouncementLevel {
    #[default]
    Info,
    Warning,
    /// Also a banner on the main view (never modal).
    Critical,
}

/// What a server row shows besides its name (USUB `Display`); empty for user servers and legacy formats.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Display {
    pub description: Option<String>,
    pub tags: Vec<String>,
    /// Where the client connects first, when it differs from `Server::country` (the exit): a relay.
    pub entry_country: Option<String>,
    pub city: Option<String>,
    /// "×2": display only, never used to estimate usage.
    pub traffic_multiplier: Option<f64>,
    pub status: ServerStatus,
    pub status_message: Option<String>,
    pub status_until: Option<UnixSecs>,
    /// Server load, 0 to 100, from the last refresh (USUB `load_percent`). Display and sorting only.
    pub load_percent: Option<u8>,
    /// Why this server can't be connected ("needs a newer app", an option this app can't run). Such a row is
    /// [`Server::inert`].
    pub unusable: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ServerStatus {
    #[default]
    Normal,
    /// Preferred by automatic selection when latencies are close.
    Recommended,
    /// Used by automatic selection only when nothing else works.
    Deprecated,
    /// Skipped by automatic selection and balancers; still connectable by hand.
    Maintenance,
    /// Recently added: a "New" label only; automatic selection treats it as `Normal`.
    New,
}
