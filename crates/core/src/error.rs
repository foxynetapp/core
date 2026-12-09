use foxy_module::{FieldIssue, ModuleError};

use crate::assets::MissingAsset;
use crate::import::ImportError;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CoreError {
    #[error("database: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("stored JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("protocol {0} isn't in this build")]
    UnknownProtocol(String),
    #[error("{0}")]
    Module(#[from] ModuleError),
    #[error("{0}")]
    Import(#[from] ImportError),
    /// Validation failed; one issue per field.
    #[error("invalid: {0:?}")]
    Invalid(Vec<FieldIssue>),
    /// Subscription servers and the built-in group can't be edited this way.
    #[error("read-only: {0}")]
    ReadOnly(&'static str),
    /// The runner didn't fill a slot this plan needs.
    #[error("missing slot: {0}")]
    MissingSlot(&'static str),
    /// Config generation needs assets the plan doesn't carry yet.
    #[error("missing assets: {0:?}")]
    MissingAssets(Vec<MissingAsset>),
    /// The runner couldn't resolve a server host ([`crate::plan::Slots::server_ips`]).
    #[error("server host didn't resolve: {0}")]
    DnsFailed(String),
    /// A provider geo file the plan needs isn't downloaded yet (or its download failed); `due()` fetches it.
    #[error("provider geo file not downloaded yet: {0}")]
    AssetPending(String),
    /// A `dialerProxy` chain core won't build. `message` is a Fluent id (`error-dialer-*`) with `$name` (the server
    /// whose dialer is wrong) and `$dialer`.
    #[error("{message}: {name} → {dialer}")]
    Dialer { message: &'static str, name: String, dialer: String },
    /// Planned for a later core version.
    #[error("not implemented yet: {0}")]
    NotImplemented(&'static str),
}

pub type Result<T, E = CoreError> = std::result::Result<T, E>;
