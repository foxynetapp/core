//! foxy-core: the pure core of the Foxy VPN client. It decides; platforms do.
//!
//! No network I/O, no OS calls, no clock reads: time comes in as arguments, I/O goes out as [`io_spec::IoSpec`]s
//! and comes back through [`Core::report_io`]. See `docs/architecture.md`.

pub mod api;
pub mod assets;
pub mod caps;
pub mod error;
pub mod events;
pub mod generate;
pub mod geo;
pub mod i18n;
pub mod import;
pub mod io_spec;
pub mod keygen;
pub(crate) mod meta;
pub mod model;
pub mod plan;
pub mod resolver;
pub(crate) mod registry;
pub mod routing;
pub mod session;
pub mod logs;
pub mod settings;
pub mod share;
pub mod speedtest;
pub mod tray;
pub(crate) mod store;
pub mod usub;

pub use api::{ConnectTarget, Core, CoreConfig, ProtocolInfo, RuleSetInfo};
pub use error::{CoreError, Result};
pub use foxy_module as module;
