//! Everything core tells the UI goes through one sink. Data changes are invalidations: re-read what you show.

use serde::Serialize;

use crate::model::{GroupId, ServerId};
use crate::session::SessionEvent;

#[derive(Debug, Clone, PartialEq, Serialize)]
#[non_exhaustive]
pub enum Event {
    GroupsChanged,
    ServersChanged(GroupId),
    SettingsChanged,
    /// New latency results; re-read `Core::latencies`.
    LatencyChanged,
    /// Mirrored runner state (fed by `Core::report_session`).
    Session(SessionEvent),
    Notice(Notice),
    /// A subscription refresh removed the selected (last target) or the connected server. A connected session keeps
    /// running until it ends; the UI clears the selection and says so.
    ServerRemoved {
        server: ServerId,
        name: String,
        selected: bool,
        connected: bool,
    },
    /// Ask the one-time L3 routing question now (`GlobalSettings::l3_routing`): an L3 server just got routing
    /// rules (saved, imported or a rule added) and it was never answered. Save `l3_routing` with
    /// `l3_routing_asked = true`; dismissing it means `IpOnly`. Sent again on the next trigger until answered.
    AskL3Routing,
}

/// A message for the user. `message` is a Fluent id; `detail` is plain text (never secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Notice {
    pub message: &'static str,
    pub detail: String,
}

pub trait EventSink: Send + Sync {
    fn emit(&self, event: Event);
}
