//! UniFFI bindings for the mobile shells. A thin layer: typed methods, core's own serde types as JSON strings
//! (forms and documents are already `serde_json::Value`), scalars typed. Methods block: core's async methods never
//! wait, and shells call them off the main thread.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use foxy_core::caps::PlatformCaps;
use foxy_core::events::{Event, EventSink};
use foxy_core::io_spec::HttpResponse;
use foxy_core::model::{GroupId, MonoMs, ServerDraft, ServerId, UnixSecs};
use foxy_core::plan::{ConnectPlan, Slots};
use foxy_core::session::{Effect, FailKind, Fact, Input, Session, Step};
use foxy_core::{ConnectTarget, Core, CoreConfig, CoreError};
use futures::executor::block_on;
use serde::Serialize;

uniffi::setup_scaffolding!();

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum FoxyError {
    /// A core error (its `Display` text; ids inside are Fluent ids).
    #[error("{detail}")]
    Core { detail: String },
    #[error("bad input: {detail}")]
    BadInput { detail: String },
    /// Field issues (`Vec<FieldIssue>` as JSON: `[{"field": "/key", "message": "<fluent id>"}]`).
    #[error("invalid")]
    Invalid { issues_json: String },
}

impl From<CoreError> for FoxyError {
    fn from(e: CoreError) -> Self {
        if let CoreError::Invalid(issues) = &e {
            return FoxyError::Invalid { issues_json: serde_json::to_string(issues).unwrap_or_default() };
        }
        FoxyError::Core { detail: e.to_string() }
    }
}

fn parse<T: serde::de::DeserializeOwned>(s: &str) -> Result<T, FoxyError> {
    serde_json::from_str(s).map_err(|e| FoxyError::BadInput { detail: e.to_string() })
}

fn json<T: Serialize>(v: &T) -> Result<String, FoxyError> {
    serde_json::to_string(v).map_err(|e| FoxyError::BadInput { detail: e.to_string() })
}

/// Receives core's events (`Event` as JSON). Called on whatever thread core emits from.
#[uniffi::export(with_foreign)]
pub trait EventListener: Send + Sync {
    fn on_event(&self, event_json: String);
}

struct Sink(Arc<dyn EventListener>);

impl EventSink for Sink {
    fn emit(&self, event: Event) {
        if let Ok(s) = serde_json::to_string(&event) {
            self.0.on_event(s);
        }
    }
}

/// A probe config: `engine` is core's `Engine` name (`Xray`, `SingBox`); `config` holds credentials (keep in memory).
#[derive(uniffi::Record)]
pub struct Probe {
    pub engine: String,
    pub config: String,
}

impl From<foxy_core::generate::ProbeConfig> for Probe {
    fn from(p: foxy_core::generate::ProbeConfig) -> Self {
        Probe { engine: serde_json::to_value(p.engine).ok().and_then(|v| v.as_str().map(str::to_owned)).unwrap_or_default(), config: p.config }
    }
}

#[derive(uniffi::Object)]
pub struct FoxyCore {
    core: Core,
}

#[uniffi::export]
impl FoxyCore {
    /// Opens (or creates) `<data_dir>/foxy.db`. `caps_json` is a `PlatformCaps`.
    #[uniffi::constructor]
    pub fn open(data_dir: String, caps_json: String, listener: Arc<dyn EventListener>) -> Result<Arc<Self>, FoxyError> {
        let platform: PlatformCaps =
            serde_json::from_str(&caps_json).map_err(|e| FoxyError::BadInput { detail: e.to_string() })?;
        let core = Core::open(CoreConfig { data_dir: PathBuf::from(data_dir), platform }, Arc::new(Sink(listener)))?;
        Ok(Arc::new(Self { core }))
    }

    /// `Vec<ProtocolInfo>`.
    pub fn protocols(&self) -> Result<String, FoxyError> {
        json(&block_on(self.core.protocols()))
    }

    /// `Vec<Group>`.
    pub fn groups(&self) -> Result<String, FoxyError> {
        json(&block_on(self.core.groups())?)
    }

    /// `Vec<Server>` of one group.
    pub fn servers(&self, group: i64) -> Result<String, FoxyError> {
        json(&block_on(self.core.servers(GroupId(group)))?)
    }

    /// What links / config text would import (nothing stored); `ImportOutcome`.
    pub fn preview_import(&self, text: String) -> Result<String, FoxyError> {
        json(&block_on(self.core.preview_import(&text))?)
    }

    /// The HTTP request for a subscription URL (`HttpRequest`: https only, fixed UA, size cap); the shell runs it.
    pub fn subscription_request(&self, url: String) -> Result<String, FoxyError> {
        json(&block_on(self.core.subscription_request(&url))?)
    }

    /// The Add preview of a fetched subscription (`ImportOutcome`, nothing stored). `headers_json` is
    /// `[[name, value], ...]`.
    pub fn preview_subscription(&self, status: u16, headers_json: String, body: Vec<u8>) -> Result<String, FoxyError> {
        let resp = HttpResponse { status, headers: parse(&headers_json)?, body };
        json(&block_on(self.core.preview_subscription(&resp))?)
    }

    /// Stores the previewed subscription response (no second fetch); returns the new group id.
    pub fn add_subscription(&self, url: String, name: String, status: u16, headers_json: String, body: Vec<u8>, now: i64) -> Result<i64, FoxyError> {
        let resp = HttpResponse { status, headers: parse(&headers_json)?, body };
        Ok(block_on(self.core.add_subscription(&url, &name, &resp, UnixSecs(now)))?.0)
    }

    /// A deep link (`usub://import|login`, `foxy://import`, Clash, sing-box, Hiddify, v2rayNG) as `DeepLink` JSON;
    /// `null` when it isn't one. A link never imports silently.
    pub fn deep_link(&self, link: String) -> Result<String, FoxyError> {
        json(&foxy_core::import::deep_link(&link))
    }

    /// [`Self::preview_subscription`] for a `usub://import` link with `key`: only a body signed by it is accepted.
    pub fn preview_subscription_keyed(&self, status: u16, headers_json: String, body: Vec<u8>, key: Option<String>) -> Result<String, FoxyError> {
        let resp = HttpResponse { status, headers: parse(&headers_json)?, body };
        json(&block_on(self.core.preview_subscription_keyed(&resp, key.as_deref()))?)
    }

    /// [`Self::add_subscription`] for a `usub://import` link with `key`.
    pub fn add_subscription_keyed(&self, url: String, name: String, status: u16, headers_json: String, body: Vec<u8>, now: i64, key: Option<String>) -> Result<i64, FoxyError> {
        let resp = HttpResponse { status, headers: parse(&headers_json)?, body };
        Ok(block_on(self.core.add_subscription_keyed(&url, &name, &resp, UnixSecs(now), key.as_deref()))?.0)
    }

    /// `None` = the provider's interval, `Some(0)` = manually, `Some(h)` = every h hours.
    pub fn set_subscription_interval(&self, group: i64, hours: Option<u32>) -> Result<(), FoxyError> {
        Ok(block_on(self.core.set_subscription_interval(GroupId(group), hours))?)
    }

    /// The protocol's form (`FormSchema`).
    pub fn form(&self, protocol: String) -> Result<String, FoxyError> {
        json(&block_on(self.core.form(&protocol))?)
    }

    /// The start document for "Create manually".
    pub fn template(&self, protocol: String) -> Result<String, FoxyError> {
        json(&block_on(self.core.template(&protocol))?)
    }

    /// Cross-field validation (`Vec<FieldIssue>`).
    pub fn validate(&self, protocol: String, data_json: String) -> Result<String, FoxyError> {
        let data: serde_json::Value = parse(&data_json)?;
        json(&block_on(self.core.validate(&protocol, &data))?)
    }

    /// One stored server (`Server`; `data` is its document as a JSON string).
    pub fn server(&self, id: i64) -> Result<String, FoxyError> {
        json(&block_on(self.core.server(ServerId(id)))?)
    }

    /// Creates (`id` = None) or updates a user server; `Invalid` lists every field issue.
    #[allow(clippy::too_many_arguments)]
    pub fn save_server(
        &self, id: Option<i64>, group: i64, name: String, protocol: String, data_json: String, country: Option<String>,
        overrides_json: String,
    ) -> Result<i64, FoxyError> {
        let draft = ServerDraft {
            id: id.map(ServerId),
            group: GroupId(group),
            name,
            protocol,
            data: parse(&data_json)?,
            country,
            overrides: if overrides_json.is_empty() { Default::default() } else { parse(&overrides_json)? },
        };
        Ok(block_on(self.core.save_server(draft))?.0)
    }

    /// Saves the editor's copy of a server as a new user server and selects it (`last_target`).
    pub fn save_copy(
        &self, group: i64, name: String, protocol: String, data_json: String, country: Option<String>,
        overrides_json: String,
    ) -> Result<i64, FoxyError> {
        let draft = ServerDraft {
            id: None,
            group: GroupId(group),
            name,
            protocol,
            data: parse(&data_json)?,
            country,
            overrides: if overrides_json.is_empty() { Default::default() } else { parse(&overrides_json)? },
        };
        Ok(block_on(self.core.save_copy(draft))?.0)
    }

    pub fn duplicate_server(&self, id: i64, into: i64) -> Result<i64, FoxyError> {
        Ok(block_on(self.core.duplicate_server(ServerId(id), GroupId(into)))?.0)
    }

    /// Moves a user server to the end of another user group.
    pub fn move_server(&self, id: i64, to: i64) -> Result<(), FoxyError> {
        Ok(block_on(self.core.move_server(ServerId(id), GroupId(to)))?)
    }

    pub fn delete_server(&self, id: i64) -> Result<(), FoxyError> {
        Ok(block_on(self.core.delete_server(ServerId(id)))?)
    }

    /// `GlobalSettings`.
    pub fn settings(&self) -> Result<String, FoxyError> {
        json(&block_on(self.core.settings())?)
    }

    /// The Settings screen's `FormSchema` (shells draw `/auto_connect_server`, `/language`, `/shortcuts`,
    /// `/rule_sets` themselves).
    pub fn settings_form(&self) -> Result<String, FoxyError> {
        json(&block_on(self.core.settings_form()))
    }

    /// Saves `GlobalSettings`; `Invalid` lists every issue.
    pub fn save_settings(&self, settings_json: String) -> Result<(), FoxyError> {
        Ok(block_on(self.core.save_settings(&parse(&settings_json)?))?)
    }

    pub fn reset_settings(&self) -> Result<(), FoxyError> {
        Ok(block_on(self.core.reset_settings())?)
    }

    /// Deletes every group, server and setting (keeps an empty My servers).
    pub fn delete_all_data(&self) -> Result<(), FoxyError> {
        Ok(block_on(self.core.delete_all_data())?)
    }

    /// An outbound-only engine config to test an unsaved draft (Xray or sing-box; the runner measures it).
    pub fn probe_draft(&self, protocol: String, data_json: String) -> Result<Probe, FoxyError> {
        let data: serde_json::Value = parse(&data_json)?;
        Ok(Probe::from(block_on(self.core.probe_draft(&protocol, &data, None))?))
    }

    /// The same for a stored server (real-delay latency).
    pub fn probe_config(&self, server: i64) -> Result<Probe, FoxyError> {
        Ok(Probe::from(block_on(self.core.probe_config(ServerId(server), None))?))
    }

    /// A "test all" of these servers, as JSON: core's `generate::ProbeGroup` list, groups in the order they run.
    /// `real_delay` false: a TCP connect or ICMP echo for each. Configs hold credentials (keep in memory).
    /// `ips_json`: host name to addresses, as the shell resolved them with the server lookup setting (the targets'
    /// hosts and the test URL's); `{}` until it has them (the plan lists the hosts).
    pub fn probe_plan(&self, servers: Vec<i64>, real_delay: bool, ips_json: String) -> Result<String, FoxyError> {
        let ids: Vec<ServerId> = servers.into_iter().map(ServerId).collect();
        let ips = parse(&ips_json)?;
        json(&block_on(self.core.probe_plan(&ids, None, real_delay, &ips))?)
    }

    /// The editor's Test: `probe_plan` for an unsaved draft (server id 0), as JSON; `Invalid` lists field issues.
    /// `group`: the draft's group (its routing decides the engine, as for a connect).
    pub fn probe_plan_draft(&self, protocol: String, data_json: String, group: i64, real_delay: bool, ips_json: String) -> Result<String, FoxyError> {
        let data: serde_json::Value = parse(&data_json)?;
        let ips = parse(&ips_json)?;
        json(&block_on(self.core.probe_plan_draft(&protocol, &data, GroupId(group), None, real_delay, &ips))?)
    }

    /// The Share sheet's model for one server (`share::ShareOptions`).
    pub fn share_options(&self, id: i64) -> Result<String, FoxyError> {
        json(&block_on(self.core.share_options(ServerId(id)))?)
    }

    /// A group's share text: a subscription's URL, or one line per server.
    pub fn share_group(&self, id: i64) -> Result<String, FoxyError> {
        Ok(block_on(self.core.share_group(GroupId(id)))?)
    }

    /// A latency result from the shell's measurement (`method`: `TcpConnect`, `RealDelay`); `None` = failed.
    pub fn report_latency(&self, server: i64, method: String, rtt_ms: Option<u32>, now: i64) -> Result<(), FoxyError> {
        let method = parse(&format!("\"{method}\""))?;
        Ok(block_on(self.core.report_io(
            foxy_core::io_spec::IoResult::Latency { server: ServerId(server), method, rtt_ms },
            UnixSecs(now),
        ))?)
    }

    /// Last latencies, `{ "<server id>": ms | null }`.
    pub fn latencies(&self) -> Result<String, FoxyError> {
        let m: std::collections::BTreeMap<String, Option<u32>> =
            block_on(self.core.latencies()).into_iter().map(|(k, v)| (k.0.to_string(), v)).collect();
        json(&m)
    }

    /// The speed test the shell runs (`speedtest::SpeedPlan`); `Invalid` with `speed-off` when switched off.
    pub fn speed_test_plan(&self) -> Result<String, FoxyError> {
        json(&block_on(self.core.speed_test_plan())?)
    }

    pub fn create_group(&self, name: String) -> Result<i64, FoxyError> {
        Ok(block_on(self.core.create_group(&name))?.0)
    }

    pub fn rename_group(&self, id: i64, name: String) -> Result<(), FoxyError> {
        Ok(block_on(self.core.rename_group(GroupId(id), &name))?)
    }

    /// `keep`: a user group's servers move to My servers; otherwise they are deleted.
    pub fn delete_group(&self, id: i64, keep: bool) -> Result<(), FoxyError> {
        let how = if keep { foxy_core::model::GroupServers::MoveToMine } else { foxy_core::model::GroupServers::Delete };
        Ok(block_on(self.core.delete_group(GroupId(id), how))?)
    }

    /// `auto_json` is a `model::AutoGroup`.
    pub fn set_group_auto(&self, id: i64, auto_json: String) -> Result<(), FoxyError> {
        Ok(block_on(self.core.set_group_auto(GroupId(id), parse(&auto_json)?))?)
    }

    /// The group override pages (`FormSchema`).
    pub fn overrides_form(&self) -> Result<String, FoxyError> {
        json(&block_on(self.core.overrides_form()))
    }

    /// `overrides_json` is a `model::Overrides`.
    pub fn set_group_overrides(&self, id: i64, overrides_json: String) -> Result<(), FoxyError> {
        Ok(block_on(self.core.set_group_overrides(GroupId(id), parse(&overrides_json)?))?)
    }

    pub fn set_subscription_url(&self, group: i64, url: String) -> Result<(), FoxyError> {
        Ok(block_on(self.core.set_subscription_url(GroupId(group), &url))?)
    }

    /// "Update now": the `IoSpec` (FetchSubscription) to run, then `report_subscription`.
    pub fn refresh_subscription(&self, group: i64, now: i64) -> Result<String, FoxyError> {
        json(&block_on(self.core.refresh_subscription(GroupId(group), UnixSecs(now)))?)
    }

    /// What is due now: `{ "specs": [IoSpec], "next": unix secs | null }`.
    pub fn due(&self, now: i64) -> Result<String, FoxyError> {
        let (specs, next) = block_on(self.core.due(UnixSecs(now)))?;
        json(&serde_json::json!({ "specs": specs, "next": next.map(|n| n.0) }))
    }

    /// A subscription fetch's result: the response, or `failure` (a plain-English transport error).
    pub fn report_subscription(
        &self, group: i64, status: u16, headers_json: String, body: Vec<u8>, failure: Option<String>, now: i64,
    ) -> Result<(), FoxyError> {
        let result = match failure {
            Some(message) => Err(foxy_core::io_spec::IoFailure { message }),
            None => Ok(HttpResponse { status, headers: parse(&headers_json)?, body }),
        };
        Ok(block_on(self.core.report_io(foxy_core::io_spec::IoResult::Subscription { group: GroupId(group), result }, UnixSecs(now)))?)
    }

    /// After a refresh: the logo fetches due (`LogoRequest` JSON list, usually empty). USUB §4.9.
    pub fn logo_requests(&self, group: i64, now: i64) -> Result<String, FoxyError> {
        json(&block_on(self.core.logo_requests(GroupId(group), UnixSecs(now)))?)
    }

    /// One logo fetch's answer; `kind` is the request's (`"Light"`, `"Dark"`, `"Favicon"`).
    pub fn report_logo(
        &self, group: i64, kind: String, status: u16, headers_json: String, body: Vec<u8>, failure: Option<String>, now: i64,
    ) -> Result<(), FoxyError> {
        let kind = serde_json::from_value(serde_json::Value::String(kind)).map_err(|e| FoxyError::BadInput { detail: e.to_string() })?;
        let result = match failure {
            Some(message) => Err(foxy_core::io_spec::IoFailure { message }),
            None => Ok(HttpResponse { status, headers: parse(&headers_json)?, body }),
        };
        Ok(block_on(self.core.report_logo(GroupId(group), kind, result, UnixSecs(now)))?)
    }

    /// The subscription's picture (`LogoFile` JSON: mime and bytes) or null: draw the placeholder.
    pub fn logo(&self, group: i64, dark: bool) -> Result<String, FoxyError> {
        json(&block_on(self.core.logo(GroupId(group), dark))?)
    }

    /// A token refresh's answer (`IoSpec::RefreshToken`).
    pub fn report_token(
        &self, group: i64, status: u16, headers_json: String, body: Vec<u8>, failure: Option<String>, now: i64,
    ) -> Result<(), FoxyError> {
        let result = match failure {
            Some(message) => Err(foxy_core::io_spec::IoFailure { message }),
            None => Ok(HttpResponse { status, headers: parse(&headers_json)?, body }),
        };
        Ok(block_on(self.core.report_io(foxy_core::io_spec::IoResult::Token { group: GroupId(group), result }, UnixSecs(now)))?)
    }

    /// USUB login step 1 (`HttpRequest` JSON): `input` is a provider address, a login URL or a `usub://login` link;
    /// `again` the subscription being logged in again.
    pub fn login_request(&self, input: String, again: Option<i64>) -> Result<String, FoxyError> {
        json(&block_on(self.core.login_request(&input, again.map(GroupId)))?)
    }

    /// Step 2: the metadata answer; `LoginPrompt` JSON (host, key fingerprint) to show before the browser opens.
    pub fn login_metadata(&self, status: u16, headers_json: String, body: Vec<u8>) -> Result<String, FoxyError> {
        let resp = HttpResponse { status, headers: parse(&headers_json)?, body };
        json(&block_on(self.core.login_metadata(&resp))?)
    }

    /// Step 3: the URL the system browser opens. `random`: 64 fresh random bytes.
    pub fn login_authorize(&self, client_id: String, redirect_uri: String, random: Vec<u8>, label: String) -> Result<String, FoxyError> {
        Ok(block_on(self.core.login_authorize(&client_id, &redirect_uri, &random, &label))?)
    }

    /// Step 4: the callback URL the browser returned to; the token request (`HttpRequest` JSON).
    pub fn login_callback(&self, callback_url: String) -> Result<String, FoxyError> {
        json(&block_on(self.core.login_callback(&callback_url))?)
    }

    /// Step 5: the token answer; the first subscription fetch (`HttpRequest` JSON).
    pub fn login_token(&self, status: u16, headers_json: String, body: Vec<u8>, now: i64) -> Result<String, FoxyError> {
        let resp = HttpResponse { status, headers: parse(&headers_json)?, body };
        json(&block_on(self.core.login_token(&resp, UnixSecs(now)))?)
    }

    /// Step 6: the first body; the subscription group.
    pub fn login_finish(&self, name: String, status: u16, headers_json: String, body: Vec<u8>, now: i64) -> Result<i64, FoxyError> {
        let resp = HttpResponse { status, headers: parse(&headers_json)?, body };
        Ok(block_on(self.core.login_finish(&name, &resp, UnixSecs(now)))?.0)
    }

    /// The announcement to show now for a group (`Announcement` JSON or null).
    pub fn announcement(&self, group: i64, now: i64) -> Result<String, FoxyError> {
        json(&block_on(self.core.announcement(GroupId(group), UnixSecs(now)))?)
    }

    pub fn dismiss_announcement(&self, group: i64, id: String) -> Result<(), FoxyError> {
        Ok(block_on(self.core.dismiss_announcement(GroupId(group), &id))?)
    }

    /// "Provider key changed": the user confirmed the new key.
    pub fn accept_new_key(&self, group: i64, now: i64) -> Result<(), FoxyError> {
        Ok(block_on(self.core.accept_new_key(GroupId(group), UnixSecs(now)))?)
    }

    /// Undo a signed move within 30 days; false when there is nothing to undo.
    pub fn undo_move(&self, group: i64, now: i64) -> Result<bool, FoxyError> {
        Ok(block_on(self.core.undo_move(GroupId(group), UnixSecs(now)))?)
    }

    /// A signing key's fingerprint as shown to the user.
    pub fn key_fingerprint(&self, key: String) -> String {
        foxy_core::usub::sign::fingerprint(&key)
    }

    /// After a failed `login_finish`: the DELETE that revokes the new login (`HttpRequest` JSON or null).
    pub fn login_abort_request(&self) -> Result<String, FoxyError> {
        json(&block_on(self.core.login_abort_request()))
    }

    /// Logout: the DELETE request to send once (`HttpRequest` JSON or null); the tokens are forgotten.
    pub fn logout_request(&self, group: i64) -> Result<String, FoxyError> {
        json(&block_on(self.core.logout_request(GroupId(group)))?)
    }

    /// Imports links / config text into a group; `ImportOutcome`.
    pub fn import_text(&self, text: String, group: i64) -> Result<String, FoxyError> {
        json(&block_on(self.core.import(&text, GroupId(group)))?)
    }

    /// `ConnectTarget` in, `ConnectPlan` out (what the VpnService runs).
    pub fn connect_plan(&self, target_json: String) -> Result<String, FoxyError> {
        let target: ConnectTarget = parse(&target_json)?;
        json(&block_on(self.core.connect_plan(target))?)
    }

    /// Registers a bundled geo `.dat` (`kind` "GeoIp" / "GeoSite") as the default set (as a desktop
    /// shell does with the files next to its executable). Returns its sha256: the engines read it as `<asset dir>/<sha256>.dat`.
    pub fn register_geo_dat(&self, kind: String, bytes: Vec<u8>) -> Result<String, FoxyError> {
        use foxy_core::assets::{AssetFormat, AssetRecord, AssetRef, AssetRole};
        let kind: foxy_core::assets::GeoKind = parse(&format!("\"{kind}\""))?;
        let asset = AssetRef::of(&bytes, AssetFormat::Dat);
        let known = block_on(self.core.assets())?;
        if !known.iter().any(|r| r.asset == asset) {
            block_on(self.core.register_asset(AssetRecord {
                asset: asset.clone(),
                role: AssetRole::GeoDat(kind),
                url: None,
                etag: None,
                size: bytes.len() as u64,
                fetched_at: None,
                updated_at: None,
                tags: foxy_core::geo::dat_tags(&bytes).unwrap_or_default(),
                cidrs: Vec::new(),
            }))?;
        }
        Ok(asset.sha256)
    }

    /// The assets `target`'s plan needs and core doesn't have (`Vec<MissingAsset>` JSON; `[]` when the plan builds).
    pub fn missing_assets(&self, target_json: String) -> Result<String, FoxyError> {
        let target: ConnectTarget = parse(&target_json)?;
        match block_on(self.core.connect_plan(target)) {
            Err(CoreError::MissingAssets(m)) => json(&m),
            _ => Ok("[]".into()),
        }
    }

    /// The provider geo file `target`'s plan waits for (`CoreError::AssetPending`), or null: fetch it with
    /// `asset_request`, then `verify_asset`, write the body, `register_asset`, and ask again.
    pub fn pending_asset(&self, target_json: String) -> Result<Option<String>, FoxyError> {
        let target: ConnectTarget = parse(&target_json)?;
        match block_on(self.core.connect_plan(target)) {
            Err(CoreError::AssetPending(url)) => Ok(Some(url)),
            _ => Ok(None),
        }
    }

    /// The `HttpRequest` (JSON) for an asset download: a `due()` `FetchAsset` (with its `etag`) or `pending_asset`.
    pub fn asset_request(&self, url: String, etag: Option<String>) -> Result<String, FoxyError> {
        json(&foxy_core::io_spec::HttpRequest {
            url,
            headers: etag.map(|e| vec![("If-None-Match".to_string(), e)]).unwrap_or_default(),
            user_agent: foxy_core::io_spec::user_agent(),
            timeout_ms: 120_000,
            max_bytes: foxy_core::api::ASSET_MAX_BYTES,
            via: foxy_core::model::FetchVia::Current,
            signature_file: None,
            method: String::new(),
            body: None,
            no_redirects: false,
        })
    }

    /// Checks a downloaded asset for its source `url`: `{"file": "<sha256>.dat", "record": AssetRecord}` (write the
    /// body to `<asset dir>/<file>`, then `register_asset(record)`), or null for a 304 (core marks it fresh).
    pub fn verify_asset(
        &self, url: String, status: u16, headers_json: String, body: Vec<u8>, now: i64,
    ) -> Result<Option<String>, FoxyError> {
        let resp = HttpResponse { status, headers: parse(&headers_json)?, body };
        match block_on(self.core.verify_asset(&url, &resp, UnixSecs(now)))? {
            Some(r) => Ok(Some(json(&serde_json::json!({ "file": r.asset.file_name(), "record": r }))?)),
            None => Ok(None),
        }
    }

    pub fn register_asset(&self, record_json: String) -> Result<(), FoxyError> {
        Ok(block_on(self.core.register_asset(parse(&record_json)?))?)
    }

    /// Provider geo files the subscription `group` names that aren't downloaded yet (the Add sheet's downloads).
    pub fn pending_geo(&self, group: i64) -> Result<Vec<String>, FoxyError> {
        Ok(block_on(self.core.pending_geo(GroupId(group)))?)
    }

    /// "Use the default geo files" for `url` until a download of it works.
    pub fn use_default_geo(&self, url: String) -> Result<(), FoxyError> {
        Ok(block_on(self.core.use_default_geo(&url))?)
    }

    /// "Keep the files from <date>": a failed update of `url` waits for the next weekly check.
    pub fn keep_geo(&self, url: String, now: i64) -> Result<(), FoxyError> {
        Ok(block_on(self.core.keep_geo(&url, UnixSecs(now)))?)
    }

    /// Provider geo file URLs on the default files.
    pub fn geo_fallback(&self) -> Result<Vec<String>, FoxyError> {
        Ok(block_on(self.core.geo_fallback())?)
    }

    /// When the file `url` was last fetched or checked (unix seconds), for "Keep the files from <date>".
    pub fn geo_fetched_at(&self, url: String) -> Result<Option<i64>, FoxyError> {
        let records = block_on(self.core.assets())?;
        Ok(records.into_iter().find(|r| r.url.as_deref() == Some(&url)).and_then(|r| r.fetched_at))
    }

    /// Forgets unused assets (`Core::prune_assets`); delete the returned file names from the asset dir.
    pub fn prune_assets(&self) -> Result<Vec<String>, FoxyError> {
        Ok(block_on(self.core.prune_assets())?)
    }

    /// Converts one tag of a registered `.dat` to a sing-box `.srs`, registers it and returns its bytes (write them
    /// to `<asset dir>/<sha256>.srs`, the sha256 of the returned bytes).
    pub fn register_srs(&self, dat: Vec<u8>, kind: String, tag: String) -> Result<Vec<u8>, FoxyError> {
        let kind: foxy_core::assets::GeoKind = parse(&format!("\"{kind}\""))?;
        let (record, srs) = foxy_core::geo::srs_record(&dat, kind, &tag).map_err(|e| FoxyError::Core { detail: e.to_string() })?;
        block_on(self.core.register_asset(record))?;
        Ok(srs)
    }

    pub fn set_last_target(&self, target_json: String) -> Result<(), FoxyError> {
        Ok(block_on(self.core.set_last_target(parse(&target_json)?))?)
    }

    /// `Option<ConnectTarget>`.
    pub fn last_target(&self) -> Result<String, FoxyError> {
        json(&block_on(self.core.last_target())?)
    }

    /// Mirrors the runner's `SessionEvent` into core (connected server, `ServerRemoved` notices).
    pub fn report_session(&self, event_json: String) -> Result<(), FoxyError> {
        block_on(self.core.report_session(parse(&event_json)?));
        Ok(())
    }
}

/// The runner's session state machine (`session::Session`). Times are monotonic ms
/// (`SystemClock.elapsedRealtime`). Every call returns a `Step` as JSON:
/// `{"effects":[...],"next_wake":ms|null}`, effects being `{"Start":{"server","xray","sing_box","l3",
/// "network"}}`, `"StopEngines"`, `{"NeedAssets":[AssetRef]}` or `{"Emit":SessionEvent}`. Configs hold
/// credentials: keep them in memory.
#[derive(uniffi::Object)]
pub struct FoxySession {
    inner: Mutex<Session>,
}

#[uniffi::export]
impl FoxySession {
    /// `slots_json` is a `Slots`.
    #[uniffi::constructor]
    pub fn new(slots_json: String) -> Result<Arc<Self>, FoxyError> {
        let slots: Slots = parse(&slots_json)?;
        Ok(Arc::new(Self { inner: Mutex::new(Session::new(slots)) }))
    }

    pub fn start(&self, now: u64, plan_json: String) -> Result<String, FoxyError> {
        let plan: ConnectPlan = parse(&plan_json)?;
        self.handle(now, Input::Start(plan))
    }
    pub fn stop(&self, now: u64) -> Result<String, FoxyError> {
        self.handle(now, Input::Stop)
    }
    pub fn wake(&self, now: u64) -> Result<String, FoxyError> {
        self.handle(now, Input::Wake)
    }
    pub fn resumed(&self, now: u64) -> Result<String, FoxyError> {
        self.handle(now, Input::Resumed)
    }
    pub fn up(&self, now: u64) -> Result<String, FoxyError> {
        self.handle(now, Input::Fact(Fact::Up))
    }
    /// `kind` is a `FailKind` name (`"EngineStart"`, `"TunnelLost"`, ...). `detail` stays in the log.
    pub fn failed(&self, now: u64, kind: String, detail: String) -> Result<String, FoxyError> {
        let kind: FailKind = parse(&format!("\"{kind}\""))?;
        self.handle(now, Input::Fact(Fact::Failed { kind, detail }))
    }
    pub fn network_changed(&self, now: u64, slots_json: String) -> Result<String, FoxyError> {
        let slots: Slots = parse(&slots_json)?;
        self.handle(now, Input::Fact(Fact::NetworkChanged { slots }))
    }
    pub fn stats(&self, now: u64, up_bytes: u64, down_bytes: u64) -> Result<String, FoxyError> {
        self.handle(now, Input::Fact(Fact::Stats { up_bytes, down_bytes }))
    }
    pub fn asset_stored(&self, now: u64, asset_json: String) -> Result<String, FoxyError> {
        self.handle(now, Input::Fact(Fact::AssetStored(parse(&asset_json)?)))
    }
    pub fn asset_failed(&self, now: u64, asset_json: String) -> Result<String, FoxyError> {
        self.handle(now, Input::Fact(Fact::AssetFailed { asset: parse(&asset_json)? }))
    }
    /// A balancer health check's answer (`{"Probe": {url, timeout_ms}}`).
    pub fn probe_result(&self, now: u64, ok: bool) -> Result<String, FoxyError> {
        self.handle(now, Input::Fact(Fact::ProbeResult { ok }))
    }
    /// `SessionEvent`.
    pub fn status(&self, now: u64) -> Result<String, FoxyError> {
        json(&self.lock().status(MonoMs(now)))
    }
}

impl FoxySession {
    fn lock(&self) -> std::sync::MutexGuard<'_, Session> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn handle(&self, now: u64, input: Input) -> Result<String, FoxyError> {
        let step = self.lock().handle(MonoMs(now), input);
        json(&step_json(step))
    }
}

fn step_json(step: Step) -> serde_json::Value {
    use serde_json::json;
    let effects: Vec<serde_json::Value> = step
        .effects
        .into_iter()
        .filter_map(|e| match e {
            Effect::Start { server, generated } => Some(json!({"Start": {
                "server": server,
                "xray": generated.xray,
                "sing_box": generated.sing_box,
                "l3": generated.l3.map(|l| json!({"engine": l.engine, "config": l.config})),
                "network": generated.network,
            }})),
            Effect::StopEngines => Some(json!("StopEngines")),
            Effect::NeedAssets(a) => Some(json!({"NeedAssets": a})),
            Effect::Emit(ev) => Some(json!({"Emit": ev})),
            Effect::Probe { url, timeout_ms } => Some(json!({"Probe": {"url": url, "timeout_ms": timeout_ms}})),
            // Effects added to core later are skipped until the shell handles them.
            _ => None,
        })
        .collect();
    json!({"effects": effects, "next_wake": step.next_wake.map(|w| w.0)})
}


/// The Fluent catalog (`.ftl` text) for a locale, `None` when there is none.
#[uniffi::export]
pub fn catalog(locale: String) -> Option<String> {
    Core::catalog(&locale).map(str::to_owned)
}

/// An RFC 8484 query body for `name` (A, or AAAA when `ipv6`); `None` for a name DoH can't ask (`resolver::doh_query`).
#[uniffi::export]
pub fn doh_query(name: String, ipv6: bool) -> Option<Vec<u8>> {
    foxy_core::resolver::doh_query(&name, ipv6)
}

/// The addresses in a DoH answer; `None` for a malformed answer or an error (`resolver::doh_answers`).
#[uniffi::export]
pub fn doh_answers(msg: Vec<u8>) -> Option<Vec<String>> {
    foxy_core::resolver::doh_answers(&msg).map(|v| v.iter().map(ToString::to_string).collect())
}

/// Server host names the runner resolves before every attempt (`resolver::plan_hosts`); `plan_json` is a
/// `ConnectPlan`.
#[uniffi::export]
pub fn plan_hosts(plan_json: String) -> Result<Vec<String>, FoxyError> {
    let plan: ConnectPlan = parse(&plan_json)?;
    Ok(foxy_core::resolver::plan_hosts(&plan))
}

/// A short catalog date ("Dec 18"; Persian: Jalali with Persian digits).
#[uniffi::export]
pub fn short_date(locale: String, unix_secs: i64) -> String {
    foxy_core::i18n::short_date(&locale, unix_secs)
}

/// Numbers in the locale's digits (Persian digits, `.` kept).
#[uniffi::export]
pub fn localize_digits(locale: String, text: String) -> String {
    foxy_core::i18n::localize_digits(&locale, &text)
}

/// The engine versions core's configs target: (Xray, sing-box), for live info.
#[uniffi::export]
pub fn engine_versions() -> Vec<String> {
    vec![foxy_core::plan::XRAY_VERSION.into(), foxy_core::plan::SING_BOX_VERSION.into()]
}

/// A random UUID v4 from 16 bytes of OS randomness.
#[uniffi::export]
pub fn uuid_v4(random: Vec<u8>) -> Result<String, FoxyError> {
    let r: [u8; 16] = random.try_into().map_err(|_| FoxyError::BadInput { detail: "need 16 bytes".into() })?;
    Ok(foxy_core::keygen::uuid_v4(r))
}

/// An X25519 key pair (private, public; base64) from 32 bytes of OS randomness.
#[uniffi::export]
pub fn key_pair(random: Vec<u8>) -> Result<Vec<String>, FoxyError> {
    let r: [u8; 32] = random.try_into().map_err(|_| FoxyError::BadInput { detail: "need 32 bytes".into() })?;
    let (private, public) = foxy_core::keygen::key_pair(r);
    Ok(vec![private, public])
}

/// The X25519 public key of a base64 private key.
#[uniffi::export]
pub fn public_key(private_b64: String) -> Option<String> {
    foxy_core::keygen::public_key(&private_b64)
}

/// A payload split into multi-part Foxy QR codes (empty when it fits none); one part per code.
#[uniffi::export]
pub fn qr_parts(payload: String) -> Vec<String> {
    foxy_core::share::qr_parts(&payload)
}

/// The text with every secret masked (previews while secrets are hidden).
#[uniffi::export]
pub fn mask_secrets(text: String, secrets: Vec<String>) -> String {
    foxy_core::share::mask(&text, &secrets)
}

/// An engine/runner log line made safe to show or export: URL userinfo, secrets, UUIDs, key-like runs and the
/// given hosts are redacted.
#[uniffi::export]
pub fn redact_log(line: String, hosts: Vec<String>) -> String {
    let hosts: Vec<&str> = hosts.iter().map(String::as_str).collect();
    foxy_core::logs::redact(&line, &hosts)
}

/// The level of a log line (`Error`, `Warn`, `Info`, `Debug`, `Trace`).
#[uniffi::export]
pub fn log_level(line: String) -> String {
    serde_json::to_value(foxy_core::logs::level(&line)).ok().and_then(|v| v.as_str().map(str::to_owned)).unwrap_or_default()
}

/// What a mobile runner needs to start WireGuard / AmneziaWG on a VPN-service TUN (what a desktop
/// runner builds for wireguard-nt): amneziawg-go's UAPI text, the interface addresses, DNS servers and MTU.
#[derive(uniffi::Record)]
pub struct WgRunner {
    pub uapi: String,
    pub addresses: Vec<String>,
    pub dns: Vec<String>,
    pub mtu: u16,
}

/// AmneziaWG interface keys passed through to amneziawg-go.
const AWG_KEYS: [&str; 16] = ["jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5"];

/// Builds [`WgRunner`] from core's generated wg-quick text (`L3Config.config`; endpoints are already pinned to
/// IP addresses). UAPI is `key=value` lines: control characters in any value are refused (trust boundary).
#[uniffi::export]
pub fn wg_runner(conf: String) -> Result<WgRunner, FoxyError> {
    use base64::Engine as _;
    let bad = |m: &str| FoxyError::BadInput { detail: m.to_string() };
    let mut extra = Vec::new();
    let wg = foxy_wireguard::conf::parse_with(&conf, Some(&mut extra)).ok_or_else(|| bad("not a WireGuard config"))?
        .map_err(|e| bad(&e.to_string()))?;
    let hex = |k: &str| -> Result<String, FoxyError> {
        let b = base64::engine::general_purpose::STANDARD.decode(k.trim()).map_err(|_| bad("bad key"))?;
        if b.len() != 32 { return Err(bad("bad key length")); }
        Ok(b.iter().map(|x| format!("{x:02x}")).collect())
    };
    let mut s = format!("private_key={}\n", hex(&wg.private_key)?);
    for (k, v) in extra.iter().map(|(k, v)| (k.to_ascii_lowercase(), v.trim().to_string())) {
        if !AWG_KEYS.contains(&k.as_str()) { continue; }
        if v.is_empty() || v.chars().any(char::is_control) { return Err(bad("bad AmneziaWG value")); }
        // amneziawg-go wants positive junk values; 0 means none, which is leaving them out
        if matches!(k.as_str(), "jc" | "jmin" | "jmax") && v == "0" { continue; }
        s += &format!("{k}={v}\n");
    }
    s += "replace_peers=true\n";
    for p in &wg.peers {
        s += &format!("public_key={}\n", hex(&p.public_key)?);
        if !p.preshared_key.is_empty() { s += &format!("preshared_key={}\n", hex(&p.preshared_key)?); }
        let ip: std::net::IpAddr = p.host.parse().map_err(|_| bad("endpoint is not an IP address (resolve and pin first)"))?;
        s += &match ip { std::net::IpAddr::V4(v) => format!("endpoint={v}:{}\n", p.port), std::net::IpAddr::V6(v) => format!("endpoint=[{v}]:{}\n", p.port) };
        if let Some(k) = p.keepalive.filter(|k| *k > 0) { s += &format!("persistent_keepalive_interval={k}\n"); }
        s += "replace_allowed_ips=true\n";
        for a in &p.allowed_ips {
            if a.chars().any(char::is_control) { return Err(bad("bad allowed IP")); }
            s += &format!("allowed_ip={}\n", a.trim());
        }
    }
    Ok(WgRunner { uapi: s, addresses: wg.addresses, dns: wg.dns, mtu: wg.mtu.unwrap_or(1280) })
}

/// Ping, jitter and throughput from the samples (`SpeedSamples` JSON in, `SpeedResult` JSON out).
#[uniffi::export]
pub fn speed_summarise(samples_json: String) -> Result<String, FoxyError> {
    json(&foxy_core::speedtest::summarise(&parse(&samples_json)?))
}

/// Whether a locale is written right to left.
#[uniffi::export]
pub fn is_rtl(locale: String) -> bool {
    foxy_core::i18n::is_rtl(&locale)
}

/// The error card's heading (a Fluent id) for a failure's reason id.
#[uniffi::export]
pub fn error_heading(reason_id: String) -> String {
    foxy_core::session::error_heading(&reason_id).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Quiet;
    impl EventListener for Quiet {
        fn on_event(&self, _: String) {}
    }

    #[test]
    fn opens_and_answers_json() {
        let dir = std::env::temp_dir().join(format!("foxy-ffi-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let caps = r#"{"engines":["Xray"],"traffic_modes":["Tun"],"latency":[],"per_app_routing":false,"kill_switch":false}"#;
        let core = FoxyCore::open(dir.to_string_lossy().into(), caps.into(), Arc::new(Quiet)).unwrap();
        let groups: serde_json::Value = serde_json::from_str(&core.groups().unwrap()).unwrap();
        assert_eq!(groups.as_array().unwrap().len(), 1, "a fresh store holds My servers only");
        assert!(matches!(FoxyCore::open(dir.to_string_lossy().into(), "{}".into(), Arc::new(Quiet)), Err(FoxyError::BadInput { .. })));
        // A VLESS-XHTTP server (Xray only) runs through the session to a Start (Android TUN mode).
        let out: serde_json::Value = serde_json::from_str(
            &core.import_text("vless://00000000-0000-4000-8000-000000000000@example.com:443?security=tls&type=xhttp#t".into(), 1).unwrap(),
        ).unwrap();
        let servers: serde_json::Value = serde_json::from_str(&core.servers(1).unwrap()).unwrap();
        let id = &servers[0]["id"];
        assert!(!id.is_null(), "imported: {out}");
        let plan = core.connect_plan(format!(r#"{{"Server":{id}}}"#)).unwrap();
        let slots = r#"{"physical_if":null,"tunnel_if":null,"tun_fd":3,"asset_dir":"/a","l3_bridge":{"port":10900,"user":"u","pass":"p"},"server_ips":{"example.com":["192.0.2.1"]}}"#;
        let s = FoxySession::new(slots.into()).unwrap();
        let step: serde_json::Value = serde_json::from_str(&s.start(0, plan).unwrap()).unwrap();
        let start = step["effects"].as_array().unwrap().iter().find_map(|e| e.get("Start")).unwrap_or_else(|| panic!("{step}"));
        // Engine per server: Xray runs its own TUN (the app hands it the VpnService fd); no sing-box in front.
        assert!(start["xray"].is_string() && start["sing_box"].is_null(), "{step}");
        let x: serde_json::Value = serde_json::from_str(start["xray"].as_str().unwrap()).unwrap();
        assert_eq!(x["inbounds"][0]["protocol"], "tun");
        assert_eq!(x["inbounds"][0]["settings"]["mtu"], 1500);
        assert!(x["inbounds"][0]["settings"].get("autoSystemRoutingTable").is_none(), "the OS owns routes on mobile");
        assert!(FoxySession::new("{}".into()).is_err());
        let conf = format!("[Interface]\nPrivateKey = {k}\nAddress = 10.0.0.2/32\nDNS = 1.1.1.1\nJc = 4\nJmin = 0\n[Peer]\nPublicKey = {k}\nEndpoint = 192.0.2.1:51820\nAllowedIPs = 0.0.0.0/0\n", k = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=");
        let r = wg_runner(conf).unwrap();
        assert!(r.uapi.starts_with(&format!("private_key={}\njc=4\nreplace_peers=true\n", "07".repeat(32))), "{}", r.uapi);
        assert!(r.uapi.contains("endpoint=192.0.2.1:51820\nreplace_allowed_ips=true\nallowed_ip=0.0.0.0/0\n"));
        assert_eq!(r.addresses, vec!["10.0.0.2/32".to_string()]);
        drop(core);
        let _ = std::fs::remove_dir_all(dir);
    }
}

// ---- receive from another device / send to a device (share::receive) ----

use foxy_core::share::receive as rx;

fn bytes<const N: usize>(v: Vec<u8>) -> Result<[u8; N], FoxyError> {
    v.try_into().map_err(|_| FoxyError::BadInput { detail: format!("need {N} random bytes") })
}

fn peer_ip(peer: &str) -> std::net::IpAddr {
    // one that doesn't parse is refused (0.0.0.0 isn't local)
    peer.trim_start_matches('/').split('%').next().unwrap_or("").parse().unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))
}

/// One "Receive from another device" session. The shell owns the sockets: a TCP listener (it reads each
/// connection until [`share_request_complete`], hands the bytes to `handle` and writes the reply back) and a UDP
/// socket on [`share_discovery_port`] whose datagrams go to `answer`.
#[derive(uniffi::Object)]
pub struct ShareReceiver {
    inner: Mutex<rx::Receiver>,
}

#[derive(uniffi::Record)]
pub struct ReceiveReply {
    pub response: Vec<u8>,
    /// The text that arrived: hand it to the Add flow's preview, never save it directly.
    pub received: Option<String>,
    /// The code is dead: close the server.
    pub closed: bool,
}

#[uniffi::export]
impl ShareReceiver {
    /// `random`: 8 bytes of OS randomness (the code).
    #[uniffi::constructor]
    pub fn new(random: Vec<u8>, now_ms: i64) -> Result<Arc<Self>, FoxyError> {
        Ok(Arc::new(Self { inner: Mutex::new(rx::Receiver::new(bytes(random)?, now_ms)) }))
    }
    /// The QR code's text for a server listening on `host:port`.
    pub fn qr(&self, host: String, port: u16) -> String {
        self.lock().qr(&host, port)
    }
    /// The code as shown, "4821 0937" (localise the digits).
    pub fn shown(&self) -> String {
        self.lock().shown()
    }
    pub fn expires_ms(&self) -> i64 {
        self.lock().expires_ms()
    }
    /// The datagram to send back to `peer` for a discovery datagram, if any. `port`: the TCP listener's.
    pub fn answer(&self, datagram: Vec<u8>, peer: String, port: u16, now_ms: i64) -> Option<Vec<u8>> {
        self.lock().answer(&datagram, peer_ip(&peer), port, now_ms)
    }
    /// `peer` is the connection's remote address (`"192.168.1.7"`, `"fe80::1"`). `random`: 64 bytes of OS
    /// randomness, fresh for every request.
    pub fn handle(&self, request: Vec<u8>, peer: String, now_ms: i64, random: Vec<u8>) -> Result<ReceiveReply, FoxyError> {
        let r = self.lock().handle(&request, peer_ip(&peer), now_ms, bytes(random)?);
        Ok(ReceiveReply { response: r.response, received: r.received, closed: r.closed })
    }
}

impl ShareReceiver {
    fn lock(&self) -> std::sync::MutexGuard<'_, rx::Receiver> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Whether a connection's bytes so far are a whole request or response (or enough to refuse one).
#[uniffi::export]
pub fn share_request_complete(buf: Vec<u8>) -> bool {
    rx::complete(&buf)
}

/// The UDP port receivers listen on, and the datagram senders broadcast to it.
#[uniffi::export]
pub fn share_discovery_port() -> u16 {
    rx::DISCOVERY_PORT
}

#[uniffi::export]
pub fn share_probe() -> Vec<u8> {
    rx::PROBE.to_vec()
}

/// How many discovered receivers a sender tries per typed code.
#[uniffi::export]
pub fn share_max_responders() -> u32 {
    rx::MAX_RESPONDERS as u32
}

/// The receiver's TCP port in a discovery answer.
#[uniffi::export]
pub fn share_answered_port(datagram: Vec<u8>) -> Option<u16> {
    rx::answered_port(&datagram)
}

/// Whether `text` is short enough to send (a receiver refuses a longer one): check before sending.
#[uniffi::export]
pub fn share_fits(text: String) -> bool {
    rx::fits(&text)
}

/// A typed code as 8 ASCII digits (Persian and Arabic digits, spaces and dashes accepted), or `None`.
#[uniffi::export]
pub fn share_code(typed: String) -> Option<String> {
    rx::normalize(&typed)
}

#[derive(uniffi::Record)]
pub struct ShareScanned {
    pub host: String,
    pub port: u16,
    pub code: String,
}

/// The receiver behind a scanned QR text, or `None` when it isn't a Foxy receive code on the LAN.
#[uniffi::export]
pub fn share_scanned(text: String) -> Option<ShareScanned> {
    rx::scanned(&text).map(|s| ShareScanned { host: s.host, port: s.port, code: s.code })
}

/// One send attempt to one receiver: write `first`, read the reply; write `seal(reply)`, read the reply; then
/// `done(reply)` says whether that receiver took it (only one that knew the code can say so).
#[derive(uniffi::Object)]
pub struct ShareSend {
    inner: Mutex<rx::Send>,
    first: Vec<u8>,
}

#[uniffi::export]
impl ShareSend {
    /// `code`: typed or scanned; `random`: 64 bytes of OS randomness. Fails when the code isn't 8 digits.
    #[uniffi::constructor]
    pub fn new(code: String, random: Vec<u8>) -> Result<Arc<Self>, FoxyError> {
        let (s, first) = rx::Send::start(&code, bytes(random)?).ok_or_else(|| FoxyError::BadInput { detail: "not an 8-digit code".into() })?;
        Ok(Arc::new(Self { inner: Mutex::new(s), first }))
    }
    pub fn first(&self) -> Vec<u8> {
        self.first.clone()
    }
    /// The second request, or `None` when `reply` isn't a receiver's (try the next one).
    pub fn seal(&self, reply: Vec<u8>, text: String) -> Option<Vec<u8>> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).seal(&reply, &text)
    }
    pub fn done(&self, reply: Vec<u8>) -> bool {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).done(&reply)
    }
}
