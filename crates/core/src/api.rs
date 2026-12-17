//! The UI-side API. Every method is async so no UI thread waits on core; they run synchronously inside
//! (SQLite is fast and local), so call them from a background executor.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};

use foxy_module::{Export, ExportKind, FieldIssue, FormSchema, ModuleCaps, ProtocolModule};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::assets::{
    AssetFormat, AssetRecord, AssetRole, GeoAssets, GeoKind, MissingAsset, SrsAsset,
};
use crate::caps::{CapReport, PlatformCaps, ignored_mode, intersect};
use crate::error::{CoreError, Result};
use crate::events::{Event, EventSink, Notice};
use crate::generate::{self, ProbeConfig};
use crate::import::{self, ImportOutcome};
use crate::io_spec::{self, HttpRequest, HttpResponse, IoResult, IoSpec, LogoRequest};
use crate::meta;
use crate::model::{
    AutoGroup, FetchVia, Group, GroupId, GroupKind, GroupServers, MY_SERVERS, ModuleData, Server, ServerDraft,
    ServerId, Subscription, UnixSecs,
};
use crate::plan::{ChainHop, ConnectPlan, DIALER_DEPTH, PlanServer, PlanSettings};
use crate::registry;
use crate::session::{SessionEvent, SessionState};
use crate::settings::{GlobalSettings, Overrides, Resolved, Scope, Scoped, resolve};
use crate::store::Store;

/// Retry a failed or unanswered subscription fetch after this long.
const RETRY_SECS: i64 = 15 * 60;
/// Most failover candidates carried in a plan.
const FAILOVER_MAX: usize = 4;
/// Largest asset download.
pub const ASSET_MAX_BYTES: u64 = 64 * 1024 * 1024;

pub struct CoreConfig {
    /// Where core keeps `foxy.db`.
    pub data_dir: PathBuf,
    pub platform: PlatformCaps,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DraftFailure {
    /// Catalog id of the explanation.
    pub message: &'static str,
    /// The form section to offer opening ("Open Reality settings"), when one is likely at fault.
    pub section: Option<&'static str>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProtocolInfo {
    pub id: &'static str,
    /// Fluent id.
    pub label: &'static str,
    pub caps: ModuleCaps,
}

/// A remote rule set's last check ([`Core::record_rule_set`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSetInfo {
    pub fetched_at: i64,
    /// Rules in the file (sing-box headless rules).
    pub rules: usize,
    pub size: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConnectTarget {
    Server(ServerId),
    /// The group's lowest-latency server.
    Auto(GroupId),
    /// The lowest-latency server overall.
    AutoAll,
}

pub struct Core {
    store: Mutex<Store>,
    sink: Arc<dyn EventSink>,
    platform: PlatformCaps,
    latency: Mutex<HashMap<ServerId, Option<u32>>>,
    /// Asset URL -> last fetch attempt (in memory: a restart simply retries).
    asset_attempts: Mutex<HashMap<String, UnixSecs>>,
    /// The server the runner last reported Connected (from `report_session`).
    connected: Mutex<Option<ServerId>>,
    /// The USUB login in progress (one at a time; in memory, so a restart starts over).
    login: Mutex<LoginFlow>,
}

/// The steps of a login so far (§10).
#[derive(Default)]
struct LoginFlow {
    /// (login URL, the issuer it must name, a `usub://login` link's key, the group being logged in again).
    start: Option<(String, String, Option<String>, Option<GroupId>)>,
    meta: Option<crate::usub::login::Metadata>,
    pending: Option<crate::usub::login::Pending>,
    tokens: Option<crate::usub::login::Login>,
    /// The new login's revocation after a failed `login_finish`.
    abort: Option<HttpRequest>,
}

/// What the user sees before the browser opens (§8.8): the host in full (and its `xn--` form) and, with a key in
/// the link, the key's fingerprint.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct LoginPrompt {
    pub host: String,
    pub key_fingerprint: Option<String>,
}

impl Core {
    pub fn open(config: CoreConfig, sink: Arc<dyn EventSink>) -> Result<Self> {
        let store = Store::open(&config.data_dir.join("foxy.db"))?;
        Ok(Self::with_store(store, config.platform, sink))
    }

    /// An in-memory database (tests, previews).
    pub fn in_memory(platform: PlatformCaps, sink: Arc<dyn EventSink>) -> Result<Self> {
        Ok(Self::with_store(Store::open_in_memory()?, platform, sink))
    }

    fn with_store(store: Store, platform: PlatformCaps, sink: Arc<dyn EventSink>) -> Self {
        Self {
            store: Mutex::new(store),
            sink,
            platform,
            latency: Mutex::new(HashMap::new()),
            asset_attempts: Mutex::new(HashMap::new()),
            connected: Mutex::new(None),
            login: Mutex::new(LoginFlow::default()),
        }
    }

    fn db(&self) -> MutexGuard<'_, Store> {
        self.store.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn emit(&self, e: Event) {
        self.sink.emit(e);
    }

    // ---- protocols and forms ----

    pub async fn protocols(&self) -> Vec<ProtocolInfo> {
        registry::modules()
            .iter()
            .map(|m| ProtocolInfo {
                id: m.id(),
                label: m.label(),
                caps: m.capabilities(),
            })
            .collect()
    }

    pub async fn form(&self, protocol: &str) -> Result<FormSchema> {
        Ok(module(protocol)?.form())
    }

    /// Cross-field validation (on blur and on save).
    pub async fn validate(&self, protocol: &str, data: &Value) -> Result<Vec<FieldIssue>> {
        Ok(module(protocol)?.validate(data))
    }

    /// The Fluent catalog for a locale.
    pub fn catalog(locale: &str) -> Option<&'static str> {
        crate::i18n::catalog(locale)
    }

    // ---- groups ----

    /// Every group. A login subscription's tokens are blanked: they never leave core (§8.8).
    pub async fn groups(&self) -> Result<Vec<Group>> {
        let mut groups = self.db().groups()?;
        for g in &mut groups {
            if let GroupKind::Subscription(s) = &mut g.kind
                && let Some(l) = s.login.as_mut()
            {
                l.access_token.clear();
                l.refresh_token = l.refresh_token.as_ref().map(|_| String::new());
            }
        }
        Ok(groups)
    }

    pub async fn create_group(&self, name: &str) -> Result<GroupId> {
        let id = self.db().insert_group(name, None)?;
        self.emit(Event::GroupsChanged);
        Ok(id)
    }

    pub async fn rename_group(&self, id: GroupId, name: &str) -> Result<()> {
        let db = self.db();
        let mut g = db.group(id)?;
        g.name = name.to_string();
        db.update_group(&g)?;
        drop(db);
        self.emit(Event::GroupsChanged);
        Ok(())
    }

    /// Deletes a group. A subscription's servers always go with it; a user group's go to "My servers" with
    /// [`GroupServers::MoveToMine`].
    pub async fn delete_group(&self, id: GroupId, servers: GroupServers) -> Result<()> {
        let mut db = self.db();
        let keep = servers == GroupServers::MoveToMine && db.group(id)?.kind == GroupKind::User;
        db.delete_group(id, keep)?;
        drop(db);
        self.emit(Event::GroupsChanged);
        if keep {
            self.emit(Event::ServersChanged(MY_SERVERS));
        }
        Ok(())
    }

    /// The group's Auto pseudo-server settings.
    pub async fn set_group_auto(&self, id: GroupId, auto: AutoGroup) -> Result<()> {
        let db = self.db();
        let mut g = db.group(id)?;
        g.auto = auto;
        db.update_group(&g)?;
        drop(db);
        self.emit(Event::GroupsChanged);
        Ok(())
    }

    /// Moves a user server to another user group (subscription groups hold only their provider's servers).
    pub async fn move_server(&self, id: ServerId, to: GroupId) -> Result<()> {
        let db = self.db();
        let from = db.server(id)?.group;
        user_group(&db, from)?;
        user_group(&db, to)?;
        if from != to {
            db.move_server(id, to)?;
        }
        drop(db);
        self.emit(Event::ServersChanged(from));
        self.emit(Event::ServersChanged(to));
        Ok(())
    }

    /// A user group's server order ("Provider order" in the server sheet). Unlisted servers follow, in order.
    pub async fn reorder_servers(&self, group: GroupId, order: &[ServerId]) -> Result<()> {
        let mut db = self.db();
        user_group(&db, group)?;
        db.reorder_servers(group, order)?;
        drop(db);
        self.emit(Event::ServersChanged(group));
        Ok(())
    }

    /// The best server of `group` by the last measured latencies, and whether Auto should switch to it from
    /// `current`: only when it's faster by at least the group's `switch_ms` (or `current` has no result).
    pub async fn auto_pick(&self, group: GroupId, current: Option<ServerId>) -> Result<Option<ServerId>> {
        let db = self.db();
        let g = db.group(group)?;
        let servers = db.servers(group)?;
        drop(db);
        let lat = self.latency.lock().unwrap_or_else(|e| e.into_inner());
        let ms = |id: ServerId| lat.get(&id).copied().flatten();
        let best = servers.iter().filter(|s| !s.inert).filter_map(|s| ms(s.id).map(|m| (m, s.id))).min();
        Ok(match (best, current.and_then(|c| ms(c).map(|m| (m, c)))) {
            (None, _) => None,
            (Some((_, b)), Some((_, c))) if b == c => None,
            (Some((bm, b)), Some((cm, _))) => (cm.saturating_sub(bm) >= g.auto.switch_ms).then_some(b),
            (Some((_, b)), None) => Some(b),
        })
    }

    pub async fn set_group_overrides(&self, id: GroupId, overrides: Overrides) -> Result<()> {
        let db = self.db();
        let mut g = db.group(id)?;
        g.overrides = overrides;
        db.update_group(&g)?;
        drop(db);
        self.emit(Event::GroupsChanged);
        self.ask_l3_routing();
        Ok(())
    }

    // ---- subscriptions ----

    /// The request for a subscription URL (Add flow preview). Only `https://` is accepted.
    pub async fn subscription_request(&self, url: &str) -> Result<HttpRequest> {
        let lang = self.db().settings()?.language;
        let mut r = request(url, None, &lang)?;
        // Limitation: the first import always asks for a `.sig` (the body's keys aren't known before it arrives);
        // later fetches only when a key is pinned or the body listed keys (§8.2)
        r.signature_file = Some(sig_url(url));
        Ok(r)
    }

    /// Parses a fetched subscription for the Add preview; nothing is stored. A signed USUB body pins its keys
    /// (trust on first use, `ImportOutcome::usub.pinned_keys`).
    pub async fn preview_subscription(&self, response: &HttpResponse) -> Result<ImportOutcome> {
        refuse_status(response)?;
        read_body(None, response, None)
    }

    /// [`Core::preview_subscription`] for a `usub://import` link with `key` (§6.8): only a body signed by that key
    /// is accepted, and it pins the body's keys (or the link's key).
    pub async fn preview_subscription_keyed(&self, response: &HttpResponse, key: Option<&str>) -> Result<ImportOutcome> {
        refuse_status(response)?;
        let Some(key) = key else { return read_body(None, response, None) };
        let mut o = import::parse(&response.body, meta::from_headers(&response.headers))?;
        let st = o
            .usub
            .as_mut()
            .ok_or_else(|| import::ImportError::Usub("the link has a key: only a signed USUB body is accepted".into()))?;
        let keys = st.body_keys.take();
        crate::usub::sign::check_link_key(st, &response.body, &response.headers, keys.as_deref(), key)
            .map_err(|e| import::ImportError::Usub(e.0))?;
        // like any first pin, this body's moves, backups and login URL don't count yet
        st.moved_to = None;
        st.backups.clear();
        st.login_url = None;
        Ok(o)
    }

    /// [`Core::add_subscription`] for a `usub://import` link with `key`.
    pub async fn add_subscription_keyed(
        &self,
        url: &str,
        name: &str,
        response: &HttpResponse,
        now: UnixSecs,
        key: Option<&str>,
    ) -> Result<GroupId> {
        let outcome = self.preview_subscription_keyed(response, key).await?;
        self.add_outcome(url, name, response, outcome, now)
    }

    /// Creates a subscription group from an already fetched response (the one the preview showed).
    pub async fn add_subscription(
        &self,
        url: &str,
        name: &str,
        response: &HttpResponse,
        now: UnixSecs,
    ) -> Result<GroupId> {
        let outcome = self.preview_subscription(response).await?;
        self.add_outcome(url, name, response, outcome, now)
    }

    /// Stores a previewed subscription as a new group.
    fn add_outcome(&self, url: &str, name: &str, response: &HttpResponse, outcome: ImportOutcome, now: UnixSecs) -> Result<GroupId> {
        request(url, None, "")?;
        let mut db = self.db();
        let id = db.insert_group(
            name,
            Some(&Subscription {
                url: url.to_string(),
                // the add is the first refresh: its logo may follow
                logo_due: true,
                ..Default::default()
            }),
        )?;
        apply_subscription(&mut db, id, &outcome, etag(&response.headers), now)?;
        drop(db);
        self.emit(Event::GroupsChanged);
        self.emit(Event::ServersChanged(id));
        self.notify_import(&outcome);
        self.ask_l3_routing();
        Ok(id)
    }

    // ---- USUB login (§10): metadata, browser, callback, tokens, first fetch ----

    fn flow(&self) -> MutexGuard<'_, LoginFlow> {
        self.login.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Step 1: the metadata fetch for what the user gave (a provider address, a login URL or a `usub://login`
    /// link). `again`: the subscription being logged in again (its stored login URL is used when `input` is empty).
    pub async fn login_request(&self, input: &str, again: Option<GroupId>) -> Result<HttpRequest> {
        let link = import::deep_link(input).filter(|l| l.login);
        let stored = match again {
            Some(g) => match db_login(&self.db(), g)? {
                (Some(l), u) => Some(u.and_then(|u| u.login_url).unwrap_or(l.login_url)),
                (None, u) => u.and_then(|u| u.login_url),
            },
            None => None,
        };
        let text = link.as_ref().map(|l| l.url.clone()).or(stored.filter(|_| input.trim().is_empty())).unwrap_or_else(|| input.to_string());
        let (login_url, issuer) = crate::usub::login::login_url(&text).map_err(|e| import::ImportError::Usub(e.0))?;
        *self.flow() = LoginFlow { start: Some((login_url.clone(), issuer, link.and_then(|l| l.key), again)), ..Default::default() };
        Ok(crate::usub::login::get(&login_url))
    }

    /// Step 2: the metadata answer, checked (one origin, the issuer, S256); what to show before the browser.
    pub async fn login_metadata(&self, response: &HttpResponse) -> Result<LoginPrompt> {
        let mut f = self.flow();
        let (login_url, issuer, key, _) = f.start.clone().ok_or(CoreError::ReadOnly("no login in progress"))?;
        let m = crate::usub::login::metadata(&login_url, &issuer, response).map_err(|e| import::ImportError::Usub(e.0))?;
        let prompt = LoginPrompt { host: m.host(), key_fingerprint: key.as_deref().map(crate::usub::sign::fingerprint) };
        f.meta = Some(m);
        Ok(prompt)
    }

    /// Step 3, after the user chose to log in at the host shown: the page the system browser opens. `random`: 64
    /// fresh random bytes; `redirect_uri`: the platform's loopback (`http://127.0.0.1:<port>/…`) or private-use
    /// scheme (`net.foxynet.foxy:/…`); `label`: what the user typed for this login, or empty.
    pub async fn login_authorize(&self, client_id: &str, redirect_uri: &str, random: &[u8], label: &str) -> Result<String> {
        let mut f = self.flow();
        let meta = f.meta.clone().ok_or(CoreError::ReadOnly("the login metadata isn't checked yet"))?;
        let random: &[u8; 64] = random.try_into().map_err(|_| CoreError::Invalid(vec![FieldIssue::new("random", "error-data")]))?;
        let key = f.start.as_ref().and_then(|s| s.2.clone());
        let p = crate::usub::login::Pending::new(meta, client_id, redirect_uri, random, key, label).map_err(|e| import::ImportError::Usub(e.0))?;
        let url = p.authorize_url();
        f.pending = Some(p);
        Ok(url)
    }

    /// Step 4: the browser came back to the redirect URI. A callback whose `state` or `iss` doesn't match is an
    /// error (and is ignored); otherwise the token request.
    pub async fn login_callback(&self, callback_url: &str) -> Result<HttpRequest> {
        let f = self.flow();
        let p = f.pending.as_ref().ok_or(CoreError::ReadOnly("no login in progress"))?;
        Ok(p.callback(callback_url).map_err(|e| import::ImportError::Usub(e.0))?)
    }

    /// Step 5: the token answer; returns the first subscription fetch (with the token, without an ETag).
    pub async fn login_token(&self, response: &HttpResponse, now: UnixSecs) -> Result<HttpRequest> {
        let mut f = self.flow();
        let p = f.pending.clone().ok_or(CoreError::ReadOnly("no login in progress"))?;
        if f.tokens.is_some() {
            return Err(CoreError::ReadOnly("this login already has its token"));
        }
        let crate::usub::login::TokenAnswer::Tokens { access, refresh, expires_in } = crate::usub::login::token_answer(response) else {
            return Err(import::ImportError::Usub("the provider didn't give a token".into()).into());
        };
        let login = crate::usub::login::Login::from_pending(&p, access, refresh, expires_in, now);
        let mut r = request(&p.meta.subscription_url, None, &self.db().settings()?.language)?;
        login.authorize(&mut r);
        r.signature_file = Some(sig_url(&p.meta.subscription_url));
        f.tokens = Some(login);
        Ok(r)
    }

    /// Step 6: the first body. A new subscription (`name`) or, when logging in again, the same group: its pins
    /// must hold (§8.2); a different id on an unpinned subscription is refused here (ask the user, then delete and
    /// add). Nothing is saved when this fails; send `logout_request` then (§10.4).
    pub async fn login_finish(&self, name: &str, response: &HttpResponse, now: UnixSecs) -> Result<GroupId> {
        let (p, login, again) = {
            let mut f = self.flow();
            let again = f.start.as_ref().and_then(|s| s.3);
            (f.pending.take().ok_or(CoreError::ReadOnly("no login in progress"))?, f.tokens.take().ok_or(CoreError::ReadOnly("no token yet"))?, again)
        };
        *self.flow() = LoginFlow::default();
        let url = p.meta.subscription_url.clone();
        let result = self.login_apply(name, response, now, &p, &login, again).await;
        if result.is_err() {
            // nothing saved: this login's own tokens are revoked (`login_abort_request`), the old login untouched
            self.flow().abort = Some(login.logout_request(&url));
        }
        result
    }

    /// After a failed `login_finish`: the DELETE that ends the new login at the provider (send once, best effort).
    pub async fn login_abort_request(&self) -> Option<HttpRequest> {
        self.flow().abort.take()
    }

    async fn login_apply(
        &self,
        name: &str,
        response: &HttpResponse,
        now: UnixSecs,
        p: &crate::usub::login::Pending,
        login: &crate::usub::login::Login,
        again: Option<GroupId>,
    ) -> Result<GroupId> {
        let url = p.meta.subscription_url.clone();
        let Some(g) = again else {
            let outcome = self.preview_subscription_keyed(response, p.key.as_deref()).await?;
            let id = self.add_outcome(&url, name, response, outcome, now)?;
            self.with_subscription(id, |s| s.login = Some(login.clone()))?;
            return Ok(id);
        };
        refuse_status(response)?;
        let (old_login, prev) = db_login(&self.db(), g)?;
        // logging in again stays with the same provider (§10.6)
        let old_origin = old_login.as_ref().map(|l| crate::usub::login::origin(&l.issuer));
        if old_origin.is_some_and(|o| o != crate::usub::login::origin(&p.meta.issuer)) {
            return Err(import::ImportError::Usub("this login is for another provider".into()).into());
        }
        let mut o = match &p.key {
            Some(k) if prev.as_ref().is_none_or(|u| u.pinned_keys.is_empty()) => self.preview_subscription_keyed(response, Some(k)).await?,
            _ => read_body(prev.as_ref(), response, None)?,
        };
        let new_id = o.usub.as_ref().map(|u| u.id.clone());
        if prev.as_ref().is_some_and(|p| !p.id.is_empty() && new_id.as_deref() != Some(p.id.as_str())) {
            return Err(import::ImportError::Usub("this login is for another account".into()).into());
        }
        if let (Some(u), Some(p)) = (o.usub.as_mut(), &prev) {
            // keep the undo and backup bookkeeping of the subscription
            u.moved_from = p.moved_from.clone();
        }
        let mut db = self.db();
        self.with_subscription_db(&db, g, |s| {
            s.url = url.clone();
            s.etag = None;
            s.login = Some(login.clone());
        })?;
        apply_subscription(&mut db, g, &o, etag(&response.headers), now)?;
        drop(db);
        self.emit(Event::GroupsChanged);
        self.emit(Event::ServersChanged(g));
        Ok(g)
    }

    /// Logout (§10.7): the request to send once (best effort), and the tokens are forgotten now. `None` when the
    /// subscription has no login.
    pub async fn logout_request(&self, group: GroupId) -> Result<Option<HttpRequest>> {
        let r = self.with_subscription(group, |s| {
            let l = s.login.as_mut()?;
            let r = (!l.access_token.is_empty()).then(|| l.logout_request(&s.url));
            l.end();
            r
        })?;
        self.emit(Event::GroupsChanged);
        Ok(r)
    }

    /// Right after a refresh that succeeded: the logo fetches due (USUB §4.9), usually none. Run each the subscription's
    /// way ("Fetch through"), without cookies, and give the answer to `report_logo`. Asked once per refresh.
    pub async fn logo_requests(&self, group: GroupId, now: UnixSecs) -> Result<Vec<LogoRequest>> {
        use crate::usub::logo::{LogoKind, MAX_BYTES, https_host};
        let s = self.with_subscription(group, |s| {
            let due = std::mem::take(&mut s.logo_due);
            due.then(|| s.clone())
        })?;
        let Some(s) = s else { return Ok(Vec::new()) };
        let Some(host) = https_host(&s.url) else { return Ok(Vec::new()) };
        let db = self.db();
        let req = |url: &str, etag: Option<&str>| HttpRequest {
            url: url.to_string(),
            headers: etag.map(|e| ("If-None-Match".to_string(), e.to_string())).into_iter().collect(),
            user_agent: io_spec::user_agent(),
            timeout_ms: io_spec::SUBSCRIPTION_TIMEOUT_MS,
            max_bytes: MAX_BYTES,
            via: s.fetch_via,
            signature_file: None,
            method: String::new(),
            body: None,
            no_redirects: true,
        };
        // on exactly the subscription's host; a file that failed isn't fetched again until the provider changes it
        let usable = |l: &Option<crate::model::Logo>| {
            l.clone().filter(|l| https_host(&l.url).as_deref() == Some(host.as_str()) && s.logo_failed.as_deref() != Some(l.sha256.as_str()))
        };
        let mut out = Vec::new();
        for (kind, dark, l) in [(LogoKind::Light, false, &s.meta.logo), (LogoKind::Dark, true, &s.meta.logo_dark)] {
            if let Some(l) = usable(l)
                && db.logo(group, dark)?.is_none_or(|r| r.favicon || r.sha256 != l.sha256)
            {
                out.push(LogoRequest { kind, request: req(&l.url, None) });
            }
        }
        if usable(&s.meta.logo).is_none() {
            let row = db.logo(group, false)?.filter(|r| r.favicon);
            if row.as_ref().is_none_or(|r| now.0 - r.fetched_at >= 86_400) {
                let origin = crate::usub::login::origin(&s.url).expect("https");
                out.push(LogoRequest { kind: LogoKind::Favicon, request: req(&format!("{origin}/favicon.ico"), row.and_then(|r| r.etag).as_deref()) });
            }
        }
        Ok(out)
    }

    /// The answer to one of `logo_requests`. A file that fails a check is dropped (the favicon stands in).
    pub async fn report_logo(
        &self,
        group: GroupId,
        kind: crate::usub::logo::LogoKind,
        result: std::result::Result<HttpResponse, io_spec::IoFailure>,
        now: UnixSecs,
    ) -> Result<()> {
        use crate::usub::logo::{LogoKind, check_favicon, check_logo, sha256_hex};
        let Ok(r) = result else { return Ok(()) };
        let meta = self.with_subscription(group, |s| s.meta.clone())?;
        let mut db = self.db();
        match kind {
            LogoKind::Favicon if r.status == 304 => db.touch_logo(group, now.0)?,
            LogoKind::Favicon if r.status == 200 => {
                if let Ok(file) = check_favicon(&r.body) {
                    let etag = etag(&r.headers);
                    db.put_logo(group, false, &crate::store::LogoRow { sha256: sha256_hex(&r.body), file, favicon: true, etag, fetched_at: now.0 })?;
                }
            }
            LogoKind::Light | LogoKind::Dark if r.status == 200 => {
                let dark = kind == LogoKind::Dark;
                let Some(want) = (if dark { meta.logo_dark } else { meta.logo }) else { return Ok(()) };
                let checked = if sha256_hex(&r.body) == want.sha256 { check_logo(&r.body) } else { Err("the logo's hash differs".into()) };
                match checked {
                    Ok(file) => db.put_logo(group, dark, &crate::store::LogoRow { sha256: want.sha256, file, favicon: false, etag: None, fetched_at: now.0 })?,
                    Err(_) if !dark => {
                        drop(db);
                        self.with_subscription(group, |s| {
                            s.logo_failed = Some(want.sha256.clone());
                            // the favicon right away, in this same refresh
                            s.logo_due = true;
                        })?;
                        return Ok(());
                    }
                    Err(_) => {}
                }
            }
            _ => return Ok(()),
        }
        drop(db);
        self.emit(Event::GroupsChanged);
        Ok(())
    }

    /// The picture to draw for a subscription (dark theme: its dark variant, else the light one); `None` = the
    /// client's own placeholder. Never a request.
    pub async fn logo(&self, group: GroupId, dark: bool) -> Result<Option<crate::usub::logo::LogoFile>> {
        let meta = self.with_subscription(group, |s| s.meta.clone())?;
        let db = self.db();
        // a row the body no longer declares isn't shown (a favicon is never declared)
        let current = |r: Option<crate::store::LogoRow>, want: &Option<crate::model::Logo>| {
            r.filter(|r| if r.favicon { true } else { want.as_ref().is_some_and(|w| w.sha256 == r.sha256) })
        };
        let light = current(db.logo(group, false)?, &meta.logo);
        let row = if dark { current(db.logo(group, true)?, &meta.logo_dark).or(light) } else { light };
        Ok(row.map(|r| r.file))
    }

    /// The announcement to show now (inside its window, not dismissed), §4.11.
    pub async fn announcement(&self, group: GroupId, now: UnixSecs) -> Result<Option<crate::model::Announcement>> {
        self.with_subscription(group, |s| {
            let a = s.meta.announcement.clone()?;
            let dismissed = s.usub.as_ref().and_then(|u| u.dismissed_announcement.as_deref()) == Some(a.id.as_str());
            let inside = a.starts_at.is_none_or(|t| t <= now) && a.ends_at.is_none_or(|t| now < t);
            (!dismissed && inside).then_some(a)
        })
    }

    /// The user dismissed the announcement `id`: it stays dismissed until the provider sends a new id.
    pub async fn dismiss_announcement(&self, group: GroupId, id: &str) -> Result<()> {
        self.with_subscription(group, |s| {
            if let Some(u) = s.usub.as_mut() {
                u.dismissed_announcement = Some(id.to_string());
            }
        })?;
        self.emit(Event::GroupsChanged);
        Ok(())
    }

    /// "Provider key changed": the user confirmed the new keys (after seeing the old and new fingerprints). The next
    /// refresh fetches a full body and must verify with them.
    pub async fn accept_new_key(&self, group: GroupId, now: UnixSecs) -> Result<()> {
        self.with_subscription(group, |s| {
            let Some(u) = s.usub.as_mut().filter(|u| !u.pending_keys.is_empty()) else { return };
            u.pinned_keys = std::mem::take(&mut u.pending_keys);
            s.etag = None;
            s.last_error = None;
            s.last_attempt = Some(UnixSecs(now.0 - RETRY_SECS));
        })?;
        self.emit(Event::GroupsChanged);
        Ok(())
    }

    /// Undo a signed move (§8.3), within 30 days of it: the old URL again, with a full body next.
    pub async fn undo_move(&self, group: GroupId, now: UnixSecs) -> Result<bool> {
        let done = self.with_subscription(group, |s| {
            let Some(u) = s.usub.as_mut() else { return false };
            match u.moved_from.take() {
                Some((url, at)) if now.0 - at.0 <= 30 * 86_400 => {
                    s.url = url;
                    s.etag = None;
                    s.last_attempt = Some(UnixSecs(now.0 - RETRY_SECS));
                    true
                }
                other => {
                    u.moved_from = other;
                    false
                }
            }
        })?;
        self.emit(Event::GroupsChanged);
        Ok(done)
    }

    pub async fn set_subscription_interval(
        &self,
        group: GroupId,
        hours: Option<u32>,
    ) -> Result<()> {
        self.with_subscription(group, |s| s.interval_hours = hours)?;
        self.emit(Event::GroupsChanged);
        Ok(())
    }

    /// Changes a subscription's URL (https only; `error-https-only` on `url`). The next refresh uses it.
    pub async fn set_subscription_url(&self, group: GroupId, url: &str) -> Result<()> {
        request(url, None, "")?;
        let token_origin = self.with_subscription(group, |s| s.login.as_ref().map(|_| crate::usub::login::origin(&s.url)))?;
        // only a signed body moves a login subscription's token to another origin (§8.8)
        if let Some(o) = token_origin
            && crate::usub::login::origin(url) != o
        {
            return Err(CoreError::Invalid(vec![FieldIssue::new("url", "error-login-origin")]));
        }
        self.with_subscription(group, |s| {
            if s.url != url {
                s.url = url.to_string();
                s.etag = None;
            }
        })?;
        self.emit(Event::GroupsChanged);
        Ok(())
    }

    /// How a subscription is fetched ("Fetch through"). A `Server` must exist and not be in this subscription.
    pub async fn set_subscription_fetch(&self, group: GroupId, via: FetchVia) -> Result<()> {
        if let FetchVia::Server(s) = via
            && self.db().server(s)?.group == group
        {
            return Err(CoreError::Invalid(vec![FieldIssue::new("fetch_via", "error-fetch-self")]));
        }
        self.with_subscription(group, |s| s.fetch_via = via)?;
        self.emit(Event::GroupsChanged);
        Ok(())
    }

    /// "Update now": the fetch to run; hand its result to `report_io`.
    pub async fn refresh_subscription(&self, group: GroupId, now: UnixSecs) -> Result<IoSpec> {
        let lang = self.db().settings()?.language;
        if self.with_subscription(group, |s| s.login.as_ref().is_some_and(|l| l.logged_out))? {
            return Err(import::ImportError::Usub("the login has ended: log in again".into()).into());
        }
        let token = self.with_subscription(group, |s| {
            let mut r = s.login.as_ref().filter(|l| l.refresh_due || l.expired(now)).and_then(|l| l.refresh_request())?;
            r.via = s.fetch_via;
            Some(r)
        })?;
        if let Some(request) = token {
            // a new access token first (§10.6); report it as `IoResult::Token`, then call this again
            return Ok(IoSpec::RefreshToken { group, request });
        }
        let request = self.with_subscription(group, |s| {
            s.last_attempt = Some(now);
            // the user acted: automatic refreshes may resume (§6.9)
            s.http.stopped = false;
            s.http.wait_until = None;
            sub_request(s, &lang)
        })??;
        Ok(IoSpec::FetchSubscription { group, request })
    }

    fn with_subscription_db<T>(&self, db: &Store, group: GroupId, f: impl FnOnce(&mut Subscription) -> T) -> Result<T> {
        let mut g = db.group(group)?;
        let GroupKind::Subscription(s) = &mut g.kind else {
            return Err(CoreError::ReadOnly("not a subscription group"));
        };
        let out = f(s);
        db.update_group(&g)?;
        Ok(out)
    }

    fn with_subscription<T>(
        &self,
        group: GroupId,
        f: impl FnOnce(&mut Subscription) -> T,
    ) -> Result<T> {
        let db = self.db();
        let mut g = db.group(group)?;
        let GroupKind::Subscription(s) = &mut g.kind else {
            return Err(CoreError::ReadOnly("not a subscription group"));
        };
        let out = f(s);
        db.update_group(&g)?;
        Ok(out)
    }

    /// Timer work that is due: subscription refreshes. Returns the specs to run and when to call again.
    pub async fn due(&self, now: UnixSecs) -> Result<(Vec<IoSpec>, Option<UnixSecs>)> {
        let db = self.db();
        let global = db.settings()?;
        let mut specs = Vec::new();
        let mut next: Option<UnixSecs> = None;
        for mut g in db.groups()? {
            let GroupKind::Subscription(s) = &mut g.kind else {
                continue;
            };
            // the user's 0 = "Manually": only "Update now" fetches; a logged-out login waits for the user (§10.6)
            if s.interval_hours == Some(0) || s.login.as_ref().is_some_and(|l| l.logged_out) || s.http.stopped {
                continue;
            }
            // the user's interval wins, then the provider's (USUB seconds, else the legacy header's hours)
            let secs = match s.interval_hours {
                Some(h) => i64::from(h) * 3600,
                None => s.meta.update_interval_secs.map(i64::from).unwrap_or_else(|| {
                    i64::from(s.meta.update_interval_hours.unwrap_or(global.subscription_interval_hours)) * 3600
                }),
            };
            let by_interval = s.last_fetch.map_or(i64::MIN, |t| t.0 + secs);
            let by_retry = s.last_attempt.map_or(i64::MIN, |t| t.0 + RETRY_SECS);
            // §6.9: backoff, Retry-After and the 403 pace (a backup round isn't held back)
            let in_backup_round = s.usub.as_ref().is_some_and(|u| u.backup.is_some());
            let by_status = s.http.wait_until.filter(|_| !in_backup_round).map_or(i64::MIN, |t| t.0);
            let at = by_interval.max(by_retry).max(by_status);
            let token = s.login.as_ref().filter(|l| l.refresh_due || l.expired(now)).and_then(|l| l.refresh_request()).map(|mut r| {
                r.via = s.fetch_via;
                r
            });
            if at <= now.0 {
                s.last_attempt = Some(now);
                specs.push(match token {
                    // a new access token first; its answer schedules the fetch (§10.6)
                    Some(request) => IoSpec::RefreshToken { group: g.id, request },
                    None => IoSpec::FetchSubscription { group: g.id, request: sub_request(s, &global.language)? },
                });
                db.update_group(&g)?;
                let again = UnixSecs(now.0 + RETRY_SECS);
                next = Some(next.map_or(again, |n| n.min(again)));
            } else {
                next = Some(next.map_or(UnixSecs(at), |n| n.min(UnixSecs(at))));
            }
        }
        // asset updates: a provider's file only when the provider asks (a newer `updated_at` / `LastUpdated`, or
        // another `sha256`); never by age
        let mut attempts = self
            .asset_attempts
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let records = db.assets()?;
        // provider geo files not fetched yet (later updates go through their records below)
        for (_, url) in provider_geo_files(&db)? {
            if records.iter().any(|r| r.url.as_deref() == Some(&url)) {
                continue;
            }
            let at = attempts.get(&url).map_or(i64::MIN, |t| t.0 + RETRY_SECS);
            if at <= now.0 {
                attempts.insert(url.clone(), now);
                specs.push(IoSpec::FetchAsset { url, etag: None, max_bytes: ASSET_MAX_BYTES });
                let again = UnixSecs(now.0 + RETRY_SECS);
                next = Some(next.map_or(again, |n| n.min(again)));
            } else {
                next = Some(next.map_or(UnixSecs(at), |n| n.min(UnixSecs(at))));
            }
        }
        let wanted = provider_geo_files(&db)?;
        let mut seen_roles = Vec::new();
        for r in &records {
            if seen_roles.contains(&&r.role) {
                continue;
            }
            // a provider file whose subscriptions are gone (prune_assets forgets it)
            if let AssetRole::GeoDatFrom { kind, url } = &r.role
                && !wanted.contains(&(*kind, url.clone()))
            {
                continue;
            }
            seen_roles.push(&r.role);
            let Some(url) = &r.url else { continue };
            let by_age = match &r.role {
                AssetRole::GeoDatFrom { .. } => match provider_geo_version(&db, url)? {
                    Some(v) if v.wants_update(r.updated_at, &r.asset.sha256) => i64::MIN,
                    _ => continue,
                },
                // the default files change only with the app (no age-based re-checks)
                _ => continue,
            };
            let by_retry = attempts.get(url).map_or(i64::MIN, |t| t.0 + RETRY_SECS);
            let at = by_age.max(by_retry);
            if at <= now.0 {
                attempts.insert(url.clone(), now);
                specs.push(IoSpec::FetchAsset {
                    url: url.clone(),
                    etag: r.etag.clone(),
                    max_bytes: ASSET_MAX_BYTES,
                });
                let again = UnixSecs(now.0 + RETRY_SECS);
                next = Some(next.map_or(again, |n| n.min(again)));
            } else {
                next = Some(next.map_or(UnixSecs(at), |n| n.min(UnixSecs(at))));
            }
        }
        Ok((specs, next))
    }

    /// Checks a downloaded asset (size cap, format, tags) for the registered source `url`. Returns the record to
    /// store: write the body as `record.asset.file_name()`, then `register_asset(record)`. `None` for 304 (the
    /// existing record is marked fresh). Converted `.srs` files of an updated `.dat` are re-requested by
    /// `connect_plan` through `MissingAssets`.
    pub async fn verify_asset(
        &self,
        url: &str,
        response: &HttpResponse,
        now: UnixSecs,
    ) -> Result<Option<AssetRecord>> {
        let db = self.db();
        let first = || -> Result<Option<AssetRecord>> {
            // a provider geo file's first download: its record starts here
            Ok(provider_geo_files(&db)?.into_iter().find(|(_, u)| u == url).map(|(kind, url)| AssetRecord {
                asset: crate::assets::AssetRef::of(&[], AssetFormat::Dat),
                role: AssetRole::GeoDatFrom { kind, url: url.clone() },
                url: Some(url),
                etag: None,
                size: 0,
                fetched_at: None,
                updated_at: None,
                tags: Vec::new(),
                cidrs: Vec::new(),
            }))
        };
        // a provider file: the version its subscription names now
        let wanted = provider_geo_version(&db, url)?.unwrap_or_default();
        let mut current = match db.assets()?.into_iter().find(|r| r.url.as_deref() == Some(url)) {
            Some(r) => r,
            None => first()?.ok_or_else(|| CoreError::NotFound(format!("asset source {url}")))?,
        };
        if response.status == 304 {
            current.fetched_at = Some(now.0);
            current.updated_at = wanted.updated_at.or(current.updated_at);
            db.put_asset(&current)?;
            forget_geo_fallback(&db, url)?;
            return Ok(None);
        }
        if !(200..300).contains(&response.status) {
            return Err(CoreError::Invalid(vec![FieldIssue::new(
                "asset",
                "error-asset-http",
            )]));
        }
        let body = &response.body;
        if body.len() as u64 > ASSET_MAX_BYTES {
            return Err(CoreError::Invalid(vec![FieldIssue::new(
                "asset",
                "error-asset-size",
            )]));
        }
        // USUB §4.12: a file with another hash is discarded (the held copy stays in use)
        if wanted.sha256.as_deref().is_some_and(|s| s != crate::assets::sha256_hex(body)) {
            return Err(CoreError::Invalid(vec![FieldIssue::new("asset", "error-asset-hash")]));
        }
        let bad = |_| CoreError::Invalid(vec![FieldIssue::new("asset", "error-asset-format")]);
        let tags = match current.asset.format {
            AssetFormat::Dat => crate::geo::dat_tags(body).map_err(bad)?,
            AssetFormat::Srs => {
                crate::geo::read_srs(body).map_err(bad)?;
                Vec::new()
            }
        };
        if current.asset.format == AssetFormat::Dat && tags.is_empty() {
            return Err(CoreError::Invalid(vec![FieldIssue::new(
                "asset",
                "error-asset-format",
            )]));
        }
        Ok(Some(AssetRecord {
            asset: crate::assets::AssetRef::of(body, current.asset.format),
            role: current.role,
            url: current.url,
            etag: etag(&response.headers),
            size: body.len() as u64,
            fetched_at: Some(now.0),
            updated_at: wanted.updated_at,
            tags,
            cidrs: Vec::new(),
        }))
    }

    /// Raw results of I/O core asked for.
    pub async fn report_io(&self, result: IoResult, now: UnixSecs) -> Result<()> {
        match result {
            IoResult::Subscription { group, result } => {
                let watched = self.watched(group);
                let outcome = {
                    let mut db = self.db();
                    let mut g = db.group(group)?;
                    let GroupKind::Subscription(s) = &mut g.kind else {
                        return Err(CoreError::ReadOnly("not a subscription group"));
                    };
                    let failure = |s: &mut Subscription, why: String| s.last_error = Some(why);
                    let mut outcome = None;
                    // §8.3: a network or server error tries the signed backups, one per call of `due`
                    let server_side = matches!(&result, Err(_)) || matches!(&result, Ok(r) if r.status >= 500);
                    let from_backup = s.usub.as_ref().is_some_and(|u| u.backup.is_some());
                    if let Some(u) = s.usub.as_mut() {
                        // any answer that isn't a server-side failure ends the backup round: the main URL is next
                        let next = u.backup.map_or(0, |i| i + 1);
                        u.backup = (server_side && next < u.backups.len()).then_some(next);
                        if u.backup.is_some() {
                            s.last_attempt = Some(UnixSecs(now.0 - RETRY_SECS));
                        }
                    }
                    // §10.6: a login subscription's 401 refreshes the token once; three 404s in a row end the login
                    if let (Some(l), Ok(r)) = (s.login.as_mut(), &result) {
                        match r.status {
                            401 if l.refresh_token.is_some() && !l.retried => {
                                l.refresh_due = true;
                                l.retried = true;
                                s.last_attempt = Some(UnixSecs(now.0 - RETRY_SECS));
                            }
                            401 => l.end(),
                            404 => {
                                l.not_found += 1;
                                if l.not_found >= 3 {
                                    l.end();
                                }
                            }
                            _ => {
                                l.not_found = 0;
                                l.retried = false;
                            }
                        }
                    }
                    // §6.9: what a status means for the next refresh (bodies reset it below)
                    let host = crate::usub::logo::https_host(&s.url).unwrap_or_default();
                    let interval = s.interval_hours.map(|h| i64::from(h) * 3600).or(s.meta.update_interval_secs.map(i64::from)).unwrap_or(43_200);
                    // a backup's answers say nothing about the subscription itself (§8.3)
                    match &result {
                        _ if from_backup => {}
                        Ok(r) if (200..300).contains(&r.status) || r.status == 304 => {}
                        Ok(r) => s.http.failed(Some(r), &host, now, interval, s.login.is_some()),
                        Err(_) => s.http.failed(None, &host, now, interval, s.login.is_some()),
                    }
                    match result {
                        Err(e) => failure(s, e.message),
                        Ok(r) if r.status == 304 => {
                            s.last_fetch = Some(now);
                            s.last_error = None;
                            s.http.ok();
                            s.logo_due = true;
                        }
                        Ok(r) if (200..300).contains(&r.status) => {
                            match read_body(s.usub.as_ref(), &r, usub_base(s)) {
                                Err(e) if e.to_string().contains("signing key changed") => {
                                    // keep the new keys for the user to confirm (with both fingerprints)
                                    let offered = import::parse(&r.body, Default::default()).ok().and_then(|o| o.usub?.body_keys);
                                    if let Some(u) = s.usub.as_mut() {
                                        u.pending_keys = offered.unwrap_or_default();
                                    }
                                    failure(s, e.to_string())
                                }
                                Err(e) => {
                                    // a partial body for another state: the next fetch asks for a full body (§6.5)
                                    if e.to_string().contains("a full body is fetched next") {
                                        s.etag = None;
                                        s.last_attempt = Some(UnixSecs(now.0 - RETRY_SECS));
                                    }
                                    failure(s, e.to_string())
                                }
                                // a backup's ETag means nothing to the main URL
                                Ok(o) => outcome = Some((o, etag(&r.headers).filter(|_| !from_backup))),
                            }
                        }
                        Ok(r) => failure(s, format!("HTTP {}", r.status)),
                    }
                    match outcome {
                        Some((o, etag)) => {
                            s.http.ok();
                            s.logo_due = true;
                            db.update_group(&g)?;
                            apply_subscription(&mut db, group, &o, etag, now)?;
                            Some(o)
                        }
                        None => {
                            db.update_group(&g)?;
                            None
                        }
                    }
                };
                self.emit(Event::GroupsChanged);
                if let Some(o) = outcome {
                    self.emit(Event::ServersChanged(group));
                    self.notify_removed(watched);
                    self.notify_import(&o);
                }
                Ok(())
            }
            IoResult::Latency { server, rtt_ms, .. } => {
                self.latency
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(server, rtt_ms);
                self.emit(Event::LatencyChanged);
                Ok(())
            }
            IoResult::Asset { .. } => Err(CoreError::NotImplemented(
                "asset results go to verify_asset",
            )),
            IoResult::Token { group, result } => {
                self.with_subscription(group, |s| {
                    let Some(l) = s.login.as_mut() else { return };
                    match result.map(|r| crate::usub::login::token_answer(&r)) {
                        Ok(crate::usub::login::TokenAnswer::Tokens { access, refresh, expires_in }) => {
                            l.refreshed(access, refresh, expires_in, now);
                            // the subscription fetch follows right away
                            s.last_attempt = Some(UnixSecs(now.0 - RETRY_SECS));
                            s.last_fetch = None;
                        }
                        Ok(crate::usub::login::TokenAnswer::Ended) => {
                            l.end();
                            s.last_error = Some("the login has ended: log in again".into());
                        }
                        // a network error or 5xx doesn't end the login: tried again at the next refresh
                        Ok(crate::usub::login::TokenAnswer::Failed(why)) => s.last_error = Some(why),
                        Err(e) => s.last_error = Some(e.message),
                    }
                })?;
                self.emit(Event::GroupsChanged);
                Ok(())
            }
        }
    }

    /// The selected (last target) and connected servers in `group`, before a refresh.
    fn watched(&self, group: GroupId) -> Vec<(ServerId, String, bool, bool)> {
        let db = self.db();
        let selected = db
            .kv("last_target")
            .ok()
            .flatten()
            .and_then(|v| serde_json::from_str(&v).ok())
            .and_then(|t| match t {
                ConnectTarget::Server(id) => Some(id),
                _ => None,
            });
        let connected = *self.connected.lock().unwrap_or_else(|e| e.into_inner());
        let mut ids: Vec<ServerId> = selected.into_iter().chain(connected).collect();
        ids.dedup();
        ids.into_iter()
            .filter_map(|id| db.server(id).ok().filter(|s| s.group == group).map(|s| (id, s.name)))
            .map(|(id, name)| (id, name, selected == Some(id), connected == Some(id)))
            .collect()
    }

    /// Tells the UI when a refresh removed the selected or connected server.
    fn notify_removed(&self, watched: Vec<(ServerId, String, bool, bool)>) {
        for (server, name, selected, connected) in watched {
            if self.db().server(server).is_err() {
                self.emit(Event::ServerRemoved { server, name, selected, connected });
            }
        }
    }

    fn notify_import(&self, o: &ImportOutcome) {
        if !o.skipped.is_empty() {
            let detail = o
                .skipped
                .iter()
                .map(|s| format!("#{}: {}", s.index + 1, s.reason))
                .collect::<Vec<_>>()
                .join("; ");
            self.emit(Event::Notice(Notice {
                message: "notice-import-skipped",
                detail,
            }));
        }
        if !o.notes.is_empty() {
            self.emit(Event::Notice(Notice {
                message: "notice-import-adapted",
                detail: o.notes.join("; "),
            }));
        }
    }

    // ---- servers ----

    pub async fn servers(&self, group: GroupId) -> Result<Vec<Server>> {
        self.db().servers(group)
    }

    pub async fn server(&self, id: ServerId) -> Result<Server> {
        self.db().server(id)
    }

    /// Creates or updates a user server. Fails with `Invalid` listing every field issue.
    pub async fn save_server(&self, d: ServerDraft) -> Result<ServerId> {
        let m = module(&d.protocol)?;
        let issues = m.validate(&d.data);
        if !issues.is_empty() {
            return Err(CoreError::Invalid(issues));
        }
        let db = self.db();
        user_group(&db, d.group)?;
        let ep = m.endpoint(&d.data)?;
        let mut s = Server {
            id: d.id.unwrap_or(ServerId(0)),
            group: d.group,
            position: 0,
            name: d.name,
            protocol: d.protocol,
            host: ep.host,
            port: ep.port,
            country: d.country,
            data: ModuleData {
                version: m.data_version(),
                value: d.data,
            },
            stable_key: None,
            overrides: d.overrides,
            inert: false,
            display: Default::default(),
        };
        let id = match d.id {
            Some(id) => {
                let old = db.server(id)?;
                user_group(&db, old.group)?;
                s.position = old.position;
                s.stable_key = old.stable_key;
                db.update_server(&s)?;
                if old.group != s.group {
                    self.emit(Event::ServersChanged(old.group));
                }
                id
            }
            None => db.insert_server(&s)?,
        };
        drop(db);
        self.emit(Event::ServersChanged(d.group));
        self.ask_l3_routing();
        Ok(id)
    }

    /// Saves the editor's copy of a server (Duplicate & edit, Save on a subscription server) as a new user server,
    /// which becomes the selection: the next Connect uses it. A running session stays where it is.
    pub async fn save_copy(&self, d: ServerDraft) -> Result<ServerId> {
        let id = self.save_server(ServerDraft { id: None, ..d }).await?;
        self.set_last_target(ConnectTarget::Server(id)).await?;
        Ok(id)
    }

    /// "Duplicate & edit": a user-owned copy, also of subscription servers.
    pub async fn duplicate_server(&self, id: ServerId, into: GroupId) -> Result<ServerId> {
        let db = self.db();
        user_group(&db, into)?;
        let mut s = db.server(id)?;
        if s.inert {
            return Err(CoreError::UnknownProtocol(s.protocol));
        }
        s.group = into;
        s.stable_key = None;
        let new = db.insert_server(&s)?;
        drop(db);
        self.emit(Event::ServersChanged(into));
        Ok(new)
    }

    pub async fn delete_server(&self, id: ServerId) -> Result<()> {
        let db = self.db();
        let s = db.server(id)?;
        user_group(&db, s.group)?;
        db.delete_server(id)?;
        drop(db);
        self.emit(Event::ServersChanged(s.group));
        Ok(())
    }

    /// Classifies pasted text, a scanned QR or a file's content; nothing is stored.
    pub async fn preview_import(&self, text: &str) -> Result<ImportOutcome> {
        Ok(import::parse(text.as_bytes(), Default::default())?)
    }

    /// Imports pasted text into a user group.
    pub async fn import(&self, text: &str, into: GroupId) -> Result<ImportOutcome> {
        let outcome = self.preview_import(text).await?;
        let db = self.db();
        user_group(&db, into)?;
        // a row that can't be connected, or one that dials through another of the body, only makes sense in its
        // subscription
        let mut outcome = outcome;
        for (index, e) in outcome.servers.iter().enumerate().filter(|(_, e)| e.dialer.is_some()) {
            outcome.skipped.push(crate::import::Skipped {
                index,
                kind: Some(e.protocol.into()),
                reason: format!("{}: dials through another server of the body; add it as a subscription", e.name),
            });
        }
        outcome.servers.retain(|e| e.dialer.is_none());
        for e in outcome.servers.iter().filter(|e| e.display.unusable.is_none()) {
            let m = module(e.protocol)?;
            let ep = m.endpoint(&e.data)?;
            db.insert_server(&Server {
                id: ServerId(0),
                group: into,
                position: 0,
                name: e.name.clone(),
                protocol: e.protocol.to_string(),
                host: ep.host,
                port: ep.port,
                country: e.country.clone(),
                data: ModuleData {
                    version: e.data_version,
                    value: e.data.clone(),
                },
                // user groups aren't refreshed: their rows need no stable identity
                stable_key: None,
                overrides: Overrides::default(),
                inert: false,
                display: e.display.clone(),
            })?;
        }
        drop(db);
        self.emit(Event::ServersChanged(into));
        self.notify_import(&outcome);
        self.ask_l3_routing();
        Ok(outcome)
    }

    // ---- sharing ----

    /// Share strategies of a protocol, standard format (and QR payload) first.
    pub async fn exports(&self, protocol: &str) -> Result<&'static [ExportKind]> {
        Ok(module(protocol)?.exports())
    }

    pub async fn share(&self, id: ServerId, kind: ExportKind) -> Result<Export> {
        let s = self.db().server(id)?;
        Ok(module(&s.protocol)?.export(kind, &s.data.value, &s.name)?)
    }

    /// Everything the Share sheet offers for one server (Foxy link, QR payload, Copy as, profiles, details).
    pub async fn share_options(&self, id: ServerId) -> Result<crate::share::ShareOptions> {
        let s = self.db().server(id)?;
        let m = module(&s.protocol)?;
        Ok(crate::share::options(m, s.data.version, &s.name, &s.data.value)?)
    }

    /// [`Core::share_options`] for a document that isn't stored (a preview, a draft).
    pub async fn share_options_for(
        &self,
        protocol: &str,
        name: &str,
        data: &Value,
    ) -> Result<crate::share::ShareOptions> {
        let m = module(protocol)?;
        Ok(crate::share::options(m, m.data_version(), name, data)?)
    }

    /// A user group's servers, one line each: the protocol's link, else the Foxy link.
    pub async fn share_lines(&self, id: GroupId) -> Result<Vec<crate::share::ShareLine>> {
        let db = self.db();
        db.servers(id)?
            .iter()
            .filter(|s| !s.inert)
            .map(|s| {
                let m = module(&s.protocol)?;
                let link = m
                    .exports()
                    .contains(&ExportKind::Link)
                    .then(|| m.export(ExportKind::Link, &s.data.value, &s.name))
                    .transpose()?;
                Ok(crate::share::ShareLine {
                    server: s.id,
                    name: s.name.clone(),
                    protocol: s.protocol.clone(),
                    foxy: link.is_none(),
                    line: link.map(|l| l.text).unwrap_or_else(|| {
                        crate::share::foxy_link(m.id(), s.data.version, &s.name, &s.data.value)
                    }),
                })
            })
            .collect()
    }

    /// A user group: its servers' lines ([`Core::share_lines`]), one per line. A subscription group: its URL.
    pub async fn share_group(&self, id: GroupId) -> Result<String> {
        let kind = self.db().group(id)?.kind;
        match kind {
            GroupKind::Subscription(s) => Ok(s.url),
            GroupKind::User => Ok(self
                .share_lines(id)
                .await?
                .into_iter()
                .map(|l| l.line)
                .collect::<Vec<_>>()
                .join("\n")),
        }
    }

    // ---- forms for new servers ----

    /// The starting document for "create manually".
    pub async fn template(&self, protocol: &str) -> Result<Value> {
        Ok(module(protocol)?.template())
    }

    /// Capabilities for an unsaved draft (the editor greys sections before the first save).
    pub async fn capabilities_for(
        &self,
        protocol: &str,
        group: GroupId,
        overrides: &Overrides,
    ) -> Result<CapReport> {
        let db = self.db();
        let global = db.settings()?;
        let g = db.group(group)?;
        let (group_o, server_o) = effective_overrides(&g, overrides);
        let r = resolve(&global, &group_o, server_o);
        Ok(intersect(
            &module(protocol)?.capabilities(),
            &self.platform,
            &r,
            global.latency_method,
            global.kill_switch,
        ))
    }

    // ---- latency ----

    /// Last measured round trip per server (`None` = measured, unreachable). Re-read on `LatencyChanged`.
    pub async fn latencies(&self) -> HashMap<ServerId, Option<u32>> {
        self.latency
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Test of an unsaved draft: the same outbound-only config as [`Core::probe_config`], from the editor's data,
    /// without saving. Fails with `Invalid` listing every field issue.
    pub async fn probe_draft(
        &self,
        protocol: &str,
        data: &Value,
        physical_if: Option<&str>,
    ) -> Result<ProbeConfig> {
        let m = module(protocol)?;
        let issues = m.validate(data);
        if !issues.is_empty() {
            return Err(CoreError::Invalid(issues));
        }
        let chain = chain(&self.db(), "", protocol, data, None)?;
        let data = ModuleData {
            version: m.data_version(),
            value: data.clone(),
        };
        generate::probe(protocol, &data, &chain, physical_if)
    }

    /// The editor's Test: [`Core::probe_plan`] for an unsaved draft (tagged `p-0`, id 0), without saving, so it
    /// is measured as a test-all would: real delay on the connect engine, else TCP connect or ICMP. Fails with
    /// `Invalid` listing every field issue.
    pub async fn probe_plan_draft(
        &self,
        protocol: &str,
        data: &Value,
        group: GroupId,
        physical_if: Option<&str>,
        real_delay: bool,
        ips: &generate::ServerIps,
    ) -> Result<Vec<generate::ProbeGroup>> {
        let m = module(protocol)?;
        let issues = m.validate(data);
        if !issues.is_empty() {
            return Err(CoreError::Invalid(issues));
        }
        let db = self.db();
        let chain = chain(&db, "", protocol, data, None).map_err(|e| e.to_string());
        let data = ModuleData { version: m.data_version(), value: data.clone() };
        // the draft's group decides its routing (a user group's per-server overrides aren't saved yet)
        let g = db.group(group)?;
        let (layer, _) = effective_overrides(&g, &Overrides::default());
        let routed = resolve(&db.settings()?, &layer, None);
        let srs_missing = srs_missing(&db.assets()?, &geo_fallback(&db)?, routed, protocol, &data, &chain);
        let server = generate::ProbeServer { id: ServerId(0), protocol: protocol.into(), data, chain, srs_missing };
        Ok(generate::probe_plan(&[server], physical_if, real_delay, ips))
    }

    /// Host and port of a draft (the plain reachability check of a draft test, and the failure diagnosis).
    /// With a dialer, the chain's last hop: the only host this device may contact.
    pub async fn draft_endpoint(&self, protocol: &str, data: &Value) -> Result<(String, u16)> {
        let ep = match chain(&self.db(), "", protocol, data, None)?.pop() {
            Some(h) => module(&h.protocol)?.endpoint(&h.data.value)?,
            None => module(protocol)?.endpoint(data)?,
        };
        Ok((ep.host, ep.port))
    }

    /// Why a draft's test failed. `reachable`: whether a plain TCP connect to the server's host and port worked
    /// (`None` when the shell didn't check, e.g. UDP protocols).
    pub async fn draft_failure(
        &self,
        protocol: &str,
        data: &Value,
        reachable: Option<bool>,
    ) -> Result<DraftFailure> {
        module(protocol)?;
        let security = data.pointer("/stream/security/type").and_then(Value::as_str);
        let (message, section) = match (reachable, security) {
            (Some(false), _) => ("diag-unreachable", Some("server")),
            (Some(true), Some("reality")) => ("diag-draft-reality", Some("security")),
            (Some(true), Some("tls")) => ("diag-draft-tls", Some("security")),
            (Some(true), _) => ("diag-draft-rejected", Some("server")),
            (None, _) => ("diag-draft-failed", None),
        };
        Ok(DraftFailure { message, section })
    }

    /// The form of the override pages (DNS, routing, traffic mode, IPv6), for servers and groups.
    pub async fn overrides_form(&self) -> FormSchema {
        crate::settings::overrides_form()
    }

    /// What an unsaved draft in `group` with `overrides` resolves to (the override pages show inherited values).
    pub async fn resolved_for(&self, group: GroupId, overrides: &Overrides) -> Result<Resolved> {
        let db = self.db();
        let global = db.settings()?;
        let g = db.group(group)?;
        let (group_o, server_o) = effective_overrides(&g, overrides);
        Ok(resolve(&global, &group_o, server_o))
    }

    /// The group editor's override pages: `overrides` (the draft's own) over the provider's values (subscriptions,
    /// scope `Provider`) over the global settings.
    pub async fn resolved_for_group(&self, group: GroupId, overrides: &Overrides) -> Result<Resolved> {
        let db = self.db();
        let global = db.settings()?;
        let g = db.group(group)?;
        drop(db);
        let mut r = resolve(&global, overrides, None);
        if let GroupKind::Subscription(sub) = &g.kind {
            let p = resolve(&global, &sub.provider, None);
            let take = |own: Scope, prov: Scope| own == Scope::Global && prov == Scope::Group;
            if take(r.dns.scope, p.dns.scope) { r.dns = Scoped { value: p.dns.value, scope: Scope::Provider }; }
            if take(r.routing.scope, p.routing.scope) { r.routing = Scoped { value: p.routing.value, scope: Scope::Provider }; }
            if take(r.traffic_mode.scope, p.traffic_mode.scope) { r.traffic_mode = Scoped { value: p.traffic_mode.value, scope: Scope::Provider }; }
            if take(r.ipv6.scope, p.ipv6.scope) { r.ipv6 = Scoped { value: p.ipv6.value, scope: Scope::Provider }; }
        }
        Ok(r)
    }

    /// The outbound-only config the real-delay probe measures with. `physical_if` while connected.
    pub async fn probe_config(
        &self,
        server: ServerId,
        physical_if: Option<&str>,
    ) -> Result<ProbeConfig> {
        let db = self.db();
        let s = db.server(server)?;
        let chain = chain(&db, &s.name, &s.protocol, &s.data.value, Some(s.id))?;
        generate::probe(&s.protocol, &s.data, &chain, physical_if)
    }

    /// A "test all" of these servers ([`generate::probe_plan`]), in the order given; a repeated id is planned once,
    /// one that no longer exists is left out. `physical_if` while connected.
    pub async fn probe_plan(
        &self,
        ids: &[ServerId],
        physical_if: Option<&str>,
        real_delay: bool,
        ips: &generate::ServerIps,
    ) -> Result<Vec<generate::ProbeGroup>> {
        let db = self.db();
        let (global, records, fallback) = (db.settings()?, db.assets()?, geo_fallback(&db)?);
        let mut servers: Vec<generate::ProbeServer> = Vec::with_capacity(ids.len());
        for &id in ids {
            if servers.iter().any(|s| s.id == id) {
                continue;
            }
            let s = match db.server(id) {
                Err(CoreError::NotFound(_)) => continue,
                r => r?,
            };
            let chain = chain(&db, &s.name, &s.protocol, &s.data.value, Some(s.id)).map_err(|e| e.to_string());
            let srs_missing = srs_missing(&records, &fallback, resolved(&db, &global, &s)?, &s.protocol, &s.data, &chain);
            servers.push(generate::ProbeServer { id: s.id, protocol: s.protocol, data: s.data, chain, srs_missing });
        }
        Ok(generate::probe_plan(&servers, physical_if, real_delay, ips))
    }

    /// The engine config that carries a subscription fetch made "through" something ([`FetchVia`]):
    /// `Server(id)` through that server, `Direct` pinned to `physical_if` (pass it only while connected).
    /// The app runs it like a probe, then fetches through `socks5://user:pass@127.0.0.1:port`.
    /// `Current` needs no proxy and is refused.
    pub async fn fetch_proxy_config(
        &self,
        via: &FetchVia,
        physical_if: Option<&str>,
        port: u16,
        user: &str,
        pass: &str,
    ) -> Result<ProbeConfig> {
        match via {
            FetchVia::Server(id) => {
                let db = self.db();
                let s = db.server(*id)?;
                let chain = chain(&db, &s.name, &s.protocol, &s.data.value, Some(s.id))?;
                generate::fetch_proxy(Some((&s.protocol, &s.data, &chain)), physical_if, port, user, pass)
            }
            FetchVia::Direct => generate::fetch_proxy(None, physical_if, port, user, pass),
            FetchVia::Current => Err(CoreError::Invalid(vec![FieldIssue::new("fetch_via", "error-fetch-current")])),
        }
    }

    // ---- selection ----

    /// Remembers what the user last connected to (survives restarts and refreshes).
    pub async fn set_last_target(&self, target: ConnectTarget) -> Result<()> {
        self.db()
            .set_kv("last_target", &serde_json::to_string(&target)?)
    }

    /// Settings › Rule sets "Update now": checks a downloaded remote rule set (a sing-box `.srs`, at most
    /// [`ASSET_MAX_BYTES`]) and records when and how many rules. sing-box still downloads its own copy at connect:
    /// the service only runs asset files it can rebuild from bundled ones. Errors: `error-asset-http`,
    /// `error-asset-size`, `error-asset-format` on `asset`.
    pub async fn record_rule_set(&self, url: &str, response: &HttpResponse, now: UnixSecs) -> Result<RuleSetInfo> {
        let bad = |id: &'static str| CoreError::Invalid(vec![FieldIssue::new("asset", id)]);
        if !(200..300).contains(&response.status) {
            return Err(bad("error-asset-http"));
        }
        if response.body.len() as u64 > ASSET_MAX_BYTES {
            return Err(bad("error-asset-size"));
        }
        let rules = crate::geo::read_srs(&response.body).map_err(|_| bad("error-asset-format"))?.len();
        let info = RuleSetInfo { fetched_at: now.0, rules, size: response.body.len() as u64 };
        self.db().set_kv(&format!("rule_set:{url}"), &serde_json::to_string(&info)?)?;
        Ok(info)
    }

    /// What [`Core::record_rule_set`] last recorded for `url`.
    pub async fn rule_set_info(&self, url: &str) -> Result<Option<RuleSetInfo>> {
        Ok(self.db().kv(&format!("rule_set:{url}"))?.map(|v| serde_json::from_str(&v)).transpose()?)
    }

    pub async fn last_target(&self) -> Result<Option<ConnectTarget>> {
        Ok(self
            .db()
            .kv("last_target")?
            .map(|v| serde_json::from_str(&v))
            .transpose()?)
    }

    /// The camera the QR scanner used last (its name), so the next scan starts on it.
    pub async fn last_camera(&self) -> Result<Option<String>> {
        Ok(self.db().kv("last_camera")?)
    }

    pub async fn set_last_camera(&self, name: &str) -> Result<()> {
        Ok(self.db().set_kv("last_camera", name)?)
    }

    // ---- settings ----

    pub async fn settings(&self) -> Result<GlobalSettings> {
        self.db().settings()
    }

    /// The settings form ([`crate::settings::form`]).
    pub async fn settings_form(&self) -> FormSchema {
        crate::settings::form()
    }

    pub async fn save_settings(&self, s: &GlobalSettings) -> Result<()> {
        let issues = s.validate();
        if !issues.is_empty() {
            return Err(CoreError::Invalid(issues));
        }
        {
            let db = self.db();
            // the L3 routing question is asked once per install: a screen saving an older copy can't undo the answer
            let mut s = s.clone();
            s.l3_routing_asked |= db.settings()?.l3_routing_asked;
            db.save_settings(&s)?;
        }
        self.emit(Event::SettingsChanged);
        self.ask_l3_routing();
        Ok(())
    }

    /// Emits [`Event::AskL3Routing`] when the question is due: never answered, and some L3 server has rules.
    fn ask_l3_routing(&self) {
        let due = || -> Result<bool> {
            let db = self.db();
            let global = db.settings()?;
            if global.l3_routing_asked {
                return Ok(false);
            }
            for g in db.groups()? {
                for s in db.servers(g.id)? {
                    let l3 = registry::module(&s.protocol)
                        .is_some_and(|m| !matches!(m.capabilities().engine, foxy_module::Engine::Xray | foxy_module::Engine::SingBox));
                    if l3 && !resolved(&db, &global, &s)?.routing.value.is_empty() {
                        return Ok(true);
                    }
                }
            }
            Ok(false)
        };
        if due().unwrap_or(false) {
            self.emit(Event::AskL3Routing);
        }
    }

    /// Settings' "Reset all settings": every setting back to its default; servers and groups stay.
    pub async fn reset_settings(&self) -> Result<()> {
        self.save_settings(&GlobalSettings::default()).await
    }

    /// Settings' "Delete all data" ([`crate::store::Store::wipe`]). Can't be undone.
    pub async fn delete_all_data(&self) -> Result<()> {
        self.db().wipe()?;
        self.emit(Event::GroupsChanged);
        self.emit(Event::SettingsChanged);
        Ok(())
    }

    pub async fn resolved(&self, server: ServerId) -> Result<Resolved> {
        let db = self.db();
        resolved(&db, &db.settings()?, &db.server(server)?)
    }

    /// What won't be applied for this server on this platform.
    pub async fn capabilities(&self, server: ServerId) -> Result<CapReport> {
        let db = self.db();
        let global = db.settings()?;
        let s = db.server(server)?;
        let r = resolved(&db, &global, &s)?;
        Ok(intersect(
            &module(&s.protocol)?.capabilities(),
            &self.platform,
            &r,
            global.latency_method,
            global.kill_switch,
        ))
    }

    /// Which latency method to use for a server, after capability fallback.
    pub async fn latency_spec(&self, server: ServerId) -> Result<Option<IoSpec>> {
        let report = self.capabilities(server).await?;
        let s = self.db().server(server)?;
        // a chained server is never contacted directly: that would show it to the local network
        let chained = dialer_of(&s.protocol, &s.data.value).is_some();
        Ok(report.latency.map(|method| IoSpec::MeasureLatency {
            server,
            method: if chained { foxy_module::LatencyMethod::RealDelay } else { method },
            host: s.host,
            port: s.port,
        }))
    }

    /// The speed test to run now (`speedtest` module docs). `Err(Invalid)` with `speed-off` when switched off.
    pub async fn speed_test_plan(&self) -> Result<crate::speedtest::SpeedPlan> {
        crate::speedtest::plan(&self.db().settings()?.lookups, io_spec::user_agent())
    }

    // ---- assets ----

    /// Records an asset the UI stored (bundled geo files, conversions, downloads).
    pub async fn register_asset(&self, record: AssetRecord) -> Result<()> {
        let db = self.db();
        db.put_asset(&record)?;
        // the retry wait is for failures: the provider's next version may come minutes after this one
        if let Some(url) = &record.url {
            self.asset_attempts.lock().unwrap_or_else(|e| e.into_inner()).remove(url);
        }
        // a download that works ends "use the default files"
        match &record.url {
            Some(url) => forget_geo_fallback(&db, url),
            None => Ok(()),
        }
    }

    /// "Use the default geo files" for a provider file that won't download: until a download of `url` works, plans
    /// read the bundled file of its kind and skip the routing rules and DNS entries naming tags that file lacks.
    pub async fn use_default_geo(&self, url: &str) -> Result<()> {
        let db = self.db();
        let mut f = geo_fallback(&db)?;
        if !f.iter().any(|u| u == url) {
            f.push(url.to_string());
        }
        db.set_kv(GEO_FALLBACK, &serde_json::to_string(&f)?)
    }

    /// "Keep the files from <date>" after a failed download of `url`: its record counts as fresh; the next try is when
    /// the provider asks again.
    pub async fn keep_geo(&self, url: &str, now: UnixSecs) -> Result<()> {
        let db = self.db();
        let Some(mut r) = db.assets()?.into_iter().find(|r| r.url.as_deref() == Some(url)) else {
            return Err(CoreError::NotFound(format!("asset source {url}")));
        };
        r.fetched_at = Some(now.0);
        db.put_asset(&r)
    }

    /// The provider geo files `group` names that aren't downloaded yet and aren't on the default files: what the
    /// Add sheet downloads after adding a subscription.
    pub async fn pending_geo(&self, group: GroupId) -> Result<Vec<String>> {
        let db = self.db();
        let GroupKind::Subscription(s) = db.group(group)?.kind else { return Ok(Vec::new()) };
        let Some(r) = &s.provider.routing else { return Ok(Vec::new()) };
        let (records, fallback) = (db.assets()?, geo_fallback(&db)?);
        let mut out: Vec<String> = Vec::new();
        for kind in [GeoKind::GeoIp, GeoKind::GeoSite] {
            if let Some(u) = r.geo_files.url(kind)
                && !records.iter().any(|a| a.url.as_deref() == Some(u))
                && !fallback.iter().any(|f| f == u)
                && !out.iter().any(|o| o == u)
            {
                out.push(u.to_string());
            }
        }
        Ok(out)
    }

    /// Provider geo files on "use the default files".
    pub async fn geo_fallback(&self) -> Result<Vec<String>> {
        geo_fallback(&self.db())
    }

    pub async fn assets(&self) -> Result<Vec<AssetRecord>> {
        self.db().assets()
    }

    /// Forgets the assets nothing uses and returns their file names for the UI to delete: a provider geo file no
    /// subscription names any more, every `.dat` but the newest of its role (older updates), and a `.srs` made from
    /// a forgotten `.dat`. Call it after a subscription is deleted or refreshed and after an asset is registered.
    pub async fn prune_assets(&self) -> Result<Vec<String>> {
        let db = self.db();
        let wanted = provider_geo_files(&db)?;
        let records = db.assets()?; // newest first
        let (mut roles, mut kept, mut gone) = (Vec::new(), Vec::new(), Vec::new());
        for r in records.iter().filter(|r| r.asset.format == AssetFormat::Dat) {
            let used = match &r.role {
                AssetRole::GeoDatFrom { kind, url } => wanted.contains(&(*kind, url.clone())),
                _ => true,
            };
            if used && !roles.contains(&&r.role) {
                roles.push(&r.role);
                kept.push(&r.asset.sha256);
            } else {
                gone.push(r);
            }
        }
        for r in &records {
            if let AssetRole::Srs { source, .. } = &r.role
                && !kept.contains(&source)
            {
                gone.push(r);
            }
        }
        let mut f = geo_fallback(&db)?;
        let n = f.len();
        f.retain(|u| wanted.iter().any(|(_, w)| w == u));
        if f.len() != n {
            db.set_kv(GEO_FALLBACK, &serde_json::to_string(&f)?)?;
        }
        for r in &gone {
            db.delete_asset(&r.asset.sha256)?;
        }
        Ok(gone.iter().map(|r| r.asset.file_name()).collect())
    }

    // ---- connect ----

    /// The typed plan for the runner. Fails with `MissingAssets` when a geo conversion must be registered first.
    pub async fn connect_plan(&self, target: ConnectTarget) -> Result<ConnectPlan> {
        let db = self.db();
        let global = db.settings()?;
        // a balancer, maintenance servers and deprecated ones last: what automatic selection may pick (§4.3)
        let auto = |list: Vec<Server>| -> Vec<Server> {
            let (normal, deprecated): (Vec<Server>, Vec<Server>) = list
                .into_iter()
                .filter(|s| s.protocol != crate::usub::BALANCER && s.display.status != crate::model::ServerStatus::Maintenance)
                .partition(|s| s.display.status != crate::model::ServerStatus::Deprecated);
            let mut out = self.by_latency(normal);
            out.extend(self.by_latency(deprecated));
            out
        };
        let mut balancer_members = 0;
        let mut balancer = None;
        let candidates: Vec<Server> = match target {
            ConnectTarget::Server(id) if db.server(id)?.protocol == crate::usub::BALANCER => {
                // §4.6: a balancer connects through its members (failover order, or lowest latency first)
                let b = db.server(id)?;
                if b.inert {
                    return Err(CoreError::NotFound(b.display.unusable.unwrap_or_else(|| "an unusable balancer".into())));
                }
                let doc: crate::usub::balancer::Balancer = serde_json::from_value(b.data.value.clone()).unwrap_or_default();
                let rows = db.servers(b.group)?;
                let members: Vec<Server> = doc
                    .member_ids
                    .iter()
                    .filter_map(|m| rows.iter().find(|r| r.stable_key.as_deref() == Some(m.as_str())).cloned())
                    .filter(|s| !s.inert && s.protocol != crate::usub::BALANCER && s.display.status != crate::model::ServerStatus::Maintenance)
                    .collect();
                balancer_members = members.len();
                let h = &doc.health_check;
                balancer = Some(crate::plan::PlanBalancer {
                    strategy: doc.strategy.clone(),
                    url: if h.url.is_empty() { global.latency_url.clone() } else { h.url.clone() },
                    interval_secs: h.interval_secs,
                    timeout_ms: h.timeout_ms,
                    max_failures: h.max_failures,
                });
                if doc.strategy == "FAILOVER" { members } else { self.by_latency(members) }
            }
            ConnectTarget::Server(id) => {
                let s = db.server(id)?;
                let mut rest = match global.failover {
                    crate::settings::Failover::Off => Vec::new(),
                    crate::settings::Failover::SameGroup => db.servers(s.group)?,
                    crate::settings::Failover::Anywhere => {
                        // the server's own group first, then every other group by latency
                        let mut all = db.servers(s.group)?;
                        for g in db.groups()?.into_iter().filter(|g| g.id != s.group) {
                            all.extend(db.servers(g.id)?);
                        }
                        all
                    }
                };
                rest.retain(|o| o.id != s.id);
                std::iter::once(s).chain(auto(rest)).collect()
            }
            ConnectTarget::Auto(g) => auto(db.servers(g)?),
            ConnectTarget::AutoAll => {
                let mut all = Vec::new();
                for g in db.groups()? {
                    all.extend(db.servers(g.id)?);
                }
                auto(all)
            }
        };
        let candidates: Vec<Server> = candidates.into_iter().filter(|s| !s.inert).collect();
        if candidates.is_empty() {
            return Err(CoreError::NotFound("no usable server".into()));
        }
        // a balancer always fails over across its members
        let take = if balancer_members > 0 {
            balancer_members
        } else if global.failover != crate::settings::Failover::Off {
            1 + FAILOVER_MAX
        } else {
            1
        };
        let mut servers = Vec::new();
        for (i, s) in candidates.into_iter().take(take).enumerate() {
            let mut resolved = resolved(&db, &global, &s)?;
            // the plan carries what can actually be applied (e.g. WireGuard is TUN-only)
            let m = module(&s.protocol)?;
            let notices = ignored_mode(&m.capabilities(), resolved.traffic_mode.value).map(String::from).into_iter().collect();
            resolved.traffic_mode.value = intersect(
                &m.capabilities(),
                &self.platform,
                &resolved,
                global.latency_method,
                global.kill_switch,
            )
            .traffic_mode;
            let chain = match chain(&db, &s.name, &s.protocol, &s.data.value, Some(s.id)) {
                // a failover candidate with a broken chain is skipped; the chosen server's error is the user's
                Err(CoreError::Dialer { .. }) if i > 0 || balancer_members > 0 => continue,
                r => r?,
            };
            servers.push(PlanServer {
                id: s.id,
                name: s.name,
                protocol: s.protocol,
                data: s.data,
                resolved,
                chain,
                notices,
            });
        }
        let records = db.assets()?;
        let fallback = geo_fallback(&db)?;
        for s in &mut servers {
            default_geo(&mut s.resolved, &fallback, &records);
        }
        let mut geo = geo_assets(&records, &servers)?;
        geo.remote = global.rule_sets.clone();
        Ok(ConnectPlan {
            servers,
            balancer,
            settings: PlanSettings {
                kill_switch: global.kill_switch,
                socks_port: global.socks_port,
                http_port: global.http_port,
                allow_lan: global.allow_lan,
                log_level: global.log_level,
                strict_route: global.strict_route,
                port_mode: global.port_mode,
                mixed_port: global.mixed_port,
                proxy_auth: (!global.proxy_user.is_empty()).then(|| (global.proxy_user.clone(), global.proxy_password.clone())),
                failover_after: global.failover_after,
                // Settings has one log level: each core gets it in its own terms
                xray: crate::settings::XrayOptions { log_level: global.log_level.for_engines().0.into(), ..global.xray.clone() },
                sing_box: crate::settings::SingBoxOptions { log_level: global.log_level.for_engines().1.into(), ..global.sing_box.clone() },
                keep_logs: global.keep_logs,
                server_resolver: global.server_resolver.clone(),
                l3_routing: global.l3_routing,
                tun_core: global.tun_core,
                probe_url: global.latency_url.clone(),
                geo,
            },
        })
    }

    /// Measured servers first (lowest latency), then unmeasured ones in provider order.
    fn by_latency(&self, mut servers: Vec<Server>) -> Vec<Server> {
        let lat = self.latency.lock().unwrap_or_else(|e| e.into_inner());
        servers.sort_by_key(|s| {
            lat.get(&s.id)
                .copied()
                .flatten()
                .map_or((1, 0), |ms| (0, ms))
        });
        servers
    }

    /// The UI writes a finished session's record (the runner holds no database).
    pub async fn record_session(
        &self,
        server: ServerId,
        started: UnixSecs,
        ended: UnixSecs,
        up: u64,
        down: u64,
        outcome: &str,
    ) -> Result<()> {
        self.db()
            .record_session(server, started.0, ended.0, up, down, outcome)
    }

    /// The UI mirrors runner state; this forwards it to the sink (and later records finished sessions).
    /// A Connected state also puts its server first in [`Core::recent`].
    pub async fn report_session(&self, event: SessionEvent) {
        let connected = match event.state {
            SessionState::Connected { server } => Some(server),
            _ => None,
        };
        *self.connected.lock().unwrap_or_else(|e| e.into_inner()) = connected;
        if let Some(server) = connected {
            self.push_recent(server);
        }
        self.emit(Event::Session(event));
    }

    /// The last [`RECENT_MAX`] servers a session connected to, newest first; deleted ones are left out.
    pub async fn recent(&self) -> Result<Vec<ServerId>> {
        let db = self.db();
        Ok(recent_ids(&db).into_iter().filter(|id| db.server(*id).is_ok()).collect())
    }

    fn push_recent(&self, server: ServerId) {
        let db = self.db();
        let old = recent_ids(&db);
        let mut ids: Vec<ServerId> = std::iter::once(server).chain(old.iter().copied().filter(|id| *id != server)).collect();
        ids.truncate(RECENT_MAX);
        // the same state is reported again (a status poll, a restarted UI): write only a change
        if ids != old
            && let Ok(v) = serde_json::to_string(&ids)
        {
            let _ = db.set_kv("recent", &v);
        }
    }
}

/// How many servers [`Core::recent`] keeps.
pub const RECENT_MAX: usize = 5;

fn recent_ids(db: &Store) -> Vec<ServerId> {
    db.kv("recent").ok().flatten().and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default()
}

fn module(id: &str) -> Result<&'static dyn ProtocolModule> {
    registry::module(id).ok_or_else(|| CoreError::UnknownProtocol(id.to_string()))
}

/// The pointer of a protocol's dialer: its form's first `FieldKind::Server` field.
fn dialer_key(protocol: &str) -> Option<&'static str> {
    let form = registry::module(protocol)?.form();
    Some(form.fields().into_iter().find(|f| matches!(f.kind, foxy_module::FieldKind::Server { .. }))?.key)
}

/// The server a document dials through.
pub fn dialer_of(protocol: &str, data: &Value) -> Option<ServerId> {
    data.pointer(dialer_key(protocol)?)?.as_i64().map(ServerId)
}

/// The document without its dialer: a local server id means nothing on another device.
pub fn without_dialer(protocol: &str, mut data: Value) -> Value {
    if let Some((parent, last)) = dialer_key(protocol).and_then(|k| k.rsplit_once('/'))
        && let Some(Value::Object(o)) = data.pointer_mut(parent)
    {
        o.remove(last);
    }
    data
}

/// The `dialerProxy` chain of a server (`id`; `None` for an unsaved draft): every hop must exist and be an Xray
/// protocol, the chain may not loop and is at most [`DIALER_DEPTH`] long.
fn chain(db: &Store, name: &str, protocol: &str, data: &Value, id: Option<ServerId>) -> Result<Vec<ChainHop>> {
    let err = |message, name: &str, dialer: &str| CoreError::Dialer { message, name: name.into(), dialer: dialer.into() };
    let mut out: Vec<ChainHop> = Vec::new();
    let mut seen: Vec<ServerId> = id.into_iter().collect();
    let (mut cur_name, mut cur_protocol, mut cur_data) = (name.to_string(), protocol.to_string(), data.clone());
    while let Some(d) = dialer_of(&cur_protocol, &cur_data) {
        if seen.contains(&d) {
            return Err(err("error-dialer-loop", name, &cur_name));
        }
        if out.len() == DIALER_DEPTH {
            return Err(err("error-dialer-depth", name, &cur_name));
        }
        let hop = match db.server(d) {
            Err(CoreError::NotFound(_)) => return Err(err("error-dialer-missing", &cur_name, "")),
            r => r?,
        };
        if !matches!(module(&hop.protocol)?.outbound(&hop.data.value), Ok(foxy_module::Outbound::Xray(_))) {
            return Err(err("error-dialer-unsupported", &cur_name, &hop.name));
        }
        seen.push(d);
        (cur_name, cur_protocol, cur_data) = (hop.name.clone(), hop.protocol.clone(), hop.data.value.clone());
        out.push(ChainHop { id: hop.id, name: hop.name, protocol: hop.protocol, data: hop.data });
    }
    Ok(out)
}

/// A preview needs a 2xx answer (status 0 = a platform that reports only the body).
fn refuse_status(r: &HttpResponse) -> Result<()> {
    if r.status != 0 && !(200..300).contains(&r.status) {
        return Err(import::ImportError::Usub(format!("the server answered HTTP {}", r.status)).into());
    }
    Ok(())
}

/// A subscription's login and USUB state, for logging in again.
fn db_login(db: &Store, g: GroupId) -> Result<(Option<crate::usub::login::Login>, Option<crate::model::UsubState>)> {
    match db.group(g)?.kind {
        GroupKind::Subscription(s) => Ok((s.login, s.usub)),
        GroupKind::User => Err(CoreError::ReadOnly("not a subscription group")),
    }
}

fn sub_request(s: &Subscription, lang: &str) -> Result<HttpRequest> {
    let u = s.usub.as_ref();
    // a backup is tried with a full body: its ETags belong to another origin
    let backup = u.and_then(|u| u.backups.get(u.backup?));
    let url = backup.unwrap_or(&s.url);
    let mut r = request(url, s.etag.as_deref().filter(|_| backup.is_none()), lang)?;
    r.via = s.fetch_via;
    if let Some(l) = &s.login {
        l.authorize(&mut r);
    }
    // §6.5: with the complete state of that ETag, a partial body may answer
    if let Some(b) = usub_base(s) {
        r.headers.push(("USUB-Base".into(), b.to_string()));
    }
    if u.is_some_and(|u| !u.pinned_keys.is_empty() || u.want_sig) {
        r.signature_file = Some(sig_url(url));
    }
    Ok(r)
}

fn pinned_prev(prev: Option<&crate::model::UsubState>) -> bool {
    prev.is_some_and(|p| !p.pinned_keys.is_empty())
}

/// The `USUB-Base` this client sends: the ETag of the applied USUB body whose sections it holds, on the main URL.
fn usub_base(s: &Subscription) -> Option<&str> {
    s.usub.as_ref().filter(|u| u.backup.is_none() && u.sections.is_object())?;
    s.etag.as_deref()
}

/// The `.sig` file of a subscription URL: `.sig` appended to the path, query unchanged (§8.2).
fn sig_url(url: &str) -> String {
    let url = url.split('#').next().unwrap_or(url);
    let (path, q) = url.split_once('?').map_or((url, None), |(p, q)| (p, Some(q)));
    // an empty path is "/": never append to the host name
    let slash = if path["https://".len().min(path.len())..].contains('/') { "" } else { "/" };
    match q {
        Some(q) => format!("{path}{slash}.sig?{q}"),
        None => format!("{path}{slash}.sig"),
    }
}

/// Parses a fetched body and checks it against the subscription's pins (USUB §8.2): once a key is pinned only
/// signed USUB bodies with the pinned id and no older `issued_at` are accepted. Moves, backups and the login URL
/// count only when the body is signed.
fn read_body(prev: Option<&crate::model::UsubState>, response: &HttpResponse, sent_base: Option<&str>) -> Result<ImportOutcome> {
    let base = sent_base.zip(prev.map(|p| &p.sections));
    // headers aren't signed: once a key is pinned, everything comes from the signed body
    let header_meta = if pinned_prev(prev) { Default::default() } else { meta::from_headers(&response.headers) };
    let mut o = import::parse_based(&response.body, header_meta, base)?;
    let pinned = prev.is_some_and(|p| !p.pinned_keys.is_empty());
    let Some(st) = o.usub.as_mut() else {
        if pinned {
            return Err(import::ImportError::Usub("the subscription is signed; this answer isn't a signed USUB body".into()).into());
        }
        return Ok(o);
    };
    let keys = st.body_keys.take();
    let trust = crate::usub::sign::check(prev, st, &response.body, &response.headers, keys.as_deref())
        .map_err(|e| import::ImportError::Usub(e.0))?;
    if trust != crate::usub::sign::Trust::Signed {
        let ignored: Vec<&str> = [("moved_to", st.moved_to.is_some()), ("backups", !st.backups.is_empty()), ("login_url", st.login_url.is_some())]
            .into_iter()
            .filter_map(|(k, set)| set.then_some(k))
            .collect();
        if !ignored.is_empty() {
            o.notes.push(format!("account {} ignored: the body isn't signed", ignored.join(", ")));
        }
        let st = o.usub.as_mut().expect("checked");
        st.moved_to = None;
        st.backups.clear();
        st.login_url = None;
    }
    Ok(o)
}

/// USUB §6.1: both USUB encodings first, legacy formats still allowed; the UI language when the user chose one.
const ACCEPT: &str = "application/vnd.usub.v1+protobuf, application/vnd.usub.v1+json;q=0.9, */*;q=0.1";

fn request(url: &str, etag: Option<&str>, lang: &str) -> Result<HttpRequest> {
    // Limitation: plain http is refused outright; add a per-group "allow http" switch if users need it
    if !url.starts_with("https://") {
        return Err(CoreError::Invalid(vec![FieldIssue::new(
            "url",
            "error-https-only",
        )]));
    }
    Ok(HttpRequest {
        url: url.to_string(),
        headers: [("Accept", Some(ACCEPT)), ("Accept-Language", Some(lang).filter(|l| !l.is_empty())), ("If-None-Match", etag)]
            .into_iter()
            .filter_map(|(k, v)| Some((k.to_string(), v?.to_string())))
            .collect(),
        user_agent: io_spec::user_agent(),
        timeout_ms: io_spec::SUBSCRIPTION_TIMEOUT_MS,
        max_bytes: io_spec::SUBSCRIPTION_MAX_BYTES,
        via: FetchVia::Current,
        signature_file: None,
        method: String::new(),
        body: None,
        no_redirects: false,
    })
}

fn etag(headers: &[(String, String)]) -> Option<String> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("etag"))
        .map(|(_, v)| v.clone())
}

fn apply_subscription(
    db: &mut Store,
    id: GroupId,
    o: &ImportOutcome,
    etag: Option<String>,
    now: UnixSecs,
) -> Result<()> {
    db.sync_subscription(id, &o.servers)?;
    // USUB `dialer_proxy`: the provider id becomes the stored server's id (checked in `usub::check_chains`)
    let rows = db.servers(id)?;
    for e in o.servers.iter().filter(|e| e.dialer.is_some()) {
        let by_key = |k: &Option<String>| rows.iter().find(|r| r.stable_key == *k);
        let (Some(row), Some(hop)) = (by_key(&e.stable_key), by_key(&e.dialer)) else { continue };
        let Some(key) = dialer_key(&row.protocol) else { continue };
        let mut row = row.clone();
        let Some((parent, last)) = key.rsplit_once('/') else { continue };
        if let Some(Value::Object(o)) = row.data.value.pointer_mut(parent) {
            o.insert(last.into(), hop.id.0.into());
            db.update_server(&row)?;
        }
    }
    let mut g = db.group(id)?;
    let GroupKind::Subscription(s) = &mut g.kind else {
        return Err(CoreError::ReadOnly("not a subscription group"));
    };
    s.meta = o.meta.clone();
    s.provider = Overrides {
        routing: o.routing.clone(),
        dns: o.dns.clone(),
        ..Default::default()
    };
    s.last_fetch = Some(now);
    s.last_error = None;
    s.etag = etag;
    let old = s.usub.take();
    s.usub = o.usub.clone();
    if let Some(u) = s.usub.as_mut() {
        u.moved_from = old.and_then(|o| o.moved_from);
        // a signed move (§8.3): the new URL from the next refresh on, with a full body; the old one is kept for undo
        if let Some(to) = u.moved_to.take().filter(|t| *t != s.url) {
            u.moved_from = Some((std::mem::replace(&mut s.url, to), now));
            s.etag = None;
        }
    }
    db.update_group(&g)
}

fn user_group(db: &Store, id: GroupId) -> Result<Group> {
    let g = db.group(id)?;
    match g.kind {
        GroupKind::User => Ok(g),
        GroupKind::Subscription(_) => Err(CoreError::ReadOnly(
            "subscription servers are read-only; duplicate to edit",
        )),
    }
}

/// Server → group (user overrides, then provider values) → global. Subscription servers skip the server layer.
fn resolved(db: &Store, global: &GlobalSettings, s: &Server) -> Result<Resolved> {
    let g = db.group(s.group)?;
    let (group, server) = effective_overrides(&g, &s.overrides);
    Ok(resolve(global, &group, server))
}

/// The group layer (user overrides over provider values) and the server layer (user groups only).
fn effective_overrides<'a>(g: &Group, server: &'a Overrides) -> (Overrides, Option<&'a Overrides>) {
    match &g.kind {
        GroupKind::User => (g.overrides.clone(), Some(server)),
        GroupKind::Subscription(sub) => {
            let o = &g.overrides;
            let p = &sub.provider;
            let merged = Overrides {
                dns: o.dns.clone().or_else(|| p.dns.clone()),
                routing: o.routing.clone().or_else(|| p.routing.clone()),
                traffic_mode: o.traffic_mode.or(p.traffic_mode),
                ipv6: o.ipv6.or(p.ipv6),
            };
            (merged, None)
        }
    }
}

/// The newest registered geo files, plus `.srs` conversions for L3 servers with geo rules.
/// Every provider geo file the subscription groups' provider routing names, deduplicated.
fn provider_geo_files(db: &Store) -> Result<Vec<(GeoKind, String)>> {
    let mut out = Vec::new();
    for g in db.groups()? {
        let GroupKind::Subscription(s) = &g.kind else { continue };
        let Some(r) = &s.provider.routing else { continue };
        for kind in [GeoKind::GeoIp, GeoKind::GeoSite] {
            if let Some(u) = r.geo_files.url(kind).map(str::to_string)
                && !out.contains(&(kind, u.clone()))
            {
                out.push((kind, u));
            }
        }
    }
    Ok(out)
}

/// The version the subscriptions naming provider geo file `url` ask for (the first one's, as for the file itself).
fn provider_geo_version(db: &Store, url: &str) -> Result<Option<crate::routing::GeoFileVersion>> {
    for g in db.groups()? {
        let GroupKind::Subscription(s) = &g.kind else { continue };
        let Some(r) = &s.provider.routing else { continue };
        for kind in [GeoKind::GeoIp, GeoKind::GeoSite] {
            if r.geo_files.url(kind) == Some(url) {
                return Ok(Some(r.geo_files.version(kind).clone()));
            }
        }
    }
    Ok(None)
}

/// Geo tags a server's routing and provider DNS name.
fn plan_geo_tags(s: &PlanServer) -> Vec<(GeoKind, String)> {
    let mut t = s.resolved.routing.value.geo_tags();
    for x in s.resolved.dns.value.geo_tags() {
        if !t.contains(&x) {
            t.push(x);
        }
    }
    t
}

const GEO_FALLBACK: &str = "geo_fallback";

/// Provider geo file URLs on "use the default files" ([`Core::use_default_geo`]).
fn geo_fallback(db: &Store) -> Result<Vec<String>> {
    Ok(match db.kv(GEO_FALLBACK)? {
        Some(v) => serde_json::from_str(&v)?,
        None => Vec::new(),
    })
}

fn forget_geo_fallback(db: &Store, url: &str) -> Result<()> {
    let mut f = geo_fallback(db)?;
    if f.iter().any(|u| u == url) {
        f.retain(|u| u != url);
        db.set_kv(GEO_FALLBACK, &serde_json::to_string(&f)?)?;
    }
    Ok(())
}

/// A provider geo file on "use the default files": its kind reads the bundled file, and the routing rules and DNS
/// entries naming tags that file lacks are skipped (a rule left with no matchers goes, and so does a DNS server
/// left with no domains, which would otherwise answer every name).
fn default_geo(r: &mut Resolved, fallback: &[String], records: &[AssetRecord]) {
    use crate::routing::Matcher;
    for kind in [GeoKind::GeoIp, GeoKind::GeoSite] {
        let routing = &mut r.routing.value;
        if !routing.geo_files.url(kind).is_some_and(|u| fallback.iter().any(|f| f == u)) {
            continue;
        }
        match kind {
            GeoKind::GeoIp => routing.geo_files.geoip = None,
            GeoKind::GeoSite => routing.geo_files.geosite = None,
        }
        let tags = records
            .iter()
            .find(|a| a.role == AssetRole::GeoDat(kind) && a.asset.format == AssetFormat::Dat)
            .map(|a| a.tags.clone())
            .unwrap_or_default();
        // Xray tags are case-insensitive and may carry an `@attribute`
        let known = |t: &str| {
            let t = t.split('@').next().unwrap_or(t);
            tags.iter().any(|x| x.eq_ignore_ascii_case(t))
        };
        let keep = |m: &Matcher| match (kind, m) {
            (GeoKind::GeoIp, Matcher::GeoIp(t)) | (GeoKind::GeoSite, Matcher::GeoSite(t)) => known(t),
            _ => true,
        };
        routing.rules.retain_mut(|rule| {
            let had = !rule.matchers.is_empty();
            rule.matchers.retain(keep);
            !had || !rule.matchers.is_empty()
        });
        let dns = &mut r.dns.value;
        if dns.options().is_none() {
            continue;
        }
        let crate::settings::Dns { servers, provider: Some(p) } = dns else { continue };
        p.hosts.retain(|h| keep(&h.domain));
        let gone: Vec<bool> = p
            .servers
            .iter_mut()
            .map(|s| {
                s.expect_ips.retain(keep);
                let had = !s.domains.is_empty();
                s.domains.retain(keep);
                had && s.domains.is_empty()
            })
            .collect();
        let (mut i, mut j) = (0, 0);
        servers.retain(|_| {
            i += 1;
            !gone[i - 1]
        });
        p.servers.retain(|_| {
            j += 1;
            !gone[j - 1]
        });
    }
}

/// Whether a connect would run this server on Xray for want of a rule set ([`generate::ProbeServer::srs_missing`]).
fn srs_missing(
    records: &[AssetRecord],
    fallback: &[String],
    mut resolved: Resolved,
    protocol: &str,
    data: &ModuleData,
    chain: &std::result::Result<Vec<ChainHop>, String>,
) -> bool {
    let Ok(chain) = chain else { return false };
    default_geo(&mut resolved, fallback, records);
    let s = PlanServer { id: ServerId(0), name: String::new(), protocol: protocol.into(), data: data.clone(), resolved, chain: chain.clone(), notices: Vec::new() };
    // a file still downloading or converting: the connect waits for it, so the probe can't predict the engine better
    geo_assets(records, std::slice::from_ref(&s)).map_or(true, |geo| !crate::routing::missing_srs(&s.resolved.routing.value, &geo).is_empty())
}

fn geo_assets(records: &[AssetRecord], servers: &[PlanServer]) -> Result<GeoAssets> {
    let mut geo = GeoAssets::default();
    // Limitation: one file per kind for the whole plan, so the first server naming a provider file decides; failover
    // across providers with different files uses that one. Make it per server (PlanServer.geo) when that matters.
    let provider = |kind: GeoKind| servers.iter().find_map(|s| s.resolved.routing.value.geo_files.url(kind).map(str::to_string));
    let dat = |kind: GeoKind| match provider(kind) {
        Some(url) => records
            .iter()
            .find(|r| r.role == (AssetRole::GeoDatFrom { kind, url: url.clone() }))
            .map(|r| r.asset.clone()),
        None => records
            .iter()
            .find(|r| r.role == AssetRole::GeoDat(kind) && r.asset.format == AssetFormat::Dat)
            .map(|r| r.asset.clone()),
    };
    // no fallback to the bundled file: the provider's tags may not exist there
    for kind in [GeoKind::GeoIp, GeoKind::GeoSite] {
        if let Some(url) = provider(kind)
            && dat(kind).is_none()
            && servers.iter().any(|s| plan_geo_tags(s).iter().any(|(k, _)| *k == kind))
        {
            return Err(CoreError::AssetPending(url));
        }
    }
    let needs: Vec<(GeoKind, String)> = servers
        .iter()
        .flat_map(|s| plan_geo_tags(s))
        .collect();
    if needs.iter().any(|(k, _)| *k == GeoKind::GeoIp) {
        geo.geoip_dat = dat(GeoKind::GeoIp);
    }
    if needs.iter().any(|(k, _)| *k == GeoKind::GeoSite) {
        geo.geosite_dat = dat(GeoKind::GeoSite);
    }
    let mut missing: Vec<MissingAsset> = needs
        .iter()
        .filter(|(k, _)| geo.dat(*k).is_none())
        .map(|(kind, tag)| MissingAsset {
            kind: *kind,
            tag: tag.clone(),
            format: AssetFormat::Dat,
            source: None,
        })
        .collect();
    for s in servers {
        // the engine that runs it, which options can change (a legacy VMess runs on sing-box, a pinned Hysteria2 on Xray)
        let native = registry::module(&s.protocol)
            .is_some_and(|m| !matches!(m.outbound(&s.data.value), Ok(foxy_module::Outbound::Xray(_))));
        // one Xray can also carry runs on sing-box when its rule sets are here, else on Xray: none are required
        if !native && !generate::sing_box_carries(&s.protocol, &s.data.value, &s.chain) {
            continue;
        }
        for (kind, tag) in plan_geo_tags(s) {
            if kind == GeoKind::GeoIp && tag == "private" || geo.srs(kind, &tag).is_some() {
                continue;
            }
            let source = geo
                .dat(kind)
                .map(|a| a.sha256.clone())
                .or_else(|| dat(kind).map(|a| a.sha256));
            let found = records.iter().find(|r| {
                matches!(&r.role, AssetRole::Srs { kind: k, tag: t, source: src } if *k == kind && *t == tag && Some(src) == source.as_ref())
            });
            match found {
                Some(r) => geo.srs.push(SrsAsset {
                    kind,
                    tag,
                    asset: r.asset.clone(),
                    cidrs: r.cidrs.clone(),
                }),
                None if native => missing.push(MissingAsset {
                    kind,
                    tag,
                    format: AssetFormat::Srs,
                    source,
                }),
                None => {}
            }
        }
    }
    if !missing.is_empty() {
        let mut seen = std::collections::HashSet::new();
        missing.retain(|m| seen.insert(m.clone()));
        return Err(CoreError::MissingAssets(missing));
    }
    Ok(geo)
}

#[cfg(test)]
mod tests;
