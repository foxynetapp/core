//! USUB login (§10): OAuth 2.0 authorization code with PKCE (S256) for public native clients. Core builds and
//! checks every message; the platform runs the HTTP requests, opens the system browser and receives the callback
//! (loopback on desktop, a private-use scheme on mobile), and supplies the random bytes.

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Digest;

use super::Reject;
use crate::io_spec::{HttpRequest, HttpResponse, user_agent};
use crate::model::{FetchVia, UnixSecs};

const WELL_KNOWN: &str = "/.well-known/oauth-authorization-server";
const MAX_DOC: usize = 64 << 10;
const MAX_TOKEN: usize = 4096;
/// §8.7: login requests: 30 s in all.
const TIMEOUT_MS: u32 = 30_000;

fn b64url(b: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

fn enc(s: &str) -> String {
    percent_encoding::utf8_percent_encode(s, percent_encoding::NON_ALPHANUMERIC).to_string()
}

/// `https://host[:port]` of an https URL; `None` for anything else.
pub fn origin(url: &str) -> Option<String> {
    let rest = url.strip_prefix("https://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    // ASCII only: a lookalike host arrives as its `xn--` form, which is what the user is shown (§8.8)
    let ok = !authority.is_empty() && authority.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']'));
    ok.then(|| format!("https://{}", authority.to_ascii_lowercase()))
}

/// What the user typed or opened, as (login URL, issuer it must name) (§10.2): a provider address (`host[:port]`),
/// a login URL (`https://host/.well-known/oauth-authorization-server[/path]`), or a `usub://login` link's URL.
pub fn login_url(input: &str) -> Result<(String, String), Reject> {
    let input = input.trim();
    if let Some(o) = origin(input) {
        let path = &input[o.len()..];
        let tail = path.strip_prefix(WELL_KNOWN).ok_or_else(|| Reject("not a login URL (no /.well-known/oauth-authorization-server)".into()))?;
        if tail.contains(['?', '#']) || !(tail.is_empty() || tail.starts_with('/')) {
            return Err(Reject("not a login URL".into()));
        }
        return Ok((input.to_string(), format!("{o}{tail}")));
    }
    let host_ok = !input.is_empty() && input.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']'));
    if !host_ok || input.contains("://") {
        return Err(Reject("enter a provider address like example.com".into()));
    }
    // §10.2: a provider address means the USUB authorization server at `/usub`; no other well-known path is tried
    let host = input.to_ascii_lowercase();
    Ok((format!("https://{host}{WELL_KNOWN}/usub"), format!("https://{host}/usub")))
}

/// A plain GET for login (no redirects, JSON, no cookies).
pub fn get(url: &str) -> HttpRequest {
    HttpRequest {
        url: url.to_string(),
        headers: vec![("Accept".into(), "application/json".into())],
        user_agent: user_agent(),
        timeout_ms: TIMEOUT_MS,
        max_bytes: MAX_DOC as u64,
        via: FetchVia::Current,
        signature_file: None,
        method: "GET".into(),
        body: None,
        no_redirects: true,
    }
}

/// Validated authorization server metadata (§10.2, §8.8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Metadata {
    pub login_url: String,
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub subscription_url: String,
}

impl Metadata {
    /// The host shown before the browser opens (and its punycode form when it differs).
    pub fn host(&self) -> String {
        let authority = self.issuer["https://".len()..].split('/').next().unwrap_or_default();
        match authority.strip_prefix('[') {
            Some(v6) => v6.split(']').next().unwrap_or_default().to_string(),
            None => authority.split(':').next().unwrap_or_default().to_string(),
        }
    }
}

fn json(resp: &HttpResponse) -> Result<Value, Reject> {
    if resp.body.len() > MAX_DOC {
        return Err(Reject("the answer is larger than 64 KiB".into()));
    }
    serde_json::from_slice(&resp.body).map_err(|_| Reject("the answer isn't JSON".into()))
}

/// §10.2: issuer equal to the one the login URL was built from; all endpoints https, one origin, no fragment, at
/// most 2,048 characters; `S256` listed.
pub fn metadata(login_url: &str, expected_issuer: &str, resp: &HttpResponse) -> Result<Metadata, Reject> {
    if resp.status != 200 {
        return Err(Reject(format!("the provider offers no login here (HTTP {})", resp.status)));
    }
    let v = json(resp)?;
    let s = |k: &str| v[k].as_str().map(str::to_string).ok_or_else(|| Reject(format!("the login metadata has no {k}")));
    let m = Metadata {
        login_url: login_url.into(),
        issuer: s("issuer")?,
        authorization_endpoint: s("authorization_endpoint")?,
        token_endpoint: s("token_endpoint")?,
        subscription_url: s("usub_subscription_url")?,
    };
    if m.issuer != expected_issuer || m.issuer.contains(['?', '#']) {
        return Err(Reject("the login metadata names another issuer".into()));
    }
    let o = origin(&m.issuer);
    for u in [&m.authorization_endpoint, &m.token_endpoint, &m.subscription_url, &m.login_url] {
        if origin(u) != o || u.contains('#') || u.len() > 2048 {
            return Err(Reject("the login endpoints aren't all on the issuer's own https origin".into()));
        }
    }
    if !v["code_challenge_methods_supported"].as_array().is_some_and(|a| a.iter().any(|m| m == "S256")) {
        return Err(Reject("the provider doesn't support PKCE S256".into()));
    }
    Ok(m)
}

/// One authorization request in flight (kept in memory until the callback).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pending {
    pub meta: Metadata,
    pub client_id: String,
    pub redirect_uri: String,
    pub state: String,
    pub verifier: String,
    /// A `usub://login` link's key: the first body must be signed by it.
    pub key: Option<String>,
    /// The user's own name for this login (`usub_label`, at most 32 characters, never filled in by the app).
    pub label: String,
}

impl Pending {
    /// `random`: 64 fresh random bytes from the platform (32 for `state`, 32 for the PKCE verifier).
    pub fn new(meta: Metadata, client_id: &str, redirect_uri: &str, random: &[u8; 64], key: Option<String>, label: &str) -> Result<Self, Reject> {
        let loopback = redirect_uri.starts_with("http://127.0.0.1:") || redirect_uri.starts_with("http://[::1]:");
        let private = redirect_uri.split_once(":/").is_some_and(|(s, rest)| s.contains('.') && !rest.starts_with('/'));
        if !(loopback || private) || redirect_uri.contains(['?', '#']) || redirect_uri.starts_with("usub:") {
            return Err(Reject("the redirect URI must be a loopback or a private-use scheme (§10.3)".into()));
        }
        if client_id.is_empty() || client_id.len() > 128 || !client_id.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')) {
            return Err(Reject("bad client_id".into()));
        }
        Ok(Self {
            meta,
            client_id: client_id.into(),
            redirect_uri: redirect_uri.into(),
            state: b64url(&random[..32]),
            verifier: b64url(&random[32..]),
            key,
            label: label.chars().filter(|c| !c.is_control()).take(32).collect(),
        })
    }

    /// The page the browser opens (§10.3), the endpoint's own query kept.
    pub fn authorize_url(&self) -> String {
        let challenge = b64url(&sha2::Sha256::digest(self.verifier.as_bytes()));
        let sep = if self.meta.authorization_endpoint.contains('?') { '&' } else { '?' };
        format!(
            "{}{sep}response_type=code&client_id={}&redirect_uri={}&state={}&code_challenge={challenge}&code_challenge_method=S256",
            self.meta.authorization_endpoint,
            enc(&self.client_id),
            enc(&self.redirect_uri),
            self.state,
        )
    }

    /// §8.8: drop a callback whose `state` or `iss` is missing or different; `error` ends the login. Returns the
    /// token request for the code.
    pub fn callback(&self, url: &str) -> Result<HttpRequest, Reject> {
        let q = url.split_once('?').map(|(_, q)| q.split('#').next().unwrap_or(q)).unwrap_or_default();
        for k in ["code", "state", "iss", "error"] {
            if q.split('&').filter(|p| p.split('=').next() == Some(k)).count() > 1 {
                return Err(Reject(format!("the login answer repeats {k}; it is ignored")));
            }
        }
        let get = |k: &str| {
            q.split('&').find_map(|p| {
                let (a, b) = p.split_once('=')?;
                (a == k).then(|| percent_encoding::percent_decode_str(&b.replace('+', " ")).decode_utf8_lossy().into_owned())
            })
        };
        if get("state").as_deref() != Some(self.state.as_str()) || get("iss").as_deref() != Some(self.meta.issuer.as_str()) {
            return Err(Reject("the login answer isn't for this request (state or issuer); it is ignored".into()));
        }
        if let Some(e) = get("error") {
            return Err(Reject(if e == "access_denied" { "the login was cancelled".into() } else { format!("the login failed ({e})") }));
        }
        let code = get("code").filter(|c| !c.is_empty()).ok_or_else(|| Reject("the login answer has no code".into()))?;
        let mut form = format!(
            "grant_type=authorization_code&code={}&redirect_uri={}&client_id={}&code_verifier={}",
            enc(&code),
            enc(&self.redirect_uri),
            enc(&self.client_id),
            self.verifier
        );
        if !self.label.is_empty() {
            form.push_str(&format!("&usub_label={}", enc(&self.label)));
        }
        Ok(post(&self.meta.token_endpoint, form))
    }
}

fn post(url: &str, form: String) -> HttpRequest {
    let mut r = get(url);
    r.method = "POST".into();
    r.headers.push(("Content-Type".into(), "application/x-www-form-urlencoded".into()));
    r.body = Some(form);
    r
}

/// The tokens of a login, stored with its subscription. `Debug` redacts them.
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Login {
    pub login_url: String,
    pub issuer: String,
    pub token_endpoint: String,
    pub client_id: String,
    pub access_token: String,
    pub refresh_token: Option<String>,
    /// From `expires_in`; `None` = until the panel answers 401.
    pub expires_at: Option<UnixSecs>,
    /// Ended (invalid_grant, a second 401, three 404s): no automatic refresh until the user logs in again.
    pub logged_out: bool,
    /// 404s in a row (§10.6).
    pub not_found: u32,
    /// A token refresh is due before the next subscription fetch.
    pub refresh_due: bool,
    /// The last 401 already led to a token refresh: another 401 ends the login.
    pub retried: bool,
}

impl std::fmt::Debug for Login {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Login {{ issuer: {:?}, tokens: <redacted>, logged_out: {} }}", self.issuer, self.logged_out)
    }
}

/// What a token endpoint said (§10.4).
#[derive(Debug, PartialEq, Eq)]
pub enum TokenAnswer {
    Tokens { access: String, refresh: Option<String>, expires_in: Option<u64> },
    /// `invalid_grant`: the code or refresh token is no good; the login has ended.
    Ended,
    /// Any other failure (network, 5xx, another error): try again later, tokens kept.
    Failed(String),
}

pub fn token_answer(resp: &HttpResponse) -> TokenAnswer {
    let Ok(v) = json(resp) else { return TokenAnswer::Failed(format!("HTTP {}", resp.status)) };
    if resp.status != 200 {
        return match v["error"].as_str() {
            Some("invalid_grant") => TokenAnswer::Ended,
            other => TokenAnswer::Failed(other.unwrap_or("token request failed").to_string()),
        };
    }
    let access = v["access_token"].as_str().unwrap_or_default();
    let bearer = v["token_type"].as_str().is_some_and(|t| t.eq_ignore_ascii_case("bearer"));
    let refresh = v["refresh_token"].as_str().map(str::to_string);
    if access.is_empty() || !bearer || access.len() > MAX_TOKEN || refresh.as_ref().is_some_and(|r| r.len() > MAX_TOKEN) {
        return TokenAnswer::Failed("the token answer isn't a bearer token".into());
    }
    TokenAnswer::Tokens { access: access.into(), refresh, expires_in: v["expires_in"].as_u64() }
}

/// When a token runs out; a lifetime of a minute or less (which would always look run out) means "until a 401".
fn expiry(expires_in: Option<u64>, now: UnixSecs) -> Option<UnixSecs> {
    expires_in.filter(|s| *s > 60).map(|s| UnixSecs(now.0.saturating_add(s.min(i64::MAX as u64) as i64)))
}

impl Login {
    /// The login has ended (§10.6): no token is kept or sent, no automatic refresh.
    pub fn end(&mut self) {
        self.logged_out = true;
        self.access_token.clear();
        self.refresh_token = None;
        self.refresh_due = false;
    }

    pub fn from_pending(p: &Pending, access: String, refresh: Option<String>, expires_in: Option<u64>, now: UnixSecs) -> Self {
        Self {
            login_url: p.meta.login_url.clone(),
            issuer: p.meta.issuer.clone(),
            token_endpoint: p.meta.token_endpoint.clone(),
            client_id: p.client_id.clone(),
            access_token: access,
            refresh_token: refresh,
            expires_at: expiry(expires_in, now),
            ..Default::default()
        }
    }

    /// The token has run out by its own count, or will within the next minute (§10.6).
    pub fn expired(&self, now: UnixSecs) -> bool {
        self.expires_at.is_some_and(|e| e.0 <= now.0 + 60)
    }

    /// The refresh-token request, sent only to the token endpoint that issued the tokens.
    pub fn refresh_request(&self) -> Option<HttpRequest> {
        let rt = self.refresh_token.as_ref()?;
        Some(post(&self.token_endpoint, format!("grant_type=refresh_token&refresh_token={}&client_id={}", enc(rt), enc(&self.client_id))))
    }

    /// A rotated refresh token replaces the stored one; without one the stored one stays.
    pub fn refreshed(&mut self, access: String, refresh: Option<String>, expires_in: Option<u64>, now: UnixSecs) {
        self.access_token = access;
        if refresh.is_some() {
            self.refresh_token = refresh;
        }
        self.expires_at = expiry(expires_in, now);
        self.refresh_due = false;
    }

    /// The fetch of a login subscription: the token in a header, never in the URL, no redirects (§10.5).
    pub fn authorize(&self, r: &mut HttpRequest) {
        r.headers.push(("Authorization".into(), format!("Bearer {}", self.access_token)));
        r.no_redirects = true;
    }

    /// §10.7: the logout request, sent once; the tokens are forgotten whatever the answer.
    pub fn logout_request(&self, subscription_url: &str) -> HttpRequest {
        let mut r = get(subscription_url);
        r.method = "DELETE".into();
        self.authorize(&mut r);
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta_resp(issuer: &str) -> HttpResponse {
        let v = serde_json::json!({ "issuer": issuer, "authorization_endpoint": format!("{issuer}/oauth/authorize"),
            "token_endpoint": format!("{issuer}/oauth/token"), "usub_subscription_url": format!("{issuer}/usub/subscription"),
            "code_challenge_methods_supported": ["S256"], "response_types_supported": ["code"] });
        HttpResponse { status: 200, headers: vec![], body: v.to_string().into_bytes() }
    }

    #[test]
    fn discovery_and_pkce() {
        assert_eq!(login_url("panel.example.com").unwrap(), ("https://panel.example.com/.well-known/oauth-authorization-server/usub".into(), "https://panel.example.com/usub".into()));
        assert_eq!(login_url("https://panel.example.com/.well-known/oauth-authorization-server").unwrap().1, "https://panel.example.com", "a pasted login URL names its own issuer");
        assert_eq!(login_url("https://panel.example.com/.well-known/oauth-authorization-server/t1").unwrap().1, "https://panel.example.com/t1");
        assert!(login_url("https://panel.example.com/other").is_err());
        let (lu, iss) = login_url("panel.example.com").unwrap();
        assert!(metadata(&lu, &iss, &meta_resp("https://panel.example.com")).is_err(), "the root issuer isn't the USUB one");
        let m = metadata(&lu, &iss, &meta_resp("https://panel.example.com/usub")).unwrap();
        assert_eq!(m.host(), "panel.example.com");
        assert!(metadata(&lu, &iss, &meta_resp("https://evil.example.com")).is_err());
        let mut other = meta_resp("https://panel.example.com/usub");
        other.body = String::from_utf8(other.body).unwrap().replace("panel.example.com/usub/oauth/token", "evil.example.com/usub/oauth/token").into_bytes();
        assert!(metadata(&lu, &iss, &other).is_err());
        let p = Pending::new(m, "net.foxynet.foxy", "http://127.0.0.1:49152/callback", &[1; 64], None, "Laptop").unwrap();
        let url = p.authorize_url();
        assert!(url.starts_with("https://panel.example.com/usub/oauth/authorize?response_type=code&client_id=net%2Efoxynet%2Efoxy"));
        assert!(url.contains("&code_challenge_method=S256"));
        // RFC 7636 appendix B shape: challenge = BASE64URL(SHA256(verifier))
        assert!(url.contains(&format!("code_challenge={}", b64url(&sha2::Sha256::digest(p.verifier.as_bytes())))));
        assert!(Pending::new(p.meta.clone(), "a", "usub://cb", &[1; 64], None, "").is_err());
        assert!(Pending::new(p.meta.clone(), "a", "http://localhost:1/cb", &[1; 64], None, "").is_err());
        assert!(Pending::new(p.meta.clone(), "a", "net.foxynet.foxy:/oauth", &[1; 64], None, "").is_ok());
        // callback: state and iss must match
        let iss = enc("https://panel.example.com/usub");
        assert!(p.callback(&format!("http://127.0.0.1:49152/callback?code=C&state={}", p.state)).is_err());
        assert!(p.callback(&format!("http://127.0.0.1:49152/callback?code=C&state=x&iss={iss}")).is_err());
        let t = p.callback(&format!("http://127.0.0.1:49152/callback?code=C&state={}&iss={iss}", p.state)).unwrap();
        assert_eq!((t.method.as_str(), t.url.as_str()), ("POST", "https://panel.example.com/usub/oauth/token"));
        assert!(t.body.as_deref().unwrap().contains("code_verifier=") && t.body.as_deref().unwrap().contains("usub_label=Laptop"));
        assert!(p.callback(&format!("http://127.0.0.1:49152/callback?error=access_denied&state={}&iss={iss}", p.state)).unwrap_err().0.contains("cancelled"));
    }

    #[test]
    fn tokens() {
        let ok = HttpResponse { status: 200, headers: vec![], body: br#"{"access_token":"A","token_type":"bearer","expires_in":43200,"refresh_token":"R"}"#.to_vec() };
        assert_eq!(token_answer(&ok), TokenAnswer::Tokens { access: "A".into(), refresh: Some("R".into()), expires_in: Some(43200) });
        let ended = HttpResponse { status: 400, headers: vec![], body: br#"{"error":"invalid_grant"}"#.to_vec() };
        assert_eq!(token_answer(&ended), TokenAnswer::Ended);
        let mac = HttpResponse { status: 200, headers: vec![], body: br#"{"access_token":"A","token_type":"mac"}"#.to_vec() };
        assert!(matches!(token_answer(&mac), TokenAnswer::Failed(_)));
        let mut l = Login { access_token: "A".into(), refresh_token: Some("R".into()), expires_at: Some(UnixSecs(100)), token_endpoint: "https://p.example/t".into(), ..Default::default() };
        assert!(l.expired(UnixSecs(50)) && !l.expired(UnixSecs(30)));
        l.refreshed("B".into(), None, None, UnixSecs(0));
        assert_eq!((l.refresh_token.as_deref(), l.expires_at), (Some("R"), None));
        assert!(!format!("{l:?}").contains('B'));
        let mut r = get("https://p.example/s");
        l.authorize(&mut r);
        assert!(r.headers.contains(&("Authorization".into(), "Bearer B".into())) && r.no_redirects);
    }
}
