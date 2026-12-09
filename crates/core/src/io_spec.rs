//! I/O specs: what the platform should fetch or measure, and the raw results it hands back. Core never does I/O.

use foxy_module::LatencyMethod;
use serde::{Deserialize, Serialize};

use crate::model::{FetchVia, GroupId, ServerId};

/// Fixed by the app, never user-editable.
pub fn user_agent() -> String {
    format!("Foxy/{}", env!("CARGO_PKG_VERSION"))
}

pub const SUBSCRIPTION_MAX_BYTES: u64 = 8 * 1024 * 1024;
pub const SUBSCRIPTION_TIMEOUT_MS: u32 = 20_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum IoSpec {
    FetchSubscription {
        group: GroupId,
        request: HttpRequest,
    },
    /// Allowed through the kill switch.
    FetchAsset {
        url: String,
        etag: Option<String>,
        max_bytes: u64,
    },
    MeasureLatency {
        server: ServerId,
        method: LatencyMethod,
        host: String,
        port: u16,
    },
    /// USUB login: a new access token before the subscription fetch (§10.6); report it as `IoResult::Token`.
    RefreshToken {
        group: GroupId,
        request: HttpRequest,
    },
}

/// One logo fetch (`Core::logo_requests`); report it with `Core::report_logo` and its `kind`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogoRequest {
    pub kind: crate::usub::logo::LogoKind,
    pub request: HttpRequest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpRequest {
    pub url: String,
    /// Extra headers (`If-None-Match`…).
    pub headers: Vec<(String, String)>,
    pub user_agent: String,
    pub timeout_ms: u32,
    // Always HTTPS-only with TLS errors fatal (the SIP008 rule); `Core` refuses other URLs.
    pub max_bytes: u64,
    /// The subscription's "Fetch through" choice; the Add preview always fetches `Current`.
    pub via: FetchVia,
    /// USUB `.sig` file (§8.2): after a `200` without a `USUB-Signature` header, the platform fetches this URL (same
    /// headers minus `If-None-Match`, plus `Cache-Control: no-cache`, no redirects, at most 512 bytes) and, when it
    /// answers 2xx, adds its text to the response headers as `x-foxy-usub-sig-file`. `None` = don't fetch it.
    #[serde(default)]
    pub signature_file: Option<String>,
    /// `GET` (empty = GET), `POST` (login token requests, `body` form-encoded) or `DELETE` (logout).
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    pub body: Option<String>,
    /// Login requests and login subscriptions follow no redirect: a 3xx is the answer (§8.8).
    #[serde(default)]
    pub no_redirects: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum IoResult {
    Subscription {
        group: GroupId,
        result: Result<HttpResponse, IoFailure>,
    },
    Asset {
        url: String,
        result: Result<HttpResponse, IoFailure>,
    },
    Latency {
        server: ServerId,
        method: LatencyMethod,
        rtt_ms: Option<u32>,
    },
    Token {
        group: GroupId,
        result: Result<HttpResponse, IoFailure>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// A transport-level failure (DNS, TLS, timeout, size cap), in plain English.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IoFailure {
    pub message: String,
}
