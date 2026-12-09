//! Xray `streamSettings` and `mux` as typed data, with their Xray JSON, share-link and form mappings.
//!
//! Share-link parameter names follow XTLS/Xray-core discussion #716 and v2rayN (`type`, `security`, `sni`, `fp`,
//! `alpn`, `pbk`, `sid`, `spx`, `pqv`, `pcs`, `path`, `host`, `mode`, `extra`, `serviceName`, `authority`).
//! `mptcp`, `tfo`, `ds`, `ka` and `mux` have no standard parameter; Foxy writes its own so a link round-trips. The
//! machine-local sockopt values (`dialer_proxy`, `mark`, `interface`) never leave the device.

mod form;
mod json;
pub mod doc;
pub mod usub;

use std::collections::BTreeMap;

use foxy_module::link::{LinkBuilder, ShareLink};
use foxy_module::{FieldIssue, ModuleError, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

pub use form::{XRAY_PROTOCOLS, mux_section, stream_sections};
use json::{bool_at, range_at, str_at, strs_at};

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct Stream {
    pub transport: Transport,
    pub security: Security,
    /// Flattened, so `mptcp` keeps its stored pointer `/stream/mptcp`.
    #[serde(flatten)]
    pub sockopt: Sockopt,
    #[serde(default, skip_serializing_if = "Extra::is_default")]
    pub extra: Extra,
}

/// Options of the transport and the dial that only Xray has (USUB `XrayStream` beyond the basics). Any of them
/// keeps the server on Xray. mKCP replaces the raw transport when `kcp` is set.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Extra {
    /// WebSocket / HTTPUpgrade request headers.
    #[serde(skip_serializing_if = "BTreeMap::is_empty", with = "header_list")]
    pub headers: BTreeMap<String, String>,
    /// WebSocket ping, seconds (0 = off).
    #[serde(skip_serializing_if = "is_zero")]
    pub heartbeat: u32,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub grpc_user_agent: String,
    #[serde(skip_serializing_if = "is_zero")]
    pub grpc_idle_timeout: u32,
    #[serde(skip_serializing_if = "is_zero")]
    pub grpc_health_check_timeout: u32,
    #[serde(skip_serializing_if = "is_false")]
    pub grpc_permit_without_stream: bool,
    #[serde(skip_serializing_if = "is_zero")]
    pub grpc_initial_windows_size: u32,
    /// Raw transport with HTTP/1.1 header obfuscation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_http: Option<RawHttp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kcp: Option<Kcp>,
    /// XHTTP's separate download path (Xray `downloadSettings`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub xhttp_download: Option<Box<XhttpDownload>>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub tcp_congestion: String,
    #[serde(skip_serializing_if = "is_zero")]
    pub keep_alive_interval: u32,
    #[serde(skip_serializing_if = "is_zero")]
    pub user_timeout: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub happy_eyeballs: Option<HappyEyeballs>,
    /// Applied when dialling this server: core runs it as a fragmenting freedom hop the server dials through.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fragment: Option<Fragment>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub noises: Vec<Noise>,
    /// Xray outbound `targetStrategy` (empty = `AsIs`): set on the outbound itself by `Stream::outbound`.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub target_strategy: String,
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RawHttp {
    pub hosts: Vec<String>,
    pub paths: Vec<String>,
    #[serde(with = "header_list")]
    pub headers: BTreeMap<String, String>,
}

/// Header maps as stored: `[{ "name", "value" }]` (what a form `List` edits); an object is read too.
mod header_list {
    use std::collections::BTreeMap;

    use serde::{Deserialize, Deserializer, Serializer};
    use serde_json::Value;

    pub fn serialize<S: Serializer>(m: &BTreeMap<String, String>, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(m.iter().map(|(k, v)| serde_json::json!({ "name": k, "value": v })))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<BTreeMap<String, String>, D::Error> {
        let text = |v: &Value| v.as_str().unwrap_or_default().to_string();
        Ok(match Value::deserialize(d)? {
            Value::Object(o) => o.iter().map(|(k, v)| (k.clone(), text(v))).collect(),
            Value::Array(a) => a.iter().map(|h| (text(&h["name"]), text(&h["value"]))).filter(|(k, _)| !k.trim().is_empty()).collect(),
            _ => BTreeMap::new(),
        })
    }
}

/// mKCP (0 = Xray's default). `header_type` `none`, `srtp`, `utp`, `wechat-video`, `dtls`, `wireguard`, `dns`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Kcp {
    pub mtu: u32,
    pub tti: u32,
    pub uplink_capacity: u32,
    pub downlink_capacity: u32,
    pub header_type: String,
    pub header_domain: String,
    pub seed: String,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct XhttpDownload {
    pub address: String,
    pub port: u16,
    pub stream: Stream,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct HappyEyeballs {
    pub try_delay_ms: u32,
    pub prioritize_ipv6: bool,
    pub interleave: u32,
    pub max_concurrent_try: u32,
}

/// Xray freedom `fragment`: `packets` `tlshello` or a range, `length` and `interval` ranges.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Fragment {
    pub packets: String,
    pub length: String,
    pub interval: String,
}

/// Xray freedom `noises` entry: `type` `rand`, `str`, `base64` or `hex`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Noise {
    #[serde(rename = "type")]
    pub kind: String,
    pub packet: String,
    pub delay: String,
}

impl Extra {
    /// No Xray-only option is set (a share link can carry the stream).
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// The same options read back from an Xray `streamSettings` object (fragment and noises live in a freedom
    /// outbound there, so they aren't read).
    fn read_xray(s: &Value) -> Self {
        let n = |v: &Value, k: &str| v.get(k).and_then(Value::as_u64).map_or(0, |x| x.min(u64::from(u32::MAX)) as u32);
        let text = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
        let map = |v: Option<&Value>| -> BTreeMap<String, String> {
            v.and_then(Value::as_object).map(|o| o.iter().filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_string()))).collect()).unwrap_or_default()
        };
        let mut e = Self::default();
        let network = str_at(s, "network").unwrap_or("tcp");
        let ws = s.get("wsSettings").or_else(|| s.get("httpupgradeSettings")).filter(|_| matches!(network, "ws" | "websocket" | "httpupgrade"));
        if let Some(w) = ws {
            e.headers = map(w.get("headers"));
            e.headers.remove("Host");
            e.heartbeat = n(w, "heartbeatPeriod");
        }
        if let Some(g) = s.get("grpcSettings").filter(|_| matches!(network, "grpc" | "gun")) {
            e.grpc_user_agent = text(g, "user_agent");
            e.grpc_idle_timeout = n(g, "idle_timeout");
            e.grpc_health_check_timeout = n(g, "health_check_timeout");
            e.grpc_permit_without_stream = bool_at(g, "permit_without_stream");
            e.grpc_initial_windows_size = n(g, "initial_windows_size");
        }
        let raw = s.get("rawSettings").or_else(|| s.get("tcpSettings"));
        if let Some(h) = raw.and_then(|r| r.get("header")).filter(|h| str_at(h, "type") == Some("http")) {
            let req = &h["request"];
            let mut headers = map(None);
            let mut hosts = Vec::new();
            for (k, v) in req["headers"].as_object().into_iter().flatten() {
                let vals: Vec<String> = v.as_array().into_iter().flatten().filter_map(|x| x.as_str().map(str::to_string)).collect();
                if k.eq_ignore_ascii_case("host") {
                    hosts = vals;
                } else if let Some(first) = vals.into_iter().next() {
                    headers.insert(k.clone(), first);
                }
            }
            e.raw_http = Some(RawHttp { hosts, paths: strs_at(req, "path"), headers });
        }
        if matches!(network, "kcp" | "mkcp") {
            let k = s.get("kcpSettings").cloned().unwrap_or_default();
            e.kcp = Some(Kcp {
                mtu: n(&k, "mtu"),
                tti: n(&k, "tti"),
                uplink_capacity: n(&k, "uplinkCapacity"),
                downlink_capacity: n(&k, "downlinkCapacity"),
                header_type: str_at(&k, "header.type").unwrap_or_default().to_string(),
                header_domain: str_at(&k, "header.domain").unwrap_or_default().to_string(),
                seed: text(&k, "seed"),
            });
        }
        if let Some(so) = s.get("sockopt") {
            e.tcp_congestion = text(so, "tcpCongestion");
            e.keep_alive_interval = n(so, "tcpKeepAliveInterval");
            e.user_timeout = n(so, "tcpUserTimeout");
            if let Some(h) = so.get("happyEyeballs") {
                e.happy_eyeballs = Some(HappyEyeballs {
                    try_delay_ms: n(h, "tryDelayMs"),
                    prioritize_ipv6: bool_at(h, "prioritizeIPv6"),
                    interleave: n(h, "interleave"),
                    max_concurrent_try: n(h, "maxConcurrentTry"),
                });
            }
        }
        e
    }

    /// Adds these options to an Xray `streamSettings` object built from the basics.
    fn write_xray(&self, s: &mut Map<String, Value>) {
        let obj = |s: &mut Map<String, Value>, k: &str| -> Map<String, Value> {
            s.get(k).and_then(Value::as_object).cloned().unwrap_or_default()
        };
        let network = s.get("network").and_then(Value::as_str).unwrap_or_default().to_string();
        if !self.headers.is_empty() || self.heartbeat != 0 {
            let key = if network == "ws" { "wsSettings" } else { "httpupgradeSettings" };
            let mut o = obj(s, key);
            if !self.headers.is_empty() {
                o.insert("headers".into(), json!(self.headers));
            }
            if self.heartbeat != 0 {
                o.insert("heartbeatPeriod".into(), self.heartbeat.into());
            }
            s.insert(key.into(), Value::Object(o));
        }
        if network == "grpc" {
            let mut o = obj(s, "grpcSettings");
            if !self.grpc_user_agent.is_empty() {
                o.insert("user_agent".into(), self.grpc_user_agent.clone().into());
            }
            for (k, v) in [("idle_timeout", self.grpc_idle_timeout), ("health_check_timeout", self.grpc_health_check_timeout), ("initial_windows_size", self.grpc_initial_windows_size)] {
                if v != 0 {
                    o.insert(k.into(), v.into());
                }
            }
            if self.grpc_permit_without_stream {
                o.insert("permit_without_stream".into(), true.into());
            }
            s.insert("grpcSettings".into(), Value::Object(o));
        }
        if let Some(h) = &self.raw_http {
            let mut headers = Map::new();
            if !h.hosts.is_empty() {
                headers.insert("Host".into(), h.hosts.clone().into());
            }
            for (k, v) in &h.headers {
                headers.insert(k.clone(), json!([v]));
            }
            let paths = if h.paths.is_empty() { vec!["/".to_string()] } else { h.paths.clone() };
            s.insert("rawSettings".into(), json!({ "header": { "type": "http", "request": { "path": paths, "headers": headers } } }));
        }
        if let Some(k) = &self.kcp {
            let mut o = Map::new();
            for (key, v) in [("mtu", k.mtu), ("tti", k.tti), ("uplinkCapacity", k.uplink_capacity), ("downlinkCapacity", k.downlink_capacity)] {
                if v != 0 {
                    o.insert(key.into(), v.into());
                }
            }
            if !matches!(k.header_type.as_str(), "" | "none") {
                let mut h = json!({ "type": k.header_type });
                if !k.header_domain.is_empty() {
                    h["domain"] = k.header_domain.clone().into();
                }
                o.insert("header".into(), h);
            }
            if !k.seed.is_empty() {
                o.insert("seed".into(), k.seed.clone().into());
            }
            s.insert("network".into(), "kcp".into());
            s.insert("kcpSettings".into(), Value::Object(o));
        }
        if let Some(d) = &self.xhttp_download {
            let mut down = d.stream.to_xray();
            down["address"] = d.address.clone().into();
            down["port"] = d.port.into();
            let mut x = obj(s, "xhttpSettings");
            let mut extra = x.get("extra").and_then(Value::as_object).cloned().unwrap_or_default();
            extra.insert("downloadSettings".into(), down);
            x.insert("extra".into(), Value::Object(extra));
            s.insert("xhttpSettings".into(), Value::Object(x));
        }
        let mut so = obj(s, "sockopt");
        if !self.tcp_congestion.is_empty() {
            so.insert("tcpCongestion".into(), self.tcp_congestion.clone().into());
        }
        if self.keep_alive_interval != 0 {
            so.insert("tcpKeepAliveInterval".into(), self.keep_alive_interval.into());
        }
        if self.user_timeout != 0 {
            so.insert("tcpUserTimeout".into(), self.user_timeout.into());
        }
        if let Some(h) = &self.happy_eyeballs {
            so.insert("happyEyeballs".into(), json!({ "tryDelayMs": h.try_delay_ms, "prioritizeIPv6": h.prioritize_ipv6,
                "interleave": h.interleave, "maxConcurrentTry": h.max_concurrent_try }));
        }
        // core turns these into a freedom hop the server dials through (`FRAGMENT_KEY`)
        if self.fragment.is_some() || !self.noises.is_empty() {
            let mut f = Map::new();
            if let Some(fr) = &self.fragment {
                f.insert("fragment".into(), json!({ "packets": fr.packets, "length": json::range_value(&fr.length), "interval": json::range_value(&fr.interval) }));
            }
            if !self.noises.is_empty() {
                let n: Vec<Value> = self.noises.iter().map(|n| {
                    let mut v = json!({ "type": n.kind, "packet": n.packet });
                    if !n.delay.is_empty() {
                        v["delay"] = json::range_value(&n.delay);
                    }
                    v
                }).collect();
                f.insert("noises".into(), n.into());
            }
            so.insert(FRAGMENT_KEY.into(), Value::Object(f));
        }
        if !so.is_empty() {
            s.insert("sockopt".into(), Value::Object(so));
        }
    }
}

/// In an Xray outbound's `streamSettings.sockopt`: the freedom settings (`fragment`, `noises`) core runs as the
/// hop this server dials through. Never reaches Xray as such.
pub const FRAGMENT_KEY: &str = foxy_module::XRAY_DIAL_FREEDOM;


/// Xray `streamSettings.sockopt`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Sockopt {
    /// `tcpMptcp`
    #[serde(skip_serializing_if = "is_false")]
    pub mptcp: bool,
    /// Another stored server (its id) this one dials through: core adds it as a chained outbound (`dialerProxy`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dialer_proxy: Option<i64>,
    /// `domainStrategy`; empty = Xray's `AsIs`.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub domain_strategy: String,
    /// `mark` (SO_MARK, Linux only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mark: Option<u32>,
    /// `tcpKeepAliveIdle` in seconds; `None` = the system's.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keep_alive: Option<u32>,
    /// `interface`; empty = core binds the physical adapter.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub interface: String,
    /// `tcpFastOpen`
    #[serde(skip_serializing_if = "is_false")]
    pub tcp_fast_open: bool,
}

/// Xray's `domainStrategy` values; the first is the default.
pub const DOMAIN_STRATEGIES: &[&str] = &[
    "AsIs", "UseIP", "UseIPv4", "UseIPv6", "UseIPv4v6", "UseIPv6v4", "ForceIP", "ForceIPv4", "ForceIPv6",
];

impl Sockopt {
    fn from_xray(s: &Value) -> Self {
        let num = |k: &str| s.get(k).and_then(Value::as_u64).and_then(|n| u32::try_from(n).ok());
        let text = |k: &str| s.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
        let ds = text("domainStrategy");
        Self {
            mptcp: bool_at(s, "tcpMptcp"),
            // a JSON import's dialerProxy names a tag, not a stored server; import refuses chained subs
            dialer_proxy: None,
            domain_strategy: if ds == "AsIs" { String::new() } else { ds },
            mark: num("mark").filter(|m| *m != 0),
            keep_alive: num("tcpKeepAliveIdle").filter(|k| *k != 0),
            interface: text("interface"),
            tcp_fast_open: bool_at(s, "tcpFastOpen"),
        }
    }

    /// The Xray object, or `None` when every value is the default. `dialerProxy` is core's to write.
    fn to_xray(&self) -> Option<Value> {
        let mut o = Map::new();
        if self.mptcp {
            o.insert("tcpMptcp".into(), true.into());
        }
        if !self.domain_strategy.is_empty() {
            o.insert("domainStrategy".into(), self.domain_strategy.clone().into());
        }
        if let Some(m) = self.mark {
            o.insert("mark".into(), m.into());
        }
        if let Some(k) = self.keep_alive {
            o.insert("tcpKeepAliveIdle".into(), k.into());
        }
        if !self.interface.is_empty() {
            o.insert("interface".into(), self.interface.clone().into());
        }
        if self.tcp_fast_open {
            o.insert("tcpFastOpen".into(), true.into());
        }
        (!o.is_empty()).then_some(Value::Object(o))
    }
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Transport {
    /// Xray "raw" (formerly "tcp"), no header obfuscation.
    #[default]
    Tcp,
    Ws {
        #[serde(default)]
        path: String,
        #[serde(default)]
        host: String,
    },
    Grpc {
        #[serde(default)]
        service_name: String,
        #[serde(default)]
        authority: String,
        #[serde(default, skip_serializing_if = "is_false")]
        multi_mode: bool,
    },
    HttpUpgrade {
        #[serde(default)]
        path: String,
        #[serde(default)]
        host: String,
    },
    Xhttp(Xhttp),
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Xhttp {
    pub path: String,
    pub host: String,
    /// `auto`, `packet-up`, `stream-up` or `stream-one`.
    pub mode: String,
    pub extra: XhttpExtra,
}

/// The XHTTP options that may sit in `xhttpSettings` itself or in its `extra` object (Xray merges both).
/// Ranges stay strings (`"100-1000"` or `"6"`) as Xray accepts either form.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct XhttpExtra {
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x_padding_bytes: Option<String>,
    #[serde(skip_serializing_if = "is_false")]
    pub no_grpc_header: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub no_sse_header: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sc_max_each_post_bytes: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sc_min_posts_interval_ms: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sc_max_buffered_posts: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sc_stream_up_server_secs: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uplink_chunk_size: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub xmux: Option<Xmux>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Xmux {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_concurrency: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_connections: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub c_max_reuse_times: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub h_max_request_times: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub h_max_reusable_secs: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub h_keep_alive_period: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Security {
    #[default]
    None,
    Tls(Tls),
    Reality(Reality),
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Tls {
    pub sni: String,
    /// uTLS fingerprint (`chrome`, `firefox`…); empty = Go's own TLS.
    pub fingerprint: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub alpn: Vec<String>,
    /// `pinnedPeerCertSha256`, hex.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub pinned_sha256: Vec<String>,
    #[serde(skip_serializing_if = "is_false")]
    pub allow_insecure: bool,
    /// `verifyPeerCertByName`: names the certificate may carry instead of `sni`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub verify_names: Vec<String>,
    /// `echConfigList`: base64 ECHConfigList, or a DNS source (`example.com+https://1.1.1.1/dns-query`).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub ech_config_list: String,
    /// Extra CA certificates (PEM blocks) to trust (`certificates` with `usage: verify`).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub ca: String,
    /// Trust only `ca`, not the system roots.
    #[serde(skip_serializing_if = "is_false")]
    pub disable_system_root: bool,
    /// `1.2`, `1.3`; empty = the engine's.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub min_version: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub max_version: String,
    /// Colon-separated Go suite names.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub cipher_suites: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub curves: Vec<String>,
    #[serde(skip_serializing_if = "is_false")]
    pub session_resumption: bool,
}

impl Tls {
    /// The PEM certificates in `ca`, one block each.
    pub fn ca_blocks(&self) -> Vec<String> {
        self.ca
            .split_inclusive("-----END CERTIFICATE-----")
            .map(str::trim)
            .filter(|b| b.contains("-----BEGIN "))
            .map(str::to_string)
            .collect()
    }

    fn read_xray(t: &Value, mut tls: Tls) -> Tls {
        tls.verify_names = split_list(str_at(t, "verifyPeerCertByName").unwrap_or_default());
        tls.ech_config_list = str_at(t, "echConfigList").unwrap_or_default().into();
        tls.ca = t
            .get("certificates")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|c| str_at(c, "usage") == Some("verify"))
            .filter_map(|c| {
                c.get("certificate").and_then(|l| {
                    l.as_str().map(str::to_string).or_else(|| {
                        l.as_array().map(|a| a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join("\n"))
                    })
                })
            })
            .collect::<Vec<_>>()
            .join("\n");
        tls.disable_system_root = bool_at(t, "disableSystemRoot");
        tls.min_version = str_at(t, "minVersion").unwrap_or_default().into();
        tls.max_version = str_at(t, "maxVersion").unwrap_or_default().into();
        tls.cipher_suites = str_at(t, "cipherSuites").unwrap_or_default().into();
        tls.curves = strs_at(t, "curvePreferences");
        tls.session_resumption = bool_at(t, "enableSessionResumption");
        tls
    }

    fn write_xray(&self, o: &mut Map<String, Value>) {
        let mut put = |k: &str, v: Value| {
            o.insert(k.into(), v);
        };
        if !self.verify_names.is_empty() {
            put("verifyPeerCertByName", self.verify_names.join(",").into());
        }
        if !self.ech_config_list.is_empty() {
            put("echConfigList", self.ech_config_list.clone().into());
        }
        let ca = self.ca_blocks();
        if !ca.is_empty() {
            let certs: Vec<Value> = ca
                .iter()
                .map(|b| json!({ "usage": "verify", "certificate": b.lines().collect::<Vec<_>>() }))
                .collect();
            put("certificates", certs.into());
        }
        if self.disable_system_root {
            put("disableSystemRoot", true.into());
        }
        if !self.min_version.is_empty() {
            put("minVersion", self.min_version.clone().into());
        }
        if !self.max_version.is_empty() {
            put("maxVersion", self.max_version.clone().into());
        }
        if !self.cipher_suites.is_empty() {
            put("cipherSuites", self.cipher_suites.clone().into());
        }
        if !self.curves.is_empty() {
            put("curvePreferences", self.curves.clone().into());
        }
        if self.session_resumption {
            put("enableSessionResumption", true.into());
        }
    }

    /// sing-box's `tls` object, or `None` when sing-box can't do exactly this: pinned certificates, names other
    /// than `sni`, ECH from a DNS source, an extra CA on top of the system roots, curve names or session
    /// resumption, an unknown uTLS fingerprint.
    pub fn to_sing_box(&self) -> Option<Value> {
        if !self.pinned_sha256.is_empty()
            || !self.verify_names.is_empty()
            || !self.curves.is_empty()
            || self.session_resumption
            || (!self.ca.is_empty() && !self.disable_system_root)
            || (self.disable_system_root && self.ca.is_empty())
        {
            return None;
        }
        let mut tls = json!({ "enabled": true });
        if !self.sni.is_empty() {
            tls["server_name"] = self.sni.clone().into();
        }
        if !self.alpn.is_empty() {
            tls["alpn"] = self.alpn.clone().into();
        }
        if self.allow_insecure {
            tls["insecure"] = true.into();
        }
        if !self.fingerprint.is_empty() {
            SING_BOX_FINGERPRINTS.contains(&self.fingerprint.as_str()).then_some(())?;
            tls["utls"] = json!({ "enabled": true, "fingerprint": self.fingerprint });
        }
        if !self.ech_config_list.is_empty() {
            // a base64 ECHConfigList only; a DNS source is Xray's
            if self.ech_config_list.contains('+') || self.ech_config_list.contains("://") {
                return None;
            }
            let pem = format!("-----BEGIN ECH CONFIGS-----\n{}\n-----END ECH CONFIGS-----", self.ech_config_list);
            tls["ech"] = json!({ "enabled": true, "config": pem.lines().collect::<Vec<_>>() });
        }
        let ca = self.ca_blocks();
        if !ca.is_empty() {
            tls["certificate"] = ca.into();
        }
        for (k, v) in [("min_version", &self.min_version), ("max_version", &self.max_version)] {
            if !v.is_empty() {
                tls[k] = v.clone().into();
            }
        }
        if !self.cipher_suites.is_empty() {
            tls["cipher_suites"] = self.cipher_suites.split(':').collect::<Vec<_>>().into();
        }
        Some(tls)
    }
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Reality {
    pub sni: String,
    pub fingerprint: String,
    pub public_key: String,
    pub short_id: String,
    pub spider_x: String,
    /// ML-DSA-65 verification key (`mldsa65Verify`, link `pqv`).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub mldsa65_verify: String,
}

/// Xray outbound-level mux (`mux` object). Kept as given: a provider's `concurrency` without `enabled` stays off.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Mux {
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub concurrency: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub xudp_concurrency: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub xudp_proxy_udp443: Option<String>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

// ---- Xray JSON -> model ----

impl Stream {
    /// Reads an Xray `streamSettings` object (missing = raw TCP, no security).
    pub fn from_xray(s: Option<&Value>) -> Result<Self> {
        let empty = Value::Object(Map::new());
        let s = s.unwrap_or(&empty);
        let network = str_at(s, "network").unwrap_or("tcp");
        let transport = match network {
            "tcp" | "raw" => {
                let settings = s.get("rawSettings").or_else(|| s.get("tcpSettings"));
                if let Some(t) = settings
                    .and_then(|t| str_at(t, "header.type"))
                    .filter(|t| !matches!(*t, "none" | "http"))
                {
                    return Err(ModuleError::Unsupported(format!("raw header type {t}")));
                }
                Transport::Tcp
            }
            // mKCP: the raw slot with `extra.kcp` (read below)
            "kcp" | "mkcp" => Transport::Tcp,
            "ws" | "websocket" => {
                let w = s.get("wsSettings").unwrap_or(&empty);
                let host = str_at(w, "host")
                    .or_else(|| str_at(w, "headers.Host"))
                    .unwrap_or_default();
                Transport::Ws {
                    path: str_at(w, "path").unwrap_or_default().into(),
                    host: host.into(),
                }
            }
            "grpc" | "gun" => {
                let g = s.get("grpcSettings").unwrap_or(&empty);
                Transport::Grpc {
                    service_name: str_at(g, "serviceName").unwrap_or_default().into(),
                    authority: str_at(g, "authority").unwrap_or_default().into(),
                    multi_mode: bool_at(g, "multiMode"),
                }
            }
            "httpupgrade" => {
                let h = s.get("httpupgradeSettings").unwrap_or(&empty);
                Transport::HttpUpgrade {
                    path: str_at(h, "path").unwrap_or_default().into(),
                    host: str_at(h, "host").unwrap_or_default().into(),
                }
            }
            "xhttp" | "splithttp" => {
                let x = s
                    .get("xhttpSettings")
                    .or_else(|| s.get("splithttpSettings"))
                    .unwrap_or(&empty);
                let mut extra = XhttpExtra::from_xray(x);
                if let Some(e) = x.get("extra") {
                    extra.merge(XhttpExtra::from_xray(e));
                }
                Transport::Xhttp(Xhttp {
                    path: str_at(x, "path").unwrap_or_default().into(),
                    host: str_at(x, "host").unwrap_or_default().into(),
                    mode: str_at(x, "mode").unwrap_or("auto").into(),
                    extra,
                })
            }
            other => return Err(ModuleError::Unsupported(format!("transport {other}"))),
        };
        let security = match str_at(s, "security").unwrap_or("none") {
            "none" | "" => Security::None,
            "tls" => {
                let t = s.get("tlsSettings").unwrap_or(&empty);
                Security::Tls(Tls::read_xray(t, Tls {
                    sni: str_at(t, "serverName").unwrap_or_default().into(),
                    fingerprint: str_at(t, "fingerprint").unwrap_or_default().into(),
                    alpn: strs_at(t, "alpn"),
                    pinned_sha256: split_list(
                        str_at(t, "pinnedPeerCertSha256").unwrap_or_default(),
                    ),
                    allow_insecure: bool_at(t, "allowInsecure"),
                    ..Default::default()
                }))
            }
            "reality" => {
                let r = s.get("realitySettings").unwrap_or(&empty);
                Security::Reality(Reality {
                    sni: str_at(r, "serverName").unwrap_or_default().into(),
                    fingerprint: str_at(r, "fingerprint").unwrap_or_default().into(),
                    public_key: str_at(r, "publicKey")
                        .or_else(|| str_at(r, "password"))
                        .unwrap_or_default()
                        .into(),
                    short_id: str_at(r, "shortId").unwrap_or_default().into(),
                    spider_x: str_at(r, "spiderX").unwrap_or_default().into(),
                    mldsa65_verify: str_at(r, "mldsa65Verify").unwrap_or_default().into(),
                })
            }
            other => return Err(ModuleError::Unsupported(format!("security {other}"))),
        };
        Ok(Self {
            transport,
            security,
            sockopt: s.get("sockopt").map(Sockopt::from_xray).unwrap_or_default(),
            extra: Extra::read_xray(s),
        })
    }

    /// The Xray `streamSettings` object. `sockopt.interface` is added later by core.
    pub fn to_xray(&self) -> Value {
        let mut s = Map::new();
        let (network, key, settings) = match &self.transport {
            Transport::Tcp => ("raw", None, Value::Null),
            Transport::Ws { path, host } => (
                "ws",
                Some("wsSettings"),
                json!({ "path": path, "host": host }),
            ),
            Transport::Grpc {
                service_name,
                authority,
                multi_mode,
            } => (
                "grpc",
                Some("grpcSettings"),
                json!({ "serviceName": service_name, "authority": authority, "multiMode": multi_mode }),
            ),
            Transport::HttpUpgrade { path, host } => (
                "httpupgrade",
                Some("httpupgradeSettings"),
                json!({ "path": path, "host": host }),
            ),
            Transport::Xhttp(x) => {
                let mut o = Map::new();
                o.insert("path".into(), x.path.clone().into());
                if !x.host.is_empty() {
                    o.insert("host".into(), x.host.clone().into());
                }
                o.insert("mode".into(), x.mode.clone().into());
                let extra = x.extra.to_xray();
                if !extra.as_object().is_some_and(Map::is_empty) {
                    o.insert("extra".into(), extra);
                }
                ("xhttp", Some("xhttpSettings"), Value::Object(o))
            }
        };
        s.insert("network".into(), network.into());
        if let Some(key) = key {
            s.insert(key.into(), settings);
        }
        match &self.security {
            Security::None => {
                s.insert("security".into(), "none".into());
            }
            Security::Tls(t) => {
                s.insert("security".into(), "tls".into());
                let mut o = Map::new();
                o.insert("serverName".into(), t.sni.clone().into());
                if !t.fingerprint.is_empty() {
                    o.insert("fingerprint".into(), t.fingerprint.clone().into());
                }
                if !t.alpn.is_empty() {
                    o.insert("alpn".into(), t.alpn.clone().into());
                }
                if !t.pinned_sha256.is_empty() {
                    o.insert(
                        "pinnedPeerCertSha256".into(),
                        t.pinned_sha256.join(",").into(),
                    );
                }
                if t.allow_insecure {
                    o.insert("allowInsecure".into(), true.into());
                }
                t.write_xray(&mut o);
                s.insert("tlsSettings".into(), Value::Object(o));
            }
            Security::Reality(r) => {
                s.insert("security".into(), "reality".into());
                let mut o = Map::new();
                o.insert("serverName".into(), r.sni.clone().into());
                o.insert("fingerprint".into(), r.fingerprint.clone().into());
                o.insert("publicKey".into(), r.public_key.clone().into());
                o.insert("shortId".into(), r.short_id.clone().into());
                o.insert("spiderX".into(), r.spider_x.clone().into());
                if !r.mldsa65_verify.is_empty() {
                    o.insert("mldsa65Verify".into(), r.mldsa65_verify.clone().into());
                }
                s.insert("realitySettings".into(), Value::Object(o));
            }
        }
        if let Some(o) = self.sockopt.to_xray() {
            s.insert("sockopt".into(), o);
        }
        self.extra.write_xray(&mut s);
        Value::Object(s)
    }

    // ---- share links ----

    pub fn from_link(l: &ShareLink) -> Result<Self> {
        let get = |k| l.get(k).unwrap_or_default().to_string();
        let transport = match l.get("type").unwrap_or("tcp") {
            "tcp" | "raw" => {
                if let Some(h) = l.get("headerType").filter(|h| *h != "none") {
                    return Err(ModuleError::Unsupported(format!("raw header type {h}")));
                }
                Transport::Tcp
            }
            "ws" => Transport::Ws {
                path: get("path"),
                host: get("host"),
            },
            "grpc" => Transport::Grpc {
                service_name: get("serviceName"),
                authority: get("authority"),
                multi_mode: l.get("mode") == Some("multi"),
            },
            "httpupgrade" => Transport::HttpUpgrade {
                path: get("path"),
                host: get("host"),
            },
            "xhttp" | "splithttp" => {
                let extra = match l.get("extra") {
                    Some(e) => {
                        let v: Value = serde_json::from_str(e)
                            .map_err(|e| ModuleError::invalid("extra", e.to_string()))?;
                        XhttpExtra::from_xray(&v)
                    }
                    None => XhttpExtra::default(),
                };
                Transport::Xhttp(Xhttp {
                    path: get("path"),
                    host: get("host"),
                    mode: l.get("mode").unwrap_or("auto").to_string(),
                    extra,
                })
            }
            other => return Err(ModuleError::Unsupported(format!("transport {other}"))),
        };
        let security = match l.get("security").unwrap_or("none") {
            "none" => Security::None,
            "tls" => Security::Tls(Tls {
                sni: get("sni"),
                fingerprint: get("fp"),
                alpn: split_list(&get("alpn")),
                pinned_sha256: split_list(&get("pcs")),
                allow_insecure: matches!(
                    l.get("allowInsecure").or(l.get("insecure")),
                    Some("1" | "true")
                ),
                ech_config_list: get("ech"),
                ..Default::default()
            }),
            "reality" => Security::Reality(Reality {
                sni: get("sni"),
                fingerprint: get("fp"),
                public_key: get("pbk"),
                short_id: get("sid"),
                spider_x: get("spx"),
                mldsa65_verify: get("pqv"),
            }),
            other => return Err(ModuleError::Unsupported(format!("security {other}"))),
        };
        Ok(Self {
            transport,
            security,
            sockopt: Sockopt {
                mptcp: l.get("mptcp") == Some("1"),
                tcp_fast_open: l.get("tfo") == Some("1"),
                domain_strategy: l.get("ds").filter(|d| DOMAIN_STRATEGIES[1..].contains(d)).unwrap_or_default().into(),
                keep_alive: l.get("ka").and_then(|k| k.parse().ok()).filter(|k| *k != 0),
                ..Sockopt::default()
            },
            extra: Extra::default(),
        })
    }

    pub fn to_link(&self, b: LinkBuilder) -> LinkBuilder {
        let b = match &self.transport {
            Transport::Tcp => b.param("type", "tcp"),
            Transport::Ws { path, host } => b
                .param("type", "ws")
                .param("path", path)
                .param("host", host),
            Transport::Grpc {
                service_name,
                authority,
                multi_mode,
            } => b
                .param("type", "grpc")
                .param("serviceName", service_name)
                .param("authority", authority)
                .param("mode", if *multi_mode { "multi" } else { "" }),
            Transport::HttpUpgrade { path, host } => b
                .param("type", "httpupgrade")
                .param("path", path)
                .param("host", host),
            Transport::Xhttp(x) => {
                let extra = x.extra.to_xray();
                let extra = if extra.as_object().is_some_and(Map::is_empty) {
                    String::new()
                } else {
                    extra.to_string()
                };
                b.param("type", "xhttp")
                    .param("path", &x.path)
                    .param("host", &x.host)
                    .param("mode", &x.mode)
                    .param("extra", extra)
            }
        };
        let b = match &self.security {
            Security::None => b.param("security", "none"),
            Security::Tls(t) => b
                .param("security", "tls")
                .param("sni", &t.sni)
                .param("fp", &t.fingerprint)
                .param("alpn", t.alpn.join(","))
                .param("pcs", t.pinned_sha256.join(","))
                .param("allowInsecure", if t.allow_insecure { "1" } else { "" })
                .param("ech", &t.ech_config_list),
            Security::Reality(r) => b
                .param("security", "reality")
                .param("sni", &r.sni)
                .param("fp", &r.fingerprint)
                .param("pbk", &r.public_key)
                .param("sid", &r.short_id)
                .param("spx", &r.spider_x)
                .param("pqv", &r.mldsa65_verify),
        };
        let o = &self.sockopt;
        b.param("mptcp", if o.mptcp { "1" } else { "" })
            .param("tfo", if o.tcp_fast_open { "1" } else { "" })
            .param("ds", &o.domain_strategy)
            .param("ka", o.keep_alive.map(|k| k.to_string()).unwrap_or_default())
    }

    pub fn validate(&self, out: &mut Vec<FieldIssue>) {
        let ds = &self.sockopt.domain_strategy;
        if !ds.is_empty() && !DOMAIN_STRATEGIES.contains(&ds.as_str()) {
            out.push(FieldIssue::new("/stream/domain_strategy", "error-choice"));
        }
        match &self.security {
            Security::Reality(r) => {
                if r.public_key.len() != 43 {
                    out.push(FieldIssue::new(
                        "/stream/security/public_key",
                        "error-reality-public-key",
                    ));
                }
                if r.short_id.len() > 16 || !r.short_id.chars().all(|c| c.is_ascii_hexdigit()) {
                    out.push(FieldIssue::new(
                        "/stream/security/short_id",
                        "error-reality-short-id",
                    ));
                }
                if r.sni.is_empty() {
                    out.push(FieldIssue::new("/stream/security/sni", "error-required"));
                }
            }
            Security::Tls(t) => {
                if t.pinned_sha256
                    .iter()
                    .any(|h| h.len() != 64 || !h.chars().all(|c| c.is_ascii_hexdigit()))
                {
                    out.push(FieldIssue::new(
                        "/stream/security/pinned_sha256",
                        "error-sha256-hex",
                    ));
                }
            }
            Security::None => {}
        }
        if let Transport::Xhttp(x) = &self.transport {
            if !matches!(
                x.mode.as_str(),
                "auto" | "packet-up" | "stream-up" | "stream-one"
            ) {
                out.push(FieldIssue::new("/stream/transport/mode", "error-choice"));
            }
        }
    }
}

impl XhttpExtra {
    fn from_xray(v: &Value) -> Self {
        let headers = v
            .get("headers")
            .and_then(Value::as_object)
            .map(|h| {
                h.iter()
                    .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_string())))
                    .collect()
            })
            .unwrap_or_default();
        Self {
            headers,
            x_padding_bytes: range_at(v, "xPaddingBytes"),
            no_grpc_header: bool_at(v, "noGRPCHeader"),
            no_sse_header: bool_at(v, "noSSEHeader"),
            sc_max_each_post_bytes: range_at(v, "scMaxEachPostBytes"),
            sc_min_posts_interval_ms: range_at(v, "scMinPostsIntervalMs"),
            sc_max_buffered_posts: range_at(v, "scMaxBufferedPosts"),
            sc_stream_up_server_secs: range_at(v, "scStreamUpServerSecs"),
            uplink_chunk_size: range_at(v, "uplinkChunkSize"),
            xmux: v.get("xmux").map(|m| Xmux {
                max_concurrency: range_at(m, "maxConcurrency"),
                max_connections: range_at(m, "maxConnections"),
                c_max_reuse_times: range_at(m, "cMaxReuseTimes"),
                h_max_request_times: range_at(m, "hMaxRequestTimes"),
                h_max_reusable_secs: range_at(m, "hMaxReusableSecs"),
                h_keep_alive_period: range_at(m, "hKeepAlivePeriod"),
            }),
        }
    }

    /// Fields set in `other` win (Xray's `extra` overrides `xhttpSettings`).
    fn merge(&mut self, other: Self) {
        self.headers.extend(other.headers);
        self.no_grpc_header |= other.no_grpc_header;
        self.no_sse_header |= other.no_sse_header;
        macro_rules! take {
            ($($f:ident),*) => { $( if other.$f.is_some() { self.$f = other.$f; } )* };
        }
        take!(
            x_padding_bytes,
            sc_max_each_post_bytes,
            sc_min_posts_interval_ms,
            sc_max_buffered_posts,
            sc_stream_up_server_secs,
            uplink_chunk_size
        );
        match (&mut self.xmux, other.xmux) {
            (Some(mine), Some(theirs)) => {
                let mine_ = mine;
                macro_rules! takem {
                    ($($f:ident),*) => { $( if theirs.$f.is_some() { mine_.$f = theirs.$f; } )* };
                }
                takem!(
                    max_concurrency,
                    max_connections,
                    c_max_reuse_times,
                    h_max_request_times,
                    h_max_reusable_secs,
                    h_keep_alive_period
                );
            }
            (slot @ None, Some(theirs)) => *slot = Some(theirs),
            _ => {}
        }
    }

    fn to_xray(&self) -> Value {
        let mut o = Map::new();
        let put = |o: &mut Map<String, Value>, k: &str, v: &Option<String>| {
            if let Some(v) = v {
                o.insert(k.into(), json::range_value(v));
            }
        };
        if !self.headers.is_empty() {
            o.insert("headers".into(), json!(self.headers));
        }
        put(&mut o, "xPaddingBytes", &self.x_padding_bytes);
        if self.no_grpc_header {
            o.insert("noGRPCHeader".into(), true.into());
        }
        if self.no_sse_header {
            o.insert("noSSEHeader".into(), true.into());
        }
        put(&mut o, "scMaxEachPostBytes", &self.sc_max_each_post_bytes);
        put(
            &mut o,
            "scMinPostsIntervalMs",
            &self.sc_min_posts_interval_ms,
        );
        put(&mut o, "scMaxBufferedPosts", &self.sc_max_buffered_posts);
        put(
            &mut o,
            "scStreamUpServerSecs",
            &self.sc_stream_up_server_secs,
        );
        put(&mut o, "uplinkChunkSize", &self.uplink_chunk_size);
        if let Some(m) = &self.xmux {
            let mut x = Map::new();
            put(&mut x, "maxConcurrency", &m.max_concurrency);
            put(&mut x, "maxConnections", &m.max_connections);
            put(&mut x, "cMaxReuseTimes", &m.c_max_reuse_times);
            put(&mut x, "hMaxRequestTimes", &m.h_max_request_times);
            put(&mut x, "hMaxReusableSecs", &m.h_max_reusable_secs);
            put(&mut x, "hKeepAlivePeriod", &m.h_keep_alive_period);
            o.insert("xmux".into(), Value::Object(x));
        }
        Value::Object(o)
    }
}

impl Mux {
    pub fn from_xray(v: Option<&Value>) -> Option<Self> {
        let v = v?;
        Some(Self {
            enabled: bool_at(v, "enabled"),
            concurrency: v.get("concurrency").and_then(Value::as_i64),
            xudp_concurrency: v.get("xudpConcurrency").and_then(Value::as_i64),
            xudp_proxy_udp443: str_at(v, "xudpProxyUDP443").map(str::to_string),
        })
    }

    pub fn to_xray(&self) -> Value {
        let mut o = Map::new();
        o.insert("enabled".into(), self.enabled.into());
        if let Some(c) = self.concurrency {
            o.insert("concurrency".into(), c.into());
        }
        if let Some(c) = self.xudp_concurrency {
            o.insert("xudpConcurrency".into(), c.into());
        }
        if let Some(p) = &self.xudp_proxy_udp443 {
            o.insert("xudpProxyUDP443".into(), p.clone().into());
        }
        Value::Object(o)
    }

    /// Foxy's own link parameter: the mux object as compact JSON.
    pub fn from_link(l: &ShareLink) -> Result<Option<Self>> {
        l.get("mux")
            .map(|m| {
                serde_json::from_str::<Value>(m)
                    .map_err(|e| ModuleError::invalid("mux", e.to_string()))
            })
            .transpose()
            .map(|v| Self::from_xray(v.as_ref()))
    }

    pub fn to_link(this: &Option<Self>, b: LinkBuilder) -> LinkBuilder {
        b.param_opt("mux", this.as_ref().map(|m| m.to_xray().to_string()))
    }
}

fn split_list(s: &str) -> Vec<String> {
    s.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

#[cfg(test)]
mod tests;

// ---- model -> sing-box (strict) ----

/// uTLS fingerprints both Xray and sing-box name the same way.
const SING_BOX_FINGERPRINTS: &[&str] =
    &["chrome", "firefox", "edge", "safari", "360", "qq", "ios", "android", "random", "randomized"];

/// What a sing-box outbound takes from a [`Stream`]: `transport`, `tls` and dial fields, merged into the outbound.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct SingBoxStream {
    pub transport: Option<Value>,
    pub tls: Option<Value>,
    /// Dial fields (`tcp_multi_path`, `tcp_fast_open`, `routing_mark`) set on the outbound itself.
    pub dial: Map<String, Value>,
}

impl SingBoxStream {
    /// Adds the transport, TLS and dial fields to a sing-box outbound object.
    pub fn apply(self, out: &mut Value) {
        if let Some(t) = self.transport {
            out["transport"] = t;
        }
        if let Some(t) = self.tls {
            out["tls"] = t;
        }
        for (k, v) in self.dial {
            out[k] = v;
        }
    }
}

impl Stream {
    /// The same stream for sing-box, or `None` when sing-box can't carry it exactly: XHTTP, gRPC `authority` or
    /// multi mode, pinned certificates, REALITY with ML-DSA, an unknown uTLS fingerprint, a dialer chain,
    /// keep-alive or a domain strategy. No silent drops: the server then runs on Xray (engine per server).
    /// Plain TCP with no options (what a Shadowsocks server without `stream` uses).
    pub fn is_plain(&self) -> bool {
        *self == Self::default()
    }

    /// The stream of an Xray outbound object (its `streamSettings` and the outbound-level `targetStrategy`).
    pub fn from_xray_outbound(o: &Value) -> Result<Self> {
        let mut s = Self::from_xray(o.get("streamSettings"))?;
        match o.get("targetStrategy").and_then(Value::as_str) {
            None | Some("" | "AsIs") => {}
            Some(t) => s.extra.target_strategy = t.to_string(),
        }
        Ok(s)
    }

    /// `o` (an Xray outbound with these `streamSettings`) with the outbound-level options added.
    pub fn outbound(&self, mut o: Value) -> Value {
        if !self.extra.target_strategy.is_empty() {
            o["targetStrategy"] = self.extra.target_strategy.clone().into();
        }
        o
    }

    pub fn to_sing_box(&self) -> Option<SingBoxStream> {
        // every Xray-only option (mKCP, header obfuscation, fragment, happy eyeballs…) keeps the server on Xray
        if !self.extra.is_default() {
            return None;
        }
        let mut out = SingBoxStream::default();
        out.transport = match &self.transport {
            Transport::Tcp => None,
            Transport::Ws { path, host } => {
                let mut t = json!({ "type": "ws" });
                // Xray's `?ed=N` in the path is WebSocket early data in the protocol header
                let (p, ed) = match path.split_once("?ed=") {
                    Some((p, n)) => (p.to_string(), Some(n.parse::<u32>().ok()?)),
                    None => (path.clone(), None),
                };
                if !p.is_empty() {
                    t["path"] = p.into();
                }
                if !host.is_empty() {
                    t["headers"] = json!({ "Host": host });
                }
                if let Some(n) = ed {
                    t["max_early_data"] = n.into();
                    t["early_data_header_name"] = "Sec-WebSocket-Protocol".into();
                }
                Some(t)
            }
            Transport::Grpc { service_name, authority, multi_mode } => {
                if !authority.is_empty() || *multi_mode {
                    return None;
                }
                Some(json!({ "type": "grpc", "service_name": service_name }))
            }
            Transport::HttpUpgrade { path, host } => {
                let mut t = json!({ "type": "httpupgrade" });
                if !path.is_empty() {
                    t["path"] = path.clone().into();
                }
                if !host.is_empty() {
                    t["host"] = host.clone().into();
                }
                Some(t)
            }
            Transport::Xhttp(_) => return None,
        };
        out.tls = match &self.security {
            Security::None => None,
            Security::Tls(t) => Some(t.to_sing_box()?),
            Security::Reality(r) => {
                if !r.mldsa65_verify.is_empty() {
                    return None;
                }
                // REALITY needs uTLS in sing-box; Xray's default fingerprint is chrome
                let fp = if r.fingerprint.is_empty() { "chrome" } else { r.fingerprint.as_str() };
                SING_BOX_FINGERPRINTS.contains(&fp).then_some(())?;
                let mut tls = json!({
                    "enabled": true,
                    "utls": { "enabled": true, "fingerprint": fp },
                    "reality": { "enabled": true, "public_key": r.public_key, "short_id": r.short_id },
                });
                if !r.sni.is_empty() {
                    tls["server_name"] = r.sni.clone().into();
                }
                // spiderX only shapes Xray's decoy crawl; sing-box has none, and the handshake doesn't need it
                Some(tls)
            }
        };
        let s = &self.sockopt;
        if s.dialer_proxy.is_some() || s.keep_alive.is_some() || !s.domain_strategy.is_empty() {
            return None;
        }
        if s.mptcp {
            out.dial.insert("tcp_multi_path".into(), true.into());
        }
        if s.tcp_fast_open {
            out.dial.insert("tcp_fast_open".into(), true.into());
        }
        if let Some(m) = s.mark {
            out.dial.insert("routing_mark".into(), m.into());
        }
        // `interface` is core's (it binds the physical adapter for both engines)
        Some(out)
    }
}

impl Mux {
    /// Xray's mux.cool has no sing-box peer: an enabled mux keeps the server on Xray.
    pub fn sing_box_compatible(mux: &Option<Mux>) -> bool {
        !mux.as_ref().is_some_and(|m| m.enabled)
    }
}
