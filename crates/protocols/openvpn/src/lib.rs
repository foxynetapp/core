//! OpenVPN on sing-box's endpoint: `.ovpn` profiles as typed fields (no free-form directive list). Directives sing-box doesn't
//! need are dropped, ones whose loss would break or weaken the connection are refused with a reason, others are
//! dropped with a note.

use foxy_module::{
    Choice, Endpoint, Engine, Export, ExportKind, Field, FieldIssue, FieldKind, FormSchema,
    L3Tunnel, LatencyMethod, ModuleCaps, ModuleError, Outbound, Parsed, ProtocolModule, RawEntry,
    Result, Section, TrafficMode,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The module's data document (schema version 2; version 1 is the same document without the newer fields).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct OpenVpn {
    /// `dev`: only `tun` connects; `tap` is a field error so it's never saved.
    #[serde(default = "tun", skip_serializing_if = "is_tun")]
    pub dev: String,
    /// `remote` lines and `<connection>` blocks, flattened (a block's own options become these fields).
    pub remotes: Vec<Remote>,
    pub remote_random: bool,
    /// Seconds.
    pub server_poll_timeout: Option<u32>,
    pub float: bool,
    /// Empty host = no proxy. Every remote goes through it.
    pub http_proxy: HttpProxy,
    /// `auth-user-pass` credentials (inline at connect time); empty = certificate only.
    pub username: String,
    pub password: String,
    /// PEM blocks.
    pub ca: String,
    pub cert: String,
    pub key: String,
    pub extra_certs: String,
    pub crl_verify: String,
    /// Decrypts an encrypted `key` (handed to openvpn3 apart from the profile; not in shared files).
    pub key_password: String,
    pub control_channel: ControlChannel,
    /// `remote-cert-tls server` (the only value a client uses).
    pub remote_cert_tls: bool,
    /// Hex key-usage values.
    pub remote_cert_ku: Vec<String>,
    pub remote_cert_eku: String,
    pub verify_x509_name: String,
    /// `""` (subject), `name` or `name-prefix`.
    pub verify_x509_type: String,
    /// SHA-256 fingerprints (`AB:CD:…`).
    pub peer_fingerprint: Vec<String>,
    /// `1.2`, optionally followed by `or-highest`.
    pub tls_version_min: String,
    pub tls_cert_profile: String,
    pub tls_cipher: String,
    pub tls_ciphersuites: String,
    pub tls_groups: String,
    pub cipher: String,
    /// `data-ciphers`, colon-separated in the file.
    pub data_ciphers: Vec<String>,
    pub data_ciphers_fallback: String,
    pub auth: String,
    /// Framing the server uses; we only ever decompress. `""`, `comp-lzo`, `comp-lzo-no`, `stub`, `stub-v2`, `lzo`,
    /// `lz4`, `lz4-v2`.
    pub compression: String,
    /// Seconds.
    pub reneg_sec: Option<u32>,
    pub hand_window: Option<u32>,
    pub tran_window: Option<u32>,
    pub tls_timeout: Option<u32>,
    pub redirect_gateway: bool,
    pub redirect_gateway_flags: Vec<String>,
    /// `network [netmask [gateway [metric]]]`.
    pub routes: Vec<String>,
    /// `network/bits [gateway [metric]]`.
    pub routes_ipv6: Vec<String>,
    pub route_nopull: bool,
    pub pull_filters: Vec<PullFilter>,
    /// `dhcp-option DNS` / `DNS6`.
    pub dns: Vec<String>,
    pub block_ipv6: bool,
    pub tun_mtu: Option<u16>,
    pub mssfix: Option<u16>,
    pub push_peer_info: bool,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Remote {
    pub host: String,
    pub port: u16,
    /// `udp` or `tcp`.
    pub proto: String,
    pub family: Family,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Family {
    #[default]
    Any,
    Ipv4,
    Ipv6,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct HttpProxy {
    pub host: String,
    pub port: u16,
    /// openvpn3's method: `""`, `none`, `basic`, `digest`, `ntlm`, `auto`, `auto-nct`.
    pub auth: String,
    pub username: String,
    pub password: String,
    /// `http-proxy-option VERSION` / `AGENT`.
    pub version: String,
    pub agent: String,
    /// `http-proxy-option CUSTOM-HEADER name [value]`, as `name value`.
    pub headers: Vec<String>,
}

/// The extra key on the control channel.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum ControlChannel {
    #[default]
    None,
    TlsAuth {
        #[serde(default)]
        key: String,
        /// `key-direction`; a client uses 1. `None` = bidirectional.
        #[serde(default)]
        direction: Option<u8>,
    },
    TlsCrypt {
        #[serde(default)]
        key: String,
    },
    TlsCryptV2 {
        #[serde(default)]
        key: String,
    },
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PullFilter {
    /// `accept`, `ignore` or `reject`.
    pub action: String,
    pub text: String,
}

pub struct OpenVpnModule;

/// Meaningless to the engine (or always on, or covered by our own settings): dropped without a note.
const IGNORED: &[&str] = &[
    "client",
    "nobind",
    "persist-key",
    "persist-tun",
    "resolv-retry",
    "verb",
    "pull",
    "mute",
    "mute-replay-warnings",
    "auth-nocache",
    "explicit-exit-notify",
    "tls-client",
    "setenv",
    "connect-retry",
    "connect-retry-max",
    "connect-timeout",
    "auth-retry",
    "block-outside-dns",
    "allow-compression",
    "http-proxy-retry",
    "http-proxy-timeout",
    "keepalive",
    "ping",
    "ping-restart",
    "script-security",
    "sndbuf",
    "rcvbuf",
    "fast-io",
    "tun-ipv6",
    "route-delay",
    "route-method",
    "ip-win32",
    "suppress-timestamps",
    "ifconfig-nowarn",
    "ignore-unknown-option",
];

/// Dropping these would break or weaken the connection, or need what the engine can't do: refuse the profile.
const REFUSED: &[(&str, &str)] = &[
    ("secret", "static-key mode has no TLS and sing-box doesn't support it"),
    ("fragment", "sing-box doesn't fragment packets"),
    ("socks-proxy", "sing-box has no SOCKS proxy"),
    ("pkcs12", "convert it to PEM certificate and key"),
    ("cryptoapicert", "certificates from the Windows store aren't supported"),
    ("pkcs11-providers", "hardware tokens aren't supported"),
    ("pkcs11-id", "hardware tokens aren't supported"),
    ("management-external-key", "external keys aren't supported"),
    ("management-external-cert", "external keys aren't supported"),
    ("capath", "paste the CA certificates instead"),
    ("verify-hash", "sing-box doesn't support it; use peer-fingerprint"),
    ("x509-username-field", "sing-box doesn't support it"),
    ("tls-server", "a server option"),
    ("auth-user-pass-verify", "a server option"),
    ("client-nat", "sing-box doesn't support it"),
    ("lladdr", "sing-box doesn't support it"),
    ("single-session", "sing-box doesn't support it"),
    ("tls-verify", "verification scripts aren't run"),
    ("plugin", "plugins aren't loaded"),
    ("static-challenge", "challenge prompts aren't supported yet"),
    ("tls-remote", "removed from OpenVPN; use verify-x509-name"),
];

fn tun() -> String {
    "tun".into()
}

/// `""` is a `Default::default()` document: tun as well.
fn is_tun(d: &String) -> bool {
    d.is_empty() || d == "tun"
}

fn refused(what: &str, why: &str) -> ModuleError {
    ModuleError::Unsupported(format!("{what}: {why}"))
}

const COMPRESSION: &[&str] = &["comp-lzo", "comp-lzo-no", "stub", "stub-v2", "lzo", "lz4", "lz4-v2"];
const PROXY_AUTH: &[&str] = &["none", "basic", "digest", "ntlm", "auto", "auto-nct"];

/// Words of a directive line; double or single quotes group, a backslash escapes the next character.
fn tokens(line: &str) -> Vec<String> {
    let (mut out, mut cur, mut quote, mut any) = (Vec::new(), String::new(), None, false);
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (_, '\\') => {
                cur.extend(chars.next());
                any = true;
            }
            (Some(q), c) if c == q => quote = None,
            (Some(_), c) => cur.push(c),
            (None, '"' | '\'') => {
                quote = Some(c);
                any = true;
            }
            // an unquoted `#` or `;` starting a word comments out the rest of the line
            (None, '#' | ';') if !any => break,
            (None, c) if c.is_whitespace() => {
                if any {
                    out.push(std::mem::take(&mut cur));
                    any = false;
                }
            }
            (None, c) => {
                cur.push(c);
                any = true;
            }
        }
    }
    if any {
        out.push(cur);
    }
    out
}

/// The inverse of [`tokens`] for one word.
fn quote(s: &str) -> String {
    if !s.is_empty() && !s.contains(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '\\')) {
        s.into()
    } else {
        format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
    }
}

/// Parser state that isn't part of the document.
#[derive(Default)]
struct Ctx {
    notes: Vec<String>,
    proto: String,
    port: u16,
    key_direction: Option<u8>,
    /// Inside a `<connection>` block.
    conn: Option<Conn>,
    /// Each block's own proxy (empty when it has none).
    block_proxies: Vec<HttpProxy>,
}

#[derive(Default)]
struct Conn {
    remote: Option<Remote>,
    proto: String,
    port: u16,
    proxy: HttpProxy,
}

impl OpenVpn {
    /// `None` when the text isn't an OpenVPN client profile.
    fn parse(text: &str) -> Option<Result<(Self, Vec<String>)>> {
        let is_profile = text
            .lines()
            .map(str::trim)
            .any(|l| l == "client" || l.starts_with("remote ") || l == "<connection>");
        if !is_profile
            || text
                .lines()
                .any(|l| l.trim().eq_ignore_ascii_case("[interface]"))
        {
            return None;
        }
        Some(Self::parse_profile(text))
    }

    fn parse_profile(text: &str) -> Result<(Self, Vec<String>)> {
        let mut o = Self::default();
        let mut ctx = Ctx::default();
        o.parse_text(&mut ctx, text)?;
        let global_port = if ctx.port == 0 { 1194 } else { ctx.port };
        for r in &mut o.remotes {
            if r.port == 0 {
                r.port = global_port;
            }
            let p = if r.proto.is_empty() { &ctx.proto } else { &r.proto };
            (r.proto, r.family) = normalise_proto(p)?;
        }
        if o.remotes.is_empty() {
            return Err(ModuleError::invalid("remote", "no remote"));
        }
        // a block's proxy becomes the profile's, as long as every remote then goes the same way it did
        if ctx.block_proxies.iter().any(|p| !p.host.is_empty()) {
            let first = ctx.block_proxies[0].clone();
            let direct = o.remotes.len() > ctx.block_proxies.len(); // `remote` lines outside the blocks
            if direct || ctx.block_proxies.iter().any(|p| *p != first)
                || !(o.http_proxy.host.is_empty() || o.http_proxy == first)
            {
                return Err(refused(
                    "<connection>",
                    "remotes with different HTTP proxies aren't supported",
                ));
            }
            o.http_proxy = first;
        }
        if let ControlChannel::TlsAuth { direction, .. } = &mut o.control_channel {
            *direction = direction.or(ctx.key_direction);
        }
        Ok((o, ctx.notes))
    }

    fn parse_text(&mut self, ctx: &mut Ctx, text: &str) -> Result<()> {
        let mut block: Option<(String, Vec<&str>)> = None;
        for line in text.lines() {
            let l = line.trim();
            if let Some((tag, lines)) = &mut block {
                if l == format!("</{tag}>") {
                    let (tag, lines) = block.take().expect("in a block");
                    self.block(ctx, &tag, lines.join("\n").trim())?;
                } else {
                    lines.push(line.trim_end());
                }
                continue;
            }
            if l.is_empty() || l.starts_with('#') || l.starts_with(';') {
                continue;
            }
            if let Some(tag) = l.strip_prefix('<').and_then(|t| t.strip_suffix('>')) {
                block = Some((tag.to_string(), Vec::new()));
                continue;
            }
            self.directive(ctx, &tokens(l))?;
        }
        match block {
            Some((tag, _)) => Err(ModuleError::invalid(format!("<{tag}>"), "block not closed")),
            None => Ok(()),
        }
    }

    fn block(&mut self, ctx: &mut Ctx, tag: &str, body: &str) -> Result<()> {
        let key = body.to_string();
        match tag {
            "ca" => self.ca = key,
            "cert" => self.cert = key,
            "key" => self.key = key,
            "extra-certs" => self.extra_certs = key,
            "crl-verify" => self.crl_verify = key,
            "tls-auth" => self.control_channel = ControlChannel::TlsAuth { key, direction: None },
            "tls-crypt" => self.control_channel = ControlChannel::TlsCrypt { key },
            "tls-crypt-v2" => self.control_channel = ControlChannel::TlsCryptV2 { key },
            "peer-fingerprint" => self.peer_fingerprint.extend(
                body.lines().map(str::trim).filter(|l| !l.is_empty()).map(String::from),
            ),
            "auth-user-pass" => {
                let mut it = body.lines();
                self.username = it.next().unwrap_or_default().trim().into();
                self.password = it.next().unwrap_or_default().trim().into();
            }
            "http-proxy-user-pass" => {
                let p = match &mut ctx.conn {
                    Some(c) => &mut c.proxy,
                    None => &mut self.http_proxy,
                };
                let mut it = body.lines();
                p.username = it.next().unwrap_or_default().trim().into();
                p.password = it.next().unwrap_or_default().trim().into();
            }
            "connection" if ctx.conn.is_none() => {
                ctx.conn = Some(Conn::default());
                self.parse_text(ctx, body)?;
                let c = ctx.conn.take().expect("set above");
                let mut r = c
                    .remote
                    .ok_or_else(|| ModuleError::invalid("<connection>", "no remote"))?;
                if r.port == 0 {
                    r.port = c.port;
                }
                if r.proto.is_empty() {
                    r.proto = c.proto;
                }
                self.remotes.push(r);
                ctx.block_proxies.push(c.proxy);
            }
            t => match REFUSED.iter().find(|(n, _)| *n == t) {
                Some((_, why)) => return Err(refused(&format!("<{t}>"), why)),
                None => ctx.notes.push(format!("OpenVPN block <{t}> isn't supported and was dropped")),
            },
        }
        Ok(())
    }

    fn directive(&mut self, ctx: &mut Ctx, t: &[String]) -> Result<()> {
        let name = t[0].to_ascii_lowercase();
        let args = &t[1..];
        let arg = |i: usize| args.get(i).map(String::as_str).unwrap_or_default();
        let invalid = |i: usize| ModuleError::invalid(name.clone(), arg(i));
        let n16 = |i: usize| arg(i).parse::<u16>().map_err(|_| invalid(i));
        let n32 = |i: usize| arg(i).parse::<u32>().map_err(|_| invalid(i));
        // `ca file.crt`: we can't read files
        let file = !args.is_empty() && arg(0) != "[inline]";
        let file_note = || format!("{name} refers to a file ({}); paste its contents", arg(0));
        match name.as_str() {
            "remote" => {
                if arg(0).is_empty() {
                    return Err(ModuleError::invalid("remote", "missing host"));
                }
                // 0 / empty = the block's or file's `port` / `proto`, wherever those lines are
                let r = Remote {
                    host: arg(0).into(),
                    port: if args.len() > 1 { n16(1)? } else { 0 },
                    proto: arg(2).into(),
                    family: Family::Any,
                };
                match &mut ctx.conn {
                    Some(c) if c.remote.is_some() => {
                        return Err(ModuleError::invalid("<connection>", "more than one remote"));
                    }
                    Some(c) => c.remote = Some(r),
                    None => self.remotes.push(r),
                }
            }
            "proto" => match &mut ctx.conn {
                Some(c) => c.proto = arg(0).into(),
                None => ctx.proto = arg(0).into(),
            },
            "port" | "rport" => {
                let p = n16(0)?;
                match &mut ctx.conn {
                    Some(c) => c.port = p,
                    None => ctx.port = p,
                }
            }
            "dev" | "dev-type" if arg(0).starts_with("tap") => {
                return Err(refused(&format!("dev {}", arg(0)), "only tun devices are supported"));
            }
            "dev" | "dev-type" => {}
            "remote-random" => self.remote_random = true,
            "server-poll-timeout" => self.server_poll_timeout = Some(n32(0)?),
            "float" => self.float = true,
            "http-proxy" => {
                let p = match &mut ctx.conn {
                    Some(c) => &mut c.proxy,
                    None => &mut self.http_proxy,
                };
                p.host = arg(0).into();
                p.port = n16(1)?;
                // openvpn3: `host port [auth]`; OpenVPN 2: `host port [authfile|auto|auto-nct] [auth]`
                p.auth = match (arg(2), arg(3)) {
                    (a, _) if PROXY_AUTH.contains(&a) => a.into(),
                    ("", _) => String::new(),
                    (f, a) => {
                        if f != "[inline]" && f != "stdin" {
                            ctx.notes.push(format!(
                                "http-proxy credentials refer to a file ({f}); enter them"
                            ));
                        }
                        a.into()
                    }
                };
            }
            "http-proxy-option" => {
                let p = match &mut ctx.conn {
                    Some(c) => &mut c.proxy,
                    None => &mut self.http_proxy,
                };
                match arg(0) {
                    "VERSION" => p.version = arg(1).into(),
                    "AGENT" => p.agent = arg(1).into(),
                    "CUSTOM-HEADER" | "EXT1" | "EXT2" => {
                        p.headers.push(format!("{} {}", arg(1), arg(2)).trim().into())
                    }
                    o => ctx.notes.push(format!("http-proxy-option {o} isn't supported and was dropped")),
                }
            }
            "auth-user-pass" | "http-proxy-user-pass" if file => ctx.notes.push(format!(
                "{name} refers to a file; enter the username and password"
            )),
            "auth-user-pass" | "http-proxy-user-pass" => {}
            "crl-verify" if file => {
                return Err(refused("crl-verify", "the list is a file; paste it inline"));
            }
            "ca" | "cert" | "key" | "extra-certs" | "crl-verify" | "tls-crypt" | "tls-crypt-v2"
                if file =>
            {
                ctx.notes.push(file_note())
            }
            "tls-auth" => {
                if file {
                    ctx.notes.push(file_note());
                }
                if args.len() > 1 {
                    ctx.key_direction = Some(arg(1).parse().map_err(|_| invalid(1))?);
                }
            }
            "ca" | "cert" | "key" | "extra-certs" | "crl-verify" | "tls-crypt" | "tls-crypt-v2" => {}
            "key-direction" => ctx.key_direction = Some(arg(0).parse().map_err(|_| invalid(0))?),
            "askpass" => ctx.notes.push("askpass: enter the private key password instead".into()),
            "peer-fingerprint" if !args.is_empty() => self.peer_fingerprint.push(arg(0).into()),
            "remote-cert-tls" => self.remote_cert_tls = arg(0) == "server",
            "ns-cert-type" if arg(0) == "server" => {
                self.remote_cert_tls = true;
                ctx.notes.push("ns-cert-type server was replaced by remote-cert-tls server".into());
            }
            "remote-cert-ku" => self.remote_cert_ku = args.to_vec(),
            "remote-cert-eku" => self.remote_cert_eku = arg(0).into(),
            "verify-x509-name" => {
                self.verify_x509_name = arg(0).into();
                self.verify_x509_type = arg(1).into();
            }
            "tls-version-min" => self.tls_version_min = args.join(" "),
            "tls-cert-profile" => self.tls_cert_profile = arg(0).into(),
            "tls-cipher" => self.tls_cipher = arg(0).into(),
            "tls-ciphersuites" => self.tls_ciphersuites = arg(0).into(),
            "tls-groups" => self.tls_groups = arg(0).into(),
            "cipher" => self.cipher = arg(0).into(),
            "data-ciphers" | "ncp-ciphers" => {
                self.data_ciphers = arg(0).split(':').map(str::to_string).collect()
            }
            "data-ciphers-fallback" => self.data_ciphers_fallback = arg(0).into(),
            "auth" => self.auth = arg(0).into(),
            "comp-lzo" => {
                self.compression = if arg(0) == "no" { "comp-lzo-no" } else { "comp-lzo" }.into()
            }
            "compress" => match arg(0) {
                "" => self.compression = "stub".into(),
                a if COMPRESSION.contains(&a) && !a.starts_with("comp-") => self.compression = a.into(),
                a => return Err(refused(&format!("compress {a}"), "the engine can't decompress it")),
            },
            "reneg-sec" => self.reneg_sec = Some(n32(0)?),
            "hand-window" => self.hand_window = Some(n32(0)?),
            "tran-window" => self.tran_window = Some(n32(0)?),
            "tls-timeout" => self.tls_timeout = Some(n32(0)?),
            "redirect-gateway" => {
                self.redirect_gateway = true;
                self.redirect_gateway_flags = args.to_vec();
            }
            "route" => self.routes.push(args.join(" ")),
            "route-ipv6" => self.routes_ipv6.push(args.join(" ")),
            "route-nopull" => self.route_nopull = true,
            "pull-filter" => self.pull_filters.push(PullFilter {
                action: arg(0).into(),
                text: arg(1).into(),
            }),
            "dhcp-option" if matches!(arg(0), "DNS" | "DNS6") => self.dns.push(arg(1).into()),
            "dhcp-option" => ctx.notes.push(format!(
                "dhcp-option {} isn't supported and was dropped",
                arg(0)
            )),
            "block-ipv6" => self.block_ipv6 = true,
            "tun-mtu" => self.tun_mtu = Some(n16(0)?),
            "mssfix" => self.mssfix = Some(if args.is_empty() { 1450 } else { n16(0)? }),
            "push-peer-info" => self.push_peer_info = true,
            "mode" if arg(0) == "server" => return Err(refused("mode server", "a server option")),
            "key-method" if arg(0) == "1" => {
                return Err(refused("key-method 1", "removed from OpenVPN; only method 2 exists"));
            }
            "mode" | "key-method" => {}
            n if IGNORED.contains(&n) => {}
            n => match REFUSED.iter().find(|(r, _)| *r == n) {
                Some((_, why)) => return Err(refused(n, why)),
                None => ctx.notes.push(format!("OpenVPN directive {n} isn't supported and was dropped")),
            },
        }
        Ok(())
    }

    /// The `.ovpn` for sharing (`engine` false) or for openvpn3 (`engine` true: adds the key password block the
    /// engine shim takes out). Credentials are inline when present.
    pub fn to_ovpn(&self, engine: bool) -> String {
        let mut out = String::from("client\ndev tun\n");
        let mut line = |l: String| {
            out += &l;
            out.push('\n');
        };
        for r in &self.remotes {
            let fam = match r.family {
                Family::Any => "",
                Family::Ipv4 => "4",
                Family::Ipv6 => "6",
            };
            line(format!("remote {} {} {}{fam}", r.host, r.port, r.proto));
        }
        let flag = |on: bool, s: &str| on.then(|| s.to_string());
        let word = |k: &str, v: &str| (!v.is_empty()).then(|| format!("{k} {}", quote(v)));
        let num = |k: &str, v: Option<u32>| v.map(|v| format!("{k} {v}"));
        let p = &self.http_proxy;
        let lines = [
            flag(self.remote_random, "remote-random"),
            num("server-poll-timeout", self.server_poll_timeout),
            flag(self.float, "float"),
            (!p.host.is_empty())
                .then(|| format!("http-proxy {} {} {}", p.host, p.port, p.auth).trim_end().to_string()),
            word("http-proxy-option VERSION", &p.version),
            word("http-proxy-option AGENT", &p.agent),
            flag(self.remote_cert_tls, "remote-cert-tls server"),
            (!self.remote_cert_ku.is_empty())
                .then(|| format!("remote-cert-ku {}", self.remote_cert_ku.join(" "))),
            word("remote-cert-eku", &self.remote_cert_eku),
            (!self.verify_x509_name.is_empty()).then(|| {
                format!("verify-x509-name {} {}", quote(&self.verify_x509_name), self.verify_x509_type)
                    .trim_end()
                    .to_string()
            }),
            (!self.tls_version_min.is_empty()).then(|| format!("tls-version-min {}", self.tls_version_min)),
            word("tls-cert-profile", &self.tls_cert_profile),
            word("tls-cipher", &self.tls_cipher),
            word("tls-ciphersuites", &self.tls_ciphersuites),
            word("tls-groups", &self.tls_groups),
            word("cipher", &self.cipher),
            word("data-ciphers", &self.data_ciphers.join(":")),
            word("data-ciphers-fallback", &self.data_ciphers_fallback),
            word("auth", &self.auth),
            match self.compression.as_str() {
                "" => None,
                "comp-lzo" => Some("comp-lzo".into()),
                "comp-lzo-no" => Some("comp-lzo no".into()),
                c => Some(format!("compress {c}")),
            },
            num("reneg-sec", self.reneg_sec),
            num("hand-window", self.hand_window),
            num("tran-window", self.tran_window),
            num("tls-timeout", self.tls_timeout),
            self.redirect_gateway.then(|| {
                format!("redirect-gateway {}", self.redirect_gateway_flags.join(" ")).trim_end().to_string()
            }),
            flag(self.route_nopull, "route-nopull"),
            flag(self.block_ipv6, "block-ipv6"),
            self.tun_mtu.map(|m| format!("tun-mtu {m}")),
            self.mssfix.map(|m| format!("mssfix {m}")),
            flag(self.push_peer_info, "push-peer-info"),
        ];
        lines.into_iter().flatten().for_each(&mut line);
        for h in &p.headers {
            let (n, v) = h.split_once(' ').unwrap_or((h, ""));
            line(format!("http-proxy-option CUSTOM-HEADER {} {}", quote(n), quote(v.trim())));
        }
        for r in &self.routes {
            line(format!("route {r}"));
        }
        for r in &self.routes_ipv6 {
            line(format!("route-ipv6 {r}"));
        }
        for f in &self.pull_filters {
            line(format!("pull-filter {} {}", f.action, quote(&f.text)));
        }
        for d in &self.dns {
            let v6 = if d.contains(':') { "6" } else { "" };
            line(format!("dhcp-option DNS{v6} {d}"));
        }
        let (cc_tag, cc_key) = match &self.control_channel {
            ControlChannel::None => ("", ""),
            ControlChannel::TlsAuth { key, direction } => {
                if let Some(d) = direction {
                    line(format!("key-direction {d}"));
                }
                ("tls-auth", key.as_str())
            }
            ControlChannel::TlsCrypt { key } => ("tls-crypt", key.as_str()),
            ControlChannel::TlsCryptV2 { key } => ("tls-crypt-v2", key.as_str()),
        };
        let fingerprints = self.peer_fingerprint.join("\n");
        let pairs = |u: &str, p: &str| (!u.is_empty()).then(|| format!("{u}\n{p}")).unwrap_or_default();
        let creds = pairs(&self.username, &self.password);
        let proxy_creds = pairs(&p.username, &p.password);
        let key_password = if engine { self.key_password.as_str() } else { "" };
        for (tag, body) in [
            ("ca", self.ca.as_str()),
            ("cert", &self.cert),
            ("key", &self.key),
            ("extra-certs", &self.extra_certs),
            ("crl-verify", &self.crl_verify),
            (cc_tag, cc_key),
            ("peer-fingerprint", &fingerprints),
            ("auth-user-pass", &creds),
            ("http-proxy-user-pass", &proxy_creds),
            ("foxy-key-password", key_password),
        ] {
            // the shim reads the password verbatim (edge spaces included)
            let body = if tag == "foxy-key-password" { body } else { body.trim() };
            if !body.is_empty() {
                line(format!("<{tag}>\n{body}\n</{tag}>"));
            }
        }
        out
    }

    fn validate(&self) -> Vec<FieldIssue> {
        let mut out = Vec::new();
        let mut issue = |k: String, m: &'static str| out.push(FieldIssue::new(k, m));
        if !is_tun(&self.dev) {
            issue("/dev".into(), "error-ovpn-tap");
        }
        if self.remotes.is_empty() {
            issue("/remotes".into(), "error-required");
        }
        for (i, r) in self.remotes.iter().enumerate() {
            if r.host.trim().is_empty() {
                issue(format!("/remotes/{i}/host"), "error-required");
            }
            if r.port == 0 {
                issue(format!("/remotes/{i}/port"), "error-port");
            }
            if !matches!(r.proto.as_str(), "udp" | "tcp") {
                issue(format!("/remotes/{i}/proto"), "error-choice");
            }
        }
        let p = &self.http_proxy;
        if !p.host.is_empty() && p.port == 0 {
            issue("/http_proxy/port".into(), "error-port");
        }
        if !(p.auth.is_empty() || PROXY_AUTH.contains(&p.auth.as_str())) {
            issue("/http_proxy/auth".into(), "error-choice");
        }
        // a proxy carries only TCP remotes
        if !p.host.is_empty() && !self.remotes.iter().any(|r| r.proto == "tcp") {
            issue("/http_proxy/host".into(), "error-ovpn-proxy-tcp");
        }
        // every single-line value is written into the profile: a line break would add directives
        let lines = |s: &String| s.contains(|c: char| c.is_control());
        let mut one_line: Vec<(String, &String)> = vec![
            ("/username".into(), &self.username),
            ("/password".into(), &self.password),
            ("/key_password".into(), &self.key_password),
            ("/remote_cert_eku".into(), &self.remote_cert_eku),
            ("/verify_x509_name".into(), &self.verify_x509_name),
            ("/tls_cipher".into(), &self.tls_cipher),
            ("/tls_ciphersuites".into(), &self.tls_ciphersuites),
            ("/tls_groups".into(), &self.tls_groups),
            ("/cipher".into(), &self.cipher),
            ("/data_ciphers_fallback".into(), &self.data_ciphers_fallback),
            ("/auth".into(), &self.auth),
            ("/http_proxy/host".into(), &p.host),
            ("/http_proxy/username".into(), &p.username),
            ("/http_proxy/password".into(), &p.password),
            ("/http_proxy/version".into(), &p.version),
            ("/http_proxy/agent".into(), &p.agent),
        ];
        for (k, list) in [
            ("/http_proxy/headers", &p.headers),
            ("/data_ciphers", &self.data_ciphers),
            ("/remote_cert_ku", &self.remote_cert_ku),
            ("/redirect_gateway_flags", &self.redirect_gateway_flags),
            ("/routes", &self.routes),
            ("/routes_ipv6", &self.routes_ipv6),
            ("/peer_fingerprint", &self.peer_fingerprint),
            ("/dns", &self.dns),
        ] {
            one_line.extend(list.iter().enumerate().map(|(i, v)| (format!("{k}/{i}"), v)));
        }
        one_line.extend(self.remotes.iter().enumerate().map(|(i, r)| (format!("/remotes/{i}/host"), &r.host)));
        one_line.extend(self.pull_filters.iter().enumerate().map(|(i, f)| (format!("/pull_filters/{i}/text"), &f.text)));
        for (k, _) in one_line.into_iter().filter(|(_, v)| lines(v)) {
            issue(k, "error-ovpn-line");
        }
        if self.key.contains("ENCRYPTED") && self.key_password.is_empty() {
            issue("/key_password".into(), "error-required");
        }
        // a `<` in a PEM could close its block early
        let pem = |s: &str| {
            s.is_empty() || (s.contains("-----BEGIN ") && s.contains("-----END ") && !s.contains('<'))
        };
        for (k, v) in [
            ("/ca", &self.ca),
            ("/cert", &self.cert),
            ("/key", &self.key),
            ("/extra_certs", &self.extra_certs),
            ("/crl_verify", &self.crl_verify),
        ] {
            if !pem(v) {
                issue(k.into(), "error-pem");
            }
        }
        // peer-fingerprint replaces the CA
        if self.ca.is_empty() && self.peer_fingerprint.is_empty() {
            issue("/ca".into(), "error-required");
        }
        if self.cert.is_empty() != self.key.is_empty() {
            issue("/key".into(), "error-ovpn-cert-key");
        }
        if self.cert.is_empty() && self.username.is_empty() {
            issue("/username".into(), "error-ovpn-auth");
        }
        match &self.control_channel {
            ControlChannel::None => {}
            ControlChannel::TlsAuth { key, direction } => {
                if direction.is_some_and(|d| d > 1) {
                    issue("/control_channel/direction".into(), "error-range");
                }
                if key.is_empty() || !pem(key) {
                    issue("/control_channel/key".into(), "error-pem");
                }
            }
            ControlChannel::TlsCrypt { key } | ControlChannel::TlsCryptV2 { key } => {
                if key.is_empty() || !pem(key) {
                    issue("/control_channel/key".into(), "error-pem");
                }
            }
        }
        for (i, f) in self.peer_fingerprint.iter().enumerate() {
            let hex: String = f.chars().filter(|c| *c != ':').collect();
            if hex.len() != 64 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
                issue(format!("/peer_fingerprint/{i}"), "error-sha256-hex");
            }
        }
        if !matches!(self.verify_x509_type.as_str(), "" | "subject" | "name" | "name-prefix") {
            issue("/verify_x509_type".into(), "error-choice");
        }
        let tls_min = self.tls_version_min.split_whitespace().collect::<Vec<_>>();
        if !matches!(
            tls_min.as_slice(),
            [] | ["1.0" | "1.1" | "1.2" | "1.3"] | ["1.0" | "1.1" | "1.2" | "1.3", "or-highest"]
        ) {
            issue("/tls_version_min".into(), "error-choice");
        }
        if !matches!(self.tls_cert_profile.as_str(), "" | "insecure" | "legacy" | "preferred" | "suiteb") {
            issue("/tls_cert_profile".into(), "error-choice");
        }
        if !(self.compression.is_empty() || COMPRESSION.contains(&self.compression.as_str())) {
            issue("/compression".into(), "error-choice");
        }
        let first = |s: &str| s.split_whitespace().next().unwrap_or_default().to_string();
        for (i, r) in self.routes.iter().enumerate() {
            let mut w = r.split_whitespace();
            let ok = |w: Option<&str>| w.is_none_or(|a| a.parse::<Ipv4Addr>().is_ok());
            if r.trim().is_empty() || !ok(w.next()) || !ok(w.next()) {
                issue(format!("/routes/{i}"), "error-ip");
            }
        }
        for (i, r) in self.routes_ipv6.iter().enumerate() {
            let net = first(r);
            let ok = net
                .split_once('/')
                .is_some_and(|(a, b)| a.parse::<Ipv6Addr>().is_ok() && b.parse::<u8>().is_ok_and(|b| b <= 128));
            if !ok {
                issue(format!("/routes_ipv6/{i}"), "error-cidr");
            }
        }
        for (i, f) in self.pull_filters.iter().enumerate() {
            if !matches!(f.action.as_str(), "accept" | "ignore" | "reject") {
                issue(format!("/pull_filters/{i}/action"), "error-choice");
            }
        }
        if self.dns.iter().any(|d| d.parse::<IpAddr>().is_err()) {
            issue("/dns".into(), "error-ip");
        }
        out
    }
}

/// `(proto, family)`; a server-side proto is refused.
fn normalise_proto(p: &str) -> Result<(String, Family)> {
    let p = p.to_ascii_lowercase();
    if p.ends_with("-server") {
        return Err(refused(&format!("proto {p}"), "a server option"));
    }
    let base = p.trim_end_matches("-client");
    let family = match base.chars().last() {
        Some('4') => Family::Ipv4,
        Some('6') => Family::Ipv6,
        _ => Family::Any,
    };
    let proto = if base.starts_with("tcp") { "tcp" } else { "udp" };
    Ok((proto.into(), family))
}

/// sing-box 1.14's `openvpn-client` endpoint, the only way Foxy runs OpenVPN. Directives it
/// has no equivalent for yet are skipped and listed under `foxy_skipped` (core turns them into a notice): an HTTP
/// proxy, an encrypted key, extra certificates, a CRL, X.509 name checks, TLS 1.3 suites, `dev tap`, LZO framing,
/// `float`, `server-poll-timeout`, `tran-window`, `push-peer-info`. Routes, DNS and pull filters are left out: sing-box
/// routes (`route_no_pull`). `None` only without a remote.
pub fn sing_box_endpoint(o: &OpenVpn) -> Option<Value> {
    use serde_json::json;
    if o.remotes.is_empty() {
        return None;
    }
    let mut skipped: Vec<&str> = [
        (o.dev != "tun", "dev tap"),
        (!o.http_proxy.host.is_empty(), "http-proxy"),
        (!o.key_password.is_empty(), "askpass"),
        (!o.extra_certs.is_empty(), "extra-certs"),
        (!o.crl_verify.is_empty(), "crl-verify"),
        (!o.verify_x509_name.is_empty(), "verify-x509-name"),
        (!o.tls_ciphersuites.is_empty(), "tls-ciphersuites"),
        (o.float, "float"),
        (o.server_poll_timeout.is_some(), "server-poll-timeout"),
        (o.tran_window.is_some(), "tran-window"),
        (o.push_peer_info, "push-peer-info"),
    ]
    .into_iter()
    .filter_map(|(on, name)| on.then_some(name))
    .collect();
    let (compression, lzo) = match o.compression.as_str() {
        "" => ("", ""),
        "stub" | "stub-v2" | "lz4" | "lz4-v2" => (o.compression.as_str(), ""),
        "comp-lzo-no" => ("", "no"),
        _ => {
            skipped.push("comp-lzo");
            ("", "")
        }
    };
    let mut servers = Vec::new();
    for r in &o.remotes {
        let proto = match r.proto.as_str() {
            "tcp" | "tcp-client" => "tcp",
            _ => "udp",
        };
        let network = match r.family {
            Family::Any => proto.to_string(),
            Family::Ipv4 => format!("{proto}4"),
            Family::Ipv6 => format!("{proto}6"),
        };
        servers.push(json!({ "server": r.host, "server_port": r.port, "network": network }));
    }
    let mut tls = json!({});
    let put = |v: &mut Value, k: &str, s: &str| {
        if !s.is_empty() {
            v[k] = s.into();
        }
    };
    put(&mut tls, "certificate", &o.ca);
    put(&mut tls, "client_certificate", &o.cert);
    put(&mut tls, "client_key", &o.key);
    if matches!(o.tls_version_min.as_str(), "1.0" | "1.1" | "1.2" | "1.3") {
        put(&mut tls, "version_min", &o.tls_version_min);
    } else if !o.tls_version_min.is_empty() {
        skipped.push("tls-version-min");
    }
    put(&mut tls, "certificate_profile", &o.tls_cert_profile);
    put(&mut tls, "cipher", &o.tls_cipher);
    put(&mut tls, "groups", &o.tls_groups);
    if !o.peer_fingerprint.is_empty() {
        tls["peer_fingerprint"] = o.peer_fingerprint.iter().map(|f| f.replace(':', "").to_ascii_lowercase()).collect();
    }
    if !o.remote_cert_ku.is_empty() {
        tls["remote_certificate_ku"] = o.remote_cert_ku.clone().into();
    }
    if !o.remote_cert_eku.is_empty() {
        tls["remote_certificate_eku"] = o.remote_cert_eku.clone().into();
    } else {
        // OpenVPN checks the purpose only with remote-cert-tls; sing-box checks it by default
        tls["remote_certificate_tls"] = if o.remote_cert_tls { "server" } else { "none" }.into();
    }
    match &o.control_channel {
        ControlChannel::None => {}
        ControlChannel::TlsAuth { key, direction } => {
            let dir = match direction {
                None => "",
                Some(1) => "client",
                Some(0) => "server",
                Some(_) => "",
            };
            tls["control_wrap"] = json!({ "type": "tls_auth", "key": key });
            put(&mut tls["control_wrap"], "direction", dir);
        }
        ControlChannel::TlsCrypt { key } => tls["control_wrap"] = json!({ "type": "tls_crypt", "key": key }),
        ControlChannel::TlsCryptV2 { key } => tls["control_wrap"] = json!({ "type": "tls_crypt_v2", "key": key }),
    }
    let mut e = json!({ "type": "openvpn-client", "mode": "tls", "servers": servers, "route_no_pull": true, "tls": tls });
    if o.remote_random {
        e["remote_random"] = true.into();
    }
    put(&mut e, "username", &o.username);
    put(&mut e, "password", &o.password);
    // OpenVPN 2.6 in TLS mode: `cipher` is the fallback for servers that can't negotiate, and is added to the
    // default data-ciphers when none are given
    let fallback = match (o.cipher.as_str(), o.data_ciphers_fallback.as_str()) {
        (c, "") | ("", c) => c,
        (_, f) => f, // data-ciphers-fallback is OpenVPN 2.6's own word for it
    };
    put(&mut e, "data_ciphers_fallback", fallback);
    put(&mut e, "auth", &o.auth);
    put(&mut e, "compression", compression);
    put(&mut e, "compression_lzo", lzo);
    let mut ciphers = o.data_ciphers.clone();
    if ciphers.is_empty() && !o.cipher.is_empty() {
        ciphers = ["AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305"].map(String::from).to_vec();
        if !ciphers.iter().any(|c| c.eq_ignore_ascii_case(&o.cipher)) {
            ciphers.push(o.cipher.clone());
        }
    }
    if !ciphers.is_empty() {
        e["data_ciphers"] = ciphers.into();
    }
    let secs = |v: Option<u32>| v.map(|s| Value::from(format!("{s}s")));
    if let Some(v) = secs(o.reneg_sec) {
        e["renegotiate_interval"] = v;
    }
    if let Some(v) = secs(o.hand_window) {
        e["handshake_window"] = v;
    }
    if let Some(v) = secs(o.tls_timeout) {
        e["tls_timeout"] = v;
    }
    if let Some(m) = o.tun_mtu {
        e["mtu"] = m.into();
    }
    if let Some(m) = o.mssfix {
        e["mss_fix"] = m.into();
    }
    if !skipped.is_empty() {
        e["foxy_skipped"] = skipped.into();
    }
    Some(e)
}

fn data(v: &Value) -> Result<OpenVpn> {
    serde_json::from_value(v.clone()).map_err(|e| ModuleError::invalid("data", e.to_string()))
}

fn first(o: &OpenVpn) -> Result<&Remote> {
    o.remotes
        .first()
        .ok_or_else(|| ModuleError::invalid("remotes", "no remote"))
}

fn choices(list: &[(&'static str, &'static str)]) -> FieldKind {
    FieldKind::Choice(list.iter().map(|&(value, label)| Choice { value, label }).collect())
}

impl ProtocolModule for OpenVpnModule {
    fn id(&self) -> &'static str {
        "openvpn"
    }

    fn label(&self) -> &'static str {
        "protocol-openvpn"
    }

    fn data_version(&self) -> u32 {
        2
    }

    /// Version 2 only added fields, each with its default.
    fn migrate(&self, from: u32, data: Value) -> Result<Value> {
        match from {
            1 | 2 => Ok(data),
            _ => Err(ModuleError::Migration(from)),
        }
    }

    fn parse(&self, raw: RawEntry<'_>) -> Option<Result<Parsed>> {
        if let RawEntry::Usub { protocol: "openvpn", config } = raw {
            return Some(OpenVpn::from_usub(config).map(|o| Parsed {
                name: None,
                data: serde_json::to_value(o).expect("serialisable"),
                notes: Vec::new(),
            }));
        }
        let RawEntry::ConfigText(t) = raw else {
            return None;
        };
        Some(OpenVpn::parse(t)?.map(|(o, notes)| Parsed {
            name: None,
            data: serde_json::to_value(o).expect("serialisable"),
            notes,
        }))
    }

    fn endpoint(&self, d: &Value) -> Result<Endpoint> {
        let o = data(d)?;
        let r = first(&o)?;
        // with a proxy, the proxy is what this device dials
        let p = &o.http_proxy;
        let (host, port) = if p.host.is_empty() { (&r.host, r.port) } else { (&p.host, p.port) };
        Ok(Endpoint {
            host: host.clone(),
            port,
        })
    }

    /// With an HTTP proxy only the proxy is dialled (it resolves the remotes).
    fn hosts(&self, d: &Value) -> Result<Vec<String>> {
        let o = data(d)?;
        if !o.http_proxy.host.is_empty() {
            return Ok(vec![o.http_proxy.host]);
        }
        Ok(o.remotes.into_iter().map(|r| r.host).collect())
    }

    fn credential(&self, d: &Value) -> Result<String> {
        let o = data(d)?;
        Ok(if o.username.is_empty() {
            o.cert
        } else {
            o.username
        })
    }

    fn exports(&self) -> &'static [ExportKind] {
        &[ExportKind::File]
    }

    fn export(&self, kind: ExportKind, d: &Value, name: &str) -> Result<Export> {
        if kind != ExportKind::File {
            return Err(ModuleError::Unsupported(format!("{kind:?} export")));
        }
        let safe: String = name
            .chars()
            .map(|c| {
                if c.is_alphanumeric() || c == '-' {
                    c
                } else {
                    '-'
                }
            })
            .collect();
        let file = if safe.trim_matches('-').is_empty() {
            "openvpn".into()
        } else {
            safe
        };
        Ok(Export {
            kind,
            text: data(d)?.to_ovpn(false),
            file_name: Some(format!("{file}.ovpn")),
        })
    }

    fn template(&self) -> Value {
        let r = Remote {
            host: String::new(),
            port: 1194,
            proto: "udp".into(),
            family: Family::Any,
        };
        serde_json::to_value(OpenVpn {
            remotes: vec![r],
            remote_cert_tls: true,
            ..Default::default()
        })
        .expect("serialisable")
    }

    fn form(&self) -> FormSchema {
        let protos = choices(&[("udp", "transport-udp"), ("tcp", "transport-tcp-plain")]);
        let pem = || FieldKind::Text {
            pattern: None,
            max_len: Some(16384),
        };
        let secs = || FieldKind::Integer { min: 0, max: 86_400 };
        const MANUAL: &str = "https://openvpn.net/community-resources/reference-manual-for-openvpn-2-6/";
        const KEYED: &[&str] = &["tls-auth", "tls-crypt", "tls-crypt-v2"];
        FormSchema {
            sections: vec![
                // id "connection": shells draw it under the root's Connection heading, above the drill rows
                Section::new(
                    "connection",
                    "section-ovpn-connection",
                    vec![Field::new("/dev", "field-ovpn-dev", choices(&[("tun", "ovpn-dev-tun"), ("tap", "ovpn-dev-tap")]))],
                ),
                Section::new(
                    "remotes",
                    "section-ovpn-remotes",
                    vec![
                        Field::new(
                            "/remotes",
                            "field-ovpn-remotes",
                            FieldKind::List(vec![
                                Field::new(
                                    "/host",
                                    "field-address",
                                    FieldKind::Text {
                                        pattern: None,
                                        max_len: Some(253),
                                    },
                                )
                                .required(),
                                Field::new("/port", "field-port", FieldKind::port()).required(),
                                Field::new("/proto", "field-ovpn-proto", protos),
                                Field::new(
                                    "/family",
                                    "field-ovpn-family",
                                    choices(&[
                                        ("any", "ovpn-family-any"),
                                        ("ipv4", "ovpn-family-ipv4"),
                                        ("ipv6", "ovpn-family-ipv6"),
                                    ]),
                                ),
                            ]),
                        )
                        .required()
                        .hint("hint-ovpn-remotes"),
                        Field::new(
                            "/remote_random",
                            "field-ovpn-remote-random",
                            FieldKind::Toggle,
                        ),
                        Field::new("/server_poll_timeout", "field-ovpn-server-poll-timeout", secs()),
                        Field::new("/float", "field-ovpn-float", FieldKind::Toggle)
                            .hint("hint-ovpn-float"),
                    ],
                )
                .page()
                .reference("OpenVPN · --remote, <connection>", MANUAL),
                Section::new(
                    "proxy",
                    "section-ovpn-proxy",
                    vec![
                        Field::new("/http_proxy/host", "field-address", FieldKind::text())
                            .hint("hint-ovpn-proxy"),
                        Field::new("/http_proxy/port", "field-port", FieldKind::port()),
                        Field::new(
                            "/http_proxy/auth",
                            "field-ovpn-proxy-auth",
                            choices(&[
                                ("", "ovpn-proxy-auth-default"),
                                ("none", "ovpn-proxy-auth-none"),
                                ("basic", "ovpn-proxy-auth-basic"),
                                ("digest", "ovpn-proxy-auth-digest"),
                                ("ntlm", "ovpn-proxy-auth-ntlm"),
                                ("auto", "ovpn-proxy-auth-auto"),
                                ("auto-nct", "ovpn-proxy-auth-auto-nct"),
                            ]),
                        ),
                        Field::new("/http_proxy/username", "field-username", FieldKind::text()),
                        Field::new("/http_proxy/password", "field-password", FieldKind::Secret),
                        Field::new("/http_proxy/version", "field-ovpn-proxy-version", FieldKind::text()),
                        Field::new("/http_proxy/agent", "field-ovpn-proxy-agent", FieldKind::text()),
                        Field::new("/http_proxy/headers", "field-ovpn-proxy-headers", FieldKind::TextList)
                            .hint("hint-ovpn-proxy-headers"),
                    ],
                )
                .page()
                .reference("OpenVPN · --http-proxy", MANUAL),
                Section::new(
                    "auth",
                    "section-ovpn-auth",
                    vec![
                        Field::new("/username", "field-username", FieldKind::text()),
                        Field::new("/password", "field-password", FieldKind::Secret),
                        Field::new("/cert", "field-ovpn-cert", pem()),
                        Field::new("/key", "field-ovpn-key", FieldKind::Secret)
                            .hint("hint-ovpn-cert-key"),
                        Field::new("/key_password", "field-ovpn-key-password", FieldKind::Secret)
                            .hint("hint-ovpn-key-password"),
                        Field::new("/extra_certs", "field-ovpn-extra-certs", pem()),
                    ],
                )
                .page()
                .reference("OpenVPN · --auth-user-pass, --cert", MANUAL),
                Section::new(
                    "tls",
                    "section-ovpn-tls",
                    vec![
                        Field::new("/ca", "field-ovpn-ca", pem()).hint("hint-ovpn-ca"),
                        Field::new("/peer_fingerprint", "field-ovpn-peer-fingerprint", FieldKind::TextList),
                        Field::new("/crl_verify", "field-ovpn-crl", pem()),
                        Field::new(
                            "/remote_cert_tls",
                            "field-ovpn-remote-cert-tls",
                            FieldKind::Toggle,
                        ),
                        Field::new("/remote_cert_ku", "field-ovpn-remote-cert-ku", FieldKind::TextList),
                        Field::new("/remote_cert_eku", "field-ovpn-remote-cert-eku", FieldKind::text()),
                        Field::new("/verify_x509_name", "field-ovpn-verify-x509-name", FieldKind::text()),
                        Field::new(
                            "/verify_x509_type",
                            "field-ovpn-verify-x509-type",
                            choices(&[
                                ("", "ovpn-x509-subject"),
                                ("name", "ovpn-x509-name"),
                                ("name-prefix", "ovpn-x509-name-prefix"),
                            ]),
                        ),
                        Field::new("/tls_version_min", "field-ovpn-tls-version-min", FieldKind::text())
                            .hint("hint-ovpn-tls-version-min"),
                        Field::new(
                            "/tls_cert_profile",
                            "field-ovpn-tls-cert-profile",
                            choices(&[
                                ("", "ovpn-profile-default"),
                                ("legacy", "ovpn-profile-legacy"),
                                ("preferred", "ovpn-profile-preferred"),
                                ("suiteb", "ovpn-profile-suiteb"),
                                ("insecure", "ovpn-profile-insecure"),
                            ]),
                        ),
                        Field::new("/tls_cipher", "field-ovpn-tls-cipher", FieldKind::text()),
                        Field::new("/tls_ciphersuites", "field-ovpn-tls-ciphersuites", FieldKind::text()),
                        Field::new("/tls_groups", "field-ovpn-tls-groups", FieldKind::text()),
                    ],
                )
                .page()
                .reference("OpenVPN · TLS mode options", MANUAL),
                Section::new(
                    "control",
                    "section-ovpn-control",
                    vec![
                        Field::new(
                            "/control_channel/kind",
                            "field-ovpn-control-kind",
                            choices(&[
                                ("none", "ovpn-control-none"),
                                ("tls-auth", "ovpn-control-tls-auth"),
                                ("tls-crypt", "ovpn-control-tls-crypt"),
                                ("tls-crypt-v2", "ovpn-control-tls-crypt-v2"),
                            ]),
                        )
                        .hint("hint-ovpn-control"),
                        Field::new("/control_channel/key", "field-ovpn-control-key", FieldKind::Secret)
                            .required()
                            .when("/control_channel/kind", KEYED),
                        Field::new(
                            "/control_channel/direction",
                            "field-ovpn-key-direction",
                            FieldKind::Integer { min: 0, max: 1 },
                        )
                        .hint("hint-ovpn-key-direction")
                        .when("/control_channel/kind", &["tls-auth"]),
                    ],
                )
                .page()
                .reference("OpenVPN · --tls-auth, --tls-crypt", MANUAL),
                Section::new(
                    "data",
                    "section-ovpn-data",
                    vec![
                        Field::new(
                            "/data_ciphers",
                            "field-ovpn-data-ciphers",
                            FieldKind::TextList,
                        )
                        .hint("hint-ovpn-data-ciphers"),
                        Field::new(
                            "/data_ciphers_fallback",
                            "field-ovpn-data-ciphers-fallback",
                            FieldKind::text(),
                        ),
                        Field::new("/cipher", "field-ovpn-cipher", FieldKind::text()),
                        Field::new("/auth", "field-ovpn-auth", FieldKind::text()),
                        Field::new(
                            "/compression",
                            "field-ovpn-compression",
                            choices(&[
                                ("", "ovpn-comp-off"),
                                ("comp-lzo", "ovpn-comp-lzo"),
                                ("comp-lzo-no", "ovpn-comp-lzo-no"),
                                ("stub", "ovpn-comp-stub"),
                                ("stub-v2", "ovpn-comp-stub-v2"),
                                ("lzo", "ovpn-comp-lzo-framed"),
                                ("lz4", "ovpn-comp-lz4"),
                                ("lz4-v2", "ovpn-comp-lz4-v2"),
                            ]),
                        )
                        .hint("hint-ovpn-compression"),
                    ],
                )
                .page()
                .reference("OpenVPN · --data-ciphers, --compress", MANUAL),
                Section::new(
                    "timers",
                    "section-ovpn-timers",
                    vec![
                        Field::new("/reneg_sec", "field-ovpn-reneg-sec", secs()),
                        Field::new("/hand_window", "field-ovpn-hand-window", secs()),
                        Field::new("/tran_window", "field-ovpn-tran-window", secs()),
                        Field::new("/tls_timeout", "field-ovpn-tls-timeout", secs()),
                    ],
                )
                .page()
                .reference("OpenVPN · --reneg-sec, --hand-window", MANUAL),
                Section::new(
                    "routing",
                    "section-ovpn-routing",
                    vec![
                        Field::new("/redirect_gateway", "field-ovpn-redirect-gateway", FieldKind::Toggle)
                            .hint("hint-ovpn-front-router"),
                        Field::new(
                            "/redirect_gateway_flags",
                            "field-ovpn-redirect-gateway-flags",
                            FieldKind::TextList,
                        ),
                        Field::new("/routes", "field-ovpn-routes", FieldKind::TextList)
                            .hint("hint-ovpn-routes"),
                        Field::new("/routes_ipv6", "field-ovpn-routes-ipv6", FieldKind::TextList),
                        Field::new("/route_nopull", "field-ovpn-route-nopull", FieldKind::Toggle),
                        Field::new(
                            "/pull_filters",
                            "field-ovpn-pull-filters",
                            FieldKind::List(vec![
                                Field::new(
                                    "/action",
                                    "field-ovpn-pull-action",
                                    choices(&[
                                        ("accept", "ovpn-pull-accept"),
                                        ("ignore", "ovpn-pull-ignore"),
                                        ("reject", "ovpn-pull-reject"),
                                    ]),
                                )
                                .required(),
                                Field::new("/text", "field-ovpn-pull-text", FieldKind::text()),
                            ]),
                        )
                        .hint("hint-ovpn-pull-filters"),
                        Field::new("/dns", "field-dns", FieldKind::TextList),
                        Field::new("/block_ipv6", "field-ovpn-block-ipv6", FieldKind::Toggle),
                    ],
                )
                .page()
                .reference("OpenVPN · --route, --pull-filter", MANUAL),
                Section::new(
                    "network",
                    "section-ovpn-network",
                    vec![
                        Field::new(
                            "/tun_mtu",
                            "field-mtu",
                            FieldKind::Integer {
                                min: 576,
                                max: 65535,
                            },
                        ),
                        Field::new(
                            "/mssfix",
                            "field-ovpn-mssfix",
                            FieldKind::Integer { min: 0, max: 65535 },
                        ),
                        Field::new("/push_peer_info", "field-ovpn-push-peer-info", FieldKind::Toggle),
                    ],
                )
                .page()
                .reference("OpenVPN · --tun-mtu, --mssfix", MANUAL),
            ],
        }
    }

    fn validate(&self, d: &Value) -> Vec<FieldIssue> {
        match data(d) {
            Ok(o) => o.validate(),
            Err(_) => vec![FieldIssue::new("", "error-data")],
        }
    }

    fn capabilities(&self) -> ModuleCaps {
        ModuleCaps {
            engine: Engine::SingBox,
            traffic_modes: &[TrafficMode::Tun],
            latency: &[LatencyMethod::TcpConnect, LatencyMethod::Icmp],
            udp: true,
            custom_dns: true,
            routing_rules: true,
            ipv6: true,
        }
    }

    /// OpenVPN 2's
    /// `connect-retry` (5 s doubling to 300 s, `connect-retry-max` unlimited) and OpenVPN Connect's
    /// "continuously retry".
    fn reconnect(&self) -> foxy_module::Reconnect {
        foxy_module::Reconnect::Redial {
            attempts: None,
            first_ms: 5_000,
            max_ms: 300_000,
        }
    }
    fn l3_sing_box(&self, d: &Value) -> Result<Option<Value>> {
        Ok(sing_box_endpoint(&data(d)?))
    }
    fn outbound(&self, d: &Value) -> Result<Outbound> {
        let o = data(d)?;
        // addresses are pushed by the server at connect time
        Ok(Outbound::L3(L3Tunnel {
            // sing-box runs it (`l3_sing_box`); the profile text is what Share exports
            engine: Engine::SingBox,
            config: o.to_ovpn(true),
            addresses: Vec::new(),
            allowed_ips: vec!["0.0.0.0/0".into(), "::/0".into()],
            dns: o.dns.clone(),
            mtu: o.tun_mtu,
        }))
    }
}

#[cfg(test)]
mod tests;

impl OpenVpn {
    /// USUB `OpenVpn`: typed fields only (no profile text, USUB §5). Values are checked like the editor's
    /// (`validate`: no control characters), so nothing reaches a profile as an extra directive.
    fn from_usub(v: &Value) -> Result<Self> {
        let mut c = foxy_module::usub::Cfg::new(v);
        let secs = |n: u64| u32::try_from(n).ok().filter(|n| *n != 0);
        let mut remotes = Vec::new();
        for mut r in c.msgs("remotes") {
            remotes.push(Remote {
                host: r.need("address")?,
                port: r.port_or("port", 1194)?,
                proto: match r.str("proto").as_str() {
                    "" | "udp" => "udp".into(),
                    "tcp" => "tcp".into(),
                    other => return Err(ModuleError::invalid("remotes.proto", format!("unknown {other}"))),
                },
                family: match r.str("family").as_str() {
                    "" => Family::Any,
                    "ipv4" => Family::Ipv4,
                    "ipv6" => Family::Ipv6,
                    other => return Err(ModuleError::invalid("remotes.family", format!("unknown {other}"))),
                },
            });
            r.finish()?;
        }
        if remotes.is_empty() {
            return Err(ModuleError::invalid("remotes", "at least one is required"));
        }
        let control_channel = if let Some(mut t) = c.msg("tls_auth") {
            let direction = t.opt_u64("key_direction").map(|d| d as u8);
            let cc = ControlChannel::TlsAuth { key: t.need("key")?, direction };
            t.finish()?;
            cc
        } else if let Some(key) = c.opt_str("tls_crypt") {
            ControlChannel::TlsCrypt { key }
        } else if let Some(key) = c.opt_str("tls_crypt_v2") {
            ControlChannel::TlsCryptV2 { key }
        } else {
            ControlChannel::None
        };
        let http_proxy = match c.msg("http_proxy") {
            None => HttpProxy::default(),
            Some(mut p) => {
                let h = HttpProxy {
                    host: p.need("address")?,
                    port: p.port_or("port", 8080)?,
                    auth: p.str("auth"),
                    username: p.str("username"),
                    password: p.str("password"),
                    version: p.str("http_version"),
                    agent: p.str("user_agent"),
                    headers: p.map("headers").into_iter().map(|(k, v)| format!("{k} {v}")).collect(),
                };
                p.finish()?;
                h
            }
        };
        let mut pull_filters = Vec::new();
        for mut f in c.msgs("pull_filters") {
            pull_filters.push(PullFilter { action: f.need("action")?, text: f.str("text") });
            f.finish()?;
        }
        let o = Self {
            dev: tun(),
            remotes,
            remote_random: c.bool("remote_random"),
            server_poll_timeout: secs(c.u64("server_poll_timeout")),
            float: c.bool("float"),
            http_proxy,
            username: c.str("username"),
            password: c.str("password"),
            ca: c.str("ca_pem").trim_end().to_string(),
            cert: c.str("cert_pem").trim_end().to_string(),
            key: c.str("key_pem").trim_end().to_string(),
            extra_certs: c.str("extra_certs_pem").trim_end().to_string(),
            crl_verify: c.str("crl_pem").trim_end().to_string(),
            key_password: c.str("key_password"),
            control_channel,
            remote_cert_tls: c.bool("remote_cert_tls"),
            remote_cert_ku: c.strs("remote_cert_ku"),
            remote_cert_eku: c.str("remote_cert_eku"),
            verify_x509_name: c.str("verify_x509_name"),
            verify_x509_type: match c.str("verify_x509_type").as_str() {
                "subject" => String::new(),
                t => t.to_string(),
            },
            peer_fingerprint: c.strs("peer_fingerprints"),
            tls_version_min: c.str("tls_version_min"),
            tls_cert_profile: c.str("tls_cert_profile"),
            tls_cipher: c.str("tls_cipher"),
            tls_ciphersuites: c.str("tls_ciphersuites"),
            tls_groups: c.str("tls_groups"),
            cipher: c.str("cipher"),
            data_ciphers: c.strs("data_ciphers"),
            data_ciphers_fallback: c.str("data_ciphers_fallback"),
            auth: c.str("auth"),
            compression: c.str("compress"),
            reneg_sec: secs(c.u64("reneg_sec")),
            hand_window: secs(c.u64("hand_window")),
            tran_window: secs(c.u64("tran_window")),
            tls_timeout: secs(c.u64("tls_timeout")),
            redirect_gateway: c.bool("redirect_gateway"),
            redirect_gateway_flags: c.strs("redirect_gateway_flags"),
            routes: c.strs("routes"),
            routes_ipv6: c.strs("routes_ipv6"),
            route_nopull: c.bool("route_nopull"),
            pull_filters,
            dns: c.strs("dns"),
            block_ipv6: c.bool("block_ipv6"),
            tun_mtu: u16::try_from(c.u64("tun_mtu")).ok().filter(|m| *m != 0),
            mssfix: u16::try_from(c.u64("mssfix")).ok().filter(|m| *m != 0),
            push_peer_info: c.bool("push_peer_info"),
        };
        if c.has("pkcs12") {
            // Limitation: no PKCS#12 decoder in core (a ~60-crate dependency); add one, or convert in the shells, if providers need it
            return Err(ModuleError::Unsupported(
                "USUB option pkcs12 (OpenVPN 3 reads PEM only; the provider can send cert_pem and key_pem)".into(),
            ));
        }
        c.finish()?;
        // the editor's own checks: a value with a line break would be a second directive, a `<` would end a PEM
        if let Some(i) = o.validate().into_iter().next() {
            return Err(ModuleError::invalid(i.field, i.message));
        }
        Ok(o)
    }
}
