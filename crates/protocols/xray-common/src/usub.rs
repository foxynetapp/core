//! USUB `XrayStream` and `XrayMux` (field meanings are Xray's) into [`Stream`] and [`Mux`]. Fields the model can't
//! hold yet stay in the [`Cfg`], so the server is refused with the option's name instead of running without it.

use foxy_module::Result;
use foxy_module::usub::Cfg;

use crate::{
    Extra, Fragment, HappyEyeballs, Kcp, Mux, Noise, RawHttp, Reality, Security, Sockopt, Stream, Tls, Transport, Xhttp,
    XhttpDownload, XhttpExtra, Xmux,
};

impl Stream {
    /// `stream` (absent = raw TCP, no security). Core takes `sockopt.dialer_proxy` (a subscription id) out before
    /// the module sees the config and sets the stored server it names after import.
    pub fn from_usub(c: Option<Cfg>) -> Result<Self> {
        let Some(mut c) = c else { return Ok(Self::default()) };
        let opt = |s: String| Some(s).filter(|s| !s.is_empty());
        let mut transport = Transport::Tcp;
        let mut extra = Extra::default();
        if let Some(mut r) = c.msg("raw") {
            match r.str("header_type").as_str() {
                "" | "none" => {}
                "http" => {
                    extra.raw_http = Some(RawHttp { hosts: r.strs("http_hosts"), paths: r.strs("http_paths"), headers: r.map("http_headers") })
                }
                other => return Err(unsupported(&format!("stream.raw.header_type {other}"))),
            }
            r.finish()?;
        }
        if let Some(mut w) = c.msg("ws") {
            let mut path = w.str("path");
            let ed = w.u32("early_data");
            if ed > 0 {
                let sep = if path.contains('?') { '&' } else { '?' };
                path = format!("{path}{sep}ed={ed}");
            }
            transport = Transport::Ws { path, host: w.str("host") };
            extra.headers = w.map("headers");
            extra.heartbeat = w.u32("heartbeat_period");
            w.finish()?;
        }
        if let Some(mut g) = c.msg("grpc") {
            transport = Transport::Grpc {
                service_name: g.str("service_name"),
                authority: g.str("authority"),
                multi_mode: g.bool("multi_mode"),
            };
            extra.grpc_user_agent = g.str("user_agent");
            extra.grpc_idle_timeout = g.u32("idle_timeout");
            extra.grpc_health_check_timeout = g.u32("health_check_timeout");
            extra.grpc_permit_without_stream = g.bool("permit_without_stream");
            extra.grpc_initial_windows_size = g.u32("initial_windows_size");
            g.finish()?;
        }
        if let Some(mut h) = c.msg("httpupgrade") {
            transport = Transport::HttpUpgrade { path: h.str("path"), host: h.str("host") };
            extra.headers = h.map("headers");
            h.finish()?;
        }
        if let Some(mut k) = c.msg("kcp") {
            // Xray 26 has no congestion switch or buffer sizes any more
            if k.bool("congestion") || k.u32("read_buffer_size") != 0 || k.u32("write_buffer_size") != 0 {
                return Err(unsupported("stream.kcp congestion / buffer sizes (Xray 26 removed them)"));
            }
            extra.kcp = Some(Kcp {
                mtu: k.u32("mtu"),
                tti: k.u32("tti"),
                uplink_capacity: k.u32("uplink_capacity"),
                downlink_capacity: k.u32("downlink_capacity"),
                header_type: k.str("header_type"),
                header_domain: k.str("header_domain"),
                seed: k.str("seed"),
            });
            k.finish()?;
        }
        if let Some(mut x) = c.msg("xhttp") {
            let xmux = match x.msg("xmux") {
                None => None,
                Some(mut m) => {
                    let v = Xmux {
                        max_concurrency: m.opt_str("max_concurrency"),
                        max_connections: m.opt_str("max_connections"),
                        c_max_reuse_times: m.opt_str("c_max_reuse_times"),
                        h_max_request_times: m.opt_str("h_max_request_times"),
                        h_max_reusable_secs: m.opt_str("h_max_reusable_secs"),
                        h_keep_alive_period: m.opt_u64("h_keep_alive_period").map(|n| n.to_string()),
                    };
                    m.finish()?;
                    Some(v)
                }
            };
            transport = Transport::Xhttp(Xhttp {
                path: x.str("path"),
                host: x.str("host"),
                mode: opt(x.str("mode")).unwrap_or_else(|| "auto".into()),
                extra: XhttpExtra {
                    headers: x.map("headers"),
                    x_padding_bytes: x.opt_str("x_padding_bytes"),
                    no_grpc_header: x.bool("no_grpc_header"),
                    no_sse_header: x.bool("no_sse_header"),
                    sc_max_each_post_bytes: x.opt_str("sc_max_each_post_bytes"),
                    sc_min_posts_interval_ms: x.opt_str("sc_min_posts_interval_ms"),
                    sc_max_buffered_posts: x.opt_str("sc_max_buffered_posts"),
                    sc_stream_up_server_secs: x.opt_str("sc_stream_up_server_secs"),
                    uplink_chunk_size: x.opt_str("uplink_chunk_size"),
                    xmux,
                },
            });
            if let Some(mut d) = x.msg("download") {
                let stream = Stream::from_usub(d.msg("stream"))?;
                if !matches!(stream.transport, Transport::Xhttp(_)) || stream.extra.xhttp_download.is_some() {
                    return Err(foxy_module::ModuleError::invalid("stream.xhttp.download", "an XHTTP stream, one level only"));
                }
                extra.xhttp_download = Some(Box::new(XhttpDownload { address: d.need("address")?, port: d.port("port")?, stream }));
                d.finish()?;
            }
            x.finish()?;
        }
        let mut security = Security::None;
        if let Some(mut t) = c.msg("tls") {
            security = Security::Tls(Tls::from_usub(&mut t)?);
            t.finish()?;
        }
        if let Some(mut r) = c.msg("reality") {
            security = Security::Reality(Reality {
                sni: r.str("server_name"),
                fingerprint: opt(r.str("fingerprint")).unwrap_or_else(|| "chrome".into()),
                public_key: r.str("public_key"),
                short_id: r.str("short_id"),
                spider_x: r.str("spider_x"),
                mldsa65_verify: r.str("mldsa65_verify"),
            });
            r.finish()?;
        }
        let (sockopt, dial) = Sockopt::from_usub_full(c.msg("sockopt"))?;
        extra.tcp_congestion = dial.tcp_congestion;
        extra.keep_alive_interval = dial.keep_alive_interval;
        extra.user_timeout = dial.user_timeout;
        extra.happy_eyeballs = dial.happy_eyeballs;
        extra.fragment = dial.fragment;
        extra.noises = dial.noises;
        c.finish()?;
        Ok(Self { transport, security, sockopt, extra })
    }

    /// SOCKS and HTTP: raw TCP with an optional `tls` (an HTTPS proxy) and `sockopt`, as their USUB messages carry.
    pub fn from_usub_proxy(tls: Option<Cfg>, sockopt: Option<Cfg>) -> Result<Self> {
        let security = match tls {
            None => Security::None,
            Some(mut t) => {
                let tls = Tls::from_usub(&mut t)?;
                t.finish()?;
                Security::Tls(tls)
            }
        };
        let (sockopt, dial) = Sockopt::from_usub_full(sockopt)?;
        Ok(Self { transport: Transport::Tcp, security, sockopt, extra: dial })
    }
}

impl Sockopt {
    /// USUB `Sockopt` (`dialer_proxy` is core's, taken out before): the basics, and the Xray-only dial options in
    /// an [`Extra`].
    pub fn from_usub_full(s: Option<Cfg>) -> Result<(Self, Extra)> {
        let mut sockopt = Sockopt::default();
        let mut extra = Extra::default();
        if let Some(mut s) = s {
            sockopt.tcp_fast_open = s.bool("tcp_fast_open");
            sockopt.mptcp = s.bool("tcp_mptcp");
            sockopt.keep_alive = Some(s.u32("tcp_keep_alive_idle")).filter(|k| *k != 0);
            let ds = s.str("domain_strategy");
            sockopt.domain_strategy = if ds == "AsIs" { String::new() } else { ds };
            extra.tcp_congestion = s.str("tcp_congestion");
            extra.keep_alive_interval = s.u32("tcp_keep_alive_interval");
            extra.user_timeout = s.u32("tcp_user_timeout");
            if let Some(mut h) = s.msg("happy_eyeballs") {
                extra.happy_eyeballs = Some(HappyEyeballs {
                    try_delay_ms: h.u32("try_delay_ms"),
                    prioritize_ipv6: h.bool("prioritize_ipv6"),
                    interleave: h.u32("interleave"),
                    max_concurrent_try: h.u32("max_concurrent_try"),
                });
                h.finish()?;
            }
            if let Some(mut f) = s.msg("fragment") {
                extra.fragment = Some(Fragment { packets: f.str("packets"), length: f.str("length"), interval: f.str("interval") });
                f.finish()?;
            }
            for mut n in s.msgs("noises") {
                extra.noises.push(Noise { kind: n.str("type"), packet: n.str("packet"), delay: n.str("delay") });
                n.finish()?;
            }
            s.finish()?;
        }
        Ok((sockopt, extra))
    }
}

impl Tls {
    /// USUB `Tls`. Fields are taken from `t`; the caller finishes it.
    pub fn from_usub(t: &mut Cfg) -> Result<Self> {
        if !matches!(t.str("ech_force_query").as_str(), "" | "none") {
            return Err(unsupported("tls.ech_force_query (Xray here has no such option)"));
        }
        Ok(Self {
            sni: t.str("server_name"),
            fingerprint: t.str("fingerprint"),
            alpn: t.strs("alpn"),
            pinned_sha256: t.strs("pinned_peer_cert_sha256"),
            allow_insecure: t.bool("allow_insecure"),
            verify_names: t.strs("verify_peer_cert_by_name"),
            ech_config_list: t.str("ech_config_list"),
            ca: t.strs("ca_pem").iter().map(|p| p.trim()).collect::<Vec<_>>().join("\n"),
            disable_system_root: t.bool("disable_system_root"),
            min_version: t.str("min_version"),
            max_version: t.str("max_version"),
            cipher_suites: t.str("cipher_suites"),
            curves: t.strs("curve_preferences"),
            session_resumption: t.bool("enable_session_resumption"),
        })
    }
}

impl Mux {
    pub fn from_usub(c: Option<Cfg>) -> Result<Option<Self>> {
        let Some(mut c) = c else { return Ok(None) };
        let m = Self {
            enabled: c.bool("enabled"),
            concurrency: c.i64("concurrency"),
            xudp_concurrency: c.i64("xudp_concurrency"),
            xudp_proxy_udp443: c.opt_str("xudp_proxy_udp443"),
        };
        c.finish()?;
        Ok(Some(m))
    }
}

/// `target_strategy` into `stream` (Xray outbound `targetStrategy`); an unknown value is refused by name.
pub fn target_strategy(c: &mut Cfg, stream: &mut Stream) -> Result<()> {
    const KNOWN: &[&str] = &["UseIP", "UseIPv4", "UseIPv6", "UseIPv4v6", "UseIPv6v4", "ForceIP", "ForceIPv4", "ForceIPv6",
        "ForceIPv4v6", "ForceIPv6v4"];
    match c.str("target_strategy").as_str() {
        "" | "AsIs" => Ok(()),
        s if KNOWN.contains(&s) => {
            stream.extra.target_strategy = s.to_string();
            Ok(())
        }
        other => Err(foxy_module::ModuleError::invalid("target_strategy", other)),
    }
}

pub fn unsupported(what: &str) -> foxy_module::ModuleError {
    foxy_module::ModuleError::Unsupported(format!("USUB option {what} (not supported by this app yet)"))
}
