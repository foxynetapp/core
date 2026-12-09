use super::*;
use serde_json::json;

fn reality_xhttp() -> Value {
    json!({
        "network": "xhttp",
        "xhttpSettings": {
            "path": "/p", "mode": "auto",
            "xmux": { "maxConnections": "6" },
            "extra": { "maxConnections": 4, "xPaddingBytes": "100-1000", "uplinkChunkSize": 0,
                       "xmux": { "hMaxReusableSecs": "60-180" } }
        },
        "security": "reality",
        "realitySettings": { "serverName": "example.com", "fingerprint": "chrome", "shortId": "0123abcd",
                             "spiderX": "/s", "publicKey": "A".repeat(43) },
        "sockopt": { "tcpMptcp": true }
    })
}

#[test]
fn xray_round_trip_merges_extra() {
    let s = Stream::from_xray(Some(&reality_xhttp())).unwrap();
    let Transport::Xhttp(x) = &s.transport else {
        panic!()
    };
    let m = x.extra.xmux.as_ref().unwrap();
    assert_eq!(m.max_connections.as_deref(), Some("6"));
    assert_eq!(m.h_max_reusable_secs.as_deref(), Some("60-180"));
    assert_eq!(x.extra.uplink_chunk_size.as_deref(), Some("0"));
    assert!(s.sockopt.mptcp);
    assert_eq!(Stream::from_xray(Some(&s.to_xray())).unwrap(), s);
}

#[test]
fn link_round_trip() {
    let s = Stream::from_xray(Some(&reality_xhttp())).unwrap();
    let link = s.to_link(LinkBuilder::new("vless", "u", "h", 1)).build("n");
    let parsed = ShareLink::parse(&link).unwrap();
    assert_eq!(Stream::from_link(&parsed).unwrap(), s);
}

#[test]
fn tls_pins_and_defaults() {
    let v = json!({ "network": "tcp", "security": "tls",
                    "tlsSettings": { "serverName": "a", "pinnedPeerCertSha256": "ab,cd", "alpn": ["h2"] } });
    let s = Stream::from_xray(Some(&v)).unwrap();
    let Security::Tls(t) = &s.security else {
        panic!()
    };
    assert_eq!(t.pinned_sha256, vec!["ab", "cd"]);
    let mut issues = Vec::new();
    s.validate(&mut issues);
    assert_eq!(issues[0].field, "/stream/security/pinned_sha256");
    assert_eq!(Stream::from_xray(None).unwrap(), Stream::default());
}

#[test]
fn unknown_transport_is_reported() {
    let v = json!({ "network": "domainsocket" });
    assert!(matches!(
        Stream::from_xray(Some(&v)),
        Err(ModuleError::Unsupported(_))
    ));
}

#[test]
fn mux_kept_off_without_enabled() {
    let m = Mux::from_xray(Some(&json!({ "concurrency": 6 }))).unwrap();
    assert!(!m.enabled);
    assert_eq!(m.to_xray(), json!({ "enabled": false, "concurrency": 6 }));
}

#[test]
fn sockopt_round_trips_and_keeps_local_values_off_links() {
    let v = json!({ "network": "tcp", "security": "none", "sockopt": { "tcpMptcp": true, "tcpFastOpen": true,
        "domainStrategy": "UseIPv4", "mark": 255, "tcpKeepAliveIdle": 30, "interface": "wlan0" } });
    let mut s = Stream::from_xray(Some(&v)).unwrap();
    let o = &s.sockopt;
    assert_eq!((o.mark, o.keep_alive, o.interface.as_str()), (Some(255), Some(30), "wlan0"));
    let x = s.to_xray();
    assert_eq!(x["sockopt"]["tcpKeepAliveIdle"], 30);
    assert!(x["sockopt"].get("tcpKeepAliveInterval").is_none());
    // the interval is its own (Xray-only) option
    let iv = json!({ "network": "tcp", "sockopt": { "tcpKeepAliveInterval": 15 } });
    let i = Stream::from_xray(Some(&iv)).unwrap();
    assert_eq!((i.sockopt.keep_alive, i.extra.keep_alive_interval), (None, 15));
    assert_eq!(i.to_xray()["sockopt"]["tcpKeepAliveInterval"], 15);
    assert_eq!(Stream::from_xray(Some(&x)).unwrap(), s);
    // stored flat: mptcp keeps its pointer
    s.sockopt.dialer_proxy = Some(7);
    let d = serde_json::to_value(&s).unwrap();
    assert_eq!((d["mptcp"].clone(), d["dialer_proxy"].clone()), (json!(true), json!(7)));
    assert_eq!(serde_json::from_value::<Stream>(d).unwrap(), s);
    assert!(s.to_xray()["sockopt"].get("dialerProxy").is_none(), "core writes the chain tag");
    let link = s.to_link(LinkBuilder::new("vless", "u", "h", 1)).build("n");
    let back = Stream::from_link(&ShareLink::parse(&link).unwrap()).unwrap();
    let b = &back.sockopt;
    assert!(b.mptcp && b.tcp_fast_open && b.domain_strategy == "UseIPv4" && b.keep_alive == Some(30));
    assert_eq!((b.dialer_proxy, b.mark, b.interface.as_str()), (None, None, ""));
    // AsIs is the empty default
    let asis = json!({ "network": "tcp", "sockopt": { "domainStrategy": "AsIs" } });
    assert_eq!(Stream::from_xray(Some(&asis)).unwrap(), Stream::default());
}

// ---- strict sing-box conversion (engine per server) ----

fn stream(t: Transport, s: Security) -> Stream {
    Stream { transport: t, security: s, sockopt: Sockopt::default(), extra: Default::default() }
}

#[test]
fn sing_box_ws_early_data_and_host() {
    let s = stream(Transport::Ws { path: "/w?ed=2048".into(), host: "cdn.example".into() }, Security::None);
    let o = s.to_sing_box().unwrap();
    assert_eq!(
        o.transport.unwrap(),
        json!({ "type": "ws", "path": "/w", "headers": { "Host": "cdn.example" }, "max_early_data": 2048,
                "early_data_header_name": "Sec-WebSocket-Protocol" })
    );
    // an unparsable early-data size is not guessed
    let bad = stream(Transport::Ws { path: "/w?ed=x".into(), host: String::new() }, Security::None);
    assert!(bad.to_sing_box().is_none());
}

#[test]
fn sing_box_reality_defaults_to_chrome() {
    let r = Reality { sni: "www.example.com".into(), public_key: "PK".into(), short_id: "ab".into(), spider_x: "/s".into(), ..Default::default() };
    let o = stream(Transport::Tcp, Security::Reality(r)).to_sing_box().unwrap();
    assert_eq!(
        o.tls.unwrap(),
        json!({ "enabled": true, "server_name": "www.example.com", "utls": { "enabled": true, "fingerprint": "chrome" },
                "reality": { "enabled": true, "public_key": "PK", "short_id": "ab" } })
    );
    assert!(o.transport.is_none());
}

#[test]
fn sing_box_declines_what_it_cannot_carry() {
    assert!(stream(Transport::Xhttp(Xhttp::default()), Security::None).to_sing_box().is_none());
    let grpc = Transport::Grpc { service_name: "g".into(), authority: "a.example".into(), multi_mode: false };
    assert!(stream(grpc, Security::None).to_sing_box().is_none());
    let pinned = Tls { pinned_sha256: vec!["00".into()], ..Default::default() };
    assert!(stream(Transport::Tcp, Security::Tls(pinned)).to_sing_box().is_none());
    let pq = Reality { mldsa65_verify: "k".into(), ..Default::default() };
    assert!(stream(Transport::Tcp, Security::Reality(pq)).to_sing_box().is_none());
    let odd = Tls { fingerprint: "hellogolang".into(), ..Default::default() };
    assert!(stream(Transport::Tcp, Security::Tls(odd)).to_sing_box().is_none());
    let mut chained = stream(Transport::Tcp, Security::None);
    chained.sockopt.dialer_proxy = Some(7);
    assert!(chained.to_sing_box().is_none());
    assert!(!Mux::sing_box_compatible(&Some(Mux { enabled: true, ..Default::default() })));
    assert!(Mux::sing_box_compatible(&Some(Mux { enabled: false, concurrency: Some(8), ..Default::default() })));
}

#[test]
fn sing_box_tls_and_dial_fields() {
    let tls = Tls { sni: "s.example".into(), fingerprint: "firefox".into(), alpn: vec!["h2".into()], allow_insecure: true, ..Default::default() };
    let mut s = stream(Transport::Grpc { service_name: "svc".into(), authority: String::new(), multi_mode: false }, Security::Tls(tls));
    s.sockopt.mptcp = true;
    s.sockopt.mark = Some(7);
    let mut out = json!({ "type": "trojan" });
    s.to_sing_box().unwrap().apply(&mut out);
    assert_eq!(
        out,
        json!({ "type": "trojan", "transport": { "type": "grpc", "service_name": "svc" },
                "tls": { "enabled": true, "server_name": "s.example", "alpn": ["h2"], "insecure": true,
                         "utls": { "enabled": true, "fingerprint": "firefox" } },
                "tcp_multi_path": true, "routing_mark": 7 })
    );
}

#[test]
fn usub_tls_options_round_trip_and_sing_box_refuses_what_it_cannot_do() {
    let pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----";
    let t = Tls {
        sni: "s.example".into(),
        ca: format!("{pem}\n{pem}"),
        disable_system_root: true,
        min_version: "1.3".into(),
        cipher_suites: "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384".into(),
        ..Default::default()
    };
    let s = Stream { security: Security::Tls(t.clone()), ..Default::default() };
    let x = s.to_xray();
    assert_eq!(x["tlsSettings"]["certificates"].as_array().unwrap().len(), 2);
    assert_eq!(Stream::from_xray(Some(&x)).unwrap(), s);
    let sb = t.to_sing_box().unwrap();
    assert_eq!((sb["certificate"].as_array().unwrap().len(), &sb["min_version"]), (2, &"1.3".into()));
    // an extra CA on top of the system roots, accepted names, curves: Xray only
    assert!(Tls { disable_system_root: false, ..t.clone() }.to_sing_box().is_none());
    assert!(Tls { verify_names: vec!["n".into()], ..t.clone() }.to_sing_box().is_none());
    assert!(Tls { curves: vec!["X25519".into()], ..t }.to_sing_box().is_none());
}

#[test]
fn extra_headers_and_target_strategy_round_trip() {
    let o = json!({ "targetStrategy": "UseIPv4", "streamSettings": { "network": "ws",
        "wsSettings": { "path": "/", "headers": { "X-A": "1" } } } });
    let s = Stream::from_xray_outbound(&o).unwrap();
    assert_eq!(s.extra.target_strategy, "UseIPv4");
    // stored as a list the form edits; an old object form still reads
    let d = serde_json::to_value(&s).unwrap();
    assert_eq!(d["extra"]["headers"], json!([{ "name": "X-A", "value": "1" }]));
    assert_eq!(serde_json::from_value::<Stream>(d).unwrap(), s);
    let back = s.outbound(json!({ "streamSettings": s.to_xray() }));
    assert_eq!(Stream::from_xray_outbound(&back).unwrap(), s);
}
