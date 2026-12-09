//! Form sections for stream settings and mux. Data lives at `/stream` and `/mux` in every Xray module.

use foxy_module::{Choice, Field, FieldKind, Section};

const XHTTP: &[&str] = &["xhttp"];
const PATH_HOST: &[&str] = &["ws", "httpupgrade", "xhttp"];

fn choice(options: &[(&'static str, &'static str)]) -> FieldKind {
    FieldKind::Choice(
        options
            .iter()
            .map(|&(value, label)| Choice { value, label })
            .collect(),
    )
}

fn range(key: &'static str, label: &'static str) -> Field {
    Field::new(
        key,
        label,
        FieldKind::Text {
            pattern: Some(r"^\d+(-\d+)?$"),
            max_len: Some(32),
        },
    )
}

/// Xray protocols: the servers a `dialerProxy` can name.
pub const XRAY_PROTOCOLS: &[&str] = &["vless", "vmess", "trojan", "shadowsocks", "socks", "http"];

fn sockopt_section() -> Section {
    // the stored default is empty (AsIs); labels are the Xray names, untranslated
    let strategies = choice(&[
        ("", "ds-as-is"),
        ("UseIP", "ds-use-ip"),
        ("UseIPv4", "ds-use-ipv4"),
        ("UseIPv6", "ds-use-ipv6"),
        ("UseIPv4v6", "ds-use-ipv4v6"),
        ("UseIPv6v4", "ds-use-ipv6v4"),
        ("ForceIP", "ds-force-ip"),
        ("ForceIPv4", "ds-force-ipv4"),
        ("ForceIPv6", "ds-force-ipv6"),
    ]);
    let secs = FieldKind::Integer { min: 1, max: 86_400 };
    Section::new(
        "sockopt",
        "section-sockopt",
        vec![
            Field::new(
                "/stream/dialer_proxy",
                "field-dialer-proxy",
                FieldKind::Server { protocols: XRAY_PROTOCOLS.to_vec() },
            )
            .hint("hint-dialer-proxy"),
            Field::new("/stream/domain_strategy", "field-domain-strategy", strategies),
            Field::new(
                "/stream/mark",
                "field-so-mark",
                FieldKind::Integer { min: 1, max: i64::from(u32::MAX) },
            )
            .hint("hint-so-mark")
            .placeholder("ph-zero"),
            Field::new("/stream/keep_alive", "field-tcp-keep-alive", secs).placeholder("ph-system"),
            Field::new(
                "/stream/interface",
                "field-bind-interface",
                FieldKind::Text { pattern: None, max_len: Some(64) },
            )
            .placeholder("ph-interface"),
            Field::new("/stream/tcp_fast_open", "field-tcp-fast-open", FieldKind::Toggle),
            Field::new("/stream/mptcp", "field-mptcp", FieldKind::Toggle),
        ],
    )
    .reference(
        "Xray · SockoptObject",
        "https://xtls.github.io/en/config/transport.html#sockoptobject",
    )
}

/// Xray-only stream options (`Stream.extra`): any of them keeps the server on Xray.
fn extra_section() -> Section {
    let t = "/stream/transport/type";
    let n = |max: i64| FieldKind::Integer { min: 0, max };
    let headers = || {
        FieldKind::List(vec![
            Field::new("/name", "field-header-name", FieldKind::text()).required(),
            Field::new("/value", "field-header-value", FieldKind::text()),
        ])
    };
    let targets = choice(&[
        ("", "ds-as-is"),
        ("UseIP", "ds-use-ip"),
        ("UseIPv4", "ds-use-ipv4"),
        ("UseIPv6", "ds-use-ipv6"),
        ("UseIPv4v6", "ds-use-ipv4v6"),
        ("UseIPv6v4", "ds-use-ipv6v4"),
        ("ForceIP", "ds-force-ip"),
        ("ForceIPv4", "ds-force-ipv4"),
        ("ForceIPv6", "ds-force-ipv6"),
        ("ForceIPv4v6", "ds-force-ipv4v6"),
        ("ForceIPv6v4", "ds-force-ipv6v4"),
    ]);
    let kcp_headers = choice(&[
        ("none", "kcp-header-none"),
        ("srtp", "kcp-header-srtp"),
        ("utp", "kcp-header-utp"),
        ("wechat-video", "kcp-header-wechat"),
        ("dtls", "kcp-header-dtls"),
        ("wireguard", "kcp-header-wireguard"),
        ("dns", "kcp-header-dns"),
    ]);
    let noise_types = choice(&[("rand", "noise-rand"), ("str", "noise-str"), ("base64", "noise-base64"), ("hex", "noise-hex")]);
    Section::new(
        "xray-extra",
        "section-xray-extra",
        vec![
            Field::new("/stream/extra/target_strategy", "field-target-strategy", targets).hint("hint-target-strategy"),
            Field::new("/stream/extra/headers", "field-ws-headers", headers()).when(t, &["ws", "httpupgrade"]),
            Field::new("/stream/extra/heartbeat", "field-ws-heartbeat", n(3600)).when(t, &["ws"]).placeholder("ph-zero"),
            Field::new("/stream/extra/grpc_user_agent", "field-grpc-user-agent", FieldKind::text()).when(t, &["grpc"]),
            Field::new("/stream/extra/grpc_idle_timeout", "field-grpc-idle-timeout", n(86_400)).when(t, &["grpc"]),
            Field::new("/stream/extra/grpc_health_check_timeout", "field-grpc-health-timeout", n(86_400)).when(t, &["grpc"]),
            Field::new("/stream/extra/grpc_permit_without_stream", "field-grpc-permit-without-stream", FieldKind::Toggle)
                .when(t, &["grpc"]),
            Field::new("/stream/extra/grpc_initial_windows_size", "field-grpc-window", n(i64::from(i32::MAX))).when(t, &["grpc"]),
            Field::new("/stream/extra/raw_http/hosts", "field-raw-http-hosts", FieldKind::TextList)
                .when(t, &["tcp"])
                .hint("hint-raw-http")
                .heading("heading-raw-http"),
            Field::new("/stream/extra/raw_http/paths", "field-raw-http-paths", FieldKind::TextList).when(t, &["tcp"]),
            Field::new("/stream/extra/raw_http/headers", "field-raw-http-headers", headers()).when(t, &["tcp"]),
            Field::new("/stream/extra/kcp/header_type", "field-kcp-header", kcp_headers)
                .when(t, &["tcp"])
                .hint("hint-kcp")
                .heading("heading-kcp"),
            Field::new("/stream/extra/kcp/header_domain", "field-kcp-domain", FieldKind::text()).when(t, &["tcp"]),
            Field::new("/stream/extra/kcp/seed", "field-kcp-seed", FieldKind::Secret).when(t, &["tcp"]),
            Field::new("/stream/extra/kcp/mtu", "field-kcp-mtu", n(1460)).when(t, &["tcp"]),
            Field::new("/stream/extra/kcp/tti", "field-kcp-tti", n(100)).when(t, &["tcp"]),
            Field::new("/stream/extra/kcp/uplink_capacity", "field-kcp-uplink", n(100_000)).when(t, &["tcp"]),
            Field::new("/stream/extra/kcp/downlink_capacity", "field-kcp-downlink", n(100_000)).when(t, &["tcp"]),
            Field::new("/stream/extra/tcp_congestion", "field-tcp-congestion", FieldKind::Text { pattern: None, max_len: Some(32) })
                .heading("heading-tcp"),
            Field::new("/stream/extra/keep_alive_interval", "field-keep-alive-interval", n(86_400)).placeholder("ph-system"),
            Field::new("/stream/extra/user_timeout", "field-user-timeout", n(i64::from(u32::MAX))).placeholder("ph-system"),
            Field::new("/stream/extra/happy_eyeballs/try_delay_ms", "field-he-try-delay", n(60_000)).heading("heading-happy-eyeballs"),
            Field::new("/stream/extra/happy_eyeballs/prioritize_ipv6", "field-he-prefer-ipv6", FieldKind::Toggle),
            Field::new("/stream/extra/happy_eyeballs/interleave", "field-he-interleave", n(16)),
            Field::new("/stream/extra/happy_eyeballs/max_concurrent_try", "field-he-max-tries", n(16)),
            Field::new("/stream/extra/fragment/packets", "field-fragment-packets", FieldKind::Text { pattern: Some(r"^(tlshello|\d+(-\d+)?)?$"), max_len: Some(32) })
                .heading("heading-fragment"),
            range("/stream/extra/fragment/length", "field-fragment-length"),
            range("/stream/extra/fragment/interval", "field-fragment-interval"),
            Field::new(
                "/stream/extra/noises",
                "field-noises",
                FieldKind::List(vec![
                    Field::new("/type", "field-noise-type", noise_types).required(),
                    Field::new("/packet", "field-noise-packet", FieldKind::text()),
                    range("/delay", "field-noise-delay"),
                ]),
            ),
        ],
    )
    .reference("Xray · transport (streamSettings)", "https://xtls.github.io/en/config/transport.html")
}

pub fn stream_sections() -> Vec<Section> {
    let t = "/stream/transport/type";
    let s = "/stream/security/type";
    let xhttp_extra = vec![
        range(
            "/stream/transport/extra/x_padding_bytes",
            "field-xhttp-padding",
        ),
        range(
            "/stream/transport/extra/sc_max_each_post_bytes",
            "field-xhttp-max-post-bytes",
        ),
        range(
            "/stream/transport/extra/sc_min_posts_interval_ms",
            "field-xhttp-min-post-interval",
        ),
        range(
            "/stream/transport/extra/sc_max_buffered_posts",
            "field-xhttp-max-buffered-posts",
        ),
        range(
            "/stream/transport/extra/sc_stream_up_server_secs",
            "field-xhttp-stream-up-secs",
        ),
        range(
            "/stream/transport/extra/uplink_chunk_size",
            "field-xhttp-uplink-chunk",
        ),
        Field::new(
            "/stream/transport/extra/no_grpc_header",
            "field-xhttp-no-grpc-header",
            FieldKind::Toggle,
        ),
        Field::new(
            "/stream/transport/extra/no_sse_header",
            "field-xhttp-no-sse-header",
            FieldKind::Toggle,
        ),
        Field::new(
            "/stream/transport/extra/xmux",
            "field-xmux",
            FieldKind::Page(vec![Section::new(
                "xmux",
                "section-xmux",
                vec![
                    range(
                        "/stream/transport/extra/xmux/max_concurrency",
                        "field-xmux-max-concurrency",
                    ),
                    range(
                        "/stream/transport/extra/xmux/max_connections",
                        "field-xmux-max-connections",
                    ),
                    range(
                        "/stream/transport/extra/xmux/c_max_reuse_times",
                        "field-xmux-max-reuse",
                    ),
                    range(
                        "/stream/transport/extra/xmux/h_max_request_times",
                        "field-xmux-max-requests",
                    ),
                    range(
                        "/stream/transport/extra/xmux/h_max_reusable_secs",
                        "field-xmux-reusable-secs",
                    ),
                    range(
                        "/stream/transport/extra/xmux/h_keep_alive_period",
                        "field-xmux-keepalive",
                    ),
                ],
            )]),
        ),
    ];
    vec![
        Section::new(
            "transport",
            "section-transport",
            vec![
                Field::new(
                    t,
                    "field-transport",
                    choice(&[
                        ("tcp", "transport-tcp"),
                        ("ws", "transport-ws"),
                        ("grpc", "transport-grpc"),
                        ("httpupgrade", "transport-httpupgrade"),
                        ("xhttp", "transport-xhttp"),
                    ]),
                )
                .required()
                .hint("hint-transport"),
                Field::new("/stream/transport/path", "field-path", FieldKind::text())
                    .when(t, PATH_HOST),
                Field::new(
                    "/stream/transport/host",
                    "field-host-header",
                    FieldKind::text(),
                )
                .when(t, PATH_HOST),
                Field::new(
                    "/stream/transport/mode",
                    "field-xhttp-mode",
                    choice(&[
                        ("auto", "xhttp-mode-auto"),
                        ("packet-up", "xhttp-mode-packet-up"),
                        ("stream-up", "xhttp-mode-stream-up"),
                        ("stream-one", "xhttp-mode-stream-one"),
                    ]),
                )
                .when(t, XHTTP),
                Field::new(
                    "/stream/transport/extra",
                    "field-xhttp-extra",
                    FieldKind::Page(vec![Section::new(
                        "xhttp-extra",
                        "section-xhttp-extra",
                        xhttp_extra,
                    )]),
                )
                .when(t, XHTTP),
                Field::new(
                    "/stream/transport/service_name",
                    "field-grpc-service",
                    FieldKind::text(),
                )
                .when(t, &["grpc"]),
                Field::new(
                    "/stream/transport/authority",
                    "field-grpc-authority",
                    FieldKind::text(),
                )
                .when(t, &["grpc"]),
                Field::new(
                    "/stream/transport/multi_mode",
                    "field-grpc-multi",
                    FieldKind::Toggle,
                )
                .when(t, &["grpc"]),
                Field::new(
                    "/stream/sockopt",
                    "field-sockopt",
                    FieldKind::Page(vec![sockopt_section()]),
                )
                .heading("section-socket"),
                Field::new("/stream/extra", "field-xray-extra", FieldKind::Page(vec![extra_section()])),
            ],
        )
        .page()
        .reference(
            "Xray · transport (streamSettings)",
            "https://xtls.github.io/en/config/transport.html",
        ),
        Section::new(
            "security",
            "section-security",
            vec![
                Field::new(
                    s,
                    "field-security",
                    choice(&[
                        ("none", "security-none"),
                        ("tls", "security-tls"),
                        ("reality", "security-reality"),
                    ]),
                )
                .required(),
                Field::new("/stream/security/sni", "field-sni", FieldKind::text())
                    .hint("hint-sni")
                    .when(s, &["tls", "reality"]),
                Field::new(
                    "/stream/security/fingerprint",
                    "field-fingerprint",
                    choice(&[
                        ("", "fingerprint-none"),
                        ("chrome", "fingerprint-chrome"),
                        ("firefox", "fingerprint-firefox"),
                        ("safari", "fingerprint-safari"),
                        ("ios", "fingerprint-ios"),
                        ("edge", "fingerprint-edge"),
                        ("random", "fingerprint-random"),
                        ("randomized", "fingerprint-randomized"),
                    ]),
                )
                .when(s, &["tls", "reality"]),
                Field::new("/stream/security/alpn", "field-alpn", FieldKind::TextList)
                    .when(s, &["tls"]),
                Field::new(
                    "/stream/security/pinned_sha256",
                    "field-pinned-sha256",
                    FieldKind::TextList,
                )
                .when(s, &["tls"]),
                Field::new(
                    "/stream/security/allow_insecure",
                    "field-allow-insecure",
                    FieldKind::Toggle,
                )
                .when(s, &["tls"]),
                Field::new("/stream/security/verify_names", "field-tls-verify-names", FieldKind::TextList)
                    .when(s, &["tls"]),
                Field::new("/stream/security/ech_config_list", "field-tls-ech", FieldKind::text())
                    .hint("hint-tls-ech")
                    .when(s, &["tls"]),
                Field::new("/stream/security/ca", "field-tls-ca", FieldKind::Text { pattern: None, max_len: Some(65536) })
                    .when(s, &["tls"]),
                Field::new("/stream/security/disable_system_root", "field-tls-disable-system-root", FieldKind::Toggle)
                    .when(s, &["tls"]),
                Field::new(
                    "/stream/security/min_version",
                    "field-tls-min-version",
                    choice(&[("", "tls-version-default"), ("1.2", "tls-version-12"), ("1.3", "tls-version-13")]),
                )
                .when(s, &["tls"]),
                Field::new(
                    "/stream/security/max_version",
                    "field-tls-max-version",
                    choice(&[("", "tls-version-default"), ("1.2", "tls-version-12"), ("1.3", "tls-version-13")]),
                )
                .when(s, &["tls"]),
                Field::new("/stream/security/cipher_suites", "field-tls-cipher-suites", FieldKind::text())
                    .when(s, &["tls"]),
                Field::new("/stream/security/curves", "field-tls-curves", FieldKind::TextList).when(s, &["tls"]),
                Field::new("/stream/security/session_resumption", "field-tls-session-resumption", FieldKind::Toggle)
                    .when(s, &["tls"]),
                Field::new(
                    "/stream/security/public_key",
                    "field-reality-public-key",
                    FieldKind::Text {
                        pattern: Some("^[A-Za-z0-9_-]{43}$"),
                        max_len: Some(43),
                    },
                )
                .required()
                .hint("hint-reality-public-key")
                .when(s, &["reality"]),
                Field::new(
                    "/stream/security/short_id",
                    "field-reality-short-id",
                    FieldKind::Text {
                        pattern: Some("^[0-9a-fA-F]{0,16}$"),
                        max_len: Some(16),
                    },
                )
                .when(s, &["reality"]),
                Field::new(
                    "/stream/security/spider_x",
                    "field-reality-spider-x",
                    FieldKind::text(),
                )
                .when(s, &["reality"]),
                Field::new(
                    "/stream/security/mldsa65_verify",
                    "field-reality-mldsa65",
                    FieldKind::Secret,
                )
                .when(s, &["reality"]),
            ],
        )
        .page()
        .reference(
            "Xray · TLS and REALITY",
            "https://xtls.github.io/en/config/transport.html#tlsobject",
        ),
    ]
}

pub fn mux_section() -> Section {
    let on: &[&str] = &["true"];
    Section::new(
        "mux",
        "section-mux",
        vec![
            Field::new("/mux/enabled", "field-mux-enabled", FieldKind::Toggle),
            Field::new(
                "/mux/concurrency",
                "field-mux-concurrency",
                FieldKind::Integer { min: -1, max: 1024 },
            )
            .when("/mux/enabled", on),
            Field::new(
                "/mux/xudp_concurrency",
                "field-mux-xudp-concurrency",
                FieldKind::Integer { min: -1, max: 1024 },
            )
            .when("/mux/enabled", on),
            Field::new(
                "/mux/xudp_proxy_udp443",
                "field-mux-xudp-udp443",
                choice(&[
                    ("reject", "mux-udp443-reject"),
                    ("allow", "mux-udp443-allow"),
                    ("skip", "mux-udp443-skip"),
                ]),
            )
            .when("/mux/enabled", on),
        ],
    )
    .page()
    .reference(
        "Xray · MuxObject",
        "https://xtls.github.io/en/config/outbound.html#muxobject",
    )
}
