use super::*;

const UUID: &str = "11111111-2222-3333-4444-555555555555";

fn outbound() -> Value {
    json!({
        "tag": "proxy", "protocol": "vless",
        "settings": { "vnext": [{ "address": "203.0.113.7", "port": 443,
                                  "users": [{ "id": UUID, "encryption": "none" }] }] },
        "streamSettings": {
            "network": "xhttp", "security": "tls",
            "xhttpSettings": { "path": "/x", "host": "cdn.example", "mode": "stream-up", "xmux": { "maxConnections": "6" } },
            "tlsSettings": { "serverName": "cdn.example", "fingerprint": "chrome", "certificates": [],
                             "pinnedPeerCertSha256": "a".repeat(64) },
            "sockopt": { "tcpMptcp": true }
        },
        "mux": { "concurrency": 6 }
    })
}

fn parse(raw: RawEntry) -> Parsed {
    VlessModule.parse(raw).expect("mine").expect("valid")
}

#[test]
fn xray_outbound_to_link_and_back() {
    let p = parse(RawEntry::XrayOutbound(&outbound()));
    assert!(
        VlessModule.validate(&p.data).is_empty(),
        "{:?}",
        VlessModule.validate(&p.data)
    );
    let link = VlessModule
        .export(ExportKind::Link, &p.data, "NL 1")
        .unwrap()
        .text;
    assert!(link.starts_with(&format!(
        "vless://{UUID}@203.0.113.7:443?encryption=none&type=xhttp"
    )));
    let back = parse(RawEntry::Link(&link));
    assert_eq!(back.data, p.data);
    assert_eq!(back.name.as_deref(), Some("NL 1"));
}

#[test]
fn outbound_keeps_fields() {
    let p = parse(RawEntry::XrayOutbound(&outbound()));
    let Outbound::Xray(o) = VlessModule.outbound(&p.data).unwrap() else {
        panic!()
    };
    assert_eq!(o["settings"]["vnext"][0]["users"][0]["id"], UUID);
    assert_eq!(
        o["streamSettings"]["xhttpSettings"]["extra"]["xmux"]["maxConnections"],
        6
    );
    assert_eq!(o["streamSettings"]["sockopt"]["tcpMptcp"], true);
    assert_eq!(o["mux"], json!({ "enabled": false, "concurrency": 6 }));
}

#[test]
fn flat_settings_and_vision_rules() {
    let o = json!({ "protocol": "vless", "settings": { "address": "h", "port": 1, "id": UUID, "flow": "xtls-rprx-vision" },
                    "streamSettings": { "network": "ws" } });
    let p = parse(RawEntry::XrayOutbound(&o));
    let issues = VlessModule.validate(&p.data);
    assert_eq!(
        issues,
        vec![FieldIssue::new("/flow", "error-vless-flow-transport")]
    );
}

#[test]
fn not_mine_and_broken() {
    assert!(
        VlessModule
            .parse(RawEntry::Link("trojan://x@h:1"))
            .is_none()
    );
    assert!(
        VlessModule
            .parse(RawEntry::Link("vless://x@h"))
            .unwrap()
            .is_err()
    );
    assert!(
        VlessModule
            .parse(RawEntry::XrayOutbound(&json!({ "protocol": "vmess" })))
            .is_none()
    );
}

#[test]
fn form_keys_point_into_data() {
    let p = parse(RawEntry::XrayOutbound(&outbound()));
    for f in VlessModule.form().fields() {
        if matches!(f.kind, FieldKind::Page(_))
            || f.key.starts_with("/mux/")
            || f.key.contains("/service_name")
            || f.key.contains("/authority")
            || f.key.contains("/multi_mode")
            || f.key.contains("/security/public_key")
            || f.key.contains("/short_id")
            || f.key.contains("/spider_x")
            || f.key.contains("mldsa65")
            || f.key.contains("/alpn")
            || f.key.contains("allow_insecure")
            // the optional TLS options (USUB Tls) are absent unless set
            || ["verify_names", "ech_config_list", "ca", "disable_system_root", "min_version", "max_version",
                "cipher_suites", "curves", "session_resumption"]
                .iter()
                .any(|k| f.key == format!("/stream/security/{k}"))
            // sockopt values are all optional (unset = Xray default) and absent from the sample
            || ["dialer_proxy", "domain_strategy", "interface", "keep_alive", "mark", "mptcp", "tcp_fast_open"]
                .iter()
                .any(|k| f.key == format!("/stream/{k}"))
            || f.key.contains("/extra/")
            || f.key == "/flow"
        {
            continue; // optional or variant-specific fields absent from this sample
        }
        assert!(p.data.pointer(f.key).is_some(), "missing {}", f.key);
    }
}

#[test]
fn sing_box_vision_reality_converts_xhttp_and_encryption_do_not() {
    let m = VlessModule;
    let reality = format!("vless://{UUID}@203.0.113.7:443?type=tcp&security=reality&sni=www.example.com&fp=chrome&pbk=PK&sid=ab&flow=xtls-rprx-vision#R");
    let d = m.parse(RawEntry::Link(&reality)).unwrap().unwrap().data;
    let o = m.outbound_sing_box(&d).unwrap().unwrap();
    assert_eq!(o["type"], "vless");
    assert_eq!(o["flow"], "xtls-rprx-vision");
    assert_eq!(o["packet_encoding"], "xudp");
    assert_eq!(o["tls"]["reality"]["public_key"], "PK");
    let xhttp = format!("vless://{UUID}@203.0.113.7:443?type=xhttp&security=tls&sni=a.example&path=%2Fx#X");
    let d = m.parse(RawEntry::Link(&xhttp)).unwrap().unwrap().data;
    assert_eq!(m.outbound_sing_box(&d).unwrap(), None);
    let enc = format!("vless://{UUID}@203.0.113.7:443?type=tcp&security=tls&sni=a.example&encryption=mlkem768x25519plus.native.0rtt.KEY#E");
    let d = m.parse(RawEntry::Link(&enc)).unwrap().unwrap().data;
    assert_eq!(m.outbound_sing_box(&d).unwrap(), None);
}
