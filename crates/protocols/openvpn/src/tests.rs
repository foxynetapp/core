use super::*;

const PROFILE: &str = "client\ndev tun\nproto udp\nremote vpn.example.com 1194\nremote 203.0.113.5 443 tcp\nresolv-retry infinite\npersist-key\nremote-cert-tls server\ncipher AES-256-GCM\ndata-ciphers AES-256-GCM:AES-128-GCM\nauth SHA256\ntun-mtu 1500\nmssfix 1450\nverb 3\nroute-nopull\nshaper 100\n<ca>\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n</ca>\n<auth-user-pass>\nu\np\n</auth-user-pass>\n";

const KEY: &str = "-----BEGIN OpenVPN Static key V1-----\nabcd\n-----END OpenVPN Static key V1-----";

fn parse(t: &str) -> Result<Parsed> {
    OpenVpnModule.parse(RawEntry::ConfigText(t)).expect("an OpenVPN profile")
}

fn round_trip(p: &Parsed) {
    assert!(OpenVpnModule.validate(&p.data).is_empty(), "{:?}", OpenVpnModule.validate(&p.data));
    let file = OpenVpnModule.export(ExportKind::File, &p.data, "DE 1").unwrap();
    assert_eq!(parse(&file.text).unwrap().data, p.data, "{}", file.text);
}

#[test]
fn profile_round_trip_with_notes() {
    let p = parse(PROFILE).unwrap();
    let o = data(&p.data).unwrap();
    assert_eq!(
        o.remotes[1],
        Remote {
            host: "203.0.113.5".into(),
            port: 443,
            proto: "tcp".into(),
            family: Family::Any,
        }
    );
    assert_eq!(o.remotes[0].proto, "udp");
    assert_eq!((o.username.as_str(), o.password.as_str()), ("u", "p"));
    assert!(o.route_nopull);
    assert_eq!(p.notes, vec!["OpenVPN directive shaper isn't supported and was dropped"]);
    let file = OpenVpnModule.export(ExportKind::File, &p.data, "DE 1").unwrap();
    assert_eq!(file.file_name.as_deref(), Some("DE-1.ovpn"));
    round_trip(&p);
}

#[test]
fn full_directive_set_round_trips() {
    let t = format!(
        "client\nproto tcp6-client\nport 443\nremote a.example.com\nremote b.example.com 1194 udp4\n\
         remote-random\nserver-poll-timeout 10\nfloat\n\
         http-proxy proxy.example.com 3128 basic\nhttp-proxy-option VERSION 1.1\nhttp-proxy-option AGENT \"Foxy Agent\"\n\
         http-proxy-option CUSTOM-HEADER X-Token abc\n\
         remote-cert-tls server\nremote-cert-ku a0 88\nremote-cert-eku \"TLS Web Server Authentication\"\n\
         verify-x509-name \"C=US, CN=vpn\" subject\ntls-version-min 1.2 or-highest\ntls-cert-profile preferred\n\
         tls-cipher TLS-ECDHE-RSA-WITH-AES-256-GCM-SHA384\ntls-ciphersuites TLS_AES_256_GCM_SHA384\ntls-groups X25519:prime256v1\n\
         cipher AES-256-CBC\ndata-ciphers AES-256-GCM:CHACHA20-POLY1305\ndata-ciphers-fallback AES-256-CBC\nauth SHA512\n\
         compress lz4-v2\nreneg-sec 3600\nhand-window 30\ntran-window 60\ntls-timeout 2\n\
         redirect-gateway def1 bypass-dhcp\nroute 10.0.0.0 255.0.0.0\nroute-ipv6 2001:db8::/32\n\
         pull-filter ignore \"route 192.168\"\ndhcp-option DNS 10.8.0.1\ndhcp-option DNS6 2001:db8::1\nblock-ipv6\n\
         push-peer-info\nkey-direction 1\nns-cert-type server\n\
         <ca>\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n</ca>\n\
         <extra-certs>\n-----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----\n</extra-certs>\n\
         <crl-verify>\n-----BEGIN X509 CRL-----\nCCCC\n-----END X509 CRL-----\n</crl-verify>\n\
         <tls-auth>\n{KEY}\n</tls-auth>\n\
         <peer-fingerprint>\n{fp}\n</peer-fingerprint>\n\
         <auth-user-pass>\nu\np\n</auth-user-pass>\n<http-proxy-user-pass>\npu\npp\n</http-proxy-user-pass>\n",
        fp = ["AB"; 32].join(":")
    );
    let p = parse(&t).unwrap();
    let o = data(&p.data).unwrap();
    assert_eq!((o.remotes[0].proto.as_str(), o.remotes[0].family, o.remotes[0].port), ("tcp", Family::Ipv6, 443));
    assert_eq!((o.remotes[1].proto.as_str(), o.remotes[1].family), ("udp", Family::Ipv4));
    assert_eq!(o.control_channel, ControlChannel::TlsAuth { key: KEY.into(), direction: Some(1) });
    assert_eq!(o.http_proxy.agent, "Foxy Agent");
    assert_eq!(o.http_proxy.headers, vec!["X-Token abc"]);
    assert_eq!((o.http_proxy.username.as_str(), o.http_proxy.auth.as_str()), ("pu", "basic"));
    assert_eq!(o.verify_x509_name, "C=US, CN=vpn");
    assert_eq!(o.pull_filters[0], PullFilter { action: "ignore".into(), text: "route 192.168".into() });
    assert_eq!(o.dns, vec!["10.8.0.1", "2001:db8::1"]);
    assert_eq!(o.compression, "lz4-v2");
    assert_eq!(p.notes, vec!["ns-cert-type server was replaced by remote-cert-tls server"]);
    // only the proxy is dialled
    assert_eq!(OpenVpnModule.hosts(&p.data).unwrap(), vec!["proxy.example.com"]);
    round_trip(&p);
    let Outbound::L3(l3) = OpenVpnModule.outbound(&p.data).unwrap() else { panic!() };
    assert_eq!(l3.dns, o.dns);
}

#[test]
fn connection_blocks_flatten_and_tls_crypt_v2() {
    let t = "client\ndev tun\n<connection>\nremote a.example.com 1194 udp\n</connection>\n<connection>\nremote b.example.com 443\nproto tcp-client\n</connection>\n\
             <ca>\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n</ca>\n\
             <tls-crypt-v2>\n-----BEGIN OpenVPN tls-crypt-v2 client key-----\nk\n-----END OpenVPN tls-crypt-v2 client key-----\n</tls-crypt-v2>\n\
             <auth-user-pass>\nu\np\n</auth-user-pass>\n";
    let p = parse(t).unwrap();
    let o = data(&p.data).unwrap();
    assert_eq!(o.remotes.len(), 2);
    assert_eq!((o.remotes[1].proto.as_str(), o.remotes[1].port), ("tcp", 443));
    assert!(matches!(o.control_channel, ControlChannel::TlsCryptV2 { .. }));
    round_trip(&p);
    // a proxy only some remotes use isn't expressible as one profile-wide proxy
    let mixed = t.replace(
        "remote b.example.com 443\n",
        "remote b.example.com 443\nhttp-proxy p.example.com 8080\n",
    );
    assert!(matches!(parse(&mixed), Err(ModuleError::Unsupported(_))));
}

#[test]
fn key_password_reaches_only_the_engine() {
    let mut p = parse(PROFILE).unwrap();
    p.data["key_password"] = "s3cret".into();
    let Outbound::L3(l3) = OpenVpnModule.outbound(&p.data).unwrap() else { panic!() };
    assert!(l3.config.contains("<foxy-key-password>\ns3cret\n</foxy-key-password>"));
    let file = OpenVpnModule.export(ExportKind::File, &p.data, "x").unwrap();
    assert!(!file.text.contains("s3cret"));
}

#[test]
fn refused_and_not_mine() {
    for bad in [
        "secret static.key",
        "<secret>\nx\n</secret>",
        "dev tap0",
        "socks-proxy 127.0.0.1 1080",
        "compress zstd",
        "key-method 1",
        "mode server",
        "proto tcp-server",
        "crl-verify crl.pem",
        "static-challenge \"OTP\" 1",
    ] {
        assert!(
            matches!(parse(&format!("{PROFILE}{bad}\n")), Err(ModuleError::Unsupported(_))),
            "{bad}"
        );
    }
    assert!(OpenVpnModule.parse(RawEntry::ConfigText("[Interface]\nPrivateKey = x\n")).is_none());
    assert!(OpenVpnModule.parse(RawEntry::Link("vless://a@b:1")).is_none());
}

#[test]
fn file_references_leave_notes() {
    let p = parse(&format!("{PROFILE}tls-auth ta.key 1\n")).unwrap();
    assert_eq!(p.notes[1], "tls-auth refers to a file (ta.key); paste its contents");
}

#[test]
fn validation_of_new_fields() {
    let mut v = OpenVpnModule.template();
    v["remotes"][0]["host"] = "h".into();
    v["ca"] = "-----BEGIN CERTIFICATE-----\nA\n-----END CERTIFICATE-----".into();
    v["username"] = "u".into();
    assert!(OpenVpnModule.validate(&v).is_empty(), "{:?}", OpenVpnModule.validate(&v));
    v["control_channel"] = serde_json::json!({ "kind": "tls-crypt" });
    v["routes"] = serde_json::json!(["10.0.0.0 255.0.0.0", "nope"]);
    v["routes_ipv6"] = serde_json::json!(["2001:db8::/129"]);
    v["dns"] = serde_json::json!(["1.1.1.1", "x"]);
    v["tls_version_min"] = "1.4".into();
    let keys: Vec<_> = OpenVpnModule.validate(&v).into_iter().map(|i| i.field).collect();
    assert_eq!(keys, ["/control_channel/key", "/tls_version_min", "/routes/1", "/routes_ipv6/0", "/dns"]);
}

#[test]
fn version_1_documents_migrate() {
    let v1 = serde_json::json!({ "remotes": [{ "host": "h", "port": 1194, "proto": "udp" }], "ca": "x" });
    let v2 = OpenVpnModule.migrate(1, v1).unwrap();
    assert_eq!(data(&v2).unwrap().remotes[0].family, Family::Any);
    assert!(OpenVpnModule.migrate(3, v2).is_err());
}

#[test]
fn quoting() {
    assert_eq!(tokens(r#"a "b c" 'd e' f\ g"#), ["a", "b c", "d e", "f g"]);
    assert_eq!(tokens(&format!("x {}", quote("say \"hi\""))), ["x", "say \"hi\""]);
}

#[test]
fn directive_edge_cases() {
    // inline comments
    let p = parse(&format!("{PROFILE}route 10.0.0.0 255.0.0.0 # office\nremote c.example 443 # backup\n")).unwrap();
    let o = data(&p.data).unwrap();
    assert_eq!(o.routes, ["10.0.0.0 255.0.0.0"]);
    assert_eq!(o.remotes[2].proto, "udp");
    // a line break in a value would add directives
    let mut v = p.data.clone();
    v["username"] = "u\nroute 0.0.0.0 0.0.0.0".into();
    v["key"] = "-----BEGIN ENCRYPTED PRIVATE KEY-----\nx\n-----END ENCRYPTED PRIVATE KEY-----".into();
    v["cert"] = "-----BEGIN CERTIFICATE-----\nx\n</cert>\n-----END CERTIFICATE-----".into();
    let keys: Vec<_> = OpenVpnModule.validate(&v).into_iter().map(|i| i.field).collect();
    assert_eq!(keys, ["/username", "/key_password", "/cert"]);
    // a proxy needs a TCP remote and is the endpoint
    v = p.data.clone();
    v["remotes"] = serde_json::json!([{ "host": "h", "port": 1194, "proto": "udp" }]);
    v["http_proxy"] = serde_json::json!({ "host": "p.example", "port": 8080 });
    assert_eq!(OpenVpnModule.validate(&v)[0].field, "/http_proxy/host");
    assert_eq!(OpenVpnModule.endpoint(&v).unwrap().host, "p.example");
    // the key password is passed verbatim
    v["key_password"] = " pw ".into();
    let Outbound::L3(l3) = OpenVpnModule.outbound(&v).unwrap() else { panic!() };
    assert!(l3.config.contains("<foxy-key-password>\n pw \n</foxy-key-password>"));
}

#[test]
fn tap_is_a_field_error_and_tun_the_default() {
    let mut d = OpenVpnModule.template();
    assert!(OpenVpnModule.validate(&d).iter().all(|i| i.field != "/dev"));
    assert!(d.get("dev").is_none(), "tun is the default and isn't stored");
    d["dev"] = "tap".into();
    assert!(OpenVpnModule.validate(&d).iter().any(|i| i.field == "/dev" && i.message == "error-ovpn-tap"));
}

/// sing-box's openvpn-client endpoint runs every profile with a remote.
#[test]
fn sing_box_endpoint_allow_list() {
    let base = OpenVpn {
        dev: "tun".into(),
        remotes: vec![Remote { host: "vpn.example.com".into(), port: 1194, proto: "udp".into(), family: Family::Any }],
        ca: "CA".into(),
        cipher: "AES-128-CBC".into(),
        control_channel: ControlChannel::TlsAuth { key: "K".into(), direction: Some(1) },
        remote_cert_tls: true,
        peer_fingerprint: vec!["AB:CD".into()],
        ..Default::default()
    };
    let e = sing_box_endpoint(&base).unwrap();
    assert_eq!(e["servers"][0]["network"], "udp");
    assert_eq!(e["tls"]["control_wrap"]["direction"], "client");
    assert_eq!(e["tls"]["remote_certificate_tls"], "server");
    assert_eq!(e["tls"]["peer_fingerprint"][0], "abcd");
    assert_eq!(e["data_ciphers_fallback"], "AES-128-CBC");
    assert_eq!(e["data_ciphers"][3], "AES-128-CBC");
    assert!(e.get("cipher").is_none() && e["route_no_pull"] == true);
    // what sing-box can't carry yet is left out and listed, so the user sees a notice
    let lossy = [
        OpenVpn { http_proxy: HttpProxy { host: "p".into(), ..Default::default() }, ..base.clone() },
        OpenVpn { compression: "comp-lzo".into(), ..base.clone() },
        OpenVpn { float: true, ..base.clone() },
        OpenVpn { key_password: "x".into(), ..base.clone() },
        OpenVpn { verify_x509_name: "CN=x".into(), ..base.clone() },
    ];
    for o in lossy {
        let e = sing_box_endpoint(&o).unwrap();
        assert!(!e["foxy_skipped"].as_array().unwrap().is_empty(), "{o:?}");
    }
    assert!(sing_box_endpoint(&base).unwrap().get("foxy_skipped").is_none());
    assert!(sing_box_endpoint(&OpenVpn { remotes: vec![], ..base.clone() }).is_none(), "nothing to dial");
}
