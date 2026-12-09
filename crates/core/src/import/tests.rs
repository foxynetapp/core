use super::*;
use crate::routing::Matcher;

pub const SUB: &str = include_str!("../../fixtures/xray-json-sub.json");

#[test]
fn real_subscription_every_entry_recognised() {
    let out = parse(SUB.as_bytes(), SubscriptionMeta::default()).unwrap();
    assert_eq!(out.format, ContainerFormat::XrayJson);
    assert!(out.skipped.is_empty(), "{:?}", out.skipped);
    assert_eq!(out.servers.len(), 14);
    let count = |p: &str| out.servers.iter().filter(|s| s.protocol == p).count();
    assert_eq!((count("vless"), count("wireguard")), (12, 2));
    assert_eq!(out.servers[0].country.as_deref(), Some("TR"));
    assert!(out.servers[0].name.contains("Turkey"));
    let r = out.routing.as_ref().unwrap();
    assert!(
        r.rules[0]
            .matchers
            .contains(&Matcher::GeoSite("category-ir".into()))
    );
    assert_eq!(
        out.dns.as_ref().unwrap().servers,
        vec!["1.1.1.1", "8.8.8.8"]
    );
    // no provider ids in Xray-JSON: no stable identity (never derived from content)
    assert!(out.servers.iter().all(|s| s.stable_key.is_none()));
}

#[test]
fn base64_links_with_body_meta() {
    use base64::Engine as _;
    let link = "vless://11111111-2222-3333-4444-555555555555@h.example:443?type=ws&security=tls&sni=h.example#%F0%9F%87%A9%F0%9F%87%AA%20DE";
    let body = format!("#profile-title: Test\n{link}\njuicity://unknown@h:1#x\n");
    let enc = base64::engine::general_purpose::STANDARD.encode(body);
    let out = parse(enc.as_bytes(), SubscriptionMeta::default()).unwrap();
    assert_eq!(out.format, ContainerFormat::Base64Links);
    assert_eq!(out.meta.title.as_deref(), Some("Test"));
    assert_eq!(out.servers[0].country.as_deref(), Some("DE"));
    assert_eq!(
        out.skipped,
        vec![Skipped {
            index: 1,
            kind: Some("juicity".into()),
            reason: "no module for this protocol in this build".into()
        }]
    );
}

#[test]
fn broken_entries_are_reported() {
    let out = parse(
        b"vless://nohost\nvless://id@h:1?type=kcp",
        SubscriptionMeta::default(),
    )
    .unwrap();
    assert_eq!(out.servers.len(), 0);
    assert_eq!(out.skipped.len(), 2);
    assert!(out.skipped[1].reason.contains("kcp"));
}

#[test]
fn wg_quick_text() {
    let conf = "[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\nAddress = 10.0.0.2/32\n\n[Peer]\nPublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\nAllowedIPs = 0.0.0.0/0\nEndpoint = wg.example:51820\n";
    let out = parse(conf.as_bytes(), SubscriptionMeta::default()).unwrap();
    assert_eq!(out.format, ContainerFormat::ConfigText);
    assert_eq!(out.servers[0].name, "wg.example:51820");
}

#[test]
fn sip008_uses_provider_ids() {
    let body = r#"{"version":1,"bytes_used":10,"bytes_remaining":90,"servers":[
        {"id":"27b8a625-4f4b-4428-9f0f-8a2317db7c79","remarks":"S1","server":"203.0.113.1","server_port":8388,"password":"p","method":"aes-256-gcm"},
        {"id":"x2","remarks":"S2","server":"203.0.113.2","server_port":8388,"password":"p","method":"aes-256-gcm","plugin":"v2ray-plugin","plugin_opts":"path=/"},
        {"remarks":"broken","server":"","server_port":0}]}"#;
    let out = parse(body.as_bytes(), SubscriptionMeta::default()).unwrap();
    assert_eq!(out.format, ContainerFormat::Sip008);
    assert_eq!(out.servers.len(), 1);
    assert_eq!(
        out.servers[0].stable_key.as_deref(),
        Some("27b8a625-4f4b-4428-9f0f-8a2317db7c79")
    );
    assert_eq!(out.servers[0].name, "S1");
    assert_eq!(out.skipped.len(), 2);
    assert!(out.skipped[0].reason.contains("plugin"));
    assert_eq!((out.meta.download, out.meta.total), (Some(10), Some(100)));
}

#[test]
fn deep_links() {
    let d = |s| deep_link(s);
    let want = |name: Option<&str>| {
        Some(DeepLink {
            url: "https://p.example/s?t=1".into(),
            name: name.map(String::from),
            key: None,
            login: false,
        })
    };
    assert_eq!(
        d("foxy://import?url=https%3A%2F%2Fp.example%2Fs%3Ft%3D1&name=My%20P"),
        want(Some("My P"))
    );
    assert_eq!(
        d("clash://install-config?url=https%3A%2F%2Fp.example%2Fs%3Ft%3D1"),
        want(None)
    );
    assert_eq!(
        d("sing-box://import-remote-profile?url=https%3A%2F%2Fp.example%2Fs%3Ft%3D1#P"),
        want(Some("P"))
    );
    assert_eq!(
        d("hiddify://import/https://p.example/s?t=1#P"),
        want(Some("P"))
    );
    assert_eq!(d("foxy://import?url=http%3A%2F%2Fp.example"), None);
    assert_eq!(d("vless://x@h:1"), None);
}

#[test]
fn garbage_not_recognised() {
    assert_eq!(
        parse(b"hello world", SubscriptionMeta::default()),
        Err(ImportError::NotRecognised)
    );
    assert_eq!(
        parse(b"{\"a\":1}", SubscriptionMeta::default()),
        Err(ImportError::NotRecognised)
    );
}

#[test]
fn rasphone_pbk_and_amneziawg_conf() {
    let pbk = "[Office IKEv2]\r\nType=2\r\nVpnStrategy=7\r\nPhoneNumber=ike.example.net\r\n\r\n\
               [Home SSTP]\r\nVpnStrategy=5\r\nPhoneNumber=sstp.example.net:8443\r\n\r\n\
               [Old]\r\nVpnStrategy=0\r\nPhoneNumber=auto.example.net\r\n";
    let out = parse(pbk.as_bytes(), SubscriptionMeta::default()).unwrap();
    let got: Vec<_> = out.servers.iter().map(|s| (s.protocol, s.name.as_str())).collect();
    assert_eq!(got, [("ikev2", "Office IKEv2"), ("sstp", "Home SSTP")]);
    assert_eq!(out.skipped.len(), 1);
    assert!(!out.notes.is_empty());

    let awg = "[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\nAddress = 10.8.0.2/32\n\
               Jc = 3\nH1 = 5\n[Peer]\nPublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\n\
               AllowedIPs = 0.0.0.0/0\nEndpoint = 198.51.100.4:51820\n";
    let out = parse(awg.as_bytes(), SubscriptionMeta::default()).unwrap();
    assert_eq!(out.servers[0].protocol, "amneziawg");
}

/// USUB §6.8 links: import and login authorities, one url, at most one 32-byte key, no fragment.
#[test]
fn usub_links() {
    let key = "RkFLRS1FRDI1NTE5LVBVQkxJQy1LRVktMzItQllURVM";
    let l = deep_link(&format!("usub://import?url=https%3A%2F%2Fsub.example.com%2Fs%2FT%3Fa%3D1&key={key}&x=1")).unwrap();
    assert_eq!((l.url.as_str(), l.login), ("https://sub.example.com/s/T?a=1", false));
    assert_eq!(l.key.as_deref(), Some("RkFLRS1FRDI1NTE5LVBVQkxJQy1LRVktMzItQllURVM="));
    let login = deep_link("usub://login?url=https%3A%2F%2Fpanel.example.com%2F.well-known%2Foauth-authorization-server").unwrap();
    assert!(login.login && login.key.is_none());
    for bad in [
        "usub://import?url=https%3A%2F%2Fa.example&url=https%3A%2F%2Fb.example",
        "usub://import?url=https%3A%2F%2Fa.example&key=short",
        "usub://import?url=http%3A%2F%2Fa.example",
        "usub://other?url=https%3A%2F%2Fa.example",
        "usub://import?url=https%3A%2F%2Fa.example#frag",
    ] {
        assert!(deep_link(bad).is_none(), "{bad}");
    }
}
