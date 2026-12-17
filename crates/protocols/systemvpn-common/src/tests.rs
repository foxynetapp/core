use super::*;
use serde_json::json;

const IKEV2: SystemVpnModule = SystemVpnModule(Kind::Ikev2);
const L2TP: SystemVpnModule = SystemVpnModule(Kind::L2tp);
const SSTP: SystemVpnModule = SystemVpnModule(Kind::Sstp);
const PPTP: SystemVpnModule = SystemVpnModule(Kind::Pptp);

fn pbk(name: &str, host: &str, strategy: u8) -> String {
    format!(
        "[{name}]\r\nEncoding=1\r\nType=2\r\nMEDIA=rastapi\r\nDEVICE=vpn\r\nVpnStrategy={strategy}\r\n\
         PhoneNumber={host}\r\nPreferredHwFlow=1\r\n"
    )
}

#[test]
fn pbk_entries_go_to_their_kind() {
    for (m, s) in [(&IKEV2, 7), (&L2TP, 3), (&SSTP, 6), (&PPTP, 1)] {
        let text = pbk("Office", "vpn.example.net", s);
        let p = m.parse(RawEntry::ConfigText(&text)).expect("mine").unwrap();
        assert_eq!(p.name.as_deref(), Some("Office"));
        assert_eq!(p.data["host"], "vpn.example.net");
        assert!(!p.notes.is_empty());
        for other in [&IKEV2, &L2TP, &SSTP, &PPTP] {
            if other.0 != m.0 {
                assert!(other.parse(RawEntry::ConfigText(&text)).is_none());
            }
        }
        assert_eq!(m.endpoint(&p.data).unwrap().port, m.0.default_port());
    }
    let sstp = SSTP
        .parse(RawEntry::ConfigText(&pbk("S", "vpn.example.net:8443", 5)))
        .unwrap()
        .unwrap();
    assert_eq!(SSTP.endpoint(&sstp.data).unwrap().port, 8443);
}

#[test]
fn automatic_strategy_is_refused_once_and_other_text_ignored() {
    let auto = pbk("A", "vpn.example.net", 0);
    assert!(matches!(
        IKEV2.parse(RawEntry::ConfigText(&auto)),
        Some(Err(_))
    ));
    assert!(L2TP.parse(RawEntry::ConfigText(&auto)).is_none());
    assert!(
        IKEV2
            .parse(RawEntry::ConfigText("[Interface]\nPrivateKey = x\n"))
            .is_none()
    );
    assert!(
        IKEV2
            .parse(RawEntry::ConfigText("client\nremote x 1194"))
            .is_none()
    );
    assert!(IKEV2.parse(RawEntry::Link("vless://a@b:1")).is_none());
}

#[test]
fn validation_needs_credentials_and_psk_where_used() {
    let issues = |m: &SystemVpnModule, d: Value| m.validate(&d);
    assert_eq!(
        issues(
            &L2TP,
            json!({ "kind": "l2tp", "host": "h", "username": "u", "password": "p" })
        ),
        vec![FieldIssue::new("/psk", "error-required")]
    );
    assert!(
        issues(
            &IKEV2,
            json!({ "kind": "ikev2", "host": "h", "username": "u", "password": "p" })
        )
        .is_empty()
    );
    assert_eq!(
        issues(
            &IKEV2,
            json!({ "kind": "ikev2", "host": "", "ikev2_auth": "psk" })
        ),
        vec![
            FieldIssue::new("/host", "error-required"),
            FieldIssue::new("/psk", "error-required"),
        ]
    );
    assert_eq!(
        issues(
            &SSTP,
            json!({ "kind": "sstp", "host": "a b", "port": 0, "username": "u", "password": "p" })
        ),
        vec![
            FieldIssue::new("/host", "error-host"),
            FieldIssue::new("/port", "error-port")
        ]
    );
    assert_eq!(
        PPTP.validate(&json!({ "nope": 1 })),
        vec![FieldIssue::new("", "error-data")]
    );
}

#[test]
fn outbound_is_the_typed_profile_for_the_os() {
    let d = json!({ "kind": "pptp", "host": "h", "username": "u", "password": "secret-pw" });
    // the row's protocol wins over a document claiming another kind
    let Outbound::L3(t) = L2TP.outbound(&d).unwrap() else {
        panic!()
    };
    assert_eq!(t.engine, Engine::SystemVpn);
    let p: Profile = serde_json::from_str(&t.config).unwrap();
    assert_eq!((p.kind, p.password.as_str()), (Kind::L2tp, "secret-pw"));
    assert!(t.addresses.is_empty() && t.allowed_ips == ["0.0.0.0/0"]);
    assert!(!format!("{p:?}").contains("secret-pw"));
}

#[test]
fn forms_and_templates() {
    for m in [&IKEV2, &L2TP, &SSTP, &PPTP] {
        let t = m.template();
        assert_eq!(t["kind"], serde_json::to_value(m.0).unwrap());
        let keys: Vec<&str> = m.form().fields().iter().map(|f| f.key).collect();
        assert_eq!(keys.contains(&"/port"), m.0 == Kind::Sstp);
        assert_eq!(
            keys.contains(&"/psk"),
            matches!(m.0, Kind::Ikev2 | Kind::L2tp)
        );
        assert!(m.exports().is_empty() && m.export(ExportKind::File, &t, "x").is_err());
    }
}

#[test]
fn hosts_with_ports_and_alternates() {
    assert_eq!(
        split_host("[2001:db8::1]:8443"),
        ("2001:db8::1".into(), Some(8443))
    );
    assert_eq!(split_host("2001:db8::1"), ("2001:db8::1".into(), None));
    assert_eq!(split_host("h.example:443"), ("h.example".into(), Some(443)));
    let e = pbk_entry("[A]\nPhoneNumber=main.example\nPhoneNumber=alt.example\n").unwrap();
    assert_eq!(e.host, "main.example");
}

#[test]
fn usub_import_keeps_every_value_the_entry_carries() {
    // default values included: a value equal to the default is still the link's data
    fn values(v: &Value, out: &mut Vec<Value>) {
        match v {
            Value::Object(m) => m.values().for_each(|v| values(v, out)),
            Value::Array(a) => a.iter().for_each(|v| values(v, out)),
            _ => out.push(v.clone()),
        }
    }
    let entries = [
        ("ikev2", &IKEV2, json!({ "address": "vpn.example.net", "username": "u", "password": "p", "remote_id": "r", "local_id": "l", "psk": "k" })),
        ("l2tp", &L2TP, json!({ "address": "vpn.example.net", "username": "u", "password": "p", "psk": "k" })),
        ("sstp", &SSTP, json!({ "address": "vpn.example.net", "username": "u", "password": "p", "port": 443 })),
        ("sstp", &SSTP, json!({ "address": "vpn.example.net", "username": "u", "password": "p", "port": 8443 })),
        ("pptp", &PPTP, json!({ "address": "vpn.example.net", "username": "u", "password": "p" })),
    ];
    for (protocol, m, cfg) in entries {
        let data = m.parse(RawEntry::Usub { protocol, config: &cfg }).expect("mine").unwrap().data;
        let mut kept = Vec::new();
        values(&data, &mut kept);
        for (key, v) in cfg.as_object().unwrap() {
            assert!(kept.contains(v), "{protocol}: {key} = {v} lost on import: {data}");
        }
    }
}
