use super::*;

const PRIV: &str = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
const PUB: &str = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=";

fn conf() -> String {
    format!(
        "[Interface]\nPrivateKey = {PRIV}\nAddress = 10.8.0.2/32\nDNS = 1.1.1.1\n\
         Jc = 4\nJmin = 40\nJmax = 70\nS1 = 15\nS2 = 18\nH1 = 1020325451\nH2 = 3288052141\n\
         H3 = 1766607858\nH4 = 2000000000-2000000100\nI1 = <b 0xc700000001><r 16>\n\n\
         [Peer]\nPublicKey = {PUB}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 198.51.100.4:51820\n"
    )
}

fn parse(t: &str) -> Parsed {
    AmneziaWgModule
        .parse(RawEntry::ConfigText(t))
        .expect("mine")
        .expect("valid")
}

#[test]
fn conf_round_trips_and_validates() {
    let p = parse(&conf());
    let issues = AmneziaWgModule.validate(&p.data);
    assert!(issues.is_empty(), "{issues:?}");
    assert_eq!(p.data["obfuscation"]["jc"], 4);
    assert_eq!(p.data["obfuscation"]["h4"], "2000000000-2000000100");
    let text = to_conf(&p.data).unwrap();
    assert!(text.find("Jc = 4").unwrap() < text.find("[Peer]").unwrap());
    assert_eq!(parse(&text).data, p.data);
    let e = AmneziaWgModule
        .export(ExportKind::File, &p.data, "Home")
        .unwrap();
    assert_eq!(e.text, text);
    assert_eq!(e.file_name.as_deref(), Some("Home.conf"));
}

#[test]
fn plain_wireguard_is_not_mine_and_amnezia_is_not_wireguard() {
    let plain = format!(
        "[Interface]\nPrivateKey = {PRIV}\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = {PUB}\n"
    );
    assert!(
        AmneziaWgModule
            .parse(RawEntry::ConfigText(&plain))
            .is_none()
    );
    assert!(
        WireGuardModule
            .parse(RawEntry::ConfigText(&conf()))
            .is_none()
    );
    assert!(
        AmneziaWgModule
            .parse(RawEntry::Link("wireguard://x@h:1"))
            .is_none()
    );
}

#[test]
fn outbound_runs_on_amneziawg_with_the_obfuscation() {
    let p = parse(&conf());
    let Outbound::L3(t) = AmneziaWgModule.outbound(&p.data).unwrap() else {
        panic!()
    };
    assert_eq!(t.engine, Engine::AmneziaWg);
    assert!(t.config.contains("S2 = 18") && t.config.contains("Endpoint = 198.51.100.4:51820"));
}

#[test]
fn obfuscation_rules() {
    let mut p = parse(&conf());
    p.data["obfuscation"]["jmin"] = 90.into();
    p.data["obfuscation"]["s2"] = 71.into(); // s1 + 56
    p.data["obfuscation"]["h2"] = "1020325451".into();
    p.data["obfuscation"]["h3"] = "abc".into();
    p.data["obfuscation"]["i2"] = "<r 1>\nPostUp = x".into();
    assert_eq!(
        AmneziaWgModule.validate(&p.data),
        vec![
            FieldIssue::new("/obfuscation/jmax", "error-awg-junk"),
            FieldIssue::new("/obfuscation/s2", "error-awg-padding"),
            FieldIssue::new("/obfuscation/i2", "error-awg-signature"),
            FieldIssue::new("/obfuscation/h2", "error-awg-header-overlap"),
            FieldIssue::new("/obfuscation/h3", "error-awg-header"),
        ]
    );
    p.data["obfuscation"] = serde_json::json!({ "s1": 65500, "s2": 4 });
    assert_eq!(
        AmneziaWgModule.validate(&p.data),
        vec![FieldIssue::new("/obfuscation/s1", "error-range")]
    );
    let bad = conf().replace("Jc = 4", "Jc = x");
    assert!(matches!(
        AmneziaWgModule.parse(RawEntry::ConfigText(&bad)),
        Some(Err(_))
    ));
}

#[test]
fn form_extends_wireguard() {
    let f = AmneziaWgModule.form();
    assert_eq!(f.sections.len(), WireGuardModule.form().sections.len() + 1);
    assert!(data(&AmneziaWgModule.template()).is_ok());
}
