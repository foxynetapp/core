use super::*;
use serde_json::json;

const PRIV: &str = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
const PUB: &str = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=";

fn xray() -> Value {
    json!({ "tag": "proxy", "protocol": "wireguard",
            "settings": { "secretKey": PRIV, "address": ["10.8.0.2", "fd00::2/128"], "mtu": 1400,
                          "peers": [{ "endpoint": "198.51.100.4:51820", "publicKey": PUB, "keepAlive": 25,
                                      "allowedIPs": ["0.0.0.0/0"] }] } })
}

fn parse(raw: RawEntry) -> Parsed {
    WireGuardModule.parse(raw).expect("mine").expect("valid")
}

#[test]
fn xray_outbound_link_conf_agree() {
    let p = parse(RawEntry::XrayOutbound(&xray()));
    assert!(
        WireGuardModule.validate(&p.data).is_empty(),
        "{:?}",
        WireGuardModule.validate(&p.data)
    );
    assert_eq!(p.data["addresses"], json!(["10.8.0.2/32", "fd00::2/128"]));
    let link = WireGuardModule
        .export(ExportKind::Link, &p.data, "DE")
        .unwrap()
        .text;
    let from_link = parse(RawEntry::Link(&link));
    assert_eq!(from_link.data, p.data);
    assert_eq!(from_link.name.as_deref(), Some("DE"));
    let conf = to_conf(&p.data).unwrap();
    assert_eq!(parse(RawEntry::ConfigText(&conf)).data, p.data);
}

#[test]
fn outbound_is_l3_conf() {
    let p = parse(RawEntry::XrayOutbound(&xray()));
    let Outbound::L3(t) = WireGuardModule.outbound(&p.data).unwrap() else {
        panic!()
    };
    assert_eq!(t.engine, Engine::WireGuardNt);
    assert!(t.config.contains("Endpoint = 198.51.100.4:51820"));
    assert_eq!(t.allowed_ips, vec!["0.0.0.0/0"]);
}

#[test]
fn amnezia_conf_is_not_mine() {
    let t = format!("[Interface]\nPrivateKey = {PRIV}\nJc = 4\n[Peer]\nPublicKey = {PUB}\n");
    assert!(WireGuardModule.parse(RawEntry::ConfigText(&t)).is_none());
    assert!(
        WireGuardModule
            .parse(RawEntry::ConfigText("client\nremote x 1194"))
            .is_none()
    );
}

#[test]
fn reserved_bytes_run_on_sing_box() {
    let mut o = xray();
    o["settings"]["reserved"] = json!([1, 2, 3]);
    let p = parse(RawEntry::XrayOutbound(&o));
    assert!(WireGuardModule.outbound(&p.data).is_ok());
    assert_eq!(WireGuardModule.l3_sing_box(&p.data).unwrap().unwrap()["peers"][0]["reserved"], json!([1, 2, 3]));
}

#[test]
fn bad_keys_flagged() {
    let mut p = parse(RawEntry::XrayOutbound(&xray()));
    p.data["peers"][0]["public_key"] = "short".into();
    assert_eq!(
        WireGuardModule.validate(&p.data),
        vec![FieldIssue::new("/peers/0/public_key", "error-wg-key")]
    );
}
