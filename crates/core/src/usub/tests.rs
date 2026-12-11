use serde_json::{Value, json};

use super::decode::{self, normalise_json};
use super::schema::{Ty, schema};
use crate::import::{ContainerFormat, ImportOutcome, parse};
use crate::model::{AccountState, AnnouncementLevel, ServerStatus, SubscriptionMeta};

const FULL: &str = include_str!("../../fixtures/usub-full.json");
const PARTIAL: &str = include_str!("../../fixtures/usub-partial.json");

/// Binary protobuf of a normalised tree (test-only encoder, fields in number order as panels emit them).
pub fn encode(v: &Value, msg: &str) -> Vec<u8> {
    fn varint(out: &mut Vec<u8>, mut n: u64) {
        loop {
            let b = (n & 0x7f) as u8;
            n >>= 7;
            if n == 0 {
                out.push(b);
                return;
            }
            out.push(b | 0x80);
        }
    }
    fn len(out: &mut Vec<u8>, num: u32, b: &[u8]) {
        varint(out, u64::from(num) << 3 | 2);
        varint(out, b.len() as u64);
        out.extend_from_slice(b);
    }
    let m = schema().msg(msg);
    let mut fields: Vec<_> = m.fields.iter().collect();
    fields.sort_by_key(|f| f.num);
    let mut out = Vec::new();
    for f in fields {
        let Some(val) = v.get(&f.name) else { continue };
        if f.map {
            for (k, x) in val.as_object().unwrap() {
                let mut e = Vec::new();
                len(&mut e, 1, k.as_bytes());
                len(&mut e, 2, x.as_str().unwrap().as_bytes());
                len(&mut out, f.num, &e);
            }
            continue;
        }
        let items: Vec<&Value> = if f.repeated { val.as_array().unwrap().iter().collect() } else { vec![val] };
        for x in items {
            match &f.ty {
                Ty::Str => len(&mut out, f.num, x.as_str().unwrap().as_bytes()),
                Ty::Bytes => len(&mut out, f.num, &decode::b64_any(x.as_str().unwrap()).unwrap()),
                Ty::Msg(n) => len(&mut out, f.num, &encode(x, n)),
                Ty::Double => {
                    varint(&mut out, u64::from(f.num) << 3 | 1);
                    out.extend(x.as_f64().unwrap().to_bits().to_le_bytes());
                }
                Ty::Enum(e) => {
                    varint(&mut out, u64::from(f.num) << 3);
                    let n = schema().enums[e].iter().find(|(k, _)| k == x.as_str().unwrap()).unwrap().1;
                    varint(&mut out, n as u64);
                }
                Ty::Bool => {
                    varint(&mut out, u64::from(f.num) << 3);
                    varint(&mut out, u64::from(x.as_bool().unwrap()));
                }
                _ => {
                    varint(&mut out, u64::from(f.num) << 3);
                    varint(&mut out, x.as_u64().unwrap_or_else(|| x.as_i64().unwrap() as u64));
                }
            }
        }
    }
    out
}

fn full() -> ImportOutcome {
    parse(FULL.as_bytes(), SubscriptionMeta::default()).unwrap()
}

#[test]
fn full_example_imports() {
    let o = full();
    assert_eq!(o.format, ContainerFormat::Usub);
    assert!(o.skipped.is_empty(), "{:?}", o.skipped);
    assert_eq!(o.servers.len(), 15);
    let by = |id: &str| o.servers.iter().find(|s| s.stable_key.as_deref() == Some(id)).unwrap();
    // credentials fill: the VLESS id, Hysteria2 password, OpenVPN and IKEv2 logins come from account.credentials
    let v = by("de-fra-1");
    assert_eq!((v.protocol, v.country.as_deref()), ("vless", Some("DE")));
    assert_eq!(v.data["id"], "00000000-0000-4000-8000-000000000001");
    assert_eq!(v.data["stream"]["transport"]["type"], "xhttp");
    assert_eq!(v.display.status, ServerStatus::Recommended);
    assert_eq!(v.display.tags, ["streaming"]);
    assert!(v.display.unusable.is_none(), "{:?}", v.display.unusable);
    assert_eq!(by("nl-ams-hy2").data["password"], "fake-password");
    assert_eq!(by("fr-par-ovpn").data["username"], "user4821");
    assert_eq!(by("gb-lon-ikev2").data["username"], "user4821");
    assert_eq!(by("fi-hel-wg").data["peers"][0]["keepalive"], 25);
    let relay = by("de-fra-relay");
    assert_eq!(relay.display.entry_country.as_deref(), Some("IR"));
    assert_eq!(relay.display.traffic_multiplier, Some(2.0));
    assert_eq!(relay.display.status, ServerStatus::Maintenance);
    assert_eq!(relay.display.load_percent, Some(73));
    assert_eq!(v.display.load_percent, None, "not sent = nothing shown");
    // every row is kept; what this app can't run says why
    for id in ["us-nyc-socks", "us-nyc-https", "sg-sin-naive", "ca-tor-ssh"] {
        assert!(by(id).display.unusable.is_none(), "{id}: {:?}", by(id).display.unusable);
    }
    let bal = by("bal-eu");
    assert!(bal.display.unusable.is_none(), "{:?}", bal.display.unusable);
    assert_eq!(bal.data["member_ids"], json!(["de-fra-1", "nl-ams-hy2", "fi-hel-wg"]));
    assert_eq!((bal.data["strategy"].as_str(), bal.data["health_check"]["interval_secs"].as_u64()), (Some("FAILOVER"), Some(300)));
    let m = &o.meta;
    assert_eq!(m.title.as_deref(), Some("Example VPN"));
    assert_eq!((m.total, m.download, m.allowed_devices), (Some(107374182400), Some(48318382080), Some(3)));
    assert_eq!(m.state, AccountState::Active);
    assert_eq!(m.update_interval_secs, Some(3600));
    assert_eq!(m.renew_url.as_deref(), Some("https://my.example.com/renew"));
    let a = m.announcement.as_ref().unwrap();
    assert_eq!((a.level, a.buttons.len()), (AnnouncementLevel::Warning, 1));
    assert_eq!(o.routing.as_ref().unwrap().rules.len(), 1);
    let dns = o.dns.as_ref().unwrap();
    assert_eq!(dns.servers, ["https://cloudflare-dns.com/dns-query", "8.8.8.8"]);
    assert!(dns.options().is_some_and(|p| p.servers[1].direct), "per-server options are kept");
    // unsigned: no moves, no backups, no login URL (§8.3); every DNS server is kept
    // read here; whether they count is the signature check's call (api::read_body)
    assert_eq!(o.usub.as_ref().unwrap().backups.len(), 2);
    assert!(o.usub.as_ref().unwrap().login_url.is_some());
    assert!(!o.notes.iter().any(|n| n.contains("8.8.8.8")), "no DNS server is dropped any more");
    assert_eq!(o.usub.as_ref().unwrap().id, "sub_01JD8ZK3Q4Y7M2N5P6R8T9V0WX");
}

#[test]
fn binary_equals_json() {
    let tree = normalise_json(&serde_json::from_str(FULL).unwrap(), "Subscription");
    let bin = encode(&tree, "Subscription");
    assert!(decode::is_wire(&bin));
    assert_eq!(decode::wire(&bin, "Subscription").unwrap(), tree);
    assert_eq!(parse(&bin, SubscriptionMeta::default()).unwrap(), full());
}

#[test]
fn whole_body_rejections() {
    let err = |b: &str| parse(b.as_bytes(), SubscriptionMeta::default()).unwrap_err().to_string();
    assert!(err(PARTIAL).contains("partial"));
    assert!(err(r#"{"format":"usub","version":2}"#).contains("newer app"));
    assert!(err(r#"{"format":"usub","version":1,"id":"a","id":"b"}"#).contains("duplicate"));
    let many: Vec<Value> = (0..5001).map(|i| json!({"id": format!("s{i}"), "display": {"name": "n"}, "tor": {}})).collect();
    let body = json!({"format": "usub", "version": 1, "servers": {"items": many}}).to_string();
    assert!(err(&body).contains("5001"));
}

#[test]
fn entry_rules() {
    let body = json!({"format": "usub", "version": 1, "servers": {"items": [
        {"id": "a", "display": {"name": "A"}, "vless": {"address": "h", "port": 443, "id": "u"}, "trojan": {}},
        {"id": "b b", "display": {"name": "B"}, "vless": {"address": "h", "port": 443, "id": "u"}},
        {"id": "c", "display": {"name": "C"}, "vless": {"address": "h", "port": 443}},
        {"id": "d", "display": {"name": "D"}, "requires": ["xray.finalmask"], "vless": {"address": "h", "port": 443, "id": "u"}},
        {"id": "e", "display": {"name": "E"}, "future": {"x": 1}},
        {"id": "f", "display": {"name": "F\u{202E}x"}, "vless": {"address": "h", "port": 443, "id": "u",
            "stream": {"sockopt": {"dialerProxy": "g"}}}},
        {"id": "g", "display": {"name": "G"}, "vless": {"address": "h", "port": 443, "id": "u",
            "stream": {"sockopt": {"dialerProxy": "f"}}}},
        {"id": "h", "display": {"name": "H"}, "vless": {"address": "h", "port": 443, "id": "u",
            "stream": {"sockopt": {"dialerProxy": "zz"}}}},
    ]}});
    let o = parse(body.to_string().as_bytes(), SubscriptionMeta::default()).unwrap();
    let skipped: Vec<_> = o.skipped.iter().map(|s| s.reason.as_str()).collect();
    assert_eq!(skipped.len(), 6, "{skipped:?}");
    assert!(skipped.iter().any(|r| r.contains("oneof")));
    assert!(skipped.iter().any(|r| r.contains("A–Z")));
    assert!(skipped.iter().any(|r| r.contains("required")));
    assert!(skipped.iter().filter(|r| r.contains("loops")).count() == 2);
    assert!(skipped.iter().any(|r| r.contains("zz")));
    let d = o.servers.iter().find(|s| s.stable_key.as_deref() == Some("d")).unwrap();
    assert!(d.display.unusable.as_deref().unwrap().contains("newer app"));
    let e = o.servers.iter().find(|s| s.stable_key.as_deref() == Some("e")).unwrap();
    assert!(e.display.unusable.as_deref().unwrap().contains("newer app"));
}

#[test]
fn credentials_fill_is_all_or_nothing() {
    let mut cfg = json!({"username": "own"});
    super::fill("openvpn", &mut cfg, &json!({"openvpn": {"username": "def", "password": "p"}}));
    assert_eq!(cfg, json!({"username": "own"}));
    let mut cfg = json!({"wireguard": {"peers": []}});
    super::fill("amneziawg", &mut cfg, &json!({"amneziawg": {"private_key": "k", "addresses": ["10.0.0.2/32"]}}));
    assert_eq!(cfg["wireguard"]["private_key"], "k");
}

#[test]
fn display_strings_are_plain() {
    assert_eq!(super::clean("F\u{202E}x\u{0007}", 10), "Fx");
}

/// Zero values are "not set" (§3.2), wrong JSON types don't vanish, integral floats are integers.
#[test]
fn zero_values_and_wrong_types() {
    let body = json!({"format": "usub", "version": 1.0,
        "account": {"credentials": {"vless": {"id": "00000000-0000-4000-8000-000000000001"}}},
        "servers": {"items": [
            {"id": "a", "display": {"name": "A"}, "vless": {"address": "h", "port": 443.0, "id": "", "flow": ""}},
            {"id": "b", "display": {"name": "B"}, "vless": {"address": "h", "port": "x", "id": "u"}},
        ]},
        "dns": {"servers": [{"address": "1.1.1.1", "port": 0, "skipFallback": false}]}});
    let o = parse(body.to_string().as_bytes(), SubscriptionMeta::default()).unwrap();
    assert_eq!(o.servers.len(), 1, "{:?}", o.skipped);
    assert_eq!(o.servers[0].data["id"], "00000000-0000-4000-8000-000000000001");
    assert_eq!(o.skipped[0].kind, None);
    assert!(o.skipped[0].reason.contains("`port` has the wrong JSON type"), "{:?}", o.skipped);
    assert_eq!(o.dns.unwrap().servers, ["1.1.1.1"]);
    // a section of the wrong shape fails the whole body instead of clearing the servers
    let bad = json!({"format": "usub", "version": 1, "servers": [{"id": "a"}]}).to_string();
    assert!(parse(bad.as_bytes(), SubscriptionMeta::default()).unwrap_err().to_string().contains("servers"));
    // binary: a string that isn't UTF-8 rejects the body
    let mut b = decode::WIRE_MAGIC.to_vec();
    b.extend([0x32, 0x02, 0xff, 0xfe]); // field 6 (lang), 2 bytes
    assert!(decode::wire(&b, "Subscription").is_err());
}

#[test]
fn move_targets_are_public_hosts() {
    for bad in ["https://127.1/s", "https://0x7f.0.0.1/s", "https://localhost./s", "https://a.localhost/s", "https://[::1]/s", "https://10.0.0.1/s"] {
        assert!(super::public_https(&json!({ "u": bad }), "u").is_none(), "{bad}");
    }
    assert!(super::public_https(&json!({ "u": "https://sub.example.net:8443/s" }), "u").is_some());
}
