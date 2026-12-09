//! Contract tests: the engines' own validators on the golden configs (no network, no OS changes).
//!
//! Validators live in `tools/` at the workspace root (built from the pinned engine modules, see `docs/building.md`):
//! `xray.exe run -test` and `sing-box.exe check` / `rule-set`. Without them the test fails if `FOXY_CONTRACT=require`, otherwise it says loudly what it skipped.

use std::path::{Path, PathBuf};
use std::process::Command;

use foxy_core::assets::GeoKind;
use foxy_core::geo;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn tool(name: &str) -> Option<PathBuf> {
    let exe = if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_string()
    };
    let p = root().join("../../tools").join(exe);
    if p.exists() {
        return Some(p);
    }
    if std::env::var("FOXY_CONTRACT").as_deref() == Ok("require") {
        panic!("validator {} missing", p.display());
    }
    eprintln!(
        "SKIPPED: validator {} missing; build it (see docs/building.md) or set FOXY_CONTRACT=require in CI",
        p.display()
    );
    None
}

fn golden(suffix: &str) -> Vec<PathBuf> {
    let dir = if suffix == ".srs" {
        "golden/assets"
    } else {
        "golden"
    };
    let mut v: Vec<PathBuf> = std::fs::read_dir(root().join(dir))
        .expect("golden dir")
        .map(|e| e.unwrap().path())
        .filter(|p| p.to_string_lossy().ends_with(suffix))
        .collect();
    v.sort();
    assert!(!v.is_empty(), "no golden *{suffix}");
    v
}

fn run(cmd: &mut Command, file: &Path) {
    let out = cmd.output().expect("validator runs");
    assert!(
        out.status.success(),
        "{} rejected:\n{}{}",
        file.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn xray_accepts_golden_configs() {
    let Some(xray) = tool("xray") else { return };
    for f in golden(".xray.json") {
        run(
            Command::new(&xray)
                .args(["run", "-test", "-c"])
                .arg(&f)
                .env("XRAY_LOCATION_ASSET", root().join("golden/assets")),
            &f,
        );
    }
}

#[test]
fn sing_box_accepts_golden_configs() {
    let Some(sb) = tool("sing-box") else { return };
    for f in golden(".sing-box.json") {
        run(
            Command::new(&sb)
                .args(["check", "-c"])
                .arg(&f)
                .current_dir(root().join("golden")),
            &f,
        );
    }
}

#[test]
fn sing_box_reads_our_srs_and_we_read_its_srs() {
    let Some(sb) = tool("sing-box") else { return };
    let dir = std::env::temp_dir().join(format!("foxy-contract-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();

    // ours -> sing-box
    for f in golden(".srs") {
        let out = dir.join("decompiled.json");
        run(
            Command::new(&sb)
                .args(["rule-set", "decompile", "-o"])
                .arg(&out)
                .arg(&f),
            &f,
        );
        let json: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
        assert_eq!(
            json["rules"].as_array().map(Vec::len),
            Some(1),
            "{}",
            f.display()
        );
    }

    // sing-box -> ours
    let src = dir.join("set.json");
    std::fs::write(
        &src,
        r#"{"version":3,"rules":[{"domain_suffix":["a.ir","b.ir"],"domain":["x.example"],"domain_keyword":["kw"]}]}"#,
    )
    .unwrap();
    let srs = dir.join("set.srs");
    run(
        Command::new(&sb)
            .args(["rule-set", "compile", "-o"])
            .arg(&srs)
            .arg(&src),
        &src,
    );
    let dat = geo::srs_to_dat(&std::fs::read(&srs).unwrap(), GeoKind::GeoSite, "t").unwrap();
    let mut site: Vec<(geo::DomainKind, String)> = geo::decode_geosite(&dat, "t")
        .unwrap()
        .domains
        .into_iter()
        .map(|d| (d.kind, d.value))
        .collect();
    site.sort_by(|a, b| a.1.cmp(&b.1));
    use geo::DomainKind::*;
    assert_eq!(
        site,
        vec![
            (Domain, "a.ir".into()),
            (Domain, "b.ir".into()),
            (Plain, "kw".into()),
            (Full, "x.example".into())
        ]
    );

    std::fs::write(
        &src,
        r#"{"version":3,"rules":[{"ip_cidr":["10.0.0.0/8","2001:db8::/32","1.2.3.4"]}]}"#,
    )
    .unwrap();
    run(
        Command::new(&sb)
            .args(["rule-set", "compile", "-o"])
            .arg(&srs)
            .arg(&src),
        &src,
    );
    let dat = geo::srs_to_dat(&std::fs::read(&srs).unwrap(), GeoKind::GeoIp, "t").unwrap();
    let cidrs: Vec<String> = geo::decode_geoip(&dat, "t")
        .unwrap()
        .cidrs
        .iter()
        .map(|(ip, p)| format!("{ip}/{p}"))
        .collect();
    assert_eq!(cidrs, vec!["1.2.3.4/32", "10.0.0.0/8", "2001:db8::/32"]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Polls a future that never waits (core's async API is synchronous inside).
fn ready<T>(f: impl std::future::Future<Output = T>) -> T {
    let mut f = std::pin::pin!(f);
    match f.as_mut().poll(&mut std::task::Context::from_waker(std::task::Waker::noop())) {
        std::task::Poll::Ready(v) => v,
        std::task::Poll::Pending => panic!("core future waited"),
    }
}

/// The Share sheet's "Copy as" outputs (sing-box outbound / endpoint, Xray outbound), each wrapped in a minimal
/// config, through the engines' own checks. Clash / mihomo YAML has no validator in `core/tools/` (no mihomo
/// build there); copy_as_clash_matches_mihomo_schema below checks it at schema level and runs mihomo when present.
#[test]
fn copy_as_outputs_pass_engine_checks() {
    use foxy_core::share::CopyFormat;
    let (xray, sb) = (tool("xray"), tool("sing-box"));
    if xray.is_none() && sb.is_none() {
        return;
    }
    let links = "vless://2b1e7c44-0d6f-4a8e-b3c1-5e9f7a2d4c60@fra1.example:443?type=tcp&security=reality&sni=www.microsoft.com&fp=chrome&pbk=SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc&sid=6ba85179e30d4fc2&flow=xtls-rprx-vision#Reality\n\
vless://2b1e7c44-0d6f-4a8e-b3c1-5e9f7a2d4c60@ws.example:443?type=ws&security=tls&sni=ws.example&path=%2Fws&host=ws.example#WS\n\
vless://2b1e7c44-0d6f-4a8e-b3c1-5e9f7a2d4c60@grpc.example:443?type=grpc&security=tls&serviceName=svc#gRPC\n\
trojan://trojan-pass@ams.example:443?type=tcp&security=tls&sni=ams.example#Trojan\n\
ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpzcy1wYXNz@sgp.example:8388#SS\n\
hysteria2://hy2-pass@fra2.example:443?sni=fra2.example#Hy2\n\
tuic://2b1e7c44-0d6f-4a8e-b3c1-5e9f7a2d4c60:tuic-pass@hel.example:443?congestion_control=bbr&alpn=h3&sni=hel.example#TUIC";
    let caps = foxy_core::caps::PlatformCaps {
        engines: vec![foxy_core::module::Engine::Xray, foxy_core::module::Engine::SingBox],
        traffic_modes: vec![foxy_core::module::TrafficMode::Tun],
        latency: vec![foxy_core::module::LatencyMethod::TcpConnect],
        per_app_routing: false,
        kill_switch: false,
    };
    struct NoEvents;
    impl foxy_core::events::EventSink for NoEvents {
        fn emit(&self, _: foxy_core::events::Event) {}
    }
    let core = foxy_core::Core::in_memory(caps, std::sync::Arc::new(NoEvents)).unwrap();
    let out = ready(core.preview_import(links)).unwrap();
    assert_eq!(out.servers.len(), 7, "{:?}", out.skipped);
    let dir = std::env::temp_dir().join(format!("foxy-copy-as-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (mut checked_x, mut checked_s) = (0, 0);
    for s in &out.servers {
        let o = ready(core.share_options_for(s.protocol, &s.name, &s.data)).unwrap();
        for c in &o.copy_as {
            let v: serde_json::Value = match c.format {
                CopyFormat::Clash => continue,
                _ => serde_json::from_str(&c.text).unwrap_or_else(|e| panic!("{} {:?}: {e}\n{}", s.name, c.format, c.text)),
            };
            let (exe, cfg, args): (&Option<PathBuf>, serde_json::Value, &[&str]) = match c.format {
                CopyFormat::Xray => (&xray, serde_json::json!({ "outbounds": [v] }), &["run", "-test", "-c"]),
                _ if v.get("type").and_then(|t| t.as_str()) == Some("wireguard") => (&sb, serde_json::json!({ "endpoints": [v] }), &["check", "-c"]),
                _ => (&sb, serde_json::json!({ "outbounds": [v] }), &["check", "-c"]),
            };
            let Some(exe) = exe else { continue };
            let f = dir.join(format!("{}-{:?}.json", s.name, c.format));
            std::fs::write(&f, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();
            run(Command::new(exe).args(args).arg(&f), &f);
            if c.format == CopyFormat::Xray { checked_x += 1 } else { checked_s += 1 }
        }
    }
    std::fs::remove_dir_all(&dir).ok();
    eprintln!("copy as: {checked_x} Xray and {checked_s} sing-box outputs checked");
    // 7 links: every one has an Xray outbound and a sing-box one; only an engine that is installed is counted
    assert!(xray.is_none() || checked_x >= 5, "only {checked_x} Xray outputs checked");
    assert!(sb.is_none() || checked_s >= 5, "only {checked_s} sing-box outputs checked");
}

/// The YAML subset `share.rs` writes for Clash (one `- key: value` proxy, nested block maps, `[a, b]` flow lists,
/// plain or JSON-quoted scalars), parsed back strictly: anything else in the text fails.
fn parse_clash_proxy(text: &str) -> serde_json::Map<String, serde_json::Value> {
    use serde_json::{Map, Value};
    fn scalar(s: &str) -> Value {
        if s.starts_with('"') {
            return serde_json::from_str(s).unwrap_or_else(|e| panic!("bad quoted scalar {s}: {e}"));
        }
        if let Some(inner) = s.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            return Value::Array(inner.split(", ").filter(|x| !x.is_empty()).map(scalar).collect());
        }
        match s {
            "true" => true.into(),
            "false" => false.into(),
            _ => s.parse::<i64>().map(Value::from).unwrap_or_else(|_| {
                assert!(s.chars().all(|c| c.is_alphanumeric() || " ._/-+=@".contains(c)), "unquoted scalar needs quotes: {s}");
                s.into()
            }),
        }
    }
    fn map(lines: &[(usize, &str)], i: &mut usize, indent: usize) -> Map<String, Value> {
        let mut m = Map::new();
        while let Some(&(ind, l)) = lines.get(*i) {
            if ind < indent {
                break;
            }
            assert_eq!(ind, indent, "unexpected indentation: {l}");
            let (k, v) = l.split_once(':').unwrap_or_else(|| panic!("not a key: {l}"));
            let k = if k.starts_with('"') { serde_json::from_str::<String>(k).unwrap() } else { k.to_string() };
            *i += 1;
            let v = v.trim();
            let val = if v.is_empty() { Value::Object(map(lines, i, indent + 2)) } else { scalar(v) };
            assert!(m.insert(k.clone(), val).is_none(), "duplicate key {k}");
        }
        m
    }
    let body = text.strip_prefix("- ").unwrap_or_else(|| panic!("a Clash proxy starts with '- ': {text}"));
    let lines: Vec<(usize, &str)> = std::iter::once((2, body.lines().next().unwrap_or("")))
        .chain(body.lines().skip(1).map(|l| (l.len() - l.trim_start().len(), l.trim_start())))
        .collect();
    let mut i = 0;
    let m = map(&lines, &mut i, 2);
    assert_eq!(i, lines.len(), "trailing text: {text}");
    m
}

/// Clash / mihomo "Copy as": mihomo's proxy schema at field level (required keys per type, value types, the
/// transport and TLS option blocks), and the same server and port as the sing-box output. A real check with mihomo
/// (`mihomo -t`) runs when `tools/mihomo` exists; none is built there yet (no downloads), so this is the gate.
#[test]
fn copy_as_clash_matches_mihomo_schema() {
    use foxy_core::share::CopyFormat;
    let links = "vless://2b1e7c44-0d6f-4a8e-b3c1-5e9f7a2d4c60@fra1.example:443?type=tcp&security=reality&sni=www.microsoft.com&fp=chrome&pbk=SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc&sid=6ba85179e30d4fc2&flow=xtls-rprx-vision#Reality\n\
vless://2b1e7c44-0d6f-4a8e-b3c1-5e9f7a2d4c60@ws.example:443?type=ws&security=tls&sni=ws.example&path=%2Fws&host=ws.example#WS\n\
vless://2b1e7c44-0d6f-4a8e-b3c1-5e9f7a2d4c60@grpc.example:443?type=grpc&security=tls&serviceName=svc#gRPC\n\
trojan://trojan-pass@ams.example:443?type=tcp&security=tls&sni=ams.example#Trojan\n\
ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpzcy1wYXNz@sgp.example:8388#SS\n\
hysteria2://hy2-pass@fra2.example:443?sni=fra2.example#Hy2\n\
tuic://2b1e7c44-0d6f-4a8e-b3c1-5e9f7a2d4c60:tuic-pass@hel.example:443?congestion_control=bbr&alpn=h3&sni=hel.example#TUIC";
    let caps = foxy_core::caps::PlatformCaps {
        engines: vec![foxy_core::module::Engine::Xray, foxy_core::module::Engine::SingBox],
        traffic_modes: vec![foxy_core::module::TrafficMode::Tun],
        latency: vec![foxy_core::module::LatencyMethod::TcpConnect],
        per_app_routing: false,
        kill_switch: false,
    };
    struct NoEvents;
    impl foxy_core::events::EventSink for NoEvents {
        fn emit(&self, _: foxy_core::events::Event) {}
    }
    let core = foxy_core::Core::in_memory(caps, std::sync::Arc::new(NoEvents)).unwrap();
    let out = ready(core.preview_import(links)).unwrap();
    let mihomo = tool("mihomo");
    let mut checked = 0;
    for s in &out.servers {
        let o = ready(core.share_options_for(s.protocol, &s.name, &s.data)).unwrap();
        let Some(c) = o.copy_as.iter().find(|c| c.format == CopyFormat::Clash) else { continue };
        let p = parse_clash_proxy(&c.text);
        let str_of = |k: &str| p.get(k).and_then(|v| v.as_str()).unwrap_or_else(|| panic!("{}: `{k}` must be a string\n{}", s.name, c.text));
        assert_eq!(str_of("name"), s.name);
        let port = p.get("port").and_then(|v| v.as_u64()).unwrap_or_else(|| panic!("{}: `port` must be an integer", s.name));
        assert!((1..=65535).contains(&port));
        let ty = str_of("type");
        let required: &[&str] = match ty {
            "vless" => &["uuid"],
            "vmess" => &["uuid", "alterId", "cipher"],
            "trojan" => &["password"],
            "ss" => &["cipher", "password"],
            "hysteria2" => &["password"],
            "tuic" => &["uuid", "password"],
            "wireguard" => &["private-key", "public-key"],
            t => panic!("{}: mihomo has no proxy type {t}", s.name),
        };
        for k in required {
            str_of(k);
        }
        let allowed = [
            "name", "type", "server", "port", "uuid", "alterId", "cipher", "password", "flow", "udp", "tls", "servername", "sni",
            "client-fingerprint", "skip-cert-verify", "alpn", "network", "ws-opts", "grpc-opts", "h2-opts", "http-opts", "xhttp-opts",
            "reality-opts", "plugin", "plugin-opts", "congestion-controller", "obfs", "obfs-password", "ip", "ipv6", "private-key",
            "public-key", "pre-shared-key", "allowed-ips", "persistent-keepalive", "mtu", "amnezia-wg-option", "up", "down",
            "packet-encoding", "encryption", "fingerprint", "ports", "reduce-rtt", "udp-relay-mode", "tfo", "mptcp",
        ];
        for k in p.keys() {
            assert!(allowed.contains(&k.as_str()), "{}: `{k}` isn't a mihomo proxy field\n{}", s.name, c.text);
        }
        for (k, keys) in [("ws-opts", &["path", "headers", "max-early-data", "early-data-header-name"][..]), ("grpc-opts", &["grpc-service-name"]), ("reality-opts", &["public-key", "short-id"])] {
            if let Some(o) = p.get(k) {
                let o = o.as_object().unwrap_or_else(|| panic!("{}: `{k}` must be a map", s.name));
                assert!(o.keys().all(|x| keys.contains(&x.as_str())), "{}: unknown key in {k}: {o:?}", s.name);
            }
        }
        if let Some(n) = p.get("network") {
            assert!(["tcp", "ws", "grpc", "h2", "http", "xhttp"].contains(&n.as_str().unwrap_or("")), "{}: network {n}", s.name);
        }
        for k in ["tls", "udp", "skip-cert-verify", "tfo", "mptcp"] {
            assert!(p.get(k).is_none_or(|v| v.is_boolean()), "{}: `{k}` must be a boolean", s.name);
        }
        // the same endpoint as the sing-box output
        if let Some(sb) = o.copy_as.iter().find(|c| c.format == CopyFormat::SingBox) {
            let v: serde_json::Value = serde_json::from_str(&sb.text).unwrap();
            assert_eq!(v["server"].as_str(), Some(str_of("server")), "{}", s.name);
            assert_eq!(v["server_port"].as_u64(), Some(port), "{}", s.name);
        }
        if let Some(exe) = &mihomo {
            let dir = std::env::temp_dir().join(format!("foxy-clash-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let f = dir.join("config.yaml");
            std::fs::write(&f, format!("proxies:\n{}\n", c.text.lines().map(|l| format!("  {l}")).collect::<Vec<_>>().join("\n"))).unwrap();
            run(Command::new(exe).args(["-t", "-d"]).arg(&dir).arg("-f").arg(&f), &f);
            std::fs::remove_dir_all(&dir).ok();
        }
        checked += 1;
    }
    assert!(checked >= 7, "only {checked} Clash outputs");
}
