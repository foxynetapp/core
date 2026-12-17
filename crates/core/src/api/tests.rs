use std::sync::Mutex as StdMutex;

use foxy_module::{Engine, LatencyMethod, TrafficMode};

use super::*;
use crate::assets::AssetRef;
use crate::generate::{generate, tests::fixture_geo};
use crate::import::tests::SUB;
use crate::io_spec::IoFailure;
use crate::model::MY_SERVERS;
use crate::plan::Slots;

#[derive(Default)]
struct Sink(StdMutex<Vec<Event>>);

impl EventSink for Sink {
    fn emit(&self, e: Event) {
        self.0.lock().unwrap().push(e);
    }
}

fn platform() -> PlatformCaps {
    PlatformCaps {
        engines: vec![Engine::Xray, Engine::SingBox, Engine::WireGuardNt],
        traffic_modes: vec![
            TrafficMode::Tun,
            TrafficMode::SystemProxy,
            TrafficMode::LocalProxy,
        ],
        latency: vec![
            LatencyMethod::TcpConnect,
            LatencyMethod::Icmp,
            LatencyMethod::RealDelay,
        ],
        per_app_routing: true,
        kill_switch: true,
    }
}

fn core() -> (Core, Arc<Sink>) {
    let sink = Arc::new(Sink::default());
    (Core::in_memory(platform(), sink.clone()).unwrap(), sink)
}

fn h(k: &str, v: &str) -> (String, String) {
    (k.into(), v.into())
}

fn response() -> HttpResponse {
    HttpResponse {
        status: 200,
        headers: vec![
            h(
                "subscription-userinfo",
                "upload=1; download=2; total=536870912000; expire=1791617400",
            ),
            h("profile-update-interval", "12"),
            h("profile-title", "base64:UHJvdmlkZXI="),
            h("ETag", "\"v1\""),
        ],
        body: SUB.as_bytes().to_vec(),
    }
}

/// Registers the fixture geo files the way the UI would after storing them.
async fn register_geo(c: &Core) {
    let (geo, files) = fixture_geo();
    let size = |a: &AssetRef| {
        files
            .iter()
            .find(|(n, _)| *n == a.file_name())
            .unwrap()
            .1
            .len() as u64
    };
    let rec = |asset: AssetRef, role| AssetRecord {
        size: size(&asset),
        asset,
        role,
        url: None,
        etag: None,
        fetched_at: Some(1),
        updated_at: None,
        tags: vec![],
        cidrs: Vec::new(),
    };
    let ip = geo.geoip_dat.clone().unwrap();
    let site = geo.geosite_dat.clone().unwrap();
    c.register_asset(rec(ip.clone(), AssetRole::GeoDat(GeoKind::GeoIp)))
        .await
        .unwrap();
    c.register_asset(rec(site.clone(), AssetRole::GeoDat(GeoKind::GeoSite)))
        .await
        .unwrap();
    for s in geo.srs {
        let source = if s.kind == GeoKind::GeoIp { &ip } else { &site }
            .sha256
            .clone();
        c.register_asset(rec(
            s.asset,
            AssetRole::Srs {
                kind: s.kind,
                tag: s.tag,
                source,
            },
        ))
        .await
        .unwrap();
    }
}

fn block_on<F: std::future::Future>(f: F) -> F::Output {
    // The futures never wait on anything, so one poll finishes them.
    let mut f = std::pin::pin!(f);
    let waker = std::task::Waker::noop();
    match f.as_mut().poll(&mut std::task::Context::from_waker(waker)) {
        std::task::Poll::Ready(v) => v,
        std::task::Poll::Pending => unreachable!("core futures don't wait"),
    }
}

#[test]
fn subscription_end_to_end() {
    block_on(async {
        let (c, sink) = core();
        let url = "https://sub.example/s/abc";
        let req = c.subscription_request(url).await.unwrap();
        assert_eq!(req.user_agent, io_spec::user_agent());
        let preview = c.preview_subscription(&response()).await.unwrap();
        assert_eq!(preview.servers.len(), 14);

        let g = c
            .add_subscription(url, "Provider", &response(), UnixSecs(1000))
            .await
            .unwrap();
        let group = c
            .groups()
            .await
            .unwrap()
            .into_iter()
            .find(|x| x.id == g)
            .unwrap();
        let GroupKind::Subscription(s) = &group.kind else {
            panic!()
        };
        assert_eq!(s.meta.title.as_deref(), Some("Provider"));
        assert_eq!(s.meta.total, Some(536870912000));
        assert_eq!(s.etag.as_deref(), Some("\"v1\""));
        assert!(s.provider.routing.is_some());

        let servers = c.servers(g).await.unwrap();
        assert_eq!(servers.len(), 14);
        // every server: share link parses back to the same document
        for srv in &servers {
            let link = c.share(srv.id, ExportKind::Link).await.unwrap().text;
            let back = c.preview_import(&link).await.unwrap();
            assert_eq!(back.servers[0].data, srv.data.value, "{}", srv.name);
        }
        assert!(matches!(
            c.delete_server(servers[0].id).await,
            Err(CoreError::ReadOnly(_))
        ));
        assert_eq!(c.share_group(g).await.unwrap(), url);

        // plan: provider routing needs geo assets, registered by the UI
        assert!(matches!(
            c.connect_plan(ConnectTarget::Server(servers[0].id)).await,
            Err(CoreError::MissingAssets(_))
        ));
        register_geo(&c).await;
        for srv in &servers {
            let plan = c.connect_plan(ConnectTarget::Server(srv.id)).await.unwrap();
            // the pipe format: postcard round trip
            let bytes = postcard::to_stdvec(&plan).unwrap();
            let back: ConnectPlan = postcard::from_bytes(&bytes).unwrap();
            assert_eq!(back, plan);
            let slots = Slots {
                physical_if: Some("Ethernet".into()),
                tunnel_if: Some("foxy-wg".into()),
                tun_fd: None,
                asset_dir: "a".into(),
                l3_bridge: None,
                ..Default::default()
            };
            generate(&back.servers[0], &back.settings, &slots).unwrap();
        }
        let events = sink.0.lock().unwrap();
        assert!(events.contains(&Event::ServersChanged(g)));
    });
}

#[test]
fn refresh_cycle() {
    block_on(async {
        let (c, sink) = core();
        let g = c
            .add_subscription("https://sub.example/s", "P", &response(), UnixSecs(0))
            .await
            .unwrap();
        // 12 h provider interval
        let (specs, next) = c.due(UnixSecs(60)).await.unwrap();
        assert!(specs.is_empty());
        assert_eq!(next, Some(UnixSecs(12 * 3600)));
        let (specs, _) = c.due(UnixSecs(12 * 3600)).await.unwrap();
        let [IoSpec::FetchSubscription { request, .. }] = specs.as_slice() else {
            panic!("{specs:?}")
        };
        assert_eq!(
            request.headers[1..],
            [("If-None-Match".to_string(), "\"v1\"".to_string())]
        );
        // in flight: not re-issued, retried after 15 min
        assert!(c.due(UnixSecs(12 * 3600 + 60)).await.unwrap().0.is_empty());
        let fail = IoResult::Subscription {
            group: g,
            result: Err(IoFailure {
                message: "timeout".into(),
            }),
        };
        c.report_io(fail, UnixSecs(12 * 3600 + 5)).await.unwrap();
        assert_eq!(
            c.due(UnixSecs(12 * 3600 + 15 * 60)).await.unwrap().0.len(),
            1
        );
        let not_modified = HttpResponse {
            status: 304,
            headers: vec![],
            body: vec![],
        };
        c.report_io(
            IoResult::Subscription {
                group: g,
                result: Ok(not_modified),
            },
            UnixSecs(50_000),
        )
        .await
        .unwrap();
        assert_eq!(
            c.due(UnixSecs(50_060)).await.unwrap().1,
            Some(UnixSecs(50_000 + 12 * 3600))
        );
        let garbage = HttpResponse {
            status: 200,
            headers: vec![],
            body: b"nope".to_vec(),
        };
        c.report_io(
            IoResult::Subscription {
                group: g,
                result: Ok(garbage),
            },
            UnixSecs(60_000),
        )
        .await
        .unwrap();
        let GroupKind::Subscription(s) = c.groups().await.unwrap().pop().unwrap().kind else {
            panic!()
        };
        assert!(s.last_error.unwrap().starts_with("not recognised"));
        assert_eq!(
            c.servers(g).await.unwrap().len(),
            14,
            "a bad body keeps the servers"
        );
        drop(sink);
    });
}

#[test]
fn saved_copy_becomes_the_selection() {
    block_on(async {
        let (c, _) = core();
        let g = c.add_subscription("https://sub.example/s", "P", &response(), UnixSecs(0)).await.unwrap();
        let orig = c.servers(g).await.unwrap()[1].clone();
        c.set_last_target(ConnectTarget::Server(orig.id)).await.unwrap();
        let draft = |id| ServerDraft {
            id,
            group: MY_SERVERS,
            name: "P (copy)".into(),
            protocol: orig.protocol.clone(),
            data: orig.data.value.clone(),
            country: None,
            overrides: Overrides::default(),
        };
        // a plain new server doesn't move the selection
        let plain = c.save_server(draft(None)).await.unwrap();
        assert_eq!(c.last_target().await.unwrap(), Some(ConnectTarget::Server(orig.id)));
        // a copy does, even when the draft still names its source
        let copy = c.save_copy(draft(Some(orig.id))).await.unwrap();
        assert_ne!(copy, plain);
        assert_eq!(c.last_target().await.unwrap(), Some(ConnectTarget::Server(copy)));
        assert_eq!(c.server(copy).await.unwrap().group, MY_SERVERS);
        assert_eq!(c.server(orig.id).await.unwrap(), orig, "the subscription server is untouched");
        // a copy can't land in a subscription group
        assert!(c.save_copy(ServerDraft { group: g, ..draft(None) }).await.is_err());
        assert_eq!(c.last_target().await.unwrap(), Some(ConnectTarget::Server(copy)));
    });
}

#[test]
fn user_servers_edit_duplicate_override() {
    block_on(async {
        let (c, _) = core();
        let g = c
            .add_subscription("https://sub.example/s", "P", &response(), UnixSecs(0))
            .await
            .unwrap();
        let sub_server = c.servers(g).await.unwrap()[1].clone();
        let copy = c.duplicate_server(sub_server.id, MY_SERVERS).await.unwrap();
        let mut s = c.server(copy).await.unwrap();
        assert_eq!(s.data, sub_server.data);

        // the copy resolves without the provider's routing (it's not in that group any more)
        assert!(c.resolved(copy).await.unwrap().routing.value.is_empty());

        // edit: bad data is rejected with field issues, good data is saved
        let mut data = s.data.value.clone();
        data["port"] = 0.into();
        let draft = |data: Value| ServerDraft {
            id: Some(copy),
            group: MY_SERVERS,
            name: "Mine".into(),
            protocol: s.protocol.clone(),
            data,
            country: None,
            overrides: Overrides {
                ipv6: Some(crate::settings::Ipv6Mode::Block),
                ..Default::default()
            },
        };
        let Err(CoreError::Invalid(issues)) = c.save_server(draft(data.clone())).await else {
            panic!()
        };
        assert_eq!(issues[0].field, "/port");
        data["port"] = 8443.into();
        c.save_server(draft(data)).await.unwrap();
        s = c.server(copy).await.unwrap();
        assert_eq!((s.name.as_str(), s.port), ("Mine", 8443));
        assert_eq!(
            c.resolved(copy).await.unwrap().ipv6.scope,
            crate::settings::Scope::Server
        );

        // import the same link twice into a user group: two rows, distinct keys
        let link = c.share(copy, ExportKind::Link).await.unwrap().text;
        c.import(&format!("{link}\n{link}"), MY_SERVERS)
            .await
            .unwrap();
        assert_eq!(c.servers(MY_SERVERS).await.unwrap().len(), 3);
        assert_eq!(c.share_group(MY_SERVERS).await.unwrap().lines().count(), 3);
    });
}

#[test]
fn auto_picks_lowest_latency_and_failover() {
    block_on(async {
        let (c, _) = core();
        register_geo(&c).await;
        let g = c
            .add_subscription("https://sub.example/s", "P", &response(), UnixSecs(0))
            .await
            .unwrap();
        let servers = c.servers(g).await.unwrap();
        for (s, ms) in [(&servers[3], 40), (&servers[5], 20), (&servers[7], 90)] {
            let r = IoResult::Latency {
                server: s.id,
                method: LatencyMethod::RealDelay,
                rtt_ms: Some(ms),
            };
            c.report_io(r, UnixSecs(1)).await.unwrap();
        }
        let plan = c.connect_plan(ConnectTarget::Auto(g)).await.unwrap();
        assert_eq!(plan.servers.len(), 1);
        assert_eq!(plan.servers[0].id, servers[5].id);
        let mut st = c.settings().await.unwrap();
        st.failover = crate::settings::Failover::SameGroup;
        c.save_settings(&st).await.unwrap();
        let plan = c
            .connect_plan(ConnectTarget::Server(servers[0].id))
            .await
            .unwrap();
        let ids: Vec<_> = plan.servers.iter().map(|s| s.id).collect();
        assert_eq!(
            &ids[..4],
            &[servers[0].id, servers[5].id, servers[3].id, servers[7].id]
        );
        assert_eq!(ids.len(), 1 + FAILOVER_MAX);
    });
}

#[test]
fn capability_report_and_latency_fallback() {
    block_on(async {
        let (c, _) = core();
        let g = c
            .add_subscription("https://sub.example/s", "P", &response(), UnixSecs(0))
            .await
            .unwrap();
        let wg = c
            .servers(g)
            .await
            .unwrap()
            .into_iter()
            .find(|s| s.protocol == "wireguard")
            .unwrap();
        let spec = c.latency_spec(wg.id).await.unwrap().unwrap();
        assert!(matches!(
            spec,
            IoSpec::MeasureLatency {
                method: LatencyMethod::Icmp,
                ..
            }
        ));
        assert!(c.capabilities(wg.id).await.unwrap().notes.is_empty());
    });
}

#[test]
fn http_subscription_refused() {
    block_on(async {
        let (c, _) = core();
        assert!(matches!(
            c.subscription_request("http://x").await,
            Err(CoreError::Invalid(_))
        ));
    });
}

#[test]
fn templates_probe_selection_and_draft_caps() {
    block_on(async {
        let (c, _) = core();
        for p in c.protocols().await {
            let t = c.template(p.id).await.unwrap();
            // a template is a valid document shape; only the empty required fields are flagged
            let issues = c.validate(p.id, &t).await.unwrap();
            assert!(
                issues.iter().all(|i| i.message != "error-data"),
                "{}: {issues:?}",
                p.id
            );
        }
        let g = c
            .add_subscription("https://sub.example/s", "P", &response(), UnixSecs(0))
            .await
            .unwrap();
        let servers = c.servers(g).await.unwrap();
        let vless = servers.iter().find(|s| s.protocol == "vless").unwrap();
        let probe = c.probe_config(vless.id, Some("Ethernet")).await.unwrap();
        assert_eq!(probe.engine, Engine::Xray);
        assert!(
            !format!("{probe:?}").contains("Ethernet"),
            "Debug is redacted"
        );
        let wg = servers.iter().find(|s| s.protocol == "wireguard").unwrap();
        // WireGuard runs natively, so its real-delay probe is the sing-box userspace endpoint
        assert_eq!(c.probe_config(wg.id, None).await.unwrap().engine, Engine::SingBox);
        assert_eq!(c.exports("wireguard").await.unwrap()[0], ExportKind::File);
        let conf = c.share(wg.id, ExportKind::File).await.unwrap();
        assert!(conf.text.starts_with("[Interface]") && conf.file_name.unwrap().ends_with(".conf"));
        for srv in &servers {
            // the Foxy link carries every setting and re-imports to the same document
            let o = c.share_options(srv.id).await.unwrap();
            let back = c.preview_import(&o.foxy).await.unwrap();
            assert_eq!(back.servers[0].data, srv.data.value, "{}", srv.protocol);
            assert_eq!(back.servers[0].name, srv.name);
            assert!(o.secrets.iter().all(|s| s.len() >= 4));
            let formats: Vec<_> = o.copy_as.iter().map(|f| f.format).collect();
            match srv.protocol.as_str() {
                "wireguard" => {
                    assert_eq!(o.qr, o.exports[0].text);
                    assert_eq!(formats, [crate::share::CopyFormat::SingBox, crate::share::CopyFormat::Clash]);
                    assert!(crate::share::mask(&o.exports[0].text, &o.secrets).contains("PrivateKey = ••••••••"));
                }
                "vless" => assert!(formats.contains(&crate::share::CopyFormat::Xray) && !o.qr_is_foxy),
                _ => {}
            }
        }

        assert_eq!(c.last_target().await.unwrap(), None);
        c.set_last_target(ConnectTarget::Auto(g)).await.unwrap();
        assert_eq!(c.last_target().await.unwrap(), Some(ConnectTarget::Auto(g)));
        assert_eq!(c.last_camera().await.unwrap(), None);
        c.set_last_camera("USB Camera").await.unwrap();
        assert_eq!(c.last_camera().await.unwrap().as_deref(), Some("USB Camera"));

        let mut st = c.settings().await.unwrap();
        st.traffic_mode = TrafficMode::SystemProxy;
        c.save_settings(&st).await.unwrap();
        let rep = c
            .capabilities_for("wireguard", MY_SERVERS, &Overrides::default())
            .await
            .unwrap();
        assert_eq!(rep.traffic_mode, TrafficMode::Tun);
        // and the plan carries the mode that will actually be used
        register_geo(&c).await;
        let plan = c.connect_plan(ConnectTarget::Server(wg.id)).await.unwrap();
        assert_eq!(
            plan.servers[0].resolved.traffic_mode.value,
            TrafficMode::Tun
        );
        // and says so in live info
        assert_eq!(plan.servers[0].notices, vec!["notice-traffic-mode-system".to_string()]);
        let spec = c.refresh_subscription(g, UnixSecs(5)).await.unwrap();
        assert!(matches!(spec, IoSpec::FetchSubscription { .. }));
    });
}

#[test]
fn session_event_and_secrets_debug() {
    use crate::session::{SessionEvent, SessionState};
    let e = SessionEvent {
        state: SessionState::Connecting {
            server: ServerId(3),
            attempt: 1,
        },
        up_bytes: 1,
        down_bytes: 2,
        connected_ms: None,
        notices: Vec::new(),
        traffic_mode: None,
    };
    let back: SessionEvent = postcard::from_bytes(&postcard::to_stdvec(&e).unwrap()).unwrap();
    assert_eq!(back, e);
    let d = ModuleData {
        version: 1,
        value: serde_json::json!({ "private_key": "SECRET" }),
    };
    assert!(!format!("{d:?}").contains("SECRET"));
}

#[test]
fn asset_updates() {
    block_on(async {
        let (c, _) = core();
        let (geo, files) = fixture_geo();
        let ip = geo.geoip_dat.clone().unwrap();
        let bytes = files
            .iter()
            .find(|(n, _)| *n == ip.file_name())
            .unwrap()
            .1
            .clone();
        let url = "https://geo.example/geoip.dat";
        let rec = AssetRecord {
            asset: ip,
            role: AssetRole::GeoDat(GeoKind::GeoIp),
            url: Some(url.into()),
            etag: Some("e1".into()),
            size: bytes.len() as u64,
            fetched_at: Some(0),
            updated_at: None,
            tags: vec!["IR".into(), "private".into()], // case differs: still known
            cidrs: Vec::new(),
        };
        c.register_asset(rec.clone()).await.unwrap();
        let week = 7 * 24 * 3600;
        // the default files change only with the app: no age-based re-check, not even a month later
        assert_eq!(c.due(UnixSecs(30 * 24 * 3600)).await.unwrap(), (vec![], None));

        let resp = |status, body: Vec<u8>| HttpResponse {
            status,
            headers: vec![h("ETag", "e2")],
            body,
        };
        assert_eq!(
            c.verify_asset(url, &resp(304, vec![]), UnixSecs(week + 9))
                .await
                .unwrap(),
            None
        );
        assert!(matches!(
            c.verify_asset(url, &resp(200, b"junk".to_vec()), UnixSecs(1))
                .await,
            Err(CoreError::Invalid(_))
        ));
        let mut new = bytes.clone();
        new.extend(crate::geo::encode_geoip(&[crate::geo::GeoIp {
            code: "de".into(),
            cidrs: vec![],
            reverse: false,
        }]));
        let got = c
            .verify_asset(url, &resp(200, new), UnixSecs(week + 10))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got.tags, vec!["ir", "private", "de"]);
        assert_eq!(got.etag.as_deref(), Some("e2"));
        assert_ne!(got.asset, rec.asset);
    });
}

#[test]
fn usub_end_to_end() {
    block_on(async {
        let (c, _) = core();
        register_geo(&c).await;
        let body = include_str!("../../fixtures/usub-sub.json");
        let resp = HttpResponse {
            status: 200,
            headers: vec![],
            body: body.as_bytes().to_vec(),
        };
        let g = c
            .add_subscription("https://sub.example/usub", "P", &resp, UnixSecs(0))
            .await
            .unwrap();
        let servers = c.servers(g).await.unwrap();
        assert_eq!(servers.len(), crate::generate::tests::fixture_items());
        assert!(servers.iter().all(|s| !s.inert && s.stable_key.is_some()));
        assert_eq!(servers[0].display.tags, ["streaming"]);
        let GroupKind::Subscription(s) = c
            .groups()
            .await
            .unwrap()
            .into_iter()
            .find(|x| x.id == g)
            .unwrap()
            .kind
        else {
            panic!()
        };
        assert!(s.meta.total.is_some() && s.meta.expire.is_some());
        let slots = Slots {
            physical_if: Some("Ethernet".into()),
            tunnel_if: Some("foxy-ovpn".into()),
            tun_fd: None,
            asset_dir: "a".into(),
            l3_bridge: None,
            ..Default::default()
        };
        for srv in &servers {
            // the standard share format of each protocol re-imports to the same document
            if let Some(&kind) = c.exports(&srv.protocol).await.unwrap().first() {
                // a server its share format can't carry (ShadowTLS) is refused, never shared lossy
                let shared = match c.share(srv.id, kind).await {
                    Err(crate::error::CoreError::Module(foxy_module::ModuleError::Unsupported(_))) => continue,
                    r => r.unwrap(),
                };
                let back = c.preview_import(&shared.text).await.unwrap();
                assert_eq!(back.servers[0].data, srv.data.value, "{} ({})", srv.name, srv.protocol);
            }
            let plan = c.connect_plan(ConnectTarget::Server(srv.id)).await.unwrap();
            let plan: ConnectPlan =
                postcard::from_bytes(&postcard::to_stdvec(&plan).unwrap()).unwrap();
            generate(&plan.servers[0], &plan.settings, &slots).unwrap();
        }
    });
}

/// The provider layer and the user's overrides are separate: a refresh replaces only the provider layer.
#[test]
fn refresh_keeps_user_overrides() {
    block_on(async {
        let (c, _) = core();
        let g = c
            .add_subscription("https://sub.example/s", "P", &response(), UnixSecs(0))
            .await
            .unwrap();
        let mine = Overrides {
            dns: Some(crate::settings::Dns::plain(vec!["9.9.9.9".into()])),
            routing: Some(crate::routing::Routing::default()),
            ..Default::default()
        };
        c.set_group_overrides(g, mine.clone()).await.unwrap();
        c.report_io(
            IoResult::Subscription {
                group: g,
                result: Ok(response()),
            },
            UnixSecs(50_000),
        )
        .await
        .unwrap();
        let group = c.groups().await.unwrap().into_iter().find(|x| x.id == g).unwrap();
        assert_eq!(group.overrides, mine);
        let GroupKind::Subscription(s) = &group.kind else {
            panic!()
        };
        assert!(s.provider.routing.is_some(), "provider layer refreshed");
        let srv = c.servers(g).await.unwrap()[0].id;
        let r = c.resolved(srv).await.unwrap();
        assert_eq!(r.dns.value.servers, vec!["9.9.9.9".to_string()]);
        assert!(r.routing.value.is_empty(), "the user's routing wins over the provider's");
    });
}

/// A refresh that drops the selected or connected server says so (keyless rows are always re-created).
#[test]
fn refresh_reports_removed_selection() {
    block_on(async {
        let (c, sink) = core();
        let g = c
            .add_subscription("https://sub.example/s", "P", &response(), UnixSecs(0))
            .await
            .unwrap();
        let list = c.servers(g).await.unwrap();
        let (sel, con) = (list[0].id, list[1].id);
        c.set_last_target(ConnectTarget::Server(sel)).await.unwrap();
        c.report_session(SessionEvent {
            state: SessionState::Connected { server: con },
            up_bytes: 0,
            down_bytes: 0,
            connected_ms: None,
            notices: Vec::new(),
            traffic_mode: None,
        })
        .await;
        sink.0.lock().unwrap().clear();
        c.report_io(IoResult::Subscription { group: g, result: Ok(response()) }, UnixSecs(50_000))
            .await
            .unwrap();
        let removed: Vec<_> = sink
            .0
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| match e {
                Event::ServerRemoved { server, selected, connected, .. } => Some((*server, *selected, *connected)),
                _ => None,
            })
            .collect();
        assert_eq!(removed, vec![(sel, true, false), (con, false, true)]);
    });
}

/// Happ's routing header becomes the provider layer; its geo URL is fetched under the asset rules and replaces the
/// bundled file (no fallback while it is missing).
#[test]
fn happ_routing_header_and_provider_geo() {
    use base64::Engine as _;
    block_on(async {
        let (c, _) = core();
        let json = r#"{"GlobalProxy":"true","DirectIp":["geoip:ir"],"Geoipurl":"https://geo.example/p-geoip.dat"}"#;
        let mut r = response();
        r.body = b"trojan://secret@203.0.113.9:443?security=tls&sni=t.example#T".to_vec(); // a body without routing
        r.headers.push(h("routing", &format!("happ://routing/onadd/{}", base64::engine::general_purpose::STANDARD.encode(json))));
        let g = c.add_subscription("https://sub.example/s", "P", &r, UnixSecs(0)).await.unwrap();
        let srv = c.servers(g).await.unwrap()[0].id;
        let rr = c.resolved(srv).await.unwrap().routing.value;
        assert_eq!(rr.geo_files.geoip.as_deref(), Some("https://geo.example/p-geoip.dat"));
        let url = "https://geo.example/p-geoip.dat".to_string();
        let (specs, _) = c.due(UnixSecs(10)).await.unwrap();
        assert!(specs.contains(&IoSpec::FetchAsset { url: url.clone(), etag: None, max_bytes: ASSET_MAX_BYTES }));
        assert!(matches!(c.connect_plan(ConnectTarget::Server(srv)).await, Err(CoreError::AssetPending(u)) if u == url));
        let (geo, files) = fixture_geo();
        let ip = geo.geoip_dat.unwrap();
        let body = files.iter().find(|(n, _)| *n == ip.file_name()).unwrap().1.clone();
        let ok = HttpResponse { status: 200, headers: Vec::new(), body };
        let rec = c.verify_asset(&url, &ok, UnixSecs(20)).await.unwrap().unwrap();
        assert_eq!(rec.role, AssetRole::GeoDatFrom { kind: GeoKind::GeoIp, url: url.clone() });
        c.register_asset(rec.clone()).await.unwrap();
        let plan = c.connect_plan(ConnectTarget::Server(srv)).await.unwrap();
        assert_eq!(plan.settings.geo.geoip_dat, Some(rec.asset.clone()));
        assert_eq!(c.prune_assets().await.unwrap(), Vec::<String>::new(), "in use");

        // a second subscription naming the same file: one download, not two
        let g2 = c.add_subscription("https://sub.example/s2", "P2", &r, UnixSecs(30)).await.unwrap();
        let (specs, _) = c.due(UnixSecs(40)).await.unwrap();
        assert!(!specs.iter().any(|s| matches!(s, IoSpec::FetchAsset { .. })), "already fetched");

        // the file goes with the last subscription that names it, and is never updated after
        c.delete_group(g, GroupServers::Delete).await.unwrap();
        assert_eq!(c.prune_assets().await.unwrap(), Vec::<String>::new(), "g2 still names it");
        c.delete_group(g2, GroupServers::Delete).await.unwrap();
        assert_eq!(c.prune_assets().await.unwrap(), vec![rec.asset.file_name()]);
        assert!(c.assets().await.unwrap().iter().all(|a| a.asset != rec.asset));
        let (specs, _) = c.due(UnixSecs(30 * 24 * 3600)).await.unwrap();
        assert!(!specs.iter().any(|s| matches!(s, IoSpec::FetchAsset { .. })));
    });
}

/// A provider geo file is downloaded again only when the provider asks: Happ/INCY `LastUpdated` moving (or appearing).
/// No weekly re-check.
#[test]
fn provider_geo_updates_follow_last_updated() {
    use base64::Engine as _;
    block_on(async {
        let (c, _) = core();
        let url = "https://geo.example/p-geoip.dat".to_string();
        let header = |last: Option<&str>| {
            let json = format!(r#"{{"GlobalProxy":"true","DirectIp":["geoip:ir"],"Geoipurl":"{url}"{}}}"#, last.map_or(String::new(), |l| format!(r#","LastUpdated":{l}"#)));
            let mut r = response();
            r.body = b"trojan://secret@203.0.113.9:443?security=tls&sni=t.example#T".to_vec();
            r.headers.push(h("routing", &format!("://routing/onadd/{}", base64::engine::general_purpose::STANDARD.encode(json))));
            r
        };
        let fetches = |specs: Vec<IoSpec>| specs.iter().filter(|s| matches!(s, IoSpec::FetchAsset { .. })).count();
        let g = c.add_subscription("https://sub.example/s", "P", &header(None), UnixSecs(0)).await.unwrap();
        let (geo, files) = fixture_geo();
        let body = files.iter().find(|(n, _)| *n == geo.geoip_dat.as_ref().unwrap().file_name()).unwrap().1.clone();
        let ok = HttpResponse { status: 200, headers: Vec::new(), body };
        let rec = c.verify_asset(&url, &ok, UnixSecs(10)).await.unwrap().unwrap();
        assert_eq!(rec.updated_at, None);
        c.register_asset(rec).await.unwrap();
        let refresh = |r: HttpResponse, at: i64| c.report_io(IoResult::Subscription { group: g, result: Ok(r) }, UnixSecs(at));

        // no version: never again, not even a month later
        assert_eq!(fetches(c.due(UnixSecs(30 * 24 * 3600)).await.unwrap().0), 0);
        // a version appears (a string, as Happ writes it): once
        refresh(header(Some(r#""1791617400""#)), 100).await.unwrap();
        assert_eq!(fetches(c.due(UnixSecs(200)).await.unwrap().0), 1);
        let rec = c.verify_asset(&url, &ok, UnixSecs(210)).await.unwrap().unwrap();
        assert_eq!(rec.updated_at, Some(1_791_617_400));
        c.register_asset(rec).await.unwrap();
        // the same version again: nothing
        refresh(header(Some("1791617400")), 300).await.unwrap();
        assert_eq!(fetches(c.due(UnixSecs(30 * 24 * 3600)).await.unwrap().0), 0);
        // a newer one: once more
        refresh(header(Some("1791617500")), 400).await.unwrap();
        // minutes after the last download, not after the 15-minute retry wait: that one worked
        assert_eq!(fetches(c.due(UnixSecs(500)).await.unwrap().0), 1);
    });
}

/// "Use the default geo files": the bundled file, minus the rules naming tags it lacks, until a download works.
#[test]
fn provider_geo_default_files_and_keep() {
    use base64::Engine as _;
    block_on(async {
        let (c, _) = core();
        let url = "https://geo.example/p-geoip.dat".to_string();
        let json = format!(r#"{{"GlobalProxy":"true","DirectIp":["geoip:IR","geoip:xx"],"BlockIp":["geoip:xx"],"Geoipurl":"{url}"}}"#);
        let mut r = response();
        r.body = b"trojan://secret@203.0.113.9:443?security=tls&sni=t.example#T".to_vec();
        r.headers.push(h("routing", &format!("happ://routing/onadd/{}", base64::engine::general_purpose::STANDARD.encode(json))));
        let g = c.add_subscription("https://sub.example/s", "P", &r, UnixSecs(0)).await.unwrap();
        let srv = c.servers(g).await.unwrap()[0].id;
        let (geo, files) = fixture_geo();
        let bundled = geo.geoip_dat.unwrap();
        c.register_asset(AssetRecord {
            asset: bundled.clone(),
            role: AssetRole::GeoDat(GeoKind::GeoIp),
            url: None,
            etag: None,
            size: 1,
            fetched_at: Some(1),
            updated_at: None,
            tags: vec!["IR".into(), "private".into()], // case differs: still known
            cidrs: Vec::new(),
        })
        .await
        .unwrap();
        assert_eq!(c.pending_geo(g).await.unwrap(), vec![url.clone()]);
        assert!(matches!(c.connect_plan(ConnectTarget::Server(srv)).await, Err(CoreError::AssetPending(_))));

        c.use_default_geo(&url).await.unwrap();
        assert_eq!(c.pending_geo(g).await.unwrap(), Vec::<String>::new());
        let plan = c.connect_plan(ConnectTarget::Server(srv)).await.unwrap();
        assert_eq!(plan.settings.geo.geoip_dat, Some(bundled.clone()));
        let rules = &plan.servers[0].resolved.routing.value.rules;
        let tags: Vec<_> = rules.iter().flat_map(|r| &r.matchers).collect();
        assert_eq!(tags, [&crate::routing::Matcher::GeoIp("ir".into())], "xx dropped, and the rule only it named");

        // a download that works ends it
        let body = files.iter().find(|(n, _)| *n == bundled.file_name()).unwrap().1.clone();
        let ok = HttpResponse { status: 200, headers: Vec::new(), body };
        let rec = c.verify_asset(&url, &ok, UnixSecs(20)).await.unwrap().unwrap();
        c.register_asset(rec).await.unwrap();
        assert_eq!(c.geo_fallback().await.unwrap(), Vec::<String>::new());
        let plan = c.connect_plan(ConnectTarget::Server(srv)).await.unwrap();
        assert_eq!(plan.servers[0].resolved.routing.value.rules.iter().flat_map(|r| &r.matchers).count(), 3);

        // "keep the files": the next check is a week after the choice
        let week = 7 * 24 * 3600;
        c.keep_geo(&url, UnixSecs(week)).await.unwrap();
        let (specs, _) = c.due(UnixSecs(week + 3600)).await.unwrap();
        assert!(!specs.iter().any(|s| matches!(s, IoSpec::FetchAsset { .. })));

        // the flag goes with the last subscription naming the file
        c.use_default_geo(&url).await.unwrap();
        c.delete_group(g, GroupServers::Delete).await.unwrap();
        c.prune_assets().await.unwrap();
        assert_eq!(c.geo_fallback().await.unwrap(), Vec::<String>::new());
    });
}

#[test]
fn group_editor_apis() {
    block_on(async {
        let (c, _) = core();
        let sub = c.add_subscription("https://sub.example/s", "P", &response(), UnixSecs(0)).await.unwrap();
        let home = c.create_group("Home").await.unwrap();
        let first = c.servers(sub).await.unwrap()[0].clone();
        let tpl = first.data.value.clone();
        let mine = |n: &str| ServerDraft {
            id: None,
            group: home,
            name: n.into(),
            protocol: first.protocol.clone(),
            data: tpl.clone(),
            country: None,
            overrides: Overrides::default(),
        };
        let a = c.save_server(mine("a")).await.unwrap();
        let b = c.save_server(mine("b")).await.unwrap();
        let x = c.save_server(mine("x")).await.unwrap();

        // reorder: listed first, the rest after in their order
        c.reorder_servers(home, &[x, a]).await.unwrap();
        let names: Vec<_> = c.servers(home).await.unwrap().into_iter().map(|s| s.name).collect();
        assert_eq!(names, ["x", "a", "b"]);
        assert!(c.reorder_servers(sub, &[]).await.is_err());

        // move between user groups only
        c.move_server(b, MY_SERVERS).await.unwrap();
        assert_eq!(c.server(b).await.unwrap().group, MY_SERVERS);
        assert!(c.move_server(a, sub).await.is_err());
        let sub_server = c.servers(sub).await.unwrap()[0].id;
        assert!(c.move_server(sub_server, home).await.is_err());

        // Auto settings round-trip (defaults: shown, 5 min, 30 ms)
        assert_eq!(c.groups().await.unwrap().iter().find(|g| g.id == home).unwrap().auto, AutoGroup::default());
        let auto = AutoGroup { show: false, retest_minutes: None, switch_ms: 50 };
        c.set_group_auto(home, auto).await.unwrap();
        assert_eq!(c.groups().await.unwrap().iter().find(|g| g.id == home).unwrap().auto, auto);

        // Auto switches only past the threshold
        for (s, ms) in [(x, 100), (a, 60)] {
            let r = IoResult::Latency { server: s, method: LatencyMethod::RealDelay, rtt_ms: Some(ms) };
            c.report_io(r, UnixSecs(1)).await.unwrap();
        }
        assert_eq!(c.auto_pick(home, None).await.unwrap(), Some(a));
        assert_eq!(c.auto_pick(home, Some(x)).await.unwrap(), None, "40 ms < 50 ms threshold");
        c.set_group_auto(home, AutoGroup { switch_ms: 30, ..auto }).await.unwrap();
        assert_eq!(c.auto_pick(home, Some(x)).await.unwrap(), Some(a));
        assert_eq!(c.auto_pick(home, Some(a)).await.unwrap(), None);

        // subscription URL and fetch-through
        assert!(c.set_subscription_url(sub, "http://plain.example/s").await.is_err());
        c.set_subscription_url(sub, "https://other.example/s").await.unwrap();
        c.set_subscription_fetch(sub, FetchVia::Server(a)).await.unwrap();
        assert!(c.set_subscription_fetch(sub, FetchVia::Server(sub_server)).await.is_err());
        let IoSpec::FetchSubscription { request, .. } = c.refresh_subscription(sub, UnixSecs(2)).await.unwrap() else { panic!() };
        assert_eq!((request.url.as_str(), request.via), ("https://other.example/s", FetchVia::Server(a)));

        // the group editor's inherited values: provider over global
        let r = c.resolved_for_group(sub, &Overrides::default()).await.unwrap();
        assert_eq!(r.routing.scope, crate::settings::Scope::Provider);
        assert_eq!(c.resolved_for_group(home, &Overrides::default()).await.unwrap().routing.scope, crate::settings::Scope::Global);

        // delete: a user group's servers can move to My servers; a subscription's always go
        c.delete_group(home, GroupServers::MoveToMine).await.unwrap();
        let mine_names: Vec<_> = c.servers(MY_SERVERS).await.unwrap().into_iter().map(|s| s.name).collect();
        assert_eq!(mine_names, ["b", "x", "a"]);
        c.delete_group(sub, GroupServers::MoveToMine).await.unwrap();
        assert!(c.server(sub_server).await.is_err());
        assert!(c.delete_group(MY_SERVERS, GroupServers::Delete).await.is_err());
    })
}

/// Rule sets' "Update now": a valid `.srs` is recorded with its rule count; anything else is refused.
#[test]
fn rule_set_check_records_count() {
    block_on(async {
        let (c, _) = core();
        let url = "https://rules.example/ads.srs";
        assert_eq!(c.rule_set_info(url).await.unwrap(), None);
        let ip = crate::geo::encode_geoip(&crate::geo::tests::sample_geoip());
        let body = crate::geo::dat_to_srs(&ip, GeoKind::GeoIp, "ir").unwrap();
        let ok = HttpResponse { status: 200, headers: Vec::new(), body: body.clone() };
        let info = c.record_rule_set(url, &ok, UnixSecs(50)).await.unwrap();
        assert_eq!((info.fetched_at, info.rules, info.size), (50, 1, body.len() as u64));
        assert_eq!(c.rule_set_info(url).await.unwrap(), Some(info));
        let junk = HttpResponse { status: 200, headers: Vec::new(), body: b"<html>".to_vec() };
        assert!(matches!(c.record_rule_set(url, &junk, UnixSecs(60)).await, Err(CoreError::Invalid(i)) if i[0].message == "error-asset-format"));
    });
}

#[test]
fn dialer_chains_are_built_and_refused() {
    block_on(async {
        let (c, _) = core();
        let g = c.add_subscription("https://sub.example/s", "P", &response(), UnixSecs(0)).await.unwrap();
        register_geo(&c).await;
        let servers = c.servers(g).await.unwrap();
        let xray: Vec<&Server> = servers.iter().filter(|s| ["vless", "vmess", "trojan"].contains(&s.protocol.as_str())).collect();
        let wg = servers.iter().find(|s| s.protocol == "wireguard").unwrap();
        let mine: Vec<ServerId> = {
            let mut v = Vec::new();
            for s in &xray[..3] {
                v.push(c.duplicate_server(s.id, MY_SERVERS).await.unwrap());
            }
            v
        };
        let set = |id: ServerId, dialer: Option<ServerId>| {
            let c = &c;
            async move {
                let s = c.server(id).await.unwrap();
                let mut data = s.data.value.clone();
                data["stream"]["dialer_proxy"] = dialer.map_or(Value::Null, |d| d.0.into());
                let draft = ServerDraft { id: Some(id), group: MY_SERVERS, name: s.name.clone(), protocol: s.protocol.clone(), data, country: None, overrides: Overrides::default() };
                c.save_server(draft).await.unwrap();
            }
        };
        let err = |r: Result<ConnectPlan>| match r {
            Err(CoreError::Dialer { message, .. }) => message,
            other => panic!("{other:?}"),
        };
        // a → b → c
        set(mine[0], Some(mine[1])).await;
        set(mine[1], Some(mine[2])).await;
        let plan = c.connect_plan(ConnectTarget::Server(mine[0])).await.unwrap();
        assert_eq!(plan.servers[0].chain.iter().map(|h| h.id).collect::<Vec<_>>(), vec![mine[1], mine[2]]);
        assert!(plan.servers[1..].iter().all(|s| s.chain.is_empty() || s.id == mine[1]));
        let probe = c.probe_config(mine[0], None).await.unwrap();
        assert!(probe.config.contains("chain-2"));
        // a chained server is never pinged directly
        if let Some(IoSpec::MeasureLatency { method, .. }) = c.latency_spec(mine[0]).await.unwrap() {
            assert_eq!(method, LatencyMethod::RealDelay);
        }
        // the dialer never leaves the device in a Foxy link
        let o = c.share_options(mine[0]).await.unwrap();
        let b64 = o.foxy.split("d=").nth(1).unwrap();
        let bytes = base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, b64.trim_end_matches('=')).unwrap();
        let mut raw = String::new();
        std::io::Read::read_to_string(&mut flate2::read::DeflateDecoder::new(&bytes[..]), &mut raw).unwrap();
        assert!(!raw.contains("dialer_proxy"), "{raw}");
        // c → a: a loop
        set(mine[2], Some(mine[0])).await;
        assert_eq!(err(c.connect_plan(ConnectTarget::Server(mine[0])).await), "error-dialer-loop");
        // a fourth hop is too deep
        let d = c.duplicate_server(xray[0].id, MY_SERVERS).await.unwrap();
        let e = c.duplicate_server(xray[1].id, MY_SERVERS).await.unwrap();
        set(mine[2], Some(d)).await;
        set(d, Some(e)).await;
        assert_eq!(err(c.connect_plan(ConnectTarget::Server(mine[0])).await), "error-dialer-depth");
        set(d, None).await;
        assert_eq!(c.connect_plan(ConnectTarget::Server(mine[0])).await.unwrap().servers[0].chain.len(), 3);
        // a non-Xray dialer, and a deleted one
        set(mine[2], Some(wg.id)).await;
        assert_eq!(err(c.connect_plan(ConnectTarget::Server(mine[0])).await), "error-dialer-unsupported");
        set(mine[2], Some(ServerId(9999))).await;
        assert_eq!(err(c.connect_plan(ConnectTarget::Server(mine[0])).await), "error-dialer-missing");
        // a deleted dialer's id is never handed to a new server
        set(mine[2], Some(e)).await;
        c.delete_server(e).await.unwrap();
        let f = c.duplicate_server(xray[1].id, MY_SERVERS).await.unwrap();
        assert!(f.0 > e.0);
        assert_eq!(err(c.connect_plan(ConnectTarget::Server(mine[0])).await), "error-dialer-missing");
        // the draft test checks the last hop's endpoint, never the hidden server's
        set(mine[2], None).await;
        let a = c.server(mine[0]).await.unwrap();
        let last = c.server(mine[2]).await.unwrap();
        assert_eq!(c.draft_endpoint(&a.protocol, &a.data.value).await.unwrap(), (last.host, last.port));
    });
}

/// The L3 routing question is only for native L3 engines; sing-box's WireGuard applies the rules itself.
#[test]
fn asks_l3_routing_until_answered() {
    block_on(async {
        let (c, sink) = core();
        let asked = |sink: &Sink| sink.0.lock().unwrap().iter().filter(|e| **e == Event::AskL3Routing).count();
        c.add_subscription("https://sub.example/s", "P", &response(), UnixSecs(0)).await.unwrap();
        let before = asked(&sink);
        let mut s = c.settings().await.unwrap();
        s.routing.rules.push(crate::routing::Rule {
            matchers: vec![crate::routing::Matcher::Cidr("10.0.0.0/8".into())],
            action: crate::routing::Action::Direct,
        });
        c.save_settings(&s).await.unwrap();
        // WireGuard runs on sing-box, which applies every rule: nothing to ask
        assert_eq!(asked(&sink), before);
    });
}

/// USUB §8.2/§8.3: a signed body pins its key and id; afterwards an unsigned answer is a refresh error that keeps
/// the servers; a signed move changes the URL and drops the ETag; backups are tried after a server error.
#[test]
fn usub_signed_subscription_pins_moves_and_backs_up() {
    use ed25519_dalek::{Signer, SigningKey};
    let key = SigningKey::from_bytes(&[9; 32]);
    let pubkey = crate::usub::sign::std_b64(key.verifying_key().as_bytes());
    let body = |issued: u64, extra: serde_json::Value| {
        let mut v = serde_json::json!({"format": "usub", "version": 1, "id": "sub-1", "issuedAt": issued.to_string(),
            "signing": {"keys": [pubkey]},
            "servers": {"items": [{"id": "a", "display": {"name": "A"}, "vless": {"address": "h.example", "port": 443, "id": "u"}}]}});
        v["account"] = extra;
        v.to_string().into_bytes()
    };
    let signed = |b: Vec<u8>| {
        let mut msg = b"usub-v1\napplication/vnd.usub.v1+json\n".to_vec();
        msg.extend_from_slice(&b);
        HttpResponse {
            status: 200,
            headers: vec![
                ("Content-Type".into(), "application/vnd.usub.v1+json".into()),
                ("ETag".into(), "\"e1\"".into()),
                ("USUB-Signature".into(), crate::usub::sign::std_b64(&key.sign(&msg).to_bytes())),
            ],
            body: b,
        }
    };
    block_on(async {
        let (c, _) = core();
        let req = c.subscription_request("https://sub.example.com/s/t?x=1").await.unwrap();
        assert_eq!(req.signature_file.as_deref(), Some("https://sub.example.com/s/t.sig?x=1"));
        let g = c.add_subscription("https://sub.example.com/s/t?x=1", "S", &signed(body(10, serde_json::json!({}))), UnixSecs(0)).await.unwrap();
        let sub = |c: &Core| {
            let GroupKind::Subscription(s) = block_on(c.groups()).unwrap().into_iter().find(|x| x.id == g).unwrap().kind else { panic!() };
            s
        };
        assert_eq!(sub(&c).usub.unwrap().pinned_keys, [pubkey.clone()]);
        // pinned: an unsigned body is refused, the servers stay
        let unsigned = HttpResponse { status: 200, headers: vec![], body: body(11, serde_json::json!({})) };
        c.report_io(IoResult::Subscription { group: g, result: Ok(unsigned) }, UnixSecs(5)).await.unwrap();
        assert!(sub(&c).last_error.unwrap().contains("signed"));
        assert_eq!(c.servers(g).await.unwrap().len(), 1);
        // a signed move and backups
        let moved = signed(body(12, serde_json::json!({"movedTo": "https://new.example.net/s/t", "backups": ["https://b1.example.org/s", "https://127.0.0.1/x"]})));
        c.report_io(IoResult::Subscription { group: g, result: Ok(moved) }, UnixSecs(6)).await.unwrap();
        let s = sub(&c);
        assert_eq!((s.url.as_str(), s.etag.as_deref()), ("https://new.example.net/s/t", None));
        assert_eq!(s.usub.as_ref().unwrap().backups, ["https://b1.example.org/s"]);
        assert_eq!(s.usub.as_ref().unwrap().moved_from.as_ref().unwrap().0, "https://sub.example.com/s/t?x=1");
        // a server error: the next fetch goes to the backup, with the .sig file asked for
        let fail = HttpResponse { status: 502, headers: vec![], body: Vec::new() };
        c.report_io(IoResult::Subscription { group: g, result: Ok(fail) }, UnixSecs(7)).await.unwrap();
        let IoSpec::FetchSubscription { request, .. } = c.refresh_subscription(g, UnixSecs(8)).await.unwrap() else { panic!() };
        assert_eq!(request.url, "https://b1.example.org/s");
        assert_eq!(request.signature_file.as_deref(), Some("https://b1.example.org/s.sig"));
    });
}

/// USUB §6.5: the refresh sends USUB-Base; a partial body replaces only the sections it carries; one built for
/// another state is refused and the next fetch asks for a full body.
#[test]
fn usub_partial_bodies() {
    let full = serde_json::json!({"format": "usub", "version": 1, "limits": {"totalBytes": "100"},
        "servers": {"items": [{"id": "a", "display": {"name": "A"}, "vless": {"address": "h.example", "port": 443, "id": "u"}}]}});
    let resp = |v: serde_json::Value, etag: &str| HttpResponse { status: 200, headers: vec![("ETag".into(), etag.into())], body: v.to_string().into_bytes() };
    block_on(async {
        let (c, _) = core();
        let g = c.add_subscription("https://sub.example.com/s", "S", &resp(full, "\"e1\""), UnixSecs(0)).await.unwrap();
        let IoSpec::FetchSubscription { request, .. } = c.refresh_subscription(g, UnixSecs(1)).await.unwrap() else { panic!() };
        assert!(request.headers.contains(&("USUB-Base".into(), "\"e1\"".into())));
        let partial = serde_json::json!({"format": "usub", "version": 1, "base": "\"e1\"", "limits": {"totalBytes": "200"}});
        c.report_io(IoResult::Subscription { group: g, result: Ok(resp(partial, "\"e2\"")) }, UnixSecs(2)).await.unwrap();
        let sub = || {
            let GroupKind::Subscription(s) = block_on(c.groups()).unwrap().into_iter().find(|x| x.id == g).unwrap().kind else { panic!() };
            s
        };
        assert_eq!((sub().meta.total, sub().etag.as_deref()), (Some(200), Some("\"e2\"")));
        assert_eq!(c.servers(g).await.unwrap().len(), 1, "servers kept from the base state");
        let stray = serde_json::json!({"format": "usub", "version": 1, "base": "\"other\"", "servers": {}});
        c.report_io(IoResult::Subscription { group: g, result: Ok(resp(stray, "\"e3\"")) }, UnixSecs(3)).await.unwrap();
        assert_eq!((sub().etag, c.servers(g).await.unwrap().len()), (None, 1));
    });
}

/// USUB §4.6: a balancer connects through its usable members (failover order), skipping maintenance; automatic
/// selection never picks a balancer or a server in maintenance.
#[test]
fn usub_balancer_connects_through_members() {
    let vless = |id: &str, status: &str| serde_json::json!({"id": id, "display": {"name": id, "status": status},
        "vless": {"address": format!("{id}.example.com"), "port": 443, "id": "u"}});
    let body = serde_json::json!({"format": "usub", "version": 1, "servers": {"items": [
        vless("a", "STATUS_MAINTENANCE"), vless("b", ""), vless("c", ""),
        {"id": "bal", "display": {"name": "Bal"}, "balancer": {"strategy": "BALANCER_STRATEGY_FAILOVER", "memberIds": ["a", "c", "b", "zz", "bal"]}},
    ]}});
    let resp = HttpResponse { status: 200, headers: vec![], body: body.to_string().into_bytes() };
    block_on(async {
        let (c, _) = core();
        register_geo(&c).await;
        let g = c.add_subscription("https://sub.example.com/s", "S", &resp, UnixSecs(0)).await.unwrap();
        let rows = c.servers(g).await.unwrap();
        let bal = rows.iter().find(|s| s.protocol == "balancer").unwrap();
        assert!(!bal.inert);
        let plan = c.connect_plan(ConnectTarget::Server(bal.id)).await.unwrap();
        let names: Vec<&str> = plan.servers.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["c", "b"]);
        let auto = c.connect_plan(ConnectTarget::Auto(g)).await.unwrap();
        assert!(auto.servers.iter().all(|s| s.name != "a" && s.protocol != "balancer"));
    });
}

/// Regressions: a key pinned on first use doesn't honour that body's move; `.sig` never lands on another
/// host name; a non-server-side answer from a backup ends the backup round.
#[test]
fn usub_regressions() {
    assert_eq!(sig_url("https://h.example?t=1"), "https://h.example/.sig?t=1");
    assert_eq!(sig_url("https://h.example"), "https://h.example/.sig");
    assert_eq!(sig_url("https://h.example/s/t#x"), "https://h.example/s/t.sig");
    use ed25519_dalek::{Signer, SigningKey};
    let key = SigningKey::from_bytes(&[3; 32]);
    let pubkey = crate::usub::sign::std_b64(key.verifying_key().as_bytes());
    let body = serde_json::json!({"format": "usub", "version": 1, "id": "s", "signing": {"keys": [pubkey]},
        "account": {"movedTo": "https://evil.example.net/s", "backups": ["https://b.example.org/s"]},
        "servers": {"items": [{"id": "a", "display": {"name": "A"}, "vless": {"address": "h.example", "port": 443, "id": "u"}}]}})
        .to_string()
        .into_bytes();
    let mut msg = b"usub-v1\napplication/vnd.usub.v1+json\n".to_vec();
    msg.extend_from_slice(&body);
    let sig = crate::usub::sign::std_b64(&key.sign(&msg).to_bytes());
    let resp = HttpResponse { status: 200, headers: vec![("USUB-Signature".into(), sig)], body };
    block_on(async {
        let (c, _) = core();
        let g = c.add_subscription("https://sub.example.com/s", "S", &resp, UnixSecs(0)).await.unwrap();
        let GroupKind::Subscription(s) = c.groups().await.unwrap().into_iter().find(|x| x.id == g).unwrap().kind else { panic!() };
        let u = s.usub.unwrap();
        assert_eq!((s.url.as_str(), u.pinned_keys.len(), u.backups.len()), ("https://sub.example.com/s", 1, 0));
    });
}

/// USUB §6.8: an import link's key must sign the first body; it is pinned with the body's keys.
#[test]
fn usub_link_key_must_sign_the_first_body() {
    use ed25519_dalek::{Signer, SigningKey};
    let (k, other) = (SigningKey::from_bytes(&[4; 32]), SigningKey::from_bytes(&[5; 32]));
    let link_key = crate::usub::sign::std_b64(k.verifying_key().as_bytes());
    let body = br#"{"format":"usub","version":1,"id":"s"}"#.to_vec();
    let signed = |key: &SigningKey| {
        let mut msg = b"usub-v1\napplication/vnd.usub.v1+json\n".to_vec();
        msg.extend_from_slice(&body);
        HttpResponse { status: 200, headers: vec![("USUB-Signature".into(), crate::usub::sign::std_b64(&key.sign(&msg).to_bytes()))], body: body.clone() }
    };
    block_on(async {
        let (c, _) = core();
        assert!(c.preview_subscription_keyed(&signed(&other), Some(&link_key)).await.is_err());
        let unsigned = HttpResponse { status: 200, headers: vec![], body: body.clone() };
        assert!(c.preview_subscription_keyed(&unsigned, Some(&link_key)).await.is_err());
        let o = c.preview_subscription_keyed(&signed(&k), Some(&link_key)).await.unwrap();
        assert_eq!(o.usub.unwrap().pinned_keys, [link_key.clone()]);
        let g = c.add_subscription_keyed("https://sub.example.com/s", "S", &signed(&k), UnixSecs(0), Some(&link_key)).await.unwrap();
        let GroupKind::Subscription(s) = c.groups().await.unwrap().into_iter().find(|x| x.id == g).unwrap().kind else { panic!() };
        assert_eq!(s.usub.unwrap().pinned_keys, [link_key]);
    });
}

/// USUB §10 end to end: discovery, the browser URL, the callback checks, tokens, the first fetch with the token,
/// a token refresh when it runs out, a 401, three 404s and logout.
#[test]
fn usub_login_flow() {
    let iss = "https://panel.example.com";
    let meta = serde_json::json!({ "issuer": iss, "authorization_endpoint": format!("{iss}/oauth/authorize"),
        "token_endpoint": format!("{iss}/oauth/token"), "usub_subscription_url": format!("{iss}/usub/subscription"),
        "code_challenge_methods_supported": ["S256"] });
    let ok = |b: serde_json::Value| HttpResponse { status: 200, headers: vec![], body: b.to_string().into_bytes() };
    let body = serde_json::json!({"format": "usub", "version": 1, "id": "u1",
        "servers": {"items": [{"id": "a", "display": {"name": "A"}, "vless": {"address": "h.example", "port": 443, "id": "u"}}]}});
    block_on(async {
        let (c, _) = core();
        let r = c.login_request("usub://login?url=https%3A%2F%2Fpanel.example.com%2F.well-known%2Foauth-authorization-server", None).await.unwrap();
        assert_eq!((r.url.as_str(), r.no_redirects), ("https://panel.example.com/.well-known/oauth-authorization-server", true));
        assert_eq!(c.login_metadata(&ok(meta)).await.unwrap().host, "panel.example.com");
        let url = c.login_authorize("net.foxynet.foxy", "http://127.0.0.1:49152/cb", &[7; 64], "").await.unwrap();
        let state = url.split("state=").nth(1).unwrap().split('&').next().unwrap().to_string();
        assert!(c.login_callback(&format!("http://127.0.0.1:49152/cb?code=C&state={state}&iss=https%3A%2F%2Fevil.example")).await.is_err());
        let t = c.login_callback(&format!("http://127.0.0.1:49152/cb?code=C&state={state}&iss=https%3A%2F%2Fpanel.example.com")).await.unwrap();
        assert_eq!(t.method, "POST");
        let tokens = serde_json::json!({"access_token": "A1", "token_type": "Bearer", "expires_in": 3600, "refresh_token": "R1"});
        let fetch = c.login_token(&ok(tokens), UnixSecs(0)).await.unwrap();
        assert!(fetch.headers.contains(&("Authorization".into(), "Bearer A1".into())) && fetch.no_redirects);
        let g = c.login_finish("Panel", &ok(body.clone()), UnixSecs(0)).await.unwrap();
        assert_eq!(c.servers(g).await.unwrap().len(), 1);
        // the token runs out: due() refreshes it first, then fetches with the new one
        let (specs, _) = c.due(UnixSecs(100_000)).await.unwrap();
        let [IoSpec::RefreshToken { request, .. }] = specs.as_slice() else { panic!("{specs:?}") };
        assert!(request.body.as_deref().unwrap().contains("grant_type=refresh_token&refresh_token=R1"));
        let fresh = serde_json::json!({"access_token": "A2", "token_type": "bearer", "expires_in": 3600});
        c.report_io(IoResult::Token { group: g, result: Ok(ok(fresh)) }, UnixSecs(100_000)).await.unwrap();
        let (specs, _) = c.due(UnixSecs(100_001)).await.unwrap();
        let [IoSpec::FetchSubscription { request, .. }] = specs.as_slice() else { panic!("{specs:?}") };
        assert!(request.headers.contains(&("Authorization".into(), "Bearer A2".into())));
        // a 401 refreshes the token once; a second 401 logs out
        let status = |s: u16| HttpResponse { status: s, headers: vec![], body: Vec::new() };
        c.report_io(IoResult::Subscription { group: g, result: Ok(status(401)) }, UnixSecs(100_002)).await.unwrap();
        let (specs, _) = c.due(UnixSecs(100_003)).await.unwrap();
        assert!(matches!(specs.as_slice(), [IoSpec::RefreshToken { .. }]));
        c.report_io(IoResult::Token { group: g, result: Ok(ok(serde_json::json!({"access_token": "A3", "token_type": "Bearer"}))) }, UnixSecs(100_004)).await.unwrap();
        c.report_io(IoResult::Subscription { group: g, result: Ok(status(401)) }, UnixSecs(100_005)).await.unwrap();
        assert!(c.due(UnixSecs(200_000)).await.unwrap().0.is_empty(), "logged out: no automatic refresh");
        // logged out: no token is kept, "Update now" is refused, a 404 doesn't undo it, servers stay
        assert!(c.logout_request(g).await.unwrap().is_none());
        assert!(c.refresh_subscription(g, UnixSecs(200_001)).await.is_err());
        c.report_io(IoResult::Subscription { group: g, result: Ok(status(404)) }, UnixSecs(200_002)).await.unwrap();
        assert!(c.due(UnixSecs(300_000)).await.unwrap().0.is_empty());
        assert_eq!(c.servers(g).await.unwrap().len(), 1, "servers stay after logout");
        // a login subscription's URL can't be pointed at another origin by hand
        assert!(c.set_subscription_url(g, "https://evil.example.net/x").await.is_err());
        // tokens never leave core
        let GroupKind::Subscription(s) = c.groups().await.unwrap().into_iter().find(|x| x.id == g).unwrap().kind else { panic!() };
        assert!(s.login.unwrap().access_token.is_empty());
    });
}

/// Short token lifetimes don't loop; a link with userinfo or a lookalike host is refused.
#[test]
fn usub_login_regressions() {
    let mut l = crate::usub::login::Login { refresh_token: Some("R".into()), ..Default::default() };
    l.refreshed("A".into(), None, Some(30), UnixSecs(0));
    assert!(!l.expired(UnixSecs(0)));
    l.refreshed("A".into(), None, Some(u64::MAX), UnixSecs(10));
    assert!(!l.expired(UnixSecs(10)));
    assert!(crate::import::deep_link("usub://import?url=https%3A%2F%2Fgood.com%40evil.com%2Fs").is_none());
    assert!(crate::import::deep_link("usub://login?url=https%3A%2F%2Fp%D0%B0nel.example.com%2F.well-known%2Foauth-authorization-server").is_none());
}

/// The UI helpers: announcement window and dismissal, undo of a signed move within 30 days.
#[test]
fn usub_announcement_and_undo_move() {
    let body = serde_json::json!({"format": "usub", "version": 1,
        "announcement": {"id": "a1", "title": "T", "startsAt": "100", "endsAt": "200"}});
    let resp = HttpResponse { status: 200, headers: vec![], body: body.to_string().into_bytes() };
    block_on(async {
        let (c, _) = core();
        let g = c.add_subscription("https://sub.example.com/s", "S", &resp, UnixSecs(0)).await.unwrap();
        assert!(c.announcement(g, UnixSecs(50)).await.unwrap().is_none());
        assert_eq!(c.announcement(g, UnixSecs(150)).await.unwrap().unwrap().id, "a1");
        c.dismiss_announcement(g, "a1").await.unwrap();
        assert!(c.announcement(g, UnixSecs(150)).await.unwrap().is_none());
        assert!(!c.undo_move(g, UnixSecs(0)).await.unwrap());
    });
}

#[test]
fn usub_logo_and_favicon() {
    use crate::usub::logo::{LogoKind, sha256_hex};
    block_on(async {
        let (c, _) = core();
        let mut png = vec![0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
        png.extend_from_slice(&13u32.to_be_bytes());
        png.extend_from_slice(b"IHDR");
        png.extend_from_slice(&[0, 0, 0, 64, 0, 0, 0, 64]);
        let body = serde_json::json!({ "format": "usub", "version": 1, "id": "sub_logo", "brand": { "name": "P",
            "logo": { "url": "https://sub.example/logo.png", "sha256": sha256_hex(&png) },
            "logoDark": { "url": "https://cdn.other.example/d.png", "sha256": sha256_hex(&png) } },
            "servers": { "items": [{ "id": "a", "display": { "name": "A" },
                "socks": { "address": "h.example", "port": 1080 } }] } });
        let resp = HttpResponse { status: 200, headers: vec![("Content-Type".into(), "application/usub+json".into())],
            body: body.to_string().into_bytes() };
        let g = c.add_subscription("https://sub.example/usub", "P", &resp, UnixSecs(0)).await.unwrap();
        // the light logo only: the dark one is on another host
        let r = c.logo_requests(g, UnixSecs(1)).await.unwrap();
        assert_eq!(r.iter().map(|r| (r.kind, r.request.url.as_str())).collect::<Vec<_>>(), [(LogoKind::Light, "https://sub.example/logo.png")]);
        assert!(r[0].request.no_redirects && r[0].request.headers.is_empty());
        assert!(c.logo_requests(g, UnixSecs(1)).await.unwrap().is_empty(), "once per refresh");
        // a file with another hash fails: the favicon is asked for right away
        let bad = HttpResponse { status: 200, headers: vec![], body: b"other".to_vec() };
        c.report_logo(g, LogoKind::Light, Ok(bad), UnixSecs(1)).await.unwrap();
        let r = c.logo_requests(g, UnixSecs(1)).await.unwrap();
        assert_eq!(r.iter().map(|r| (r.kind, r.request.url.as_str())).collect::<Vec<_>>(), [(LogoKind::Favicon, "https://sub.example/favicon.ico")]);
        let fav = HttpResponse { status: 200, headers: vec![("ETag".into(), "\"f1\"".into())], body: png.clone() };
        c.report_logo(g, LogoKind::Favicon, Ok(fav), UnixSecs(1)).await.unwrap();
        assert_eq!(c.logo(g, true).await.unwrap().unwrap().bytes, png, "dark falls back to the light picture");
        // the next refresh within a day asks nothing; after a day it revalidates with the ETag
        c.with_subscription(g, |s| s.logo_due = true).unwrap();
        assert!(c.logo_requests(g, UnixSecs(100)).await.unwrap().is_empty());
        c.with_subscription(g, |s| s.logo_due = true).unwrap();
        let r = c.logo_requests(g, UnixSecs(1 + 86_400)).await.unwrap();
        assert_eq!(r[0].request.headers, [("If-None-Match".to_string(), "\"f1\"".to_string())]);
    });
}


/// A USUB protocol this build has no module for (Tor) stays as a row marked unusable, with the reason (§4.3); the
/// rest imports normally.
#[test]
fn usub_protocol_without_module_is_unusable() {
    let (c, _) = core();
    let body = serde_json::json!({"format": "usub", "version": 1, "servers": {"items": [
        {"id": "a", "display": {"name": "A"}, "vless": {"address": "203.0.113.1", "port": 443, "id": "2b1e7c44-0d6f-4a8e-b3c1-5e9f7a2d4c60"}},
        {"id": "t", "display": {"name": "T"}, "tor": {}}
    ]}})
    .to_string();
    let o = block_on(c.preview_import(&body)).unwrap();
    assert!(o.skipped.is_empty(), "{:?}", o.skipped);
    let (a, t) = (&o.servers[0], &o.servers[1]);
    assert_eq!((a.protocol, a.display.unusable.is_none()), ("vless", true));
    assert_eq!(t.protocol, "tor");
    assert!(t.display.unusable.as_deref().is_some_and(|r| r.contains("isn't supported")), "{:?}", t.display.unusable);
}

#[test]
fn the_editors_test_plans_a_draft_like_test_all() {
    use crate::generate::ProbeEngine;
    let (c, _) = core();
    block_on(async {
        let draft = |protocol: &str, host: &str| {
            let mut v = module(protocol).unwrap().template();
            v["host"] = host.into();
            if protocol == "vless" {
                v["id"] = "b831381d-6324-4d53-ad4f-8cda48b30811".into();
            } else {
                (v["username"], v["password"]) = ("u".into(), "p".into());
            }
            v
        };
        // no real-delay probe: a TCP connect, not a failure
        let g = c.probe_plan_draft("sstp", &draft("sstp", "sstp.example.com"), MY_SERVERS, None, true, &Default::default()).await.unwrap();
        assert_eq!((g[0].engine, g[0].servers[0].method), (ProbeEngine::Direct, Some(foxy_module::LatencyMethod::TcpConnect)));
        assert_eq!(g[0].servers[0].host, "sstp.example.com");
        // a proxy: real delay on the connect engine, as server 0
        let g = c.probe_plan_draft("vless", &draft("vless", "v.example.com"), MY_SERVERS, None, true, &Default::default()).await.unwrap();
        assert_eq!((g[0].engine, g[0].servers[0].tag.as_deref()), (ProbeEngine::SingBox, Some("p-0")));
        // field issues come back as Invalid
        let Err(CoreError::Invalid(issues)) = c.probe_plan_draft("vless", &draft("vless", ""), MY_SERVERS, None, true, &Default::default()).await else { panic!() };
        assert!(issues.iter().any(|i| i.field == "/host"));
    });
}

#[test]
fn a_probe_follows_the_connect_without_a_rule_set() {
    use crate::generate::ProbeEngine;
    let (c, _) = core();
    block_on(async {
        let mut st = c.settings().await.unwrap();
        st.routing = crate::routing::Routing::from_xray(&serde_json::json!({ "rules": [
            { "domain": ["geosite:category-ir"], "outboundTag": "direct" }, { "ip": ["geoip:ir"], "outboundTag": "direct" }
        ]})).0;
        c.save_settings(&st).await.unwrap();
        let mut v = module("vless").unwrap().template();
        (v["host"], v["id"]) = ("v.example.com".into(), "b831381d-6324-4d53-ad4f-8cda48b30811".into());
        let ips = Default::default();
        // no rule sets yet: a connect routes on Xray with the .dat, and so does the probe
        let g = c.probe_plan_draft("vless", &v, MY_SERVERS, None, true, &ips).await.unwrap();
        assert_eq!(g[0].engine, ProbeEngine::Xray);
        // converted: sing-box carries it, its rule sets found
        register_geo(&c).await;
        let g = c.probe_plan_draft("vless", &v, MY_SERVERS, None, true, &ips).await.unwrap();
        assert_eq!(g[0].engine, ProbeEngine::SingBox);
        // and the connect agrees: its plan carries the rule sets, so sing-box runs it alone
        let draft = ServerDraft { id: None, group: MY_SERVERS, name: "v".into(), protocol: "vless".into(), data: v, country: None, overrides: Overrides::default() };
        let id = c.save_server(draft).await.unwrap();
        let plan = c.connect_plan(ConnectTarget::Server(id)).await.unwrap();
        let out = crate::generate::generate(&plan.servers[0], &plan.settings, &crate::plan::Slots::default()).unwrap();
        assert!(out.sing_box.is_some() && out.xray.is_none());
    });
}

/// Connected sessions fill the recent list: newest first, no repeats, at most five, deleted servers left out.
#[test]
fn recent_servers() {
    block_on(async {
        let (c, _) = core();
        let sub = c.add_subscription("https://sub.example/s", "P", &response(), UnixSecs(0)).await.unwrap();
        let first = c.servers(sub).await.unwrap()[0].clone();
        let mut ids = Vec::new();
        for k in 0..7 {
            let d = ServerDraft { id: None, group: MY_SERVERS, name: format!("s{k}"), protocol: first.protocol.clone(), data: first.data.value.clone(), country: None, overrides: Overrides::default() };
            ids.push(c.save_server(d).await.unwrap());
        }
        let on = |id| SessionEvent { state: SessionState::Connected { server: id }, up_bytes: 0, down_bytes: 0, connected_ms: None, notices: Vec::new(), traffic_mode: None };
        assert!(c.recent().await.unwrap().is_empty());
        for id in &ids {
            c.report_session(on(*id)).await;
        }
        c.report_session(on(ids[3])).await;
        c.report_session(on(ids[3])).await;
        assert_eq!(c.recent().await.unwrap(), vec![ids[3], ids[6], ids[5], ids[4], ids[2]]);
        c.delete_server(ids[5]).await.unwrap();
        assert_eq!(c.recent().await.unwrap(), vec![ids[3], ids[6], ids[4], ids[2]]);
    });
}
