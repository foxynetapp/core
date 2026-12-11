use super::*;
use crate::import::{self, tests::SUB};
use crate::model::SubscriptionMeta;

fn sub_group(store: &Store) -> GroupId {
    store
        .insert_group(
            "Provider",
            Some(&Subscription {
                url: "https://sub.example/x".into(),
                ..Default::default()
            }),
        )
        .unwrap()
}

#[test]
fn fresh_database_has_my_servers_and_latest_schema() {
    let mut s = Store::open_in_memory().unwrap();
    assert_eq!(s.schema_version().unwrap(), MIGRATIONS.len());
    let groups = s.groups().unwrap();
    assert_eq!(groups.len(), 1);
    assert_eq!(
        (groups[0].id, groups[0].kind.clone()),
        (MY_SERVERS, GroupKind::User)
    );
    assert!(matches!(
        s.delete_group(MY_SERVERS, false),
        Err(CoreError::ReadOnly(_))
    ));
}

#[test]
fn subscription_stored_and_reread_identically() {
    let mut s = Store::open_in_memory().unwrap();
    let g = sub_group(&s);
    let out = import::parse(SUB.as_bytes(), SubscriptionMeta::default()).unwrap();
    assert_eq!(s.sync_subscription(g, &out.servers).unwrap(), (14, 0, 0));
    let rows = s.servers(g).unwrap();
    assert_eq!(rows.len(), 14);
    for (row, e) in rows.iter().zip(&out.servers) {
        assert_eq!(row.data.value, e.data);
        assert_eq!(row.protocol, e.protocol);
        assert_eq!(row.name, e.name);
        assert!(!row.inert);
    }
}

#[test]
fn refresh_keeps_ids_and_removes_missing() {
    let mut s = Store::open_in_memory().unwrap();
    let g = sub_group(&s);
    let mut out = import::parse(SUB.as_bytes(), SubscriptionMeta::default()).unwrap();
    for (i, e) in out.servers.iter_mut().enumerate() {
        e.stable_key = Some(format!("id-{i}"));
    }
    s.sync_subscription(g, &out.servers).unwrap();
    let before = s.servers(g).unwrap();
    out.servers.remove(0);
    out.servers[0].name = "renamed".into();
    assert_eq!(s.sync_subscription(g, &out.servers).unwrap(), (0, 13, 1));
    let after = s.servers(g).unwrap();
    assert_eq!(after[0].id, before[1].id);
    assert_eq!(after[0].name, "renamed");
}

#[test]
fn rows_of_missing_modules_are_inert() {
    let s = Store::open_in_memory().unwrap();
    s.conn
        .execute(
            "INSERT INTO servers (group_id, position, name, protocol, host, port, stable_key, data, data_version, overrides)
             VALUES (1, 0, 'x', 'softether', 'h', 443, 'k', '{}', 1, '{}')",
            [],
        )
        .unwrap();
    assert!(s.servers(MY_SERVERS).unwrap()[0].inert);
}

#[test]
fn settings_and_assets_round_trip() {
    use crate::assets::{AssetFormat, AssetRole, GeoKind};
    let s = Store::open_in_memory().unwrap();
    let mut g = s.settings().unwrap();
    g.kill_switch = true;
    s.save_settings(&g).unwrap();
    assert!(s.settings().unwrap().kill_switch);
    let a = AssetRecord {
        asset: AssetRef::of(b"x", AssetFormat::Dat),
        role: AssetRole::GeoDat(GeoKind::GeoIp),
        url: None,
        etag: None,
        size: 1,
        fetched_at: Some(5),
        updated_at: None,
        tags: vec!["ir".into()],
        cidrs: Vec::new(),
    };
    s.put_asset(&a).unwrap();
    assert_eq!(s.assets().unwrap(), vec![a]);
}

#[test]
fn reopening_a_file_keeps_data() {
    let dir = std::env::temp_dir().join(format!("foxy-store-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("foxy.db");
    {
        let s = Store::open(&path).unwrap();
        s.insert_group("Work", None).unwrap();
    }
    let s = Store::open(&path).unwrap();
    assert_eq!(s.groups().unwrap().len(), 2);
    drop(s);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rows_without_provider_id_are_recreated() {
    let mut s = Store::open_in_memory().unwrap();
    let g = sub_group(&s);
    let out = import::parse(SUB.as_bytes(), SubscriptionMeta::default()).unwrap();
    assert!(out.servers.iter().all(|e| e.stable_key.is_none()));
    s.sync_subscription(g, &out.servers).unwrap();
    let before = s.servers(g).unwrap();
    assert_eq!(s.sync_subscription(g, &out.servers).unwrap(), (14, 0, 14));
    let after = s.servers(g).unwrap();
    assert_eq!(after.len(), 14);
    assert!(after.iter().all(|r| before.iter().all(|b| b.id != r.id)));
}

#[test]
fn migration_2_relaxes_keys_and_clears_user_group_keys() {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(MIGRATIONS[0]).unwrap();
    conn.pragma_update(None, "user_version", 1).unwrap();
    conn.execute_batch(
        "INSERT INTO groups (id, name, position, subscription, overrides) VALUES (2, 'P', 1, '{\"url\":\"https://x\"}', '{}');
         INSERT INTO servers (group_id, position, name, protocol, host, port, stable_key, data, data_version, overrides)
           VALUES (1, 0, 'mine', 'vless', 'h', 443, 'abcd', '{}', 1, '{}'), (2, 0, 'sub', 'vless', 'h', 443, 'pid', '{}', 1, '{}');",
    )
    .unwrap();
    let s = Store::init(conn).unwrap();
    assert_eq!(s.schema_version().unwrap(), MIGRATIONS.len());
    let key = |name: &str| -> Option<String> {
        s.conn.query_row("SELECT stable_key FROM servers WHERE name = ?1", [name], |r| r.get(0)).unwrap()
    };
    assert_eq!(key("mine"), None);
    assert_eq!(key("sub").as_deref(), Some("pid"));
}

#[test]
fn wipe_keeps_an_empty_my_servers() {
    let s = Store::open_in_memory().unwrap();
    let mut g = s.settings().unwrap();
    g.kill_switch = true;
    s.save_settings(&g).unwrap();
    s.wipe().unwrap();
    assert!(!s.settings().unwrap().kill_switch);
    let groups = s.groups().unwrap();
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].name, "My servers");
}

#[test]
fn database_of_the_parallel_usub_build_is_repaired() {
    // steps 1-5 as ours, then that build's own 6 and 7, at version 7
    let conn = rusqlite::Connection::open_in_memory().unwrap();
    for step in &MIGRATIONS[..5] {
        conn.execute_batch(step).unwrap();
    }
    conn.execute_batch(
        "ALTER TABLE servers ADD COLUMN blocked TEXT;
         CREATE TABLE usub_state (group_id INTEGER PRIMARY KEY REFERENCES groups(id) ON DELETE CASCADE, state TEXT NOT NULL);
         PRAGMA user_version = 7;",
    )
    .unwrap();
    let mut s = Store::init(conn).unwrap();
    assert_eq!(s.schema_version().unwrap(), MIGRATIONS.len());
    // servers read (the `display` column) and logos store
    assert!(s.servers(MY_SERVERS).unwrap().is_empty());
    let g = sub_group(&s);
    assert!(s.logo(g, false).unwrap().is_none());
    let gone: i64 = s.conn.query_row("SELECT COUNT(*) FROM sqlite_master WHERE name = 'usub_state'", [], |r| r.get(0)).unwrap();
    assert_eq!(gone, 0);
    // and once more is a no-op
    s.repair_schema().unwrap();
}

