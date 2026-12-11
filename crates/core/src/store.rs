//! SQLite persistence. Secrets are stored in plain text; logs must redact them.
//!
//! Schema migrations are numbered by `PRAGMA user_version`; module data documents migrate through their module
//! when the database is opened.

use std::path::Path;

use rusqlite::{Connection, OptionalExtension, Row, params};

use crate::assets::{AssetRecord, AssetRef};
use crate::error::{CoreError, Result};
use crate::import::Imported;
use crate::model::{Display, 
    Group, GroupId, GroupKind, MY_SERVERS, ModuleData, Server, ServerId, Subscription,
};
use crate::registry;
use crate::settings::{GlobalSettings, Overrides};

/// Schema steps; index + 1 is the version after the step.
const MIGRATIONS: &[&str] = &[
    // 1: initial schema
    "CREATE TABLE groups (
        id INTEGER PRIMARY KEY,
        name TEXT NOT NULL,
        position INTEGER NOT NULL,
        subscription TEXT,          -- JSON Subscription; NULL = user group
        overrides TEXT NOT NULL
    );
    CREATE TABLE servers (
        id INTEGER PRIMARY KEY,
        group_id INTEGER NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
        position INTEGER NOT NULL,
        name TEXT NOT NULL,
        protocol TEXT NOT NULL,
        host TEXT NOT NULL,
        port INTEGER NOT NULL,
        country TEXT,
        stable_key TEXT NOT NULL,
        data TEXT NOT NULL,         -- module-owned JSON
        data_version INTEGER NOT NULL,
        overrides TEXT NOT NULL,
        UNIQUE (group_id, stable_key)
    );
    CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
    CREATE TABLE sessions (
        id INTEGER PRIMARY KEY,
        server_id INTEGER,
        started_at INTEGER NOT NULL,
        ended_at INTEGER,
        bytes_up INTEGER NOT NULL DEFAULT 0,
        bytes_down INTEGER NOT NULL DEFAULT 0,
        outcome TEXT
    );
    CREATE TABLE assets (
        sha256 TEXT PRIMARY KEY,
        kind TEXT NOT NULL,
        url TEXT,
        etag TEXT,
        size INTEGER NOT NULL,
        fetched_at INTEGER,
        tags TEXT NOT NULL           -- JSON array of tags in the file
    );
    INSERT INTO groups (id, name, position, subscription, overrides) VALUES (1, 'My servers', 0, NULL, '{}');",
    // 2: stable_key is the provider's id or NULL (no identity: re-created on refresh); user groups need none
    "CREATE TABLE servers_v2 (
        id INTEGER PRIMARY KEY,
        group_id INTEGER NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
        position INTEGER NOT NULL,
        name TEXT NOT NULL,
        protocol TEXT NOT NULL,
        host TEXT NOT NULL,
        port INTEGER NOT NULL,
        country TEXT,
        stable_key TEXT,
        data TEXT NOT NULL,
        data_version INTEGER NOT NULL,
        overrides TEXT NOT NULL,
        UNIQUE (group_id, stable_key)
    );
    INSERT INTO servers_v2 SELECT id, group_id, position, name, protocol, host, port, country, stable_key, data,
        data_version, overrides FROM servers;
    UPDATE servers_v2 SET stable_key = NULL
        WHERE group_id IN (SELECT id FROM groups WHERE subscription IS NULL);
    DROP TABLE servers;
    ALTER TABLE servers_v2 RENAME TO servers;",
    // 3: the group's Auto pseudo-server settings (JSON AutoGroup; '{}' = defaults)
    "ALTER TABLE groups ADD COLUMN auto TEXT NOT NULL DEFAULT '{}';",
    // 4: server ids are never reused: a dialerProxy naming a deleted server must not reach a later one
    "CREATE TABLE servers_v4 (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        group_id INTEGER NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
        position INTEGER NOT NULL,
        name TEXT NOT NULL,
        protocol TEXT NOT NULL,
        host TEXT NOT NULL,
        port INTEGER NOT NULL,
        country TEXT,
        stable_key TEXT,
        data TEXT NOT NULL,
        data_version INTEGER NOT NULL,
        overrides TEXT NOT NULL,
        UNIQUE (group_id, stable_key)
    );
    INSERT INTO servers_v4 SELECT id, group_id, position, name, protocol, host, port, country, stable_key, data,
        data_version, overrides FROM servers;
    DROP TABLE servers;
    ALTER TABLE servers_v4 RENAME TO servers;",
    // 5: a GeoIp .srs's ranges (JSON array of CIDRs), for IP-only L3 routes
    // (GeoIp .srs records from before have none: dropped, so the runner converts them again)
    "ALTER TABLE assets ADD COLUMN cidrs TEXT NOT NULL DEFAULT '[]';
    DELETE FROM assets WHERE kind LIKE '%\"Srs\":{\"kind\":\"GeoIp\"%';",
    // 6: a subscription row's provider display fields (USUB Display: tags, entry country, status…)
    "ALTER TABLE servers ADD COLUMN display TEXT NOT NULL DEFAULT '{}';",
    // 7: provider logos (USUB §4.9), checked files by group: dark 0 = the light one or the favicon
    "CREATE TABLE IF NOT EXISTS logos (
        group_id INTEGER NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
        dark INTEGER NOT NULL,
        sha256 TEXT NOT NULL,
        mime TEXT NOT NULL,
        bytes BLOB NOT NULL,
        favicon INTEGER NOT NULL,
        etag TEXT,
        fetched_at INTEGER NOT NULL,
        PRIMARY KEY (group_id, dark)
    );",
    // 8: a provider geo file's version it was downloaded for (USUB `updated_at`, Happ `LastUpdated`)
    "ALTER TABLE assets ADD COLUMN updated_at INTEGER;",
];

/// A stored logo (or favicon) and what revalidates it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogoRow {
    /// The declared hash, or the received file's for a favicon.
    pub sha256: String,
    pub file: crate::usub::logo::LogoFile,
    pub favicon: bool,
    pub etag: Option<String>,
    pub fetched_at: i64,
}

pub struct Store {
    conn: Connection,
}

const SERVER_COLS: &str = "id, group_id, position, name, protocol, host, port, country, stable_key, data, data_version, overrides, display";

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        Self::init(Connection::open(path)?)
    }

    pub fn open_in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.execute_batch("PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL;")?;
        let mut store = Self { conn };
        store.migrate_schema()?;
        store.repair_schema()?;
        store.migrate_module_data()?;
        Ok(store)
    }

    /// A database an earlier pre-release USUB build migrated to its
    /// own steps 6-7 (`servers.blocked`, `usub_state`) has version 7 without ours: add what ours created, and drop
    /// its `usub_state` (credentials nothing here reads). Idempotent; a no-op on our own databases.
    fn repair_schema(&mut self) -> Result<()> {
        let has_display: bool = self
            .conn
            .query_row("SELECT COUNT(*) FROM pragma_table_info('servers') WHERE name = 'display'", [], |r| r.get::<_, i64>(0))?
            > 0;
        let tx = self.conn.transaction()?;
        if !has_display {
            tx.execute_batch(MIGRATIONS[5])?;
        }
        tx.execute_batch(MIGRATIONS[6])?;
        tx.execute_batch("DROP TABLE IF EXISTS usub_state;")?;
        tx.commit()?;
        Ok(())
    }

    pub fn schema_version(&self) -> Result<usize> {
        Ok(self
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))? as usize)
    }

    fn migrate_schema(&mut self) -> Result<()> {
        let from = self.schema_version()?;
        for (i, step) in MIGRATIONS.iter().enumerate().skip(from) {
            let tx = self.conn.transaction()?;
            tx.execute_batch(step)?;
            tx.pragma_update(None, "user_version", (i + 1) as i64)?;
            tx.commit()?;
        }
        Ok(())
    }

    /// Upgrades module documents written by an older module version. Rows of missing modules stay as they are.
    fn migrate_module_data(&mut self) -> Result<()> {
        let rows: Vec<(i64, String, String, u32)> = self
            .conn
            .prepare("SELECT id, protocol, data, data_version FROM servers")?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
            .collect::<Result<_, _>>()?;
        for (id, protocol, data, version) in rows {
            let Some(m) = registry::module(&protocol) else {
                continue;
            };
            if version >= m.data_version() {
                continue;
            }
            let migrated = m.migrate(version, serde_json::from_str(&data)?)?;
            self.conn.execute(
                "UPDATE servers SET data = ?1, data_version = ?2 WHERE id = ?3",
                params![migrated.to_string(), m.data_version(), id],
            )?;
        }
        Ok(())
    }

    // ---- groups ----

    pub fn groups(&self) -> Result<Vec<Group>> {
        let mut st = self.conn.prepare(
            "SELECT id, name, position, subscription, overrides, auto FROM groups ORDER BY position, id",
        )?;
        let rows = st
            .query_map([], group_row)?
            .collect::<Result<Vec<_>, _>>()?;
        rows.into_iter().collect()
    }

    pub fn group(&self, id: GroupId) -> Result<Group> {
        self.conn
            .query_row(
                "SELECT id, name, position, subscription, overrides, auto FROM groups WHERE id = ?1",
                [id.0],
                group_row,
            )
            .optional()?
            .ok_or_else(|| CoreError::NotFound(format!("group {}", id.0)))?
    }

    pub fn insert_group(&self, name: &str, subscription: Option<&Subscription>) -> Result<GroupId> {
        let position: i64 = self.conn.query_row(
            "SELECT COALESCE(MAX(position), 0) + 1 FROM groups",
            [],
            |r| r.get(0),
        )?;
        let sub = subscription.map(serde_json::to_string).transpose()?;
        self.conn.execute(
            "INSERT INTO groups (name, position, subscription, overrides) VALUES (?1, ?2, ?3, '{}')",
            params![name, position, sub],
        )?;
        Ok(GroupId(self.conn.last_insert_rowid()))
    }

    pub fn update_group(&self, g: &Group) -> Result<()> {
        let sub = match &g.kind {
            GroupKind::User => None,
            GroupKind::Subscription(s) => Some(serde_json::to_string(s)?),
        };
        let n = self.conn.execute(
            "UPDATE groups SET name = ?1, position = ?2, subscription = ?3, overrides = ?4, auto = ?5 WHERE id = ?6",
            params![g.name, g.position, sub, serde_json::to_string(&g.overrides)?, serde_json::to_string(&g.auto)?, g.id.0],
        )?;
        if n == 0 {
            Err(CoreError::NotFound(format!("group {}", g.id.0)))
        } else {
            Ok(())
        }
    }

    /// `keep` moves the group's servers to the end of "My servers" first (else they go with it).
    pub fn delete_group(&mut self, id: GroupId, keep: bool) -> Result<()> {
        if id == MY_SERVERS {
            return Err(CoreError::ReadOnly("the built-in group can't be deleted"));
        }
        let tx = self.conn.transaction()?;
        if keep {
            let base: i64 = tx.query_row(
                "SELECT COALESCE(MAX(position), 0) FROM servers WHERE group_id = ?1",
                [MY_SERVERS.0],
                |r| r.get(0),
            )?;
            tx.execute(
                "UPDATE servers SET group_id = ?1, position = ?2 + position, stable_key = NULL WHERE group_id = ?3",
                params![MY_SERVERS.0, base, id.0],
            )?;
        }
        tx.execute("DELETE FROM groups WHERE id = ?1", [id.0])?;
        tx.commit()?;
        Ok(())
    }

    // ---- logos ----

    pub fn logo(&self, group: GroupId, dark: bool) -> Result<Option<LogoRow>> {
        Ok(self
            .conn
            .query_row(
                "SELECT sha256, mime, bytes, favicon, etag, fetched_at FROM logos WHERE group_id = ?1 AND dark = ?2",
                params![group.0, dark],
                |r| {
                    Ok(LogoRow {
                        sha256: r.get(0)?,
                        file: crate::usub::logo::LogoFile { mime: r.get(1)?, bytes: r.get(2)? },
                        favicon: r.get(3)?,
                        etag: r.get(4)?,
                        fetched_at: r.get(5)?,
                    })
                },
            )
            .optional()?)
    }

    pub fn put_logo(&mut self, group: GroupId, dark: bool, l: &LogoRow) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO logos (group_id, dark, sha256, mime, bytes, favicon, etag, fetched_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![group.0, dark, l.sha256, l.file.mime, l.file.bytes, l.favicon, l.etag, l.fetched_at],
        )?;
        Ok(())
    }

    /// A favicon's `304`: still good for another day.
    pub fn touch_logo(&mut self, group: GroupId, now: i64) -> Result<()> {
        self.conn.execute("UPDATE logos SET fetched_at = ?2 WHERE group_id = ?1 AND favicon = 1", params![group.0, now])?;
        Ok(())
    }

    // ---- servers ----

    pub fn servers(&self, group: GroupId) -> Result<Vec<Server>> {
        let sql =
            format!("SELECT {SERVER_COLS} FROM servers WHERE group_id = ?1 ORDER BY position, id");
        let rows = self
            .conn
            .prepare(&sql)?
            .query_map([group.0], server_row)?
            .collect::<Result<Vec<_>, _>>()?;
        rows.into_iter().collect()
    }

    pub fn server(&self, id: ServerId) -> Result<Server> {
        let sql = format!("SELECT {SERVER_COLS} FROM servers WHERE id = ?1");
        self.conn
            .query_row(&sql, [id.0], server_row)
            .optional()?
            .ok_or_else(|| CoreError::NotFound(format!("server {}", id.0)))?
    }

    /// Inserts (`s.id` ignored) and returns the new id.
    pub fn insert_server(&self, s: &Server) -> Result<ServerId> {
        let position: i64 = self.conn.query_row(
            "SELECT COALESCE(MAX(position), 0) + 1 FROM servers WHERE group_id = ?1",
            [s.group.0],
            |r| r.get(0),
        )?;
        self.conn.execute(
            "INSERT INTO servers (group_id, position, name, protocol, host, port, country, stable_key, data, data_version, overrides)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                s.group.0, position, s.name, s.protocol, s.host, s.port, s.country, s.stable_key,
                s.data.value.to_string(), s.data.version, serde_json::to_string(&s.overrides)?
            ],
        )?;
        Ok(ServerId(self.conn.last_insert_rowid()))
    }

    pub fn update_server(&self, s: &Server) -> Result<()> {
        let n = self.conn.execute(
            "UPDATE servers SET group_id = ?1, name = ?2, protocol = ?3, host = ?4, port = ?5, country = ?6,
             stable_key = ?7, data = ?8, data_version = ?9, overrides = ?10 WHERE id = ?11",
            params![
                s.group.0, s.name, s.protocol, s.host, s.port, s.country, s.stable_key,
                s.data.value.to_string(), s.data.version, serde_json::to_string(&s.overrides)?, s.id.0
            ],
        )?;
        if n == 0 {
            Err(CoreError::NotFound(format!("server {}", s.id.0)))
        } else {
            Ok(())
        }
    }

    /// Moves a server to the end of `group`.
    pub fn move_server(&self, id: ServerId, group: GroupId) -> Result<()> {
        let n = self.conn.execute(
            "UPDATE servers SET group_id = ?1, stable_key = NULL,
             position = (SELECT COALESCE(MAX(position), 0) + 1 FROM servers WHERE group_id = ?1) WHERE id = ?2",
            params![group.0, id.0],
        )?;
        if n == 0 { Err(CoreError::NotFound(format!("server {}", id.0))) } else { Ok(()) }
    }

    /// Positions `order` 1..n inside `group`; servers of the group not listed keep their relative order after them.
    pub fn reorder_servers(&mut self, group: GroupId, order: &[ServerId]) -> Result<()> {
        let mut ids: Vec<ServerId> = order.to_vec();
        for s in self.servers(group)? {
            if !ids.contains(&s.id) {
                ids.push(s.id);
            }
        }
        let tx = self.conn.transaction()?;
        for (i, id) in ids.iter().enumerate() {
            tx.execute(
                "UPDATE servers SET position = ?1 WHERE id = ?2 AND group_id = ?3",
                params![i as i64 + 1, id.0, group.0],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn delete_server(&self, id: ServerId) -> Result<()> {
        self.conn
            .execute("DELETE FROM servers WHERE id = ?1", [id.0])?;
        Ok(())
    }

    /// Makes a subscription group hold exactly `entries`, in order. Rows are matched by stable key and updated in
    /// place, so ids (selection, statistics) survive refreshes. Returns (added, updated, removed).
    pub fn sync_subscription(
        &mut self,
        group: GroupId,
        entries: &[Imported],
    ) -> Result<(usize, usize, usize)> {
        let tx = self.conn.transaction()?;
        let existing: Vec<(i64, Option<String>)> = tx
            .prepare("SELECT id, stable_key FROM servers WHERE group_id = ?1")?
            .query_map([group.0], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<_, _>>()?;
        let (mut added, mut updated) = (0, 0);
        for (pos, e) in entries.iter().enumerate() {
            // a row that can't be connected (needs a newer app, an option this app can't run) keeps its reason
            let ep = match registry::module(e.protocol) {
                Some(m) if e.display.unusable.is_none() => m.endpoint(&e.data)?,
                Some(_) | None if e.display.unusable.is_some() => foxy_module::Endpoint {
                    host: e.data["address"].as_str().unwrap_or_default().to_string(),
                    port: e.data["port"].as_u64().and_then(|p| u16::try_from(p).ok()).unwrap_or(0),
                },
                _ => return Err(CoreError::UnknownProtocol(e.protocol.into())),
            };
            let display = serde_json::to_string(&e.display)?;
            let values = params![
                pos as i64,
                e.name,
                e.protocol,
                ep.host,
                ep.port,
                e.country,
                e.data.to_string(),
                e.data_version,
                group.0,
                e.stable_key,
                display
            ];
            let n = tx.execute(
                "UPDATE servers SET position = ?1, name = ?2, protocol = ?3, host = ?4, port = ?5, country = ?6,
                 data = ?7, data_version = ?8, display = ?11 WHERE group_id = ?9 AND stable_key = ?10",
                values,
            )?;
            if n == 0 {
                tx.execute(
                    "INSERT INTO servers (position, name, protocol, host, port, country, data, data_version, group_id, stable_key, overrides, display)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, '{}', ?11)",
                    values,
                )?;
                added += 1;
            } else {
                updated += 1;
            }
        }
        let mut removed = 0;
        for (id, key) in existing {
            // a row without a key never matches: it is re-created
            if key.is_none() || !entries.iter().any(|e| e.stable_key == key) {
                tx.execute("DELETE FROM servers WHERE id = ?1", [id])?;
                removed += 1;
            }
        }
        tx.commit()?;
        Ok((added, updated, removed))
    }

    // ---- settings ----

    pub fn settings(&self) -> Result<GlobalSettings> {
        let v: Option<String> = self
            .conn
            .query_row("SELECT value FROM settings WHERE key = 'global'", [], |r| {
                r.get(0)
            })
            .optional()?;
        Ok(match v {
            Some(v) => serde_json::from_str(&v)?,
            None => GlobalSettings::default(),
        })
    }

    /// Settings' "Delete all data": every server, group, subscription, asset record, session and setting; "My
    /// servers" stays (empty, default name). The shell removes asset files it keeps on disk.
    pub fn wipe(&self) -> Result<()> {
        self.conn.execute_batch(
            "BEGIN;
             DELETE FROM servers; DELETE FROM groups WHERE id != 1;
             UPDATE groups SET name = 'My servers', position = 0, overrides = '{}' WHERE id = 1;
             DELETE FROM settings; DELETE FROM sessions; DELETE FROM assets;
             COMMIT;",
        )?;
        Ok(())
    }

    pub fn save_settings(&self, s: &GlobalSettings) -> Result<()> {
        self.conn.execute(
            "INSERT INTO settings (key, value) VALUES ('global', ?1) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [serde_json::to_string(s)?],
        )?;
        Ok(())
    }

    // ---- assets ----

    /// Inserts or replaces by sha256 (the role is stored as JSON in `kind`).
    pub fn put_asset(&self, a: &AssetRecord) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO assets (sha256, kind, url, etag, size, fetched_at, tags, cidrs, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                a.asset.sha256,
                serde_json::to_string(&(a.asset.format, &a.role))?,
                a.url,
                a.etag,
                a.size as i64,
                a.fetched_at,
                serde_json::to_string(&a.tags)?,
                serde_json::to_string(&a.cidrs)?,
                a.updated_at
            ],
        )?;
        Ok(())
    }

    pub fn delete_asset(&self, sha256: &str) -> Result<()> {
        self.conn.execute("DELETE FROM assets WHERE sha256 = ?1", [sha256])?;
        Ok(())
    }

    /// Newest first.
    pub fn assets(&self) -> Result<Vec<AssetRecord>> {
        let mut st = self.conn.prepare(
            "SELECT sha256, kind, url, etag, size, fetched_at, tags, cidrs, updated_at FROM assets ORDER BY COALESCE(fetched_at, 0) DESC, rowid DESC",
        )?;
        let rows = st
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get::<_, i64>(4)?,
                    r.get(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                    r.get(8)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        rows.into_iter()
            .map(|(sha256, kind, url, etag, size, fetched_at, tags, cidrs, updated_at)| {
                let (format, role) = serde_json::from_str(&kind)?;
                Ok(AssetRecord {
                    asset: AssetRef { sha256, format },
                    role,
                    url,
                    etag,
                    size: size as u64,
                    fetched_at,
                    updated_at,
                    tags: serde_json::from_str(&tags)?,
                    cidrs: serde_json::from_str(&cidrs)?,
                })
            })
            .collect()
    }

    /// Small UI-side values (last target…).
    pub fn kv(&self, key: &str) -> Result<Option<String>> {
        Ok(self
            .conn
            .query_row("SELECT value FROM settings WHERE key = ?1", [key], |r| {
                r.get(0)
            })
            .optional()?)
    }

    pub fn set_kv(&self, key: &str, value: &str) -> Result<()> {
        self.conn.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [key, value],
        )?;
        Ok(())
    }

    // ---- sessions ----

    pub fn record_session(
        &self,
        server: ServerId,
        started_at: i64,
        ended_at: i64,
        up: u64,
        down: u64,
        outcome: &str,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO sessions (server_id, started_at, ended_at, bytes_up, bytes_down, outcome) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![server.0, started_at, ended_at, up as i64, down as i64, outcome],
        )?;
        Ok(())
    }
}

fn group_row(r: &Row) -> rusqlite::Result<Result<Group>> {
    let sub: Option<String> = r.get(3)?;
    let overrides: String = r.get(4)?;
    let auto: String = r.get(5)?;
    let (id, name, position) = (GroupId(r.get(0)?), r.get(1)?, r.get(2)?);
    Ok((|| {
        let kind = match sub {
            Some(s) => GroupKind::Subscription(serde_json::from_str(&s)?),
            None => GroupKind::User,
        };
        Ok(Group {
            id,
            name,
            kind,
            position,
            overrides: serde_json::from_str(&overrides)?,
            auto: serde_json::from_str(&auto)?,
        })
    })())
}

fn server_row(r: &Row) -> rusqlite::Result<Result<Server>> {
    let protocol: String = r.get(4)?;
    let data: String = r.get(9)?;
    let overrides: String = r.get(11)?;
    let display: String = r.get(12)?;
    let head = (
        r.get(0)?,
        r.get(1)?,
        r.get(2)?,
        r.get(3)?,
        r.get(5)?,
        r.get(6)?,
        r.get(7)?,
        r.get(8)?,
        r.get(10)?,
    );
    let (id, group, position, name, host, port, country, stable_key, version) = head;
    Ok((|| {
        Ok(Server {
            id: ServerId(id),
            group: GroupId(group),
            position,
            name,
            display: serde_json::from_str::<Display>(&display).unwrap_or_default(),
            inert: false,
            protocol,
            host,
            port,
            country,
            data: ModuleData {
                version,
                value: serde_json::from_str(&data)?,
            },
            stable_key,
            overrides: serde_json::from_str::<Overrides>(&overrides)?,
        })
        .map(|mut s: Server| {
            s.inert = registry::module(&s.protocol).is_none() || s.display.unusable.is_some();
            s
        })
    })())
}

#[cfg(test)]
mod tests;
