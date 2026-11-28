//! SQLite persistence, schema-compatible with Throne 1.4.5's `config/throne.db`.
//!
//! The DDL below is copied from `src/database/{DatabaseManager,ProfilesRepo,GroupsRepo,SettingsRepo}.cpp`
//! so a database created by either app opens in the other. Only the tables throne-rs uses so far are
//! created here; tables it does not know yet (routes, OTP, IP lists, ...) are left untouched.

use std::path::Path;

use rusqlite::{Connection, OptionalExtension, params};
use serde_json::Value;
use throne_model::{Group, Outbound, Profile};

#[derive(Debug, thiserror::Error)]
pub enum DbError {
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("profile {0} has invalid outbound_json: {1}")]
    BadOutbound(i64, String),
    #[error("group {0} does not exist")]
    NoSuchGroup(i64),
}

pub type Result<T> = std::result::Result<T, DbError>;

/// `BUSY_TIMEOUT_MS` in `include/database/Database.h`.
const BUSY_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(5000);

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS entity_ids (
    profile_last_id INTEGER NOT NULL DEFAULT 0,
    group_last_id INTEGER NOT NULL DEFAULT 0,
    route_profile_last_id INTEGER NOT NULL DEFAULT 0,
    otp_profile_last_id INTEGER NOT NULL DEFAULT 0,
    ip_list_last_id INTEGER NOT NULL DEFAULT 0,
    ip_scan_last_id INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS groups (
    id INTEGER PRIMARY KEY,
    archive INTEGER NOT NULL DEFAULT 0,
    skip_auto_update INTEGER NOT NULL DEFAULT 0,
    name TEXT NOT NULL DEFAULT '',
    url TEXT,
    info TEXT,
    sub_last_update INTEGER NOT NULL DEFAULT 0,
    front_proxy_id INTEGER NOT NULL DEFAULT -1,
    landing_proxy_id INTEGER NOT NULL DEFAULT -1,
    column_width_json TEXT,
    profiles_json TEXT NOT NULL DEFAULT '[]',
    scroll_last_profile INTEGER NOT NULL DEFAULT -1,
    auto_clear_unavailable INTEGER NOT NULL DEFAULT 0,
    test_sort_by INTEGER NOT NULL DEFAULT 0,
    traffic_sort_by INTEGER NOT NULL DEFAULT 0,
    type_sort_by INTEGER NOT NULL DEFAULT 0,
    sub_options_json TEXT NOT NULL DEFAULT '{}',
    sub_metadata_json TEXT NOT NULL DEFAULT '{}',
    endpoint_json TEXT NOT NULL DEFAULT '{}',
    sort_method INTEGER NOT NULL DEFAULT 0,
    sort_descending INTEGER NOT NULL DEFAULT 0,
    route_id INTEGER NOT NULL DEFAULT -1,
    import_sub_route INTEGER NOT NULL DEFAULT 0,
    pinned_json TEXT NOT NULL DEFAULT '[]',
    show_services INTEGER NOT NULL DEFAULT 1,
    visible_columns INTEGER NOT NULL DEFAULT 79,
    custom_order_json TEXT NOT NULL DEFAULT '[]',
    created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
    updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
);
CREATE TABLE IF NOT EXISTS groups_order (
    group_id INTEGER NOT NULL PRIMARY KEY,
    display_order INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS profiles (
    id INTEGER PRIMARY KEY,
    type TEXT NOT NULL,
    name TEXT,
    gid INTEGER NOT NULL DEFAULT 0,
    latency INTEGER NOT NULL DEFAULT 0,
    dl_speed TEXT,
    ul_speed TEXT,
    test_country TEXT,
    ip_out TEXT,
    outbound_json TEXT NOT NULL,
    traffic_dl INTEGER NOT NULL DEFAULT 0,
    traffic_up INTEGER NOT NULL DEFAULT 0,
    endpoint_json TEXT NOT NULL DEFAULT '{}',
    service_checks TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
    updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
    FOREIGN KEY(gid) REFERENCES groups(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_profiles_name ON profiles(name);
CREATE INDEX IF NOT EXISTS idx_profiles_type ON profiles(type);
"#;

/// Columns added by later Throne versions, applied with `ALTER TABLE` like the C++ repos do.
const ADDED_COLUMNS: &[(&str, &str, &str)] = &[
    (
        "entity_ids",
        "otp_profile_last_id",
        "INTEGER NOT NULL DEFAULT 0",
    ),
    (
        "entity_ids",
        "ip_list_last_id",
        "INTEGER NOT NULL DEFAULT 0",
    ),
    (
        "entity_ids",
        "ip_scan_last_id",
        "INTEGER NOT NULL DEFAULT 0",
    ),
    ("groups", "type_sort_by", "INTEGER NOT NULL DEFAULT 0"),
    ("groups", "sub_options_json", "TEXT NOT NULL DEFAULT '{}'"),
    ("groups", "sub_metadata_json", "TEXT NOT NULL DEFAULT '{}'"),
    ("groups", "endpoint_json", "TEXT NOT NULL DEFAULT '{}'"),
    ("profiles", "latency_at", "INTEGER NOT NULL DEFAULT 0"),
    ("profiles", "endpoint_json", "TEXT NOT NULL DEFAULT '{}'"),
    ("profiles", "service_checks", "TEXT NOT NULL DEFAULT ''"),
];

pub struct Database {
    conn: Connection,
}

impl Database {
    pub fn open(path: &Path) -> Result<Self> {
        Self::init(Connection::open(path)?)
    }

    pub fn open_in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.busy_timeout(BUSY_TIMEOUT)?;
        // Same pragmas as the C++ `Database` constructor.
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.execute_batch(SCHEMA)?;
        let db = Self { conn };
        for (table, column, decl) in ADDED_COLUMNS {
            if !db.column_exists(table, column)? {
                db.conn
                    .execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {decl}"))?;
            }
        }
        if db
            .conn
            .query_row("SELECT COUNT(*) FROM entity_ids", [], |r| {
                r.get::<_, i64>(0)
            })?
            == 0
        {
            db.conn.execute("INSERT INTO entity_ids (profile_last_id, group_last_id, route_profile_last_id) VALUES (0, 0, 0)", [])?;
        }
        // `Configs::initDB`: there is always at least one group.
        if db
            .conn
            .query_row("SELECT COUNT(*) FROM groups", [], |r| r.get::<_, i64>(0))?
            == 0
        {
            db.add_group("Default", "")?;
        }
        Ok(db)
    }

    fn column_exists(&self, table: &str, column: &str) -> Result<bool> {
        let mut stmt = self.conn.prepare(&format!("PRAGMA table_info({table})"))?;
        let names = stmt.query_map([], |r| r.get::<_, String>(1))?;
        for name in names {
            if name? == column {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn next_id(&self, counter: &str) -> Result<i64> {
        Ok(self.conn.query_row(
            &format!("UPDATE entity_ids SET {counter} = {counter} + 1 RETURNING {counter}"),
            [],
            |r| r.get(0),
        )?)
    }

    // ---- settings ----

    pub fn setting(&self, key: &str) -> Result<Option<String>> {
        Ok(self
            .conn
            .query_row("SELECT value FROM settings WHERE key = ?", [key], |r| {
                r.get(0)
            })
            .optional()?)
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<()> {
        self.conn.execute("INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", [key, value])?;
        Ok(())
    }

    /// `core_box_api_secret`, minted and saved on first use like `SettingsRepo`'s constructor does:
    /// an empty secret would turn off authentication on the core's api service.
    pub fn ensure_api_secret(&self) -> Result<String> {
        if let Some(secret) = self
            .setting("core_box_api_secret")?
            .filter(|s| !s.is_empty())
        {
            return Ok(secret);
        }
        let secret = uuid::Uuid::new_v4().simple().to_string();
        self.set_setting("core_box_api_secret", &secret)?;
        Ok(secret)
    }

    // ---- groups ----

    /// Groups in tab order (`groups_order.display_order`), unordered ones last by id.
    pub fn groups(&self) -> Result<Vec<Group>> {
        let mut stmt = self.conn.prepare(
            "SELECT g.id, g.name, COALESCE(g.url, ''), g.archive, g.profiles_json FROM groups g
             LEFT JOIN groups_order o ON o.group_id = g.id
             ORDER BY o.display_order IS NULL, o.display_order, g.id",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(Group {
                id: r.get(0)?,
                name: r.get(1)?,
                url: r.get(2)?,
                archive: r.get::<_, i64>(3)? != 0,
                profile_order: parse_id_list(&r.get::<_, String>(4)?),
            })
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    pub fn add_group(&self, name: &str, url: &str) -> Result<i64> {
        let id = self.next_id("group_last_id")?;
        self.conn.execute(
            "INSERT INTO groups (id, name, url) VALUES (?, ?, ?)",
            params![id, name, url],
        )?;
        self.conn.execute(
            "INSERT INTO groups_order (group_id, display_order) VALUES (?, (SELECT COALESCE(MAX(display_order), -1) + 1 FROM groups_order))",
            [id],
        )?;
        Ok(id)
    }

    pub fn rename_group(&self, id: i64, name: &str) -> Result<()> {
        let n = self.conn.execute(
            "UPDATE groups SET name = ?, updated_at = strftime('%s', 'now') WHERE id = ?",
            params![name, id],
        )?;
        if n == 0 {
            return Err(DbError::NoSuchGroup(id));
        }
        Ok(())
    }

    // ---- profiles ----

    /// Every profile, by id.
    pub fn all_profiles(&self) -> Result<Vec<Profile>> {
        let mut stmt = self
            .conn
            .prepare(&format!("{PROFILE_SELECT} ORDER BY id"))?;
        stmt.query_map([], profile_row)?
            .map(|r| r.map_err(DbError::from).and_then(finish_profile))
            .collect()
    }

    pub fn profile(&self, id: i64) -> Result<Option<Profile>> {
        self.conn
            .query_row(&format!("{PROFILE_SELECT} WHERE id = ?"), [id], profile_row)
            .optional()?
            .map(finish_profile)
            .transpose()
    }

    /// The group's profiles in its `profiles_json` order, then any the order list misses.
    pub fn profiles_in_group(&self, gid: i64) -> Result<Vec<Profile>> {
        let order: Option<String> = self
            .conn
            .query_row(
                "SELECT profiles_json FROM groups WHERE id = ?",
                [gid],
                |r| r.get(0),
            )
            .optional()?;
        let order = parse_id_list(&order.ok_or(DbError::NoSuchGroup(gid))?);
        let mut stmt = self
            .conn
            .prepare(&format!("{PROFILE_SELECT} WHERE gid = ?"))?;
        let mut profiles = stmt
            .query_map([gid], profile_row)?
            .map(|r| r.map_err(DbError::from).and_then(finish_profile))
            .collect::<Result<Vec<_>>>()?;
        let rank = |id: i64| order.iter().position(|&o| o == id).unwrap_or(usize::MAX);
        profiles.sort_by_key(|p| (rank(p.id), p.id));
        Ok(profiles)
    }

    /// Inserts a new profile at the end of its group and returns its id.
    pub fn add_profile(&mut self, profile: &mut Profile) -> Result<i64> {
        let tx = self.conn.transaction()?;
        let order: String = tx
            .query_row(
                "SELECT profiles_json FROM groups WHERE id = ?",
                [profile.gid],
                |r| r.get(0),
            )
            .optional()?
            .ok_or(DbError::NoSuchGroup(profile.gid))?;
        let id: i64 = tx.query_row(
            "UPDATE entity_ids SET profile_last_id = profile_last_id + 1 RETURNING profile_last_id",
            [],
            |r| r.get(0),
        )?;
        profile.id = id;
        upsert_profile(&tx, profile)?;
        let mut ids = parse_id_list(&order);
        ids.push(id);
        tx.execute(
            "UPDATE groups SET profiles_json = ?, updated_at = strftime('%s', 'now') WHERE id = ?",
            params![id_list_json(&ids), profile.gid],
        )?;
        tx.commit()?;
        Ok(id)
    }

    pub fn save_profile(&self, profile: &Profile) -> Result<()> {
        upsert_profile(&self.conn, profile)
    }

    pub fn delete_profile(&mut self, id: i64) -> Result<()> {
        let tx = self.conn.transaction()?;
        if let Some((gid, order)) = tx
            .query_row("SELECT g.id, g.profiles_json FROM profiles p JOIN groups g ON g.id = p.gid WHERE p.id = ?", [id], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
            })
            .optional()?
        {
            let ids: Vec<i64> = parse_id_list(&order).into_iter().filter(|&x| x != id).collect();
            tx.execute("UPDATE groups SET profiles_json = ? WHERE id = ?", params![id_list_json(&ids), gid])?;
        }
        tx.execute("DELETE FROM profiles WHERE id = ?", [id])?;
        tx.commit()?;
        Ok(())
    }
}

const PROFILE_SELECT: &str = "SELECT id, gid, latency, COALESCE(dl_speed, ''), COALESCE(ul_speed, ''), COALESCE(test_country, ''), \
    COALESCE(ip_out, ''), outbound_json, traffic_dl, traffic_up, type, COALESCE(name, '') FROM profiles";

type RawProfile = (Profile, String, String, String);

fn profile_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<RawProfile> {
    let profile = Profile {
        id: r.get(0)?,
        gid: r.get(1)?,
        outbound: Outbound::new(""),
        latency: r.get(2)?,
        dl_speed: r.get(3)?,
        ul_speed: r.get(4)?,
        test_country: r.get(5)?,
        ip_out: r.get(6)?,
        traffic_dl: r.get(8)?,
        traffic_up: r.get(9)?,
    };
    Ok((profile, r.get(7)?, r.get(10)?, r.get(11)?))
}

fn finish_profile((mut profile, json, kind, name): RawProfile) -> Result<Profile> {
    let mut map = match serde_json::from_str::<Value>(&json) {
        Ok(Value::Object(map)) => map,
        Ok(_) => return Err(DbError::BadOutbound(profile.id, "not an object".into())),
        Err(e) => return Err(DbError::BadOutbound(profile.id, e.to_string())),
    };
    // The columns are authoritative for type and name, as in `ProfilesRepo::profileFromJson`.
    map.insert("type".into(), kind.into());
    let mut outbound = Outbound::from_json(map);
    outbound.set_name(&name);
    profile.outbound = outbound;
    Ok(profile)
}

fn upsert_profile(conn: &Connection, p: &Profile) -> Result<()> {
    conn.execute(
        "INSERT INTO profiles (id, type, name, gid, latency, dl_speed, ul_speed, test_country, ip_out, outbound_json, traffic_dl, traffic_up)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET
            type = excluded.type, name = excluded.name, gid = excluded.gid, latency = excluded.latency,
            dl_speed = excluded.dl_speed, ul_speed = excluded.ul_speed, test_country = excluded.test_country,
            ip_out = excluded.ip_out, outbound_json = excluded.outbound_json,
            traffic_dl = excluded.traffic_dl, traffic_up = excluded.traffic_up,
            updated_at = strftime('%s', 'now')",
        params![
            p.id,
            p.kind(),
            p.name(),
            p.gid,
            p.latency,
            p.dl_speed,
            p.ul_speed,
            p.test_country,
            p.ip_out,
            Value::Object(p.outbound.json().clone()).to_string(),
            p.traffic_dl,
            p.traffic_up
        ],
    )?;
    Ok(())
}

fn parse_id_list(json: &str) -> Vec<i64> {
    serde_json::from_str::<Vec<Value>>(json)
        .unwrap_or_default()
        .iter()
        .filter_map(Value::as_i64)
        .collect()
}

fn id_list_json(ids: &[i64]) -> String {
    serde_json::to_string(ids).expect("ids serialize")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ss(name: &str) -> Outbound {
        throne_model::parse_link(&format!("ss://YWVzLTEyOC1nY206dGVzdA@1.2.3.4:8388#{name}"))
            .unwrap()
    }

    #[test]
    fn fresh_db_has_default_group_and_round_trips_profiles() {
        let mut db = Database::open_in_memory().unwrap();
        let groups = db.groups().unwrap();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].name, "Default");
        let gid = groups[0].id;

        let mut a = Profile::new(gid, ss("A"));
        let mut b = Profile::new(gid, ss("B"));
        let ida = db.add_profile(&mut a).unwrap();
        let idb = db.add_profile(&mut b).unwrap();
        assert_eq!((ida, idb), (1, 2));

        let listed = db.profiles_in_group(gid).unwrap();
        assert_eq!(
            listed.iter().map(Profile::name).collect::<Vec<_>>(),
            ["A", "B"]
        );
        assert_eq!(listed[0], a);
        assert_eq!(db.groups().unwrap()[0].profile_order, vec![1, 2]);

        db.delete_profile(ida).unwrap();
        assert_eq!(db.groups().unwrap()[0].profile_order, vec![2]);
        assert!(db.profile(ida).unwrap().is_none());
    }

    #[test]
    fn api_secret_is_minted_once() {
        let db = Database::open_in_memory().unwrap();
        let first = db.ensure_api_secret().unwrap();
        assert_eq!(first.len(), 32);
        assert!(first.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(db.ensure_api_secret().unwrap(), first);
    }

    #[test]
    fn rejects_missing_group() {
        let mut db = Database::open_in_memory().unwrap();
        assert!(matches!(
            db.add_profile(&mut Profile::new(99, ss("X"))),
            Err(DbError::NoSuchGroup(99))
        ));
    }

    #[test]
    fn settings_upsert() {
        let db = Database::open_in_memory().unwrap();
        assert_eq!(db.setting("inbound_socks_port").unwrap(), None);
        db.set_setting("inbound_socks_port", "2080").unwrap();
        db.set_setting("inbound_socks_port", "2081").unwrap();
        assert_eq!(
            db.setting("inbound_socks_port").unwrap().as_deref(),
            Some("2081")
        );
    }

    /// A database laid out by an older Throne (before the ALTER-added columns) gains them on open.
    #[test]
    fn migrates_older_layout() {
        let dir = std::env::temp_dir().join(format!("throne-db-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("old.db");
        let _ = std::fs::remove_file(&path);
        {
            let c = Connection::open(&path).unwrap();
            c.execute_batch(
                "CREATE TABLE entity_ids (profile_last_id INTEGER NOT NULL DEFAULT 0, group_last_id INTEGER NOT NULL DEFAULT 0, route_profile_last_id INTEGER NOT NULL DEFAULT 0);
                 INSERT INTO entity_ids VALUES (5, 3, 0);
                 CREATE TABLE groups (id INTEGER PRIMARY KEY, archive INTEGER NOT NULL DEFAULT 0, name TEXT NOT NULL DEFAULT '', url TEXT, profiles_json TEXT NOT NULL DEFAULT '[]',
                    created_at INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL DEFAULT 0);
                 INSERT INTO groups (id, name, profiles_json) VALUES (3, 'Old', '[5]');
                 CREATE TABLE profiles (id INTEGER PRIMARY KEY, type TEXT NOT NULL, name TEXT, gid INTEGER NOT NULL DEFAULT 0, latency INTEGER NOT NULL DEFAULT 0,
                    dl_speed TEXT, ul_speed TEXT, test_country TEXT, ip_out TEXT, outbound_json TEXT NOT NULL,
                    traffic_dl INTEGER NOT NULL DEFAULT 0, traffic_up INTEGER NOT NULL DEFAULT 0,
                    created_at INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL DEFAULT 0);
                 INSERT INTO profiles (id, type, name, gid, outbound_json) VALUES (5, 'trojan', 'T', 3, '{\"type\":\"trojan\",\"server\":\"t\",\"server_port\":443,\"password\":\"p\"}');",
            )
            .unwrap();
        }
        let mut db = Database::open(&path).unwrap();
        assert!(db.column_exists("profiles", "service_checks").unwrap());
        assert!(db.column_exists("groups", "sub_options_json").unwrap());
        let p = db.profile(5).unwrap().unwrap();
        assert_eq!(
            (p.name(), p.kind(), p.outbound.address()),
            ("T", "trojan", "t:443".to_owned())
        );
        let mut q = Profile::new(3, ss("N"));
        assert_eq!(
            db.add_profile(&mut q).unwrap(),
            6,
            "ids continue from the old counter"
        );
        drop(db);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
