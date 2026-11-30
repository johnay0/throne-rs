//! SQLite persistence, schema-compatible with Throne 1.4.5's `config/throne.db`.
//!
//! The DDL below is copied from `src/database/{DatabaseManager,ProfilesRepo,GroupsRepo,SettingsRepo}.cpp`
//! so a database created by either app opens in the other. Only the tables throne-rs uses so far are
//! created here (IP lists with their default seeds, IP scans); tables it does not know yet are left
//! untouched.

use std::path::Path;

use rusqlite::{Connection, OptionalExtension, params};
use serde_json::Value;
use std::collections::HashMap;

use throne_model::route::{ATTRIBUTES, AttrValue, rule_type};
use throne_model::subscription::{SubUserInfo, SubscriptionOptions};
use throne_model::{Group, Outbound, Profile, RouteDns, RouteProfile, RouteRule, Settings};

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

/// A group and some of its profiles.
pub type GroupIds = (i64, Vec<i64>);

pub mod backup;
pub mod health;
mod ip_lists;
mod ip_scans;
pub mod maintenance;
mod order;
pub mod otp;
mod routes;

pub use ip_lists::IpListEntry;
pub mod stats;

/// `BUSY_TIMEOUT_MS` in `include/database/Database.h`.
const BUSY_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(5000);
const XRAY_VLESS_PREFERENCE: &str = "xray_vless_preference";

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
CREATE TABLE IF NOT EXISTS markers (
    key TEXT PRIMARY KEY,
    marked_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
);
CREATE TABLE IF NOT EXISTS route_profiles (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL DEFAULT '',
    default_outbound_id INTEGER NOT NULL DEFAULT -1,
    is_raw INTEGER NOT NULL DEFAULT 0,
    raw_route TEXT NOT NULL DEFAULT '',
    prevent_modifications INTEGER NOT NULL DEFAULT 0,
    is_remote INTEGER NOT NULL DEFAULT 0,
    remote_url TEXT NOT NULL DEFAULT '',
    auto_update INTEGER NOT NULL DEFAULT 0,
    remote_last_update INTEGER NOT NULL DEFAULT 0,
    endpoint_profile_ids TEXT NOT NULL DEFAULT '[]',
    inner_hop_endpoint_ids TEXT NOT NULL DEFAULT '[]',
    dns_json TEXT NOT NULL DEFAULT '',
    custom_dns INTEGER NOT NULL DEFAULT 0,
    source_gid INTEGER NOT NULL DEFAULT -1,
    remote_rules TEXT,
    display_order INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
    updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
);
CREATE TABLE IF NOT EXISTS sub_country_verdicts (
    gid INTEGER NOT NULL PRIMARY KEY,
    verdicts_json TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS route_rules (
    route_profile_id INTEGER NOT NULL,
    rule_order INTEGER NOT NULL,
    name TEXT NOT NULL DEFAULT '',
    type INTEGER NOT NULL DEFAULT 0,
    ip_version TEXT,
    network TEXT,
    protocol TEXT,
    inbound_json TEXT,
    domain_json TEXT,
    domain_suffix_json TEXT,
    domain_keyword_json TEXT,
    domain_regex_json TEXT,
    source_ip_cidr_json TEXT,
    source_ip_is_private INTEGER NOT NULL DEFAULT 0,
    ip_cidr_json TEXT,
    ip_is_private INTEGER NOT NULL DEFAULT 0,
    source_port_json TEXT,
    source_port_range_json TEXT,
    port_json TEXT,
    port_range_json TEXT,
    process_name_json TEXT,
    process_path_json TEXT,
    process_path_regex_json TEXT,
    rule_set_json TEXT,
    invert INTEGER NOT NULL DEFAULT 0,
    outbound_id INTEGER NOT NULL DEFAULT -2,
    action TEXT NOT NULL DEFAULT 'route',
    reject_method TEXT,
    no_drop INTEGER NOT NULL DEFAULT 0,
    override_address TEXT,
    override_port TEXT,
    sniffers_json TEXT,
    sniff_override_dest INTEGER NOT NULL DEFAULT 0,
    strategy TEXT,
    wifi_ssid_json TEXT,
    wifi_bssid_json TEXT,
    tls_spoof TEXT,
    tls_spoof_method TEXT,
    package_name_json TEXT,
    tls_fragment INTEGER NOT NULL DEFAULT 0,
    tls_fragment_fallback_delay TEXT,
    tls_record_fragment INTEGER NOT NULL DEFAULT 0,
    disabled INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (route_profile_id, rule_order),
    FOREIGN KEY(route_profile_id) REFERENCES route_profiles(id) ON DELETE CASCADE
);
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
    ("route_profiles", "is_raw", "INTEGER NOT NULL DEFAULT 0"),
    ("route_profiles", "raw_route", "TEXT NOT NULL DEFAULT ''"),
    (
        "route_profiles",
        "prevent_modifications",
        "INTEGER NOT NULL DEFAULT 0",
    ),
    ("route_profiles", "is_remote", "INTEGER NOT NULL DEFAULT 0"),
    ("route_profiles", "remote_url", "TEXT NOT NULL DEFAULT ''"),
    (
        "route_profiles",
        "auto_update",
        "INTEGER NOT NULL DEFAULT 0",
    ),
    (
        "route_profiles",
        "remote_last_update",
        "INTEGER NOT NULL DEFAULT 0",
    ),
    (
        "route_profiles",
        "endpoint_profile_ids",
        "TEXT NOT NULL DEFAULT '[]'",
    ),
    (
        "route_profiles",
        "inner_hop_endpoint_ids",
        "TEXT NOT NULL DEFAULT '[]'",
    ),
    ("route_profiles", "dns_json", "TEXT NOT NULL DEFAULT ''"),
    ("route_profiles", "custom_dns", "INTEGER NOT NULL DEFAULT 0"),
    (
        "route_profiles",
        "source_gid",
        "INTEGER NOT NULL DEFAULT -1",
    ),
    ("route_profiles", "remote_rules", "TEXT"),
    (
        "route_profiles",
        "display_order",
        "INTEGER NOT NULL DEFAULT 0",
    ),
    ("route_rules", "wifi_ssid_json", "TEXT"),
    ("route_rules", "wifi_bssid_json", "TEXT"),
    ("route_rules", "tls_spoof", "TEXT"),
    ("route_rules", "tls_spoof_method", "TEXT"),
    ("route_rules", "package_name_json", "TEXT"),
    ("route_rules", "tls_fragment", "INTEGER NOT NULL DEFAULT 0"),
    ("route_rules", "tls_fragment_fallback_delay", "TEXT"),
    (
        "route_rules",
        "tls_record_fragment",
        "INTEGER NOT NULL DEFAULT 0",
    ),
    ("route_rules", "disabled", "INTEGER NOT NULL DEFAULT 0"),
];

/// Only the tables `table_fingerprint` serves.
fn anyhow_free_check(table: &str) -> Result<()> {
    if matches!(table, "groups" | "profiles" | "route_profiles") {
        Ok(())
    } else {
        Err(rusqlite::Error::InvalidParameterName(table.to_owned()).into())
    }
}

/// One row of `route_summaries`.
#[derive(Debug, Clone)]
pub struct RouteSummary {
    pub id: i64,
    pub name: String,
    pub is_raw: bool,
    pub is_remote: bool,
    pub source_gid: i64,
}

pub struct Database {
    conn: Connection,
    /// `ClearHopReferences`' log lines since the last `take_hop_log`.
    hop_log: Vec<String>,
    /// The references `ClearHopReferences` cleared since the last `take_cleared_hops`.
    cleared_hops: Vec<HopReference>,
}

/// A group that chains a profile as its front or landing proxy (`HopReference`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HopReference {
    pub group_id: i64,
    pub group_name: String,
    pub front: bool,
    pub profile_id: i64,
}

impl Drop for Database {
    /// `maybeCheckpoint`: the rows this connection changed count towards the file's WAL checkpoint.
    fn drop(&mut self) {
        if let Some(warning) = health::connection_closing(&self.conn) {
            health::warn(warning);
        }
    }
}

impl Database {
    /// `Database::RunMaintenance`: the WAL checkpoint and, with enough free pages, a VACUUM.
    pub fn run_maintenance(&self) -> Vec<String> {
        maintenance::run(&self.conn)
    }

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
        let db = Self {
            conn,
            hop_log: Vec::new(),
            cleared_hops: Vec::new(),
        };
        // `useXrayVless` reads the preference wherever a link is parsed, as 1.4.5 reads its settings.
        throne_model::links::set_xray_vless_preference(
            &db.setting(XRAY_VLESS_PREFERENCE)?.unwrap_or_default(),
        );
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
        // `Configs::initDB`: and at least one routing profile, `RouteProfile::GetDefaultChain()`.
        if db
            .conn
            .query_row("SELECT COUNT(*) FROM route_profiles", [], |r| {
                r.get::<_, i64>(0)
            })?
            == 0
        {
            db.add_route_profile(&RouteProfile::default_chain())?;
        }
        db.apply_migrations()?;
        db.init_ip_lists()?;
        db.init_otp()?;
        Ok(db)
    }

    /// `MarkersRepo::IsMarked`: a one-shot job already ran.
    pub fn is_marked(&self, key: &str) -> Result<bool> {
        Ok(self
            .conn
            .query_row("SELECT 1 FROM markers WHERE key = ?", [key], |_| Ok(()))
            .optional()?
            .is_some())
    }

    /// `MarkersRepo::Mark`.
    pub fn mark(&self, key: &str) -> Result<()> {
        self.conn
            .execute("INSERT OR IGNORE INTO markers (key) VALUES (?)", [key])?;
        Ok(())
    }

    /// The one-shot data migrations of `DatabaseManager::applyMigrations` that touch tables throne-rs owns.
    /// The IP scan ones run with that table (`init_ip_scans`); ones on tables throne-rs does not have yet stay
    /// unmarked, so Throne still runs them.
    fn apply_migrations(&self) -> Result<()> {
        // Markers::TunPrivateRangesIPv6: older lists lack the IPv6 private ranges.
        const TUN_PRIVATE_RANGES_IPV6: &str = "migration.tun_private_ranges_ipv6";
        if !self.is_marked(TUN_PRIVATE_RANGES_IPV6)? {
            // An absent row is the default list, which has them; an emptied list opts out of the bypass.
            if let Some(raw) = self.setting("vpn_private_ranges")?
                && let Ok(Value::Array(items)) = serde_json::from_str::<Value>(&raw)
                && !items.is_empty()
            {
                let mut ranges: Vec<String> = items
                    .iter()
                    .map(|v| v.as_str().unwrap_or_default().to_owned())
                    .collect();
                let before = ranges.len();
                for range in ["fc00::/7", "fe80::/10", "ff00::/8"] {
                    let subnet = parse_subnet(range);
                    if !ranges.iter().any(|r| parse_subnet(r) == subnet) {
                        ranges.push(range.to_owned());
                    }
                }
                if ranges.len() != before {
                    self.set_setting(
                        "vpn_private_ranges",
                        &serde_json::to_string(&ranges).expect("strings serialize"),
                    )?;
                }
            }
            self.mark(TUN_PRIVATE_RANGES_IPV6)?;
        }
        // Markers::SimpleDownload5mb: only the old default moves; a URL the user chose stays.
        const SIMPLE_DOWNLOAD_5MB: &str = "migration.simple_dl_url_5mb";
        if !self.is_marked(SIMPLE_DOWNLOAD_5MB)? {
            if self.setting("simple_dl_url")?.as_deref()
                == Some("http://cachefly.cachefly.net/1mb.test")
            {
                self.set_setting("simple_dl_url", "http://cachefly.cachefly.net/5mb.test")?;
            }
            self.mark(SIMPLE_DOWNLOAD_5MB)?;
        }
        Ok(())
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
        if key == XRAY_VLESS_PREFERENCE {
            throne_model::links::set_xray_vless_preference(value);
        }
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
            "SELECT g.id, g.name, COALESCE(g.url, ''), g.archive, g.profiles_json, g.route_id, g.front_proxy_id, g.landing_proxy_id,
                    COALESCE(g.info, ''), g.sub_metadata_json, g.sub_options_json, g.sub_last_update, g.skip_auto_update,
                    g.import_sub_route, g.pinned_json, g.custom_order_json, g.sort_method, g.auto_clear_unavailable,
                    g.sort_descending, g.test_sort_by, g.traffic_sort_by, g.type_sort_by, g.endpoint_json
             FROM groups g
             LEFT JOIN groups_order o ON o.group_id = g.id
             ORDER BY o.display_order IS NULL, o.display_order, g.id",
        )?;
        let json = |s: String| serde_json::from_str::<Value>(&s).unwrap_or(Value::Null);
        let rows = stmt.query_map([], |r| {
            // `groupFromJson`: an unknown method reads as Raw, whose direction is ascending.
            let sort_method = throne_model::group_order::SortMethod::from_i64(r.get(16)?).as_i64();
            Ok(Group {
                id: r.get(0)?,
                name: r.get(1)?,
                url: r.get(2)?,
                archive: r.get::<_, i64>(3)? != 0,
                profile_order: parse_id_list(&r.get::<_, String>(4)?),
                route_id: r.get(5)?,
                front_proxy_id: r.get(6)?,
                landing_proxy_id: r.get(7)?,
                info: r.get(8)?,
                sub_info: SubUserInfo::from_json(&json(r.get(9)?)),
                sub_options: SubscriptionOptions::from_json(&json(r.get(10)?)),
                sub_last_update: r.get(11)?,
                skip_auto_update: r.get::<_, i64>(12)? != 0,
                import_sub_route: r.get::<_, i64>(13)? != 0,
                pinned: parse_id_list(&r.get::<_, String>(14)?),
                custom_order: parse_id_list(&r.get::<_, String>(15)?),
                sort_method,
                auto_clear_unavailable: r.get::<_, i64>(17)? != 0,
                sort_descending: sort_method != 0 && r.get::<_, i64>(18)? != 0,
                test_sort_by: r.get(19)?,
                traffic_sort_by: r.get(20)?,
                type_sort_by: r.get(21)?,
                endpoint: throne_model::endpoint::EndpointSource::from_json_text(
                    &r.get::<_, String>(22)?,
                ),
            })
        })?;
        let mut groups: Vec<Group> = rows.collect::<std::result::Result<_, _>>()?;
        // `loadFromDatabase`: members listed once (#1775), pins and arrangement only of members; repaired rows
        // are written back.
        for g in &mut groups {
            if throne_model::group_order::repair(g) {
                self.save_group_order(g)?;
            }
        }
        Ok(groups)
    }

    /// Adds a subscription group (`GroupService::Add`) and returns its id.
    pub fn add_subscription_group(
        &self,
        name: &str,
        url: &str,
        auto_update: bool,
        route_id: i64,
        import_route: bool,
    ) -> Result<i64> {
        let id = self.add_group(name, url)?;
        self.conn.execute(
            "UPDATE groups SET skip_auto_update = ?, route_id = ?, import_sub_route = ? WHERE id = ?",
            params![i64::from(!auto_update), route_id.max(-1), i64::from(import_route), id],
        )?;
        Ok(id)
    }

    /// Deletes a group with its profiles.
    /// `GroupsRepo::DeleteGroup` with what `GroupService::Delete` takes along: the routing profiles the group's
    /// subscription provided (logged, and the global choice moved off them).
    pub fn delete_group(&mut self, id: i64) -> Result<()> {
        let name = self.group(id)?.map(|g| g.name).unwrap_or_default();
        let tx = self.conn.transaction()?;
        let owned: std::collections::HashSet<i64> = {
            let mut stmt = tx.prepare("SELECT id FROM profiles WHERE gid = ?")?;
            stmt.query_map([id], |r| r.get(0))?
                .collect::<std::result::Result<_, _>>()?
        };
        tx.execute("DELETE FROM profiles WHERE gid = ?", [id])?;
        tx.execute("DELETE FROM groups_order WHERE group_id = ?", [id])?;
        tx.execute("DELETE FROM sub_country_verdicts WHERE gid = ?", [id])?;
        if tx.execute("DELETE FROM groups WHERE id = ?", [id])? == 0 {
            return Err(DbError::NoSuchGroup(id));
        }
        tx.commit()?;
        self.clear_hop_references(&owned)?;
        let routes = self.route_ids_owned_by(id)?;
        if !routes.is_empty() {
            self.delete_route_profiles(&routes)?;
            self.hop_log.push(format!(
                "[Groups] {name}: deleted the routing profile(s) its subscription provided"
            ));
        }
        Ok(())
    }

    /// `GroupsRepo::HopReferences`: the groups (but `except_group`) chaining one of `profile_ids`.
    pub fn hop_references(
        &self,
        profile_ids: &std::collections::HashSet<i64>,
        except_group: i64,
    ) -> Result<Vec<HopReference>> {
        let mut refs = Vec::new();
        if profile_ids.is_empty() {
            return Ok(refs);
        }
        let mut stmt = self
            .conn
            .prepare("SELECT id, name, front_proxy_id, landing_proxy_id FROM groups ORDER BY id")?;
        let rows: Vec<(i64, String, i64, i64)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
            .collect::<std::result::Result<_, _>>()?;
        for (gid, name, front, landing) in rows {
            if gid == except_group {
                continue;
            }
            for (front_role, id) in [(true, front), (false, landing)] {
                if profile_ids.contains(&id) {
                    refs.push(HopReference {
                        group_id: gid,
                        group_name: name.clone(),
                        front: front_role,
                        profile_id: id,
                    });
                }
            }
        }
        Ok(refs)
    }

    /// `ClearHopReferences`: groups chaining a deleted profile connect without it.
    fn clear_hop_references(&mut self, deleted: &std::collections::HashSet<i64>) -> Result<()> {
        for r in self.hop_references(deleted, -1)? {
            let column = if r.front {
                "front_proxy_id"
            } else {
                "landing_proxy_id"
            };
            let n = self.conn.execute(
                &format!("UPDATE groups SET {column} = -1 WHERE id = ? AND {column} = ?"),
                params![r.group_id, r.profile_id],
            )?;
            if n > 0 {
                self.hop_log.push(format!(
                    "[Groups] {}: {} proxy removed (its profile was deleted)",
                    r.group_name,
                    if r.front { "front" } else { "landing" }
                ));
                self.cleared_hops.push(r);
            }
        }
        Ok(())
    }

    /// The `[Groups] …: front proxy removed` lines of the deletes since the last call, and the routing profile
    /// lines of `delete_route_profiles`.
    pub fn take_hop_log(&mut self) -> Vec<String> {
        std::mem::take(&mut self.hop_log)
    }

    /// The references the deletes since the last call cleared (`BatchDeleteProfiles`' `clearedHops`).
    pub fn take_cleared_hops(&mut self) -> Vec<HopReference> {
        std::mem::take(&mut self.cleared_hops)
    }

    /// `GroupsRepo::CountryVerdicts`: the exit countries earlier IP tests found for the group's content keys
    /// (`contentKeyOf`), stored base64-keyed in `sub_country_verdicts`.
    pub fn country_verdicts(&self, gid: i64) -> Result<HashMap<Vec<u8>, String>> {
        use base64::Engine as _;
        let mut verdicts = HashMap::new();
        let json: Option<String> = self
            .conn
            .query_row(
                "SELECT verdicts_json FROM sub_country_verdicts WHERE gid = ?",
                [gid],
                |r| r.get(0),
            )
            .optional()?;
        let Some(Value::Object(map)) = json.and_then(|j| serde_json::from_str(&j).ok()) else {
            return Ok(verdicts);
        };
        for (key, country) in map {
            // `QByteArray::fromBase64` is lenient: what it cannot read yields no key.
            let key = base64::engine::general_purpose::STANDARD
                .decode(key.as_bytes())
                .unwrap_or_default();
            if let Some(country) = country.as_str().filter(|c| !c.is_empty())
                && !key.is_empty()
            {
                verdicts.insert(key, country.to_owned());
            }
        }
        Ok(verdicts)
    }

    /// `GroupsRepo::SetCountryVerdicts`: none deletes the row.
    pub fn set_country_verdicts(
        &self,
        gid: i64,
        verdicts: &HashMap<Vec<u8>, String>,
    ) -> Result<()> {
        use base64::Engine as _;
        if verdicts.is_empty() {
            self.conn
                .execute("DELETE FROM sub_country_verdicts WHERE gid = ?", [gid])?;
            return Ok(());
        }
        // `QJsonObject` keeps its keys sorted.
        let map: std::collections::BTreeMap<String, Value> = verdicts
            .iter()
            .map(|(k, v)| {
                (
                    base64::engine::general_purpose::STANDARD.encode(k),
                    Value::String(v.clone()),
                )
            })
            .collect();
        self.conn.execute(
            "INSERT INTO sub_country_verdicts (gid, verdicts_json) VALUES (?, ?)
             ON CONFLICT(gid) DO UPDATE SET verdicts_json = excluded.verdicts_json",
            params![gid, serde_json::to_string(&map).unwrap_or_default()],
        )?;
        Ok(())
    }

    /// Writes a group's subscription state: metadata, the legacy info text, options and last update.
    pub fn save_group_subscription(&self, g: &Group) -> Result<()> {
        let n = self.conn.execute(
            "UPDATE groups SET info = ?, sub_metadata_json = ?, sub_options_json = ?, sub_last_update = ?,
                updated_at = strftime('%s', 'now') WHERE id = ?",
            params![
                g.info,
                g.sub_info.to_json().to_string(),
                g.sub_options.to_json().to_string(),
                g.sub_last_update,
                g.id
            ],
        )?;
        if n == 0 {
            return Err(DbError::NoSuchGroup(g.id));
        }
        Ok(())
    }

    /// Replaces a group's member order, pins and custom arrangement.
    pub fn save_group_order(&self, g: &Group) -> Result<()> {
        let n = self.conn.execute(
            "UPDATE groups SET profiles_json = ?, pinned_json = ?, custom_order_json = ?, updated_at = strftime('%s', 'now') WHERE id = ?",
            params![
                id_list_json(&g.profile_order),
                id_list_json(&g.pinned),
                id_list_json(&g.custom_order),
                g.id
            ],
        )?;
        if n == 0 {
            return Err(DbError::NoSuchGroup(g.id));
        }
        Ok(())
    }

    /// `AddProfileBatch`: inserts the profiles at the end of the group, in one transaction; returns their ids.
    pub fn add_profiles(&mut self, gid: i64, profiles: &mut [Profile]) -> Result<Vec<i64>> {
        let tx = self.conn.transaction()?;
        let order: String = tx
            .query_row(
                "SELECT profiles_json FROM groups WHERE id = ?",
                [gid],
                |r| r.get(0),
            )
            .optional()?
            .ok_or(DbError::NoSuchGroup(gid))?;
        let mut ids = parse_id_list(&order);
        let mut added = Vec::with_capacity(profiles.len());
        for p in profiles.iter_mut() {
            let id: i64 = tx.query_row(
                "UPDATE entity_ids SET profile_last_id = profile_last_id + 1 RETURNING profile_last_id",
                [],
                |r| r.get(0),
            )?;
            p.id = id;
            p.gid = gid;
            upsert_profile(&tx, p)?;
            ids.push(id);
            added.push(id);
        }
        tx.execute(
            "UPDATE groups SET profiles_json = ?, updated_at = strftime('%s', 'now') WHERE id = ?",
            params![id_list_json(&ids), gid],
        )?;
        tx.commit()?;
        Ok(added)
    }

    /// `ProfileService::MoveToGroup`'s writes: the profiles not already in `target` join its listing, leave their
    /// groups' listings, pins and custom orders, and take its id, in one transaction. Returns the moved ids and
    /// each source group with the ids that left it.
    pub fn move_profiles(&mut self, ids: &[i64], target: i64) -> Result<(Vec<i64>, Vec<GroupIds>)> {
        let tx = self.conn.transaction()?;
        let target_order: String = tx
            .query_row(
                "SELECT profiles_json FROM groups WHERE id = ?",
                [target],
                |r| r.get(0),
            )
            .optional()?
            .ok_or(DbError::NoSuchGroup(target))?;
        let mut moving = Vec::new();
        let mut sources: Vec<GroupIds> = Vec::new();
        for &id in ids {
            let gid: Option<i64> = tx
                .query_row("SELECT gid FROM profiles WHERE id = ?", [id], |r| r.get(0))
                .optional()?;
            let Some(gid) = gid else { continue };
            if gid == target || moving.contains(&id) {
                continue;
            }
            moving.push(id);
            match sources.iter_mut().find(|(g, _)| *g == gid) {
                Some((_, list)) => list.push(id),
                None => sources.push((gid, vec![id])),
            }
        }
        if moving.is_empty() {
            return Ok((moving, sources));
        }
        // `AddProfileBatch`: appended, never listed twice.
        let mut order = parse_id_list(&target_order);
        for id in &moving {
            if !order.contains(id) {
                order.push(*id);
            }
        }
        tx.execute(
            "UPDATE groups SET profiles_json = ?, updated_at = strftime('%s', 'now') WHERE id = ?",
            params![id_list_json(&order), target],
        )?;
        // `RemoveProfileBatch`: out of the listing, the pins and the custom order.
        for (gid, leaving) in &sources {
            let row: Option<(String, String, String)> = tx
                .query_row(
                    "SELECT profiles_json, COALESCE(pinned_json, '[]'), COALESCE(custom_order_json, '[]') FROM groups WHERE id = ?",
                    [gid],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            let Some((p, pin, custom)) = row else {
                continue;
            };
            let keep = |json: &str| {
                id_list_json(
                    &parse_id_list(json)
                        .into_iter()
                        .filter(|id| !leaving.contains(id))
                        .collect::<Vec<_>>(),
                )
            };
            tx.execute(
                "UPDATE groups SET profiles_json = ?, pinned_json = ?, custom_order_json = ?, updated_at = strftime('%s', 'now') WHERE id = ?",
                params![keep(&p), keep(&pin), keep(&custom), gid],
            )?;
        }
        for id in &moving {
            tx.execute(
                "UPDATE profiles SET gid = ? WHERE id = ?",
                params![target, id],
            )?;
        }
        tx.commit()?;
        Ok((moving, sources))
    }

    /// `Profile::SetLatency`: ms, -1 failed, -2 connect only; 0 clears the timestamp.
    pub fn set_latency(&self, id: i64, ms: i64, now: i64) -> Result<()> {
        self.conn.execute(
            "UPDATE profiles SET latency = ?, latency_at = ? WHERE id = ?",
            params![ms, if ms == 0 { 0 } else { now }, id],
        )?;
        Ok(())
    }

    /// `Profile::ClearTestResults` for one stored profile.
    /// `SaveTrafficBatch`: adds counted bytes to the profiles' traffic totals.
    pub fn add_profile_traffic(&mut self, deltas: &[(i64, i64, i64)]) -> Result<()> {
        let tx = self.conn.transaction()?;
        for (id, up, down) in deltas {
            tx.execute(
                "UPDATE profiles SET traffic_up = traffic_up + ?, traffic_dl = traffic_dl + ? WHERE id = ?",
                params![up, down, id],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// A service check result (`ServiceChecks::ResultJson`).
    pub fn set_service_checks(&self, id: i64, json: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE profiles SET service_checks = ? WHERE id = ?",
            params![json, id],
        )?;
        Ok(())
    }

    /// The group's `show_services` and `visible_columns`: whether its Exit IP column shows the service
    /// icons, and the profiles table's shown columns as bits in `ProfilesTableModel` order. `None` for no group.
    pub fn group_columns(&self, id: i64) -> Result<Option<(bool, i64)>> {
        Ok(self
            .conn
            .query_row(
                "SELECT show_services, visible_columns FROM groups WHERE id = ?",
                [id],
                |r| Ok((r.get::<_, i64>(0)? != 0, r.get::<_, i64>(1)?)),
            )
            .optional()?)
    }

    /// `Group::visible_columns`.
    pub fn set_visible_columns(&self, id: i64, bits: i64) -> Result<()> {
        self.conn.execute(
            "UPDATE groups SET visible_columns = ? WHERE id = ?",
            params![bits, id],
        )?;
        Ok(())
    }

    /// `Group::show_services`: the header menu's Exit IP › Include: Services.
    pub fn set_show_services(&self, id: i64, show: bool) -> Result<()> {
        self.conn.execute(
            "UPDATE groups SET show_services = ? WHERE id = ?",
            params![i64::from(show), id],
        )?;
        Ok(())
    }

    /// `Group::column_width` as stored (`column_width_json`, a JSON array; empty when never sized).
    pub fn column_widths(&self, id: i64) -> Result<String> {
        Ok(self
            .conn
            .query_row(
                "SELECT column_width_json FROM groups WHERE id = ?",
                [id],
                |r| r.get::<_, Option<String>>(0),
            )
            .optional()?
            .flatten()
            .unwrap_or_default())
    }

    /// Stores `Group::column_width`: the widths as a JSON array, empty for the fitted widths.
    pub fn set_column_widths(&self, id: i64, widths: &[i64]) -> Result<()> {
        let json = Value::from(widths.to_vec()).to_string();
        self.conn.execute(
            "UPDATE groups SET column_width_json = ? WHERE id = ?",
            params![json, id],
        )?;
        Ok(())
    }

    /// A speed test result (`dl_speed`, `ul_speed`, e.g. "12.3 Mbps" or "N/A").
    pub fn set_speed(&self, id: i64, dl: &str, ul: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE profiles SET dl_speed = ?, ul_speed = ? WHERE id = ?",
            params![dl, ul, id],
        )?;
        Ok(())
    }

    /// An exit IP result (`testRunnerIpUpdate`): empty strings clear it.
    pub fn set_exit_ip(&self, id: i64, ip: &str, country: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE profiles SET ip_out = ?, test_country = ? WHERE id = ?",
            params![ip, country, id],
        )?;
        Ok(())
    }

    pub fn clear_test_results(&self, id: i64) -> Result<()> {
        self.conn.execute(
            "UPDATE profiles SET test_country = '', ip_out = '', service_checks = '', latency = 0, latency_at = 0,
                dl_speed = '', ul_speed = '' WHERE id = ?",
            [id],
        )?;
        Ok(())
    }

    /// Deletes profiles and takes them out of their groups' order, pins and arrangement.
    pub fn delete_profiles(&mut self, ids: &[i64]) -> Result<Vec<i64>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let doomed: std::collections::HashSet<i64> = ids.iter().copied().collect();
        let tx = self.conn.transaction()?;
        let mut deleted = Vec::new();
        for &id in ids {
            if tx.execute("DELETE FROM profiles WHERE id = ?", [id])? > 0 {
                deleted.push(id);
            }
        }
        let groups: Vec<(i64, String, String, String)> = {
            let mut stmt =
                tx.prepare("SELECT id, profiles_json, pinned_json, custom_order_json FROM groups")?;
            stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
                .collect::<std::result::Result<_, _>>()?
        };
        for (gid, order, pinned, custom) in groups {
            let keep = |s: &str| -> Vec<i64> {
                parse_id_list(s)
                    .into_iter()
                    .filter(|i| !doomed.contains(i))
                    .collect()
            };
            let (o, p, c) = (keep(&order), keep(&pinned), keep(&custom));
            if o.len() != parse_id_list(&order).len()
                || p.len() != parse_id_list(&pinned).len()
                || c.len() != parse_id_list(&custom).len()
            {
                tx.execute(
                    "UPDATE groups SET profiles_json = ?, pinned_json = ?, custom_order_json = ? WHERE id = ?",
                    params![id_list_json(&o), id_list_json(&p), id_list_json(&c), gid],
                )?;
            }
        }
        tx.commit()?;
        self.clear_hop_references(&deleted.iter().copied().collect())?;
        Ok(deleted)
    }

    pub fn group(&self, id: i64) -> Result<Option<Group>> {
        Ok(self.groups()?.into_iter().find(|g| g.id == id))
    }

    /// What the group editor writes (`GroupsRepo::Save` of `DialogEditGroup`'s fields): name, URL, the
    /// update and routing options, the chained proxies and the subscription state a URL change clears.
    pub fn save_group_settings(&self, g: &Group) -> Result<()> {
        let n = self.conn.execute(
            "UPDATE groups SET name = ?, url = ?, auto_clear_unavailable = ?, skip_auto_update = ?, import_sub_route = ?,
                route_id = ?, front_proxy_id = ?, landing_proxy_id = ?, info = ?, sub_metadata_json = ?,
                sub_options_json = ?, sub_last_update = ?, endpoint_json = ?, updated_at = strftime('%s', 'now')
                WHERE id = ?",
            params![
                g.name,
                g.url,
                i64::from(g.auto_clear_unavailable),
                i64::from(g.skip_auto_update),
                i64::from(g.import_sub_route),
                g.route_id,
                g.front_proxy_id,
                g.landing_proxy_id,
                g.info,
                g.sub_info.to_json().to_string(),
                g.sub_options.to_json().to_string(),
                g.sub_last_update,
                g.endpoint.to_json_text(),
                g.id
            ],
        )?;
        if n == 0 {
            return Err(DbError::NoSuchGroup(g.id));
        }
        Ok(())
    }

    /// Sets a group's routing profile and front/landing proxies (-1 = none).
    pub fn set_group_routing(
        &self,
        id: i64,
        route_id: i64,
        front_proxy_id: i64,
        landing_proxy_id: i64,
    ) -> Result<()> {
        let n = self.conn.execute(
            "UPDATE groups SET route_id = ?, front_proxy_id = ?, landing_proxy_id = ? WHERE id = ?",
            params![route_id, front_proxy_id, landing_proxy_id, id],
        )?;
        if n == 0 {
            return Err(DbError::NoSuchGroup(id));
        }
        Ok(())
    }

    // ---- routing profiles ----

    /// Inserts a routing profile (its rules are not written yet) and returns its new id.
    pub fn add_route_profile(&self, route: &RouteProfile) -> Result<i64> {
        let id = self.next_id("route_profile_last_id")?;
        let dns_json = route.dns.as_ref().map(route_dns_json).unwrap_or_default();
        self.conn.execute(
            "INSERT INTO route_profiles (id, name, default_outbound_id, is_raw, raw_route, prevent_modifications,
                endpoint_profile_ids, inner_hop_endpoint_ids, dns_json, custom_dns, remote_rules, display_order)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '[]', (SELECT COALESCE(MAX(display_order), -1) + 1 FROM route_profiles))",
            params![
                id,
                route.name,
                route.default_outbound_id,
                route.is_raw,
                route.raw_route,
                route.prevent_modifications,
                id_list_json(&route.endpoint_profile_ids),
                id_list_json(&route.inner_hop_endpoint_ids),
                dns_json,
                route.dns.is_some(),
            ],
        )?;
        for (order, rule) in route.rules.iter().enumerate() {
            self.insert_route_rule(id, order as i64, rule)?;
        }
        Ok(id)
    }

    /// One `route_rules` row, columns in `routesRepoRuleColumns()` order.
    fn insert_route_rule(&self, route_id: i64, order: i64, rule: &RouteRule) -> Result<()> {
        let columns: Vec<&str> = ATTRIBUTES.iter().map(|a| a.column).collect();
        let sql = format!(
            "INSERT INTO route_rules (route_profile_id, rule_order, name, type, outbound_id, action, sniffers_json, disabled, {}) VALUES (?, ?, ?, ?, ?, ?, ?, ?{})",
            columns.join(", "),
            ", ?".repeat(columns.len())
        );
        let mut values: Vec<rusqlite::types::Value> = vec![
            route_id.into(),
            order.into(),
            rule.name.clone().into(),
            rule.kind.into(),
            rule.outbound_id.into(),
            rule.action.clone().into(),
            list_json(&rule.sniffers).into(),
            i64::from(rule.disabled).into(),
        ];
        for attr in ATTRIBUTES {
            values.push(match attr.value {
                AttrValue::Text(get, _) => get(rule).clone().into(),
                AttrValue::List(get, _) => list_json(get(rule)).into(),
                AttrValue::Flag(get, _) => i64::from(*get(rule)).into(),
            });
        }
        self.conn
            .execute(&sql, rusqlite::params_from_iter(values))?;
        Ok(())
    }

    /// The profile's rules in order (`ruleFromRow`).
    fn route_rules(&self, route_id: i64) -> Result<Vec<RouteRule>> {
        let columns: Vec<&str> = ATTRIBUTES.iter().map(|a| a.column).collect();
        let sql = format!(
            "SELECT name, type, outbound_id, action, sniffers_json, disabled, {} FROM route_rules WHERE route_profile_id = ? ORDER BY rule_order",
            columns.join(", ")
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map([route_id], |row| {
            // SQLite::Column::getText reads NULL as "".
            let text = |i: usize| -> rusqlite::Result<String> {
                Ok(row.get::<_, Option<String>>(i)?.unwrap_or_default())
            };
            let mut rule = RouteRule {
                name: text(0)?,
                kind: row.get::<_, Option<i64>>(1)?.unwrap_or(0),
                outbound_id: row.get::<_, Option<i64>>(2)?.unwrap_or(0),
                action: text(3)?,
                sniffers: parse_string_list(&text(4)?),
                ..RouteRule::default()
            };
            // The editor used to switch endpoint rules off by accident; they cannot be disabled.
            rule.disabled = row.get::<_, Option<i64>>(5)?.unwrap_or(0) != 0
                && rule.kind != rule_type::ENDPOINT_PREFERRED_BY;
            for (i, attr) in ATTRIBUTES.iter().enumerate() {
                let col = 6 + i;
                match attr.value {
                    AttrValue::Text(_, set) => *set(&mut rule) = text(col)?,
                    AttrValue::List(_, set) => *set(&mut rule) = parse_string_list(&text(col)?),
                    AttrValue::Flag(_, set) => {
                        *set(&mut rule) = row.get::<_, Option<i64>>(col)?.unwrap_or(0) != 0
                    }
                }
            }
            Ok(rule)
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// Routing profile ids in id order (`GetAllRouteProfileIds`, sorted as the dump sorts them).
    /// A fingerprint of every row of `table` (`groups`, `profiles`, `route_profiles`): changes when any value does.
    pub fn table_fingerprint(&self, table: &str) -> Result<u64> {
        use std::hash::{Hash, Hasher};
        anyhow_free_check(table)?;
        let mut stmt = self
            .conn
            .prepare(&format!("SELECT * FROM {table} ORDER BY id"))?;
        let columns = stmt.column_count();
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            for i in 0..columns {
                match row.get_ref(i)? {
                    rusqlite::types::ValueRef::Null => 0u8.hash(&mut hasher),
                    rusqlite::types::ValueRef::Integer(v) => v.hash(&mut hasher),
                    rusqlite::types::ValueRef::Real(v) => v.to_bits().hash(&mut hasher),
                    rusqlite::types::ValueRef::Text(v) | rusqlite::types::ValueRef::Blob(v) => {
                        v.hash(&mut hasher)
                    }
                }
            }
        }
        Ok(hasher.finish())
    }

    /// A routing profile as the route list shows it (`GetAllRouteProfiles` order).
    pub fn route_summaries(&self) -> Result<Vec<RouteSummary>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, is_raw, is_remote, source_gid FROM route_profiles ORDER BY display_order, id",
        )?;
        Ok(stmt
            .query_map([], |r| {
                Ok(RouteSummary {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    is_raw: r.get::<_, i64>(2)? != 0,
                    is_remote: r.get::<_, i64>(3)? != 0,
                    source_gid: r.get(4)?,
                })
            })?
            .collect::<std::result::Result<_, _>>()?)
    }

    pub fn route_profile_ids(&self) -> Result<Vec<i64>> {
        let mut stmt = self
            .conn
            .prepare("SELECT id FROM route_profiles ORDER BY id")?;
        Ok(stmt
            .query_map([], |r| r.get(0))?
            .collect::<std::result::Result<_, _>>()?)
    }

    pub fn route_profile(&self, id: i64) -> Result<Option<RouteProfile>> {
        let row = self
            .conn
            .query_row(
                "SELECT id, name, default_outbound_id, is_raw, raw_route, prevent_modifications, endpoint_profile_ids,
                        custom_dns, dns_json, inner_hop_endpoint_ids FROM route_profiles WHERE id = ?",
                [id],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, i64>(3)? != 0,
                        r.get::<_, String>(4)?,
                        r.get::<_, i64>(5)? != 0,
                        r.get::<_, String>(6)?,
                        r.get::<_, i64>(7)? != 0,
                        r.get::<_, String>(8)?,
                        r.get::<_, String>(9)?,
                    ))
                },
            )
            .optional()?;
        let Some((
            id,
            name,
            default_outbound_id,
            is_raw,
            raw_route,
            prevent_modifications,
            endpoints,
            custom_dns,
            dns_json,
            inner_hops,
        )) = row
        else {
            return Ok(None);
        };
        // `GetCustomDns`: custom_dns set and dns_json an object; otherwise the global settings apply.
        let dns = match serde_json::from_str::<Value>(&dns_json) {
            Ok(Value::Object(obj)) if custom_dns => Some(RouteDns::from_json(&obj)),
            _ => None,
        };
        Ok(Some(RouteProfile {
            id,
            name,
            default_outbound_id,
            is_raw,
            raw_route,
            prevent_modifications,
            endpoint_profile_ids: parse_id_list(&endpoints),
            inner_hop_endpoint_ids: parse_id_list(&inner_hops),
            dns,
            rules: self.route_rules(id)?,
        }))
    }

    /// Every settings row, for `Settings::from_rows`.
    pub fn setting_rows(&self) -> Result<HashMap<String, String>> {
        let mut stmt = self.conn.prepare("SELECT key, value FROM settings")?;
        Ok(stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
            .collect::<std::result::Result<_, _>>()?)
    }

    pub fn settings(&self) -> Result<Settings> {
        Ok(Settings::from_rows(&self.setting_rows()?))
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

    /// `SetGroupsTabOrder`: the tabs in this order, rewritten whole; ids that are no group are left out.
    pub fn set_groups_tab_order(&mut self, order: &[i64]) -> Result<()> {
        let tx = self.conn.transaction()?;
        tx.execute("DELETE FROM groups_order", [])?;
        let mut position = 0i64;
        for id in order {
            let exists: bool = tx
                .query_row("SELECT 1 FROM groups WHERE id = ?", [id], |_| Ok(()))
                .optional()?
                .is_some();
            if exists {
                tx.execute(
                    "INSERT INTO groups_order (group_id, display_order) VALUES (?, ?)",
                    params![id, position],
                )?;
                position += 1;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// `Group::scroll_last_profile`: the first row the group's table showed; -1 for none.
    pub fn scroll_last_profile(&self, id: i64) -> Result<i64> {
        Ok(self
            .conn
            .query_row(
                "SELECT scroll_last_profile FROM groups WHERE id = ?",
                [id],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(-1))
    }

    pub fn set_scroll_last_profile(&self, id: i64, row: i64) -> Result<()> {
        self.conn.execute(
            "UPDATE groups SET scroll_last_profile = ? WHERE id = ?",
            params![row, id],
        )?;
        Ok(())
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
        self.insert_profile(profile)
    }

    /// [`Database::add_profile`] through a shared reference, for code that holds the database borrowed.
    pub fn insert_profile(&self, profile: &mut Profile) -> Result<i64> {
        let tx = self.conn.unchecked_transaction()?;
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
    COALESCE(ip_out, ''), outbound_json, traffic_dl, traffic_up, type, COALESCE(name, ''), latency_at, \
    COALESCE(service_checks, ''), COALESCE(endpoint_json, '{}') FROM profiles";

type RawProfile = (Profile, String, String, String);

fn profile_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<RawProfile> {
    let profile = Profile {
        id: r.get(0)?,
        gid: r.get(1)?,
        profile_type: String::new(),
        outbound: Outbound::new(""),
        latency: r.get(2)?,
        latency_at: r.get(12)?,
        dl_speed: r.get(3)?,
        ul_speed: r.get(4)?,
        test_country: r.get(5)?,
        ip_out: r.get(6)?,
        traffic_dl: r.get(8)?,
        traffic_up: r.get(9)?,
        service_checks: r.get(13)?,
        endpoint: throne_model::endpoint::EndpointSource::from_json_text(&r.get::<_, String>(14)?),
    };
    Ok((profile, r.get(7)?, r.get(10)?, r.get(11)?))
}

fn finish_profile((mut profile, json, kind, name): RawProfile) -> Result<Profile> {
    let mut map = match serde_json::from_str::<Value>(&json) {
        Ok(Value::Object(map)) => map,
        Ok(_) => return Err(DbError::BadOutbound(profile.id, "not an object".into())),
        Err(e) => return Err(DbError::BadOutbound(profile.id, e.to_string())),
    };
    // The type column is the registry id; the bean keeps its own type (hysteria vs hysteria2, or none for
    // xrayvless). The name column is authoritative, written where the bean keeps its name.
    profile.profile_type = kind;
    let name_key = if !map.contains_key("tag") && map.contains_key("name") {
        "name"
    } else {
        "tag"
    };
    map.insert(name_key.into(), name.into());
    profile.outbound = Outbound::from_json(map);
    Ok(profile)
}

fn upsert_profile(conn: &Connection, p: &Profile) -> Result<()> {
    conn.execute(
        "INSERT INTO profiles (id, type, name, gid, latency, dl_speed, ul_speed, test_country, ip_out, outbound_json, traffic_dl, traffic_up,
            endpoint_json)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET
            type = excluded.type, name = excluded.name, gid = excluded.gid, latency = excluded.latency,
            dl_speed = excluded.dl_speed, ul_speed = excluded.ul_speed, test_country = excluded.test_country,
            ip_out = excluded.ip_out, outbound_json = excluded.outbound_json,
            traffic_dl = excluded.traffic_dl, traffic_up = excluded.traffic_up, endpoint_json = excluded.endpoint_json,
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
            p.traffic_up,
            p.endpoint.to_json_text()
        ],
    )?;
    Ok(())
}

/// `QHostAddress::parseSubnet` equality: the network address with host bits cleared, and the length.
fn parse_subnet(text: &str) -> Option<(std::net::IpAddr, u8)> {
    use std::net::IpAddr;
    let (addr, bits) = text.trim().split_once('/').unwrap_or((text.trim(), ""));
    let ip: IpAddr = addr.parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let bits: u8 = if bits.is_empty() {
        max
    } else {
        bits.parse().ok().filter(|b| *b <= max)?
    };
    let masked = match ip {
        IpAddr::V4(v4) => {
            let mask = if bits == 0 {
                0
            } else {
                u32::MAX << (32 - u32::from(bits))
            };
            IpAddr::V4((u32::from(v4) & mask).into())
        }
        IpAddr::V6(v6) => {
            let mask = if bits == 0 {
                0
            } else {
                u128::MAX << (128 - u32::from(bits))
            };
            IpAddr::V6((u128::from(v6) & mask).into())
        }
    };
    Some((masked, bits))
}

/// `RouteDns::ToJson`.
fn route_dns_json(d: &RouteDns) -> String {
    serde_json::json!({
        "remote_dns": d.remote_dns,
        "remote_dns_disable_ipv6": d.remote_dns_disable_ipv6,
        "direct_dns": d.direct_dns,
        "direct_dns_disable_ipv6": d.direct_dns_disable_ipv6,
        "dns_final_out": d.dns_final_out,
        "enable_dns_routing": d.enable_dns_routing,
        "fake_dns": d.fake_dns,
        "fakeip_disable_ipv6": d.fakeip_disable_ipv6,
    })
    .to_string()
}

/// `QJsonArray2QListString`: a JSON array's items as strings (non-strings read as ""); anything else is empty.
fn parse_string_list(json: &str) -> Vec<String> {
    match serde_json::from_str::<Value>(json) {
        Ok(Value::Array(items)) => items
            .iter()
            .map(|v| v.as_str().unwrap_or_default().to_owned())
            .collect(),
        _ => Vec::new(),
    }
}

fn list_json(list: &[String]) -> String {
    serde_json::to_string(list).expect("strings serialize")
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
    #[test]
    fn tab_order_and_scroll() {
        let mut db = super::Database::open_in_memory().unwrap();
        let ids: Vec<i64> = db.groups().unwrap().iter().map(|g| g.id).collect();
        let a = db.add_group("A", "").unwrap();
        let b = db.add_group("B", "").unwrap();
        let mut order = vec![b, 999];
        order.extend(&ids);
        order.push(a);
        db.set_groups_tab_order(&order).unwrap();
        let shown: Vec<i64> = db.groups().unwrap().iter().map(|g| g.id).collect();
        let mut want = vec![b];
        want.extend(&ids);
        want.push(a);
        assert_eq!(shown, want);
        assert_eq!(db.scroll_last_profile(a).unwrap(), -1);
        db.set_scroll_last_profile(a, 17).unwrap();
        assert_eq!(db.scroll_last_profile(a).unwrap(), 17);
        assert_eq!(db.scroll_last_profile(999).unwrap(), -1);
    }

    #[test]
    fn country_verdicts_round_trip() {
        let mut db = super::Database::open_in_memory().unwrap();
        let g = db.add_group("G", "").unwrap();
        assert!(db.country_verdicts(g).unwrap().is_empty());
        let mut v = std::collections::HashMap::new();
        v.insert(vec![0xfb, 0xff, 1], "DE".to_owned());
        v.insert(b"key".to_vec(), "US".to_owned());
        db.set_country_verdicts(g, &v).unwrap();
        assert_eq!(db.country_verdicts(g).unwrap(), v);
        // As 1.4.5 writes it: base64 keys, sorted, compact.
        let json: String = db
            .conn
            .query_row(
                "SELECT verdicts_json FROM sub_country_verdicts WHERE gid = ?",
                [g],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(json, r#"{"+/8B":"DE","a2V5":"US"}"#);
        db.delete_group(g).unwrap();
        assert!(db.country_verdicts(g).unwrap().is_empty());
        db.set_country_verdicts(g, &std::collections::HashMap::new())
            .unwrap();
    }

    #[test]
    fn group_columns_default_and_update() {
        let db = super::Database::open_in_memory().unwrap();
        let g = db.add_group("G", "").unwrap();
        assert_eq!(db.group_columns(g).unwrap(), Some((true, 0x4F)));
        db.set_visible_columns(g, 0x5F).unwrap();
        assert_eq!(db.group_columns(g).unwrap(), Some((true, 0x5F)));
        assert_eq!(db.group_columns(g + 1000).unwrap(), None);
        db.set_show_services(g, false).unwrap();
        assert_eq!(db.group_columns(g).unwrap(), Some((false, 0x5F)));
        assert_eq!(db.column_widths(g).unwrap(), "");
        db.set_column_widths(g, &[90, 200, 0, 0, 0, 0, 100])
            .unwrap();
        assert_eq!(db.column_widths(g).unwrap(), "[90,200,0,0,0,0,100]");
        db.set_column_widths(g, &[]).unwrap();
        assert_eq!(db.column_widths(g).unwrap(), "[]");
    }

    #[test]
    fn moves_profiles_between_groups() {
        let mut db = super::Database::open_in_memory().unwrap();
        let a = db.add_group("A", "").unwrap();
        let b = db.add_group("B", "").unwrap();
        let mut ps: Vec<_> = (0..3)
            .map(|i| {
                throne_model::Profile::new(
                    a,
                    throne_model::parse_link(&format!("socks5://h{i}:1080")).unwrap(),
                )
            })
            .collect();
        let ids = db.add_profiles(a, &mut ps).unwrap();
        let mut ga = db.group(a).unwrap().unwrap();
        ga.pinned = vec![ids[1]];
        ga.custom_order = ids.clone();
        db.save_group_order(&ga).unwrap();
        // One already there, one twice: moved once each.
        let (moved, sources) = db.move_profiles(&[ids[1], ids[2], ids[1]], b).unwrap();
        assert_eq!(moved, [ids[1], ids[2]]);
        assert_eq!(sources, [(a, vec![ids[1], ids[2]])]);
        let ga = db.group(a).unwrap().unwrap();
        assert_eq!(
            (
                ga.profile_order.as_slice(),
                ga.pinned.as_slice(),
                ga.custom_order.as_slice()
            ),
            (&[ids[0]][..], &[][..], &[ids[0]][..])
        );
        assert_eq!(
            db.group(b).unwrap().unwrap().profile_order,
            [ids[1], ids[2]]
        );
        assert_eq!(db.profile(ids[2]).unwrap().unwrap().gid, b);
        assert_eq!(db.move_profiles(&[ids[2]], b).unwrap().0, Vec::<i64>::new());
        assert!(db.move_profiles(&[ids[0]], b + 99).is_err());
    }

    #[test]
    fn deletes_clear_hop_references() {
        let dir = std::env::temp_dir().join(format!("throne-hop-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut db = super::Database::open(&dir.join("t.db")).unwrap();
        let a = db.add_group("A", "").unwrap();
        let b = db.add_group("B", "").unwrap();
        let mut p = throne_model::Profile::new(
            a,
            throne_model::links::parse_link("socks5://1.2.3.4:1080#x").unwrap(),
        );
        db.add_profile(&mut p).unwrap();
        db.set_group_routing(b, -1, p.id, p.id).unwrap();
        db.delete_group(a).unwrap();
        let g = db.group(b).unwrap().unwrap();
        assert_eq!((g.front_proxy_id, g.landing_proxy_id), (-1, -1));
        assert_eq!(
            db.take_hop_log(),
            [
                "[Groups] B: front proxy removed (its profile was deleted)",
                "[Groups] B: landing proxy removed (its profile was deleted)"
            ]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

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
    fn fresh_db_has_default_route_profile() {
        let db = Database::open_in_memory().unwrap();
        assert_eq!(db.route_profile_ids().unwrap(), vec![1]);
        let r = db.route_profile(1).unwrap().unwrap();
        assert_eq!(
            (
                r.name.as_str(),
                r.default_outbound_id,
                r.is_raw,
                r.rules.len()
            ),
            ("Default", -1, false, 0)
        );
        assert!(r.dns.is_none());
        let mut custom = RouteProfile::default_chain();
        custom.name = "Own DNS".into();
        custom.dns = Some(RouteDns {
            direct_dns: "1.1.1.1".into(),
            ..RouteDns::default()
        });
        let id = db.add_route_profile(&custom).unwrap();
        assert_eq!(
            db.route_profile(id)
                .unwrap()
                .unwrap()
                .dns
                .unwrap()
                .direct_dns,
            "1.1.1.1"
        );
    }

    #[test]
    fn private_range_migration_runs_once() {
        let dir = std::env::temp_dir().join(format!("throne-db-mig-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("m.db");
        let _ = std::fs::remove_file(&path);
        {
            let c = Connection::open(&path).unwrap();
            c.execute_batch("CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                INSERT INTO settings VALUES ('vpn_private_ranges', '[\"10.0.0.0/8\",\"fe80::1/10\"]');").unwrap();
        }
        let db = Database::open(&path).unwrap();
        assert_eq!(
            db.setting("vpn_private_ranges").unwrap().unwrap(),
            r#"["10.0.0.0/8","fe80::1/10","fc00::/7","ff00::/8"]"#
        );
        db.set_setting("vpn_private_ranges", r#"["10.0.0.0/8"]"#)
            .unwrap();
        drop(db);
        let db = Database::open(&path).unwrap();
        assert_eq!(
            db.setting("vpn_private_ranges").unwrap().unwrap(),
            r#"["10.0.0.0/8"]"#,
            "marked: not applied twice"
        );
        drop(db);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn route_rules_round_trip() {
        let db = Database::open_in_memory().unwrap();
        let mut route = RouteProfile::default_chain();
        route.rules = vec![
            RouteRule {
                name: "cn".into(),
                domain_suffix: vec!["cn".into()],
                rule_set: vec!["geosite-cn".into()],
                ..RouteRule::default()
            },
            RouteRule {
                kind: rule_type::ENDPOINT_PREFERRED_BY,
                disabled: true,
                outbound_id: 7,
                ..RouteRule::default()
            },
            RouteRule {
                action: "reject".into(),
                reject_method: "drop".into(),
                port: vec!["443".into()],
                invert: true,
                disabled: true,
                ..RouteRule::default()
            },
        ];
        let id = db.add_route_profile(&route).unwrap();
        let loaded = db.route_profile(id).unwrap().unwrap();
        assert_eq!(loaded.rules[0], route.rules[0]);
        assert!(
            !loaded.rules[1].disabled,
            "endpoint rules cannot be disabled"
        );
        assert_eq!(loaded.rules[2], route.rules[2]);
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
