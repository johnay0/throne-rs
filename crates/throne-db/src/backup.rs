//! Selective snapshots and restores (`Database::backupSelective` / `restoreSelective`): a backup copies the
//! whole database and empties the parts left out; a restore copies the chosen parts' tables back over
//! the live ones, column by column, keeping this host's settings and the ids that must still resolve.

use std::collections::HashSet;
use std::path::Path;

use rusqlite::{Connection, OptionalExtension, params_from_iter};

use crate::Result;

/// `BackupParts`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Parts {
    pub profiles: bool,
    pub routes: bool,
    pub settings: bool,
    pub otp: bool,
    pub ip_lists: bool,
    pub icons: bool,
}

impl Parts {
    pub fn every() -> Self {
        Self {
            profiles: true,
            routes: true,
            settings: true,
            otp: true,
            ip_lists: true,
            icons: true,
        }
    }

    pub fn any(&self) -> bool {
        self.any_db() || self.icons
    }

    pub fn any_db(&self) -> bool {
        self.profiles || self.routes || self.settings || self.otp || self.ip_lists
    }

    /// `PartNames`.
    pub fn names(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        for (on, name) in [
            (self.profiles, "profiles"),
            (self.routes, "routes"),
            (self.settings, "settings"),
            (self.otp, "otp"),
            (self.ip_lists, "ip_lists"),
            (self.icons, "icons"),
        ] {
            if on {
                out.push(name);
            }
        }
        out
    }

    /// `PartsFromNames`: `Err(name)` for an unknown one.
    pub fn from_names<S: AsRef<str>>(names: &[S]) -> std::result::Result<Self, String> {
        let mut p = Self::default();
        for n in names {
            match n.as_ref() {
                "profiles" => p.profiles = true,
                "routes" => p.routes = true,
                "settings" => p.settings = true,
                "otp" => p.otp = true,
                "ip_lists" => p.ip_lists = true,
                "icons" => p.icons = true,
                other => return Err(other.to_owned()),
            }
        }
        Ok(p)
    }
}

const PROFILE_TABLES: &[&str] = &["profiles", "groups_order", "groups"];
const ROUTE_TABLES: &[&str] = &["route_rules", "route_profiles"];
const SETTINGS_TABLES: &[&str] = &["settings", "markers"];
const OTP_TABLES: &[&str] = &["otp_profiles"];
const IP_LIST_TABLES: &[&str] = &["ip_list_entries", "ip_scans", "ip_lists"];

fn quote(ident: &str) -> String {
    format!("\"{}\"", ident.replace('"', "\"\""))
}

fn table_exists(c: &Connection, schema: &str, table: &str) -> Result<bool> {
    Ok(c.query_row(
        &format!("SELECT 1 FROM {schema}.sqlite_master WHERE type = 'table' AND name = ?"),
        [table],
        |_| Ok(()),
    )
    .optional()?
    .is_some())
}

fn columns(c: &Connection, schema: &str, table: &str) -> Result<Vec<String>> {
    let mut stmt = c.prepare(&format!("PRAGMA {schema}.table_info({})", quote(table)))?;
    Ok(stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<std::result::Result<_, _>>()?)
}

/// `backupSelective`: a full snapshot of `src` at `dest`, with the parts left out emptied and the
/// excluded settings removed; freed pages are zeroed.
pub fn snapshot(src: &Path, dest: &Path, parts: Parts, excluded_settings: &[&str]) -> Result<()> {
    let _ = std::fs::remove_file(dest);
    {
        let c = Connection::open(src)?;
        c.busy_timeout(std::time::Duration::from_secs(10))?;
        c.execute("VACUUM INTO ?", [dest.to_string_lossy()])?;
    }
    let d = Connection::open(dest)?;
    d.execute_batch("PRAGMA secure_delete = ON")?;
    let wipe = |tables: &[&str]| -> Result<()> {
        for t in tables {
            if table_exists(&d, "main", t)? {
                d.execute(&format!("DELETE FROM {}", quote(t)), [])?;
            }
        }
        Ok(())
    };
    if !parts.profiles {
        wipe(PROFILE_TABLES)?;
    }
    if !parts.routes {
        wipe(ROUTE_TABLES)?;
    }
    if !parts.settings {
        wipe(SETTINGS_TABLES)?;
    }
    if !parts.otp {
        wipe(OTP_TABLES)?;
    }
    if !parts.ip_lists {
        wipe(IP_LIST_TABLES)?;
    }
    if parts.settings && !excluded_settings.is_empty() && table_exists(&d, "main", "settings")? {
        let marks = vec!["?"; excluded_settings.len()].join(",");
        d.execute(
            &format!("DELETE FROM settings WHERE \"key\" IN ({marks})"),
            params_from_iter(excluded_settings.iter()),
        )?;
    }
    let _ = d.execute_batch("VACUUM");
    Ok(())
}

/// `CheckDatabase`: `PRAGMA quick_check`; the problems, or `None` when the file is sound.
pub fn check(path: &Path) -> Option<String> {
    let run = || -> Result<Vec<String>> {
        let c = Connection::open(path)?;
        let mut stmt = c.prepare("PRAGMA quick_check")?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .take(3)
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    };
    match run() {
        Ok(rows) if rows == ["ok"] => None,
        Ok(rows) if rows.is_empty() => Some("the integrity check returned nothing".into()),
        Ok(rows) => Some(rows.join("; ")),
        Err(e) => Some(e.to_string()),
    }
}

/// `copyTable`: the backup's rows in place of this table's, over the columns both have; rules carrying a
/// column this build lacks (set to a real value) are skipped and counted.
fn copy_table(c: &Connection, table: &str, keep_keys: &[String]) -> Result<i64> {
    if !table_exists(c, "main", table)? || !table_exists(c, "bak", table)? {
        return Ok(0);
    }
    let main_cols = columns(c, "main", table)?;
    let bak_cols = columns(c, "bak", table)?;
    let main_set: HashSet<&String> = main_cols.iter().collect();
    let bak_set: HashSet<&String> = bak_cols.iter().collect();
    let mut keep_row = String::new();
    if table == "route_rules" {
        for col in bak_cols.iter().filter(|c| !main_set.contains(c)) {
            if !keep_row.is_empty() {
                keep_row += " AND ";
            }
            let q = quote(col);
            keep_row += &format!("({q} IS NULL OR {q} IN ('', '[]', 0, '0'))");
        }
    }
    let skipped: i64 = if keep_row.is_empty() {
        0
    } else {
        c.query_row(
            &format!(
                "SELECT COUNT(*) FROM bak.{} WHERE NOT ({keep_row})",
                quote(table)
            ),
            [],
            |r| r.get(0),
        )?
    };
    let mut col_list = Vec::new();
    let mut select_list = Vec::new();
    for col in main_cols.iter().filter(|c| bak_set.contains(c)) {
        col_list.push(quote(col));
        // RoutesRepo numbers each profile's rules 0..n-1; the skipped rows leave gaps to close.
        if skipped > 0 && col == "rule_order" {
            select_list.push(
                "ROW_NUMBER() OVER (PARTITION BY \"route_profile_id\" ORDER BY \"rule_order\") - 1"
                    .to_owned(),
            );
        } else {
            select_list.push(quote(col));
        }
    }
    if col_list.is_empty() {
        return Ok(0);
    }
    let keep_filter = if keep_keys.is_empty() {
        String::new()
    } else {
        format!("\"key\" NOT IN ({})", vec!["?"; keep_keys.len()].join(","))
    };
    let mut wheres = Vec::new();
    if !keep_row.is_empty() {
        wheres.push(format!("({keep_row})"));
    }
    if !keep_filter.is_empty() {
        wheres.push(keep_filter.clone());
    }
    let wipe_sql = format!(
        "DELETE FROM main.{}{}",
        quote(table),
        if keep_filter.is_empty() {
            String::new()
        } else {
            format!(" WHERE {keep_filter}")
        }
    );
    c.execute(&wipe_sql, params_from_iter(keep_keys.iter()))?;
    let copy_sql = format!(
        "INSERT INTO main.{t} ({cols}) SELECT {sel} FROM bak.{t}{w}",
        t = quote(table),
        cols = col_list.join(","),
        sel = select_list.join(","),
        w = if wheres.is_empty() {
            String::new()
        } else {
            format!(" WHERE {}", wheres.join(" AND "))
        }
    );
    c.execute(&copy_sql, params_from_iter(keep_keys.iter()))?;
    Ok(skipped)
}

fn setting_id(c: &Connection, key: &str) -> Result<Option<i64>> {
    Ok(c.query_row(
        "SELECT value FROM main.settings WHERE key = ?",
        [key],
        |r| r.get::<_, String>(0),
    )
    .optional()?
    .map(|v| v.trim().parse::<i32>().map_or(0, i64::from)))
}

fn set_setting_id(c: &Connection, key: &str, id: i64) -> Result<()> {
    c.execute(
        "INSERT INTO main.settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        rusqlite::params![key, id.to_string()],
    )?;
    Ok(())
}

fn id_exists(c: &Connection, table: &str, id: i64) -> Result<bool> {
    Ok(c.query_row(
        &format!("SELECT 1 FROM main.{} WHERE id = ?", quote(table)),
        [id],
        |_| Ok(()),
    )
    .optional()?
    .is_some())
}

fn first_id(c: &Connection, sql: &str) -> Result<Option<i64>> {
    Ok(c.query_row(sql, [], |r| r.get::<_, Option<i64>>(0))
        .optional()?
        .flatten())
}

fn column_exists(c: &Connection, schema: &str, table: &str, col: &str) -> Result<bool> {
    Ok(table_exists(c, schema, table)? && columns(c, schema, table)?.iter().any(|x| x == col))
}

/// `restoreSelective`: the chosen parts of the database at `src` in place of this one's; returns how many
/// routing rules were skipped.
pub fn restore(
    db_path: &Path,
    src: &Path,
    parts: Parts,
    preserved_settings: &[String],
) -> Result<i64> {
    if !parts.any_db() {
        return Ok(0);
    }
    let c = Connection::open(db_path)?;
    c.busy_timeout(std::time::Duration::from_secs(10))?;
    c.execute("ATTACH DATABASE ? AS bak", [src.to_string_lossy()])?;
    c.execute_batch("PRAGMA foreign_keys = OFF; BEGIN IMMEDIATE")?;
    let result = (|| -> Result<i64> {
        let replaces = |part: bool, table: &str| -> Result<bool> {
            Ok(part && table_exists(&c, "main", table)? && table_exists(&c, "bak", table)?)
        };
        let profiles_replaced = replaces(parts.profiles, "profiles")?;
        let groups_replaced = replaces(parts.profiles, "groups")?;
        let routes_replaced = replaces(parts.routes, "route_profiles")?;
        let settings_replaced = replaces(parts.settings, "settings")?;
        // An id whose table stays this host's keeps this host's value.
        let mut keep: Vec<String> = preserved_settings.to_vec();
        for (replaced, key) in [
            (profiles_replaced, "remember_id"),
            (groups_replaced, "current_group"),
            (routes_replaced, "current_route_id"),
        ] {
            if !replaced && !keep.iter().any(|k| k == key) {
                keep.push(key.to_owned());
            }
        }
        let mut skipped = 0;
        if parts.profiles {
            for t in PROFILE_TABLES {
                copy_table(&c, t, &[])?;
            }
        }
        if parts.routes {
            for t in ROUTE_TABLES {
                skipped += copy_table(&c, t, &[])?;
            }
        }
        if parts.settings {
            for t in SETTINGS_TABLES {
                copy_table(&c, t, if *t == "settings" { &keep } else { &[] })?;
            }
            // Settings saved before the markers table existed have been through no migration yet.
            if !table_exists(&c, "bak", "markers")? && table_exists(&c, "main", "markers")? {
                c.execute("DELETE FROM main.markers", [])?;
            }
        }
        if parts.otp {
            for t in OTP_TABLES {
                copy_table(&c, t, &[])?;
            }
        }
        if parts.ip_lists {
            for t in IP_LIST_TABLES {
                copy_table(&c, t, &[])?;
            }
        }
        // A settings id must resolve.
        if table_exists(&c, "main", "settings")? {
            let kept_here = |key: &str| !settings_replaced || keep.iter().any(|k| k == key);
            if let Some(id) = setting_id(&c, "remember_id")?
                && id >= 0
                && ((profiles_replaced && kept_here("remember_id"))
                    || !id_exists(&c, "profiles", id)?)
            {
                set_setting_id(&c, "remember_id", -1)?;
            }
            let current_group = setting_id(&c, "current_group")?;
            let group_stale = groups_replaced && kept_here("current_group");
            if current_group.is_none()
                || group_stale
                || !id_exists(&c, "groups", current_group.unwrap_or(-1))?
            {
                let mut first = if table_exists(&c, "main", "groups_order")? {
                    first_id(
                        &c,
                        "SELECT o.group_id FROM main.groups_order o JOIN main.groups g ON g.id = o.group_id ORDER BY o.display_order LIMIT 1",
                    )?
                } else {
                    None
                };
                if first.is_none() {
                    first = first_id(&c, "SELECT MIN(id) FROM main.groups")?;
                }
                if let Some(f) = first
                    && Some(f) != current_group
                {
                    set_setting_id(&c, "current_group", f)?;
                }
            }
            let current_route = setting_id(&c, "current_route_id")?;
            let route_stale = routes_replaced && kept_here("current_route_id");
            if current_route.is_none()
                || route_stale
                || !id_exists(&c, "route_profiles", current_route.unwrap_or(-1))?
            {
                let lowest = first_id(&c, "SELECT MIN(id) FROM main.route_profiles")?;
                if let Some(l) = lowest
                    && Some(l) != current_route
                {
                    set_setting_id(&c, "current_route_id", l)?;
                }
            }
        }
        // Group route overrides and route source groups point across the two parts.
        if groups_replaced != routes_replaced {
            if column_exists(&c, "main", "groups", "route_id")? {
                c.execute("UPDATE main.groups SET route_id = -1", [])?;
            }
            if column_exists(&c, "main", "route_profiles", "source_gid")? {
                c.execute("UPDATE main.route_profiles SET source_gid = -1", [])?;
            }
        }
        // Keep the id counters ahead of the restored rows.
        if (parts.profiles || parts.routes) && table_exists(&c, "main", "entity_ids")? {
            let bak = table_exists(&c, "bak", "entity_ids")?;
            let from_bak = |col: &str| {
                if bak {
                    format!(",(SELECT COALESCE(MAX({col}),0) FROM bak.entity_ids)")
                } else {
                    String::new()
                }
            };
            c.execute(
                &format!(
                    "UPDATE entity_ids SET \
                     profile_last_id = MAX(profile_last_id,(SELECT COALESCE(MAX(id),0) FROM profiles){}), \
                     group_last_id = MAX(group_last_id,(SELECT COALESCE(MAX(id),0) FROM groups){}), \
                     route_profile_last_id = MAX(route_profile_last_id,(SELECT COALESCE(MAX(id),0) FROM route_profiles){})",
                    from_bak("profile_last_id"),
                    from_bak("group_last_id"),
                    from_bak("route_profile_last_id")
                ),
                [],
            )?;
        }
        for (part, col, table) in [
            (parts.otp, "otp_profile_last_id", "otp_profiles"),
            (parts.ip_lists, "ip_list_last_id", "ip_lists"),
            (parts.ip_lists, "ip_scan_last_id", "ip_scans"),
        ] {
            if part
                && column_exists(&c, "main", "entity_ids", col)?
                && table_exists(&c, "main", table)?
            {
                let bak = if column_exists(&c, "bak", "entity_ids", col)? {
                    format!(",(SELECT COALESCE(MAX({col}),0) FROM bak.entity_ids)")
                } else {
                    String::new()
                };
                c.execute(
                    &format!(
                        "UPDATE entity_ids SET {col} = MAX({col},(SELECT COALESCE(MAX(id),0) FROM {table}){bak})"
                    ),
                    [],
                )?;
            }
        }
        Ok(skipped)
    })();
    match result {
        Ok(skipped) => {
            c.execute_batch("COMMIT; PRAGMA foreign_keys = ON; DETACH DATABASE bak")?;
            Ok(skipped)
        }
        Err(e) => {
            let _ = c.execute_batch("ROLLBACK");
            let _ = c.execute_batch("PRAGMA foreign_keys = ON; DETACH DATABASE bak");
            Err(e)
        }
    }
}
