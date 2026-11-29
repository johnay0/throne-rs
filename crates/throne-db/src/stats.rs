//! `throne_stats.db` (`src/database/TrafficStatsRepo.cpp`): traffic per profile in minute buckets, rolled up
//! into hours after 48 h, with each profile's name and address kept for when it is gone.

use rusqlite::{Connection, params};
use std::path::Path;

use crate::Result;

/// Minute buckets older than this become hour buckets (`kMinuteWindowSecs`).
pub const MINUTE_WINDOW_SECS: i64 = 48 * 3600;

pub struct StatsDb {
    conn: Connection,
}

/// `ConfigUsage`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Usage {
    pub profile_id: i64,
    pub up: i64,
    pub down: i64,
}

pub fn align_minute(secs: i64) -> i64 {
    secs.div_euclid(60) * 60
}

impl StatsDb {
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path)?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS config_traffic_minute (
                bucket_start INTEGER NOT NULL, profile_id INTEGER NOT NULL,
                up INTEGER NOT NULL DEFAULT 0, down INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (bucket_start, profile_id));
             CREATE TABLE IF NOT EXISTS config_traffic_hour (
                bucket_start INTEGER NOT NULL, profile_id INTEGER NOT NULL,
                up INTEGER NOT NULL DEFAULT 0, down INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (bucket_start, profile_id));
             CREATE TABLE IF NOT EXISTS app_traffic_minute (
                bucket_start INTEGER NOT NULL, process_name TEXT NOT NULL,
                up INTEGER NOT NULL DEFAULT 0, down INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (bucket_start, process_name));
             CREATE TABLE IF NOT EXISTS app_traffic_hour (
                bucket_start INTEGER NOT NULL, process_name TEXT NOT NULL,
                up INTEGER NOT NULL DEFAULT 0, down INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (bucket_start, process_name));
             CREATE TABLE IF NOT EXISTS config_meta (
                profile_id INTEGER PRIMARY KEY, name TEXT, group_name TEXT, type TEXT,
                server_address TEXT, first_seen INTEGER NOT NULL DEFAULT 0, last_seen INTEGER NOT NULL DEFAULT 0);
             CREATE TABLE IF NOT EXISTS app_meta (
                process_name TEXT PRIMARY KEY, last_path TEXT,
                first_seen INTEGER NOT NULL DEFAULT 0, last_seen INTEGER NOT NULL DEFAULT 0);",
        )?;
        Ok(Self { conn })
    }

    /// `UpsertConfigMinuteBatch`.
    pub fn add_config_minute(&mut self, bucket: i64, rows: &[(i64, i64, i64)]) -> Result<()> {
        let tx = self.conn.transaction()?;
        for (id, up, down) in rows {
            if *up == 0 && *down == 0 {
                continue;
            }
            tx.execute(
                "INSERT INTO config_traffic_minute (bucket_start, profile_id, up, down) VALUES (?, ?, ?, ?)
                 ON CONFLICT(bucket_start, profile_id) DO UPDATE SET up = up + excluded.up, down = down + excluded.down",
                params![bucket, id, up, down],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// `UpsertAppMinuteBatch` for one process name.
    pub fn add_app_minute(&self, bucket: i64, process: &str, up: i64, down: i64) -> Result<()> {
        if up == 0 && down == 0 {
            return Ok(());
        }
        self.conn.execute(
            "INSERT INTO app_traffic_minute (bucket_start, process_name, up, down) VALUES (?, ?, ?, ?)
             ON CONFLICT(bucket_start, process_name) DO UPDATE SET up = up + excluded.up, down = down + excluded.down",
            params![bucket, process, up, down],
        )?;
        Ok(())
    }

    /// `UpsertAppMeta`.
    pub fn upsert_app_meta(&self, process: &str, path: &str, now: i64) -> Result<()> {
        self.conn.execute(
            "INSERT INTO app_meta (process_name, last_path, first_seen, last_seen) VALUES (?, ?, ?, ?)
             ON CONFLICT(process_name) DO UPDATE SET last_path = excluded.last_path, last_seen = excluded.last_seen",
            params![process, path, now, now],
        )?;
        Ok(())
    }

    /// `UpsertConfigMeta`: the first sighting is kept, the rest refreshed.
    pub fn upsert_config_meta(
        &self,
        profile_id: i64,
        name: &str,
        group_name: &str,
        kind: &str,
        server_address: &str,
        now: i64,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO config_meta (profile_id, name, group_name, type, server_address, first_seen, last_seen)
             VALUES (?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(profile_id) DO UPDATE SET name = excluded.name, group_name = excluded.group_name,
               type = excluded.type, server_address = excluded.server_address, last_seen = excluded.last_seen",
            params![profile_id, name, group_name, kind, server_address, now, now],
        )?;
        Ok(())
    }

    /// `RollupMinuteToHour`.
    pub fn rollup_minute_to_hour(&mut self, older_than: i64) -> Result<()> {
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO config_traffic_hour (bucket_start, profile_id, up, down)
             SELECT (bucket_start / 3600) * 3600, profile_id, SUM(up), SUM(down)
             FROM config_traffic_minute WHERE bucket_start < ?
             GROUP BY (bucket_start / 3600) * 3600, profile_id
             ON CONFLICT(bucket_start, profile_id) DO UPDATE SET up = up + excluded.up, down = down + excluded.down",
            [older_than],
        )?;
        tx.execute(
            "DELETE FROM config_traffic_minute WHERE bucket_start < ?",
            [older_than],
        )?;
        tx.execute(
            "INSERT INTO app_traffic_hour (bucket_start, process_name, up, down)
             SELECT (bucket_start / 3600) * 3600, process_name, SUM(up), SUM(down)
             FROM app_traffic_minute WHERE bucket_start < ?
             GROUP BY (bucket_start / 3600) * 3600, process_name
             ON CONFLICT(bucket_start, process_name) DO UPDATE SET up = up + excluded.up, down = down + excluded.down",
            [older_than],
        )?;
        tx.execute(
            "DELETE FROM app_traffic_minute WHERE bucket_start < ?",
            [older_than],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// `PruneHour`.
    pub fn prune_hour(&self, older_than: i64) -> Result<()> {
        self.conn.execute(
            "DELETE FROM config_traffic_hour WHERE bucket_start < ?",
            [older_than],
        )?;
        self.conn.execute(
            "DELETE FROM app_traffic_hour WHERE bucket_start < ?",
            [older_than],
        )?;
        Ok(())
    }

    /// `QueryConfigUsage`: per profile, minute and hour buckets in [from, to).
    pub fn config_usage(&self, from: i64, to: i64) -> Result<Vec<Usage>> {
        let mut stmt = self.conn.prepare(
            "SELECT profile_id, SUM(u), SUM(d) FROM (
               SELECT profile_id, up AS u, down AS d FROM config_traffic_minute WHERE bucket_start >= ? AND bucket_start < ?
               UNION ALL
               SELECT profile_id, up AS u, down AS d FROM config_traffic_hour WHERE bucket_start >= ? AND bucket_start < ?
             ) GROUP BY profile_id",
        )?;
        Ok(stmt
            .query_map(params![from, to, from, to], |r| {
                Ok(Usage {
                    profile_id: r.get(0)?,
                    up: r.get(1)?,
                    down: r.get(2)?,
                })
            })?
            .collect::<std::result::Result<_, _>>()?)
    }

    /// `QueryAppUsage`: per process name.
    pub fn app_usage(&self, from: i64, to: i64) -> Result<Vec<(String, i64, i64)>> {
        let mut stmt = self.conn.prepare(
            "SELECT process_name, SUM(u), SUM(d) FROM (
               SELECT process_name, up AS u, down AS d FROM app_traffic_minute WHERE bucket_start >= ? AND bucket_start < ?
               UNION ALL
               SELECT process_name, up AS u, down AS d FROM app_traffic_hour WHERE bucket_start >= ? AND bucket_start < ?
             ) GROUP BY process_name",
        )?;
        Ok(stmt
            .query_map(params![from, to, from, to], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })?
            .collect::<std::result::Result<_, _>>()?)
    }

    /// `RunMaintenance` on the statistics file.
    pub fn run_maintenance(&self) -> Vec<String> {
        crate::maintenance::run(&self.conn)
    }

    /// `GetAllConfigMeta`: profile id → name.
    pub fn config_names(&self) -> Result<std::collections::HashMap<i64, String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT profile_id, COALESCE(name, '') FROM config_meta")?;
        Ok(stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<std::result::Result<_, _>>()?)
    }

    /// `GetAllConfigMeta`: profile id → (name, group name), as recorded while the profile ran.
    pub fn config_meta(&self) -> Result<std::collections::HashMap<i64, (String, String)>> {
        let mut stmt = self.conn.prepare(
            "SELECT profile_id, COALESCE(name, ''), COALESCE(group_name, '') FROM config_meta",
        )?;
        Ok(stmt
            .query_map([], |r| Ok((r.get(0)?, (r.get(1)?, r.get(2)?))))?
            .collect::<std::result::Result<_, _>>()?)
    }

    /// `QueryConfigSeries` / `QueryAppSeries`: (bucket start, up, down) per `bucket_secs` bucket, aligned to the
    /// local calendar by `utc_offset_secs` (east of UTC); empty buckets are left out.
    pub fn series(
        &self,
        apps: bool,
        from: i64,
        to: i64,
        bucket_secs: i64,
        utc_offset_secs: i64,
    ) -> Result<Vec<(i64, i64, i64)>> {
        if bucket_secs <= 0 {
            return Ok(Vec::new());
        }
        // `bucketExpr`: internal numbers, safe to inline; the parens keep a negative offset valid.
        let bkt = format!(
            "((bucket_start + ({utc_offset_secs})) / {bucket_secs}) * {bucket_secs} - ({utc_offset_secs})"
        );
        let table = if apps {
            "app_traffic"
        } else {
            "config_traffic"
        };
        let sql = format!(
            "SELECT {bkt} AS bkt, SUM(u), SUM(d) FROM (\
               SELECT bucket_start, up AS u, down AS d FROM {table}_minute \
                 WHERE bucket_start >= ?1 AND bucket_start < ?2 \
               UNION ALL \
               SELECT bucket_start, up AS u, down AS d FROM {table}_hour \
                 WHERE bucket_start >= ?1 AND bucket_start < ?2 \
             ) GROUP BY bkt ORDER BY bkt"
        );
        let mut stmt = self.conn.prepare(&sql)?;
        Ok(stmt
            .query_map(params![from, to], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<std::result::Result<_, _>>()?)
    }

    /// `TrafficStatsRepo::GetAllAppMeta` for the process picker: name, last path and when it was last seen.
    pub fn app_meta_seen(&self) -> Result<Vec<(String, String, i64)>> {
        let mut stmt = self.conn.prepare(
            "SELECT process_name, COALESCE(last_path, ''), COALESCE(last_seen, 0) FROM app_meta",
        )?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// `TrafficStatsRepo::GetAllAppMeta`: each program's name and the last path it ran from.
    pub fn app_meta(&self) -> Result<Vec<(String, String)>> {
        let mut stmt = self
            .conn
            .prepare("SELECT process_name, COALESCE(last_path, '') FROM app_meta")?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minutes_hours_and_usage() {
        let path =
            std::env::temp_dir().join(format!("throne-stats-test-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let mut db = StatsDb::open(&path).unwrap();
        db.add_config_minute(120, &[(1, 10, 100), (2, 0, 0)])
            .unwrap();
        db.add_config_minute(120, &[(1, 5, 50)]).unwrap();
        db.add_config_minute(7200, &[(1, 1, 1)]).unwrap();
        assert_eq!(
            db.config_usage(0, 10_000).unwrap(),
            [Usage {
                profile_id: 1,
                up: 16,
                down: 151
            }]
        );
        db.rollup_minute_to_hour(3600).unwrap();
        assert_eq!(db.config_usage(0, 3600).unwrap()[0].up, 15);
        db.prune_hour(1).unwrap();
        assert_eq!(db.config_usage(0, 3600).unwrap(), []);
        db.upsert_config_meta(1, "a", "g", "socks", "h:1", 5)
            .unwrap();
        db.upsert_config_meta(1, "b", "g", "socks", "h:1", 9)
            .unwrap();
        assert_eq!(db.config_names().unwrap()[&1], "b");
        assert_eq!(
            db.config_meta().unwrap()[&1],
            ("b".to_owned(), "g".to_owned())
        );
        // Hour buckets of 3600 shifted to UTC+1: 7200 and 7260 fall in the bucket starting 7200.
        db.add_config_minute(7260, &[(2, 3, 4)]).unwrap();
        db.add_app_minute(7200, "curl", 2, 2).unwrap();
        assert_eq!(
            db.series(false, 0, 10_000, 3600, 3600).unwrap(),
            [(7200, 4, 5)]
        );
        assert_eq!(db.series(true, 0, 10_000, 86400, 0).unwrap(), [(0, 2, 2)]);
        assert_eq!(align_minute(125), 120);
        drop(db);
        let _ = std::fs::remove_file(&path);
    }
}
