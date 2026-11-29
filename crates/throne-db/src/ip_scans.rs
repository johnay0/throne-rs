//! Saved IP scans as Throne 1.4.5 keeps them (`src/database/IpScansRepo.cpp`), the scan migrations of
//! `DatabaseManager::applyMigrations`, and the result-list helpers of `ScanWorker.cpp` (`EnsureScanResultList`,
//! `ReplacePending`).

use rusqlite::{OptionalExtension, params};
use throne_model::scanner::scan::result_list_name;
use throne_model::scanner::{IpList, IpScan, ListRole, ScanKind, ScanMode, ScanStatus};

use super::{Database, Result};

const CREATE_SCANS: &str = r"
CREATE TABLE IF NOT EXISTS ip_scans (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL DEFAULT '',
    kind INTEGER NOT NULL DEFAULT 0,
    sort_order INTEGER NOT NULL DEFAULT 0,
    base_list_id INTEGER NOT NULL DEFAULT -1,
    result_list_id INTEGER NOT NULL DEFAULT -1,
    config_json TEXT NOT NULL DEFAULT '{}',
    status INTEGER NOT NULL DEFAULT 0,
    mode INTEGER NOT NULL DEFAULT 0,
    snapshot_list_id INTEGER NOT NULL DEFAULT -1,
    seed INTEGER NOT NULL DEFAULT 0,
    cursor INTEGER NOT NULL DEFAULT 0,
    total INTEGER NOT NULL DEFAULT 0,
    spec_hash TEXT NOT NULL DEFAULT '',
    rescan_snapshot_list_id INTEGER NOT NULL DEFAULT -1,
    rescan_cursor INTEGER NOT NULL DEFAULT 0,
    rescan_total INTEGER NOT NULL DEFAULT 0,
    found INTEGER NOT NULL DEFAULT 0,
    removed INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    started_at INTEGER NOT NULL DEFAULT 0,
    finished_at INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
    updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
)";

/// `kIpScansRepoSelect`.
const SELECT: &str = "SELECT id, name, kind, base_list_id, result_list_id, config_json, status, mode, snapshot_list_id, \
                      seed, cursor, total, spec_hash, rescan_snapshot_list_id, rescan_cursor, rescan_total, found, removed, \
                      last_error, started_at, finished_at FROM ip_scans";

/// `Markers::RetiredScanKinds`: 0 = CDN scan, 3 = settings search.
const MARK_RETIRED_SCAN_KINDS: &str = "migration.retired_scan_kinds";
/// `Markers::RetiredWarpScans`: saved WARP scans gave way to the per-profile endpoint finder.
const MARK_RETIRED_WARP_SCANS: &str = "migration.retired_warp_scans";

/// `ipScanFromRow`: only resolver scans are stored now; retired and unknown kinds are not loaded.
fn scan_from_row(r: &rusqlite::Row) -> rusqlite::Result<Option<IpScan>> {
    if r.get::<_, i64>(2)? != ScanKind::Resolver as i64 {
        return Ok(None);
    }
    let mut scan = IpScan::new(ScanKind::Resolver);
    scan.id = r.get(0)?;
    scan.name = r.get(1)?;
    scan.base_list_id = r.get(3)?;
    scan.result_list_id = r.get(4)?;
    if let Ok(serde_json::Value::Object(o)) =
        serde_json::from_str::<serde_json::Value>(&r.get::<_, String>(5)?)
    {
        scan.config.read_json(&o);
    }
    scan.status = ScanStatus::from_i64(r.get(6)?);
    scan.mode = ScanMode::from_i64(r.get(7)?);
    scan.snapshot_list_id = r.get(8)?;
    scan.seed = r.get::<_, i64>(9)? as u64;
    scan.cursor = r.get::<_, i64>(10)? as u64;
    scan.total = r.get::<_, i64>(11)? as u64;
    scan.spec_hash = r.get(12)?;
    scan.rescan_snapshot_list_id = r.get(13)?;
    scan.rescan_cursor = r.get::<_, i64>(14)? as u64;
    scan.rescan_total = r.get::<_, i64>(15)? as u64;
    scan.found = r.get(16)?;
    scan.removed = r.get(17)?;
    scan.last_error = r.get(18)?;
    scan.started_at = r.get(19)?;
    scan.finished_at = r.get(20)?;
    Ok(Some(scan))
}

/// `ipScansRepoBindColumns`: the columns after `id`, in the INSERT's and the UPDATE's order.
fn columns(scan: &IpScan) -> [rusqlite::types::Value; 20] {
    use rusqlite::types::Value as V;
    [
        V::Text(scan.name.clone()),
        V::Integer(scan.kind as i64),
        V::Integer(scan.base_list_id),
        V::Integer(scan.result_list_id),
        V::Text(scan.config.to_json().to_string()),
        V::Integer(scan.status as i64),
        V::Integer(scan.mode as i64),
        V::Integer(scan.snapshot_list_id),
        V::Integer(scan.seed as i64),
        V::Integer(scan.cursor as i64),
        V::Integer(scan.total as i64),
        V::Text(scan.spec_hash.clone()),
        V::Integer(scan.rescan_snapshot_list_id),
        V::Integer(scan.rescan_cursor as i64),
        V::Integer(scan.rescan_total as i64),
        V::Integer(scan.found),
        V::Integer(scan.removed),
        V::Text(scan.last_error.clone()),
        V::Integer(scan.started_at),
        V::Integer(scan.finished_at),
    ]
}

impl Database {
    /// `IpScansRepo::createTables` and the two retired-scan migrations.
    pub(crate) fn init_ip_scans(&self) -> Result<()> {
        self.conn.execute_batch(CREATE_SCANS)?;
        if !self.is_marked(MARK_RETIRED_SCAN_KINDS)? {
            self.delete_retired_scans(&[0, 3])?;
            self.mark(MARK_RETIRED_SCAN_KINDS)?;
        }
        if !self.is_marked(MARK_RETIRED_WARP_SCANS)? {
            self.delete_retired_scans(&[ScanKind::Warp as i64])?;
            self.mark(MARK_RETIRED_WARP_SCANS)?;
        }
        Ok(())
    }

    /// `IpScansRepo::DeleteRetiredScans`: drops the rows of these kinds; their result lists become user lists,
    /// their snapshots orphans (the scan manager's startup sweep deletes them).
    fn delete_retired_scans(&self, kinds: &[i64]) -> Result<()> {
        if kinds.is_empty() {
            return Ok(());
        }
        let list = kinds
            .iter()
            .map(i64::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        let retired = format!("(SELECT id FROM ip_scans WHERE kind IN ({list}))");
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            &format!(
                "UPDATE ip_lists SET role = ?, related_test_id = -1, updated_at = strftime('%s', 'now') \
                 WHERE role = ? AND related_test_id IN {retired}"
            ),
            params![ListRole::User as i64, ListRole::ScanResult as i64],
        )?;
        tx.execute(
            &format!(
                "UPDATE ip_lists SET related_test_id = -1, updated_at = strftime('%s', 'now') WHERE role = ? AND \
                 (related_test_id IN {retired} OR id IN (SELECT snapshot_list_id FROM ip_scans WHERE kind IN ({list})) \
                 OR id IN (SELECT rescan_snapshot_list_id FROM ip_scans WHERE kind IN ({list})))"
            ),
            [ListRole::ScanSnapshot as i64],
        )?;
        tx.execute(&format!("DELETE FROM ip_scans WHERE kind IN ({list})"), [])?;
        tx.commit()?;
        Ok(())
    }

    /// `IpScansRepo::AddIpScan`: a new id and the next sort order; `scan` gets its id. False when `scan`
    /// already has one.
    pub fn add_ip_scan(&self, scan: &mut IpScan) -> Result<bool> {
        if scan.id >= 0 {
            return Ok(false);
        }
        let tx = self.conn.unchecked_transaction()?;
        let id: i64 = tx.query_row(
            "UPDATE entity_ids SET ip_scan_last_id = ip_scan_last_id + 1 RETURNING ip_scan_last_id",
            [],
            |r| r.get(0),
        )?;
        let mut values = vec![rusqlite::types::Value::Integer(id)];
        values.extend(columns(scan));
        tx.execute(
            "INSERT INTO ip_scans (id, name, kind, base_list_id, result_list_id, config_json, status, mode, \
             snapshot_list_id, seed, cursor, total, spec_hash, rescan_snapshot_list_id, rescan_cursor, rescan_total, \
             found, removed, last_error, started_at, finished_at, sort_order) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, \
             (SELECT COALESCE(MAX(sort_order), 0) + 1 FROM ip_scans))",
            rusqlite::params_from_iter(values),
        )?;
        tx.commit()?;
        scan.id = id;
        Ok(true)
    }

    /// `IpScansRepo::GetIpScan`: `None` when it is gone or of a retired kind.
    pub fn ip_scan(&self, id: i64) -> Result<Option<IpScan>> {
        Ok(self
            .conn
            .query_row(&format!("{SELECT} WHERE id = ?"), [id], scan_from_row)
            .optional()?
            .flatten())
    }

    /// `IpScansRepo::GetAllIpScans`, in list order.
    pub fn ip_scans(&self) -> Result<Vec<IpScan>> {
        let mut stmt = self
            .conn
            .prepare(&format!("{SELECT} ORDER BY sort_order, id"))?;
        let scans = stmt
            .query_map([], scan_from_row)?
            .filter_map(|r| r.transpose())
            .collect::<std::result::Result<_, _>>()?;
        Ok(scans)
    }

    /// `IpScansRepo::Save`: false when the row is gone.
    pub fn save_ip_scan(&self, scan: &IpScan) -> Result<bool> {
        if scan.id < 0 {
            return Ok(false);
        }
        let mut values: Vec<rusqlite::types::Value> = columns(scan).into();
        values.push(rusqlite::types::Value::Integer(scan.id));
        Ok(self.conn.execute(
            "UPDATE ip_scans SET name = ?, kind = ?, base_list_id = ?, result_list_id = ?, config_json = ?, status = ?, \
             mode = ?, snapshot_list_id = ?, seed = ?, cursor = ?, total = ?, spec_hash = ?, rescan_snapshot_list_id = ?, \
             rescan_cursor = ?, rescan_total = ?, found = ?, removed = ?, last_error = ?, started_at = ?, finished_at = ?, \
             updated_at = strftime('%s', 'now') WHERE id = ?",
            rusqlite::params_from_iter(values),
        )? > 0)
    }

    /// `IpScansRepo::SaveProgress`: the cursor and total of the pass `mode` names, and the counts.
    pub fn save_ip_scan_progress(
        &self,
        id: i64,
        mode: ScanMode,
        cursor: u64,
        total: u64,
        found: i64,
        removed: i64,
    ) -> Result<()> {
        if id < 0 {
            return Ok(());
        }
        let sql = if mode == ScanMode::RescanResult {
            "UPDATE ip_scans SET mode = ?, rescan_cursor = ?, rescan_total = ?, found = ?, removed = ?, \
             updated_at = strftime('%s', 'now') WHERE id = ?"
        } else {
            "UPDATE ip_scans SET mode = ?, cursor = ?, total = ?, found = ?, removed = ?, \
             updated_at = strftime('%s', 'now') WHERE id = ?"
        };
        self.conn.execute(
            sql,
            params![mode as i64, cursor as i64, total as i64, found, removed, id],
        )?;
        Ok(())
    }

    /// `IpScansRepo::SaveStatus`.
    pub fn save_ip_scan_status(&self, id: i64, status: ScanStatus, last_error: &str) -> Result<()> {
        if id < 0 {
            return Ok(());
        }
        self.conn.execute(
            "UPDATE ip_scans SET status = ?, last_error = ?, updated_at = strftime('%s', 'now') WHERE id = ?",
            params![status as i64, last_error, id],
        )?;
        Ok(())
    }

    /// `IpScansRepo::DeleteIpScan`: the row only; the scan manager also removes the lists the scan owns.
    pub fn delete_ip_scan(&self, id: i64) -> Result<()> {
        self.conn
            .execute("DELETE FROM ip_scans WHERE id = ?", [id])?;
        Ok(())
    }

    /// `IpScansRepo::UpdateIpScansOrder`.
    pub fn update_ip_scans_order(&self, ids_in_order: &[i64]) -> Result<()> {
        if ids_in_order.is_empty() {
            return Ok(());
        }
        let tx = self.conn.unchecked_transaction()?;
        {
            let mut update = tx.prepare("UPDATE ip_scans SET sort_order = ? WHERE id = ?")?;
            for (i, id) in ids_in_order.iter().enumerate() {
                update.execute(params![i as i64 + 1, id])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// `IpScansRepo::NormalizeInterrupted`: rows still Running after a crash become Paused. Once per app start,
    /// before any scan runs (1.4.5 calls it when the database opens; throne-rs opens it per worker).
    pub fn normalize_interrupted_scans(&self) -> Result<()> {
        self.conn.execute(
            "UPDATE ip_scans SET status = ? WHERE status = ?",
            params![ScanStatus::Paused as i64, ScanStatus::Running as i64],
        )?;
        Ok(())
    }

    /// `EnsureScanResultList`: the scan's own result list, created when it has none; the caller persists
    /// `scan.result_list_id`.
    pub fn ensure_scan_result_list(&self, scan: &mut IpScan) -> Result<i64> {
        if scan.result_list_id >= 0
            && let Some(header) = self.ip_list_header(scan.result_list_id)?
            && header.role == ListRole::ScanResult
            && header.related_test_id == scan.id
        {
            return Ok(header.id);
        }
        let mut list = IpList {
            name: result_list_name(&scan.name),
            role: ListRole::ScanResult,
            related_test_id: scan.id,
            ..IpList::default()
        };
        let id = self.add_ip_list(&mut list)?;
        scan.result_list_id = id;
        Ok(id)
    }

    /// `ReplacePending`: whether the old results still wait for the initial pass's first hit to replace them,
    /// kept as the pass snapshot's `last_update`.
    pub fn scan_replace_pending(&self, scan: &IpScan) -> Result<bool> {
        if scan.snapshot_list_id < 0 {
            return Ok(false);
        }
        Ok(self
            .ip_list_header(scan.snapshot_list_id)?
            .is_some_and(|h| h.last_update > 0))
    }

    /// `ClearReplacePending`.
    pub fn clear_scan_replace_pending(&self, scan: &IpScan) -> Result<()> {
        if scan.snapshot_list_id < 0 {
            return Ok(());
        }
        if let Some(mut header) = self.ip_list_header(scan.snapshot_list_id)?
            && header.last_update != 0
        {
            header.last_update = 0;
            self.save_ip_list_header(&header)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use throne_model::scanner::IpListEntry;

    #[test]
    fn crud() {
        let db = Database::open_in_memory().unwrap();
        let mut scan = IpScan::new(ScanKind::Resolver);
        scan.name = "Resolvers for x".into();
        scan.config.resolver_profile_id = 9;
        scan.base_list_id = 3;
        assert!(db.add_ip_scan(&mut scan).unwrap());
        assert!(!db.add_ip_scan(&mut scan).unwrap());
        assert_eq!(db.ip_scan(scan.id).unwrap().unwrap(), scan);

        scan.status = ScanStatus::Running;
        scan.seed = u64::MAX;
        scan.total = 100;
        assert!(db.save_ip_scan(&scan).unwrap());
        assert_eq!(db.ip_scan(scan.id).unwrap().unwrap().seed, u64::MAX);
        db.save_ip_scan_progress(scan.id, ScanMode::Initial, 40, 100, 3, 0)
            .unwrap();
        db.save_ip_scan_progress(scan.id, ScanMode::RescanResult, 2, 5, 3, 1)
            .unwrap();
        let row = db.ip_scan(scan.id).unwrap().unwrap();
        assert_eq!((row.cursor, row.total), (40, 100));
        assert_eq!(
            (row.rescan_cursor, row.rescan_total, row.removed),
            (2, 5, 1)
        );
        assert_eq!(row.active_cursor(), 2);

        db.normalize_interrupted_scans().unwrap();
        assert_eq!(
            db.ip_scan(scan.id).unwrap().unwrap().status,
            ScanStatus::Paused
        );
        db.save_ip_scan_status(scan.id, ScanStatus::Failed, "boom")
            .unwrap();
        let row = db.ip_scan(scan.id).unwrap().unwrap();
        assert_eq!(
            (row.status, row.last_error.as_str()),
            (ScanStatus::Failed, "boom")
        );

        let mut second = IpScan::new(ScanKind::Resolver);
        db.add_ip_scan(&mut second).unwrap();
        db.update_ip_scans_order(&[second.id, scan.id]).unwrap();
        let ids: Vec<i64> = db.ip_scans().unwrap().iter().map(|s| s.id).collect();
        assert_eq!(ids, vec![second.id, scan.id]);
        db.delete_ip_scan(second.id).unwrap();
        assert!(db.ip_scan(second.id).unwrap().is_none());
        // A WARP row is not loaded.
        let mut warp = IpScan::new(ScanKind::Warp);
        db.add_ip_scan(&mut warp).unwrap();
        assert!(db.ip_scan(warp.id).unwrap().is_none());
        assert_eq!(db.ip_scans().unwrap().len(), 1);
    }

    #[test]
    fn result_lists() {
        let db = Database::open_in_memory().unwrap();
        let mut scan = IpScan::new(ScanKind::Resolver);
        scan.name = " Resolvers ".into();
        db.add_ip_scan(&mut scan).unwrap();
        let id = db.ensure_scan_result_list(&mut scan).unwrap();
        assert_eq!(scan.result_list_id, id);
        assert_eq!(db.ensure_scan_result_list(&mut scan).unwrap(), id);
        let header = db.ip_list_header(id).unwrap().unwrap();
        assert_eq!(header.name, "Resolvers");
        assert_eq!(header.role, ListRole::ScanResult);
        // A list the scan no longer owns is replaced.
        db.detach_ip_list(id).unwrap();
        assert_ne!(db.ensure_scan_result_list(&mut scan).unwrap(), id);

        let mut snapshot = IpList {
            name: "snap".into(),
            role: ListRole::ScanSnapshot,
            related_test_id: scan.id,
            last_update: 5,
            entries: vec![IpListEntry::new("1.1.1.1", 0)],
            ..IpList::default()
        };
        scan.snapshot_list_id = db.add_ip_list(&mut snapshot).unwrap();
        assert!(db.scan_replace_pending(&scan).unwrap());
        db.clear_scan_replace_pending(&scan).unwrap();
        assert!(!db.scan_replace_pending(&scan).unwrap());
        // Only the detached result list is an orphan; the snapshot still has its scan.
        assert_eq!(db.orphaned_ip_lists().unwrap(), vec![id]);
    }

    #[test]
    fn retired_scans_migrate() {
        let db = Database::open_in_memory().unwrap();
        let mut warp = IpScan::new(ScanKind::Warp);
        db.add_ip_scan(&mut warp).unwrap();
        let mut result = IpList {
            name: "warp results".into(),
            role: ListRole::ScanResult,
            related_test_id: warp.id,
            ..IpList::default()
        };
        db.add_ip_list(&mut result).unwrap();
        let mut snapshot = IpList {
            name: "warp snapshot".into(),
            role: ListRole::ScanSnapshot,
            related_test_id: warp.id,
            ..IpList::default()
        };
        db.add_ip_list(&mut snapshot).unwrap();
        db.conn
            .execute(
                "DELETE FROM markers WHERE key = ?",
                [MARK_RETIRED_WARP_SCANS],
            )
            .unwrap();
        db.init_ip_scans().unwrap();
        let count: i64 = db
            .conn
            .query_row("SELECT COUNT(*) FROM ip_scans", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0);
        let result = db.ip_list_header(result.id).unwrap().unwrap();
        assert_eq!((result.role, result.related_test_id), (ListRole::User, -1));
        assert_eq!(db.orphaned_ip_lists().unwrap(), vec![snapshot.id]);
    }
}
