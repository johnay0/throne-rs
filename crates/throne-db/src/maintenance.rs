//! `Database::RunMaintenance` and `DatabaseManager::prepareStatsDb` (src/database/): the WAL checkpoint and a
//! VACUUM once enough pages are free, run 30 s after start; the disposable statistics file set aside (renamed,
//! never deleted) when it is unusable or the previous session asked for a rebuild.

use std::path::{Path, PathBuf};

use rusqlite::Connection;

/// `MAINTENANCE_DELAY_MS`.
pub const MAINTENANCE_DELAY: std::time::Duration = std::time::Duration::from_secs(30);
/// `VACUUM_MIN_FREE_BYTES`, `VACUUM_MIN_FREE_RATIO`, `INCREMENTAL_VACUUM_PAGES`.
const VACUUM_MIN_FREE_BYTES: i64 = 4 * 1024 * 1024;
const VACUUM_MIN_FREE_RATIO: f64 = 0.50;
const INCREMENTAL_VACUUM_PAGES: i64 = 1024;

/// `RunMaintenance`: checkpoint, then `maybeVacuum`; what was skipped and why, for the log.
pub fn run(conn: &Connection) -> Vec<String> {
    let mut warnings = Vec::new();
    let checkpoint = |warnings: &mut Vec<String>| {
        if let Err(e) = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(())) {
            warnings.push(format!("DB WAL checkpoint skipped: {e}"));
        }
    };
    checkpoint(&mut warnings);
    let vacuum = || -> rusqlite::Result<bool> {
        let get =
            |pragma: &str| conn.query_row(&format!("PRAGMA {pragma}"), [], |r| r.get::<_, i64>(0));
        let (free, pages, size) = (
            get("freelist_count")?,
            get("page_count")?,
            get("page_size")?,
        );
        if pages <= 0 || size <= 0 || free <= 0 {
            return Ok(false);
        }
        if free * size < VACUUM_MIN_FREE_BYTES
            || (free as f64 / pages as f64) < VACUUM_MIN_FREE_RATIO
        {
            return Ok(false);
        }
        if get("auto_vacuum")? == 2 {
            conn.execute_batch(&format!(
                "PRAGMA incremental_vacuum({INCREMENTAL_VACUUM_PAGES})"
            ))?;
        } else {
            conn.execute_batch("VACUUM")?;
        }
        Ok(true)
    };
    match vacuum() {
        // In WAL mode the shrink lands on disk only once the WAL is checkpointed.
        Ok(true) => checkpoint(&mut warnings),
        Ok(false) => {}
        Err(e) => warnings.push(format!("DB VACUUM check skipped: {e}")),
    }
    warnings
}

/// `DbRebuildMarkerPath`.
pub fn rebuild_marker(db: &Path) -> PathBuf {
    let mut p = db.as_os_str().to_owned();
    p.push(".rebuild");
    PathBuf::from(p)
}

/// `IsFatalDbError`: read-only, corrupt or not a database; no retry helps.
pub fn is_fatal(e: &rusqlite::Error) -> bool {
    matches!(
        e.sqlite_error_code(),
        Some(
            rusqlite::ErrorCode::ReadOnly
                | rusqlite::ErrorCode::DatabaseCorrupt
                | rusqlite::ErrorCode::NotADatabase
        )
    )
}

/// `is_fatal` on throne-db's error.
pub fn is_fatal_db(e: &crate::DbError) -> bool {
    matches!(e, crate::DbError::Sqlite(e) if is_fatal(e))
}

/// `quarantineDbFile`: the file and its WAL and SHM renamed to `.broken-<stamp>`, removed when that fails;
/// one warning per file kept in place.
pub fn quarantine(db: &Path, stamp: &str) -> Vec<String> {
    let mut warnings = Vec::new();
    for suffix in ["", "-wal", "-shm"] {
        let mut from = db.as_os_str().to_owned();
        from.push(suffix);
        let from = PathBuf::from(from);
        if !from.exists() {
            continue;
        }
        let mut to = db.as_os_str().to_owned();
        to.push(format!(".broken-{stamp}{suffix}"));
        if std::fs::rename(&from, PathBuf::from(to)).is_err()
            && std::fs::remove_file(&from).is_err()
        {
            warnings.push(format!("could not quarantine {}", from.display()));
        }
    }
    warnings
}

/// `statsDbUnusableReason`: empty when usable; only file-level verdicts count.
fn unusable_reason(path: &Path) -> Option<String> {
    let probe = (|| -> rusqlite::Result<bool> {
        let conn = Connection::open(path)?;
        conn.query_row("PRAGMA schema_version", [], |_| Ok(()))?;
        // SQLite falls back to read-only without complaint when the file is not writable.
        conn.is_readonly(rusqlite::MAIN_DB)
    })();
    match probe {
        Ok(true) => Some("the file is not writable".into()),
        Ok(false) => None,
        Err(e) if is_fatal(&e) => Some(e.to_string()),
        Err(e)
            if e.sqlite_error_code() == Some(rusqlite::ErrorCode::CannotOpen) && denied(path) =>
        {
            Some("this user cannot read or write it".into())
        }
        Err(_) => None,
    }
}

/// `DbFilesDenied`: one of the files exists but this user may not read and write it.
fn denied(path: &Path) -> bool {
    ["", "-wal", "-shm"].iter().any(|suffix| {
        let mut p = path.as_os_str().to_owned();
        p.push(suffix);
        let p = PathBuf::from(p);
        p.exists()
            && std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&p)
                .is_err()
    })
}

/// `prepareStatsDb`: sets the statistics file aside when the last session asked for it or it is unusable; the
/// log line when it did.
pub fn prepare_stats_db(path: &Path, stamp: &str) -> Vec<String> {
    let marker = rebuild_marker(path);
    let reason = if marker.exists() {
        Some("the previous session asked for a rebuild".to_owned())
    } else {
        unusable_reason(path)
    };
    let Some(reason) = reason else {
        return Vec::new();
    };
    let mut lines = vec![format!("recreating {}: {reason}", path.display())];
    lines.extend(quarantine(path, stamp));
    let _ = std::fs::remove_file(marker);
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stats_file_set_aside() {
        let dir = std::env::temp_dir().join(format!("throne-maint-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("throne_stats.db");
        // A usable file stays.
        Connection::open(&db)
            .unwrap()
            .execute_batch("CREATE TABLE t (a)")
            .unwrap();
        assert!(prepare_stats_db(&db, "x").is_empty());
        assert!(db.exists());
        // Garbage is not a database.
        std::fs::write(&db, vec![7u8; 8192]).unwrap();
        let lines = prepare_stats_db(&db, "20261129-101500");
        assert!(
            lines[0].starts_with("recreating ") && lines[0].contains("not a database"),
            "{lines:?}"
        );
        assert!(!db.exists());
        assert!(dir.join("throne_stats.db.broken-20261129-101500").exists());
        // The marker asks for it even when the file is fine.
        Connection::open(&db)
            .unwrap()
            .execute_batch("CREATE TABLE t (a)")
            .unwrap();
        std::fs::write(rebuild_marker(&db), "corrupt").unwrap();
        let lines = prepare_stats_db(&db, "s2");
        assert!(lines[0].ends_with("the previous session asked for a rebuild"));
        assert!(!rebuild_marker(&db).exists() && !db.exists());

        // Maintenance vacuums once half the pages are free.
        let main = dir.join("m.db");
        let conn = Connection::open(&main).unwrap();
        conn.pragma_update(None, "journal_mode", "WAL").unwrap();
        conn.execute_batch("CREATE TABLE b (x BLOB)").unwrap();
        for _ in 0..64 {
            conn.execute("INSERT INTO b VALUES (zeroblob(131072))", [])
                .unwrap();
        }
        conn.execute_batch("DELETE FROM b").unwrap();
        let free = |c: &Connection| {
            c.query_row("PRAGMA freelist_count", [], |r| r.get::<_, i64>(0))
                .unwrap()
        };
        assert!(free(&conn) > 0);
        assert_eq!(run(&conn), Vec::<String>::new());
        assert_eq!(free(&conn), 0);
        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
