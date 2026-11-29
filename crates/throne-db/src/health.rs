//! `Database::maybeCheckpoint` and `NotifyError` (src/database/Database.cpp).
//!
//! 1.4.5 keeps one connection and counts the rows its batch writes touch; after `WAL_CHECKPOINT_AFTER_WRITES` it
//! truncates the WAL. throne-rs opens short-lived connections, so each one adds the rows it changed
//! (`sqlite3_total_changes`) to a per-file count when it closes.
//!
//! `NotifyError` tallies failures per operation: the first three are logged, then one line a minute that says how
//! many were suppressed; a "Database error" notice is posted at most every ten minutes per operation.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use rusqlite::Connection;

use crate::DbError;

/// `WAL_CHECKPOINT_AFTER_WRITES`.
pub const WAL_CHECKPOINT_AFTER_WRITES: u64 = 10_000;
/// `DB_ERROR_LOG_FIRST`, `DB_ERROR_LOG_EVERY_MS`, `DB_ERROR_NOTICE_EVERY_MS`.
const LOG_FIRST: u32 = 3;
const LOG_EVERY: Duration = Duration::from_secs(60);
const NOTICE_EVERY: Duration = Duration::from_secs(10 * 60);

fn write_counts() -> &'static Mutex<HashMap<PathBuf, u64>> {
    static COUNTS: OnceLock<Mutex<HashMap<PathBuf, u64>>> = OnceLock::new();
    COUNTS.get_or_init(Default::default)
}

/// Adds `changes` rows to the file's count; `true` when the count passed the limit and was reset (the caller then
/// checkpoints).
fn add_writes(path: PathBuf, changes: u64) -> bool {
    let mut counts = write_counts().lock().unwrap_or_else(|e| e.into_inner());
    let count = counts.entry(path).or_default();
    // `fetch_add(count) >= LIMIT`: the check is made on the count before this batch, as 1.4.5 makes it.
    let before = *count;
    *count += changes;
    if before >= WAL_CHECKPOINT_AFTER_WRITES {
        *count = 0;
        true
    } else {
        false
    }
}

/// Called as a connection closes: counts its changes and checkpoints once enough were written.
pub(crate) fn connection_closing(conn: &Connection) -> Option<String> {
    let changes = conn.total_changes();
    if changes == 0 {
        return None;
    }
    let path = conn.path().filter(|p| !p.is_empty())?;
    if !add_writes(PathBuf::from(path), changes) {
        return None;
    }
    checkpoint(conn).err()
}

/// `checkpointWal`; the warning line when it was skipped.
pub(crate) fn checkpoint(conn: &Connection) -> Result<(), String> {
    conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
        .map_err(|e| format!("DB WAL checkpoint skipped: {e}"))
}

/// What `NotifyError` hands on: the log line (when this occurrence is logged) and the notice (when one is due).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbErrorReport {
    /// A warning (`LOG_WARN`, the skipped checkpoint) rather than an error.
    pub warning: bool,
    pub log: Option<String>,
    /// (title, text): `Database error`, `%1 failed: %2. Details are in the log file.`
    pub notice: Option<(String, String)>,
}

type Sink = Box<dyn Fn(&DbErrorReport) + Send + Sync>;

fn sink() -> &'static Mutex<Option<Sink>> {
    static SINK: OnceLock<Mutex<Option<Sink>>> = OnceLock::new();
    SINK.get_or_init(Default::default)
}

/// Where reports go: the app logs the line and shows the notice.
pub fn set_error_sink(f: impl Fn(&DbErrorReport) + Send + Sync + 'static) {
    *sink().lock().unwrap_or_else(|e| e.into_inner()) = Some(Box::new(f));
}

#[derive(Default)]
struct Tally {
    count: u32,
    suppressed: u32,
    last_log: Option<Instant>,
    last_notice: Option<Instant>,
}

fn tallies() -> &'static Mutex<HashMap<String, Tally>> {
    static TALLIES: OnceLock<Mutex<HashMap<String, Tally>>> = OnceLock::new();
    TALLIES.get_or_init(Default::default)
}

/// `DescribeDbError`: the message and, for SQLite, ` [sqlite code/extended]`.
pub fn describe(e: &DbError) -> String {
    match e {
        DbError::Sqlite(rusqlite::Error::SqliteFailure(f, msg)) => {
            let what = msg
                .clone()
                .unwrap_or_else(|| rusqlite::ffi::code_to_str(f.extended_code).to_owned());
            format!(
                "{what} [sqlite {}/{}]",
                f.extended_code & 0xff,
                f.extended_code
            )
        }
        DbError::Sqlite(e) => e.to_string(),
        other => other.to_string(),
    }
}

fn report_at(op: &str, detail: &str, now: Instant) -> DbErrorReport {
    let key: String = if op.len() > 200 {
        op.char_indices()
            .take_while(|(i, _)| *i < 200)
            .map(|(_, c)| c)
            .collect()
    } else {
        op.to_owned()
    };
    let mut tallies = tallies().lock().unwrap_or_else(|e| e.into_inner());
    let t = tallies.entry(key.clone()).or_default();
    t.count += 1;
    let mut log = None;
    if t.count <= LOG_FIRST || t.last_log.is_none_or(|at| now - at >= LOG_EVERY) {
        let mut line = format!("DB error in {key}: {detail} (occurrence {}", t.count);
        if t.suppressed > 0 {
            line.push_str(&format!(", {} suppressed", t.suppressed));
        }
        line.push(')');
        log = Some(line);
        t.suppressed = 0;
        t.last_log = Some(now);
    } else {
        t.suppressed += 1;
    }
    let mut notice = None;
    if t.last_notice.is_none_or(|at| now - at >= NOTICE_EVERY) {
        t.last_notice = Some(now);
        notice = Some((
            "Database error".to_owned(),
            format!("{key} failed: {detail}. Details are in the log file."),
        ));
    }
    DbErrorReport {
        warning: false,
        log,
        notice,
    }
}

/// `NotifyError(op, e)`: tallies the failure and hands the report to the sink. Returns the report as well.
pub fn notify_error(op: &str, e: &DbError) -> DbErrorReport {
    let report = report_at(op, &describe(e), Instant::now());
    deliver(&report);
    report
}

/// A `LOG_WARN` line through the sink.
pub(crate) fn warn(line: String) {
    deliver(&DbErrorReport {
        warning: true,
        log: Some(line),
        notice: None,
    });
}

fn deliver(report: &DbErrorReport) {
    if let Some(f) = sink().lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
        f(report);
    }
}

/// `Err(e)` passes through after `notify_error(op, e)`.
pub fn notify<T>(op: &str, r: crate::Result<T>) -> crate::Result<T> {
    if let Err(e) = &r {
        notify_error(op, e);
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tally_logs_three_then_once_a_minute() {
        let t0 = Instant::now();
        let op = "test op tally";
        let r: Vec<_> = (0..5).map(|_| report_at(op, "boom", t0)).collect();
        assert_eq!(
            r[0].log.as_deref(),
            Some("DB error in test op tally: boom (occurrence 1)")
        );
        assert!(r[2].log.is_some() && r[3].log.is_none() && r[4].log.is_none());
        assert!(r[0].notice.is_some() && r[1].notice.is_none());
        let later = report_at(op, "boom", t0 + Duration::from_secs(61));
        assert_eq!(
            later.log.as_deref(),
            Some("DB error in test op tally: boom (occurrence 6, 2 suppressed)")
        );
        assert!(later.notice.is_none());
        let much_later = report_at(op, "boom", t0 + Duration::from_secs(601));
        assert_eq!(
            much_later.notice,
            Some((
                "Database error".into(),
                "test op tally failed: boom. Details are in the log file.".into()
            ))
        );
    }

    #[test]
    fn checkpoint_after_ten_thousand_writes() {
        let dir = std::env::temp_dir().join(format!("throne-db-health-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("w.db");
        let p = file.clone();
        assert!(!add_writes(p.clone(), 9_999));
        assert!(!add_writes(p.clone(), 1));
        // 10 000 counted before this batch: checkpoint and reset.
        assert!(add_writes(p.clone(), 5));
        assert!(!add_writes(p, 5));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn describe_sqlite_codes() {
        let e = DbError::Sqlite(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_READONLY_DBMOVED),
            Some("attempt to write a readonly database".into()),
        ));
        assert_eq!(
            describe(&e),
            "attempt to write a readonly database [sqlite 8/1032]"
        );
    }
}
