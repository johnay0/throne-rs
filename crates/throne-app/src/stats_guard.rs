//! `TrafficStatsRepo::guarded` and `onFailure`: statistics writes stop for the session after five failures in a
//! row or one that no retry fixes; the latter also leaves `throne_stats.db.rebuild` so the next start sets the
//! file aside (`prepareStatsDb`).

use std::path::Path;
use std::sync::Mutex;

use throne_db::stats::StatsDb;

/// `kMaxConsecutiveFailures`.
const MAX_CONSECUTIVE_FAILURES: u32 = 5;

struct State {
    failures: u32,
    disabled: bool,
}

static STATE: Mutex<State> = Mutex::new(State {
    failures: 0,
    disabled: false,
});

/// `guarded`: `body` on the statistics file unless paused; `None` when paused or failed.
pub fn guarded<T>(
    path: &Path,
    op: &str,
    body: impl FnOnce(&mut StatsDb) -> throne_db::Result<T>,
) -> Option<T> {
    if STATE.lock().ok()?.disabled {
        return None;
    }
    let result = StatsDb::open(path).and_then(|mut db| body(&mut db));
    let mut state = STATE.lock().ok()?;
    match result {
        Ok(v) => {
            state.failures = 0;
            Some(v)
        }
        Err(e) => {
            let fatal = throne_db::maintenance::is_fatal_db(&e);
            state.failures += 1;
            tracing::error!("DB error in {op}: {e} (occurrence {})", state.failures);
            if (fatal || state.failures >= MAX_CONSECUTIVE_FAILURES) && !state.disabled {
                state.disabled = true;
                drop(state);
                on_trip(path, op, &e, fatal);
            }
            None
        }
    }
}

/// `onFailure` once tripped.
fn on_trip(path: &Path, op: &str, e: &throne_db::DbError, rebuild: bool) {
    if rebuild {
        let marker = throne_db::maintenance::rebuild_marker(path);
        if std::fs::write(&marker, e.to_string()).is_err() {
            tracing::warn!("could not write {}", marker.display());
        }
    }
    tracing::error!(
        "traffic statistics paused for this session after {op} failed: {e}{}",
        if rebuild {
            "; the database will be rebuilt at the next start"
        } else {
            ""
        }
    );
    crate::logbuf::push(&if rebuild {
        format!(
            "[Warn] Traffic statistics paused: the statistics database is unusable ({e}). Statistics are paused for this session and the file will be rebuilt when Throne restarts."
        )
    } else {
        format!(
            "[Warn] Traffic statistics paused: writing statistics keeps failing ({e}). Statistics are paused until Throne restarts."
        )
    });
}

/// `prepareStatsDb` and, 30 s on, `RunDeferredMaintenance` on both databases.
pub fn startup(config_dir: &Path) {
    let stats = config_dir.join("throne_stats.db");
    let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S").to_string();
    for line in throne_db::maintenance::prepare_stats_db(&stats, &stamp) {
        tracing::warn!("{line}");
    }
    let main = config_dir.join("throne.db");
    std::thread::spawn(move || {
        std::thread::sleep(throne_db::maintenance::MAINTENANCE_DELAY);
        let mut warnings = throne_db::Database::open(&main)
            .map(|db| db.run_maintenance())
            .unwrap_or_default();
        if let Ok(db) = StatsDb::open(&stats) {
            warnings.extend(db.run_maintenance());
        }
        for w in warnings {
            tracing::warn!("{w}");
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pauses_after_a_fatal_failure() {
        let dir = std::env::temp_dir().join(format!("throne-guard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("throne_stats.db");
        assert_eq!(guarded(&path, "ok", |_| Ok(1)), Some(1));
        let corrupt = || {
            Err(throne_db::DbError::Sqlite(rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(11),
                Some("database disk image is malformed".into()),
            )))
        };
        assert_eq!(
            guarded::<i32>(&path, "UpsertConfigMinuteBatch", |_| corrupt()),
            None
        );
        assert!(throne_db::maintenance::rebuild_marker(&path).exists());
        // Paused: nothing runs any more.
        assert_eq!(guarded(&path, "ok", |_| Ok(2)), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
