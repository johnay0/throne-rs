//! What survives a restart (1.4.5's `remember_*` settings): the last started profile (`remember_id`,
//! written on every start as `persistResumeTarget` does), and the Tun and system proxy modes
//! (`tun_mode_enabled`, `system_proxy_enabled`, saved from the live modes on a GUI exit).

use std::path::{Path, PathBuf};

use throne_db::Database;
use throne_engine::{Engine, Notice};

fn flag(db: &Database, key: &str) -> bool {
    db.setting(key)
        .ok()
        .flatten()
        .is_some_and(|v| v == "true" || v == "1")
}

/// What a launch restores.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Boot {
    pub resume: Option<i64>,
    pub tun: bool,
    pub system_proxy: bool,
}

/// The remembered profile, when it still exists.
fn remembered(db: &Database) -> Option<i64> {
    let id = db.settings().ok()?.remember_id;
    if id < 0 {
        return None;
    }
    match db.profile(id) {
        Ok(Some(_)) => Some(id),
        _ => {
            tracing::info!(
                "[Resume] Profile {id} no longer exists; the core starts with no profile."
            );
            None
        }
    }
}

/// The GUI resumes only with "Remember last proxy" on (`EngineHost` boot start).
pub fn gui_boot(db: &Database) -> Boot {
    let remember = flag(db, "remember_enable");
    Boot {
        resume: if remember { remembered(db) } else { None },
        tun: remember && flag(db, "tun_mode_enabled"),
        system_proxy: remember && flag(db, "system_proxy_enabled"),
    }
}

/// Headless resumes unless `--no-resume`, and restores Tun but never the system proxy (`HeadlessRuntime`).
pub fn headless_boot(db: &Database, resume: bool) -> Boot {
    let target = if resume {
        remembered(db)
    } else {
        tracing::info!(
            "[Resume] Off (--no-resume or THRONE_RESUME); the core starts with no profile."
        );
        None
    };
    if resume && target.is_none() && db.settings().is_ok_and(|s| s.remember_id < 0) {
        tracing::info!("[Resume] No profile to resume.");
    }
    if let Some(id) = target {
        tracing::info!("[Resume] Resuming profile {id} once the core is up.");
    }
    Boot {
        resume: target,
        tun: flag(db, "tun_mode_enabled"),
        system_proxy: false,
    }
}

/// Writes `remember_id` whenever a profile starts.
pub fn persist_starts(engine: &Engine, db_path: PathBuf) {
    let mut notices = engine.subscribe();
    tokio::spawn(async move {
        while let Ok(n) = notices.recv().await {
            if let Notice::Running(Some(id)) = n {
                let db_path = db_path.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    if let Ok(db) = Database::open(&db_path)
                        && let Err(e) = db.set_setting("remember_id", &id.to_string())
                    {
                        tracing::warn!("saving remember_id: {e}");
                    }
                })
                .await;
            }
        }
    });
}

/// `persistSessionState` on a GUI exit: the live modes become the remembered ones.
pub fn persist_modes(db_path: &Path, tun: bool, system_proxy: bool) {
    let Ok(db) = Database::open(db_path) else {
        return;
    };
    let b = |v: bool| if v { "true" } else { "false" };
    for (k, v) in [
        ("tun_mode_enabled", tun),
        ("system_proxy_enabled", system_proxy),
    ] {
        if let Err(e) = db.set_setting(k, b(v)) {
            tracing::warn!("saving {k}: {e}");
        }
    }
}
