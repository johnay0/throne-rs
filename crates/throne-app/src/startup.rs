//! Startup housekeeping (`Bootstrap::OpenDataDir`, `src/engine/app/Bootstrap.cpp`), once the data dir lock
//! is held: `<config>/temp` wiped, the geo assets of an older layout adopted, what the retired Tor and
//! Psiphon support left removed (once), and the log file opened at `log_file_level`.

use std::path::Path;

/// `bootstrapRemoveTree` on `<config>/temp`: a link or a file in its place goes, and nothing is followed
/// through a link (`remove_dir_all` removes links themselves).
fn remove_tree(path: &Path) {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() => {
            let _ = std::fs::remove_dir_all(path);
        }
        // Windows' `QDir::removeRecursively` leaves a file alone.
        Ok(_) if cfg!(unix) => {
            let _ = std::fs::remove_file(path);
        }
        _ => {}
    }
}

/// `AdoptLegacyGeoAssets`: a data dir named on the command line (or headless's) takes `geoip.dat` and
/// `geosite.dat` from the per-user config location, where older Throne versions kept them, when it has
/// none of its own.
pub fn adopt_legacy_geo_assets(wd: &Path, legacy: &Path) {
    if clean(legacy) == clean(wd) {
        return;
    }
    for name in ["geoip.dat", "geosite.dat"] {
        let from = legacy.join(name);
        let to = wd.join(name);
        if !from.exists() || to.exists() {
            continue;
        }
        if std::fs::copy(&from, &to).is_ok() {
            tracing::info!("copied {name} from {}", legacy.display());
        } else {
            tracing::warn!("could not copy {name} from {}", legacy.display());
        }
    }
}

fn clean(p: &Path) -> std::path::PathBuf {
    std::path::absolute(p)
        .unwrap_or_else(|_| p.to_path_buf())
        .components()
        .collect()
}

/// `bootstrapRemoveTorPsiphonLeftovers`: once (`migration.tor_psiphon_leftovers`), failures ignored.
pub fn remove_tor_psiphon_leftovers(db: &throne_db::Database, config_dir: &Path) {
    const MARKER: &str = "migration.tor_psiphon_leftovers";
    if db.is_marked(MARKER).unwrap_or(true) {
        return;
    }
    for folder in ["tor", "psiphon"] {
        remove_tree(&config_dir.join(folder));
    }
    let _ = std::fs::remove_file(config_dir.join("tor_bridges.json"));
    let _ = std::fs::remove_file(config_dir.join("tor_bridges.meta.json"));
    let _ = db.mark(MARKER);
}

/// `OpenDataDir`'s housekeeping and `StartLogging`. `config_dir` is `<wd>/config`; `appdata_dir` is the
/// data dir named by `-appdata DIR` (or headless's), whose legacy geo assets are adopted.
fn open_data_dir(
    config_dir: &Path,
    db: &throne_db::Database,
    appdata_dir: Option<&Path>,
    use_appdata: bool,
) {
    remove_tree(&config_dir.join("temp"));
    if let Some(wd) = appdata_dir {
        adopt_legacy_geo_assets(wd, &crate::paths::app_config_location());
    }
    remove_tor_psiphon_leftovers(db, config_dir);
    let level = db
        .setting("log_file_level")
        .ok()
        .flatten()
        .unwrap_or_else(|| "debug".to_owned());
    crate::logfile::set_level(crate::logfile::level_from_str(&level));
    crate::logfile::init(config_dir);
    tracing::info!("appdata mode: {}", if use_appdata { "yes" } else { "no" });
}

/// Headless's start: the housekeeping, the log file, the crash handler, and the previous session's
/// unclean end said on stderr too (`Logging::Init` writes it to the file only).
pub fn headless(config_dir: &Path, db: &throne_db::Database, wd: &Path) {
    open_data_dir(config_dir, db, Some(wd), true);
    if crate::logfile::previous_session_crashed() {
        tracing::warn!(
            "the previous session did not shut down cleanly (a crash, kill -9 or power loss); HEALTH reports previous_crash"
        );
    }
    crash_handler(false);
}

/// The window's start before it exists: core dumps (`enable_core_dumps`), the housekeeping, the log file
/// and the crash handler. `appdata_wd` is the data dir `-appdata DIR` named.
pub fn gui(config_dir: &Path, db: &throne_db::Database, appdata_wd: Option<&Path>) {
    throne_sys::crash::enable_core_dumps();
    let use_appdata = crate::paths::USE_APPDATA.load(std::sync::atomic::Ordering::Relaxed);
    open_data_dir(config_dir, db, appdata_wd, use_appdata);
    crash_handler(true);
}

/// `Windows_SetCrashDumpPath`: after the log file, whose directory it writes to.
fn crash_handler(interactive: bool) {
    throne_sys::crash::install(
        &crate::logfile::crash_dir(),
        env!("CARGO_PKG_VERSION"),
        interactive,
        crate::logfile::recent_lines,
    );
}

/// Once the window is up: the Diagnostics tab's actions, SIGTERM and SIGINT as Exit
/// (`InstallTerminationHandlers`, so the log ends cleanly), and the previous session's unclean end in the log.
pub fn gui_ready(ui: &crate::MainWindow, rt: &tokio::runtime::Handle) {
    crate::diagnostics::install(ui);
    #[cfg(unix)]
    {
        use crate::ui::ComponentHandle;
        let weak = ui.as_weak();
        rt.spawn(async move {
            use tokio::signal::unix::{SignalKind, signal};
            let (Ok(mut term), Ok(mut int)) = (
                signal(SignalKind::terminate()),
                signal(SignalKind::interrupt()),
            ) else {
                return;
            };
            tokio::select! {
                _ = term.recv() => {}
                _ = int.recv() => {}
            }
            let _ = weak.upgrade_in_event_loop(|ui| ui.invoke_action("menu_exit".into()));
        });
    }
    #[cfg(not(unix))]
    let _ = rt;
    if crate::logfile::previous_session_crashed() {
        crate::logbuf::push(&format!(
            "[Warn] Throne did not shut down cleanly last time. Diagnostics were saved to: {}",
            crate::logfile::log_dir().display()
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("throne-startup-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn wipes_temp_without_following_links() {
        let dir = temp("wipe");
        let outside = dir.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("keep"), "x").unwrap();
        let t = dir.join("temp");
        std::fs::create_dir_all(t.join("a/b")).unwrap();
        std::fs::write(t.join("a/b/f"), "x").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, t.join("link")).unwrap();
        remove_tree(&t);
        assert!(!t.exists());
        assert!(outside.join("keep").exists());
        // A link in temp's place goes, its target stays.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside, &t).unwrap();
            remove_tree(&t);
            assert!(std::fs::symlink_metadata(&t).is_err());
            assert!(outside.join("keep").exists());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn adopts_missing_geo_assets_only() {
        let dir = temp("geo");
        let (wd, legacy) = (dir.join("wd"), dir.join("legacy"));
        std::fs::create_dir_all(&wd).unwrap();
        std::fs::create_dir_all(&legacy).unwrap();
        std::fs::write(legacy.join("geoip.dat"), "old ip").unwrap();
        std::fs::write(legacy.join("geosite.dat"), "old site").unwrap();
        std::fs::write(wd.join("geosite.dat"), "mine").unwrap();
        adopt_legacy_geo_assets(&wd, &legacy);
        assert_eq!(
            std::fs::read_to_string(wd.join("geoip.dat")).unwrap(),
            "old ip"
        );
        assert_eq!(
            std::fs::read_to_string(wd.join("geosite.dat")).unwrap(),
            "mine"
        );
        // The legacy dir itself adopts nothing.
        std::fs::remove_file(legacy.join("geoip.dat")).unwrap();
        adopt_legacy_geo_assets(&legacy, &legacy.join("."));
        assert!(!legacy.join("geoip.dat").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn removes_tor_and_psiphon_once() {
        let dir = temp("tor");
        let db = throne_db::Database::open(&dir.join("throne.db")).unwrap();
        std::fs::create_dir_all(dir.join("tor/data")).unwrap();
        std::fs::create_dir_all(dir.join("psiphon")).unwrap();
        std::fs::write(dir.join("tor_bridges.json"), "{}").unwrap();
        std::fs::write(dir.join("tor_bridges.meta.json"), "{}").unwrap();
        remove_tor_psiphon_leftovers(&db, &dir);
        assert!(!dir.join("tor").exists() && !dir.join("psiphon").exists());
        assert!(
            !dir.join("tor_bridges.json").exists() && !dir.join("tor_bridges.meta.json").exists()
        );
        // Marked: a later tor/ is the user's.
        std::fs::create_dir_all(dir.join("tor")).unwrap();
        remove_tor_psiphon_leftovers(&db, &dir);
        assert!(dir.join("tor").exists());
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
