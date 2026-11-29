//! Xray geo-asset errors (`AssetUpdates::ClassifyGeoError` / `HandleXrayGeoError`, `src/engine/services/AssetUpdates.cpp`):
//! a start or test whose Xray config names geoip.dat / geosite.dat that are missing (or lack a category). Headless
//! downloads the missing files unattended and retries the start once; the window asks first (`confirmGeoAssetDownload`).

use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// `GeoError`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GeoError {
    /// The core error names geoip.dat or geosite.dat.
    pub is_geo: bool,
    pub ref_geoip: bool,
    pub ref_geosite: bool,
    /// The file exists but lacks the category; downloading it again cannot help.
    pub missing_category: bool,
    pub needed: String,
    pub which_file: String,
}

/// Whether a core error names a geo file at all (the engine's `GeoAssetsMissing`).
pub fn names_geo_file(error: &str) -> bool {
    error.contains("geoip.dat") || error.contains("geosite.dat")
}

/// `ClassifyGeoError`: `assets_dir` is where the core reads them (`GetBasePath`).
pub fn classify(error: &str, assets_dir: &Path) -> GeoError {
    let mut geo = GeoError {
        ref_geoip: error.contains("geoip.dat"),
        ref_geosite: error.contains("geosite.dat"),
        ..GeoError::default()
    };
    geo.is_geo = geo.ref_geoip || geo.ref_geosite;
    if !geo.is_geo {
        return geo;
    }
    // A file that exists yet is still named in the error lacks the category; a fresh copy would not help.
    let geoip_lacks = geo.ref_geoip && assets_dir.join("geoip.dat").is_file();
    let geosite_lacks = geo.ref_geosite && assets_dir.join("geosite.dat").is_file();
    if !geoip_lacks && !geosite_lacks {
        return geo;
    }
    geo.missing_category = true;
    geo.which_file = if geosite_lacks {
        "geosite.dat"
    } else {
        "geoip.dat"
    }
    .to_owned();
    let rule_type = if geosite_lacks { "geosite" } else { "geoip" };
    // `code\s+(\S+)\s+from`.
    let words: Vec<&str> = error.split_whitespace().collect();
    if let Some(w) = words
        .windows(3)
        .find(|w| w[0].ends_with("code") && w[2].starts_with("from"))
    {
        geo.needed = format!("{rule_type}:{}", w[1]);
    }
    geo
}

/// The geo files (name, configured URL, path), as `GeoStatus` lists them.
pub fn files(db_path: &Path, assets_dir: &Path) -> Vec<(&'static str, String, PathBuf)> {
    let db = throne_db::Database::open(db_path).ok();
    let url = |k: &str, d: &str| {
        db.as_ref()
            .and_then(|db| db.setting(k).ok().flatten())
            .unwrap_or_else(|| d.to_owned())
    };
    vec![
        (
            "geoip.dat",
            url(
                "xray_geoip_url",
                "https://github.com/Loyalsoldier/v2ray-rules-dat/raw/release/geoip.dat",
            ),
            assets_dir.join("geoip.dat"),
        ),
        (
            "geosite.dat",
            url(
                "xray_geosite_url",
                "https://github.com/Loyalsoldier/v2ray-rules-dat/raw/release/geosite.dat",
            ),
            assets_dir.join("geosite.dat"),
        ),
    ]
}

/// The missing files, downloaded one after another (`UpdateGeoAssets` with `onlyMissing`); `None` when one of
/// them is already downloading, else the `dlErr` text ("file: error" lines, empty on success).
pub fn download_missing(db_path: &Path, assets_dir: &Path) -> Option<String> {
    let files: Vec<_> = files(db_path, assets_dir)
        .into_iter()
        .filter(|(_, _, path)| !path.is_file())
        .collect();
    if files.iter().any(|(n, ..)| !crate::assets::claim_geo(n)) {
        for (n, ..) in &files {
            crate::assets::release_geo(n);
        }
        return None;
    }
    let settings = throne_db::Database::open(db_path)
        .map(|db| crate::assemble::settings(&db))
        .unwrap_or_default();
    let mut errors = String::new();
    for (name, url, path) in &files {
        if let Err(e) = crate::assets::download_geo(name, url, path, &settings) {
            errors += &format!("{name}: {e}\n");
        }
        crate::assets::release_geo(name);
    }
    Some(errors)
}

type Waiter = Box<dyn FnOnce() + Send>;

/// `assetGeoUnattendedBusy` and its waiters: `Some` while an unattended download runs.
static UNATTENDED: Mutex<Option<Vec<Waiter>>> = Mutex::new(None);

/// Where `HandleXrayGeoError` sends its lines (`MW_show_log`).
pub type Log = std::sync::Arc<dyn Fn(&str) + Send + Sync>;

/// `HandleXrayGeoError` without a prompt (`prompt` false: the headless runtime, the window's unattended starts and
/// tests): logs, and with `unattended` downloads the missing files, then runs `on_installed` after a clean result.
/// Returns whether `error` is a geo-asset one.
pub fn handle_unprompted(
    error: &str,
    context: &str,
    unattended: bool,
    db_path: &Path,
    assets_dir: &Path,
    on_installed: Option<Waiter>,
    log: Log,
) -> bool {
    let geo = classify(error, assets_dir);
    if !geo.is_geo {
        return false;
    }
    if geo.missing_category {
        let needed = if geo.needed.is_empty() {
            "a required category".to_owned()
        } else {
            geo.needed
        };
        log(&format!(
            "The Xray config \"{context}\" needs \"{needed}\", but the installed {} does not contain it.",
            geo.which_file
        ));
        return true;
    }
    let mut missing = Vec::new();
    if geo.ref_geoip {
        missing.push("geoip.dat");
    }
    if geo.ref_geosite {
        missing.push("geosite.dat");
    }
    let missing = missing.join(", ");
    if !unattended {
        log(&format!(
            "The Xray config \"{context}\" needs geo assets that are not installed: {missing}. Download them under Basic Settings > Core > Xray Core."
        ));
        return true;
    }
    log(&format!(
        "[Geo assets] The Xray config \"{context}\" needs geo assets that are not installed: {missing}. Downloading them."
    ));
    {
        let mut busy = UNATTENDED.lock().expect("geo unattended");
        if let Some(waiters) = busy.as_mut() {
            waiters.extend(on_installed);
            return true;
        }
        *busy = Some(on_installed.into_iter().collect());
    }
    let (db_path, assets_dir) = (db_path.to_path_buf(), assets_dir.to_path_buf());
    std::thread::spawn(move || {
        let result = download_missing(&db_path, &assets_dir);
        let waiters = UNATTENDED
            .lock()
            .expect("geo unattended")
            .take()
            .unwrap_or_default();
        let Some(errors) = result else {
            log(
                "[Geo assets] The missing files are already being downloaded by another request; nothing is retried.",
            );
            return;
        };
        // `HeadlessPolicy::geoAssetDownloadFinished`.
        if errors.is_empty() {
            log("[Geo assets] Installed; a start that failed for them is retried once.");
            for waiter in waiters {
                waiter();
            }
        } else {
            log(&format!("[Geo assets] Download failed: {}", errors.trim()));
        }
    });
    true
}

/// `SetUnattendedFetch`: headless downloads missing files by itself.
pub static UNATTENDED_FETCH: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
/// Where the core reads the geo files and the database, set once at start (`GetBasePath`).
pub static PATHS: std::sync::OnceLock<(PathBuf, PathBuf)> = std::sync::OnceLock::new();

/// `TestRunner::reportProbeFailure`'s geo part: a test whose config needs missing geo files is reported (and
/// headless downloads them); true when `error` was a geo-asset one.
pub fn report_probe_failure(error: &str, context: &str) -> bool {
    if !names_geo_file(error) {
        return false;
    }
    let Some((db_path, assets_dir)) = PATHS.get() else {
        return false;
    };
    let unattended = UNATTENDED_FETCH.load(std::sync::atomic::Ordering::SeqCst);
    handle_unprompted(
        error,
        context,
        unattended,
        db_path,
        assets_dir,
        None,
        std::sync::Arc::new(move |l: &str| {
            crate::logbuf::push(l);
            if unattended {
                tracing::info!("{l}");
            }
        }),
    )
}

/// The profile the window started itself (`resolved.interactive`): its geo error prompts instead of logging.
pub static INTERACTIVE: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(-1);

/// The window's non-interactive starts (the boot resume, its API): `HandleXrayGeoError` without a prompt or a
/// download.
pub fn gui_notice(n: &throne_engine::Notice, db_path: &Path, assets_dir: &Path) {
    let throne_engine::Notice::StartFinished(
        id,
        throne_engine::StartOutcome::GeoAssetsMissing(error),
    ) = n
    else {
        return;
    };
    if INTERACTIVE.load(std::sync::atomic::Ordering::SeqCst) == *id {
        return;
    }
    let context = context_name(db_path, *id);
    handle_unprompted(
        error,
        &context,
        false,
        db_path,
        assets_dir,
        None,
        std::sync::Arc::new(|l: &str| crate::logbuf::push(l)),
    );
}

/// `DisplayTypeAndName` of the profile, or "a tested profile".
pub fn context_name(db_path: &Path, id: i64) -> String {
    throne_db::Database::open(db_path)
        .ok()
        .and_then(|db| db.profile(id).ok().flatten())
        .map_or_else(
            || "a tested profile".to_owned(),
            |p| throne_model::endpoint::display_type_and_name(&p),
        )
}

/// What the window does for its own start (`MainWindow::geoAssetMissingCategory` / `confirmGeoAssetDownload`):
/// a warning for a missing category, else the question whose Yes runs the `geo_download` action.
pub enum Prompt {
    /// Title and text of a warning.
    Warning(String, String),
    /// Title and text of the question.
    Ask(String, String),
}

pub fn gui_prompt(error: &str, context: &str, assets_dir: &Path) -> Option<Prompt> {
    let geo = classify(error, assets_dir);
    if !geo.is_geo {
        return None;
    }
    if geo.missing_category {
        let needed = if geo.needed.is_empty() {
            "a required category".to_owned()
        } else {
            geo.needed
        };
        let file = geo.which_file;
        return Some(Prompt::Warning(
            "Geo asset missing category".into(),
            format!(
                "The Xray config \"{context}\" needs \"{needed}\", but the installed {file} does not contain it.\n\nRe-downloading from the same source will not fix this — the data file does not include that category. Set the GeoIP/GeoSite asset URL in Settings to a source that provides \"{needed}\", then delete {file} from the app folder and download it again."
            ),
        ));
    }
    if crate::assets::geo_busy() {
        return None;
    }
    Some(Prompt::Ask(
        "Geo asset files required".into(),
        format!(
            "The Xray config \"{context}\" uses geoip/geosite routing rules, but the required data files (geoip.dat / geosite.dat) are not installed.\n\nDownload them now?"
        ),
    ))
}

/// The window's Yes: downloads the missing files; the finished box's title and text
/// (`geoAssetDownloadFinished`), or `None` when another download already runs.
pub fn gui_download(db_path: &Path, assets_dir: &Path) -> Option<(String, String)> {
    let errors = download_missing(db_path, assets_dir)?;
    Some(if errors.is_empty() {
        crate::logbuf::push("Downloaded Xray geo asset files.");
        (
            "Geo assets installed".into(),
            "Geo assets were downloaded successfully.\n\nPlease try again.".into(),
        )
    } else {
        ("Geo asset download failed".into(), errors)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies() {
        let dir = std::env::temp_dir().join(format!("throne-geo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let missing = "failed to load geoip.dat: open /x/geoip.dat: no such file or directory";
        let g = classify(missing, &dir);
        assert!(g.is_geo && g.ref_geoip && !g.ref_geosite && !g.missing_category);
        assert!(!classify("dial tcp: refused", &dir).is_geo);
        std::fs::write(dir.join("geosite.dat"), b"x").unwrap();
        let lacking = "infra/conf: failed to load geosite: CATEGORY-XYZ > failed to find code CATEGORY-XYZ from geosite.dat";
        let g = classify(lacking, &dir);
        assert!(g.missing_category);
        assert_eq!(g.which_file, "geosite.dat");
        assert_eq!(g.needed, "geosite:CATEGORY-XYZ");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
