//! `Engine::Dashboard`: the dashboards the core serves from the config directory: the Clash API's
//! `dashboard/` (a notice page until one is installed) and the sing-box API's `sb-dashboard/` with
//! Throne's `throne.html`, which seeds the dashboard's server list before handing off to it.

use std::path::Path;

/// `dashboardDownloadURL`.
pub const DOWNLOAD_URL: &str =
    "https://github.com/SagerNet/sing-box-dashboard/archive/refs/heads/gh-pages.zip";

const NOTICE: &str = include_str!("../res/dashboard-notice.html");
const BOOTSTRAP: &str = include_str!("../res/dashboard-bootstrap.html");

/// `SeedClashUi`: a fresh `dashboard/` gets the notice page.
pub fn seed_clash_ui(config_dir: &Path) {
    let dir = config_dir.join("dashboard");
    if !dir.exists() && std::fs::create_dir(&dir).is_ok() {
        let _ = std::fs::write(dir.join("index.html"), NOTICE);
    }
}

/// `SeedApi`: `sb-dashboard/throne.html`, rewritten each time (a reinstall replaces the directory).
/// Leaving the directory non-empty marks it user-provided, which keeps the core's own updater off.
pub fn seed_api(config_dir: &Path) {
    let dir = config_dir.join(throne_config::API_DASHBOARD_DIR);
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    let _ = std::fs::write(dir.join("throne.html"), BOOTSTRAP);
}

/// Whether a dashboard is installed in `sb-dashboard/`.
pub fn installed(config_dir: &Path) -> bool {
    config_dir
        .join(throne_config::API_DASHBOARD_DIR)
        .join("index.html")
        .is_file()
}

/// The page `OpenDashboard` opens: the secret and server in the fragment, which browsers never send.
pub fn url(port: i64, secret: &str) -> String {
    // `QUrl::toPercentEncoding`: everything but the unreserved characters.
    let secret: String = secret
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect();
    format!("http://127.0.0.1:{port}/dashboard/throne.html#secret={secret}&url=127.0.0.1:{port}")
}

#[cfg(test)]
mod tests {
    #[test]
    fn seeds_and_url() {
        let dir = std::env::temp_dir().join(format!("throne-dash-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        super::seed_clash_ui(&dir);
        super::seed_api(&dir);
        assert!(dir.join("dashboard/index.html").is_file());
        assert!(dir.join("sb-dashboard/throne.html").is_file());
        assert!(!super::installed(&dir));
        assert_eq!(
            super::url(9090, "a b&c"),
            "http://127.0.0.1:9090/dashboard/throne.html#secret=a%20b%26c&url=127.0.0.1:9090"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
