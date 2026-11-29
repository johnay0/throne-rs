//! Command-line flags and data/core locations (`src/engine/app/Bootstrap.cpp`).

use std::path::PathBuf;

use anyhow::{Result, bail};
use throne_ipc::CoreLaunch;

#[derive(Debug, Default)]
pub struct Args {
    /// Arguments that are not options: a `throne://` link and files to import (`launchPayload`).
    pub positional: Vec<String>,
    /// `-wait_pid=N`: a restart waits for its parent to release the data directory.
    pub wait_pid: Option<u32>,
    pub data_dir: Option<PathBuf>,
    pub core: Option<PathBuf>,
    pub debug: bool,
    pub version: bool,
    /// Headless check: start `link` through the core, report, stop.
    pub smoke_link: Option<String>,
    /// `--url-test ID[,ID…]`: URL-test saved profiles through the core, headless.
    pub url_test: Option<Vec<i64>>,
    /// `--check-dump DIR`: CheckConfig every config of a dump through the core.
    pub check_dump: Option<PathBuf>,
    /// `--import FILE`: import share links or a subscription body into the current group, headless.
    pub import: Option<PathBuf>,
    /// `--run ID`: run a saved profile through the supervised engine until interrupted, headless.
    pub run: Option<i64>,
    /// `--system-proxy`: with `--run`, set the system proxy while the profile runs.
    pub system_proxy: bool,
    /// `--tun`: with `--run`, run the profile in Tun mode (the core needs privileges).
    pub tun: bool,
    /// `--grant-core`: make the core setuid root after the system's prompt, for Tun mode.
    pub grant_core: bool,
    /// `--headless`: run without a window, driven through the Throne API.
    pub headless: bool,
    /// `--api-listen ADDR` (headless).
    pub api_listen: Option<String>,
    /// `--api-admin-lan`: LAN clients may use the management endpoints.
    pub api_admin_lan: bool,
    /// `--print-connection`: print THRONE_ADDR and THRONE_KEY_FILE for thronectl.
    pub print_connection: bool,
    /// `--health`: ask the running headless Throne for its health (exit 0 healthy, 1 not, 2 none answered).
    pub health: bool,
    /// `--export-links`: print every profile's share link as JSON (`{"id": "link"}`), headless.
    pub export_links: bool,
    /// `--sub-add URL [--name NAME] [--no-update] [--no-auto-update]`: add a subscription group, headless.
    pub sub_add: Option<String>,
    /// `--no-resume` or `THRONE_RESUME=0`: headless does not reconnect the last profile.
    pub no_resume: bool,
    /// `--restart-mode auto|exit|exec` or `THRONE_RESTART_MODE`.
    pub restart_mode: crate::restart::Mode,
    pub sub_name: Option<String>,
    pub sub_no_update: bool,
    pub sub_no_auto_update: bool,
    /// `--sub-update ID[,ID…]|all`: refresh subscription groups, headless.
    pub sub_update: Option<String>,
    /// `-dump-configs OUT`: write every generated config offline, like Throne's flag of the same name.
    pub dump_configs: Option<PathBuf>,
    /// `-appdata DIR`: the data dir's parent; the database lives in `DIR/config` (Throne's layout).
    pub appdata: Option<PathBuf>,
    /// `-appdata` given, with or without a directory.
    pub use_appdata: bool,
    /// `-tray`: start with the window hidden in the tray.
    pub tray: bool,
}

impl Args {
    pub fn parse(it: impl Iterator<Item = String>) -> Result<Self> {
        // `--name=value` is `--name value`, as Qt's command-line parser reads it.
        let mut it = it
            .flat_map(|arg| match arg.split_once('=') {
                Some((name, value)) if arg.starts_with('-') && !name.is_empty() => {
                    vec![name.to_owned(), value.to_owned()]
                }
                _ => vec![arg],
            })
            .peekable();
        let mut a = Self::default();
        let mut explicit_restart_mode = false;
        while let Some(arg) = it.next() {
            let mut value = |name: &str| {
                it.next()
                    .ok_or_else(|| anyhow::anyhow!("{name} needs a value"))
            };
            match arg.as_str() {
                "--data-dir" => a.data_dir = Some(value("--data-dir")?.into()),
                "--core" => a.core = Some(value("--core")?.into()),
                "--smoke" => a.smoke_link = Some(value("--smoke")?),
                "--check-dump" => a.check_dump = Some(value("--check-dump")?.into()),
                "--import" => a.import = Some(value("--import")?.into()),
                "--export-links" => a.export_links = true,
                "--headless" => a.headless = true,
                "--api-listen" => a.api_listen = Some(value("--api-listen")?),
                "--api-admin-lan" => a.api_admin_lan = true,
                "--print-connection" => a.print_connection = true,
                "--health" => a.health = true,
                "--no-resume" => a.no_resume = true,
                "--restart-mode" => {
                    let v = value("--restart-mode")?;
                    explicit_restart_mode = true;
                    a.restart_mode = crate::restart::parse(&v).ok_or_else(|| {
                        anyhow::anyhow!("--restart-mode must be auto, exit or exec, not \"{v}\"")
                    })?;
                }
                // Accepted for 1.4.5 command lines; throne-rs has no log format choice yet.
                "--log-format" => {
                    value("--log-format")?;
                }
                "--system-proxy" => a.system_proxy = true,
                "--tun" => a.tun = true,
                "--grant-core" => a.grant_core = true,
                "--run" => {
                    a.run = Some(
                        value("--run")?
                            .parse()
                            .map_err(|e| anyhow::anyhow!("--run takes a profile id: {e}"))?,
                    )
                }
                "--sub-add" => a.sub_add = Some(value("--sub-add")?),
                "--name" => a.sub_name = Some(value("--name")?),
                "--no-update" => a.sub_no_update = true,
                "--no-auto-update" => a.sub_no_auto_update = true,
                "--sub-update" => a.sub_update = Some(value("--sub-update")?),
                "--url-test" => {
                    let ids = value("--url-test")?
                        .split(',')
                        .map(|id| id.trim().parse::<i64>())
                        .collect::<std::result::Result<Vec<_>, _>>()
                        .map_err(|e| anyhow::anyhow!("--url-test takes profile ids: {e}"))?;
                    a.url_test = Some(ids);
                }
                "-dump-configs" | "--dump-configs" => {
                    a.dump_configs = Some(value("-dump-configs")?.into())
                }
                // `-appdata [DIR]`: the per-user data directory, or DIR (`ResolveDataDir`).
                "-appdata" | "--appdata" => {
                    a.use_appdata = true;
                    if it.peek().is_some_and(|next| !next.starts_with('-')) {
                        a.appdata = it.next().map(PathBuf::from);
                    }
                }
                // 1.4.5's other launch flags: start in the tray, allow several instances, restart Tun after an update.
                "-tray" | "--tray" => a.tray = true,
                "-many" | "--many" | "-flag_restart_tun_on" => {}
                "-debug" | "--debug" => a.debug = true,
                w if w.starts_with("-wait_pid=") => {
                    a.wait_pid = w["-wait_pid=".len()..].parse().ok()
                }
                p if !p.starts_with('-') => a.positional.push(p.to_owned()),
                "--version" | "-v" => a.version = true,
                other => bail!(
                    "unknown argument {other:?}\nusage: Throne [--data-dir DIR | -appdata DIR] [--core PATH] [--debug] [--smoke LINK|profile:ID] [--url-test ID,…] [--import FILE] [--sub-add URL [--name N] [--no-update] [--no-auto-update]] [--sub-update ID,…|all] [-dump-configs OUT -appdata DIR] [--version]"
                ),
            }
        }
        if !explicit_restart_mode
            && let Ok(v) = std::env::var("THRONE_RESTART_MODE")
            && !v.is_empty()
        {
            a.restart_mode = crate::restart::parse(&v).ok_or_else(|| {
                anyhow::anyhow!("THRONE_RESTART_MODE must be auto, exit or exec, not \"{v}\"")
            })?;
        }
        if let Ok(v) = std::env::var("THRONE_RESUME")
            && !v.is_empty()
        {
            match v.to_ascii_lowercase().as_str() {
                "1" | "true" | "yes" | "on" => {}
                "0" | "false" | "no" | "off" => a.no_resume = true,
                _ => bail!(
                    "THRONE_RESUME must be 1, true, yes, on, 0, false, no or off, not \"{v}\""
                ),
            }
        }
        Ok(a)
    }

    /// `--data-dir`, then `-appdata [DIR]` (`DIR/config`, or the per-user location), then `THRONE_DATA_DIR`,
    /// then portable `<app dir>/config` like Throne's default (`Bootstrap::ResolveDataDir`). Packaged macOS
    /// builds always use the per-user location (`NKR_CPP_USE_APPDATA`); elsewhere an install directory that
    /// cannot be written falls back to it (`AdoptUserConfigDir`).
    pub fn data_dir(&self) -> Result<PathBuf> {
        // 1.4.5's --data-dir names the directory holding config/.
        if let Some(d) = &self.data_dir {
            return Ok(d.join("config"));
        }
        if let Some(d) = &self.appdata {
            return Ok(d.join("config"));
        }
        if let Some(d) = std::env::var_os("THRONE_DATA_DIR").filter(|d| !d.is_empty()) {
            return Ok(d.into());
        }
        if self.use_appdata || cfg!(target_os = "macos") {
            return Ok(app_config_location().join("config"));
        }
        let exe = std::env::current_exe()?;
        let install = exe.parent().map(PathBuf::from).unwrap_or_default();
        Ok(adopt_user_config_dir(&install)
            .unwrap_or(install)
            .join("config"))
    }

    pub fn core_launch(&self, data_dir: &std::path::Path) -> Result<CoreLaunch> {
        let mut launch = CoreLaunch::beside_current_exe()?;
        if let Some(core) = &self.core {
            launch.core_path = core.clone();
        }
        launch.asset_dir = data_dir.to_path_buf();
        launch.work_dir = Some(data_dir.to_path_buf());
        launch.debug = self.debug;
        Ok(launch)
    }
}

/// `QStandardPaths::AppConfigLocation` for an application named Throne.
pub fn app_config_location() -> PathBuf {
    let env = |k: &str| {
        std::env::var_os(k)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    if cfg!(windows) {
        return env("LOCALAPPDATA").unwrap_or_default().join("Throne");
    }
    let home = env("HOME").unwrap_or_default();
    if cfg!(target_os = "macos") {
        return home.join("Library/Preferences/Throne");
    }
    env("XDG_CONFIG_HOME")
        .unwrap_or_else(|| home.join(".config"))
        .join("Throne")
}

/// `ConfigDirIsUsable`: writable, and its database (if any) opens for writing.
fn config_dir_usable(dir: &std::path::Path) -> bool {
    if std::fs::create_dir_all(dir).is_err() {
        return false;
    }
    let probe = dir.join(".throne-write-test");
    if std::fs::write(&probe, b"").is_err() {
        return false;
    }
    let _ = std::fs::remove_file(&probe);
    let db = dir.join("throne.db");
    !db.exists()
        || std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&db)
            .is_ok()
}

/// `AdoptUserConfigDir`: the per-user directory when the install directory's config cannot be written,
/// remembered with a marker so later starts keep using it; the existing config is copied over once.
fn adopt_user_config_dir(install: &std::path::Path) -> Option<PathBuf> {
    let user = app_config_location();
    let marker = user.join("config/.install-dir-unwritable");
    if std::fs::read_to_string(&marker).is_ok_and(|m| m.trim() == install.to_string_lossy()) {
        return Some(user);
    }
    let install_config = install.join("config");
    if config_dir_usable(&install_config) {
        return None;
    }
    let user_config = user.join("config");
    std::fs::create_dir_all(&user_config).ok()?;
    if !user_config.join("throne.db").exists() && install_config.join("throne.db").exists() {
        if let Ok(entries) = std::fs::read_dir(&install_config) {
            for e in entries.flatten() {
                if e.path().is_file() {
                    let _ = std::fs::copy(e.path(), user_config.join(e.file_name()));
                }
            }
        }
        tracing::warn!("copied existing config from {}", install_config.display());
    }
    let _ = std::fs::write(&marker, install.to_string_lossy().as_bytes());
    tracing::warn!(
        "{} is not writable, using {}",
        install_config.display(),
        user_config.display()
    );
    Some(user)
}

/// `flag_use_appdata`: started with `-appdata`, so an autostart entry passes it on.
pub static USE_APPDATA: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_equals_value() {
        let a = Args::parse(
            ["--headless", "--data-dir=/var/lib/throne"]
                .map(String::from)
                .into_iter(),
        )
        .unwrap();
        assert!(a.headless);
        assert_eq!(
            a.data_dir().unwrap(),
            PathBuf::from("/var/lib/throne/config")
        );
    }

    #[test]
    fn appdata_without_a_directory() {
        let a = Args::parse(["-appdata", "--debug"].map(String::from).into_iter()).unwrap();
        assert!(a.use_appdata && a.appdata.is_none() && a.debug);
        assert!(a.data_dir().unwrap().ends_with("Throne/config"));
        let a = Args::parse(
            ["-appdata", "/x", "-tray", "-many"]
                .map(String::from)
                .into_iter(),
        )
        .unwrap();
        assert_eq!(a.data_dir().unwrap(), PathBuf::from("/x/config"));
        assert!(a.tray);
    }

    #[test]
    fn parses_flags() {
        let a = Args::parse(
            ["--data-dir", "/x", "--core", "/c", "--debug"]
                .map(String::from)
                .into_iter(),
        )
        .unwrap();
        assert_eq!(
            (a.data_dir.unwrap(), a.core.unwrap(), a.debug),
            (PathBuf::from("/x"), PathBuf::from("/c"), true)
        );
        let d = Args::parse(
            ["-dump-configs", "out", "-appdata", "/a"]
                .map(String::from)
                .into_iter(),
        )
        .unwrap();
        assert_eq!(d.dump_configs, Some(PathBuf::from("out")));
        assert_eq!(d.data_dir().unwrap(), PathBuf::from("/a/config"));
        assert!(Args::parse(["--bogus".to_owned()].into_iter()).is_err());
        assert!(Args::parse(["--core".to_owned()].into_iter()).is_err());
    }
}
