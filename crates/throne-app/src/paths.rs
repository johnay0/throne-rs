//! Command-line flags and data/core locations (`src/engine/app/Bootstrap.cpp`).

use std::path::PathBuf;

use anyhow::{Result, bail};
use throne_ipc::CoreLaunch;

#[derive(Debug, Default)]
pub struct Args {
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
}

impl Args {
    pub fn parse(mut it: impl Iterator<Item = String>) -> Result<Self> {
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
                "-appdata" | "--appdata" => a.appdata = Some(value("-appdata")?.into()),
                "-debug" | "--debug" => a.debug = true,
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

    /// `--data-dir`, then `-appdata DIR` (`DIR/config`), then `THRONE_DATA_DIR`, then portable
    /// `<app dir>/config` like Throne's default.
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
        let exe = std::env::current_exe()?;
        Ok(exe
            .parent()
            .map(PathBuf::from)
            .unwrap_or_default()
            .join("config"))
    }

    pub fn core_launch(&self, data_dir: &std::path::Path) -> Result<CoreLaunch> {
        let mut launch = CoreLaunch::beside_current_exe()?;
        if let Some(core) = &self.core {
            launch.core_path = core.clone();
        }
        launch.asset_dir = data_dir.to_path_buf();
        launch.debug = self.debug;
        Ok(launch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
