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
    /// `-dump-configs OUT`: write every generated config offline, like Throne's flag of the same name.
    pub dump_configs: Option<PathBuf>,
    /// `-appdata DIR`: the data dir's parent; the database lives in `DIR/config` (Throne's layout).
    pub appdata: Option<PathBuf>,
}

impl Args {
    pub fn parse(mut it: impl Iterator<Item = String>) -> Result<Self> {
        let mut a = Self::default();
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
                    "unknown argument {other:?}\nusage: Throne [--data-dir DIR | -appdata DIR] [--core PATH] [--debug] [--smoke LINK|profile:ID] [--url-test ID,…] [-dump-configs OUT -appdata DIR] [--version]"
                ),
            }
        }
        Ok(a)
    }

    /// `--data-dir`, then `-appdata DIR` (`DIR/config`), then `THRONE_DATA_DIR`, then portable
    /// `<app dir>/config` like Throne's default.
    pub fn data_dir(&self) -> Result<PathBuf> {
        if let Some(d) = &self.data_dir {
            return Ok(d.clone());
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
