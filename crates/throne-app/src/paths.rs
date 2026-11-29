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
    /// `--api-admin-lan` or `THRONE_API_ADMIN_LAN`: LAN clients may use the management endpoints.
    pub api_admin_lan: bool,
    /// `--api-key-file FILE` or `THRONE_API_KEY_FILE`: the API key from this file, which must hold one.
    pub api_key_file: Option<PathBuf>,
    /// `--api-allow LIST` or `THRONE_API_ALLOW`: the addresses and subnets LAN clients may come from.
    pub api_allow: Option<String>,
    /// Where the API listener came from (`ConfigSource`): "flags", "env" or "default".
    pub api_source: &'static str,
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
    /// Headless or one of its client modes, as `Bootstrap::PreScan` tells from the raw arguments.
    pub headless_mode: bool,
    /// `--check`: the headless preflight (`Preflight::Run`).
    pub check: bool,
    /// `--help`, `-h` or `--help-all` in headless mode.
    pub help: bool,
    /// `--service` (Windows' Service Control Manager, not ported).
    pub service: bool,
    /// `--no-kill-switch` or `THRONE_KILL_SWITCH=0`: accepted and checked; throne-rs has no kill switch yet.
    pub no_kill_switch: bool,
    /// `--log-format` or `THRONE_LOG_FORMAT` (headless).
    pub log_format: crate::logging::Format,
    /// `THRONE_API_KEY_FILE` named the key file, not `--api-key-file`.
    pub api_key_file_from_env: bool,
}

/// 1.4.5's headless option names, which take one dash as well as two (`ParseAsLongOptions`).
const HEADLESS_OPTIONS: &[&str] = &[
    "headless",
    "data-dir",
    "appdata",
    "restart-mode",
    "no-resume",
    "no-kill-switch",
    "log-format",
    "api-listen",
    "api-key-file",
    "api-admin-lan",
    "api-allow",
    "health",
    "print-connection",
    "check",
    "service",
    "debug",
    "help",
    "help-all",
    "version",
];

/// `bootstrapOptionName`.
fn option_name(arg: &str) -> Option<&str> {
    let rest = arg.strip_prefix('-')?;
    Some(rest.strip_prefix('-').unwrap_or(rest))
}

/// `bootstrapEnvTruthy`.
fn env_truthy(name: &str) -> bool {
    let v = std::env::var(name)
        .unwrap_or_default()
        .trim()
        .to_lowercase();
    !v.is_empty() && !matches!(v.as_str(), "0" | "false" | "no" | "off")
}

/// `QDir::cleanPath` of an absolute path: no `.`, `..` resolved lexically.
pub fn clean_path(path: &std::path::Path) -> PathBuf {
    use std::path::Component;
    let path = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(c);
                }
            }
            other => out.push(other),
        }
    }
    out
}

impl Args {
    pub fn parse(it: impl Iterator<Item = String>) -> Result<Self> {
        let raw: Vec<String> = it.collect();
        // `Bootstrap::PreScan`.
        let names: Vec<&str> = raw.iter().filter_map(|a| option_name(a)).collect();
        let client_raw = names
            .iter()
            .any(|n| matches!(*n, "health" | "print-connection" | "check"));
        let headless_mode = client_raw
            || names.iter().any(|n| matches!(*n, "headless" | "service"))
            || env_truthy("THRONE_HEADLESS");
        // `HeadlessCli::Parse` reports a usage error with a pointer to the options.
        let usage = |message: String| {
            if headless_mode {
                anyhow::anyhow!("{message}\nThe options: Throne --headless --help")
            } else {
                anyhow::anyhow!("{message}")
            }
        };
        // `--name=value` is `--name value`, as Qt's command-line parser reads it.
        let mut it = raw
            .into_iter()
            .map(|arg| match arg.strip_prefix('-') {
                Some(rest)
                    if headless_mode
                        && !rest.starts_with('-')
                        && HEADLESS_OPTIONS.contains(&rest.split('=').next().unwrap_or(rest)) =>
                {
                    format!("--{rest}")
                }
                _ => arg,
            })
            .flat_map(|arg| match arg.split_once('=') {
                Some((name, value)) if arg.starts_with('-') && !name.is_empty() => {
                    vec![name.to_owned(), value.to_owned()]
                }
                _ => vec![arg],
            })
            .peekable();
        let mut a = Self {
            headless_mode,
            ..Self::default()
        };
        let mut restart_mode: Option<String> = None;
        let mut log_format: Option<String> = None;
        while let Some(arg) = it.next() {
            let mut value = |name: &str| {
                it.next().ok_or_else(|| {
                    if headless_mode {
                        usage(format!("Missing value after '{name}'."))
                    } else {
                        anyhow::anyhow!("{name} needs a value")
                    }
                })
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
                "--api-key-file" => {
                    let v = value("--api-key-file")?;
                    if v.trim().is_empty() {
                        bail!("--api-key-file needs a file path");
                    }
                    a.api_key_file = Some(PathBuf::from(v));
                }
                "--api-allow" => {
                    let v = value("--api-allow")?;
                    check_allow("--api-allow", &v)?;
                    a.api_allow = Some(v);
                }
                "--print-connection" => a.print_connection = true,
                "--health" => a.health = true,
                "--check" => a.check = true,
                "--help" | "-h" | "--help-all" | "-?" if headless_mode => a.help = true,
                "--service" => a.service = true,
                "--no-kill-switch" => a.no_kill_switch = true,
                "--no-resume" => a.no_resume = true,
                "--restart-mode" => restart_mode = Some(value("--restart-mode")?),
                "--log-format" => log_format = Some(value("--log-format")?),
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
                other if headless_mode => {
                    let name = option_name(other).unwrap_or(other);
                    return Err(usage(format!("Unknown option '{name}'.")));
                }
                other => bail!(
                    "unknown argument {other:?}\nusage: Throne [--data-dir DIR | -appdata DIR] [--core PATH] [--debug] [--smoke LINK|profile:ID] [--url-test ID,…] [--import FILE] [--sub-add URL [--name N] [--no-update] [--no-auto-update]] [--sub-update ID,…|all] [-dump-configs OUT -appdata DIR] [--version]"
                ),
            }
        }
        if headless_mode {
            // `HeadlessCli::Parse`, in its order: help and version first.
            if a.help || a.version {
                return Ok(a);
            }
            if let Some(p) = a.positional.first() {
                return Err(usage(format!(
                    "unexpected argument \"{p}\": links and files are imported with thronectl"
                )));
            }
            let clients: Vec<&str> = [
                ("--health", a.health),
                ("--print-connection", a.print_connection),
                ("--check", a.check),
            ]
            .into_iter()
            .filter_map(|(flag, set)| set.then_some(flag))
            .collect();
            if clients.len() > 1 {
                return Err(usage(format!(
                    "{} cannot be combined",
                    clients.join(" and ")
                )));
            }
            // The pre-scan saw raw argv; a client flag swallowed as another option's value would flip the mode.
            if client_raw == clients.is_empty() {
                return Err(usage(
                    "--health, --print-connection or --check appears as the value of another option"
                        .into(),
                ));
            }
            // Windows: `--service` is answered later, as 1.4.5's main does before any parse.
            if a.service && !cfg!(windows) {
                return Err(usage("--service is for Windows only (it runs Throne under the Windows Service Control Manager); here a systemd unit, a launchd plist or a container runs Throne headless".into()));
            }
            if a.data_dir
                .as_ref()
                .is_some_and(|d| d.to_string_lossy().trim().is_empty())
            {
                return Err(usage("--data-dir needs a directory".into()));
            }
        }
        if let Some(v) = restart_mode {
            a.restart_mode = crate::restart::parse(&v).ok_or_else(|| {
                usage(format!(
                    "--restart-mode must be auto, exit or exec, not \"{v}\""
                ))
            })?;
        } else if let Ok(v) = std::env::var("THRONE_RESTART_MODE")
            && !v.is_empty()
        {
            a.restart_mode = crate::restart::parse(&v).ok_or_else(|| {
                usage(format!(
                    "THRONE_RESTART_MODE must be auto, exit or exec, not \"{v}\""
                ))
            })?;
        }
        if !a.headless && env_truthy("THRONE_HEADLESS") {
            a.headless = true;
        }
        if let Ok(v) = std::env::var("THRONE_RESUME")
            && !v.is_empty()
        {
            match parse_bool(&v) {
                Some(true) => {}
                Some(false) => a.no_resume = true,
                None => {
                    return Err(usage(format!(
                        "THRONE_RESUME must be 1, true, yes, on, 0, false, no or off, not \"{v}\""
                    )));
                }
            }
        }
        if headless_mode {
            if let Ok(v) = std::env::var("THRONE_KILL_SWITCH")
                && !v.is_empty()
            {
                match parse_bool(&v) {
                    Some(true) => {}
                    Some(false) => a.no_kill_switch = true,
                    None => {
                        return Err(usage(format!(
                            "THRONE_KILL_SWITCH must be 1, true, yes, on, 0, false, no or off, not \"{v}\""
                        )));
                    }
                }
            }
            if let Some(v) = log_format {
                a.log_format = crate::logging::parse(&v).ok_or_else(|| {
                    usage(format!(
                        "--log-format must be auto, journal or plain, not \"{v}\""
                    ))
                })?;
            } else if let Ok(v) = std::env::var("THRONE_LOG_FORMAT")
                && !v.is_empty()
            {
                a.log_format = crate::logging::parse(&v).ok_or_else(|| {
                    usage(format!(
                        "THRONE_LOG_FORMAT must be auto, journal or plain, not \"{v}\""
                    ))
                })?;
            }
        }
        // `HeadlessApi::ParseOverlay`: a flag wins over its variable.
        a.api_source = if a.api_listen.is_some() {
            "flags"
        } else {
            "default"
        };
        if a.api_listen.is_none()
            && let Ok(v) = std::env::var("THRONE_API_LISTEN")
            && !v.is_empty()
        {
            a.api_listen = Some(v);
            a.api_source = "env";
        }
        if a.api_key_file.is_none()
            && let Ok(v) = std::env::var("THRONE_API_KEY_FILE")
            && !v.is_empty()
        {
            if v.trim().is_empty() {
                bail!("THRONE_API_KEY_FILE needs a file path");
            }
            a.api_key_file = Some(PathBuf::from(v));
            a.api_key_file_from_env = true;
        }
        if !a.api_admin_lan
            && let Ok(v) = std::env::var("THRONE_API_ADMIN_LAN")
            && !v.is_empty()
        {
            a.api_admin_lan = parse_bool(&v).ok_or_else(|| {
                anyhow::anyhow!(
                    "THRONE_API_ADMIN_LAN: \"{v}\" is not 1/true/yes/on or 0/false/no/off"
                )
            })?;
        }
        // An empty value (an unset shell or compose variable) must not widen the list to every address.
        if a.api_allow.is_none()
            && let Some(v) = std::env::var_os("THRONE_API_ALLOW")
        {
            let v = v.to_string_lossy().into_owned();
            check_allow("THRONE_API_ALLOW", &v)?;
            a.api_allow = Some(v);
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
        // Headless and its clients (`HeadlessCli::ResolveDataDir`): the directory holding config/.
        if self.headless || self.health || self.print_connection || self.check {
            return headless_data_dir().map(|(d, _)| d.join("config"));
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

    /// `HeadlessCli::ResolveDataDir` for the client modes: the data dir (absolute and clean, holding config/)
    /// and where it came from, as `--check` names it.
    pub fn headless_wd(&self) -> Result<(PathBuf, &'static str)> {
        if let Some(d) = self.data_dir.as_ref().or(self.appdata.as_ref()) {
            return Ok((clean_path(d), "--data-dir"));
        }
        headless_data_dir().map(|(d, source)| (clean_path(&d), source))
    }

    pub fn core_launch(&self, data_dir: &std::path::Path) -> Result<CoreLaunch> {
        let mut launch = CoreLaunch::beside_current_exe()?;
        if let Some(core) = &self.core {
            launch.core_path = core.clone();
        }
        // `XRAY_LOCATION_ASSET` = `GetBasePath()`: the directory holding `config/` (1.4.5 sets it to `wd`).
        launch.asset_dir = data_dir
            .parent()
            .map_or_else(|| data_dir.to_path_buf(), std::path::Path::to_path_buf);
        launch.work_dir = Some(data_dir.to_path_buf());
        launch.debug = self.debug;
        Ok(launch)
    }
}

/// `QStandardPaths::AppConfigLocation` for an application named Throne.
/// `ResolveDataDir` without `--data-dir`: `THRONE_DATA_DIR`, then systemd's `STATE_DIRECTORY`, then the root
/// default, then the per-user location (which needs a home).
fn headless_data_dir() -> Result<(PathBuf, &'static str)> {
    let env = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty());
    let absolute = |p: PathBuf| std::path::absolute(&p).unwrap_or(p);
    if let Some(d) = env("THRONE_DATA_DIR") {
        return Ok((absolute(d.into()), "THRONE_DATA_DIR"));
    }
    #[cfg(unix)]
    {
        if let Some(d) = env("STATE_DIRECTORY")
            && let Some(first) = d
                .to_string_lossy()
                .split(':')
                .next()
                .filter(|f| !f.is_empty())
        {
            return Ok((absolute(first.into()), "STATE_DIRECTORY"));
        }
        // `headlessCliRootDefault`.
        if rustix::process::geteuid().is_root() {
            if cfg!(target_os = "linux") {
                return Ok(("/var/lib/throne".into(), "root default"));
            }
            if cfg!(target_os = "macos") {
                return Ok(("/Library/Application Support/Throne".into(), "root default"));
            }
        }
        let home = env("HOME").map(PathBuf::from).unwrap_or_default();
        let xdg = cfg!(target_os = "linux")
            && env("XDG_CONFIG_HOME").is_some_and(|x| std::path::Path::new(&x).is_absolute());
        if !xdg && (home.as_os_str().is_empty() || home == std::path::Path::new("/")) {
            bail!(
                "HOME is not set (or is /), so there is no per-user data directory; pass --data-dir DIR or set THRONE_DATA_DIR"
            );
        }
    }
    Ok((app_config_location(), "user config"))
}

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

/// `headlessApiParseBool`.
fn parse_bool(text: &str) -> Option<bool> {
    match text.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

/// `headlessApiValidAllow`: stricter than `remote_api_allow`, which drops bad entries.
fn check_allow(origin: &str, text: &str) -> Result<()> {
    let entries: Vec<&str> = text
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|e| !e.is_empty())
        .collect();
    let why = if entries.is_empty() {
        Some("it is empty; give at least one IPv4/IPv6 address or subnet".to_owned())
    } else {
        entries
            .iter()
            .find(|e| crate::headless::parse_allow_list(e).len() != 1)
            .map(|e| format!("\"{e}\" is not an IPv4/IPv6 address or subnet"))
    };
    match why {
        Some(why) => bail!("{origin}: {why}"),
        None => Ok(()),
    }
}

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
