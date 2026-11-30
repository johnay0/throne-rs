//! `HeadlessCli` (`src/engine/headless/HeadlessCli.cpp`) and the start of `RunHeadless`: the headless help
//! and its client modes (`--health`, `--print-connection`, `--check`), which never take the data-dir lock,
//! open the database or create anything.

use std::path::Path;

/// `HeadlessCli::HelpText` after Qt's usage line: 1.4.5's options, environment, exit codes and recovery notes.
/// `--service` stays hidden: throne-rs does not run under the Windows Service Control Manager.
const HELP_BEFORE_DATA_DIR: &str = r#"Throne without a window, driven through the Throne API (thronectl). One or two dashes both work for every option.

Options:
  -h, --help                   Displays help on commandline options.
  --help-all                   Displays help, including generic Qt options.
  -v, --version                Displays version information.
"#;

#[cfg(not(windows))]
const HELP_DATA_DIR: &str = r#"  --data-dir, --appdata <DIR>  Data directory (THRONE_DATA_DIR). Default:
                               $STATE_DIRECTORY, then /var/lib/throne as root on
                               Linux (/Library/Application Support/Throne on
                               macOS), else the per-user configuration directory
                               (such as ~/.config/Throne). A portable desktop
                               install keeps its data next to the program: pass
                               --data-dir <program directory> to share it.
"#;

#[cfg(windows)]
const HELP_DATA_DIR: &str = r#"  --data-dir, --appdata <DIR>  Data directory (THRONE_DATA_DIR). Default:
                               %ProgramData%\Throne with --service or as
                               LocalSystem, else the per-user configuration
                               directory (%LOCALAPPDATA%\Throne). A portable
                               desktop install keeps its data next to the
                               program: pass --data-dir <program directory> to
                               share it.
"#;

const HELP_AFTER_DATA_DIR: &str = r#"  --restart-mode <MODE>        What a restart request (exit code 75) does: exit
                               leaves it to the service manager, exec re-runs
                               Throne in place (on Windows: starts a new Throne
                               process), auto picks exit under systemd, launchd,
                               a container init or as a Windows service and exec
                               otherwise (THRONE_RESTART_MODE). Default: auto.
  --no-resume                  Do not reconnect the last profile at start
                               (THRONE_RESUME=0).
  --no-kill-switch             Keep the kill switch off for this run even when
                               the settings turn it on; profiles stay refused
                               until kill_switch is turned off
                               (THRONE_KILL_SWITCH=0).
  --log-format <FORMAT>        Log format on stderr: auto, journal (systemd
                               priority prefixes) or plain (THRONE_LOG_FORMAT).
                               Default: auto.
  --api-listen <LISTEN>        Throne API listener: PORT, IPv4:PORT,
                               [IPv6]:PORT, *:PORT, or off (THRONE_API_LISTEN).
                               Default: 127.0.0.1:9095, unless the settings
                               enable the API.
  --api-key-file <FILE>        Throne API key file; it must exist (create it
                               with: thronectl keygen -o FILE)
                               (THRONE_API_KEY_FILE). Default: <data
                               dir>/config/api.key, created on the first start.
  --api-admin-lan              Accept management requests from the local
                               network, not only from this device
                               (THRONE_API_ADMIN_LAN=1).
  --api-allow <LIST>           Addresses or subnets allowed to use a non-local
                               API listener, separated by commas or spaces
                               (THRONE_API_ALLOW). An empty value, or one with
                               only separators, exits 64; leave THRONE_API_ALLOW
                               unset to allow every address.
  --health                     Ask the running instance for its health and
                               print one JSON line; exit 0 healthy, 1 not
                               healthy or starting, 2 no answer.
  --print-connection           Print "export THRONE_ADDR=..." and "export
                               THRONE_KEY_FILE=..." lines for thronectl: eval
                               "$(Throne --print-connection)".
  --check                      Check whether this host can run Throne headless
                               (data dir, TLS, core, Tun, kill switch, ports)
                               and print one line per item.
  --debug                      Debug logging.

Environment:
  THRONE_HEADLESS=1   run headless without --headless
  Every option above names its variable; a flag wins over its variable.

Exit codes:
  0   stopped (SIGTERM, SIGINT, Ctrl+C, a service stop, thronectl shutdown); --health: healthy; --check:
      nothing failed
  1   start failed (data dir lock, instance socket, database (transient), core IPC listener, API address
      never appeared); --health: not healthy or still starting; --check: an item failed
  2   --health: no instance answered; --print-connection: the API is off or not listening, or its key is not
      in a file
  3   the data directory is in use by another Throne
  64  bad option, option value or environment value; --service not started by the Windows service manager
  70  the core kept failing and Throne gave up, or it was not usable for 60 s (see Recovery)
  71  the progress watchdog found the engine stuck (a profile connecting for 180 s or stopping for 90 s)
  75  restart requested (thronectl restart, SIGHUP, backup restore) with --restart-mode exit, or as a
      Windows service
  78  configuration error (data directory, API key file, API listener, unusable database file)

Recovery:
  If saved settings keep Throne unreachable (kill switch, Tun), start it once with --no-resume
  --no-kill-switch: no profile starts and the kill switch stays off for that run, so thronectl on this host
  can change the settings. After three boots in a row without a working core, Throne stays up (degraded
  core_gave_up) instead of exiting 70 or 71, so the API stays reachable."#;

#[cfg(windows)]
const HELP_WINDOWS: &str = r#"

Windows:
  Throne.exe returns to the prompt at once. For the exit code run it with start "" /wait Throne.exe ... in
  cmd, or with Start-Process -Wait -PassThru in PowerShell."#;

#[cfg(not(windows))]
const HELP_WINDOWS: &str = "";

/// `ExitCode::Usage`.
const EXIT_USAGE: i32 = 64;
/// `ExitCode::Config`.
const EXIT_CONFIG: i32 = 78;

/// The help as `Throne --headless --help` prints it.
pub fn help() -> String {
    let program = std::env::args().next().unwrap_or_else(|| "Throne".into());
    format!(
        "Usage: {program} [options]\n{HELP_BEFORE_DATA_DIR}{HELP_DATA_DIR}{HELP_AFTER_DATA_DIR}{HELP_WINDOWS}"
    )
}

/// `HeadlessCli::ResolveDataDir(create = false)`: the data dir and its source; a path that exists and is
/// not a directory is refused.
fn resolve(args: &crate::paths::Args) -> Result<(std::path::PathBuf, &'static str), String> {
    let (wd, source) = args.headless_wd().map_err(|e| format!("{e:#}"))?;
    if wd.exists() && !wd.is_dir() {
        return Err(format!("{} exists and is not a directory", wd.display()));
    }
    Ok((wd, source))
}

/// Answers what headless mode settles before anything else: its help, `--service` (Windows), and the client
/// modes. `Some(exit code)` when the process is done.
pub fn early(args: &crate::paths::Args) -> Option<i32> {
    if !args.headless_mode {
        return None;
    }
    if args.help {
        println!("{}", help().trim());
        return Some(0);
    }
    if args.service && cfg!(windows) {
        eprintln!(
            "--service: Throne was not started by the Windows Service Control Manager; install the service with install-service.bat, or run without --service"
        );
        return Some(EXIT_USAGE);
    }
    if !(args.check || args.health || args.print_connection) {
        return None;
    }
    // `HeadlessApi::ParseOverlay` runs before the data dir resolves.
    let origin = if args.api_source == "env" {
        "THRONE_API_LISTEN"
    } else {
        "--api-listen"
    };
    let listen = match args
        .api_listen
        .as_deref()
        .map(crate::preflight::parse_listen)
    {
        Some(Err(why)) => {
            eprintln!("{origin}: {why}");
            return Some(EXIT_USAGE);
        }
        Some(Ok(l)) => Some(l),
        None => None,
    };
    let (wd, source) = match resolve(args) {
        Ok(r) => r,
        // --check exits 0 or 1 only: a data dir it cannot resolve is one of its failures.
        Err(e) if args.check => {
            println!("[FAIL] data dir: {e}");
            return Some(1);
        }
        Err(e) => {
            eprintln!("{e}");
            return Some(EXIT_CONFIG);
        }
    };
    let config = wd.join("config");
    if args.health {
        return Some(crate::headless_instance::run_health(&wd));
    }
    if args.print_connection {
        return Some(crate::headless_instance::run_print_connection(
            &wd,
            &config,
            args.api_listen.as_deref(),
        ));
    }
    let core = args.core.clone().unwrap_or_else(|| {
        std::env::current_exe()
            .ok()
            .and_then(|e| e.parent().map(Path::to_path_buf))
            .unwrap_or_default()
            .join(throne_ipc::process::CORE_EXE_NAME)
    });
    let key_file = args
        .api_key_file
        .as_ref()
        .map(|f| crate::paths::clean_path(f));
    Some(crate::preflight::run(crate::preflight::Options {
        wd,
        source,
        core,
        restart_mode: args.restart_mode,
        no_kill_switch: args.no_kill_switch,
        overlay: crate::preflight::Overlay {
            listen,
            listen_origin: origin,
            key_file,
            key_file_from_env: args.api_key_file_from_env,
        },
    }))
}

/// `RunHeadless`'s `OpenDataDir` failure: a database restarting cannot fix (corrupt, not a database, read-only, or
/// a file this user may not open) exits 78 with advice; anything else exits 1. Logs the line and answers the code.
pub fn database_unusable(config_dir: &std::path::Path, error: &throne_db::DbError) -> i32 {
    let what = match error {
        throne_db::DbError::Sqlite(e) => e.to_string(),
        other => other.to_string(),
    };
    // SQLite's own text, as 1.4.5's exception has it; rusqlite adds the file to a failed open.
    let shown = config_dir.join("throne.db").display().to_string();
    let what = what
        .strip_suffix(&format!(": {shown}"))
        .map_or_else(|| what.clone(), str::to_owned);
    // `headlessMainDbPrimary`.
    let primary = match error {
        throne_db::DbError::Sqlite(rusqlite::Error::SqliteFailure(e, _)) => e.extended_code & 0xff,
        _ => -1,
    };
    let mut db_file = config_dir.join("throne.db");
    let mut denied = false;
    if primary == rusqlite::ffi::SQLITE_CANTOPEN || primary == rusqlite::ffi::SQLITE_READONLY {
        // The stats DB recreates itself unless it cannot even be moved aside.
        for name in ["throne.db", "throne_stats.db"] {
            let file = config_dir.join(name);
            if db_files_denied(&file) {
                db_file = file;
                denied = true;
                break;
            }
        }
    }
    // `IsFatalDbError`, or a CANTOPEN this user is denied: restarting cannot fix the file itself.
    let fatal = matches!(
        primary,
        rusqlite::ffi::SQLITE_READONLY
            | rusqlite::ffi::SQLITE_CORRUPT
            | rusqlite::ffi::SQLITE_NOTADB
    ) || (primary == rusqlite::ffi::SQLITE_CANTOPEN && denied);
    if fatal {
        let path = db_file.display();
        // `headlessMainDbAdvice`.
        let advice = if primary == rusqlite::ffi::SQLITE_READONLY
            || primary == rusqlite::ffi::SQLITE_CANTOPEN
        {
            format!("make {path} and its -wal and -shm files writable by the user Throne runs as")
        } else {
            format!(
                "move {path} and its -wal and -shm files aside to start with an empty database, or restore them from a file backup; if the API listener came from the settings, pass --api-listen until the restore"
            )
        };
        tracing::error!("EXIT 78: the database {path} is unusable ({what}); {advice}");
        return EXIT_CONFIG;
    }
    tracing::error!(
        "EXIT 1: could not open the database in {}: {what}",
        config_dir.display()
    );
    1
}

/// `DbFilesDenied`: SQLite reports a file this user may neither read nor write as CANTOPEN.
fn db_files_denied(db_file: &std::path::Path) -> bool {
    if !db_file.exists() {
        return false;
    }
    let mut paths = vec![db_file.to_path_buf()];
    for suffix in ["-wal", "-shm"] {
        let mut name = db_file.as_os_str().to_owned();
        name.push(suffix);
        paths.push(name.into());
    }
    paths.iter().filter(|p| p.exists()).any(|p| {
        #[cfg(unix)]
        {
            use rustix::fs::Access;
            matches!(
                rustix::fs::access(p, Access::READ_OK | Access::WRITE_OK),
                Err(rustix::io::Errno::ACCESS | rustix::io::Errno::PERM)
            )
        }
        #[cfg(not(unix))]
        {
            std::fs::metadata(p).is_ok_and(|m| m.permissions().readonly())
                || std::fs::File::open(p).is_err()
        }
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn help_names_every_option() {
        let help = super::help();
        for option in [
            "--data-dir, --appdata <DIR>",
            "--restart-mode <MODE>",
            "--no-resume",
            "--no-kill-switch",
            "--log-format <FORMAT>",
            "--api-listen <LISTEN>",
            "--api-key-file <FILE>",
            "--api-admin-lan",
            "--api-allow <LIST>",
            "--health",
            "--print-connection",
            "--check",
            "--debug",
            "Exit codes:",
            "Recovery:",
        ] {
            assert!(help.contains(option), "{option}");
        }
        assert!(!help.contains("\n  --service "));
    }
}
