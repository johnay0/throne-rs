//! `ServiceManager::ChildEnvironment`: what the core, the guard and `--check`'s core must not inherit from
//! Throne's own environment. The service manager's variables are Throne's alone (a child that answered
//! `NOTIFY_SOCKET` or took `LISTEN_FDS` would speak for Throne), and of the `THRONE_*` variables only the
//! ones the core reads pass.

use std::ffi::{OsStr, OsString};

const MANAGER_VARS: &[&str] = &[
    "NOTIFY_SOCKET",
    "WATCHDOG_USEC",
    "WATCHDOG_PID",
    "LISTEN_PID",
    "LISTEN_FDS",
    "LISTEN_FDNAMES",
    "CREDENTIALS_DIRECTORY",
];

/// The only `THRONE_*` variables the core reads (`core/main.go`, `core/internal/guard`).
const CORE_VARS: &[&str] = &["THRONE_CORE_SOCKET", "THRONE_CORE_DEBUG", "THRONE_GUARD"];

/// Windows' environment names ignore case.
fn same(a: &str, b: &str) -> bool {
    if cfg!(windows) {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}

/// Whether a child of Throne keeps the variable `name`.
pub fn kept(name: &OsStr) -> bool {
    let name = name.to_string_lossy();
    if MANAGER_VARS.iter().any(|m| same(&name, m)) {
        return false;
    }
    let throne = name.get(..7).is_some_and(|p| {
        if cfg!(windows) {
            p.eq_ignore_ascii_case("THRONE_")
        } else {
            p == "THRONE_"
        }
    });
    !throne || CORE_VARS.iter().any(|c| same(&name, c))
}

/// The variables of this process a child must not inherit, for `Command::env_remove`.
pub fn removals() -> Vec<OsString> {
    std::env::vars_os()
        .map(|(k, _)| k)
        .filter(|k| !kept(k))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_only_what_the_core_reads() {
        for gone in [
            "NOTIFY_SOCKET",
            "WATCHDOG_USEC",
            "WATCHDOG_PID",
            "LISTEN_PID",
            "LISTEN_FDS",
            "LISTEN_FDNAMES",
            "CREDENTIALS_DIRECTORY",
            "THRONE_HEADLESS",
            "THRONE_API_KEY_FILE",
            "THRONE_RESTART_INHERITED",
            "THRONE_RESTART_EXECED",
            "THRONE_DATA_DIR",
        ] {
            assert!(!kept(OsStr::new(gone)), "{gone}");
        }
        for stays in [
            "THRONE_CORE_SOCKET",
            "THRONE_CORE_DEBUG",
            "THRONE_GUARD",
            "PATH",
            "HOME",
            "THRONE",
            "XTHRONE_A",
        ] {
            assert!(kept(OsStr::new(stays)), "{stays}");
        }
        assert_eq!(kept(OsStr::new("throne_headless")), !cfg!(windows));
    }
}
