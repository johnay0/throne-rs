//! Granting the core the privileges Tun mode needs (`requestCorePrivileges` in
//! `src/ui/mainWindow/mainwindow_policy.cpp`, `src/sys/linux/LinuxCap.cpp`): the core becomes setuid root,
//! so Throne itself keeps running as the user.

use std::path::Path;

/// Whether the core can be granted privileges here, and why not.
pub fn can_grant() -> Result<(), String> {
    imp::can_grant()
}

/// Makes `core` setuid root after the system's own authentication prompt. The core must be restarted to use it.
pub fn grant_core(core: &Path) -> Result<(), String> {
    imp::grant(core)
}

#[cfg(target_os = "linux")]
mod imp {
    use std::path::Path;
    use std::process::{Command, Stdio};

    /// `Linux_FindCapProgsExec`: PATH, then /usr/sbin and /sbin.
    fn find(name: &str) -> String {
        let path = std::env::var_os("PATH").unwrap_or_default();
        std::env::split_paths(&path)
            .chain(["/usr/sbin", "/sbin"].map(Into::into))
            .map(|d| d.join(name))
            .find(|p| p.is_file())
            .map_or_else(|| name.to_owned(), |p| p.to_string_lossy().into_owned())
    }

    /// `Linux_HavePkexec`.
    pub fn can_grant() -> Result<(), String> {
        let ok = Command::new("pkexec")
            .arg("--help")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if ok {
            Ok(())
        } else {
            Err("Please install \"pkexec\" first.".into())
        }
    }

    fn pkexec(program: &str, args: &[&str]) -> Result<(), String> {
        let status = Command::new("pkexec")
            .arg(find(program))
            .args(args)
            .status()
            .map_err(|e| format!("pkexec: {e}"))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!(
                "Failed to run {program} {} code is {}",
                args.join(" "),
                status.code().unwrap_or(-1)
            ))
        }
    }

    pub fn grant(core: &Path) -> Result<(), String> {
        can_grant()?;
        let core = core.to_string_lossy();
        // A failed chown is only logged in 1.4.5; the setuid bit is what matters.
        if let Err(e) = pkexec("chown", &["root:root", &core]) {
            tracing::warn!("{e}");
        }
        pkexec("chmod", &["u+s", &core])
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use std::path::Path;
    use std::process::Command;

    pub fn can_grant() -> Result<(), String> {
        Ok(())
    }

    /// `Mac_Run_Command`: the user types the password into Terminal.
    pub fn grant(core: &Path) -> Result<(), String> {
        let core = core.to_string_lossy().replace('\'', "'\\''");
        let command = format!("sudo chown root:wheel '{core}' && sudo chmod u+s '{core}'");
        let script = format!(
            "tell application \"Terminal\" to do script \"{}\"",
            command.replace('"', "\\\"")
        );
        let status = Command::new("osascript")
            .args(["-e", &script])
            .status()
            .map_err(|e| e.to_string())?;
        if status.success() {
            Ok(())
        } else {
            Err(format!(
                "Failed to run {command} with {}",
                status.code().unwrap_or(-1)
            ))
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
mod imp {
    use std::path::Path;

    pub fn can_grant() -> Result<(), String> {
        Err("granting the core privileges is not supported by throne-rs on this system yet; run Throne as administrator".into())
    }

    pub fn grant(_core: &Path) -> Result<(), String> {
        can_grant()
    }
}
