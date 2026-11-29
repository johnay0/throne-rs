//! `AutoRun` (`src/sys/*/AutoRun.cpp`): start Throne at logon.
//! - Linux: an XDG autostart entry, `~/.config/autostart/Throne.desktop`, running `-tray` (and `-appdata`).
//! - macOS: a login item for the app bundle (System Events; 1.4.5 used the retired LSSharedFileList API).
//! - Windows: a per-user Task Scheduler logon task, "Throne AutoRun <md5>", registered with `schtasks.exe`
//!   from 1.4.5's task XML; the task-COM repairs (`AutoRun_FixTaskIfNeeded`, the Run-key migration) are not
//!   ported.

use std::path::{Path, PathBuf};

/// What the entry starts.
#[derive(Debug, Clone)]
pub struct Launch {
    /// The executable (on Linux, `$APPIMAGE` when set).
    pub exe: PathBuf,
    /// `flag_use_appdata`: add `-appdata`.
    pub use_appdata: bool,
    /// Windows: run at the highest level (`autoRunElevated`).
    pub elevated: bool,
}

const APP_NAME: &str = "Throne";

#[cfg(target_os = "linux")]
fn autostart_dir() -> Option<PathBuf> {
    let config = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|d| !d.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| Path::new(&h).join(".config")))?;
    Some(config.join("autostart"))
}

/// The entry Linux writes, as `AutoRun_SetEnabled` writes it.
pub fn desktop_entry(launch: &Launch) -> String {
    let mut exec = vec![launch.exe.display().to_string(), "-tray".into()];
    if launch.use_appdata {
        exec.push("-appdata".into());
    }
    format!(
        "[Desktop Entry]\nName={APP_NAME}\nExec={}\nTerminal=false\nCategories=Network\nType=Application\nStartupNotify=false\nX-GNOME-Autostart-enabled=true\n",
        exec.join(" ")
    )
}

#[cfg(target_os = "linux")]
pub fn set_enabled(enable: bool, launch: &Launch) -> Result<(), String> {
    let dir = autostart_dir().ok_or("No home directory")?;
    let file = dir.join(format!("{APP_NAME}.desktop"));
    if enable {
        let mut launch = launch.clone();
        if let Some(image) = std::env::var_os("APPIMAGE").filter(|a| !a.is_empty()) {
            launch.exe = image.into();
        }
        std::fs::create_dir_all(&dir)
            .map_err(|_| format!("Could not create {}/", dir.display()))?;
        std::fs::write(&file, desktop_entry(&launch)).map_err(|e| e.to_string())
    } else if file.exists() {
        std::fs::remove_file(&file).map_err(|e| e.to_string())
    } else {
        Ok(())
    }
}

#[cfg(target_os = "linux")]
pub fn is_enabled(_launch: &Launch) -> bool {
    autostart_dir().is_some_and(|d| d.join(format!("{APP_NAME}.desktop")).exists())
}

#[cfg(target_os = "macos")]
fn bundle(launch: &Launch) -> PathBuf {
    // Contents/MacOS/Throne → the .app.
    launch
        .exe
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .unwrap_or_else(|| launch.exe.clone())
}

#[cfg(target_os = "macos")]
fn osascript(script: &str) -> Result<String, String> {
    let out = std::process::Command::new("osascript")
        .args(["-e", script])
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    } else {
        Err("Could not update the login items".into())
    }
}

#[cfg(target_os = "macos")]
pub fn set_enabled(enable: bool, launch: &Launch) -> Result<(), String> {
    let path = bundle(launch).display().to_string().replace('"', "\\\"");
    let script = if enable {
        format!(
            "tell application \"System Events\" to make login item at end with properties {{path:\"{path}\", hidden:false}}"
        )
    } else {
        format!(
            "tell application \"System Events\" to delete (every login item whose path is \"{path}\")"
        )
    };
    osascript(&script).map(|_| ())
}

#[cfg(target_os = "macos")]
pub fn is_enabled(launch: &Launch) -> bool {
    let path = bundle(launch).display().to_string().replace('"', "\\\"");
    osascript(&format!(
        "tell application \"System Events\" to count (every login item whose path is \"{path}\")"
    ))
    .is_ok_and(|n| n.parse::<u32>().unwrap_or(0) > 0)
}

/// `autoRunTaskName`: "Throne AutoRun " and 8 hex digits of the seed's MD5.
pub fn task_name(seed: &str) -> String {
    use md5::Digest;
    let hash = md5::Md5::digest(seed.as_bytes());
    let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
    format!("Throne AutoRun {}", &hex[..8])
}

/// `toHtmlEscaped`.
fn html_escaped(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// `autoRunTaskXml`.
pub fn task_xml(user_name: &str, user_sid: &str, elevated: bool, exe: &str) -> String {
    let run_level = if elevated {
        "HighestAvailable"
    } else {
        "LeastPrivilege"
    };
    format!(
        concat!(
            "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n",
            "<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\n",
            "  <RegistrationInfo>\n",
            "    <Author>{author}</Author>\n",
            "  </RegistrationInfo>\n",
            "  <Triggers>\n",
            "    <LogonTrigger>\n",
            "      <Enabled>true</Enabled>\n",
            "      <UserId>{sid}</UserId>\n",
            "    </LogonTrigger>\n",
            "  </Triggers>\n",
            "  <Principals>\n",
            "    <Principal id=\"Author\">\n",
            "      <UserId>{sid}</UserId>\n",
            "      <LogonType>InteractiveToken</LogonType>\n",
            "      <RunLevel>{level}</RunLevel>\n",
            "    </Principal>\n",
            "  </Principals>\n",
            "  <Settings>\n",
            "    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\n",
            "    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\n",
            "    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\n",
            "    <AllowHardTerminate>false</AllowHardTerminate>\n",
            "    <StartWhenAvailable>false</StartWhenAvailable>\n",
            "    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\n",
            "    <IdleSettings>\n",
            "      <StopOnIdleEnd>true</StopOnIdleEnd>\n",
            "      <RestartOnIdle>false</RestartOnIdle>\n",
            "    </IdleSettings>\n",
            "    <AllowStartOnDemand>true</AllowStartOnDemand>\n",
            "    <Enabled>true</Enabled>\n",
            "    <Hidden>false</Hidden>\n",
            "    <RunOnlyIfIdle>false</RunOnlyIfIdle>\n",
            "    <WakeToRun>false</WakeToRun>\n",
            "    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\n",
            "    <Priority>5</Priority>\n",
            "  </Settings>\n",
            "  <Actions Context=\"Author\">\n",
            "    <Exec>\n",
            "      <Command>\"{exe}\"</Command>\n",
            "    </Exec>\n",
            "  </Actions>\n",
            "</Task>"
        ),
        author = html_escaped(user_name),
        sid = user_sid,
        level = run_level,
        exe = html_escaped(exe),
    )
}

#[cfg(windows)]
mod win {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    pub fn schtasks(args: &[&str]) -> Result<String, String> {
        let out = Command::new("schtasks.exe")
            .args(args)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| e.to_string())?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_owned())
        }
    }

    /// `autoRunUserSid`, from `whoami /user /fo csv /nh`.
    pub fn user_sid() -> String {
        Command::new("whoami")
            .args(["/user", "/fo", "csv", "/nh"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .ok()
            .and_then(|o| {
                let text = String::from_utf8_lossy(&o.stdout).into_owned();
                text.trim()
                    .rsplit(',')
                    .next()
                    .map(|s| s.trim_matches('"').to_owned())
            })
            .unwrap_or_default()
    }

    /// `autoRunUserName`.
    pub fn user_name() -> String {
        format!(
            "{}\\{}",
            std::env::var("USERDOMAIN").unwrap_or_default(),
            std::env::var("USERNAME").unwrap_or_default()
        )
    }
}

/// `autoRunExeKey`.
#[cfg(windows)]
fn exe_key(exe: &Path) -> String {
    exe.display().to_string().replace('/', "\\").to_lowercase()
}

#[cfg(windows)]
pub fn set_enabled(enable: bool, launch: &Launch) -> Result<(), String> {
    let key = exe_key(&launch.exe);
    let sid = win::user_sid();
    let user_task = task_name(&format!("{key}|{sid}"));
    let legacy_task = task_name(&key);
    if enable {
        let xml = task_xml(
            &win::user_name(),
            &sid,
            launch.elevated,
            &launch.exe.display().to_string(),
        );
        let file = std::env::temp_dir().join("throne-autorun.xml");
        // schtasks reads the file in the encoding its declaration names.
        let mut bytes = vec![0xFF, 0xFE];
        bytes.extend(xml.encode_utf16().flat_map(u16::to_le_bytes));
        std::fs::write(&file, bytes).map_err(|e| e.to_string())?;
        let path = file.display().to_string();
        let result = win::schtasks(&["/Create", "/TN", &user_task, "/XML", &path, "/F"]);
        let _ = std::fs::remove_file(&file);
        result.map(|_| ())
    } else {
        for name in [&user_task, &legacy_task] {
            if win::schtasks(&["/Query", "/TN", name]).is_ok() {
                win::schtasks(&["/Delete", "/TN", name, "/F"])?;
            }
        }
        Ok(())
    }
}

#[cfg(windows)]
pub fn is_enabled(launch: &Launch) -> bool {
    let key = exe_key(&launch.exe);
    let sid = win::user_sid();
    [task_name(&format!("{key}|{sid}")), task_name(&key)]
        .iter()
        .any(|name| {
            win::schtasks(&["/Query", "/TN", name, "/XML", "ONE"]).is_ok_and(|xml| {
                // `taskStartsAtLogon`: an enabled task with an enabled logon trigger.
                xml.contains("<LogonTrigger>") && !xml.contains("<Enabled>false</Enabled>")
            })
        })
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub fn set_enabled(_enable: bool, _launch: &Launch) -> Result<(), String> {
    Err("Not supported on this system".into())
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub fn is_enabled(_launch: &Launch) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entries() {
        let launch = Launch {
            exe: "/opt/throne/Throne".into(),
            use_appdata: true,
            elevated: false,
        };
        assert!(desktop_entry(&launch).contains("\nExec=/opt/throne/Throne -tray -appdata\n"));
        assert_eq!(task_name("abc"), "Throne AutoRun 90015098");
        let xml = task_xml("PC\\me", "S-1-5-21-1", true, "C:\\Throne\\Throne.exe");
        assert!(xml.contains("<RunLevel>HighestAvailable</RunLevel>"));
        assert!(xml.contains("<Command>\"C:\\Throne\\Throne.exe\"</Command>"));
        assert!(xml.contains("<Author>PC\\me</Author>"));
    }
}
