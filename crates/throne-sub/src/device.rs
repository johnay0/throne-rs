//! `GetDeviceDetails` (`src/global/DeviceDetailsHelper.cpp`): what the HWID headers describe.

use std::path::Path;
use std::sync::OnceLock;

use throne_model::subscription::DeviceDetails;

static DETAILS: OnceLock<DeviceDetails> = OnceLock::new();

/// The device, read once per run. `config_dir` keeps a generated ID where the system has none.
pub fn device_details(config_dir: &Path) -> DeviceDetails {
    DETAILS.get_or_init(|| detect(config_dir)).clone()
}

/// `deviceDetailsIsMachineId`: 32 hexadecimal digits.
#[cfg(not(any(target_os = "macos", windows)))]
fn is_machine_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|c| c.is_ascii_hexdigit())
}

#[cfg(target_os = "linux")]
fn read_trimmed(path: &str) -> String {
    std::fs::read_to_string(path)
        .map(|s| s.chars().take(256).collect::<String>().trim().to_owned())
        .unwrap_or_default()
}

/// `deviceDetailsPersistedId`: a generated ID kept in `<config>/hwid`, so the header stays the same across runs.
#[cfg(not(any(target_os = "macos", windows)))]
fn persisted_id(config_dir: &Path) -> String {
    let path = config_dir.join("hwid");
    if let Ok(existing) = std::fs::read_to_string(&path) {
        let id = existing.trim().to_owned();
        if is_machine_id(&id) {
            return id;
        }
    }
    let id = uuid::Uuid::new_v4().simple().to_string();
    let _ = std::fs::create_dir_all(config_dir);
    match std::fs::write(&path, format!("{id}\n")) {
        Ok(()) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
            }
            id
        }
        // A per-run ID would count as a new device on every launch; sending none is the lesser harm.
        Err(_) => String::new(),
    }
}

/// `QSysInfo::prettyProductName` on Linux: os-release's PRETTY_NAME.
#[cfg(target_os = "linux")]
fn os_release_pretty_name() -> String {
    for path in ["/etc/os-release", "/usr/lib/os-release"] {
        if let Ok(text) = std::fs::read_to_string(path) {
            for line in text.lines() {
                if let Some(v) = line.strip_prefix("PRETTY_NAME=") {
                    return v.trim().trim_matches('"').trim_matches('\'').to_owned();
                }
            }
        }
    }
    "Linux".into()
}

#[cfg(target_os = "linux")]
fn detect(config_dir: &Path) -> DeviceDetails {
    let mut hwid = read_trimmed("/etc/machine-id");
    if !is_machine_id(&hwid) {
        hwid = read_trimmed("/var/lib/dbus/machine-id");
    }
    if !is_machine_id(&hwid) {
        hwid = persisted_id(config_dir);
    }
    DeviceDetails {
        hwid,
        os: "Linux".into(),
        os_version: read_trimmed("/proc/sys/kernel/osrelease"),
        model: os_release_pretty_name(),
    }
}

#[cfg(target_os = "macos")]
fn detect(_config_dir: &Path) -> DeviceDetails {
    let run = |cmd: &str, args: &[&str]| {
        std::process::Command::new(cmd)
            .args(args)
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
            .unwrap_or_default()
    };
    // QSysInfo::machineUniqueId: IOPlatformUUID.
    let ioreg = run("ioreg", &["-rd1", "-c", "IOPlatformExpertDevice"]);
    let hwid = ioreg
        .lines()
        .find(|l| l.contains("IOPlatformUUID"))
        .and_then(|l| l.split('"').nth(3))
        .unwrap_or_default()
        .to_owned();
    let version = run("sw_vers", &["-productVersion"]);
    DeviceDetails {
        hwid,
        os: "macOS".into(),
        model: format!("macOS {version}").trim().to_owned(),
        os_version: version,
    }
}

#[cfg(windows)]
fn detect(_config_dir: &Path) -> DeviceDetails {
    let reg = |key: &str, value: &str| {
        std::process::Command::new("reg")
            .args(["query", key, "/v", value])
            .output()
            .map(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .find(|l| l.trim_start().starts_with(value))
                    .and_then(|l| l.split("REG_").nth(1))
                    .and_then(|l| {
                        l.split_once(char::is_whitespace)
                            .map(|(_, v)| v.trim().to_owned())
                    })
                    .unwrap_or_default()
            })
            .unwrap_or_default()
    };
    // QSysInfo::machineUniqueId: the MachineGuid.
    let hwid = reg(r"HKLM\SOFTWARE\Microsoft\Cryptography", "MachineGuid");
    let current = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    let major = reg(current, "CurrentMajorVersionNumber");
    let minor = reg(current, "CurrentMinorVersionNumber");
    let hex = |v: String| i64::from_str_radix(v.trim_start_matches("0x"), 16).unwrap_or(0);
    let os_version = format!(
        "{}.{}.{}",
        hex(major),
        hex(minor),
        reg(current, "CurrentBuildNumber")
    );
    let bios = r"HKLM\HARDWARE\DESCRIPTION\System\BIOS";
    let model = reg(bios, "SystemProductName");
    let board = reg(bios, "BaseBoardProduct");
    DeviceDetails {
        hwid,
        os: "Windows".into(),
        os_version,
        model: if model == board {
            model
        } else {
            format!("{model}/{board}")
        },
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn detect(config_dir: &Path) -> DeviceDetails {
    DeviceDetails {
        hwid: persisted_id(config_dir),
        os: std::env::consts::OS.into(),
        os_version: String::new(),
        model: String::new(),
    }
}
