//! `Throne --headless --check` (`src/engine/headless/Preflight.cpp`): whether this host can run Throne
//! headless. One `[ OK ]`, `[WARN]`, `[FAIL]` or `[INFO]` line per item on stdout, with indented `fix:` lines,
//! then the tally; exit 0 when nothing failed, 1 otherwise. It never takes the data-dir lock, never opens the
//! database for writing and never creates or changes a file.
//!
//! Where throne-rs differs from 1.4.5: the build line names throne-rs and no Qt; TLS is rustls with the
//! system's CA certificates; Windows' core grant (the scheduled task) and service manager are not ported, so
//! they never count as available.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::Value;

/// `preflightHelloMs`.
const HELLO: Duration = Duration::from_millis(2000);
/// `preflightCoreCheckMs`.
const CORE_CHECK: Duration = Duration::from_millis(5000);
/// `preflightDbBusyMs`.
const DB_BUSY: Duration = Duration::from_millis(2000);
/// `RemoteApi::kDefaultPort`.
const DEFAULT_API_PORT: u16 = 9095;
/// `Sys::HostTun::kTunName`.
const TUN_NAME: &str = "throne-tun";

/// An I/O error's text without Rust's " (os error N)", as `strerror` gives it.
pub fn strerror(e: &std::io::Error) -> String {
    let text = e.to_string();
    match text.rfind(" (os error ") {
        Some(at) if e.raw_os_error().is_some() => text[..at].to_owned(),
        _ => text,
    }
}

/// `PreflightReport`.
#[derive(Default)]
struct Report {
    failures: usize,
    warnings: usize,
}

impl Report {
    fn line(tag: &str, text: &str, fixes: &[String]) {
        use std::io::Write;
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "{tag}{text}");
        for fix in fixes {
            let _ = writeln!(out, "       fix: {fix}");
        }
        let _ = out.flush();
    }

    fn ok(&mut self, text: impl AsRef<str>) {
        Self::line("[ OK ] ", text.as_ref(), &[]);
    }

    fn info(&mut self, text: impl AsRef<str>) {
        Self::line("[INFO] ", text.as_ref(), &[]);
    }

    fn warn(&mut self, text: impl AsRef<str>, fixes: &[String]) {
        self.warnings += 1;
        Self::line("[WARN] ", text.as_ref(), fixes);
    }

    fn fail(&mut self, text: impl AsRef<str>, fixes: &[String]) {
        self.failures += 1;
        Self::line("[FAIL] ", text.as_ref(), fixes);
    }
}

fn native(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

/// `preflightQuote`: a path the user pastes into a shell.
fn quote(path: &Path) -> String {
    let shown = native(path);
    if cfg!(windows) {
        return if shown.contains(' ') {
            format!("\"{shown}\"")
        } else {
            shown
        };
    }
    let plain = !shown.is_empty()
        && shown
            .chars()
            .all(|c| c.is_alphanumeric() || "_@%+=:,./-".contains(c));
    if plain {
        shown
    } else {
        format!("'{}'", shown.replace('\'', r"'\''"))
    }
}

#[cfg(unix)]
fn euid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// `preflightWritable`.
fn writable(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use rustix::fs::Access;
        rustix::fs::access(path, Access::WRITE_OK | Access::EXEC_OK).is_ok()
    }
    #[cfg(not(unix))]
    {
        std::fs::metadata(path).is_ok_and(|m| !m.permissions().readonly())
    }
}

/// `preflightExistingAncestor`: the closest existing directory a missing path would be created in.
fn existing_ancestor(path: &Path) -> Option<PathBuf> {
    let mut current = crate::paths::clean_path(path);
    while !current.exists() {
        current = current.parent()?.to_path_buf();
    }
    Some(current)
}

/// The user and group database through NSS, as 1.4.5 reads it: libc has no safe binding.
#[cfg(unix)]
#[allow(unsafe_code)]
mod users {
    use std::ffi::CStr;

    /// `preflightUserName`.
    pub fn name(uid: u32) -> String {
        // SAFETY: getpwuid's result is read before any other passwd call.
        unsafe {
            let entry = libc::getpwuid(uid);
            if entry.is_null() {
                return uid.to_string();
            }
            CStr::from_ptr((*entry).pw_name)
                .to_string_lossy()
                .into_owned()
        }
    }

    /// `preflightPrivateGroup`: a user private group, with no one but the owner in it, may write to the data dir.
    pub fn private_group(uid: u32, gid: u32) -> bool {
        // SAFETY: each libc result is read before the next call that could overwrite it.
        unsafe {
            let mut owner_name: Option<Vec<u8>> = None;
            let owner = libc::getpwuid(uid);
            if !owner.is_null() {
                if (*owner).pw_gid != gid {
                    return false;
                }
                owner_name = Some(CStr::from_ptr((*owner).pw_name).to_bytes().to_vec());
            } else if uid != gid || uid == 0 {
                return false;
            }
            let entry = libc::getgrgid(gid);
            if !entry.is_null() {
                let mut member = (*entry).gr_mem;
                while !member.is_null() && !(*member).is_null() {
                    let m = CStr::from_ptr(*member).to_bytes();
                    if owner_name.as_deref() != Some(m) {
                        return false;
                    }
                    member = member.add(1);
                }
            }
            let mut shared = false;
            libc::setpwent();
            loop {
                let user = libc::getpwent();
                if user.is_null() {
                    break;
                }
                if (*user).pw_gid == gid && (*user).pw_uid != uid {
                    shared = true;
                    break;
                }
            }
            libc::endpwent();
            !shared
        }
    }

    /// `preflightGroupName`.
    pub fn group_name(gid: u32) -> String {
        // SAFETY: getgrgid's result is read at once.
        unsafe {
            let entry = libc::getgrgid(gid);
            if entry.is_null() {
                return format!("group gid {gid}");
            }
            format!(
                "group {} (gid {gid})",
                CStr::from_ptr((*entry).gr_name).to_string_lossy()
            )
        }
    }
}

/// `preflightOpenToOthers`: who besides its owner can change the dir, and the owner.
#[cfg(unix)]
fn open_to_others(path: &Path) -> (Vec<String>, Option<u32>) {
    use std::os::unix::fs::MetadataExt;
    let (Ok(entry), Ok(st)) = (std::fs::symlink_metadata(path), std::fs::metadata(path)) else {
        return (Vec::new(), None);
    };
    let mut reasons = Vec::new();
    if entry.file_type().is_symlink() && entry.uid() != euid() && entry.uid() != 0 {
        reasons.push(format!(
            "it is a symbolic link owned by uid {}",
            entry.uid()
        ));
    }
    if st.mode() & 0o002 != 0 {
        reasons.push("every user can write to it".to_owned());
    }
    if st.mode() & 0o020 != 0 && !users::private_group(st.uid(), st.gid()) {
        reasons.push(format!("{} can write to it", users::group_name(st.gid())));
    }
    (reasons, Some(st.uid()))
}

/// `Bootstrap::ProcessName`.
fn process_name(pid: i64) -> String {
    #[cfg(unix)]
    {
        u32::try_from(pid)
            .map(crate::restart::process_name)
            .unwrap_or_default()
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let Ok(out) = std::process::Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/FO", "CSV", "/NH"])
            .creation_flags(0x0800_0000)
            .output()
        else {
            return String::new();
        };
        let text = String::from_utf8_lossy(&out.stdout);
        let line = text.lines().next().unwrap_or_default();
        if !line.starts_with('"') {
            return String::new();
        }
        line.split('"').nth(1).unwrap_or_default().to_owned()
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = pid;
        String::new()
    }
}

/// `preflightPidAlive`: the lock record outlives its owner, and the PID may belong to another program by now.
fn pid_alive(pid: i64) -> bool {
    if pid <= 0 {
        return false;
    }
    #[cfg(unix)]
    {
        let Some(raw) = i32::try_from(pid)
            .ok()
            .and_then(rustix::process::Pid::from_raw)
        else {
            return false;
        };
        if let Err(e) = rustix::process::test_kill_process(raw)
            && e != rustix::io::Errno::PERM
        {
            return false;
        }
        // kill() already proved it alive; a name this OS or user cannot read does not undo that.
        let name = process_name(pid);
        name.is_empty() || name.to_lowercase().contains("throne")
    }
    #[cfg(not(unix))]
    {
        process_name(pid).to_lowercase().contains("throne")
    }
}

/// `Configs::KnownAdmin` on Windows: the process token has the high (or system) integrity level.
#[cfg(windows)]
pub(crate) fn windows_elevated() -> bool {
    use std::os::windows::process::CommandExt;
    std::process::Command::new("whoami")
        .arg("/groups")
        .creation_flags(0x0800_0000)
        .output()
        .is_ok_and(|o| {
            let text = String::from_utf8_lossy(&o.stdout);
            text.contains("S-1-16-12288") || text.contains("S-1-16-16384")
        })
}

// ---- 1. build

/// `QSysInfo::prettyProductName`.
fn pretty_product_name() -> String {
    #[cfg(target_os = "linux")]
    {
        for path in ["/etc/os-release", "/usr/lib/os-release"] {
            if let Ok(text) = std::fs::read_to_string(path) {
                for line in text.lines() {
                    if let Some(v) = line.strip_prefix("PRETTY_NAME=") {
                        return v.trim().trim_matches('"').trim_matches('\'').to_owned();
                    }
                }
            }
        }
        format!("Linux {}", kernel_version())
    }
    #[cfg(target_os = "macos")]
    {
        let version = std::process::Command::new("sw_vers")
            .arg("-productVersion")
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
            .unwrap_or_default();
        format!("macOS {version}").trim().to_owned()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        "Windows".to_owned()
    }
}

/// `QSysInfo::currentCpuArchitecture`.
fn cpu_architecture() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86" => "i386",
        other => other,
    }
}

/// `QSysInfo::kernelVersion`: uname's release.
#[cfg(unix)]
fn kernel_version() -> String {
    rustix::system::uname()
        .release()
        .to_string_lossy()
        .into_owned()
}

fn build(report: &mut Report) {
    let mut fields = vec![
        format!("Throne (throne-rs) {}", env!("CARGO_PKG_VERSION")),
        format!("{} {}", pretty_product_name(), cpu_architecture()),
    ];
    #[cfg(unix)]
    {
        fields.push(format!("kernel {}", kernel_version()));
        fields.push(format!(
            "euid {}, ruid {}",
            euid(),
            rustix::process::getuid().as_raw()
        ));
    }
    #[cfg(windows)]
    fields.push(
        if windows_elevated() {
            "elevated"
        } else {
            "not elevated"
        }
        .to_owned(),
    );
    report.info(format!("build: {}", fields.join(", ")));
}

// ---- 2. data dir

fn data_dir(report: &mut Report, wd: &Path, source: &str) {
    let config = wd.join("config");
    let shown = format!("data dir {} ({source})", native(wd));
    #[cfg(unix)]
    let user = users::name(euid());
    if !wd.exists() {
        let ancestor = existing_ancestor(wd);
        if ancestor
            .as_deref()
            .is_some_and(|a| a.is_dir() && writable(a))
        {
            report.info(format!(
                "{shown}: does not exist yet; the first start creates it"
            ));
        } else {
            #[cfg(unix)]
            let first = format!("sudo install -d -m 700 -o {user} {}", quote(wd));
            #[cfg(not(unix))]
            let first = "create it with write access for this user".to_owned();
            let fixes = vec![first, "or pass another --data-dir".to_owned()];
            report.fail(
                format!(
                    "{shown}: does not exist, and this user cannot create it in {}",
                    ancestor
                        .as_deref()
                        .map_or_else(|| "any existing parent".to_owned(), native)
                ),
                &fixes,
            );
        }
    } else {
        let mut fails: Vec<String> = Vec::new();
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut warns: Vec<String> = Vec::new();
        let mut fixes: Vec<String> = Vec::new();
        let mut vet = |path: &Path| {
            if !path.exists() {
                return;
            }
            let shown_path = native(path);
            if !path.is_dir() {
                fails.push(format!("{shown_path} is not a directory"));
                fixes.push("move it aside, or pass another --data-dir".to_owned());
                return;
            }
            if !writable(path) {
                fails.push(format!("{shown_path} is not writable by this user"));
                #[cfg(unix)]
                fixes.push(format!(
                    "run Throne (and this check) as the owner of the data dir, or: sudo chown -R {user} {}",
                    quote(wd)
                ));
                #[cfg(not(unix))]
                fixes.push(
                    "give this user write access to it, or pass another --data-dir".to_owned(),
                );
            }
            #[cfg(unix)]
            {
                let (open, owner) = open_to_others(path);
                if !open.is_empty() {
                    if euid() == 0 {
                        fails.push(format!(
                            "{shown_path}: {} (Throne refuses to run as root with it)",
                            open.join("; ")
                        ));
                    } else {
                        warns.push(format!(
                            "{shown_path}: {}, so other users can change the settings that name the programs Throne starts",
                            open.join("; ")
                        ));
                    }
                    fixes.push(format!("chmod go-w {}", quote(path)));
                }
                if let Some(owner) = owner
                    && owner != euid()
                {
                    warns.push(format!(
                        "{shown_path} is owned by uid {owner}, who controls Throne's settings"
                    ));
                }
            }
        };
        vet(wd);
        vet(&config);
        let mut seen = std::collections::HashSet::new();
        fixes.retain(|f| seen.insert(f.clone()));
        if !fails.is_empty() {
            fails.extend(warns);
            report.fail(format!("{shown}: {}", fails.join("; ")), &fixes);
        } else if !warns.is_empty() {
            report.warn(format!("{shown}: {}", warns.join("; ")), &fixes);
        } else if config.exists() {
            report.ok(format!("{shown}: writable"));
        } else {
            report.ok(format!(
                "{shown}: writable; config/ is created on the first start"
            ));
        }
    }
    #[cfg(unix)]
    {
        let home = std::env::var("HOME").unwrap_or_default();
        if home.is_empty() || crate::paths::clean_path(Path::new(&home)) == Path::new("/") {
            report.info("HOME is not set (or is /): keep naming the data dir explicitly (--data-dir, THRONE_DATA_DIR or STATE_DIRECTORY)");
        }
    }
}

// ---- 3. instance

/// `PreflightInstance`.
#[derive(Default)]
struct Instance {
    /// The live owner of this data dir (it answered HELLO, or the OS reports it running); 0 when none.
    pid: i64,
    who: String,
    /// The headless owner answered HEALTH with its full status; the fields below are only meaningful then.
    health: bool,
    connection: String,
    api_state: String,
    api_listen: String,
    api_error: String,
    /// A profile is connecting, running or stopping: only then does the core hold its ports.
    core_bound: bool,
    tun_on: bool,
}

/// `DataDirLock::DescribeOwner`.
fn describe_owner(owner: &Value) -> String {
    let mode = owner["mode"].as_str().unwrap_or_default();
    let pid = json_int(&owner["pid"]);
    let started = json_int(&owner["started"]);
    let mut details = Vec::new();
    if pid > 0 {
        details.push(format!("PID {pid}"));
    }
    if started > 0
        && let Some(t) = chrono::DateTime::from_timestamp(started, 0)
    {
        details.push(format!(
            "since {}",
            t.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M:%S")
        ));
    }
    let mut text = if mode.is_empty() {
        "another Throne".to_owned()
    } else {
        mode.to_owned()
    };
    if !details.is_empty() {
        text += &format!(" ({})", details.join(", "));
    }
    text
}

/// `QJsonValue::toInteger`: a whole number, else 0.
fn json_int(v: &Value) -> i64 {
    match v {
        Value::Number(n) => n
            .as_i64()
            .or_else(|| n.as_f64().filter(|f| f.fract() == 0.0).map(|f| f as i64))
            .unwrap_or(0),
        _ => 0,
    }
}

/// `preflightAskHealth`: liveness says nothing about which ports the owner holds; its HEALTH does.
fn ask_health(wd: &Path, instance: &mut Instance) {
    let Some(line) = crate::headless_instance::ask_line(wd, "HEALTH", HELLO) else {
        return;
    };
    let health: Value = serde_json::from_str(&line).unwrap_or_default();
    let Some(api) = health.get("api").filter(|a| a.is_object()) else {
        return;
    };
    let pid = json_int(&health["pid"]);
    if pid > 0 && pid != instance.pid {
        return;
    }
    let text = |v: &Value| v.as_str().unwrap_or_default().to_owned();
    instance.health = true;
    instance.api_state = text(&api["state"]);
    instance.api_listen = text(&api["listen"]);
    instance.api_error = text(&api["error"]);
    instance.connection = text(&health["state"]);
    instance.core_bound = matches!(
        instance.connection.as_str(),
        "connecting" | "running" | "stopping"
    );
    // tun is the requested mode; tun_running covers a Tun profile kept running after tun off.
    instance.tun_on = instance.core_bound
        && (health["tun"].as_bool() == Some(true) || health["tun_running"].as_bool() == Some(true));
}

fn instance(report: &mut Report, wd: &Path) -> Instance {
    let mut instance = Instance::default();
    if !wd.is_dir() {
        report.ok("instance: none (no data dir yet)");
        return instance;
    }
    let config = wd.join("config");
    // read_owner only reads; a lock attempt would make a daemon starting right now exit 3.
    let owner = if config.join(".lock").exists() {
        crate::instance::read_owner(&config)
    } else {
        Value::Null
    };
    let owner = if owner.is_object() {
        owner
    } else {
        Value::Null
    };
    let owner_pid = json_int(&owner["pid"]);
    let owner_mode = owner["mode"].as_str().unwrap_or_default().to_owned();
    let described = describe_owner(&owner);
    let hello = crate::headless_instance::hello_within(wd, "--check", HELLO);
    if let Some(pid) = hello.filter(|p| *p > 0) {
        instance.pid = i64::from(pid);
        instance.who = "the headless Throne of this data dir".into();
        ask_health(wd, &mut instance);
        let mut status = String::new();
        if instance.health {
            status = format!(
                "; connection {}, API {}",
                instance.connection, instance.api_state
            );
            if !instance.api_listen.is_empty() {
                status += &format!(" ({})", instance.api_listen);
            }
        }
        let who = if owner_pid == instance.pid {
            described
        } else {
            format!("headless (PID {pid})")
        };
        report.info(format!("instance: running: {who}{status}"));
        return instance;
    }
    let answered = if hello == Some(0) {
        "; something that is not a headless Throne answered on its instance socket"
    } else {
        ""
    };
    if owner_pid <= 0 {
        report.ok(format!("instance: none{answered}"));
        return instance;
    }
    if !pid_alive(owner_pid) {
        report.ok(format!(
            "instance: none (the last owner, PID {owner_pid}, has exited){answered}"
        ));
        return instance;
    }
    instance.pid = owner_pid;
    let gui = owner_mode == "gui";
    instance.who = if gui {
        "the Throne window that uses this data dir"
    } else {
        "the owner of this data dir"
    }
    .into();
    if gui {
        report.warn(
            format!(
                "instance: the Throne window holds this data dir: {described}; Throne --headless exits 3 while it runs"
            ),
            &["quit the Throne window, or pass another --data-dir".to_owned()],
        );
    } else if owner_mode == "headless" {
        report.info(format!(
            "instance: {described} holds the data dir but did not answer (still starting, or busy){answered}"
        ));
    } else {
        report.info(format!(
            "instance: {described} holds the data dir{answered}"
        ));
    }
    instance
}

// ---- 4. settings

/// The settings the checks read (`preflightSettingKeys`), with 1.4.5's defaults.
#[derive(Debug, Clone)]
struct Values {
    remote_api_enable: bool,
    remote_api_lan: bool,
    remote_api_port: i64,
    remote_api_key: String,
    inbound_address: String,
    inbound_socks_port: i64,
    random_inbound_port: bool,
    disable_mixed_inbound: bool,
    core_dns_in_port: i64,
    core_box_clash_api: i64,
    core_box_clash_listen_addr: String,
    core_box_api_port: i64,
    kill_switch: bool,
    vpn_tun_ipv4_cidr: String,
    remember_tun: bool,
}

/// Database keys, as `SettingsRepo` stores them (remember_tun is tun_mode_enabled).
const SETTING_KEYS: [&str; 15] = [
    "remote_api_enable",
    "remote_api_lan",
    "remote_api_port",
    "remote_api_key",
    "inbound_address",
    "inbound_socks_port",
    "random_inbound_port",
    "disable_mixed_inbound",
    "core_dns_in_port",
    "core_box_clash_api",
    "core_box_clash_listen_addr",
    "core_box_api_port",
    "kill_switch",
    "vpn_tun_ipv4_cidr",
    "tun_mode_enabled",
];

impl Values {
    /// `SettingsSchema::Parse` over the rows read.
    fn from_rows(rows: &std::collections::HashMap<String, String>) -> Self {
        let s = throne_model::Settings::from_rows(rows);
        let get = |k: &str| rows.get(k).map(String::as_str);
        let flag = |k: &str| get(k).map(|v| v == "true" || v == "1");
        Self {
            remote_api_enable: flag("remote_api_enable").unwrap_or(false),
            remote_api_lan: flag("remote_api_lan").unwrap_or(false),
            remote_api_port: get("remote_api_port").map_or(i64::from(DEFAULT_API_PORT), |v| {
                v.trim().parse::<i32>().map(i64::from).unwrap_or(0)
            }),
            remote_api_key: get("remote_api_key").unwrap_or_default().to_owned(),
            inbound_address: s.inbound_address,
            inbound_socks_port: s.inbound_socks_port,
            random_inbound_port: s.random_inbound_port,
            disable_mixed_inbound: s.disable_mixed_inbound,
            core_dns_in_port: s.core_dns_in_port,
            core_box_clash_api: s.core_box_clash_api,
            core_box_clash_listen_addr: s.core_box_clash_listen_addr,
            core_box_api_port: s.core_box_api_port,
            kill_switch: s.kill_switch,
            vpn_tun_ipv4_cidr: s.vpn_tun_ipv4_cidr,
            remember_tun: flag("tun_mode_enabled").unwrap_or(false),
        }
    }
}

impl Default for Values {
    fn default() -> Self {
        Self::from_rows(&std::collections::HashMap::new())
    }
}

/// `PreflightDbRead`.
#[derive(Default)]
struct DbRead {
    read: bool,
    no_table: bool,
    /// Primary SQLite result code; -1 when the error is not SQLite's.
    code: i32,
    error: String,
}

/// `preflightQuerySettings`.
fn query_settings(name: &str, flags: rusqlite::OpenFlags, values: &mut Values) -> DbRead {
    let fail = |e: rusqlite::Error| {
        let (code, error) = match &e {
            rusqlite::Error::SqliteFailure(f, msg) => (
                f.extended_code & 0xff,
                msg.clone().unwrap_or_else(|| f.to_string()),
            ),
            other => (-1, other.to_string()),
        };
        DbRead {
            code,
            error,
            ..DbRead::default()
        }
    };
    let db = match rusqlite::Connection::open_with_flags(name, flags) {
        Ok(db) => db,
        Err(e) => return fail(e),
    };
    let _ = db.busy_timeout(DB_BUSY);
    let exists = db.query_row(
        "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='settings'",
        [],
        |r| r.get::<_, i64>(0),
    );
    match exists {
        Ok(0) => {
            return DbRead {
                no_table: true,
                ..DbRead::default()
            };
        }
        Ok(_) => {}
        Err(e) => return fail(e),
    }
    let keys = SETTING_KEYS
        .iter()
        .map(|k| format!("'{k}'"))
        .collect::<Vec<_>>()
        .join(", ");
    let sql = format!("SELECT key, value FROM settings WHERE key IN ({keys})");
    let rows = db.prepare(&sql).and_then(|mut stmt| {
        let text = |v: rusqlite::types::ValueRef<'_>| match v {
            rusqlite::types::ValueRef::Text(t) | rusqlite::types::ValueRef::Blob(t) => {
                String::from_utf8_lossy(t).into_owned()
            }
            rusqlite::types::ValueRef::Integer(i) => i.to_string(),
            rusqlite::types::ValueRef::Real(f) => f.to_string(),
            rusqlite::types::ValueRef::Null => String::new(),
        };
        stmt.query_map([], |r| Ok((text(r.get_ref(0)?), text(r.get_ref(1)?))))?
            .collect::<Result<std::collections::HashMap<_, _>, _>>()
    });
    match rows {
        Ok(rows) => {
            *values = Values::from_rows(&rows);
            DbRead {
                read: true,
                ..DbRead::default()
            }
        }
        Err(e) => fail(e),
    }
}

/// `preflightReadSettings`: a read-only connection still creates a missing -wal/-shm beside a WAL database,
/// and a zero-length database makes SQLite delete an existing -wal; immutable reads the main file alone.
fn read_settings(db_file: &Path, values: &mut Values) -> DbRead {
    let with = |suffix: &str| {
        let mut p = db_file.as_os_str().to_owned();
        p.push(suffix);
        PathBuf::from(p)
    };
    let size = std::fs::metadata(db_file).map_or(0, |m| m.len());
    let wal = size > 0 && with("-wal").exists() && with("-shm").exists();
    let mut wal_read = DbRead::default();
    if wal {
        wal_read = query_settings(
            &db_file.to_string_lossy(),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            values,
        );
        if wal_read.read || wal_read.no_table {
            return wal_read;
        }
    }
    let absolute = crate::paths::clean_path(db_file);
    let Ok(url) = url::Url::from_file_path(&absolute) else {
        return DbRead {
            code: -1,
            error: "a network path is not read without the write-ahead log".into(),
            ..DbRead::default()
        };
    };
    if url.host_str().is_some_and(|h| !h.is_empty()) {
        // A UNC path has an authority, which SQLite URIs refuse.
        if wal {
            return wal_read;
        }
        return DbRead {
            code: -1,
            error: "a network path is not read without the write-ahead log".into(),
            ..DbRead::default()
        };
    }
    query_settings(
        &format!("{url}?immutable=1"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_URI,
        values,
    )
}

/// `Configs::DbFilesDenied`: SQLite reports a file this user may neither read nor write as CANTOPEN.
fn db_files_denied(db_file: &Path) -> bool {
    if !db_file.exists() {
        return false;
    }
    ["", "-wal", "-shm"].iter().any(|suffix| {
        let mut p = db_file.as_os_str().to_owned();
        p.push(suffix);
        let p = PathBuf::from(p);
        if !p.exists() {
            return false;
        }
        #[cfg(unix)]
        {
            use rustix::fs::Access;
            matches!(
                rustix::fs::access(&p, Access::READ_OK | Access::WRITE_OK),
                Err(e) if e == rustix::io::Errno::ACCESS || e == rustix::io::Errno::PERM
            )
        }
        #[cfg(not(unix))]
        {
            std::fs::metadata(&p).is_ok_and(|m| m.permissions().readonly())
                || std::fs::File::open(&p).is_err()
        }
    })
}

/// SQLite's primary result codes the settings check tells apart.
const SQLITE_CORRUPT: i32 = 11;
const SQLITE_NOTADB: i32 = 26;

fn settings(report: &mut Report, wd: &Path, instance: &Instance) -> Values {
    let mut values = Values::default();
    let config = wd.join("config");
    let db_file = config.join("throne.db");
    let shown = native(&db_file);
    let advice = format!(
        "make {shown} and its -wal and -shm files readable and writable by the user Throne runs as"
    );
    if !db_file.exists() {
        report.info(format!(
            "settings: no database yet ({shown}); the checks below use the defaults"
        ));
    } else if !db_file.is_file() {
        report.fail(
            format!("settings: {shown} is not a regular file; Throne --headless cannot open it"),
            &["move it aside".to_owned()],
        );
    } else {
        let read = read_settings(&db_file, &mut values);
        let denied = db_files_denied(&db_file);
        if read.read && !denied {
            report.ok(format!("settings: read from {shown}"));
        } else if read.read || read.no_table {
            let what = if read.read {
                format!("read from {shown}")
            } else {
                format!("none saved yet in {shown}; the checks below use the defaults")
            };
            if denied {
                report.fail(
                    format!(
                        "settings: {what}, but this user cannot write it (or its -wal and -shm files); Throne --headless exits 78"
                    ),
                    std::slice::from_ref(&advice),
                );
            } else {
                report.info(format!("settings: {what}"));
            }
        } else if denied {
            report.fail(
                format!(
                    "settings: this user cannot read and write {shown} (or its -wal and -shm files); Throne --headless exits 78; the checks below use the defaults"
                ),
                std::slice::from_ref(&advice),
            );
        } else if (read.code == SQLITE_CORRUPT || read.code == SQLITE_NOTADB) && instance.pid <= 0 {
            report.fail(
                format!(
                    "settings: {shown} is unusable ({}); Throne --headless exits 78; the checks below use the defaults",
                    read.error
                ),
                &[format!(
                    "move {shown} and its -wal and -shm files aside to start with an empty database, or restore them from a backup"
                )],
            );
        } else {
            report.warn(
                format!(
                    "settings: cannot read {shown} ({}); the checks below use the defaults",
                    read.error
                ),
                &[],
            );
        }
    }
    let stats = config.join("throne_stats.db");
    if db_files_denied(&stats) {
        let shown = native(&stats);
        report.warn(
            format!("settings: this user cannot read and write {shown} (traffic statistics)"),
            &[format!(
                "make {shown} and its -wal and -shm files readable and writable by the user Throne runs as"
            )],
        );
    }
    values
}

// ---- 5. TLS

/// throne-rs downloads through rustls; on Linux and the BSDs it trusts the system's CA certificates, the
/// part a host can lack (1.4.5's equivalent is a missing OpenSSL).
fn tls(report: &mut Report) {
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let found = rustls_native_certs::load_native_certs();
        if found.certs.is_empty() {
            report.fail(
                "TLS: no usable TLS backend (no CA certificates found); subscription updates and the other downloads Throne makes fail",
                &["install the CA certificates (Debian, Ubuntu, Fedora and Alpine: ca-certificates)".to_owned()],
            );
            return;
        }
    }
    report.ok("TLS: rustls 0.23 (ring backend)");
}

// ---- 6. core

/// `PreflightCore`.
#[derive(Default)]
struct Core {
    path: PathBuf,
    /// ThroneCore --check answered with its JSON line.
    reported: bool,
    report: Value,
}

impl Core {
    fn flag(&self, key: &str) -> Option<bool> {
        self.report.get(key).and_then(Value::as_bool)
    }

    fn int(&self, key: &str) -> i64 {
        match self.report.get(key) {
            Some(Value::Number(n)) => n
                .as_i64()
                .or_else(|| n.as_f64().map(|f| f as i64))
                .and_then(|v| i32::try_from(v).ok())
                .map_or(-1, i64::from),
            _ => -1,
        }
    }

    fn text(&self, key: &str) -> String {
        self.report
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    }
}

/// `preflightLastLine`.
fn last_line(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    text.split('\n')
        .rev()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(|l| {
            l.chars()
                .map(|c| if (c as u32) < 0x20 { ' ' } else { c })
                .take(240)
                .collect()
        })
        .unwrap_or_default()
}

/// `ServiceManager::ChildEnvironment`, then without the socket and guard variables: an older core without
/// --check would wait for the socket instead of failing at once.
fn core_environment() -> Vec<(std::ffi::OsString, std::ffi::OsString)> {
    const MANAGER: [&str; 7] = [
        "NOTIFY_SOCKET",
        "WATCHDOG_USEC",
        "WATCHDOG_PID",
        "LISTEN_PID",
        "LISTEN_FDS",
        "LISTEN_FDNAMES",
        "CREDENTIALS_DIRECTORY",
    ];
    let same = |a: &str, b: &str| {
        if cfg!(windows) {
            a.eq_ignore_ascii_case(b)
        } else {
            a == b
        }
    };
    std::env::vars_os()
        .filter(|(k, _)| {
            let k = k.to_string_lossy();
            let throne = if cfg!(windows) {
                k.to_ascii_uppercase().starts_with("THRONE_")
            } else {
                k.starts_with("THRONE_")
            };
            !MANAGER.iter().any(|m| same(&k, m)) && (!throne || same(&k, "THRONE_CORE_DEBUG"))
        })
        .collect()
}

fn core(report: &mut Report, path: PathBuf) -> Core {
    let mut core = Core {
        path,
        ..Core::default()
    };
    let shown = native(&core.path);
    let skipped = "; the Tun and kill-switch checks are skipped";
    let build_fix = [
        "check that it was built for this system (CPU architecture, C library, OS version)"
            .to_owned(),
    ];
    if !core.path.exists() {
        report.fail(
            format!("core: {shown} is missing"),
            &["reinstall Throne: ThroneCore must sit next to the Throne binary".to_owned()],
        );
        return core;
    }
    #[cfg(unix)]
    let executable =
        core.path.is_file() && rustix::fs::access(&core.path, rustix::fs::Access::EXEC_OK).is_ok();
    #[cfg(not(unix))]
    let executable = core.path.is_file();
    if !executable {
        let fix = if cfg!(unix) {
            format!("chmod +x {}", quote(&core.path))
        } else {
            "reinstall Throne".to_owned()
        };
        report.fail(format!("core: {shown} is not an executable file"), &[fix]);
        return core;
    }

    let mut command = std::process::Command::new(&core.path);
    command
        .arg("--check")
        .env_clear()
        .envs(core_environment())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0800_0000);
    }
    let clock = Instant::now();
    let mut child = match command.spawn() {
        Ok(c) => c,
        Err(e) => {
            report.fail(
                format!("core: {shown} cannot be started: {}", strerror(&e)),
                &build_fix,
            );
            return core;
        }
    };
    let pipe = |r: Option<Box<dyn std::io::Read + Send>>| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut r) = r {
                let _ = r.read_to_end(&mut buf);
            }
            buf
        })
    };
    let out = pipe(
        child
            .stdout
            .take()
            .map(|s| Box::new(s) as Box<dyn std::io::Read + Send>),
    );
    let err = pipe(
        child
            .stderr
            .take()
            .map(|s| Box::new(s) as Box<dyn std::io::Read + Send>),
    );
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if clock.elapsed() < CORE_CHECK.max(Duration::from_millis(100)) => {
                std::thread::sleep(Duration::from_millis(20));
            }
            _ => break None,
        }
    };
    let Some(status) = status else {
        // The core leads its own process group.
        #[cfg(unix)]
        if let Some(pid) = i32::try_from(child.id())
            .ok()
            .and_then(rustix::process::Pid::from_raw)
        {
            let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
        }
        let _ = child.kill();
        let _ = child.wait();
        report.warn(
            format!(
                "core: {shown} --check did not answer within {} s{skipped}",
                CORE_CHECK.as_secs()
            ),
            &[],
        );
        return core;
    };
    let out = out.join().unwrap_or_default();
    let error = last_line(&err.join().unwrap_or_default());
    let suffix = if error.is_empty() {
        String::new()
    } else {
        format!(": {error}")
    };
    #[cfg(unix)]
    let crashed = std::os::unix::process::ExitStatusExt::signal(&status).is_some();
    #[cfg(not(unix))]
    let crashed = status.code().is_some_and(|c| (c as u32) >= 0xC000_0000);
    if crashed {
        report.fail(
            format!("core: {shown} crashed at start{suffix}"),
            &build_fix,
        );
        return core;
    }
    for line in out.split(|b| *b == b'\n') {
        if let Ok(v @ Value::Object(_)) = serde_json::from_slice::<Value>(line.trim_ascii()) {
            core.report = v;
            core.reported = true;
            break;
        }
    }
    if !core.reported {
        let code = status.code().unwrap_or(-1);
        if error.contains("parent check") {
            report.fail(
                format!("core: {shown} refuses to run under this Throne{suffix}"),
                &["Throne and ThroneCore must come from the same release and sit in the same directory".to_owned()],
            );
        } else if code == 0 || error.contains("THRONE_CORE_SOCKET") {
            report.warn(
                format!("core: {shown} does not support --check (an older ThroneCore?){skipped}"),
                &["install Throne and ThroneCore from the same release".to_owned()],
            );
        } else {
            report.fail(
                format!("core: {shown} exited with code {code}{suffix}"),
                &build_fix,
            );
        }
        return core;
    }
    let mut details = Vec::new();
    let (euid, ruid) = (core.int("euid"), core.int("ruid"));
    if euid >= 0 {
        details.push(format!("euid {euid}"));
    }
    if ruid >= 0 {
        details.push(format!("ruid {ruid}"));
    }
    if core.flag("setuid") == Some(true) {
        details.push("setuid".to_owned());
    }
    let kernel = core.text("kernel");
    if !kernel.is_empty() {
        details.push(format!("kernel {kernel}"));
    }
    if details.is_empty() {
        report.ok(format!("core: {shown}"));
    } else {
        report.ok(format!("core: {shown} ({})", details.join(", ")));
    }
    core
}

// ---- 7. Tun

fn tun(report: &mut Report, core: &Core, values: &Values) {
    let remembered = if values.remember_tun {
        "; the remembered Tun mode will not come back at start (degraded: tun_unavailable)"
    } else {
        ""
    };
    #[cfg(target_os = "linux")]
    {
        let core_path = quote(&core.path);
        if !core.reported {
            report.info("Tun: not checked (the core did not report)");
            return;
        }
        let tun_device = core.flag("tun_device");
        let net_admin = core.flag("net_admin");
        let detail = core.text("detail");
        let mut problems = Vec::new();
        let mut fixes = Vec::new();
        if tun_device == Some(false) {
            problems.push(if detail.starts_with("cannot open ") {
                format!("the core {detail}")
            } else {
                "the core cannot open /dev/net/tun".to_owned()
            });
            fixes.push("sudo modprobe tun; in a container: --device /dev/net/tun".to_owned());
        }
        if net_admin == Some(false) {
            problems.push("the core lacks CAP_NET_ADMIN".to_owned());
            fixes.push(format!(
                "sudo setcap cap_net_admin,cap_net_raw,cap_net_bind_service,cap_sys_ptrace,cap_dac_read_search+ep {core_path}"
            ));
            fixes.push(format!(
                "or make the core setuid root: sudo chown root:root {core_path} && sudo chmod u+s {core_path}"
            ));
            fixes.push("in a container: --cap-add NET_ADMIN".to_owned());
        }
        if !problems.is_empty() {
            report.warn(
                format!("Tun: unavailable: {}{remembered}", problems.join("; ")),
                &fixes,
            );
        } else if tun_device == Some(true) && net_admin == Some(true) {
            report.ok("Tun: available (the core opens /dev/net/tun and has CAP_NET_ADMIN)");
        } else {
            report.info(format!(
                "Tun: unknown ({})",
                if detail.is_empty() {
                    "the core could not tell"
                } else {
                    &detail
                }
            ));
        }
    }
    #[cfg(target_os = "macos")]
    {
        let core_path = quote(&core.path);
        if !core.reported {
            report.info("Tun: not checked (the core did not report)");
            return;
        }
        if core.int("euid") == 0 {
            report.ok("Tun: available (the core runs as root)");
        } else {
            report.warn(
                format!("Tun: unavailable: the core does not run as root{remembered}"),
                &[format!(
                    "sudo chown root:wheel {core_path} && sudo chmod u+s {core_path}"
                )],
            );
        }
    }
    #[cfg(windows)]
    {
        let _ = core;
        // The core's grant through its scheduled task is not ported: only an elevated Throne counts.
        if windows_elevated() {
            report.ok("Tun: available (Throne runs elevated)");
        } else {
            report.warn(
                format!("Tun: unavailable: neither Throne nor its core runs elevated{remembered}"),
                &["grant the core administrator rights once from the Throne window (Tun mode asks for it), run Throne from an elevated prompt, or as a Windows service (Throne --headless --service)".to_owned()],
            );
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = (core, remembered);
        report.info("Tun: not checked on this OS");
    }
}

// ---- 8. kill switch

/// `preflightKillSwitch`: whether the core can run the guard (root with CAP_NET_ADMIN and working nftables on
/// Linux, root on macOS, an elevated Throne on Windows), with what the setting means for this run.
fn kill_switch(report: &mut Report, core: &Core, values: &Values, no_kill_switch: bool) {
    let setting = if values.kill_switch && no_kill_switch {
        "kill_switch is on in the settings, but --no-kill-switch turns it off for this run"
    } else if values.kill_switch {
        "kill_switch is on in the settings, so profiles stay refused until this is fixed or kill_switch is turned off"
    } else {
        "kill_switch is off in the settings"
    };
    #[cfg(target_os = "linux")]
    {
        let core_path = quote(&core.path);
        if !core.reported {
            report.info(format!(
                "kill switch: not checked (the core did not report); {setting}"
            ));
            return;
        }
        let privilege = core.flag("kill_switch_privilege");
        let net_admin = core.flag("net_admin");
        let nftables = core.flag("nftables");
        let nftables_error = core.text("nftables_error");
        let mut problems = Vec::new();
        let mut fixes = Vec::new();
        if privilege == Some(false) {
            if core.int("euid") != 0 {
                problems.push("the core does not run as root".to_owned());
                fixes.push(format!(
                    "run Throne as root (a root systemd unit), or make the core setuid root: sudo chown root:root {core_path} && sudo chmod u+s {core_path}"
                ));
                if net_admin == Some(true) {
                    fixes.push(
                        "a unit that grants capabilities instead of root cannot use it".to_owned(),
                    );
                }
            } else {
                problems.push("the core runs as root without CAP_NET_ADMIN".to_owned());
                fixes.push("in a container: --cap-add NET_ADMIN".to_owned());
            }
        }
        if nftables == Some(false) {
            problems.push(if nftables_error.is_empty() {
                "nftables does not work".to_owned()
            } else {
                format!("nftables does not work ({nftables_error})")
            });
            fixes.push("sudo modprobe nf_tables (the kernel needs nftables support)".to_owned());
        }
        if !problems.is_empty() {
            report.warn(
                format!(
                    "kill switch: unavailable: {}; {setting}",
                    problems.join("; ")
                ),
                &fixes,
            );
        } else if privilege == Some(true) {
            let nft = if nftables == Some(true) {
                ", nftables works".to_owned()
            } else if nftables_error.is_empty() {
                String::new()
            } else {
                format!(", nftables not checked: {nftables_error}")
            };
            report.ok(format!(
                "kill switch: available (the core runs as root with CAP_NET_ADMIN{nft}); {setting}"
            ));
        } else {
            let detail = core.text("detail");
            report.info(format!(
                "kill switch: unknown ({}); {setting}",
                if detail.is_empty() {
                    "the core could not tell"
                } else {
                    &detail
                }
            ));
        }
    }
    #[cfg(target_os = "macos")]
    {
        let core_path = quote(&core.path);
        if !core.reported {
            report.info(format!(
                "kill switch: not checked (the core did not report); {setting}"
            ));
            return;
        }
        match core.flag("kill_switch_privilege") {
            Some(true) => report.ok(format!(
                "kill switch: available (the core runs as root); {setting}"
            )),
            Some(false) => report.warn(
                format!("kill switch: unavailable: the core does not run as root; {setting}"),
                &[format!(
                    "sudo chown root:wheel {core_path} && sudo chmod u+s {core_path}"
                )],
            ),
            None => report.info(format!(
                "kill switch: unknown (the core could not tell); {setting}"
            )),
        }
    }
    #[cfg(windows)]
    {
        let _ = core;
        // The core's grant through its scheduled task is not ported: only an elevated Throne counts.
        if windows_elevated() {
            report.ok(format!(
                "kill switch: available (Throne runs elevated); {setting}"
            ));
        } else {
            report.warn(
                format!(
                    "kill switch: unavailable: neither Throne nor its core runs elevated; {setting}"
                ),
                &["grant the core administrator rights once from the Throne window, run Throne elevated, or as a Windows service (Throne --headless --service)".to_owned()],
            );
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = core;
        report.info(format!("kill switch: not supported on this OS; {setting}"));
    }
}

// ---- 9. API key and ports

/// A listen address: `QHostAddress::Any` (both stacks) or one address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Addr {
    Any,
    Ip(IpAddr),
}

impl Addr {
    const LOCALHOST: Self = Self::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST));

    /// `preflightWildcard`.
    fn wildcard(self) -> bool {
        match self {
            Self::Any => true,
            Self::Ip(ip) => ip.is_unspecified(),
        }
    }

    fn loopback(self) -> bool {
        matches!(self, Self::Ip(ip) if ip.is_loopback())
    }

    /// `isEqual(TolerantConversion)`.
    fn same(self, other: Self) -> bool {
        let canonical = |a: Self| match a {
            Self::Ip(IpAddr::V6(v6)) => v6
                .to_ipv4_mapped()
                .map_or(Self::Ip(IpAddr::V6(v6)), |v4| Self::Ip(IpAddr::V4(v4))),
            other => other,
        };
        canonical(self) == canonical(other)
    }

    fn socket(self, port: u16) -> SocketAddr {
        match self {
            Self::Any => SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)),
            Self::Ip(ip) => SocketAddr::new(ip, port),
        }
    }
}

/// `preflightEndpoint`.
fn endpoint(address: Addr, port: i64) -> String {
    match address {
        Addr::Any => format!("*:{port}"),
        Addr::Ip(IpAddr::V6(v6)) if v6.is_unspecified() => format!("*:{port}"),
        Addr::Ip(IpAddr::V6(v6)) => format!("[{v6}]:{port}"),
        Addr::Ip(IpAddr::V4(v4)) => format!("{v4}:{port}"),
    }
}

/// `RemoteApi::ParseListen`: `None` for off, else the address (none: unset) and port.
pub fn parse_listen(text: &str) -> Result<Option<(Option<Addr>, u16)>, String> {
    let value = text.trim();
    if value.eq_ignore_ascii_case("off") || value.eq_ignore_ascii_case("none") {
        return Ok(None);
    }
    let colon = value.rfind(':');
    let port_text = colon.map_or(value, |c| &value[c + 1..]);
    let port = port_text
        .parse::<u32>()
        .ok()
        .filter(|_| {
            (1..=5).contains(&port_text.len()) && port_text.bytes().all(|b| b.is_ascii_digit())
        })
        .filter(|p| (1..=65535).contains(p));
    let Some(port) = port else {
        return Err(format!(
            "\"{value}\" needs a port from 1 to 65535: PORT, IPv4:PORT, [IPv6]:PORT, *:PORT or off"
        ));
    };
    let mut address = None;
    if let Some(colon) = colon {
        let host = &value[..colon];
        if host.is_empty() || host == "*" {
            address = Some(Addr::Any);
        } else if let Some(inner) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
            match inner.parse::<Ipv6Addr>() {
                Ok(v6) => address = Some(Addr::Ip(IpAddr::V6(v6))),
                Err(_) => return Err(format!("\"{host}\" is not an IPv6 address")),
            }
        } else if host.contains(':') {
            return Err(format!(
                "\"{value}\": write an IPv6 address in brackets, as in [::1]:9095"
            ));
        } else {
            match host.parse::<Ipv4Addr>() {
                Ok(v4) if host.matches('.').count() == 3 => {
                    address = Some(Addr::Ip(IpAddr::V4(v4)));
                }
                _ => {
                    return Err(format!(
                        "\"{host}\" is not an IP address; host names are not accepted"
                    ));
                }
            }
        }
    }
    Ok(Some((address, port as u16)))
}

/// The API overlay from the flags and the environment (`RemoteApi::Overlay`).
pub struct Overlay {
    /// `None`: unset; `Some(None)`: off.
    pub listen: Option<Option<(Option<Addr>, u16)>>,
    /// "--api-listen" or "THRONE_API_LISTEN".
    pub listen_origin: &'static str,
    pub key_file: Option<PathBuf>,
    pub key_file_from_env: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeySource {
    Settings,
    ExplicitFile,
    DefaultFile,
}

/// `PreflightApi`.
struct Api {
    enabled: bool,
    bind: Addr,
    port: u16,
    source: String,
    key: KeySource,
    key_file: PathBuf,
}

fn source_text(origin: &str) -> String {
    match origin {
        "--api-listen" => "from --api-listen".into(),
        "THRONE_API_LISTEN" => "from THRONE_API_LISTEN".into(),
        _ => "the headless default".into(),
    }
}

/// `preflightApiConfig`: `RemoteApi::EffectiveConfig` over the peeked settings.
fn api_config(values: &Values, overlay: &Overlay, config: &Path) -> Api {
    let mut api = Api {
        enabled: values.remote_api_enable,
        bind: Addr::LOCALHOST,
        port: DEFAULT_API_PORT,
        source: "from the settings".into(),
        key: KeySource::Settings,
        key_file: PathBuf::new(),
    };
    let mut lan = values.remote_api_lan;
    if (1..=65535).contains(&values.remote_api_port) {
        api.port = values.remote_api_port as u16;
    }
    let mut address = None;
    if !api.enabled {
        api.enabled = true;
        lan = false;
        api.port = DEFAULT_API_PORT;
        api.source = source_text("default");
        api.key = KeySource::DefaultFile;
        api.key_file = config.join("api.key");
    }
    match overlay.listen {
        Some(None) => {
            api.enabled = false;
            api.source = source_text(overlay.listen_origin);
            return api;
        }
        Some(Some((a, port))) => {
            let a = a.unwrap_or(Addr::LOCALHOST);
            address = Some(a);
            api.port = port;
            lan = !a.loopback();
            api.source = source_text(overlay.listen_origin);
        }
        None => {}
    }
    if let Some(file) = &overlay.key_file {
        api.key = KeySource::ExplicitFile;
        api.key_file = file.clone();
    }
    api.bind = address.unwrap_or(if lan { Addr::Any } else { Addr::LOCALHOST });
    api
}

/// `RemoteApi::LoadKeyFile(path, false)`: the error, if the file holds no usable key.
fn key_file_error(path: &Path) -> Option<String> {
    use std::io::Read;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // A FIFO opens at once and is refused below instead of blocking.
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    let file = match options.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Some("it does not exist".into());
        }
        Err(e) => return Some(format!("it cannot be read: {}", strerror(&e))),
    };
    if !file.metadata().is_ok_and(|m| m.is_file()) {
        return Some("it is not a regular file".into());
    }
    let mut bytes = Vec::new();
    if let Err(e) = file.take(4097).read_to_end(&mut bytes) {
        return Some(format!("it cannot be read: {}", strerror(&e)));
    }
    if bytes.len() > 4096 {
        return Some("it is larger than 4 KiB, so it is not a key file".into());
    }
    decode_key(&bytes)
        .is_none()
        .then(|| "it does not hold a Throne API key".into())
}

/// `configDecodeKey`: a BOM picks UTF-8, UTF-16 or UTF-32 (PowerShell writes UTF-16 with one).
fn decode_key(bytes: &[u8]) -> Option<[u8; 32]> {
    let units16 = |b: &[u8], le: bool| -> Option<String> {
        if !b.len().is_multiple_of(2) {
            return None;
        }
        let u: Vec<u16> = b
            .chunks(2)
            .map(|c| {
                if le {
                    u16::from_le_bytes([c[0], c[1]])
                } else {
                    u16::from_be_bytes([c[0], c[1]])
                }
            })
            .collect();
        String::from_utf16(&u).ok()
    };
    let units32 = |b: &[u8], le: bool| -> Option<String> {
        if !b.len().is_multiple_of(4) {
            return None;
        }
        b.chunks(4)
            .map(|c| {
                let v = if le {
                    u32::from_le_bytes([c[0], c[1], c[2], c[3]])
                } else {
                    u32::from_be_bytes([c[0], c[1], c[2], c[3]])
                };
                char::from_u32(v)
            })
            .collect()
    };
    let text = if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE, 0, 0]) {
        units32(rest, true)
    } else if let Some(rest) = bytes.strip_prefix(&[0, 0, 0xFE, 0xFF]) {
        units32(rest, false)
    } else if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        std::str::from_utf8(rest).ok().map(str::to_owned)
    } else if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        units16(rest, true)
    } else if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        units16(rest, false)
    } else {
        Some(String::from_utf8_lossy(bytes).into_owned())
    }?;
    throne_api::protocol::key_from_text(&text)
}

fn api_key(report: &mut Report, api: &Api, values: &Values, overlay: &Overlay) {
    if !api.enabled {
        return;
    }
    let shown = native(&api.key_file);
    match api.key {
        KeySource::Settings => {
            if throne_api::protocol::key_from_text(&values.remote_api_key).is_none() {
                report.warn(
                    "API key: remote_api_key in the settings is missing or invalid, so the Throne API will not listen (key_invalid)",
                    &["pass --api-key-file FILE (create one with: thronectl keygen -o FILE)".to_owned()],
                );
            } else {
                report.ok("API key: from the settings (remote_api_key)");
            }
        }
        KeySource::ExplicitFile => {
            let source = if overlay.key_file_from_env {
                "THRONE_API_KEY_FILE"
            } else {
                "--api-key-file"
            };
            match key_file_error(&api.key_file) {
                None => report.ok(format!("API key: {shown} ({source})")),
                Some(error) => report.fail(
                    format!(
                        "API key: {shown} ({source}) is not usable: {error}; Throne --headless exits 78"
                    ),
                    &[format!(
                        "create one with: thronectl keygen -o {}",
                        quote(&api.key_file)
                    )],
                ),
            }
        }
        KeySource::DefaultFile => {
            let link =
                std::fs::symlink_metadata(&api.key_file).is_ok_and(|m| m.file_type().is_symlink());
            if !api.key_file.exists() && !link {
                report.info(format!("API key: {shown} is created on the first start"));
                return;
            }
            if std::fs::metadata(&api.key_file).is_ok_and(|m| m.is_file() && m.len() == 0) {
                report.info(format!(
                    "API key: {shown} is empty; the next start writes a new key into it"
                ));
                return;
            }
            match key_file_error(&api.key_file) {
                None => report.ok(format!("API key: {shown}")),
                Some(error) => report.warn(
                    format!("API key: {shown} is not usable ({error}), so the Throne API may not listen"),
                    &[format!(
                        "delete it to have a new key created at the next start, or write one with: thronectl keygen -o {}",
                        quote(&api.key_file)
                    )],
                ),
            }
        }
    }
}

/// `PreflightListener`.
struct Listener {
    label: String,
    address: Addr,
    port: i64,
    udp: bool,
    /// The core binds it, with its own privileges.
    by_core: bool,
    fixes: Vec<String>,
    /// Its address is gone at times (an explicit API address); Throne waits for it.
    may_wait_for_address: bool,
    /// The Throne API itself, which a running instance holds only while its HEALTH says it listens there.
    api: bool,
    /// How to move it elsewhere, as a fix clause.
    change: String,
}

/// `PreflightBind`.
enum Bind {
    Free,
    InUse,
    Denied,
    NoAddress,
    Other(String),
}

/// `preflightProbe`.
fn probe(listener: &Listener) -> Bind {
    let addr = listener.address.socket(listener.port as u16);
    let bound = if listener.udp {
        std::net::UdpSocket::bind(addr).map(drop)
    } else {
        std::net::TcpListener::bind(addr).map(drop)
    };
    match bound {
        Ok(()) => Bind::Free,
        Err(e) => match e.kind() {
            std::io::ErrorKind::AddrInUse => Bind::InUse,
            std::io::ErrorKind::PermissionDenied => Bind::Denied,
            std::io::ErrorKind::AddrNotAvailable => Bind::NoAddress,
            _ => Bind::Other(strerror(&e)),
        },
    }
}

/// `preflightListenAddress`: an IP literal as sing-box takes it; brackets around IPv6 are tolerated.
fn listen_address(text: &str, fallback: &str) -> Option<Addr> {
    let mut value = text.trim();
    if value.is_empty() {
        value = fallback;
    }
    if let Some(inner) = value.strip_prefix('[').and_then(|v| v.strip_suffix(']')) {
        value = inner;
    }
    value.parse::<IpAddr>().ok().map(Addr::Ip)
}

/// `preflightResolveListenHost`: Go's net.Listen on a host name listens on its first IPv4 address, else on its
/// first address.
fn resolve_listen_host(name: &str) -> Option<Addr> {
    use std::net::ToSocketAddrs;
    let addresses: Vec<IpAddr> = (name, 0).to_socket_addrs().ok()?.map(|a| a.ip()).collect();
    addresses
        .iter()
        .find(|a| a.is_ipv4())
        .or_else(|| addresses.first())
        .copied()
        .map(Addr::Ip)
}

/// `preflightApiListenCovers`: HEALTH's api.listen overlaps the probed endpoint.
fn api_listen_covers(listen: &str, address: Addr, port: i64) -> bool {
    let Ok(Some((Some(parsed), p))) = parse_listen(listen) else {
        return false;
    };
    i64::from(p) == port && (parsed.wildcard() || address.wildcard() || parsed.same(address))
}

/// `preflightHeldByInstance`.
fn held_by_instance(instance: &Instance, listener: &Listener) -> bool {
    if !instance.health {
        return false;
    }
    if listener.api {
        return matches!(instance.api_state.as_str(), "listening" | "address_missing")
            && api_listen_covers(&instance.api_listen, listener.address, listener.port);
    }
    listener.by_core && instance.core_bound
}

/// `preflightNotHeldNote`: why a running headless owner is not the holder.
fn not_held_note(instance: &Instance, listener: &Listener) -> String {
    let owner = format!(
        "; the headless Throne of this data dir (PID {})",
        instance.pid
    );
    if !listener.api {
        return format!("{owner} runs no profile now");
    }
    let mut note = match instance.api_state.as_str() {
        "listening" | "address_missing" => {
            format!("{owner} has its API on {}", instance.api_listen)
        }
        "off" => format!("{owner} has its API off"),
        state => format!("{owner} has its API not listening ({state})"),
    };
    if !instance.api_error.is_empty() {
        note += &format!(": {}", instance.api_error);
    }
    note
}

fn ports(report: &mut Report, values: &Values, overlay: &Overlay, wd: &Path, instance: &Instance) {
    let api = api_config(values, overlay, &wd.join("config"));
    api_key(report, &api, values, overlay);

    let held_fixes = |change: &str| vec![format!("stop the program that holds it, or {change}")];
    let core_listener =
        |label: String, address: Addr, port: i64, udp: bool, change: &str| Listener {
            label,
            address,
            port,
            udp,
            by_core: true,
            fixes: held_fixes(change),
            may_wait_for_address: false,
            api: false,
            change: change.to_owned(),
        };

    let mut listeners = Vec::new();
    if api.enabled {
        let change = "pick another: --api-listen 127.0.0.1:PORT";
        listeners.push(Listener {
            label: format!("the Throne API, {}", api.source),
            address: api.bind,
            port: i64::from(api.port),
            udp: false,
            by_core: false,
            fixes: held_fixes(change),
            may_wait_for_address: matches!(overlay.listen, Some(Some(_)))
                && !api.bind.wildcard()
                && !api.bind.loopback(),
            api: true,
            change: change.to_owned(),
        });
    } else {
        report.info(format!("port: the Throne API is off ({})", api.source));
    }

    if values.disable_mixed_inbound {
        report.info("port: the mixed proxy is off in the settings");
    } else if values.random_inbound_port {
        report.info("port: the mixed proxy takes a random free port at each start");
    } else if let Some(address) = listen_address(&values.inbound_address, "127.0.0.1") {
        listeners.push(core_listener(
            "the mixed proxy, inbound_port".into(),
            address,
            values.inbound_socks_port,
            false,
            "pick another: thronectl settings set inbound_port=PORT",
        ));
    } else {
        report.fail(
            format!(
                "port: the mixed proxy listen address \"{}\" is not an IP address, so profiles fail to start",
                values.inbound_address
            ),
            &["thronectl settings set inbound_address=127.0.0.1".to_owned()],
        );
    }

    let dns_label = "the core's DNS server, dns_in_port";
    let dns_change = "pick another: thronectl settings set dns_in_port=PORT";
    for udp in [false, true] {
        listeners.push(core_listener(
            dns_label.into(),
            Addr::LOCALHOST,
            values.core_dns_in_port,
            udp,
            dns_change,
        ));
    }
    if values.core_box_clash_api > 0 {
        let clash_label = "the Clash API, clash_api_port";
        let clash_change =
            "pick another: thronectl settings set clash_api_port=PORT (0 turns the Clash API off)";
        let clash_address_fix = ["thronectl settings set clash_listen_addr=127.0.0.1, or turn the Clash API off: thronectl settings set clash_api_port=0".to_owned()];
        let clash_name = values.core_box_clash_listen_addr.trim();
        if let Some(address) = listen_address(&values.core_box_clash_listen_addr, "127.0.0.1") {
            listeners.push(core_listener(
                clash_label.into(),
                address,
                values.core_box_clash_api,
                false,
                clash_change,
            ));
        } else if throne_model::validation::host(clash_name).is_some() {
            report.fail(
                format!(
                    "port: the Clash API listen address \"{}\" is neither an IP address nor a host name, so profiles fail to start",
                    values.core_box_clash_listen_addr
                ),
                &clash_address_fix,
            );
        } else if let Some(resolved) = resolve_listen_host(clash_name) {
            listeners.push(core_listener(
                format!("{clash_label}, {clash_name}"),
                resolved,
                values.core_box_clash_api,
                false,
                clash_change,
            ));
        } else {
            report.fail(
                format!(
                    "port: the Clash API listen address \"{clash_name}\" does not resolve, so profiles fail to start"
                ),
                &clash_address_fix,
            );
        }
    }
    if values.core_box_api_port > 0 {
        listeners.push(core_listener(
            "the sing-box API, singbox_api_port".into(),
            Addr::LOCALHOST,
            values.core_box_api_port,
            false,
            "pick another: thronectl settings set singbox_api_port=PORT (0 turns the sing-box API off)",
        ));
    }

    for (i, listener) in listeners.iter().enumerate() {
        let label = &listener.label;
        let place = format!(
            "{}{}",
            endpoint(listener.address, listener.port),
            if listener.udp { "/udp" } else { "" }
        );
        if !(1..=65535).contains(&listener.port) {
            report.fail(
                format!("port {} ({label}): not a usable port number", listener.port),
                std::slice::from_ref(&listener.change),
            );
            continue;
        }
        let clash = listeners[..i].iter().find(|other| {
            other.port == listener.port
                && other.udp == listener.udp
                && other.label != listener.label
                && (other.address.wildcard()
                    || listener.address.wildcard()
                    || other.address.same(listener.address))
        });
        if let Some(other) = clash {
            report.fail(
                format!("port {place} ({label}): also set for {}", other.label),
                &["give each its own port".to_owned()],
            );
            continue;
        }
        match probe(listener) {
            Bind::Free => report.ok(format!("port {place} ({label}): free")),
            Bind::InUse => {
                let in_use = format!("port {place} ({label}): in use");
                if held_by_instance(instance, listener) {
                    report.ok(format!(
                        "{in_use} by PID {} ({})",
                        instance.pid, instance.who
                    ));
                } else if instance.health {
                    report.fail(
                        format!(
                            "{in_use} by another program{}",
                            not_held_note(instance, listener)
                        ),
                        &listener.fixes,
                    );
                } else if instance.pid > 0 {
                    report.warn(
                        format!(
                            "{in_use}, perhaps by PID {} ({})",
                            instance.pid, instance.who
                        ),
                        &listener.fixes,
                    );
                } else {
                    report.fail(format!("{in_use} by another program"), &listener.fixes);
                }
            }
            Bind::Denied => {
                if listener.by_core {
                    report.warn(
                        format!(
                            "port {place} ({label}): this user may not listen on it; the core can only as root or with CAP_NET_BIND_SERVICE"
                        ),
                        &listener.fixes,
                    );
                } else {
                    report.fail(
                        format!(
                            "port {place} ({label}): this user may not listen on it (ports below 1024 need root or CAP_NET_BIND_SERVICE)"
                        ),
                        &listener.fixes,
                    );
                }
            }
            Bind::NoAddress => {
                if listener.may_wait_for_address {
                    report.warn(
                        format!(
                            "port {place} ({label}): the address is not on this computer now; Throne --headless waits up to 30 s for it at start"
                        ),
                        &[],
                    );
                } else {
                    report.fail(
                        format!("port {place} ({label}): the address is not on this computer"),
                        &listener.fixes,
                    );
                }
            }
            Bind::Other(error) => {
                report.warn(
                    format!("port {place} ({label}): cannot be probed: {error}"),
                    &[],
                );
            }
        }
    }
}

// ---- 10. host

/// One network interface: `QNetworkInterface`'s flags, type and addresses.
struct Netif {
    name: String,
    up: bool,
    loopback: bool,
    /// Ethernet or Wi-Fi type: a LAN, bridge or container network.
    lan_like: bool,
    ips: Vec<IpAddr>,
}

fn interfaces() -> Vec<Netif> {
    let mut out: Vec<Netif> = Vec::new();
    for i in if_addrs::get_if_addrs().unwrap_or_default() {
        if let Some(n) = out.iter_mut().find(|n| n.name == i.name) {
            n.ips.push(i.ip());
            continue;
        }
        #[cfg(target_os = "linux")]
        let (up, loopback, lan_like) = {
            let sys = |f: &str| {
                std::fs::read_to_string(format!("/sys/class/net/{}/{f}", i.name))
                    .map(|t| t.trim().to_owned())
                    .unwrap_or_default()
            };
            let flags = u32::from_str_radix(sys("flags").trim_start_matches("0x"), 16).ok();
            // ARPHRD_ETHER, and the IEEE 802.11 types (Qt's Wifi).
            let kind = sys("type").parse::<u32>().unwrap_or(0);
            (
                flags.map_or(i.is_oper_up(), |f| f & 0x1 != 0),
                flags.map_or(i.is_loopback(), |f| f & 0x8 != 0),
                kind == 1 || (801..=803).contains(&kind),
            )
        };
        #[cfg(not(target_os = "linux"))]
        let (up, loopback, lan_like) = {
            let lower = i.name.to_lowercase();
            let tunnel = lower.starts_with(TUN_NAME)
                || [
                    "utun", "tun", "tap", "wg", "ppp", "zt", "ipsec", "gif", "stf",
                ]
                .iter()
                .any(|p| lower.starts_with(p));
            (i.is_oper_up(), i.is_loopback(), !tunnel && !i.is_p2p())
        };
        out.push(Netif {
            name: i.name.clone(),
            up,
            loopback,
            lan_like,
            ips: vec![i.ip()],
        });
    }
    out
}

fn carries(netif: &Netif, address: Ipv4Addr) -> bool {
    netif.ips.iter().any(|ip| match ip {
        IpAddr::V4(v4) => *v4 == address,
        IpAddr::V6(v6) => v6.to_ipv4_mapped() == Some(address),
    })
}

/// The Tun host address of `tun_ipv4_cidr`.
fn tun_address(cidr: &str) -> Option<Ipv4Addr> {
    cidr.split('/')
        .next()
        .unwrap_or_default()
        .trim()
        .parse()
        .ok()
}

/// `HostTun::Conflict(cidr, 0)`: why starting Tun here would collide with another Tun owner or an interface
/// holding the Tun address; empty when free.
fn tun_conflict(cidr: &str, netifs: &[Netif]) -> String {
    #[cfg(target_os = "linux")]
    let named = Path::new("/sys/class/net")
        .join(TUN_NAME)
        .exists()
        .then(|| TUN_NAME.to_owned());
    #[cfg(windows)]
    let named = netifs
        .iter()
        .find(|n| n.up && n.name.to_lowercase().starts_with(TUN_NAME))
        .map(|n| n.name.clone());
    #[cfg(not(any(target_os = "linux", windows)))]
    let named: Option<String> = None;
    if let Some(name) = named {
        return format!(
            "the network interface {name} already exists: another Throne (or another program) runs Tun on this computer"
        );
    }
    if let Some(address) = tun_address(cidr)
        && let Some(owner) = netifs
            .iter()
            .find(|n| n.up && !n.loopback && carries(n, address))
    {
        // Still refused: the Tun's prefix route would take that interface's subnet over.
        if owner.lan_like {
            return format!(
                "the Tun address {address} is already used by the network interface {} (a LAN, bridge or container network such as Docker's); set tun_ipv4_cidr to an unused range (thronectl settings set tun_ipv4_cidr=CIDR)",
                owner.name
            );
        }
        return format!(
            "the Tun address {address} is already on the network interface {}: another Throne or VPN runs on this computer; stop it or change tun_ipv4_cidr",
            owner.name
        );
    }
    String::new()
}

/// `Sys::HostTun::Conflict(cidr, dns_in_port)`: why starting Tun here would collide with another Tun owner, an
/// interface holding the Tun address, or (`dns_port` > 0) a program on the core's DNS port; `None` when free.
pub(crate) fn host_tun_conflict(cidr: &str, dns_port: i64) -> Option<String> {
    let reason = tun_conflict(cidr, &interfaces());
    if !reason.is_empty() {
        return Some(reason);
    }
    // Only "in use" counts: another error (a privileged port, no loopback) is not a second Tun owner.
    if let Ok(port) = u16::try_from(dns_port)
        && port > 0
        && std::net::TcpListener::bind(("127.0.0.1", port))
            .is_err_and(|e| e.kind() == std::io::ErrorKind::AddrInUse)
    {
        return Some(format!(
            "port {port} on 127.0.0.1 (the core's DNS server, dns_in_port) is in use (another Throne?); stop that program or change dns_in_port"
        ));
    }
    None
}

/// `preflightTunLanOwner`: the LAN-like interface carrying the Tun address, if that is what holds it.
fn tun_lan_owner(cidr: &str, netifs: &[Netif]) -> String {
    let Some(address) = tun_address(cidr) else {
        return String::new();
    };
    let Some(netif) = netifs
        .iter()
        .find(|n| n.up && !n.loopback && carries(n, address))
    else {
        return String::new();
    };
    let throne_tun = netif.name.to_lowercase().starts_with(TUN_NAME);
    if !throne_tun && netif.lan_like {
        netif.name.clone()
    } else {
        String::new()
    }
}

fn host(report: &mut Report, values: &Values, wd: &Path, instance: &Instance) {
    match crate::host_presence::other_headless() {
        Some(other) if crate::host_presence::same_dir(&other.data_dir, wd) => {
            report.info(format!(
                "host: the headless Throne of this data dir runs (PID {})",
                other.pid
            ));
        }
        Some(other) => report.info(format!(
            "host: another headless Throne runs on this computer (PID {}, data dir {}, version {}); only one Throne can run Tun at a time",
            other.pid, other.data_dir, other.version
        )),
        None => report.info("host: no other headless Throne on this computer"),
    }
    let netifs = interfaces();
    let cidr = &values.vpn_tun_ipv4_cidr;
    let conflict = tun_conflict(cidr, &netifs);
    if conflict.is_empty() {
        report.ok(format!("Tun owner: nothing else uses {TUN_NAME} or {cidr}"));
        return;
    }
    let lan_owner = tun_lan_owner(cidr, &netifs);
    if lan_owner.is_empty() && instance.health && instance.tun_on {
        report.info(format!(
            "Tun owner: {conflict} ({}, PID {}, runs Tun)",
            instance.who, instance.pid
        ));
    } else if lan_owner.is_empty() && !instance.health && instance.pid > 0 {
        report.info(format!(
            "Tun owner: {conflict} (perhaps {}, PID {})",
            instance.who, instance.pid
        ));
    } else if !lan_owner.is_empty() {
        report.warn(
            format!("Tun owner: {conflict}"),
            &[format!(
                "{lan_owner} is a LAN, bridge or container network (such as Docker's), not a VPN: thronectl settings set tun_ipv4_cidr=CIDR with a range no network interface here uses"
            )],
        );
    } else {
        report.warn(
            format!("Tun owner: {conflict}"),
            &["stop the other Throne or VPN before turning Tun on; when it only holds the Tun address, thronectl settings set tun_ipv4_cidr=CIDR also works".to_owned()],
        );
    }
}

// ---- 11. supervisor

/// `QString::number(value, 'g', 6)` for the watchdog period.
fn number_g6(value: f64) -> String {
    if value.fract() == 0.0 && value.abs() < 1e6 {
        return format!("{value:.0}");
    }
    let int_digits = (value.abs().trunc() as u64).to_string().len();
    let decimals = 6usize.saturating_sub(int_digits);
    let text = format!("{value:.decimals$}");
    if text.contains('.') {
        text.trim_end_matches('0').trim_end_matches('.').to_owned()
    } else {
        text
    }
}

fn supervisor(report: &mut Report, restart_mode: crate::restart::Mode) {
    let env = |k: &str| std::env::var(k).unwrap_or_default();
    let mut parts = Vec::new();
    if !env("NOTIFY_SOCKET").is_empty() {
        parts.push(if cfg!(target_os = "linux") {
            "systemd notify socket (READY, STATUS and STOPPING are sent: Type=notify works)"
                .to_owned()
        } else {
            "NOTIFY_SOCKET is set, but only Linux uses it".to_owned()
        });
    }
    if let Ok(usec) = env("WATCHDOG_USEC").trim().parse::<i64>()
        && usec > 0
    {
        let mut text = format!("watchdog every {} s", number_g6(usec as f64 / 1e6));
        let pid = env("WATCHDOG_PID");
        if !pid.is_empty() {
            text += &format!(" for PID {pid}");
        }
        parts.push(text);
    }
    if !env("INVOCATION_ID").is_empty() {
        parts.push("INVOCATION_ID is set (a systemd unit, or a process one started)".to_owned());
    }
    let (mode, why) = crate::restart::effective(restart_mode);
    let exec_text = if cfg!(windows) {
        if parts.is_empty() {
            parts.push("none (Throne --headless --service runs under the Windows SCM, where a restart request exits with 75 for the service's recovery actions)".to_owned());
        }
        "starts Throne again as a new process, which waits for this one to exit"
    } else {
        if parts.is_empty() {
            parts.push("no service manager detected".to_owned());
        }
        "re-executes Throne in place"
    };
    let restart = if mode == crate::restart::Mode::Exec {
        exec_text
    } else {
        "exits with 75 for the service manager to start Throne again"
    };
    report.info(format!(
        "supervisor: {}; a restart request {restart} (restart mode {}: {why})",
        parts.join(", "),
        crate::restart::name(mode)
    ));
}

// ---- 12. hwid

/// `DeviceDetailsHelper`'s machine-id rule: 32 hex digits.
#[cfg(not(any(windows, target_os = "macos")))]
fn machine_id_file(path: &Path) -> bool {
    use std::io::Read;
    let Ok(f) = std::fs::File::open(path) else {
        return false;
    };
    let mut buf = Vec::new();
    if f.take(256).read_to_end(&mut buf).is_err() {
        return false;
    }
    let id = buf.trim_ascii();
    id.len() == 32 && id.iter().all(u8::is_ascii_hexdigit)
}

/// `preflightCreatableOrWritable`: a missing dir counts when the first start could create it.
#[cfg(not(any(windows, target_os = "macos")))]
fn creatable_or_writable(dir: &Path) -> bool {
    if dir.exists() {
        return dir.is_dir() && writable(dir);
    }
    existing_ancestor(dir).is_some_and(|a| a.is_dir() && writable(&a))
}

fn hwid(report: &mut Report, wd: &Path) {
    #[cfg(any(windows, target_os = "macos"))]
    {
        let id = throne_sub::device_details(&wd.join("config")).hwid;
        if cfg!(windows) {
            report.info(if id.is_empty() {
                "hwid: the host name (no Windows MachineGuid)"
            } else {
                "hwid: the Windows MachineGuid"
            });
        } else {
            report.info(if id.is_empty() {
                "hwid: none (no IOPlatformUUID); subscriptions are fetched without a device ID"
            } else {
                "hwid: the IOPlatformUUID"
            });
        }
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        #[cfg(target_os = "linux")]
        for path in ["/etc/machine-id", "/var/lib/dbus/machine-id"] {
            if machine_id_file(Path::new(path)) {
                report.info(format!("hwid: {path}"));
                return;
            }
        }
        let config = wd.join("config");
        let stored = config.join("hwid");
        let shown = native(&stored);
        if machine_id_file(&stored) {
            report.info(format!("hwid: {shown} (no usable machine-id)"));
        } else if creatable_or_writable(&config) {
            report.info(format!(
                "hwid: no usable machine-id; the first start generates one into {shown}"
            ));
        } else {
            report.warn(
                format!(
                    "hwid: no usable machine-id, and {shown} cannot be written, so subscriptions are fetched without a device ID"
                ),
                &["sudo systemd-machine-id-setup, or make the data dir writable".to_owned()],
            );
        }
    }
}

/// What the check needs from the command line.
pub struct Options {
    /// The data dir (absolute and clean, holding config/) and where it came from.
    pub wd: PathBuf,
    pub source: &'static str,
    pub core: PathBuf,
    pub restart_mode: crate::restart::Mode,
    pub no_kill_switch: bool,
    pub overlay: Overlay,
}

/// `Preflight::Run`: 0 when nothing failed, 1 otherwise.
pub fn run(options: Options) -> i32 {
    let mut report = Report::default();
    build(&mut report);
    data_dir(&mut report, &options.wd, options.source);
    let instance = instance(&mut report, &options.wd);
    let values = settings(&mut report, &options.wd, &instance);
    tls(&mut report);
    let core = core(&mut report, options.core.clone());
    tun(&mut report, &core, &values);
    kill_switch(&mut report, &core, &values, options.no_kill_switch);
    ports(
        &mut report,
        &values,
        &options.overlay,
        &options.wd,
        &instance,
    );
    host(&mut report, &values, &options.wd, &instance);
    supervisor(&mut report, options.restart_mode);
    hwid(&mut report, &options.wd);
    println!(
        "result: {} failed, {} {}",
        report.failures,
        report.warnings,
        if report.warnings == 1 {
            "warning"
        } else {
            "warnings"
        }
    );
    i32::from(report.failures > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listen_texts() {
        assert_eq!(parse_listen("off"), Ok(None));
        assert_eq!(parse_listen(" NONE "), Ok(None));
        assert_eq!(parse_listen("9095"), Ok(Some((None, 9095))));
        assert_eq!(parse_listen("*:1"), Ok(Some((Some(Addr::Any), 1))));
        assert_eq!(parse_listen(":2"), Ok(Some((Some(Addr::Any), 2))));
        assert_eq!(
            parse_listen("[::1]:3"),
            Ok(Some((Some(Addr::Ip("::1".parse().unwrap())), 3)))
        );
        assert_eq!(
            parse_listen("10.0.0.1:4"),
            Ok(Some((Some(Addr::Ip("10.0.0.1".parse().unwrap())), 4)))
        );
        assert_eq!(
            parse_listen("x:70000").unwrap_err(),
            "\"x:70000\" needs a port from 1 to 65535: PORT, IPv4:PORT, [IPv6]:PORT, *:PORT or off"
        );
        assert_eq!(
            parse_listen("::1:5").unwrap_err(),
            "\"::1:5\": write an IPv6 address in brackets, as in [::1]:9095"
        );
        assert_eq!(
            parse_listen("host:5").unwrap_err(),
            "\"host\" is not an IP address; host names are not accepted"
        );
        assert_eq!(
            parse_listen("[1.2.3.4]:5").unwrap_err(),
            "\"[1.2.3.4]\" is not an IPv6 address"
        );
        assert!(api_listen_covers("127.0.0.1:9095", Addr::LOCALHOST, 9095));
        assert!(api_listen_covers("[::]:9095", Addr::LOCALHOST, 9095));
        assert!(api_listen_covers("*:9095", Addr::LOCALHOST, 9095));
        assert!(!api_listen_covers("127.0.0.1:9096", Addr::LOCALHOST, 9095));
        assert!(!api_listen_covers("9095", Addr::LOCALHOST, 9095));
        assert_eq!(endpoint(Addr::Any, 1), "*:1");
        assert_eq!(endpoint(Addr::Ip("::".parse().unwrap()), 1), "*:1");
        assert_eq!(endpoint(Addr::Ip("::1".parse().unwrap()), 1), "[::1]:1");
        assert_eq!(
            endpoint(Addr::Ip("0.0.0.0".parse().unwrap()), 1),
            "0.0.0.0:1"
        );
    }

    #[test]
    fn api_config_follows_1_4_5() {
        let config = Path::new("/d/config");
        let none = Overlay {
            listen: None,
            listen_origin: "",
            key_file: None,
            key_file_from_env: false,
        };
        let mut values = Values::default();
        let api = api_config(&values, &none, config);
        assert!(api.enabled && api.key == KeySource::DefaultFile);
        assert_eq!((api.bind, api.port), (Addr::LOCALHOST, 9095));
        assert_eq!(api.source, "the headless default");
        values.remote_api_enable = true;
        values.remote_api_lan = true;
        values.remote_api_port = 7000;
        let api = api_config(&values, &none, config);
        assert_eq!(
            (api.bind, api.port, api.key),
            (Addr::Any, 7000, KeySource::Settings)
        );
        assert_eq!(api.source, "from the settings");
        let off = Overlay {
            listen: Some(None),
            listen_origin: "THRONE_API_LISTEN",
            ..none
        };
        let api = api_config(&values, &off, config);
        assert!(!api.enabled);
        assert_eq!(api.source, "from THRONE_API_LISTEN");
        let port_only = Overlay {
            listen: Some(Some((None, 9100))),
            listen_origin: "--api-listen",
            key_file: Some("/k".into()),
            key_file_from_env: false,
        };
        let api = api_config(&values, &port_only, config);
        assert_eq!((api.bind, api.port), (Addr::LOCALHOST, 9100));
        assert_eq!(
            (api.key, api.key_file.as_path()),
            (KeySource::ExplicitFile, Path::new("/k"))
        );
    }

    #[test]
    fn helpers() {
        assert_eq!(quote(Path::new("/a/b-c.key")), "/a/b-c.key");
        if cfg!(unix) {
            assert_eq!(quote(Path::new("/a b/it's")), r"'/a b/it'\''s'");
        }
        assert_eq!(last_line(b"one\n two\x01x \n\n"), "two x");
        assert_eq!(number_g6(30.0), "30");
        assert_eq!(number_g6(2.5), "2.5");
        assert_eq!(number_g6(0.25), "0.25");
        let key = throne_api::protocol::key_to_text(&[7u8; 32]);
        assert_eq!(decode_key(key.as_bytes()), Some([7u8; 32]));
        let mut utf16 = vec![0xFF, 0xFE];
        for u in key.encode_utf16() {
            utf16.extend_from_slice(&u.to_le_bytes());
        }
        assert_eq!(decode_key(&utf16), Some([7u8; 32]));
        assert_eq!(decode_key(b"nope"), None);
        let owner = serde_json::json!({"mode": "gui", "pid": 12});
        assert_eq!(describe_owner(&owner), "gui (PID 12)");
        assert_eq!(describe_owner(&Value::Null), "another Throne");
        assert!(Addr::Ip("::ffff:127.0.0.1".parse().unwrap()).same(Addr::LOCALHOST));
    }

    #[test]
    fn settings_from_a_database() {
        let dir = std::env::temp_dir().join(format!("thr-pf-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("config")).unwrap();
        let db = dir.join("config/throne.db");
        {
            let c = rusqlite::Connection::open(&db).unwrap();
            c.execute_batch(
                "CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                 INSERT INTO settings VALUES ('core_dns_in_port', '25533'), ('tun_mode_enabled', 'true'),
                 ('remote_api_port', '7001'), ('other', 'x');",
            )
            .unwrap();
        }
        let mut values = Values::default();
        let read = read_settings(&db, &mut values);
        assert!(read.read, "{}", read.error);
        assert_eq!(values.core_dns_in_port, 25533);
        assert_eq!(values.remote_api_port, 7001);
        assert!(values.remember_tun && !values.remote_api_enable);
        assert_eq!(values.inbound_socks_port, 2080);
        std::fs::write(&db, b"not a database, not at all, definitely not one").unwrap();
        let read = read_settings(&db, &mut Values::default());
        assert!(
            !read.read && read.code == SQLITE_NOTADB,
            "{} {}",
            read.code,
            read.error
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
