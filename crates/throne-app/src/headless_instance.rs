//! `HeadlessInstance` (`src/engine/headless/HeadlessInstance.cpp`): the headless Throne's own local socket.
//! It answers `HEALTH` with the health JSON, `HELLO` with its pid and version, and refuses `throne://` and
//! `file://` lines (headless takes links and files through thronectl). `--health` and `--print-connection` ask it.

use std::io::{Read, Write};
use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

/// `ExitCode`.
pub const EXIT_OK: i32 = 0;
pub const EXIT_FATAL: i32 = 1;
pub const EXIT_NO_INSTANCE: i32 = 2;

/// `kHeadlessInstanceClientMs`.
const CLIENT_TIMEOUT: Duration = Duration::from_secs(3);
/// `kHeadlessInstanceIdleMs`: a client that sends nothing is dropped.
const IDLE: Duration = Duration::from_secs(5);
/// `kHeadlessInstanceMaxReply`.
const MAX_REPLY: usize = 1 << 20;

/// The version both `HELLO` and the health JSON report.
pub const VERSION: &str = "1.4.5";

fn hash(wd: &Path) -> String {
    use md5::Digest;
    let path = std::path::absolute(wd).unwrap_or_else(|_| wd.to_path_buf());
    md5::Md5::digest(path.to_string_lossy().as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[cfg(unix)]
fn euid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// `headlessInstancePrivateDir`: only this user may write there, so nobody else can squat the name; `Err` says
/// why the directory is not ours alone.
#[cfg(unix)]
fn private_dir(create: bool) -> (PathBuf, Result<(), String>) {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    let euid = euid();
    let dir = if euid == 0 {
        if cfg!(target_os = "macos") {
            PathBuf::from("/var/run/throne")
        } else if Path::new("/run").is_dir() {
            PathBuf::from("/run/throne")
        } else {
            PathBuf::from("/var/run/throne")
        }
    } else {
        PathBuf::from(format!("/tmp/throne-{euid}"))
    };
    if create
        && let Err(e) = std::fs::DirBuilder::new().mode(0o700).create(&dir)
        && e.kind() != std::io::ErrorKind::AlreadyExists
    {
        return (dir, Err(e.to_string()));
    }
    let checked = match std::fs::symlink_metadata(&dir) {
        Err(e) if !create && e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.to_string()),
        Ok(m) if m.file_type().is_symlink() => Err("it is a symbolic link".into()),
        Ok(m) if !m.is_dir() => Err("it is not a directory".into()),
        Ok(m) if m.uid() != euid => Err(format!("it belongs to uid {}", m.uid())),
        Ok(m) if m.mode() & if euid == 0 { 0o022 } else { 0o077 } != 0 => Err(format!(
            "its mode is {:04o}, not {}",
            m.mode() & 0o777,
            if euid == 0 {
                "0755 or stricter"
            } else {
                "0700"
            }
        )),
        Ok(_) => Ok(()),
    };
    (dir, checked)
}

/// `SocketName` (and `FallbackSocketName`): `<wd>/config/.instance`, or `headless-<md5>` in the private
/// directory when that path is too long for a socket; a named pipe on Windows.
pub fn socket_names(wd: &Path, create: bool) -> Vec<String> {
    #[cfg(windows)]
    {
        let _ = create;
        vec![format!(r"\\.\pipe\throne-headless-{}", hash(wd))]
    }
    #[cfg(unix)]
    {
        let mut names = Vec::new();
        let primary = std::path::absolute(wd.join("config").join(".instance"))
            .unwrap_or_else(|_| wd.join("config").join(".instance"));
        // sun_path is 104 bytes on macOS and 108 on Linux.
        if primary.as_os_str().len() < 100 {
            names.push(primary.to_string_lossy().into_owned());
        }
        let (dir, checked) = private_dir(create);
        match checked {
            Ok(()) => names.push(
                dir.join(format!("headless-{}", hash(wd)))
                    .to_string_lossy()
                    .into_owned(),
            ),
            Err(why) if create && names.is_empty() => tracing::error!(
                "[Instance] {} cannot hold the instance socket: {why}. Have it removed, or use a shorter data dir path.",
                dir.display()
            ),
            Err(_) => {}
        }
        names
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (wd, create);
        Vec::new()
    }
}

/// Client names and links come from another process: one short printable line.
fn printable(text: &str) -> String {
    text.chars()
        .take(64)
        .map(|c| if c < ' ' || c == '\u{7f}' { '?' } else { c })
        .collect()
}

/// `headlessInstanceLinkLabel`: the scheme and a throne:// action only, as the query can carry tokens.
fn link_label(line: &str) -> String {
    match url::Url::parse(line) {
        Ok(u) if u.scheme().eq_ignore_ascii_case("throne") && u.host_str().is_some() => {
            format!("throne://{}", printable(u.host_str().unwrap_or_default()))
        }
        Ok(u) => format!("{}://", u.scheme().to_lowercase()),
        Err(_) => line
            .split_once("://")
            .map(|(s, _)| format!("{}://", s.to_lowercase()))
            .unwrap_or_default(),
    }
}

/// `headlessInstanceReply`: the answer to one request line; `health` is only asked for `HEALTH`.
pub fn reply(line: &str, health: impl FnOnce() -> Value) -> String {
    if line == "HEALTH" {
        return health().to_string();
    }
    if line == "HELLO" || line.starts_with("HELLO ") {
        tracing::debug!(
            "[Instance] HELLO from {}",
            printable(line.get(6..).unwrap_or_default().trim())
        );
        return format!("HEADLESS pid={} version={VERSION}", std::process::id());
    }
    let lower = line.to_lowercase();
    if lower.starts_with("throne://") || lower.starts_with("file://") {
        let text = format!(
            "[Instance] Refused a {} link from another launch: headless Throne takes links and files through thronectl.",
            link_label(line)
        );
        tracing::warn!("{text}");
        crate::logbuf::push(&text);
        return "REJECT headless".into();
    }
    "ERR unknown".into()
}

/// `HeadlessInstance::Install` on a listener: one request line per connection, one reply line, then close.
/// The socket's path, for `remove` at exit.
pub fn serve<F, Fut>(rt: &tokio::runtime::Handle, wd: &Path, health: F) -> Option<String>
where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Value> + Send + 'static,
{
    let health = std::sync::Arc::new(health);
    let names = socket_names(wd, true);
    let name = names.first().cloned()?;
    let _guard = rt.enter();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // The data dir lock is ours, so a socket left there belongs to a crashed owner.
        let _ = std::fs::remove_file(&name);
        let listener = match tokio::net::UnixListener::bind(&name) {
            Ok(l) => l,
            Err(e) => {
                tracing::warn!(
                    "could not listen on the instance socket {name}: {e}; running without it, so --health, --print-connection and launches of the window cannot find this instance"
                );
                return None;
            }
        };
        let _ = std::fs::set_permissions(&name, std::fs::Permissions::from_mode(0o700));
        rt.spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let health = health.clone();
                tokio::spawn(answer(stream, move || health()));
            }
        });
        Some(name)
    }
    #[cfg(windows)]
    {
        use tokio::net::windows::named_pipe::ServerOptions;
        let mut server = match ServerOptions::new().first_pipe_instance(true).create(&name) {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(
                    "could not listen on the instance pipe {name}: {e}; running without it, so --health, --print-connection and launches of the window cannot find this instance"
                );
                return None;
            }
        };
        let pipe = name.clone();
        rt.spawn(async move {
            loop {
                if server.connect().await.is_err() {
                    break;
                }
                let connected = server;
                server = match ServerOptions::new().create(&pipe) {
                    Ok(s) => s,
                    Err(_) => break,
                };
                let health = health.clone();
                tokio::spawn(answer(connected, move || health()));
            }
        });
        Some(name)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (health, name);
        None
    }
}

/// The socket file goes with the instance (a pipe goes by itself).
pub fn remove(name: Option<String>) {
    #[cfg(unix)]
    if let Some(name) = name {
        let _ = std::fs::remove_file(name);
    }
    #[cfg(not(unix))]
    let _ = name;
}

#[cfg(any(unix, windows))]
async fn answer<S, F, Fut>(mut stream: S, health: F)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Value>,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut buf = Vec::new();
    let read = tokio::time::timeout(IDLE, async {
        let mut chunk = [0u8; 512];
        while !buf.contains(&b'\n') && buf.len() < 4096 {
            match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        }
    })
    .await;
    if read.is_err() && buf.is_empty() {
        return;
    }
    let text = String::from_utf8_lossy(&buf);
    let line = text.lines().next().unwrap_or_default().trim().to_owned();
    if line.is_empty() {
        return;
    }
    let answer = if line == "HEALTH" {
        health().await.to_string()
    } else {
        reply(&line, || Value::Null)
    };
    let _ = stream.write_all(format!("{answer}\n").as_bytes()).await;
    let _ = stream.flush().await;
}

/// `headlessInstanceTrusted`: a socket of this user, root or the data dir's owner; anyone else could answer
/// `HEALTH` with an API and key of their own.
#[cfg(unix)]
fn trusted(name: &str) -> bool {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let Ok(m) = std::fs::symlink_metadata(name) else {
        return false;
    };
    if !m.file_type().is_socket() {
        return false;
    }
    if m.uid() == euid() || m.uid() == 0 {
        return true;
    }
    let path = Path::new(name);
    if path.file_name().is_some_and(|f| f == ".instance")
        && let Some(wd) = path.parent().and_then(Path::parent)
        && std::fs::metadata(wd).is_ok_and(|o| o.uid() == m.uid())
    {
        return true;
    }
    tracing::warn!(
        "[Instance] Not talking to {name}: it belongs to uid {}, a process of another user.",
        m.uid()
    );
    false
}

/// `headlessInstanceAskName`: the reply line, or `None` when nothing answered.
fn ask_name(name: &str, request: &str, timeout: Duration) -> Option<String> {
    #[cfg(unix)]
    let mut stream = {
        if !trusted(name) {
            return None;
        }
        let s = std::os::unix::net::UnixStream::connect(name).ok()?;
        s.set_read_timeout(Some(timeout)).ok()?;
        s.set_write_timeout(Some(timeout)).ok()?;
        s
    };
    // A pipe's open has no timeout of its own; the server answers at once or not at all.
    #[cfg(windows)]
    let _ = timeout;
    #[cfg(windows)]
    let mut stream = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(name)
        .ok()?;
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (name, request, timeout);
        return None;
    }
    #[cfg(any(unix, windows))]
    {
        stream.write_all(format!("{request}\n").as_bytes()).ok()?;
        let _ = stream.flush();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        while !buf.contains(&b'\n') && buf.len() <= MAX_REPLY {
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        }
        if buf.is_empty() {
            return None;
        }
        let end = buf.iter().position(|b| *b == b'\n').unwrap_or(buf.len());
        Some(String::from_utf8_lossy(&buf[..end]).into_owned())
    }
}

/// `headlessInstanceAsk`: each name in turn within one budget; the reply and the name that gave it.
fn ask(wd: &Path, request: &str, timeout: Duration) -> Option<(String, String)> {
    let started = Instant::now();
    for name in socket_names(wd, false) {
        let left = timeout.saturating_sub(started.elapsed());
        if left.is_zero() {
            break;
        }
        if let Some(line) = ask_name(&name, request, left) {
            return Some((line, name));
        }
    }
    None
}

/// `HeadlessInstance::AskInstance`: the reply line within `timeout`, `None` when nobody answered.
pub fn ask_line(wd: &Path, request: &str, timeout: Duration) -> Option<String> {
    ask(wd, request, timeout).map(|(line, _)| line)
}

/// `HeadlessInstance::Hello`: the owner's pid (0 when it answered something else); `None` when nobody answered.
pub fn hello(wd: &Path, client: &str) -> Option<u32> {
    hello_within(wd, client, Duration::from_millis(500))
}

/// `hello` with its own budget.
pub fn hello_within(wd: &Path, client: &str, timeout: Duration) -> Option<u32> {
    let (line, _) = ask(wd, &format!("HELLO {client}"), timeout)?;
    let mut tokens = line.split_whitespace();
    if tokens.next() != Some("HEADLESS") {
        return Some(0);
    }
    Some(
        tokens
            .find_map(|t| t.strip_prefix("pid=").and_then(|p| p.parse().ok()))
            .unwrap_or(0),
    )
}

fn note(text: &str) {
    eprintln!("{text}");
}

/// `headlessInstanceWhere`: for the no-answer notes.
fn where_text(wd: &Path) -> String {
    let names = socket_names(wd, false);
    if names.is_empty() {
        "its instance socket".into()
    } else {
        names.join(" or ")
    }
}

/// `HeadlessInstance::RunHealth`: the health subset Docker keeps; 0 healthy, 1 unhealthy, 2 nobody answered.
pub fn run_health(wd: &Path) -> i32 {
    let Some((line, name)) = ask(wd, "HEALTH", CLIENT_TIMEOUT) else {
        note(&format!(
            "No headless Throne answered on {}. Pass the service's --data-dir and run as the user it runs as.",
            where_text(wd)
        ));
        return EXIT_NO_INSTANCE;
    };
    let Ok(Value::Object(health)) = serde_json::from_str::<Value>(&line) else {
        note(&format!("The answer on {name} is not a HEALTH reply."));
        return EXIT_NO_INSTANCE;
    };
    println!("{}", health_subset(&health));
    if health.get("ok").and_then(Value::as_bool) == Some(true) {
        EXIT_OK
    } else {
        EXIT_FATAL
    }
}

/// The keys `--health` prints: the full reply carries the profile's server address.
fn health_subset(health: &serde_json::Map<String, Value>) -> Value {
    let mut subset = serde_json::Map::new();
    for key in [
        "ok",
        "ready",
        "state",
        "degraded",
        "stuck_s",
        "core_restarts",
        "headless_dialogs",
        "previous_crash",
        "previous_exit",
    ] {
        if let Some(v) = health.get(key) {
            subset.insert(key.into(), v.clone());
        }
    }
    if let Some(state) = health.get("api").and_then(|a| a.get("state")) {
        subset.insert("api".into(), state.clone());
    }
    Value::Object(subset)
}

/// `headlessInstanceShellValue`: single-quoted unless plainly safe.
fn shell_value(value: &str) -> String {
    let safe = !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_@%+=:,./-".contains(c));
    if safe {
        value.to_owned()
    } else {
        format!("'{}'", value.replace('\'', r"'\''"))
    }
}

/// `headlessInstanceConnectAddress`: where a client on this host reaches a listener bound to `listen`.
fn connect_address(listen: std::net::SocketAddr) -> String {
    match listen.ip() {
        std::net::IpAddr::V4(ip) if ip.is_unspecified() => format!("127.0.0.1:{}", listen.port()),
        std::net::IpAddr::V6(ip) if ip.is_unspecified() => format!("[::1]:{}", listen.port()),
        _ => listen.to_string(),
    }
}

/// `HeadlessInstance::RunPrintConnection`: `export THRONE_ADDR=…` and `export THRONE_KEY_FILE=…` for thronectl,
/// from the running instance, else from `--api-listen` and the default key file.
pub fn run_print_connection(wd: &Path, config_dir: &Path, api_listen: Option<&str>) -> i32 {
    let answer = ask(wd, "HEALTH", CLIENT_TIMEOUT);
    let api = answer
        .as_ref()
        .and_then(|(line, _)| serde_json::from_str::<Value>(line).ok())
        .and_then(|v| v.get("api").cloned())
        .filter(|a| a.as_object().is_some_and(|o| !o.is_empty()));
    let default_key_file = config_dir.join("api.key");
    let (address, key_file) = if let Some(api) = api {
        let state = api["state"].as_str().unwrap_or_default();
        let error = api["error"].as_str().unwrap_or(state);
        if state == "off" {
            note("The Throne API of the running headless Throne is off.");
            return EXIT_NO_INSTANCE;
        }
        if state == "failed" || state == "key_invalid" {
            note(&format!(
                "The Throne API of the running headless Throne is not listening ({error})."
            ));
            return EXIT_NO_INSTANCE;
        }
        let Some(listen) = api["listen"]
            .as_str()
            .and_then(|l| crate::headless::parse_listen(l).ok().flatten())
        else {
            note("The running headless Throne reported no API address.");
            return EXIT_NO_INSTANCE;
        };
        if state == "address_missing" {
            note(&format!("Note: the API is unreachable ({error})."));
        } else if state != "listening" {
            note(&format!("Note: the API is not listening ({error})."));
        }
        (
            connect_address(listen),
            api["key_file"].as_str().unwrap_or_default().to_owned(),
        )
    } else {
        note(&if answer.is_some() {
            format!(
                "The headless Throne is still starting; using the flags, the environment and {}.",
                default_key_file.display()
            )
        } else {
            format!(
                "No headless Throne answered on {}; using the flags, the environment and {}.",
                where_text(wd),
                default_key_file.display()
            )
        });
        let listen =
            crate::headless::parse_listen(api_listen.unwrap_or(crate::headless::DEFAULT_LISTEN));
        let listen = match listen {
            Ok(Some(l)) => l,
            Ok(None) => {
                note("The Throne API is turned off (--api-listen or THRONE_API_LISTEN).");
                return EXIT_NO_INSTANCE;
            }
            Err(e) => {
                note(&e.to_string());
                return EXIT_NO_INSTANCE;
            }
        };
        let key_file = if default_key_file.exists() {
            default_key_file.to_string_lossy().into_owned()
        } else {
            String::new()
        };
        (connect_address(listen), key_file)
    };
    // Exported: eval of a bare assignment leaves it out of thronectl's environment.
    println!("export THRONE_ADDR={}", shell_value(&address));
    if key_file.is_empty() {
        note(
            "The API key is not in a file (it comes from the settings, or none was created yet); give thronectl THRONE_KEY or --key-file.",
        );
        return EXIT_NO_INSTANCE;
    }
    println!("export THRONE_KEY_FILE={}", shell_value(&key_file));
    EXIT_OK
}

/// `HeadlessApi::StatusBlock` for an API that listens on `listen` (`None`: off) with its key in `key_file`.
pub fn api_block(
    listen: Option<std::net::SocketAddr>,
    key_file: Option<&Path>,
    source: &str,
    key_error: Option<&str>,
) -> Value {
    let mut block = serde_json::Map::new();
    block.insert("source".into(), json!(source));
    match (listen, key_error) {
        (_, Some(error)) => {
            block.insert("state".into(), json!("key_invalid"));
            block.insert("error".into(), json!(error));
        }
        (Some(l), None) => {
            block.insert("state".into(), json!("listening"));
            block.insert("listen".into(), json!(listen_text(l)));
        }
        (None, None) => {
            block.insert("state".into(), json!("off"));
        }
    }
    if let Some(f) = key_file {
        block.insert("key_file".into(), json!(f.to_string_lossy()));
    }
    Value::Object(block)
}

/// `headlessApiListenText`: "*:P" for every address, "[V6]:P", "V4:P".
fn listen_text(l: std::net::SocketAddr) -> String {
    if l.ip().is_unspecified() {
        format!("*:{}", l.port())
    } else {
        l.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replies() {
        let health = || json!({"ok": true});
        assert_eq!(reply("HEALTH", health), r#"{"ok":true}"#);
        assert_eq!(
            reply("HELLO gui", || unreachable!()),
            format!("HEADLESS pid={} version=1.4.5", std::process::id())
        );
        assert_eq!(
            reply("throne://import?url=secret", || unreachable!()),
            "REJECT headless"
        );
        assert_eq!(reply("FILE:///tmp/x", || unreachable!()), "REJECT headless");
        assert_eq!(reply("PING", || unreachable!()), "ERR unknown");
        assert_eq!(link_label("throne://import?url=secret"), "throne://import");
        assert_eq!(printable("a\nb"), "a?b");
        assert_eq!(shell_value("/a/b.key"), "/a/b.key");
        assert_eq!(shell_value("/a b/it's"), r"'/a b/it'\''s'");
        assert_eq!(
            connect_address("0.0.0.0:9095".parse().unwrap()),
            "127.0.0.1:9095"
        );
        assert_eq!(connect_address("[::]:9095".parse().unwrap()), "[::1]:9095");
        let full = json!({"ok": false, "state": "idle", "profile": {"address": "x"}, "api": {"state": "listening"}});
        assert_eq!(
            health_subset(full.as_object().unwrap()),
            json!({"ok": false, "state": "idle", "api": "listening"})
        );
    }

    #[cfg(unix)]
    #[test]
    fn health_over_the_socket() {
        let dir = std::env::temp_dir().join(format!("thr-hi-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("config")).unwrap();
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        serve(rt.handle(), &dir, || async {
            json!({"ok": true, "state": "idle"})
        });
        let (line, name) = ask(&dir, "HEALTH", CLIENT_TIMEOUT).unwrap();
        assert!(name.ends_with("config/.instance"));
        assert_eq!(line, r#"{"ok":true,"state":"idle"}"#);
        assert_eq!(hello(&dir, "test"), Some(std::process::id()));
        assert_eq!(run_health(&dir), EXIT_OK);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(hello(&dir, "test"), None);
    }
}
