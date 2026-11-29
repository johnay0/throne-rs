//! One Throne per data directory (`DataDirLock`, `InstanceServer`, `ClaimDataDir`): `config/.lock` held for
//! the process's life with an owner record, and a local socket named after the data directory where a second
//! launch hands over its `throne://` link and files, one per line, and wakes the window.

use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

/// `InstanceServerName`: "throne-" and the MD5 of the data directory's path, base64 without padding.
pub fn server_name(wd: &Path) -> String {
    use base64::Engine;
    use md5::Digest;
    let path = std::path::absolute(wd).unwrap_or_else(|_| wd.to_path_buf());
    let hash = md5::Md5::digest(path.to_string_lossy().as_bytes());
    let text = base64::engine::general_purpose::STANDARD_NO_PAD
        .encode(hash)
        .replace('+', "0")
        .replace('/', "1");
    format!("throne-{text}")
}

/// Where `QLocalServer` puts a socket of that name.
#[cfg(unix)]
fn socket_path(name: &str) -> PathBuf {
    let tmp = std::env::var_os("TMPDIR")
        .filter(|t| !t.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp"));
    tmp.join(name)
}

#[cfg(windows)]
fn pipe_path(name: &str) -> String {
    format!(r"\\.\pipe\{name}")
}

/// `DataDirLock`: held while the file stays open.
pub struct DataDirLock {
    _file: File,
}

pub enum Claim {
    Acquired(DataDirLock),
    /// Another instance holds it: its owner record (`mode`, `pid`).
    Busy(serde_json::Value),
    Failed(String),
}

/// `DataDirLock::LockPath`.
fn lock_path(config_dir: &Path) -> PathBuf {
    config_dir.join(".lock")
}

/// `tryAcquire`: an exclusive lock on `config/.lock`, then `{"mode","pid","started"}` written into it.
pub fn try_acquire(config_dir: &Path, mode: &str) -> Claim {
    let path = lock_path(config_dir);
    if std::fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Claim::Failed(format!(
            "could not open {}: it is a symbolic link",
            path.display()
        ));
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    // Windows: share reads only, as 1.4.5 does; a second owner gets a sharing violation, a reader still gets in.
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(1);
    }
    let file = match options.open(&path) {
        Ok(f) => f,
        // Windows: 1.4.5 opens the file sharing reads only.
        Err(e) if e.raw_os_error() == Some(32) => return Claim::Busy(read_owner(config_dir)),
        Err(e) => return Claim::Failed(format!("could not open {}: {e}", path.display())),
    };
    #[cfg(not(windows))]
    match file.try_lock() {
        Ok(()) => {}
        Err(std::fs::TryLockError::WouldBlock) => return Claim::Busy(read_owner(config_dir)),
        Err(std::fs::TryLockError::Error(e)) => {
            return Claim::Failed(format!("could not lock {}: {e}", path.display()));
        }
    }
    let started = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    // QJsonDocument writes the keys sorted.
    let record = format!(
        "{{\"mode\":{},\"pid\":{},\"started\":{started}}}",
        serde_json::Value::from(mode),
        std::process::id()
    );
    let mut f = &file;
    let _ = file.set_len(0);
    let _ = f.write_all(record.as_bytes());
    Claim::Acquired(DataDirLock { _file: file })
}

/// `ReadOwner`.
pub fn read_owner(config_dir: &Path) -> serde_json::Value {
    let mut text = String::new();
    let _ = File::open(lock_path(config_dir)).and_then(|f| f.take(4096).read_to_string(&mut text));
    serde_json::from_str(text.trim()).unwrap_or_default()
}

/// `InstanceServer::HandOff`: the payload to the running instance, one line each; false when nobody answers.
pub fn hand_off(name: &str, payload: &[String]) -> bool {
    #[cfg(unix)]
    {
        let Ok(mut s) = std::os::unix::net::UnixStream::connect(socket_path(name)) else {
            return false;
        };
        let _ = s.set_write_timeout(Some(std::time::Duration::from_millis(250)));
        let _ = s.write_all(payload.join("\n").as_bytes());
        true
    }
    #[cfg(windows)]
    {
        let Ok(mut s) = std::fs::OpenOptions::new()
            .write(true)
            .open(pipe_path(name))
        else {
            return false;
        };
        let _ = s.write_all(payload.join("\n").as_bytes());
        true
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (name, payload);
        false
    }
}

/// `InstanceServer::listen` with `setHandlers`: each connection's lines go to `on_lines` (an empty list for a
/// bare wake-up). The socket left by a crashed owner is replaced: the lock says it is ours now.
pub fn serve(
    rt: &tokio::runtime::Handle,
    name: &str,
    on_lines: impl Fn(Vec<String>) + Send + Sync + 'static,
) -> Result<(), String> {
    let on_lines = std::sync::Arc::new(on_lines);
    #[cfg(unix)]
    {
        let path = socket_path(name);
        let _ = std::fs::remove_file(&path);
        let _guard = rt.enter();
        let listener = tokio::net::UnixListener::bind(&path)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        rt.spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let on_lines = on_lines.clone();
                tokio::spawn(async move {
                    use tokio::io::AsyncReadExt;
                    let mut buf = Vec::new();
                    let _ = tokio::time::timeout(
                        std::time::Duration::from_secs(5),
                        stream.read_to_end(&mut buf),
                    )
                    .await;
                    on_lines(lines(&buf));
                });
            }
        });
        Ok(())
    }
    #[cfg(windows)]
    {
        use tokio::net::windows::named_pipe::ServerOptions;
        let path = pipe_path(name);
        let _guard = rt.enter();
        let mut server = ServerOptions::new()
            .first_pipe_instance(true)
            .create(&path)
            .map_err(|e| format!("{path}: {e}"))?;
        rt.spawn(async move {
            loop {
                if server.connect().await.is_err() {
                    break;
                }
                let mut connected = server;
                server = match ServerOptions::new().create(&path) {
                    Ok(s) => s,
                    Err(_) => break,
                };
                let on_lines = on_lines.clone();
                tokio::spawn(async move {
                    use tokio::io::AsyncReadExt;
                    let mut buf = Vec::new();
                    let _ = tokio::time::timeout(
                        std::time::Duration::from_secs(5),
                        connected.read_to_end(&mut buf),
                    )
                    .await;
                    on_lines(lines(&buf));
                });
            }
        });
        Ok(())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (rt, name, on_lines);
        Ok(())
    }
}

fn lines(buf: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(buf)
        .split('\n')
        .map(|l| l.trim().to_owned())
        .filter(|l| !l.is_empty())
        .collect()
}

/// `Deeplink_ExtractFromArgs` and `LaunchFiles_ExtractFromArgs`: the first `throne://` link, and every
/// argument naming an existing file, as `file://` URLs.
pub fn launch_payload(positional: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(link) = positional.iter().find(|a| a.starts_with("throne://")) {
        out.push(link.clone());
    }
    for arg in positional.iter().filter(|a| !a.starts_with("throne://")) {
        let path = if arg.starts_with("file://") {
            url::Url::parse(arg)
                .ok()
                .and_then(|u| u.to_file_path().ok())
        } else {
            Some(PathBuf::from(arg))
        };
        if let Some(p) = path
            && p.is_file()
            && let Ok(abs) = std::path::absolute(&p)
            && let Ok(u) = url::Url::from_file_path(&abs)
        {
            out.push(u.to_string());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_locks() {
        let name = server_name(Path::new("/opt/Throne"));
        assert!(name.starts_with("throne-") && !name.contains('/') && !name.contains('+'));
        assert_eq!(name.len(), "throne-".len() + 22);
        let dir = std::env::temp_dir().join(format!("throne-lock-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let held = match try_acquire(&dir, "gui") {
            Claim::Acquired(l) => l,
            _ => panic!("first claim"),
        };
        assert_eq!(read_owner(&dir)["mode"], "gui");
        assert_eq!(read_owner(&dir)["pid"], std::process::id());
        assert!(matches!(try_acquire(&dir, "gui"), Claim::Busy(_)));
        drop(held);
        assert!(matches!(try_acquire(&dir, "headless"), Claim::Acquired(_)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn hands_off_lines() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let name = format!("throne-test-{}", std::process::id());
        let (tx, rx) = std::sync::mpsc::channel();
        serve(rt.handle(), &name, move |l| {
            let _ = tx.send(l);
        })
        .unwrap();
        assert!(hand_off(&name, &["throne://a".into(), "file:///x".into()]));
        let got = rx.recv_timeout(std::time::Duration::from_secs(3)).unwrap();
        assert_eq!(got, ["throne://a", "file:///x"]);
        let _ = std::fs::remove_file(socket_path(&name));
    }
}
