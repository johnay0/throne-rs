//! `Sys::HostPresence` (`src/sys/HostPresence.cpp`): a host-wide marker that a headless Throne runs, whatever
//! its data dir. Headless publishes `headless.lock` (root: `/run/throne`, `/var/run/throne` on macOS; otherwise
//! `$XDG_RUNTIME_DIR/throne`), held with `flock` for the process's life and holding its JSON record; a
//! 1.4.5 window on this computer sees it, and `--check` reports it. Windows' file mapping is not ported.

use std::path::Path;

/// `HostPresence::Holder`.
#[cfg_attr(not(unix), allow(dead_code))] // Windows reads no marker yet.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Holder {
    pub pid: i64,
    pub install_dir: String,
    pub data_dir: String,
    pub version: String,
    pub started: i64,
}

#[cfg(unix)]
mod imp {
    use std::fs::File;
    use std::io::{Read, Seek, Write};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

    use std::path::PathBuf;

    use super::{Holder, Path};

    /// `kHostPresenceMaxRecord`.
    const MAX_RECORD: u64 = 4096;

    /// Never closed: the flock is the marker, and close-on-exec releases it on an exec restart.
    static HELD: std::sync::OnceLock<File> = std::sync::OnceLock::new();

    fn euid() -> u32 {
        rustix::process::geteuid().as_raw()
    }

    fn root_dir() -> PathBuf {
        if cfg!(target_os = "linux") {
            "/run/throne".into()
        } else {
            "/var/run/throne".into()
        }
    }

    fn user_dir() -> Option<PathBuf> {
        let runtime = std::env::var_os("XDG_RUNTIME_DIR").filter(|r| !r.is_empty())?;
        let runtime = PathBuf::from(runtime);
        runtime.is_absolute().then(|| runtime.join("throne"))
    }

    fn file(dir: &Path) -> PathBuf {
        dir.join("headless.lock")
    }

    /// A record still being written parses as a holder with pid 0: the lock alone proves a live headless.
    fn parse(data: &[u8]) -> Holder {
        let Ok(serde_json::Value::Object(o)) =
            serde_json::from_slice::<serde_json::Value>(data.trim_ascii())
        else {
            return Holder::default();
        };
        let text = |k: &str| {
            o.get(k)
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_owned()
        };
        let int = |k: &str| o.get(k).and_then(|v| v.as_f64()).map_or(0, |v| v as i64);
        Holder {
            pid: int("pid"),
            install_dir: text("install_dir"),
            data_dir: text("data_dir"),
            version: text("version"),
            started: int("started"),
        }
    }

    fn read(f: &File) -> Vec<u8> {
        let mut data = Vec::new();
        let mut f = f;
        let _ = f.rewind();
        let _ = f.take(MAX_RECORD).read_to_end(&mut data);
        data
    }

    fn open_flags() -> i32 {
        libc::O_NOFOLLOW | libc::O_NONBLOCK
    }

    /// `hostPresenceProbe`: a shared lock that succeeds means nobody holds the marker.
    fn probe(dir: &Path) -> Option<Holder> {
        let f = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(open_flags())
            .open(file(dir))
            .ok()?;
        if !f.metadata().ok()?.is_file() {
            return None;
        }
        match f.try_lock_shared() {
            Ok(()) => {
                let _ = f.unlock();
                None
            }
            Err(std::fs::TryLockError::WouldBlock) => {
                let holder = parse(&read(&f));
                (holder.pid != i64::from(std::process::id())).then_some(holder)
            }
            Err(std::fs::TryLockError::Error(_)) => None,
        }
    }

    /// `HostPresence::OtherHeadless`.
    pub fn other_headless() -> Option<Holder> {
        let root = root_dir();
        if let Some(holder) = probe(&root) {
            return Some(holder);
        }
        let user = user_dir()?;
        if user == root {
            return None;
        }
        probe(&user)
    }

    /// `hostPresenceEnsureDir`: 0755, so a window running as another user sees the marker.
    fn ensure_dir(dir: &Path) -> bool {
        use std::os::unix::fs::DirBuilderExt;
        match std::fs::DirBuilder::new().mode(0o755).create(dir) {
            Ok(()) => {
                let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755));
                true
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && dir.is_dir() => {
                // Root only: an older build made the root dir 0700, which hides the marker from other users.
                if euid() == 0
                    && let Ok(m) = std::fs::symlink_metadata(dir)
                    && m.is_dir()
                    && m.uid() == 0
                    && m.mode() & 0o7777 != 0o755
                {
                    let old = m.mode() & 0o7777;
                    match std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)) {
                        Ok(()) => tracing::info!(
                            "host presence: changed the mode of {} from {old:04o} to 0755",
                            dir.display()
                        ),
                        Err(e) => tracing::warn!(
                            "host presence: could not change the mode of {} from {old:04o} to 0755: {}; a GUI running as another user may not see this instance",
                            dir.display(),
                            crate::preflight::strerror(&e)
                        ),
                    }
                }
                true
            }
            Err(e) => {
                let why = if e.kind() == std::io::ErrorKind::AlreadyExists {
                    "it is not a directory".to_owned()
                } else {
                    crate::preflight::strerror(&e)
                };
                tracing::warn!(
                    "host presence: could not create {}: {why}; a GUI on this computer cannot see this instance",
                    dir.display()
                );
                false
            }
        }
    }

    /// `HostPresence::Publish`: right after the data-dir lock; failures are logged, never fatal.
    pub fn publish(data_dir: &Path) -> bool {
        if HELD.get().is_some() {
            return true;
        }
        let dir = if euid() == 0 {
            Some(root_dir())
        } else {
            user_dir()
        };
        let Some(dir) = dir else {
            tracing::warn!(
                "host presence: not published (not root and XDG_RUNTIME_DIR is not set); a GUI on this computer cannot see this instance"
            );
            return false;
        };
        if !ensure_dir(&dir) {
            return false;
        }
        let path = file(&dir);
        let f = match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o644)
            .custom_flags(open_flags())
            .open(&path)
        {
            Ok(f) => f,
            Err(e) => {
                let why = if e.raw_os_error() == Some(libc::ELOOP) {
                    "it is a symbolic link".to_owned()
                } else {
                    crate::preflight::strerror(&e)
                };
                tracing::warn!("host presence: could not open {}: {why}", path.display());
                return false;
            }
        };
        let Ok(meta) = f.metadata() else {
            return false;
        };
        if !meta.is_file() || meta.nlink() != 1 {
            tracing::warn!(
                "host presence: could not open {}: it is not a regular file with a single link",
                path.display()
            );
            return false;
        }
        // The first try plus 3 retries: a window's probe holds a shared lock only for a moment.
        let mut outcome = f.try_lock();
        for _ in 0..3 {
            if !matches!(outcome, Err(std::fs::TryLockError::WouldBlock)) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
            outcome = f.try_lock();
        }
        match outcome {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => {
                let holder = parse(&read(&f));
                let who = if holder.pid > 0 {
                    format!("PID {}, data dir {}", holder.pid, holder.data_dir)
                } else {
                    "its PID is unknown".to_owned()
                };
                tracing::warn!(
                    "host presence: another headless Throne ({who}) already publishes {}; a GUI on this computer sees that one, not this one",
                    path.display()
                );
                return false;
            }
            Err(std::fs::TryLockError::Error(e)) => {
                tracing::warn!(
                    "host presence: could not lock {}: {}",
                    path.display(),
                    crate::preflight::strerror(&e)
                );
                return false;
            }
        }
        if meta.uid() == euid() && meta.mode() & 0o7777 != 0o644 {
            let _ = f.set_permissions(std::fs::Permissions::from_mode(0o644));
        }
        let install_dir = std::env::current_exe()
            .ok()
            .and_then(|e| e.parent().map(Path::to_path_buf))
            .unwrap_or_default();
        let started = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        // QJsonDocument writes the keys sorted.
        let record = serde_json::json!({
            "data_dir": data_dir.to_string_lossy(),
            "install_dir": install_dir.to_string_lossy(),
            "pid": std::process::id(),
            "started": started,
            "version": crate::headless_instance::VERSION,
        })
        .to_string();
        let written = f
            .set_len(0)
            .and_then(|()| (&f).rewind().map(|_| ()))
            .and_then(|()| (&f).write_all(record.as_bytes()));
        if let Err(e) = written {
            // The lock alone still marks this instance; readers then report an unknown PID.
            tracing::warn!(
                "host presence: could not write {}: {}",
                path.display(),
                crate::preflight::strerror(&e)
            );
        }
        let _ = HELD.set(f);
        tracing::info!("host presence: published in {}", path.display());
        true
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn record() {
            let h = parse(
                br#" {"data_dir":"/d","install_dir":"/i","pid":42,"started":7,"version":"1.4.5"} "#,
            );
            assert_eq!(
                h,
                Holder {
                    pid: 42,
                    install_dir: "/i".into(),
                    data_dir: "/d".into(),
                    version: "1.4.5".into(),
                    started: 7
                }
            );
            assert_eq!(parse(b"{\"pid\""), Holder::default());
        }

        #[test]
        fn probe_sees_a_held_marker_only() {
            let dir = std::env::temp_dir().join(format!("thr-hp-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            assert_eq!(probe(&dir), None);
            std::fs::write(file(&dir), br#"{"pid":1,"data_dir":"/x"}"#).unwrap();
            assert_eq!(probe(&dir), None, "nobody holds it");
            let held = File::options()
                .read(true)
                .write(true)
                .open(file(&dir))
                .unwrap();
            held.lock().unwrap();
            assert_eq!(probe(&dir).map(|h| h.data_dir), Some("/x".into()));
            drop(held);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}

#[cfg(unix)]
pub use imp::{other_headless, publish};

/// Windows keeps the marker in a named file mapping (`Global\ThroneHeadless`), not ported yet.
#[cfg(not(unix))]
pub fn other_headless() -> Option<Holder> {
    None
}

#[cfg(not(unix))]
pub fn publish(_data_dir: &Path) -> bool {
    false
}

/// `QDir::cleanPath` for the comparison of a holder's data dir with ours.
pub fn same_dir(a: &str, b: &Path) -> bool {
    let a = crate::paths::clean_path(Path::new(a));
    let b = crate::paths::clean_path(b);
    if cfg!(windows) {
        a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase()
    } else {
        a == b
    }
}
