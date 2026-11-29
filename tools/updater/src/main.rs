//! `updater <zip> <pid>`: started by Throne as it exits after downloading an update. Waits for that process
//! to end, unpacks the release's `Throne/` folder over the folder this updater sits in (replacing each file
//! through a rename, so a file still mapped by a lingering process is not written in place), removes the
//! zip and starts Throne again.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const EXE: &str = if cfg!(windows) {
    "Throne.exe"
} else {
    "Throne"
};

fn process_alive(pid: u32) -> bool {
    if cfg!(target_os = "linux") {
        return Path::new(&format!("/proc/{pid}")).exists();
    }
    if cfg!(windows) {
        return std::process::Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/NH"])
            .output()
            .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains(&pid.to_string()));
    }
    std::process::Command::new("kill")
        .args(["-0", &pid.to_string()])
        .status()
        .is_ok_and(|s| s.success())
}

/// The path inside the install folder for an archive entry, or `None` for one outside `Throne/`.
fn target_of(entry: &str, dir: &Path) -> Option<PathBuf> {
    let rest = entry.strip_prefix("Throne/")?.trim_end_matches('/');
    if rest.is_empty()
        || rest
            .split('/')
            .any(|c| c.is_empty() || c == "." || c == "..")
    {
        return None;
    }
    Some(dir.join(rest))
}

fn install(zip_path: &Path, dir: &Path) -> Result<usize, String> {
    let file = std::fs::File::open(zip_path).map_err(|e| format!("{}: {e}", zip_path.display()))?;
    let mut archive = zip::ZipArchive::new(file).map_err(|e| e.to_string())?;
    let self_exe = std::env::current_exe().ok();
    let mut written = 0;
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i).map_err(|e| e.to_string())?;
        let name = entry.name().replace('\\', "/");
        if entry.is_dir() {
            if let Some(t) = target_of(&name, dir) {
                std::fs::create_dir_all(&t).map_err(|e| e.to_string())?;
            }
            continue;
        }
        let Some(target) = target_of(&name, dir) else {
            continue;
        };
        // A running updater replaces itself only through the rename below, which Windows refuses: skip it there.
        if cfg!(windows) && self_exe.as_deref() == Some(target.as_path()) {
            continue;
        }
        let mut data = Vec::new();
        entry.read_to_end(&mut data).map_err(|e| e.to_string())?;
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let tmp = target.with_extension("update-tmp");
        std::fs::write(&tmp, &data).map_err(|e| format!("{}: {e}", tmp.display()))?;
        #[cfg(unix)]
        if let Some(mode) = entry.unix_mode() {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode & 0o7777));
        }
        // Windows keeps an exe that just exited locked for a moment.
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            match std::fs::rename(&tmp, &target) {
                Ok(()) => break,
                Err(e) if Instant::now() < deadline => {
                    let _ = e;
                    std::thread::sleep(Duration::from_millis(500));
                }
                Err(e) => {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(format!("{}: {e}", target.display()));
                }
            }
        }
        written += 1;
    }
    Ok(written)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."));
    let zip_path = args
        .first()
        .map(PathBuf::from)
        .unwrap_or_else(|| dir.join("config").join("Throne.zip"));
    if let Some(pid) = args.get(1).and_then(|p| p.parse::<u32>().ok()) {
        let deadline = Instant::now() + Duration::from_secs(60);
        while process_alive(pid) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(250));
        }
    }
    match install(&zip_path, &dir) {
        Ok(n) => {
            println!("updater: installed {n} files into {}", dir.display());
            let _ = std::fs::remove_file(&zip_path);
        }
        Err(e) => {
            eprintln!("updater: {e}");
            std::process::exit(1);
        }
    }
    if let Err(e) = std::process::Command::new(dir.join(EXE))
        .current_dir(&dir)
        .spawn()
    {
        eprintln!("updater: could not start {EXE}: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entries_stay_inside() {
        let d = Path::new("/opt/throne");
        assert_eq!(
            target_of("Throne/ThroneCore", d),
            Some(d.join("ThroneCore"))
        );
        assert_eq!(
            target_of("Throne/usr/lib/x.so", d),
            Some(d.join("usr/lib/x.so"))
        );
        assert_eq!(target_of("Other/x", d), None);
        assert_eq!(target_of("Throne/../etc/passwd", d), None);
        assert_eq!(target_of("Throne/", d), None);
    }

    #[test]
    fn installs_an_archive() {
        use std::io::Write;
        let base = std::env::temp_dir().join(format!("throne-updater-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let zip_path = base.join("Throne.zip");
        {
            let mut w = zip::ZipWriter::new(std::fs::File::create(&zip_path).unwrap());
            let opts = zip::write::SimpleFileOptions::default().unix_permissions(0o755);
            w.start_file("Throne/Throne", opts).unwrap();
            w.write_all(b"new").unwrap();
            w.start_file("Throne/sub/file.txt", opts).unwrap();
            w.write_all(b"x").unwrap();
            w.start_file("Elsewhere/evil", opts).unwrap();
            w.write_all(b"no").unwrap();
            w.finish().unwrap();
        }
        std::fs::write(base.join("Throne"), b"old").unwrap();
        assert_eq!(install(&zip_path, &base).unwrap(), 2);
        assert_eq!(std::fs::read(base.join("Throne")).unwrap(), b"new");
        assert!(base.join("sub/file.txt").is_file());
        assert!(!base.join("evil").exists());
        let _ = std::fs::remove_dir_all(&base);
    }
}
