//! `headlessCliPrepareDir` (`src/engine/headless/HeadlessCli.cpp`): headless Throne creates a missing data
//! directory owner-only, refuses as root one that other users can write to, and checks that it takes a new file.

use std::path::Path;

use crate::preflight::strerror;

/// `headlessCliPrepareDir`: creates a missing dir, vets its owner and mode on Unix, and checks that it takes a new
/// file. The error is the line headless prints before exiting with 78.
pub fn prepare(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        make_dirs(path)?;
        vet(path)?;
    }
    #[cfg(not(unix))]
    {
        if path.exists() && !path.is_dir() {
            return Err(format!("{} exists and is not a directory", path.display()));
        }
        if !path.exists() && std::fs::create_dir_all(path).is_err() {
            return Err(format!("could not create {}", path.display()));
        }
    }
    write_test(path)
}

/// `headlessCliMakeDirs`: every missing component is created 0700 at once, so no other user can slip a config/ or
/// throne.db in first.
#[cfg(unix)]
fn make_dirs(path: &Path) -> Result<(), String> {
    let mut missing = Vec::new();
    let mut current = path.to_path_buf();
    loop {
        match std::fs::symlink_metadata(&current) {
            Ok(_) => break,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                missing.push(current.clone());
                match current.parent() {
                    Some(parent) if !parent.as_os_str().is_empty() && parent != current => {
                        current = parent.to_path_buf();
                    }
                    _ => break,
                }
            }
            Err(e) => {
                return Err(format!(
                    "cannot inspect {}: {}",
                    current.display(),
                    strerror(&e)
                ));
            }
        }
    }
    for dir in missing.iter().rev() {
        match rustix::fs::mkdir(dir, rustix::fs::Mode::RWXU) {
            Ok(()) | Err(rustix::io::Errno::EXIST) => {}
            Err(e) => {
                return Err(format!(
                    "could not create {}: {}",
                    dir.display(),
                    strerror(&e.into())
                ));
            }
        }
    }
    Ok(())
}

/// `headlessCliVetDir`: the dir holds the settings that name the programs Throne starts, so root refuses one other
/// users can write to. Another owner is only warned about: a bind mount or a sudo run on one's own dir is owned by
/// the invoking user.
#[cfg(unix)]
fn vet(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let st = match std::fs::symlink_metadata(path).and_then(|_| std::fs::metadata(path)) {
        Ok(st) => st,
        Err(e) => {
            return Err(format!(
                "cannot inspect {}: {}",
                path.display(),
                strerror(&e)
            ));
        }
    };
    if !st.is_dir() {
        return Err(format!("{} exists and is not a directory", path.display()));
    }
    let euid = crate::preflight::euid();
    let (writable, _) = crate::preflight::open_to_others(path);
    if euid == 0 && !writable.is_empty() {
        return Err(format!(
            "refusing to run as root with {}: {}. It holds the settings that name the programs Throne starts, so only its owner may write to it (chmod go-w it, or pass another --data-dir)",
            path.display(),
            writable.join("; ")
        ));
    }
    if !writable.is_empty() {
        tracing::warn!(
            "{}: {}, so other users can change Throne's settings, which name the programs it starts",
            path.display(),
            writable.join("; ")
        );
    }
    if st.uid() != euid {
        tracing::warn!(
            "{} is owned by uid {}, who controls Throne's settings, which name the programs it starts{}",
            path.display(),
            st.uid(),
            if euid == 0 { " as root" } else { "" }
        );
    }
    Ok(())
}

/// A fresh random name, created exclusively: a planted link or file is never followed or truncated.
fn write_test(path: &Path) -> Result<(), String> {
    use std::hash::{BuildHasher, Hasher};
    const LETTERS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut last = None;
    for _ in 0..16 {
        let mut bits = std::collections::hash_map::RandomState::new()
            .build_hasher()
            .finish();
        let suffix: String = (0..6)
            .map(|_| {
                let c = LETTERS[(bits % LETTERS.len() as u64) as usize];
                bits /= LETTERS.len() as u64;
                c as char
            })
            .collect();
        let probe = path.join(format!(".throne-write-test-{suffix}"));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&probe)
        {
            Ok(file) => {
                drop(file);
                let _ = std::fs::remove_file(&probe);
                return Ok(());
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => last = Some(e),
            Err(e) => {
                last = Some(e);
                break;
            }
        }
    }
    Err(format!(
        "{} is not writable: {}",
        path.display(),
        last.map(|e| strerror(&e)).unwrap_or_default()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_owner_only_and_writes() {
        let root =
            std::env::temp_dir().join(format!("throne-data-dir-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let dir = root.join("a/b/config");
        prepare(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for d in [root.join("a"), root.join("a/b"), dir.clone()] {
                assert_eq!(
                    std::fs::metadata(&d).unwrap().permissions().mode() & 0o777,
                    0o700
                );
            }
        }
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        let file = root.join("file");
        std::fs::write(&file, "x").unwrap();
        assert!(prepare(&file).unwrap_err().contains("is not a directory"));
        std::fs::remove_dir_all(&root).unwrap();
    }
}
