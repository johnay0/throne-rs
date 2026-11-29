//! `.thrbackup` archives (`src/engine/services/BackupArchive.cpp`): `THRN`, a format version, the metadata
//! JSON and a map of files (`database`, `icons/<name>`), written as Qt 6.0 `QDataStream` little-endian, so
//! 1.4.5 and throne-rs read each other's backups.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use throne_db::backup::Parts;

const MAGIC: &[u8; 4] = b"THRN";
/// v1 archives carry no "parts" metadata and are read back as full snapshots.
const FORMAT_VERSION: u32 = 2;
const CONTENT_VERSION: i64 = 2;

/// `Info`.
#[derive(Debug, Clone, Default)]
pub struct Info {
    pub created_at: String,
    pub platform: String,
    pub available: Parts,
    pub device_name: String,
    #[allow(dead_code)]
    pub app_version: String,
}

// ---- QDataStream ---------------------------------------------------------------------------------------

fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

/// `operator<<(QString)`: the UTF-16 byte length, then UTF-16 in the stream's byte order.
fn put_qstring(out: &mut Vec<u8>, s: &str) {
    let units: Vec<u16> = s.encode_utf16().collect();
    put_u32(out, (units.len() * 2) as u32);
    for u in units {
        out.extend_from_slice(&u.to_le_bytes());
    }
}

fn put_qbytearray(out: &mut Vec<u8>, b: &[u8]) {
    put_u32(out, b.len() as u32);
    out.extend_from_slice(b);
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Option<&[u8]> {
        let end = self.pos.checked_add(n)?;
        let s = self.data.get(self.pos..end)?;
        self.pos = end;
        Some(s)
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }

    fn qstring(&mut self) -> Option<String> {
        let len = self.u32()?;
        if len == u32::MAX {
            return Some(String::new());
        }
        let bytes = self.take(len as usize)?;
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        Some(String::from_utf16_lossy(&units))
    }

    fn qbytearray(&mut self) -> Option<Vec<u8>> {
        let len = self.u32()?;
        if len == u32::MAX {
            return Some(Vec::new());
        }
        Some(self.take(len as usize)?.to_vec())
    }
}

type Files = BTreeMap<String, Vec<u8>>;

/// `ReadArchive`.
fn read_archive(path: &Path) -> Result<(u32, serde_json::Map<String, Value>, Files), String> {
    let data =
        std::fs::read(path).map_err(|_| format!("Cannot open backup file: {}", path.display()))?;
    let mut r = Reader {
        data: &data,
        pos: 0,
    };
    if r.take(4) != Some(MAGIC.as_slice()) {
        return Err("Not a valid Throne backup file.".into());
    }
    let version = r.u32().ok_or("Not a valid Throne backup file.")?;
    if !(1..=FORMAT_VERSION).contains(&version) {
        return Err(format!(
            "Unsupported backup format version: {version}.\nThis backup may have been created with a newer version of the application."
        ));
    }
    let damaged = || "The backup file is damaged or incomplete.".to_owned();
    let meta_json = r.qstring().ok_or_else(damaged)?;
    let count = r.u32().ok_or_else(damaged)?;
    let mut files = Files::new();
    for _ in 0..count {
        let key = r.qstring().ok_or_else(damaged)?;
        let value = r.qbytearray().ok_or_else(damaged)?;
        files.insert(key, value);
    }
    let meta = match serde_json::from_str::<Value>(&meta_json) {
        Ok(Value::Object(o)) => o,
        _ if meta_json.is_empty() => serde_json::Map::new(),
        _ => return Err(damaged()),
    };
    Ok((version, meta, files))
}

/// `BackupPartsFromMeta`.
fn parts_from_meta(version: u32, meta: &serde_json::Map<String, Value>, files: &Files) -> Parts {
    let has_icons = files.keys().any(|k| k.starts_with("icons/"));
    let has_db = files.contains_key("database");
    match meta.get("parts").and_then(Value::as_object) {
        Some(p) if version >= 2 => {
            let on = |k: &str| p.get(k).and_then(Value::as_bool).unwrap_or(false);
            Parts {
                profiles: on("profiles") && has_db,
                routes: on("routes") && has_db,
                settings: on("settings") && has_db,
                otp: on("otp") && has_db,
                ip_lists: on("ipLists") && has_db,
                icons: on("icons") && has_icons,
            }
        }
        _ => Parts {
            profiles: has_db,
            routes: has_db,
            settings: has_db,
            icons: has_icons,
            ..Parts::default()
        },
    }
}

/// `ThisDevice`: the device id (minted once) and name.
pub(crate) fn this_device(db: &throne_db::Database) -> (String, String) {
    let id = match db
        .setting("device_id")
        .ok()
        .flatten()
        .filter(|v| !v.is_empty())
    {
        Some(id) => id,
        None => {
            let id = uuid_v4();
            let _ = db.set_setting("device_id", &id);
            id
        }
    };
    let name = db
        .setting("device_name")
        .ok()
        .flatten()
        .map(|n| n.trim().to_owned())
        .filter(|n| !n.is_empty())
        .unwrap_or_else(host_name);
    (id, name)
}

pub(crate) fn uuid_v4() -> String {
    use std::hash::{BuildHasher, Hasher};
    let mut bytes = [0u8; 16];
    for chunk in bytes.chunks_mut(8) {
        let mut h = std::collections::hash_map::RandomState::new().build_hasher();
        h.write_u128(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos()),
        );
        chunk.copy_from_slice(&h.finish().to_le_bytes());
    }
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

pub(crate) fn host_name() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok())
        .or_else(|| std::env::var("COMPUTERNAME").ok())
        .map(|h| h.trim().to_owned())
        .unwrap_or_default()
}

/// `QSysInfo::kernelType()`.
pub(crate) fn kernel_type() -> &'static str {
    if cfg!(windows) {
        "winnt"
    } else if cfg!(target_os = "macos") {
        "darwin"
    } else {
        "linux"
    }
}

/// `QDateTime::currentDateTime().toString(Qt::TextDate)`, e.g. "Sat Nov 28 22:45:03 2026" (local time;
/// throne-rs writes UTC).
fn text_date() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    // Civil from days (Howard Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    format!(
        "{} {} {} {:02}:{:02}:{:02} {}",
        DAYS[days.rem_euclid(7) as usize],
        MONTHS[(m - 1) as usize],
        d,
        rem / 3600,
        rem % 3600 / 60,
        rem % 60,
        y
    )
}

/// `TempPath`: `<config>/temp/<prefix><uuid>`.
pub fn temp_path(config_dir: &Path, prefix: &str) -> PathBuf {
    let dir = config_dir.join("temp");
    let _ = std::fs::create_dir_all(&dir);
    dir.join(format!("{prefix}{}", uuid_v4()))
}

fn remove_temp_db(path: &Path) {
    for suffix in ["", "-wal", "-shm", "-journal"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
}

/// `Build`: the parts written, or why not.
pub fn build(config_dir: &Path, parts: Parts, out_path: &Path) -> Result<Parts, String> {
    if !parts.any() {
        return Err("Select at least one part to include in the backup.".into());
    }
    let db_path = config_dir.join("throne.db");
    let mut files = Files::new();
    let mut held = Parts {
        icons: false,
        ..parts
    };
    let db = throne_db::Database::open(&db_path)
        .map_err(|e| format!("Failed to create database snapshot: {e}"))?;
    let (device_id, device_name) = this_device(&db);
    drop(db);
    if parts.any_db() {
        let temp = temp_path(config_dir, "backup-");
        let result = throne_db::backup::snapshot(
            &db_path,
            &temp,
            parts,
            throne_model::setting_scopes::DEVICE_KEYS,
        );
        let data = result
            .map_err(|e| format!("Failed to create database snapshot: {e}"))
            .and_then(|()| {
                std::fs::read(&temp).map_err(|_| "Failed to read database snapshot.".to_owned())
            });
        remove_temp_db(&temp);
        files.insert("database".into(), data?);
    }
    if parts.icons
        && let Ok(entries) = std::fs::read_dir(config_dir.join("icons"))
    {
        for entry in entries.flatten() {
            if entry.file_type().is_ok_and(|t| t.is_file())
                && let Ok(bytes) = std::fs::read(entry.path())
            {
                files.insert(
                    format!("icons/{}", entry.file_name().to_string_lossy()),
                    bytes,
                );
                held.icons = true;
            }
        }
    }
    if !held.any() {
        return Err("There is nothing to back up".into());
    }
    let meta = json!({
        "backup_version": CONTENT_VERSION,
        "created_at": text_date(),
        "platform": kernel_type(),
        "parts": {
            "profiles": held.profiles, "routes": held.routes, "settings": held.settings,
            "otp": held.otp, "ipLists": held.ip_lists, "icons": held.icons,
        },
        "app_version": "1.4.5",
        "device": {"id": device_id, "name": device_name},
    });
    let mut out = Vec::new();
    out.extend_from_slice(MAGIC);
    put_u32(&mut out, FORMAT_VERSION);
    put_qstring(&mut out, &meta.to_string());
    put_u32(&mut out, files.len() as u32);
    for (k, v) in &files {
        put_qstring(&mut out, k);
        put_qbytearray(&mut out, v);
    }
    let tmp = out_path.with_extension("partial");
    std::fs::write(&tmp, &out)
        .and_then(|()| std::fs::rename(&tmp, out_path))
        .map_err(|_| format!("Cannot write to: {}", out_path.display()))?;
    Ok(held)
}

/// `Inspect`.
pub fn inspect(path: &Path) -> Result<Info, String> {
    let (version, meta, files) = read_archive(path)?;
    let available = parts_from_meta(version, &meta, &files);
    if !available.any() {
        return Err("This backup file does not contain any restorable data.".into());
    }
    let s = |k: &str| {
        meta.get(k)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    Ok(Info {
        created_at: s("created_at"),
        platform: s("platform"),
        available,
        device_name: meta
            .get("device")
            .and_then(|d| d.get("name"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        app_version: s("app_version"),
    })
}

fn http_url(url: &str) -> bool {
    url.trim()
        .split_once("://")
        .is_some_and(|(s, _)| matches!(s.to_ascii_lowercase().as_str(), "http" | "https"))
}

/// `BackupUntrustedRefusal`: rows Throne does not take from a remote client. `Ok(Some)` names them;
/// `Err` when the database cannot be read.
fn untrusted_refusal(db_path: &Path, parts: Parts) -> Result<Option<String>, String> {
    let c =
        rusqlite::Connection::open_with_flags(db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|e| e.to_string())?;
    let mut shown = Vec::new();
    let mut count = 0usize;
    let mut offend = |what: String| {
        count += 1;
        if count <= 3 {
            shown.push(what);
        }
    };
    let shown_name = |name: &str, fallback: String| {
        let n: String = name
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .chars()
            .take(60)
            .collect();
        if n.is_empty() {
            fallback
        } else {
            format!("\"{n}\"")
        }
    };
    let has_table = |t: &str| -> bool {
        c.query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
            [t],
            |_| Ok(()),
        )
        .is_ok()
    };
    let mut check = || -> rusqlite::Result<()> {
        if parts.profiles && has_table("profiles") {
            let mut stmt = c.prepare(
                "SELECT id, type, COALESCE(name, ''), COALESCE(outbound_json, '') FROM profiles",
            )?;
            let rows: Vec<(i64, String, String, String)> = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
                .collect::<rusqlite::Result<_>>()?;
            for (id, kind, name, json) in rows {
                // Read as a load would (`profileFromRow`): the bean's own name wins.
                let bean = serde_json::from_str::<serde_json::Value>(&json)
                    .ok()
                    .and_then(|v| v.as_object().cloned())
                    .unwrap_or_default();
                let own = throne_model::Outbound::from_json(bean.clone());
                let name = if own.name().is_empty() {
                    name
                } else {
                    own.name().to_owned()
                };
                let shown = shown_name(&name, format!("profile {id}"));
                if kind == "extracore" {
                    offend(format!("Extra Core profile {shown}"));
                    continue;
                }
                match throne_model::diag::config::foreign_field(&kind, &bean) {
                    None => {}
                    Some(field) if field.is_empty() => offend(format!("profile {shown}")),
                    Some(field) => offend(format!("profile {shown} (it sets {field})")),
                }
            }
        }
        if parts.profiles && has_table("groups") {
            let mut stmt =
                c.prepare("SELECT id, COALESCE(name, ''), COALESCE(url, '') FROM groups")?;
            let rows: Vec<(i64, String, String)> = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect::<rusqlite::Result<_>>()?;
            for (id, name, url) in rows {
                if url.trim().is_empty() || http_url(&url) {
                    continue;
                }
                offend(format!(
                    "group {} (its subscription URL is not http or https)",
                    shown_name(&name, format!("group {id}"))
                ));
            }
        }
        if parts.routes && has_table("route_profiles") {
            let mut stmt = c.prepare(
                "SELECT id, COALESCE(name, ''), is_remote, COALESCE(remote_url, '') FROM route_profiles",
            );
            if let Ok(stmt) = stmt.as_mut() {
                let rows: Vec<(i64, String, i64, String)> = stmt
                    .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
                    .collect::<rusqlite::Result<_>>()?;
                for (id, name, remote, url) in rows {
                    if remote == 0 || url.trim().is_empty() || http_url(&url) {
                        continue;
                    }
                    offend(format!(
                        "routing profile {} (its remote URL is not http or https)",
                        shown_name(&name, format!("routing profile {id}"))
                    ));
                }
            }
        }
        Ok(())
    };
    match check() {
        Err(e) => Err(format!(
            "The archive's database could not be checked ({e}); restore this archive from Throne's window instead"
        )),
        Ok(()) if count == 0 => Ok(None),
        Ok(()) => {
            let mut list = shown.join(", ");
            if count > shown.len() {
                list += &format!(" and {} more", count - shown.len());
            }
            Ok(Some(format!(
                "The archive holds what Throne does not accept from a remote client: {list}; restore this archive from Throne's window instead"
            )))
        }
    }
}

/// `CheckUntrusted`: before the running profile stops, the same checks `apply_untrusted` repeats.
pub fn check_untrusted(config_dir: &Path, archive: &Path, parts: Parts) -> Result<(), ApplyError> {
    if !parts.profiles && !parts.routes {
        return Ok(());
    }
    let (_, _, mut files) = read_archive(archive).map_err(ApplyError::Failed)?;
    let temp = temp_path(config_dir, "check-");
    let database = files.remove("database").unwrap_or_default();
    if std::fs::write(&temp, &database).is_err() {
        return Err(ApplyError::Failed(
            "Failed to create temporary file for restore.".into(),
        ));
    }
    let outcome = (|| {
        if let Some(problem) = throne_db::backup::check(&temp) {
            return Err(ApplyError::Failed(format!(
                "The backup's database is damaged: {problem}"
            )));
        }
        match untrusted_refusal(&temp, parts) {
            Ok(Some(refusal)) => Err(ApplyError::Refused(refusal)),
            Err(e) => Err(ApplyError::Failed(e)),
            Ok(None) => Ok(()),
        }
    })();
    remove_temp_db(&temp);
    outcome
}

/// Why an apply failed.
#[derive(Debug)]
pub enum ApplyError {
    /// `result.refused`: the archive holds untrusted content.
    Refused(String),
    Failed(String),
}

/// `CheckUntrusted` + `Apply(untrusted)`: the restored parts and the skipped rules.
pub fn apply_untrusted(
    config_dir: &Path,
    archive: &Path,
    parts: Parts,
    preserved: &[&str],
) -> Result<(Parts, i64), ApplyError> {
    apply(config_dir, archive, parts, preserved, true)
}

/// `BackupArchive::Apply`: the window restores what the user picked without the remote-client checks.
pub fn apply(
    config_dir: &Path,
    archive: &Path,
    parts: Parts,
    preserved: &[&str],
    untrusted: bool,
) -> Result<(Parts, i64), ApplyError> {
    let (version, meta, mut files) = read_archive(archive).map_err(ApplyError::Failed)?;
    let available = parts_from_meta(version, &meta, &files);
    let lacking = Parts {
        profiles: parts.profiles && !available.profiles,
        routes: parts.routes && !available.routes,
        settings: parts.settings && !available.settings,
        otp: parts.otp && !available.otp,
        ip_lists: parts.ip_lists && !available.ip_lists,
        icons: parts.icons && !available.icons,
    };
    if lacking.any() {
        return Err(ApplyError::Failed(format!(
            "The backup does not contain: {}",
            lacking.names().join(", ")
        )));
    }
    if !parts.any() {
        return Err(ApplyError::Failed(
            "Select at least one part to restore.".into(),
        ));
    }
    let mut skipped = 0;
    if parts.any_db() {
        let temp = temp_path(config_dir, "restore-");
        let database = files.remove("database").unwrap_or_default();
        if std::fs::write(&temp, &database).is_err() {
            return Err(ApplyError::Failed(
                "Failed to create temporary file for restore.".into(),
            ));
        }
        let outcome = (|| {
            if let Some(problem) = throne_db::backup::check(&temp) {
                return Err(ApplyError::Failed(format!(
                    "The backup's database is damaged: {problem}"
                )));
            }
            match if untrusted {
                untrusted_refusal(&temp, parts)
            } else {
                Ok(None)
            } {
                Ok(Some(refusal)) => return Err(ApplyError::Refused(refusal)),
                Err(e) => return Err(ApplyError::Failed(e)),
                Ok(None) => {}
            }
            let mut keep: Vec<String> = preserved.iter().map(|k| (*k).to_owned()).collect();
            for k in throne_model::setting_scopes::DEVICE_KEYS {
                if !keep.iter().any(|x| x == k) {
                    keep.push((*k).to_owned());
                }
            }
            throne_db::backup::restore(&config_dir.join("throne.db"), &temp, parts, &keep)
                .map_err(|e| ApplyError::Failed(format!("Failed to restore database: {e}")))
        })();
        remove_temp_db(&temp);
        skipped = outcome?;
    }
    if parts.icons {
        restore_icons(config_dir, &files);
    }
    crate::logbuf::push(&format!(
        "[Backup] Restored {} from {}",
        parts.names().join(", "),
        archive.file_name().unwrap_or_default().to_string_lossy()
    ));
    Ok((parts, skipped))
}

/// `RestoreIcons`: only Throne's own icon file names, never a path.
fn restore_icons(config_dir: &Path, files: &Files) {
    // `Configs::Information::iconNames`, and Connecting.png, which Icon.cpp also loads.
    const ALLOWED: &[&str] = &[
        "Off.png",
        "Proxy.png",
        "Throne.png",
        "Tun.png",
        "Connecting.png",
    ];
    let dir = config_dir.join("icons");
    let _ = std::fs::create_dir_all(&dir);
    for (key, bytes) in files {
        let Some(name) = key.strip_prefix("icons/") else {
            continue;
        };
        if name.is_empty() {
            continue;
        }
        if name.contains('/')
            || name.contains('\\')
            || name.contains("..")
            || !ALLOWED.contains(&name)
        {
            crate::logbuf::push(&format!(
                "[Backup] Skipped icon \"{}\": not one of Throne's icon files.",
                name.chars().take(80).collect::<String>()
            ));
            continue;
        }
        let _ = std::fs::write(dir.join(name), bytes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn archive_round_trip_and_text_date() {
        let dir = std::env::temp_dir().join(format!("throne-backup-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("icons")).unwrap();
        {
            let mut db = throne_db::Database::open(&dir.join("throne.db")).unwrap();
            let gid = db.add_group("G", "").unwrap();
            let o = throne_model::parse_link("trojan://p@t.example:443#T").unwrap();
            db.add_profile(&mut throne_model::Profile::new(gid, o))
                .unwrap();
            db.set_setting("device_name", "box").unwrap();
            db.set_setting("webdav_pass", "secret").unwrap();
        }
        std::fs::write(dir.join("icons/Throne.png"), b"png").unwrap();
        let out = dir.join("a.thrbackup");
        let held = build(&dir, Parts::every(), &out).unwrap();
        assert!(held.profiles && held.icons);
        let info = inspect(&out).unwrap();
        assert_eq!(info.device_name, "box");
        assert!(info.available.settings);
        // The device's secrets never leave it.
        let (_, _, files) = read_archive(&out).unwrap();
        let snap = dir.join("snap.db");
        std::fs::write(&snap, &files["database"]).unwrap();
        let c = rusqlite::Connection::open(&snap).unwrap();
        let n: i64 = c
            .query_row(
                "SELECT COUNT(*) FROM settings WHERE key = 'webdav_pass'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(n, 0);
        let date = text_date();
        assert_eq!(date.split(' ').count(), 5);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn untrusted_custom_and_xray_profiles() {
        let dir = std::env::temp_dir().join(format!("throne-backup-strip-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("bak.db");
        let c = rusqlite::Connection::open(&db).unwrap();
        c.execute_batch(
            "CREATE TABLE profiles (id INTEGER PRIMARY KEY, type TEXT, name TEXT, outbound_json TEXT)",
        )
        .unwrap();
        let rows = [
            (
                "custom",
                serde_json::json!({"type": "custom", "name": "box", "subtype": "fullconfig",
                    "config": r#"{"experimental": {"clash_api": {"external_controller": "0.0.0.0:9090"}}}"#}),
            ),
            (
                "custom",
                serde_json::json!({"type": "custom", "name": "plain", "subtype": "outbound",
                    "config": r#"{"type": "socks", "server": "s", "server_port": 1}"#}),
            ),
            (
                "xrayvless",
                serde_json::json!({"tag": "xv", "protocol": "vless",
                    "settings": {"address": "a", "port": 1, "id": "i", "encryption": "none"},
                    "streamSettings": {"network": "xhttp", "xhttpSettings": {"extra": {"downloadSettings":
                        {"address": "d", "sockopt": {"dialerProxy": "other"}, "tlsSettings": {"masterKeyLog": "/k"}}}}}}),
            ),
        ];
        for (kind, bean) in rows {
            c.execute(
                "INSERT INTO profiles (type, name, outbound_json) VALUES (?, '', ?)",
                rusqlite::params![kind, bean.to_string()],
            )
            .unwrap();
        }
        drop(c);
        let refusal = untrusted_refusal(&db, Parts::every()).unwrap().unwrap();
        assert_eq!(
            refusal,
            "The archive holds what Throne does not accept from a remote client: profile \"box\" (it sets experimental.clash_api), profile \"xv\" (it sets streamSettings.xhttpSettings.extra.downloadSettings.tlsSettings.masterKeyLog); restore this archive from Throne's window instead"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
