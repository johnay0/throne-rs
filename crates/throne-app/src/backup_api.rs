//! `/v1/backups` and `/v1/restores` (`src/api/remote/RouterBackup.cpp`): a backup is built into a temp file
//! and read back in base64 slices; a restore is uploaded in base64 chunks, checked against its announced
//! SHA-256, inspected, then applied (the untrusted checks first), and Throne restarts.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use base64::Engine as _;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use throne_api::Response;
use throne_db::backup::Parts;

const KEPT_BACKUPS: usize = 2;
const OPEN_UPLOADS: usize = 2;
const IDLE: Duration = Duration::from_secs(10 * 60);
const DEFAULT_SLICE: i64 = 4 * 1024 * 1024;
const MAX_SLICE: i64 = 16 * 1024 * 1024;
const CHUNK_LIMIT: i64 = 512 * 1024;
const MAX_UPLOAD: i64 = 1 << 30;

/// `Router::Transfer`.
pub struct Transfer {
    pub id: i64,
    path: PathBuf,
    size: i64,
    received: i64,
    sha256: String,
    hash: Option<Sha256>,
    working: bool,
    complete: bool,
    failure: String,
    parts: Vec<String>,
    archive: Value,
    touched: Instant,
}

impl Transfer {
    fn new(id: i64, path: PathBuf) -> Self {
        Self {
            id,
            path,
            size: 0,
            received: 0,
            sha256: String::new(),
            hash: None,
            working: false,
            complete: false,
            failure: String::new(),
            parts: Vec::new(),
            archive: Value::Null,
            touched: Instant::now(),
        }
    }
}

#[derive(Default)]
pub struct Transfers {
    last_id: i64,
    backups: Vec<Transfer>,
    restores: Vec<Transfer>,
}

impl Transfers {
    /// The expiry sweep: idle transfers are dropped with their files.
    fn sweep(&mut self) {
        for list in [&mut self.backups, &mut self.restores] {
            list.retain(|t| {
                let keep = t.working || t.touched.elapsed() < IDLE;
                if !keep {
                    let _ = std::fs::remove_file(&t.path);
                }
                keep
            });
        }
    }
}

fn busy(message: impl Into<String>) -> Response {
    Response::error(409, "busy", message)
}

fn internal(message: impl Into<String>) -> Response {
    Response::error(500, "internal", message)
}

fn in_progress(id: i64, state: &str) -> Response {
    Response::ok_with(202, json!({"id": id, "state": state}))
}

/// `readParts`: `Ok(None)` without "parts".
pub fn read_parts(body: &Map<String, Value>) -> Result<Option<(Vec<String>, Parts)>, Response> {
    let value = match body.get("parts") {
        None | Some(Value::Null) => return Ok(None),
        Some(v) => v,
    };
    let malformed = || Response::bad_request("\"parts\" must be an array of part names");
    let items = value.as_array().ok_or_else(malformed)?;
    let mut list: Vec<String> = Vec::new();
    for item in items {
        let name = item.as_str().ok_or_else(malformed)?;
        if !list.iter().any(|n| n == name) {
            list.push(name.to_owned());
        }
    }
    if list.is_empty() {
        return Err(Response::bad_request("\"parts\" names no part"));
    }
    let parts = Parts::from_names(&list).map_err(|unknown| {
        Response::bad_request(format!(
            "Unknown part \"{unknown}\"; the parts are profiles, routes, settings, otp, ip_lists and icons"
        ))
    })?;
    Ok(Some((list, parts)))
}

/// `readWait`.
pub fn read_wait(
    body: &Map<String, Value>,
    default_wait: bool,
    default_secs: u64,
) -> Result<(bool, Duration), Response> {
    let wait = match body.get("wait") {
        None | Some(Value::Null) => default_wait,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err(Response::bad_request("\"wait\" must be true or false")),
    };
    let timeout = match body.get("timeout") {
        None | Some(Value::Null) => default_secs as f64,
        Some(v) => {
            let n = v
                .as_f64()
                .filter(|f| f.is_finite())
                .ok_or_else(|| Response::bad_request("\"timeout\" must be a number"))?;
            if !(1.0..=300.0).contains(&n) {
                return Err(Response::bad_request(
                    "\"timeout\" must be from 1 to 300 seconds",
                ));
            }
            n
        }
    };
    Ok((
        wait,
        Duration::from_millis((timeout * 1000.0).round() as u64),
    ))
}

/// `readInteger`.
pub(crate) fn read_integer(body: &Map<String, Value>, key: &str) -> Result<Option<i64>, Response> {
    match body.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_f64()
            .filter(|f| f.trunc() == *f && f.abs() <= 9_007_199_254_740_992.0)
            .map(|f| Some(f as i64))
            .ok_or_else(|| Response::bad_request(format!("\"{key}\" must be an integer"))),
    }
}

fn digest_file(path: &Path) -> Result<(i64, String), String> {
    let data = std::fs::read(path).map_err(|e| format!("Could not read the backup: {e}"))?;
    let hash = Sha256::digest(&data);
    Ok((
        data.len() as i64,
        hash.iter().map(|b| format!("{b:02x}")).collect(),
    ))
}

/// `postBackup`: builds the archive; with `wait` (the default) answers once it is ready.
pub async fn post_backup(
    transfers: &tokio::sync::Mutex<Transfers>,
    config_dir: &Path,
    body: &Map<String, Value>,
) -> Result<Response, Response> {
    let (wait, timeout) = read_wait(body, true, 120)?;
    let parts = read_parts(body)?.map_or(Parts::every(), |(_, p)| p);
    let (id, path) = {
        let mut t = transfers.lock().await;
        t.sweep();
        if t.backups.len() >= KEPT_BACKUPS {
            return Err(busy(format!(
                "Throne keeps {KEPT_BACKUPS} backups at most; delete one first"
            )));
        }
        t.last_id += 1;
        let id = t.last_id;
        let path = crate::backup::temp_path(config_dir, "api-backup");
        let mut entry = Transfer::new(id, path.clone());
        entry.working = true;
        t.backups.push(entry);
        (id, path)
    };
    let dir = config_dir.to_owned();
    let build_path = path.clone();
    let job = tokio::task::spawn_blocking(move || {
        let written = crate::backup::build(&dir, parts, &build_path)?;
        let (size, sha) = digest_file(&build_path)?;
        Ok::<_, String>((written, size, sha))
    });
    let finish = |result: Result<(Parts, i64, String), String>,
                  t: &mut Transfers|
     -> Result<Response, Response> {
        let Some(pos) = t.backups.iter().position(|b| b.id == id) else {
            let _ = std::fs::remove_file(&path);
            return Err(Response::not_found(format!(
                "Backup {id} was deleted before it was built"
            )));
        };
        match result {
            Err(failure) => {
                let entry = t.backups.remove(pos);
                let _ = std::fs::remove_file(&entry.path);
                Err(internal(failure))
            }
            Ok((written, size, sha)) => {
                let entry = &mut t.backups[pos];
                entry.working = false;
                entry.touched = Instant::now();
                entry.size = size;
                entry.sha256 = sha.clone();
                entry.parts = written.names().iter().map(|s| (*s).to_owned()).collect();
                entry.complete = true;
                Ok(Response::ok(json!({
                    "id": id, "size": size, "sha256": sha, "parts": entry.parts,
                })))
            }
        }
    };
    let mut job = job;
    if !wait {
        // Collected into the transfer by the next request that looks.
        pending_backup(job, id);
        return Ok(in_progress(id, "building"));
    }
    match tokio::time::timeout(timeout, &mut job).await {
        Ok(joined) => {
            let result = joined.map_err(|e| e.to_string()).and_then(|r| r);
            finish(result, &mut *transfers.lock().await)
        }
        Err(_) => {
            pending_backup(job, id);
            Ok(in_progress(id, "building"))
        }
    }
}

type BuildJob = tokio::task::JoinHandle<Result<(Parts, i64, String), String>>;

/// A backup built without a waiter: its outcome is collected by the next request that looks.
fn pending_backup(job: BuildJob, id: i64) {
    PENDING.lock().expect("pending").push((id, job));
}

static PENDING: std::sync::Mutex<Vec<(i64, BuildJob)>> = std::sync::Mutex::new(Vec::new());

/// Folds finished background builds into their transfers.
async fn collect(transfers: &mut Transfers) {
    let finished: Vec<(i64, BuildJob)> = {
        let mut p = PENDING.lock().expect("pending");
        let (done, running): (Vec<_>, Vec<_>) = p.drain(..).partition(|(_, j)| j.is_finished());
        *p = running;
        done
    };
    for (id, job) in finished {
        let result = job.await.map_err(|e| e.to_string()).and_then(|r| r);
        if let Some(pos) = transfers.backups.iter().position(|b| b.id == id) {
            match result {
                Err(_) => {
                    let entry = transfers.backups.remove(pos);
                    let _ = std::fs::remove_file(&entry.path);
                }
                Ok((written, size, sha)) => {
                    let entry = &mut transfers.backups[pos];
                    entry.working = false;
                    entry.touched = Instant::now();
                    entry.size = size;
                    entry.sha256 = sha;
                    entry.parts = written.names().iter().map(|s| (*s).to_owned()).collect();
                    entry.complete = true;
                }
            }
        }
    }
}

/// `getBackup`: one slice of the archive, base64.
pub async fn get_backup(
    transfers: &tokio::sync::Mutex<Transfers>,
    query: &std::collections::HashMap<String, String>,
    id: i64,
) -> Result<Response, Response> {
    let int = |k: &str, d: i64| -> Option<i64> {
        match query.get(k) {
            None => Some(d),
            Some(v) => v.trim().parse::<i64>().ok(),
        }
    };
    let (Some(offset), Some(length)) = (int("offset", 0), int("length", DEFAULT_SLICE)) else {
        return Err(Response::bad_request(
            "\"offset\" and \"length\" must be integers",
        ));
    };
    if offset < 0 || !(1..=MAX_SLICE).contains(&length) {
        return Err(Response::bad_request(format!(
            "\"offset\" must not be negative and \"length\" must be from 1 to {MAX_SLICE}"
        )));
    }
    let mut t = transfers.lock().await;
    collect(&mut t).await;
    let entry = t
        .backups
        .iter_mut()
        .find(|b| b.id == id)
        .ok_or_else(|| Response::not_found(format!("Unknown backup {id}")))?;
    entry.touched = Instant::now();
    if entry.working {
        return Err(busy("The backup is still being built"));
    }
    if offset > entry.size {
        return Err(Response::bad_request(format!(
            "\"offset\" is past the end of the {}-byte backup",
            entry.size
        )));
    }
    let count = length.min(entry.size - offset);
    let data = std::fs::read(&entry.path)
        .map_err(|e| internal(format!("Could not read the backup: {e}")))?;
    let slice = data
        .get(offset as usize..(offset + count) as usize)
        .ok_or_else(|| internal("Could not read the backup: short file"))?;
    Ok(Response::ok(json!({
        "id": id,
        "size": entry.size,
        "sha256": entry.sha256,
        "parts": entry.parts,
        "offset": offset,
        "data": base64::engine::general_purpose::STANDARD.encode(slice),
        "eof": offset + count >= entry.size,
    })))
}

/// `deleteBackup`.
pub async fn delete_backup(
    transfers: &tokio::sync::Mutex<Transfers>,
    id: i64,
) -> Result<Response, Response> {
    let mut t = transfers.lock().await;
    let pos = t
        .backups
        .iter()
        .position(|b| b.id == id)
        .ok_or_else(|| Response::not_found(format!("Unknown backup {id}")))?;
    let entry = t.backups.remove(pos);
    let _ = std::fs::remove_file(&entry.path);
    Ok(Response::ok(json!({"deleted": id})))
}

/// `postRestore`: opens an upload of `size` bytes whose SHA-256 is `sha256`.
pub async fn post_restore(
    transfers: &tokio::sync::Mutex<Transfers>,
    config_dir: &Path,
    body: &Map<String, Value>,
) -> Result<Response, Response> {
    let size = read_integer(body, "size")?;
    let sha256 = match body.get("sha256") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => return Err(Response::bad_request("\"sha256\" must be a string")),
    };
    let (Some(size), Some(sha256)) = (size, sha256) else {
        return Err(Response::bad_request(
            "\"size\" and \"sha256\" are required",
        ));
    };
    if size > MAX_UPLOAD {
        return Err(Response::error(
            413,
            "too_large",
            "An archive may be 1 GiB at most",
        ));
    }
    if size < 1 {
        return Err(Response::bad_request("\"size\" must be at least 1"));
    }
    if sha256.len() != 64 || !sha256.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(Response::bad_request(
            "\"sha256\" must be 64 hexadecimal digits",
        ));
    }
    let mut t = transfers.lock().await;
    t.sweep();
    if t.restores.len() >= OPEN_UPLOADS {
        return Err(busy(format!(
            "{OPEN_UPLOADS} uploads are already open; finish or delete one first"
        )));
    }
    let path = crate::backup::temp_path(config_dir, "api-restore");
    std::fs::write(&path, b"")
        .map_err(|e| internal(format!("Could not create the upload: {e}")))?;
    t.last_id += 1;
    let id = t.last_id;
    let mut entry = Transfer::new(id, path);
    entry.size = size;
    entry.sha256 = sha256.to_lowercase();
    entry.hash = Some(Sha256::new());
    t.restores.push(entry);
    Ok(Response::ok(json!({"id": id, "chunk_limit": CHUNK_LIMIT})))
}

/// `putRestore`: one chunk; the last one is checked and the archive inspected.
pub async fn put_restore(
    transfers: &tokio::sync::Mutex<Transfers>,
    body: &Map<String, Value>,
    id: i64,
) -> Result<Response, Response> {
    let offset = read_integer(body, "offset")?;
    let data = match body.get("data") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => return Err(Response::bad_request("\"data\" must be a string")),
    };
    let (_wait, _timeout) = read_wait(body, true, 120)?;
    let (Some(offset), Some(data)) = (offset, data) else {
        return Err(Response::bad_request(
            "\"offset\" and \"data\" are required",
        ));
    };
    let mut t = transfers.lock().await;
    let pos = t
        .restores
        .iter()
        .position(|r| r.id == id)
        .ok_or_else(|| Response::not_found(format!("Unknown restore {id}")))?;
    let entry = &mut t.restores[pos];
    entry.touched = Instant::now();
    if !entry.failure.is_empty() {
        return Err(Response::error(
            422,
            "invalid_archive",
            entry.failure.clone(),
        ));
    }
    if entry.working {
        return Err(busy("The archive is being checked"));
    }
    if entry.complete {
        return Err(Response::bad_request("The upload is already complete"));
    }
    if offset != entry.received {
        return Err(Response::error(
            409,
            "bad_offset",
            format!("Expected offset {}", entry.received),
        ));
    }
    let chunk = base64::engine::general_purpose::STANDARD
        .decode(data.as_bytes())
        .map_err(|_| Response::bad_request("\"data\" is not valid base64"))?;
    if chunk.is_empty() || chunk.len() as i64 > CHUNK_LIMIT {
        return Err(Response::bad_request(format!(
            "\"data\" must decode to 1 to {CHUNK_LIMIT} bytes"
        )));
    }
    if entry.received + chunk.len() as i64 > entry.size {
        return Err(Response::bad_request(format!(
            "The chunk ends past the announced size of {} bytes",
            entry.size
        )));
    }
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&entry.path)
            .map_err(|e| internal(format!("Could not write the upload: {e}")))?;
        if let Err(e) = f.write_all(&chunk).and_then(|()| f.flush()) {
            let _ = f.set_len(entry.received as u64);
            return Err(internal(format!("Could not write the upload: {e}")));
        }
    }
    if let Some(h) = entry.hash.as_mut() {
        h.update(&chunk);
    }
    entry.received += chunk.len() as i64;
    if entry.received < entry.size {
        return Ok(Response::ok(
            json!({"id": id, "size": entry.size, "received": entry.received}),
        ));
    }
    let digest: String = entry
        .hash
        .take()
        .map(|h| h.finalize().iter().map(|b| format!("{b:02x}")).collect())
        .unwrap_or_default();
    if digest != entry.sha256 {
        let announced = entry.sha256.clone();
        let removed = t.restores.remove(pos);
        let _ = std::fs::remove_file(&removed.path);
        return Err(Response::error(
            422,
            "checksum_mismatch",
            format!(
                "The upload's SHA-256 is {digest}, not the announced {announced}; it was discarded"
            ),
        ));
    }
    // Inspected right away: archives are small enough to read in one go.
    let path = entry.path.clone();
    let info = tokio::task::spawn_blocking(move || crate::backup::inspect(&path))
        .await
        .map_err(|e| internal(e.to_string()))?;
    let entry = &mut t.restores[pos];
    match info {
        Err(failure) => {
            let removed = t.restores.remove(pos);
            let _ = std::fs::remove_file(&removed.path);
            Err(Response::error(422, "invalid_archive", failure))
        }
        Ok(info) => {
            entry.complete = true;
            entry.parts = info
                .available
                .names()
                .iter()
                .map(|s| (*s).to_owned())
                .collect();
            entry.archive = json!({
                "created_at": info.created_at,
                "platform": info.platform,
                "parts": entry.parts,
            });
            Ok(Response::ok(json!({
                "id": id, "size": entry.size, "received": entry.received, "archive": entry.archive,
            })))
        }
    }
}

/// `getRestore`.
pub async fn get_restore(
    transfers: &tokio::sync::Mutex<Transfers>,
    id: i64,
) -> Result<Response, Response> {
    let mut t = transfers.lock().await;
    let entry = t
        .restores
        .iter_mut()
        .find(|r| r.id == id)
        .ok_or_else(|| Response::not_found(format!("Unknown restore {id}")))?;
    entry.touched = Instant::now();
    let state = if !entry.failure.is_empty() {
        "failed"
    } else if entry.working {
        "inspecting"
    } else if entry.complete {
        "complete"
    } else {
        "uploading"
    };
    let mut out = json!({"id": id, "size": entry.size, "received": entry.received, "state": state});
    if entry.complete {
        out["archive"] = entry.archive.clone();
    }
    if !entry.failure.is_empty() {
        out["error"] = entry.failure.clone().into();
    }
    Ok(Response::ok(out))
}

/// `deleteRestore`.
pub async fn delete_restore(
    transfers: &tokio::sync::Mutex<Transfers>,
    id: i64,
) -> Result<Response, Response> {
    let mut t = transfers.lock().await;
    let pos = t
        .restores
        .iter()
        .position(|r| r.id == id)
        .ok_or_else(|| Response::not_found(format!("Unknown restore {id}")))?;
    let entry = t.restores.remove(pos);
    let _ = std::fs::remove_file(&entry.path);
    Ok(Response::ok(json!({"deleted": id})))
}

/// What an apply needs from the restore: its archive and the parts to restore.
pub async fn prepare_apply(
    transfers: &tokio::sync::Mutex<Transfers>,
    body: &Map<String, Value>,
    id: i64,
) -> Result<(PathBuf, Parts), Response> {
    let mut t = transfers.lock().await;
    let entry = t
        .restores
        .iter_mut()
        .find(|r| r.id == id)
        .ok_or_else(|| Response::not_found(format!("Unknown restore {id}")))?;
    entry.touched = Instant::now();
    if !entry.failure.is_empty() {
        return Err(Response::error(
            422,
            "invalid_archive",
            entry.failure.clone(),
        ));
    }
    if entry.working {
        return Err(busy("The archive is still being checked"));
    }
    if !entry.complete {
        return Err(Response::error(
            409,
            "incomplete",
            "The upload is not complete",
        ));
    }
    let parts = match read_parts(body)? {
        Some((names, parts)) => {
            if let Some(missing) = names.iter().find(|n| !entry.parts.contains(n)) {
                return Err(Response::bad_request(format!(
                    "The archive has no \"{missing}\""
                )));
            }
            parts
        }
        None => {
            // Settings and icons are restored only when named.
            let chosen: Vec<&String> = entry
                .parts
                .iter()
                .filter(|p| *p != "settings" && *p != "icons")
                .collect();
            Parts::from_names(&chosen).unwrap_or_default()
        }
    };
    if !parts.any() {
        return Err(Response::bad_request(
            "The archive holds only settings or icons; name them in \"parts\" to restore them",
        ));
    }
    Ok((entry.path.clone(), parts))
}

/// Forgets an applied restore.
pub async fn finish_apply(transfers: &tokio::sync::Mutex<Transfers>, id: i64) {
    let mut t = transfers.lock().await;
    if let Some(pos) = t.restores.iter().position(|r| r.id == id) {
        let entry = t.restores.remove(pos);
        let _ = std::fs::remove_file(&entry.path);
    }
}
