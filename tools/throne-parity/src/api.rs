//! Throne API parity: the same requests, through the released `thronectl call`, against headless Throne
//! 1.4.5 and headless throne-rs, each on a fresh data directory. Every response body is compared, with
//! values that differ by nature (times, instance ids, cursors) masked. A 501 `not_ported` from throne-rs
//! counts as a gap.
//!
//! A scenario (`parity/api/*.json`):
//! `{"description": "...", "calls": [[METHOD, PATH, BODY-or-null, ["key=value", ...]?], ...], "mask": [KEY, ...]?}`
//! A `["SLEEP", MS]` call waits instead, for work 1.4.5 queues on a worker thread (re-sorts after a save).
//!
//! Optional keys show what the calls left behind, once both apps have stopped:
//! - `"sql": ["statement", ...]`: run on a database throne-rs creates before either app starts, for state the
//!   API cannot make (an OpenVPN profile, a remote routing profile).
//! - `"db": true`: compares the stored routing profiles and rules and the groups' routing, row for row
//!   (`db:*` items); the global choice shows in `GET /v1/routes`.
//! - `"db_order": true`: compares every group's display order row for row (`db:group_order`: members,
//!   pins, custom arrangement and the kept sort with its keys).
//! - `"dump": true`: both apps dump every config they would build (`-dump-configs`) and the dumps are
//!   compared file by file (`dump:*` items), as `throne-parity run` does for fixtures.
//! - `"serve": {"/path": BODY, ...}`: a local HTTP server answers those paths with those bodies (a string,
//!   or JSON sent compact) and 404 elsewhere; `{serve}` in `"sql"` and in a body is its
//!   `http://127.0.0.1:PORT`, for remote routing profiles and subscriptions the apps download. It is an HTTP
//!   proxy to 127.0.0.1 too (`CONNECT` elsewhere is refused), so a profile `{serve}` passes a latency test to
//!   a served path while an exit-IP lookup through it reaches nothing. `"serve_delay_ms": N` holds every
//!   answer back N ms, so a latency through it is never 0 (which reads as untested). A `remote_last_update` set within the last day reads `<recent>` in
//!   the `db:*` items.
//!
//! Each side's data directory reads `<data>` in the answers.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;

use crate::compare::{Item, Outcome, Report, diff};

/// Keys whose values are never comparable between two runs.
const ALWAYS_MASKED: &[&str] = &[
    "instance",
    "started_at",
    "finished_at",
    "latency_at",
    "time",
    "created_at",
    "updated_at",
    "last_update",
    "sub_last_update",
];

struct Opts {
    reference: PathBuf,
    candidate: PathBuf,
    scenarios: PathBuf,
    work: PathBuf,
    baseline: PathBuf,
    update_baseline: bool,
}

struct Server {
    child: Child,
    addr: String,
    key: PathBuf,
}

impl Server {
    fn start(bin: &Path, ctl: &Path, dir: &Path) -> Result<Self> {
        let data = dir.join("data");
        std::fs::create_dir_all(&data)?;
        let port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0")?;
            l.local_addr()?.port()
        };
        let addr = format!("127.0.0.1:{port}");
        let log = std::fs::File::create(dir.join("throne.log"))?;
        let child = Command::new(bin)
            .args([
                "--headless",
                "--no-resume",
                "--api-listen",
                &addr,
                "--data-dir",
            ])
            .arg(&data)
            .env("QT_QPA_PLATFORM", "offscreen")
            .stdout(log.try_clone()?)
            .stderr(log)
            .spawn()
            .with_context(|| format!("start {}", bin.display()))?;
        let key = data.join("config/api.key");
        let server = Self { child, addr, key };
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            if server.key.exists()
                && Command::new(ctl)
                    .args(["--addr", &server.addr, "--key-file"])
                    .arg(&server.key)
                    .arg("status")
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .is_ok_and(|s| s.success())
            {
                return Ok(server);
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        bail!(
            "{} did not come up (see {})",
            bin.display(),
            dir.join("throne.log").display()
        )
    }

    fn call(&self, ctl: &Path, call: &[Value]) -> Result<Value> {
        let method = call.first().and_then(Value::as_str).context("method")?;
        let path = call.get(1).and_then(Value::as_str).context("path")?;
        let mut cmd = Command::new(ctl);
        cmd.args(["--addr", &self.addr, "--key-file"])
            .arg(&self.key)
            .args(["--json", "call", method, path]);
        if let Some(Value::Array(query)) = call.get(3) {
            for q in query {
                cmd.arg(q.as_str().unwrap_or_default());
            }
        }
        if let Some(body) = call.get(2).filter(|b| !b.is_null()) {
            cmd.arg("--body").arg(body.to_string());
        }
        let out = cmd.output().context("run thronectl")?;
        let text = String::from_utf8_lossy(if out.stdout.is_empty() {
            &out.stderr
        } else {
            &out.stdout
        })
        .trim()
        .to_owned();
        Ok(serde_json::from_str(&text).unwrap_or(Value::String(text)))
    }

    fn stop(mut self, ctl: &Path) {
        let _ = Command::new(ctl)
            .args(["--addr", &self.addr, "--key-file"])
            .arg(&self.key)
            .args(["shutdown", "--yes"])
            .output();
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn mask(v: &mut Value, keys: &[String]) {
    match v {
        Value::Object(o) => {
            for (k, x) in o.iter_mut() {
                if ALWAYS_MASKED.contains(&k.as_str()) || keys.iter().any(|m| m == k) {
                    *x = Value::String("<masked>".into());
                } else {
                    mask(x, keys);
                }
            }
        }
        Value::Array(a) => a.iter_mut().for_each(|x| mask(x, keys)),
        _ => {}
    }
}

/// `"serve"`: a static HTTP server on a free port; its base URL. `{serve}` in a body is that URL. It is also
/// an HTTP proxy that tunnels `CONNECT` to 127.0.0.1 only (a profile tests through it without reaching any
/// other host; the rest is refused).
fn serve(files: &serde_json::Map<String, Value>, delay: Duration) -> Result<String> {
    use std::io::{BufRead, BufReader, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let base = format!("http://{}", listener.local_addr()?);
    let files: std::collections::HashMap<String, Vec<u8>> = files
        .iter()
        .map(|(k, v)| {
            let body = match v {
                Value::String(s) => s.replace("{serve}", &base).into_bytes(),
                other => other.to_string().into_bytes(),
            };
            (k.clone(), body)
        })
        .collect();
    let files = std::sync::Arc::new(files);
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let files = files.clone();
            std::thread::spawn(move || {
                let mut reader = BufReader::new(match stream.try_clone() {
                    Ok(s) => s,
                    Err(_) => return,
                });
                let mut line = String::new();
                if reader.read_line(&mut line).is_err() {
                    return;
                }
                let mut words = line.split_whitespace();
                let method = words.next().unwrap_or_default().to_owned();
                let path = words.next().unwrap_or_default().to_owned();
                loop {
                    let mut h = String::new();
                    if reader.read_line(&mut h).map_or(true, |n| n == 0) || h.trim().is_empty() {
                        break;
                    }
                }
                if method == "CONNECT" {
                    let target = path
                        .strip_prefix("127.0.0.1:")
                        .and_then(|p| p.parse::<u16>().ok())
                        .and_then(|p| std::net::TcpStream::connect(("127.0.0.1", p)).ok());
                    let Some(target) = target else {
                        let _ = write!(
                            stream,
                            "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"
                        );
                        return;
                    };
                    if write!(stream, "HTTP/1.1 200 Connection established\r\n\r\n").is_err() {
                        return;
                    }
                    let (Ok(mut up), Ok(mut down)) = (target.try_clone(), stream.try_clone())
                    else {
                        return;
                    };
                    let mut from_client = reader;
                    let mut target = target;
                    std::thread::spawn(move || {
                        let _ = std::io::copy(&mut from_client, &mut up);
                        let _ = up.shutdown(std::net::Shutdown::Write);
                    });
                    let _ = std::io::copy(&mut target, &mut down);
                    let _ = down.shutdown(std::net::Shutdown::Both);
                    return;
                }
                let (status, body) = match files.get(&path) {
                    Some(b) => ("200 OK", b.clone()),
                    None => ("404 Not Found", b"not found".to_vec()),
                };
                std::thread::sleep(delay);
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(&body);
            });
        }
    });
    Ok(base)
}

fn run_side(
    bin: &Path,
    ctl: &Path,
    dir: &Path,
    calls: &[Value],
    sql: &[String],
) -> Result<Vec<Value>> {
    std::fs::create_dir_all(dir)?;
    if !sql.is_empty() {
        let config = dir.join("data").join("config");
        std::fs::create_dir_all(&config)?;
        drop(throne_db::Database::open(&config.join("throne.db"))?);
        let conn = rusqlite::Connection::open(config.join("throne.db"))?;
        for statement in sql {
            conn.execute_batch(statement)
                .with_context(|| format!("sql: {statement}"))?;
        }
    }
    let server = Server::start(bin, ctl, dir)?;
    let mut out = Vec::new();
    for c in calls {
        let call = c
            .as_array()
            .context("a call is [method, path, body, query]")?;
        // `["SLEEP", ms]` waits, for work 1.4.5 queues on a worker thread (a re-sort after a save).
        if call.first().and_then(Value::as_str) == Some("SLEEP") {
            let ms = call.get(1).and_then(Value::as_u64).unwrap_or(500);
            std::thread::sleep(Duration::from_millis(ms));
            out.push(Value::Null);
            continue;
        }
        match server.call(ctl, call) {
            Ok(v) => out.push(own_paths(v, &dir.join("data"))),
            Err(e) => {
                server.stop(ctl);
                return Err(e);
            }
        }
    }
    server.stop(ctl);
    Ok(out)
}

/// Each side's data directory reads `<data>`: an answer that names a file in it (a core error) differs by it
/// alone.
fn own_paths(v: Value, data: &Path) -> Value {
    let text = v.to_string();
    let path = data.to_string_lossy();
    if path.is_empty() || !text.contains(path.as_ref()) {
        return v;
    }
    let path = serde_json::to_string(path.as_ref()).unwrap_or_default();
    let path = path.trim_matches('"');
    serde_json::from_str(&text.replace(path, "<data>")).unwrap_or(v)
}

pub fn main(mut it: impl Iterator<Item = String>) -> Result<()> {
    let mut o = Opts {
        reference: PathBuf::new(),
        candidate: PathBuf::new(),
        scenarios: "parity/api".into(),
        work: "target/parity-api".into(),
        baseline: "parity/api-baseline.json".into(),
        update_baseline: false,
    };
    while let Some(a) = it.next() {
        let mut v = || {
            it.next()
                .map(PathBuf::from)
                .with_context(|| format!("{a} needs a value"))
        };
        match a.as_str() {
            "--reference" => o.reference = v()?,
            "--candidate" => o.candidate = v()?,
            "--scenarios" => o.scenarios = v()?,
            "--work" => o.work = v()?,
            "--baseline" => o.baseline = v()?,
            "--update-baseline" => o.update_baseline = true,
            other => bail!("unknown argument {other}"),
        }
    }
    let ctl = o.reference.join("thronectl");
    ensure!(
        ctl.is_file() && o.reference.join("Throne").is_file(),
        "--reference must be a directory holding Throne and thronectl (the 1.4.5 release)"
    );
    let candidate = std::path::absolute(&o.candidate)?;
    let mut cases: Vec<PathBuf> = std::fs::read_dir(&o.scenarios)
        .with_context(|| format!("read {}", o.scenarios.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .collect();
    cases.sort();
    if o.work.exists() {
        std::fs::remove_dir_all(&o.work)?;
    }
    let mut reports = Vec::new();
    for case in &cases {
        let name = case
            .file_stem()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        let scenario: Value = serde_json::from_str(&std::fs::read_to_string(case)?)
            .with_context(|| format!("parse {}", case.display()))?;
        let calls = scenario["calls"].as_array().context("calls")?.clone();
        let masked: Vec<String> = scenario["mask"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|k| k.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        let dir = std::path::absolute(o.work.join(&name))?;
        let served = match scenario["serve"].as_object() {
            Some(files) => serve(
                files,
                Duration::from_millis(scenario["serve_delay_ms"].as_u64().unwrap_or(0)),
            )?,
            None => String::new(),
        };
        let sql: Vec<String> = scenario["sql"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|k| k.as_str().map(|s| s.replace("{serve}", &served)))
                    .collect()
            })
            .unwrap_or_default();
        let reference = run_side(
            &o.reference.join("Throne"),
            &ctl,
            &dir.join("reference"),
            &calls,
            &sql,
        )
        .with_context(|| format!("{name}: reference"))?;
        let candidate_out = run_side(&candidate, &ctl, &dir.join("candidate"), &calls, &sql)
            .with_context(|| format!("{name}: candidate"))?;
        std::fs::write(
            dir.join("reference.json"),
            serde_json::to_string_pretty(&reference)?,
        )?;
        std::fs::write(
            dir.join("candidate.json"),
            serde_json::to_string_pretty(&candidate_out)?,
        )?;
        let mut items = Vec::new();
        for (i, ((call, r), c)) in calls.iter().zip(&reference).zip(&candidate_out).enumerate() {
            if call[0].as_str() == Some("SLEEP") {
                continue;
            }
            let (mut r, mut c) = (r.clone(), c.clone());
            mask(&mut r, &masked);
            mask(&mut c, &masked);
            let label = format!(
                "call-{:02} {} {}",
                i + 1,
                call[0].as_str().unwrap_or_default(),
                call[1].as_str().unwrap_or_default()
            );
            // throne-rs names the profile types whose import diagnostics it does not port; their issues may differ.
            let diagnostics_unported = c
                .as_object_mut()
                .and_then(|o| o.remove("diagnostics_unported"))
                .filter(|v| v.as_array().is_some_and(|a| !a.is_empty()));
            let mut d = Vec::new();
            diff("", &r, &c, &mut d);
            if let Some(kinds) = &diagnostics_unported
                && !d.is_empty()
            {
                items.push(Item {
                    key: label,
                    outcome: Outcome::Gap(format!("import diagnostics of {kinds}")),
                });
                continue;
            }
            // thronectl prints an error answer as "error: CODE: MESSAGE".
            let text_gap = c
                .as_str()
                .and_then(|s| s.strip_prefix("error: not_ported: "));
            let gap = c["error"]["code"].as_str() == Some("not_ported") || text_gap.is_some();
            items.push(Item {
                key: label,
                outcome: match (d.is_empty(), gap) {
                    (true, _) => Outcome::Match,
                    (false, true) => Outcome::Gap(
                        c["error"]["message"]
                            .as_str()
                            .or(text_gap)
                            .unwrap_or("not ported")
                            .to_owned(),
                    ),
                    (false, false) => Outcome::Mismatch(d),
                },
            });
        }
        if scenario["db"].as_bool() == Some(true) {
            items.extend(compare_db(
                &dir.join("reference/data/config/throne.db"),
                &dir.join("candidate/data/config/throne.db"),
            )?);
        }
        if scenario["db_order"].as_bool() == Some(true) {
            items.push(compare_group_order(
                &dir.join("reference/data/config/throne.db"),
                &dir.join("candidate/data/config/throne.db"),
            )?);
        }
        if scenario["dump"].as_bool() == Some(true) {
            let mut dumps = Vec::new();
            for (side, bin) in [
                ("reference", o.reference.join("Throne")),
                ("candidate", candidate.clone()),
            ] {
                let out = dir.join(side).join("dump");
                crate::dump(&bin, &dir.join(side).join("data"), &out)
                    .with_context(|| format!("{name}: {side} dump"))?;
                dumps.push(out);
            }
            let report = crate::compare::compare_dumps(&name, &dumps[0], &dumps[1])?;
            items.extend(report.items.into_iter().map(|mut i| {
                i.key = format!("dump:{}", i.key);
                i
            }));
        }
        reports.push(Report {
            fixture: name,
            items,
        });
    }
    let mut md = String::from("# Throne API parity: Throne 1.4.5 vs throne-rs\n\n");
    md += &Report::summary_table(&reports);
    for r in &reports {
        md += &r.markdown(30);
    }
    std::fs::create_dir_all(&o.work)?;
    let report_path = o.work.join("report.md");
    std::fs::write(&report_path, &md)?;
    print!("{}", Report::summary_table(&reports));
    println!("\nfull report: {}", report_path.display());
    crate::ratchet(&reports, &o.baseline, o.update_baseline)
}

/// Rows of a query as JSON objects, columns by name.
pub(crate) fn rows(conn: &rusqlite::Connection, sql: &str) -> Result<Value> {
    let mut stmt = conn.prepare(sql)?;
    let names: Vec<String> = stmt.column_names().map(str::to_owned).collect();
    let mut out = Vec::new();
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let mut obj = serde_json::Map::new();
        for (i, name) in names.iter().enumerate() {
            let v = match row.get_ref(i)? {
                rusqlite::types::ValueRef::Null => Value::Null,
                rusqlite::types::ValueRef::Integer(v) => v.into(),
                rusqlite::types::ValueRef::Real(v) => v.into(),
                rusqlite::types::ValueRef::Text(v) | rusqlite::types::ValueRef::Blob(v) => {
                    String::from_utf8_lossy(v).into_owned().into()
                }
            };
            obj.insert(name.clone(), v);
        }
        out.push(Value::Object(obj));
    }
    Ok(Value::Array(out))
}

/// A `remote_last_update` of the last day as `<recent>`: the time of a download during the run.
fn recent(mut rows: Value) -> Value {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    for row in rows.as_array_mut().into_iter().flatten() {
        if let Some(v) = row.get_mut("remote_last_update")
            && v.as_i64().is_some_and(|t| t > now - 86_400)
        {
            *v = Value::String("<recent>".into());
        }
    }
    rows
}

/// The stored routing state of both data directories, row for row (`"db": true`).
fn compare_db(reference: &Path, candidate: &Path) -> Result<Vec<Item>> {
    const QUERIES: &[(&str, &str)] = &[
        (
            "db:route_profiles",
            "SELECT id, name, default_outbound_id, is_raw, raw_route, prevent_modifications, is_remote, remote_url,
                    auto_update, remote_last_update, endpoint_profile_ids, inner_hop_endpoint_ids, dns_json, custom_dns,
                    source_gid, remote_rules, display_order FROM route_profiles ORDER BY id",
        ),
        (
            "db:route_rules",
            "SELECT * FROM route_rules ORDER BY route_profile_id, rule_order",
        ),
        (
            "db:groups",
            "SELECT id, name, route_id, import_sub_route FROM groups ORDER BY id",
        ),
        ("db:entity_ids", "SELECT route_profile_last_id FROM entity_ids"),
    ];
    let open = |p: &Path| {
        rusqlite::Connection::open_with_flags(p, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .with_context(|| format!("open {}", p.display()))
    };
    let (r, c) = (open(reference)?, open(candidate)?);
    let mut items = Vec::new();
    for (key, sql) in QUERIES {
        let mut d = Vec::new();
        diff("", &recent(rows(&r, sql)?), &recent(rows(&c, sql)?), &mut d);
        items.push(Item {
            key: (*key).to_owned(),
            outcome: if d.is_empty() {
                Outcome::Match
            } else {
                Outcome::Mismatch(d)
            },
        });
    }
    Ok(items)
}

/// Every group's stored display order (`"db_order": true`), id lists compared as JSON.
fn compare_group_order(reference: &Path, candidate: &Path) -> Result<Item> {
    const SQL: &str =
        "SELECT id, profiles_json, pinned_json, custom_order_json, sort_method, sort_descending,
                              test_sort_by, traffic_sort_by, type_sort_by FROM groups ORDER BY id";
    let read = |p: &Path| -> Result<Value> {
        let conn =
            rusqlite::Connection::open_with_flags(p, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
                .with_context(|| format!("open {}", p.display()))?;
        let mut v = rows(&conn, SQL)?;
        for row in v.as_array_mut().into_iter().flatten() {
            for key in ["profiles_json", "pinned_json", "custom_order_json"] {
                if let Some(text) = row[key].as_str() {
                    row[key] = serde_json::from_str(text).unwrap_or(Value::String(text.to_owned()));
                }
            }
        }
        Ok(v)
    };
    let mut d = Vec::new();
    diff("", &read(reference)?, &read(candidate)?, &mut d);
    Ok(Item {
        key: "db:group_order".to_owned(),
        outcome: if d.is_empty() {
            Outcome::Match
        } else {
            Outcome::Mismatch(d)
        },
    })
}
