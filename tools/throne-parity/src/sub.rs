//! Subscription parity: the same scripted subscription server answers Throne 1.4.5 (driven by
//! `thronectl sub`) and throne-rs (`Throne --sub-add/--sub-update`); after every refresh the request
//! each sent, the update result, the group row and every profile row are compared.
//!
//! ```text
//! throne-parity sub --reference DIR_WITH_Throne_AND_thronectl --candidate target/debug/Throne \
//!     [--scenarios parity/sub] [--work target/parity-sub] [--baseline parity/sub-baseline.json] [--update-baseline]
//! ```
//!
//! A scenario (`parity/sub/*.json`):
//! ```json
//! {"settings": {"sub_send_hwid": "true"}, "options": {"name_exclude": "x"},
//!  "steps": [{"status": 200, "headers": {"Subscription-UserInfo": "upload=1"}, "body": "…" | "body_file": "…"}]}
//! ```
//! `body_file` is relative to the scenario file. `"sql": [...]` at the top runs once the group exists, and in a
//! step before that step's refresh, on both databases while no app holds them; `{gid}` is the group's id.
//! `"sort_method": N` is short for setting the group's kept sort. `"routes": true` also compares the routing
//! profiles, their rules and the groups' routing after every step (a subscription's own routing profile).
//! The group row includes the country verdicts the group remembers (`sub_country_verdicts`).

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use serde_json::{Map, Value, json};

use crate::compare::{Item, Outcome, Report, diff};

struct Opts {
    reference: PathBuf,
    candidate: PathBuf,
    scenarios: PathBuf,
    work: PathBuf,
    baseline: PathBuf,
    update_baseline: bool,
}

/// One scripted response.
#[derive(Clone, Default)]
struct Response {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

/// The scripted server: answers every request with the current response and records the requests.
struct Server {
    port: u16,
    response: Arc<Mutex<Response>>,
    requests: Arc<Mutex<Vec<Value>>>,
}

impl Server {
    fn start() -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        let response = Arc::new(Mutex::new(Response::default()));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let (resp, reqs) = (response.clone(), requests.clone());
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (resp, reqs) = (resp.clone(), reqs.clone());
                std::thread::spawn(move || {
                    let _ = serve(stream, &resp, &reqs);
                });
            }
        });
        Ok(Self {
            port,
            response,
            requests,
        })
    }

    fn set(&self, r: Response) {
        *self.response.lock().expect("lock") = r;
    }

    fn take_requests(&self) -> Vec<Value> {
        std::mem::take(&mut *self.requests.lock().expect("lock"))
    }
}

fn serve(
    stream: std::net::TcpStream,
    resp: &Mutex<Response>,
    reqs: &Mutex<Vec<Value>>,
) -> Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let path = line
        .split_whitespace()
        .nth(1)
        .unwrap_or_default()
        .to_owned();
    let mut headers = Map::new();
    loop {
        let mut h = String::new();
        if reader.read_line(&mut h)? == 0 || h.trim().is_empty() {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().into());
        }
    }
    // Only what both clients choose: the identity headers, not the HTTP stack's own.
    let picked: Map<String, Value> = headers
        .into_iter()
        .filter(|(k, _)| k == "user-agent" || k.starts_with("x-"))
        .collect();
    reqs.lock()
        .expect("lock")
        .push(json!({"path": path, "headers": picked}));
    let r = resp.lock().expect("lock").clone();
    let mut out = stream;
    let reason = match r.status {
        200 => "OK",
        404 => "Not Found",
        500 => "Internal Server Error",
        _ => "Status",
    };
    write!(
        out,
        "HTTP/1.1 {} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
        r.status,
        r.body.len()
    )?;
    for (k, v) in &r.headers {
        write!(out, "{k}: {v}\r\n")?;
    }
    write!(out, "\r\n")?;
    out.write_all(&r.body)?;
    out.flush()?;
    Ok(())
}

pub fn main(mut it: impl Iterator<Item = String>) -> Result<()> {
    let mut o = Opts {
        reference: PathBuf::new(),
        candidate: PathBuf::new(),
        scenarios: "parity/sub".into(),
        work: "target/parity-sub".into(),
        baseline: "parity/sub-baseline.json".into(),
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
    ensure!(
        o.reference.join("thronectl").is_file() && o.reference.join("Throne").is_file(),
        "--reference must be a directory holding Throne and thronectl (the 1.4.5 release)"
    );
    let mut cases: Vec<PathBuf> = std::fs::read_dir(&o.scenarios)
        .with_context(|| format!("read {}", o.scenarios.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .collect();
    cases.sort();
    if o.work.exists() {
        std::fs::remove_dir_all(&o.work)?;
    }
    let server = Server::start()?;
    let mut reports = Vec::new();
    for case in &cases {
        let name = case
            .file_stem()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        let dir = std::path::absolute(o.work.join(&name))?;
        let scenario: Value = serde_json::from_str(&std::fs::read_to_string(case)?)
            .with_context(|| format!("parse {}", case.display()))?;
        let steps = responses(case, &scenario)?;
        let url = format!("http://127.0.0.1:{}/sub/{name}?token=secret", server.port);
        let reference = run_reference(
            &o.reference,
            &server,
            &url,
            &name,
            &scenario,
            &steps,
            &dir.join("reference"),
        )
        .with_context(|| format!("{name}: reference"))?;
        let candidate = run_candidate(
            &o.candidate,
            &server,
            &url,
            &name,
            &scenario,
            &steps,
            &dir.join("candidate"),
        )
        .with_context(|| format!("{name}: candidate"))?;
        std::fs::write(
            dir.join("reference.json"),
            serde_json::to_string_pretty(&reference)?,
        )?;
        std::fs::write(
            dir.join("candidate.json"),
            serde_json::to_string_pretty(&candidate)?,
        )?;
        let mut items = Vec::new();
        for (i, (r, c)) in reference.iter().zip(&candidate).enumerate() {
            let mut keys = vec!["request", "update", "group", "profiles"];
            if scenario["routes"].as_bool() == Some(true) {
                keys.push("routes");
            }
            for key in keys {
                let mut d = Vec::new();
                diff("", &r[key], &c[key], &mut d);
                let gap = c["update"]["error"]
                    .as_str()
                    .filter(|e| e.starts_with("NOT_PORTED"));
                items.push(Item {
                    key: format!("step-{}/{key}", i + 1),
                    outcome: match (d.is_empty(), gap) {
                        (true, _) => Outcome::Match,
                        (false, Some(g)) => Outcome::Gap(g.to_owned()),
                        (false, None) => Outcome::Mismatch(d),
                    },
                });
            }
        }
        reports.push(Report {
            fixture: name,
            items,
        });
    }

    let mut md = String::from("# Subscription parity: Throne 1.4.5 vs throne-rs\n\n");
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

fn responses(case: &Path, scenario: &Value) -> Result<Vec<Response>> {
    let base = case.parent().unwrap_or(Path::new("."));
    scenario["steps"]
        .as_array()
        .context("steps")?
        .iter()
        .map(|s| {
            let body = match s["body_file"].as_str() {
                Some(f) => std::fs::read(base.join(f)).with_context(|| format!("read {f}"))?,
                None => s["body"].as_str().unwrap_or_default().as_bytes().to_vec(),
            };
            let headers = s["headers"]
                .as_object()
                .map(|h| {
                    h.iter()
                        .map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_owned()))
                        .collect()
                })
                .unwrap_or_default();
            Ok(Response {
                status: s["status"].as_u64().unwrap_or(200) as u16,
                headers,
                body,
            })
        })
        .collect()
}

/// Settings rows and the group's options, written while no app holds the database.
fn prepare_db(db: &Path, scenario: &Value, gid: i64) -> Result<()> {
    let conn = rusqlite::Connection::open(db)?;
    for (k, v) in scenario["settings"].as_object().into_iter().flatten() {
        let v = match v {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        conn.execute(
            "INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)",
            rusqlite::params![k, v],
        )?;
    }
    if let Some(options) = scenario.get("options") {
        conn.execute(
            "UPDATE groups SET sub_options_json = ? WHERE id = ?",
            rusqlite::params![options.to_string(), gid],
        )?;
    }
    if let Some(sort) = scenario["sort_method"].as_i64() {
        conn.execute(
            "UPDATE groups SET sort_method = ? WHERE id = ?",
            rusqlite::params![sort, gid],
        )?;
    }
    drop(conn);
    run_sql(db, &scenario["sql"], gid)
}

/// A scenario's or step's `"sql"` statements, `{gid}` replaced by the group's id.
fn run_sql(db: &Path, sql: &Value, gid: i64) -> Result<()> {
    let Some(statements) = sql.as_array() else {
        return Ok(());
    };
    let conn = rusqlite::Connection::open(db)?;
    for statement in statements.iter().filter_map(Value::as_str) {
        let statement = statement.replace("{gid}", &gid.to_string());
        conn.execute_batch(&statement)
            .with_context(|| format!("sql: {statement}"))?;
    }
    Ok(())
}

/// What one refresh left behind.
fn snapshot(db: &Path, gid: i64, update: Value, requests: Vec<Value>) -> Result<Value> {
    let conn =
        rusqlite::Connection::open_with_flags(db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let parse = |s: String| serde_json::from_str::<Value>(&s).unwrap_or(Value::String(s));
    let group = conn.query_row(
        "SELECT name, COALESCE(url, ''), COALESCE(info, ''), sub_metadata_json, sub_options_json, skip_auto_update,
                sub_last_update, profiles_json, pinned_json, custom_order_json, sort_method, sort_descending
         FROM groups WHERE id = ?",
        [gid],
        |r| {
            Ok(json!({
                "name": r.get::<_, String>(0)?,
                "url": r.get::<_, String>(1)?,
                "info": r.get::<_, String>(2)?,
                "sub_metadata": parse(r.get(3)?),
                "sub_options": parse(r.get(4)?),
                "skip_auto_update": r.get::<_, i64>(5)?,
                "updated": r.get::<_, i64>(6)? > 0,
                "profiles": parse(r.get(7)?),
                "pinned": parse(r.get(8)?),
                "custom_order": parse(r.get(9)?),
                "sort": [r.get::<_, i64>(10)?, r.get::<_, i64>(11)?],
            }))
        },
    )?;
    // `GroupsRepo::CountryVerdicts`: the exit countries the country rules remember, by content key.
    let verdicts: Option<String> = conn
        .query_row(
            "SELECT verdicts_json FROM sub_country_verdicts WHERE gid = ?",
            [gid],
            |r| r.get(0),
        )
        .ok();
    let mut group = group;
    group["country_verdicts"] = verdicts.map_or(Value::Null, parse);
    let mut stmt = conn.prepare(
        "SELECT id, type, COALESCE(name, ''), gid, latency, COALESCE(test_country, ''), outbound_json FROM profiles ORDER BY id",
    )?;
    let profiles: Vec<Value> = stmt
        .query_map([], |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "type": r.get::<_, String>(1)?,
                "name": r.get::<_, String>(2)?,
                "gid": r.get::<_, i64>(3)?,
                "latency": r.get::<_, i64>(4)?,
                "test_country": r.get::<_, String>(5)?,
                "outbound_json": parse(r.get(6)?),
            }))
        })?
        .collect::<std::result::Result<_, _>>()?;
    // The routing profiles a subscription's routing profile created or refreshed, row for row.
    let routes = json!({
        "profiles": crate::api::rows(&conn, "SELECT id, name, default_outbound_id, is_raw, raw_route, prevent_modifications, is_remote,
                remote_url, auto_update, endpoint_profile_ids, inner_hop_endpoint_ids, dns_json, custom_dns, source_gid,
                remote_rules, display_order FROM route_profiles ORDER BY id")?,
        "rules": crate::api::rows(&conn, "SELECT * FROM route_rules ORDER BY route_profile_id, rule_order")?,
        "groups": crate::api::rows(&conn, "SELECT id, route_id, import_sub_route FROM groups ORDER BY id")?,
    });
    Ok(
        json!({"request": requests, "update": update, "group": group, "profiles": profiles, "routes": routes}),
    )
}

/// The update result without what only one side reports (error wording).
fn update_result(v: &Value) -> Value {
    let r = &v["results"][0];
    if r["ok"].as_bool() == Some(true) {
        json!({"ok": true, "added": r["added"], "updated": r["updated"], "removed": r["removed"], "kept": r["kept"]})
    } else {
        match r["error"].as_str().filter(|e| e.starts_with("NOT_PORTED")) {
            // throne-rs only: marks the step as a declared gap.
            Some(gap) => json!({"ok": false, "error": gap}),
            None => json!({"ok": false}),
        }
    }
}

struct Reference<'a> {
    release: &'a Path,
    data: PathBuf,
    addr: String,
    log: PathBuf,
}

impl Reference<'_> {
    fn ctl(&self, args: &[&str]) -> std::io::Result<std::process::Output> {
        Command::new(self.release.join("thronectl"))
            .args(["--addr", &self.addr, "--key-file"])
            .arg(self.data.join("config/api.key"))
            .args(["--timeout", "60s"])
            .args(args)
            .stdin(Stdio::null())
            .output()
    }

    /// Starts headless Throne, runs `f`, then makes it exit.
    fn session<T>(&self, f: impl FnOnce(&Self) -> Result<T>) -> Result<T> {
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.log)?;
        let mut child = Command::new(self.release.join("Throne"))
            .args([
                "--headless",
                "--no-resume",
                "--log-format",
                "plain",
                "--api-listen",
                &self.addr,
                "--data-dir",
            ])
            .arg(&self.data)
            .env("QT_QPA_PLATFORM", "offscreen")
            .stdout(log.try_clone()?)
            .stderr(log)
            .spawn()
            .context("start headless Throne")?;
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if self.data.join("config/api.key").is_file()
                && self
                    .ctl(&["--json", "status"])
                    .is_ok_and(|o| o.status.success())
            {
                break;
            }
            if Instant::now() > deadline {
                let _ = child.kill();
                bail!(
                    "headless Throne did not come up (see {})",
                    self.log.display()
                );
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        let out = f(self);
        let _ = self.ctl(&["shutdown", "--yes"]);
        let deadline = Instant::now() + Duration::from_secs(10);
        while child.try_wait()?.is_none() {
            if Instant::now() > deadline {
                let _ = child.kill();
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = child.wait();
        out
    }
}

fn free_port() -> Result<u16> {
    Ok(TcpListener::bind("127.0.0.1:0")?.local_addr()?.port())
}

fn run_reference(
    release: &Path,
    server: &Server,
    url: &str,
    name: &str,
    scenario: &Value,
    steps: &[Response],
    dir: &Path,
) -> Result<Vec<Value>> {
    std::fs::create_dir_all(dir.join("data"))?;
    let r = Reference {
        release,
        data: dir.join("data"),
        addr: format!("127.0.0.1:{}", free_port()?),
        log: dir.join("throne.log"),
    };
    let added = r.session(|r| {
        let out = r.ctl(&["--json", "sub", "add", url, "--name", name, "--no-update"])?;
        ensure!(
            out.status.success(),
            "sub add: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        Ok(serde_json::from_slice::<Value>(&out.stdout)?)
    })?;
    let gid = added["group"]["id"].as_i64().context("group id")?;
    let db = r.data.join("config/throne.db");
    prepare_db(&db, scenario, gid)?;
    let mut snaps = Vec::new();
    for (i, step) in steps.iter().enumerate() {
        run_sql(&db, &scenario["steps"][i]["sql"], gid)?;
        server.set(step.clone());
        server.take_requests();
        let update = r.session(|r| {
            let out = r.ctl(&["--json", "sub", "update", &gid.to_string()])?;
            Ok(serde_json::from_slice::<Value>(&out.stdout)
                .unwrap_or(json!({"results": [{"ok": false}]})))
        })?;
        snaps.push(snapshot(
            &db,
            gid,
            update_result(&update),
            server.take_requests(),
        )?);
    }
    Ok(snaps)
}

fn run_candidate(
    bin: &Path,
    server: &Server,
    url: &str,
    name: &str,
    scenario: &Value,
    steps: &[Response],
    dir: &Path,
) -> Result<Vec<Value>> {
    std::fs::create_dir_all(dir)?;
    let run = |args: &[&str]| -> Result<Value> {
        let out = Command::new(bin)
            .args(args)
            .arg("-appdata")
            .arg(dir)
            .stdin(Stdio::null())
            .output()?;
        let mut log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join("throne.log"))?;
        log.write_all(&out.stderr)?;
        Ok(serde_json::from_slice::<Value>(&out.stdout)
            .unwrap_or(json!({"results": [{"ok": false}]})))
    };
    let added = run(&["--sub-add", url, "--name", name, "--no-update"])?;
    let gid = added["group"]["id"].as_i64().context("group id")?;
    let db = dir.join("config/throne.db");
    prepare_db(&db, scenario, gid)?;
    let mut snaps = Vec::new();
    for (i, step) in steps.iter().enumerate() {
        run_sql(&db, &scenario["steps"][i]["sql"], gid)?;
        server.set(step.clone());
        server.take_requests();
        let update = run(&["--sub-update", &gid.to_string()])?;
        snaps.push(snapshot(
            &db,
            gid,
            update_result(&update),
            server.take_requests(),
        )?);
    }
    Ok(snaps)
}
