//! Throne API parity: the same requests, through the released `thronectl call`, against headless Throne
//! 1.4.5 and headless throne-rs, each on a fresh data directory. Every response body is compared, with
//! values that differ by nature (times, instance ids, cursors) masked. A 501 `not_ported` from throne-rs
//! counts as a gap.
//!
//! A scenario (`parity/api/*.json`):
//! `{"description": "...", "calls": [[METHOD, PATH, BODY-or-null, ["key=value", ...]?], ...], "mask": [KEY, ...]?}`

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

fn run_side(bin: &Path, ctl: &Path, dir: &Path, calls: &[Value]) -> Result<Vec<Value>> {
    std::fs::create_dir_all(dir)?;
    let server = Server::start(bin, ctl, dir)?;
    let mut out = Vec::new();
    for c in calls {
        let call = c
            .as_array()
            .context("a call is [method, path, body, query]")?;
        match server.call(ctl, call) {
            Ok(v) => out.push(v),
            Err(e) => {
                server.stop(ctl);
                return Err(e);
            }
        }
    }
    server.stop(ctl);
    Ok(out)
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
        let reference = run_side(
            &o.reference.join("Throne"),
            &ctl,
            &dir.join("reference"),
            &calls,
        )
        .with_context(|| format!("{name}: reference"))?;
        let candidate_out = run_side(&candidate, &ctl, &dir.join("candidate"), &calls)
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
            let (mut r, mut c) = (r.clone(), c.clone());
            mask(&mut r, &masked);
            mask(&mut c, &masked);
            let label = format!(
                "call-{:02} {} {}",
                i + 1,
                call[0].as_str().unwrap_or_default(),
                call[1].as_str().unwrap_or_default()
            );
            let mut d = Vec::new();
            diff("", &r, &c, &mut d);
            let gap = c["error"]["code"].as_str() == Some("not_ported");
            items.push(Item {
                key: label,
                outcome: match (d.is_empty(), gap) {
                    (true, _) => Outcome::Match,
                    (false, true) => Outcome::Gap(
                        c["error"]["message"]
                            .as_str()
                            .unwrap_or("not ported")
                            .to_owned(),
                    ),
                    (false, false) => Outcome::Mismatch(d),
                },
            });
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
