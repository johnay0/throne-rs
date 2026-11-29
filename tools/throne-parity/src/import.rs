//! Import parity: the same text imported by headless Throne 1.4.5 (through `thronectl import`) and by
//! throne-rs (`Throne --import`), compared row by row in the resulting `profiles` tables.
//!
//! ```text
//! throne-parity import --reference DIR_WITH_Throne_AND_thronectl --candidate target/debug/Throne \
//!     [--corpus parity/import] [--work target/parity-import] [--baseline parity/import-baseline.json] [--update-baseline]
//! ```

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use serde_json::{Map, Value, json};

use crate::compare::{Item, Outcome, Report, diff};

struct Opts {
    reference: PathBuf,
    candidate: PathBuf,
    corpus: PathBuf,
    work: PathBuf,
    baseline: PathBuf,
    update_baseline: bool,
}

pub fn main(mut it: impl Iterator<Item = String>) -> Result<()> {
    let mut o = Opts {
        reference: PathBuf::new(),
        candidate: PathBuf::new(),
        corpus: "parity/import".into(),
        work: "target/parity-import".into(),
        baseline: "parity/import-baseline.json".into(),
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
            "--corpus" => o.corpus = v()?,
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
    let mut cases: Vec<PathBuf> = std::fs::read_dir(&o.corpus)
        .with_context(|| format!("read {}", o.corpus.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.is_file())
        .collect();
    cases.sort();
    if o.work.exists() {
        std::fs::remove_dir_all(&o.work)?;
    }
    let mut reports = Vec::new();
    for case in &cases {
        let name = case
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        let dir = std::path::absolute(o.work.join(&name))?;
        let file = std::path::absolute(case)?;
        let reference = import_reference(&o.reference, &file, &dir.join("reference"))
            .with_context(|| format!("{name}: reference"))?;
        let candidate = import_candidate(&o.candidate, &file, &dir.join("candidate"))
            .with_context(|| format!("{name}: candidate"))?;
        for (side, report) in [("reference", &reference), ("candidate", &candidate)] {
            std::fs::write(
                dir.join(side).join("report.json"),
                serde_json::to_string_pretty(&report.report)?,
            )?;
        }
        reports.push(Report {
            fixture: name,
            items: compare(&reference, &candidate),
        });
    }

    let mut md = String::from("# Import parity: Throne 1.4.5 vs throne-rs\n\n");
    md += &Report::summary_table(&reports);
    for r in &reports {
        md += &r.markdown(20);
    }
    std::fs::create_dir_all(&o.work)?;
    let report_path = o.work.join("report.md");
    std::fs::write(&report_path, &md)?;
    print!("{}", Report::summary_table(&reports));
    println!("\nfull report: {}", report_path.display());
    crate::ratchet(&reports, &o.baseline, o.update_baseline)
}

/// What one side produced: its import report and the rows of `profiles`, in id order.
struct Side {
    report: Value,
    rows: Vec<Value>,
}

fn free_port() -> Result<u16> {
    Ok(std::net::TcpListener::bind("127.0.0.1:0")?
        .local_addr()?
        .port())
}

fn import_reference(release: &Path, file: &Path, dir: &Path) -> Result<Side> {
    let data = dir.join("data");
    std::fs::create_dir_all(&data)?;
    let port = free_port()?;
    let addr = format!("127.0.0.1:{port}");
    let log = std::fs::File::create(dir.join("throne.log"))?;
    let mut child = Command::new(release.join("Throne"))
        .args([
            "--headless",
            "--no-resume",
            "--log-format",
            "plain",
            "--api-listen",
            &addr,
            "--data-dir",
        ])
        .arg(&data)
        .env("QT_QPA_PLATFORM", "offscreen")
        .stdout(log.try_clone()?)
        .stderr(log)
        .spawn()
        .context("start headless Throne")?;
    let key = data.join("config/api.key");
    let ctl = |args: &[&str]| {
        Command::new(release.join("thronectl"))
            .args(["--addr", &addr, "--key-file"])
            .arg(&key)
            .args(args)
            .stdin(Stdio::null())
            .output()
    };
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if key.is_file() && ctl(&["--json", "status"]).is_ok_and(|o| o.status.success()) {
            break;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            bail!(
                "headless Throne did not come up (see {})",
                dir.join("throne.log").display()
            );
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    let out = ctl(&["--json", "import", &file.to_string_lossy()])?;
    let report: Value = if out.status.success() {
        serde_json::from_slice(&out.stdout).context("thronectl import output")?
    } else {
        json!({"error": String::from_utf8_lossy(&out.stderr).trim()})
    };
    // Every imported profile's share link, as `GET /v1/profiles/{id}/config` gives it.
    let mut links = Map::new();
    for id in report["profile_ids"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_i64)
    {
        let out = ctl(&[
            "--json",
            "call",
            "GET",
            &format!("/v1/profiles/{id}/config"),
        ])?;
        if let Ok(v) = serde_json::from_slice::<Value>(&out.stdout) {
            links.insert(id.to_string(), v["link"].clone());
        }
    }
    let _ = ctl(&["shutdown", "--yes"]);
    let deadline = Instant::now() + Duration::from_secs(10);
    while child.try_wait()?.is_none() {
        if Instant::now() > deadline {
            let _ = child.kill();
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let _ = child.wait();
    Ok(Side {
        report,
        rows: with_links(rows(&data.join("config/throne.db"))?, &links),
    })
}

/// Puts each row's share link (empty when the type has none) next to it.
fn with_links(rows: Vec<Value>, links: &Map<String, Value>) -> Vec<Value> {
    rows.into_iter()
        .map(|mut r| {
            let link = links
                .get(&r["id"].to_string())
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            r["link"] = link.into();
            r
        })
        .collect()
}

fn import_candidate(bin: &Path, file: &Path, dir: &Path) -> Result<Side> {
    std::fs::create_dir_all(dir)?;
    let out = Command::new(bin)
        .arg("--import")
        .arg(file)
        .arg("-appdata")
        .arg(dir)
        .output()
        .context("run throne-rs")?;
    ensure!(
        out.status.success(),
        "throne-rs --import failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report = serde_json::from_slice(&out.stdout).context("throne-rs import output")?;
    let exported = Command::new(bin)
        .arg("--export-links")
        .arg("-appdata")
        .arg(dir)
        .output()
        .context("run throne-rs --export-links")?;
    let links: Map<String, Value> = serde_json::from_slice(&exported.stdout).unwrap_or_default();
    Ok(Side {
        report,
        rows: with_links(rows(&dir.join("config/throne.db"))?, &links),
    })
}

fn rows(db: &Path) -> Result<Vec<Value>> {
    let conn =
        rusqlite::Connection::open_with_flags(db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let mut stmt = conn.prepare(
        "SELECT type, COALESCE(name, ''), gid, outbound_json, id FROM profiles ORDER BY id",
    )?;
    let rows = stmt.query_map([], |r| {
        let bean: String = r.get(3)?;
        Ok(json!({
            "type": r.get::<_, String>(0)?,
            "name": r.get::<_, String>(1)?,
            "group": r.get::<_, i64>(2)?,
            "outbound_json": serde_json::from_str::<Value>(&bean).unwrap_or(Value::String(bean)),
            "id": r.get::<_, i64>(4)?,
        }))
    })?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

fn compare(r: &Side, c: &Side) -> Vec<Item> {
    let mut items = Vec::new();
    let err = |v: &Value| v.get("error").and_then(Value::as_str).map(str::to_owned);
    let outcome = match (err(&r.report), err(&c.report)) {
        (Some(reference), Some(candidate)) => Outcome::BothError {
            reference,
            candidate,
        },
        (Some(e), None) => Outcome::ReferenceError(e),
        (None, Some(e)) => Outcome::CandidateError(e),
        (_, None) if whole_document_gap(&c.report).is_some() => {
            Outcome::Gap(whole_document_gap(&c.report).unwrap_or_default())
        }
        (None, None) => {
            // Diagnostics (warned, issues) are not ported yet; counts and the group must agree. Entries
            // throne-rs reports as unported count as imported: 1.4.5 imports them.
            let unported = c.report["unported"].as_array().map_or(0, Vec::len) as u64;
            let candidate = json!({
                "imported": c.report["imported"].as_u64().unwrap_or(0) + unported,
                "failed": c.report["failed"],
                "group": c.report["group"],
            });
            let pick = |v: &Value| json!({"imported": v["imported"], "failed": v["failed"], "group": v["group"]});
            let mut d = Vec::new();
            diff("", &pick(&r.report), &candidate, &mut d);
            if d.is_empty() {
                Outcome::Match
            } else {
                Outcome::Mismatch(d)
            }
        }
    };
    items.push(Item {
        key: "report".into(),
        outcome,
    });
    // The diagnostics (warned, grouped issues) when both imported; types whose diagnostics throne-rs does not
    // port yet are gaps.
    if err(&r.report).is_none()
        && err(&c.report).is_none()
        && whole_document_gap(&c.report).is_none()
    {
        let pick = |v: &Value| json!({"warned": v["warned"], "issues": v["issues"]});
        let mut d = Vec::new();
        diff("", &pick(&r.report), &pick(&c.report), &mut d);
        let unported = c.report["diagnostics_unported"]
            .as_array()
            .filter(|a| !a.is_empty());
        items.push(Item {
            key: "report/issues".into(),
            outcome: match (d.is_empty(), unported) {
                (true, _) => Outcome::Match,
                (false, Some(kinds)) => Outcome::Gap(format!(
                    "import diagnostics of {}",
                    Value::Array(kinds.clone())
                )),
                (false, None) => Outcome::Mismatch(d),
            },
        });
    }
    // Rows are paired in order by name, so one side skipping a profile does not shift every later pair.
    let name = |v: &Value| v["name"].as_str().unwrap_or_default().to_owned();
    let mut ci = 0;
    for (i, a) in r.rows.iter().enumerate() {
        let key = format!("profile-{}", i + 1);
        match c.rows[ci..].iter().position(|b| name(b) == name(a)) {
            Some(offset) => {
                for extra in &c.rows[ci..ci + offset] {
                    items.push(Item {
                        key: format!("extra:{}", name(extra)),
                        outcome: Outcome::ReferenceError(
                            "only throne-rs imported this profile".into(),
                        ),
                    });
                }
                let b = &c.rows[ci + offset];
                ci += offset + 1;
                // The bean and the share link are separate items; ids may differ between the sides.
                let strip = |v: &Value| {
                    let mut v = v.clone();
                    if let Value::Object(o) = &mut v {
                        o.remove("id");
                        o.remove("link");
                    }
                    v
                };
                let mut d = Vec::new();
                diff("", &strip(a), &strip(b), &mut d);
                items.push(Item {
                    key: key.clone(),
                    outcome: if d.is_empty() {
                        Outcome::Match
                    } else {
                        Outcome::Mismatch(d)
                    },
                });
                let (rl, cl) = (
                    a["link"].as_str().unwrap_or_default(),
                    b["link"].as_str().unwrap_or_default(),
                );
                if !rl.is_empty() || !cl.is_empty() {
                    items.push(Item {
                        key: format!("{key}/link"),
                        outcome: if rl == cl {
                            Outcome::Match
                        } else if cl.is_empty() {
                            Outcome::Gap(format!(
                                "{} link export",
                                a["type"].as_str().unwrap_or_default()
                            ))
                        } else {
                            Outcome::Mismatch(vec![
                                format!("reference {rl}"),
                                format!("candidate {cl}"),
                            ])
                        },
                    });
                }
            }
            None => {
                let outcome = unported_for(&c.report, a).map_or(Outcome::Missing, Outcome::Gap);
                items.push(Item {
                    key: format!("{key} ({})", name(a)),
                    outcome,
                });
            }
        }
    }
    for extra in &c.rows[ci..] {
        items.push(Item {
            key: format!("extra:{}", name(extra)),
            outcome: Outcome::ReferenceError("only throne-rs imported this profile".into()),
        });
    }
    items
}

/// Document kinds throne-rs cannot parse at all yet (Xray/SIP008 JSON, VPN files): everything in them is a gap.
fn whole_document_gap(report: &Value) -> Option<String> {
    let entries = report["unported"].as_array()?;
    entries
        .iter()
        .find(|e| {
            matches!(e["type"].as_str(), Some("json" | "openvpn" | ""))
                || (e["type"] == "wireguard" && e["name"] == "")
        })
        .and_then(|e| e["what"].as_str().map(str::to_owned))
}

/// Why throne-rs has no row for a profile 1.4.5 imported: an unported entry of the same type and name.
fn unported_for(report: &Value, row: &Value) -> Option<String> {
    if let Some(doc) = whole_document_gap(report) {
        return Some(doc);
    }
    report["unported"].as_array()?.iter().find_map(|e| {
        (e["name"] == row["name"] && e["type"] == row["type"])
            .then(|| e["what"].as_str().unwrap_or_default().to_owned())
    })
}

/// The baseline set for a list of reports (shared with the config harness).
pub fn matching(reports: &[Report]) -> BTreeSet<String> {
    reports
        .iter()
        .flat_map(|r| {
            r.items
                .iter()
                .filter(|i| i.outcome.is_match())
                .map(|i| format!("{}/{}", r.fixture, i.key))
        })
        .collect()
}
