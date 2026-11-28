//! Differential parity harness: Throne 1.4.5 (reference) vs throne-rs (candidate).
//!
//! Both implementations dump every config they would generate (`-dump-configs OUT -appdata DIR`)
//! from identical data dirs built from `parity/fixtures/*.json`. Every output file is then
//! classified, and a baseline of matching files is enforced as a ratchet: once a file matches the
//! reference, the run fails if it stops matching.
//!
//! ```text
//! throne-parity run --reference PATH/TO/Throne-1.4.5 --candidate target/debug/Throne \
//!     [--fixtures parity/fixtures] [--work target/parity] [--baseline parity/baseline.json] [--update-baseline]
//! throne-parity compare REF_DUMP_DIR CAND_DUMP_DIR
//! throne-parity fixture FIXTURE.json APPDATA_DIR
//! ```

mod api;
mod compare;
mod fixture;
mod import;
mod sub;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail, ensure};

use crate::compare::Report;

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("run") => run(Opts::parse(args)?),
        Some("compare") => {
            let (Some(r), Some(c)) = (args.next(), args.next()) else {
                bail!("usage: throne-parity compare REF_DIR CAND_DIR")
            };
            let report = compare::compare_dumps("adhoc", Path::new(&r), Path::new(&c))?;
            print!("{}", report.markdown(usize::MAX));
            Ok(())
        }
        Some("import") => import::main(args),
        Some("sub") => sub::main(args),
        Some("api") => api::main(args),
        Some("fixture") => {
            let (Some(f), Some(dir)) = (args.next(), args.next()) else {
                bail!("usage: throne-parity fixture FIXTURE.json APPDATA_DIR")
            };
            fixture::build(Path::new(&f), Path::new(&dir))
        }
        _ => bail!("usage: throne-parity run|import|sub|compare|fixture … (see the crate docs)"),
    }
}

struct Opts {
    reference: PathBuf,
    candidate: PathBuf,
    fixtures: PathBuf,
    work: PathBuf,
    baseline: PathBuf,
    update_baseline: bool,
}

impl Opts {
    fn parse(mut it: impl Iterator<Item = String>) -> Result<Self> {
        let mut o = Opts {
            reference: PathBuf::new(),
            candidate: PathBuf::new(),
            fixtures: "parity/fixtures".into(),
            work: "target/parity".into(),
            baseline: "parity/baseline.json".into(),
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
                "--fixtures" => o.fixtures = v()?,
                "--work" => o.work = v()?,
                "--baseline" => o.baseline = v()?,
                "--update-baseline" => o.update_baseline = true,
                other => bail!("unknown argument {other}"),
            }
        }
        ensure!(
            !o.reference.as_os_str().is_empty() && !o.candidate.as_os_str().is_empty(),
            "--reference and --candidate are required"
        );
        Ok(o)
    }
}

fn run(o: Opts) -> Result<()> {
    let mut fixtures: Vec<PathBuf> = std::fs::read_dir(&o.fixtures)
        .with_context(|| format!("read {}", o.fixtures.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    fixtures.sort();
    ensure!(
        !fixtures.is_empty(),
        "no fixtures in {}",
        o.fixtures.display()
    );
    if o.work.exists() {
        std::fs::remove_dir_all(&o.work).with_context(|| format!("clear {}", o.work.display()))?;
    }

    let mut reports = Vec::new();
    for fixture in &fixtures {
        let name = fixture
            .file_stem()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        let dir = o.work.join(&name);
        let mut dumps = Vec::new();
        // Each side gets its own copy: opening the database may migrate it.
        for (side, bin) in [("reference", &o.reference), ("candidate", &o.candidate)] {
            let appdata = std::path::absolute(dir.join(side).join("appdata"))?;
            fixture::build(fixture, &appdata)?;
            let out = std::path::absolute(dir.join(side).join("dump"))?;
            dump(bin, &appdata, &out).with_context(|| format!("{name}: {side} dump"))?;
            dumps.push(out);
        }
        reports.push(compare::compare_dumps(&name, &dumps[0], &dumps[1])?);
    }

    let mut md = String::from("# Parity report: Throne 1.4.5 vs throne-rs\n\n");
    md += &Report::summary_table(&reports);
    for r in &reports {
        md += &r.markdown(20);
    }
    let report_path = o.work.join("report.md");
    std::fs::write(&report_path, &md)?;
    print!("{}", Report::summary_table(&reports));
    println!("\nfull report: {}", report_path.display());

    ratchet(&reports, &o.baseline, o.update_baseline)
}

/// Every baseline item must keep matching; new matches are reported, and locked in with --update-baseline.
pub(crate) fn ratchet(reports: &[Report], baseline_path: &Path, update: bool) -> Result<()> {
    let matching = import::matching(reports);
    let baseline: BTreeSet<String> = match std::fs::read_to_string(baseline_path) {
        Ok(text) => serde_json::from_str(&text)
            .with_context(|| format!("parse {}", baseline_path.display()))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => BTreeSet::new(),
        Err(e) => return Err(e.into()),
    };
    let regressed: Vec<_> = baseline.difference(&matching).collect();
    let improved: Vec<_> = matching.difference(&baseline).collect();
    if update {
        std::fs::write(
            baseline_path,
            serde_json::to_string_pretty(&matching)? + "\n",
        )?;
        println!("baseline updated: {} matching items", matching.len());
        return Ok(());
    }
    if !improved.is_empty() {
        println!(
            "\n{} item(s) now match but are not in the baseline; rerun with --update-baseline to lock them in:",
            improved.len()
        );
        for k in &improved {
            println!("  + {k}");
        }
    }
    if !regressed.is_empty() {
        eprintln!(
            "\nREGRESSION: {} baseline item(s) no longer match:",
            regressed.len()
        );
        for k in &regressed {
            eprintln!("  - {k}");
        }
        std::process::exit(1);
    }
    Ok(())
}

pub(crate) fn dump(bin: &Path, appdata: &Path, out: &Path) -> Result<()> {
    let output = Command::new(bin)
        .arg("-dump-configs")
        .arg(out)
        .arg("-appdata")
        .arg(appdata)
        // The Qt reference must run without a display.
        .env("QT_QPA_PLATFORM", "offscreen")
        .output()
        .with_context(|| format!("spawn {}", bin.display()))?;
    ensure!(
        output.status.success(),
        "{} exited with {}:\n{}",
        bin.display(),
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}
