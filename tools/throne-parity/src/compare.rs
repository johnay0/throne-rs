//! Classifies every dumped file of the candidate against the reference.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

use anyhow::{Context, Result};
use serde_json::Value;

/// Prefix the candidate uses for features it does not have (`throne-app/src/dump.rs`).
const NOT_PORTED: &str = "throne-rs: not ported yet:";

#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    /// Same document.
    Match,
    /// Both refuse to build; the messages may differ.
    BothError {
        reference: String,
        candidate: String,
    },
    /// The candidate has not ported this yet.
    Gap(String),
    /// Both built something different.
    Mismatch(Vec<String>),
    /// The candidate failed (not a declared gap) where the reference built.
    CandidateError(String),
    /// The candidate built something the reference refuses.
    ReferenceError(String),
    /// The reference has this item and the candidate does not list it at all.
    Missing,
}

impl Outcome {
    pub fn is_match(&self) -> bool {
        matches!(self, Outcome::Match | Outcome::BothError { .. })
    }

    fn label(&self) -> &'static str {
        match self {
            Outcome::Match => "match",
            Outcome::BothError { .. } => "both error",
            Outcome::Gap(_) => "gap",
            Outcome::Mismatch(_) => "mismatch",
            Outcome::CandidateError(_) => "candidate error",
            Outcome::ReferenceError(_) => "reference error",
            Outcome::Missing => "missing",
        }
    }
}

#[derive(Debug)]
pub struct Item {
    /// Stable key, e.g. `profile-3.json` or `manifest:profile-3`.
    pub key: String,
    pub outcome: Outcome,
}

#[derive(Debug)]
pub struct Report {
    pub fixture: String,
    pub items: Vec<Item>,
}

pub fn compare_dumps(fixture: &str, reference: &Path, candidate: &Path) -> Result<Report> {
    let rm = read(&reference.join("manifest.json"))?;
    let cm = read(&candidate.join("manifest.json"))?;
    let mut items = Vec::new();

    let by_id = |m: &Value, list: &str| -> BTreeMap<i64, Value> {
        m.get(list)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|e| Some((e.get("id")?.as_i64()?, e.clone())))
            .collect()
    };
    let (rp, cp) = (by_id(&rm, "profiles"), by_id(&cm, "profiles"));
    for (id, r) in &rp {
        let Some(c) = cp.get(id) else {
            items.push(Item {
                key: format!("manifest:profile-{id}"),
                outcome: Outcome::Missing,
            });
            continue;
        };
        // Identity fields: the name shown, type and group must agree.
        let mut diffs = Vec::new();
        for field in ["name", "type", "group"] {
            if r.get(field) != c.get(field) {
                diffs.push(format!(
                    "{field}: reference {} candidate {}",
                    show(r.get(field)),
                    show(c.get(field))
                ));
            }
        }
        let outcome = if diffs.is_empty() {
            Outcome::Match
        } else {
            Outcome::Mismatch(diffs)
        };
        items.push(Item {
            key: format!("manifest:profile-{id}"),
            outcome,
        });
        for kind in ["config", "tun", "test"] {
            items.push(compare_entry(
                reference,
                candidate,
                r.get(kind),
                c.get(kind),
            )?);
        }
    }
    for id in cp.keys().filter(|id| !rp.contains_key(id)) {
        items.push(Item {
            key: format!("manifest:profile-{id}"),
            outcome: Outcome::ReferenceError("only the candidate lists this profile".into()),
        });
    }

    let (rr, cr) = (by_id(&rm, "routes"), by_id(&cm, "routes"));
    for (id, r) in &rr {
        match cr.get(id) {
            Some(c) => items.push(compare_entry(reference, candidate, Some(r), Some(c))?),
            None => items.push(Item {
                key: format!("route-{id}.json"),
                outcome: Outcome::Gap("routing profiles".into()),
            }),
        }
    }
    Ok(Report {
        fixture: fixture.to_owned(),
        items,
    })
}

fn compare_entry(
    reference: &Path,
    candidate: &Path,
    r: Option<&Value>,
    c: Option<&Value>,
) -> Result<Item> {
    let file = |e: Option<&Value>| {
        e.and_then(|e| e.get("file"))
            .and_then(Value::as_str)
            .map(str::to_owned)
    };
    // An entry may carry an error instead of a file (a route with no profile to build it with).
    let load = |dir: &Path, e: Option<&Value>| -> Result<Option<Value>> {
        match (file(e), e.and_then(|e| e.get("error"))) {
            (Some(name), _) => read(&dir.join(name)).map(Some),
            (None, Some(error)) => Ok(Some(serde_json::json!({ "error": error }))),
            (None, None) => Ok(None),
        }
    };
    let key = file(r)
        .or_else(|| {
            r.and_then(|r| r.get("id"))
                .map(|id| format!("route-{id}.json"))
        })
        .unwrap_or_else(|| "unknown".into());
    let Some(rd) = load(reference, r)? else {
        return Ok(Item {
            key,
            outcome: Outcome::ReferenceError("reference entry without a file".into()),
        });
    };
    let Some(cd) = load(candidate, c)? else {
        return Ok(Item {
            key,
            outcome: Outcome::Missing,
        });
    };
    let err = |d: &Value| d.get("error").and_then(Value::as_str).map(str::to_owned);
    let outcome = match (err(&rd), err(&cd)) {
        // Refusing because the feature is missing is a gap, even where Throne refuses too.
        (_, Some(e)) if e.starts_with(NOT_PORTED) => {
            Outcome::Gap(e.trim_start_matches(NOT_PORTED).trim().to_owned())
        }
        (Some(reference), Some(candidate)) => Outcome::BothError {
            reference,
            candidate,
        },
        (None, Some(e)) if e.starts_with(NOT_PORTED) => {
            Outcome::Gap(e.trim_start_matches(NOT_PORTED).trim().to_owned())
        }
        (None, Some(e)) => Outcome::CandidateError(e),
        (Some(e), None) => Outcome::ReferenceError(e),
        (None, None) => {
            let mut diffs = Vec::new();
            diff("", &rd, &cd, &mut diffs);
            if diffs.is_empty() {
                Outcome::Match
            } else {
                Outcome::Mismatch(diffs)
            }
        }
    };
    Ok(Item { key, outcome })
}

/// Structural diff; object key order is irrelevant, array order is significant.
pub fn diff(path: &str, r: &Value, c: &Value, out: &mut Vec<String>) {
    match (r, c) {
        (Value::Object(a), Value::Object(b)) => {
            for (k, av) in a {
                let p = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                match b.get(k) {
                    Some(bv) => diff(&p, av, bv, out),
                    None => out.push(format!(
                        "{p}: missing in candidate (reference {})",
                        show(Some(av))
                    )),
                }
            }
            for (k, bv) in b {
                if !a.contains_key(k) {
                    let p = if path.is_empty() {
                        k.clone()
                    } else {
                        format!("{path}.{k}")
                    };
                    out.push(format!("{p}: extra in candidate ({})", show(Some(bv))));
                }
            }
        }
        (Value::Array(a), Value::Array(b)) => {
            for i in 0..a.len().max(b.len()) {
                let p = format!("{path}[{i}]");
                match (a.get(i), b.get(i)) {
                    (Some(x), Some(y)) => diff(&p, x, y, out),
                    (Some(x), None) => out.push(format!(
                        "{p}: missing in candidate (reference {})",
                        show(Some(x))
                    )),
                    (None, Some(y)) => {
                        out.push(format!("{p}: extra in candidate ({})", show(Some(y))))
                    }
                    (None, None) => {}
                }
            }
        }
        (Value::Number(a), Value::Number(b)) if a.as_f64() == b.as_f64() => {}
        _ if r == c => {}
        _ => out.push(format!(
            "{}: reference {} candidate {}",
            if path.is_empty() { "<root>" } else { path },
            show(Some(r)),
            show(Some(c))
        )),
    }
}

fn show(v: Option<&Value>) -> String {
    let s = v.map_or_else(|| "absent".to_owned(), Value::to_string);
    if s.chars().count() > 120 {
        format!("{}…", s.chars().take(120).collect::<String>())
    } else {
        s
    }
}

fn read(path: &Path) -> Result<Value> {
    let text = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let mut doc =
        serde_json::from_str(&text).with_context(|| format!("parse {}", path.display()))?;
    mask_bridge_rule_inbounds(&mut doc);
    Ok(doc)
}

/// 1.4.5 masks a test box's `bridge-<port>` inbound tag but not the route rule naming it, whose port is
/// random on every build; both sides get the placeholder its inbound gets.
fn mask_bridge_rule_inbounds(v: &mut Value) {
    match v {
        Value::Object(o) => {
            for (key, item) in o.iter_mut() {
                if key == "inbound"
                    && let Some(port) = item.as_str().and_then(|s| s.strip_prefix("bridge-"))
                    && !port.is_empty()
                    && port.bytes().all(|c| c.is_ascii_digit())
                {
                    *item = "bridge-<port>".into();
                } else {
                    mask_bridge_rule_inbounds(item);
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(mask_bridge_rule_inbounds),
        _ => {}
    }
}

impl Report {
    fn counts(&self) -> BTreeMap<&'static str, usize> {
        let mut m = BTreeMap::new();
        for i in &self.items {
            *m.entry(i.outcome.label()).or_insert(0) += 1;
        }
        m
    }

    pub fn summary_table(reports: &[Report]) -> String {
        let cols = [
            "match",
            "both error",
            "mismatch",
            "gap",
            "candidate error",
            "reference error",
            "missing",
        ];
        let mut s = format!(
            "| fixture | {} |\n|---|{}\n",
            cols.join(" | "),
            "---|".repeat(cols.len())
        );
        let mut totals = vec![0; cols.len()];
        for r in reports {
            let c = r.counts();
            let cells: Vec<String> = cols
                .iter()
                .enumerate()
                .map(|(i, k)| {
                    let n = c.get(k).copied().unwrap_or(0);
                    totals[i] += n;
                    n.to_string()
                })
                .collect();
            let _ = writeln!(s, "| {} | {} |", r.fixture, cells.join(" | "));
        }
        let _ = writeln!(
            s,
            "| **total** | {} |",
            totals
                .iter()
                .map(|n| format!("**{n}**"))
                .collect::<Vec<_>>()
                .join(" | ")
        );
        s
    }

    /// Per-fixture details, showing at most `max_diffs` paths per mismatching file.
    pub fn markdown(&self, max_diffs: usize) -> String {
        let mut s = format!("\n## {}\n\n", self.fixture);
        for item in &self.items {
            match &item.outcome {
                Outcome::Match => {}
                Outcome::BothError {
                    reference,
                    candidate,
                } => {
                    let _ = writeln!(
                        s,
                        "- `{}` both error — reference: {reference} / candidate: {candidate}",
                        item.key
                    );
                }
                Outcome::Gap(what) => {
                    let _ = writeln!(s, "- `{}` gap: {what}", item.key);
                }
                Outcome::CandidateError(e) | Outcome::ReferenceError(e) => {
                    let _ = writeln!(s, "- `{}` {}: {e}", item.key, item.outcome.label());
                }
                Outcome::Missing => {
                    let _ = writeln!(s, "- `{}` missing from the candidate", item.key);
                }
                Outcome::Mismatch(diffs) => {
                    let _ = writeln!(
                        s,
                        "- `{}` mismatch ({} difference(s)):",
                        item.key,
                        diffs.len()
                    );
                    for d in diffs.iter().take(max_diffs) {
                        let _ = writeln!(s, "  - `{d}`");
                    }
                    if diffs.len() > max_diffs {
                        let _ = writeln!(s, "  - … {} more", diffs.len() - max_diffs);
                    }
                }
            }
        }
        let matched = self.items.iter().filter(|i| i.outcome.is_match()).count();
        let _ = writeln!(s, "\n{matched}/{} items match.", self.items.len());
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn diff_reports_paths_and_ignores_key_order() {
        let mut out = Vec::new();
        diff(
            "",
            &json!({"a": 1, "b": [1, {"c": "x"}]}),
            &json!({"b": [1, {"c": "x"}], "a": 1.0}),
            &mut out,
        );
        assert!(out.is_empty(), "{out:?}");
        diff(
            "",
            &json!({"a": 1, "b": [1, {"c": "x"}], "gone": true}),
            &json!({"a": 2, "b": [1, {"c": "y"}, 3], "new": 1}),
            &mut out,
        );
        assert_eq!(
            out,
            [
                "a: reference 1 candidate 2",
                "b[1].c: reference \"x\" candidate \"y\"",
                "b[2]: extra in candidate (3)",
                "gone: missing in candidate (reference true)",
                "new: extra in candidate (1)",
            ]
        );
    }
}
