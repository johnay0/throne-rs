//! `Subscription::ParseReport` and `ImportReport` (`src/configs/sub/ImportReport.cpp`): per-item reports
//! grouped by (severity, field, message) with counts and up to three example sources.

use super::{Issue, Severity};

/// One parsed item that was refused or carries issues. `source` never holds the raw link.
#[derive(Debug, Clone, Default)]
pub struct ParseReport {
    pub source: String,
    pub imported: bool,
    pub issues: Vec<Issue>,
    /// About the whole document, not one profile: counted neither as failed nor as warned.
    pub document: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    pub severity: Severity,
    pub field: String,
    pub message: String,
    pub count: usize,
    pub examples: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ImportReport {
    pub imported: usize,
    pub failed: usize,
    pub warned: usize,
    pub fatal: Vec<String>,
    groups: Vec<Line>,
}

const EXAMPLES: usize = 3;
const VALUE_CHARS: usize = 64;

fn elide(text: &str) -> String {
    if text.chars().count() > VALUE_CHARS {
        text.chars().take(VALUE_CHARS).collect::<String>() + "\u{2026}"
    } else {
        text.to_owned()
    }
}

impl ImportReport {
    /// `ImportReport::add`.
    pub fn add(&mut self, report: &ParseReport) {
        if !report.document {
            if !report.imported {
                self.failed += 1;
            } else if !report.issues.is_empty() {
                self.warned += 1;
            }
        }
        for issue in &report.issues {
            if report.document && issue.is_error() {
                let text = issue.line();
                self.add_fatal(&if report.source.is_empty() {
                    text
                } else {
                    format!("{}: {text}", report.source)
                });
                continue;
            }
            let index = match self.groups.iter().position(|g| {
                g.severity == issue.severity && g.field == issue.field && g.message == issue.message
            }) {
                Some(i) => i,
                None => {
                    self.groups.push(Line {
                        severity: issue.severity,
                        field: issue.field.clone(),
                        message: issue.message.clone(),
                        count: 0,
                        examples: Vec::new(),
                    });
                    self.groups.len() - 1
                }
            };
            let group = &mut self.groups[index];
            group.count += 1;
            if group.examples.len() >= EXAMPLES {
                continue;
            }
            let mut example = report.source.clone();
            if !issue.value.is_empty() {
                let value = format!("\"{}\"", elide(&issue.value));
                example = if example.is_empty() {
                    value
                } else {
                    format!("{example} ({value})")
                };
            }
            if !example.is_empty() && !group.examples.contains(&example) {
                group.examples.push(example);
            }
        }
    }

    pub fn add_fatal(&mut self, reason: &str) {
        let text = reason.trim();
        if !text.is_empty() && !self.fatal.iter().any(|f| f == text) {
            self.fatal.push(text.to_owned());
        }
    }

    /// `hasProblems`.
    pub fn has_problems(&self) -> bool {
        self.failed > 0 || self.warned > 0 || !self.fatal.is_empty() || !self.groups.is_empty()
    }

    /// The grouped issues, errors first.
    pub fn lines(&self) -> Vec<Line> {
        let mut out: Vec<Line> = self
            .groups
            .iter()
            .filter(|g| g.severity == Severity::Error)
            .cloned()
            .collect();
        out.extend(
            self.groups
                .iter()
                .filter(|g| g.severity == Severity::Warning)
                .cloned(),
        );
        out
    }

    /// "Imported 12 profile(s). 3 could not be imported. 5 imported with warnings." then one fatal reason per line.
    pub fn summary(&self) -> String {
        let mut text = format!("Imported {} profile(s).", self.imported);
        if self.failed > 0 {
            text += &format!(" {} could not be imported.", self.failed);
        }
        if self.warned > 0 {
            text += &format!(" {} imported with warnings.", self.warned);
        }
        for reason in &self.fatal {
            text += &format!("\n{reason}");
        }
        text
    }

    /// `details(maxLines)`: "[error] field: message (2×, e.g. a, b)".
    pub fn details(&self, max_lines: usize) -> String {
        let mut rendered = Vec::new();
        for g in self.lines() {
            if rendered.len() >= max_lines {
                break;
            }
            let mut text = if g.field.is_empty() {
                g.message.clone()
            } else {
                format!("{}: {}", g.field, g.message)
            };
            let examples = g.examples.join(", ");
            if g.count > 1 && !g.examples.is_empty() {
                text = format!("{text} ({}\u{d7}, e.g. {examples})", g.count);
            } else if g.count > 1 {
                text = format!("{text} ({}\u{d7})", g.count);
            } else if !g.examples.is_empty() {
                text = format!("{text} ({examples})");
            }
            let tag = if g.severity == Severity::Error {
                "[error]"
            } else {
                "[warning]"
            };
            rendered.push(format!("{tag} {text}"));
        }
        let more = self.groups.len().saturating_sub(rendered.len());
        if more > 0 {
            rendered.push(format!("\u{2026}and {more} more"));
        }
        rendered.join("\n")
    }

    /// The `issues` array of `importJson`.
    pub fn issues_json(&self) -> serde_json::Value {
        self.lines()
            .into_iter()
            .map(|l| {
                serde_json::json!({
                    "severity": if l.severity == Severity::Error { "error" } else { "warning" },
                    "field": l.field,
                    "message": l.message,
                    "count": l.count,
                    "examples": l.examples,
                })
            })
            .collect()
    }
}
