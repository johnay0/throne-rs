//! The editor's outline (an addition: 1.4.5's editor has none): one row per key and array entry, indented by
//! depth, each with a short summary and where it starts, so a click puts the cursor there.

use super::fmt_g;
use super::tree::{Node, ValueType};
use super::{Issue, Severity};

/// Rows past this are left out of large documents.
const MAX_ROWS: usize = 1500;
const MAX_DEPTH: usize = 8;
const MAX_TEXT: usize = 40;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub depth: usize,
    pub label: String,
    pub detail: String,
    /// Where a click jumps: the key, or the array entry.
    pub offset: usize,
    /// 0 none, 1 a warning, 2 an error inside.
    pub problem: u8,
}

fn clip(s: &str) -> String {
    if s.chars().count() <= MAX_TEXT {
        return s.to_owned();
    }
    let mut out: String = s.chars().take(MAX_TEXT - 1).collect();
    out.push('…');
    out
}

/// A name an entry of a list goes by: its tag, name, type or action, as sing-box lists use them.
fn hint(node: &Node) -> Option<String> {
    ["tag", "name", "type", "action"].iter().find_map(|k| {
        node.member(k)
            .filter(|v| v.kind == ValueType::String && !v.string.is_empty())
            .map(|v| clip(&v.string))
    })
}

pub fn summary(node: &Node) -> String {
    match node.kind {
        ValueType::Object => {
            let n = node.keys.len();
            match hint(node) {
                Some(h) => format!("{{{n}}} {h}"),
                None => format!("{{{n}}}"),
            }
        }
        ValueType::Array => format!("[{}]", node.elements.len()),
        ValueType::String => format!("\"{}\"", clip(&node.string)),
        ValueType::Number => fmt_g(node.number, 16),
        ValueType::Bool => node.boolean.to_string(),
        ValueType::Null => "null".into(),
    }
}

fn problem_in(issues: &[Issue], start: usize, end: usize) -> u8 {
    let mut worst = 0;
    for i in issues {
        if i.span.offset >= start && i.span.offset < end.max(start + 1) {
            worst = worst.max(if i.severity == Severity::Error { 2 } else { 1 });
        }
    }
    worst
}

fn walk(node: &Node, depth: usize, issues: &[Issue], out: &mut Vec<Row>) {
    if depth >= MAX_DEPTH {
        return;
    }
    let push = |label: String, child: &Node, start: usize, out: &mut Vec<Row>| -> bool {
        if out.len() >= MAX_ROWS {
            return false;
        }
        let end = child.span.offset + child.span.length;
        out.push(Row {
            depth,
            label,
            detail: summary(child),
            offset: start,
            problem: problem_in(issues, start, end),
        });
        walk(child, depth + 1, issues, out);
        true
    };
    match node.kind {
        ValueType::Object => {
            for ((key, span), child) in node.keys.iter().zip(&node.key_spans).zip(&node.members) {
                if !push(clip(key), child, span.offset, out) {
                    return;
                }
            }
        }
        ValueType::Array => {
            for (i, child) in node.elements.iter().enumerate() {
                if !push(format!("[{i}]"), child, child.span.offset, out) {
                    return;
                }
            }
        }
        _ => {}
    }
}

/// The outline of a parsed document: the root's members (or entries) at depth 0.
pub fn rows(root: &Node, issues: &[Issue]) -> Vec<Row> {
    let mut out = Vec::new();
    walk(root, 0, issues, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::super::{Span, parse};
    use super::*;

    #[test]
    fn rows_with_summaries() {
        let r = parse(
            r#"{"outbounds": [{"type": "socks", "tag": "proxy"}, 5], "log": {"level": "info"}}"#,
        );
        let issues = vec![Issue::new(Severity::Error, "x", "", Span::new(50, 1))];
        let rows = rows(&r.root, &issues);
        let shown: Vec<(usize, &str, &str, u8)> = rows
            .iter()
            .map(|r| (r.depth, r.label.as_str(), r.detail.as_str(), r.problem))
            .collect();
        assert_eq!(
            shown,
            vec![
                (0, "outbounds", "[2]", 2),
                (1, "[0]", "{2} proxy", 0),
                (2, "type", "\"socks\"", 0),
                (2, "tag", "\"proxy\"", 0),
                (1, "[1]", "5", 2),
                (0, "log", "{1}", 0),
                (1, "level", "\"info\"", 0),
            ]
        );
        assert_eq!(rows[0].offset, 1);
    }
}
