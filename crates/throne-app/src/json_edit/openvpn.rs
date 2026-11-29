//! OpenVPN Advanced's checks in the editor (`edit_openvpn.cpp`'s `AdvancedValidator`, `issueSpan`,
//! `advancedShapeProblems`, `keysText` as the placeholder): unknown keys and wrong types where they are, then
//! `Validate`'s problems for the profile with these options applied, at the option they concern.

use serde_json::{Map, Value};
use throne_model::vpn::editor as ed;

use super::tree::{Node, Span, ValueType};
use super::{Issue, Severity, Validator, arg, line_column};
use crate::i18n::tr;

/// The profile as the form holds it (`withInput()`), which the options are applied to.
pub struct AdvancedValidator {
    pub bean: Map<String, Value>,
}

/// The node and the key span a "/a/0/b" pointer leads to, as deep as it goes.
fn walk<'a>(root: &'a Node, pointer: &str) -> (&'a Node, Option<Span>) {
    let mut node = root;
    let mut key = None;
    let rest = pointer.strip_prefix('/').unwrap_or(pointer);
    if rest.is_empty() {
        return (node, None);
    }
    for seg in rest.split('/') {
        match node.kind {
            ValueType::Object => match node.index_of_key(seg) {
                Some(i) => {
                    key = Some(node.key_spans[i]);
                    node = &node.members[i];
                }
                None => break,
            },
            ValueType::Array => {
                match seg.parse::<usize>().ok().and_then(|i| node.elements.get(i)) {
                    Some(e) => {
                        key = None;
                        node = e;
                    }
                    None => break,
                }
            }
            _ => break,
        }
    }
    (node, key)
}

/// `shapeIssues`: unknown keys (at the key) and values of the wrong type (at the value).
pub fn shape_issues(root: &Node) -> Vec<Issue> {
    let mut out: Vec<Issue> = ed::shape_issues(&root.to_json())
        .into_iter()
        .map(|line| {
            let (pointer, message) = line.split_once(": ").unwrap_or(("", &line));
            let pointer = if pointer == "/" { "" } else { pointer };
            let (node, key) = walk(root, pointer);
            let at_key = message.starts_with("Unknown field") || message.starts_with("Set \"");
            let span = match key {
                Some(k) if at_key => k,
                _ => node.span,
            };
            Issue::new(Severity::Error, message, pointer, span)
        })
        .collect();
    out.sort_by_key(|i| i.span.offset);
    out
}

/// `issueSpan`: where a `Validate` field ("servers[1].server") sits; `item` picks the list entry concerned.
pub fn issue_span(root: &Node, field: &str, item: &str) -> Span {
    // An issue about an option left out points at the option that needs it.
    const ANCHORS: [(&str, &str); 4] = [
        ("static_key", "mode"),
        ("address", "mode"),
        ("cipher", "mode"),
        ("mss_fix", "mss_fix_mode"),
    ];
    let mut node = root;
    let mut key: Option<Span> = None;
    for segment in field.split('.') {
        let bracket = segment.find('[');
        let name = &segment[..bracket.unwrap_or(segment.len())];
        let index = if node.kind == ValueType::Object {
            node.index_of_key(name)
        } else {
            None
        };
        let Some(index) = index else {
            if std::ptr::eq(node, root)
                && let Some((_, anchor)) = ANCHORS.iter().find(|(f, _)| *f == field)
            {
                return issue_span(root, anchor, "");
            }
            return key.unwrap_or(Span::new(node.span.offset, 1));
        };
        key = Some(node.key_spans[index]);
        node = &node.members[index];
        if let Some(b) = bracket {
            let inner = segment
                .get(b + 1..segment.len().saturating_sub(1))
                .unwrap_or_default();
            let element = inner.parse::<usize>().unwrap_or(0);
            if node.kind != ValueType::Array || element >= node.elements.len() {
                return key.unwrap_or(Span::new(node.span.offset, 1));
            }
            key = None;
            node = &node.elements[element];
        }
    }
    if node.kind == ValueType::Array
        && !item.is_empty()
        && let Some(e) = node
            .elements
            .iter()
            .find(|e| e.kind == ValueType::String && e.string == item)
    {
        return e.span;
    }
    if node.kind != ValueType::Array && node.kind != ValueType::Object {
        return node.span;
    }
    key.unwrap_or(Span::new(node.span.offset, 1))
}

impl Validator for AdvancedValidator {
    fn validate(&self, root: &Node) -> Vec<Issue> {
        let mut issues = shape_issues(root);
        if root.kind != ValueType::Object {
            return issues;
        }
        let mut bean = self.bean.clone();
        if let Value::Object(advanced) = root.to_json() {
            ed::apply_advanced(&mut bean, &advanced);
        }
        for issue in ed::advanced_issues(&bean, true) {
            let pointer = format!(
                "/{}",
                issue
                    .field
                    .replace('[', ".")
                    .replace(']', "")
                    .replace('.', "/")
            );
            let severity = match issue.severity {
                throne_model::diag::Severity::Error => Severity::Error,
                throne_model::diag::Severity::Warning => Severity::Warning,
            };
            let span = issue_span(root, &issue.field, &issue.value);
            issues.push(Issue::new(severity, issue.message, pointer, span));
        }
        issues
    }
}

/// `advancedShapeProblems`: what keeps the dialog open on OK ("Line 3: Unknown field "x"").
pub fn shape_problems(text: &str) -> Vec<String> {
    let parsed = super::parse(text);
    if !parsed.ok {
        return Vec::new();
    }
    shape_issues(&parsed.root)
        .iter()
        .map(|i| {
            let (line, _) = line_column(text, i.span.offset);
            arg(&tr("Line %1: %2"), &[&line.to_string(), &i.message])
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::super::parse;
    use super::*;

    #[test]
    fn shape_at_keys_and_values() {
        let text = "{\n  \"mode\": 1,\n  \"server\": \"x\",\n  \"bogus\": true\n}";
        let r = parse(text);
        let issues = shape_issues(&r.root);
        let shown: Vec<(&str, usize)> = issues
            .iter()
            .map(|i| (i.message.as_str(), line_column(text, i.span.offset).0))
            .collect();
        assert_eq!(
            shown,
            [
                ("Expected string, got number", 2),
                ("Set \"server\" on the profile page.", 3),
                ("Unknown field \"bogus\"", 4),
            ]
        );
        assert_eq!(
            issues[1].span,
            Span::new(text.find("\"server\"").unwrap(), 8)
        );
        assert_eq!(
            shape_problems(text),
            [
                "Line 2: Expected string, got number",
                "Line 3: Set \"server\" on the profile page.",
                "Line 4: Unknown field \"bogus\"",
            ]
        );
    }

    #[test]
    fn spans_of_validate_fields() {
        let text = r#"{"servers": [{"server": "a"}, {"server": ""}], "mode": "p2p", "routes": ["x", "y"]}"#;
        let r = parse(text);
        let at = |f: &str, item: &str| {
            let s = issue_span(&r.root, f, item);
            &text[s.offset..s.offset + s.length.max(1)]
        };
        assert_eq!(at("servers[1].server", ""), "\"\"");
        assert_eq!(at("servers[5].server", ""), "\"servers\"");
        assert_eq!(at("static_key", ""), "\"p2p\"");
        assert_eq!(at("routes", "y"), "\"y\"");
        assert_eq!(at("routes", ""), "\"routes\"");
        assert_eq!(at("nothing", ""), "{");
    }
}
