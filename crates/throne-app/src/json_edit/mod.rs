//! 1.4.5's JSON editor (`JsonEdit`: JsonTree, JsonSchemaValidator, SchemaStore, JsonCodeEdit, JsonIssueList,
//! JsonEditorDialog) without its widgets: the tolerant parser with positions, the schema checks with 1.4.5's
//! messages, the bundled sing-box schema, the problems list's lines, the status text, Format, the typing aids
//! (`handleAutoEdit`), the raw route's outbound completion, and two additions the Slint editor uses in place of
//! Qt's richer widget: an outline of the document and completion of keys and values from the schema.
//! The window's side is `controller::json_edit_gui`.

pub mod complete;
pub mod edit;
pub mod openvpn;
pub mod outline;
pub mod schema;
pub mod store;
pub mod tree;

pub use schema::SchemaValidator;
pub use tree::{Node, ParseResult, Span, ValueType, line_column, parse};

use crate::i18n::tr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warning,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Issue {
    pub severity: Severity,
    pub message: String,
    /// A JSON pointer to the value ("/rules/0/outbound").
    pub pointer: String,
    pub span: Span,
    /// A union rejected the value outright: the wrong variant, not a bad field.
    pub variant_mismatch: bool,
}

impl Issue {
    pub fn new(
        severity: Severity,
        message: impl Into<String>,
        pointer: impl Into<String>,
        span: Span,
    ) -> Self {
        Self {
            severity,
            message: message.into(),
            pointer: pointer.into(),
            span,
            variant_mismatch: false,
        }
    }
}

/// `JsonEdit::Validator`: the type checks injected into the editor; without one only the syntax is checked.
pub trait Validator {
    fn validate(&self, root: &Node) -> Vec<Issue>;
    /// The schema behind the checks, which completion reads.
    fn schema(&self) -> Option<&SchemaValidator> {
        None
    }
}

/// `QString::arg` with several arguments: `%1`, `%2`… replaced in one pass, so an argument holding "%2" stays.
pub fn arg(template: &str, args: &[&str]) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(i) = rest.find('%') {
        out.push_str(&rest[..i]);
        let after = &rest[i + 1..];
        let digits = after.bytes().take_while(u8::is_ascii_digit).count();
        match after[..digits].parse::<usize>() {
            Ok(n) if n >= 1 && n <= args.len() => {
                out.push_str(args[n - 1]);
                rest = &after[digits..];
            }
            _ => {
                out.push('%');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// `QString::number(x, 'g', precision)`: `precision` significant digits, trailing zeros dropped, the exponent
/// written with a sign and at least two digits ("1.23457e+06").
pub fn fmt_g(x: f64, precision: usize) -> String {
    if x.is_nan() {
        return "nan".into();
    }
    if x.is_infinite() {
        return if x < 0.0 { "-inf" } else { "inf" }.into();
    }
    if x == 0.0 {
        return "0".into();
    }
    let p = precision.max(1);
    let sci = format!("{:.*e}", p - 1, x);
    let (mantissa, exp) = sci.split_once('e').unwrap_or((&sci, "0"));
    let exp: i32 = exp.parse().unwrap_or(0);
    let trim = |s: &str| -> String {
        if s.contains('.') {
            s.trim_end_matches('0').trim_end_matches('.').to_owned()
        } else {
            s.to_owned()
        }
    };
    if exp < -4 || exp >= p as i32 {
        let sign = if exp < 0 { '-' } else { '+' };
        format!("{}e{sign}{:02}", trim(mantissa), exp.abs())
    } else {
        let decimals = (p as i32 - 1 - exp).max(0) as usize;
        trim(&format!("{x:.decimals$}"))
    }
}

/// `JsonCodeEdit::revalidate`: nothing for an empty text, the syntax error, or the validator's issues.
pub fn check(text: &str, validator: Option<&dyn Validator>) -> (Vec<Issue>, Option<ParseResult>) {
    if text.trim().is_empty() {
        return (Vec::new(), None);
    }
    let parsed = parse(text);
    if !parsed.ok {
        let issue = Issue::new(Severity::Error, parsed.error.clone(), "", parsed.error_span);
        return (vec![issue], Some(parsed));
    }
    let issues = validator
        .map(|v| v.validate(&parsed.root))
        .unwrap_or_default();
    (issues, Some(parsed))
}

pub fn has_errors(issues: &[Issue]) -> bool {
    issues.iter().any(|i| i.severity == Severity::Error)
}

/// `JsonCodeEdit::statusText`.
pub fn status_text(text: &str, issues: &[Issue]) -> String {
    if text.trim().is_empty() {
        return tr("Empty");
    }
    let errors = issues
        .iter()
        .filter(|i| i.severity == Severity::Error)
        .count();
    if errors > 0 {
        return tr("%n problem(s)").replace("%n", &errors.to_string());
    }
    if !issues.is_empty() {
        return tr("%n warning(s)").replace("%n", &issues.len().to_string());
    }
    tr("Valid JSON")
}

/// `JsonIssueList::refresh`'s line: "Line 3: Unknown field "x"".
pub fn problem_line(text: &str, issue: &Issue) -> String {
    let (line, _) = line_column(text, issue.span.offset);
    arg(&tr("Line %1: %2"), &[&line.to_string(), &issue.message])
}

/// `formatDocument`: Qt's own parser and its indented output; `None` while the text does not parse.
pub fn format_document(text: &str) -> Option<String> {
    let value = throne_model::qtjson::parse(text).ok()?;
    Some(throne_model::qtjson::indented(&value))
}

/// What OK takes (`JsonEditorDialog::OpenEditor`): the object, or why the editor stays open.
#[derive(Debug, Clone, PartialEq)]
pub enum Accepted {
    /// The document was cleared.
    Empty,
    Object(serde_json::Map<String, serde_json::Value>),
    /// "Invalid JSON" and Qt's error, or "The document must be a JSON object.".
    Invalid(String),
}

pub fn accept(text: &str) -> Accepted {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Accepted::Empty;
    }
    match throne_model::qtjson::parse(trimmed) {
        Ok(serde_json::Value::Object(o)) => Accepted::Object(o),
        Ok(_) => Accepted::Invalid(tr("The document must be a JSON object.")),
        Err(e) => Accepted::Invalid(e.message),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qt_arg_and_numbers() {
        assert_eq!(
            arg("Expected %1, got %2", &["%2", "x"]),
            "Expected %2, got x"
        );
        assert_eq!(arg("100% %1", &["a"]), "100% a");
        assert_eq!(fmt_g(1234567.0, 6), "1.23457e+06");
        assert_eq!(fmt_g(65535.0, 16), "65535");
        assert_eq!(fmt_g(0.5, 6), "0.5");
        assert_eq!(fmt_g(1e-5, 6), "1e-05");
        assert_eq!(fmt_g(-2.0, 6), "-2");
        assert_eq!(fmt_g(9.223372036854776e18, 16), "9.223372036854776e+18");
        assert_eq!(fmt_g(4294967295.0, 16), "4294967295");
    }

    #[test]
    fn status_and_lines() {
        let text = "{\n  \"a\": 1,\n}";
        let (issues, _) = check(text, None);
        assert_eq!(status_text(text, &issues), "1 problem(s)");
        assert_eq!(problem_line(text, &issues[0]), "Line 2: Trailing comma");
        assert_eq!(status_text(" ", &[]), "Empty");
        assert_eq!(status_text("{}", &[]), "Valid JSON");
        let w = Issue::new(Severity::Warning, "w", "", Span::default());
        assert_eq!(status_text("{}", &[w.clone(), w]), "2 warning(s)");
    }

    #[test]
    fn format_and_accept() {
        assert_eq!(
            format_document("{\"b\":1,\"a\":[true]}").as_deref(),
            Some("{\n    \"a\": [\n        true\n    ],\n    \"b\": 1\n}\n")
        );
        assert_eq!(format_document("{"), None);
        assert_eq!(accept("  "), Accepted::Empty);
        assert_eq!(
            accept("[1]"),
            Accepted::Invalid("The document must be a JSON object.".into())
        );
        assert_eq!(
            accept("{\"a\": x}"),
            Accepted::Invalid("illegal number".into())
        );
        assert!(matches!(accept("{\"a\": 1}"), Accepted::Object(_)));
    }
}
