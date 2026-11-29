//! Import diagnostics: 1.4.5's `Validation::Issue` lists (`include/global/Validation.hpp`) and the opt-in
//! `Configs::ParseDiag` scope (`src/configs/ParseDiagnostics.cpp`) the parsers report into.
//!
//! A parser reports through [`warn`], [`error`] and [`accept_optional`]; the innermost live [`Scope`] on the
//! thread collects them. Without a scope (loads, clones, config generation) every call is a no-op, as in 1.4.5.
//! `Validate` ([`validate`]) reports its issues into the scope too, after the parser's, so a caller that keeps
//! the [`Scope::validate_start`] mark can tell parse issues from model issues.

pub mod config;
pub(crate) mod parse;
pub(crate) mod parse_ext;
pub mod report;
pub(crate) mod rules;
pub mod validate;
pub(crate) mod validate_ext;

use std::cell::RefCell;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warning,
}

/// `Validation::Issue`: `value` is shown next to the message and never holds a secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issue {
    pub severity: Severity,
    pub field: String,
    pub message: String,
    pub value: String,
}

impl Issue {
    pub fn new(severity: Severity, field: &str, message: impl Into<String>, value: &str) -> Self {
        Self {
            severity,
            field: field.to_owned(),
            message: message.into(),
            value: value.to_owned(),
        }
    }

    pub fn error(field: &str, message: impl Into<String>) -> Self {
        Self::new(Severity::Error, field, message, "")
    }

    pub fn warning(field: &str, message: impl Into<String>) -> Self {
        Self::new(Severity::Warning, field, message, "")
    }

    pub fn is_error(&self) -> bool {
        self.severity == Severity::Error
    }

    /// `profileServiceIssueLine`: "field: message", or the message alone.
    pub fn line(&self) -> String {
        if self.field.is_empty() {
            self.message.clone()
        } else {
            format!("{}: {}", self.field, self.message)
        }
    }
}

/// `Validation::HasError`.
pub fn has_error(issues: &[Issue]) -> bool {
    issues.iter().any(Issue::is_error)
}

#[derive(Default)]
struct Collected {
    issues: Vec<Issue>,
    /// Where the first `Validate` started reporting, when one did.
    validate_start: Option<usize>,
    /// Profile types parsed under this scope whose diagnostics throne-rs does not port (they may lack issues).
    unported: Vec<String>,
    /// The bean the last `Validate` ran on (what a refused profile's report label is taken from).
    bean: Option<serde_json::Map<String, serde_json::Value>>,
    /// The 1.4.5 parser returned false (as opposed to parsing and reporting an Error).
    parse_failed: bool,
}

thread_local! {
    static STACK: RefCell<Vec<Collected>> = const { RefCell::new(Vec::new()) };
}

/// `ParseDiag::Scope`: collects every report made on this thread while it lives (innermost scope wins).
pub struct Scope {
    depth: usize,
}

impl Scope {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        let depth = STACK.with(|s| {
            let mut s = s.borrow_mut();
            s.push(Collected::default());
            s.len()
        });
        Self { depth }
    }

    fn with<R>(&self, f: impl FnOnce(&mut Collected) -> R) -> R {
        STACK.with(|s| f(&mut s.borrow_mut()[self.depth - 1]))
    }

    /// Everything reported so far, in order.
    pub fn issues(&self) -> Vec<Issue> {
        self.with(|c| c.issues.clone())
    }

    /// `take()`: the issues, leaving the scope empty (its marks too).
    pub fn take(&self) -> Vec<Issue> {
        self.with(|c| {
            c.validate_start = None;
            std::mem::take(&mut c.issues)
        })
    }

    /// The index of the first issue `Validate` reported (the parse's own issues come before it).
    pub fn validate_start(&self) -> Option<usize> {
        self.with(|c| c.validate_start)
    }

    /// Whether a `Validate` ran under this scope.
    pub fn validated(&self) -> bool {
        self.validate_start().is_some()
    }

    /// The bean the last `Validate` under this scope ran on.
    pub fn bean(&self) -> Option<serde_json::Map<String, serde_json::Value>> {
        self.with(|c| c.bean.clone())
    }

    /// Whether 1.4.5's parser would have returned false here.
    pub fn parse_failed(&self) -> bool {
        self.with(|c| c.parse_failed)
    }

    /// Types parsed here whose diagnostics are not ported (see [`validate::ported`]).
    pub fn unported(&self) -> Vec<String> {
        self.with(|c| c.unported.clone())
    }
}

impl Drop for Scope {
    fn drop(&mut self) {
        STACK.with(|s| {
            let mut s = s.borrow_mut();
            s.truncate(self.depth - 1);
        });
    }
}

/// `ParseDiag::Active`.
pub fn active() -> bool {
    STACK.with(|s| !s.borrow().is_empty())
}

/// `ParseDiag::Report`.
pub fn report(issue: Issue) {
    STACK.with(|s| {
        if let Some(c) = s.borrow_mut().last_mut() {
            c.issues.push(issue);
        }
    });
}

/// Whether the innermost scope holds an Error.
pub(crate) fn reported_error() -> bool {
    STACK.with(|s| {
        s.borrow()
            .last()
            .is_some_and(|c| c.issues.iter().any(Issue::is_error))
    })
}

/// `ParseDiag::Warn`.
pub fn warn(field: &str, message: impl Into<String>, value: &str) {
    if active() {
        report(Issue::new(Severity::Warning, field, message, value));
    }
}

/// `ParseDiag::Error`.
pub fn error(field: &str, message: impl Into<String>, value: &str) {
    if active() {
        report(Issue::new(Severity::Error, field, message, value));
    }
}

/// `ParseDiag::Accept`: reports a non-empty message; whether the value is acceptable.
pub fn accept(field: &str, message: Option<String>, value: &str, severity: Severity) -> bool {
    match message {
        None => true,
        Some(m) => {
            if active() {
                report(Issue::new(severity, field, m, value));
            }
            false
        }
    }
}

/// `AcceptOptional` (`src/configs/common/utils.cpp`): a warning that the value was ignored.
pub fn accept_optional(field: &str, message: Option<String>, value: &str) -> bool {
    match message {
        None => true,
        Some(m) => {
            warn(field, format!("{m} The value was ignored."), value);
            false
        }
    }
}

/// Marks where `Validate` starts reporting in the innermost scope (the first call wins).
pub(crate) fn mark_validate() {
    STACK.with(|s| {
        if let Some(c) = s.borrow_mut().last_mut()
            && c.validate_start.is_none()
        {
            c.validate_start = Some(c.issues.len());
        }
    });
}

/// Notes that 1.4.5's parser returns false at this point.
pub(crate) fn fail_parse() {
    STACK.with(|s| {
        if let Some(c) = s.borrow_mut().last_mut() {
            c.parse_failed = true;
        }
    });
}

/// Remembers the bean `Validate` ran on.
pub(crate) fn stash_bean(bean: &serde_json::Map<String, serde_json::Value>) {
    STACK.with(|s| {
        if let Some(c) = s.borrow_mut().last_mut() {
            c.bean = Some(bean.clone());
        }
    });
}

/// Notes a profile type parsed under the scope; one whose diagnostics are not ported is remembered.
pub fn note_type(profile_type: &str) {
    if validate::ported(profile_type) {
        return;
    }
    STACK.with(|s| {
        if let Some(c) = s.borrow_mut().last_mut()
            && !c.unported.iter().any(|t| t == profile_type)
        {
            c.unported.push(profile_type.to_owned());
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scopes_nest_and_noop_without_one() {
        warn("x", "dropped", "");
        assert!(!active());
        let outer = Scope::new();
        warn("a", "one", "");
        {
            let inner = Scope::new();
            error("b", "two", "v");
            assert_eq!(inner.issues().len(), 1);
        }
        mark_validate();
        warn("c", "three", "");
        assert_eq!(outer.validate_start(), Some(1));
        let issues = outer.take();
        assert_eq!(issues.len(), 2);
        assert_eq!(issues[1].line(), "c: three");
        assert!(!has_error(&issues));
    }
}
