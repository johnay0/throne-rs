//! `JsonEdit::SchemaValidator` (JsonSchemaValidator.cpp): the JSON Schema subset sing-box's generated schema
//! uses (`$ref`, `type`, `const`, `enum`, `deprecated`, `pattern`, `minimum`/`maximum`, `items`, `properties`,
//! `additionalProperties`, `propertyNames`, `required`, `allOf`, `anyOf`, `oneOf`, `unevaluatedProperties`),
//! with 1.4.5's messages. A union is narrowed through the constants its branches pin (`type`, then `action`…),
//! so an error names the variant's fields rather than "matches no branch".

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock};

use serde_json::{Map, Value};

use super::tree::{Node, Span, ValueType, type_name};
use super::{Issue, Severity, Validator, arg, fmt_g};
use crate::i18n::tr;

const MAX_SCHEMA_DEPTH: usize = 64;
const MAX_ISSUES: usize = 200;
const MAX_LISTED: usize = 10;
const MAX_UNION_ISSUES: usize = 6;
/// A branch the value simply is not (wrong "type"/"action") ranks below one it almost matches.
const VARIANT_PENALTY: usize = 1000;

static EMPTY: LazyLock<Map<String, Value>> = LazyLock::new(Map::new);

/// `QJsonValue::toObject()`: an object, or the empty one.
pub(super) fn obj(v: Option<&Value>) -> &Map<String, Value> {
    match v {
        Some(Value::Object(o)) => o,
        _ => &EMPTY,
    }
}

fn arr(v: Option<&Value>) -> &[Value] {
    match v {
        Some(Value::Array(a)) => a,
        _ => &[],
    }
}

fn matches_type(name: &str, value: &Node) -> bool {
    match name {
        "object" => value.kind == ValueType::Object,
        "array" => value.kind == ValueType::Array,
        "string" => value.kind == ValueType::String,
        "boolean" => value.kind == ValueType::Bool,
        "null" => value.kind == ValueType::Null,
        "number" => value.kind == ValueType::Number,
        "integer" => value.kind == ValueType::Number && value.integral,
        _ => true,
    }
}

pub(super) fn schema_types(t: Option<&Value>) -> Vec<String> {
    match t {
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Array(a)) => a
            .iter()
            .map(|e| e.as_str().unwrap_or_default().to_owned())
            .collect(),
        Some(_) => vec![String::new()],
        None => Vec::new(),
    }
}

/// `qFuzzyCompare(a + 1, b + 1)`.
fn fuzzy_equal(a: f64, b: f64) -> bool {
    let (p1, p2) = (a + 1.0, b + 1.0);
    (p1 - p2).abs() * 1_000_000_000_000.0 <= p1.abs().min(p2.abs())
}

fn equals_json(value: &Node, json: &Value) -> bool {
    match value.kind {
        ValueType::String => json.as_str() == Some(value.string.as_str()),
        ValueType::Bool => json.as_bool() == Some(value.boolean),
        ValueType::Number => json.as_f64().is_some_and(|n| fuzzy_equal(n, value.number)),
        ValueType::Null => json.is_null(),
        _ => false,
    }
}

/// `scalarText`.
pub(super) fn scalar_text(json: &Value) -> String {
    match json {
        Value::String(s) => s.clone(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => fmt_g(n.as_f64().unwrap_or(0.0), 6),
        Value::Null => "null".into(),
        _ => String::new(),
    }
}

fn describe_value(value: &Node) -> String {
    match value.kind {
        ValueType::String => format!("\"{}\"", value.string),
        ValueType::Bool => value.boolean.to_string(),
        ValueType::Number => fmt_g(value.number, 6),
        ValueType::Null => "null".into(),
        _ => type_name(value.kind),
    }
}

fn join_scalars(values: &[Value]) -> String {
    let mut text: Vec<String> = Vec::new();
    for v in values {
        if text.len() >= MAX_LISTED {
            text.push("...".into());
            break;
        }
        text.push(scalar_text(v));
    }
    text.join(", ")
}

/// `pointerLookup`: a JSON pointer ("#/$defs/RouteOptions") into the document; only an object is a schema.
pub(super) fn pointer_lookup<'a>(
    document: &'a Value,
    pointer: &str,
) -> Option<&'a Map<String, Value>> {
    let path = pointer.strip_prefix('#').unwrap_or(pointer);
    if path.is_empty() || path == "/" {
        return document.as_object();
    }
    let rest = path.strip_prefix('/')?;
    let mut current = document;
    for raw in rest.split('/') {
        let token = raw.replace("~1", "/").replace("~0", "~");
        current = match current {
            Value::Object(o) => o.get(&token)?,
            Value::Array(a) => a.get(token.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    current.as_object()
}

fn error_count(issues: &[Issue]) -> usize {
    issues
        .iter()
        .filter(|i| i.severity == Severity::Error)
        .count()
}

fn pinned_values(rule: &Map<String, Value>) -> Vec<Value> {
    if let Some(c) = rule.get("const") {
        return vec![c.clone()];
    }
    arr(rule.get("enum")).to_vec()
}

fn issue(severity: Severity, message: String, pointer: &str, span: Span) -> Issue {
    Issue {
        severity,
        message,
        pointer: pointer.to_owned(),
        span,
        variant_mismatch: false,
    }
}

fn or_join(types: &[String]) -> String {
    types.join(&tr(" or "))
}

/// Pattern checks compile once per editor: sing-box's few duration and address patterns.
fn pattern_matches(
    cache: &std::cell::RefCell<HashMap<String, Option<fancy_regex::Regex>>>,
    pattern: &str,
    text: &str,
) -> Option<bool> {
    let mut cache = cache.borrow_mut();
    let re = cache.entry(pattern.to_owned()).or_insert_with(|| {
        // QRegularExpression's \d is ASCII-only without UseUnicodePropertiesOption.
        fancy_regex::Regex::new(&pattern.replace("\\d", "[0-9]")).ok()
    });
    re.as_ref().and_then(|re| re.is_match(text).ok())
}

/// A union rejecting an object's variant: the key, the value given, and the names it could have been.
pub(super) type Rejected = (String, Node, Vec<Value>);

pub struct SchemaValidator {
    document: Arc<Value>,
    root: Map<String, Value>,
    relaxations: HashMap<String, HashSet<ValueType>>,
    patterns: std::cell::RefCell<HashMap<String, Option<fancy_regex::Regex>>>,
}

impl SchemaValidator {
    /// `Create`: `root_ref` is a JSON pointer into the schema ("#/$defs/RouteOptions"); empty is the document root.
    pub fn create(document: Arc<Value>, root_ref: &str) -> Result<Self, String> {
        let Some(schema) = document.as_object().filter(|o| !o.is_empty()) else {
            return Err(tr("The schema is empty"));
        };
        let root = if root_ref.is_empty() {
            schema.clone()
        } else {
            pointer_lookup(&document, root_ref)
                .cloned()
                .ok_or_else(|| arg(&tr("The schema has no definition at %1"), &[root_ref]))?
        };
        Ok(Self::for_node(document, root))
    }

    /// `CreateForNode`.
    pub fn for_node(document: Arc<Value>, root: Map<String, Value>) -> Self {
        Self {
            document,
            root,
            relaxations: HashMap::new(),
            patterns: Default::default(),
        }
    }

    /// `AllowExtraType`: Throne writes profile ids where sing-box writes outbound tags.
    pub fn allow_extra_type(&mut self, property: &str, kind: ValueType) {
        self.relaxations
            .entry(property.to_owned())
            .or_default()
            .insert(kind);
    }

    pub fn root(&self) -> &Map<String, Value> {
        &self.root
    }

    fn relaxed(&self, key: &str, kind: ValueType) -> bool {
        self.relaxations.get(key).is_some_and(|s| s.contains(&kind))
    }

    /// `deref`: a node's `$ref` followed (eight levels at most).
    pub(super) fn deref<'a>(&'a self, node: &'a Map<String, Value>) -> &'a Map<String, Value> {
        let mut node = node;
        for _ in 0..=8 {
            let Some(r) = node
                .get("$ref")
                .and_then(Value::as_str)
                .filter(|r| !r.is_empty())
            else {
                return node;
            };
            match pointer_lookup(&self.document, r) {
                Some(target) => node = target,
                None => return node,
            }
        }
        node
    }

    fn validate(
        &self,
        schema: &Map<String, Value>,
        value: &Node,
        pointer: &str,
        depth: usize,
        issues: &mut Vec<Issue>,
        evaluated: Option<&mut HashSet<String>>,
    ) {
        if depth > MAX_SCHEMA_DEPTH || issues.len() >= MAX_ISSUES {
            return;
        }
        let mut local = HashSet::new();
        self.validate_inner(schema, value, pointer, depth, issues, &mut local);
        if let Some(e) = evaluated {
            e.extend(local);
        }
    }

    fn validate_inner(
        &self,
        schema: &Map<String, Value>,
        value: &Node,
        pointer: &str,
        depth: usize,
        issues: &mut Vec<Issue>,
        local: &mut HashSet<String>,
    ) {
        if let Some(r) = schema
            .get("$ref")
            .and_then(Value::as_str)
            .filter(|r| !r.is_empty())
            && let Some(target) = pointer_lookup(&self.document, r)
        {
            self.validate(target, value, pointer, depth + 1, issues, Some(local));
        }

        if schema.contains_key("type") {
            let types = schema_types(schema.get("type"));
            if !types.iter().any(|t| matches_type(t, value)) {
                let message = arg(
                    &tr("Expected %1, got %2"),
                    &[&or_join(&types), &type_name(value.kind)],
                );
                issues.push(issue(Severity::Error, message, pointer, value.span));
                return;
            }
        }

        if let Some(expected) = schema.get("const")
            && !equals_json(value, expected)
        {
            let message = arg(&tr("Expected %1 here"), &[&scalar_text(expected)]);
            issues.push(issue(Severity::Error, message, pointer, value.span));
            return;
        }

        if schema.contains_key("enum") {
            let allowed = arr(schema.get("enum"));
            if !allowed.iter().any(|e| equals_json(value, e)) {
                let message = arg(
                    &tr("%1 is not valid here (expected: %2)"),
                    &[&describe_value(value), &join_scalars(allowed)],
                );
                issues.push(issue(Severity::Error, message, pointer, value.span));
                return;
            }
        }

        if schema.get("deprecated").and_then(Value::as_bool) == Some(true) {
            issues.push(issue(
                Severity::Warning,
                tr("This option is deprecated"),
                pointer,
                value.span,
            ));
        }

        if value.kind == ValueType::String
            && let Some(pattern) = schema.get("pattern")
            && pattern_matches(
                &self.patterns,
                pattern.as_str().unwrap_or_default(),
                &value.string,
            ) == Some(false)
        {
            let message = arg(
                &tr("\"%1\" is not in the expected format"),
                &[&value.string],
            );
            issues.push(issue(Severity::Error, message, pointer, value.span));
        }

        if value.kind == ValueType::Number {
            if let Some(minimum) = schema.get("minimum") {
                let minimum = minimum.as_f64().unwrap_or(0.0);
                if value.number < minimum {
                    let message = arg(&tr("Value must be at least %1"), &[&fmt_g(minimum, 16)]);
                    issues.push(issue(Severity::Error, message, pointer, value.span));
                }
            }
            if let Some(maximum) = schema.get("maximum") {
                let maximum = maximum.as_f64().unwrap_or(0.0);
                if value.number > maximum {
                    let message = arg(&tr("Value must be at most %1"), &[&fmt_g(maximum, 16)]);
                    issues.push(issue(Severity::Error, message, pointer, value.span));
                }
            }
        }

        if value.kind == ValueType::Array && schema.contains_key("items") {
            let items = obj(schema.get("items"));
            for (i, element) in value.elements.iter().enumerate() {
                self.validate(
                    items,
                    element,
                    &format!("{pointer}/{i}"),
                    depth + 1,
                    issues,
                    None,
                );
            }
        }

        if value.kind == ValueType::Object {
            self.validate_object(schema, value, pointer, depth, issues, local);
        }

        for branch in arr(schema.get("allOf")) {
            self.validate(
                obj(Some(branch)),
                value,
                pointer,
                depth + 1,
                issues,
                Some(local),
            );
        }
        if schema.contains_key("anyOf") {
            self.validate_union(
                arr(schema.get("anyOf")),
                false,
                value,
                pointer,
                depth,
                issues,
                local,
            );
        }
        if schema.contains_key("oneOf") {
            self.validate_union(
                arr(schema.get("oneOf")),
                true,
                value,
                pointer,
                depth,
                issues,
                local,
            );
        }

        if value.kind == ValueType::Object
            && schema.get("unevaluatedProperties") == Some(&Value::Bool(false))
        {
            for (i, key) in value.keys.iter().enumerate() {
                if local.contains(key) || self.relaxed(key, value.members[i].kind) {
                    continue;
                }
                let message = arg(&tr("Unknown field \"%1\""), &[key]);
                issues.push(issue(Severity::Error, message, pointer, value.key_spans[i]));
            }
        }
    }

    fn validate_object(
        &self,
        schema: &Map<String, Value>,
        value: &Node,
        pointer: &str,
        depth: usize,
        issues: &mut Vec<Issue>,
        evaluated: &mut HashSet<String>,
    ) {
        let properties = obj(schema.get("properties"));
        let additional = schema.get("additionalProperties");
        let property_names = obj(schema.get("propertyNames"));

        for (i, key) in value.keys.iter().enumerate() {
            let member = &value.members[i];
            if self.relaxed(key, member.kind) {
                evaluated.insert(key.clone());
                continue;
            }
            if !property_names.is_empty() {
                let name = Node {
                    kind: ValueType::String,
                    string: key.clone(),
                    span: value.key_spans[i],
                    ..Node::default()
                };
                self.validate(property_names, &name, pointer, depth + 1, issues, None);
            }
            if let Some(p) = properties.get(key) {
                evaluated.insert(key.clone());
                self.validate(
                    obj(Some(p)),
                    member,
                    &format!("{pointer}/{key}"),
                    depth + 1,
                    issues,
                    None,
                );
                continue;
            }
            match additional {
                Some(Value::Object(a)) => {
                    evaluated.insert(key.clone());
                    self.validate(
                        a,
                        member,
                        &format!("{pointer}/{key}"),
                        depth + 1,
                        issues,
                        None,
                    );
                }
                Some(Value::Bool(false)) => {
                    let message = arg(&tr("Unknown field \"%1\""), &[key]);
                    issues.push(issue(Severity::Error, message, pointer, value.key_spans[i]));
                }
                _ => {}
            }
        }

        for name in arr(schema.get("required")) {
            let name = name.as_str().unwrap_or_default();
            if value.index_of_key(name).is_none() {
                let message = arg(&tr("Missing required field \"%1\""), &[name]);
                issues.push(issue(
                    Severity::Error,
                    message,
                    pointer,
                    Span::new(value.span.offset, 1),
                ));
            }
        }
    }

    /// `branchProperty`: a branch's property schema, read through its `allOf`/`$ref` composition.
    pub(super) fn branch_property<'a>(
        &'a self,
        branch: &'a Map<String, Value>,
        key: &str,
        level: usize,
    ) -> Option<&'a Map<String, Value>> {
        if level > 6 {
            return None;
        }
        let node = self.deref(branch);
        if let Some(p) = obj(node.get("properties")).get(key) {
            return Some(self.deref(obj(Some(p))));
        }
        arr(node.get("allOf"))
            .iter()
            .find_map(|sub| self.branch_property(obj(Some(sub)), key, level + 1))
    }

    fn branch_requires(&self, branch: &Map<String, Value>, key: &str, level: usize) -> bool {
        if level > 6 {
            return false;
        }
        let node = self.deref(branch);
        arr(node.get("required"))
            .iter()
            .any(|e| e.as_str() == Some(key))
            || arr(node.get("allOf"))
                .iter()
                .any(|sub| self.branch_requires(obj(Some(sub)), key, level + 1))
    }

    /// `branchKeys`: a branch's property names (sorted, as `QJsonObject` keeps them), then its `allOf` parts'.
    pub(super) fn branch_keys(&self, branch: &Map<String, Value>, level: usize) -> Vec<String> {
        if level > 6 {
            return Vec::new();
        }
        let node = self.deref(branch);
        let mut keys: Vec<String> = obj(node.get("properties")).keys().cloned().collect();
        keys.sort();
        for sub in arr(node.get("allOf")) {
            for key in self.branch_keys(obj(Some(sub)), level + 1) {
                if !keys.contains(&key) {
                    keys.push(key);
                }
            }
        }
        keys
    }

    /// A union's branches, a branch that is itself a bare union contributing its own (`flatten`).
    pub(super) fn flatten_branches<'a>(
        &'a self,
        branches: &'a [Value],
    ) -> Vec<&'a Map<String, Value>> {
        fn walk<'a>(
            v: &'a SchemaValidator,
            node: &'a Map<String, Value>,
            level: usize,
            out: &mut Vec<&'a Map<String, Value>>,
        ) {
            let branch = v.deref(node);
            if level < 3 && branch.len() == 1 {
                for key in ["oneOf", "anyOf"] {
                    if let Some(subs) = branch.get(key) {
                        for sub in arr(Some(subs)) {
                            walk(v, obj(Some(sub)), level + 1, out);
                        }
                        return;
                    }
                }
            }
            out.push(branch);
        }
        let mut out = Vec::new();
        for b in branches {
            walk(self, obj(Some(b)), 0, &mut out);
        }
        out
    }

    /// The branches an object can still be, narrowed by the constants they pin: "type" first, then variants of
    /// it; `absent_narrows` also drops the branches requiring a key the object lacks (validation does, completion
    /// does not). `Err` carries the rejected key and the names it could have been.
    pub(super) fn narrow(
        &self,
        resolved: &[&Map<String, Value>],
        given: &dyn Fn(&str) -> Option<Node>,
        absent_narrows: bool,
    ) -> Result<Vec<usize>, Box<Rejected>> {
        let mut candidates: Vec<usize> = (0..resolved.len()).collect();
        let mut tried: HashSet<String> = HashSet::new();
        for _ in 0..4 {
            if candidates.len() <= 1 {
                break;
            }
            let mut key = String::new();
            let mut allowed_per_branch: Vec<Vec<Value>> = Vec::new();
            for name in self.branch_keys(resolved[candidates[0]], 0) {
                if tried.contains(&name) {
                    continue;
                }
                let mut allowed = Vec::new();
                let mut usable = true;
                for &index in &candidates {
                    let Some(rule) = self.branch_property(resolved[index], &name, 0) else {
                        usable = false;
                        break;
                    };
                    let pinned = pinned_values(rule);
                    if pinned.is_empty() {
                        usable = false;
                        break;
                    }
                    allowed.push(pinned);
                }
                if usable {
                    key = name;
                    allowed_per_branch = allowed;
                    break;
                }
            }
            if key.is_empty() {
                break;
            }
            tried.insert(key.clone());

            let mut narrowed = Vec::new();
            if let Some(g) = given(&key) {
                for (n, &index) in candidates.iter().enumerate() {
                    // The empty string marks "may be omitted", not a variant name.
                    if allowed_per_branch[n]
                        .iter()
                        .any(|option| !scalar_text(option).is_empty() && equals_json(&g, option))
                    {
                        narrowed.push(index);
                    }
                }
                if narrowed.is_empty() {
                    let mut names = Vec::new();
                    let mut seen = HashSet::new();
                    for options in &allowed_per_branch {
                        for option in options {
                            let text = scalar_text(option);
                            if text.is_empty() || !seen.insert(text) {
                                continue;
                            }
                            names.push(option.clone());
                        }
                    }
                    return Err(Box::new((key, g, names)));
                }
            } else if !absent_narrows {
                break;
            } else {
                narrowed = candidates
                    .iter()
                    .copied()
                    .filter(|&index| !self.branch_requires(resolved[index], &key, 0))
                    .collect();
                if narrowed.is_empty() {
                    break;
                }
            }
            candidates = narrowed;
        }
        Ok(candidates)
    }

    #[allow(clippy::too_many_arguments)]
    fn validate_union(
        &self,
        branches: &[Value],
        exclusive: bool,
        value: &Node,
        pointer: &str,
        depth: usize,
        issues: &mut Vec<Issue>,
        evaluated: &mut HashSet<String>,
    ) {
        if branches.is_empty() {
            return;
        }
        let resolved = self.flatten_branches(branches);

        let candidates = if value.kind == ValueType::Object {
            let given = |key: &str| value.member(key).cloned();
            match self.narrow(&resolved, &given, true) {
                Ok(c) => c,
                Err(rejected) => {
                    let (key, g, names) = *rejected;
                    evaluated.insert(key.clone());
                    let message = arg(
                        &tr("Unknown %1 %2 (expected: %3)"),
                        &[&key, &describe_value(&g), &join_scalars(&names)],
                    );
                    let mut i = issue(Severity::Error, message, pointer, g.span);
                    i.variant_mismatch = true;
                    issues.push(i);
                    return;
                }
            }
        } else {
            (0..resolved.len()).collect()
        };

        if candidates.len() == 1 {
            self.validate(
                resolved[candidates[0]],
                value,
                pointer,
                depth + 1,
                issues,
                Some(evaluated),
            );
            return;
        }

        let mut best: Option<(usize, Vec<Issue>, HashSet<String>)> = None;
        for &index in &candidates {
            let mut trial = Vec::new();
            let mut trial_evaluated = HashSet::new();
            self.validate(
                resolved[index],
                value,
                pointer,
                depth + 1,
                &mut trial,
                Some(&mut trial_evaluated),
            );
            if error_count(&trial) == 0 {
                evaluated.extend(trial_evaluated);
                issues.extend(trial);
                return;
            }
            let rejected = trial.iter().any(|i| i.variant_mismatch);
            let score = error_count(&trial) + if rejected { VARIANT_PENALTY } else { 0 };
            if best.as_ref().is_none_or(|(s, _, _)| score < *s) {
                best = Some((score, trial, trial_evaluated));
            }
        }

        if exclusive
            && let Some((_, best_issues, best_evaluated)) = best
            && !best_issues.is_empty()
        {
            evaluated.extend(best_evaluated);
            issues.extend(best_issues.into_iter().take(MAX_UNION_ISSUES));
            return;
        }

        let mut forms: Vec<String> = Vec::new();
        for branch in &resolved {
            for name in schema_types(branch.get("type")) {
                if !name.is_empty() && !forms.contains(&name) {
                    forms.push(name);
                }
            }
        }
        let message = if forms.is_empty() {
            tr("Value does not match any accepted form")
        } else {
            arg(
                &tr("Expected %1, got %2"),
                &[&or_join(&forms), &type_name(value.kind)],
            )
        };
        issues.push(issue(Severity::Error, message, pointer, value.span));
    }
}

impl Validator for SchemaValidator {
    fn validate(&self, root: &Node) -> Vec<Issue> {
        let mut issues = Vec::new();
        let mut evaluated = HashSet::new();
        SchemaValidator::validate(
            self,
            &self.root,
            root,
            "",
            0,
            &mut issues,
            Some(&mut evaluated),
        );
        issues.sort_by_key(|i| i.span.offset);
        issues
    }

    fn schema(&self) -> Option<&SchemaValidator> {
        Some(self)
    }
}

#[cfg(test)]
mod tests {
    use super::super::tree::parse;
    use super::*;
    use serde_json::json;

    fn check(schema: Value, text: &str) -> Vec<(String, usize)> {
        let v = SchemaValidator::create(Arc::new(schema), "").unwrap();
        let r = parse(text);
        assert!(r.ok, "{}", r.error);
        Validator::validate(&v, &r.root)
            .into_iter()
            .map(|i| (i.message, i.span.offset))
            .collect()
    }

    #[test]
    fn keywords_and_messages() {
        let schema = json!({
            "type": "object",
            "properties": {
                "a": {"type": "integer", "minimum": 1, "maximum": 65535},
                "b": {"enum": ["x", "y"]},
                "c": {"const": "fixed"},
                "d": {"type": "string", "pattern": "^\\d+s$"},
                "e": {"type": ["string", "array"], "deprecated": true},
                "f": {"type": "array", "items": {"type": "boolean"}}
            },
            "required": ["a", "z"],
            "additionalProperties": false
        });
        let out = check(
            schema,
            r#"{"a": 1.5, "b": "q", "c": "other", "d": "5m", "e": 1, "f": [true, 2], "g": 0}"#,
        );
        assert_eq!(
            out,
            vec![
                ("Missing required field \"z\"".into(), 0),
                ("Expected integer, got number".into(), 6),
                ("\"q\" is not valid here (expected: x, y)".into(), 16),
                ("Expected fixed here".into(), 26),
                ("\"5m\" is not in the expected format".into(), 40),
                ("Expected string or array, got number".into(), 51),
                ("Expected boolean, got number".into(), 66),
                ("Unknown field \"g\"".into(), 70),
            ]
        );
        let out = check(
            json!({"properties": {"p": {"minimum": 1, "maximum": 65535}}}),
            r#"{"p": 70000}"#,
        );
        assert_eq!(out, vec![("Value must be at most 65535".into(), 6)]);
        let out = check(
            json!({"properties": {"p": {"minimum": 0.5}}}),
            r#"{"p": 0}"#,
        );
        assert_eq!(out, vec![("Value must be at least 0.5".into(), 6)]);
        let out = check(
            json!({"properties": {"p": {"deprecated": true}}}),
            r#"{"p": 0}"#,
        );
        assert_eq!(out, vec![("This option is deprecated".into(), 6)]);
    }

    #[test]
    fn unions_name_the_variant() {
        let schema = json!({
            "$defs": {
                "A": {"type": "object", "properties": {"type": {"const": "socks"}, "server": {"type": "string"}},
                      "required": ["type"], "additionalProperties": false},
                "B": {"type": "object", "properties": {"type": {"const": "http"}, "path": {"type": "string"}},
                      "required": ["type"], "additionalProperties": false}
            },
            "oneOf": [{"$ref": "#/$defs/A"}, {"$ref": "#/$defs/B"}]
        });
        assert_eq!(
            check(schema.clone(), r#"{"type": "vmess"}"#),
            vec![("Unknown type \"vmess\" (expected: socks, http)".into(), 9)]
        );
        assert_eq!(
            check(schema.clone(), r#"{"type": "http", "server": 1}"#),
            vec![("Unknown field \"server\"".into(), 17)]
        );
        assert_eq!(
            check(schema.clone(), r#"{"type": "socks", "server": "a"}"#),
            vec![]
        );
        assert_eq!(
            check(
                json!({"anyOf": [{"type": "string"}, {"type": "array"}]}),
                "1"
            ),
            vec![("Expected string or array, got number".into(), 0)]
        );
    }

    #[test]
    fn relaxations_and_unevaluated() {
        let schema = json!({
            "allOf": [{"properties": {"outbound": {"type": "string"}}}],
            "unevaluatedProperties": false
        });
        let mut v = SchemaValidator::create(Arc::new(schema), "").unwrap();
        let r = parse(r#"{"outbound": -2, "x": 1}"#);
        let msgs: Vec<String> = Validator::validate(&v, &r.root)
            .into_iter()
            .map(|i| i.message)
            .collect();
        assert_eq!(msgs, ["Expected string, got number", "Unknown field \"x\""]);
        v.allow_extra_type("outbound", ValueType::Number);
        let msgs: Vec<String> = Validator::validate(&v, &r.root)
            .into_iter()
            .map(|i| i.message)
            .collect();
        assert_eq!(msgs, ["Unknown field \"x\""]);
        let r = parse(r#"{"outbound": "a", "x": 1}"#);
        let msgs: Vec<String> = Validator::validate(&v, &r.root)
            .into_iter()
            .map(|i| i.message)
            .collect();
        assert_eq!(msgs, ["Unknown field \"x\""]);
    }

    #[test]
    fn missing_definition() {
        let e = SchemaValidator::create(Arc::new(json!({"a": 1})), "#/$defs/Nope").err();
        assert_eq!(
            e.as_deref(),
            Some("The schema has no definition at #/$defs/Nope")
        );
        assert_eq!(
            SchemaValidator::create(Arc::new(json!({})), "")
                .err()
                .as_deref(),
            Some("The schema is empty")
        );
    }
}
