//! Completion. `outbound_context`/`outbounds` are the raw routing profile's (`RawRouteEdit`): after
//! `"outbound":` or `"final":` the profiles are offered by name and their id is inserted. The schema completion
//! is an addition (1.4.5's editor validates against the schema but offers no keys): where a key goes, the
//! properties the schema allows there that the object lacks; where a value goes, the values it lists. Both read
//! the text before the cursor only, so they work while the document does not parse yet.

use std::collections::HashMap;

use serde_json::{Map, Value};

use super::schema::{obj, scalar_text, schema_types};
use super::tree::{Node, ValueType};
use super::{SchemaValidator, arg};
use crate::i18n::tr;

/// What the list offers, and what picking an entry writes in place of `start..end`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub label: String,
    pub detail: String,
    pub insert: String,
    /// Where the cursor lands, in bytes into `insert`.
    pub cursor: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Completion {
    pub start: usize,
    pub end: usize,
    pub items: Vec<Item>,
}

// ---- 1.4.5's outbound completion (RawRouteEdit) ------------------------------------------------------------

/// `outboundContext`: the cursor is in a bare value right after `"outbound":` or `"final":`; the partial id
/// typed so far starts at the returned offset.
pub fn outbound_context(text: &str, cursor: usize) -> Option<(usize, String)> {
    static RE: std::sync::LazyLock<fancy_regex::Regex> = std::sync::LazyLock::new(|| {
        fancy_regex::Regex::new(r#""(?:outbound|final)"\s*:\s*([^",}\]\s]*)$"#)
            .expect("outbound context")
    });
    let cursor = super::edit::floor_boundary(text, cursor);
    let line_start = text[..cursor].rfind('\n').map_or(0, |i| i + 1);
    let line = &text[line_start..cursor];
    let caps = RE.captures(line).ok()??;
    let partial = caps.get(1)?;
    Some((line_start + partial.start(), partial.as_str().to_owned()))
}

/// The outbound list (`setOutboundItems`: proxy, direct, warp-bypass, then "[Group] Name" per profile) filtered as
/// `QCompleter` filters it (contains, ignoring case); picking one inserts its id.
pub fn outbounds(text: &str, cursor: usize, items: &[(String, String)]) -> Option<Completion> {
    let (start, partial) = outbound_context(text, cursor)?;
    let needle = partial.to_lowercase();
    let items = items
        .iter()
        .filter(|(display, _)| display.to_lowercase().contains(&needle))
        .map(|(display, id)| Item {
            label: display.clone(),
            detail: id.clone(),
            insert: id.clone(),
            cursor: id.len(),
        })
        .collect();
    Some(Completion {
        start,
        end: super::edit::floor_boundary(text, cursor),
        items,
    })
}

// ---- where the cursor is ------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Seg {
    Key(String),
    Index(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// After `{` or `,` in an object; after `[` or `,` in an array.
    Expect,
    /// An object's key read, before its colon.
    AfterKey,
    /// After an object's colon.
    ExpectValue,
    AfterValue,
}

#[derive(Debug, Clone)]
struct Frame {
    object: bool,
    state: State,
    key: Option<String>,
    index: usize,
    keys: Vec<String>,
    scalars: HashMap<String, Node>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Key,
    Value,
}

/// The cursor's place in the document as far as it is typed.
#[derive(Debug, Clone)]
pub struct Place {
    pub role: Role,
    /// From the root to the container holding the cursor.
    pub path: Vec<Seg>,
    /// The key whose value is being typed (`Role::Value` in an object).
    pub key: Option<String>,
    /// What is typed so far (without quotes) and where it starts (the opening quote when there is one).
    pub partial: String,
    pub start: usize,
    pub quoted: bool,
    /// The keys typed in the containers along the path, and their scalar values (which pick a union's variant).
    scalars: Vec<HashMap<String, Node>>,
    keys: Vec<String>,
}

fn scalar(word: &str) -> Option<Node> {
    let mut n = Node::default();
    match word {
        "true" | "false" => {
            n.kind = ValueType::Bool;
            n.boolean = word == "true";
        }
        "null" => n.kind = ValueType::Null,
        _ => {
            n.kind = ValueType::Number;
            n.number = word.parse().ok()?;
            n.integral = !word.contains(['.', 'e', 'E']);
        }
    }
    Some(n)
}

fn word_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'-' | b'+' | b'.' | b'_')
}

/// Reads the text before `cursor` and says whether a key or a value goes there, under which path.
pub fn place(text: &str, cursor: usize) -> Option<Place> {
    let cursor = super::edit::floor_boundary(text, cursor);
    let b = text.as_bytes();
    let mut stack: Vec<Frame> = Vec::new();
    let mut path: Vec<Seg> = Vec::new();
    let mut i = 0;
    let finish = |stack: &Vec<Frame>,
                  path: &Vec<Seg>,
                  partial: String,
                  start: usize,
                  quoted: bool|
     -> Option<Place> {
        let top = stack.last()?;
        let role = match (top.object, top.state) {
            (true, State::Expect) => Role::Key,
            (true, State::ExpectValue) | (false, State::Expect) => Role::Value,
            _ => return None,
        };
        Some(Place {
            role,
            path: path.clone(),
            key: if top.object && role == Role::Value {
                top.key.clone()
            } else {
                None
            },
            partial,
            start,
            quoted,
            scalars: stack.iter().map(|f| f.scalars.clone()).collect(),
            keys: top.keys.clone(),
        })
    };
    // A value ended in the top frame.
    fn ended(stack: &mut [Frame], value: Option<Node>) {
        if let Some(top) = stack.last_mut() {
            if top.object
                && let Some(k) = top.key.take()
            {
                if let Some(v) = value {
                    top.scalars.insert(k.clone(), v);
                }
                top.keys.push(k);
            }
            top.state = State::AfterValue;
        }
    }
    while i < cursor {
        match b[i] {
            b' ' | b'\t' | b'\r' | b'\n' => i += 1,
            b'/' if i + 1 < cursor && b[i + 1] == b'/' => {
                while i < cursor && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if i + 1 < cursor && b[i + 1] == b'*' => {
                i += 2;
                while i + 1 < cursor && !(b[i] == b'*' && b[i + 1] == b'/') {
                    i += 1;
                }
                if i + 1 >= cursor {
                    return None;
                }
                i += 2;
            }
            open @ (b'{' | b'[') => {
                if let Some(top) = stack.last() {
                    match (top.object, top.state) {
                        (true, State::ExpectValue) => {
                            path.push(Seg::Key(top.key.clone().unwrap_or_default()))
                        }
                        (false, State::Expect) => path.push(Seg::Index(top.index)),
                        _ => return None,
                    }
                }
                stack.push(Frame {
                    object: open == b'{',
                    state: State::Expect,
                    key: None,
                    index: 0,
                    keys: Vec::new(),
                    scalars: HashMap::new(),
                });
                i += 1;
            }
            b'}' | b']' => {
                stack.pop()?;
                if !stack.is_empty() {
                    path.pop();
                }
                ended(&mut stack, None);
                i += 1;
            }
            b':' => {
                let top = stack.last_mut()?;
                if top.object && top.state == State::AfterKey {
                    top.state = State::ExpectValue;
                }
                i += 1;
            }
            b',' => {
                let top = stack.last_mut()?;
                if top.state == State::AfterValue {
                    top.state = State::Expect;
                    if !top.object {
                        top.index += 1;
                    }
                }
                i += 1;
            }
            b'"' => {
                let start = i;
                i += 1;
                let mut s = String::new();
                let mut closed = false;
                while i < cursor {
                    let c = text[i..].chars().next()?;
                    if c == '\\' {
                        i += 1;
                        if i < cursor {
                            let e = text[i..].chars().next()?;
                            s.push(match e {
                                'n' => '\n',
                                't' => '\t',
                                other => other,
                            });
                            i += e.len_utf8();
                        }
                        continue;
                    }
                    if c == '"' {
                        closed = true;
                        i += 1;
                        break;
                    }
                    s.push(c);
                    i += c.len_utf8();
                }
                if !closed {
                    return finish(&stack, &path, s, start, true);
                }
                let top = stack.last_mut()?;
                if top.object && top.state == State::Expect {
                    top.key = Some(s);
                    top.state = State::AfterKey;
                } else {
                    let n = Node {
                        kind: ValueType::String,
                        string: s,
                        ..Node::default()
                    };
                    ended(&mut stack, Some(n));
                }
            }
            c if word_char(c) => {
                let start = i;
                while i < cursor && word_char(b[i]) {
                    i += 1;
                }
                if i == cursor {
                    return finish(&stack, &path, text[start..i].to_owned(), start, false);
                }
                let v = scalar(&text[start..i]);
                ended(&mut stack, v);
            }
            _ => {
                i += text[i..].chars().next().map_or(1, char::len_utf8);
            }
        }
    }
    finish(&stack, &path, String::new(), cursor, false)
}

// ---- the schema at a place ----------------------------------------------------------------------------------

/// The schema nodes a value at this level can follow: `$ref`s followed, `allOf` parts added, a union's branches
/// narrowed by what the object already holds.
fn expand<'a>(
    v: &'a SchemaValidator,
    node: &'a Map<String, Value>,
    scalars: Option<&HashMap<String, Node>>,
    depth: usize,
    out: &mut Vec<&'a Map<String, Value>>,
) {
    if depth > 6 {
        return;
    }
    let node = v.deref(node);
    if out.iter().any(|n| std::ptr::eq(*n, node)) {
        return;
    }
    out.push(node);
    if let Some(Value::Array(parts)) = node.get("allOf") {
        for p in parts {
            expand(v, obj(Some(p)), scalars, depth + 1, out);
        }
    }
    for key in ["anyOf", "oneOf"] {
        let Some(Value::Array(branches)) = node.get(key) else {
            continue;
        };
        let resolved = v.flatten_branches(branches);
        let chosen: Vec<usize> = match scalars {
            Some(s) => {
                let given = |k: &str| s.get(k).cloned();
                v.narrow(&resolved, &given, false)
                    .unwrap_or_else(|_| (0..resolved.len()).collect())
            }
            None => (0..resolved.len()).collect(),
        };
        for c in chosen {
            expand(v, resolved[c], scalars, depth + 1, out);
        }
    }
}

/// The schemas of the container at `path`.
fn container<'a>(
    v: &'a SchemaValidator,
    path: &[Seg],
    scalars: &[HashMap<String, Node>],
) -> Vec<&'a Map<String, Value>> {
    let mut nodes = Vec::new();
    expand(v, v.root(), scalars.first(), 0, &mut nodes);
    for (level, seg) in path.iter().enumerate() {
        let next = children(v, &nodes, seg);
        nodes = Vec::new();
        for n in next {
            expand(v, n, scalars.get(level + 1), 0, &mut nodes);
        }
    }
    nodes
}

fn children<'a>(
    _v: &'a SchemaValidator,
    nodes: &[&'a Map<String, Value>],
    seg: &Seg,
) -> Vec<&'a Map<String, Value>> {
    let mut out = Vec::new();
    for n in nodes {
        match seg {
            Seg::Key(k) => {
                if let Some(Value::Object(p)) = obj(n.get("properties")).get(k) {
                    out.push(p);
                } else if let Some(Value::Object(a)) = n.get("additionalProperties") {
                    out.push(a);
                }
            }
            Seg::Index(_) => {
                if let Some(Value::Object(items)) = n.get("items") {
                    out.push(items);
                }
            }
        }
    }
    out
}

/// "string", "integer or string", "one of: tcp, udp", for a property's schema.
fn describe(v: &SchemaValidator, node: &Map<String, Value>) -> (String, Vec<String>, bool) {
    let mut nodes = Vec::new();
    expand(v, node, None, 0, &mut nodes);
    let mut types: Vec<String> = Vec::new();
    let mut values: Vec<String> = Vec::new();
    let mut deprecated = false;
    for n in &nodes {
        for t in schema_types(n.get("type")) {
            if !t.is_empty() && !types.contains(&t) {
                types.push(t);
            }
        }
        if let Some(c) = n.get("const") {
            values.push(scalar_text(c));
        }
        if let Some(Value::Array(e)) = n.get("enum") {
            values.extend(e.iter().map(scalar_text));
        }
        deprecated |= n.get("deprecated").and_then(Value::as_bool) == Some(true);
    }
    values.retain(|v| !v.is_empty());
    values.dedup();
    let mut detail = types.join(&tr(" or "));
    if !values.is_empty() {
        let shown: Vec<&str> = values.iter().take(6).map(String::as_str).collect();
        let more = if values.len() > 6 { ", …" } else { "" };
        detail = arg(&tr("one of: %1"), &[&format!("{}{more}", shown.join(", "))]);
    }
    if deprecated {
        detail = arg(&tr("%1 (deprecated)"), &[&detail]);
    }
    (detail, types, !values.is_empty())
}

/// The values a schema lists: its constants and enums, and true/false/null for those types.
fn values_of(v: &SchemaValidator, nodes: &[&Map<String, Value>]) -> Vec<Value> {
    let mut expanded = Vec::new();
    for n in nodes {
        expand(v, n, None, 0, &mut expanded);
    }
    let mut out: Vec<Value> = Vec::new();
    let mut add = |x: Value| {
        if !out.contains(&x) && x != Value::String(String::new()) {
            out.push(x);
        }
    };
    for n in &expanded {
        if let Some(c) = n.get("const") {
            add(c.clone());
        }
        if let Some(Value::Array(e)) = n.get("enum") {
            e.iter().cloned().for_each(&mut add);
        }
    }
    for n in &expanded {
        for t in schema_types(n.get("type")) {
            match t.as_str() {
                "boolean" => {
                    add(Value::Bool(true));
                    add(Value::Bool(false));
                }
                "null" => add(Value::Null),
                _ => {}
            }
        }
    }
    out
}

/// The node a path leads to in a parsed document.
fn node_at<'a>(root: &'a Node, path: &[Seg]) -> Option<&'a Node> {
    let mut node = root;
    for seg in path {
        node = match seg {
            Seg::Key(k) => node.member(k)?,
            Seg::Index(i) => node.elements.get(*i)?,
        };
    }
    Some(node)
}

/// Keys and values the schema offers at the cursor; `parsed` (the whole document, when it parses) adds the
/// object's keys after the cursor to those it already has.
pub fn schema(
    v: &SchemaValidator,
    text: &str,
    cursor: usize,
    parsed: Option<&Node>,
) -> Option<Completion> {
    let cursor = super::edit::floor_boundary(text, cursor);
    let p = place(text, cursor)?;
    // An open string's closing quote, added as it was typed, goes with what is replaced.
    let mut end = cursor;
    if p.quoted && text[cursor..].starts_with('"') {
        end += 1;
    }
    let needle = p.partial.to_lowercase();
    let mut items = Vec::new();
    match p.role {
        Role::Key => {
            let nodes = container(v, &p.path, &p.scalars);
            let mut present = p.keys.clone();
            if let Some(n) = parsed.and_then(|r| node_at(r, &p.path)) {
                present.extend(n.keys.iter().cloned());
            }
            // An existing key being renamed keeps its colon and value.
            let renaming = text[end..].trim_start().starts_with(':');
            let mut seen: Vec<String> = Vec::new();
            for n in &nodes {
                let mut names: Vec<&String> = obj(n.get("properties")).keys().collect();
                names.sort();
                for name in names {
                    if seen.contains(name)
                        || present.contains(name)
                        || !name.to_lowercase().contains(&needle)
                    {
                        continue;
                    }
                    seen.push(name.clone());
                    let schema = obj(obj(n.get("properties")).get(name));
                    let (detail, types, listed) = describe(v, schema);
                    let key = serde_json::to_string(name).unwrap_or_default();
                    let (insert, at) = if renaming {
                        (key.clone(), key.len())
                    } else if listed || types.iter().all(|t| t == "string") && !types.is_empty() {
                        let s = format!("{key}: \"\"");
                        let at = s.len() - 1;
                        (s, at)
                    } else if types.len() == 1 && types[0] == "object" {
                        let s = format!("{key}: {{}}");
                        let at = s.len() - 1;
                        (s, at)
                    } else if types.len() == 1 && types[0] == "array" {
                        let s = format!("{key}: []");
                        let at = s.len() - 1;
                        (s, at)
                    } else {
                        let s = format!("{key}: ");
                        let at = s.len();
                        (s, at)
                    };
                    items.push(Item {
                        label: name.clone(),
                        detail,
                        insert,
                        cursor: at,
                    });
                }
            }
        }
        Role::Value => {
            let nodes = container(v, &p.path, &p.scalars);
            let seg = match &p.key {
                Some(k) => Seg::Key(k.clone()),
                None => Seg::Index(0),
            };
            let targets = children(v, &nodes, &seg);
            for value in values_of(v, &targets) {
                let label = match &value {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                };
                if !label.to_lowercase().contains(&needle) {
                    continue;
                }
                let insert = value.to_string();
                items.push(Item {
                    detail: match &value {
                        Value::String(_) => tr("string"),
                        Value::Bool(_) => tr("boolean"),
                        Value::Null => tr("null"),
                        _ => tr("number"),
                    },
                    cursor: insert.len(),
                    insert,
                    label,
                });
            }
        }
    }
    Some(Completion {
        start: p.start,
        end,
        items,
    })
}

#[cfg(test)]
mod tests {
    use super::super::store::{
        CONFIG, ENDPOINT, OUTBOUND, ROUTE, sing_box_union, sing_box_validator,
    };
    use super::*;

    fn at(text: &str) -> (String, usize) {
        let c = text.find('|').unwrap();
        (text.replacen('|', "", 1), c)
    }

    fn labels(v: &SchemaValidator, marked: &str) -> Vec<String> {
        let (t, c) = at(marked);
        schema(v, &t, c, None)
            .map(|c| c.items.into_iter().map(|i| i.label).collect())
            .unwrap_or_default()
    }

    #[test]
    fn outbound_ids_as_raw_route_edit_offers_them() {
        let items = vec![
            ("proxy".to_owned(), "-1".to_owned()),
            ("direct".to_owned(), "-2".to_owned()),
            ("[Default] Tokyo".to_owned(), "7".to_owned()),
        ];
        let (t, c) = at("{\"rules\": [{\"outbound\": to|}]}");
        let done = outbounds(&t, c, &items).unwrap();
        assert_eq!(done.items.len(), 1);
        assert_eq!(done.items[0].insert, "7");
        assert_eq!(&t[done.start..done.end], "to");
        let (t, c) = at("{\"final\": |");
        assert_eq!(outbounds(&t, c, &items).unwrap().items.len(), 3);
        let (t, c) = at("{\"final\": \"|");
        assert!(outbounds(&t, c, &items).is_none());
        let (t, c) = at("{\"domain\": |");
        assert!(outbound_context(&t, c).is_none());
    }

    #[test]
    fn places() {
        let (t, c) = at("{\"a\": {\"b\": [1, {\"c\": |");
        let p = place(&t, c).unwrap();
        assert_eq!(p.role, Role::Value);
        assert_eq!(
            p.path,
            vec![Seg::Key("a".into()), Seg::Key("b".into()), Seg::Index(1)]
        );
        assert_eq!(p.key.as_deref(), Some("c"));
        let (t, c) = at("{\"a\": 1, \"se|");
        let p = place(&t, c).unwrap();
        assert_eq!(p.role, Role::Key);
        assert_eq!(p.partial, "se");
        assert!(p.quoted);
        assert_eq!(p.start, 9);
        assert!(place("{\"a\" ", 5).is_none());
    }

    #[test]
    fn keys_and_values_from_the_schema() {
        let v = sing_box_validator(CONFIG).unwrap();
        let top = labels(&v, "{|}");
        assert!(
            top.contains(&"inbounds".to_owned()) && top.contains(&"route".to_owned()),
            "{top:?}"
        );
        assert!(!labels(&v, "{\"log\": {}, |}").contains(&"log".to_owned()));
        assert_eq!(labels(&v, "{\"log\": {\"lev|"), ["level"]);
        let levels = labels(&v, "{\"log\": {\"level\": |");
        assert!(levels.contains(&"debug".to_owned()), "{levels:?}");
        assert_eq!(labels(&v, "{\"log\": {\"disabled\": |"), ["true", "false"]);
        // The variant picked by its type.
        let mixed = labels(&v, "{\"inbounds\": [{\"type\": \"mixed\", |");
        assert!(
            mixed.contains(&"listen_port".to_owned()) && !mixed.contains(&"uuid".to_owned()),
            "{mixed:?}"
        );
        let types = labels(&v, "{\"inbounds\": [{\"type\": \"mi|");
        assert!(types.contains(&"mixed".to_owned()), "{types:?}");

        let route = sing_box_validator(ROUTE).unwrap();
        let actions = labels(&route, "{\"rules\": [{\"action\": \"|\"}]}");
        assert!(
            actions.contains(&"route".to_owned()) && actions.contains(&"reject".to_owned()),
            "{actions:?}"
        );

        let custom = sing_box_union(&[OUTBOUND, ENDPOINT]).unwrap();
        let socks = labels(&custom, "{\"type\": \"socks\", |");
        assert!(
            socks.contains(&"server_port".to_owned()) && !socks.contains(&"peers".to_owned()),
            "{socks:?}"
        );
    }

    #[test]
    fn inserted_text() {
        let v = sing_box_validator(CONFIG).unwrap();
        let (t, c) = at("{\"lo|\"}");
        let done = schema(&v, &t, c, None).unwrap();
        let log = done.items.iter().find(|i| i.label == "log").unwrap();
        assert_eq!(log.insert, "\"log\": {}");
        assert_eq!(log.cursor, log.insert.len() - 1);
        assert_eq!(&t[done.start..done.end], "\"lo\"");
        // Renaming keeps the value.
        let (t, c) = at("{\"lo|\": {}}");
        let done = schema(&v, &t, c, None).unwrap();
        assert_eq!(
            done.items.iter().find(|i| i.label == "log").unwrap().insert,
            "\"log\""
        );
    }
}
