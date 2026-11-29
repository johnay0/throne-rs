//! `QJsonValue` / `QJsonDocument` semantics the Xray port relies on: the lenient conversions, Go's
//! case-folding key lookup, and Qt's own text output (custom profiles store it verbatim).

use serde_json::{Map, Value};

pub(crate) type Obj = Map<String, Value>;

/// `QJsonValue::toString()`: the string, or empty for any other kind.
pub(crate) fn text(v: Option<&Value>) -> String {
    v.and_then(Value::as_str).unwrap_or_default().to_owned()
}

/// `QJsonValue::toBool()`.
pub(crate) fn flag(v: Option<&Value>) -> bool {
    v.and_then(Value::as_bool).unwrap_or(false)
}

/// `QJsonValue::toObject()`: empty for anything but an object.
pub(crate) fn object(v: Option<&Value>) -> Obj {
    v.and_then(Value::as_object).cloned().unwrap_or_default()
}

/// `QJsonValue::toArray()`.
pub(crate) fn array(v: Option<&Value>) -> Vec<Value> {
    v.and_then(Value::as_array).cloned().unwrap_or_default()
}

/// `QJsonValue::toInt()`: a whole number in int range, else 0.
pub(crate) fn int(v: Option<&Value>) -> i64 {
    match v {
        Some(Value::Number(n)) => {
            if let Some(i) = n.as_i64() {
                return if (i64::from(i32::MIN)..=i64::from(i32::MAX)).contains(&i) {
                    i
                } else {
                    0
                };
            }
            match n.as_f64() {
                Some(d)
                    if d.fract() == 0.0 && d >= f64::from(i32::MIN) && d <= f64::from(i32::MAX) =>
                {
                    d as i64
                }
                _ => 0,
            }
        }
        _ => 0,
    }
}

/// `QJsonValue::toInteger()`: a whole number in qint64 range, else 0.
pub(crate) fn integer(v: Option<&Value>) -> i64 {
    match v {
        Some(Value::Number(n)) => n.as_i64().unwrap_or_else(|| match n.as_f64() {
            Some(d) if d.fract() == 0.0 && d.abs() < 9.2e18 => d as i64,
            _ => 0,
        }),
        _ => 0,
    }
}

/// Qt's shortest text for a double (`QByteArray::number(d, 'g', FloatingPointShortest)`).
pub(crate) fn number_text(d: f64) -> String {
    if d.fract() == 0.0 && d.abs() < 1e16 {
        return format!("{}", d as i64);
    }
    let s = format!("{d:e}");
    // Rust "1.5e20" → Qt "1.5e+20"; small magnitudes print positionally in both.
    if d.abs() >= 1e-4 && d.abs() < 1e16 {
        return format!("{d}");
    }
    match s.split_once('e') {
        Some((m, e)) if !e.starts_with('-') => format!("{m}e+{e:0>2}"),
        Some((m, e)) => format!("{m}e-{:0>2}", &e[1..]),
        None => s,
    }
}

/// `QJsonValue::toVariant().toString()`.
pub(crate) fn variant_text(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Bool(b)) => b.to_string(),
        Some(Value::Number(n)) => match n.as_i64() {
            Some(i) => i.to_string(),
            None => number_text(n.as_f64().unwrap_or(0.0)),
        },
        _ => String::new(),
    }
}

/// `QJsonValue::toVariant().toLongLong()` (a whole number, a number's integer part, or numeric text).
pub(crate) fn variant_long(v: Option<&Value>) -> i64 {
    match v {
        Some(Value::Number(n)) => n
            .as_i64()
            .unwrap_or_else(|| n.as_f64().map_or(0, |d| d.round() as i64)),
        Some(Value::String(s)) => s.trim().parse::<i64>().unwrap_or(0),
        Some(Value::Bool(b)) => i64::from(*b),
        _ => 0,
    }
}

/// `QString::compare(.., Qt::CaseInsensitive) == 0`.
pub(crate) fn same_name(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b) || a.to_lowercase() == b.to_lowercase()
}

/// Every key Go's case-folding decoder reads as `name`, in key order.
pub(crate) fn keys_named(o: &Obj, name: &str) -> Vec<String> {
    o.keys().filter(|k| same_name(k, name)).cloned().collect()
}

/// Removes every spelling of `name`; true when any went.
pub(crate) fn remove_named(o: &mut Obj, name: &str) -> bool {
    let keys = keys_named(o, name);
    for k in &keys {
        o.remove(k);
    }
    !keys.is_empty()
}

/// `QString2QJsonObject`: the text as a JSON object, empty when it is not one.
pub(crate) fn parse_object(text: &str) -> Obj {
    match serde_json::from_str::<Value>(text) {
        Ok(Value::Object(o)) => o,
        _ => Obj::new(),
    }
}

/// `QListStr2QJsonArray`: blank items are dropped.
pub(crate) fn string_array(items: &[String]) -> Value {
    Value::Array(
        items
            .iter()
            .filter(|s| !s.trim().is_empty())
            .map(|s| Value::String(s.clone()))
            .collect(),
    )
}

/// `jsonObjectToQStringList`: name, value, name, value… in key order.
pub(crate) fn object_to_pairs(o: &Obj) -> Vec<String> {
    let mut out = Vec::with_capacity(o.len() * 2);
    for (k, v) in o {
        out.push(k.clone());
        out.push(text(Some(v)));
    }
    out
}

/// `qStringListToJsonObject`: an odd list gives an empty object.
pub(crate) fn pairs_to_object(list: &[String]) -> Obj {
    let mut out = Obj::new();
    if !list.len().is_multiple_of(2) {
        return out;
    }
    for pair in list.chunks(2) {
        out.insert(pair[0].clone(), Value::String(pair[1].clone()));
    }
    out
}

/// `QJsonArray2QListString`.
pub(crate) fn array_strings(items: &[Value]) -> Vec<String> {
    items.iter().map(|i| text(Some(i))).collect()
}

fn escape(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

fn scalar(v: &Value, out: &mut String) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => match n.as_i64() {
            Some(i) => out.push_str(&i.to_string()),
            None => out.push_str(&number_text(n.as_f64().unwrap_or(0.0))),
        },
        Value::String(s) => escape(s, out),
        _ => {}
    }
}

fn write(v: &Value, indent: usize, compact: bool, out: &mut String) {
    let pad = |n: usize| " ".repeat(4 * n);
    match v {
        Value::Object(o) => {
            out.push_str(if compact { "{" } else { "{\n" });
            let n = o.len();
            for (i, (k, item)) in o.iter().enumerate() {
                if !compact {
                    out.push_str(&pad(indent + 1));
                }
                escape(k, out);
                out.push_str(if compact { ":" } else { ": " });
                write(item, indent + 1, compact, out);
                if i + 1 < n {
                    out.push_str(if compact { "," } else { ",\n" });
                } else if !compact {
                    out.push('\n');
                }
            }
            if !compact {
                out.push_str(&pad(indent));
            }
            out.push('}');
        }
        Value::Array(a) => {
            out.push_str(if compact { "[" } else { "[\n" });
            let n = a.len();
            for (i, item) in a.iter().enumerate() {
                if !compact {
                    out.push_str(&pad(indent + 1));
                }
                write(item, indent + 1, compact, out);
                if i + 1 < n {
                    out.push_str(if compact { "," } else { ",\n" });
                } else if !compact {
                    out.push('\n');
                }
            }
            if !compact {
                out.push_str(&pad(indent));
            }
            out.push(']');
        }
        other => scalar(other, out),
    }
}

/// `QJsonDocument(value).toJson(Indented)` of an object or an array.
pub(crate) fn qt_indented_value(v: &Value) -> String {
    let mut out = String::new();
    write(v, 0, false, &mut out);
    out.push('\n');
    out
}

/// `QJsonDocument(value).toJson(Compact)` of an object or an array.
pub(crate) fn qt_compact_value(v: &Value) -> String {
    let mut out = String::new();
    write(v, 0, true, &mut out);
    out
}

/// `QJsonDocument(object).toJson(Indented)`.
pub(crate) fn qt_indented(o: &Obj) -> String {
    let mut out = String::new();
    write(&Value::Object(o.clone()), 0, false, &mut out);
    out.push('\n');
    out
}

/// `QJsonDocument(object).toJson(Compact)`.
pub(crate) fn qt_compact(o: &Obj) -> String {
    let mut out = String::new();
    write(&Value::Object(o.clone()), 0, true, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn qt_text() {
        let o = json!({"b": [1, "x"], "a": {}, "c": {"d": true}, "e": []});
        assert_eq!(
            qt_indented(o.as_object().unwrap()),
            "{\n    \"a\": {\n    },\n    \"b\": [\n        1,\n        \"x\"\n    ],\n    \"c\": {\n        \"d\": true\n    },\n    \"e\": [\n    ]\n}\n"
        );
        assert_eq!(
            qt_compact(o.as_object().unwrap()),
            "{\"a\":{},\"b\":[1,\"x\"],\"c\":{\"d\":true},\"e\":[]}"
        );
    }
}
