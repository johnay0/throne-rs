//! Generates Rust types from the Go core's schema (proto/libcore.proto is a verbatim copy of
//! Throne's core/gen/libcore.proto) plus `WireDefaults` impls.
//!
//! Throne's C++ protobuf library (simple-protobuf) declares `optional T f = 1 [default = X]` as
//! `std::optional<T> f = X`, so every defaulted field is always on the wire, and the Go core
//! dereferences several of them without nil checks (e.g. `*in.NeedExtraProcess` in Start).
//! prost leaves unset optionals off the wire, so the client fills declared defaults before sending.

use std::fmt::Write as _;
use std::path::PathBuf;

use heck::ToUpperCamelCase;

const RUST_KEYWORDS: &[&str] = &[
    "type", "match", "ref", "move", "fn", "use", "self", "in", "loop", "where", "async", "await",
    "box", "mod", "impl", "struct", "enum",
];

/// (proto type, field name, default literal)
type DefaultedField = (String, String, String);

fn main() {
    let proto = "../../proto/libcore.proto";
    println!("cargo:rerun-if-changed={proto}");
    prost_build::Config::new()
        .compile_protos(&[proto], &["../../proto"])
        .expect("compile libcore.proto (is protoc installed?)");

    let text = std::fs::read_to_string(proto).expect("read proto");
    let mut out = String::new();
    let mut messages: Vec<(String, Vec<DefaultedField>)> = Vec::new();
    for raw in text.lines() {
        let line = raw.split("//").next().unwrap_or_default().trim();
        if let Some(rest) = line.strip_prefix("message ") {
            let name = rest.trim_end_matches('{').trim().to_owned();
            messages.push((name, Vec::new()));
            continue;
        }
        let Some(rest) = line.strip_prefix("optional ") else {
            continue;
        };
        let Some((decl, opts)) = rest.split_once('[') else {
            continue;
        };
        let Some(default) = opts
            .trim()
            .strip_prefix("default")
            .and_then(|d| d.trim().strip_prefix('='))
            .map(|d| d.trim_end_matches(';').trim().trim_end_matches(']').trim())
        else {
            continue;
        };
        let mut parts = decl.split_whitespace();
        let (Some(ty), Some(field)) = (parts.next(), parts.next()) else {
            continue;
        };
        let (_, fields) = messages.last_mut().expect("field outside message");
        fields.push((ty.to_owned(), field.to_owned(), default.to_owned()));
    }
    for (name, fields) in &messages {
        let _ = writeln!(
            out,
            "impl crate::WireDefaults for crate::libcore::{} {{",
            name.to_upper_camel_case()
        );
        let _ = writeln!(out, "    fn fill_wire_defaults(&mut self) {{");
        for (ty, field, default) in fields {
            let ident = if RUST_KEYWORDS.contains(&field.as_str()) {
                format!("r#{field}")
            } else {
                field.clone()
            };
            let fill = match ty.as_str() {
                "string" => format!("get_or_insert_with(|| {default}.to_owned())"),
                "bool" | "int32" | "int64" | "uint32" | "uint64" | "sint32" | "sint64" => {
                    format!("get_or_insert({default})")
                }
                other => panic!("unhandled defaulted type {other} for {name}.{field}"),
            };
            let _ = writeln!(out, "        self.{ident}.{fill};");
        }
        let _ = writeln!(out, "    }}\n}}");
    }
    let dest = PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("wire_defaults.rs");
    std::fs::write(dest, out).expect("write wire_defaults.rs");
}
