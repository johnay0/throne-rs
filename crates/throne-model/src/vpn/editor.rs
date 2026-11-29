//! What 1.4.5's OpenVPN editor (`edit_openvpn.cpp`) checks beyond `Validate`: the Advanced options
//! (`OpenVPNAdvancedOptions`, `ExportAdvancedJson`, `ApplyAdvancedJson`), the Advanced JSON editor's shape
//! check (`shapeIssues`) and its `advancedIssues`, and the page's own rules.

use serde_json::Value;

use super::{Obj, OpenVpn, bad, one_of, ovpn_checks as oc};
use crate::diag::{Issue, Severity};
use crate::xray::checks::{self, Check};

/// `OpenVPNOptionKind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OptionKind {
    String,
    Bool,
    Int,
    Int64,
    Lines,
    Servers,
    PullFilters,
}

use OptionKind as K;

/// `OpenVPNAdvancedOptions()`: the options the profile page leaves to its Advanced editor.
pub const ADVANCED_OPTIONS: &[(&str, OptionKind)] = &[
    ("mode", K::String),
    ("topology", K::String),
    ("auth_retry", K::String),
    ("remote_random", K::Bool),
    ("address", K::Lines),
    ("peer_address", K::String),
    ("peer_address_ipv6", K::String),
    ("servers", K::Servers),
    ("static_key", K::Lines),
    ("static_key_path", K::String),
    ("key_direction", K::String),
    ("cipher", K::String),
    ("tls.server_name", K::String),
    ("tls.server_name_type", K::String),
    ("tls.certificate_path", K::String),
    ("tls.client_certificate_path", K::String),
    ("tls.client_key_path", K::String),
    ("tls.control_wrap.key_path", K::String),
    ("tls.peer_fingerprint", K::Lines),
    ("tls.crl_path", K::String),
    ("tls.remote_certificate_ku", K::Lines),
    ("tls.remote_certificate_eku", K::String),
    ("tls.remote_certificate_tls", K::String),
    ("tls.certificate_profile", K::String),
    ("tls.ns_certificate_type", K::String),
    ("tls.version_min", K::String),
    ("tls.version_max", K::String),
    ("tls.cipher", K::String),
    ("tls.groups", K::String),
    ("data_ciphers", K::Lines),
    ("data_ciphers_fallback", K::String),
    ("auth", K::String),
    ("mss_fix", K::Int),
    ("mss_fix_disabled", K::Bool),
    ("mss_fix_mode", K::String),
    ("fragment", K::Int),
    ("replay_window", K::Int),
    ("replay_window_time", K::String),
    ("compression", K::String),
    ("compression_lzo", K::String),
    ("allow_compression", K::String),
    ("route_no_pull", K::Bool),
    ("routes", K::Lines),
    ("route_gateway", K::String),
    ("route_metric", K::Int),
    ("redirect_gateway", K::Bool),
    ("redirect_gateway_flags", K::Lines),
    ("redirect_private", K::Bool),
    ("block_ipv6", K::Bool),
    ("pull_filters", K::PullFilters),
    ("ping_interval", K::String),
    ("ping_restart", K::String),
    ("ping_restart_disabled", K::Bool),
    ("renegotiate_interval", K::String),
    ("renegotiate_disabled", K::Bool),
    ("renegotiate_bytes", K::Int64),
    ("renegotiate_packets", K::Int64),
    ("tls_timeout", K::String),
    ("handshake_window", K::String),
    ("explicit_exit_notify", K::Int),
];

/// The option paths alone, for placing issues.
pub const ADVANCED_PATHS: &[&str] = &[
    "mode",
    "topology",
    "auth_retry",
    "remote_random",
    "address",
    "peer_address",
    "peer_address_ipv6",
    "servers",
    "static_key",
    "static_key_path",
    "key_direction",
    "cipher",
    "tls.server_name",
    "tls.server_name_type",
    "tls.certificate_path",
    "tls.client_certificate_path",
    "tls.client_key_path",
    "tls.control_wrap.key_path",
    "tls.peer_fingerprint",
    "tls.crl_path",
    "tls.remote_certificate_ku",
    "tls.remote_certificate_eku",
    "tls.remote_certificate_tls",
    "tls.certificate_profile",
    "tls.ns_certificate_type",
    "tls.version_min",
    "tls.version_max",
    "tls.cipher",
    "tls.groups",
    "data_ciphers",
    "data_ciphers_fallback",
    "auth",
    "mss_fix",
    "mss_fix_disabled",
    "mss_fix_mode",
    "fragment",
    "replay_window",
    "replay_window_time",
    "compression",
    "compression_lzo",
    "allow_compression",
    "route_no_pull",
    "routes",
    "route_gateway",
    "route_metric",
    "redirect_gateway",
    "redirect_gateway_flags",
    "redirect_private",
    "block_ipv6",
    "pull_filters",
    "ping_interval",
    "ping_restart",
    "ping_restart_disabled",
    "renegotiate_interval",
    "renegotiate_disabled",
    "renegotiate_bytes",
    "renegotiate_packets",
    "tls_timeout",
    "handshake_window",
    "explicit_exit_notify",
];

/// `pageKeys()`: the fields the profile page sets.
const PAGE_KEYS: &[&str] = &[
    "server",
    "server_port",
    "network",
    "username",
    "password",
    "static_challenge",
    "static_challenge_echo",
    "mtu",
    "otp_profile_id",
    "only_advertised_routes",
    "tunnel_dns",
    "tls.certificate",
    "tls.client_certificate",
    "tls.client_key",
    "tls.control_wrap.type",
    "tls.control_wrap.key",
    "tls.control_wrap.direction",
];

fn option(path: &str) -> Option<OptionKind> {
    ADVANCED_OPTIONS
        .iter()
        .find(|(p, _)| *p == path)
        .map(|(_, k)| *k)
}

fn holds_options(path: &str) -> bool {
    ADVANCED_OPTIONS
        .iter()
        .any(|(p, _)| p.strip_prefix(path).is_some_and(|r| r.starts_with('.')))
}

/// `advancedField`: `Validate` names list entries like `servers[1].server`.
pub fn advanced_field(field: &str) -> bool {
    option(field.split('[').next().unwrap_or(field)).is_some()
}

fn json_at<'a>(o: &'a Obj, path: &str) -> Option<&'a Value> {
    let mut parts = path.split('.');
    let mut cur = o.get(parts.next()?)?;
    for p in parts {
        cur = cur.as_object()?.get(p)?;
    }
    Some(cur)
}

fn json_set(o: &mut Obj, path: &str, value: Value) {
    match path.split_once('.') {
        None => {
            o.insert(path.into(), value);
        }
        Some((head, rest)) => {
            let entry = o.entry(head).or_insert_with(|| Value::Object(Obj::new()));
            if !entry.is_object() {
                *entry = Value::Object(Obj::new());
            }
            if let Value::Object(m) = entry {
                json_set(m, rest, value);
            }
        }
    }
}

/// `ovpnDefaultValue`: what `ParseFromJson` reads back as the option's default.
fn default_value(kind: OptionKind) -> Value {
    match kind {
        K::String => "".into(),
        K::Bool => false.into(),
        K::Int | K::Int64 => 0.into(),
        _ => Value::Array(Vec::new()),
    }
}

/// `ExportAdvancedJson` of a stored bean: the Advanced options that are set, in the stored keys.
pub fn export_advanced(bean: &Obj) -> Obj {
    let Some(p) = OpenVpn::from_json(bean, false) else {
        return Obj::new();
    };
    let mut all = p.to_json();
    // The wrap exports nothing without its type, which the profile page sets.
    if !p.tls.control_wrap.key_path.is_empty() {
        json_set(
            &mut all,
            "tls.control_wrap.key_path",
            p.tls.control_wrap.key_path.clone().into(),
        );
    }
    let mut advanced = Obj::new();
    for (path, _) in ADVANCED_OPTIONS {
        if let Some(v) = json_at(&all, path) {
            json_set(&mut advanced, path, v.clone());
        }
    }
    advanced
}

/// `ApplyAdvancedJson`: every Advanced option of `bean` becomes what `advanced` holds, or its default; nothing
/// else changes.
pub fn apply_advanced(bean: &mut Obj, advanced: &Obj) {
    for (path, kind) in ADVANCED_OPTIONS {
        let value = json_at(advanced, path)
            .cloned()
            .unwrap_or_else(|| default_value(*kind));
        json_set(bean, path, value);
    }
}

fn type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn expected(types: &[&str], v: &Value, pointer: &str) -> String {
    format!(
        "{pointer}: Expected {}, got {}",
        types.join(" or "),
        type_name(v)
    )
}

fn item_fields(kind: OptionKind) -> &'static [(&'static str, OptionKind)] {
    match kind {
        K::Servers => &[
            ("server", K::String),
            ("server_port", K::Int),
            ("network", K::String),
        ],
        K::PullFilters => &[("action", K::String), ("text", K::String)],
        _ => &[],
    }
}

fn check_value(kind: OptionKind, v: &Value, pointer: &str, out: &mut Vec<String>) {
    match kind {
        K::String if !v.is_string() => out.push(expected(&["string"], v, pointer)),
        K::Bool if !v.is_boolean() => out.push(expected(&["boolean"], v, pointer)),
        K::Int | K::Int64 => {
            let integral = match v {
                Value::Number(n) => {
                    n.is_i64() || n.is_u64() || n.as_f64().is_some_and(|f| f.fract() == 0.0)
                }
                _ => false,
            };
            if !integral {
                return out.push(expected(&["integer"], v, pointer));
            }
            let n = v.as_f64().unwrap_or(0.0);
            let max = if kind == K::Int {
                f64::from(i32::MAX)
            } else {
                i64::MAX as f64
            };
            if n > max {
                let shown = if kind == K::Int {
                    i32::MAX.to_string()
                } else {
                    "9.223372036854776e+18".to_owned()
                };
                out.push(format!("{pointer}: Value must be at most {shown}"));
            } else if n < 0.0 {
                out.push(format!("{pointer}: Value must be at least 0"));
            }
        }
        K::Lines => match v {
            Value::String(_) => {}
            Value::Array(a) => {
                for (i, e) in a.iter().enumerate() {
                    if !e.is_string() {
                        out.push(expected(&["string"], e, &format!("{pointer}/{i}")));
                    }
                }
            }
            _ => out.push(expected(&["string", "array"], v, pointer)),
        },
        K::Servers | K::PullFilters => {
            let Value::Array(a) = v else {
                return out.push(expected(&["array"], v, pointer));
            };
            for (i, item) in a.iter().enumerate() {
                let at = format!("{pointer}/{i}");
                let Value::Object(m) = item else {
                    out.push(expected(&["object"], item, &at));
                    continue;
                };
                for (key, value) in m {
                    match item_fields(kind).iter().find(|(f, _)| f == key) {
                        Some((_, k)) => check_value(*k, value, &format!("{at}/{key}"), out),
                        None => out.push(format!("{at}/{key}: Unknown field \"{key}\"")),
                    }
                }
            }
        }
        _ => {}
    }
}

fn check_object(o: &Obj, prefix: &str, pointer: &str, out: &mut Vec<String>) {
    for (key, value) in o {
        let path = format!("{prefix}{key}");
        let at = format!("{pointer}/{key}");
        if let Some(kind) = option(&path) {
            check_value(kind, value, &at, out);
        } else if holds_options(&path) {
            match value {
                Value::Object(m) => check_object(m, &format!("{path}."), &at, out),
                _ => out.push(expected(&["object"], value, &at)),
            }
        } else if PAGE_KEYS.contains(&path.as_str()) {
            out.push(format!("{at}: Set \"{path}\" on the profile page."));
        } else {
            out.push(format!("{at}: Unknown field \"{key}\""));
        }
    }
}

/// `shapeIssues`: unknown keys and values of the wrong type, which applying the document would drop; each as
/// "/json/pointer: message".
pub fn shape_issues(root: &Value) -> Vec<String> {
    let mut out = Vec::new();
    match root {
        Value::Object(o) => check_object(o, "", "", &mut out),
        other => out.push(expected(&["object"], other, "/")),
    }
    out
}

/// `advancedIssues`: `Validate` and the checks the Advanced controls had, for the Advanced options of the edited
/// bean; `editor` adds the notes about the page (warnings).
pub fn advanced_issues(bean: &Obj, editor: bool) -> Vec<Issue> {
    let Some(o) = OpenVpn::from_json(bean, false) else {
        return Vec::new();
    };
    let mut all = o.type_issues();
    let mut add = |field: &str, c: Check, severity: Severity| {
        if let Some(m) = c {
            all.push(Issue::new(severity, field, m, ""));
        }
    };
    let e = Severity::Error;
    let int = |n: i64, max: i64| checks::int(&n.to_string(), 0, max);
    add("mss_fix", int(o.mss_fix, 65535), e);
    add("route_metric", int(o.route_metric, i64::from(i32::MAX)), e);
    add("renegotiate_bytes", int(o.renegotiate_bytes, i64::MAX), e);
    add(
        "renegotiate_packets",
        int(o.renegotiate_packets, i64::MAX),
        e,
    );
    add(
        "explicit_exit_notify",
        int(o.explicit_exit_notify, i64::from(i32::MAX)),
        e,
    );
    add(
        "compression",
        one_of(
            &o.compression,
            &[
                "none", "no", "lz4", "lz4-v2", "stub", "stub-v2", "disabled", "off",
            ],
        ),
        e,
    );
    add(
        "compression_lzo",
        one_of(
            &o.compression_lzo,
            &["none", "no", "yes", "adaptive", "asym", "disabled", "off"],
        ),
        e,
    );
    add(
        "allow_compression",
        one_of(&o.allow_compression, &["no", "asym", "yes"]),
        e,
    );
    let conflicts = o.mode_conflicts();
    // The page sets the wrap's type; only a key path here is in the mode's way.
    if !o.tls.control_wrap.key_path.is_empty() && conflicts.contains(&"tls.control_wrap") {
        add(
            "tls.control_wrap.key_path",
            o.mode_conflict("tls.control_wrap"),
            e,
        );
    }
    if editor {
        let w = Severity::Warning;
        let tls = &o.tls;
        add(
            "tls.certificate_path",
            oc::material_conflict(&tls.certificate, &tls.certificate_path),
            w,
        );
        add(
            "tls.client_certificate_path",
            oc::material_conflict(&tls.client_certificate, &tls.client_certificate_path),
            w,
        );
        add(
            "tls.client_key_path",
            oc::material_conflict(&tls.client_key, &tls.client_key_path),
            w,
        );
        add(
            "tls.control_wrap.key_path",
            oc::material_conflict(&tls.control_wrap.key, &tls.control_wrap.key_path),
            w,
        );
        if conflicts.iter().any(|k| option(k).is_none()) {
            add(
                "mode",
                bad(
                    "Static key mode does not use the credentials, certificates or control channel wrap on the profile page; clear them there.",
                ),
                w,
            );
        }
    }
    all.retain(|i| advanced_field(&i.field));
    all
}

/// `Validation::Rules::Int(min, max)` on an editor's text (empty allowed).
pub fn int_rule(text: &str, min: i64, max: i64) -> Option<String> {
    checks::int(text, min, max)
}

/// `Checks::OpenConnectReportedOs`.
pub fn reported_os(flavor: &str, os: &str) -> Option<String> {
    super::oc_checks::reported_os(flavor, os)
}

/// `Checks::OtpPlaceholderUnbound`, which the editors raise as errors on their credential rows.
pub fn otp_unbound(value: &str, otp_profile_id: i64) -> Option<String> {
    super::otp_placeholder_unbound(value, otp_profile_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn obj(v: Value) -> Obj {
        v.as_object().cloned().unwrap()
    }

    #[test]
    fn export_and_apply_advanced() {
        let bean = obj(
            json!({"type": "openvpn", "server": "v", "server_port": 1194, "username": "u",
            "mode": "tls", "routes": ["10.0.0.0/8"], "tls": {"server_name": "s", "certificate": ["X"],
            "control_wrap": {"key_path": "/k"}}}),
        );
        let adv = export_advanced(&bean);
        assert_eq!(
            Value::Object(adv.clone()),
            json!({"mode": "tls", "routes": ["10.0.0.0/8"], "tls": {"server_name": "s",
                   "control_wrap": {"key_path": "/k"}}})
        );
        let mut edited = bean.clone();
        apply_advanced(&mut edited, &obj(json!({"mss_fix": 1400})));
        let p = OpenVpn::from_json(&edited, false).unwrap().to_json();
        assert_eq!(p["mss_fix"], 1400);
        assert!(p.get("routes").is_none());
        assert!(p.get("mode").is_none());
        assert_eq!(p["username"], "u");
        assert_eq!(p["tls"]["certificate"], json!(["X"]));
    }

    #[test]
    fn shape() {
        let issues = shape_issues(&json!({"mode": 1, "username": "u", "bogus": 1,
            "servers": [{"server": "a", "server_port": -1, "x": 1}], "tls": {"control_wrap": {"type": "tls_auth"}},
            "route_metric": 1.5, "routes": "10.0.0.0/8"}));
        assert!(
            issues.contains(&"/mode: Expected string, got number".to_owned()),
            "{issues:?}"
        );
        assert!(issues.contains(&"/username: Set \"username\" on the profile page.".to_owned()));
        assert!(issues.contains(&"/bogus: Unknown field \"bogus\"".to_owned()));
        assert!(issues.contains(&"/servers/0/server_port: Value must be at least 0".to_owned()));
        assert!(issues.contains(&"/servers/0/x: Unknown field \"x\"".to_owned()));
        assert!(
            issues.contains(
                &"/tls/control_wrap/type: Set \"tls.control_wrap.type\" on the profile page."
                    .to_owned()
            )
        );
        assert!(issues.contains(&"/route_metric: Expected integer, got number".to_owned()));
        assert_eq!(issues.len(), 7, "{issues:?}");
        assert_eq!(shape_issues(&json!([])), ["/: Expected object, got array"]);
    }

    #[test]
    fn advanced_checks() {
        let bean = obj(
            json!({"type": "openvpn", "mss_fix": 70000, "compression": "zip",
            "servers": [{"server": "a b", "server_port": 1194}],
            "tls": {"certificate": ["X"], "certificate_path": "/ca"}}),
        );
        let issues = advanced_issues(&bean, true);
        let fields: Vec<&str> = issues.iter().map(|i| i.field.as_str()).collect();
        assert!(fields.contains(&"mss_fix"), "{issues:?}");
        assert!(fields.contains(&"compression"));
        assert!(fields.contains(&"servers[0].server"));
        assert!(
            issues
                .iter()
                .any(|i| i.field == "tls.certificate_path" && !i.is_error())
        );
        assert!(
            !fields.contains(&"tls.certificate"),
            "page fields are left out"
        );
        assert!(
            advanced_issues(&bean, false)
                .iter()
                .all(|i| i.field != "tls.certificate_path")
        );
    }
}
