//! Routing-profile editing: Throne 1.4.5's `Engine::RouteService` (`src/engine/services/RouteService.cpp`)
//! with the parts of `RouteProfile` and `RouteRule` it relies on (simple rules, endpoint rules, attribute
//! reading and writing, validation). The database and the profiles it looks at come in through [`RouteEnv`].

pub(crate) mod checks;
pub mod editor;
pub(crate) mod regex;
pub mod toggle;

use serde_json::{Map, Value, json};

use crate::route::{ATTRIBUTES, AttrValue, BLOCK_ID, DIRECT_ID, PROXY_ID, WARP_BYPASS_ID};
use crate::{Profile, RouteDns, RouteRule};

/// `ruleType`; persisted as the raw int.
pub mod rule_type {
    pub const CUSTOM: i64 = 0;
    pub const SIMPLE_ADDRESS_PROXY: i64 = 1;
    pub const SIMPLE_ADDRESS_BYPASS: i64 = 2;
    pub const SIMPLE_ADDRESS_BLOCK: i64 = 3;
    pub const SIMPLE_PROCESS_NAME_PROXY: i64 = 4;
    pub const SIMPLE_PROCESS_NAME_BYPASS: i64 = 5;
    pub const SIMPLE_PROCESS_NAME_BLOCK: i64 = 6;
    pub const SIMPLE_PROCESS_PATH_PROXY: i64 = 7;
    pub const SIMPLE_PROCESS_PATH_BYPASS: i64 = 8;
    pub const SIMPLE_PROCESS_PATH_BLOCK: i64 = 9;
    pub const SIMPLE_ADDRESS_WARP_BYPASS: i64 = 10;
    pub const SIMPLE_PROCESS_NAME_WARP_BYPASS: i64 = 11;
    pub const SIMPLE_PROCESS_PATH_WARP_BYPASS: i64 = 12;
    pub const ENDPOINT_PREFERRED_BY: i64 = 13;
}
use rule_type as rt;

const TOKENS: [&str; 14] = [
    "custom",
    "simple_address_proxy",
    "simple_address_bypass",
    "simple_address_block",
    "simple_process_name_proxy",
    "simple_process_name_bypass",
    "simple_process_name_block",
    "simple_process_path_proxy",
    "simple_process_path_bypass",
    "simple_process_path_block",
    "simple_address_warp_bypass",
    "simple_process_name_warp_bypass",
    "simple_process_path_warp_bypass",
    "endpoint_preferred_by",
];

/// `ruleTypeToToken`.
pub fn rule_type_token(kind: i64) -> &'static str {
    usize::try_from(kind)
        .ok()
        .and_then(|i| TOKENS.get(i))
        .copied()
        .unwrap_or("custom")
}

/// `tokenToRuleType`.
pub fn token_rule_type(token: &str) -> i64 {
    TOKENS
        .iter()
        .skip(1)
        .position(|t| *t == token)
        .map_or(rt::CUSTOM, |i| i as i64 + 1)
}

/// `ruleTypeToString`.
pub(crate) fn rule_type_string(kind: i64) -> &'static str {
    match kind {
        rt::CUSTOM => "custom",
        rt::SIMPLE_ADDRESS_PROXY => "Simple Address Proxy",
        rt::SIMPLE_ADDRESS_BYPASS => "Simple Address Bypass",
        rt::SIMPLE_ADDRESS_BLOCK => "Simple Address Block",
        rt::SIMPLE_PROCESS_NAME_PROXY => "Simple Process Name Proxy",
        rt::SIMPLE_PROCESS_NAME_BYPASS => "Simple Process Name Bypass",
        rt::SIMPLE_PROCESS_NAME_BLOCK => "Simple Process Name Block",
        rt::SIMPLE_PROCESS_PATH_PROXY => "Simple Process Path Proxy",
        rt::SIMPLE_PROCESS_PATH_BYPASS => "Simple Process Path Bypass",
        rt::SIMPLE_PROCESS_PATH_BLOCK => "Simple Process Path Block",
        rt::SIMPLE_ADDRESS_WARP_BYPASS => "Simple Address Warp-bypass",
        rt::SIMPLE_PROCESS_NAME_WARP_BYPASS => "Simple Process Name Warp-bypass",
        rt::SIMPLE_PROCESS_PATH_WARP_BYPASS => "Simple Process Path Warp-bypass",
        rt::ENDPOINT_PREFERRED_BY => "Endpoint",
        _ => "invalid",
    }
}

pub(crate) fn is_simple_address(kind: i64) -> bool {
    matches!(
        kind,
        rt::SIMPLE_ADDRESS_PROXY
            | rt::SIMPLE_ADDRESS_BYPASS
            | rt::SIMPLE_ADDRESS_BLOCK
            | rt::SIMPLE_ADDRESS_WARP_BYPASS
    )
}

/// What the routing profile's code reads from outside it: profiles, the rule-set list, the global settings.
pub trait RouteEnv {
    fn profile(&self, id: i64) -> Option<Profile>;
    /// `routeRuleKnownRuleSet`: a built-in rule-set name.
    fn known_rule_set(&self, name: &str) -> bool;
    /// `ProcessRules::KnownSpelling`: how the core reports a program spelled with another case, else empty.
    fn known_spelling(&self, attr: &str, value: &str) -> String;
    /// `RouteDns::Global()`.
    fn global_dns(&self) -> RouteDns;
    /// `DnsAddressListProblem`: empty when the list is usable.
    fn dns_list_problem(&self, text: &str) -> String;
}

/// A rule as the editor holds it: the stored rule and whether it came from the profile's remote source.
#[derive(Debug, Clone, PartialEq)]
pub struct DraftRule {
    pub rule: RouteRule,
    pub remote: bool,
}

impl DraftRule {
    fn new(rule: RouteRule) -> Self {
        Self {
            rule,
            remote: false,
        }
    }
}

/// A whole routing profile (`Configs::RouteProfile`), every stored field.
#[derive(Debug, Clone, PartialEq)]
pub struct RouteDraft {
    pub id: i64,
    pub name: String,
    pub default_outbound_id: i64,
    pub is_raw: bool,
    pub raw_route: String,
    pub prevent_modifications: bool,
    pub is_remote: bool,
    pub remote_url: String,
    pub auto_update: bool,
    pub remote_last_update: i64,
    pub source_gid: i64,
    pub endpoint_profile_ids: Vec<i64>,
    pub inner_hop_endpoint_ids: Vec<i64>,
    pub custom_dns: bool,
    pub dns: Option<RouteDns>,
    pub rules: Vec<DraftRule>,
}

impl Default for RouteDraft {
    /// `RoutesRepo::NewRouteProfile()`.
    fn default() -> Self {
        Self {
            id: -1,
            name: String::new(),
            default_outbound_id: PROXY_ID,
            is_raw: false,
            raw_route: String::new(),
            prevent_modifications: false,
            is_remote: false,
            remote_url: String::new(),
            auto_update: false,
            remote_last_update: 0,
            source_gid: -1,
            endpoint_profile_ids: Vec::new(),
            inner_hop_endpoint_ids: Vec::new(),
            custom_dns: false,
            dns: None,
            rules: Vec::new(),
        }
    }
}

/// `RouteDns::ToJson`.
pub fn route_dns_json(d: &RouteDns) -> Value {
    json!({
        "remote_dns": d.remote_dns,
        "remote_dns_disable_ipv6": d.remote_dns_disable_ipv6,
        "direct_dns": d.direct_dns,
        "direct_dns_disable_ipv6": d.direct_dns_disable_ipv6,
        "dns_final_out": d.dns_final_out,
        "enable_dns_routing": d.enable_dns_routing,
        "fake_dns": d.fake_dns,
        "fakeip_disable_ipv6": d.fakeip_disable_ipv6,
    })
}

/// `RouteDns::Problem`.
pub(crate) fn dns_problem(env: &dyn RouteEnv, d: &RouteDns) -> Option<String> {
    let why = env.dns_list_problem(&d.remote_dns);
    if !why.is_empty() {
        return Some(format!("Remote DNS \"{}\": {why}", d.remote_dns));
    }
    let why = env.dns_list_problem(&d.direct_dns);
    if !why.is_empty() {
        return Some(format!("Direct DNS \"{}\": {why}", d.direct_dns));
    }
    if d.dns_final_out != "remote" && d.dns_final_out != "direct" {
        return Some(format!(
            "The default DNS server must be remote or direct, not \"{}\".",
            d.dns_final_out
        ));
    }
    None
}

// ---- the attribute table ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum Input {
    Bool,
    Select,
    Text,
}

/// A check's problem: (an error rather than a warning, the message).
type Found = Option<(bool, String)>;
type Check = fn(&dyn RouteEnv, &str) -> Found;

/// One row of `RouteRule::attribute_table()`: what the editor needs beyond the stored member.
struct Meta {
    name: &'static str,
    input: Input,
    matching: bool,
    not_on_darwin: bool,
    scope: &'static [&'static str],
    values: fn() -> Vec<&'static str>,
    check: Option<Check>,
    unset: Option<fn(&str) -> bool>,
}

const ROUTE_LIKE: &[&str] = &["route", "route-options", "bypass"];

fn no_values() -> Vec<&'static str> {
    Vec::new()
}

fn err(m: Option<String>) -> Found {
    m.map(|m| (true, m))
}

fn warn(m: Option<String>) -> Found {
    m.map(|m| (false, m))
}

fn protocol_values() -> Vec<&'static str> {
    vec![
        "",
        "http",
        "tls",
        "quic",
        "stun",
        "dns",
        "bittorrent",
        "dtls",
        "ssh",
        "rdp",
        "ntp",
    ]
}

fn action_values() -> Vec<&'static str> {
    let mut actions = vec![
        "route",
        "reject",
        "hijack-dns",
        "route-options",
        "sniff",
        "resolve",
    ];
    if cfg!(target_os = "linux") {
        actions.insert(1, "bypass");
    }
    actions
}

fn spoof_method_values() -> Vec<&'static str> {
    vec![
        "",
        "wrong-sequence",
        "wrong-checksum",
        "wrong-ack",
        "wrong-md5",
        "wrong-timestamp",
    ]
}

fn method_values() -> Vec<&'static str> {
    vec!["", "default", "drop", "reply"]
}

fn strategy_values() -> Vec<&'static str> {
    vec!["", "ipv4_only", "ipv6_only", "prefer_ipv4", "prefer_ipv6"]
}

fn domain_problem(_: &dyn RouteEnv, value: &str) -> Found {
    let message = if value.contains("://") {
        "Write only the domain, without a scheme such as https://; as written, this never matches."
    } else if value.chars().any(char::is_whitespace) {
        "A domain has no spaces in it, so this never matches."
    } else if value.contains('/') {
        "Write only the domain, without a path; as written, this never matches."
    } else if value.contains(':') {
        "A domain has no port or ':' in it, so this never matches; match ports and IP addresses with conditions of their own."
    } else if value != value.to_lowercase() {
        "The core compares lowercase host names, so this never matches; write it in lowercase."
    } else {
        return None;
    };
    warn(Some(message.into()))
}

fn regex_problem(_: &dyn RouteEnv, value: &str) -> Found {
    warn(regex::go_regex(value))
}

fn cidr_problem(_: &dyn RouteEnv, value: &str) -> Found {
    err(checks::cidr(value, true))
}

fn port_problem(value: &str, source: bool) -> Found {
    if value.contains(':') || value.contains('-') {
        return err(Some(if source {
            "A range goes in source_port_range, written like 1000:2000.".into()
        } else {
            "A range goes in port_range, written like 1000:2000.".into()
        }));
    }
    if value == "0" {
        return None;
    }
    err(checks::port(value))
}

fn port_range_problem(_: &dyn RouteEnv, value: &str) -> Found {
    if let Some(m) = checks::port_range(value, false) {
        return err(Some(m));
    }
    warn(checks::port_range_order(value))
}

fn process_name_problem(env: &dyn RouteEnv, value: &str) -> Found {
    if value.contains('/') || value.contains('\\') {
        return warn(Some("Write only the program's file name, such as chrome.exe; a name with a path never matches. Match a full path with a process path condition instead.".into()));
    }
    let known = env.known_spelling("process_name", value);
    if !known.is_empty() {
        return warn(Some(format!(
            "The core reports this program as {known} and compares names letter for letter, case included, so this never matches."
        )));
    }
    None
}

/// `routeRuleAbsolutePath`.
fn absolute_path(text: &str) -> bool {
    if text.starts_with('/') || text.starts_with('\\') {
        return true;
    }
    let c: Vec<char> = text.chars().collect();
    c.len() >= 3 && c[0].is_alphabetic() && c[1] == ':' && (c[2] == '\\' || c[2] == '/')
}

fn process_path_problem(env: &dyn RouteEnv, value: &str) -> Found {
    if !absolute_path(value) {
        return warn(Some(
            "Write the full path, such as C:\\Program Files\\App\\app.exe or /usr/bin/app.".into(),
        ));
    }
    let c: Vec<char> = value.chars().collect();
    if c.len() > 2 && c[1] == ':' && value.contains('/') {
        return warn(Some(
            "Windows reports program paths with \\, so a path written with / never matches.".into(),
        ));
    }
    let known = env.known_spelling("process_path", value);
    if !known.is_empty() {
        return warn(Some(format!(
            "The core reports this path as {known} and compares it letter for letter, case included, so this never matches."
        )));
    }
    None
}

/// `routeRuleRuleSetUrl`: the build downloads any http(s) URL naming a .srs file.
fn rule_set_url(text: &str) -> bool {
    let Ok(url) = url::Url::parse(text) else {
        return false;
    };
    let scheme = url.scheme().to_ascii_lowercase();
    let file = url
        .path_segments()
        .and_then(|mut s| s.next_back())
        .unwrap_or_default();
    let file = percent_encoding::percent_decode_str(file).decode_utf8_lossy();
    (scheme == "http" || scheme == "https")
        && url.host_str().is_some_and(|h| !h.is_empty())
        && file.contains(".srs")
}

fn rule_set_problem(env: &dyn RouteEnv, value: &str) -> Found {
    if env.known_rule_set(value) || rule_set_url(value) {
        return None;
    }
    err(Some("Unknown rule-set. Use a built-in name such as geosite-google, or an http(s) URL of a binary .srs file.".into()))
}

fn override_address_problem(_: &dyn RouteEnv, value: &str) -> Found {
    if let Some(inner) = value.strip_prefix('[') {
        if value.chars().count() > 2 && value.ends_with(']') {
            return err(checks::ip(inner.strip_suffix(']').unwrap_or(inner)));
        }
        return err(Some(
            "Write an IPv6 address as 2001:db8::1 or [2001:db8::1]; a port goes in override_port."
                .into(),
        ));
    }
    // A valid IP address is fine as it is.
    checks::ip(value)?;
    if checks::has_port_suffix(value) {
        return err(Some("Put the port in override_port and only the address here, such as 1.2.3.4 or example.com.".into()));
    }
    err(checks::host(value))
}

fn spoof_problem(_: &dyn RouteEnv, value: &str) -> Found {
    let bare = if value.starts_with('[') && value.ends_with(']') && value.len() >= 2 {
        &value[1..value.len() - 1]
    } else {
        value
    };
    if checks::ip(bare).is_none() {
        return warn(Some(
            "An IP address sends no server name; use a host name such as www.example.com.".into(),
        ));
    }
    if !value.contains("://") && checks::has_port_suffix(value) {
        return err(Some("Write only the host name, without a port.".into()));
    }
    err(checks::host(value))
}

macro_rules! meta {
    ($name:literal, $input:ident, $matching:literal, $scope:expr, $values:expr, $check:expr) => {
        Meta {
            name: $name,
            input: Input::$input,
            matching: $matching,
            not_on_darwin: false,
            scope: $scope,
            values: $values,
            check: $check,
            unset: None,
        }
    };
}

static META: &[Meta] = &[
    meta!(
        "ip_version",
        Select,
        true,
        &[],
        || vec!["", "4", "6"],
        Some(|_, v| err(checks::one_of(v, &["4", "6"])))
    ),
    meta!(
        "network",
        Select,
        true,
        &[],
        || vec!["", "tcp", "udp", "icmp"],
        Some(|_, v| err(checks::one_of(v, &["tcp", "udp", "icmp"])))
    ),
    meta!(
        "protocol",
        Select,
        true,
        &[],
        protocol_values,
        Some(|_, v| err(checks::one_of(
            v,
            &[
                "tls",
                "http",
                "quic",
                "dns",
                "stun",
                "bittorrent",
                "dtls",
                "ssh",
                "rdp",
                "ntp"
            ]
        )))
    ),
    meta!("inbound", Text, true, &[], no_values, None),
    meta!("domain", Text, true, &[], no_values, Some(domain_problem)),
    meta!(
        "domain_suffix",
        Text,
        true,
        &[],
        no_values,
        Some(domain_problem)
    ),
    meta!(
        "domain_keyword",
        Text,
        true,
        &[],
        no_values,
        Some(domain_problem)
    ),
    meta!(
        "domain_regex",
        Text,
        true,
        &[],
        no_values,
        Some(regex_problem)
    ),
    meta!(
        "source_ip_cidr",
        Text,
        true,
        &[],
        no_values,
        Some(cidr_problem)
    ),
    meta!("source_ip_is_private", Bool, true, &[], no_values, None),
    meta!("ip_cidr", Text, true, &[], no_values, Some(cidr_problem)),
    meta!("ip_is_private", Bool, true, &[], no_values, None),
    meta!(
        "source_port",
        Text,
        true,
        &[],
        no_values,
        Some(|_, v| port_problem(v, true))
    ),
    meta!(
        "source_port_range",
        Text,
        true,
        &[],
        no_values,
        Some(port_range_problem)
    ),
    meta!(
        "port",
        Text,
        true,
        &[],
        no_values,
        Some(|_, v| port_problem(v, false))
    ),
    meta!(
        "port_range",
        Text,
        true,
        &[],
        no_values,
        Some(port_range_problem)
    ),
    meta!(
        "process_name",
        Text,
        true,
        &[],
        no_values,
        Some(process_name_problem)
    ),
    meta!(
        "process_path",
        Text,
        true,
        &[],
        no_values,
        Some(process_path_problem)
    ),
    meta!(
        "process_path_regex",
        Text,
        true,
        &[],
        no_values,
        Some(regex_problem)
    ),
    meta!("package_name", Text, true, &[], no_values, None),
    Meta {
        not_on_darwin: true,
        ..meta!("wifi_ssid", Text, true, &[], no_values, None)
    },
    Meta {
        not_on_darwin: true,
        ..meta!("wifi_bssid", Text, true, &[], no_values, None)
    },
    meta!(
        "rule_set",
        Text,
        true,
        &[],
        no_values,
        Some(rule_set_problem)
    ),
    meta!("invert", Bool, true, &[], no_values, None),
    meta!(
        "action",
        Select,
        false,
        &[],
        action_values,
        Some(|_, v| err(checks::one_of(
            v,
            &[
                "route",
                "route-options",
                "direct",
                "bypass",
                "reject",
                "hijack-dns",
                "sniff",
                "resolve"
            ]
        )))
    ),
    meta!(
        "outbound",
        Select,
        false,
        &["route", "bypass"],
        no_values,
        None
    ),
    meta!(
        "override_address",
        Text,
        false,
        ROUTE_LIKE,
        no_values,
        Some(override_address_problem)
    ),
    Meta {
        unset: Some(|v| v.trim().is_empty() || v.trim() == "0"),
        ..meta!(
            "override_port",
            Text,
            false,
            ROUTE_LIKE,
            no_values,
            Some(|_, v| if v != "0" { err(checks::port(v)) } else { None })
        )
    },
    meta!("tls_fragment", Bool, false, ROUTE_LIKE, no_values, None),
    Meta {
        unset: Some(|v| v.trim().is_empty()),
        ..meta!(
            "tls_fragment_fallback_delay",
            Text,
            false,
            ROUTE_LIKE,
            no_values,
            Some(|_, v| err(checks::duration(v)))
        )
    },
    meta!(
        "tls_record_fragment",
        Bool,
        false,
        ROUTE_LIKE,
        no_values,
        None
    ),
    meta!(
        "tls_spoof",
        Text,
        false,
        ROUTE_LIKE,
        no_values,
        Some(spoof_problem)
    ),
    meta!(
        "tls_spoof_method",
        Select,
        false,
        ROUTE_LIKE,
        spoof_method_values,
        Some(|_, v| err(checks::one_of(
            v,
            &[
                "wrong-sequence",
                "wrong-checksum",
                "wrong-ack",
                "wrong-md5",
                "wrong-timestamp"
            ]
        )))
    ),
    meta!(
        "method",
        Select,
        false,
        &["reject"],
        method_values,
        Some(|_, v| err(checks::one_of(
            &v.to_lowercase(),
            &["default", "drop", "reply"]
        )))
    ),
    meta!("no_drop", Bool, false, &["reject"], no_values, None),
    meta!(
        "override_destination",
        Bool,
        false,
        &["sniff"],
        no_values,
        None
    ),
    meta!(
        "strategy",
        Select,
        false,
        &["resolve"],
        strategy_values,
        Some(|_, v| err(checks::one_of(
            v,
            &[
                "as_is",
                "prefer_ipv4",
                "prefer_ipv6",
                "ipv4_only",
                "ipv6_only"
            ]
        )))
    ),
];

fn meta(name: &str) -> Option<&'static Meta> {
    META.iter().find(|m| m.name == name)
}

pub(crate) fn member(name: &str) -> Option<AttrValue> {
    ATTRIBUTES.iter().find(|a| a.name == name).map(|a| a.value)
}

/// `RouteRule::get_attributes()`.
pub(crate) fn attributes() -> Vec<&'static str> {
    META.iter()
        .filter(|m| !m.not_on_darwin || !cfg!(target_os = "macos"))
        .map(|m| m.name)
        .collect()
}

/// `routeServiceAttributes`: plus what another OS or an older build may have stored.
fn service_attributes() -> Vec<&'static str> {
    let mut list = attributes();
    for extra in ["wifi_ssid", "wifi_bssid", "sniffers"] {
        if !list.contains(&extra) {
            list.push(extra);
        }
    }
    list
}

fn input_type(attr: &str) -> Input {
    meta(attr).map_or(Input::Text, |m| m.input)
}

/// `RouteRule::is_list_attribute`.
pub(crate) fn is_list(attr: &str) -> bool {
    attr == "sniffers" || matches!(member(attr), Some(AttrValue::List(..)))
}

fn action_scope(attr: &str) -> &'static [&'static str] {
    meta(attr).map_or(&[], |m| m.scope)
}

/// `RouteRule::is_match_attribute`.
pub(crate) fn is_match_attribute(attr: &str) -> bool {
    meta(attr).is_some_and(|m| m.matching)
}

/// `RouteRule::clear_attribute_value`.
pub(crate) fn clear_attribute_value(rule: &mut RouteRule, attr: &str) {
    if attr == "outbound" {
        rule.outbound_id = DIRECT_ID;
        return;
    }
    match member(attr) {
        Some(AttrValue::Flag(_, set)) => *set(rule) = false,
        Some(AttrValue::Text(_, set)) => set(rule).clear(),
        Some(AttrValue::List(_, set)) => set(rule).clear(),
        None => {}
    }
}

/// `isValidStrArray`: some item is not blank.
fn valid_str_array(list: &[String]) -> bool {
    list.iter().any(|s| !s.trim().is_empty())
}

/// `get_current_value_string`.
pub(crate) fn current_strings(rule: &RouteRule, attr: &str) -> Vec<String> {
    match attr {
        "action" => return vec![rule.action.clone()],
        "outbound" => return vec![rule.outbound_id.to_string()],
        _ => {}
    }
    match member(attr) {
        Some(AttrValue::Text(get, _)) => vec![get(rule).clone()],
        Some(AttrValue::List(get, _)) => get(rule).clone(),
        _ => Vec::new(),
    }
}

fn current_bool(rule: &RouteRule, attr: &str) -> Option<bool> {
    match member(attr) {
        Some(AttrValue::Flag(get, _)) => Some(*get(rule)),
        _ => None,
    }
}

/// `RouteRule::is_attribute_at_default`.
pub(crate) fn at_default(rule: &RouteRule, attr: &str) -> bool {
    match attr {
        "action" => return true,
        "outbound" => return rule.outbound_id == DIRECT_ID,
        _ => {}
    }
    match member(attr) {
        Some(AttrValue::Flag(get, _)) => !*get(rule),
        Some(AttrValue::Text(get, _)) => match meta(attr).and_then(|m| m.unset) {
            Some(unset) => unset(get(rule)),
            None => get(rule).is_empty(),
        },
        Some(AttrValue::List(get, _)) => !valid_str_array(get(rule)),
        None => true,
    }
}

/// `filterEmpty`.
fn filter_empty(values: &[String]) -> Vec<String> {
    values
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

/// `QString::toInt`.
fn to_int(text: &str) -> i64 {
    text.trim().parse::<i32>().map_or(0, i64::from)
}

/// `RouteRule::set_field_value`.
pub(crate) fn set_field_value(rule: &mut RouteRule, attr: &str, values: &[String]) {
    let scalar = values.first().map(|s| s.trim()).unwrap_or_default();
    match attr {
        "action" => {
            rule.action = if scalar.is_empty() {
                "route".into()
            } else {
                scalar.to_owned()
            };
            return;
        }
        "outbound" => {
            rule.outbound_id = to_int(scalar);
            return;
        }
        "sniffers" => {
            rule.sniffers = filter_empty(values);
            return;
        }
        _ => {}
    }
    let attr = if attr == "reject_method" {
        "method"
    } else {
        attr
    };
    match member(attr) {
        Some(AttrValue::Flag(_, set)) => *set(rule) = scalar == "true",
        Some(AttrValue::Text(_, set)) => *set(rule) = scalar.to_owned(),
        Some(AttrValue::List(_, set)) => *set(rule) = filter_empty(values),
        None => {}
    }
}

/// `RouteRule::canEditAttr`.
pub(crate) fn can_edit_attr(rule: &RouteRule, attr: &str) -> bool {
    match rule.kind {
        rt::CUSTOM => true,
        rt::ENDPOINT_PREFERRED_BY => false,
        k if is_simple_address(k) => matches!(
            attr,
            "domain" | "domain_suffix" | "domain_keyword" | "domain_regex" | "rule_set" | "ip_cidr"
        ),
        _ => attr == "process_path" || attr == "process_name",
    }
}

/// The number of keys `get_rule_json()` writes, after the action rewrite it makes on the rule.
fn rule_json_keys(rule: &mut RouteRule) -> usize {
    if rule.action == "route" {
        if rule.outbound_id == BLOCK_ID {
            rule.action = "reject".into();
        }
        if rule.outbound_id == -4 {
            rule.action = "hijack-dns".into();
        }
    }
    let action = rule.action.clone();
    let mut keys: Vec<&str> = vec!["action"];
    for attr in ATTRIBUTES {
        if attr.json == crate::route::AttrJson::ByHand
            || (!attr.scope.is_empty() && !attr.scope.contains(&action.as_str()))
        {
            continue;
        }
        if !attr.needs.is_empty() && !keys.contains(&attr.needs) {
            continue;
        }
        let set = match attr.value {
            AttrValue::Flag(get, _) => *get(rule),
            AttrValue::Text(get, _) => {
                let value = get(rule).trim();
                if attr.json == crate::route::AttrJson::PositiveNumber {
                    to_int(value) > 0
                } else {
                    !value.is_empty()
                }
            }
            AttrValue::List(get, _) => valid_str_array(get(rule)),
        };
        if set {
            keys.push(attr.name);
        }
    }
    if action == "reject" {
        let method = rule.reject_method.trim().to_lowercase();
        if ["default", "drop", "reply"].contains(&method.as_str()) {
            keys.push("method");
        }
        if rule.no_drop && method != "drop" {
            keys.push("no_drop");
        }
    }
    if action == "route" || action == "bypass" {
        keys.push("outbound");
    }
    keys.len()
}

/// `RouteRule::isEmpty`; like 1.4.5 it rewrites a route rule to block or dns_out into its real action.
pub(crate) fn rule_is_empty(rule: &mut RouteRule) -> bool {
    if rule.kind != rt::CUSTOM {
        return rule.simple_is_empty();
    }
    let keys = rule_json_keys(rule);
    match rule.action.as_str() {
        "route" | "route-options" | "hijack-dns" => keys <= 1,
        "sniff" | "resolve" | "reject" | "bypass" => keys < 1,
        _ => false,
    }
}

/// `RouteRule::has_match_conditions`.
pub(crate) fn has_match_conditions(rule: &RouteRule) -> bool {
    if rule.source_ip_is_private || rule.ip_is_private {
        return true;
    }
    attributes().into_iter().any(|attr| {
        meta(attr).is_some_and(|m| m.matching)
            && input_type(attr) != Input::Bool
            && valid_str_array(&current_strings(rule, attr))
    })
}

/// `RuleIssue`.
pub(crate) struct Issue {
    pub(crate) error: bool,
    pub(crate) attr: String,
    pub(crate) message: String,
    pub(crate) value: String,
}

/// `RouteRule::check_value`.
pub(crate) fn check_value(env: &dyn RouteEnv, attr: &str, raw: &str) -> Option<Issue> {
    let value = raw.trim();
    if value.is_empty() {
        return None;
    }
    let (error, message) = (meta(attr)?.check?)(env, value)?;
    Some(Issue {
        error,
        attr: attr.to_owned(),
        message,
        value: if is_list(attr) {
            value.to_owned()
        } else {
            String::new()
        },
    })
}

pub(crate) fn display_name(p: &Profile) -> String {
    if p.name().is_empty() {
        p.outbound.address()
    } else {
        p.name().to_owned()
    }
}

/// `routeRuleUnroutable`.
fn unroutable(p: &Profile) -> bool {
    let o = &p.outbound;
    p.kind() == "extracore"
        || o.kind() == "extracore"
        || (o.kind() == "custom"
            && matches!(o.str("subtype").trim(), "fullconfig" | "xrayfullconfig"))
}

fn chain_list(p: &Profile) -> Vec<i64> {
    p.outbound
        .json()
        .get("list")
        .and_then(Value::as_array)
        .map(|l| l.iter().filter_map(Value::as_i64).collect())
        .unwrap_or_default()
}

/// `routeRuleOutboundProblem`.
fn outbound_problem(env: &dyn RouteEnv, id: i64) -> Option<String> {
    if id == PROXY_ID || id == DIRECT_ID || id == WARP_BYPASS_ID {
        return None;
    }
    if id < 0 {
        return Some("Not a valid outbound; pick another one.".into());
    }
    let Some(ent) = env.profile(id) else {
        return Some("The outbound profile no longer exists; pick another one.".into());
    };
    let name = display_name(&ent);
    if unroutable(&ent) {
        return Some(format!(
            "Routing rules cannot use \"{name}\": extra core profiles and full configs are not supported. Pick another outbound."
        ));
    }
    if ent.kind() != "chain" {
        return None;
    }
    let list = chain_list(&ent);
    if list.is_empty() {
        return Some(format!(
            "The chain \"{name}\" has no hops; pick another outbound."
        ));
    }
    for hop_id in list {
        let hop = env.profile(hop_id);
        match hop {
            Some(hop) if hop.kind() != "chain" && !unroutable(&hop) => {
                if hop.kind() == "autoselector" {
                    return Some(format!(
                        "Routing rules cannot use the chain \"{name}\": it holds an auto selector, so it can only be started. Pick another outbound."
                    ));
                }
            }
            _ => {
                return Some(format!(
                    "Routing rules cannot use the chain \"{name}\": a hop of it is missing, another chain, an extra core profile or a full config. Pick another outbound."
                ));
            }
        }
    }
    None
}

/// `RouteRule::validate`.
pub(crate) fn validate_rule(env: &dyn RouteEnv, rule: &RouteRule) -> Vec<Issue> {
    let mut out = Vec::new();
    if rule.kind == rt::ENDPOINT_PREFERRED_BY {
        return out;
    }
    let act = rule.effective_action().to_owned();
    let applies = |attr: &str| {
        let scope = action_scope(attr);
        scope.is_empty() || scope.contains(&act.as_str())
    };
    let issue = |error: bool, attr: &str, message: String| Issue {
        error,
        attr: attr.to_owned(),
        message,
        value: String::new(),
    };
    let attrs = attributes();
    for attr in &attrs {
        if *attr == "outbound" || input_type(attr) == Input::Bool || !applies(attr) {
            continue;
        }
        for item in current_strings(rule, attr) {
            if let Some(i) = check_value(env, attr, &item) {
                out.push(i);
            }
        }
    }
    if (act == "route" || act == "bypass")
        && let Some(message) = outbound_problem(env, rule.outbound_id)
    {
        out.push(issue(true, "outbound", message));
    }
    if act == "route-options" {
        if rule.tls_fragment && rule.tls_record_fragment {
            out.push(issue(true, "tls_record_fragment", "A route-options rule cannot turn on both tls_fragment and tls_record_fragment; keep one, or use a route rule, which accepts both.".into()));
        }
        let any_option = !rule.override_address.trim().is_empty()
            || to_int(&rule.override_port) > 0
            || rule.tls_fragment
            || rule.tls_record_fragment
            || !rule.tls_spoof.trim().is_empty();
        if !any_option && has_match_conditions(rule) {
            out.push(issue(true, "action", "A route-options rule must set at least one option: override_address, override_port, tls_fragment, tls_record_fragment or tls_spoof.".into()));
        }
    }
    if applies("tls_fragment") {
        if !rule.tls_fragment_fallback_delay.trim().is_empty() && !rule.tls_fragment {
            out.push(issue(
                false,
                "tls_fragment_fallback_delay",
                "Has no effect unless tls_fragment is on.".into(),
            ));
        }
        if !rule.tls_spoof_method.trim().is_empty() && rule.tls_spoof.trim().is_empty() {
            out.push(issue(
                false,
                "tls_spoof_method",
                "Has no effect without a tls_spoof host name.".into(),
            ));
        }
    }
    if act == "reject" && rule.no_drop && rule.reject_method.trim().to_lowercase() == "drop" {
        out.push(issue(
            false,
            "no_drop",
            "Has no effect with the drop method.".into(),
        ));
    }
    for attr in &attrs {
        let scope = action_scope(attr);
        if scope.is_empty() || scope.contains(&act.as_str()) || at_default(rule, attr) {
            continue;
        }
        if *attr == "outbound" && rule.action == "route" {
            continue;
        }
        out.push(issue(
            false,
            attr,
            format!(
                "A {act} rule ignores it; it applies only to these actions: {}.",
                scope.join(", ")
            ),
        ));
    }
    if rule.kind == rt::CUSTOM
        && (act == "route" || act == "bypass" || act == "reject")
        && !has_match_conditions(rule)
    {
        out.push(issue(
            false,
            "action",
            "This rule has no match conditions, so it matches all traffic.".into(),
        ));
    }
    out
}

// ---- simple rules and endpoint rules ----------------------------------------------------------------

/// `simpleAction`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SimpleAction {
    Bypass,
    Block,
    Proxy,
    WarpBypass,
}

impl SimpleAction {
    pub fn types(self) -> [i64; 3] {
        match self {
            Self::Proxy => [
                rt::SIMPLE_ADDRESS_PROXY,
                rt::SIMPLE_PROCESS_NAME_PROXY,
                rt::SIMPLE_PROCESS_PATH_PROXY,
            ],
            Self::Bypass => [
                rt::SIMPLE_ADDRESS_BYPASS,
                rt::SIMPLE_PROCESS_NAME_BYPASS,
                rt::SIMPLE_PROCESS_PATH_BYPASS,
            ],
            Self::WarpBypass => [
                rt::SIMPLE_ADDRESS_WARP_BYPASS,
                rt::SIMPLE_PROCESS_NAME_WARP_BYPASS,
                rt::SIMPLE_PROCESS_PATH_WARP_BYPASS,
            ],
            Self::Block => [
                rt::SIMPLE_ADDRESS_BLOCK,
                rt::SIMPLE_PROCESS_NAME_BLOCK,
                rt::SIMPLE_PROCESS_PATH_BLOCK,
            ],
        }
    }

    /// `simpleActionToString`.
    pub fn label(self) -> &'static str {
        match self {
            Self::Bypass => "direct",
            Self::Block => "block",
            Self::Proxy => "proxy",
            Self::WarpBypass => "warp-bypass",
        }
    }
}

/// `kRouteServiceSimpleKeys`.
const SIMPLE_KEYS: [(&str, SimpleAction); 4] = [
    ("proxy", SimpleAction::Proxy),
    ("direct", SimpleAction::Bypass),
    ("block", SimpleAction::Block),
    ("warp_bypass", SimpleAction::WarpBypass),
];

/// `RouteProfile::NewSimpleRule`: an empty simple rule of that type, as `get_simple_rules` makes them.
pub(crate) fn new_simple_rule(kind: i64) -> Option<RouteRule> {
    let (action, outbound) = match kind {
        rt::SIMPLE_ADDRESS_PROXY
        | rt::SIMPLE_PROCESS_NAME_PROXY
        | rt::SIMPLE_PROCESS_PATH_PROXY => ("route", Some(PROXY_ID)),
        rt::SIMPLE_ADDRESS_BYPASS
        | rt::SIMPLE_PROCESS_NAME_BYPASS
        | rt::SIMPLE_PROCESS_PATH_BYPASS => ("route", Some(DIRECT_ID)),
        rt::SIMPLE_ADDRESS_BLOCK
        | rt::SIMPLE_PROCESS_NAME_BLOCK
        | rt::SIMPLE_PROCESS_PATH_BLOCK => ("reject", None),
        rt::SIMPLE_ADDRESS_WARP_BYPASS
        | rt::SIMPLE_PROCESS_NAME_WARP_BYPASS
        | rt::SIMPLE_PROCESS_PATH_WARP_BYPASS => ("route", Some(WARP_BYPASS_ID)),
        _ => return None,
    };
    let mut rule = RouteRule {
        kind,
        action: action.into(),
        name: rule_type_string(kind).into(),
        ..RouteRule::default()
    };
    if let Some(o) = outbound {
        rule.outbound_id = o;
    }
    Some(rule)
}

/// `RouteProfile::GetSimpleRules`.
pub(crate) fn get_simple_rules(route: &RouteDraft, action: SimpleAction) -> String {
    let types = action.types();
    let mut res = String::new();
    for r in route.rules.iter().map(|r| &r.rule) {
        if !types.contains(&r.kind) {
            continue;
        }
        for (prefix, list) in [
            ("domain", &r.domain),
            ("suffix", &r.domain_suffix),
            ("keyword", &r.domain_keyword),
            ("regex", &r.domain_regex),
            ("ruleset", &r.rule_set),
            ("ip", &r.ip_cidr),
            ("processName", &r.process_name),
            ("processPath", &r.process_path),
        ] {
            for item in list {
                res.push_str(&format!("{prefix}:{item}\n"));
            }
        }
    }
    res
}

/// `RouteProfile::ResetSimpleRule`.
fn reset_simple_rule(route: &mut RouteDraft, kind: i64) {
    if let Some(item) = route.rules.iter_mut().find(|r| r.rule.kind == kind) {
        let mut fresh = new_simple_rule(kind).expect("a simple type");
        fresh.disabled = item.rule.disabled;
        item.rule = fresh;
        return;
    }
    if let Some(fresh) = new_simple_rule(kind) {
        route.rules.push(DraftRule::new(fresh));
    }
}

/// `RouteProfile::get_rule_type`.
pub(crate) fn simple_rule_type(content: &str, action: SimpleAction) -> i64 {
    let index = if ["domain", "suffix", "keyword", "regex", "ruleset", "ip"]
        .iter()
        .any(|p| content.starts_with(p))
    {
        0
    } else if content.starts_with("processName") {
        1
    } else if content.starts_with("processPath") {
        2
    } else {
        return rt::CUSTOM;
    };
    action.types()[index]
}

/// `RouteProfile::CheckSimpleRule`: an error's message, if the line has one.
pub(crate) fn check_simple_rule(env: &dyn RouteEnv, raw_line: &str) -> Option<(bool, String)> {
    let line = raw_line.trim();
    if line.is_empty() {
        return None;
    }
    let attr = |prefix: &str| -> Option<&'static str> {
        Some(match prefix {
            "domain" => "domain",
            "suffix" => "domain_suffix",
            "keyword" => "domain_keyword",
            "regex" => "domain_regex",
            "ruleset" => "rule_set",
            "ip" => "ip_cidr",
            "processName" => "process_name",
            "processPath" => "process_path",
            _ => return None,
        })
    };
    let (prefix, value) = match line.split_once(':') {
        Some((p, v)) => (p.trim(), v.trim()),
        None => ("", ""),
    };
    let Some(attr) = attr(prefix) else {
        return Some((true, "Start the line with domain:, suffix:, keyword:, regex:, ruleset:, ip:, processName: or processPath:.".into()));
    };
    if value.is_empty() {
        return Some((true, format!("Add a value after \"{prefix}:\".")));
    }
    let value = if matches!(prefix, "domain" | "suffix" | "keyword") {
        value.to_lowercase()
    } else {
        value.to_owned()
    };
    check_value(env, attr, &value).map(|i| (i.error, i.message))
}

fn push_unique(list: &mut Vec<String>, value: String) {
    if !list.contains(&value) {
        list.push(value);
    }
}

/// `RouteProfile::add_simple_rule` (address and process kinds).
pub(crate) fn add_simple_rule(
    env: &dyn RouteEnv,
    content: &str,
    rule: &mut RouteRule,
    kind: i64,
) -> String {
    if let Some((true, message)) = check_simple_rule(env, content)
        && !message.is_empty()
    {
        return message;
    }
    if is_simple_address(kind) {
        let not_address = || {
            "Start the line with domain:, suffix:, keyword:, regex:, ruleset: or ip:.".to_owned()
        };
        let Some((sub_type, address)) = content.split_once(':') else {
            return not_address();
        };
        let (sub_type, address) = (sub_type.trim(), address.trim());
        if address.is_empty() {
            return not_address();
        }
        let lowered = address.to_lowercase();
        match sub_type {
            "domain" => push_unique(&mut rule.domain, lowered),
            "suffix" => push_unique(&mut rule.domain_suffix, lowered),
            "keyword" => push_unique(&mut rule.domain_keyword, lowered),
            "regex" => push_unique(&mut rule.domain_regex, address.to_owned()),
            "ruleset" => push_unique(&mut rule.rule_set, address.to_owned()),
            "ip" => push_unique(&mut rule.ip_cidr, address.to_owned()),
            _ => return not_address(),
        }
    } else {
        let not_process = || "Start the line with processName: or processPath:.".to_owned();
        let Some((prefix, address)) = content.split_once(':') else {
            return not_process();
        };
        let (prefix, address) = (prefix.trim(), address.trim());
        if address.is_empty() {
            return not_process();
        }
        match prefix {
            "processPath" => push_unique(&mut rule.process_path, address.to_owned()),
            "processName" => push_unique(&mut rule.process_name, address.to_owned()),
            _ => return not_process(),
        }
    }
    String::new()
}

/// `RouteProfile::FilterEmptyRules`.
pub(crate) fn filter_empty_rules(route: &mut RouteDraft) {
    route.rules.retain_mut(|r| !rule_is_empty(&mut r.rule));
}

/// `RouteProfile::UpdateSimpleRules`: the rejected lines, one per line.
fn update_simple_rules(
    env: &dyn RouteEnv,
    route: &mut RouteDraft,
    content: &str,
    action: SimpleAction,
    label: &str,
) -> String {
    let mut res = String::new();
    for kind in action.types() {
        reset_simple_rule(route, kind);
    }
    for (i, item) in content.split('\n').enumerate() {
        let raw = item.trim();
        if raw.is_empty() {
            continue;
        }
        let label = if label.is_empty() {
            action.label()
        } else {
            label
        };
        let reject = |res: &mut String, reason: &str| {
            res.push_str(&format!(
                "Line {} of the {label} rules (\"{raw}\"): {reason}\n",
                i + 1
            ));
        };
        let kind = simple_rule_type(raw, action);
        if kind == rt::CUSTOM {
            let reason = check_simple_rule(env, raw)
                .map(|(_, m)| m)
                .unwrap_or_default();
            reject(&mut res, &reason);
            continue;
        }
        let Some(rule) = route.rules.iter_mut().find(|r| r.rule.kind == kind) else {
            res.push_str(&format!(
                "internal error, failed to get rule for: {}\n",
                rule_type_string(kind)
            ));
            continue;
        };
        let reason = add_simple_rule(env, raw, &mut rule.rule, kind);
        if !reason.is_empty() {
            reject(&mut res, &reason);
        }
    }
    filter_empty_rules(route);
    res
}

/// `RouteProfile::MakeEndpointRule`.
pub(crate) fn make_endpoint_rule(env: &dyn RouteEnv, id: i64) -> RouteRule {
    let mut rule = RouteRule {
        kind: rt::ENDPOINT_PREFERRED_BY,
        outbound_id: id,
        name: rule_type_string(rt::ENDPOINT_PREFERRED_BY).into(),
        ..RouteRule::default()
    };
    if let Some(p) = env.profile(id) {
        rule.name = format!("{} route prefer", display_name(&p));
    }
    rule
}

/// `Protocols::VpnEndpoint`.
fn is_vpn_endpoint(kind: &str) -> bool {
    kind == "openvpn" || kind == "openconnect"
}

/// `unwrapChain`: a chain's hops reversed, so hop 0 is the exit.
fn unwrap_chain(env: &dyn RouteEnv, id: i64) -> Vec<i64> {
    match env.profile(id) {
        None => Vec::new(),
        Some(p) if p.kind() == "chain" => chain_list(&p).into_iter().rev().collect(),
        Some(_) => vec![id],
    }
}

/// `CanBeAuxEndpoint`.
pub(crate) fn can_be_aux_endpoint(env: &dyn RouteEnv, ent: &Profile) -> bool {
    if is_vpn_endpoint(ent.kind()) {
        return true;
    }
    if ent.kind() != "chain" {
        return false;
    }
    let hops = unwrap_chain(env, ent.id);
    hops.first()
        .and_then(|exit| env.profile(*exit))
        .is_some_and(|exit| is_vpn_endpoint(exit.kind()))
}

/// `AuxEndpointInnerHops`.
pub(crate) fn aux_endpoint_inner_hops(env: &dyn RouteEnv, id: i64) -> Vec<i64> {
    let Some(ent) = env.profile(id) else {
        return Vec::new();
    };
    if ent.kind() != "chain" || !can_be_aux_endpoint(env, &ent) {
        return Vec::new();
    }
    unwrap_chain(env, id)
        .into_iter()
        .skip(1)
        .filter(|hop| env.profile(*hop).is_some_and(|p| is_vpn_endpoint(p.kind())))
        .collect()
}

/// `RouteProfile::SyncEndpointRules`.
pub(crate) fn sync_endpoint_rules(env: &dyn RouteEnv, route: &mut RouteDraft) {
    if route.is_raw {
        return;
    }
    let mut targets: Vec<i64> = Vec::new();
    for id in &route.endpoint_profile_ids {
        if targets.contains(id) {
            continue;
        }
        targets.push(*id);
        if !route.inner_hop_endpoint_ids.contains(id) {
            continue;
        }
        for hop in aux_endpoint_inner_hops(env, *id) {
            if !targets.contains(&hop) {
                targets.push(hop);
            }
        }
    }
    let mut paired: Vec<i64> = Vec::new();
    let mut kept = Vec::new();
    for rule in route.rules.drain(..) {
        if rule.rule.kind == rt::ENDPOINT_PREFERRED_BY {
            if !targets.contains(&rule.rule.outbound_id) || paired.contains(&rule.rule.outbound_id)
            {
                continue;
            }
            paired.push(rule.rule.outbound_id);
        }
        kept.push(rule);
    }
    for id in targets {
        if !paired.contains(&id) {
            kept.push(DraftRule::new(make_endpoint_rule(env, id)));
        }
    }
    route.rules = kept;
}

// ---- RouteService --------------------------------------------------------------------------------

/// `Engine::ServiceError`.
#[derive(Debug, Clone, PartialEq)]
pub struct ServiceError {
    pub status: u16,
    pub code: &'static str,
    pub message: String,
}

fn bad(message: impl Into<String>) -> ServiceError {
    ServiceError {
        status: 400,
        code: "bad_request",
        message: message.into(),
    }
}

/// `routeServiceInvalid`.
fn invalid(problems: &[String]) -> ServiceError {
    ServiceError {
        status: 422,
        code: "invalid_route",
        message: format!("The routing profile is not valid\n{}", problems.join("\n")),
    }
}

type Body = Map<String, Value>;

fn present(body: &Body, key: &str) -> bool {
    body.get(key).is_some_and(|v| !v.is_null())
}

/// `routeServiceInteger`: a whole number in int range.
fn integer(value: Option<&Value>) -> Option<i64> {
    let n = value?.as_f64()?;
    (n.trunc() == n && n >= f64::from(i32::MIN) && n <= f64::from(i32::MAX)).then_some(n as i64)
}

fn read_string(body: &Body, key: &str) -> Result<Option<String>, ServiceError> {
    if !present(body, key) {
        return Ok(None);
    }
    match &body[key] {
        Value::String(s) => Ok(Some(s.clone())),
        _ => Err(bad(format!("\"{key}\" must be a string"))),
    }
}

fn read_bool(body: &Body, key: &str) -> Result<Option<bool>, ServiceError> {
    if !present(body, key) {
        return Ok(None);
    }
    match &body[key] {
        Value::Bool(b) => Ok(Some(*b)),
        _ => Err(bad(format!("\"{key}\" must be true or false"))),
    }
}

fn read_int(body: &Body, key: &str) -> Result<Option<i64>, ServiceError> {
    if !present(body, key) {
        return Ok(None);
    }
    integer(body.get(key))
        .map(Some)
        .ok_or_else(|| bad(format!("\"{key}\" must be an integer")))
}

fn read_ids(body: &Body, key: &str) -> Result<Option<Vec<i64>>, ServiceError> {
    if !present(body, key) {
        return Ok(None);
    }
    let bad_ids = || bad(format!("\"{key}\" must be an array of profile ids"));
    let Value::Array(items) = &body[key] else {
        return Err(bad_ids());
    };
    let mut ids = Vec::new();
    for item in items {
        let id = integer(Some(item))
            .filter(|id| *id >= 0)
            .ok_or_else(bad_ids)?;
        if !ids.contains(&id) {
            ids.push(id);
        }
    }
    Ok(Some(ids))
}

/// `routeServiceHttpUrl`: only http and https, so a remote client cannot make Throne read local files.
fn http_url(text: &str) -> bool {
    if text.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    url::Url::parse(text).is_ok_and(|u| {
        matches!(u.scheme(), "http" | "https") && u.host_str().is_some_and(|h| !h.is_empty())
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Bool,
    Select,
    Outbound,
    List,
    Text,
}

/// `routeServiceKind`.
fn kind(attr: &str) -> Kind {
    match input_type(attr) {
        Input::Bool => Kind::Bool,
        Input::Select if attr == "outbound" => Kind::Outbound,
        Input::Select => Kind::Select,
        Input::Text if is_list(attr) => Kind::List,
        Input::Text => Kind::Text,
    }
}

fn kind_name(k: Kind) -> &'static str {
    match k {
        Kind::Bool => "bool",
        Kind::Select => "select",
        Kind::Outbound => "outbound",
        Kind::List => "list",
        Kind::Text => "text",
    }
}

/// `routeServiceValue`.
fn attr_value(rule: &RouteRule, attr: &str) -> Value {
    match kind(attr) {
        Kind::Bool => Value::Bool(current_bool(rule, attr) == Some(true)),
        Kind::Outbound => rule.outbound_id.into(),
        Kind::List => {
            let list = if attr == "sniffers" {
                rule.sniffers.clone()
            } else {
                current_strings(rule, attr)
            };
            list.into()
        }
        Kind::Select | Kind::Text => current_strings(rule, attr)
            .into_iter()
            .next()
            .unwrap_or_default()
            .into(),
    }
}

/// `routeServiceRuleJson`.
fn rule_json(r: &DraftRule) -> Value {
    let rule = &r.rule;
    let outbound_used = action_scope("outbound").contains(&rule.action.as_str());
    let mut attributes = Map::new();
    for attr in service_attributes() {
        let always = attr == "action" || (attr == "outbound" && outbound_used);
        let default = if attr == "sniffers" {
            rule.sniffers.is_empty()
        } else {
            at_default(rule, attr)
        };
        if !always && default {
            continue;
        }
        attributes.insert(attr.into(), attr_value(rule, attr));
    }
    json!({
        "type": rule_type_token(rule.kind),
        "name": rule.name,
        "disabled": rule.disabled,
        "remote": r.remote,
        "attributes": attributes,
    })
}

/// `routeServiceScalarText`.
fn scalar_text(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s.clone()),
        v => integer(Some(v)).map(|n| n.to_string()),
    }
}

/// `routeServiceDecodeValue`: the values `set_field_value` takes, or what the value must be.
fn decode_value(attr: &str, value: &Value) -> Result<Vec<String>, &'static str> {
    match kind(attr) {
        Kind::Bool => match value {
            Value::Bool(b) => Ok(vec![if *b { "true" } else { "false" }.into()]),
            _ => Err("true or false"),
        },
        Kind::Outbound => integer(Some(value))
            .map(|id| vec![id.to_string()])
            .ok_or("an outbound number"),
        Kind::List => match value {
            Value::String(s) => Ok(vec![s.clone()]),
            Value::Array(items) => items
                .iter()
                .map(|i| scalar_text(i).ok_or("an array of strings"))
                .collect(),
            _ => Err("an array of strings"),
        },
        Kind::Select | Kind::Text => scalar_text(value).map(|t| vec![t]).ok_or("a string"),
    }
}

/// `routeServiceReadRule`.
fn read_rule(env: &dyn RouteEnv, position: usize, item: &Value) -> Result<DraftRule, ServiceError> {
    let fail = |message: &str| bad(format!("Rule {position}: {message}"));
    let Value::Object(object) = item else {
        return Err(fail("must be an object"));
    };
    let token = read_string(object, "type").map_err(|e| fail(&e.message))?;
    let name = read_string(object, "name").map_err(|e| fail(&e.message))?;
    let disabled = read_bool(object, "disabled").map_err(|e| fail(&e.message))?;
    let remote = read_bool(object, "remote").map_err(|e| fail(&e.message))?;
    let token = token.unwrap_or_else(|| "custom".into());
    let kind = token_rule_type(&token);
    if rule_type_token(kind) != token {
        return Err(fail(&format!("unknown type \"{token}\"")));
    }
    let mut attributes = Map::new();
    if present(object, "attributes") {
        match &object["attributes"] {
            Value::Object(a) => attributes = a.clone(),
            _ => return Err(fail("\"attributes\" must be an object")),
        }
    }
    let known = service_attributes();
    for key in attributes.keys() {
        if !known.contains(&key.as_str()) {
            return Err(fail(&format!("unknown attribute \"{key}\"")));
        }
    }
    let mut rule = if kind == rt::ENDPOINT_PREFERRED_BY {
        let id = integer(attributes.get("outbound"))
            .filter(|id| *id >= 0)
            .ok_or_else(|| {
                fail("an endpoint rule needs its endpoint's profile id in \"outbound\"")
            })?;
        make_endpoint_rule(env, id)
    } else {
        let mut rule = if kind == rt::CUSTOM {
            RouteRule::default()
        } else {
            new_simple_rule(kind).ok_or_else(|| fail(&format!("unknown type \"{token}\"")))?
        };
        if let Some(name) = name {
            rule.name = name;
        }
        for (key, value) in &attributes {
            if value.is_null() {
                continue;
            }
            let values = decode_value(key, value)
                .map_err(|expected| fail(&format!("\"{key}\" must be {expected}")))?;
            // A simple rule keeps its fixed action and outbound.
            if can_edit_attr(&rule, key) {
                set_field_value(&mut rule, key, &values);
            }
        }
        rule
    };
    let mut out = DraftRule::new(RouteRule::default());
    if kind != rt::ENDPOINT_PREFERRED_BY {
        if let Some(d) = disabled {
            rule.disabled = d;
        }
        if let Some(r) = remote {
            out.remote = r;
        }
    }
    out.rule = rule;
    Ok(out)
}

/// `routeServiceRawTemplate`: the example the window's raw editor starts a new profile with.
fn raw_template() -> String {
    let route = json!({
        "rules": [{"domain_suffix": [".example.com"], "outbound": -2}],
        "final": -1,
    });
    crate::xray::json::qt_indented(route.as_object().expect("an object"))
}

/// `routeServiceDropEmptyRules`: `FilterEmptyRules`, naming the custom rules it drops.
fn drop_empty_rules(route: &mut RouteDraft, warnings: &mut Vec<String>) {
    let mut kept = Vec::new();
    for mut rule in route.rules.drain(..) {
        if !rule_is_empty(&mut rule.rule) {
            kept.push(rule);
        } else if rule.rule.kind == rt::CUSTOM {
            warnings.push(format!(
                "rules: The rule \"{}\" was left out: it is empty",
                rule.rule.name
            ));
        }
    }
    route.rules = kept;
}

/// `routeServiceNameRules`: a rule without a name, or with another rule's name, gets one of its own.
fn name_rules(route: &mut RouteDraft, warnings: &mut Vec<String>) {
    let mut taken: Vec<String> = Vec::new();
    for rule in route.rules.iter_mut().map(|r| &mut r.rule) {
        if rule.kind == rt::ENDPOINT_PREFERRED_BY {
            continue;
        }
        let mut name = rule.name.clone();
        if name.trim().is_empty() {
            let mut n = 1;
            while taken.contains(&format!("rule_{n}")) {
                n += 1;
            }
            name = format!("rule_{n}");
        } else {
            let mut n = 2;
            while taken.contains(&name) {
                name = format!("{} ({n})", rule.name);
                n += 1;
            }
        }
        if name != rule.name {
            warnings.push(format!(
                "rules: The rule \"{}\" was renamed to \"{name}\": rule names must be unique and not empty",
                rule.name
            ));
            rule.name = name.clone();
        }
        taken.push(name);
    }
}

/// `routeServiceReadSimple`.
fn read_simple(
    env: &dyn RouteEnv,
    route: &mut RouteDraft,
    value: &Value,
    problems: &mut Vec<String>,
) -> Result<(), ServiceError> {
    let Value::Object(simple) = value else {
        return Err(bad("\"simple\" must be an object of rule texts"));
    };
    for (key, v) in simple {
        if !SIMPLE_KEYS.iter().any(|(k, _)| k == key) {
            return Err(bad(format!(
                "Unknown \"simple\" list \"{key}\"; use proxy, direct, block or warp_bypass"
            )));
        }
        if !v.is_null() && !v.is_string() {
            return Err(bad(format!("\"simple.{key}\" must be a string")));
        }
        if route.is_raw && !v.as_str().unwrap_or_default().trim().is_empty() {
            return Err(bad(
                "\"simple\" applies only to structured routing profiles",
            ));
        }
    }
    if route.is_raw {
        return Ok(());
    }
    for (key, action) in SIMPLE_KEYS {
        if !present(simple, key) {
            continue;
        }
        let text = simple[key].as_str().unwrap_or_default();
        let rejected = update_simple_rules(env, route, text, action, key);
        for line in rejected.split('\n').filter(|l| !l.is_empty()) {
            problems.push(format!("simple: {}", line.trim()));
        }
    }
    Ok(())
}

/// `routeServiceReadDns`: laid over the profile's stored DNS (else the global settings).
fn read_dns(
    env: &dyn RouteEnv,
    value: &Value,
    route: &RouteDraft,
) -> Result<RouteDns, ServiceError> {
    let Value::Object(patch) = value else {
        return Err(bad("\"dns\" must be an object of DNS settings"));
    };
    let base = route.dns.clone().unwrap_or_else(|| env.global_dns());
    let Value::Object(mut merged) = route_dns_json(&base) else {
        unreachable!("an object")
    };
    for (key, v) in patch {
        let Some(current) = merged.get(key) else {
            return Err(bad(format!("Unknown DNS setting \"{key}\"")));
        };
        if v.is_null() {
            continue;
        }
        if current.is_boolean() && !v.is_boolean() {
            return Err(bad(format!("\"dns.{key}\" must be true or false")));
        }
        if current.is_string() && !v.is_string() {
            return Err(bad(format!("\"dns.{key}\" must be a string")));
        }
        merged.insert(key.clone(), v.clone());
    }
    Ok(RouteDns::from_json(&merged))
}

/// `routeServiceApplyEndpoints`: what the window's Endpoints tab allows.
fn apply_endpoints(
    env: &dyn RouteEnv,
    route: &mut RouteDraft,
    endpoints: Option<&[i64]>,
    inner_hops: Option<&[i64]>,
    problems: &mut Vec<String>,
    warnings: &mut Vec<String>,
) {
    let mut kept: Vec<i64> = Vec::new();
    let list = endpoints.map_or_else(|| route.endpoint_profile_ids.clone(), <[i64]>::to_vec);
    for id in list {
        if kept.contains(&id) {
            continue;
        }
        let Some(ent) = env.profile(id) else {
            warnings.push(format!(
                "endpoints: Profile {id} no longer exists, so it was removed"
            ));
            continue;
        };
        if endpoints.is_some() && !can_be_aux_endpoint(env, &ent) {
            problems.push(format!("endpoints: Profile {id} cannot be an endpoint; only OpenVPN and OpenConnect profiles, and chains that exit through one, can"));
            continue;
        }
        kept.push(id);
    }
    route.endpoint_profile_ids = kept.clone();

    let mut hops: Vec<i64> = Vec::new();
    let list = inner_hops.map_or_else(|| route.inner_hop_endpoint_ids.clone(), <[i64]>::to_vec);
    for id in list {
        if hops.contains(&id) {
            continue;
        }
        if !kept.contains(&id) {
            if inner_hops.is_some() {
                problems.push(format!(
                    "inner_hop_endpoints: Profile {id} is not one of the endpoints"
                ));
            }
            continue;
        }
        if aux_endpoint_inner_hops(env, id).is_empty() {
            continue;
        }
        hops.push(id);
    }
    route.inner_hop_endpoint_ids = hops;
    sync_endpoint_rules(env, route);
}

/// `routeServiceApply`: every field PUT accepts; a 400 for a malformed request, otherwise problems and warnings.
fn apply(
    env: &dyn RouteEnv,
    route: &mut RouteDraft,
    body: &Body,
    problems: &mut Vec<String>,
    warnings: &mut Vec<String>,
) -> Result<(), ServiceError> {
    let name = read_string(body, "name")?;
    let default_outbound = read_int(body, "default_outbound")?;
    let raw_route = read_string(body, "raw_route")?;
    let prevent_modifications = read_bool(body, "prevent_modifications")?;
    let remote_url = read_string(body, "remote_url")?;
    let auto_update = read_bool(body, "auto_update")?;
    let custom_dns = read_bool(body, "custom_dns")?;
    let endpoints = read_ids(body, "endpoints")?;
    let inner_hops = read_ids(body, "inner_hop_endpoints")?;

    // A field of another kind may only carry its empty value, so a detail sent back unchanged passes.
    let raw = route.is_raw;
    let remote = route.is_remote;
    if raw_route.as_ref().is_some_and(|r| !raw && !r.is_empty()) {
        return Err(bad("\"raw_route\" applies only to raw routing profiles"));
    }
    if prevent_modifications.unwrap_or(false) && !raw {
        return Err(bad(
            "\"prevent_modifications\" applies only to raw routing profiles",
        ));
    }
    if remote_url
        .as_ref()
        .is_some_and(|u| !remote && !u.is_empty())
    {
        return Err(bad(
            "\"remote_url\" applies only to remote routing profiles",
        ));
    }
    if auto_update.unwrap_or(false) && !remote {
        return Err(bad(
            "\"auto_update\" applies only to remote routing profiles",
        ));
    }

    let rules_given = present(body, "rules");
    let simple_given = present(body, "simple");
    if rules_given {
        let Value::Array(items) = &body["rules"] else {
            return Err(bad("\"rules\" must be an array of rules"));
        };
        if raw && !items.is_empty() {
            return Err(bad("\"rules\" applies only to structured routing profiles"));
        }
        if !raw {
            let mut rules = Vec::new();
            for (i, item) in items.iter().enumerate() {
                rules.push(read_rule(env, i + 1, item)?);
            }
            route.rules = rules;
            drop_empty_rules(route, warnings);
        }
    }
    if simple_given {
        read_simple(env, route, &body["simple"], problems)?;
    }
    let dns_given = present(body, "dns");
    if dns_given {
        route.dns = Some(read_dns(env, &body["dns"], route)?);
    }

    apply_endpoints(
        env,
        route,
        endpoints.as_deref(),
        inner_hops.as_deref(),
        problems,
        warnings,
    );
    if !raw && (rules_given || simple_given) {
        name_rules(route, warnings);
    }

    if let Some(name) = name {
        route.name = name.trim().to_owned();
    }
    if let Some(d) = default_outbound {
        route.default_outbound_id = d;
    }
    if raw && let Some(text) = raw_route {
        // Stored the way the window's raw editor stores it; validation reports a text that is not an object.
        route.raw_route = match serde_json::from_str::<Value>(&text) {
            Ok(Value::Object(o)) => crate::xray::json::qt_indented(&o),
            _ => text,
        };
    }
    if raw && let Some(p) = prevent_modifications {
        route.prevent_modifications = p;
    }
    if remote && let Some(url) = remote_url {
        route.remote_url = url.trim().to_owned();
        if !http_url(&route.remote_url) {
            problems.push("remote_url: The remote URL must be an http or https URL".into());
        }
    }
    if remote && let Some(a) = auto_update {
        route.auto_update = a;
    }
    if let Some(c) = custom_dns {
        route.custom_dns = c;
    }
    // Turning its own DNS on starts from the global settings, as the window's DNS tab does.
    if route.custom_dns && route.dns.is_none() {
        route.dns = Some(env.global_dns());
    }
    if (dns_given || custom_dns.unwrap_or(false))
        && let Some(dns) = &route.dns
        && let Some(problem) = dns_problem(env, dns)
    {
        problems.push(format!("dns: {problem}"));
    }
    Ok(())
}

/// `routeServiceIssueLine`.
fn issue_line(position: usize, rule: &RouteRule, issue: &Issue) -> String {
    let mut what = issue.attr.clone();
    if !issue.value.is_empty() {
        let value = if issue.value.chars().count() > 60 {
            issue.value.chars().take(59).collect::<String>() + "\u{2026}"
        } else {
            issue.value.clone()
        };
        what = format!("{} (\"{value}\")", issue.attr);
    }
    format!("Rule {position} ({}): {what}: {}", rule.name, issue.message)
}

/// `routeServiceValidate`: the checks the window's editors make on OK.
fn validate(
    env: &dyn RouteEnv,
    route: &RouteDraft,
    problems: &mut Vec<String>,
    warnings: &mut Vec<String>,
) {
    if route.name.trim().is_empty() {
        problems.push("name: The routing profile needs a name".into());
    }
    if ![PROXY_ID, DIRECT_ID, BLOCK_ID, WARP_BYPASS_ID].contains(&route.default_outbound_id) {
        problems.push(
            "default_outbound: Use -1 (proxy), -2 (direct), -3 (block) or -5 (warp-bypass)".into(),
        );
    }
    if route.is_raw {
        if !matches!(
            serde_json::from_str::<Value>(&route.raw_route),
            Ok(Value::Object(_))
        ) {
            problems.push("raw_route: The route must be a valid JSON object".into());
        }
        return;
    }
    for (i, rule) in route.rules.iter().enumerate() {
        for issue in validate_rule(env, &rule.rule) {
            let line = issue_line(i + 1, &rule.rule, &issue);
            if issue.error {
                problems.push(line);
            } else {
                warnings.push(line);
            }
        }
    }
}

/// `RouteService::SchemaJson`.
pub fn schema_json() -> Value {
    let attributes: Vec<Value> = attributes()
        .into_iter()
        .map(|attr| {
            json!({
                "name": attr,
                "kind": kind_name(kind(attr)),
                "match": meta(attr).is_some_and(|m| m.matching),
                "values": meta(attr).map_or_else(Vec::new, |m| (m.values)()),
                "actions": action_scope(attr),
            })
        })
        .collect();
    let rule_types: Vec<&str> = TOKENS.to_vec();
    let outbounds: Vec<Value> = [PROXY_ID, DIRECT_ID, BLOCK_ID, WARP_BYPASS_ID]
        .into_iter()
        .map(|id| json!({"id": id, "name": crate::route::outbound_id_to_string(id)}))
        .collect();
    json!({"attributes": attributes, "rule_types": rule_types, "outbounds": outbounds})
}

/// `routeJson`'s `kind`.
pub fn kind_of(route: &RouteDraft) -> &'static str {
    if route.is_raw {
        "raw"
    } else if route.is_remote {
        "remote"
    } else {
        "rules"
    }
}

/// `RouteService::DetailJson`.
pub fn detail_json(env: &dyn RouteEnv, route: &RouteDraft) -> Map<String, Value> {
    let rules: Vec<Value> = route.rules.iter().map(rule_json).collect();
    let dns = route.dns.clone().unwrap_or_else(|| env.global_dns());
    let Value::Object(detail) = json!({
        "kind": kind_of(route),
        "default_outbound": route.default_outbound_id,
        "rules": rules,
        "simple": {
            "proxy": get_simple_rules(route, SimpleAction::Proxy),
            "direct": get_simple_rules(route, SimpleAction::Bypass),
            "block": get_simple_rules(route, SimpleAction::Block),
            "warp_bypass": get_simple_rules(route, SimpleAction::WarpBypass),
        },
        "raw_route": route.raw_route,
        "prevent_modifications": route.prevent_modifications,
        "remote_url": route.remote_url,
        "auto_update": route.auto_update,
        "remote_updated_at": route.remote_last_update,
        "endpoints": route.endpoint_profile_ids,
        "inner_hop_endpoints": route.inner_hop_endpoint_ids,
        "custom_dns": route.custom_dns,
        "dns": route_dns_json(&dns),
    }) else {
        unreachable!("an object")
    };
    detail
}

/// `RouteService::Create` up to the save: the validated new profile and its warnings.
pub fn create(env: &dyn RouteEnv, body: &Body) -> Result<(RouteDraft, Vec<String>), ServiceError> {
    let kind = read_string(body, "kind")?;
    let name = read_string(body, "name")?;
    let kind = kind.unwrap_or_else(|| "rules".into());
    if kind == "remote" {
        return Err(bad(
            "A remote routing profile cannot be created through the API; add it in Throne's window",
        ));
    }
    if kind != "rules" && kind != "raw" {
        return Err(bad("\"kind\" must be rules or raw"));
    }
    if name.unwrap_or_default().trim().is_empty() {
        return Err(bad("\"name\" is required and must not be empty"));
    }
    let mut route = RouteDraft {
        is_raw: kind == "raw",
        ..RouteDraft::default()
    };
    if route.is_raw {
        route.raw_route = raw_template();
    }
    let (mut problems, mut notes) = (Vec::new(), Vec::new());
    apply(env, &mut route, body, &mut problems, &mut notes)?;
    validate(env, &route, &mut problems, &mut notes);
    if !problems.is_empty() {
        return Err(invalid(&problems));
    }
    Ok((route, notes))
}

/// `RouteService::Update` up to the save: the stored profile with the body applied, and its warnings.
pub fn update(
    env: &dyn RouteEnv,
    stored: &RouteDraft,
    body: &Body,
) -> Result<(RouteDraft, Vec<String>), ServiceError> {
    let mut route = stored.clone();
    let (mut problems, mut notes) = (Vec::new(), Vec::new());
    apply(env, &mut route, body, &mut problems, &mut notes)?;
    validate(env, &route, &mut problems, &mut notes);
    if !problems.is_empty() {
        return Err(invalid(&problems));
    }
    Ok((route, notes))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Env;

    impl RouteEnv for Env {
        fn profile(&self, _: i64) -> Option<Profile> {
            None
        }
        fn known_rule_set(&self, name: &str) -> bool {
            name == "geosite-google"
        }
        fn known_spelling(&self, _: &str, _: &str) -> String {
            String::new()
        }
        fn global_dns(&self) -> RouteDns {
            RouteDns::default()
        }
        fn dns_list_problem(&self, _: &str) -> String {
            String::new()
        }
    }

    fn body(v: Value) -> Body {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn tokens() {
        assert_eq!(token_rule_type("endpoint_preferred_by"), 13);
        assert_eq!(token_rule_type("nope"), 0);
        assert_eq!(rule_type_token(3), "simple_address_block");
    }

    #[test]
    fn create_with_simple_rules() {
        let (route, warnings) = create(
            &Env,
            &body(json!({"name": " A ", "simple": {"direct": "domain:Example.COM\nip:10.0.0.0/8\nprocessName:x.exe"}})),
        )
        .unwrap();
        assert_eq!(route.name, "A");
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(
            get_simple_rules(&route, SimpleAction::Bypass),
            "domain:example.com\nip:10.0.0.0/8\nprocessName:x.exe\n"
        );
        assert_eq!(route.rules.len(), 2);
    }

    #[test]
    fn invalid_rules() {
        let e = create(
            &Env,
            &body(
                json!({"name": "A", "rules": [{"attributes": {"ip_cidr": ["x"], "outbound": -1}}]}),
            ),
        )
        .unwrap_err();
        assert_eq!(e.status, 422);
        assert_eq!(
            e.message,
            "The routing profile is not valid\nRule 1 (rule_1): ip_cidr (\"x\"): Not a valid IP address."
        );
        let e = create(&Env, &body(json!({"name": "A", "rules": [{"type": "x"}]}))).unwrap_err();
        assert_eq!(e.message, "Rule 1: unknown type \"x\"");
    }

    #[test]
    fn raw_template_text() {
        assert_eq!(
            raw_template(),
            "{\n    \"final\": -1,\n    \"rules\": [\n        {\n            \"domain_suffix\": [\n                \".example.com\"\n            ],\n            \"outbound\": -2\n        }\n    ]\n}\n"
        );
    }
}
