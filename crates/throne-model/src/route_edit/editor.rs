//! Throne 1.4.5's routing-profile editor without its widgets: `RouteItem` (`src/ui/setting/RouteItem.cpp`) and
//! the parts under `src/ui/setting/route/` — `RouteEditor` (rows, Then, tones, conditions), `QuickLists`,
//! `RouteRulesPage`, `RouteRuleList`'s row looks, `RouteRuleEditor`'s edits and `RouteDnsEditor`.
//!
//! [`Editor`] is the dialog's working copy. Every edit goes through it the way 1.4.5's editor writes the
//! `RouteRule` members, so [`Editor::accept`] returns the profile 1.4.5 would save. Rules keep a key of their
//! own, as 1.4.5 keeps the identity of each `shared_ptr<RouteRule>`.

use std::collections::{HashMap, HashSet};

use super::{
    DraftRule, Input, RouteDraft, RouteEnv, SimpleAction, at_default, can_be_aux_endpoint,
    check_simple_rule, check_value, clear_attribute_value, current_bool, current_strings,
    display_name, has_match_conditions, input_type, is_list, is_match_attribute, meta,
    new_simple_rule, rule_is_empty, rule_type as rt, set_field_value, validate_rule,
};
use crate::route::{BLOCK_ID, DIRECT_ID, PROXY_ID, WARP_BYPASS_ID};
use crate::{Profile, RouteDns, RouteRule};

// ---- profiles --------------------------------------------------------------------------------------

/// `RouteEditor::ProfileChoices` and the names behind `ProfileLabel` / `ProfileName`.
#[derive(Debug, Clone, Default)]
pub struct Names {
    choices: Vec<(String, i64)>,
    labels: HashMap<i64, String>,
    names: HashMap<i64, String>,
}

impl Names {
    /// `names`: every profile's display name; `groups`: each group's name and displayed profiles in tab order.
    pub fn new(names: HashMap<i64, String>, groups: &[(String, Vec<i64>)]) -> Self {
        let mut choices = Vec::new();
        let mut labels = HashMap::new();
        for (group, ids) in groups {
            for id in ids {
                let Some(name) = names.get(id) else { continue };
                let label = format!("[{group}] {name}");
                choices.push((label.clone(), *id));
                labels.entry(*id).or_insert(label);
            }
        }
        Self {
            choices,
            labels,
            names,
        }
    }

    pub fn choices(&self) -> &[(String, i64)] {
        &self.choices
    }

    pub fn exists(&self, id: i64) -> bool {
        self.names.contains_key(&id)
    }

    /// "[Group] Name", or "Missing profile (id N)".
    pub fn label(&self, id: i64) -> String {
        self.labels
            .get(&id)
            .or_else(|| self.names.get(&id))
            .cloned()
            .unwrap_or_else(|| format!("Missing profile (id {id})"))
    }

    /// The name alone, for pills.
    pub fn name(&self, id: i64) -> String {
        self.names
            .get(&id)
            .cloned()
            .unwrap_or_else(|| format!("Missing profile (id {id})"))
    }
}

// ---- Then and tones --------------------------------------------------------------------------------

/// What a rule does with what it matches, as the Then picker offers it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Then {
    Proxy,
    Direct,
    NoWarp,
    Block,
    HijackDns,
    Sniff,
    Resolve,
    RouteOptions,
    Bypass,
    Profile,
    Other,
}

/// `ThenOfOutbound`: the default route.
pub fn then_of_outbound(id: i64) -> Then {
    match id {
        PROXY_ID => Then::Proxy,
        DIRECT_ID => Then::Direct,
        BLOCK_ID => Then::Block,
        WARP_BYPASS_ID => Then::NoWarp,
        -4 => Then::HijackDns,
        id if id >= 0 => Then::Profile,
        _ => Then::Other,
    }
}

/// `ThenOf`.
pub fn then_of(rule: &RouteRule) -> Then {
    if rule.kind == rt::ENDPOINT_PREFERRED_BY {
        return Then::Profile;
    }
    match rule.action.as_str() {
        "route" | "" => then_of_outbound(rule.outbound_id),
        "reject" => Then::Block,
        "hijack-dns" => Then::HijackDns,
        "sniff" => Then::Sniff,
        "resolve" => Then::Resolve,
        "route-options" => Then::RouteOptions,
        "bypass" => Then::Bypass,
        _ => Then::Other,
    }
}

/// `ThenOfList`.
pub fn then_of_list(list: SimpleAction) -> Then {
    match list {
        SimpleAction::Bypass => Then::Direct,
        SimpleAction::Block => Then::Block,
        SimpleAction::WarpBypass => Then::NoWarp,
        SimpleAction::Proxy => Then::Proxy,
    }
}

/// `ActionOf`: the sing-box action a Then writes.
pub fn action_of(then: Then) -> &'static str {
    match then {
        Then::Proxy | Then::Direct | Then::NoWarp | Then::Profile => "route",
        Then::Block => "reject",
        Then::HijackDns => "hijack-dns",
        Then::Sniff => "sniff",
        Then::Resolve => "resolve",
        Then::RouteOptions => "route-options",
        Then::Bypass => "bypass",
        Then::Other => "",
    }
}

/// `SetThen`: writes action and outbound only; `profile_id` is read for [`Then::Profile`].
pub fn set_then(rule: &mut RouteRule, then: Then, profile_id: i64) {
    let mut route = |id: i64| {
        rule.action = "route".into();
        rule.outbound_id = id;
    };
    match then {
        Then::Proxy => route(PROXY_ID),
        Then::Direct => route(DIRECT_ID),
        Then::NoWarp => route(WARP_BYPASS_ID),
        Then::Profile => {
            if profile_id >= 0 {
                route(profile_id);
            }
        }
        Then::Bypass => {
            let outbound = rule.outbound_id;
            rule.action = "bypass".into();
            if outbound < 0 && outbound != PROXY_ID && outbound != WARP_BYPASS_ID {
                rule.outbound_id = DIRECT_ID;
            }
        }
        Then::Other => {}
        _ => {
            rule.action = action_of(then).into();
            // validate() warns about an outbound left set on an action that ignores it.
            rule.outbound_id = DIRECT_ID;
        }
    }
}

/// `IsFinal`: false for the actions after which matching goes on with the next rule.
pub fn is_final(then: Then) -> bool {
    !matches!(then, Then::Sniff | Then::Resolve | Then::RouteOptions)
}

/// `ThenUses`: whether a scoped attribute applies to that Then.
pub fn then_uses(then: Then, attr: &str) -> bool {
    let scope = meta(attr).map_or(&[][..], |m| m.scope);
    if scope.is_empty() {
        return true;
    }
    let action = action_of(then);
    !action.is_empty() && scope.contains(&action)
}

/// `ThenLabel(Then)`.
pub fn then_label(then: Then) -> &'static str {
    match then {
        Then::Proxy => "Proxy",
        Then::Direct => "Direct",
        Then::NoWarp => "Proxy without exit",
        Then::Block => "Block",
        Then::HijackDns => "Hijack DNS",
        Then::Sniff => "Sniff",
        Then::Resolve => "Resolve",
        Then::RouteOptions => "Set route options",
        Then::Bypass => "Bypass",
        Then::Profile => "Profile",
        Then::Other => "Other action",
    }
}

/// `ThenLabel(rule)`: a Profile rule names its profile, Other its raw action.
pub fn rule_then_label(names: &Names, rule: &RouteRule) -> String {
    match then_of(rule) {
        Then::Profile => names.name(rule.outbound_id),
        Then::Other => rule.action.clone(),
        then => then_label(then).to_owned(),
    }
}

/// `RouteEditor::Tone`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Proxy,
    Direct,
    NoWarp,
    Block,
    Neutral,
    Profile,
    Missing,
}

impl Tone {
    /// The name the Slint pill reads.
    pub fn key(self) -> &'static str {
        match self {
            Tone::Proxy => "proxy",
            Tone::Direct => "direct",
            Tone::NoWarp => "nowarp",
            Tone::Block => "block",
            Tone::Neutral => "neutral",
            Tone::Profile => "profile",
            Tone::Missing => "missing",
        }
    }
}

pub fn tone_of(then: Then) -> Tone {
    match then {
        Then::Proxy => Tone::Proxy,
        Then::Direct => Tone::Direct,
        Then::NoWarp => Tone::NoWarp,
        Then::Block => Tone::Block,
        Then::Profile => Tone::Profile,
        _ => Tone::Neutral,
    }
}

/// A rule's tone, Missing when its profile is gone.
pub fn rule_tone(names: &Names, rule: &RouteRule) -> Tone {
    let then = then_of(rule);
    if then == Then::Profile && !names.exists(rule.outbound_id) {
        return Tone::Missing;
    }
    tone_of(then)
}

// ---- rows --------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowKind {
    Rule,
    QuickList,
    Endpoint,
}

/// One custom or endpoint rule, or one run of adjacent rules of the same quick list: `rules[first..first + count]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Row {
    pub kind: RowKind,
    pub first: usize,
    pub count: usize,
    /// QuickList rows only.
    pub list: SimpleAction,
}

/// `IsQuickListType`.
pub fn is_quick_list_type(kind: i64) -> bool {
    (rt::SIMPLE_ADDRESS_PROXY..=rt::SIMPLE_PROCESS_PATH_WARP_BYPASS).contains(&kind)
}

/// `ListOfType`.
pub fn list_of_type(kind: i64) -> SimpleAction {
    match kind {
        rt::SIMPLE_ADDRESS_BYPASS
        | rt::SIMPLE_PROCESS_NAME_BYPASS
        | rt::SIMPLE_PROCESS_PATH_BYPASS => SimpleAction::Bypass,
        rt::SIMPLE_ADDRESS_BLOCK
        | rt::SIMPLE_PROCESS_NAME_BLOCK
        | rt::SIMPLE_PROCESS_PATH_BLOCK => SimpleAction::Block,
        rt::SIMPLE_ADDRESS_WARP_BYPASS
        | rt::SIMPLE_PROCESS_NAME_WARP_BYPASS
        | rt::SIMPLE_PROCESS_PATH_WARP_BYPASS => SimpleAction::WarpBypass,
        _ => SimpleAction::Proxy,
    }
}

/// `QuickListOrder`: Direct, Proxy, Block, Proxy without exit.
pub const QUICK_LIST_ORDER: [SimpleAction; 4] = [
    SimpleAction::Bypass,
    SimpleAction::Proxy,
    SimpleAction::Block,
    SimpleAction::WarpBypass,
];

/// `ListName`.
pub fn list_name(list: SimpleAction) -> &'static str {
    then_label(then_of_list(list))
}

/// A rule of the working copy: the stored rule, whether it came from the remote source, and its identity.
#[derive(Debug, Clone, PartialEq)]
pub struct ERule {
    pub key: u64,
    pub rule: RouteRule,
    pub remote: bool,
}

/// `BuildRows`; the "Everything else" row is not among them.
pub fn build_rows(rules: &[ERule]) -> Vec<Row> {
    let mut rows: Vec<Row> = Vec::new();
    for (i, r) in rules.iter().enumerate() {
        let kind = r.rule.kind;
        if !is_quick_list_type(kind) {
            rows.push(Row {
                kind: if kind == rt::ENDPOINT_PREFERRED_BY {
                    RowKind::Endpoint
                } else {
                    RowKind::Rule
                },
                first: i,
                count: 1,
                list: SimpleAction::Proxy,
            });
            continue;
        }
        let list = list_of_type(kind);
        if let Some(last) = rows.last_mut()
            && last.kind == RowKind::QuickList
            && last.list == list
        {
            last.count += 1;
            continue;
        }
        rows.push(Row {
            kind: RowKind::QuickList,
            first: i,
            count: 1,
            list,
        });
    }
    rows
}

/// `RowOfRule`.
pub fn row_of_rule(rows: &[Row], index: usize) -> Option<usize> {
    rows.iter()
        .position(|r| index >= r.first && index < r.first + r.count)
}

// ---- quick lists -----------------------------------------------------------------------------------

/// `quickAttrs`: prefix, attribute.
const QUICK_ATTRS: [(&str, &str); 8] = [
    ("domain", "domain"),
    ("suffix", "domain_suffix"),
    ("keyword", "domain_keyword"),
    ("regex", "domain_regex"),
    ("ruleset", "rule_set"),
    ("ip", "ip_cidr"),
    ("processName", "process_name"),
    ("processPath", "process_path"),
];

fn quick_attr(prefix: &str) -> Option<&'static str> {
    QUICK_ATTRS
        .iter()
        .find(|(p, _)| *p == prefix)
        .map(|(_, a)| *a)
}

fn quick_list_mut<'a>(rule: &'a mut RouteRule, attr: &str) -> Option<&'a mut Vec<String>> {
    match super::member(attr) {
        Some(crate::route::AttrValue::List(_, set)) => Some(set(rule)),
        _ => None,
    }
}

fn stored_lowercase(prefix: &str) -> bool {
    matches!(prefix, "domain" | "suffix" | "keyword")
}

fn kind_of_prefix(prefix: &str) -> usize {
    match prefix {
        "processName" => 1,
        "processPath" => 2,
        _ => 0,
    }
}

/// An entry of a quick list: one value of one of its rules.
#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    pub prefix: &'static str,
    pub value: String,
    pub rule_key: u64,
    /// `CheckSimpleRule`: (an error, the message).
    pub issue: Option<(bool, String)>,
}

/// `QuickLists::Entries`.
pub fn entries(env: &dyn RouteEnv, rules: &[ERule], first: usize, count: usize) -> Vec<Entry> {
    let mut out = Vec::new();
    for r in rules.iter().skip(first).take(count) {
        if !is_quick_list_type(r.rule.kind) {
            continue;
        }
        for (prefix, attr) in QUICK_ATTRS {
            for value in current_strings(&r.rule, attr) {
                let issue = check_simple_rule(env, &format!("{prefix}:{value}"));
                out.push(Entry {
                    prefix,
                    value,
                    rule_key: r.key,
                    issue,
                });
            }
        }
    }
    out
}

/// A literal IP or CIDR, as `QHostAddress` reads it; shorthands such as 10.1 are not.
fn ip_shape(text: &str) -> bool {
    let address = text.split('/').next().unwrap_or_default();
    if !address.contains(':') && address.matches('.').count() != 3 {
        return false;
    }
    let bare = address.split('%').next().unwrap_or_default();
    bare.parse::<std::net::IpAddr>().is_ok()
}

fn path_shape(text: &str) -> bool {
    if text.contains('\\') || text.contains('/') {
        return true;
    }
    let c: Vec<char> = text.chars().collect();
    c.len() >= 2 && c[1] == ':' && c[0].is_alphabetic()
}

/// The domain suffix a host name stands for, lowercased; empty when text is not one.
fn host_suffix(text: &str) -> String {
    let host = text.strip_prefix("*.").map_or(text, |_| &text[1..]);
    if !host.contains('.') {
        return String::new();
    }
    let mut named = false;
    for c in host.chars() {
        if c.is_alphanumeric() {
            named = true;
        } else if c != '-' && c != '_' && c != '.' {
            return String::new();
        }
    }
    if named {
        host.to_lowercase()
    } else {
        String::new()
    }
}

/// `QuickLists::Canonical`: "prefix:value" for a line, `Ok(None)` for a blank one, else why it cannot be added.
pub fn canonical(env: &dyn RouteEnv, line: &str) -> Result<Option<String>, String> {
    let text = line.trim();
    if text.is_empty() {
        return Ok(None);
    }
    let colon = text.find(':').filter(|c| *c > 0);
    let prefix = colon.map_or("", |c| text[..c].trim());
    let result = if quick_attr(prefix).is_some() {
        format!("{prefix}:{}", text[colon.unwrap_or(0) + 1..].trim())
    } else if ip_shape(text) {
        format!("ip:{text}")
    } else if env.known_rule_set(text) || rule_set_url(text) {
        format!("ruleset:{text}")
    } else if text.contains("://") {
        // Its slashes would otherwise make it a process path.
        return Err("Write only the domain, without a scheme such as https://; as written, this never matches.".into());
    } else if path_shape(text) {
        format!("processPath:{text}")
    } else if text.to_lowercase().ends_with(".exe") {
        format!("processName:{text}")
    } else {
        let suffix = host_suffix(text);
        if suffix.is_empty() {
            return Err(
                "Add a prefix such as keyword: or processName: to say what this is.".into(),
            );
        }
        format!("suffix:{suffix}")
    };
    if let Some((true, message)) = check_simple_rule(env, &result)
        && !message.is_empty()
    {
        return Err(message);
    }
    Ok(Some(result))
}

/// `ruleSetUrl` of `RouteQuickLists.cpp`.
fn rule_set_url(text: &str) -> bool {
    let lower = text.to_lowercase();
    if !lower.starts_with("http://") && !lower.starts_with("https://") {
        return false;
    }
    let Ok(url) = url::Url::parse(text) else {
        return false;
    };
    url.host_str().is_some_and(|h| !h.is_empty()) && url.path().to_lowercase().ends_with(".srs")
}

/// `uniqueRuleName` of `RouteQuickLists.cpp`: "base", "base 2", "base 3".
fn unique_list_rule_name(rules: &[ERule], base: &str) -> String {
    let taken: HashSet<&str> = rules.iter().map(|r| r.rule.name.as_str()).collect();
    let mut name = base.to_owned();
    let mut n = 2;
    while taken.contains(name.as_str()) {
        name = format!("{base} {n}");
        n += 1;
    }
    name
}

/// `QuickLists::TypeLabel`.
pub fn type_label(prefix: &str) -> &str {
    match prefix {
        "domain" => "domain",
        "suffix" => "suffix",
        "keyword" => "keyword",
        "regex" => "regex",
        "ruleset" => "rule-set",
        "ip" => "ip",
        "processName" => "process",
        "processPath" => "path",
        other => other,
    }
}

/// `QuickLists::ErrorCount`.
pub fn error_count(entries: &[Entry]) -> usize {
    entries
        .iter()
        .filter(|e| matches!(&e.issue, Some((true, m)) if !m.is_empty()))
        .count()
}

fn entry_count(n: usize) -> String {
    if n == 1 {
        "1 entry".into()
    } else {
        format!("{n} entries")
    }
}

/// `QuickLists::Summary`.
pub fn summary(entries: &[Entry]) -> String {
    if entries.is_empty() {
        return "Empty, left out of the config".into();
    }
    let mut parts = vec![entry_count(entries.len())];
    let errors = error_count(entries);
    if errors > 0 {
        parts.push(if errors == 1 {
            "1 error".into()
        } else {
            format!("{errors} errors")
        });
    }
    let mut labels: Vec<&str> = Vec::new();
    for e in entries {
        let label = type_label(e.prefix);
        if !labels.contains(&label) {
            labels.push(label);
        }
    }
    parts.push(labels.join(", "));
    parts.join(" · ")
}

/// `noWarpHint`.
pub const NO_WARP_HINT: &str = "Only differs from Proxy while an exit is on (Routing Settings > Exit): these sites skip it and leave through the selected profile.";

// ---- conditions ------------------------------------------------------------------------------------

/// `ConditionLabel`.
pub fn condition_label(attr: &str) -> &str {
    match attr {
        "ip_version" => "IP version",
        "network" => "Network",
        "protocol" => "Protocol (sniffed)",
        "inbound" => "Inbound",
        "domain" => "Domain",
        "domain_suffix" => "Domain suffix",
        "domain_keyword" => "Domain keyword",
        "domain_regex" => "Domain regex",
        "source_ip_cidr" => "Source IP range",
        "source_ip_is_private" => "Source private IP",
        "ip_cidr" => "IP range",
        "ip_is_private" => "Private IP",
        "source_port" => "Source port",
        "source_port_range" => "Source port range",
        "port" => "Port",
        "port_range" => "Port range",
        "process_name" => "Process name",
        "process_path" => "Process path",
        "process_path_regex" => "Process path regex",
        "package_name" => "Package name",
        "wifi_ssid" => "Wi-Fi name (SSID)",
        "wifi_bssid" => "Wi-Fi BSSID",
        "rule_set" => "Rule-set",
        "invert" => "Invert",
        "action" => "Action",
        "outbound" => "Outbound",
        "override_address" => "Override address",
        "override_port" => "Override port",
        "tls_fragment" | "tls_record_fragment" => "Fragment TLS",
        "tls_fragment_fallback_delay" => "Fallback delay",
        "tls_spoof" => "Spoof SNI",
        "tls_spoof_method" => "Spoof method",
        "method" => "Reject with",
        "no_drop" => "Never switch to drop",
        "override_destination" => "Use the sniffed domain as the destination",
        "strategy" => "Strategy",
        other => other,
    }
}

/// `ShortConditionLabel`: "Protocol" for "Protocol (sniffed)".
pub fn short_condition_label(attr: &str) -> &str {
    if attr == "protocol" {
        "Protocol"
    } else {
        condition_label(attr)
    }
}

/// `ConditionMenu`: the "+ Add condition" menu, no package_name, and no Wi-Fi on macOS.
pub fn condition_menu() -> Vec<(&'static str, Vec<&'static str>)> {
    let mut groups = vec![
        (
            "Destination",
            vec![
                "domain",
                "domain_suffix",
                "domain_keyword",
                "domain_regex",
                "ip_cidr",
                "ip_is_private",
                "rule_set",
            ],
        ),
        (
            "Ports",
            vec!["port", "port_range", "source_port", "source_port_range"],
        ),
        ("Source", vec!["source_ip_cidr", "source_ip_is_private"]),
        (
            "App",
            vec!["process_name", "process_path", "process_path_regex"],
        ),
        (
            "Connection",
            vec!["network", "ip_version", "protocol", "inbound"],
        ),
    ];
    if !cfg!(target_os = "macos") {
        groups.push(("Wi-Fi", vec!["wifi_ssid", "wifi_bssid"]));
    }
    groups
}

/// The rule items sing-box ORs together; every other item must match on its own.
const OR_GROUPS: [(&str, &[&str]); 4] = [
    (
        "Destination",
        &[
            "domain",
            "domain_suffix",
            "domain_keyword",
            "domain_regex",
            "ip_cidr",
            "ip_is_private",
            "rule_set",
        ],
    ),
    ("Destination port", &["port", "port_range"]),
    ("Source", &["source_ip_cidr", "source_ip_is_private"]),
    ("Source port", &["source_port", "source_port_range"]),
];

const STANDALONE_ORDER: [&str; 10] = [
    "process_name",
    "process_path",
    "process_path_regex",
    "package_name",
    "network",
    "ip_version",
    "protocol",
    "inbound",
    "wifi_ssid",
    "wifi_bssid",
];

/// A box ORs its attributes and every box must match, as sing-box ANDs its rule items.
#[derive(Debug, Clone, PartialEq)]
pub struct CondBox {
    pub title: String,
    pub attrs: Vec<String>,
    /// Several attributes in one box ("Any of these").
    pub grouped: bool,
}

/// `BoxesFor`.
pub fn boxes_for(attrs: &[String]) -> Vec<CondBox> {
    let has = |a: &str| attrs.iter().any(|x| x == a);
    let mut boxes = Vec::new();
    for (title, group) in OR_GROUPS {
        let inside: Vec<String> = group
            .iter()
            .filter(|a| has(a))
            .map(|a| (*a).to_owned())
            .collect();
        if !inside.is_empty() {
            boxes.push(CondBox {
                title: title.into(),
                attrs: inside,
                grouped: true,
            });
        }
    }
    for attr in STANDALONE_ORDER {
        if has(attr) {
            boxes.push(CondBox {
                title: condition_label(attr).into(),
                attrs: vec![attr.into()],
                grouped: false,
            });
        }
    }
    for attr in attrs {
        let in_group = OR_GROUPS.iter().any(|(_, g)| g.contains(&attr.as_str()));
        if attr == "invert" || in_group || STANDALONE_ORDER.contains(&attr.as_str()) {
            continue;
        }
        boxes.push(CondBox {
            title: condition_label(attr).into(),
            attrs: vec![attr.clone()],
            grouped: false,
        });
    }
    boxes
}

/// `SetConditions`: the match attributes the rule has a value in, invert excluded, in attribute-table order.
pub fn set_conditions(rule: &RouteRule) -> Vec<String> {
    super::attributes()
        .into_iter()
        .filter(|a| *a != "invert" && is_match_attribute(a) && !at_default(rule, a))
        .map(str::to_owned)
        .collect()
}

/// `ValueText`: a value as a chip shows it.
pub fn value_text(attr: &str, value: &str) -> String {
    match attr {
        "ip_is_private" | "source_ip_is_private" => "any private address".into(),
        "network" => value.to_uppercase(),
        "ip_version" => match value {
            "4" => "IPv4".into(),
            "6" => "IPv6".into(),
            v => v.into(),
        },
        "protocol" => match value {
            "tls" => "TLS",
            "http" => "HTTP",
            "quic" => "QUIC",
            "dns" => "DNS",
            "stun" => "STUN",
            "bittorrent" => "BitTorrent",
            "dtls" => "DTLS",
            "ssh" => "SSH",
            "rdp" => "RDP",
            "ntp" => "NTP",
            v => v,
        }
        .into(),
        _ => value.into(),
    }
}

/// `ElideValue`: at most 40 characters, for a value quoted in a message.
pub fn elide_value(text: &str) -> String {
    if text.chars().count() > 40 {
        format!("{}…", text.chars().take(39).collect::<String>())
    } else {
        text.to_owned()
    }
}

/// `ruleEditorIsList`: a text attribute holding several values, each checked on its own.
pub fn is_list_attribute(attr: &str) -> bool {
    input_type(attr) == Input::Text && is_list(attr)
}

/// `!is_attribute_at_default`: the rule has a value in the attribute.
pub fn is_set(rule: &RouteRule, attr: &str) -> bool {
    !at_default(rule, attr)
}

/// Whether the attribute is a yes/no one (`trufalse`).
pub fn is_bool(attr: &str) -> bool {
    input_type(attr) == Input::Bool
}

/// Whether the attribute picks one of fixed values (`select`).
pub fn is_select(attr: &str) -> bool {
    input_type(attr) == Input::Select
}

/// `get_values_for_field`.
pub fn values_for(attr: &str) -> Vec<&'static str> {
    meta(attr).map_or_else(Vec::new, |m| (m.values)())
}

/// The values of a text or select attribute (`get_current_value_string`).
pub fn values_of(rule: &RouteRule, attr: &str) -> Vec<String> {
    current_strings(rule, attr)
}

/// `RuleSummary`: "Rule set geoip-ir, geosite-ir · Port 443".
pub fn rule_summary(rule: &RouteRule) -> String {
    const SHOWN: usize = 3;
    let mut parts = Vec::new();
    for b in boxes_for(&set_conditions(rule)) {
        for attr in &b.attrs {
            let label = condition_label(attr);
            if is_bool(attr) {
                parts.push(label.to_owned());
                continue;
            }
            let mut values = Vec::new();
            let mut count = 0;
            for raw in current_strings(rule, attr) {
                let value = raw.trim();
                if value.is_empty() {
                    continue;
                }
                if count < SHOWN {
                    values.push(value_text(attr, value));
                }
                count += 1;
            }
            let mut text = format!("{label} {}", values.join(", "));
            if count > SHOWN {
                text = format!("{text} and {} more", count - SHOWN);
            }
            parts.push(text);
        }
    }
    if parts.is_empty() {
        return "All traffic".into();
    }
    let summary = parts.join(" · ");
    if rule.invert {
        format!("Not: {summary}")
    } else {
        summary
    }
}

/// `Configs::RuleIssue`.
#[derive(Debug, Clone, PartialEq)]
pub struct RuleIssue {
    pub error: bool,
    pub attr: String,
    pub message: String,
    pub value: String,
}

/// `RouteRule::check_value`.
pub fn check(env: &dyn RouteEnv, attr: &str, value: &str) -> Option<RuleIssue> {
    check_value(env, attr, value).map(|i| RuleIssue {
        error: i.error,
        attr: i.attr,
        message: i.message,
        value: i.value,
    })
}

/// `RuleProblems`: `validate()`, an error for an enabled final rule without conditions, and a disabled rule's
/// errors as warnings.
pub fn rule_problems(env: &dyn RouteEnv, rule: &RouteRule) -> Vec<RuleIssue> {
    let catch_all =
        rule.kind == rt::CUSTOM && is_final(then_of(rule)) && !has_match_conditions(rule);
    let mut out = Vec::new();
    for i in validate_rule(env, rule) {
        // validate()'s own catch-all warning; the error below replaces it.
        if catch_all && i.attr == "action" && !i.error {
            continue;
        }
        out.push(RuleIssue {
            error: i.error && !rule.disabled,
            attr: i.attr,
            message: i.message,
            value: i.value,
        });
    }
    if catch_all && !rule.disabled {
        out.insert(
            0,
            RuleIssue {
                error: true,
                attr: "action".into(),
                message: "This rule has no conditions, so it would catch all traffic. Add a condition, or turn the rule off.".into(),
                value: String::new(),
            },
        );
    }
    out
}

/// An issue as a line shows it: `"value": message`.
pub fn issue_text(issue: &RuleIssue) -> String {
    if issue.value.is_empty() {
        issue.message.clone()
    } else {
        format!("\"{}\": {}", elide_value(&issue.value), issue.message)
    }
}

/// The attributes of `RouteRuleEditor`'s Connection options.
pub const OPTION_ATTRS: [&str; 7] = [
    "override_address",
    "override_port",
    "tls_fragment",
    "tls_fragment_fallback_delay",
    "tls_record_fragment",
    "tls_spoof",
    "tls_spoof_method",
];

// ---- a rule's edits (RouteRuleEditor) ---------------------------------------------------------------

/// What [`commit_values`] did with the typed lines.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Commit {
    pub edited: bool,
    /// The lines that failed their check, kept in the field.
    pub failed: Vec<String>,
    /// The first failure: `"value": message`.
    pub error: String,
    /// Whether the replaced value was used up (`inlineState.replacing` cleared).
    pub replaced: bool,
}

/// `commitInline`: each line of `text` checked and added, duplicates ignored; with `replacing`, the first
/// good line takes that value's place.
pub fn commit_values(
    env: &dyn RouteEnv,
    rule: &mut RouteRule,
    attr: &str,
    text: &str,
    replacing: Option<&str>,
) -> Commit {
    let mut values = current_strings(rule, attr);
    let mut replace_at = replacing.and_then(|o| values.iter().position(|v| v == o));
    let mut out = Commit::default();
    for raw in text.split(['\r', '\n', '\u{2028}', '\u{2029}']) {
        let value = raw.trim();
        if value.is_empty() {
            continue;
        }
        if let Some(issue) = check_value(env, attr, value)
            && issue.error
        {
            out.failed.push(value.to_owned());
            if out.error.is_empty() {
                out.error = format!("\"{}\": {}", elide_value(value), issue.message);
            }
            continue;
        }
        if let Some(at) = replace_at.take() {
            if values[at] != value {
                if values.iter().any(|v| v == value) {
                    values.remove(at);
                } else {
                    values[at] = value.to_owned();
                }
                out.edited = true;
            }
            out.replaced = true;
            continue;
        }
        if values.iter().any(|v| v == value) {
            continue;
        }
        values.push(value.to_owned());
        out.edited = true;
    }
    if out.edited {
        set_field_value(rule, attr, &values);
    }
    out
}

/// `removeValue`: a yes/no condition turned off, a select emptied, one value of a list removed.
pub fn remove_value(rule: &mut RouteRule, attr: &str, value: &str) {
    match input_type(attr) {
        Input::Bool => set_field_value(rule, attr, &["false".into()]),
        Input::Select => set_field_value(rule, attr, &[]),
        Input::Text => {
            let mut values = current_strings(rule, attr);
            if let Some(i) = values.iter().position(|v| v == value) {
                values.remove(i);
                set_field_value(rule, attr, &values);
            }
        }
    }
}

/// `setSelectValue` and the settings' combo boxes and check boxes (`setScopedText`, `setScopedFlag`).
pub fn set_value(rule: &mut RouteRule, attr: &str, value: &str) {
    set_field_value(rule, attr, &[value.to_owned()]);
}

/// Scoped settings a Then change cleared, put back when an action that uses them is picked again.
#[derive(Debug, Clone, Default)]
pub struct Stash {
    values: HashMap<String, Vec<String>>,
    /// The fallback delay a Fragment TLS choice without the handshake cleared.
    fragment_delay: String,
}

fn value_list(rule: &RouteRule, attr: &str) -> Vec<String> {
    match current_bool(rule, attr) {
        Some(b) => vec![b.to_string()],
        None => current_strings(rule, attr),
    }
}

/// `applyStash`: clears the scoped settings the new action ignores, keeping them, and puts back the ones it
/// uses again.
pub fn apply_stash(rule: &mut RouteRule, stash: &mut Stash) {
    let then = then_of(rule);
    for m in super::META {
        let attr = m.name;
        if m.scope.is_empty() || attr == "outbound" {
            continue;
        }
        let uses = then_uses(then, attr);
        let unset = at_default(rule, attr);
        if !uses && !unset {
            stash.values.insert(attr.to_owned(), value_list(rule, attr));
            clear_attribute_value(rule, attr);
        } else if uses
            && unset
            && let Some(values) = stash.values.remove(attr)
        {
            set_field_value(rule, attr, &values);
        }
    }
}

/// `setFragment`: the core reads the fallback delay only with tls_fragment, so a choice without the handshake
/// sets it aside until one with it is picked.
pub fn set_fragment(rule: &mut RouteRule, stash: &mut Stash, handshake: bool, records: bool) {
    let delay = &mut rule.tls_fragment_fallback_delay;
    if !handshake && !delay.trim().is_empty() {
        stash.fragment_delay = std::mem::take(delay);
    } else if handshake && delay.trim().is_empty() && !stash.fragment_delay.is_empty() {
        *delay = std::mem::take(&mut stash.fragment_delay);
    }
    rule.tls_fragment = handshake;
    rule.tls_record_fragment = records;
}

/// The Then picker's options for `search` (`ThenPickerPopup::rebuild`).
#[derive(Debug, Clone, PartialEq)]
pub enum PickerItem {
    Section(String),
    Option {
        label: String,
        then: Then,
        profile: i64,
        current: bool,
    },
    Note(String),
}

/// `ThenPickerPopup::rebuild`.
pub fn picker_items(names: &Names, rule: &RouteRule, search: &str) -> Vec<PickerItem> {
    const MAX_PROFILES: usize = 8;
    let current = then_of(rule);
    let current_profile = if current == Then::Profile {
        rule.outbound_id
    } else {
        -1
    };
    let offer_bypass = cfg!(target_os = "linux") || current == Then::Bypass;
    let needle = search.trim().to_lowercase();
    let matches = |text: &str| needle.is_empty() || text.to_lowercase().contains(&needle);
    let mut out = Vec::new();
    let mut others = Vec::new();
    // Throne already sniffs and hijacks DNS before the profile's rules, so these are offered only to a rule that has one.
    if current == Then::HijackDns || current == Then::Sniff {
        others.push(current);
    }
    others.extend([Then::Resolve, Then::RouteOptions]);
    if offer_bypass {
        others.push(Then::Bypass);
    }
    let sections: [(&str, Vec<Then>); 3] = [
        (
            "Send through",
            vec![Then::Proxy, Then::Direct, Then::NoWarp],
        ),
        ("Stop it", vec![Then::Block]),
        ("Other actions", others),
    ];
    for (title, offers) in sections {
        let mut headed = false;
        for then in offers {
            let label = then_label(then);
            if !matches(label) {
                continue;
            }
            if !headed {
                out.push(PickerItem::Section(title.into()));
                headed = true;
            }
            out.push(PickerItem::Option {
                label: label.into(),
                then,
                profile: -1,
                current: then == current && then != Then::Profile,
            });
        }
    }
    let mut profiles = Vec::new();
    let mut more = 0;
    if current_profile >= 0 {
        let label = names.label(current_profile);
        if matches(&label) {
            profiles.push((label, current_profile));
        }
    }
    for (label, id) in names.choices() {
        if *id == current_profile || !matches(label) {
            continue;
        }
        if profiles.len() < MAX_PROFILES {
            profiles.push((label.clone(), *id));
        } else {
            more += 1;
        }
    }
    if !profiles.is_empty() {
        out.push(PickerItem::Section("A specific profile".into()));
        for (label, id) in profiles {
            out.push(PickerItem::Option {
                label,
                then: Then::Profile,
                profile: id,
                current: id == current_profile,
            });
        }
    }
    if more > 0 {
        out.push(PickerItem::Note(format!(
            "{more} more profiles: type to find them."
        )));
    }
    if out.is_empty() {
        out.push(PickerItem::Note("Nothing matches.".into()));
    }
    out
}

/// `QJsonObject2QString(object, false)`: Qt's indented JSON.
pub fn qt_indented(object: &serde_json::Map<String, serde_json::Value>) -> String {
    crate::xray::json::qt_indented(object)
}

/// The JSON drawer's text (`refreshJson`).
pub fn rule_json_text(env: &dyn RouteEnv, names: &Names, rule: &RouteRule) -> String {
    let routes = rule.action == "route" || rule.action == "bypass";
    if routes && rule.outbound_id >= 0 && !names.exists(rule.outbound_id) {
        return "This rule's profile no longer exists. Pick another one to see the JSON.".into();
    }
    match crate::route_share::view_rule_json(env, rule) {
        Some(obj) => crate::xray::json::qt_indented(&obj),
        None => "This rule's profile no longer exists. Pick another one to see the JSON.".into(),
    }
}

// ---- the dialog's working copy (RouteItem) ------------------------------------------------------------

/// A row of the Endpoints tab.
#[derive(Debug, Clone, PartialEq)]
pub struct EndpointRow {
    pub profile_id: i64,
    pub inner_hops: bool,
}

/// A problem of the whole dialog, for the Save check (`Validation::FormIssue`).
#[derive(Debug, Clone, PartialEq)]
pub struct FormIssue {
    pub error: bool,
    pub label: String,
    pub message: String,
    /// Where it is: the rule's key, and the attribute or quick-list value.
    pub rule_key: Option<u64>,
    pub attr: String,
    pub value: String,
}

/// `routeItemUniqueRuleName`: "base", "base (2)", "base (3)".
fn unique_rule_name(base: &str, taken: &HashSet<String>) -> String {
    let mut name = base.to_owned();
    let mut n = 2;
    while taken.contains(&name) {
        name = format!("{base} ({n})");
        n += 1;
    }
    name
}

/// `InnerHopOwner`: the listed endpoint whose inner hops include `endpoint`.
fn inner_hop_owner(
    env: &dyn RouteEnv,
    listed: &[i64],
    inner: &[i64],
    endpoint: i64,
) -> Option<i64> {
    inner.iter().copied().find(|owner| {
        *owner != endpoint
            && listed.contains(owner)
            && super::aux_endpoint_inner_hops(env, *owner).contains(&endpoint)
    })
}

/// `CanBeAuxEndpoint`: whether a profile can be one of a routing profile's endpoints.
pub fn can_be_endpoint(env: &dyn RouteEnv, p: &Profile) -> bool {
    can_be_aux_endpoint(env, p)
}

/// The dialog's working copy: `RouteItem::chain` with the dialog's fields.
#[derive(Debug, Clone)]
pub struct Editor {
    base: RouteDraft,
    pub name: String,
    pub default_outbound: i64,
    pub remote_url: String,
    pub auto_update: bool,
    pub rules: Vec<ERule>,
    pub endpoints: Vec<EndpointRow>,
    /// `RouteDnsEditor`: custom or global, and the values the fields show.
    pub dns_custom: bool,
    pub dns: RouteDns,
    dns_draft: RouteDns,
    dns_opened: RouteDns,
    next_key: u64,
    stashes: HashMap<u64, Stash>,
    opened: String,
}

impl Editor {
    /// `RouteItem::RouteItem`: the rules named, the quick lists made, the endpoint rules synced.
    pub fn open(env: &dyn RouteEnv, draft: &RouteDraft) -> Self {
        let global = env.global_dns();
        let dns_draft = draft.dns.clone().unwrap_or_else(|| global.clone());
        let mut e = Self {
            base: draft.clone(),
            name: draft.name.clone(),
            default_outbound: draft.default_outbound_id,
            remote_url: draft.remote_url.clone(),
            auto_update: draft.auto_update,
            rules: Vec::new(),
            endpoints: Vec::new(),
            dns_custom: draft.custom_dns,
            dns: if draft.custom_dns {
                dns_draft.clone()
            } else {
                global
            },
            dns_opened: dns_draft.clone(),
            dns_draft,
            next_key: 1,
            stashes: HashMap::new(),
            opened: String::new(),
        };
        e.rules = draft
            .rules
            .iter()
            .map(|r| ERule {
                key: e.take_key(),
                rule: r.rule.clone(),
                remote: r.remote,
            })
            .collect();
        e.name_rules(true);
        e.ensure_lists();
        let mut seen = HashSet::new();
        for id in &draft.endpoint_profile_ids {
            if !seen.insert(*id) {
                continue;
            }
            let inner = draft.inner_hop_endpoint_ids.contains(id) && e.has_inner_hops(env, *id);
            e.endpoints.push(EndpointRow {
                profile_id: *id,
                inner_hops: inner,
            });
        }
        e.sync_endpoint_rules(env);
        e.opened = e.fingerprint(env);
        e
    }

    pub fn is_remote(&self) -> bool {
        self.base.is_remote
    }

    pub fn id(&self) -> i64 {
        self.base.id
    }

    fn take_key(&mut self) -> u64 {
        self.next_key += 1;
        self.next_key
    }

    pub fn index_of(&self, key: u64) -> Option<usize> {
        self.rules.iter().position(|r| r.key == key)
    }

    pub fn rule(&self, key: u64) -> Option<&RouteRule> {
        self.rules.iter().find(|r| r.key == key).map(|r| &r.rule)
    }

    pub fn rule_mut(&mut self, key: u64) -> Option<&mut RouteRule> {
        self.rules
            .iter_mut()
            .find(|r| r.key == key)
            .map(|r| &mut r.rule)
    }

    pub fn rows(&self) -> Vec<Row> {
        build_rows(&self.rules)
    }

    /// The row holding the rule `key`.
    pub fn row_of(&self, key: u64) -> Option<usize> {
        row_of_rule(&self.rows(), self.index_of(key)?)
    }

    /// The key of the first rule of `row`.
    pub fn first_key(&self, row: usize) -> Option<u64> {
        let r = *self.rows().get(row)?;
        self.rules.get(r.first).map(|e| e.key)
    }

    /// `routeItemNameRules`: unnamed custom rules become "Rule N"; with `dedupe`, a repeated name also gets " (2)".
    fn name_rules(&mut self, dedupe: bool) {
        let mut taken: HashSet<String> = self
            .rules
            .iter()
            .filter(|r| !dedupe || r.rule.kind != rt::CUSTOM)
            .map(|r| r.rule.name.clone())
            .collect();
        let mut next = 1;
        for r in &mut self.rules {
            if r.rule.kind != rt::CUSTOM {
                continue;
            }
            if r.rule.name.trim().is_empty() {
                while taken.contains(&format!("Rule {next}")) {
                    next += 1;
                }
                r.rule.name = format!("Rule {next}");
            } else if dedupe {
                r.rule.name = unique_rule_name(&r.rule.name, &taken);
            } else {
                continue;
            }
            taken.insert(r.rule.name.clone());
        }
    }

    /// `QuickLists::EnsureLists`: an empty rule for each quick list the profile has none of.
    fn ensure_lists(&mut self) {
        for list in QUICK_LIST_ORDER {
            if self
                .rules
                .iter()
                .any(|r| is_quick_list_type(r.rule.kind) && list_of_type(r.rule.kind) == list)
            {
                continue;
            }
            let Some(mut rule) = new_simple_rule(list.types()[0]) else {
                continue;
            };
            rule.name = unique_list_rule_name(&self.rules, &rule.name);
            let key = self.take_key();
            self.rules.push(ERule {
                key,
                rule,
                remote: false,
            });
        }
    }

    // ---- endpoints ----

    fn has_inner_hops(&self, env: &dyn RouteEnv, id: i64) -> bool {
        env.profile(id).is_some() && !super::aux_endpoint_inner_hops(env, id).is_empty()
    }

    /// Whether the endpoint's row offers "Allow routing to inner hops".
    pub fn offers_inner_hops(&self, env: &dyn RouteEnv, id: i64) -> bool {
        self.has_inner_hops(env, id)
    }

    /// `listedEndpointIDs`: the rows whose profile still exists, each once.
    pub fn listed_endpoints(&self, env: &dyn RouteEnv) -> Vec<i64> {
        let mut ids = Vec::new();
        for r in &self.endpoints {
            if ids.contains(&r.profile_id) || env.profile(r.profile_id).is_none() {
                continue;
            }
            ids.push(r.profile_id);
        }
        ids
    }

    /// `listedInnerHopEndpointIDs`.
    pub fn listed_inner(&self, env: &dyn RouteEnv) -> Vec<i64> {
        let listed = self.listed_endpoints(env);
        let mut ids = Vec::new();
        for r in &self.endpoints {
            if !r.inner_hops || ids.contains(&r.profile_id) || !listed.contains(&r.profile_id) {
                continue;
            }
            ids.push(r.profile_id);
        }
        ids
    }

    /// `InnerHopOwner` for this profile's endpoints.
    pub fn inner_hop_owner(&self, env: &dyn RouteEnv, endpoint: i64) -> Option<i64> {
        inner_hop_owner(
            env,
            &self.listed_endpoints(env),
            &self.listed_inner(env),
            endpoint,
        )
    }

    /// `RouteItem::syncEndpointRules`: one endpoint rule per listed endpoint (and inner hop), named after it.
    pub fn sync_endpoint_rules(&mut self, env: &dyn RouteEnv) {
        let listed = self.listed_endpoints(env);
        let inner = self.listed_inner(env);
        let mut targets: Vec<i64> = Vec::new();
        for id in &listed {
            if targets.contains(id) {
                continue;
            }
            targets.push(*id);
            if !inner.contains(id) {
                continue;
            }
            for hop in super::aux_endpoint_inner_hops(env, *id) {
                if !targets.contains(&hop) {
                    targets.push(hop);
                }
            }
        }
        let mut paired: Vec<i64> = Vec::new();
        let mut names: HashSet<String> = HashSet::new();
        let mut kept = Vec::new();
        for r in self.rules.drain(..) {
            if r.rule.kind == rt::ENDPOINT_PREFERRED_BY {
                if !targets.contains(&r.rule.outbound_id) || paired.contains(&r.rule.outbound_id) {
                    continue;
                }
                paired.push(r.rule.outbound_id);
            } else {
                names.insert(r.rule.name.clone());
            }
            kept.push(r);
        }
        self.rules = kept;
        for id in targets {
            if paired.contains(&id) {
                continue;
            }
            let key = self.take_key();
            self.rules.push(ERule {
                key,
                rule: RouteRule {
                    kind: rt::ENDPOINT_PREFERRED_BY,
                    outbound_id: id,
                    ..RouteRule::default()
                },
                remote: false,
            });
        }
        for r in &mut self.rules {
            if r.rule.kind != rt::ENDPOINT_PREFERRED_BY {
                continue;
            }
            let shown = env
                .profile(r.rule.outbound_id)
                .map_or_else(|| r.rule.outbound_id.to_string(), |p| display_name(&p));
            r.rule.name = unique_rule_name(&format!("{shown} route prefer"), &names);
            names.insert(r.rule.name.clone());
        }
    }

    /// The Endpoints tab's Add.
    pub fn add_endpoint(&mut self, env: &dyn RouteEnv, id: i64) {
        self.endpoints.push(EndpointRow {
            profile_id: id,
            inner_hops: false,
        });
        self.sync_endpoint_rules(env);
    }

    /// `removeEndpointRow`.
    pub fn remove_endpoint(&mut self, env: &dyn RouteEnv, id: i64) {
        if let Some(i) = self.endpoints.iter().position(|r| r.profile_id == id) {
            self.endpoints.remove(i);
        }
        self.sync_endpoint_rules(env);
    }

    /// The row's "Allow routing to inner hops" (`setEndpointRowInnerHops`).
    pub fn set_inner_hops(&mut self, env: &dyn RouteEnv, id: i64, on: bool) {
        for r in &mut self.endpoints {
            if r.profile_id == id {
                r.inner_hops = on;
            }
        }
        self.sync_endpoint_rules(env);
    }

    // ---- the rules page ----

    fn taken_names(&self) -> HashSet<String> {
        self.rules.iter().map(|r| r.rule.name.clone()).collect()
    }

    /// `RouteRulesPage::addRule`: "Rule N" after the selected row, else last.
    pub fn add_rule(&mut self, selected: Option<usize>) -> u64 {
        let taken = self.taken_names();
        let mut n = 1;
        while taken.contains(&format!("Rule {n}")) {
            n += 1;
        }
        let rows = self.rows();
        let at = selected
            .and_then(|r| rows.get(r))
            .map_or(self.rules.len(), |r| {
                (r.first + r.count).min(self.rules.len())
            });
        let key = self.take_key();
        self.rules.insert(
            at,
            ERule {
                key,
                rule: RouteRule {
                    name: format!("Rule {n}"),
                    ..RouteRule::default()
                },
                remote: false,
            },
        );
        key
    }

    /// `duplicateRow`: "%1 copy", "%1 copy (2)", right after it, no longer remote.
    pub fn duplicate_row(&mut self, row: usize) -> Option<u64> {
        let r = *self.rows().get(row)?;
        if r.kind != RowKind::Rule {
            return None;
        }
        let source = self.rules.get(r.first)?.rule.clone();
        let taken = self.taken_names();
        let base = format!("{} copy", source.name);
        let mut name = base.clone();
        let mut n = 2;
        while taken.contains(&name) {
            name = format!("{base} ({n})");
            n += 1;
        }
        let key = self.take_key();
        self.rules.insert(
            r.first + 1,
            ERule {
                key,
                rule: RouteRule { name, ..source },
                remote: false,
            },
        );
        Some(key)
    }

    /// `deleteRule`.
    pub fn delete_rule(&mut self, key: u64) {
        self.rules.retain(|r| r.key != key);
        self.stashes.remove(&key);
    }

    /// `clearQuickList`: the rules stay, empty, and saving drops them.
    pub fn clear_quick_list(&mut self, row: usize) {
        let Some(r) = self.rows().get(row).copied() else {
            return;
        };
        for e in self.rules.iter_mut().skip(r.first).take(r.count) {
            for attr in set_conditions(&e.rule) {
                set_field_value(&mut e.rule, &attr, &[]);
            }
        }
    }

    /// `MoveRow`: row `from` whole, so that it becomes row `to` of the new order.
    pub fn move_row(&mut self, from: usize, to: usize) {
        let rows = self.rows();
        if from >= rows.len() || to >= rows.len() || from == to {
            return;
        }
        let mut blocks: Vec<Vec<ERule>> = Vec::with_capacity(rows.len());
        let mut rest = std::mem::take(&mut self.rules).into_iter();
        for r in &rows {
            blocks.push(rest.by_ref().take(r.count).collect());
        }
        let block = blocks.remove(from);
        blocks.insert(to, block);
        self.rules = blocks.into_iter().flatten().collect();
    }

    /// `rowDisabled`: every rule of the row is off.
    pub fn row_disabled(&self, row: usize) -> bool {
        self.rows().get(row).is_some_and(|r| {
            self.rules
                .iter()
                .skip(r.first)
                .take(r.count)
                .all(|e| e.rule.disabled)
        })
    }

    /// `setRowDisabled`; endpoint rows are never turned off.
    pub fn set_row_disabled(&mut self, row: usize, disabled: bool) {
        let Some(r) = self.rows().get(row).copied() else {
            return;
        };
        if r.kind == RowKind::Endpoint {
            return;
        }
        for e in self.rules.iter_mut().skip(r.first).take(r.count) {
            e.rule.disabled = disabled;
        }
    }

    /// Whether a quick-list row has no entries (`rulesPageRowEmpty`).
    pub fn row_empty(&self, row: usize) -> bool {
        let Some(r) = self.rows().get(row).copied() else {
            return true;
        };
        self.rules
            .iter()
            .skip(r.first)
            .take(r.count)
            .all(|e| e.rule.kind != rt::CUSTOM && e.rule.simple_is_empty())
    }

    // ---- quick lists ----

    /// `QuickLists::Add` (`insertLine`) into the row holding `first_key`.
    pub fn quick_add(
        &mut self,
        env: &dyn RouteEnv,
        first_key: u64,
        line: &str,
    ) -> Result<(), String> {
        let Some(row) = self
            .row_of(first_key)
            .and_then(|r| self.rows().get(r).copied())
        else {
            return Err(String::new());
        };
        let canonical = canonical(env, line)?.ok_or_default()?;
        let (prefix, value) = canonical.split_once(':').unwrap_or_default();
        let attr = quick_attr(prefix).ok_or_else(String::new)?;
        let value = if stored_lowercase(prefix) {
            value.to_lowercase()
        } else {
            value.to_owned()
        };
        let kind = row.list.types()[kind_of_prefix(prefix)];
        if self
            .rules
            .iter()
            .any(|r| r.rule.kind == kind && current_strings(&r.rule, attr).contains(&value))
        {
            return Err("Already in this list.".into());
        }
        let scope = row.first..(row.first + row.count).min(self.rules.len());
        let all_off =
            !scope.is_empty() && self.rules[scope.clone()].iter().all(|r| r.rule.disabled);
        let target = scope.clone().find(|i| self.rules[*i].rule.kind == kind);
        let index = match target {
            Some(i) => i,
            None => {
                let Some(mut rule) = new_simple_rule(kind) else {
                    return Err(String::new());
                };
                rule.disabled = all_off;
                rule.name = unique_list_rule_name(&self.rules, &rule.name);
                let key = self.take_key();
                let at = scope.end.min(self.rules.len());
                self.rules.insert(
                    at,
                    ERule {
                        key,
                        rule,
                        remote: false,
                    },
                );
                at
            }
        };
        if let Some(list) = quick_list_mut(&mut self.rules[index].rule, attr) {
            list.push(value);
        }
        Ok(())
    }

    /// `QuickLists::Remove`.
    pub fn quick_remove(&mut self, entry: &Entry) {
        let Some(attr) = quick_attr(entry.prefix) else {
            return;
        };
        if let Some(rule) = self.rule_mut(entry.rule_key)
            && let Some(list) = quick_list_mut(rule, attr)
            && let Some(i) = list.iter().position(|v| *v == entry.value)
        {
            list.remove(i);
        }
    }

    /// The entries of the row holding `first_key`.
    pub fn quick_entries(&self, env: &dyn RouteEnv, row: usize) -> Vec<Entry> {
        self.rows()
            .get(row)
            .map(|r| entries(env, &self.rules, r.first, r.count))
            .unwrap_or_default()
    }

    // ---- a rule ----

    /// `onThenPicked`: the new Then, then the stash.
    pub fn pick_then(&mut self, key: u64, then: Then, profile: i64) -> bool {
        let Some(rule) = self
            .rules
            .iter_mut()
            .find(|r| r.key == key)
            .map(|r| &mut r.rule)
        else {
            return false;
        };
        let was = then_of(rule);
        if then == was && (then != Then::Profile || profile == rule.outbound_id) {
            return false;
        }
        set_then(rule, then, profile);
        let stash = self.stashes.entry(key).or_default();
        apply_stash(rule, stash);
        true
    }

    /// The Fragment TLS choice.
    pub fn set_fragment(&mut self, key: u64, handshake: bool, records: bool) {
        let Some(rule) = self
            .rules
            .iter_mut()
            .find(|r| r.key == key)
            .map(|r| &mut r.rule)
        else {
            return;
        };
        let stash = self.stashes.entry(key).or_default();
        set_fragment(rule, stash, handshake, records);
    }

    // ---- DNS ----

    /// The DNS tab's "Use custom DNS settings" / "Use the global DNS settings".
    pub fn set_dns_custom(&mut self, env: &dyn RouteEnv, custom: bool) {
        if custom == self.dns_custom {
            return;
        }
        self.dns_custom = custom;
        if custom {
            self.dns = self.dns_draft.clone();
        } else {
            self.dns_draft = self.dns.clone();
            self.dns = env.global_dns();
        }
    }

    /// `RouteDnsEditor::writeTo`: untouched seed values stay unstored, so a later switch to custom starts from
    /// the global settings of that time.
    fn write_dns(&self, route: &mut RouteDraft) {
        route.custom_dns = self.dns_custom;
        let values = if self.dns_custom {
            self.dns.clone()
        } else {
            self.dns_draft.clone()
        };
        if !route.custom_dns && route.dns.is_none() && values == self.dns_opened {
            return;
        }
        route.dns = Some(values);
    }

    // ---- remote ----

    /// "Fetch now" applied: the fetched copy's rules, default route, URL and update time.
    pub fn apply_fetched(&mut self, env: &dyn RouteEnv, fetched: &RouteDraft) {
        self.rules = Vec::new();
        for r in &fetched.rules {
            let key = self.take_key();
            self.rules.push(ERule {
                key,
                rule: r.rule.clone(),
                remote: r.remote,
            });
        }
        self.stashes.clear();
        self.default_outbound = fetched.default_outbound_id;
        self.remote_url = fetched.remote_url.clone();
        self.base.remote_last_update = fetched.remote_last_update;
        if fetched.name != self.name {
            self.name = fetched.name.clone();
        }
        self.name_rules(true);
        self.ensure_lists();
        self.sync_endpoint_rules(env);
    }

    /// The copy "Fetch now" and "Preview" fill: the typed name and URL over the working rules.
    pub fn fetch_target(&self, env: &dyn RouteEnv, url: &str) -> RouteDraft {
        let mut d = self.draft(env);
        d.is_remote = true;
        d.remote_url = url.to_owned();
        d.name = self.name.clone();
        d
    }

    /// Whether any rule came from the URL.
    pub fn has_remote_rules(&self) -> bool {
        self.rules.iter().any(|r| r.remote)
    }

    // ---- saving ----

    /// The profile as it stands, nothing dropped.
    fn draft(&self, env: &dyn RouteEnv) -> RouteDraft {
        let mut d = self.base.clone();
        d.name = self.name.clone();
        d.default_outbound_id = self.default_outbound;
        if d.is_remote {
            d.remote_url = self.remote_url.clone();
            d.auto_update = self.auto_update;
        }
        d.endpoint_profile_ids = self.listed_endpoints(env);
        d.inner_hop_endpoint_ids = self.listed_inner(env);
        d.rules = self
            .rules
            .iter()
            .map(|r| DraftRule {
                rule: r.rule.clone(),
                remote: r.remote,
            })
            .collect();
        self.write_dns(&mut d);
        d
    }

    /// `RouteItem::fingerprint`: what Cancel compares with the profile as opened.
    pub fn fingerprint(&self, env: &dyn RouteEnv) -> String {
        let mut d = self.draft(env);
        d.name = d.name.trim().to_owned();
        if d.is_remote {
            d.remote_url = d.remote_url.trim().to_owned();
        }
        let rules: Vec<String> = d
            .rules
            .iter()
            .filter(|r| !(is_quick_list_type(r.rule.kind) && r.rule.simple_is_empty()))
            .map(|r| {
                crate::route_share::rule_share_json(env, &r.rule).map_or_else(
                    || format!("{:?}", r.rule),
                    |o| serde_json::Value::Object(o).to_string(),
                )
            })
            .collect();
        format!(
            "{:?}",
            (
                &d.name,
                d.default_outbound_id,
                d.is_remote,
                &d.remote_url,
                d.auto_update,
                &d.endpoint_profile_ids,
                &d.inner_hop_endpoint_ids,
                d.custom_dns,
                &d.dns,
                rules
            )
        )
    }

    /// Whether Cancel has something to discard (`confirmDiscard`).
    pub fn changed(&self, env: &dyn RouteEnv) -> bool {
        self.fingerprint(env) != self.opened
    }

    /// `RouteItem::accept` after the checks: the profile to save, and how many endpoint profiles were gone.
    pub fn accept(&mut self, env: &dyn RouteEnv) -> (RouteDraft, usize) {
        self.name = self.name.trim().to_owned();
        if self.base.is_remote {
            self.remote_url = self.remote_url.trim().to_owned();
        }
        // Disabled custom rules stay even when empty: they never block saving.
        self.rules.retain_mut(|r| {
            let keep_off = r.rule.kind == rt::CUSTOM && r.rule.disabled;
            !rule_is_empty(&mut r.rule) || keep_off
        });
        self.name_rules(false);
        let missing = self.endpoints.len() - self.listed_endpoints(env).len();
        self.sync_endpoint_rules(env);
        (self.draft(env), missing)
    }

    /// The dialog's problems in list order: the name, the remote URL, every row, the custom DNS servers
    /// (`RouteRulesPage::issues` with the dialog's own bindings).
    pub fn issues(&self, env: &dyn RouteEnv) -> Vec<FormIssue> {
        let mut out = Vec::new();
        let plain = |error: bool, label: &str, message: String| FormIssue {
            error,
            label: label.into(),
            message,
            rule_key: None,
            attr: String::new(),
            value: String::new(),
        };
        if self.name.trim().is_empty() {
            out.push(plain(true, "Name", crate::validation::REQUIRED.into()));
        }
        if self.base.is_remote
            && let Some(m) = crate::validation::url(&self.remote_url, &["http", "https"], true)
        {
            out.push(plain(true, "URL", m));
        }
        for (n, row) in self.rows().iter().enumerate() {
            match row.kind {
                RowKind::Rule => {
                    let e = &self.rules[row.first];
                    let base = format!("Rule {} \"{}\"", n + 1, e.rule.name);
                    for issue in rule_problems(env, &e.rule) {
                        let then = issue.attr.is_empty()
                            || issue.attr == "action"
                            || issue.attr == "outbound";
                        out.push(FormIssue {
                            error: issue.error,
                            label: format!(
                                "{base} › {}",
                                if then {
                                    "Then"
                                } else {
                                    condition_label(&issue.attr)
                                }
                            ),
                            message: issue_text(&issue),
                            rule_key: Some(e.key),
                            attr: issue.attr.clone(),
                            value: issue.value.clone(),
                        });
                    }
                }
                RowKind::QuickList => {
                    for (i, entry) in entries(env, &self.rules, row.first, row.count)
                        .iter()
                        .enumerate()
                    {
                        let Some((error, message)) = &entry.issue else {
                            continue;
                        };
                        if message.is_empty() {
                            continue;
                        }
                        // A turned-off list never blocks saving.
                        let off = self.rule(entry.rule_key).is_some_and(|r| r.disabled);
                        out.push(FormIssue {
                            error: *error && !off,
                            label: format!("{} list", list_name(row.list)),
                            message: format!(
                                "Entry {} (\"{}\"): {message}",
                                i + 1,
                                elide_value(&entry.value)
                            ),
                            rule_key: Some(entry.rule_key),
                            attr: entry.prefix.into(),
                            value: entry.value.clone(),
                        });
                    }
                }
                RowKind::Endpoint => {}
            }
        }
        if self.dns_custom {
            for (label, text) in [
                ("Remote DNS", &self.dns.remote_dns),
                ("Direct DNS", &self.dns.direct_dns),
            ] {
                let why = env.dns_list_problem(text);
                if !why.is_empty() {
                    out.push(plain(true, label, why));
                }
            }
        }
        out
    }
}

trait OkOrDefault {
    fn ok_or_default(self) -> Result<String, String>;
}

impl OkOrDefault for Option<String> {
    fn ok_or_default(self) -> Result<String, String> {
        self.ok_or_else(String::new)
    }
}

#[cfg(test)]
mod tests;
