//! Advanced Group Settings (`DialogEditGroupAdvanced`): the address the group's profiles dial (Server
//! Address, an `EndpointSource`), and a subscription's request identity, filters and update rules
//! (`SubscriptionOptions`).

use throne_model::endpoint::{EndpointMode, EndpointResolution, EndpointSource};
use throne_model::subscription::SubscriptionOptions;

/// `loadEndpoint`'s combo boxes: the modes offered and the IP lists, a gone list as "Missing list".
#[derive(Debug, Clone, Default, PartialEq)]
pub struct EndpointChoices {
    pub modes: Vec<EndpointMode>,
    pub list_ids: Vec<i64>,
    pub list_names: Vec<String>,
}

/// `loadEndpoint`: the modes and lists for `source` given the IP lists (`GetAllIpLists`), and the mode and
/// list indexes it selects. With no list at all the IP list mode is not offered.
pub fn endpoint_choices(
    source: &EndpointSource,
    lists: &[(i64, String)],
) -> (EndpointChoices, i32, i32) {
    let mut c = EndpointChoices {
        list_ids: lists.iter().map(|(id, _)| *id).collect(),
        list_names: lists.iter().map(|(_, n)| n.clone()).collect(),
        ..Default::default()
    };
    let mut list = 0;
    if source.mode == EndpointMode::IpList {
        // A gone list stays selected, so saving never points the group at another list by itself.
        if !c.list_ids.contains(&source.ip_list_id) {
            c.list_ids.insert(0, source.ip_list_id);
            c.list_names.insert(0, "Missing list".to_owned());
        }
        list = c
            .list_ids
            .iter()
            .position(|id| *id == source.ip_list_id)
            .unwrap_or(0) as i32;
    }
    c.modes = vec![EndpointMode::Inherit, EndpointMode::Address];
    if !c.list_ids.is_empty() {
        c.modes.push(EndpointMode::IpList);
    }
    let mode = c.modes.iter().position(|m| *m == source.mode).unwrap_or(0) as i32;
    (c, mode, list)
}

/// The mode items' texts.
pub fn endpoint_mode_label(mode: EndpointMode) -> &'static str {
    match mode {
        EndpointMode::Inherit => "Profiles' own addresses",
        EndpointMode::Address => "Fixed address",
        EndpointMode::IpList => "IP list",
        EndpointMode::Own => "Own address",
    }
}

/// `endpointMode` and the list the form picks.
fn endpoint_mode(f: &crate::GroupAdvancedForm, c: &EndpointChoices) -> EndpointMode {
    c.modes
        .get(usize::try_from(f.endpoint_mode).unwrap_or(0))
        .copied()
        .unwrap_or_default()
}

/// The fixed address's rule (`Validation::Host`, then `groupEndpointHost`), while that mode is picked.
pub fn endpoint_address_problem(
    f: &crate::GroupAdvancedForm,
    c: &EndpointChoices,
) -> Option<String> {
    if endpoint_mode(f, c) != EndpointMode::Address {
        return None;
    }
    let text = f.endpoint_address.trim();
    if text.is_empty() {
        return Some(throne_model::validation::REQUIRED.to_owned());
    }
    if let Some(p) = throne_model::validation::host_problem(text) {
        return Some(p.to_owned());
    }
    throne_model::endpoint::group_endpoint_host(text)
        .is_empty()
        .then(|| "Enter a host name or an IP address, without a port.".to_owned())
}

/// `accept`'s source: the fixed address as `groupEndpointHost` keeps it, or the picked list.
pub fn endpoint_source(f: &crate::GroupAdvancedForm, c: &EndpointChoices) -> EndpointSource {
    match endpoint_mode(f, c) {
        EndpointMode::Address => EndpointSource::fixed(
            &throne_model::endpoint::group_endpoint_host(&f.endpoint_address),
        ),
        EndpointMode::IpList => EndpointSource::ip_list(
            c.list_ids
                .get(usize::try_from(f.endpoint_list).unwrap_or(0))
                .copied()
                .unwrap_or(-1),
        ),
        _ => EndpointSource::default(),
    }
}

/// `syncEndpoint`'s hint for an IP list: where profiles connect, or why they use their own addresses.
pub fn endpoint_hint(resolution: &EndpointResolution) -> String {
    if !resolution.address.is_empty() {
        format!(
            "Profiles connect to {} ({}).",
            resolution.display_target(),
            resolution.origin
        )
    } else if !resolution.problem.is_empty() {
        format!(
            "{}, so profiles use their own addresses.",
            resolution.problem
        )
    } else {
        String::new()
    }
}

/// `FilterProtocols()` in `filterRank` order: the protocol id and its label.
pub const PROTOCOLS: &[(&str, &str)] = &[
    ("shadowsocks", "Shadowsocks"),
    ("vmess", "VMess"),
    ("vless", "VLESS"),
    ("trojan", "Trojan"),
    ("hysteria", "Hysteria / Hysteria2"),
    ("tuic", "TUIC"),
    ("anytls", "AnyTLS"),
    ("shadowtls", "ShadowTLS"),
    ("wireguard", "WireGuard / AmneziaWG"),
    ("socks", "SOCKS"),
    ("http", "HTTP"),
    ("ssh", "SSH"),
    ("snell", "Snell"),
    ("mieru", "Mieru"),
    ("naive", "NaiveProxy"),
    ("trusttunnel", "TrustTunnel"),
    ("masque", "MASQUE"),
    ("dnstt", "DNSTT"),
    ("masterdns", "MasterDNS"),
    ("openvpn", "OpenVPN"),
    ("openconnect", "OpenConnect"),
    ("custom", "Custom (JSON)"),
];

/// `groupAdvancedHeaderValueError`.
pub fn header_value_problem(text: &str) -> Option<String> {
    (text.chars().count() >= 1000 || text.contains('\n') || text.contains('\r'))
        .then(|| "Must be shorter than 1000 characters, on a single line.".to_owned())
}

/// `NamePatternProblem`: PCRE2's message and the character it points at, counted in the untrimmed field.
pub fn name_pattern_problem(pattern: &str) -> Option<String> {
    let (message, offset) = throne_model::validation::regex_error(pattern)?;
    let leading: usize = pattern
        .chars()
        .take_while(|c| c.is_whitespace())
        .map(char::len_utf16)
        .sum();
    Some(
        crate::i18n::tr("Not a valid regular expression: %1 (at character %2).")
            .replace("%1", &message)
            .replace("%2", &(leading + offset + 1).to_string()),
    )
}

/// `CountryRulesProblem`.
pub fn country_rules_problem(text: &str) -> Option<String> {
    let mut problems = Vec::new();
    throne_model::subscription::parse_country_rules(text, &mut problems);
    (!problems.is_empty()).then(|| {
        format!(
            "Not a two-letter country code: {}. Use codes such as HK,JP to keep only those countries, or !RU to remove one.",
            problems.join(", ")
        )
    })
}

/// `NormalizeCountryRules`: kept codes, then `!` dropped ones, each once.
pub fn normalize_country_rules(text: &str) -> String {
    let (mut keep, mut drop): (Vec<String>, Vec<String>) = (Vec::new(), Vec::new());
    for raw in text.split(',') {
        let item = raw.trim();
        let (dropped, code) = match item.strip_prefix('!') {
            Some(rest) => (true, rest.trim()),
            None => (false, item),
        };
        let code = code.to_uppercase();
        if code.chars().count() != 2 || !code.chars().all(|c| c.is_ascii_uppercase()) {
            continue;
        }
        let code = if code == "UK" { "GB".to_owned() } else { code };
        let list = if dropped { &mut drop } else { &mut keep };
        if !list.contains(&code) {
            list.push(code);
        }
    }
    keep.extend(drop.into_iter().map(|c| format!("!{c}")));
    keep.join(",")
}

/// `syncCountryHint`.
pub fn country_hint(text: &str, profile_count: usize) -> String {
    let mut problems = Vec::new();
    let rules = throne_model::subscription::parse_country_rules(text, &mut problems);
    if !problems.is_empty() || !rules.active() {
        return String::new();
    }
    let names = |codes: &std::collections::HashSet<String>| {
        let mut sorted: Vec<&String> = codes.iter().collect();
        sorted.sort();
        sorted
            .iter()
            .map(|c| {
                let n = throne_model::country::code_to_name(c);
                if n.is_empty() {
                    c.to_string()
                } else {
                    n.to_owned()
                }
            })
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut summary = Vec::new();
    if !rules.keep.is_empty() {
        summary.push(format!("Keeps {}.", names(&rules.keep)));
    }
    if !rules.drop.is_empty() {
        summary.push(format!("Removes {}.", names(&rules.drop)));
    }
    let warning = if profile_count > 0 {
        format!(
            "After each update, profiles whose exit country is unknown get an exit IP test, so the next update can test up to {profile_count} profile(s). On a large group this takes a while."
        )
    } else {
        "After each update, profiles whose exit country is unknown get an exit IP test. On a large subscription this takes a while.".to_owned()
    };
    format!("{}\n{warning}", summary.join(" "))
}

/// The dialog's values: combo indexes as 1.4.5's (0 is Keep default).
pub fn load(o: &SubscriptionOptions) -> crate::GroupAdvancedForm {
    crate::GroupAdvancedForm {
        user_agent: o.user_agent.clone().into(),
        tls_version: o.tls_version.map_or(0, |v| v as i32 + 1),
        http_version: o.http_version.map_or(0, |v| v as i32 + 1),
        send_hwid: o.send_hwid as i32,
        hwid: o.hwid.clone().into(),
        hwid_os: o.hwid_os.clone().into(),
        hwid_os_version: o.hwid_os_version.clone().into(),
        hwid_model: o.hwid_model.clone().into(),
        update_interval: o.update_interval.to_string().into(),
        server_interval: match o.respect_server_interval {
            None => 0,
            Some(true) => 1,
            Some(false) => 2,
        },
        keep_working: o.keep_working,
        remove_duplicates: o.remove_duplicates,
        remove_insecure: o.remove_insecure,
        remove_invalid: o.remove_invalid,
        url_test: o.url_test,
        remove_unavailable: o.remove_unavailable,
        sort_by_latency: o.sort_by_latency,
        name_filter: o.name_filter.clone().into(),
        name_exclude: o.name_exclude.clone().into(),
        country_filter: o.country_filter.clone().into(),
        endpoint_mode: 0,
        endpoint_address: Default::default(),
        endpoint_list: 0,
    }
}

/// Each field's problem, in the form's order; empty when the form can be saved.
pub fn problems(f: &crate::GroupAdvancedForm) -> Vec<(&'static str, String)> {
    let mut out = Vec::new();
    for (key, text) in [
        ("user_agent", &f.user_agent),
        ("hwid", &f.hwid),
        ("hwid_os", &f.hwid_os),
        ("hwid_os_version", &f.hwid_os_version),
        ("hwid_model", &f.hwid_model),
    ] {
        if let Some(p) = header_value_problem(text) {
            out.push((key, p));
        }
    }
    if let Some(p) = name_pattern_problem(&f.name_filter) {
        out.push(("name_filter", p));
    }
    if let Some(p) = name_pattern_problem(&f.name_exclude) {
        out.push(("name_exclude", p));
    }
    if let Some(p) = country_rules_problem(&f.country_filter) {
        out.push(("country_filter", p));
    }
    match f.update_interval.trim().parse::<i64>() {
        Ok(m) if m == 0 || (30..=10_000_000).contains(&m) => {}
        _ => out.push((
            "update_interval",
            "Must be at least 30 minutes, or 0 to keep the default.".to_owned(),
        )),
    }
    out
}

/// `accept`: the form into the options; unknown excluded types are kept.
pub fn store(
    f: &crate::GroupAdvancedForm,
    types: &[bool],
    unknown_types: &[String],
    o: &mut SubscriptionOptions,
) {
    o.user_agent = f.user_agent.trim().to_owned();
    o.tls_version = (f.tls_version > 0).then(|| i64::from(f.tls_version - 1));
    o.http_version = (f.http_version > 0).then(|| i64::from(f.http_version - 1));
    o.send_hwid = i64::from(f.send_hwid);
    o.hwid = f.hwid.trim().to_owned();
    o.hwid_os = f.hwid_os.trim().to_owned();
    o.hwid_os_version = f.hwid_os_version.trim().to_owned();
    o.hwid_model = f.hwid_model.trim().to_owned();
    o.update_interval = f.update_interval.trim().parse().unwrap_or(0);
    o.respect_server_interval = match f.server_interval {
        1 => Some(true),
        2 => Some(false),
        _ => None,
    };
    o.keep_working = f.keep_working;
    o.remove_duplicates = f.remove_duplicates;
    o.remove_insecure = f.remove_insecure;
    o.remove_invalid = f.remove_invalid;
    o.url_test = f.url_test;
    o.remove_unavailable = f.remove_unavailable;
    o.sort_by_latency = f.sort_by_latency;
    o.name_filter = f.name_filter.trim().to_owned();
    o.name_exclude = f.name_exclude.trim().to_owned();
    o.type_exclude = PROTOCOLS
        .iter()
        .zip(types)
        .filter(|(_, on)| **on)
        .map(|((id, _), _)| (*id).to_owned())
        .chain(unknown_types.iter().cloned())
        .collect();
    o.country_filter = normalize_country_rules(&f.country_filter);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_and_round_trip() {
        assert_eq!(normalize_country_rules("hk, jp ,!ru,HK,uk"), "HK,JP,GB,!RU");
        assert!(
            country_rules_problem("HKG")
                .unwrap()
                .starts_with("Not a two-letter country code: HKG.")
        );
        assert!(
            country_hint("HK,!RU", 3).starts_with("Keeps Hong Kong. Removes Russian Federation.")
        );
        assert!(header_value_problem("a\nb").is_some());
        assert_eq!(
            name_pattern_problem("  HK|(Hong").as_deref(),
            Some("Not a valid regular expression: missing closing parenthesis (at character 11).")
        );
        assert_eq!(
            name_pattern_problem("*HK").as_deref(),
            Some(
                "Not a valid regular expression: quantifier does not follow a repeatable item (at character 1)."
            )
        );
        assert!(name_pattern_problem("HK|Hong Kong").is_none());
        let mut o = SubscriptionOptions {
            tls_version: Some(1),
            respect_server_interval: Some(false),
            type_exclude: vec!["vless".into(), "future".into()],
            update_interval: 60,
            ..Default::default()
        };
        let f = load(&o);
        assert_eq!((f.tls_version, f.server_interval), (2, 2));
        assert!(problems(&f).is_empty());
        let types: Vec<bool> = PROTOCOLS.iter().map(|(id, _)| *id == "vless").collect();
        store(&f, &types, &["future".into()], &mut o);
        assert_eq!(o.type_exclude, ["vless", "future"]);
        assert_eq!(o.tls_version, Some(1));
    }
}
