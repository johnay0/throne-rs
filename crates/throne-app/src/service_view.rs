//! How a profile's stored service check shows (`ServiceCheckHtml`, `ServiceIcons`): the per-service items
//! with their states and tool tips, the exit's network kind, the summary line, the letter tiles of services
//! without a logo, and Basic Settings' service list (`ServiceCheckSelector`). The logos themselves are
//! drawn by `ui/service_icons.slint`.

use std::collections::BTreeSet;

use serde_json::Value;

use crate::i18n::tr;

/// `ServiceIcons::State`, numbered as `ServiceIconData.state` in `ui/service_icons.slint`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// The logo alone, as in the settings list.
    Plain = 0,
    Access = 1,
    Partial = 2,
    NoAccess = 3,
    /// Inconclusive or failed: a greyed logo without a badge.
    Unknown = 4,
}

/// `ServiceIcons::StateOf`: a stored check status as an icon state.
pub fn state_of(status: &str) -> State {
    match status {
        "available" => State::Access,
        "partial" => State::Partial,
        "restricted" | "blocked" => State::NoAccess,
        _ => State::Unknown,
    }
}

/// `ServiceIcons::Item`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub id: String,
    pub name: String,
    pub state: State,
    pub tool_tip: String,
}

fn root(service_checks: &str) -> serde_json::Map<String, Value> {
    if service_checks.is_empty() {
        return Default::default();
    }
    match serde_json::from_str(service_checks) {
        Ok(Value::Object(map)) => map,
        _ => Default::default(),
    }
}

fn text<'a>(map: &'a serde_json::Map<String, Value>, key: &str) -> &'a str {
    map.get(key).and_then(Value::as_str).unwrap_or_default()
}

fn array<'a>(map: &'a serde_json::Map<String, Value>, key: &str) -> &'a [Value] {
    map.get(key)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

/// `serviceStatusText`.
fn status_text(status: &str) -> String {
    match status {
        "available" => tr("Available"),
        "partial" => tr("Partial"),
        "restricted" => tr("Restricted"),
        "blocked" => tr("Blocked"),
        "unknown" => tr("Unknown"),
        "failed" => tr("Failed"),
        other => other.to_owned(),
    }
}

/// `ServiceCheckHtml::items`: the checks of a stored result, without the services turned off in the settings.
pub fn items(service_checks: &str, disabled: &[String]) -> Vec<Item> {
    let root = root(service_checks);
    if root.is_empty() || !text(&root, "error").is_empty() {
        return Vec::new();
    }
    array(&root, "checks")
        .iter()
        .filter_map(Value::as_object)
        .map(|check| {
            let status = text(check, "status");
            let name = text(check, "name").to_owned();
            let mut tool_tip = tr("%1: %2")
                .replace("%1", &name)
                .replace("%2", &status_text(status));
            let extra: Vec<&str> = [text(check, "region"), text(check, "note")]
                .into_iter()
                .filter(|s| !s.is_empty())
                .collect();
            if !extra.is_empty() {
                tool_tip += " — ";
                tool_tip += &extra.join(" — ");
            }
            Item {
                id: text(check, "id").to_owned(),
                name,
                state: state_of(status),
                tool_tip,
            }
        })
        .filter(|item| !disabled.contains(&item.id))
        .collect()
}

/// `serviceIpKind`: every provider's answer merged, the network kind, then the anonymizing or abuse flags
/// any of them saw ("listed as vpn, proxy"), which the rich form colours as a danger.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IpKind {
    pub kind: String,
    pub listed: String,
}

impl IpKind {
    /// The plain form: "Datacenter IP, listed as vpn".
    pub fn plain(&self) -> String {
        match (self.kind.is_empty(), self.listed.is_empty()) {
            (_, true) => self.kind.clone(),
            (true, false) => self.listed.clone(),
            (false, false) => format!("{}, {}", self.kind, self.listed),
        }
    }
}

fn ip_kind_of(entries: &[Value]) -> IpKind {
    const RISK_FLAGS: [&str; 5] = ["vpn", "proxy", "tor", "abuser", "anonymous"];
    let mut traits = BTreeSet::new();
    for entry in entries.iter().filter_map(Value::as_object) {
        traits.insert(text(entry, "type").to_lowercase());
        for flag in array(entry, "flags").iter().filter_map(Value::as_str) {
            traits.insert(flag.to_lowercase());
        }
    }
    let has = |t: &str| traits.contains(t);
    let kind = if has("hosting") || has("datacenter") {
        tr("Datacenter IP")
    } else if has("mobile") {
        tr("Mobile IP")
    } else if has("business") {
        tr("Business IP")
    } else if has("isp") {
        tr("Residential IP")
    } else {
        String::new()
    };
    let flagged: Vec<&str> = RISK_FLAGS.into_iter().filter(|f| has(f)).collect();
    let listed = if flagged.is_empty() {
        String::new()
    } else {
        tr("listed as %1").replace("%1", &flagged.join(", "))
    };
    IpKind { kind, listed }
}

/// `ServiceCheckHtml::ipKind`.
pub fn ip_kind(service_checks: &str) -> IpKind {
    ip_kind_of(array(&root(service_checks), "ip"))
}

/// `ServiceCheckHtml::failure`: why the whole check failed; empty when it ran.
pub fn failure(service_checks: &str) -> String {
    text(&root(service_checks), "error").to_owned()
}

/// `Profile::ServiceCheckedAt`: 0 without a result.
pub fn checked_at(service_checks: &str) -> i64 {
    root(service_checks)
        .get("at")
        .and_then(Value::as_i64)
        .unwrap_or(0)
}

/// `QLocale::toString(…, QLocale::ShortFormat)` in English: "11/29/26 3:04 PM".
fn short_date_time(at: i64) -> String {
    use chrono::TimeZone;
    chrono::Local
        .timestamp_opt(at, 0)
        .single()
        .map(|t| t.format("%-m/%-d/%y %-I:%M %p").to_string())
        .unwrap_or_default()
}

/// `ServiceCheckHtml::summaryLine`: the Exit IP cell's tool tip.
pub fn summary_line(service_checks: &str) -> String {
    let root = root(service_checks);
    if root.is_empty() {
        return String::new();
    }
    let at = root.get("at").and_then(Value::as_i64).unwrap_or(0);
    let mut line = tr("Service check, %1").replace("%1", &short_date_time(at));
    let error = text(&root, "error");
    if !error.is_empty() {
        line += " · ";
        line += &tr("%1: %2")
            .replace("%1", &tr("Failed"))
            .replace("%2", error);
    } else {
        let kind = ip_kind_of(array(&root, "ip")).plain();
        if !kind.is_empty() {
            line += " · ";
            line += &kind;
        }
    }
    line
}

/// `RuntimeStatsWidget::refreshServices`' age of the last check.
pub fn checked_text(checked_at: i64, now: i64, checking: bool) -> String {
    if checking {
        return tr("Checking…");
    }
    if checked_at <= 0 {
        return String::new();
    }
    let age = (now - checked_at).max(0);
    if age < 60 {
        return tr("Checked just now");
    }
    let span = if age < 3600 {
        format!("{}m", age / 60)
    } else if age < 86400 {
        format!("{}h", age / 3600)
    } else {
        format!("{}d", age / 86400)
    };
    tr("Checked %1 ago").replace("%1", &span)
}

/// The settings' `service_check_disabled` list.
pub fn parse_disabled(raw: &str) -> Vec<String> {
    serde_json::from_str(raw).unwrap_or_default()
}

/// `kServiceIconTileColors`.
const TILE_COLORS: [u32; 8] = [
    0x5b7fd6, 0x2e9c8f, 0x4c9a4f, 0xc9892b, 0xd9674e, 0xc9578a, 0x8a63c9, 0x3794b8,
];

/// The text a letter tile is made from: the name, or the id when the name is blank.
pub fn tile_label<'a>(id: &'a str, name: &'a str) -> &'a str {
    if name.trim().is_empty() { id } else { name }
}

/// `serviceIconInitials`: the first letters of the first two words, or the first two of a single word.
pub fn initials(label: &str) -> String {
    let words: Vec<Vec<char>> = label
        .split_whitespace()
        .map(|w| {
            w.chars()
                .filter(|c| c.is_alphanumeric())
                .collect::<Vec<_>>()
        })
        .filter(|letters| !letters.is_empty())
        .collect();
    let picked: String = match words.as_slice() {
        [] => return String::new(),
        [only] => only.iter().take(2).collect(),
        [first, second, ..] => [first[0], second[0]].into_iter().collect(),
    };
    picked.to_uppercase()
}

/// `serviceIconTileColor`: FNV-1a over the label's UTF-16 units picks one of eight colours.
pub fn tile_color(label: &str) -> u32 {
    let mut hash: u32 = 2_166_136_261;
    for unit in label.encode_utf16() {
        hash = (hash ^ u32::from(unit)).wrapping_mul(16_777_619);
    }
    TILE_COLORS[hash as usize % TILE_COLORS.len()]
}

/// A definition's check, as `ParseServiceChecks` lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckInfo {
    pub id: String,
    pub name: String,
    pub category: String,
}

/// `serviceSelectorCategoryName`: the known categories get a translation; the others keep their name.
pub fn category_name(id: &str, name: &str) -> String {
    match id {
        "ai" => tr("AI"),
        "streaming" => tr("Streaming"),
        "social" => tr("Social"),
        "reputation" => tr("IP reputation"),
        _ => name.to_owned(),
    }
}

/// One row of `ServiceCheckSelector`: a category's label and its checks, in the definitions' order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectorGroup {
    pub label: String,
    pub checks: Vec<CheckInfo>,
}

/// `ServiceCheckSelector::populate`: one group per category in the definitions' order; a check whose
/// category the definitions do not list goes to "Other", the last one. Empty groups are left out.
pub fn selector_groups(
    categories: &[(String, String)],
    checks: &[CheckInfo],
) -> Vec<SelectorGroup> {
    let mut order: Vec<(String, String)> = categories
        .iter()
        .map(|(id, name)| (id.clone(), category_name(id, name)))
        .collect();
    if !order.iter().any(|(id, _)| id.is_empty()) {
        order.push((String::new(), tr("Other")));
    }
    let key_of = |category: &str| {
        if order.iter().any(|(id, _)| id == category) {
            category.to_owned()
        } else {
            String::new()
        }
    };
    order
        .iter()
        .map(|(key, label)| SelectorGroup {
            label: label.clone(),
            checks: checks
                .iter()
                .filter(|c| key_of(&c.category) == *key)
                .cloned()
                .collect(),
        })
        .filter(|g| !g.checks.is_empty())
        .collect()
}

/// `ServiceCheckSelector::disabledIds`: the unchecked ids plus the stored ones the definitions do not list.
/// Earlier choices keep their order, so an untouched list saves unchanged.
pub fn disabled_ids(original: &[String], listed: &[String], unchecked: &[String]) -> Vec<String> {
    let mut ids: Vec<String> = original
        .iter()
        .filter(|id| !listed.contains(id) || unchecked.contains(id))
        .cloned()
        .collect();
    for id in unchecked {
        if !ids.contains(id) {
            ids.push(id.clone());
        }
    }
    ids
}

#[cfg(test)]
mod tests {
    use super::*;

    const RESULT: &str = r#"{"at":1700000000,"error":"","cats":[{"id":"ai","name":"AI","icon":""}],
        "checks":[{"id":"chatgpt","name":"ChatGPT","cat":"ai","status":"available","region":"US","note":""},
                  {"id":"claude","name":"Claude","cat":"ai","status":"blocked","region":"","note":"unsupported country"},
                  {"id":"x","name":"Some Service","cat":"social","status":"weird","region":"","note":""}],
        "ip":[{"provider":"a","type":"isp","flags":["VPN"]},{"provider":"b","type":"hosting","flags":["tor"]}]}"#;

    #[test]
    fn items_states_and_tips() {
        let all = items(RESULT, &[]);
        assert_eq!(all.len(), 3);
        assert_eq!(all[0].state, State::Access);
        assert_eq!(all[0].tool_tip, "ChatGPT: Available — US");
        assert_eq!(all[1].state, State::NoAccess);
        assert_eq!(all[1].tool_tip, "Claude: Blocked — unsupported country");
        assert_eq!(all[2].state, State::Unknown);
        assert_eq!(all[2].tool_tip, "Some Service: weird");
        let shown = items(RESULT, &["claude".to_owned()]);
        assert_eq!(
            shown.iter().map(|i| i.id.as_str()).collect::<Vec<_>>(),
            ["chatgpt", "x"]
        );
        assert!(items(r#"{"at":1,"error":"boom"}"#, &[]).is_empty());
        assert!(items("", &[]).is_empty());
        assert!(items("not json", &[]).is_empty());
    }

    #[test]
    fn ip_kind_merges_providers() {
        let kind = ip_kind(RESULT);
        assert_eq!(kind.kind, "Datacenter IP");
        assert_eq!(kind.listed, "listed as vpn, tor");
        assert_eq!(kind.plain(), "Datacenter IP, listed as vpn, tor");
        let only_flags = ip_kind(r#"{"ip":[{"type":"","flags":["proxy"]}]}"#);
        assert_eq!(only_flags.plain(), "listed as proxy");
        assert_eq!(
            ip_kind(r#"{"ip":[{"type":"mobile","flags":[]}]}"#).plain(),
            "Mobile IP"
        );
        assert_eq!(ip_kind(r#"{"ip":[]}"#), IpKind::default());
    }

    #[test]
    fn summary_and_failure() {
        assert_eq!(failure(r#"{"at":5,"error":"no route"}"#), "no route");
        assert_eq!(failure(RESULT), "");
        assert_eq!(checked_at(RESULT), 1_700_000_000);
        assert_eq!(checked_at(""), 0);
        let line = summary_line(RESULT);
        assert!(line.starts_with("Service check, "), "{line}");
        assert!(
            line.ends_with(" · Datacenter IP, listed as vpn, tor"),
            "{line}"
        );
        let failed = summary_line(r#"{"at":5,"error":"no route"}"#);
        assert!(failed.ends_with(" · Failed: no route"), "{failed}");
        assert_eq!(summary_line(""), "");
    }

    #[test]
    fn checked_ages() {
        assert_eq!(checked_text(100, 130, false), "Checked just now");
        assert_eq!(checked_text(100, 100 + 125, false), "Checked 2m ago");
        assert_eq!(checked_text(100, 100 + 7200, false), "Checked 2h ago");
        assert_eq!(checked_text(100, 100 + 3 * 86400, false), "Checked 3d ago");
        assert_eq!(checked_text(200, 100, false), "Checked just now");
        assert_eq!(checked_text(0, 100, false), "");
        assert_eq!(checked_text(100, 130, true), "Checking…");
    }

    #[test]
    fn letter_tiles() {
        assert_eq!(initials("Disney Plus"), "DP");
        assert_eq!(initials("bilibili"), "BI");
        assert_eq!(initials("  (HBO)  max "), "HM");
        assert_eq!(initials("?? !!"), "");
        assert_eq!(initials("x"), "X");
        assert_eq!(tile_label("id", "  "), "id");
        assert_eq!(tile_label("id", "Name"), "Name");
        // FNV-1a of "" is the offset basis: 2166136261 % 8 = 5.
        assert_eq!(tile_color(""), TILE_COLORS[5]);
        assert!(TILE_COLORS.contains(&tile_color("Disney Plus")));
    }

    #[test]
    fn selector_rows_and_disabled_list() {
        let info = |id: &str, cat: &str| CheckInfo {
            id: id.into(),
            name: id.to_uppercase(),
            category: cat.into(),
        };
        let groups = selector_groups(
            &[
                ("ai".into(), "AI".into()),
                ("streaming".into(), "Streaming".into()),
                ("news".into(), "News".into()),
            ],
            &[
                info("chatgpt", "ai"),
                info("netflix", "streaming"),
                info("odd", "nowhere"),
                info("claude", "ai"),
            ],
        );
        let shape: Vec<(String, Vec<String>)> = groups
            .into_iter()
            .map(|g| (g.label, g.checks.into_iter().map(|c| c.id).collect()))
            .collect();
        assert_eq!(
            shape,
            vec![
                (
                    "AI".to_owned(),
                    vec!["chatgpt".to_owned(), "claude".to_owned()]
                ),
                ("Streaming".to_owned(), vec!["netflix".to_owned()]),
                ("Other".to_owned(), vec!["odd".to_owned()]),
            ]
        );
        let s = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let listed = s(&["a", "b", "c"]);
        // Untouched: the stored order stays, unknown ids are kept.
        assert_eq!(
            disabled_ids(&s(&["gone", "b"]), &listed, &s(&["b"])),
            s(&["gone", "b"])
        );
        // b checked again, c and a unchecked: new ones follow in the list's order.
        assert_eq!(
            disabled_ids(&s(&["gone", "b"]), &listed, &s(&["a", "c"])),
            s(&["gone", "a", "c"])
        );
        assert_eq!(parse_disabled(r#"["x","y"]"#), s(&["x", "y"]));
        assert!(parse_disabled("").is_empty());
    }
}
