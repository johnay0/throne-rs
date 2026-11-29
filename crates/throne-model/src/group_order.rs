//! A group's display order: the kept sort, pins and the custom arrangement (`GroupSort.h`,
//! `src/database/entities/Group.cpp`). Pure functions over a [`Group`]; loading the profiles a sort reads
//! and saving the result is the database's job (`throne_db::Database::resort_group` and friends).

use std::collections::{HashMap, HashSet};

use crate::{Group, Profile};

/// `GroupSortMethod`, persisted as ints in `groups.sort_method`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SortMethod {
    #[default]
    Raw = 0,
    ByType = 1,
    ByAddress = 2,
    ByName = 3,
    ByTestResult = 4,
    ById = 5,
    ByTraffic = 6,
    BySecurity = 7,
    /// ByTestResult pinned to latency, whatever the group's `test_sort_by`.
    ByLatency = 8,
}

impl SortMethod {
    /// `groupFromJson`: anything but 1..=8 reads as Raw.
    pub fn from_i64(v: i64) -> Self {
        match v {
            1 => Self::ByType,
            2 => Self::ByAddress,
            3 => Self::ByName,
            4 => Self::ByTestResult,
            5 => Self::ById,
            6 => Self::ByTraffic,
            7 => Self::BySecurity,
            8 => Self::ByLatency,
            _ => Self::Raw,
        }
    }

    pub fn as_i64(self) -> i64 {
        self as i64
    }
}

/// `testBy` (`groups.test_sort_by`).
pub const TEST_BY_LATENCY: i64 = 0;
pub const TEST_BY_DL_SPEED: i64 = 1;
pub const TEST_BY_UL_SPEED: i64 = 2;
pub const TEST_BY_IP_OUT: i64 = 3;
/// `trafficBy` (`groups.traffic_sort_by`).
pub const TRAFFIC_BY_TOTAL: i64 = 0;
pub const TRAFFIC_BY_DL: i64 = 1;
pub const TRAFFIC_BY_UL: i64 = 2;
/// `typeBy` (`groups.type_sort_by`).
pub const TYPE_BY_TYPE: i64 = 0;
pub const TYPE_BY_SECURITY: i64 = 1;

/// `SortInput`: what changed under a group, so only a kept sort that reads it runs again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortInput {
    Membership,
    Config,
    TestResult,
    Traffic,
}

/// A sort throne-rs cannot run yet. The order is left as it was.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SortError {
    /// What is missing, e.g. "sorting by security".
    Unported(&'static str),
}

impl std::fmt::Display for SortError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unported(what) => write!(f, "{what} is not supported by throne-rs yet"),
        }
    }
}

impl std::error::Error for SortError {}

/// `sortReads`.
pub fn sort_reads(method: SortMethod, input: SortInput) -> bool {
    match method {
        SortMethod::Raw | SortMethod::ById => false,
        SortMethod::ByTestResult | SortMethod::ByLatency => {
            matches!(input, SortInput::Membership | SortInput::TestResult)
        }
        SortMethod::ByTraffic => matches!(input, SortInput::Membership | SortInput::Traffic),
        _ => matches!(input, SortInput::Membership | SortInput::Config),
    }
}

/// `Group::SortReads`.
pub fn group_sort_reads(group: &Group, input: SortInput) -> bool {
    sort_reads(group.sort_method(), input)
}

/// `Group::KeepsSorted`: every method but Raw and ById keeps the members sorted as they change.
pub fn keeps_sorted(group: &Group) -> bool {
    group_sort_reads(group, SortInput::Membership)
}

/// Every member once: in `preferred` order first, then the rest in `members` order.
fn ordered_members(preferred: &[i64], members: &[i64]) -> Vec<i64> {
    let mut remaining: HashSet<i64> = members.iter().copied().collect();
    let mut order = Vec::with_capacity(remaining.len());
    for id in preferred.iter().chain(members) {
        if remaining.remove(id) {
            order.push(*id);
        }
    }
    order
}

/// `Group::Arrangement`: every member once, pinned ones included: the kept sort's order, else the custom one.
pub fn arrangement(group: &Group) -> Vec<i64> {
    if keeps_sorted(group) {
        ordered_members(&[], &group.profile_order)
    } else {
        ordered_members(&group.custom_order, &group.profile_order)
    }
}

/// `Group::DisplayedProfiles`: the rows as shown: the pins, then the other members in the sort's order or
/// the arrangement.
pub fn displayed_profiles(group: &Group) -> Vec<i64> {
    let members: HashSet<i64> = group.profile_order.iter().copied().collect();
    let mut pins = HashSet::new();
    let mut displayed = Vec::with_capacity(members.len());
    for id in &group.pinned {
        if members.contains(id) && pins.insert(*id) {
            displayed.push(*id);
        }
    }
    displayed.extend(
        arrangement(group)
            .into_iter()
            .filter(|id| !pins.contains(id)),
    );
    displayed
}

/// `Group::PinnedCount`: the rows the pins take: members, each once.
pub fn pinned_count(group: &Group) -> usize {
    let members: HashSet<i64> = group.profile_order.iter().copied().collect();
    group
        .pinned
        .iter()
        .filter(|id| members.contains(id))
        .collect::<HashSet<_>>()
        .len()
}

/// `Group::IsPinned`.
pub fn is_pinned(group: &Group, id: i64) -> bool {
    group.pinned.contains(&id)
}

/// `Group::SetSort`: starting a kept sort saves the arrangement it replaces (for
/// [`restore_original_order`]); the sort starts from it so ties keep their rows. Sorts nothing itself.
pub fn set_sort(group: &mut Group, method: SortMethod, descending: bool) {
    if !keeps_sorted(group) && sort_reads(method, SortInput::Membership) {
        group.custom_order = arrangement(group);
        group.profile_order = group.custom_order.clone();
    }
    group.sort_method = method.as_i64();
    group.sort_descending = descending;
}

/// `Group::RestoreOriginalOrder`: stops sorting and goes back to the arrangement saved when the sort
/// started; members that joined since follow it in import (id) order.
pub fn restore_original_order(group: &mut Group) {
    let mut remaining: HashSet<i64> = group.profile_order.iter().copied().collect();
    let mut restored = Vec::with_capacity(remaining.len());
    for id in &group.custom_order {
        if remaining.remove(id) {
            restored.push(*id);
        }
    }
    let saved = restored.len();
    for id in &group.profile_order {
        if remaining.remove(id) {
            restored.push(*id);
        }
    }
    restored[saved..].sort_unstable();
    group.sort_method = SortMethod::Raw.as_i64();
    group.sort_descending = false;
    group.profile_order = restored.clone();
    group.custom_order = restored;
}

/// `Group::PinProfiles`: the unpinned ones of `ids` join the end of the pinned block in displayed order.
/// True when any was pinned.
pub fn pin_profiles(group: &mut Group, ids: &[i64]) -> bool {
    let wanted: HashSet<i64> = ids.iter().copied().collect();
    let mut changed = false;
    for id in displayed_profiles(group) {
        if !wanted.contains(&id) || group.pinned.contains(&id) {
            continue;
        }
        group.pinned.push(id);
        changed = true;
    }
    changed
}

/// `Group::UnpinProfiles`: removes pins without changing the underlying order; returns the unpinned ones.
/// A group that keeps a sort is re-sorted afterwards (`on_menu_pin_triggered`): older versions kept pins at
/// the head of a sorted list, outside the sort.
pub fn unpin_profiles(group: &mut Group, ids: &[i64]) -> Vec<i64> {
    let wanted: HashSet<i64> = ids.iter().copied().collect();
    let leaving: Vec<i64> = group
        .pinned
        .iter()
        .copied()
        .filter(|id| wanted.contains(id))
        .collect();
    group.pinned.retain(|id| !wanted.contains(id));
    leaving
}

/// `Group::MoveProfile`: drops displayed row `from` above or below displayed row `target` (the row count:
/// the end), pinned iff the target is. Landing among unpinned rows saves the rows as shown as the
/// arrangement and stops a kept sort. The new row, or None when nothing moved.
pub fn move_profile(group: &mut Group, from: usize, target: usize, below: bool) -> Option<usize> {
    let displayed = displayed_profiles(group);
    let count = displayed.len();
    if from >= count || target > count {
        return None;
    }
    let pins: HashSet<i64> = group.pinned.iter().copied().collect();
    let pinned_rows = displayed.iter().take_while(|id| pins.contains(id)).count();
    let from_pinned = from < pinned_rows;
    let to_pinned = target < pinned_rows;
    let mut to = if below && target < count {
        target + 1
    } else {
        target
    };
    if from < to {
        to -= 1;
    }
    if to == from && from_pinned == to_pinned {
        return None;
    }
    let mut order = displayed;
    let moved = order.remove(from);
    order.insert(to, moved);
    let new_pinned_rows = pinned_rows - usize::from(from_pinned) + usize::from(to_pinned);
    group.pinned = order[..new_pinned_rows].to_vec();
    if keeps_sorted(group) && to_pinned {
        return Some(to);
    }
    // Both lists hold every member once, so the unpinned slots match the unpinned rows one for one.
    let now_pinned: HashSet<i64> = group.pinned.iter().copied().collect();
    let mut arranged = arrangement(group);
    let mut next = new_pinned_rows;
    for id in &mut arranged {
        if !now_pinned.contains(id) {
            *id = order[next];
            next += 1;
        }
    }
    group.custom_order = arranged.clone();
    group.profile_order = arranged;
    group.sort_method = SortMethod::Raw.as_i64();
    group.sort_descending = false;
    Some(to)
}

/// `Group::NormalizePins`: drops unlisted or repeated ids from the pins and the arrangement. True when any went.
pub fn normalize_pins(group: &mut Group) -> bool {
    let listed: HashSet<i64> = group.profile_order.iter().copied().collect();
    let mut changed = false;
    for ids in [&mut group.pinned, &mut group.custom_order] {
        let mut seen = HashSet::new();
        let before = ids.len();
        ids.retain(|id| listed.contains(id) && seen.insert(*id));
        changed |= ids.len() != before;
    }
    changed
}

/// `GroupsRepo::loadFromDatabase`'s repair: members listed once (#1775), then [`normalize_pins`]. True
/// when the row needs saving.
pub fn repair(group: &mut Group) -> bool {
    let mut seen = HashSet::new();
    let before = group.profile_order.len();
    group.profile_order.retain(|id| seen.insert(*id));
    let deduped = group.profile_order.len() != before;
    normalize_pins(group) || deduped
}

/// `Group::AddProfile` / `AddProfileBatch`: new members go last.
pub fn add_members(group: &mut Group, ids: &[i64]) {
    for id in ids {
        if !group.profile_order.contains(id) {
            group.profile_order.push(*id);
        }
    }
}

/// `Group::RemoveProfileBatch`: out of the members, the pins and the arrangement.
pub fn remove_members(group: &mut Group, ids: &[i64]) {
    let doomed: HashSet<i64> = ids.iter().copied().collect();
    group.profile_order.retain(|id| !doomed.contains(id));
    group.pinned.retain(|id| !doomed.contains(id));
    group.custom_order.retain(|id| !doomed.contains(id));
}

// ---- sort keys ----

/// `latencyForSort`: untested last, every failure (connect-only and inconclusive too, in 1.4.5) just before.
pub fn latency_for_sort(latency: i64) -> i64 {
    if latency == 0 {
        100_000
    } else if latency < 0 {
        99_999
    } else {
        latency
    }
}

/// `bitrateToBps`: a speed-test result such as "48.3 Mbps"; -1 for "N/A", 0 when empty or unreadable.
pub fn bitrate_to_bps(text: &str) -> f64 {
    // `QString::toDouble`: surrounding whitespace is ignored, anything unreadable is 0.
    // The unit is ASCII, so cutting it off lands on a character boundary.
    let number = || text[..text.len() - 4].trim().parse::<f64>().unwrap_or(0.0);
    let lower = text.to_ascii_lowercase();
    if lower.ends_with("gbps") {
        number() * 1e9
    } else if lower.ends_with("mbps") {
        number() * 1e6
    } else if lower.ends_with("kbps") {
        number() * 1e3
    } else if text == "N/A" {
        -1.0
    } else {
        0.0
    }
}

fn upper_first(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) => c.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

/// `outbound::DisplayType()` as the Type column shows it (English).
pub fn display_type(profile: &Profile) -> String {
    let o = &profile.outbound;
    let config_key = |key: &str| -> String {
        serde_json::from_str::<serde_json::Value>(o.str("config"))
            .ok()
            .and_then(|v| v.get(key).and_then(|t| t.as_str()).map(str::to_owned))
            .unwrap_or_default()
    };
    let kind = match profile.profile_type.as_str() {
        "" => o.kind(),
        t => t,
    };
    match kind {
        "xrayvless" => "VLESS (Xray)".into(),
        "custom" => match o.str("subtype").trim() {
            "outbound" => {
                let t = config_key("type");
                if t.is_empty() {
                    "Custom Outbound".into()
                } else {
                    format!("Custom {} Outbound", upper_first(&t))
                }
            }
            "fullconfig" => "Custom Config".into(),
            "xrayoutbound" => {
                let p = config_key("protocol");
                if p.is_empty() {
                    "Custom Xray Outbound".into()
                } else {
                    format!("Custom Xray {} Outbound", upper_first(&p))
                }
            }
            "xrayfullconfig" => "Custom Xray Config".into(),
            other => other.to_owned(),
        },
        "dnstt" => {
            if o.str("mode").trim().eq_ignore_ascii_case("vaydns") {
                "VayDNS".into()
            } else {
                "DNSTT".into()
            }
        }
        "openvpn" => "OpenVPN".into(),
        "openconnect" => "OpenConnect".into(),
        "chain" => "Proxy Chain".into(),
        "autoselector" => "Auto Selector".into(),
        "extracore" => "Extra Core".into(),
        "direct" => "Direct".into(),
        "anytls" => "AnyTLS".into(),
        "http" => "HTTP".into(),
        "hysteria" | "hysteria2" => "Hysteria".into(),
        "masque" => "MASQUE".into(),
        "masterdns" => "MasterDNS".into(),
        "mieru" => "Mieru".into(),
        "naive" => "Naive".into(),
        "shadowsocks" => "Shadowsocks".into(),
        "shadowtls" => "ShadowTLS".into(),
        "snell" => "Snell".into(),
        "socks" => "Socks".into(),
        "ssh" => "SSH".into(),
        "tailscale" => "Tailscale".into(),
        "trojan" => "Trojan".into(),
        "trusttunnel" => "TrustTunnel".into(),
        "tuic" => "TUIC".into(),
        "vless" => "VLESS".into(),
        "vmess" => "VMess".into(),
        "wireguard" => "WireGuard".into(),
        // `unsupportedOutbound`: a stored type this version does not know shows as itself.
        other => other.to_owned(),
    }
}

/// `DisplayEffectiveAddress` as far as throne-rs has it: the outbound's display address, an auto selector's
/// tracked groups. Endpoint overrides are not ported (as for the API's `address`).
pub fn display_effective_address(
    profile: &Profile,
    group_name: &dyn Fn(i64) -> Option<String>,
) -> String {
    let Some(selector) = crate::autoselector::settings_of(profile) else {
        return profile.outbound.address();
    };
    if selector.gids.is_empty() {
        return "no group".into();
    }
    let names: Vec<String> = selector
        .gids
        .iter()
        .filter_map(|g| group_name(*g))
        .collect();
    if names.is_empty() {
        "missing group".into()
    } else {
        names.join(", ")
    }
}

/// What a sort needs besides the group: its members' profiles and two settings.
pub struct SortContext<'a> {
    /// Members by id; a member missing here sorts last in either direction.
    pub profiles: &'a HashMap<i64, Profile>,
    /// `show_config_security`: with the group's `type_sort_by` on security, the Type sort sorts by security.
    pub show_config_security: bool,
    /// `DisplayEffectiveAddress` for the Address sort.
    pub address_of: &'a dyn Fn(&Profile) -> String,
}

/// `SortKey`: fields a method leaves unset stay equal, so one comparison serves every method.
#[derive(Debug, Clone, Default, PartialEq)]
struct SortKey {
    missing: bool,
    level: i64,
    number: f64,
    text: String,
}

/// `SortRule`.
struct SortRule {
    method: SortMethod,
    descending: bool,
    by_latency: bool,
    test_sort_by: i64,
    traffic_sort_by: i64,
}

impl SortRule {
    fn new(group: &Group, ctx: &SortContext<'_>) -> Result<Self, SortError> {
        let mut method = group.sort_method();
        if matches!(method, SortMethod::ByType | SortMethod::BySecurity) {
            method = if ctx.show_config_security && group.type_sort_by == TYPE_BY_SECURITY {
                SortMethod::BySecurity
            } else {
                SortMethod::ByType
            };
        }
        if method == SortMethod::BySecurity {
            // `EffectiveSecurity` (the Type column's security labels) is not ported.
            return Err(SortError::Unported("Sorting by security"));
        }
        Ok(Self {
            method,
            descending: group.sort_descending,
            by_latency: method == SortMethod::ByLatency
                || (method == SortMethod::ByTestResult && group.test_sort_by == TEST_BY_LATENCY),
            test_sort_by: group.test_sort_by,
            traffic_sort_by: group.traffic_sort_by,
        })
    }

    fn key_of(&self, profile: Option<&Profile>, ctx: &SortContext<'_>) -> SortKey {
        let mut key = SortKey::default();
        let Some(p) = profile else {
            key.missing = true;
            return key;
        };
        match self.method {
            SortMethod::ByType => key.text = display_type(p),
            SortMethod::ByName => key.text = p.name().to_owned(),
            SortMethod::ByAddress => key.text = (ctx.address_of)(p),
            _ if self.by_latency => key.number = latency_for_sort(p.latency) as f64,
            SortMethod::ByTestResult => match self.test_sort_by {
                TEST_BY_DL_SPEED => key.number = bitrate_to_bps(&p.dl_speed),
                TEST_BY_UL_SPEED => key.number = bitrate_to_bps(&p.ul_speed),
                _ => key.text = p.ip_out.clone(),
            },
            SortMethod::ByTraffic => {
                key.number = match self.traffic_sort_by {
                    TRAFFIC_BY_DL => p.traffic_dl as f64,
                    TRAFFIC_BY_UL => p.traffic_up as f64,
                    _ => (p.traffic_dl + p.traffic_up) as f64,
                }
            }
            _ => {}
        }
        key
    }

    /// `SortRule::less`: a profile that cannot be loaded goes last in either direction.
    fn less(&self, a: &SortKey, b: &SortKey) -> bool {
        if a.missing != b.missing {
            return b.missing;
        }
        if self.descending {
            ascending(b, a)
        } else {
            ascending(a, b)
        }
    }

    fn cmp(&self, a: &SortKey, b: &SortKey) -> std::cmp::Ordering {
        if self.less(a, b) {
            std::cmp::Ordering::Less
        } else if self.less(b, a) {
            std::cmp::Ordering::Greater
        } else {
            std::cmp::Ordering::Equal
        }
    }
}

/// `QString::operator<`: UTF-16 code units.
fn ascending(a: &SortKey, b: &SortKey) -> bool {
    if a.level != b.level {
        return a.level < b.level;
    }
    if a.number != b.number {
        return a.number < b.number;
    }
    a.text.encode_utf16().lt(b.text.encode_utf16())
}

/// `commit`: a group sorted before the arrangement was kept restores to import order. True when moved.
fn commit(group: &mut Group, order: Vec<i64>) -> bool {
    let baseline = group.custom_order.is_empty();
    if baseline {
        group.custom_order = order.clone();
        group.custom_order.sort_unstable();
    }
    if order == group.profile_order {
        return baseline;
    }
    group.profile_order = order;
    true
}

/// `Group::Resort`: re-applies the kept sort to every member, pinned ones too. True when the group changed.
pub fn resort(group: &mut Group, ctx: &SortContext<'_>) -> Result<bool, SortError> {
    if !keeps_sorted(group) {
        return Ok(false);
    }
    let rule = SortRule::new(group, ctx)?;
    let keys: HashMap<i64, SortKey> = group
        .profile_order
        .iter()
        .map(|id| (*id, rule.key_of(ctx.profiles.get(id), ctx)))
        .collect();
    let mut order = group.profile_order.clone();
    // Stable, so a re-sort leaves rows with equal keys where they were.
    order.sort_by(|a, b| rule.cmp(&keys[a], &keys[b]));
    Ok(commit(group, order))
}

/// `Group::Reposition`: moves just the changed profiles into place; the rest must still be sorted. Falls
/// back to [`resort`] when many changed. True when the group changed.
pub fn reposition(
    group: &mut Group,
    changed: &[i64],
    ctx: &SortContext<'_>,
) -> Result<bool, SortError> {
    if changed.is_empty() || !keeps_sorted(group) {
        return Ok(false);
    }
    let changed_set: HashSet<i64> = changed.iter().copied().collect();
    // Sorted before the arrangement was kept: the pins headed the members outside the sort, so place every row once.
    if group.custom_order.is_empty() && !group.pinned.is_empty() {
        return resort(group, ctx);
    }
    let snapshot = group.profile_order.clone();
    let count = snapshot.len();
    let positions: Vec<usize> = (0..count)
        .filter(|i| changed_set.contains(&snapshot[*i]))
        .collect();
    if positions.is_empty() {
        return Ok(false);
    }
    // A full sort loads each row once, a reinsertion about log2(n) rows one by one.
    let probes = (u64::BITS - (count as u64).leading_zeros()) as usize + 4;
    if positions.len() * probes >= count {
        return resort(group, ctx);
    }
    let rule = SortRule::new(group, ctx)?;
    let mut keys: HashMap<i64, SortKey> = HashMap::new();
    let mut key = |id: i64| -> SortKey {
        keys.entry(id)
            .or_insert_with(|| rule.key_of(ctx.profiles.get(&id), ctx))
            .clone()
    };
    // The rest was sorted before, so the whole list still is when every changed row fits its neighbours.
    let in_place = positions.iter().all(|&i| {
        (i == 0 || !rule.less(&key(snapshot[i]), &key(snapshot[i - 1])))
            && (i + 1 == count || !rule.less(&key(snapshot[i + 1]), &key(snapshot[i])))
    });
    if in_place {
        return Ok(false);
    }
    // Lift every changed row, not just the misplaced ones: a fitting row's neighbour may be leaving too.
    let mut order: Vec<i64> = snapshot
        .iter()
        .copied()
        .filter(|id| !changed_set.contains(id))
        .collect();
    for &i in &positions {
        let id = snapshot[i];
        let k = key(id);
        // After equal keys, where a stable sort leaves a row that came last.
        let at = order.partition_point(|other| !rule.less(&k, &key(*other)));
        order.insert(at, id);
    }
    Ok(commit(group, order))
}

/// `Group::SortProfiles`: sorts by `method` and keeps the group sorted that way.
pub fn sort_profiles(
    group: &mut Group,
    method: SortMethod,
    descending: bool,
    ctx: &SortContext<'_>,
) -> Result<bool, SortError> {
    set_sort(group, method, descending);
    resort(group, ctx)
}

// ---- the profiles table's header ----

/// `ProfilesTableModel::Column`, the columns a header click can sort by.
pub const COL_TYPE: usize = 0;
pub const COL_ADDRESS: usize = 1;
pub const COL_NAME: usize = 2;
pub const COL_LATENCY: usize = 3;
pub const COL_EXIT_IP: usize = 4;
pub const COL_SPEED: usize = 5;
pub const COL_TRAFFIC: usize = 6;

/// `ProfilesTableModel::columnOfSort`: the column showing the sort indicator, if any.
pub fn column_of_sort(group: &Group) -> Option<usize> {
    match group.sort_method() {
        SortMethod::ByType | SortMethod::BySecurity => Some(COL_TYPE),
        SortMethod::ByAddress => Some(COL_ADDRESS),
        SortMethod::ByName => Some(COL_NAME),
        SortMethod::ByLatency => Some(COL_LATENCY),
        SortMethod::ByTestResult => match group.test_sort_by {
            TEST_BY_LATENCY => Some(COL_LATENCY),
            TEST_BY_IP_OUT => Some(COL_EXIT_IP),
            TEST_BY_DL_SPEED | TEST_BY_UL_SPEED => Some(COL_SPEED),
            _ => None,
        },
        SortMethod::ByTraffic => Some(COL_TRAFFIC),
        _ => None,
    }
}

/// `ProfilesTableModel::sortOfColumn`: Raw for a column that does not sort.
pub fn sort_of_column(column: usize) -> SortMethod {
    match column {
        COL_TYPE => SortMethod::ByType,
        COL_ADDRESS => SortMethod::ByAddress,
        COL_NAME => SortMethod::ByName,
        COL_LATENCY => SortMethod::ByLatency,
        COL_EXIT_IP | COL_SPEED => SortMethod::ByTestResult,
        COL_TRAFFIC => SortMethod::ByTraffic,
        _ => SortMethod::Raw,
    }
}

/// The header's `sectionClicked`: the sort a click on `column` asks for, with the key it implies (the Exit
/// IP column sorts by exit IP, the Speed column by a speed); the column already sorted flips direction.
/// None for a column that does not sort. Apply the result with [`set_sort`] and re-sort.
pub fn header_click(group: &mut Group, column: usize) -> Option<(SortMethod, bool)> {
    let method = sort_of_column(column);
    if method == SortMethod::Raw {
        return None;
    }
    let same_column = column_of_sort(group) == Some(column);
    if column == COL_EXIT_IP {
        group.test_sort_by = TEST_BY_IP_OUT;
    } else if column == COL_SPEED
        && group.test_sort_by != TEST_BY_DL_SPEED
        && group.test_sort_by != TEST_BY_UL_SPEED
    {
        group.test_sort_by = TEST_BY_DL_SPEED;
    }
    let descending = same_column && !group.sort_descending;
    Some((method, descending))
}

/// The header menu's sort key choice (`sortColumn` after setting `type_sort_by`, `test_sort_by` or
/// `traffic_sort_by`): Type (key: [`TYPE_BY_TYPE`]/[`TYPE_BY_SECURITY`]), Speed ([`TEST_BY_DL_SPEED`]/
/// [`TEST_BY_UL_SPEED`], descending by default) or Traffic ([`TRAFFIC_BY_TOTAL`]...). Picking a key keeps
/// the direction of a sort already on this column. None for another column.
pub fn header_key_choice(group: &mut Group, column: usize, key: i64) -> Option<(SortMethod, bool)> {
    let previous = column_of_sort(group);
    let descending_by_default = match column {
        COL_TYPE => {
            group.type_sort_by = key;
            false
        }
        COL_SPEED => {
            group.test_sort_by = key;
            true
        }
        COL_TRAFFIC => {
            group.traffic_sort_by = key;
            false
        }
        _ => return None,
    };
    let descending = if previous == Some(column) {
        group.sort_descending
    } else {
        descending_by_default
    };
    Some((sort_of_column(column), descending))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Outbound;

    fn profile(id: i64, name: &str, kind: &str, latency: i64) -> Profile {
        let mut o = Outbound::new(kind);
        o.set_name(name);
        o.set("server", format!("10.0.0.{id}"));
        o.set("server_port", 1000 + id);
        let mut p = Profile::new(1, o);
        p.id = id;
        p.latency = latency;
        p
    }

    fn group(order: &[i64]) -> Group {
        Group {
            id: 1,
            profile_order: order.to_vec(),
            ..Default::default()
        }
    }

    fn sorted(g: &mut Group, profiles: &[Profile], method: SortMethod, desc: bool) -> Vec<i64> {
        let map: HashMap<i64, Profile> = profiles.iter().map(|p| (p.id, p.clone())).collect();
        let address = |p: &Profile| p.outbound.address();
        let ctx = SortContext {
            profiles: &map,
            show_config_security: false,
            address_of: &address,
        };
        sort_profiles(g, method, desc, &ctx).unwrap();
        displayed_profiles(g)
    }

    #[test]
    fn methods_and_direction() {
        let ps = [
            profile(1, "c", "vmess", 300),
            profile(2, "a", "socks", 0),
            profile(3, "b", "trojan", -1),
            profile(4, "d", "http", 50),
        ];
        let mut g = group(&[1, 2, 3, 4]);
        assert_eq!(sorted(&mut g, &ps, SortMethod::ByName, false), [2, 3, 1, 4]);
        assert_eq!(g.custom_order, [1, 2, 3, 4]);
        assert_eq!(sorted(&mut g, &ps, SortMethod::ByName, true), [4, 1, 3, 2]);
        // Failed before untested, both after results.
        assert_eq!(
            sorted(&mut g, &ps, SortMethod::ByLatency, false),
            [4, 1, 3, 2]
        );
        assert_eq!(sorted(&mut g, &ps, SortMethod::ByType, false), [4, 2, 3, 1]);
        restore_original_order(&mut g);
        assert_eq!(displayed_profiles(&g), [1, 2, 3, 4]);
        assert_eq!(g.sort_method, 0);
    }

    #[test]
    fn pins_and_missing() {
        let ps = [profile(1, "b", "socks", 0), profile(2, "a", "socks", 0)];
        let mut g = group(&[1, 2, 3]);
        assert!(pin_profiles(&mut g, &[3]));
        // 3 has no row: last in the sort, but its pin shows it first.
        assert_eq!(sorted(&mut g, &ps, SortMethod::ByName, true), [3, 1, 2]);
        assert_eq!(g.profile_order, [1, 2, 3]);
        assert_eq!(unpin_profiles(&mut g, &[3, 1]), [3]);
        assert_eq!(pinned_count(&g), 0);
    }

    #[test]
    fn reposition_inserts_after_equals() {
        let mut ps: Vec<Profile> = (1..=20).map(|i| profile(i, "x", "socks", i * 10)).collect();
        let mut g = group(&(1..=20).collect::<Vec<_>>());
        sorted(&mut g, &ps, SortMethod::ByLatency, false);
        ps[0].latency = 155;
        let map: HashMap<i64, Profile> = ps.iter().map(|p| (p.id, p.clone())).collect();
        let address = |p: &Profile| p.outbound.address();
        let ctx = SortContext {
            profiles: &map,
            show_config_security: false,
            address_of: &address,
        };
        assert!(reposition(&mut g, &[1], &ctx).unwrap());
        let at = g.profile_order.iter().position(|&i| i == 1).unwrap();
        assert_eq!(g.profile_order[at - 1], 15);
        assert!(!reposition(&mut g, &[1], &ctx).unwrap());
    }

    #[test]
    fn header_clicks() {
        let mut g = group(&[]);
        assert_eq!(
            header_click(&mut g, COL_NAME),
            Some((SortMethod::ByName, false))
        );
        set_sort(&mut g, SortMethod::ByName, false);
        assert_eq!(
            header_click(&mut g, COL_NAME),
            Some((SortMethod::ByName, true))
        );
        assert_eq!(
            header_click(&mut g, COL_SPEED),
            Some((SortMethod::ByTestResult, false))
        );
        assert_eq!(g.test_sort_by, TEST_BY_DL_SPEED);
        assert_eq!(header_click(&mut g, 9), None);
        assert_eq!(bitrate_to_bps("48.5 Mbps"), 48.5e6);
        assert_eq!(bitrate_to_bps("N/A"), -1.0);
    }

    #[test]
    fn move_rows() {
        let mut g = group(&[1, 2, 3, 4]);
        g.pinned = vec![4];
        // Displayed 4 | 1 2 3: drop 3 above 1.
        assert_eq!(move_profile(&mut g, 3, 1, false), Some(1));
        assert_eq!(displayed_profiles(&g), [4, 3, 1, 2]);
        // Drop 2 into the pinned block, below 4.
        assert_eq!(move_profile(&mut g, 3, 0, true), Some(1));
        assert_eq!(g.pinned, [4, 2]);
    }
}
