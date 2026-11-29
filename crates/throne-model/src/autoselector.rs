//! The auto selector profile (`include/configs/outbounds/autoselector.h`) and its member planning
//! (`src/configs/AutoSelectorPlan.cpp`): which profiles of the tracked groups enter the config, best first.
//! The selection itself runs in the core's `auto-selector` group outbound.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde_json::{Map, Value, json};

use crate::{Group, Outbound, Profile};

type Obj = Map<String, Value>;

pub const DEFAULT_BUILD_LIMIT: i64 = 300;
pub const DEFAULT_INTERVAL_SEC: i64 = 300;
pub const DEFAULT_TOLERANCE_MS: i64 = 300;
pub const DEFAULT_EXPECTED: i64 = 3;
pub const MIN_TOLERANCE_MS: i64 = 10;
pub const MAX_BUILD_LIMIT: i64 = 500;
pub const POOL_CAP: usize = 3000;
pub const SUCCESS_VALIDITY_SECS: i64 = 86400;
pub const FAILURE_VALIDITY_SECS: i64 = 3600;
pub const WATCH_INTERVAL_SEC: i64 = 15;
pub const SAMPLING: i64 = 10;
pub const DIAL_RETRIES: i64 = 2;
pub const FAILBACK_CHECKS: i64 = 3;
pub const FAILBACK_DELAY_SEC: i64 = 60;
pub const SITE_MEMORY_MINS: i64 = 60;
pub const BALANCE_INTERVAL_SEC: i64 = 30;
pub const CLOSE_MARGIN: i64 = 5;
pub const MAX_HISTORY_ENTRIES: usize = 2000;

/// `kLatencyConnectOnly`: the egress probe failed, but the core reports the tunnel up.
const LATENCY_CONNECT_ONLY: i64 = -2;

/// `autoSelector::Tier`: a member takes the first tier it matches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tier {
    /// -1 = any tracked group.
    pub gid: i64,
    pub name_filter: String,
}

/// `QJsonValue::toInt(default)`: a whole number that fits an int, else the default.
fn to_int(v: Option<&Value>, default: i64) -> i64 {
    let Some(Value::Number(n)) = v else {
        return default;
    };
    let as_int = n.as_i64().or_else(|| {
        n.as_f64()
            .filter(|f| f.fract() == 0.0)
            .map(|f| f as i64)
            .filter(|i| (*i as f64) == n.as_f64().unwrap_or_default())
    });
    match as_int {
        Some(i) if i >= i64::from(i32::MIN) && i <= i64::from(i32::MAX) => i,
        _ => default,
    }
}

fn to_bool(v: Option<&Value>, default: bool) -> bool {
    v.and_then(Value::as_bool).unwrap_or(default)
}

fn to_string(v: Option<&Value>, default: &str) -> String {
    v.and_then(Value::as_str).unwrap_or(default).to_owned()
}

/// `QJsonArray2QListInt`.
fn int_list(v: Option<&Value>) -> Vec<i64> {
    v.and_then(Value::as_array)
        .map(|a| a.iter().map(|i| to_int(Some(i), 0)).collect())
        .unwrap_or_default()
}

/// `static_cast<qint64>(toDouble())`.
fn to_secs(v: Option<&Value>) -> i64 {
    v.and_then(Value::as_f64).map_or(0, |f| f as i64)
}

/// `Configs::autoSelector`: the saved settings, and what the last runs left behind.
#[derive(Debug, Clone, PartialEq)]
pub struct AutoSelector {
    pub name: String,
    /// Tracked groups, in the user's order.
    pub gids: Vec<i64>,
    /// Regex over the profile name, empty = all.
    pub name_filter: String,
    /// Comma-separated ISO codes, "!XX" excludes one, empty = all.
    pub country_filter: String,
    /// How many of the ranked pool enter the config.
    pub build_limit: i64,
    /// Empty = the global test URL.
    pub test_url: String,
    /// Direct probe used to spot a local outage.
    pub connectivity_url: String,
    pub interval_sec: i64,
    pub tolerance_ms: i64,
    /// 0 = no ceiling.
    pub max_rtt_ms: i64,
    /// Members kept confirmed working: the instant-failover pool.
    pub expected: i64,
    pub interrupt_on_switch: bool,
    pub balance: bool,
    /// "rotate" | "connection".
    pub balance_mode: String,
    /// "latency" | "priority".
    pub strategy: String,
    pub tiers: Vec<Tier>,
    pub passive: bool,
    /// Ranked membership from the last client-side sweep, best first.
    pub pool: Vec<i64>,
    pub pool_ranked_at: i64,
    /// Hand-picked member, -1 = automatic.
    pub pinned_id: i64,
    pub last_built: Vec<i64>,
    pub last_built_at: i64,
    /// Compact usage history, newest first.
    pub history: Vec<Value>,
}

impl Default for AutoSelector {
    fn default() -> Self {
        Self {
            name: String::new(),
            gids: Vec::new(),
            name_filter: String::new(),
            country_filter: String::new(),
            build_limit: DEFAULT_BUILD_LIMIT,
            test_url: String::new(),
            connectivity_url: String::new(),
            interval_sec: DEFAULT_INTERVAL_SEC,
            tolerance_ms: DEFAULT_TOLERANCE_MS,
            max_rtt_ms: 0,
            expected: DEFAULT_EXPECTED,
            interrupt_on_switch: true,
            balance: false,
            balance_mode: "rotate".into(),
            strategy: "latency".into(),
            tiers: Vec::new(),
            passive: false,
            pool: Vec::new(),
            pool_ranked_at: 0,
            pinned_id: -1,
            last_built: Vec::new(),
            last_built_at: 0,
            history: Vec::new(),
        }
    }
}

/// One `history` entry (`HistoryEntry`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryEntry {
    pub id: i64,
    pub first_used: i64,
    pub last_used: i64,
    pub builds: i64,
    pub failures: i64,
    pub name: String,
}

impl AutoSelector {
    /// `ParseFromJson`, which normalizes; `None` for an empty object.
    pub fn parse(object: &Obj) -> Option<Self> {
        if object.is_empty() {
            return None;
        }
        let mut s = Self::default();
        let get = |k: &str| object.get(k);
        if object.contains_key("name") {
            s.name = to_string(get("name"), "");
        }
        // "gid" is the single-group form older builds wrote, and still read.
        if object.contains_key("gids") {
            s.gids = int_list(get("gids"));
        } else {
            let gid = to_int(get("gid"), -1);
            if gid >= 0 {
                s.gids = vec![gid];
            }
        }
        if object.contains_key("name_filter") {
            s.name_filter = to_string(get("name_filter"), "");
        }
        if object.contains_key("country_filter") {
            s.country_filter = to_string(get("country_filter"), "");
        }
        if object.contains_key("build_limit") {
            s.build_limit = to_int(get("build_limit"), DEFAULT_BUILD_LIMIT);
        }
        if object.contains_key("test_url") {
            s.test_url = to_string(get("test_url"), "");
        }
        if object.contains_key("connectivity_url") {
            s.connectivity_url = to_string(get("connectivity_url"), "");
        }
        if object.contains_key("interval_sec") {
            s.interval_sec = to_int(get("interval_sec"), DEFAULT_INTERVAL_SEC);
        }
        if object.contains_key("tolerance_ms") {
            s.tolerance_ms = to_int(get("tolerance_ms"), DEFAULT_TOLERANCE_MS);
        }
        if object.contains_key("max_rtt_ms") {
            s.max_rtt_ms = to_int(get("max_rtt_ms"), 0);
        }
        if object.contains_key("expected") {
            s.expected = to_int(get("expected"), DEFAULT_EXPECTED);
        }
        if object.contains_key("interrupt_on_switch") {
            s.interrupt_on_switch = to_bool(get("interrupt_on_switch"), true);
        }
        if object.contains_key("balance") {
            s.balance = to_bool(get("balance"), false);
        }
        if object.contains_key("balance_mode") {
            s.balance_mode = to_string(get("balance_mode"), "rotate");
        }
        if object.contains_key("strategy") {
            s.strategy = to_string(get("strategy"), "latency");
        }
        if object.contains_key("tiers") {
            s.tiers = get("tiers")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .map(|t| Tier {
                    gid: to_int(t.get("gid"), -1),
                    name_filter: to_string(t.get("name_filter"), ""),
                })
                .collect();
        }
        if object.contains_key("passive") {
            s.passive = to_bool(get("passive"), false);
        }
        if object.contains_key("pool") {
            s.pool = int_list(get("pool"));
        }
        if object.contains_key("pool_ranked_at") {
            s.pool_ranked_at = to_secs(get("pool_ranked_at"));
        }
        if object.contains_key("pinned_id") {
            s.pinned_id = to_int(get("pinned_id"), -1);
        }
        if object.contains_key("last_built") {
            s.last_built = int_list(get("last_built"));
        }
        if object.contains_key("last_built_at") {
            s.last_built_at = to_secs(get("last_built_at"));
        }
        if object.contains_key("history") {
            s.history = get("history")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
        }
        s.normalize();
        Some(s)
    }

    /// `ExportToJson`.
    pub fn export(&self) -> Obj {
        let ints = |l: &[i64]| Value::from(l.to_vec());
        let tiers: Vec<Value> = self
            .tiers
            .iter()
            .map(|t| json!({"gid": t.gid, "name_filter": t.name_filter}))
            .collect();
        let v = json!({
            "name": self.name,
            "type": "autoselector",
            "gids": ints(&self.gids),
            "gid": self.gids.first().copied().unwrap_or(-1),
            "name_filter": self.name_filter,
            "country_filter": self.country_filter,
            "build_limit": self.build_limit,
            "test_url": self.test_url,
            "connectivity_url": self.connectivity_url,
            "interval_sec": self.interval_sec,
            "tolerance_ms": self.tolerance_ms,
            "max_rtt_ms": self.max_rtt_ms,
            "expected": self.expected,
            "interrupt_on_switch": self.interrupt_on_switch,
            "balance": self.balance,
            "balance_mode": self.balance_mode,
            "strategy": self.strategy,
            "tiers": tiers,
            "passive": self.passive,
            "pool": ints(&self.pool),
            "pool_ranked_at": self.pool_ranked_at,
            "pinned_id": self.pinned_id,
            "last_built": ints(&self.last_built),
            "last_built_at": self.last_built_at,
            "history": self.history,
        });
        match v {
            Value::Object(o) => o,
            _ => Obj::new(),
        }
    }

    /// `Normalize`: clamps what a hand-edited profile could put out of range.
    pub fn normalize(&mut self) {
        let mut tracked = Vec::new();
        for gid in &self.gids {
            if *gid >= 0 && !tracked.contains(gid) {
                tracked.push(*gid);
            }
        }
        self.gids = tracked;
        self.build_limit = self.build_limit.clamp(1, MAX_BUILD_LIMIT);
        self.interval_sec = self.interval_sec.max(10);
        if self.expected < 1 {
            self.expected = 1;
        }
        if self.expected > self.build_limit {
            self.expected = self.build_limit;
        }
        self.tolerance_ms = self.tolerance_ms.max(MIN_TOLERANCE_MS);
        self.max_rtt_ms = self.max_rtt_ms.max(0);
        if self.balance_mode != "connection" {
            self.balance_mode = "rotate".into();
        }
        if self.strategy != "priority" {
            self.strategy = "latency".into();
        }
        for tier in &mut self.tiers {
            if tier.gid < -1 {
                tier.gid = -1;
            }
        }
    }

    /// `autoSelector::Validate` (`outbound::Validate` checks nothing: no server endpoint, no dial fields).
    pub(crate) fn issues(&self) -> Vec<crate::diag::Issue> {
        use crate::diag::rules::{self as v, Empty, Split};
        let mut out = Vec::new();
        let mut report = |field: &str, message: Option<String>, value: &str| {
            if let Some(m) = message {
                out.push(crate::diag::Issue::new(
                    crate::diag::Severity::Error,
                    field,
                    m,
                    value,
                ));
            }
        };
        let regex = crate::route_edit::regex::regex;
        report("name_filter", regex(&self.name_filter), &self.name_filter);
        // Checks::AutoSelectorCountries: two-letter codes, "!XX" excluding one.
        let country = |item: &str| {
            let code: Vec<char> = match item.strip_prefix('!') {
                Some(rest) => rest.trim().chars().collect(),
                None => item.chars().collect(),
            };
            if code.len() == 2 && code.iter().all(|c| c.is_ascii_alphabetic()) {
                None
            } else {
                Some("Use two-letter country codes separated by commas, for example DE,NL,FR; put ! before a code to exclude that country, for example !RU.".to_owned())
            }
        };
        report(
            "country_filter",
            v::each_item(
                &self.country_filter,
                Split::Comma,
                country,
                Empty::Allowed,
                true,
            ),
            &self.country_filter,
        );
        for (field, url) in [
            ("test_url", &self.test_url),
            ("connectivity_url", &self.connectivity_url),
        ] {
            report(field, v::url(url, &["http", "https"], Empty::Allowed), url);
        }
        if !self.prioritized() {
            return out;
        }
        if self.tiers.is_empty() {
            report(
                "tiers",
                Some("Add at least one tier to choose in priority order.".into()),
                "",
            );
        }
        for (i, tier) in self.tiers.iter().enumerate() {
            let field = format!("tiers[{i}]");
            if tier.gid < 0 && tier.name_filter.trim().is_empty() {
                report(
                    &field,
                    Some("Pick a group or enter a name pattern for this tier.".into()),
                    "",
                );
            }
            report(
                &format!("{field}.name_filter"),
                regex(&tier.name_filter),
                &tier.name_filter,
            );
        }
        out
    }

    /// `ActiveSize`: members the core re-checks every interval.
    pub fn active_size(&self) -> i64 {
        (self.expected + CLOSE_MARGIN).min(self.build_limit)
    }

    /// `BenchIntervalSec`.
    pub fn bench_interval_sec(&self, built: i64) -> i64 {
        self.interval_sec.max((2 * built).clamp(600, 1800))
    }

    /// `WatchIntervalSec`.
    pub fn watch_interval_sec(&self) -> i64 {
        WATCH_INTERVAL_SEC.min(self.interval_sec)
    }

    pub fn prioritized(&self) -> bool {
        self.strategy == "priority"
    }

    pub fn tracks(&self, gid: i64) -> bool {
        self.gids.contains(&gid)
    }

    /// `HistoryEntries`.
    pub fn history_entries(&self) -> Vec<HistoryEntry> {
        self.history
            .iter()
            .map(|v| HistoryEntry {
                id: to_int(v.get("id"), -1),
                first_used: to_secs(v.get("first")),
                last_used: to_secs(v.get("last")),
                builds: to_int(v.get("builds"), 0),
                failures: to_int(v.get("fails"), 0),
                name: to_string(v.get("name"), ""),
            })
            .filter(|e| e.id >= 0)
            .collect()
    }

    /// `RecordHistory`: newest first, so the LRU trim at the tail drops the least recently used.
    pub fn record_history(&mut self, ids: &[i64], names: &HashMap<i64, String>, now: i64) {
        let mut by_id: HashMap<i64, HistoryEntry> = HashMap::new();
        let mut order: Vec<i64> = Vec::new();
        for entry in self.history_entries() {
            order.push(entry.id);
            by_id.insert(entry.id, entry);
        }
        for &id in ids {
            let mut entry = by_id.get(&id).cloned().unwrap_or(HistoryEntry {
                id: -1,
                first_used: 0,
                last_used: 0,
                builds: 0,
                failures: 0,
                name: String::new(),
            });
            if entry.id < 0 {
                entry.id = id;
                entry.first_used = now;
            } else if let Some(at) = order.iter().position(|o| *o == id) {
                order.remove(at);
            }
            entry.last_used = now;
            entry.builds += 1;
            if let Some(name) = names.get(&id) {
                entry.name = name.clone();
            }
            by_id.insert(id, entry);
            order.insert(0, id);
        }
        while order.len() > MAX_HISTORY_ENTRIES {
            if let Some(last) = order.pop() {
                by_id.remove(&last);
            }
        }
        self.history = order
            .iter()
            .filter_map(|id| by_id.get(id))
            .map(|e| {
                json!({
                    "id": e.id,
                    "first": e.first_used,
                    "last": e.last_used,
                    "builds": e.builds,
                    "fails": e.failures,
                    "name": e.name,
                })
            })
            .collect();
    }
}

/// `AutoSelectorSkip`, in its declaration order (the order the plan reports them).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Skip {
    Missing,
    MetaType,
    CoreTransitions,
    ExtraCore,
    FullConfig,
    Malformed,
    Tailscale,
    ManagementEndpoint,
    NameFilter,
    CountryFilter,
    XrayFullChained,
}

impl Skip {
    /// `AutoSelectorSkipReason`.
    pub fn reason(self) -> &'static str {
        match self {
            Skip::Missing => "missing profile",
            Skip::MetaType => "chain or auto selector",
            Skip::CoreTransitions => "needs too many core switches",
            Skip::ExtraCore => "extra-core profile",
            Skip::FullConfig => "full config profile",
            Skip::Malformed => "config does not parse",
            Skip::Tailscale => "Tailscale profile",
            Skip::ManagementEndpoint => "OpenVPN or OpenConnect profile",
            Skip::NameFilter => "filtered out by name",
            Skip::CountryFilter => "filtered out by country",
            Skip::XrayFullChained => "Xray full config cannot be combined with the group's proxies",
        }
    }
}

/// `AutoSelectorPlan`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Plan {
    /// Eligible members, best first, capped at [`POOL_CAP`].
    pub pool: Vec<i64>,
    /// The members of `pool` that enter the config, capped at the build limit.
    pub build: Vec<i64>,
    pub members_in_groups: usize,
    pub missing_groups: usize,
    pub eligible: usize,
    pub ranked_by_test: usize,
    pub skipped: Vec<(Skip, usize)>,
    pub truncated: bool,
    /// The caller should run a client-side URL test before building.
    pub needs_ranking: bool,
    /// Priority strategy only: member id → index of the first tier it matches, `tiers.len()` when none.
    pub tier_of: HashMap<i64, usize>,
    pub tier_built: Vec<usize>,
    pub tier_eligible: Vec<usize>,
    /// The latency each eligible member was ranked by (0 when stale or untested).
    pub latency: HashMap<i64, i64>,
    pub error: String,
}

/// What a plan reads: groups and profiles by id, and the time.
pub struct Source<'a> {
    pub group: &'a dyn Fn(i64) -> Option<Group>,
    pub profile: &'a dyn Fn(i64) -> Option<Profile>,
    /// Epoch seconds.
    pub now: i64,
}

/// `IsXray()`: xrayvless profiles and custom Xray outbounds run in the Xray sidecar.
pub fn is_xray(o: &Outbound) -> bool {
    crate::xray::is_xray_bean(o.json())
        || (o.kind() == "custom" && custom_subtype(o) == "xrayoutbound")
}

/// `IsXrayFullConfig()`.
pub fn is_xray_full_config(o: &Outbound) -> bool {
    o.kind() == "custom" && custom_subtype(o) == "xrayfullconfig"
}

fn custom_subtype(o: &Outbound) -> &str {
    o.str("subtype").trim()
}

/// `Group::DisplayedProfiles`: pins first, then the arrangement (the kept sort, or the custom order).
pub fn displayed_profiles(group: &Group) -> Vec<i64> {
    crate::group_order::displayed_profiles(group)
}

/// `IsUnavailable` as 1.4.5 has it.
pub fn is_unavailable(latency: i64) -> bool {
    latency < 0 && latency != LATENCY_CONNECT_ONLY
}

/// `AutoSelectorResultValiditySecs`: a success counts for a day, a failure for an hour.
pub fn result_validity_secs(latency: i64) -> i64 {
    if is_unavailable(latency) {
        FAILURE_VALIDITY_SECS
    } else {
        SUCCESS_VALIDITY_SECS
    }
}

/// `hasFreshResult` (1.4.5: any non-zero latency is a result).
fn has_fresh_result(member: &Profile, now: i64) -> bool {
    if member.latency == 0 || member.latency_at <= 0 {
        return false;
    }
    now - member.latency_at <= result_validity_secs(member.latency)
}

fn effective_latency(member: &Profile, now: i64) -> i64 {
    if has_fresh_result(member, now) {
        member.latency
    } else {
        0
    }
}

fn over_cap(latency: i64, s: &AutoSelector) -> bool {
    latency > 0 && s.max_rtt_ms > 0 && latency >= s.max_rtt_ms
}

fn qualifying(latency: i64, s: &AutoSelector) -> bool {
    latency > 0 && !over_cap(latency, s)
}

/// Untested outranks over-cap and failed: it may still qualify.
fn latency_rank(latency: i64, s: &AutoSelector) -> u8 {
    if latency > 0 {
        if over_cap(latency, s) { 2 } else { 0 }
    } else if latency == 0 {
        1
    } else {
        3
    }
}

fn by_latency(l: i64, r: i64, s: &AutoSelector) -> std::cmp::Ordering {
    let (lr, rr) = (latency_rank(l, s), latency_rank(r, s));
    if lr != rr {
        return lr.cmp(&rr);
    }
    if l > 0 {
        return l.cmp(&r);
    }
    std::cmp::Ordering::Equal
}

fn sort_by_latency(ids: &mut [i64], latency: &HashMap<i64, i64>, s: &AutoSelector) {
    ids.sort_by(|a, b| {
        by_latency(
            latency.get(a).copied().unwrap_or(0),
            latency.get(b).copied().unwrap_or(0),
            s,
        )
    });
}

/// A case-insensitive regex the way `QRegularExpression` takes it; `None` when it does not compile.
fn regex(pattern: &str) -> Option<fancy_regex::Regex> {
    fancy_regex::RegexBuilder::new(pattern)
        .case_insensitive(true)
        .build()
        .ok()
}

struct TierFilter {
    gid: i64,
    /// `Some(None)`: a pattern that does not compile, which matches nothing.
    name: Option<Option<fancy_regex::Regex>>,
}

struct Filters {
    name: Option<fancy_regex::Regex>,
    countries: HashSet<String>,
    excluded: HashSet<String>,
    tiers: Vec<TierFilter>,
}

fn build_filters(s: &AutoSelector) -> Filters {
    let name = if s.name_filter.trim().is_empty() {
        None
    } else {
        regex(&s.name_filter)
    };
    let mut countries = HashSet::new();
    let mut excluded = HashSet::new();
    for item in s.country_filter.split(',').filter(|i| !i.is_empty()) {
        let mut code = item.trim();
        let exclude = code.starts_with('!');
        if exclude {
            code = code[1..].trim();
        }
        if code.is_empty() {
            continue;
        }
        let upper = code.to_uppercase();
        if exclude {
            excluded.insert(upper);
        } else {
            countries.insert(upper);
        }
    }
    let tiers = if s.prioritized() {
        s.tiers
            .iter()
            .map(|t| TierFilter {
                gid: t.gid,
                name: {
                    let pattern = t.name_filter.trim();
                    (!pattern.is_empty()).then(|| regex(pattern))
                },
            })
            .collect()
    } else {
        Vec::new()
    };
    Filters {
        name,
        countries,
        excluded,
        tiers,
    }
}

/// `DisplayName()`: the name, else the address.
pub fn display_name(o: &Outbound) -> String {
    if o.name().is_empty() {
        o.address()
    } else {
        o.name().to_owned()
    }
}

fn matches(re: &fancy_regex::Regex, text: &str) -> bool {
    re.is_match(text).unwrap_or(false)
}

fn member_tier_of(member: &Profile, f: &Filters) -> usize {
    let name = display_name(&member.outbound);
    for (i, tier) in f.tiers.iter().enumerate() {
        if tier.gid >= 0 && member.gid != tier.gid {
            continue;
        }
        match &tier.name {
            Some(None) => continue,
            Some(Some(re)) if !matches(re, &name) => continue,
            _ => {}
        }
        return i;
    }
    f.tiers.len()
}

fn eligibility(member: Option<&Profile>, f: &Filters) -> Option<Skip> {
    let Some(member) = member else {
        return Some(Skip::Missing);
    };
    let o = &member.outbound;
    let kind = member.profile_type.as_str();
    if kind == "chain" || kind == "autoselector" {
        return Some(Skip::MetaType);
    }
    if kind == "tailscale" {
        return Some(Skip::Tailscale);
    }
    if matches!(kind, "openvpn" | "openconnect") {
        return Some(Skip::ManagementEndpoint);
    }
    if kind == "extracore" {
        return Some(Skip::ExtraCore);
    }
    if kind == "custom" {
        // Only a sing-box full config is excluded; an Xray one gets its own instance.
        if !matches!(
            custom_subtype(o),
            "outbound" | "xrayoutbound" | "xrayfullconfig"
        ) {
            return Some(Skip::FullConfig);
        }
        let parsed = serde_json::from_str::<Value>(o.str("config"));
        if !matches!(parsed, Ok(Value::Object(ref obj)) if !obj.is_empty()) {
            return Some(Skip::Malformed);
        }
    }
    if let Some(re) = &f.name
        && !matches(re, &display_name(o))
    {
        return Some(Skip::NameFilter);
    }
    if !f.countries.is_empty() || !f.excluded.is_empty() {
        // Unknown country is skipped either way: an exclusion cannot vouch for a profile never IP-tested.
        let country = member.test_country.trim().to_uppercase();
        if country.is_empty()
            || f.excluded.contains(&country)
            || (!f.countries.is_empty() && !f.countries.contains(&country))
        {
            return Some(Skip::CountryFilter);
        }
    }
    None
}

/// `coreTransitions`: a chain may hand off sing-box <-> Xray at most twice.
fn core_transitions(hops: [Option<&Outbound>; 3]) -> usize {
    let mut transitions = 0;
    let mut in_xray = false;
    for hop in hops.into_iter().flatten() {
        let xray = is_xray(hop);
        if xray != in_xray {
            transitions += 1;
        }
        in_xray = xray;
    }
    transitions
}

/// `xrayFullConfigFitsChain`.
fn xray_full_config_fits(landing: Option<&Outbound>, front: Option<&Outbound>) -> bool {
    if front.is_some() {
        return false;
    }
    match landing {
        None => true,
        Some(l) => !is_xray(l) && !is_xray_full_config(l) && l.kind() != "extracore",
    }
}

/// Members as they load: their ids in group order and the latency each is ranked by.
struct Members {
    ids: Vec<i64>,
    latency: HashMap<i64, i64>,
}

fn eligible_members(
    selector_id: i64,
    s: &AutoSelector,
    src: &Source,
    mut plan: Option<&mut Plan>,
) -> Members {
    let mut members = Members {
        ids: Vec::new(),
        latency: HashMap::new(),
    };
    if s.gids.is_empty() {
        if let Some(p) = plan {
            p.error = "Auto selector tracks no group".into();
        }
        return members;
    }
    let mut groups = Vec::new();
    for gid in &s.gids {
        match (src.group)(*gid) {
            Some(g) => groups.push(g),
            None => {
                if let Some(p) = plan.as_deref_mut() {
                    p.missing_groups += 1;
                }
            }
        }
    }
    if groups.is_empty() {
        if let Some(p) = plan {
            p.error = "Auto selector points at a group that no longer exists".into();
        }
        return members;
    }
    let filters = build_filters(s);
    let mut skips: BTreeMap<Skip, usize> = BTreeMap::new();
    let mut seen = HashSet::new();
    for group in &groups {
        // Each member is wrapped in its own group's proxies, so the chain checks run per group.
        let proxy = |id: i64| {
            if id >= 0 {
                (src.profile)(id).map(|p| p.outbound)
            } else {
                None
            }
        };
        let landing = proxy(group.landing_proxy_id);
        let front = proxy(group.front_proxy_id);
        let ids: Vec<i64> = displayed_profiles(group)
            .into_iter()
            .filter(|id| *id != selector_id && seen.insert(*id))
            .collect();
        if let Some(p) = plan.as_deref_mut() {
            p.members_in_groups += ids.len();
        }
        for id in ids {
            let member = (src.profile)(id);
            if let Some(skip) = eligibility(member.as_ref(), &filters) {
                *skips.entry(skip).or_default() += 1;
                continue;
            }
            let Some(member) = member else { continue };
            if is_xray_full_config(&member.outbound) {
                if !xray_full_config_fits(landing.as_ref(), front.as_ref()) {
                    *skips.entry(Skip::XrayFullChained).or_default() += 1;
                    continue;
                }
            } else if core_transitions([landing.as_ref(), Some(&member.outbound), front.as_ref()])
                > 2
            {
                *skips.entry(Skip::CoreTransitions).or_default() += 1;
                continue;
            }
            if let Some(p) = plan.as_deref_mut()
                && s.prioritized()
            {
                p.tier_of.insert(id, member_tier_of(&member, &filters));
            }
            let latency = effective_latency(&member, src.now);
            members.ids.push(id);
            members.latency.insert(id, latency);
            if let Some(p) = plan.as_deref_mut()
                && latency > 0
            {
                p.ranked_by_test += 1;
            }
        }
    }
    if let Some(p) = plan {
        p.skipped = skips.into_iter().collect();
    }
    members
}

/// `orderMembers`: the persisted order first, newcomers by latency, then over-cap and failed members last.
fn order_members(members: &Members, persisted: &[i64], s: &AutoSelector) -> Vec<i64> {
    let eligible: HashSet<i64> = members.ids.iter().copied().collect();
    let mut ordered = Vec::with_capacity(members.ids.len());
    let mut placed = HashSet::new();
    for id in persisted {
        if eligible.contains(id) && placed.insert(*id) {
            ordered.push(*id);
        }
    }
    let mut newcomers: Vec<i64> = members
        .ids
        .iter()
        .copied()
        .filter(|id| !placed.contains(id))
        .collect();
    sort_by_latency(&mut newcomers, &members.latency, s);
    ordered.extend(newcomers);
    let demotion = |id: &i64| {
        let latency = members.latency.get(id).copied().unwrap_or(0);
        if latency < 0 {
            2
        } else if over_cap(latency, s) {
            1
        } else {
            0
        }
    };
    ordered.sort_by_key(demotion);
    ordered
}

/// `capByTier`: cuts a tier-sorted list to `limit`, each tier first getting a fair share.
fn cap_by_tier(
    ordered: &[i64],
    limit: usize,
    tier_of: &HashMap<i64, usize>,
    no_tier: usize,
) -> Vec<i64> {
    if ordered.len() <= limit {
        return ordered.to_vec();
    }
    let mut by_tier: Vec<Vec<i64>> = vec![Vec::new(); no_tier + 1];
    for id in ordered {
        by_tier[tier_of.get(id).copied().unwrap_or(no_tier)].push(*id);
    }
    let non_empty = by_tier.iter().filter(|m| !m.is_empty()).count().max(1);
    let reserve = (limit / (2 * non_empty)).max(1);
    let mut quota: Vec<usize> = by_tier.iter().map(|m| m.len().min(reserve)).collect();
    let mut given: usize = quota.iter().sum();
    if given > limit {
        // More tiers than slots: one each, in tier order.
        given = 0;
        for (i, members) in by_tier.iter().enumerate() {
            quota[i] = usize::from(!members.is_empty() && given < limit);
            given += quota[i];
        }
    }
    for (i, members) in by_tier.iter().enumerate() {
        if given >= limit {
            break;
        }
        let extra = (members.len() - quota[i]).min(limit - given);
        quota[i] += extra;
        given += extra;
    }
    by_tier
        .iter()
        .zip(&quota)
        .flat_map(|(m, q)| m[..*q].iter().copied())
        .collect()
}

/// A copy with `Normalize()` applied, or `None` when the profile is not an auto selector.
pub fn settings_of(profile: &Profile) -> Option<AutoSelector> {
    if profile.profile_type != "autoselector" {
        return None;
    }
    AutoSelector::parse(profile.outbound.json())
}

fn plan_selector(plan: &mut Plan, selector_id: i64, s: &AutoSelector, src: &Source) {
    let members = eligible_members(selector_id, s, src, Some(plan));
    if !plan.error.is_empty() {
        plan.latency = members.latency;
        return;
    }
    plan.eligible = members.ids.len();
    if members.ids.is_empty() {
        plan.error = "Auto selector has no usable members".into();
        return;
    }
    let mut ordered = order_members(&members, &s.pool, s);
    let no_tier = s.tiers.len();
    let limit = usize::try_from(s.build_limit).unwrap_or(1);
    plan.truncated = ordered.len() > POOL_CAP;
    if s.prioritized() {
        // The core reads this order as its ranking prior, and cap_by_tier keeps it.
        ordered.sort_by_key(|id| plan.tier_of.get(id).copied().unwrap_or(no_tier));
        plan.tier_eligible = vec![0; no_tier + 1];
        for id in &ordered {
            plan.tier_eligible[plan.tier_of.get(id).copied().unwrap_or(no_tier)] += 1;
        }
        ordered = cap_by_tier(&ordered, POOL_CAP, &plan.tier_of, no_tier);
        plan.pool = ordered.clone();
        plan.build = cap_by_tier(&ordered, limit, &plan.tier_of, no_tier);
        plan.tier_built = vec![0; no_tier + 1];
        for id in &plan.build {
            plan.tier_built[plan.tier_of.get(id).copied().unwrap_or(no_tier)] += 1;
        }
    } else {
        ordered.truncate(POOL_CAP);
        plan.pool = ordered.clone();
        plan.build = ordered[..ordered.len().min(limit)].to_vec();
    }
    if ordered.len() > limit {
        let unranked = plan
            .build
            .iter()
            .filter(|id| members.latency.get(id).copied().unwrap_or(0) == 0)
            .count();
        plan.needs_ranking = unranked > 0;
    }
    plan.latency = members.latency;
}

/// `PlanAutoSelector`.
pub fn plan(selector: &Profile, src: &Source) -> Plan {
    let mut plan = Plan::default();
    let Some(s) = settings_of(selector) else {
        plan.error = "Profile is not an auto selector, data is corrupted".into();
        return plan;
    };
    plan_selector(&mut plan, selector.id, &s, src);
    plan
}

/// `AutoSelectorRankingCandidates`.
pub fn ranking_candidates(selector: &Profile, src: &Source) -> Vec<i64> {
    settings_of(selector).map_or_else(Vec::new, |s| {
        eligible_members(selector.id, &s, src, None).ids
    })
}

/// `AutoSelectorUnmeasuredCandidates`: the members to measure (untested, or `stale`), and how many of the
/// others already count as working.
pub fn unmeasured_candidates(selector: &Profile, src: &Source, stale: &[i64]) -> (Vec<i64>, usize) {
    let Some(s) = settings_of(selector) else {
        return (Vec::new(), 0);
    };
    let candidates = eligible_members(selector.id, &s, src, None);
    let mut needed = Vec::new();
    let mut working = 0;
    for id in candidates.ids {
        if stale.contains(&id) {
            needed.push(id);
            continue;
        }
        let latency = candidates.latency.get(&id).copied().unwrap_or(0);
        if latency == 0 {
            needed.push(id);
        } else if qualifying(latency, &s) {
            working += 1;
        }
    }
    (needed, working)
}

/// `AutoSelectorMemberWorks`: a fresh success under the latency cap.
pub fn member_works(selector: &Profile, member: &Profile, now: i64) -> bool {
    settings_of(selector).is_some_and(|s| qualifying(effective_latency(member, now), &s))
}

/// `AutoSelectorStartQuorum`: working members a selector needs before it may start while it is ranked.
pub fn start_quorum(selector: &Profile) -> usize {
    settings_of(selector).map_or(0, |s| usize::try_from(s.active_size()).unwrap_or(0))
}

/// `AutoSelectorBuildChanged`: the build the plan takes now drops a member of `last_built` or adds a working one.
pub fn build_changed(selector: &Profile, src: &Source) -> bool {
    let Some(s) = settings_of(selector) else {
        return false;
    };
    let mut plan = Plan::default();
    plan_selector(&mut plan, selector.id, &s, src);
    if !plan.error.is_empty() {
        return false;
    }
    let next: HashSet<i64> = plan.build.iter().copied().collect();
    let built: HashSet<i64> = s.last_built.iter().copied().collect();
    if built.iter().any(|id| !next.contains(id)) {
        return true;
    }
    next.iter()
        .any(|id| !built.contains(id) && qualifying(plan.latency.get(id).copied().unwrap_or(0), &s))
}

/// `RerankAutoSelectorPool`: the pool ranked by the stored results, `untrusted` members as untested. The
/// caller stores it in `pool` with `pool_ranked_at`.
pub fn rerank_pool(selector: &Profile, src: &Source, untrusted: &[i64]) -> Option<Vec<i64>> {
    let s = settings_of(selector)?;
    let mut members = eligible_members(selector.id, &s, src, None);
    for id in untrusted {
        if let Some(l) = members.latency.get_mut(id) {
            *l = 0;
        }
    }
    let latency = members.latency.clone();
    sort_by_latency(&mut members.ids, &latency, &s);
    members.ids.truncate(POOL_CAP);
    Some(members.ids)
}

/// `DemoteAutoSelectorMembers`: the plan's pool with `members` moved behind the rest.
pub fn demoted_pool(plan: &Plan, members: &[i64]) -> Option<Vec<i64>> {
    if members.is_empty() || !plan.error.is_empty() {
        return None;
    }
    let (tail, mut pool): (Vec<i64>, Vec<i64>) =
        plan.pool.iter().partition(|id| members.contains(id));
    pool.extend(tail);
    Some(pool)
}

/// A chain profile's stored hop list.
fn chain_list(o: &Outbound) -> Vec<i64> {
    o.json()
        .get("list")
        .and_then(Value::as_array)
        .map(|l| l.iter().map(|v| to_int(Some(v), 0)).collect())
        .unwrap_or_default()
}

/// `RunningSelectorOf`: the profile itself, or the first auto selector hop of a chain.
pub fn running_selector_of(
    profile: &Profile,
    lookup: &dyn Fn(i64) -> Option<Profile>,
) -> Option<Profile> {
    if profile.profile_type == "autoselector" {
        return Some(profile.clone());
    }
    if profile.profile_type != "chain" {
        return None;
    }
    chain_list(&profile.outbound)
        .into_iter()
        .filter_map(lookup)
        .find(|hop| hop.profile_type == "autoselector")
}

/// `SelectorBehindHops`: a chain whose selector members dial through fixed hops.
pub fn selector_behind_hops(
    profile: &Profile,
    lookup: &dyn Fn(i64) -> Option<Profile>,
    group: &dyn Fn(i64) -> Option<Group>,
) -> bool {
    if profile.profile_type != "chain" {
        return false;
    }
    let Some(selector) = running_selector_of(profile, lookup) else {
        return false;
    };
    let list = chain_list(&profile.outbound);
    if list
        .iter()
        .position(|id| *id == selector.id)
        .is_some_and(|at| at > 0)
    {
        return true;
    }
    group(profile.gid).is_some_and(|g| g.front_proxy_id >= 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obj(v: Value) -> Obj {
        v.as_object().cloned().unwrap()
    }

    #[test]
    fn parse_normalizes_and_reads_the_single_gid_form() {
        let s = AutoSelector::parse(&obj(json!({
            "gid": 3, "build_limit": 900, "expected": 0, "interval_sec": 1, "tolerance_ms": 1,
            "max_rtt_ms": -5, "balance_mode": "x", "strategy": "y", "tiers": [{"gid": -7}]
        })))
        .unwrap();
        assert_eq!(s.gids, [3]);
        assert_eq!(
            (
                s.build_limit,
                s.expected,
                s.interval_sec,
                s.tolerance_ms,
                s.max_rtt_ms
            ),
            (500, 1, 10, 10, 0)
        );
        assert_eq!(
            (s.balance_mode.as_str(), s.strategy.as_str()),
            ("rotate", "latency")
        );
        assert_eq!(
            s.tiers,
            [Tier {
                gid: -1,
                name_filter: String::new()
            }]
        );
        assert!(AutoSelector::parse(&Obj::new()).is_none());
        // A value that is not a whole number reads as the default.
        let s =
            AutoSelector::parse(&obj(json!({"gids": [1, 1, -1, 2], "build_limit": 2.5}))).unwrap();
        assert_eq!((s.gids.as_slice(), s.build_limit), ([1, 2].as_slice(), 300));
        assert_eq!(s.export()["gid"], json!(1));
    }

    #[test]
    fn history_is_newest_first() {
        let mut s = AutoSelector::default();
        let names = HashMap::from([(1, "one".to_owned())]);
        s.record_history(&[1, 2], &names, 10);
        s.record_history(&[1], &names, 20);
        let e = s.history_entries();
        assert_eq!(e.iter().map(|e| e.id).collect::<Vec<_>>(), [1, 2]);
        assert_eq!((e[0].first_used, e[0].last_used, e[0].builds), (10, 20, 2));
    }

    #[test]
    fn tier_caps_keep_a_share_per_tier() {
        let tier_of = HashMap::from([(1, 0), (2, 0), (3, 0), (4, 1), (5, 2)]);
        assert_eq!(cap_by_tier(&[1, 2, 3, 4, 5], 3, &tier_of, 2), [1, 4, 5]);
        assert_eq!(cap_by_tier(&[1, 2, 3, 4, 5], 4, &tier_of, 2), [1, 2, 4, 5]);
        assert_eq!(cap_by_tier(&[1, 2, 3, 4, 5], 2, &tier_of, 2), [1, 4]);
    }

    #[test]
    fn displayed_profiles_put_pins_first() {
        let g = Group {
            profile_order: vec![1, 2, 3],
            pinned: vec![3, 9],
            custom_order: vec![2],
            ..Group::default()
        };
        assert_eq!(displayed_profiles(&g), [3, 2, 1]);
        let sorted = Group {
            sort_method: 3,
            ..g
        };
        assert_eq!(displayed_profiles(&sorted), [3, 1, 2]);
    }
}
