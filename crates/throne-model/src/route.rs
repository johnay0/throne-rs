//! Routing profiles and rules (`include/database/entities/{RouteProfile,RouteRule}.h`).

use serde_json::{Map, Value};

/// Special outbound ids (`enum outboundID`).
pub const PROXY_ID: i64 = -1;
pub const DIRECT_ID: i64 = -2;
pub const BLOCK_ID: i64 = -3;
pub const WARP_BYPASS_ID: i64 = -5;

/// `outboundIDToString`.
pub fn outbound_id_to_string(id: i64) -> &'static str {
    match id {
        PROXY_ID => "proxy",
        DIRECT_ID => "direct",
        BLOCK_ID => "block",
        WARP_BYPASS_ID => "warp-bypass",
        _ => "unknown",
    }
}

/// The DNS settings a routing profile can take over (`RouteDns`).
#[derive(Debug, Clone, PartialEq)]
pub struct RouteDns {
    pub remote_dns: String,
    pub remote_dns_disable_ipv6: bool,
    pub direct_dns: String,
    pub direct_dns_disable_ipv6: bool,
    pub dns_final_out: String,
    pub enable_dns_routing: bool,
    pub fake_dns: bool,
    pub fakeip_disable_ipv6: bool,
}

impl Default for RouteDns {
    fn default() -> Self {
        Self {
            remote_dns: "https://8.8.8.8/dns-query".into(),
            remote_dns_disable_ipv6: false,
            direct_dns: "localhost".into(),
            direct_dns_disable_ipv6: false,
            dns_final_out: "remote".into(),
            enable_dns_routing: true,
            fake_dns: false,
            fakeip_disable_ipv6: false,
        }
    }
}

impl RouteDns {
    /// `RouteDns::Global`.
    pub fn global(s: &crate::Settings) -> Self {
        Self {
            remote_dns: s.remote_dns.clone(),
            remote_dns_disable_ipv6: s.remote_dns_disable_ipv6,
            direct_dns: s.direct_dns.clone(),
            direct_dns_disable_ipv6: s.direct_dns_disable_ipv6,
            dns_final_out: s.dns_final_out.clone(),
            enable_dns_routing: s.enable_dns_routing,
            fake_dns: s.fake_dns,
            fakeip_disable_ipv6: s.fakeip_disable_ipv6,
        }
    }

    /// `RouteDns::FromJson`: absent or mistyped keys keep their defaults.
    pub fn from_json(obj: &Map<String, Value>) -> Self {
        let d = Self::default();
        let s = |k: &str, def: &str| obj.get(k).and_then(Value::as_str).unwrap_or(def).to_owned();
        let b = |k: &str, def: bool| obj.get(k).and_then(Value::as_bool).unwrap_or(def);
        Self {
            remote_dns: s("remote_dns", &d.remote_dns).trim().to_owned(),
            remote_dns_disable_ipv6: b("remote_dns_disable_ipv6", d.remote_dns_disable_ipv6),
            direct_dns: s("direct_dns", &d.direct_dns).trim().to_owned(),
            direct_dns_disable_ipv6: b("direct_dns_disable_ipv6", d.direct_dns_disable_ipv6),
            dns_final_out: s("dns_final_out", &d.dns_final_out),
            enable_dns_routing: b("enable_dns_routing", d.enable_dns_routing),
            fake_dns: b("fake_dns", d.fake_dns),
            fakeip_disable_ipv6: b("fakeip_disable_ipv6", d.fakeip_disable_ipv6),
        }
    }
}

/// `RouteRule::type`; persisted as the raw int, so values only ever get appended.
pub mod rule_type {
    pub const CUSTOM: i64 = 0;
    pub const SIMPLE_ADDRESS_PROXY: i64 = 1;
    pub const SIMPLE_ADDRESS_BYPASS: i64 = 2;
    pub const SIMPLE_ADDRESS_BLOCK: i64 = 3;
    pub const SIMPLE_ADDRESS_WARP_BYPASS: i64 = 10;
    pub const ENDPOINT_PREFERRED_BY: i64 = 13;

    pub fn is_simple_address(t: i64) -> bool {
        matches!(
            t,
            SIMPLE_ADDRESS_PROXY
                | SIMPLE_ADDRESS_BYPASS
                | SIMPLE_ADDRESS_BLOCK
                | SIMPLE_ADDRESS_WARP_BYPASS
        )
    }
}

/// One routing rule (`RouteRule`), every persisted field.
#[derive(Debug, Clone, PartialEq)]
pub struct RouteRule {
    pub name: String,
    pub kind: i64,
    pub disabled: bool,
    pub outbound_id: i64,
    pub action: String,
    pub sniffers: Vec<String>,
    pub ip_version: String,
    pub network: String,
    pub protocol: String,
    pub inbound: Vec<String>,
    pub domain: Vec<String>,
    pub domain_suffix: Vec<String>,
    pub domain_keyword: Vec<String>,
    pub domain_regex: Vec<String>,
    pub source_ip_cidr: Vec<String>,
    pub source_ip_is_private: bool,
    pub ip_cidr: Vec<String>,
    pub ip_is_private: bool,
    pub source_port: Vec<String>,
    pub source_port_range: Vec<String>,
    pub port: Vec<String>,
    pub port_range: Vec<String>,
    pub process_name: Vec<String>,
    pub process_path: Vec<String>,
    pub process_path_regex: Vec<String>,
    pub package_name: Vec<String>,
    pub wifi_ssid: Vec<String>,
    pub wifi_bssid: Vec<String>,
    pub rule_set: Vec<String>,
    pub invert: bool,
    pub override_address: String,
    pub override_port: String,
    pub tls_fragment: bool,
    pub tls_fragment_fallback_delay: String,
    pub tls_record_fragment: bool,
    pub tls_spoof: String,
    pub tls_spoof_method: String,
    pub reject_method: String,
    pub no_drop: bool,
    pub sniff_override_dest: bool,
    pub strategy: String,
}

impl Default for RouteRule {
    fn default() -> Self {
        Self {
            name: String::new(),
            kind: rule_type::CUSTOM,
            disabled: false,
            outbound_id: DIRECT_ID,
            action: "route".into(),
            sniffers: Vec::new(),
            ip_version: String::new(),
            network: String::new(),
            protocol: String::new(),
            inbound: Vec::new(),
            domain: Vec::new(),
            domain_suffix: Vec::new(),
            domain_keyword: Vec::new(),
            domain_regex: Vec::new(),
            source_ip_cidr: Vec::new(),
            source_ip_is_private: false,
            ip_cidr: Vec::new(),
            ip_is_private: false,
            source_port: Vec::new(),
            source_port_range: Vec::new(),
            port: Vec::new(),
            port_range: Vec::new(),
            process_name: Vec::new(),
            process_path: Vec::new(),
            process_path_regex: Vec::new(),
            package_name: Vec::new(),
            wifi_ssid: Vec::new(),
            wifi_bssid: Vec::new(),
            rule_set: Vec::new(),
            invert: false,
            override_address: String::new(),
            override_port: String::new(),
            tls_fragment: false,
            tls_fragment_fallback_delay: String::new(),
            tls_record_fragment: false,
            tls_spoof: String::new(),
            tls_spoof_method: String::new(),
            reject_method: String::new(),
            no_drop: false,
            sniff_override_dest: false,
            strategy: String::new(),
        }
    }
}

/// How a rule attribute is held.
#[derive(Clone, Copy)]
pub enum AttrValue {
    Text(fn(&RouteRule) -> &String, fn(&mut RouteRule) -> &mut String),
    List(
        fn(&RouteRule) -> &Vec<String>,
        fn(&mut RouteRule) -> &mut Vec<String>,
    ),
    Flag(fn(&RouteRule) -> &bool, fn(&mut RouteRule) -> &mut bool),
}

/// How `get_rule_json` writes a set value (`RouteRuleAttribute::Json`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum AttrJson {
    Plain,
    Number,
    PositiveNumber,
    Numbers,
    RuleSets,
    /// Written by hand (reject method, no_drop).
    ByHand,
}

/// One row of `RouteRule::attribute_table()` that maps to a member and a column.
pub struct Attr {
    pub name: &'static str,
    pub column: &'static str,
    pub value: AttrValue,
    pub json: AttrJson,
    /// Actions it is emitted for; empty = every action.
    pub scope: &'static [&'static str],
    /// Emitted only alongside this key.
    pub needs: &'static str,
}

const ROUTE_LIKE: &[&str] = &["route", "route-options", "bypass"];

macro_rules! attr {
    ($name:literal, $col:literal, Text $f:ident, $json:ident, $scope:expr, $needs:literal) => {
        Attr {
            name: $name,
            column: $col,
            value: AttrValue::Text(|r| &r.$f, |r| &mut r.$f),
            json: AttrJson::$json,
            scope: $scope,
            needs: $needs,
        }
    };
    ($name:literal, $col:literal, List $f:ident, $json:ident, $scope:expr, $needs:literal) => {
        Attr {
            name: $name,
            column: $col,
            value: AttrValue::List(|r| &r.$f, |r| &mut r.$f),
            json: AttrJson::$json,
            scope: $scope,
            needs: $needs,
        }
    };
    ($name:literal, $col:literal, Flag $f:ident, $json:ident, $scope:expr, $needs:literal) => {
        Attr {
            name: $name,
            column: $col,
            value: AttrValue::Flag(|r| &r.$f, |r| &mut r.$f),
            json: AttrJson::$json,
            scope: $scope,
            needs: $needs,
        }
    };
}

/// The persisted attributes in `attribute_table()` order, which is also the column order `ruleFromRow` reads.
pub static ATTRIBUTES: &[Attr] = &[
    attr!("ip_version", "ip_version", Text ip_version, Number, &[], ""),
    attr!("network", "network", Text network, Plain, &[], ""),
    attr!("protocol", "protocol", Text protocol, Plain, &[], ""),
    attr!("inbound", "inbound_json", List inbound, Plain, &[], ""),
    attr!("domain", "domain_json", List domain, Plain, &[], ""),
    attr!("domain_suffix", "domain_suffix_json", List domain_suffix, Plain, &[], ""),
    attr!("domain_keyword", "domain_keyword_json", List domain_keyword, Plain, &[], ""),
    attr!("domain_regex", "domain_regex_json", List domain_regex, Plain, &[], ""),
    attr!("source_ip_cidr", "source_ip_cidr_json", List source_ip_cidr, Plain, &[], ""),
    attr!("source_ip_is_private", "source_ip_is_private", Flag source_ip_is_private, Plain, &[], ""),
    attr!("ip_cidr", "ip_cidr_json", List ip_cidr, Plain, &[], ""),
    attr!("ip_is_private", "ip_is_private", Flag ip_is_private, Plain, &[], ""),
    attr!("source_port", "source_port_json", List source_port, Numbers, &[], ""),
    attr!("source_port_range", "source_port_range_json", List source_port_range, Plain, &[], ""),
    attr!("port", "port_json", List port, Numbers, &[], ""),
    attr!("port_range", "port_range_json", List port_range, Plain, &[], ""),
    attr!("process_name", "process_name_json", List process_name, Plain, &[], ""),
    attr!("process_path", "process_path_json", List process_path, Plain, &[], ""),
    attr!("process_path_regex", "process_path_regex_json", List process_path_regex, Plain, &[], ""),
    attr!("package_name", "package_name_json", List package_name, Plain, &[], ""),
    attr!("wifi_ssid", "wifi_ssid_json", List wifi_ssid, Plain, &[], ""),
    attr!("wifi_bssid", "wifi_bssid_json", List wifi_bssid, Plain, &[], ""),
    attr!("rule_set", "rule_set_json", List rule_set, RuleSets, &[], ""),
    attr!("invert", "invert", Flag invert, Plain, &[], ""),
    attr!("override_address", "override_address", Text override_address, Plain, ROUTE_LIKE, ""),
    attr!("override_port", "override_port", Text override_port, PositiveNumber, ROUTE_LIKE, ""),
    attr!("tls_fragment", "tls_fragment", Flag tls_fragment, Plain, ROUTE_LIKE, ""),
    attr!("tls_fragment_fallback_delay", "tls_fragment_fallback_delay", Text tls_fragment_fallback_delay, Plain, ROUTE_LIKE, "tls_fragment"),
    attr!("tls_record_fragment", "tls_record_fragment", Flag tls_record_fragment, Plain, ROUTE_LIKE, ""),
    attr!("tls_spoof", "tls_spoof", Text tls_spoof, Plain, ROUTE_LIKE, ""),
    attr!("tls_spoof_method", "tls_spoof_method", Text tls_spoof_method, Plain, ROUTE_LIKE, "tls_spoof"),
    attr!("method", "reject_method", Text reject_method, ByHand, &["reject"], ""),
    attr!("no_drop", "no_drop", Flag no_drop, ByHand, &["reject"], ""),
    attr!("override_destination", "sniff_override_dest", Flag sniff_override_dest, Plain, &["sniff"], ""),
    attr!("strategy", "strategy", Text strategy, Plain, &["resolve"], ""),
];

impl RouteRule {
    /// `effective_action`: a route rule to block or dns_out is a reject or hijack-dns rule.
    pub fn effective_action(&self) -> &str {
        if self.action == "route" {
            if self.outbound_id == BLOCK_ID {
                return "reject";
            }
            if self.outbound_id == -4 {
                return "hijack-dns";
            }
        }
        &self.action
    }

    /// `isEmpty` for a simple (non-custom) rule; custom rules are never skipped as empty.
    pub fn simple_is_empty(&self) -> bool {
        if self.kind == rule_type::ENDPOINT_PREFERRED_BY {
            return false;
        }
        if rule_type::is_simple_address(self.kind) {
            self.domain.is_empty()
                && self.domain_suffix.is_empty()
                && self.domain_keyword.is_empty()
                && self.domain_regex.is_empty()
                && self.rule_set.is_empty()
                && self.ip_cidr.is_empty()
        } else {
            self.process_name.is_empty() && self.process_path.is_empty()
        }
    }
}

/// A row of `route_profiles` with its rules in order.
#[derive(Debug, Clone, PartialEq)]
pub struct RouteProfile {
    pub id: i64,
    pub name: String,
    pub default_outbound_id: i64,
    pub is_raw: bool,
    pub raw_route: String,
    pub prevent_modifications: bool,
    pub endpoint_profile_ids: Vec<i64>,
    /// Chain endpoints whose inner OpenVPN/OpenConnect hops are opened up to routing as well.
    pub inner_hop_endpoint_ids: Vec<i64>,
    /// `ActiveDns()`: the profile's own DNS when `custom_dns` is set and `dns_json` parses.
    pub dns: Option<RouteDns>,
    pub rules: Vec<RouteRule>,
}

impl RouteProfile {
    /// `RouteProfile::GetDefaultChain`.
    pub fn default_chain() -> Self {
        Self {
            id: -1,
            name: "Default".into(),
            default_outbound_id: PROXY_ID,
            is_raw: false,
            raw_route: String::new(),
            prevent_modifications: false,
            endpoint_profile_ids: Vec::new(),
            inner_hop_endpoint_ids: Vec::new(),
            dns: None,
            rules: Vec::new(),
        }
    }

    /// `QString2QJsonObject(rawRoute)`: the raw route, empty when it is not a JSON object.
    pub fn raw_route_object(&self) -> Map<String, Value> {
        match serde_json::from_str::<Value>(&self.raw_route) {
            Ok(Value::Object(o)) => o,
            _ => Map::new(),
        }
    }

    fn live_rules(&self) -> impl Iterator<Item = &RouteRule> {
        self.rules.iter().filter(|r| !r.disabled)
    }

    /// `get_used_outbounds`: a raw profile's numeric `outbound`/`final` ids, first seen first (their servers get
    /// built and their domains added to direct DNS); otherwise one entry per route/bypass rule, duplicates kept.
    pub fn used_outbounds(&self) -> Vec<i64> {
        if self.is_raw {
            return crate::route_share::collect_raw_outbound_ids(&Value::Object(
                self.raw_route_object(),
            ));
        }
        self.live_rules()
            .filter(|r| {
                r.kind != rule_type::ENDPOINT_PREFERRED_BY
                    && matches!(r.effective_action(), "route" | "bypass")
            })
            .map(|r| r.outbound_id)
            .collect()
    }

    /// `get_used_rule_sets`.
    pub fn used_rule_sets(&self) -> Vec<String> {
        self.live_rules()
            .flat_map(|r| r.rule_set.iter().cloned())
            .collect()
    }

    /// `get_direct_sites` / `get_proxy_sites`: `ruleset:`/`domain:`/… selectors of route rules to that outbound.
    pub fn sites(&self, outbound_id: i64) -> Vec<String> {
        let mut res = Vec::new();
        for r in self
            .live_rules()
            .filter(|r| r.outbound_id == outbound_id && r.action == "route")
        {
            res.extend(
                r.rule_set
                    .iter()
                    .filter(|s| s.starts_with("geosite-"))
                    .map(|s| format!("ruleset:{s}")),
            );
            res.extend(r.domain.iter().map(|d| format!("domain:{d}")));
            res.extend(r.domain_suffix.iter().map(|d| format!("suffix:{d}")));
            res.extend(r.domain_keyword.iter().map(|d| format!("keyword:{d}")));
            res.extend(r.domain_regex.iter().map(|d| format!("regex:{d}")));
        }
        res
    }

    /// `get_direct_ips`.
    pub fn direct_ips(&self) -> Vec<String> {
        let mut res = Vec::new();
        for r in self
            .live_rules()
            .filter(|r| r.outbound_id == DIRECT_ID && r.action == "route")
        {
            res.extend(
                r.rule_set
                    .iter()
                    .filter(|s| s.starts_with("geoip-"))
                    .map(|s| format!("ruleset:{s}")),
            );
            res.extend(r.ip_cidr.iter().map(|c| format!("ip:{c}")));
        }
        res
    }

    /// `get_hijacked_ips`: CIDRs pulled away from a direct exit.
    pub fn hijacked_ips(&self, private_ranges: &[String]) -> Vec<String> {
        let mut res = Vec::new();
        for r in self.live_rules() {
            if r.action == "route" && r.outbound_id == DIRECT_ID {
                continue;
            }
            if r.action != "route" && r.action != "reject" {
                continue;
            }
            if r.ip_is_private {
                res.extend(private_ranges.iter().cloned());
            }
            res.extend(r.ip_cidr.iter().cloned());
        }
        res
    }
}

/// `RouteRuleOriginKind`: what put a rule into the built `route.rules`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleOriginKind {
    ProfileRule,
    RawRule,
    XrayBridge,
    ExtraCore,
    SystemDns,
    Sniff,
    Resolve,
    DnsHijack,
    DnsInboundReject,
    AdBlock,
    EndpointGate,
    L3Bridge,
    TunnelGate,
    BlockFinal,
}

/// `RouteRuleOrigin`: `profile_rule` indexes the routing profile's rules (-1 for none); `name` is the
/// rule's name, or the outbound tag a gate concerns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleOrigin {
    pub kind: RuleOriginKind,
    pub profile_rule: i64,
    pub name: String,
}

impl RuleOrigin {
    pub fn new(kind: RuleOriginKind, name: &str) -> Self {
        Self {
            kind,
            profile_rule: -1,
            name: name.to_owned(),
        }
    }
}
