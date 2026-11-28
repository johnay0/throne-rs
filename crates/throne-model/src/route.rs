//! Routing profiles (`include/database/entities/RouteProfile.h`).
//!
//! Status: the profile row and its DNS override are ported; rule contents are loaded only far
//! enough to know whether any rule is active. Rule → sing-box JSON is the next step.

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

/// A row of `route_profiles` plus a summary of its rules.
#[derive(Debug, Clone, PartialEq)]
pub struct RouteProfile {
    pub id: i64,
    pub name: String,
    pub default_outbound_id: i64,
    pub is_raw: bool,
    pub raw_route: String,
    pub prevent_modifications: bool,
    pub endpoint_profile_ids: Vec<i64>,
    /// `ActiveDns()`: the profile's own DNS when `custom_dns` is set and `dns_json` parses.
    pub dns: Option<RouteDns>,
    /// Rules that are not disabled; the generator cannot build them yet.
    pub active_rule_count: usize,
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
            dns: None,
            active_rule_count: 0,
        }
    }
}
