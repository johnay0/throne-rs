//! Multi-hop outbounds (`src/configs/generate_chain.cpp`): chain profiles, group front/landing
//! proxies, and the hops a routing rule's profile expands to.

use serde_json::{Map, Value};
use throne_model::{Group, Outbound};

use throne_model::Settings;

use crate::{BuildError, SUPPORTED_TYPES, beans};

/// What the chain builder needs to know about the profile being built.
pub(crate) struct ChainEnv<'a> {
    pub lookup: &'a dyn Fn(i64) -> Option<(Outbound, Group)>,
    /// Every group, by id (`GetAllGroupIds`), for naming the setting behind a deleted hop.
    pub groups: &'a [Group],
    /// The started profile's name, type, chain list and group.
    pub ent_id: i64,
    pub ent_name: &'a str,
    pub ent: &'a Outbound,
    pub ent_gid: i64,
}

impl ChainEnv<'_> {
    /// `getProfile`: the started profile is known even when it is not saved (a link built for a smoke test).
    /// An OpenVPN/OpenConnect bean carries its id to the build, which finds its in-memory credentials by it.
    pub(crate) fn profile(&self, id: i64) -> Option<Outbound> {
        let o = if id == self.ent_id {
            self.ent.clone()
        } else {
            (self.lookup)(id).map(|(o, _)| o)?
        };
        Some(with_profile_id(o, id))
    }
}

/// `outbound->profile_id` of a VPN endpoint bean (see [`throne_model::vpn_auth::PROFILE_ID_KEY`]).
pub(crate) fn with_profile_id(o: Outbound, id: i64) -> Outbound {
    if id < 0 || !matches!(o.kind(), "openvpn" | "openconnect") {
        return o;
    }
    let mut json = o.json().clone();
    json.insert(throne_model::vpn_auth::PROFILE_ID_KEY.into(), id.into());
    Outbound::from_json(json)
}

/// The profile id [`with_profile_id`] attached, -1 without one.
pub(crate) fn profile_id_of(o: &Outbound) -> i64 {
    o.json()
        .get(throne_model::vpn_auth::PROFILE_ID_KEY)
        .and_then(Value::as_i64)
        .unwrap_or(-1)
}

/// A chain profile's stored hop list, entry hop first (`chain::list`).
pub fn chain_list(chain: &Outbound) -> Vec<i64> {
    chain
        .json()
        .get("list")
        .and_then(Value::as_array)
        .map(|l| l.iter().filter_map(Value::as_i64).collect())
        .unwrap_or_default()
}

/// `missingHopError`: names the setting that still points at a deleted profile.
pub(crate) fn missing_hop_error(env: &ChainEnv, id: i64) -> BuildError {
    if env.ent.kind() == "chain" && chain_list(env.ent).contains(&id) {
        return BuildError::Refused(format!(
            "Chain \"{}\" has a hop (profile id {id}) that no longer exists, edit the chain to remove it",
            env.ent_name
        ));
    }
    let ordered = std::iter::once(env.ent_gid).chain(env.groups.iter().map(|g| g.id));
    for gid in ordered {
        let Some(group) = env.groups.iter().find(|g| g.id == gid) else {
            continue;
        };
        if group.front_proxy_id == id {
            return BuildError::Refused(format!(
                "Group \"{}\" has a front proxy that has been deleted.",
                group.name
            ));
        }
        if group.landing_proxy_id == id {
            return BuildError::Refused(format!(
                "Group \"{}\" has a landing proxy that has been deleted.",
                group.name
            ));
        }
    }
    BuildError::Refused("A proxy in the chain can no longer be found.".into())
}

/// `warpProfileID`: the WARP exit in a hop list.
pub const WARP_PROFILE_ID: i64 = -2408;

/// A resolved hop: a profile's bean, the WARP exit built from settings, a profile Xray runs, or a custom
/// Xray full config (its own Xray, reached through a socks bridge).
pub(crate) enum Hop {
    Profile(Outbound),
    Warp(Map<String, Value>),
    Xray(Outbound),
    XrayFull(Outbound),
}

impl Hop {
    fn kind(&self) -> &str {
        match self {
            Hop::Profile(o) => o.kind(),
            Hop::Warp(_) => "wireguard",
            Hop::Xray(_) => "xrayvless",
            Hop::XrayFull(_) => "custom",
        }
    }
}

/// `entIDListtoEntList` for sing-box hops.
pub(crate) fn resolve_hops(
    env: &ChainEnv,
    ids: &[i64],
    settings: &Settings,
) -> Result<Vec<Hop>, BuildError> {
    let mut hops = Vec::with_capacity(ids.len());
    for &id in ids {
        if id == WARP_PROFILE_ID {
            if !beans::warp_configured(settings) {
                return Err(BuildError::Refused(
                    "WARP is enabled but its config has not been generated. Please generate the WARP config first in Routing Settings.".into(),
                ));
            }
            hops.push(Hop::Warp(beans::warp_exit(settings)?));
            continue;
        }
        let hop = env.profile(id).ok_or_else(|| missing_hop_error(env, id))?;
        if crate::xray::runs_on_xray(&hop) {
            hops.push(Hop::Xray(hop));
            continue;
        }
        if crate::xray::is_full_config(&hop) {
            hops.push(Hop::XrayFull(hop));
            continue;
        }
        match hop.kind() {
            "chain" => return Err(BuildError::Refused("Chain in Chain is not allowed".into())),
            // A selector resolves to a different member over time; a chain hop has to stay put.
            "autoselector" => {
                return Err(BuildError::Refused(
                    "An auto selector cannot be used as a hop; it is not a fixed server".into(),
                ));
            }
            k if !SUPPORTED_TYPES.contains(&k) => {
                return Err(crate::unported_type(k));
            }
            _ => {}
        }
        hops.push(Hop::Profile(hop));
    }
    Ok(hops)
}

/// `resolvesHostnamesViaDnsRules`: endpoints and SOCKS4 take the server hostname unresolved.
pub(crate) fn resolves_via_dns(hop: &Hop) -> bool {
    match hop {
        Hop::Warp(_) => true,
        Hop::Profile(o) => {
            beans::outbound_is_endpoint(o)
                || (o.kind() == "socks" && socks_version(o).as_deref() == Some("4"))
        }
        Hop::Xray(_) | Hop::XrayFull(_) => false,
    }
}

/// `parseSocksVersion`: "4", "4a", or SOCKS5 (`None`) for anything else.
pub(crate) fn socks_version(hop: &Outbound) -> Option<String> {
    let raw = match hop.json().get("version")? {
        Value::String(s) => s.trim().to_lowercase(),
        Value::Number(n) => n.to_string(),
        _ => return None,
    };
    matches!(raw.as_str(), "4" | "4a").then_some(raw)
}

/// One built hop and whether sing-box takes it as an endpoint.
pub(crate) struct BuiltHop {
    pub object: Map<String, Value>,
    pub endpoint: bool,
    /// An OpenVPN/OpenConnect hop rules can name (`vpnEndpointTags`, `vpnStrictTag`, `vpnGateTags`).
    pub vpn: Option<VpnHop>,
    /// The ECH list the core fetches over DNS for this hop (`HopNeeds::echQueryNames`, `echResolvers`).
    pub ech: Option<beans::EchNeed>,
}

/// What `buildSingboxChain` records about an addressable VPN endpoint hop.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct VpnHop {
    pub tag: String,
    /// The profile type, which names the DNS server type as well.
    pub kind: String,
    pub tunnel_dns: String,
    /// `only_advertised_routes`: unmatched traffic must not leak through the tunnel.
    pub gated: bool,
    /// The profile behind the tag (`vpnEndpointProfiles`), -1 when unknown.
    pub profile_id: i64,
}

/// The VPN needs of every chain (`HopNeeds::vpnEndpointTags`, `vpnStrictTag`, `vpnGateTags`).
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct VpnNeeds {
    /// Tag → type; sorted by tag as Qt's `QMap` iterates.
    pub endpoint_tags: std::collections::BTreeMap<String, String>,
    pub strict_tag: String,
    pub gate_tags: Vec<String>,
    /// The routing profile's endpoint tags (`vpnAuxTags`), in the order of its endpoint rules.
    pub aux_tags: Vec<String>,
}

impl VpnNeeds {
    /// `HopNeeds::merge` of one hop, in build order.
    pub(crate) fn add(&mut self, hop: &VpnHop) {
        if hop.tunnel_dns != throne_model::vpn::TUNNEL_DNS_NONE {
            self.endpoint_tags.insert(hop.tag.clone(), hop.kind.clone());
        }
        // Only the main profile owns the remote queries.
        if hop.tunnel_dns == throne_model::vpn::TUNNEL_DNS_STRICT
            && (hop.tag == crate::tags::PROXY || hop.tag == crate::tags::WARP_BYPASS)
        {
            self.strict_tag = hop.tag.clone();
        }
        if hop.gated {
            self.gate_tags.push(hop.tag.clone());
        }
    }
}

/// The VPN facts of a hop that rules can name: the head hop, or the profile behind the WARP exit.
fn vpn_hop(hop: &Hop, tag: &str) -> Option<VpnHop> {
    let Hop::Profile(o) = hop else {
        return None;
    };
    let (tunnel_dns, only_advertised) = match o.kind() {
        "openvpn" => {
            let p = throne_model::vpn::OpenVpn::from_json(o.json(), false)?;
            (p.tunnel_dns, p.only_advertised_routes)
        }
        "openconnect" => {
            let p = throne_model::vpn::OpenConnect::from_json(o.json(), false)?;
            (p.tunnel_dns, p.only_advertised_routes)
        }
        _ => return None,
    };
    Some(VpnHop {
        tag: tag.to_owned(),
        kind: o.kind().to_owned(),
        tunnel_dns,
        gated: only_advertised,
        profile_id: profile_id_of(o),
    })
}

/// `buildSingboxChain`: hop 0 is the exit; each hop detours through the next when linked. With the
/// WARP exit in front (`warpWrap`), hop 0 is WARP under "proxy" and hop 1 the profile under "warp-bypass".
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_sing_chain(
    hops: &[Hop],
    prefix: &str,
    include_proxy: bool,
    link: bool,
    start_suffix: usize,
    warp_wrap: bool,
    direct_resolver: &Value,
    settings: &Settings,
) -> Result<Vec<BuiltHop>, BuildError> {
    build_sing_chain_tail(
        hops,
        prefix,
        include_proxy,
        link,
        start_suffix,
        warp_wrap,
        None,
        direct_resolver,
        settings,
    )
}

/// [`build_sing_chain`] whose last hop detours into `tail` (an outbound built outside the chain), the flag
/// saying whether that outbound's head looks hostnames up via DNS rules.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_sing_chain_tail(
    hops: &[Hop],
    prefix: &str,
    include_proxy: bool,
    link: bool,
    start_suffix: usize,
    warp_wrap: bool,
    tail: Option<(&str, bool)>,
    direct_resolver: &Value,
    settings: &Settings,
) -> Result<Vec<BuiltHop>, BuildError> {
    let hop_tag = |i: usize| format!("{prefix}-{i}");
    let mut out = Vec::with_capacity(hops.len());
    for (idx, hop) in hops.iter().enumerate() {
        let mut tag = if include_proxy && idx == 0 {
            crate::tags::PROXY.to_owned()
        } else {
            hop_tag(start_suffix + idx)
        };
        if warp_wrap && idx == 1 {
            tag = crate::tags::WARP_BYPASS.to_owned();
        }
        let next_tag = (idx + 1 < hops.len()).then(|| hop_tag(start_suffix + idx + 1));
        // Only the head hop (and the exit's wrapped outbound) gets a tag rules can name.
        let addressable = idx == 0 || (warp_wrap && idx == 1);
        let vpn = if addressable {
            vpn_hop(hop, &tag)
        } else {
            None
        };
        let mut object = match hop {
            Hop::Profile(o) => beans::build(o, settings)?,
            Hop::Warp(built) => built.clone(),
            // crate::xray::build_outbound_chain hands Xray hops to Xray and bridges full configs, never here.
            Hop::Xray(_) | Hop::XrayFull(_) => {
                return Err(BuildError::NotPorted(
                    "an Xray hop in a sing-box chain".into(),
                ));
            }
        };
        object.insert("tag".into(), tag.into());
        // Realm reads its STUN resolver off this key only.
        if let Hop::Profile(o) = hop
            && beans::realm_active(o)
        {
            object.insert(
                "domain_resolver".into(),
                serde_json::json!({"server": crate::tags::DNS_DIRECT}),
            );
        }
        let tail = tail.filter(|_| next_tag.is_none());
        if let Some(next) = next_tag.as_ref().filter(|_| link) {
            object.insert("detour".into(), next.clone().into());
        }
        if let Some((detour, _)) = tail {
            object.insert("detour".into(), detour.into());
        }
        if warp_wrap && idx == 0 {
            object.insert("detour".into(), crate::tags::WARP_BYPASS.into());
        }
        let endpoint = match hop {
            Hop::Profile(o) => beans::outbound_is_endpoint(o),
            other => beans::is_endpoint(other.kind()),
        };
        // A detour gets the server hostname unresolved; endpoints look it up via DNS rules, which end at
        // dns-remote over the proxy.
        let detour_resolves_via_dns = match tail {
            Some((_, resolves)) => resolves,
            None => next_tag.is_some() && link && resolves_via_dns(&hops[idx + 1]),
        };
        if detour_resolves_via_dns && !endpoint && !object.contains_key("domain_resolver") {
            object.insert("domain_resolver".into(), direct_resolver.clone());
        }
        let ech = match hop {
            Hop::Profile(o) => beans::ech_need(o),
            _ => None,
        };
        out.push(BuiltHop {
            object,
            endpoint,
            vpn,
            ech,
        });
    }
    Ok(out)
}

/// `unwrapChain`: a chain's hops exit first, or the profile itself; nothing for a missing profile.
fn unwrap_chain(env: &ChainEnv, id: i64) -> Vec<i64> {
    match env.profile(id) {
        None => Vec::new(),
        Some(p) if p.kind() == "chain" => chain_list(&p).into_iter().rev().collect(),
        Some(_) => vec![id],
    }
}

pub(crate) fn is_vpn_endpoint(o: &Outbound) -> bool {
    matches!(o.kind(), "openvpn" | "openconnect")
}

/// `DisplayTypeAndName` for the endpoint refusals.
fn type_and_name(o: &Outbound) -> String {
    let kind = match o.kind() {
        "openvpn" => "OpenVPN",
        "openconnect" => "OpenConnect",
        "chain" => "Proxy Chain",
        "autoselector" => "Auto Selector",
        "extracore" => "Extra Core",
        "direct" => "Direct",
        "anytls" => "AnyTLS",
        "http" => "HTTP",
        "hysteria" | "hysteria2" => "Hysteria",
        "masque" => "MASQUE",
        "masterdns" => "MasterDNS",
        "mieru" => "Mieru",
        "naive" => "Naive",
        "shadowsocks" => "Shadowsocks",
        "shadowtls" => "ShadowTLS",
        "snell" => "Snell",
        "socks" => "Socks",
        "ssh" => "SSH",
        "tailscale" => "Tailscale",
        "trojan" => "Trojan",
        "trusttunnel" => "TrustTunnel",
        "tuic" => "TUIC",
        "vless" => "VLESS",
        "vmess" => "VMess",
        "wireguard" => "WireGuard",
        "" => "VLESS (Xray)",
        other => other,
    };
    let name = if o.name().is_empty() {
        o.address()
    } else {
        o.name().to_owned()
    };
    format!("[{kind}] {name}")
}

/// One routing-profile endpoint (`RoutingDeps::AuxEndpointGroup`): its hops exit first, the indexes of the
/// inner VPN hops opened up to routing, and the endpoint profile.
pub(crate) struct AuxGroup {
    pub hop_ids: Vec<i64>,
    pub inner_indexes: Vec<usize>,
    pub endpoint_id: i64,
}

/// `auxEndpointPrefix`.
pub(crate) const AUX_PREFIX: &str = "aux";

/// `calculatePrerequisites` for the routing profile's endpoints: each must end in an OpenVPN or OpenConnect
/// hop, run on sing-box without an extra core or a full config, and share no profile with the started one
/// or the rule targets. Adds the `aux-N` tags to the outbound map; returns the groups and the tags of the
/// endpoint rules in rule order (`endpointRuleTags`).
pub(crate) fn plan_aux_endpoints(
    env: &ChainEnv,
    route: &throne_model::RouteProfile,
    route_groups: &[Vec<i64>],
    ent_group_proxies: &[i64],
    outbound_map: &mut std::collections::BTreeMap<i64, String>,
) -> Result<(Vec<AuxGroup>, Vec<String>), BuildError> {
    let mut groups = Vec::new();
    if route.endpoint_profile_ids.is_empty() {
        return Ok((groups, Vec::new()));
    }
    let mut used: Vec<i64> = route_groups.iter().flatten().copied().collect();
    used.extend(unwrap_chain(env, env.ent_id));
    used.extend(ent_group_proxies);
    let mut suffix = 0;
    for &endpoint_id in &route.endpoint_profile_ids {
        let endpoint = env.profile(endpoint_id).ok_or_else(|| {
            BuildError::Refused(format!(
                "The routing profile lists an endpoint profile (id {endpoint_id}) that no longer exists"
            ))
        })?;
        let endpoint_name = type_and_name(&endpoint);
        let hop_ids = unwrap_chain(env, endpoint_id);
        let Some(&exit_id) = hop_ids.first() else {
            return Err(BuildError::Refused(format!(
                "{endpoint_name} is listed as a routing profile endpoint but is empty or corrupted"
            )));
        };
        let gone = || {
            BuildError::Refused(format!(
                "{endpoint_name} is listed as a routing profile endpoint but a hop of it no longer exists"
            ))
        };
        let exit = env.profile(exit_id).ok_or_else(gone)?;
        if !is_vpn_endpoint(&exit) {
            return Err(BuildError::Refused(format!(
                "{endpoint_name} is listed as a routing profile endpoint, so its last hop must be an OpenVPN or OpenConnect profile"
            )));
        }
        for &hop_id in &hop_ids {
            let hop = env.profile(hop_id).ok_or_else(gone)?;
            if matches!(hop.kind(), "extracore" | "chain") || crate::xray::is_full_config(&hop) {
                return Err(BuildError::Refused(format!(
                    "Hops of the routing profile endpoint {endpoint_name} cannot use an extra core, a full config, or be a chain"
                )));
            }
            // An auxiliary endpoint is reached only through preferred_by, so there is no ingress to bridge.
            if crate::xray::runs_on_xray(&hop) {
                return Err(BuildError::Refused(format!(
                    "Hops of the routing profile endpoint {endpoint_name} cannot run on the Xray core"
                )));
            }
            if used.contains(&hop_id) {
                return Err(BuildError::Refused(format!(
                    "{} is used as an endpoint of the routing profile and by the started profile at the same time, remove it from one of them",
                    type_and_name(&hop)
                )));
            }
        }
        if used.contains(&endpoint_id) {
            return Err(BuildError::Refused(format!(
                "{endpoint_name} is listed twice in the endpoints of the routing profile"
            )));
        }
        used.push(endpoint_id);
        used.extend(&hop_ids);
        let mut inner_indexes = Vec::new();
        if route.inner_hop_endpoint_ids.contains(&endpoint_id) {
            // preferred_by needs an outbound that advertises routes; naming any other hop fails core start.
            for (i, &hop_id) in hop_ids.iter().enumerate().skip(1) {
                if env.profile(hop_id).is_some_and(|h| is_vpn_endpoint(&h)) {
                    inner_indexes.push(i);
                    outbound_map.insert(hop_id, format!("{AUX_PREFIX}-{}", suffix + i));
                }
            }
        }
        outbound_map.insert(endpoint_id, format!("{AUX_PREFIX}-{suffix}"));
        suffix += hop_ids.len();
        groups.push(AuxGroup {
            hop_ids,
            inner_indexes,
            endpoint_id,
        });
    }
    let mut rule_tags = Vec::new();
    if !route.is_raw {
        for rule in route.rules.iter().filter(|r| {
            !r.disabled && r.kind == throne_model::route::rule_type::ENDPOINT_PREFERRED_BY
        }) {
            if let Some(tag) = outbound_map.get(&rule.outbound_id) {
                rule_tags.push(tag.clone());
            }
        }
    }
    Ok((groups, rule_tags))
}

/// `buildOutboundChain` for a routing-profile endpoint: `aux-N` hops linked when there are several; its head
/// and the opened-up inner hops are addressable VPN endpoints that never gate the final outbound.
pub(crate) fn build_aux_chain(
    hops: &[Hop],
    start_suffix: usize,
    inner_tags: &[String],
    direct_resolver: &Value,
    settings: &Settings,
) -> Result<Vec<BuiltHop>, BuildError> {
    let mut built = build_sing_chain(
        hops,
        AUX_PREFIX,
        false,
        hops.len() > 1,
        start_suffix,
        false,
        direct_resolver,
        settings,
    )?;
    for (idx, (hop, b)) in hops.iter().zip(built.iter_mut()).enumerate() {
        let tag = b
            .object
            .get("tag")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        b.vpn = if idx == 0 || inner_tags.contains(&tag) {
            vpn_hop(hop, &tag).map(|v| VpnHop { gated: false, ..v })
        } else {
            None
        };
    }
    Ok(built)
}

/// The hop ids of a profile started on its own (`buildOutboundsSection`): landing proxy, the
/// chain's hops exit first (or the profile itself), then the front proxy.
pub(crate) fn main_hop_ids(id: i64, ent: &Outbound, group: &Group) -> Vec<i64> {
    let mut ids = Vec::new();
    if group.landing_proxy_id >= 0 {
        ids.push(group.landing_proxy_id);
    }
    if ent.kind() == "chain" {
        ids.extend(chain_list(ent).into_iter().rev());
    } else {
        ids.push(id);
    }
    if group.front_proxy_id >= 0 {
        ids.push(group.front_proxy_id);
    }
    ids
}

/// The hops a routing rule's profile expands to (`calculatePrerequisites`), with 1.4.5's refusals.
pub(crate) fn route_hop_ids(
    env: &ChainEnv,
    target: &Outbound,
    target_group: &Group,
    id: i64,
) -> Result<Vec<i64>, BuildError> {
    if crate::xray::is_full_config(target) {
        return Err(BuildError::Refused(
            "Outbounds used in routing profile cannot use an extra core or be a custom full config"
                .into(),
        ));
    }
    let mut ids = if target.kind() == "chain" {
        let list = chain_list(target);
        if list.is_empty() {
            return Err(BuildError::Refused(
                "Chain outbound in routing profile is empty or corrupted".into(),
            ));
        }
        for &hop_id in &list {
            let hop = env.profile(hop_id).ok_or_else(|| {
                BuildError::Refused(
                    "Chain outbound in routing profile contains a missing profile".into(),
                )
            })?;
            match hop.kind() {
                _ if crate::xray::is_full_config(&hop) => {
                    return Err(BuildError::Refused(
                        "Chain hops in routing profile cannot use an extra core, a custom full config, or be of type chain".into(),
                    ));
                }
                "chain" => {
                    return Err(BuildError::Refused(
                        "Chain hops in routing profile cannot use an extra core, a custom full config, or be of type chain".into(),
                    ));
                }
                "autoselector" => {
                    return Err(BuildError::Refused(format!(
                        "The routing profile sends traffic to {}, which holds an auto selector; such a chain can only be started, not used in routing rules",
                        type_and_name(target)
                    )));
                }
                _ => {}
            }
        }
        // Reversed to match the main-chain build order: outer hop first.
        list.into_iter().rev().collect()
    } else {
        vec![id]
    };
    // A full config would take over the shared Xray config.
    for proxy in [target_group.landing_proxy_id, target_group.front_proxy_id] {
        if proxy >= 0
            && env
                .profile(proxy)
                .is_some_and(|p| crate::xray::is_full_config(&p))
        {
            return Err(BuildError::Refused(format!(
                "Group \"{}\" has a front or landing proxy that uses an extra core or is a full config, so its profiles cannot be routing rule outbounds",
                target_group.name
            )));
        }
    }
    // Wrapped in its own group's landing/front, as when the profile is started on its own.
    if target_group.landing_proxy_id >= 0 {
        ids.insert(0, target_group.landing_proxy_id);
    }
    if target_group.front_proxy_id >= 0 {
        ids.push(target_group.front_proxy_id);
    }
    Ok(ids)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn bean(v: Value) -> Outbound {
        Outbound::from_json(v.as_object().unwrap().clone())
    }

    #[test]
    fn main_hops_are_landing_exit_first_then_front() {
        let chain = bean(json!({"type": "chain", "list": [1, 2, 3]}));
        let group = Group {
            landing_proxy_id: 9,
            front_proxy_id: 8,
            ..Group::default()
        };
        assert_eq!(main_hop_ids(5, &chain, &group), [9, 3, 2, 1, 8]);
        assert_eq!(
            main_hop_ids(5, &bean(json!({"type": "trojan"})), &Group::default()),
            [5]
        );
    }

    #[test]
    fn vpn_needs_merge_as_hop_needs() {
        let hop = |tag: &str, tunnel_dns: &str, gated: bool| VpnHop {
            tag: tag.into(),
            kind: "openvpn".into(),
            tunnel_dns: tunnel_dns.into(),
            gated,
            profile_id: -1,
        };
        let mut needs = VpnNeeds::default();
        needs.add(&hop("proxy", "strict", true));
        needs.add(&hop("route-0", "strict", true));
        needs.add(&hop("route-1", "none", false));
        assert_eq!(
            needs.endpoint_tags.keys().collect::<Vec<_>>(),
            ["proxy", "route-0"]
        );
        assert_eq!(
            needs.strict_tag, "proxy",
            "only the main profile owns remote DNS"
        );
        assert_eq!(needs.gate_tags, ["proxy", "route-0"]);
        let built = build_sing_chain(
            &[Hop::Profile(bean(json!({
                "type": "openconnect", "server": "oc.example.com", "only_advertised_routes": false
            })))],
            "config",
            true,
            true,
            0,
            false,
            &json!({}),
            &Settings::default(),
        )
        .unwrap();
        let vpn = built[0].vpn.clone().unwrap();
        assert_eq!(
            (vpn.tag.as_str(), vpn.tunnel_dns.as_str(), vpn.gated),
            ("proxy", "prefer", false)
        );
        assert!(built[0].endpoint);
    }

    #[test]
    fn socks_versions() {
        assert_eq!(
            socks_version(&bean(json!({"type": "socks", "version": " 4A "}))).as_deref(),
            Some("4a")
        );
        assert_eq!(
            socks_version(&bean(json!({"type": "socks", "version": 4}))).as_deref(),
            Some("4")
        );
        assert_eq!(
            socks_version(&bean(json!({"type": "socks", "version": "5"}))),
            None
        );
    }

    #[test]
    fn hop_before_socks4_resolves_directly() {
        let hops = [
            Hop::Profile(bean(json!({"type": "trojan", "server": "t"}))),
            Hop::Profile(bean(
                json!({"type": "socks", "server": "s", "version": "4"}),
            )),
        ];
        let resolver = json!({"server": "dns-direct", "strategy": ""});
        let out: Vec<_> = build_sing_chain(
            &hops,
            "config",
            true,
            true,
            0,
            false,
            &resolver,
            &Settings::default(),
        )
        .unwrap()
        .into_iter()
        .map(|h| h.object)
        .collect();
        assert_eq!(
            (
                out[0]["tag"].clone(),
                out[0]["detour"].clone(),
                out[0]["domain_resolver"].clone()
            ),
            (json!("proxy"), json!("config-1"), resolver)
        );
        assert!(out[1].get("detour").is_none() && out[1].get("domain_resolver").is_none());
    }
}
