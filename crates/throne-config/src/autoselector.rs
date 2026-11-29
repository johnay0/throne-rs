//! The auto selector's group outbound (`buildAutoSelectorGroup`, `buildChainAroundSelector` and
//! `buildExitInFrontOfSelector` in `src/configs/generate_outbounds.cpp`): the planned members, each wrapped in
//! its own group's proxies under `pool-<n>`, and the core's `auto-selector` outbound that picks among them.

use serde_json::{Map, Value, json};
use throne_model::autoselector::{self as model, AutoSelector, Plan};
use throne_model::{Group, Outbound, Profile, Settings};

use crate::chain::{BuiltHop, ChainEnv, WARP_PROFILE_ID, resolve_hops};
use crate::xray::{self, Bridge, ChainRequest};
use crate::{BuildError, SUPPORTED_TYPES, TrafficGroup, tags, unported_bean_features};

type Obj = Map<String, Value>;

/// `poolChainPrefix`, `selectorUpstreamPrefix`, `chainSelector`.
const POOL_PREFIX: &str = "pool";
const UPSTREAM_PREFIX: &str = "upstream";
const CHAIN_SELECTOR_TAG: &str = "auto-selector";

/// `AutoSelectorBuildInfo`: what the runtime monitor needs to know about the selector a config runs.
#[derive(Debug, Clone, PartialEq)]
pub struct SelectorBuild {
    pub group_tag: String,
    pub selector_id: i64,
    /// Each member's ingress tag and profile id, in build order.
    pub members: Vec<(String, i64)>,
    /// Members dial through chain hops in front of the selector.
    pub upstream: bool,
    /// The selector's probe interval (normalized), which sizes the lazy Xray sidecar's idle window.
    pub interval_sec: i64,
}

/// What the selector parts of a build add to it.
#[derive(Default)]
pub(crate) struct SelectorOut {
    pub hops: Vec<BuiltHop>,
    pub xray_outbounds: Vec<Obj>,
    pub bridges: Vec<Bridge>,
    /// A custom Xray full config the upstream or exit chain ends in: it takes the single Xray slot.
    pub xray_slot: Option<Obj>,
    /// Members that are custom Xray full configs, each its own instance.
    pub xray_full_configs: Vec<Value>,
    pub traffic: Vec<TrafficGroup>,
    pub info: Option<SelectorBuild>,
}

/// What the selector build reads beyond the chain environment.
pub(crate) struct SelectorEnv<'a> {
    pub chain: &'a ChainEnv<'a>,
    pub rows: &'a dyn Fn(i64) -> Option<Profile>,
    pub groups: &'a [Group],
    pub now: i64,
    pub settings: &'a Settings,
    pub direct_resolver: &'a Value,
}

impl SelectorEnv<'_> {
    fn group(&self, gid: i64) -> Option<Group> {
        self.groups.iter().find(|g| g.id == gid).cloned()
    }

    /// `PlanAutoSelector`.
    pub(crate) fn plan(&self, selector: &Profile) -> Plan {
        let group = |gid: i64| self.group(gid);
        let profile = |id: i64| (self.rows)(id);
        model::plan(
            selector,
            &model::Source {
                group: &group,
                profile: &profile,
                now: self.now,
            },
        )
    }

    /// `groupProxyIDs`: a group's front and landing proxies.
    fn group_proxy_ids(&self, gid: i64) -> Vec<i64> {
        self.group(gid)
            .map(|g| {
                [g.front_proxy_id, g.landing_proxy_id]
                    .into_iter()
                    .filter(|id| *id >= 0)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// `memberGroupProxyIDs`: each member is wrapped in its own group's proxies.
    pub(crate) fn member_group_proxy_ids(&self, members: &[i64]) -> Vec<i64> {
        let mut seen = Vec::new();
        let mut ids = Vec::new();
        for member in members.iter().filter_map(|id| (self.rows)(*id)) {
            if seen.contains(&member.gid) {
                continue;
            }
            seen.push(member.gid);
            for id in self.group_proxy_ids(member.gid) {
                if !ids.contains(&id) {
                    ids.push(id);
                }
            }
        }
        ids
    }

    /// `usesXrayCore`.
    fn uses_xray(&self, id: i64) -> bool {
        (self.rows)(id)
            .is_some_and(|p| model::is_xray(&p.outbound) || model::is_xray_full_config(&p.outbound))
    }

    /// `proxyPathUsesXray` of a selector: a planned member or one of its groups' proxies runs on Xray.
    pub(crate) fn selector_uses_xray(&self, plan: &Plan) -> bool {
        plan.build.iter().any(|id| self.uses_xray(*id))
            || self
                .member_group_proxy_ids(&plan.build)
                .iter()
                .any(|id| self.uses_xray(*id))
    }
}

/// `chainSelectorHop`: the first auto selector hop of a chain.
pub(crate) fn chain_selector_hop(
    chain: &Outbound,
    rows: &dyn Fn(i64) -> Option<Profile>,
) -> Option<Profile> {
    crate::chain::chain_list(chain)
        .into_iter()
        .filter_map(rows)
        .find(|p| p.profile_type == "autoselector")
}

/// `resolvesHostnamesViaDnsRules` of a profile.
fn resolves_via_dns(o: &Outbound) -> bool {
    crate::beans::outbound_is_endpoint(o)
        || (o.kind() == "socks" && crate::chain::socks_version(o).as_deref() == Some("4"))
}

/// `memberBridges`.
#[derive(Default, Clone, Copy)]
struct MemberBridges {
    sing_to_xray: bool,
    xray_to_sing: bool,
    xray_full_config: bool,
}

impl MemberBridges {
    fn count(self) -> usize {
        usize::from(self.sing_to_xray)
            + usize::from(self.xray_to_sing)
            + usize::from(self.xray_full_config)
    }
}

/// `bridgesFor`: counted as `entIDListtoEntList` counts, so the ports line up with the bridges built.
fn bridges_for(env: &SelectorEnv, hop_ids: &[i64], tail_into_sing: bool) -> MemberBridges {
    let mut needed = MemberBridges::default();
    let mut in_xray = false;
    for hop in hop_ids.iter().filter_map(|id| (env.rows)(*id)) {
        if model::is_xray_full_config(&hop.outbound) {
            needed.xray_full_config = true;
        }
        let xray = model::is_xray(&hop.outbound);
        if xray && !in_xray {
            needed.sing_to_xray = true;
        }
        if !xray && in_xray {
            needed.xray_to_sing = true;
        }
        in_xray = xray;
    }
    if tail_into_sing && in_xray {
        needed.xray_to_sing = true;
    }
    needed
}

/// `fitsBeforeUpstream`: the core-switch budget with the shared upstream counted as one more sing-box hop.
fn fits_before_upstream(env: &SelectorEnv, hop_ids: &[i64]) -> bool {
    let mut transitions = 0;
    let mut in_xray = false;
    for id in hop_ids {
        let Some(hop) = (env.rows)(*id) else {
            return false;
        };
        if model::is_xray_full_config(&hop.outbound) || hop.outbound.kind() == "extracore" {
            return false;
        }
        let xray = model::is_xray(&hop.outbound);
        if xray != in_xray {
            transitions += 1;
        }
        in_xray = xray;
    }
    if in_xray {
        transitions += 1;
    }
    transitions <= 2
}

/// `IsValid` offline, for a member: a member the build would refuse is left out of the group.
fn member_valid(member: &Profile, settings: &Settings) -> Result<bool, BuildError> {
    let o = &member.outbound;
    if model::is_xray_full_config(o) {
        return Ok(matches!(
            serde_json::from_str::<Value>(o.str("config")),
            Ok(Value::Object(obj)) if !obj.is_empty()
        ));
    }
    if model::is_xray(o) {
        // `BuildXray()` refuses only a bad xdns resolver line; the core's check is not run offline.
        return Ok(!throne_model::xray::is_xray_bean(o.json())
            || throne_model::xray::XrayVless::load(o.json())
                .build_xray(settings)
                .is_ok());
    }
    if !SUPPORTED_TYPES.contains(&o.kind()) {
        return Err(crate::unported_type(o.kind()));
    }
    unported_bean_features(o)?;
    match crate::beans::build(o, settings) {
        Ok(_) => Ok(true),
        Err(BuildError::Refused(_)) => Ok(false),
        Err(gap) => Err(gap),
    }
}

/// `SelectorGroupRequest`.
pub(crate) struct GroupRequest<'a> {
    pub group_tag: &'a str,
    /// Every member dials through this outbound.
    pub upstream_tag: Option<&'a str>,
    pub upstream_resolves_via_dns: bool,
    /// Bytes land on the exit rather than on a member.
    pub warp_wrap: bool,
    /// Off when exit hops wrap the group: connections name the exit hop.
    pub member_traffic: bool,
    /// Credited with every member's traffic alongside the selector.
    pub credited: Vec<i64>,
}

/// `buildAutoSelectorGroup`; also says whether a member's outermost hop looks hostnames up via DNS rules.
pub(crate) fn build_group(
    env: &SelectorEnv,
    selector: &Profile,
    plan: &Plan,
    req: &GroupRequest,
    out: &mut SelectorOut,
) -> Result<bool, BuildError> {
    if !plan.error.is_empty() {
        return Err(BuildError::Refused(plan.error.clone()));
    }
    let s = AutoSelector::parse(selector.outbound.json()).ok_or_else(|| {
        BuildError::Refused("Ent is nullptr after cast to auto selector, data is corrupted".into())
    })?;
    let via_upstream = req.upstream_tag.is_some();
    let mut heads_resolve_via_dns = false;

    struct Planned {
        member: Profile,
        hop_ids: Vec<i64>,
        bridges: MemberBridges,
    }
    let mut planned = Vec::new();
    let mut bridge_count = 0;
    for &id in &plan.build {
        let Some(member) = (env.rows)(id) else {
            continue;
        };
        // One member the core rejects fails the whole group's start, so drop it instead.
        if !member_valid(&member, env.settings)? {
            continue;
        }
        // A member runs as if started on its own: wrapped in its own group's landing/front.
        let group = env.group(member.gid);
        let mut hop_ids = Vec::new();
        if let Some(g) = group.as_ref().filter(|g| g.landing_proxy_id >= 0) {
            hop_ids.push(g.landing_proxy_id);
        }
        hop_ids.push(id);
        if let Some(g) = group.as_ref().filter(|g| g.front_proxy_id >= 0) {
            hop_ids.push(g.front_proxy_id);
        }
        if via_upstream && !fits_before_upstream(env, &hop_ids) {
            continue;
        }
        if (env.rows)(hop_ids[0]).is_some_and(|head| resolves_via_dns(&head.outbound)) {
            heads_resolve_via_dns = true;
        }
        let bridges = bridges_for(env, &hop_ids, via_upstream);
        bridge_count += bridges.count();
        planned.push(Planned {
            member,
            hop_ids,
            bridges,
        });
    }
    // One probe for every member: probing per member can deal the same port twice.
    let mut ports = xray::free_ports(bridge_count).into_iter();

    let mut warm = Vec::new();
    let mut pinned_tag = None;
    let mut member_tags: Vec<String> = Vec::new();
    let mut tier_tags: Vec<Vec<String>> =
        vec![Vec::new(); if s.prioritized() { s.tiers.len() } else { 0 }];
    let mut member_traffic = Vec::new();
    let mut info = SelectorBuild {
        group_tag: req.group_tag.to_owned(),
        selector_id: selector.id,
        members: Vec::new(),
        upstream: via_upstream,
        interval_sec: s.interval_sec,
    };
    for (idx, p) in planned.iter().enumerate() {
        let mut take = |needed: bool| if needed { ports.next() } else { None };
        let sing_to_xray_port = take(p.bridges.sing_to_xray);
        let xray_to_sing_port = take(p.bridges.xray_to_sing);
        let xray_full_config_port = take(p.bridges.xray_full_config);
        let prefix = format!("{POOL_PREFIX}-{idx}");
        let hops = resolve_hops(env.chain, &p.hop_ids, env.settings)?;
        let chain = xray::build_outbound_chain(
            hops,
            &ChainRequest {
                prefix: &prefix,
                include_proxy: false,
                link: true,
                start_suffix: 0,
                warp_wrap: false,
                sing_to_xray_port,
                xray_to_sing_port,
                xray_full_config_port,
                listeners: true,
                tail_detour: req.upstream_tag,
                tail_resolves_via_dns: req.upstream_resolves_via_dns,
                sole_xray_inbound: p.bridges.xray_full_config,
            },
            env.direct_resolver,
            env.settings,
        )?;
        if p.bridges.xray_full_config && chain.xray_full_config.is_none() {
            return Err(BuildError::Refused(
                "Custom Xray full config member produced no Xray config".into(),
            ));
        }
        let tag = format!("{prefix}-0");
        out.hops.extend(chain.hops);
        out.xray_outbounds.extend(chain.xray_outbounds);
        out.bridges.extend(chain.bridges);
        if let Some(full) = chain.xray_full_config {
            out.xray_full_configs.push(Value::Object(full));
        }
        member_tags.push(tag.clone());
        // Members matching no tier stay unlisted: the core ranks them after the last tier.
        if let Some(tier) = plan.tier_of.get(&p.member.id)
            && let Some(list) = tier_tags.get_mut(*tier)
        {
            list.push(tag.clone());
        }
        info.members.push((tag.clone(), p.member.id));
        if p.member.id == s.pinned_id {
            pinned_tag = Some(tag.clone());
        }
        // A direct result does not describe a member reached through the upstream.
        if !via_upstream && p.member.latency != 0 && p.member.latency_at > 0 {
            let age = env.now - p.member.latency_at;
            if age >= 0 && age <= model::result_validity_secs(p.member.latency) {
                warm.push(json!({
                    // rtt 0 is how the core reads "known bad" rather than "never measured".
                    "tag": tag,
                    "rtt": p.member.latency.max(0),
                    "age": age,
                }));
            }
        }
        let mut credited: Vec<i64> = p.hop_ids.clone();
        credited.push(selector.id);
        credited.extend(&req.credited);
        member_traffic.push(TrafficGroup {
            watch_tag: chain.watch_tag,
            profile_ids: credited,
            route_profile: None,
        });
    }
    if member_tags.is_empty() {
        return Err(BuildError::Refused(
            "Auto selector produced no usable members".into(),
        ));
    }
    if req.member_traffic && req.warp_wrap {
        // Bytes land on the exit outbound now, so the per-member watch tags would all read zero.
        let mut ids = Vec::new();
        for g in member_traffic.iter().rev() {
            ids.extend(&g.profile_ids);
        }
        out.traffic.push(TrafficGroup {
            watch_tag: tags::PROXY.into(),
            profile_ids: ids,
            route_profile: None,
        });
    } else if req.member_traffic {
        out.traffic.extend(member_traffic);
    }

    let settings = env.settings;
    let mut group = json!({
        "type": "auto-selector",
        "tag": req.group_tag,
        "outbounds": member_tags,
        "url": if s.test_url.is_empty() { settings.test_latency_url.clone() } else { s.test_url.clone() },
        "interval": format!("{}s", s.interval_sec),
        "bench_interval": format!("{}s", s.bench_interval_sec(member_tags.len() as i64)),
        "watch_interval": format!("{}s", s.watch_interval_sec()),
        "active_size": s.active_size(),
        "sampling": model::SAMPLING,
        "tolerance": s.tolerance_ms,
        "expected": s.expected,
        "dial_retries": model::DIAL_RETRIES,
        "interrupt_exist_connections": s.interrupt_on_switch,
    });
    if !warm.is_empty() {
        group["warm"] = warm.into();
    }
    if let Some(tag) = pinned_tag {
        group["pinned"] = tag.into();
    }
    if s.max_rtt_ms > 0 {
        group["max_rtt"] = format!("{}ms", s.max_rtt_ms).into();
    }
    // Never the latency test URL: that one is fetched through the proxy, and is routinely blocked directly.
    let connectivity_url = if s.connectivity_url.is_empty() {
        &settings.direct_test_url
    } else {
        &s.connectivity_url
    };
    if !connectivity_url.is_empty() {
        group["connectivity_url"] = connectivity_url.clone().into();
    }
    if let Some(upstream) = req.upstream_tag {
        group["upstream"] = upstream.into();
    }
    if s.balance {
        group["balance"] = true.into();
        group["balance_mode"] = s.balance_mode.clone().into();
        group["balance_interval"] = format!("{}s", model::BALANCE_INTERVAL_SEC).into();
    }
    if s.prioritized() {
        group["strategy"] = "priority".into();
        group["tiers"] = tier_tags.into();
        group["failback_checks"] = model::FAILBACK_CHECKS.into();
        group["failback_delay"] = format!("{}s", model::FAILBACK_DELAY_SEC).into();
    }
    if s.passive {
        group["passive"] =
            json!({"enabled": true, "site_memory": format!("{}m", model::SITE_MEMORY_MINS)});
    }
    out.hops.push(BuiltHop {
        object: group.as_object().cloned().unwrap_or_default(),
        endpoint: false,
        vpn: None,
    });
    out.info = Some(info);
    Ok(heads_resolve_via_dns)
}

/// `buildExitInFrontOfSelector`: the group holds warp-bypass, so the exit itself is "proxy" and points at it.
pub(crate) fn build_exit_in_front(
    env: &SelectorEnv,
    out: &mut SelectorOut,
) -> Result<(), BuildError> {
    let hops = resolve_hops(env.chain, &[WARP_PROFILE_ID], env.settings)?;
    out.hops.extend(crate::chain::build_sing_chain(
        &hops,
        "config",
        true,
        true,
        0,
        true,
        env.direct_resolver,
        env.settings,
    )?);
    Ok(())
}

/// `buildOutboundsSection` for a started auto selector.
pub(crate) fn build_selector(
    env: &SelectorEnv,
    selector: &Profile,
    plan: &Plan,
    warp_wrap: bool,
) -> Result<SelectorOut, BuildError> {
    let mut out = SelectorOut::default();
    // With an exit in front every member sits behind the single "proxy"-tagged exit outbound.
    build_group(
        env,
        selector,
        plan,
        &GroupRequest {
            group_tag: if warp_wrap {
                tags::WARP_BYPASS
            } else {
                tags::PROXY
            },
            upstream_tag: None,
            upstream_resolves_via_dns: false,
            warp_wrap,
            member_traffic: true,
            credited: Vec::new(),
        },
        &mut out,
    )?;
    if warp_wrap {
        build_exit_in_front(env, &mut out)?;
    }
    Ok(out)
}

/// `buildChainAroundSelector`: the hops above the selector are built once and every member detours into
/// them; the hops below detour into the group.
pub(crate) fn build_chain_around(
    env: &SelectorEnv,
    chain_id: i64,
    chain: &Outbound,
    group: &Group,
    selector: &Profile,
    plan: &Plan,
    warp_wrap: bool,
) -> Result<SelectorOut, BuildError> {
    let list = crate::chain::chain_list(chain);
    let at = list.iter().position(|id| *id == selector.id).unwrap_or(0);
    let mut exit_ids = Vec::new();
    if warp_wrap {
        exit_ids.push(WARP_PROFILE_ID);
    }
    if group.landing_proxy_id >= 0 {
        exit_ids.push(group.landing_proxy_id);
    }
    exit_ids.extend(list[at + 1..].iter().rev());
    let mut upstream_ids: Vec<i64> = list[..at].iter().rev().copied().collect();
    if group.front_proxy_id >= 0 {
        upstream_ids.push(group.front_proxy_id);
    }
    for &id in exit_ids.iter().chain(&upstream_ids) {
        if id == WARP_PROFILE_ID {
            continue;
        }
        let Some(hop) = (env.rows)(id) else {
            return Err(crate::chain::missing_hop_error(env.chain, id));
        };
        if hop.profile_type == "autoselector" {
            return Err(BuildError::Refused(
                "A chain can hold only one auto selector".into(),
            ));
        }
        let custom_full =
            hop.outbound.kind() == "custom" && hop.outbound.str("subtype").trim() == "fullconfig";
        if hop.outbound.kind() == "extracore"
            || custom_full
            || model::is_xray_full_config(&hop.outbound)
        {
            return Err(BuildError::Refused(
                "Extra Core profiles and custom configs cannot share a chain with an auto selector"
                    .into(),
            ));
        }
    }

    let mut out = SelectorOut::default();
    let mut credited = vec![chain_id];
    let mut upstream_tag = None;
    let mut upstream_resolves_via_dns = false;
    if !upstream_ids.is_empty() {
        let hops = resolve_hops(env.chain, &upstream_ids, env.settings)?;
        let upstream = xray::build_outbound_chain(
            hops,
            &ChainRequest {
                prefix: UPSTREAM_PREFIX,
                include_proxy: false,
                link: true,
                start_suffix: 0,
                warp_wrap: false,
                sing_to_xray_port: None,
                xray_to_sing_port: None,
                xray_full_config_port: None,
                listeners: true,
                tail_detour: None,
                tail_resolves_via_dns: false,
                sole_xray_inbound: false,
            },
            env.direct_resolver,
            env.settings,
        )?;
        out.hops.extend(upstream.hops);
        out.xray_outbounds.extend(upstream.xray_outbounds);
        out.bridges.extend(upstream.bridges);
        if upstream.xray_full_config.is_some() {
            out.xray_slot = upstream.xray_full_config;
        }
        // No connection names the upstream as its outbound, so its bytes go to whatever carried them.
        credited.extend(upstream_ids.iter().filter(|id| **id >= 0));
        upstream_tag = Some(format!("{UPSTREAM_PREFIX}-0"));
        upstream_resolves_via_dns =
            (env.rows)(upstream_ids[0]).is_some_and(|nearest| resolves_via_dns(&nearest.outbound));
    }

    let only_warp = exit_ids == [WARP_PROFILE_ID];
    let group_tag = if exit_ids.is_empty() {
        tags::PROXY
    } else if only_warp {
        tags::WARP_BYPASS
    } else {
        CHAIN_SELECTOR_TAG
    };
    let heads_resolve_via_dns = build_group(
        env,
        selector,
        plan,
        &GroupRequest {
            group_tag,
            upstream_tag: upstream_tag.as_deref(),
            upstream_resolves_via_dns,
            warp_wrap: false,
            member_traffic: exit_ids.is_empty(),
            credited: credited.clone(),
        },
        &mut out,
    )?;
    if exit_ids.is_empty() {
        return Ok(out);
    }
    let hops = resolve_hops(env.chain, &exit_ids, env.settings)?;
    let exit = xray::build_outbound_chain(
        hops,
        &ChainRequest {
            prefix: "config",
            include_proxy: true,
            link: true,
            start_suffix: 0,
            warp_wrap,
            sing_to_xray_port: None,
            xray_to_sing_port: None,
            xray_full_config_port: None,
            listeners: true,
            tail_detour: Some(group_tag),
            tail_resolves_via_dns: heads_resolve_via_dns,
            sole_xray_inbound: false,
        },
        env.direct_resolver,
        env.settings,
    )?;
    out.hops.extend(exit.hops);
    out.xray_outbounds.extend(exit.xray_outbounds);
    out.bridges.extend(exit.bridges);
    if exit.xray_full_config.is_some() {
        out.xray_slot = exit.xray_full_config;
    }
    let mut ids: Vec<i64> = exit_ids.iter().copied().filter(|id| *id >= 0).collect();
    ids.push(selector.id);
    ids.extend(credited);
    out.traffic.push(TrafficGroup {
        watch_tag: exit.watch_tag,
        profile_ids: ids,
        route_profile: None,
    });
    Ok(out)
}

/// The selector a started profile runs, as a database row: the profile itself, or a chain's selector hop.
pub(crate) fn selector_row(id: i64, gid: i64, outbound: &Outbound) -> Profile {
    let mut p = Profile::new(gid, outbound.clone());
    p.id = id;
    p.profile_type = "autoselector".into();
    p
}
