//! sing-box config generation, porting Throne 1.4.5's `src/configs/generate*.cpp`.
//!
//! Status: the base path of `BuildSingBoxConfig` for one sing-box profile is ported section by
//! section (log, NTP, certificate, inbounds incl. Tun, outbounds, DNS, route, experimental,
//! services) for a routing profile without active rules. Everything outside that returns
//! [`BuildError::NotPorted`] rather than a config that differs from Throne's; the parity harness
//! (`tools/throne-parity`) checks the rest against the 1.4.5 release.

mod autoselector;
mod beans;
mod chain;
mod chain_step;
mod dns;
pub mod net;
pub mod rules;
mod test;
mod xray;

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};
use throne_model::route::{BLOCK_ID, DIRECT_ID, PROXY_ID, WARP_BYPASS_ID, outbound_id_to_string};
use throne_model::{Group, Outbound, Profile, RouteDns, RouteProfile, Settings};

pub use autoselector::SelectorBuild;
/// `<type>::Build()` of one stored bean (the scanner probes a profile's own endpoint object).
pub use beans::build as build_outbound;
pub use beans::outbound_is_endpoint;
pub use beans::warp_configured;
pub use chain::chain_list;
pub use chain_step::{
    ChainStepBuild, ChainStepInput, StepProbe, build_chain_step_test, step_involved, step_precheck,
    step_probes,
};
pub use dns::{DnsAddress, parse_dns_address, parse_predefined_dns, split_dns_addresses};
pub use test::{TestInput, TestOutput, TestProfile, build_scan_test, build_test};

/// Tags shared with `include/configs/generate_internal.h`.
pub mod tags {
    pub const PROXY: &str = "proxy";
    pub const DIRECT: &str = "direct";
    pub const WARP_BYPASS: &str = "warp-bypass";
    pub const L3_DIRECT: &str = "l3-direct";
    pub const DNS_REMOTE: &str = "dns-remote";
    pub const DNS_DIRECT: &str = "dns-direct";
    pub const DNS_LOCAL: &str = "dns-local";
    pub const DNS_FAKE: &str = "dns-fake";
    pub const DNS_HOSTS: &str = "dns-hosts";
    pub const DNS_IN: &str = "dns-in";
    pub const DNS_SYSTEM: &str = "dns-system";
    pub const MIXED_IN: &str = "mixed-in";
    pub const TUN_IN: &str = "tun-in";
    pub const ADBLOCK_RULE_SET: &str = "throne-adblocksingbox";
    pub const PRIVATE_RANGES_RULE_SET: &str = "throne-private-ranges";
}

/// `apiDashboardDir`.
pub const API_DASHBOARD_DIR: &str = "sb-dashboard";

/// The gap for a profile type throne-rs cannot build; beans without a `type` are Xray-format (xrayvless).
pub(crate) fn unported_type(kind: &str) -> BuildError {
    BuildError::NotPorted(if kind.is_empty() {
        "xrayvless profiles".to_owned()
    } else {
        format!("{kind} profiles")
    })
}

/// Outbound types this generator builds.
pub const SUPPORTED_TYPES: &[&str] = beans::BUILT_TYPES;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum BuildError {
    /// A feature Throne has and throne-rs does not yet.
    #[error("{0}")]
    NotPorted(String),
    /// A build Throne itself refuses, with Throne's message.
    #[error("{0}")]
    Refused(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Os {
    Linux,
    Windows,
    Darwin,
}

/// Facts about the machine that change the generated config.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Host {
    pub os: Os,
    /// Linux: `/etc/resolv.conf` points at systemd-resolved's 127.0.0.53 (`isSystemdResolvedDefaultResolver`).
    pub systemd_resolved: bool,
}

impl Host {
    pub fn detect() -> Self {
        let os = if cfg!(windows) {
            Os::Windows
        } else if cfg!(target_os = "macos") {
            Os::Darwin
        } else {
            Os::Linux
        };
        let systemd_resolved = os == Os::Linux
            && std::fs::read_to_string("/etc/resolv.conf").is_ok_and(|text| {
                text.lines()
                    .map(str::trim)
                    .any(|l| l.starts_with("nameserver") && l.contains("127.0.0.53"))
            });
        Self {
            os,
            systemd_resolved,
        }
    }
}

/// Everything one build reads.
pub struct BuildInput<'a> {
    pub settings: &'a Settings,
    /// The started profile: its id, name (the `profiles.name` column) and bean.
    pub profile_id: i64,
    pub profile_name: &'a str,
    pub outbound: &'a Outbound,
    pub group: &'a Group,
    /// Every group in id order, for naming the setting behind a deleted hop.
    pub groups: &'a [Group],
    /// The routing profile in effect (`RouteIdFor`, or the one a route dump pins); `None` if it is gone.
    pub route: Option<&'a RouteProfile>,
    /// `spmode_vpn`: Tun mode.
    pub tun: bool,
    pub host: Host,
    /// Profiles routing rules send traffic to: the profile's bean and its group, `None` if it is gone.
    pub lookup: &'a dyn Fn(i64) -> Option<(Outbound, Group)>,
    /// Profile rows by id, test results included: an auto selector plans its members from them.
    pub rows: &'a dyn Fn(i64) -> Option<Profile>,
}

/// `BuildConfigResult`, the parts this port produces.
#[derive(Debug, Clone, PartialEq)]
pub struct BuildOutput {
    pub config: Value,
    /// `chainGroups`: whose traffic each counted tag is.
    pub traffic: Vec<TrafficGroup>,
    /// The Tun's IPv4 CIDR when Tun mode is on.
    pub tun_ipv4_cidr: String,
    /// The Xray sidecar's config when a hop runs on Xray (`xrayConfig`).
    pub xray: Option<Value>,
    /// `xrayDnsStrategy`, set with an Xray config: the core's domain strategy for Xray outbounds.
    pub xray_dns_strategy: String,
    /// `xrayFullConfigs`: auto selector members that are custom Xray full configs, one instance each.
    pub xray_full_configs: Vec<Value>,
    /// The auto selector the config runs (`autoSelectors`), for the runtime monitor.
    pub auto_selector: Option<SelectorBuild>,
    /// `routeRuleOrigins`: what put each `route.rules` entry there, for the route lookup; empty when unknown.
    pub rule_origins: Vec<throne_model::route::RuleOrigin>,
    /// `vpnEndpointProfiles`: the profile behind each OpenVPN/OpenConnect tag the core reports status for.
    pub vpn_endpoint_profiles: BTreeMap<String, i64>,
    /// `extraCoreData`: the extra core the start runs beside the core, `None` without one.
    pub extra_core: Option<ExtraCore>,
}

/// `TrafficChainGroup`: the profiles credited with the bytes counted on `watch_tag`.
#[derive(Debug, Clone, PartialEq)]
pub struct TrafficGroup {
    pub watch_tag: String,
    pub profile_ids: Vec<i64>,
    /// The routing-rule target this group is (`TrafficChainKind::Route`), `None` for the started profile.
    pub route_profile: Option<i64>,
}

/// State shared by the sections, the subset of `BuildContext` the base path uses.
pub(crate) struct Ctx<'a> {
    pub settings: &'a Settings,
    pub host: Host,
    pub tun: bool,
    /// A test build (`BuildPurpose::Test`): direct DNS only, resolving as if Tun were on.
    pub test: bool,
    pub route: &'a RouteProfile,
    pub dns: RouteDns,
    pub route_owns_dns: bool,
    pub l3_bridge: bool,
    pub bypassed_private_ranges: Vec<String>,
    pub private_ranges_as_rule_set: bool,
    /// Outbound id → tag for routing rules (`RoutingDeps::outboundMap`).
    pub outbound_map: BTreeMap<i64, String>,
    /// Every built hop in order: the started profile's chain (`proxy`, `config-N`), then the
    /// `route-N` outbounds routing rules send traffic to.
    pub route_outbounds: Vec<Map<String, Value>>,
    /// The built hops sing-box runs as endpoints, in the same order.
    pub endpoints: Vec<Map<String, Value>>,
    /// The WARP exit wraps the started profile (`exitWrapperOn`).
    pub warp_wrap: bool,
    pub needed_rule_sets: Vec<String>,
    /// DNS selectors of rules to direct, and to proxy (`DNSDeps`).
    pub dns_direct: Option<rules::Selectors>,
    pub dns_proxy: Option<rules::Selectors>,
    /// `TunDeps::directIPCIDRs` / `directIPSets`.
    pub direct_ips: rules::Selectors,
    /// A hop of the proxy path runs on Xray (`proxyUsesXray`): proxied UDP DNS becomes DoH.
    pub proxy_uses_xray: bool,
    /// The started profile is Tailscale: its `globalDNS` (`accept_default_resolvers`).
    pub tailscale: Option<bool>,
    /// OpenVPN/OpenConnect endpoints rules can name: their DNS servers, strict tunnel DNS and gates.
    pub vpn: chain::VpnNeeds,
    /// `HopNeeds::echQueryNames`: names whose ECH list the core looks up through dns-direct.
    pub ech_query_names: Vec<String>,
    /// `HopNeeds::echResolvers`: name → the hop's own ECH resolver, first one wins, in name order.
    pub ech_resolvers: BTreeMap<String, String>,
    /// The extra core's program (`extraCoreData->path`), empty without one: its own traffic and queries go direct.
    pub extra_core_path: String,
    /// A raw routing profile's route (`QString2QJsonObject(rawRoute)`), its numeric outbounds translated.
    pub raw_route: Option<Map<String, Value>>,
}

/// `HopNeeds::merge` of the ECH needs, in build order.
pub(crate) fn merge_ech(
    names: &mut Vec<String>,
    resolvers: &mut BTreeMap<String, String>,
    need: &beans::EchNeed,
) {
    match &need.resolver {
        Some(resolver) => {
            resolvers
                .entry(need.name.clone())
                .or_insert_with(|| resolver.clone());
        }
        None if !names.contains(&need.name) => names.push(need.name.clone()),
        None => {}
    }
}

/// `ExtraCoreData`: the program an extra-core profile runs beside the core.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtraCore {
    /// `QFileInfo::canonicalFilePath`, never empty.
    pub path: String,
    pub args: String,
    pub config: String,
    pub no_log: bool,
}

/// `BuildSingBoxConfig` for a run (not a test) build.
pub fn build(input: &BuildInput) -> Result<BuildOutput, BuildError> {
    let BuildInput {
        settings,
        profile_id,
        profile_name,
        outbound,
        group,
        groups,
        route,
        tun,
        host,
        lookup,
        rows,
    } = *input;
    let kind = outbound.kind();
    // A custom sing-box config is the whole config (the Tun address read from its own tun inbound).
    if kind == "custom" && outbound.str("subtype").trim() == "fullconfig" {
        let mut config = beans::custom_object(outbound.json());
        // 1.4.5 reads the inbounds through QJsonObject's mutable operator[], which adds a null one.
        config.entry("inbounds").or_insert(Value::Null);
        let tun_ipv4_cidr = config
            .get("inbounds")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_object)
            .filter(|i| i.get("type").and_then(Value::as_str) == Some("tun"))
            .find_map(|i| {
                let list: Vec<String> = match i.get("address") {
                    Some(Value::String(a)) => vec![a.clone()],
                    Some(Value::Array(a)) => a
                        .iter()
                        .filter_map(|v| v.as_str().map(str::to_owned))
                        .collect(),
                    _ => Vec::new(),
                };
                list.into_iter().find(|c| !c.contains(':'))
            })
            .unwrap_or_default();
        return Ok(BuildOutput {
            config: Value::Object(config),
            traffic: Vec::new(),
            tun_ipv4_cidr,
            xray: None,
            xray_dns_strategy: String::new(),
            xray_full_configs: Vec::new(),
            auto_selector: None,
            rule_origins: Vec::new(),
            vpn_endpoint_profiles: BTreeMap::new(),
            extra_core: None,
        });
    }
    let runs_on_xray = xray::runs_on_xray(outbound) || xray::is_full_config(outbound);
    let is_selector = kind == "autoselector";
    if kind != "chain" && !is_selector && !runs_on_xray && !SUPPORTED_TYPES.contains(&kind) {
        return Err(crate::unported_type(kind));
    }
    let env = chain::ChainEnv {
        lookup,
        groups,
        ent_id: profile_id,
        ent_name: profile_name,
        ent: outbound,
        ent_gid: group.id,
    };

    // calculatePrerequisites
    let route = route.ok_or_else(|| {
        BuildError::Refused(
            "Routing profile does not exist, try resetting the routing profile in Routing Settings"
                .into(),
        )
    })?;
    // The exit in front of every profile; its refusal comes before anything else is built (`exitError`).
    let warp_wrap = settings.exit_through == "warp";
    if warp_wrap && !beans::warp_configured(settings) {
        return Err(BuildError::Refused(
            "WARP is enabled but its config has not been generated. Please generate the WARP config first in Routing Settings.".into(),
        ));
    }
    if tun && host.os == Os::Darwin {
        return Err(BuildError::NotPorted("Tun mode on macOS".into()));
    }
    let (dns, route_owns_dns) = match &route.dns {
        Some(own) => (own.clone(), true),
        None => (RouteDns::global(settings), false),
    };
    // A verbatim raw profile takes no twins.
    let verbatim = route.is_raw && route.prevent_modifications;
    let l3_bridge = tun
        && settings.vpn_l3_bridge
        && !(cfg!(windows) && cfg!(target_arch = "aarch64"))
        && !verbatim;
    rules::check_rule_sets(&route.rules)?;

    // Routing rules that send traffic to a profile get that profile under a `route-N` tag.
    let mut outbound_map: BTreeMap<i64, String> = BTreeMap::new();
    outbound_map.insert(PROXY_ID, tags::PROXY.into());
    outbound_map.insert(DIRECT_ID, tags::DIRECT.into());
    // With the exit in front, rules can name the profile behind it; otherwise warp-bypass is the proxy.
    outbound_map.insert(
        WARP_BYPASS_ID,
        if warp_wrap {
            tags::WARP_BYPASS
        } else {
            tags::PROXY
        }
        .into(),
    );
    let direct_resolver = direct_domain_resolver_for(settings, &dns, route_owns_dns);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    let sel_env = autoselector::SelectorEnv {
        chain: &env,
        rows,
        groups,
        now,
        settings,
        direct_resolver: &direct_resolver,
    };
    // The selector the started profile runs, itself or a chain's selector hop, with its plan (`selectorPlan`).
    let selector = if is_selector {
        Some(autoselector::selector_row(profile_id, group.id, outbound))
    } else if kind == "chain" {
        autoselector::chain_selector_hop(outbound, rows)
    } else {
        None
    }
    .map(|p| {
        let plan = sel_env.plan(&p);
        (p, plan)
    });
    let mut route_groups: Vec<Vec<i64>> = Vec::new();
    let mut route_targets: Vec<(i64, bool)> = Vec::new();
    for id in route.used_outbounds().into_iter().filter(|id| *id >= 0) {
        let (target, target_group) = lookup(id).ok_or_else(|| {
            BuildError::Refused("The routing profile is referencing outbounds that no longer exist, consider revising your settings".into())
        })?;
        let hop_ids = chain::route_hop_ids(&env, &target, &target_group, id)?;
        let suffix: usize = route_groups.iter().map(Vec::len).sum();
        outbound_map.insert(id, format!("route-{suffix}"));
        route_targets.push((id, target.kind() == "chain"));
        route_groups.push(hop_ids);
    }
    // The routing profile's endpoints: VPN tunnels reached only through preferred_by, under `aux-N`.
    // A selector's members are wrapped in their own groups' proxies, never the selector group's.
    let mut ent_group_proxies: Vec<i64> = if is_selector {
        Vec::new()
    } else {
        [group.front_proxy_id, group.landing_proxy_id]
            .into_iter()
            .filter(|id| *id >= 0)
            .collect()
    };
    if let Some((_, plan)) = &selector {
        ent_group_proxies.extend(sel_env.member_group_proxy_ids(&plan.build));
    }
    let (aux_groups, endpoint_rule_tags) = chain::plan_aux_endpoints(
        &env,
        route,
        &route_groups,
        &ent_group_proxies,
        &mut outbound_map,
    )?;
    // buildOutboundsSection: the started profile's chain under "proxy", then each rule target's.
    let mut main_ids = chain::main_hop_ids(profile_id, outbound, group);
    if warp_wrap {
        main_ids.insert(0, chain::WARP_PROFILE_ID);
    }
    // calculatePrerequisites decides up front whether any hop runs on Xray (`proxyUsesXray`).
    let uses_xray = |h: &chain::Hop| matches!(h, chain::Hop::Xray(_) | chain::Hop::XrayFull(_));
    let (main_hops, mut proxy_uses_xray) = match &selector {
        None => {
            let hops = chain::resolve_hops(&env, &main_ids, settings)?;
            let xray = hops.iter().any(uses_xray);
            (hops, xray)
        }
        Some((_, plan)) => (
            Vec::new(),
            selector_path_uses_xray(&sel_env, outbound, group, plan),
        ),
    };
    let mut route_hops = Vec::with_capacity(route_groups.len());
    for hop_ids in &route_groups {
        let hops = chain::resolve_hops(&env, hop_ids, settings)?;
        proxy_uses_xray |= hops.iter().any(uses_xray);
        route_hops.push(hops);
    }
    let mut bridges = xray::Bridges::default();
    let mut xray_outbounds = Vec::new();
    // `absorbWithXraySlot`: a chain ending in a custom Xray full config takes the single Xray slot.
    let mut xray_full_config = None;
    let mut absorb = |out: xray::ChainOut, built: &mut Vec<chain::BuiltHop>| {
        built.extend(out.hops);
        xray_outbounds.extend(out.xray_outbounds);
        bridges.items.extend(out.bridges);
        if out.xray_full_config.is_some() {
            xray_full_config = out.xray_full_config;
        }
    };
    let mut built = Vec::new();
    let mut traffic = Vec::new();
    let mut xray_full_configs = Vec::new();
    let mut auto_selector = None;
    if let Some((selector, plan)) = &selector {
        let out = if is_selector {
            autoselector::build_selector(&sel_env, selector, plan, warp_wrap)?
        } else {
            autoselector::build_chain_around(
                &sel_env, profile_id, outbound, group, selector, plan, warp_wrap,
            )?
        };
        traffic.extend(out.traffic);
        xray_full_configs = out.xray_full_configs;
        auto_selector = out.info;
        absorb(
            xray::ChainOut {
                hops: out.hops,
                xray_outbounds: out.xray_outbounds,
                bridges: out.bridges,
                xray_full_config: out.xray_slot,
                watch_tag: String::new(),
            },
            &mut built,
        );
    } else {
        let main = xray::build_outbound_chain(
            main_hops,
            &xray::ChainRequest {
                prefix: "config",
                include_proxy: true,
                link: true,
                start_suffix: 0,
                warp_wrap,
                sing_to_xray_port: None,
                xray_to_sing_port: None,
                xray_full_config_port: None,
                listeners: true,
                tail_detour: None,
                tail_resolves_via_dns: false,
                sole_xray_inbound: false,
            },
            &direct_resolver,
            settings,
        )?;
        {
            let mut ids: Vec<i64> = main_ids.iter().copied().filter(|id| *id >= 0).collect();
            // A chain is credited along with its hops.
            if kind == "chain" {
                ids.push(profile_id);
            }
            traffic.push(TrafficGroup {
                watch_tag: main.watch_tag.clone(),
                profile_ids: ids,
                route_profile: None,
            });
        }
        absorb(main, &mut built);
    }
    let mut suffix = 0;
    for ((hop_ids, hops), (target, is_chain)) in
        route_groups.iter().zip(route_hops).zip(&route_targets)
    {
        let out = xray::build_outbound_chain(
            hops,
            &xray::ChainRequest {
                prefix: "route",
                include_proxy: false,
                link: hop_ids.len() > 1,
                start_suffix: suffix,
                warp_wrap: false,
                sing_to_xray_port: None,
                xray_to_sing_port: None,
                xray_full_config_port: None,
                listeners: true,
                tail_detour: None,
                tail_resolves_via_dns: false,
                sole_xray_inbound: false,
            },
            &direct_resolver,
            settings,
        )?;
        let mut ids: Vec<i64> = hop_ids.iter().copied().filter(|id| *id >= 0).collect();
        if *is_chain {
            ids.push(*target);
        }
        traffic.push(TrafficGroup {
            watch_tag: out.watch_tag.clone(),
            profile_ids: ids,
            route_profile: Some(*target),
        });
        absorb(out, &mut built);
        suffix += hop_ids.len();
    }
    // preferred_by resolves an endpoint out of the endpoint manager, so nothing detours into these.
    let mut aux_tags: Vec<String> = Vec::new();
    let mut aux_suffix = 0;
    for aux in &aux_groups {
        let hops = chain::resolve_hops(&env, &aux.hop_ids, settings)?;
        let tag = |i: usize| format!("{}-{}", chain::AUX_PREFIX, aux_suffix + i);
        let inner_tags: Vec<String> = aux.inner_indexes.iter().map(|&i| tag(i)).collect();
        let out =
            chain::build_aux_chain(&hops, aux_suffix, &inner_tags, &direct_resolver, settings)?;
        let mut ids = aux.hop_ids.clone();
        if !ids.contains(&aux.endpoint_id) {
            ids.push(aux.endpoint_id);
        }
        // `TrafficChainKind::Aux`: credited to the endpoint and its hops.
        traffic.push(TrafficGroup {
            watch_tag: tag(0),
            profile_ids: ids,
            route_profile: Some(aux.endpoint_id),
        });
        built.extend(out);
        aux_tags.push(tag(0));
        aux_tags.extend(inner_tags);
        aux_suffix += aux.hop_ids.len();
    }
    let mut vpn = chain::VpnNeeds::default();
    let mut vpn_endpoint_profiles = BTreeMap::new();
    for hop in built.iter().filter_map(|h| h.vpn.as_ref()) {
        vpn.add(hop);
        if hop.profile_id >= 0 {
            vpn_endpoint_profiles.insert(hop.tag.clone(), hop.profile_id);
        }
    }
    // The rules list decides which tunnel wins a route or name two of them claim, so DNS follows it too.
    for tag in endpoint_rule_tags.iter().chain(&aux_tags) {
        if aux_tags.contains(tag) && !vpn.aux_tags.contains(tag) {
            vpn.aux_tags.push(tag.clone());
        }
    }
    let (mut ech_query_names, mut ech_resolvers) = (Vec::new(), BTreeMap::new());
    for need in built.iter().filter_map(|h| h.ech.as_ref()) {
        merge_ech(&mut ech_query_names, &mut ech_resolvers, need);
    }
    // `buildRouteSection` reads the raw route once the outbounds are built; an empty object is no route.
    let raw_route = if route.is_raw {
        let raw = route.raw_route_object();
        if raw.is_empty() {
            return Err(BuildError::Refused(
                "Raw routing profile is not a valid JSON object".into(),
            ));
        }
        match throne_model::route_share::translate_raw_outbounds(&Value::Object(raw), &outbound_map)
        {
            Value::Object(o) => Some(o),
            _ => None,
        }
    } else {
        None
    };
    let extra_core = extra_core_for(&env);
    let (endpoint_hops, outbound_hops): (Vec<_>, Vec<_>) =
        built.into_iter().partition(|h| h.endpoint);
    let route_outbounds: Vec<Map<String, Value>> =
        outbound_hops.into_iter().map(|h| h.object).collect();
    let endpoints: Vec<Map<String, Value>> = endpoint_hops.into_iter().map(|h| h.object).collect();
    let mut needed_rule_sets: Vec<String> = Vec::new();
    for name in route.used_rule_sets() {
        if !needed_rule_sets.contains(&name) {
            needed_rule_sets.push(name);
        }
    }
    let (mut dns_direct, mut dns_proxy) = (None, None);
    if dns.enable_dns_routing {
        let direct_sites = route.sites(DIRECT_ID);
        if !direct_sites.is_empty() {
            dns_direct = Some(rules::Selectors::parse(&direct_sites));
        }
        let proxy_sites = route.sites(PROXY_ID);
        if !proxy_sites.is_empty() {
            dns_proxy = Some(rules::Selectors::parse(&proxy_sites));
        }
    }
    let direct_ips = rules::Selectors::parse(&route.direct_ips());
    let mut bypassed = Vec::new();
    if !settings.disable_private_range_bypass {
        let hijacked = route.hijacked_ips(&settings.vpn_private_ranges);
        for saved in settings
            .vpn_private_ranges
            .iter()
            .filter(|s| !s.trim().is_empty())
        {
            let range = net::route_exclude_prefix(saved);
            // sing-tun keeps an excluded range out of the Tun entirely, so a rule aimed at one would never fire.
            if !range.is_empty()
                && !hijacked
                    .iter()
                    .any(|cidr| net::prefixes_overlap(&range, cidr))
            {
                bypassed.push(range);
            }
        }
    }
    // A verbatim raw route cannot host the set.
    let private_ranges_as_rule_set = !settings.disable_private_range_bypass
        && tun
        && host.os == Os::Linux
        && settings.vpn_auto_redirect
        && !bypassed.is_empty()
        && !verbatim;
    let ctx = Ctx {
        settings,
        host,
        tun,
        test: false,
        route,
        dns,
        route_owns_dns,
        l3_bridge,
        bypassed_private_ranges: bypassed,
        private_ranges_as_rule_set,
        outbound_map,
        route_outbounds,
        endpoints,
        warp_wrap,
        needed_rule_sets,
        dns_direct,
        dns_proxy,
        direct_ips,
        proxy_uses_xray,
        tailscale: (kind == "tailscale").then(|| {
            outbound
                .json()
                .get("globalDNS")
                .and_then(Value::as_bool)
                .unwrap_or(false)
        }),
        vpn,
        ech_query_names,
        ech_resolvers,
        extra_core_path: extra_core
            .as_ref()
            .map(|e| e.path.clone())
            .unwrap_or_default(),
        raw_route,
    };

    let mut config = Map::new();
    config.insert("log".into(), json!({"level": settings.log_level}));
    if settings.enable_ntp {
        let detour = if settings.ntp_outbound == tags::PROXY {
            tags::PROXY
        } else {
            tags::DIRECT
        };
        config.insert(
            "ntp".into(),
            json!({
                "enabled": true,
                "server": settings.ntp_server_address,
                "server_port": settings.ntp_server_port,
                "interval": settings.ntp_interval,
                "detour": detour,
            }),
        );
    }
    config.insert(
        "certificate".into(),
        json!({"store": if settings.use_mozilla_certs { "mozilla" } else { "system" }}),
    );
    let (inbounds, tun_ipv4_cidr) = build_inbounds(&ctx);
    // Xray hands traffic back to sing-box through these.
    let mut inbounds = inbounds;
    if let Value::Array(list) = &mut inbounds {
        list.extend(bridges.sing_inbounds(xray::TagScheme::ByIngress));
    }
    config.insert("inbounds".into(), inbounds);

    let mut outbounds: Vec<Value> = ctx
        .route_outbounds
        .iter()
        .cloned()
        .map(Value::Object)
        .collect();
    outbounds.push(json!({"type": "direct", "tag": tags::DIRECT}));
    if ctx.l3_bridge {
        // The Linux kill switch recognises the bridge tun by this name prefix.
        outbounds
            .push(json!({"type": "bridge", "tag": tags::L3_DIRECT, "bridge_name": "throne-br"}));
    }
    config.insert(
        "endpoints".into(),
        ctx.endpoints
            .iter()
            .cloned()
            .map(Value::Object)
            .collect::<Vec<_>>()
            .into(),
    );
    config.insert("outbounds".into(), outbounds.into());
    config.insert("dns".into(), dns::build_dns_section(&ctx));
    let (mut route_section, mut rule_origins) = build_route(&ctx);
    // The bridges' rules lead, so no other rule takes their traffic; a verbatim raw route takes none.
    if let Some(Value::Array(rules)) = route_section.get_mut("rules").filter(|_| !verbatim) {
        let bridge_rules = bridges.sing_route_rules(xray::TagScheme::ByIngress);
        if !rule_origins.is_empty() {
            let bridge = throne_model::route::RuleOrigin::new(
                throne_model::route::RuleOriginKind::XrayBridge,
                "",
            );
            rule_origins.splice(0..0, std::iter::repeat_n(bridge, bridge_rules.len()));
        }
        rules.splice(0..0, bridge_rules);
        if rule_origins.len() != rules.len() {
            rule_origins.clear();
        }
    }
    config.insert("route".into(), route_section);
    config.insert("experimental".into(), build_experimental(settings));
    if let Some(services) = build_services(settings) {
        config.insert("services".into(), services);
    }
    let xray_config = xray::build_config(&xray_outbounds, &bridges, xray_full_config, settings)?;
    let xray_dns_strategy = if xray_config.is_some() || !xray_full_configs.is_empty() {
        let direct = direct_domain_resolver_for(settings, &ctx.dns, ctx.route_owns_dns);
        xray::outbound_domain_strategy(settings, direct["strategy"].as_str().unwrap_or_default())
            .to_owned()
    } else {
        String::new()
    };
    Ok(BuildOutput {
        config: Value::Object(config),
        traffic,
        tun_ipv4_cidr,
        xray: xray_config,
        xray_dns_strategy,
        xray_full_configs,
        auto_selector,
        rule_origins,
        vpn_endpoint_profiles,
        extra_core,
    })
}

/// `resolveExtraCoreProfile` and the `extraCoreData` it gives: the started extra core, or a chain's entry
/// hop when that is one. A program path that does not resolve (`canonicalFilePath` empty) runs nothing.
fn extra_core_for(env: &chain::ChainEnv) -> Option<ExtraCore> {
    let ent = match env.ent.kind() {
        "extracore" => env.ent.clone(),
        "chain" => {
            let first = *chain::chain_list(env.ent).first()?;
            env.profile(first).filter(|o| o.kind() == "extracore")?
        }
        _ => return None,
    };
    let bean = ent.json();
    let text = |k: &str| {
        bean.get(k)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    let path = canonical_file_path(&text("extra_core_path"));
    if path.is_empty() {
        return None;
    }
    Some(ExtraCore {
        path,
        args: text("extra_core_args"),
        config: text("extra_core_conf"),
        no_log: bean
            .get("no_logs")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    })
}

/// `QFileInfo::canonicalFilePath`: absolute, symlinks resolved, '/' separators; empty when nothing is there.
pub fn canonical_file_path(path: &str) -> String {
    if path.is_empty() {
        return String::new();
    }
    let Ok(canonical) = std::fs::canonicalize(path) else {
        return String::new();
    };
    let text = canonical.to_string_lossy().into_owned();
    if cfg!(windows) {
        // Qt never shows the verbatim prefix.
        let text = if let Some(unc) = text.strip_prefix(r"\\?\UNC\") {
            format!(r"\\{unc}")
        } else {
            text.strip_prefix(r"\\?\").unwrap_or(&text).to_owned()
        };
        return text.replace('\\', "/");
    }
    text
}

/// `extraCoreProcessPaths`: sing-box matches `process_path` against the OS-native form.
pub(crate) fn extra_core_process_paths(path: &str) -> Value {
    let path = if cfg!(windows) {
        path.replace('/', "\\")
    } else {
        path.to_owned()
    };
    json!([path])
}

/// `proxyPathUsesXray` for a started selector, or a chain holding one: a planned member, a member's group
/// proxy, another chain hop, or the chain's own group proxies run on Xray.
fn selector_path_uses_xray(
    env: &autoselector::SelectorEnv,
    outbound: &Outbound,
    group: &Group,
    plan: &throne_model::autoselector::Plan,
) -> bool {
    let uses_xray = |id: i64| {
        (env.rows)(id).is_some_and(|p| {
            throne_model::autoselector::is_xray(&p.outbound)
                || throne_model::autoselector::is_xray_full_config(&p.outbound)
        })
    };
    if outbound.kind() != "chain" {
        return env.selector_uses_xray(plan);
    }
    let hops = chain::chain_list(outbound)
        .into_iter()
        .any(|id| match (env.rows)(id) {
            Some(hop) if hop.profile_type == "autoselector" => {
                env.selector_uses_xray(&env.plan(&hop))
            }
            Some(_) => uses_xray(id),
            None => false,
        });
    hops || [group.front_proxy_id, group.landing_proxy_id]
        .into_iter()
        .any(|id| id >= 0 && uses_xray(id))
}

/// `buildInboundSection`; also returns the Tun's IPv4 CIDR.
fn build_inbounds(ctx: &Ctx) -> (Value, String) {
    let s = ctx.settings;
    let mut inbounds: Vec<Value> = Vec::new();
    if !s.disable_mixed_inbound {
        let mut mixed = json!({
            "tag": tags::MIXED_IN,
            "type": "mixed",
            "listen": s.inbound_address,
            "listen_port": s.inbound_socks_port,
        });
        if s.inbound_auth {
            mixed["users"] = json!([{"username": s.inbound_user, "password": s.inbound_pass}]);
        }
        inbounds.push(mixed);
    }
    let mut tun_ipv4_cidr = String::new();
    if ctx.tun {
        tun_ipv4_cidr = s.vpn_tun_ipv4_cidr.clone();
        let mut tun = json!({
            "tag": tags::TUN_IN,
            "type": "tun",
            "interface_name": if ctx.host.os == Os::Darwin { "" } else { "throne-tun" },
            "auto_route": true,
            "mtu": s.vpn_mtu,
            "strict_route": s.vpn_strict_route,
        });
        if ctx.host.os == Os::Linux && s.vpn_auto_redirect {
            tun["auto_redirect"] = true.into();
        }
        let mut address = vec![s.vpn_tun_ipv4_cidr.clone()];
        if s.vpn_ipv6 {
            address.push(s.vpn_tun_ipv6_cidr.clone());
        }
        tun["address"] = address.into();
        let mut exclude: Vec<String> = Vec::new();
        let mut exclude_sets: Vec<String> = Vec::new();
        if !s.disable_private_range_bypass {
            exclude.extend(["127.0.0.0/8".to_owned(), "255.255.255.255/32".to_owned()]);
            if !ctx.private_ranges_as_rule_set {
                exclude.extend(ctx.bypassed_private_ranges.iter().cloned());
            }
        }
        if ctx.private_ranges_as_rule_set {
            exclude_sets.push(tags::PRIVATE_RANGES_RULE_SET.into());
        }
        // The kill switch drops what leaves outside the Tun and the core, so direct IPs must reach the direct outbound.
        if s.enable_tun_routing && !s.kill_switch {
            for item in &ctx.direct_ips.ip_cidrs {
                let mut text = item.trim().to_owned();
                // The route rule drops a bare IPv6's zone, so the exclusion must too.
                if let Some(zone) = text.find('%')
                    && zone > 0
                    && text[..zone].contains(':')
                    && !text.contains('/')
                {
                    text.truncate(zone);
                }
                let prefix = net::route_exclude_prefix(&text);
                if !prefix.is_empty() {
                    exclude.push(prefix);
                }
            }
            exclude_sets.extend(ctx.direct_ips.rule_sets.iter().cloned());
        }
        // An IPv4-only Tun's strict route rejects every IPv6 flow, [::1] included.
        if ctx.host.os == Os::Linux && s.vpn_strict_route && !s.vpn_ipv6 {
            exclude.push("::1/128".into());
        }
        tun["route_exclude_address"] = exclude.into();
        if !exclude_sets.is_empty() {
            tun["route_exclude_address_set"] = exclude_sets.into();
        }
        inbounds.push(tun);
    }
    inbounds.insert(
        0,
        json!({
            "tag": tags::DNS_IN,
            "type": "direct",
            "listen": if s.core_dns_in_lan { "::" } else { "127.0.0.1" },
            "listen_port": s.core_dns_in_port,
        }),
    );
    if system_dns_inbound(ctx) {
        inbounds.insert(
            0,
            json!({"tag": tags::DNS_SYSTEM, "type": "direct", "listen": "127.0.0.53", "listen_port": 53, "reuse_addr": true}),
        );
    }
    if let Ok(Value::Object(custom)) = serde_json::from_str::<Value>(&s.custom_inbound)
        && let Some(Value::Array(extra)) = custom.get("inbounds")
    {
        inbounds.extend(extra.iter().cloned());
    }
    (inbounds.into(), tun_ipv4_cidr)
}

/// `systemDnsInbound`: macOS points its system resolver at this lo0 alias while Tun runs.
fn system_dns_inbound(ctx: &Ctx) -> bool {
    ctx.host.os == Os::Darwin && ctx.tun
}

/// `directDomainResolver` with `getDirectDomainStrategy`.
pub(crate) fn direct_domain_resolver_for(
    settings: &Settings,
    dns: &RouteDns,
    route_owns_dns: bool,
) -> Value {
    let strategy = if dns.direct_dns_disable_ipv6 && (route_owns_dns || !settings.use_dns_object) {
        "ipv4_only".to_owned()
    } else {
        settings.default_domain_strategy.clone()
    };
    json!({"server": tags::DNS_DIRECT, "strategy": strategy})
}

fn direct_domain_resolver(ctx: &Ctx) -> Value {
    direct_domain_resolver_for(ctx.settings, &ctx.dns, ctx.route_owns_dns)
}

/// `get_jsdelivr_link`: raw.githubusercontent.com links through the chosen jsDelivr mirror.
pub fn jsdelivr_link(link: &str, mirror: i64) -> String {
    use throne_model::settings::mirrors;
    if mirror == mirrors::GITHUB {
        return link.to_owned();
    }
    let Ok(url) = url::Url::parse(link) else {
        return link.to_owned();
    };
    if url.host_str() != Some("raw.githubusercontent.com") {
        return link.to_owned();
    }
    let mut result = match mirror {
        mirrors::GCORE => "https://gcore.jsdelivr.net/gh",
        mirrors::QUANTIL => "https://quantil.jsdelivr.net/gh",
        mirrors::FASTLY => "https://fastly.jsdelivr.net/gh",
        mirrors::CDN => "https://cdn.jsdelivr.net/gh",
        _ => "https://testingcf.jsdelivr.net/gh",
    }
    .to_owned();
    for (index, item) in url.path().split('/').filter(|s| !s.is_empty()).enumerate() {
        result.push(if index == 2 { '@' } else { '/' });
        result.push_str(item);
    }
    result
}

/// `buildRouteSection` for a structured routing profile, with each rule's origin.
fn build_route(ctx: &Ctx) -> (Value, Vec<throne_model::route::RuleOrigin>) {
    use throne_model::route::{RuleOrigin, RuleOriginKind as Kind};
    let s = ctx.settings;
    let mut rules: Vec<Value> = Vec::new();
    let mut origins: Vec<RuleOrigin> = Vec::new();
    let push = |rules: &mut Vec<Value>,
                origins: &mut Vec<RuleOrigin>,
                rule: Value,
                kind: Kind,
                name: &str| {
        rules.push(rule);
        origins.push(RuleOrigin::new(kind, name));
    };
    let raw = ctx.raw_route.as_ref();
    let raw_origins = |count: usize| -> Vec<RuleOrigin> {
        (0..count)
            .map(|i| RuleOrigin {
                kind: Kind::RawRule,
                profile_rule: i as i64,
                name: String::new(),
            })
            .collect()
    };
    let raw_rules = || -> Vec<Value> {
        raw.and_then(|r| r.get("rules"))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    };
    // A verbatim raw route goes in as written; only the endpoint gates, whose tags the user cannot name, join it.
    if let Some(raw) = raw.filter(|_| ctx.route.prevent_modifications) {
        let mut route = raw.clone();
        let mut raw_rules = raw_rules();
        origins = raw_origins(raw_rules.len());
        if !ctx.vpn.aux_tags.is_empty() {
            for tag in &ctx.vpn.aux_tags {
                raw_rules.push(json!({"preferred_by": [tag], "action": "route", "outbound": tag}));
                origins.push(RuleOrigin::new(Kind::EndpointGate, tag));
            }
            route.insert("rules".into(), raw_rules.into());
        }
        return (Value::Object(route), origins);
    }
    // The extra core's own traffic goes out direct.
    if !ctx.extra_core_path.is_empty() {
        push(
            &mut rules,
            &mut origins,
            json!({"action": "route", "process_path": extra_core_process_paths(&ctx.extra_core_path), "outbound": tags::DIRECT}),
            Kind::ExtraCore,
            "",
        );
    }
    if system_dns_inbound(ctx) {
        push(
            &mut rules,
            &mut origins,
            json!({"inbound": tags::DNS_SYSTEM, "action": "hijack-dns"}),
            Kind::SystemDns,
            "",
        );
    }
    // A raw route brings its own sniff, resolve and DNS hijack, if any.
    if raw.is_none() {
        push(
            &mut rules,
            &mut origins,
            json!({"action": "sniff"}),
            Kind::Sniff,
            "",
        );
        if !s.resolve_domain_strategy.is_empty() {
            push(
                &mut rules,
                &mut origins,
                json!({"inbound": [tags::MIXED_IN, tags::TUN_IN], "action": "resolve", "strategy": s.resolve_domain_strategy}),
                Kind::Resolve,
                "",
            );
        }
        push(
            &mut rules,
            &mut origins,
            json!({"protocol": "dns", "action": "hijack-dns"}),
            Kind::DnsHijack,
            "",
        );
    }
    push(
        &mut rules,
        &mut origins,
        json!({"inbound": tags::DNS_IN, "action": "reject"}),
        Kind::DnsInboundReject,
        "",
    );
    let (mut profile_rules, mut profile_origins) = if raw.is_some() {
        let rules = raw_rules();
        let origins = raw_origins(rules.len());
        (rules, origins)
    } else {
        let (rules, sources) =
            rules::route_rules_indexed(&ctx.route.rules, &ctx.outbound_map, s.adblock_enable);
        let origins: Vec<RuleOrigin> = sources
            .iter()
            .map(
                |&i| match usize::try_from(i).ok().and_then(|i| ctx.route.rules.get(i)) {
                    Some(rule) => RuleOrigin {
                        kind: Kind::ProfileRule,
                        profile_rule: i,
                        name: rule.name.clone(),
                    },
                    None => RuleOrigin::new(Kind::AdBlock, ""),
                },
            )
            .collect();
        (rules, origins)
    };
    if ctx.l3_bridge {
        profile_rules = rules::with_l3_bridge_twins_tracked(profile_rules, &mut profile_origins);
    }
    let origins_known = profile_origins.len() == profile_rules.len();
    rules.extend(profile_rules.iter().cloned());
    origins.extend(profile_origins);

    let def_out = ctx.route.default_outbound_id;
    let final_tag = match raw {
        // `QJsonValue::toString`: a final the translation left alone is no tag.
        Some(raw) => match raw.get("final") {
            Some(v) => v.as_str().unwrap_or_default().to_owned(),
            None => tags::PROXY.to_owned(),
        },
        None => match def_out {
            BLOCK_ID => tags::DIRECT.to_owned(),
            WARP_BYPASS_ID => if ctx.warp_wrap {
                tags::WARP_BYPASS
            } else {
                tags::PROXY
            }
            .to_owned(),
            id => outbound_id_to_string(id).to_owned(),
        },
    };
    // Each routing-profile endpoint gets its gate unless an endpoint rule the user positioned emitted it.
    let carries_gate = |tag: &str| {
        profile_rules.iter().any(|r| {
            r.get("preferred_by")
                .and_then(Value::as_array)
                .is_some_and(|p| p.iter().any(|t| t.as_str() == Some(tag)))
        })
    };
    let aux_rules: Vec<Value> = ctx
        .vpn
        .aux_tags
        .iter()
        .filter(|tag| raw.is_some() || !carries_gate(tag))
        .map(|tag| json!({"preferred_by": [tag], "action": "route", "outbound": tag}))
        .collect();
    for rule in aux_rules {
        let tag = rule["outbound"].as_str().unwrap_or_default().to_owned();
        push(&mut rules, &mut origins, rule, Kind::EndpointGate, &tag);
    }
    if ctx.l3_bridge && final_tag == tags::DIRECT && (raw.is_some() || def_out == DIRECT_ID) {
        push(
            &mut rules,
            &mut origins,
            json!({"preferred_by": [tags::L3_DIRECT], "action": "route", "outbound": tags::L3_DIRECT}),
            Kind::L3Bridge,
            "",
        );
    }
    // A tunnel that only carries its advertised routes: final still names it, but nothing unmatched may
    // reach it. A hostname destination has no address for preferred_by to match until it is resolved.
    if !ctx.test && ctx.vpn.gate_tags.contains(&final_tag) {
        let mut resolve = json!({"action": "resolve"});
        if !s.resolve_domain_strategy.is_empty() {
            resolve["strategy"] = s.resolve_domain_strategy.clone().into();
        }
        push(
            &mut rules,
            &mut origins,
            resolve,
            Kind::TunnelGate,
            &final_tag,
        );
        push(
            &mut rules,
            &mut origins,
            json!({"preferred_by": [final_tag], "action": "route", "outbound": final_tag}),
            Kind::TunnelGate,
            &final_tag,
        );
        push(
            &mut rules,
            &mut origins,
            json!({"action": "reject"}),
            Kind::TunnelGate,
            &final_tag,
        );
    }
    if raw.is_none() && def_out == BLOCK_ID {
        push(
            &mut rules,
            &mut origins,
            json!({"action": "reject"}),
            Kind::BlockFinal,
            "",
        );
    }
    if !origins_known || origins.len() != rules.len() {
        origins.clear();
    }

    let mut rule_sets = rules::rule_set_entries(&ctx.needed_rule_sets, s.ruleset_mirror);
    if s.adblock_enable {
        rule_sets.push(json!({
            "type": "remote",
            "tag": tags::ADBLOCK_RULE_SET,
            "format": "binary",
            "url": jsdelivr_link("https://raw.githubusercontent.com/217heidai/adblockfilters/main/rules/adblocksingbox.srs", s.ruleset_mirror),
        }));
    }
    if ctx.private_ranges_as_rule_set {
        rule_sets.push(json!({
            "type": "inline",
            "tag": tags::PRIVATE_RANGES_RULE_SET,
            "rules": [{"ip_cidr": ctx.bypassed_private_ranges}],
        }));
    }
    // A raw route's own rule-sets follow ours.
    if let Some(Value::Array(own)) = raw.and_then(|r| r.get("rule_set")) {
        rule_sets.extend(own.iter().cloned());
    }

    // A raw route keeps its own keys; the ones Throne sets fill only what it leaves out.
    let mut route = raw.cloned().unwrap_or_default();
    route.insert("rules".into(), rules.into());
    route.insert("rule_set".into(), rule_sets.into());
    if raw.is_none() {
        route.insert("final".into(), final_tag.into());
    } else {
        route.entry("final").or_insert_with(|| tags::PROXY.into());
    }
    if s.enable_stats {
        route.entry("find_process").or_insert(true.into());
    }
    route
        .entry("default_domain_resolver")
        .or_insert_with(|| direct_domain_resolver(ctx));
    if ctx.tun {
        route.entry("auto_detect_interface").or_insert(true.into());
    }
    (Value::Object(route), origins)
}

/// `buildExperimentalSection`.
fn build_experimental(s: &Settings) -> Value {
    let mut experimental = Map::new();
    if s.core_box_clash_api > 0 {
        let mut host = s.core_box_clash_listen_addr.trim().to_owned();
        if host.is_empty() {
            host = "127.0.0.1".into();
        } else if net::is_ipv6_literal(&host, true) {
            host = format!("[{host}]");
        }
        experimental.insert(
            "clash_api".into(),
            json!({
                "external_controller": format!("{host}:{}", s.core_box_clash_api),
                "secret": s.core_box_clash_api_secret,
                "external_ui": "dashboard",
            }),
        );
    }
    // Always on: it backs the remote rule-set cache and the auto-selector's last pick.
    experimental.insert(
        "cache_file".into(),
        json!({"enabled": true, "store_fakeip": s.dns_persist_cache, "store_dns": s.dns_persist_cache}),
    );
    Value::Object(experimental)
}

/// `buildServicesSection`: the `api` service is what gives the core its traffic tracker.
fn build_services(s: &Settings) -> Option<Value> {
    let dashboard = s.core_box_api_port > 0;
    if !dashboard && !s.enable_stats {
        return None;
    }
    let mut api = json!({
        "type": "api",
        "listen": "127.0.0.1",
        "listen_port": if dashboard { s.core_box_api_port } else { 0 },
        "secret": s.core_box_api_secret,
    });
    if dashboard {
        api["access_control_allow_origin"] =
            json!([format!("http://127.0.0.1:{}", s.core_box_api_port)]);
        api["dashboard"] = json!({"enabled": true, "path": API_DASHBOARD_DIR});
    }
    Some(json!([api]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn linux() -> Host {
        Host {
            os: Os::Linux,
            systemd_resolved: true,
        }
    }

    fn input<'a>(
        settings: &'a Settings,
        outbound: &'a Outbound,
        group: &'a Group,
        route: &'a RouteProfile,
        tun: bool,
    ) -> BuildInput<'a> {
        BuildInput {
            settings,
            outbound,
            group,
            route: Some(route),
            tun,
            host: linux(),
            lookup: &|_| None,
            rows: &|_| None,
            profile_id: 1,
            profile_name: "p",
            groups: &[],
        }
    }

    /// Throne 1.4.5's `-dump-configs` output for this profile with default settings on a
    /// systemd-resolved Linux host (parity/fixtures/supported-types.json, profile 1).
    #[test]
    fn default_settings_match_throne_1_4_5() {
        let settings = Settings {
            core_box_api_secret: "<volatile>".into(),
            ..Settings::default()
        };
        let mut o = Outbound::new("shadowsocks");
        for (k, v) in [
            ("tag", json!("ss aes")),
            ("server", json!("203.0.113.10")),
            ("server_port", json!(8388)),
            ("method", json!("aes-128-gcm")),
            ("password", json!("pw")),
        ] {
            o.set(k, v);
        }
        let out = build(&input(
            &settings,
            &o,
            &Group::default(),
            &RouteProfile::default_chain(),
            false,
        ))
        .unwrap();
        let expected = json!({
            "certificate": {"store": "system"},
            "dns": {
                "cache_capacity": 65536,
                "rules": [
                    {"action": "predefined", "answer": ["*. IN A 127.0.0.1"], "domain": "localhost", "query_type": "A", "rcode": "NOERROR"},
                    {"action": "predefined", "domain": "localhost", "query_type": "AAAA", "rcode": "NXDOMAIN"},
                    {"action": "route", "server": "dns-remote"}
                ],
                "servers": [
                    {"detour": "proxy", "domain_resolver": "dns-local", "path": "/dns-query", "server": "8.8.8.8", "tag": "dns-remote", "type": "https"},
                    {"domain_resolver": "dns-local", "tag": "dns-direct", "type": "local"},
                    {"tag": "dns-local", "type": "local"}
                ]
            },
            "endpoints": [],
            "experimental": {"cache_file": {"enabled": true, "store_dns": false, "store_fakeip": false}},
            "inbounds": [
                {"listen": "127.0.0.1", "listen_port": 5533, "tag": "dns-in", "type": "direct"},
                {"listen": "127.0.0.1", "listen_port": 2080, "tag": "mixed-in", "type": "mixed"}
            ],
            "log": {"level": "info"},
            "outbounds": [
                {"method": "aes-128-gcm", "password": "pw", "server": "203.0.113.10", "server_port": 8388, "tag": "proxy", "type": "shadowsocks"},
                {"tag": "direct", "type": "direct"}
            ],
            "route": {
                "default_domain_resolver": {"server": "dns-direct", "strategy": ""},
                "final": "proxy",
                "find_process": true,
                "rule_set": [],
                "rules": [{"action": "sniff"}, {"action": "hijack-dns", "protocol": "dns"}, {"action": "reject", "inbound": "dns-in"}]
            },
            "services": [{"listen": "127.0.0.1", "listen_port": 0, "secret": "<volatile>", "type": "api"}]
        });
        assert_eq!(out.config, expected);
        assert_eq!(out.tun_ipv4_cidr, "");
        use throne_model::route::RuleOriginKind as K;
        let kinds: Vec<K> = out.rule_origins.iter().map(|o| o.kind).collect();
        assert_eq!(kinds, [K::Sniff, K::DnsHijack, K::DnsInboundReject]);
    }

    #[test]
    fn rule_origins_follow_the_rules() {
        use throne_model::route::{RouteRule, RuleOriginKind as K};
        let settings = Settings {
            adblock_enable: true,
            ..Settings::default()
        };
        let o = throne_model::parse_link("trojan://p@t.example:443?security=tls#T").unwrap();
        let mut route = RouteProfile::default_chain();
        route.rules = vec![
            RouteRule {
                name: "lan".into(),
                ip_cidr: vec!["10.0.0.0/8".into()],
                outbound_id: DIRECT_ID,
                action: "route".into(),
                ..RouteRule::default()
            },
            RouteRule {
                name: "off".into(),
                disabled: true,
                domain: vec!["x.example".into()],
                action: "route".into(),
                ..RouteRule::default()
            },
        ];
        route.default_outbound_id = BLOCK_ID;
        let out = build(&input(&settings, &o, &Group::default(), &route, false)).unwrap();
        let rules = out.config["route"]["rules"].as_array().unwrap();
        assert_eq!(out.rule_origins.len(), rules.len());
        let kinds: Vec<K> = out.rule_origins.iter().map(|o| o.kind).collect();
        assert_eq!(
            kinds,
            [
                K::Sniff,
                K::DnsHijack,
                K::DnsInboundReject,
                K::AdBlock,
                K::ProfileRule,
                K::BlockFinal
            ]
        );
        assert_eq!(out.rule_origins[4].name, "lan");
        assert_eq!(out.rule_origins[4].profile_rule, 0);
    }

    #[test]
    fn tun_on_linux_with_resolved() {
        // Pinned: Throne's default differs on Windows.
        let settings = Settings {
            vpn_strict_route: false,
            ..Settings::default()
        };
        let o = throne_model::parse_link("trojan://p@t.example:443#T").unwrap();
        let out = build(&input(
            &settings,
            &o,
            &Group::default(),
            &RouteProfile::default_chain(),
            true,
        ))
        .unwrap();
        let c = &out.config;
        assert_eq!(out.tun_ipv4_cidr, "172.19.0.1/24");
        assert_eq!(
            c["inbounds"][2]["route_exclude_address"],
            json!(["127.0.0.0/8", "255.255.255.255/32"])
        );
        assert_eq!(
            c["inbounds"][2]["route_exclude_address_set"],
            json!(["throne-private-ranges"])
        );
        assert_eq!(
            c["route"]["rule_set"][0]["rules"][0]["ip_cidr"][0],
            json!("10.0.0.0/8")
        );
        assert_eq!(c["route"]["auto_detect_interface"], json!(true));
        // resolved + Tun: `local` becomes `underlying`.
        assert_eq!(c["dns"]["servers"][1]["type"], json!("underlying"));
    }

    #[test]
    fn gaps_and_refusals() {
        let settings = Settings::default();
        let o = throne_model::parse_link("trojan://p@t.example:443#T").unwrap();
        let route = RouteProfile {
            is_raw: true,
            raw_route: "{}".into(),
            ..RouteProfile::default_chain()
        };
        assert_eq!(
            build(&input(&settings, &o, &Group::default(), &route, false)),
            Err(BuildError::Refused(
                "Raw routing profile is not a valid JSON object".into()
            ))
        );
        let group = Group::default();
        let mut b = input(&settings, &o, &group, &route, false);
        b.route = None;
        assert!(matches!(build(&b), Err(BuildError::Refused(_))));
        let bogus = Outbound::new("bogus");
        let r = RouteProfile::default_chain();
        assert_eq!(
            build(&input(&settings, &bogus, &Group::default(), &r, false)),
            Err(BuildError::NotPorted("bogus profiles".into()))
        );
    }

    #[test]
    fn raw_routes() {
        let settings = Settings::default();
        let o = throne_model::parse_link("trojan://p@t.example:443#T").unwrap();
        let raw = json!({
            "rules": [{"domain": ["d.example"], "outbound": -2}, {"domain": ["x.example"], "outbound": -9}],
            "rule_set": [{"type": "inline", "tag": "own", "rules": []}],
            "find_process": false,
        });
        let route = RouteProfile {
            is_raw: true,
            raw_route: raw.to_string(),
            ..RouteProfile::default_chain()
        };
        let out = build(&input(&settings, &o, &Group::default(), &route, false)).unwrap();
        let r = &out.config["route"];
        let rules = r["rules"].as_array().unwrap();
        // No sniff, resolve or DNS hijack of Throne's; unknown ids go to the proxy.
        assert_eq!(rules[0], json!({"inbound": "dns-in", "action": "reject"}));
        assert_eq!(rules[1]["outbound"], "direct");
        assert_eq!(rules[2]["outbound"], "proxy");
        assert_eq!(r["final"], "proxy");
        assert_eq!(r["find_process"], false);
        assert_eq!(
            r["rule_set"],
            json!([{"type": "inline", "tag": "own", "rules": []}])
        );
        assert_eq!(
            out.rule_origins[1].kind,
            throne_model::route::RuleOriginKind::RawRule
        );

        let verbatim = RouteProfile {
            prevent_modifications: true,
            ..route
        };
        let out = build(&input(&settings, &o, &Group::default(), &verbatim, false)).unwrap();
        assert_eq!(
            out.config["route"],
            json!({
                "rules": [{"domain": ["d.example"], "outbound": "direct"}, {"domain": ["x.example"], "outbound": "proxy"}],
                "rule_set": [{"type": "inline", "tag": "own", "rules": []}],
                "find_process": false,
            })
        );
    }

    #[test]
    fn extra_core_and_direct() {
        let settings = Settings::default();
        let r = RouteProfile::default_chain();
        let dir = std::env::temp_dir();
        let xc = Outbound::from_json(
            json!({"type": "extracore", "name": "x", "socks_port": 2080,
                   "extra_core_path": dir.to_string_lossy(), "extra_core_args": "%s", "no_logs": true})
            .as_object()
            .unwrap()
            .clone(),
        );
        let out = build(&input(&settings, &xc, &Group::default(), &r, false)).unwrap();
        assert_eq!(
            out.config["outbounds"][0],
            json!({"type": "socks", "server": "127.0.0.1", "server_port": 2080, "tag": "proxy"})
        );
        let extra = out.extra_core.unwrap();
        assert_eq!(extra.path, canonical_file_path(&dir.to_string_lossy()));
        assert!(extra.no_log);
        let rules = out.config["route"]["rules"].as_array().unwrap();
        assert_eq!(
            rules[0]["process_path"],
            extra_core_process_paths(&extra.path)
        );
        assert_eq!(rules[0]["outbound"], "direct");
        assert!(
            out.config["dns"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["process_path"] == extra_core_process_paths(&extra.path))
        );
        // A program that is not there runs nothing.
        let missing = Outbound::from_json(
            json!({"type": "extracore", "extra_core_path": "/nonexistent/throne-core"})
                .as_object()
                .unwrap()
                .clone(),
        );
        let out = build(&input(&settings, &missing, &Group::default(), &r, false)).unwrap();
        assert_eq!(out.extra_core, None);
        assert_eq!(out.config["outbounds"][0]["server_port"], 1080);

        let direct = Outbound::from_json(
            json!({"type": "direct", "tag": "d", "bind_interface": "eth9", "inet4_bind_address": " 192.0.2.1 "})
                .as_object()
                .unwrap()
                .clone(),
        );
        let out = build(&input(&settings, &direct, &Group::default(), &r, false)).unwrap();
        assert_eq!(
            out.config["outbounds"][0],
            json!({"type": "direct", "bind_interface": "eth9", "inet4_bind_address": "192.0.2.1", "tag": "proxy"})
        );
    }

    #[test]
    fn jsdelivr_mirrors() {
        let link = "https://raw.githubusercontent.com/217heidai/adblockfilters/main/rules/adblocksingbox.srs";
        assert_eq!(
            jsdelivr_link(link, 1),
            "https://testingcf.jsdelivr.net/gh/217heidai/adblockfilters@main/rules/adblocksingbox.srs"
        );
        assert_eq!(jsdelivr_link(link, 0), link);
    }
}
