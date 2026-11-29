//! Test configs (`buildTestConfigImpl` in `src/configs/generate_test.cpp`): one sing-box box holding
//! every tested profile under its own `proxy-<n>-<hop>` tags, for latency, exit-IP and speed probes.

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};
use throne_model::{Group, Outbound, RouteDns, RouteProfile, Settings};

use crate::chain::{ChainEnv, Hop, chain_list, main_hop_ids, resolve_hops};
use crate::{
    BuildError, Ctx, Host, SUPPORTED_TYPES, direct_domain_resolver_for, rules, tags, xray,
};

/// One profile to test: its id, name, bean and group.
pub struct TestProfile<'a> {
    pub id: i64,
    pub name: &'a str,
    pub outbound: &'a Outbound,
    pub group: &'a Group,
}

pub struct TestInput<'a> {
    pub settings: &'a Settings,
    pub profiles: &'a [TestProfile<'a>],
    /// The global routing profile's own DNS, if it has one (`RouteDns::Current` under `current_route_id`).
    pub route_dns: Option<RouteDns>,
    pub host: Host,
    pub lookup: &'a dyn Fn(i64) -> Option<(Outbound, Group)>,
    pub groups: &'a [Group],
}

/// `BuildTestConfigResult`, the sing-box part.
#[derive(Debug, Clone, PartialEq)]
pub struct TestOutput {
    pub config: Value,
    /// Each built profile's ingress tag, in test order.
    pub outbound_tags: Vec<String>,
    pub tag_profiles: BTreeMap<String, i64>,
    /// Profiles that failed to build, with Throne's reason; they count as failed.
    pub skipped: Vec<(i64, String)>,
    /// Profiles a test leaves alone (`testCandidate::Skip`), with the reason 1.4.5 logs; their results stay.
    pub untestable: Vec<(i64, String)>,
    /// The Xray sidecar's config when a tested hop runs on Xray.
    pub xray: Option<Value>,
    /// `xrayDnsStrategy`, set with an Xray config or a full config.
    pub xray_dns_strategy: String,
    /// Custom Xray full configs, each its own Xray instance behind a socks outbound of the box.
    pub xray_full_configs: Vec<Value>,
    /// Custom sing-box full configs (`fullConfigs`), each tested on its own through its default
    /// outbound, with its inbounds removed.
    pub full_configs: Vec<(i64, Value)>,
}

enum Candidate {
    Build,
    /// An opaque user Xray config, which gets its own Xray instance.
    XrayFullConfig,
    Skip(&'static str),
}

/// `classifyTestCandidate` for the types throne-rs knows.
fn classify(
    p: &TestProfile,
    lookup: &dyn Fn(i64) -> Option<(Outbound, Group)>,
) -> Result<Candidate, BuildError> {
    if xray::runs_on_xray(p.outbound) {
        return Ok(Candidate::Build);
    }
    if xray::is_full_config(p.outbound) {
        return Ok(Candidate::XrayFullConfig);
    }
    let kind = p.outbound.kind();
    Ok(match kind {
        "extracore" => Candidate::Skip("Skipping extra-core conf"),
        "tailscale" => Candidate::Skip("Skipping Tailscale conf"),
        "autoselector" => Candidate::Skip("Skipping auto selector conf (test its members instead)"),
        "chain" => {
            for hop in chain_list(p.outbound) {
                let hop = lookup(hop).map(|(o, _)| o);
                let kind = match &hop {
                    Some(o) if xray::is_full_config(o) => "extracore".to_owned(),
                    Some(o) => o.kind().to_owned(),
                    None => String::new(),
                };
                match Some(kind.as_str()) {
                    Some("extracore") => {
                        return Ok(Candidate::Skip(
                            "Skipping chain with terminal (extra-core or Xray full config) hop (cannot test)",
                        ));
                    }
                    Some("autoselector") => {
                        return Ok(Candidate::Skip(
                            "Skipping chain with an auto selector hop (test its members instead)",
                        ));
                    }
                    _ => {}
                }
            }
            Candidate::Build
        }
        k if SUPPORTED_TYPES.contains(&k) => Candidate::Build,
        k => return Err(crate::unported_type(k)),
    })
}

/// `TestBuildOptions`: the tag prefix of each built chain and whether the group's front and landing proxies wrap it.
pub(crate) struct TestOptions<'a> {
    pub chain_prefix: &'a str,
    pub group_hops: bool,
}

/// `BuildTestConfig(profiles)`.
pub fn build_test(input: &TestInput) -> Result<TestOutput, BuildError> {
    build_test_with(
        input,
        &TestOptions {
            chain_prefix: tags::PROXY,
            group_hops: true,
        },
    )
}

/// The test box of `BuildScanTestConfig`: throwaway copies of a scanned profile under `scan-<n>` tags, without
/// their group's front and landing proxies.
pub fn build_scan_test(input: &TestInput) -> Result<TestOutput, BuildError> {
    build_test_with(
        input,
        &TestOptions {
            chain_prefix: "scan",
            group_hops: false,
        },
    )
}

/// `buildTestConfigImpl`. Without `validate` 1.4.5 stops at the first profile that fails to build; the caller
/// reads that from `skipped`.
pub(crate) fn build_test_with(
    input: &TestInput,
    options: &TestOptions,
) -> Result<TestOutput, BuildError> {
    let TestInput {
        settings,
        profiles,
        route_dns,
        host,
        lookup,
        groups,
    } = input;
    let (dns, route_owns_dns) = match route_dns {
        Some(own) => (own.clone(), true),
        None => (RouteDns::global(settings), false),
    };
    let direct_resolver = direct_domain_resolver_for(settings, &dns, route_owns_dns);
    let route = RouteProfile::default_chain();
    // Every tested profile's hops, skipped ones too, before anything is built; a test box has no
    // dns-remote to avoid, so only the hops' own ECH resolvers take part.
    let (mut ech_query_names, mut ech_resolvers) = (Vec::new(), BTreeMap::new());
    for p in profiles.iter() {
        let hops: Vec<Outbound> = if p.outbound.kind() == "chain" {
            chain_list(p.outbound)
                .into_iter()
                .rev()
                .filter_map(|id| lookup(id).map(|(o, _)| o))
                .collect()
        } else {
            vec![p.outbound.clone()]
        };
        for need in hops.iter().filter_map(crate::beans::ech_need) {
            crate::merge_ech(&mut ech_query_names, &mut ech_resolvers, &need);
        }
    }
    let ctx = Ctx {
        settings,
        host: *host,
        tun: false,
        test: true,
        route: &route,
        dns,
        route_owns_dns,
        l3_bridge: false,
        bypassed_private_ranges: Vec::new(),
        private_ranges_as_rule_set: false,
        outbound_map: BTreeMap::new(),
        route_outbounds: Vec::new(),
        endpoints: Vec::new(),
        warp_wrap: false,
        needed_rule_sets: Vec::new(),
        dns_direct: None,
        dns_proxy: None,
        direct_ips: rules::Selectors::default(),
        proxy_uses_xray: false,
        tailscale: None,
        vpn: crate::chain::VpnNeeds::default(),
        ech_query_names,
        ech_resolvers,
        extra_core_path: String::new(),
        raw_route: None,
    };

    // Ports for the bridges, assuming every chain switches cores twice.
    let xray_count = profiles
        .iter()
        .filter(|p| xray::runs_on_xray(p.outbound))
        .count();
    let chain_count = profiles
        .iter()
        .filter(|p| p.outbound.kind() == "chain")
        .count();
    let mut ports = xray::free_ports(xray_count + 2 * chain_count).into_iter();
    let mut bridges = xray::Bridges::default();
    let mut xray_outbounds = Vec::new();

    let mut outbounds: Vec<Value> = Vec::new();
    let mut endpoints: Vec<Value> = Vec::new();
    let mut outbound_tags = Vec::new();
    let mut tag_profiles = BTreeMap::new();
    let mut skipped = Vec::new();
    let mut untestable = Vec::new();
    let mut suffix = 1;
    let mut xray_full_configs = Vec::new();
    let mut full_configs = Vec::new();
    for p in profiles.iter() {
        let candidate = classify(p, lookup)?;
        if let Candidate::Skip(reason) = candidate {
            untestable.push((p.id, reason.to_owned()));
            continue;
        }
        if p.outbound.kind() == "custom" && p.outbound.str("subtype").trim() == "fullconfig" {
            let mut obj = crate::beans::custom_object(p.outbound.json());
            obj.insert("inbounds".into(), Value::Array(Vec::new()));
            full_configs.push((p.id, Value::Object(obj)));
            continue;
        }
        let env = ChainEnv {
            lookup: *lookup,
            groups,
            ent_id: p.id,
            ent_name: p.name,
            ent: p.outbound,
            ent_gid: p.group.id,
        };
        let (prefix, hops) = if let Candidate::XrayFullConfig = candidate {
            // Its own chain, without the group's proxies, and no batch number.
            (
                format!("xrayfull-{}", p.id),
                vec![Hop::XrayFull(p.outbound.clone())],
            )
        } else {
            let no_group_hops = Group::default();
            let hop_group = if options.group_hops {
                p.group
            } else {
                &no_group_hops
            };
            let hop_ids = main_hop_ids(p.id, p.outbound, hop_group);
            let prefix = format!("{}-{suffix}", options.chain_prefix);
            suffix += 1;
            // A batch marks a profile that fails to build as failed and tests the rest.
            match resolve_hops(&env, &hop_ids, settings) {
                Ok(hops) => (prefix, hops),
                Err(BuildError::Refused(why)) => {
                    skipped.push((p.id, why));
                    continue;
                }
                Err(gap) => return Err(gap),
            }
        };
        let (sing_to_xray_port, xray_to_sing_port) = if xray::runs_on_xray(p.outbound) {
            (ports.next(), None)
        } else if p.outbound.kind() == "chain" {
            (ports.next(), ports.next())
        } else {
            (None, None)
        };
        let request = xray::ChainRequest {
            prefix: &prefix,
            include_proxy: false,
            link: true,
            start_suffix: 0,
            warp_wrap: false,
            sing_to_xray_port,
            xray_to_sing_port,
            xray_full_config_port: None,
            listeners: false,
            tail_detour: None,
            tail_resolves_via_dns: false,
            sole_xray_inbound: false,
        };
        let built = match xray::build_outbound_chain(hops, &request, &direct_resolver, settings) {
            Ok(out) => {
                xray_outbounds.extend(out.xray_outbounds);
                bridges.items.extend(out.bridges);
                // A custom Xray config (the profile, or its group's front proxy) ends this chain.
                if let Some(full) = out.xray_full_config {
                    xray_full_configs.push(Value::Object(full));
                }
                out.hops
            }
            Err(BuildError::Refused(why)) => {
                skipped.push((p.id, why));
                continue;
            }
            Err(gap) => return Err(gap),
        };
        // The ingress tag is listed even when the chain has no hops (an empty chain builds nothing).
        let ingress = format!("{prefix}-0");
        outbound_tags.push(ingress.clone());
        tag_profiles.insert(ingress, p.id);
        for hop in built {
            if hop.endpoint {
                endpoints.push(Value::Object(hop.object));
            } else {
                outbounds.push(Value::Object(hop.object));
            }
        }
    }
    outbounds.push(json!({"type": "direct", "tag": tags::DIRECT}));

    let mut config = Map::new();
    config.insert("dns".into(), crate::dns::build_dns_section(&ctx));
    config.insert("log".into(), json!({"level": settings.log_level}));
    config.insert(
        "certificate".into(),
        json!({"store": if settings.use_mozilla_certs { "mozilla" } else { "system" }}),
    );
    if settings.enable_ntp {
        // A test box never sends NTP through a proxy (`ntpViaProxy` off).
        config.insert(
            "ntp".into(),
            json!({
                "enabled": true,
                "server": settings.ntp_server_address,
                "server_port": settings.ntp_server_port,
                "interval": settings.ntp_interval,
                "detour": tags::DIRECT,
            }),
        );
    }
    config.insert("outbounds".into(), outbounds.into());
    config.insert("endpoints".into(), endpoints.into());
    let mut route =
        json!({"auto_detect_interface": true, "default_domain_resolver": direct_resolver});
    // There is no route.final here, so an unrouted bridge would exit through the batch's first outbound.
    let bridge_rules = bridges.sing_route_rules(xray::TagScheme::ByPort);
    if !bridge_rules.is_empty() {
        route["rules"] = bridge_rules.into();
    }
    config.insert("route".into(), route);
    config.insert(
        "inbounds".into(),
        bridges.sing_inbounds(xray::TagScheme::ByPort).into(),
    );
    // The test box never fills the Xray slot with a full config: each one runs on its own.
    let xray_config = xray::build_config(&xray_outbounds, &bridges, None, settings)?;
    let xray_dns_strategy = if xray_config.is_some() || !xray_full_configs.is_empty() {
        xray::outbound_domain_strategy(
            settings,
            direct_resolver["strategy"].as_str().unwrap_or_default(),
        )
        .to_owned()
    } else {
        String::new()
    };
    Ok(TestOutput {
        config: Value::Object(config),
        outbound_tags,
        tag_profiles,
        skipped,
        untestable,
        xray: xray_config,
        xray_dns_strategy,
        xray_full_configs,
        full_configs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Os;

    fn bean(v: Value) -> Outbound {
        Outbound::from_json(v.as_object().unwrap().clone())
    }

    #[test]
    fn batch_numbering_follows_throne() {
        let settings = Settings::default();
        let group = Group {
            id: 1,
            ..Group::default()
        };
        let socks = bean(json!({"type": "socks", "server": "s", "server_port": 1}));
        let selector = bean(json!({"type": "autoselector"}));
        let broken = bean(json!({"type": "chain", "list": [404]}));
        let p = |id, name, outbound| TestProfile {
            id,
            name,
            outbound,
            group: &group,
        };
        let profiles = [
            p(1, "a", &socks),
            p(2, "sel", &selector),
            p(3, "broken", &broken),
            p(4, "b", &socks),
        ];
        let out = build_test(&TestInput {
            settings: &settings,
            profiles: &profiles,
            route_dns: None,
            host: Host {
                os: Os::Linux,
                systemd_resolved: false,
            },
            lookup: &|_| None,
            groups: std::slice::from_ref(&group),
        })
        .unwrap();
        // The selector is skipped without a number; the broken chain uses one up.
        assert_eq!(out.outbound_tags, ["proxy-1-0", "proxy-3-0"]);
        assert_eq!(out.tag_profiles.get("proxy-3-0"), Some(&4));
        assert_eq!(out.skipped.iter().map(|s| s.0).collect::<Vec<_>>(), [3]);
        assert_eq!(out.untestable.iter().map(|s| s.0).collect::<Vec<_>>(), [2]);
        let tags: Vec<&str> = out.config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| o["tag"].as_str().unwrap())
            .collect();
        assert_eq!(tags, ["proxy-1-0", "proxy-3-0", "direct"]);
        // Direct DNS only, final direct.
        assert!(
            out.config["dns"]["servers"]
                .as_array()
                .unwrap()
                .iter()
                .all(|s| s["tag"] != "dns-remote")
        );
    }

    #[test]
    fn scan_tags_and_ech_resolvers() {
        let settings = Settings::default();
        let group = Group::default();
        let ech = bean(
            json!({"type": "trojan", "server": "t.example.com", "server_port": 443,
            "password": "p", "tls": {"enabled": true, "server_name": "sni.example.com",
            "ech": {"enabled": true, "resolver": "https://1.1.1.1/dns-query"}}}),
        );
        let by_dns = bean(
            json!({"type": "trojan", "server": "u.example.com", "server_port": 443,
            "password": "p", "tls": {"enabled": true, "ech": {"enabled": true}}}),
        );
        let profiles = [
            TestProfile {
                id: -1_000_000,
                name: "a",
                outbound: &ech,
                group: &group,
            },
            TestProfile {
                id: -1_000_001,
                name: "b",
                outbound: &by_dns,
                group: &group,
            },
        ];
        let out = build_scan_test(&TestInput {
            settings: &settings,
            profiles: &profiles,
            route_dns: None,
            host: Host {
                os: Os::Linux,
                systemd_resolved: false,
            },
            lookup: &|_| None,
            groups: std::slice::from_ref(&group),
        })
        .unwrap();
        assert_eq!(out.outbound_tags, ["scan-1-0", "scan-2-0"]);
        let dns = &out.config["dns"];
        // The hop's own resolver answers its HTTPS query; a test box has no dns-remote to steer clear of.
        assert_eq!(
            dns["rules"][0],
            json!({"domain": ["sni.example.com"], "query_type": ["HTTPS"], "action": "route", "server": "dns-ech-0"})
        );
        let servers = dns["servers"].as_array().unwrap();
        assert_eq!(servers.last().unwrap()["tag"], "dns-ech-0");
        assert!(!dns.to_string().contains("u.example.com"));
    }
}
