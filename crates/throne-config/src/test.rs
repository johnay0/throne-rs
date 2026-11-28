//! Test configs (`buildTestConfigImpl` in `src/configs/generate_test.cpp`): one sing-box box holding
//! every tested profile under its own `proxy-<n>-<hop>` tags, for latency, exit-IP and speed probes.

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};
use throne_model::{Group, Outbound, RouteDns, RouteProfile, Settings};

use crate::chain::{ChainEnv, build_sing_chain, chain_list, main_hop_ids, resolve_hops};
use crate::{BuildError, Ctx, Host, SUPPORTED_TYPES, direct_domain_resolver_for, rules, tags};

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
    /// Profiles skipped as untestable or failed to build, with Throne's reason; they count as failed.
    pub skipped: Vec<(i64, String)>,
}

enum Candidate {
    Build,
    Skip(&'static str),
}

/// `classifyTestCandidate` for the types throne-rs knows.
fn classify(
    p: &TestProfile,
    lookup: &dyn Fn(i64) -> Option<(Outbound, Group)>,
) -> Result<Candidate, BuildError> {
    let kind = p.outbound.kind();
    Ok(match kind {
        "extracore" => Candidate::Skip("Skipping extra-core conf"),
        "tailscale" => Candidate::Skip("Skipping Tailscale conf"),
        "autoselector" => Candidate::Skip("Skipping auto selector conf (test its members instead)"),
        "chain" => {
            for hop in chain_list(p.outbound) {
                match lookup(hop).map(|(o, _)| o.kind().to_owned()).as_deref() {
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
        k => return Err(BuildError::NotPorted(format!("{k} profiles"))),
    })
}

/// `BuildTestConfig(profiles)`.
pub fn build_test(input: &TestInput) -> Result<TestOutput, BuildError> {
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
    };

    let mut outbounds: Vec<Value> = Vec::new();
    let mut endpoints: Vec<Value> = Vec::new();
    let mut outbound_tags = Vec::new();
    let mut tag_profiles = BTreeMap::new();
    let mut skipped = Vec::new();
    let mut suffix = 1;
    for p in profiles.iter() {
        if let Candidate::Skip(reason) = classify(p, lookup)? {
            skipped.push((p.id, reason.to_owned()));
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
        let hop_ids = main_hop_ids(p.id, p.outbound, p.group);
        let prefix = format!("{}-{suffix}", tags::PROXY);
        suffix += 1;
        // A batch marks a profile that fails to build as failed and tests the rest.
        let hops = match resolve_hops(&env, &hop_ids, settings) {
            Ok(hops) => hops,
            Err(BuildError::Refused(why)) => {
                skipped.push((p.id, why));
                continue;
            }
            Err(gap) => return Err(gap),
        };
        let built = match build_sing_chain(
            &hops,
            &prefix,
            false,
            true,
            0,
            false,
            &direct_resolver,
            settings,
        ) {
            Ok(built) => built,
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
    config.insert(
        "route".into(),
        json!({"auto_detect_interface": true, "default_domain_resolver": direct_resolver}),
    );
    config.insert("inbounds".into(), json!([]));
    Ok(TestOutput {
        config: Value::Object(config),
        outbound_tags,
        tag_profiles,
        skipped,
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
        assert_eq!(out.skipped.iter().map(|s| s.0).collect::<Vec<_>>(), [2, 3]);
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
}
