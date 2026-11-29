//! The chain editor's hop-by-hop test (`BuildChainStepTestConfig` in `src/configs/generate_test.cpp`): one test
//! box holding, for each hop of an unsaved chain, the hop dialed on its own and the hop reached through every hop
//! above it, each behind the group's front proxy, and the group's landing proxy after them.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use serde_json::json;
use throne_model::{Group, Outbound, RouteDns, Settings};

use crate::test::{TestInput, TestOptions, TestOutput, TestProfile, build_test_with};
use crate::{Host, chain, xray};

/// `kChainStepSyntheticIdBase`: the ids of the probe chains, far below every real or sentinel id.
const SYNTHETIC_ID_BASE: i64 = -2_000_000;

/// `ChainStepProbe`: which hop a probe tests (`hops.len()` stands for the group's landing proxy) and whether it
/// dials the hop on its own rather than through every hop above it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StepProbe {
    pub hop: usize,
    pub alone: bool,
}

/// The probes of a chain, each with its hop list in traffic order (the front proxy first): `addProbe` over the
/// hops top first. A hop in `invalid_hops` gets no probe and ends the path: the hops below it are dialed on their
/// own only.
pub fn step_probes(
    hops: &[i64],
    front: i64,
    landing: i64,
    invalid_hops: &BTreeSet<usize>,
) -> Vec<(Vec<i64>, StepProbe)> {
    let mut out = Vec::new();
    let mut add = |list: &[i64], probe: StepProbe| {
        let mut ids = Vec::with_capacity(list.len() + 1);
        if front >= 0 {
            ids.push(front);
        }
        ids.extend_from_slice(list);
        out.push((ids, probe));
    };
    let mut path_valid = true;
    for (i, &hop) in hops.iter().enumerate() {
        if invalid_hops.contains(&i) {
            path_valid = false;
            continue;
        }
        if i > 0 {
            add(
                &[hop],
                StepProbe {
                    hop: i,
                    alone: true,
                },
            );
        }
        if path_valid {
            add(
                &hops[..=i],
                StepProbe {
                    hop: i,
                    alone: false,
                },
            );
        }
    }
    if landing >= 0 {
        let n = hops.len();
        add(
            &[landing],
            StepProbe {
                hop: n,
                alone: true,
            },
        );
        if path_valid {
            let mut through = hops.to_vec();
            through.push(landing);
            add(
                &through,
                StepProbe {
                    hop: n,
                    alone: false,
                },
            );
        }
    }
    out
}

/// The profiles a step test checks: the hops, then the group's front and landing proxies.
pub fn step_involved(hops: &[i64], group: &Group) -> Vec<i64> {
    let mut ids = hops.to_vec();
    if group.front_proxy_id >= 0 {
        ids.push(group.front_proxy_id);
    }
    if group.landing_proxy_id >= 0 {
        ids.push(group.landing_proxy_id);
    }
    ids
}

/// The refusals `BuildChainStepTestConfig` makes before asking the core which profiles are valid.
pub fn step_precheck(
    hops: &[i64],
    group: &Group,
    lookup: &dyn Fn(i64) -> Option<(Outbound, Group)>,
) -> Result<(), String> {
    if hops.is_empty() {
        return Err("The chain has no hops".into());
    }
    let (front, landing) = (group.front_proxy_id, group.landing_proxy_id);
    for id in step_involved(hops, group) {
        let Some((hop, _)) = lookup(id) else {
            return Err(if id == front || id == landing {
                "The group's front or landing proxy no longer exists".into()
            } else {
                "A hop of the chain no longer exists".into()
            });
        };
        if hop.kind() == "extracore" || xray::is_full_config(&hop) {
            return Err(
                "Chains with an extra-core or Xray full config hop cannot be tested".into(),
            );
        }
        if hop.kind() == "autoselector" {
            return Err(
                "Chains with an auto selector cannot be tested hop by hop; test its members instead"
                    .into(),
            );
        }
    }
    Ok(())
}

pub struct ChainStepInput<'a> {
    pub settings: &'a Settings,
    /// The editor's hops, top first.
    pub hops: &'a [i64],
    /// The chain's group (its front and landing proxies lead and end every probe); a default group when gone.
    pub group: &'a Group,
    pub groups: &'a [Group],
    /// The global routing profile's own DNS, as for any test.
    pub route_dns: Option<RouteDns>,
    pub host: Host,
    pub lookup: &'a dyn Fn(i64) -> Option<(Outbound, Group)>,
    /// `invalidProfileIDs` of [`step_involved`]: the profiles the core would refuse.
    pub invalid: &'a HashSet<i64>,
}

/// `ChainStepTestBuild`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ChainStepBuild {
    pub error: String,
    /// The test box; `None` when nothing is left to probe.
    pub build: Option<TestOutput>,
    pub tag2probe: BTreeMap<String, StepProbe>,
    /// Indexes of the hops the core refuses.
    pub invalid_hops: BTreeSet<usize>,
    /// Probes that end in an OpenVPN/OpenConnect endpoint: a connected tunnel counts as reachable.
    pub vpn_endpoint_tags: Vec<String>,
    pub has_landing: bool,
}

/// `BuildChainStepTestConfig`: each probe is a chain of its own under `step-<n>`, built without the group's
/// proxies (the probe lists already hold them) and without the validation a batch test does.
pub fn build_chain_step_test(input: &ChainStepInput) -> ChainStepBuild {
    let mut out = ChainStepBuild::default();
    let group = input.group;
    if let Err(e) = step_precheck(input.hops, group, input.lookup) {
        out.error = e;
        return out;
    }
    let (front, landing) = (group.front_proxy_id, group.landing_proxy_id);
    if (front >= 0 && input.invalid.contains(&front))
        || (landing >= 0 && input.invalid.contains(&landing))
    {
        out.error =
            "The group's front or landing proxy is not valid; the log has the details".into();
        return out;
    }
    out.invalid_hops = (input.hops.iter().enumerate())
        .filter(|(_, id)| input.invalid.contains(id))
        .map(|(i, _)| i)
        .collect();
    out.has_landing = landing >= 0;

    let probes = step_probes(input.hops, front, landing, &out.invalid_hops);
    if probes.is_empty() {
        return out;
    }
    let beans: Vec<Outbound> = probes
        .iter()
        .map(|(list, _)| {
            let mut bean = Outbound::new("chain");
            bean.json_mut().insert("list".into(), json!(list));
            bean
        })
        .collect();
    let mut synth = BTreeMap::new();
    let items: Vec<TestProfile> = probes
        .iter()
        .zip(&beans)
        .enumerate()
        .map(|(k, ((list, probe), bean))| {
            let id = SYNTHETIC_ID_BASE - k as i64;
            // The exit before the front proxy was put in front: the hop under test.
            let exit = list
                .last()
                .and_then(|&id| (input.lookup)(id))
                .map(|(o, _)| o);
            synth.insert(
                id,
                (*probe, exit.is_some_and(|o| chain::is_vpn_endpoint(&o))),
            );
            TestProfile {
                id,
                name: "",
                outbound: bean,
                group,
            }
        })
        .collect();
    let built = build_test_with(
        &TestInput {
            settings: input.settings,
            profiles: &items,
            route_dns: input.route_dns.clone(),
            host: input.host,
            lookup: input.lookup,
            groups: input.groups,
        },
        &TestOptions {
            chain_prefix: "step",
            group_hops: false,
        },
    );
    let built = match built {
        Ok(b) => b,
        Err(e) => {
            out.error = e.to_string();
            return out;
        }
    };
    // Without validation the first profile that fails to build fails the whole test.
    if let Some((_, why)) = built.skipped.first() {
        out.error = why.clone();
        return out;
    }
    for (tag, id) in &built.tag_profiles {
        let Some(&(probe, vpn)) = synth.get(id) else {
            continue;
        };
        out.tag2probe.insert(tag.clone(), probe);
        if vpn {
            out.vpn_endpoint_tags.push(tag.clone());
        }
    }
    out.build = Some(built);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Os;
    use serde_json::Value;

    fn set(v: &[usize]) -> BTreeSet<usize> {
        v.iter().copied().collect()
    }

    fn lists(p: &[(Vec<i64>, StepProbe)]) -> Vec<(Vec<i64>, usize, bool)> {
        p.iter().map(|(l, s)| (l.clone(), s.hop, s.alone)).collect()
    }

    #[test]
    fn probes_without_group_proxies() {
        let p = step_probes(&[10, 20, 30], -1, -1, &set(&[]));
        assert_eq!(
            lists(&p),
            [
                (vec![10], 0, false),
                (vec![20], 1, true),
                (vec![10, 20], 1, false),
                (vec![30], 2, true),
                (vec![10, 20, 30], 2, false),
            ]
        );
    }

    #[test]
    fn probes_with_front_and_landing() {
        let p = step_probes(&[10, 20], 1, 2, &set(&[]));
        assert_eq!(
            lists(&p),
            [
                (vec![1, 10], 0, false),
                (vec![1, 20], 1, true),
                (vec![1, 10, 20], 1, false),
                (vec![1, 2], 2, true),
                (vec![1, 10, 20, 2], 2, false),
            ]
        );
    }

    #[test]
    fn an_invalid_hop_ends_the_path() {
        // Hop 2 is invalid: no probe for it, and the hops below are tested on their own only.
        let p = step_probes(&[10, 20, 30, 40], -1, 5, &set(&[1]));
        assert_eq!(
            lists(&p),
            [
                (vec![10], 0, false),
                (vec![30], 2, true),
                (vec![40], 3, true),
                (vec![5], 4, true),
            ]
        );
        // The first hop invalid: the second is dialed on its own.
        let p = step_probes(&[10, 20], -1, -1, &set(&[0]));
        assert_eq!(lists(&p), [(vec![20], 1, true)]);
        // Every hop invalid: nothing to probe.
        assert!(step_probes(&[10], -1, -1, &set(&[0])).is_empty());
    }

    fn bean(v: Value) -> Outbound {
        Outbound::from_json(v.as_object().unwrap().clone())
    }

    struct Fixture {
        settings: Settings,
        group: Group,
        rows: BTreeMap<i64, Outbound>,
    }

    impl Fixture {
        fn new(front: i64, landing: i64) -> Self {
            let socks = |port: i64| {
                bean(json!({"type": "socks", "server": "127.0.0.1", "server_port": port}))
            };
            let rows = BTreeMap::from([
                (1, socks(1001)),
                (2, socks(1002)),
                (3, socks(1003)),
                (7, socks(1007)),
                (8, socks(1008)),
                (9, bean(json!({"type": "autoselector"}))),
                (11, bean(json!({"type": "extracore"}))),
                (
                    12,
                    bean(json!({"type": "custom", "subtype": "xrayfullconfig", "config": "{}"})),
                ),
                (13, bean(json!({"type": "openvpn"}))),
            ]);
            Self {
                settings: Settings::default(),
                group: Group {
                    id: 4,
                    front_proxy_id: front,
                    landing_proxy_id: landing,
                    ..Group::default()
                },
                rows,
            }
        }

        fn build(&self, hops: &[i64], invalid: &[i64]) -> ChainStepBuild {
            let lookup = |id: i64| self.rows.get(&id).map(|o| (o.clone(), self.group.clone()));
            let invalid: HashSet<i64> = invalid.iter().copied().collect();
            build_chain_step_test(&ChainStepInput {
                settings: &self.settings,
                hops,
                group: &self.group,
                groups: std::slice::from_ref(&self.group),
                route_dns: None,
                host: Host {
                    os: Os::Linux,
                    systemd_resolved: false,
                },
                lookup: &lookup,
                invalid: &invalid,
            })
        }
    }

    fn probe(hop: usize, alone: bool) -> StepProbe {
        StepProbe { hop, alone }
    }

    #[test]
    fn build_tags_each_probe() {
        let f = Fixture::new(7, 8);
        let out = f.build(&[1, 2], &[]);
        assert_eq!(out.error, "");
        assert!(out.has_landing);
        let built = out.build.unwrap();
        assert_eq!(
            built.outbound_tags,
            ["step-1-0", "step-2-0", "step-3-0", "step-4-0", "step-5-0"]
        );
        assert_eq!(
            out.tag2probe,
            BTreeMap::from([
                ("step-1-0".to_owned(), probe(0, false)),
                ("step-2-0".to_owned(), probe(1, true)),
                ("step-3-0".to_owned(), probe(1, false)),
                ("step-4-0".to_owned(), probe(2, true)),
                ("step-5-0".to_owned(), probe(2, false)),
            ])
        );
        // The probe through both hops: the landing proxy exits, the front proxy dials first, and the group's
        // proxies are not added a second time.
        let outbounds = built.config["outbounds"].as_array().unwrap();
        let ports: Vec<i64> = outbounds
            .iter()
            .filter(|o| o["tag"].as_str().unwrap().starts_with("step-5-"))
            .map(|o| o["server_port"].as_i64().unwrap())
            .collect();
        assert_eq!(ports, [1008, 1002, 1001, 1007]);
        let detour = |tag: &str| {
            outbounds
                .iter()
                .find(|o| o["tag"] == tag)
                .and_then(|o| o["detour"].as_str())
                .map(str::to_owned)
        };
        assert_eq!(detour("step-5-0").as_deref(), Some("step-5-1"));
        assert_eq!(detour("step-5-3"), None);
    }

    #[test]
    fn build_marks_invalid_hops() {
        let f = Fixture::new(-1, -1);
        let out = f.build(&[1, 2, 3], &[2]);
        assert_eq!(out.invalid_hops, set(&[1]));
        assert!(!out.has_landing);
        assert_eq!(
            out.tag2probe.values().copied().collect::<Vec<_>>(),
            [probe(0, false), probe(2, true)]
        );
        // Every hop invalid: no box at all.
        let out = f.build(&[1], &[1]);
        assert_eq!(out.error, "");
        assert!(out.build.is_none());
        assert_eq!(out.invalid_hops, set(&[0]));
    }

    #[test]
    fn build_refusals() {
        let f = Fixture::new(7, 8);
        assert_eq!(f.build(&[], &[]).error, "The chain has no hops");
        assert_eq!(
            f.build(&[1, 99], &[]).error,
            "A hop of the chain no longer exists"
        );
        assert_eq!(
            f.build(&[1, 11], &[]).error,
            "Chains with an extra-core or Xray full config hop cannot be tested"
        );
        assert_eq!(
            f.build(&[12], &[]).error,
            "Chains with an extra-core or Xray full config hop cannot be tested"
        );
        assert_eq!(
            f.build(&[9, 1], &[]).error,
            "Chains with an auto selector cannot be tested hop by hop; test its members instead"
        );
        assert_eq!(
            f.build(&[1], &[8]).error,
            "The group's front or landing proxy is not valid; the log has the details"
        );
        let gone = Fixture::new(70, -1);
        assert_eq!(
            gone.build(&[1], &[]).error,
            "The group's front or landing proxy no longer exists"
        );
    }

    #[test]
    fn vpn_endpoint_exits_are_tagged() {
        let f = Fixture::new(-1, -1);
        let lookup = |id: i64| f.rows.get(&id).map(|o| (o.clone(), f.group.clone()));
        let invalid = HashSet::new();
        let input = ChainStepInput {
            settings: &f.settings,
            hops: &[1, 13],
            group: &f.group,
            groups: std::slice::from_ref(&f.group),
            route_dns: None,
            host: Host {
                os: Os::Linux,
                systemd_resolved: false,
            },
            lookup: &lookup,
            invalid: &invalid,
        };
        let out = build_chain_step_test(&input);
        assert_eq!(out.error, "");
        // The OpenVPN hop's own probe and the probe through the hop above it; not the first hop's.
        assert_eq!(out.vpn_endpoint_tags, ["step-2-0", "step-3-0"]);
    }
}
