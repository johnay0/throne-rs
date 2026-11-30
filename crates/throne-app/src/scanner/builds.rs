//! What the scan runs build from profiles: the resolver probe of a DNS tunnel profile
//! (`ScanWorker::prepareResolverProbe`), the WARP probe endpoint (`WarpProbeEndpoint`), the check of a WARP base
//! (`ValidateScanBase`), the data-check test box (`BuildScanTestConfig`) and the DNS tunnel startup allowance
//! (`DnsTunnelStartupAllowanceMs`).

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

use serde_json::Value;
use throne_db::Database;
use throne_model::scanner::{profiles, resolver, warp::Target};
use throne_model::{Group, Profile};

/// `kScanSyntheticIdBase`: the ids of the throwaway copies a scan builds.
const SYNTHETIC_ID_BASE: i64 = -1_000_000;
/// `kDnsTunnelStartupMs`, `kDnsTunnelMasterDnsStartupMs`, `kDnsTunnelMaxDepth`.
const DNS_TUNNEL_STARTUP_MS: i64 = 30_000;
const MASTERDNS_STARTUP_MS: i64 = 90_000;
const DNS_TUNNEL_MAX_DEPTH: usize = 8;

/// The DNS options of a resolver scan's probes (`ScanDnsOptions`) and the profile's own plain UDP resolvers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResolverProbe {
    /// dnstt | masterdns | xdns.
    pub protocol: String,
    /// dnstt/masterdns: the base profile's sing-box outbound; xdns: the xdns mask settings.
    pub config_json: String,
    pub profile_resolvers: Vec<throne_model::scanner::IpListEntry>,
    /// A dnstt profile in VayDNS mode (`logSummary`'s Max QNAME Length hint).
    pub vaydns: bool,
}

/// `ScanTestBuild`: the test box of a data check; `tag2target` maps each outbound tag to its target's index.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ScanTestBuild {
    pub config: Value,
    pub outbound_tags: Vec<String>,
    pub tag2target: HashMap<String, usize>,
    pub xray: Option<Value>,
    pub xray_full_configs: Vec<Value>,
    pub xray_dns_strategy: String,
    /// The tags whose exit is an OpenVPN/OpenConnect endpoint (a VPN base): the core reports their status.
    pub vpn_endpoint_tags: Vec<String>,
}

pub trait ScanBuilds: Send + Sync {
    /// `prepareResolverProbe`'s builds; `Err` is the run's error.
    fn resolver_probe(&self, base: &Profile) -> Result<ResolverProbe, String>;
    /// `WarpProbeEndpoint` as compact JSON.
    fn warp_probe_json(&self, profile: &Profile) -> Result<String, String>;
    /// `ValidateScanBase`: empty when valid.
    fn validate_warp_base(&self, profile: &Profile) -> String;
    /// `BuildScanTestConfig` of a WARP base pointed at each target.
    fn scan_test(&self, base: &Profile, targets: &[Target]) -> Result<ScanTestBuild, String>;
    /// `DnsTunnelStartupAllowanceMs`.
    fn dns_tunnel_allowance_ms(&self, profile: &Profile) -> i64;
    /// `test_latency_url`.
    fn test_url(&self) -> String;
}

/// The real builds, over the database at `db_path` and throne-config.
#[derive(Clone)]
pub struct DbBuilds {
    pub db_path: PathBuf,
}

impl DbBuilds {
    fn open(&self) -> Result<Database, String> {
        Database::open(&self.db_path).map_err(|e| e.to_string())
    }
}

fn own_allowance_ms(profile: &Profile) -> i64 {
    match profiles::dns_tunnel_protocol(profile) {
        "masterdns" => MASTERDNS_STARTUP_MS,
        "dnstt" | "xdns" => DNS_TUNNEL_STARTUP_MS,
        _ => 0,
    }
}

/// `dnsTunnelHopsAllowanceMs`: stacked tunnels start one after another, so their allowances add up.
fn hops_allowance_ms(
    db: &Database,
    profile: Option<Profile>,
    visited: &mut HashSet<i64>,
    depth: usize,
) -> i64 {
    let Some(profile) = profile else {
        return 0;
    };
    if depth > DNS_TUNNEL_MAX_DEPTH {
        return 0;
    }
    if profile.id >= 0 && !visited.insert(profile.id) {
        return 0;
    }
    let mut allowance = own_allowance_ms(&profile);
    if profile.outbound.kind() == "chain" {
        for id in throne_config::chain_list(&profile.outbound) {
            allowance += hops_allowance_ms(db, db.profile(id).ok().flatten(), visited, depth + 1);
        }
    }
    allowance
}

/// `DnsTunnelStartupAllowanceMs`: the DNS tunnels' startup time `profile`'s test waits for, its group's front and
/// landing hops included.
pub fn dns_tunnel_allowance_ms(db: &Database, profile: &Profile) -> i64 {
    let mut visited = HashSet::new();
    let mut allowance = hops_allowance_ms(db, Some(profile.clone()), &mut visited, 0);
    if let Ok(Some(group)) = db.group(profile.gid) {
        for id in [group.front_proxy_id, group.landing_proxy_id] {
            if id >= 0 {
                allowance += hops_allowance_ms(db, db.profile(id).ok().flatten(), &mut visited, 1);
            }
        }
    }
    allowance
}

impl ScanBuilds for DbBuilds {
    fn resolver_probe(&self, base: &Profile) -> Result<ResolverProbe, String> {
        let unusable = super::t(
            "The DNS tunnel profile cannot be used to find resolvers",
            &[],
        );
        let protocol = profiles::dns_tunnel_protocol(base);
        if protocol.is_empty() {
            return Err(unusable);
        }
        let db = self.open()?;
        let settings = crate::assemble::settings(&db);
        let mut probe = ResolverProbe {
            protocol: protocol.to_owned(),
            vaydns: profiles::is_vaydns(base),
            ..ResolverProbe::default()
        };
        if let Some((source, flavor)) = profiles::resolver_source(base) {
            let bean = Value::Object(base.outbound.json().clone());
            let lists = db.resolver_lists_for(&[&bean]).unwrap_or_default();
            let built = throne_model::dnstunnel::with_resolver_lists(lists, || {
                throne_model::dnstunnel::build_resolvers(
                    &source,
                    flavor,
                    base.name(),
                    &settings.utls_fingerprint,
                )
            });
            probe.profile_resolvers = resolver::plain_udp_resolvers(&built.unwrap_or_default());
        }
        let config = if protocol == "xdns" {
            profiles::xdns_probe_settings(base)
        } else {
            let placeholder = profiles::with_placeholder_resolver(base).ok_or(unusable.clone())?;
            throne_config::build_outbound(&placeholder, &settings).map_err(|e| e.to_string())?
        };
        if config.is_empty() {
            return Err(unusable);
        }
        probe.config_json = Value::Object(config).to_string();
        Ok(probe)
    }

    fn warp_probe_json(&self, profile: &Profile) -> Result<String, String> {
        if !profiles::is_warp_scan_profile(profile) {
            return Err(super::t(profiles::NOT_WARP, &[]));
        }
        let db = self.open()?;
        let settings = crate::assemble::settings(&db);
        let built = throne_config::build_outbound(&profile.outbound, &settings)
            .map_err(|e| e.to_string())?;
        if built.is_empty() {
            return Err(super::t("The WARP profile could not be built", &[]));
        }
        Ok(Value::Object(built).to_string())
    }

    fn validate_warp_base(&self, profile: &Profile) -> String {
        let mut clone = profile.clone();
        clone.id = SYNTHETIC_ID_BASE;
        // TODO(core check): 1.4.5's IsValid also runs the core's CheckConfig on the built profile.
        match self.build(&[clone], false) {
            Ok(out) if out.skipped.is_empty() => String::new(),
            Ok(out) => {
                for (_, why) in &out.skipped {
                    super::show_log(why);
                }
                super::t("The profile is not valid; the log has the details", &[])
            }
            Err(e) => {
                super::show_log(&e);
                super::t("The profile is not valid; the log has the details", &[])
            }
        }
    }

    fn scan_test(&self, base: &Profile, targets: &[Target]) -> Result<ScanTestBuild, String> {
        let mut items = Vec::new();
        let mut synth2target = HashMap::new();
        for (i, target) in targets.iter().enumerate() {
            // `CloneProfileWithServer`: the original domain stays the SNI / Host.
            let Some(mut item) = throne_model::endpoint::clone_with_server(
                base,
                &target.address,
                i64::from(target.port),
            ) else {
                continue;
            };
            item.id = SYNTHETIC_ID_BASE - i as i64;
            synth2target.insert(item.id, i);
            items.push(item);
        }
        if items.is_empty() {
            if targets.is_empty() {
                return Ok(ScanTestBuild::default());
            }
            return Err(super::t(
                "The profile cannot be pointed at the scanned addresses",
                &[],
            ));
        }
        let out = self.build(&items, true)?;
        if let Some((_, why)) = out.skipped.first() {
            return Err(why.clone());
        }
        let tag2target = out
            .tag_profiles
            .iter()
            .filter_map(|(tag, id)| synth2target.get(id).map(|&i| (tag.clone(), i)))
            .collect();
        let vpn_endpoint_tags = if matches!(base.kind(), "openvpn" | "openconnect") {
            out.outbound_tags.clone()
        } else {
            Vec::new()
        };
        Ok(ScanTestBuild {
            config: out.config,
            outbound_tags: out.outbound_tags,
            vpn_endpoint_tags,
            tag2target,
            xray: out.xray,
            xray_full_configs: out.xray_full_configs,
            xray_dns_strategy: out.xray_dns_strategy,
        })
    }

    fn dns_tunnel_allowance_ms(&self, profile: &Profile) -> i64 {
        let Ok(db) = self.open() else {
            return 0;
        };
        dns_tunnel_allowance_ms(&db, profile)
    }

    fn test_url(&self) -> String {
        self.open()
            .map(|db| crate::assemble::settings(&db).test_latency_url)
            .unwrap_or_default()
    }
}

impl DbBuilds {
    /// `buildTestConfigImpl` with `groupHops = false`: group landing/front hops are not applied; a scan's
    /// copies go under `scan-<n>` tags.
    fn build(&self, items: &[Profile], scan: bool) -> Result<throne_config::TestOutput, String> {
        let db = self.open()?;
        let settings = crate::assemble::settings(&db);
        let db_err = |e: throne_db::DbError| e.to_string();
        let mut groups = db.groups().map_err(db_err)?;
        groups.sort_by_key(|g| g.id);
        let route_dns = db
            .route_profile(settings.current_route_id)
            .map_err(db_err)?
            .and_then(|r| r.dns);
        let no_group = Group::default();
        let tests: Vec<throne_config::TestProfile> = items
            .iter()
            .map(|p| throne_config::TestProfile {
                id: p.id,
                name: p.name(),
                outbound: &p.outbound,
                group: &no_group,
            })
            .collect();
        let beans: Vec<Value> = items
            .iter()
            .map(|p| Value::Object(p.outbound.json().clone()))
            .collect();
        let lists = db
            .resolver_lists_for(&beans.iter().collect::<Vec<_>>())
            .map_err(db_err)?;
        // The scanned copies are built as they are; the hops they reach take their endpoint sources.
        crate::assemble::with_build_endpoints(&db, &groups, |endpoints| {
            let lookup = |id: i64| {
                let target = db.profile(id).ok().flatten()?;
                let group = db.group(target.gid).ok().flatten().unwrap_or_default();
                Some((endpoints.apply(&target), group))
            };
            throne_model::dnstunnel::with_resolver_lists(lists, || {
                let input = throne_config::TestInput {
                    settings: &settings,
                    profiles: &tests,
                    route_dns,
                    host: throne_config::Host::detect(),
                    lookup: &lookup,
                    groups: &groups,
                };
                if scan {
                    throne_config::build_scan_test(&input)
                } else {
                    throne_config::build_test(&input)
                }
            })
        })
        .map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use throne_model::Outbound;

    fn temp_db(tag: &str) -> (DbBuilds, PathBuf) {
        let (path, dir) = crate::scanner::fakes::temp_db(tag);
        (DbBuilds { db_path: path }, dir)
    }

    fn profile(v: Value) -> Profile {
        Profile::new(1, Outbound::from_json(v.as_object().unwrap().clone()))
    }

    #[test]
    fn warp_builds() {
        let (builds, dir) = temp_db("builds-warp");
        let wg = profile(
            json!({"type": "wireguard", "tag": "warp", "private_key": "aGVsbG8=",
            "address": ["172.16.0.2/32"],
            "peers": [{"address": "engage.cloudflareclient.com", "port": 2408,
                       "public_key": profiles::WARP_PEER_KEY}]}),
        );
        let json = builds.warp_probe_json(&wg).unwrap();
        let built: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(built["type"], "wireguard");
        assert_eq!(built["peers"][0]["address"], "engage.cloudflareclient.com");
        assert!(
            builds
                .warp_probe_json(&profile(json!({"type": "vless", "server": "x"})))
                .is_err()
        );
        let test = builds
            .scan_test(
                &wg,
                &[
                    Target::new("162.159.192.1", 500),
                    Target::new("162.159.192.2", 0),
                ],
            )
            .unwrap();
        assert_eq!(test.outbound_tags, ["scan-1-0", "scan-2-0"]);
        assert!(test.vpn_endpoint_tags.is_empty());
        let mut indexes: Vec<usize> = test.tag2target.values().copied().collect();
        indexes.sort_unstable();
        assert_eq!(indexes, vec![0, 1]);
        assert!(test.config.to_string().contains("162.159.192.1"));
        assert_eq!(builds.dns_tunnel_allowance_ms(&wg), 0);
        assert!(builds.test_url().starts_with("http"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn resolver_builds() {
        let (builds, dir) = temp_db("builds-dns");
        let d = profile(
            json!({"type": "dnstt", "tag": "d", "domain": "t.example.com",
            "public_key": "0000000000000000000000000000000000000000000000000000000000000000",
            "resolvers": ["1.1.1.1", "udp://8.8.8.8:5353", "tls://9.9.9.9"]}),
        );
        let probe = builds.resolver_probe(&d).unwrap();
        assert_eq!(probe.protocol, "dnstt");
        let config: Value = serde_json::from_str(&probe.config_json).unwrap();
        assert_eq!(config["type"], "dnstt");
        // The placeholder stands in for the profile's resolvers.
        assert_eq!(
            config["resolvers"],
            json!([{"server": "127.0.0.1", "type": "udp"}])
        );
        // The plain UDP ones are probed first; DoT is left out.
        assert_eq!(
            probe.profile_resolvers,
            vec![
                throne_model::scanner::IpListEntry::new("1.1.1.1", 0),
                throne_model::scanner::IpListEntry::new("8.8.8.8", 5353)
            ]
        );
        assert_eq!(builds.dns_tunnel_allowance_ms(&d), DNS_TUNNEL_STARTUP_MS);
        assert!(
            builds
                .resolver_probe(&profile(json!({"type": "vless"})))
                .is_err()
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}
