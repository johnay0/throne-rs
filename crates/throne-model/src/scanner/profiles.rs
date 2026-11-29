//! The profiles a scan works on (`src/scanner/ScanProfiles.cpp`, and the WARP part of
//! `CloneProfileWithServer`): which profiles a resolver or WARP scan accepts, the copies the runs probe, and
//! pointing a WARP profile at an endpoint the finder found.

use serde_json::{Map, Value};

use super::IpListEntry;
use super::ip_list::{is_host_cidr, normalize_cidr};
use super::presets::{JUNK_COUNT, JUNK_MAX, JUNK_MIN};
use crate::dnstunnel::{Dnstt, MasterDns, ResolverFlavor, ResolverSource};
use crate::xray::{XrayVless, is_xray_bean};
use crate::{Outbound, Profile};

type Obj = Map<String, Value>;

/// Cloudflare's WARP peer key, the same for every WARP account.
pub const WARP_PEER_KEY: &str = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=";
const WARP_HOST_SUFFIX: &str = ".cloudflareclient.com";

/// `scanProfilesNotWarp`.
pub const NOT_WARP: &str = "A WARP scan needs a WARP profile: WireGuard, AmneziaWG or MASQUE";
/// `ResolveScanBase` without a usable profile.
pub const CHOOSE_DNS_TUNNEL: &str = "Choose the DNS tunnel profile to find resolvers for";
/// `ResolveScanBase` on a profile of another type.
pub const ONLY_DNS_TUNNELS: &str =
    "Only DNSTT, MasterDNS and XDNS profiles can be used to find resolvers";
/// A copy that failed.
pub const COPY_FAILED: &str = "The profile could not be copied for the scan";

fn is_xdns(outbound: &Outbound) -> bool {
    is_xray_bean(outbound.json()) && XrayVless::load(outbound.json()).stream.is_xdns()
}

/// `DnsTunnelProtocol`: dnstt | masterdns | xdns for a profile a DNS resolver scan can probe for; "" otherwise.
pub fn dns_tunnel_protocol(profile: &Profile) -> &'static str {
    match profile.outbound.kind() {
        "dnstt" => "dnstt",
        "masterdns" => "masterdns",
        _ if is_xdns(&profile.outbound) => "xdns",
        _ => "",
    }
}

/// `IsDnsTunnelBase`.
pub fn is_dns_tunnel_base(profile: &Profile) -> bool {
    !dns_tunnel_protocol(profile).is_empty()
}

/// `ProfileResolverSource`: the resolvers a DNS tunnel profile would use, and how its lines read.
pub fn resolver_source(profile: &Profile) -> Option<(ResolverSource, ResolverFlavor)> {
    let bean = profile.outbound.json();
    match dns_tunnel_protocol(profile) {
        "dnstt" => Dnstt::from_json(bean, false)
            .ok()
            .map(|d| (d.resolvers, ResolverFlavor::Dnstt)),
        "masterdns" => Some((
            MasterDns::from_json(bean, false).resolvers,
            ResolverFlavor::MasterDns,
        )),
        "xdns" => {
            let stream = XrayVless::load(bean).stream;
            Some((
                ResolverSource {
                    lines: stream.xdns_lines,
                    ip_list_id: stream.xdns_list_id,
                },
                ResolverFlavor::Xdns,
            ))
        }
        _ => None,
    }
}

/// `ProfileResolverSource(*profile)->ipListId = list_id` (the scan dialog's "Use as resolvers"): the
/// resolver IP list a DNS tunnel profile takes, its resolver lines kept. False for other profiles.
pub fn set_resolver_ip_list(profile: &mut Profile, list_id: i64) -> bool {
    let protocol = dns_tunnel_protocol(profile);
    let bean = profile.outbound.json_mut();
    let (object, key) = match protocol {
        "dnstt" | "masterdns" => (bean, "resolver_list"),
        "xdns" => match bean
            .get_mut("streamSettings")
            .and_then(Value::as_object_mut)
        {
            Some(stream) => (stream, "xdnsResolverList"),
            None => return false,
        },
        _ => return false,
    };
    if list_id >= 0 {
        object.insert(key.into(), list_id.into());
    } else {
        object.remove(key);
    }
    true
}

/// The dnstt or masterdns bean with one placeholder resolver: the core replaces the resolvers per target, and
/// the placeholder keeps the build off the IP lists. `None` for other profiles.
pub fn with_placeholder_resolver(profile: &Profile) -> Option<Outbound> {
    if !matches!(profile.outbound.kind(), "dnstt" | "masterdns") {
        return None;
    }
    let mut bean = profile.outbound.json().clone();
    bean.insert("resolvers".into(), Value::from(vec!["127.0.0.1"]));
    bean.remove("resolver_list");
    Some(Outbound::from_json(bean))
}

/// The xdns mask settings an XDNS profile's probes take (`UpgradeXrayFinalmask` first); empty for others.
pub fn xdns_probe_settings(profile: &Profile) -> Obj {
    if !is_xdns(&profile.outbound) {
        return Obj::new();
    }
    let mut finalmask = XrayVless::load(profile.outbound.json()).stream.finalmask;
    crate::xray::finalmask::upgrade(&mut finalmask);
    super::resolver::xdns_settings(&finalmask)
}

/// A dnstt profile in VayDNS mode, whose Max QNAME Length can be lowered.
pub fn is_vaydns(profile: &Profile) -> bool {
    profile.outbound.kind() == "dnstt"
        && Dnstt::from_json(profile.outbound.json(), false).is_ok_and(|d| d.mode == "vaydns")
}

/// `IsWarpPeerKey`.
pub fn is_warp_peer_key(public_key: &str) -> bool {
    public_key.trim() == WARP_PEER_KEY
}

fn first_peer(bean: &Obj) -> Option<&Obj> {
    bean.get("peers")
        .and_then(Value::as_array)
        .and_then(|p| p.first())
        .and_then(Value::as_object)
}

fn first_peer_mut(bean: &mut Obj) -> &mut Obj {
    let peers = bean
        .entry("peers")
        .or_insert_with(|| Value::Array(Vec::new()));
    if !peers.is_array() {
        *peers = Value::Array(Vec::new());
    }
    let list = peers.as_array_mut().expect("an array");
    if !list.first().is_some_and(Value::is_object) {
        if list.is_empty() {
            list.push(Value::Object(Obj::new()));
        } else {
            list[0] = Value::Object(Obj::new());
        }
    }
    list[0].as_object_mut().expect("an object")
}

/// `IsWarpScanProfile`: a WireGuard or AmneziaWG profile whose peer is Cloudflare WARP, or a MASQUE profile.
pub fn is_warp_scan_profile(profile: &Profile) -> bool {
    match profile.outbound.kind() {
        "masque" => true,
        "wireguard" => first_peer(profile.outbound.json()).is_some_and(|peer| {
            let text = |k: &str| peer.get(k).and_then(Value::as_str).unwrap_or_default();
            is_warp_peer_key(text("public_key"))
                || text("address")
                    .trim()
                    .to_ascii_lowercase()
                    .ends_with(WARP_HOST_SUFFIX)
        }),
        _ => false,
    }
}

/// `WarpCarrier`: "wireguard" | "masque" for a WARP scan profile; "" otherwise.
pub fn warp_carrier(profile: &Profile) -> &'static str {
    if !is_warp_scan_profile(profile) {
        ""
    } else if profile.outbound.kind() == "masque" {
        "masque"
    } else {
        "wireguard"
    }
}

/// Whether a WireGuard bean has AmneziaWG on (a non-empty `amnezia_wg`).
pub fn has_amnezia(outbound: &Outbound) -> bool {
    outbound
        .json()
        .get("amnezia_wg")
        .and_then(Value::as_object)
        .is_some_and(|a| !a.is_empty())
}

/// `ApplyWarpJunk`: the AmneziaWG junk WARP accepts, with the rest of the AmneziaWG set cleared (leftover
/// fields would change the wire format Cloudflare expects).
pub fn apply_warp_junk(outbound: &mut Outbound) {
    let mut a = Obj::new();
    a.insert("jc".into(), JUNK_COUNT.into());
    a.insert("jmin".into(), JUNK_MIN.into());
    a.insert("jmax".into(), JUNK_MAX.into());
    outbound.json_mut().insert("amnezia_wg".into(), a.into());
}

/// `GetAddress` of a WireGuard or MASQUE bean.
fn warp_address(outbound: &Outbound) -> String {
    if outbound.kind() == "wireguard" {
        first_peer(outbound.json())
            .and_then(|p| p.get("address"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    } else {
        outbound.server().to_owned()
    }
}

fn unwrap_ipv6_host(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
}

/// `SetAddress`/`SetPort` of a WireGuard or MASQUE bean, the MASQUE SNI kept as the old host name when the
/// profile set an empty one (the run probed with it, as `CloneProfileWithServer` keeps it).
fn point_warp_at(outbound: &mut Outbound, address: &str, port: i32) {
    let previous = warp_address(outbound);
    let previous = unwrap_ipv6_host(previous.trim()).to_owned();
    let bean = outbound.json_mut();
    let is_ip = previous.parse::<std::net::IpAddr>().is_ok();
    if !previous.is_empty()
        && !is_ip
        && bean.get("type").and_then(Value::as_str) == Some("masque")
        && let Some(Value::Object(tls)) = bean.get_mut("tls")
        && tls
            .get("server_name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .is_empty()
    {
        tls.insert("server_name".into(), previous.into());
    }
    let address = unwrap_ipv6_host(address.trim()).to_owned();
    if bean.get("type").and_then(Value::as_str) == Some("wireguard") {
        let peer = first_peer_mut(bean);
        peer.insert("address".into(), address.into());
        if port > 0 {
            peer.insert("port".into(), port.into());
        }
    } else {
        bean.insert("server".into(), address.into());
        if port > 0 {
            bean.insert("server_port".into(), port.into());
        }
    }
}

/// `ApplyWarpEndpoint`: points a WARP profile at `entry`, with the junk (unless it has AmneziaWG) or the
/// HTTP/2 fallback (unless it is on HTTP/2 alone) the run needed. False for a non-WARP profile or an entry
/// that is not one address.
///
/// `overridden`: the profile's endpoint source supplies an address
/// (`ResolveEndpointSource(EffectiveEndpointSource(profile))`), so it switches to Own and dials the endpoint.
pub fn apply_warp_endpoint(
    profile: &mut Profile,
    entry: &IpListEntry,
    junk: bool,
    http2: bool,
    overridden: bool,
) -> bool {
    if !is_warp_scan_profile(profile) {
        return false;
    }
    let Some(canonical) = normalize_cidr(entry.cidr.trim()).filter(|c| is_host_cidr(c)) else {
        return false;
    };
    let host = canonical.split('/').next().unwrap_or_default().to_owned();
    let port = if (1..=65535).contains(&entry.port) {
        entry.port
    } else {
        0
    };
    point_warp_at(&mut profile.outbound, &host, port);
    match profile.outbound.kind() {
        "wireguard" if junk && !has_amnezia(&profile.outbound) => {
            apply_warp_junk(&mut profile.outbound);
        }
        "masque" if http2 && http_version(&profile.outbound) != 2 => {
            set_http_version(&mut profile.outbound, 0);
        }
        _ => {}
    }
    if overridden {
        profile.endpoint.mode = crate::endpoint::EndpointMode::Own;
    }
    true
}

fn http_version(outbound: &Outbound) -> i64 {
    outbound
        .json()
        .get("http_version")
        .and_then(Value::as_i64)
        .unwrap_or(0)
}

/// MASQUE `http_version`; only 3 turns the HTTP/2 fallback off.
fn set_http_version(outbound: &mut Outbound, version: i64) {
    let bean = outbound.json_mut();
    if version == 0 {
        bean.remove("http_version");
    } else {
        bean.insert("http_version".into(), version.into());
    }
    if version == 3 {
        bean.insert("disable_version_fallback".into(), true.into());
    } else {
        bean.remove("disable_version_fallback");
    }
}

/// Whether a MASQUE profile is on HTTP/3 alone (`http_version` != 2 with the fallback off), the case
/// `tryHttp2` retries over HTTP/2.
pub fn masque_http3_only(outbound: &Outbound) -> bool {
    outbound.kind() == "masque"
        && http_version(outbound) != 2
        && outbound
            .json()
            .get("disable_version_fallback")
            .and_then(Value::as_bool)
            .unwrap_or(false)
}

/// `scanProfilesClone`/`warpWorkerCopy`: a deep copy that never aliases the stored profile.
fn deep_copy(profile: &Profile, id: i64) -> Profile {
    let mut copy = profile.clone();
    copy.id = id;
    copy
}

/// `CloneWarpScanBase`: a copy of a WARP profile (an editor's unsaved draft too) with id -1.
pub fn clone_warp_scan_base(profile: &Profile) -> Result<Profile, &'static str> {
    if !is_warp_scan_profile(profile) {
        return Err(NOT_WARP);
    }
    Ok(deep_copy(profile, -1))
}

/// `warpWorkerJunkCopy`: a WireGuard copy with Throne's junk; `None` for MASQUE.
pub fn warp_junk_copy(profile: &Profile) -> Option<Profile> {
    if profile.outbound.kind() != "wireguard" {
        return None;
    }
    let mut copy = deep_copy(profile, profile.id);
    apply_warp_junk(&mut copy.outbound);
    Some(copy)
}

/// `warpWorkerHttpCopy`: MASQUE with `http_version` set to `version`; only 3 turns the HTTP/2 fallback off.
pub fn warp_http_copy(profile: &Profile, version: i64) -> Option<Profile> {
    if profile.outbound.kind() != "masque" {
        return None;
    }
    let mut copy = deep_copy(profile, profile.id);
    set_http_version(&mut copy.outbound, version);
    Some(copy)
}

/// The WARP part of `CloneProfileWithServer`: a copy pointed at `address` (and `port` when > 0), with id -1.
/// `None` for profiles that are not WireGuard or MASQUE.
pub fn clone_warp_with_server(profile: &Profile, address: &str, port: i32) -> Option<Profile> {
    if !matches!(profile.outbound.kind(), "wireguard" | "masque") {
        return None;
    }
    let mut copy = deep_copy(profile, -1);
    point_warp_at(&mut copy.outbound, address, port);
    Some(copy)
}

/// The profile's own WARP endpoint host and port (`GetAddress`/`GetPort`).
pub fn warp_endpoint(profile: &Profile) -> (String, i32) {
    let bean = profile.outbound.json();
    if profile.outbound.kind() == "wireguard" {
        let peer = first_peer(bean);
        (
            warp_address(&profile.outbound),
            peer.and_then(|p| p.get("port"))
                .and_then(Value::as_i64)
                .unwrap_or(0) as i32,
        )
    } else {
        (
            warp_address(&profile.outbound),
            bean.get("server_port").and_then(Value::as_i64).unwrap_or(0) as i32,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn profile(v: Value) -> Profile {
        Profile::new(1, Outbound::from_json(v.as_object().unwrap().clone()))
    }

    fn wg(peer: Value) -> Profile {
        profile(
            json!({"type": "wireguard", "tag": "w", "private_key": "k", "peers": [peer],
                       "amnezia_wg": {"jc": 9, "s1": 3, "h1": "5"}}),
        )
    }

    #[test]
    fn warp_detection() {
        assert!(is_warp_scan_profile(&wg(
            json!({"public_key": format!(" {WARP_PEER_KEY} ")})
        )));
        assert!(is_warp_scan_profile(&wg(
            json!({"address": "Engage.CloudflareClient.com", "public_key": "x"})
        )));
        assert!(!is_warp_scan_profile(&wg(
            json!({"address": "1.1.1.1", "public_key": "x"})
        )));
        let m = profile(json!({"type": "masque", "server": "a"}));
        assert_eq!(warp_carrier(&m), "masque");
        assert_eq!(clone_warp_scan_base(&m).unwrap().id, -1);
        assert_eq!(
            clone_warp_scan_base(&profile(json!({"type": "vless"}))),
            Err(NOT_WARP)
        );
    }

    #[test]
    fn apply_endpoint() {
        let mut p = wg(
            json!({"address": "engage.cloudflareclient.com", "port": 2408, "public_key": WARP_PEER_KEY}),
        );
        p.outbound.json_mut().remove("amnezia_wg");
        assert!(apply_warp_endpoint(
            &mut p,
            &IpListEntry::new("162.159.192.7/32", 500),
            true,
            false,
            false
        ));
        let bean = p.outbound.json();
        assert_eq!(bean["peers"][0]["address"], "162.159.192.7");
        assert_eq!(bean["peers"][0]["port"], 500);
        assert_eq!(bean["amnezia_wg"], json!({"jc": 4, "jmin": 40, "jmax": 70}));
        // A range is not an endpoint.
        assert!(!apply_warp_endpoint(
            &mut p,
            &IpListEntry::new("1.1.1.0/24", 0),
            false,
            false,
            false
        ));

        let mut own = wg(json!({"address": "1.1.1.1", "public_key": WARP_PEER_KEY}));
        assert!(apply_warp_endpoint(
            &mut own,
            &IpListEntry::new("2606:4700:d0::5", 0),
            true,
            false,
            false
        ));
        // Its own AmneziaWG stays.
        assert_eq!(own.outbound.json()["amnezia_wg"]["jc"], 9);
        assert_eq!(
            own.outbound.json()["peers"][0]["address"],
            "2606:4700:d0::5"
        );

        let mut m = profile(
            json!({"type": "masque", "server": "engage.cloudflareclient.com", "server_port": 443,
                                   "http_version": 3, "disable_version_fallback": true,
                                   "tls": {"enabled": true, "server_name": ""}}),
        );
        assert!(apply_warp_endpoint(
            &mut m,
            &IpListEntry::new("162.159.198.2", 8443),
            false,
            true,
            true
        ));
        // A source that would replace the address gives way to the endpoint.
        assert_eq!(m.endpoint.mode, crate::endpoint::EndpointMode::Own);
        let bean = m.outbound.json();
        assert_eq!(bean["server"], "162.159.198.2");
        assert_eq!(bean["server_port"], 8443);
        assert_eq!(bean["tls"]["server_name"], "engage.cloudflareclient.com");
        assert!(!bean.contains_key("http_version"));
        assert!(!bean.contains_key("disable_version_fallback"));
    }

    #[test]
    fn copies() {
        let p = wg(json!({"address": "1.1.1.1", "port": 2408, "public_key": WARP_PEER_KEY}));
        let junk = warp_junk_copy(&p).unwrap();
        assert_eq!(
            junk.outbound.json()["amnezia_wg"],
            json!({"jc": 4, "jmin": 40, "jmax": 70})
        );
        assert!(warp_http_copy(&p, 0).is_none());
        let m = profile(
            json!({"type": "masque", "server": "x", "http_version": 3, "disable_version_fallback": true}),
        );
        assert!(masque_http3_only(&m.outbound));
        let h = warp_http_copy(&m, 0).unwrap();
        assert!(!masque_http3_only(&h.outbound));
        let h3 = warp_http_copy(&h, 3).unwrap();
        assert!(masque_http3_only(&h3.outbound));
        let c = clone_warp_with_server(&p, "[2606:4700::1]", 0).unwrap();
        assert_eq!(c.id, -1);
        assert_eq!(warp_endpoint(&c), ("2606:4700::1".to_owned(), 2408));
        assert_eq!(warp_endpoint(&m), ("x".to_owned(), 0));
    }

    #[test]
    fn dns_tunnels() {
        let d = profile(
            json!({"type": "dnstt", "tag": "d", "domain": "t.example.com",
                               "resolvers": ["1.1.1.1"], "resolver_list": 4}),
        );
        assert_eq!(dns_tunnel_protocol(&d), "dnstt");
        assert!(is_dns_tunnel_base(&d));
        let placeholder = with_placeholder_resolver(&d).unwrap();
        assert_eq!(placeholder.json()["resolvers"], json!(["127.0.0.1"]));
        assert!(!placeholder.json().contains_key("resolver_list"));
        assert!(!is_dns_tunnel_base(&profile(json!({"type": "vless"}))));
        assert!(with_placeholder_resolver(&profile(json!({"type": "vless"}))).is_none());
        assert!(xdns_probe_settings(&d).is_empty());
    }

    #[test]
    fn resolver_lists() {
        let mut d = profile(
            json!({"type": "dnstt", "tag": "d", "domain": "t.example.com",
                                   "resolvers": ["1.1.1.1"], "resolver_list": 4}),
        );
        assert!(set_resolver_ip_list(&mut d, 9));
        let (source, _) = resolver_source(&d).unwrap();
        assert_eq!(source.ip_list_id, 9);
        assert_eq!(source.lines, vec!["1.1.1.1".to_owned()]);
        let mut m = profile(json!({"type": "masterdns", "tag": "m", "domain": ["t.example.com"]}));
        assert!(set_resolver_ip_list(&mut m, 3));
        assert_eq!(resolver_source(&m).unwrap().0.ip_list_id, 3);
        assert!(set_resolver_ip_list(&mut m, -1));
        assert!(!m.outbound.json().contains_key("resolver_list"));
        let mut v = profile(json!({"type": "vless"}));
        assert!(!set_resolver_ip_list(&mut v, 3));
    }
}
