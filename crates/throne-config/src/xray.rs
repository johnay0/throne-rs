//! Xray hops and the bridges between sing-box and Xray (`buildOutboundChain`/`buildXrayChain` in
//! `src/configs/generate_chain.cpp`, `src/configs/generate_xray.cpp`): a chain's Xray hops run in the Xray
//! sidecar, reached through local SOCKS bridges in both directions.

use serde_json::{Map, Value, json};
use throne_model::xray::{XrayVless, set_dialer_proxy, use_system_ca};
use throne_model::{Outbound, Settings};

use crate::BuildError;
use crate::chain::{BuiltHop, Hop, build_sing_chain_tail};

type Obj = Map<String, Value>;

/// The loopback address every bridge listens on.
const BRIDGE_HOST: &str = "127.0.0.1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BridgeKind {
    /// sing-box dials a SOCKS inbound of Xray, which routes it to `target` (an Xray outbound tag).
    SingToXray,
    /// Xray dials a SOCKS inbound of sing-box, which routes it to `target` (a sing-box outbound tag).
    XrayToSing,
}

/// `Bridge`: one local SOCKS hand-over between the cores.
#[derive(Debug, Clone)]
pub(crate) struct Bridge {
    pub kind: BridgeKind,
    pub port: u16,
    /// `GetRandomString(32)`, used as both user name and password.
    pub auth: String,
    pub target: String,
}

/// `BridgeTagScheme`: the main config names sing-box bridge inbounds after their target, the test box after their port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TagScheme {
    ByIngress,
    ByPort,
}

/// `BridgeSet`.
#[derive(Debug, Default)]
pub(crate) struct Bridges {
    pub items: Vec<Bridge>,
}

impl Bridges {
    /// `singInboundTag`: pool members bridging into one shared upstream repeat its ingress tag.
    fn sing_inbound_tag(&self, idx: usize, scheme: TagScheme) -> String {
        let bridge = &self.items[idx];
        if scheme == TagScheme::ByPort {
            return format!("bridge-{}", bridge.port);
        }
        let repeats = self.items[..idx]
            .iter()
            .filter(|b| b.kind == BridgeKind::XrayToSing && b.target == bridge.target)
            .count();
        let tag = format!("bridge-{}", bridge.target);
        if repeats == 0 {
            tag
        } else {
            format!("{tag}-{repeats}")
        }
    }

    /// `BridgeSet::singInbounds`.
    pub(crate) fn sing_inbounds(&self, scheme: TagScheme) -> Vec<Value> {
        self.items
            .iter()
            .enumerate()
            .filter(|(_, b)| b.kind == BridgeKind::XrayToSing)
            .map(|(i, b)| {
                json!({
                    "type": "socks",
                    "tag": self.sing_inbound_tag(i, scheme),
                    "listen": BRIDGE_HOST,
                    "listen_port": b.port,
                    "users": [{"username": b.auth, "password": b.auth}],
                })
            })
            .collect()
    }

    /// `BridgeSet::singRouteRules`.
    pub(crate) fn sing_route_rules(&self, scheme: TagScheme) -> Vec<Value> {
        self.items
            .iter()
            .enumerate()
            .filter(|(_, b)| b.kind == BridgeKind::XrayToSing)
            .map(|(i, b)| {
                json!({"inbound": self.sing_inbound_tag(i, scheme), "action": "route", "outbound": b.target})
            })
            .collect()
    }

    fn xray_inbounds(&self) -> Vec<Value> {
        self.items
            .iter()
            .filter(|b| b.kind == BridgeKind::SingToXray)
            .map(|b| {
                Value::Object(xray_socks_inbound(
                    &format!("{}-inbound", b.target),
                    b.port,
                    &b.auth,
                ))
            })
            .collect()
    }

    fn xray_route_rules(&self) -> Vec<Value> {
        self.items
            .iter()
            .filter(|b| b.kind == BridgeKind::SingToXray)
            .map(|b| {
                json!({"type": "field", "inboundTag": [format!("{}-inbound", b.target)], "outboundTag": b.target})
            })
            .collect()
    }
}

/// `xraySocksInbound`: an Xray socks inbound sing-box dials into.
fn xray_socks_inbound(tag: &str, port: u16, auth: &str) -> Obj {
    let inbound = json!({
        "tag": tag,
        "listen": BRIDGE_HOST,
        "port": port,
        "protocol": "socks",
        "settings": {
            "auth": "password",
            "udp": true,
            "accounts": [{"user": auth, "pass": auth}],
        },
    });
    inbound.as_object().cloned().unwrap_or_default()
}

/// `MkManyPorts`: free local ports, probed together so none repeats.
pub(crate) fn free_ports(n: usize) -> Vec<u16> {
    let listeners: Vec<std::net::TcpListener> = (0..n)
        .filter_map(|_| std::net::TcpListener::bind((BRIDGE_HOST, 0)).ok())
        .collect();
    listeners
        .iter()
        .filter_map(|l| l.local_addr().ok().map(|a| a.port()))
        .collect()
}

/// `GetRandomString(32)`.
fn random_auth() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

/// What `buildOutboundChain` produced for one hop list.
#[derive(Default)]
pub(crate) struct ChainOut {
    /// sing-box outbounds and endpoints, in build order.
    pub hops: Vec<BuiltHop>,
    pub xray_outbounds: Vec<Obj>,
    pub bridges: Vec<Bridge>,
    /// The custom Xray full config the chain ends in, with Throne's bridge inbound in front.
    pub xray_full_config: Option<Obj>,
    /// `TrafficChainGroup::watchTag`: the tag whose counters are the chain's traffic.
    pub watch_tag: String,
}

/// `ChainBuildRequest`, the fields these builds use.
pub(crate) struct ChainRequest<'a> {
    pub prefix: &'a str,
    pub include_proxy: bool,
    pub link: bool,
    pub start_suffix: usize,
    pub warp_wrap: bool,
    /// Pre-probed bridge ports (the test box); `None` probes one when needed.
    pub sing_to_xray_port: Option<u16>,
    pub xray_to_sing_port: Option<u16>,
    pub xray_full_config_port: Option<u16>,
    /// `BuildPolicy::listeners`: a run build keeps a full config's own inbounds, a test box drops them.
    pub listeners: bool,
    /// The last hop's detour, an outbound built outside this chain (an auto selector's shared upstream).
    pub tail_detour: Option<&'a str>,
    /// The tail detour's head looks hostnames up via DNS rules.
    pub tail_resolves_via_dns: bool,
    /// A custom Xray full config hop runs as its own instance, its own inbounds dropped (selector members).
    pub sole_xray_inbound: bool,
}

/// The inbound Throne feeds a custom Xray full config through.
const FULL_CONFIG_IN: &str = throne_model::xray::FULL_CONFIG_BRIDGE_TAG;

/// `isXrayFullConfig`: a custom Xray full config runs as its own Xray, behind a socks bridge.
pub(crate) fn is_full_config(o: &Outbound) -> bool {
    o.kind() == "custom" && o.str("subtype") == "xrayfullconfig"
}

fn socks_bridge(port: u16, auth: &str) -> Outbound {
    let mut socks = Outbound::new("socks");
    socks.set("username", auth);
    socks.set("password", auth);
    socks.set("server", BRIDGE_HOST);
    socks.set("server_port", port);
    socks
}

/// The full config a chain ends in, fed through Throne's own inbound (`buildOutboundChain`).
fn full_config_bridge(
    full: &Outbound,
    port: u16,
    auth: &str,
    listeners: bool,
    settings: &Settings,
) -> Result<Obj, BuildError> {
    let mut config = match serde_json::from_str::<Value>(full.str("config")) {
        Ok(Value::Object(o)) if !o.is_empty() => o,
        _ => {
            return Err(BuildError::Refused(
                "Custom Xray full config is not valid JSON".into(),
            ));
        }
    };
    let mut inbound = xray_socks_inbound(FULL_CONFIG_IN, port, auth);
    inbound.insert(
        "sniffing".into(),
        json!({"enabled": true, "destOverride": ["http", "tls", "quic"], "routeOnly": false}),
    );
    throne_model::xray::route_listener_rules_via_bridge(&mut config);
    let mut inbounds = if listeners {
        config
            .get("inbounds")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    inbounds.insert(0, Value::Object(inbound));
    config.insert("inbounds".into(), inbounds.into());
    if settings.xray_use_system_ca {
        let mut outbounds = config
            .get("outbounds")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        for item in outbounds.iter_mut() {
            if let Value::Object(o) = item {
                use_system_ca(o);
            }
        }
        config.insert("outbounds".into(), outbounds.into());
    }
    Ok(config)
}

/// `chainScanError`: custom full configs, extra cores, custom Xray full configs and Xray hops of a chain.
fn scan_error(hops: &[Hop]) -> Option<&'static str> {
    let positions = |pred: &dyn Fn(&Hop) -> bool| -> Vec<usize> {
        hops.iter()
            .enumerate()
            .filter(|(_, h)| pred(h))
            .map(|(i, _)| i)
            .collect()
    };
    let custom_full = positions(
        &|h| matches!(h, Hop::Profile(o) if o.kind() == "custom" && o.str("subtype").trim() == "fullconfig"),
    );
    let extra = positions(&|h| matches!(h, Hop::Profile(o) if o.kind() == "extracore"));
    let full = positions(&|h| matches!(h, Hop::XrayFull(_)));
    let xray_hops = hops.iter().filter(|h| is_xray(h)).count();
    let last = hops.len().saturating_sub(1);
    if !custom_full.is_empty() {
        return Some(
            "Custom full config profiles cannot be used in a chain; only custom outbound profiles are chainable",
        );
    }
    if extra.len() > 1 {
        return Some("Only one extra-core profile is allowed in a chain");
    }
    if full.len() > 1 {
        return Some("Only one custom Xray full config profile is allowed in a chain");
    }
    if !extra.is_empty() && !full.is_empty() {
        return Some(
            "Extra-core and custom Xray full config profiles cannot be combined in a chain",
        );
    }
    if !full.is_empty() && xray_hops > 0 {
        return Some(
            "Custom Xray full config cannot be combined with other Xray hops in a chain (only one Xray instance is supported at a time)",
        );
    }
    // An extra core is dialed directly through its local socks server, so nothing can come after it.
    if extra.len() == 1 && hops.len() > 1 && extra[0] != last {
        return Some(
            "Extra-core profiles can only be the final hop in a chain (top of the chain editor)",
        );
    }
    if full.len() == 1 && hops.len() > 1 && full[0] != last {
        return Some(
            "Custom Xray full config can only be the final hop in a chain (top of the chain editor)",
        );
    }
    None
}

fn port_or_probe(given: Option<u16>) -> Result<u16, BuildError> {
    given
        .or_else(|| free_ports(1).first().copied())
        .ok_or_else(|| {
            BuildError::Refused(
                "Could not reserve a local port for the sing-box <-> Xray bridge".into(),
            )
        })
}

fn is_xray(hop: &Hop) -> bool {
    matches!(hop, Hop::Xray(_))
}

/// `IsXray()`: xrayvless profiles and custom Xray outbounds run in the Xray sidecar.
pub(crate) fn runs_on_xray(o: &Outbound) -> bool {
    throne_model::xray::is_xray_bean(o.json())
        || (o.kind() == "custom" && o.str("subtype") == "xrayoutbound")
}

/// `BuildXray()` of a hop that runs on Xray.
fn build_xray_hop(o: &Outbound, settings: &Settings) -> Result<Obj, BuildError> {
    if o.kind() == "custom" {
        // The custom outbound as written (`QString2QJsonObject`: empty when it is not a JSON object).
        return Ok(match serde_json::from_str::<Value>(o.str("config")) {
            Ok(Value::Object(obj)) => obj,
            _ => Obj::new(),
        });
    }
    XrayVless::load(o.json())
        .build_xray(settings)
        .map_err(BuildError::Refused)
}

/// `buildOutboundChain`: leading sing-box hops, then the Xray hops behind a sing-box → Xray bridge, then the
/// sing-box hops Xray hands back to through an Xray → sing-box bridge.
pub(crate) fn build_outbound_chain(
    hops: Vec<Hop>,
    req: &ChainRequest,
    direct_resolver: &Value,
    settings: &Settings,
) -> Result<ChainOut, BuildError> {
    // entIDListtoEntList's core transitions.
    let (mut sing_to_xray, mut xray_to_sing, mut transitions, mut in_xray) =
        (false, false, 0, false);
    for hop in &hops {
        let xray = is_xray(hop);
        if xray && !in_xray {
            sing_to_xray = true;
            transitions += 1;
        }
        if !xray && in_xray {
            xray_to_sing = true;
            transitions += 1;
        }
        in_xray = xray;
    }
    if let Some(error) = scan_error(&hops) {
        return Err(BuildError::Refused(error.into()));
    }
    if transitions > 2 {
        return Err(BuildError::Refused(
            "Too many core transitions, the valid sequence is: (optional sing-box chain)->(optional xray chain)->(optional sing-box chain)".into(),
        ));
    }
    let ingress_tag = if req.include_proxy {
        crate::tags::PROXY.to_owned()
    } else {
        format!("{}-{}", req.prefix, req.start_suffix)
    };
    let hop_tag = |i: usize| format!("{}-{i}", req.prefix);

    let mut out = ChainOut::default();
    let mut hops = hops;
    // A custom Xray full config ends the chain: sing-box reaches it through a socks bridge into its own Xray.
    if let Some(Hop::XrayFull(full)) = hops.last() {
        let port = port_or_probe(req.xray_full_config_port)?;
        let auth = random_auth();
        out.xray_full_config = Some(full_config_bridge(
            full,
            port,
            &auth,
            req.listeners && !req.sole_xray_inbound,
            settings,
        )?);
        if let Some(last) = hops.last_mut() {
            *last = Hop::Profile(socks_bridge(port, &auth));
        }
    }

    let mut initial: Vec<Hop> = Vec::new();
    let mut xray_hops: Vec<Outbound> = Vec::new();
    let mut tailing: Vec<Hop> = Vec::new();
    for hop in hops {
        match hop {
            Hop::Xray(o) => xray_hops.push(o),
            other if xray_hops.is_empty() => initial.push(other),
            other => tailing.push(other),
        }
    }
    // Xray ends a chain that detours into an outbound outside it: Xray hands back to sing-box there.
    let xray_tail = req.tail_detour.is_some() && !xray_hops.is_empty() && tailing.is_empty();
    if xray_tail {
        xray_to_sing = true;
    }
    if sing_to_xray {
        let port = port_or_probe(req.sing_to_xray_port)?;
        let auth = random_auth();
        out.bridges.push(Bridge {
            kind: BridgeKind::SingToXray,
            port,
            auth: auth.clone(),
            target: ingress_tag.clone(),
        });
        initial.push(Hop::Profile(socks_bridge(port, &auth)));
    }
    let tailing_start = req.start_suffix + initial.len();
    // The chain's bytes are counted where sing-box takes them back from Xray, else where they enter.
    out.watch_tag = if tailing.is_empty() {
        ingress_tag.clone()
    } else {
        hop_tag(tailing_start)
    };
    let mut xray_to_sing_bridge = None;
    if xray_to_sing {
        let port = port_or_probe(req.xray_to_sing_port)?;
        let bridge = Bridge {
            kind: BridgeKind::XrayToSing,
            port,
            auth: random_auth(),
            target: match req.tail_detour.filter(|_| xray_tail) {
                Some(detour) => detour.to_owned(),
                None => hop_tag(tailing_start),
            },
        };
        xray_to_sing_bridge = Some(bridge.clone());
        out.bridges.push(bridge);
    }
    let tail = req.tail_detour.map(|d| (d, req.tail_resolves_via_dns));
    if !initial.is_empty() {
        out.hops.extend(build_sing_chain_tail(
            &initial,
            req.prefix,
            req.include_proxy,
            req.link,
            req.start_suffix,
            req.warp_wrap,
            if xray_hops.is_empty() { tail } else { None },
            direct_resolver,
            settings,
        )?);
    }
    // buildXrayChain.
    let count = xray_hops.len();
    for (idx, hop) in xray_hops.iter().enumerate() {
        let mut tag = hop_tag(req.start_suffix + idx);
        let next_tag = (idx + 1 < count || xray_to_sing_bridge.is_some())
            .then(|| hop_tag(req.start_suffix + idx + 1));
        if req.include_proxy && idx == 0 {
            tag = crate::tags::PROXY.to_owned();
        }
        let mut object = build_xray_hop(hop, settings)?;
        object.insert("tag".into(), tag.into());
        // Xray removed outbound-level proxySettings; sockopt.dialerProxy is its 1:1 replacement.
        if let Some(next) = next_tag.filter(|_| req.link || xray_to_sing_bridge.is_some()) {
            set_dialer_proxy(&mut object, &next);
        }
        if settings.xray_use_system_ca {
            use_system_ca(&mut object);
        }
        out.xray_outbounds.push(object);
    }
    if let Some(bridge) = &xray_to_sing_bridge {
        out.xray_outbounds.push(
            json!({
                "tag": hop_tag(req.start_suffix + count),
                "protocol": "socks",
                "settings": {"address": BRIDGE_HOST, "port": bridge.port, "user": bridge.auth, "pass": bridge.auth},
            })
            .as_object()
            .cloned()
            .unwrap_or_default(),
        );
    }
    if !tailing.is_empty() {
        out.hops.extend(build_sing_chain_tail(
            &tailing,
            req.prefix,
            false,
            req.link,
            tailing_start,
            false,
            tail,
            direct_resolver,
            settings,
        )?);
    }
    Ok(out)
}

/// `buildXrayConfig`: the Xray sidecar's config, when any hop runs there; a custom Xray full config the
/// started chain ends in takes the slot, with the generated parts merged in.
pub(crate) fn build_config(
    xray_outbounds: &[Obj],
    bridges: &Bridges,
    full_config: Option<Obj>,
    settings: &Settings,
) -> Result<Option<Value>, BuildError> {
    if xray_outbounds.is_empty() {
        return Ok(full_config.map(Value::Object));
    }
    if let Some(config) = full_config {
        return merge_into_full_config(
            config,
            bridges.xray_inbounds(),
            xray_outbounds,
            bridges.xray_route_rules(),
        )
        .map(|c| Some(Value::Object(c)));
    }
    Ok(Some(json!({
        "log": {
            "loglevel": settings.xray_log_level,
            "access": if settings.xray_log_level == "info" { "" } else { "none" },
        },
        "inbounds": bridges.xray_inbounds(),
        "outbounds": xray_outbounds,
        "routing": {"domainStrategy": "AsIs", "rules": bridges.xray_route_rules()},
    })))
}

/// `xrayTagSelectors`: outbound tag prefixes Xray's balancers and observatories pick by.
fn tag_selectors(config: &Obj) -> Vec<String> {
    let mut selectors = Vec::new();
    let mut collect = |v: Option<&Value>| match v {
        Some(Value::String(s)) => selectors.extend(s.split(',').map(str::to_owned)),
        Some(Value::Array(items)) => {
            selectors.extend(items.iter().filter_map(Value::as_str).map(str::to_owned))
        }
        _ => {}
    };
    let balancers = config
        .get("routing")
        .and_then(|r| r.get("balancers"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    for balancer in &balancers {
        collect(balancer.get("selector"));
    }
    for key in ["observatory", "burstObservatory"] {
        collect(config.get(key).and_then(|o| o.get("subjectSelector")));
    }
    selectors
}

/// `mergeIntoXrayFullConfig`: the user's first outbound stays the default, and the bridge rules go first.
fn merge_into_full_config(
    mut config: Obj,
    inbounds: Vec<Value>,
    outbounds: &[Obj],
    route_rules: Vec<Value>,
) -> Result<Obj, BuildError> {
    let list = |key: &str| {
        config
            .get(key)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    };
    let mut user_inbounds = list("inbounds");
    let mut user_outbounds = list("outbounds");
    let tag = |v: &Value| {
        v.get("tag")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    let clash = |generated: &[Value], user: &[Value]| {
        let tags: Vec<String> = user.iter().map(tag).collect();
        generated.iter().map(tag).find(|t| tags.contains(t))
    };
    let generated_outbounds: Vec<Value> = outbounds.iter().cloned().map(Value::Object).collect();
    if let Some(found) =
        clash(&inbounds, &user_inbounds).or_else(|| clash(&generated_outbounds, &user_outbounds))
    {
        return Err(BuildError::Refused(format!(
            "The custom Xray config uses the tag \"{found}\", which Throne also generates for another Xray profile; rename it in the custom config"
        )));
    }
    let selectors = tag_selectors(&config);
    for outbound in &generated_outbounds {
        let t = tag(outbound);
        if let Some(selector) = selectors.iter().find(|s| t.starts_with(s.as_str())) {
            return Err(BuildError::Refused(format!(
                "The custom Xray config's selector \"{selector}\" also matches \"{t}\", which Throne generates for another Xray profile; make the selector more specific in the custom config"
            )));
        }
    }
    user_inbounds.extend(inbounds);
    user_outbounds.extend(generated_outbounds);
    let mut routing = match config.get("routing") {
        Some(Value::Object(r)) => r.clone(),
        Some(_) => Obj::new(),
        None => json!({"domainStrategy": "AsIs"})
            .as_object()
            .cloned()
            .unwrap_or_default(),
    };
    let mut rules = route_rules;
    rules.extend(
        routing
            .get("rules")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default(),
    );
    routing.insert("rules".into(), rules.into());
    config.insert("inbounds".into(), user_inbounds.into());
    config.insert("outbounds".into(), user_outbounds.into());
    config.insert("routing".into(), routing.into());
    Ok(config)
}

/// `getXrayOutboundDomainStrategy` over `getDirectDomainStrategy`; passed to the core, not baked into the config.
pub(crate) fn outbound_domain_strategy(settings: &Settings, direct_strategy: &str) -> &'static str {
    match direct_strategy {
        "prefer_ipv4" => "UseIPv4v6",
        "prefer_ipv6" => "UseIPv6v4",
        "ipv6_only" => "ForceIPv6",
        // The cap narrows the family; it must not also make resolution mandatory.
        "ipv4_only" if settings.default_domain_strategy == "ipv4_only" => "ForceIPv4",
        "ipv4_only" => "UseIPv4",
        _ => "UseIP",
    }
}

/// `upgradeUdpDnsToDoH`: Xray handles UDP DNS poorly, so a proxied UDP/QUIC resolver becomes DoH.
pub(crate) fn upgrade_udp_dns_to_doh(server: &str) -> String {
    const KNOWN: &[&str] = &[
        "8.8.8.8",
        "8.8.4.4",
        "1.1.1.1",
        "1.0.0.1",
        "1.1.1.2",
        "1.0.0.2",
        "1.1.1.3",
        "1.0.0.3",
        "9.9.9.9",
        "149.112.112.112",
        "94.140.14.14",
        "94.140.15.15",
    ];
    if KNOWN.contains(&server) {
        format!("https://{server}/dns-query")
    } else {
        "https://8.8.8.8/dns-query".into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn xray_hop(address: &str) -> Hop {
        Hop::Xray(Outbound::from_json(
            json!({"protocol": "vless", "settings": {"address": address, "port": 443, "id": "11111111-2222-3333-4444-555555555555", "encryption": "none"},
                "streamSettings": {"network": "raw", "security": "none"}})
            .as_object()
            .cloned()
            .unwrap(),
        ))
    }

    fn socks_hop() -> Hop {
        Hop::Profile(Outbound::from_json(
            json!({"type": "socks", "server": "s.example.com", "server_port": 1080})
                .as_object()
                .cloned()
                .unwrap(),
        ))
    }

    #[test]
    fn xray_then_sing_box() {
        let req = ChainRequest {
            prefix: "config",
            include_proxy: true,
            link: true,
            start_suffix: 0,
            warp_wrap: false,
            sing_to_xray_port: Some(1001),
            xray_to_sing_port: Some(1002),
            xray_full_config_port: None,
            listeners: true,
            tail_detour: None,
            tail_resolves_via_dns: false,
            sole_xray_inbound: false,
        };
        let resolver = json!({"server": "dns-direct", "strategy": ""});
        let out = build_outbound_chain(
            vec![xray_hop("x"), socks_hop()],
            &req,
            &resolver,
            &Settings::default(),
        )
        .unwrap();
        let tags: Vec<_> = out.hops.iter().map(|h| h.object["tag"].clone()).collect();
        assert_eq!(tags, [json!("proxy"), json!("config-1")]);
        assert_eq!(out.xray_outbounds[0]["tag"], json!("proxy"));
        assert_eq!(
            out.xray_outbounds[0]["streamSettings"]["sockopt"]["dialerProxy"],
            json!("config-1")
        );
        assert_eq!(out.xray_outbounds[1]["settings"]["port"], json!(1002));
        let bridges = Bridges { items: out.bridges };
        assert_eq!(
            bridges.sing_route_rules(TagScheme::ByIngress)[0]["inbound"],
            json!("bridge-config-1")
        );
        assert!(
            build_outbound_chain(
                vec![xray_hop("a"), socks_hop(), xray_hop("b"), socks_hop()],
                &req,
                &resolver,
                &Settings::default()
            )
            .is_err()
        );
    }
}
