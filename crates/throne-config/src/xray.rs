//! Xray hops and the bridges between sing-box and Xray (`buildOutboundChain`/`buildXrayChain` in
//! `src/configs/generate_chain.cpp`, `src/configs/generate_xray.cpp`): a chain's Xray hops run in the Xray
//! sidecar, reached through local SOCKS bridges in both directions.

use serde_json::{Map, Value, json};
use throne_model::xray::{XrayVless, set_dialer_proxy, use_system_ca};
use throne_model::{Outbound, Settings};

use crate::BuildError;
use crate::chain::{BuiltHop, Hop, build_sing_chain};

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
                json!({
                    "tag": format!("{}-inbound", b.target),
                    "listen": BRIDGE_HOST,
                    "port": b.port,
                    "protocol": "socks",
                    "settings": {
                        "auth": "password",
                        "udp": true,
                        "accounts": [{"user": b.auth, "pass": b.auth}],
                    },
                })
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

/// `BuildXray()` of a hop that runs on Xray; `Err` names what throne-rs cannot build yet.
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
        .map_err(BuildError::NotPorted)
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
    let mut out = ChainOut::default();
    if sing_to_xray {
        let port = port_or_probe(req.sing_to_xray_port)?;
        let auth = random_auth();
        out.bridges.push(Bridge {
            kind: BridgeKind::SingToXray,
            port,
            auth: auth.clone(),
            target: ingress_tag.clone(),
        });
        let mut socks = Outbound::new("socks");
        socks.set("username", auth.as_str());
        socks.set("password", auth.as_str());
        socks.set("server", BRIDGE_HOST);
        socks.set("server_port", port);
        initial.push(Hop::Profile(socks));
    }
    let tailing_start = req.start_suffix + initial.len();
    let mut xray_to_sing_bridge = None;
    if xray_to_sing {
        let port = port_or_probe(req.xray_to_sing_port)?;
        let bridge = Bridge {
            kind: BridgeKind::XrayToSing,
            port,
            auth: random_auth(),
            target: hop_tag(tailing_start),
        };
        xray_to_sing_bridge = Some(bridge.clone());
        out.bridges.push(bridge);
    }
    if !initial.is_empty() {
        out.hops.extend(build_sing_chain(
            &initial,
            req.prefix,
            req.include_proxy,
            req.link,
            req.start_suffix,
            req.warp_wrap,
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
        out.hops.extend(build_sing_chain(
            &tailing,
            req.prefix,
            false,
            req.link,
            tailing_start,
            false,
            direct_resolver,
            settings,
        )?);
    }
    Ok(out)
}

/// `buildXrayConfig`: the Xray sidecar's config, when any hop runs there.
pub(crate) fn build_config(
    xray_outbounds: &[Obj],
    bridges: &Bridges,
    settings: &Settings,
) -> Option<Value> {
    if xray_outbounds.is_empty() {
        return None;
    }
    Some(json!({
        "log": {
            "loglevel": settings.xray_log_level,
            "access": if settings.xray_log_level == "info" { "" } else { "none" },
        },
        "inbounds": bridges.xray_inbounds(),
        "outbounds": xray_outbounds,
        "routing": {"domainStrategy": "AsIs", "rules": bridges.xray_route_rules()},
    }))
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
