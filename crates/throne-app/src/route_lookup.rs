//! Route Lookup (`DialogRuleTester`): which rule and outbound a connection would take, asked of the running
//! core (`TestRoute` with no config) or of the configuration a routing profile would start with.

use std::collections::HashMap;

use throne_model::route::{RuleOrigin, RuleOriginKind as Kind};
use throne_proto as pb;

use crate::i18n::tr;

/// `RuleNames`.
#[derive(Debug, Clone, Default)]
pub struct Names {
    pub origins: Vec<RuleOrigin>,
    pub outbound_names: HashMap<String, String>,
    /// `vpnEndpointProfiles`, each tag's profile already named (`profileName`); empty names are left out.
    pub vpn_endpoint_names: HashMap<String, String>,
    /// The profile an offline config was built from; empty for the running config.
    pub built_with: String,
}

/// `QString::arg` in order.
fn args(template: &str, values: &[&str]) -> String {
    let mut out = tr(template);
    for (i, v) in values.iter().enumerate() {
        out = out.replacen(&format!("%{}", i + 1), v, 1);
    }
    out
}

/// `buildRequest`: the fields as the core takes them, or why they cannot be tested.
pub fn build_request(
    process: &str,
    domain: &str,
    ip: &str,
    port: i32,
    network: &str,
    protocol: &str,
) -> Result<pb::TestRouteRequest, String> {
    let mut process = process.trim();
    if process.len() >= 2 && process.starts_with('"') && process.ends_with('"') {
        process = process[1..process.len() - 1].trim();
    }
    let mut domain = domain.trim().to_owned();
    if domain.contains("://") {
        domain = url::Url::parse(&domain)
            .ok()
            .and_then(|u| u.host_str().map(str::to_owned))
            .unwrap_or_default();
    }
    while domain.ends_with('.') {
        domain.pop();
    }
    let mut ip = ip.trim();
    if ip.len() >= 2 && ip.starts_with('[') && ip.ends_with(']') {
        ip = &ip[1..ip.len() - 1];
    }
    if process.is_empty() && domain.is_empty() && ip.is_empty() {
        return Err(tr("Enter a process, a domain or an IP address."));
    }
    if !domain.is_empty() {
        if domain.parse::<std::net::IpAddr>().is_ok() {
            return Err(args(
                "“%1” is an IP address: enter it under IP address.",
                &[&domain],
            ));
        }
        match url::Host::parse(&domain) {
            Ok(url::Host::Domain(ace)) => domain = ace.to_lowercase(),
            _ => return Err(args("“%1” is not a valid domain.", &[&domain])),
        }
    }
    let ip = if ip.is_empty() {
        String::new()
    } else {
        match ip.parse::<std::net::IpAddr>() {
            Ok(a) => a.to_string(),
            Err(_) => return Err(args("“%1” is not an IP address.", &[ip])),
        }
    };
    Ok(pb::TestRouteRequest {
        process: Some(process.to_owned()),
        domain: Some(domain),
        ip: Some(ip),
        port: Some(port.clamp(1, 65535)),
        network: Some(network.to_owned()),
        protocol: Some(protocol.to_owned()),
        config: Some(String::new()),
    })
}

/// `ruleTesterNotRunning`.
pub fn not_running(error: &str) -> bool {
    error.to_lowercase().contains("not running")
}

/// `outboundLabel`.
pub fn outbound_label(tag: &str, names: &Names) -> String {
    match tag {
        "" => tr("Unknown outbound"),
        "direct" => tr("Direct"),
        "block" => tr("Block"),
        "l3-direct" => tr("Direct (L3 bridge)"),
        _ => names
            .outbound_names
            .get(tag)
            .filter(|n| !n.is_empty())
            .or_else(|| names.vpn_endpoint_names.get(tag).filter(|n| !n.is_empty()))
            .cloned()
            .unwrap_or_else(|| tag.to_owned()),
    }
}

/// `vpnEndpointProfiles` named: each tag whose profile still has a name.
pub fn vpn_endpoint_names(
    profiles: &std::collections::BTreeMap<String, i64>,
    name: impl Fn(i64) -> String,
) -> HashMap<String, String> {
    profiles
        .iter()
        .map(|(tag, id)| (tag.clone(), name(*id)))
        .filter(|(_, n)| !n.is_empty())
        .collect()
}

/// `originLabel`.
fn origin_label(o: &RuleOrigin, names: &Names) -> String {
    let n = (o.profile_rule + 1).to_string();
    match o.kind {
        Kind::ProfileRule if o.name.is_empty() => args("Rule %1", &[&n]),
        Kind::ProfileRule => args("“%1”", &[&o.name]),
        Kind::RawRule => args("Raw rule %1", &[&n]),
        Kind::XrayBridge => tr("Xray bridge (Throne)"),
        Kind::ExtraCore => tr("Extra Core goes direct (Throne)"),
        Kind::SystemDns => tr("System DNS (Throne)"),
        Kind::Sniff => tr("Sniff (Throne)"),
        Kind::Resolve => tr("Domain resolve (Throne)"),
        Kind::DnsHijack => tr("DNS hijack (Throne)"),
        Kind::DnsInboundReject => tr("DNS inbound guard (Throne)"),
        Kind::AdBlock => tr("AdBlock"),
        Kind::EndpointGate => {
            let name = names
                .vpn_endpoint_names
                .get(&o.name)
                .cloned()
                .unwrap_or_else(|| outbound_label(&o.name, names));
            args("Endpoint: %1", &[&name])
        }
        Kind::L3Bridge if o.profile_rule < 0 => tr("L3 bridge direct (Throne)"),
        Kind::L3Bridge => {
            let source = if o.name.is_empty() {
                args("rule %1", &[&n])
            } else {
                args("“%1”", &[&o.name])
            };
            args("L3 bridge copy of %1", &[&source])
        }
        Kind::TunnelGate => tr("Tunnel gate (Throne)"),
        Kind::BlockFinal => tr("Block the rest (Throne)"),
    }
}

/// `ruleLabel`.
pub fn rule_label(index: i32, rule_text: &str, names: &Names) -> String {
    match usize::try_from(index)
        .ok()
        .and_then(|i| names.origins.get(i))
    {
        Some(o) => origin_label(o, names),
        None if rule_text.is_empty() => format!("route.rules[{index}]"),
        None => rule_text.to_owned(),
    }
}

/// `ruleTesterActionOutbound`: "route(proxy,…)" → "proxy".
fn action_outbound(action: &str, detail: &str) -> String {
    let prefix = format!("{action}(");
    match detail
        .strip_prefix(&prefix)
        .and_then(|d| d.strip_suffix(')'))
    {
        Some(inner) => inner
            .split(',')
            .next()
            .unwrap_or_default()
            .trim()
            .to_owned(),
        None => String::new(),
    }
}

/// `actionText`.
pub fn action_text(step: &pb::TestRouteStep, names: &Names) -> String {
    let (action, detail) = (step.action(), step.action_detail());
    match action {
        "route" | "bypass" => {
            let tag = action_outbound(action, detail);
            match (action, tag.is_empty()) {
                ("route", true) => tr("Route"),
                ("route", false) => args("Route to %1", &[&outbound_label(&tag, names)]),
                (_, true) => tr("Bypass"),
                (_, false) => args("Bypass to %1", &[&outbound_label(&tag, names)]),
            }
        }
        "route-options" => tr("Route options"),
        "reject" => tr("Reject"),
        "hijack-dns" => tr("Hijack DNS"),
        "sniff" => tr("Sniff"),
        "resolve" => tr("Resolve"),
        _ if detail.is_empty() => action.to_owned(),
        _ => detail.to_owned(),
    }
}

/// `detailsText`.
pub fn details_text(step: &pb::TestRouteStep) -> String {
    let mut lines = Vec::new();
    if !step.matched().is_empty() {
        lines.push(args("Matched %1", &[step.matched()]));
    }
    if step.action() == "sniff" {
        let (protocol, domain) = (step.protocol(), step.sniffed_domain());
        lines.push(match (protocol.is_empty(), domain.is_empty()) {
            (true, true) => tr("Found nothing"),
            (_, true) => args("Found %1, no domain", &[protocol]),
            _ => {
                let p = if protocol.is_empty() {
                    tr("a protocol")
                } else {
                    protocol.to_owned()
                };
                args("Found %1, domain %2", &[&p, domain])
            }
        });
    }
    if !step.addresses.is_empty() {
        lines.push(args("Resolved to %1", &[&step.addresses.join(", ")]));
    }
    if !step.error().is_empty() {
        lines.push(args("Error: %1", &[step.error()]));
    }
    if !step.note().is_empty() {
        lines.push(step.note().to_owned());
    }
    lines.join("\n")
}

/// What `showResult` puts in the dialog.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Shown {
    pub headline: String,
    pub summary: String,
    pub skipped: String,
    /// Rule, action, details.
    pub rows: Vec<[String; 3]>,
    /// The step that decided (shown in bold in 1.4.5).
    pub deciding: Option<usize>,
}

/// `showResult`.
pub fn show_result(reply: &pb::TestRouteResponse, names: &Names) -> Shown {
    let action = reply.action();
    let deciding = if !reply.is_final() && !reply.steps.is_empty() {
        Some(reply.steps.len() - 1)
    } else {
        None
    };
    let deciding_label = deciding
        .map(|i| {
            let s = &reply.steps[i];
            rule_label(s.index(), s.rule(), names)
        })
        .unwrap_or_default();
    let headline = match action {
        "reject" if deciding_label.is_empty() => tr("Rejected"),
        "reject" => args("Rejected by %1", &[&deciding_label]),
        "hijack-dns" if deciding_label.is_empty() => tr("Handled as DNS"),
        "hijack-dns" => args("Handled as DNS by %1", &[&deciding_label]),
        "error" => {
            let mut error = reply
                .steps
                .last()
                .map(|s| s.error().to_owned())
                .unwrap_or_default();
            if error.is_empty() {
                error = tr("unknown error");
            }
            args("The connection would be closed: %1", &[&error])
        }
        _ => {
            let mut outbound = outbound_label(reply.outbound(), names);
            for pick in &reply.outbound_chain {
                outbound += " → ";
                outbound += &outbound_label(pick, names);
            }
            let decision = if reply.is_final() || deciding_label.is_empty() {
                tr("No rule matched: the default outbound applies.")
            } else {
                args("Matched %1", &[&deciding_label])
            };
            format!("{outbound}\n{decision}")
        }
    };
    let mut summary = Vec::new();
    if !reply.inbound().is_empty() {
        summary.push(args("Inbound: %1", &[reply.inbound()]));
    }
    // A process-only test has no address, which sing-box formats as ":port".
    if !reply.destination().is_empty() && !reply.destination().starts_with(':') {
        summary.push(args("Destination: %1", &[reply.destination()]));
    }
    if !reply.domain().is_empty() {
        summary.push(args("Domain: %1", &[reply.domain()]));
    }
    if !reply.addresses.is_empty() {
        summary.push(args("Addresses: %1", &[&reply.addresses.join(", ")]));
    }
    if !names.built_with.is_empty() {
        summary.push(args("Built with %1", &[&names.built_with]));
    }
    let skipped = if reply.skipped.is_empty() {
        String::new()
    } else {
        let labels: Vec<String> = reply
            .skipped
            .iter()
            .map(|&i| rule_label(i, "", names))
            .collect();
        format!(
            "{}\n{}",
            tr("%n endpoint rule(s) were skipped: they need a running profile.")
                .replace("%n", &reply.skipped.len().to_string()),
            labels.join(", ")
        )
    };
    let rows = reply
        .steps
        .iter()
        .map(|s| {
            [
                rule_label(s.index(), s.rule(), names),
                action_text(s, names),
                details_text(s),
            ]
        })
        .collect();
    Shown {
        headline,
        summary: summary.join("  ·  "),
        skipped,
        rows,
        deciding,
    }
}

/// `updateHeader` for a running config.
pub fn scope_text(route_id: i64, route_name: Option<&str>) -> String {
    match route_name {
        Some(name) => args(
            "Testing the running configuration, routing profile “%1”.",
            &[name],
        ),
        None if route_id < 0 => tr(
            "Testing the running configuration. It is a custom configuration, so rules are shown as sing-box describes them.",
        ),
        None => tr("Testing the running configuration."),
    }
}

/// The Network and Sniffed protocol combo boxes' values, in their order.
pub const NETWORKS: [&str; 2] = ["tcp", "udp"];
pub const PROTOCOLS: [&str; 12] = [
    "auto",
    "none",
    "tls",
    "http",
    "quic",
    "dns",
    "stun",
    "bittorrent",
    "dtls",
    "ssh",
    "rdp",
    "ntp",
];

#[cfg(test)]
mod tests {
    use super::*;

    fn step(index: i32, action: &str, detail: &str) -> pb::TestRouteStep {
        pb::TestRouteStep {
            index: Some(index),
            action: Some(action.into()),
            action_detail: Some(detail.into()),
            ..Default::default()
        }
    }

    #[test]
    fn requests() {
        let r = build_request(
            " \"chrome.exe\" ",
            "https://Bücher.Example./x",
            "",
            443,
            "tcp",
            "auto",
        )
        .unwrap();
        assert_eq!(r.process(), "chrome.exe");
        assert_eq!(r.domain(), "xn--bcher-kva.example");
        let r = build_request("", "", "[2606:4700:0::1111]", 53, "udp", "dns").unwrap();
        assert_eq!(r.ip(), "2606:4700::1111");
        assert_eq!(
            build_request("", "", "", 443, "tcp", "auto").unwrap_err(),
            "Enter a process, a domain or an IP address."
        );
        assert_eq!(
            build_request("", "1.1.1.1", "", 443, "tcp", "auto").unwrap_err(),
            "“1.1.1.1” is an IP address: enter it under IP address."
        );
        assert_eq!(
            build_request("", "", "1.1.1", 443, "tcp", "auto").unwrap_err(),
            "“1.1.1” is not an IP address."
        );
    }

    #[test]
    fn results() {
        let names = Names {
            origins: vec![
                RuleOrigin::new(Kind::Sniff, ""),
                RuleOrigin {
                    kind: Kind::ProfileRule,
                    profile_rule: 2,
                    name: "Streaming".into(),
                },
            ],
            outbound_names: HashMap::from([("route-0".to_owned(), "Tokyo".to_owned())]),
            vpn_endpoint_names: vpn_endpoint_names(
                &std::collections::BTreeMap::from([
                    ("aux-2".to_owned(), 7),
                    ("aux-3".to_owned(), 8),
                ]),
                |id| {
                    if id == 7 {
                        "Office VPN".into()
                    } else {
                        String::new()
                    }
                },
            ),
            built_with: String::new(),
        };
        // An endpoint's `aux-N` tag reads as its profile; a deleted one as the tag.
        assert_eq!(outbound_label("aux-2", &names), "Office VPN");
        assert_eq!(outbound_label("aux-3", &names), "aux-3");
        assert_eq!(
            origin_label(&RuleOrigin::new(Kind::EndpointGate, "aux-2"), &names),
            "Endpoint: Office VPN"
        );
        let mut sniff = step(0, "sniff", "sniff");
        sniff.protocol = Some("tls".into());
        sniff.sniffed_domain = Some("www.example.com".into());
        let mut matched = step(1, "route", "route(route-0)");
        matched.matched = Some("domain_suffix=example.com".into());
        let reply = pb::TestRouteResponse {
            steps: vec![sniff, matched],
            action: Some("route".into()),
            outbound: Some("route-0".into()),
            inbound: Some("mixed-in".into()),
            destination: Some("www.example.com:443".into()),
            ..Default::default()
        };
        let shown = show_result(&reply, &names);
        assert_eq!(shown.headline, "Tokyo\nMatched “Streaming”");
        assert_eq!(
            shown.summary,
            "Inbound: mixed-in  ·  Destination: www.example.com:443"
        );
        assert_eq!(
            shown.rows[0],
            [
                "Sniff (Throne)".to_owned(),
                "Sniff".to_owned(),
                "Found tls, domain www.example.com".to_owned()
            ]
        );
        assert_eq!(shown.rows[1][1], "Route to Tokyo");
        assert_eq!(shown.rows[1][2], "Matched domain_suffix=example.com");
        assert_eq!(shown.deciding, Some(1));
        let fin = pb::TestRouteResponse {
            is_final: Some(true),
            action: Some("route".into()),
            outbound: Some("direct".into()),
            skipped: vec![7],
            ..Default::default()
        };
        let shown = show_result(&fin, &names);
        assert_eq!(
            shown.headline,
            "Direct\nNo rule matched: the default outbound applies."
        );
        assert_eq!(
            shown.skipped,
            "1 endpoint rule(s) were skipped: they need a running profile.\nroute.rules[7]"
        );
    }
}
