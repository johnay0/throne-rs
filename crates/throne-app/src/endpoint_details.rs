//! Runtime Stats' VPN endpoints (`Stats::MakeVpnEndpointView`, `RuntimeStatsWidget::applyEndpoints`) and their
//! details dialog (`DialogEndpointDetails::applyStatus`, `markGone`): the core's status of each live
//! OpenVPN/OpenConnect endpoint, named by its profile, and the dialog's rows.

use throne_proto as pb;

use crate::i18n::tr;

/// `VpnEndpointView`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct View {
    pub tag: String,
    pub display_name: String,
    pub state: String,
    pub error: String,
    pub server: String,
    pub network: String,
    pub cipher: String,
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
    pub dns: Vec<String>,
    pub routes: Vec<String>,
    pub excluded_routes: Vec<String>,
    pub domains: Vec<String>,
    pub mtu: i32,
    pub connected_since: i64,
    pub connected: bool,
}

/// `endpointDetailsToStringList`: trimmed, blanks dropped.
fn list(values: &[String]) -> Vec<String> {
    values
        .iter()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .collect()
}

/// `endpointDetailsNormalizeDomains`: lower case, no trailing dot, "." alone kept (every domain), no repeats.
fn domains(values: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for v in values {
        let mut text = v.trim().to_owned();
        if text.is_empty() {
            continue;
        }
        if text != "." {
            while text.ends_with('.') {
                text.pop();
            }
            text = text.to_lowercase();
        }
        if text.is_empty() || out.contains(&text) {
            continue;
        }
        out.push(text);
    }
    out
}

/// `MakeVpnEndpointView`, with the name `VpnEndpointDisplayName` gives the tag.
pub fn make_view(status: &pb::VpnEndpointStatus, display_name: String) -> View {
    View {
        tag: status.tag().to_owned(),
        display_name,
        state: status.state().to_owned(),
        error: status.error().to_owned(),
        server: status.server().to_owned(),
        network: status.network().to_owned(),
        cipher: status.cipher().to_owned(),
        ipv4: list(&status.ipv4),
        ipv6: list(&status.ipv6),
        dns: list(&status.dns),
        routes: list(&status.routes),
        excluded_routes: list(&status.excluded_routes),
        domains: domains(&status.search_domains),
        mtu: status.mtu(),
        connected_since: status.connected_since(),
        connected: status.connected(),
    }
}

/// `Stats::VpnStateColor`'s tone: "ok" (connected), "bad" (error) or "accent".
pub fn state_tone(state: &str) -> &'static str {
    match state {
        "connected" => "ok",
        "error" => "bad",
        _ => "accent",
    }
}

/// The table's tool tip: the tag, and the error under it.
pub fn hint(view: &View) -> String {
    if view.error.is_empty() {
        view.tag.clone()
    } else {
        format!("{}\n{}", view.tag, view.error)
    }
}

/// A row of the details dialog (`DetailRow`).
#[derive(Debug, Clone, PartialEq)]
pub enum Row {
    /// A label and its value; `key` is "state" or "uptime" for the rows `markGone` rewrites.
    Field {
        key: &'static str,
        label: String,
        value: String,
        tone: &'static str,
    },
    /// "Title (N)" over its values.
    Section(String),
    Value(String),
}

/// `DialogEndpointDetails::applyStatus`: the window title and the rows.
pub fn details(view: &View, now: i64) -> (String, Vec<Row>) {
    let title = if view.display_name.is_empty() {
        tr("Endpoint Details")
    } else {
        tr("Endpoint — %1").replace("%1", &view.display_name)
    };
    let mut rows = Vec::new();
    let mut field = |key: &'static str, label: String, value: String, tone: &'static str| {
        if !value.is_empty() {
            rows.push(Row::Field {
                key,
                label,
                value,
                tone,
            });
        }
    };
    field(
        "state",
        tr("State"),
        crate::vpn_auth::state_text(&view.state),
        state_tone(&view.state),
    );
    field("", tr("Error"), view.error.clone(), "bad");
    field("", tr("Server"), view.server.clone(), "");
    field("", tr("Transport"), view.network.clone(), "");
    field("", tr("Cipher"), view.cipher.clone(), "");
    field(
        "",
        tr("MTU"),
        if view.mtu > 0 {
            view.mtu.to_string()
        } else {
            String::new()
        },
        "",
    );
    let uptime = view.connected && view.connected_since > 0;
    field(
        "uptime",
        tr("Connected for"),
        if uptime {
            crate::runtime_stats::humanize_duration(now - view.connected_since)
        } else {
            String::new()
        },
        "",
    );
    field("", tr("IPv4 address"), view.ipv4.join(", "), "");
    field("", tr("IPv6 address"), view.ipv6.join(", "), "");
    let domain_items: Vec<String> = view
        .domains
        .iter()
        .map(|d| {
            if d == "." {
                tr("All domains — every DNS query goes through this tunnel")
            } else {
                d.clone()
            }
        })
        .collect();
    for (title, values) in [
        (tr("Routes through this tunnel"), &view.routes),
        (tr("Kept outside this tunnel"), &view.excluded_routes),
        (tr("DNS servers pushed by the server"), &view.dns),
        (tr("Domains routed to this tunnel"), &domain_items),
    ] {
        if values.is_empty() {
            continue;
        }
        rows.push(Row::Section(format!("{title} ({})", values.len())));
        rows.extend(values.iter().cloned().map(Row::Value));
    }
    (title, rows)
}

/// `markGone`: the endpoint left the running config; State reads "No longer running", the uptime "—".
pub fn mark_gone(rows: &mut [Row]) {
    for row in rows {
        if let Row::Field {
            key, value, tone, ..
        } = row
        {
            if *key == "state" {
                *value = tr("No longer running");
                *tone = "bad";
            } else if *key == "uptime" {
                *value = "—".into();
            }
        }
    }
}

/// The text Copy puts on the clipboard (1.4.5 copies the selected cells, one a line).
pub fn copy_text(rows: &[Row]) -> String {
    rows.iter()
        .flat_map(|r| match r {
            Row::Field { label, value, .. } => vec![label.clone(), value.clone()],
            Row::Section(t) => vec![t.clone()],
            Row::Value(v) => vec![v.clone()],
        })
        .filter(|t| !t.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

/// `THRONE_GUI_ACTION`'s `rt_endpoints_demo`: two endpoints, one connected with every detail, one failing.
pub fn demo(now: i64) -> Vec<View> {
    vec![
        View {
            tag: "proxy".into(),
            display_name: "Office OpenVPN".into(),
            state: "connected".into(),
            server: "vpn.example.com:1194".into(),
            network: "udp".into(),
            cipher: "AES-256-GCM".into(),
            ipv4: vec!["10.8.0.6/24".into()],
            dns: vec!["10.8.0.1".into()],
            routes: vec!["10.0.0.0/8".into(), "192.168.50.0/24".into()],
            excluded_routes: vec!["10.0.99.0/24".into()],
            domains: vec!["corp.example".into(), ".".into()],
            mtu: 1500,
            connected_since: now - 3725,
            connected: true,
            ..View::default()
        },
        View {
            tag: "aux-0".into(),
            display_name: "Lab AnyConnect".into(),
            state: "error".into(),
            error: "authentication failed".into(),
            ..View::default()
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn view_normalizes_lists() {
        let status = pb::VpnEndpointStatus {
            tag: Some("aux-1".into()),
            state: Some("connected".into()),
            ipv4: vec![" 10.0.0.2 ".into(), "".into()],
            search_domains: vec!["Corp.Example.".into(), "corp.example".into(), ".".into()],
            ..Default::default()
        };
        let v = make_view(&status, "Work".into());
        assert_eq!(v.ipv4, ["10.0.0.2"]);
        assert_eq!(v.domains, ["corp.example", "."]);
        assert_eq!(v.display_name, "Work");
        assert_eq!(hint(&v), "aux-1");
    }

    #[test]
    fn rows_and_gone() {
        let v = &demo(10_000)[0];
        let (title, mut rows) = details(v, 10_000);
        assert_eq!(title, "Endpoint — Office OpenVPN");
        assert!(rows.contains(&Row::Field {
            key: "uptime",
            label: "Connected for".into(),
            value: "1h 2m".into(),
            tone: "",
        }));
        assert!(rows.contains(&Row::Section("Routes through this tunnel (2)".into())));
        assert!(rows.contains(&Row::Value(
            "All domains — every DNS query goes through this tunnel".into()
        )));
        // No IPv6 address, no row.
        assert!(!copy_text(&rows).contains("IPv6"));
        mark_gone(&mut rows);
        assert_eq!(
            rows[0],
            Row::Field {
                key: "state",
                label: "State".into(),
                value: "No longer running".into(),
                tone: "bad",
            }
        );
        let (_, rows) = details(&demo(0)[1], 0);
        assert_eq!(rows.len(), 2);
        assert_eq!(state_tone("connecting"), "accent");
    }
}
