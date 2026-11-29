//! 1.4.5's editors without stream settings: Direct (`edit_direct`), Extra Core (`edit_extra_core`), Custom
//! (`edit_custom`) and Tailscale (`edit_tailscale`).

use super::*;

fn name_section() -> Section {
    Section {
        title: "Common",
        rows: vec![custom("name", "Name", Kind::Text, name_get, name_set)],
    }
}

fn form(profile_type: &str, title: &str, sections: Vec<Section>) -> Form {
    Form {
        profile_type: profile_type.into(),
        title: title.into(),
        sections,
        finish: None,
        always: &[],
        choices: Vec::new(),
        rules: None,
    }
}

/// `EditDirect`: a note, with the dial fields of its Advanced dialog (the one serverless type that has one).
pub(super) fn direct() -> Form {
    form(
        "direct",
        "Direct",
        vec![
            name_section(),
            Section {
                title: "Direct",
                rows: vec![note(
                    "direct_note",
                    "Use the Advanced section to specify bind options",
                )],
            },
            Section {
                title: "Advanced: Dial Fields",
                rows: dial_rows(),
            },
        ],
    )
}

/// `EditExtraCore`: the program, its arguments and config, and the socks server it opens. Every field is
/// written as `ExportToJson` writes it, so the texts bind as written even when empty.
pub(super) fn extracore() -> Form {
    let mut port = Row::new(
        "socks_port",
        "Socks port",
        Kind::Number,
        Bind::Int("socks_port"),
    );
    port.default = "1080";
    form(
        "extracore",
        "Extra Core",
        vec![
            name_section(),
            Section {
                title: "Extra Core",
                rows: vec![
                    Row::new(
                        "socks_address",
                        "Socks address",
                        Kind::Text,
                        Bind::Text("socks_address"),
                    )
                    .default("127.0.0.1"),
                    port,
                    Row::new(
                        "extra_core_path",
                        "Core path",
                        Kind::Text,
                        Bind::Text("extra_core_path"),
                    )
                    .tip("The executable to run. Type its path: there is no file chooser here."),
                    Row::new(
                        "extra_core_args",
                        "Args",
                        Kind::Text,
                        Bind::Text("extra_core_args"),
                    )
                    .tip("Arguments for the executable; %s becomes the path of the config below. e.g. run -confPath %s"),
                    Row::new(
                        "extra_core_conf",
                        "Config",
                        Kind::Lines,
                        Bind::Text("extra_core_conf"),
                    )
                    .tip("Config file contents, passed via %s in the arguments."),
                    checkbox("no_logs", "No logs"),
                ],
            },
        ],
    )
}

const CUSTOM_OUTBOUND: &str = "outbound";
const CUSTOM_XRAY_OUTBOUND: &str = "xrayoutbound";
const CUSTOM_XRAY_FULL: &str = "xrayfullconfig";

/// `EditCustom::onStart`'s `core_l` text for the profile's subtype.
fn custom_note(o: &Obj) -> String {
    match get_str(o, "subtype").trim() {
        CUSTOM_OUTBOUND => "Outbound JSON, please read the documentation.",
        CUSTOM_XRAY_OUTBOUND => "Xray outbound JSON, please read the Xray documentation.",
        CUSTOM_XRAY_FULL => {
            "Xray full config (Throne adds a socks inbound and uses sing-box for tun/routing)."
        }
        _ => "Please fill the complete config.",
    }
    .into()
}

/// `EditCustom`: the config text as typed (untrimmed, so `Validate`'s line numbers match), the subtype kept.
pub(super) fn custom_config() -> Form {
    form(
        "custom",
        "Custom",
        vec![
            name_section(),
            Section {
                title: "Custom",
                rows: vec![
                    custom("core_note", "Core", Kind::Note, custom_note, |_, _, _| {}),
                    Row::new("config", "Config", Kind::Lines, Bind::Text("config"))
                        .json(JsonRow::CustomConfig)
                        .fields(&["subtype"]),
                ],
            },
        ],
    )
}

/// `EditTailScale`.
pub(super) fn tailscale() -> Form {
    form(
        "tailscale",
        "Tailscale",
        vec![
            name_section(),
            Section {
                title: "Tailscale",
                rows: vec![
                    secret("auth_key", "Auth key"),
                    text("control_url", "Control URL")
                        .default("https://controlplane.tailscale.com"),
                    text("hostname", "Hostname"),
                    checkbox("accept_routes", "Accept routes"),
                    checkbox("ephemeral", "Ephemeral"),
                    checkbox("exit_node_allow_lan_access", "Exit node allow LAN access"),
                    checkbox("advertise_exit_node", "Advertise exit node"),
                    text("exit_node", "Exit node"),
                    Row::new(
                        "advertise_routes",
                        "Advertise routes",
                        Kind::Text,
                        Bind::List("advertise_routes", ","),
                    )
                    .tip("Subnets to advertise, comma-separated."),
                    checkbox("globalDNS", "Global DNS").tip("Use Tailscale DNS as the remote DNS."),
                ],
            },
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::super::*;
    use serde_json::json;
    use throne_model::{Outbound, Profile};

    fn obj(v: Value) -> Obj {
        v.as_object().cloned().unwrap()
    }

    fn set(f: &Form, values: &mut [String], key: &str, v: &str) {
        values[f.index(key).unwrap_or_else(|| panic!("no row {key}"))] = v.into();
    }

    fn row<'a>(f: &Form, list: &'a [String], key: &str) -> &'a str {
        &list[f.index(key).unwrap_or_else(|| panic!("no row {key}"))]
    }

    /// What OK stores (`apply_window`), or the refusal.
    fn saved(kind: &str, out: &Obj) -> Result<Obj, String> {
        let mut p = Profile::new(1, Outbound::from_json(out.clone()));
        p.id = 1;
        p.profile_type = kind.into();
        let none = |_: i64| None;
        throne_model::diag::config::apply_window(&p, out.clone(), &none)
            .map(|(o, _)| o.json().clone())
            .map_err(|e| format!("{e:?}"))
    }

    #[test]
    fn direct_keeps_the_dial_fields() {
        // `direct::ExportToJson` of a fresh bean: the type alone.
        let f = form_for("direct").unwrap();
        let fresh = obj(json!({"type": "direct"}));
        let mut v = load(&f, &fresh);
        assert_eq!(store(&f, &v, &fresh), fresh);
        set(&f, &mut v, "name", "lan");
        set(&f, &mut v, "bind_interface", "eth1");
        set(&f, &mut v, "tcp_fast_open", "true");
        let out = store(&f, &v, &fresh);
        assert_eq!(
            Value::Object(saved("direct", &out).unwrap()),
            json!({"type": "direct", "tag": "lan", "bind_interface": "eth1", "tcp_fast_open": true})
        );
        set(&f, &mut v, "inet4_bind_address", "nope");
        let c = check(&f, &v, &fresh);
        assert!(
            !row(&f, &c.errors, "inet4_bind_address").is_empty(),
            "{c:?}"
        );
    }

    #[test]
    fn extracore_round_trip_and_checks() {
        // `extracore::ExportToJson` of a fresh bean.
        let fresh = obj(
            json!({"name": "", "type": "extracore", "socks_address": "127.0.0.1",
                               "socks_port": 1080, "extra_core_path": "", "extra_core_args": "",
                               "extra_core_conf": "", "no_logs": false}),
        );
        let f = form_for("extracore").unwrap();
        let mut v = load(&f, &fresh);
        assert_eq!(store(&f, &v, &fresh), fresh);
        assert_eq!(row(&f, &v, "socks_port"), "1080");
        let c = check(&f, &v, &fresh);
        assert_eq!(
            row(&f, &c.errors, "extra_core_path"),
            "This field is required."
        );
        set(&f, &mut v, "extra_core_path", " ./xray ");
        set(&f, &mut v, "extra_core_args", "run -c");
        set(&f, &mut v, "extra_core_conf", "{\n  \"log\": {}\n}");
        set(&f, &mut v, "no_logs", "true");
        let c = check(&f, &v, &fresh);
        assert!(
            row(&f, &c.errors, "extra_core_conf").starts_with("Add %s"),
            "{c:?}"
        );
        set(&f, &mut v, "extra_core_args", "run -c %s \"open");
        let c = check(&f, &v, &fresh);
        assert!(
            row(&f, &c.errors, "extra_core_args").starts_with("A quote is not closed"),
            "{c:?}"
        );
        set(&f, &mut v, "extra_core_args", "run -c %s");
        let out = store(&f, &v, &fresh);
        assert_eq!(
            Value::Object(saved("extracore", &out).unwrap()),
            json!({"name": "", "type": "extracore", "socks_address": "127.0.0.1",
                   "socks_port": 1080, "extra_core_path": "./xray", "extra_core_args": "run -c %s",
                   "extra_core_conf": "{\n  \"log\": {}\n}", "no_logs": true})
        );
        set(&f, &mut v, "socks_port", "0");
        let c = check(&f, &v, &fresh);
        assert!(!row(&f, &c.errors, "socks_port").is_empty(), "{c:?}");
    }

    #[test]
    fn custom_keeps_the_config_as_typed() {
        // `Custom::ExportToJson` of a new sing-box outbound.
        let fresh = obj(json!({"name": "", "type": "custom", "subtype": "outbound", "config": ""}));
        let f = form_for("custom").unwrap();
        let mut v = load(&f, &fresh);
        assert_eq!(store(&f, &v, &fresh), fresh);
        assert_eq!(
            row(&f, &v, "core_note"),
            "Outbound JSON, please read the documentation."
        );
        let c = check(&f, &v, &fresh);
        assert_eq!(row(&f, &c.errors, "name"), "Name cannot be empty.");
        set(&f, &mut v, "name", "mine");
        let c = check(&f, &v, &fresh);
        assert_eq!(row(&f, &c.errors, "config"), "This field is required.");
        set(&f, &mut v, "config", "{\"server\": \"a\"}");
        let c = check(&f, &v, &fresh);
        assert!(
            row(&f, &c.errors, "config").starts_with("Add the outbound type"),
            "{c:?}"
        );
        let config = "{\n    \"type\": \"socks\",\n    \"server\": \"127.0.0.1\",\n    \"server_port\": 1080\n}\n";
        set(&f, &mut v, "config", config);
        assert!(!check(&f, &v, &fresh).has_error);
        let out = store(&f, &v, &fresh);
        assert_eq!(
            Value::Object(saved("custom", &out).unwrap()),
            json!({"name": "mine", "type": "custom", "subtype": "outbound", "config": config})
        );
    }

    #[test]
    fn tailscale_round_trip_and_checks() {
        // `tailscale::ExportToJson` of a fresh bean.
        let fresh = obj(json!({"type": "tailscale", "tag": "",
                               "control_url": "https://controlplane.tailscale.com"}));
        let f = form_for("tailscale").unwrap();
        let mut v = load(&f, &fresh);
        assert_eq!(store(&f, &v, &fresh), fresh);
        set(&f, &mut v, "name", "ts");
        set(&f, &mut v, "auth_key", "tskey-auth-x ");
        set(&f, &mut v, "advertise_routes", "10.0.0.0/8, 192.168.1.0/24");
        set(&f, &mut v, "globalDNS", "true");
        set(&f, &mut v, "exit_node", "100.64.0.1");
        set(&f, &mut v, "advertise_exit_node", "true");
        let c = check(&f, &v, &fresh);
        assert!(row(&f, &c.errors, "exit_node").starts_with("A node that advertises"));
        set(&f, &mut v, "advertise_exit_node", "false");
        set(&f, &mut v, "control_url", "headscale.example.com");
        let c = check(&f, &v, &fresh);
        assert!(!row(&f, &c.errors, "control_url").is_empty(), "{c:?}");
        set(&f, &mut v, "control_url", "https://hs.example.com");
        assert!(!check(&f, &v, &fresh).has_error);
        let out = store(&f, &v, &fresh);
        assert_eq!(
            Value::Object(saved("tailscale", &out).unwrap()),
            json!({"type": "tailscale", "tag": "ts", "auth_key": "tskey-auth-x ",
                   "control_url": "https://hs.example.com", "exit_node": "100.64.0.1",
                   "advertise_routes": ["10.0.0.0/8", "192.168.1.0/24"], "globalDNS": true})
        );
    }
}
