//! `DialogEditProfile` on a new profile (`setupTypeList`, `typeSelected`): a Type combo box over every type, each
//! choice opening that type's form on a fresh bean (`ProfilesRepo::NewProfile`'s `ExportToJson`).

use super::*;

/// The Type row's key.
pub const TYPE_KEY: &str = "new_type";

/// `Protocols::All()` in its order with `setupTypeList`'s names; the custom type's four kinds as
/// `custom:<subtype>`.
pub const TYPES: &[(&str, &str)] = &[
    ("autoselector", "Auto Selector"),
    ("socks", "Socks"),
    ("http", "HTTP"),
    ("shadowsocks", "Shadowsocks"),
    ("trojan", "Trojan"),
    ("vmess", "VMess"),
    ("vless", "VLESS"),
    ("xrayvless", "VLESS (Xray)"),
    ("hysteria", "Hysteria"),
    ("tuic", "TUIC"),
    ("naive", "Naive"),
    ("trusttunnel", "TrustTunnel"),
    ("anytls", "AnyTLS"),
    ("mieru", "Mieru"),
    ("snell", "Snell"),
    ("shadowtls", "ShadowTLS"),
    ("wireguard", "WireGuard"),
    ("masque", "MASQUE"),
    ("openvpn", "OpenVPN"),
    ("openconnect", "OpenConnect"),
    ("tailscale", "Tailscale"),
    ("ssh", "SSH"),
    ("dnstt", "DNSTT / VayDNS"),
    ("masterdns", "MasterDNS"),
    ("direct", "Direct"),
    ("custom:outbound", "Custom (sing-box outbound)"),
    ("custom:fullconfig", "Custom (sing-box config)"),
    ("custom:xrayoutbound", "Custom (Xray outbound)"),
    ("custom:xrayfullconfig", "Custom (Xray config)"),
    ("extracore", "Extra Core"),
    ("chain", "Proxy Chain"),
];

/// What `NewProfile(type)` saves untouched: the fresh bean's `ExportToJson`.
pub fn fresh_bean(choice: &str) -> Obj {
    let (kind, subtype) = choice.split_once(':').unwrap_or((choice, ""));
    let json = match kind {
        "autoselector" => {
            Value::Object(throne_model::autoselector::AutoSelector::default().export())
        }
        "xrayvless" => Value::Object(throne_model::xray::XrayVless::default().export()),
        "openvpn" => Value::Object(throne_model::vpn::OpenVpn::default().to_json()),
        "openconnect" => Value::Object(throne_model::vpn::OpenConnect::default().to_json()),
        "extracore" => Value::Object(throne_model::diag::config::extracore_json(&Obj::new())),
        "tailscale" => serde_json::json!({"type": "tailscale", "tag": "",
                                          "control_url": "https://controlplane.tailscale.com"}),
        "custom" => {
            serde_json::json!({"name": "", "type": "custom", "subtype": subtype, "config": ""})
        }
        "chain" => serde_json::json!({"name": "", "type": "chain", "list": []}),
        // A fresh hysteria bean speaks version 2.
        "hysteria" => serde_json::json!({"type": "hysteria2"}),
        other => serde_json::json!({"type": other}),
    };
    json.as_object().cloned().unwrap_or_default()
}

/// The profile type a choice makes.
pub fn profile_type(choice: &str) -> &str {
    choice.split_once(':').map_or(choice, |(kind, _)| kind)
}

/// The choice a form on `bean` stands for.
pub fn choice_of(form: &Form, bean: &Obj) -> String {
    if form.profile_type == "custom" {
        format!("custom:{}", get_str(bean, "subtype"))
    } else {
        form.profile_type.clone()
    }
}

/// The form for `choice` with the Type row on top, its values, and the fresh bean they edit; `None` for a type
/// without a form (the chain has its own editor).
pub fn form_for_new(
    choice: &str,
    db: &throne_db::Database,
    settings: &throne_model::Settings,
) -> Option<(Form, Vec<String>, Obj)> {
    let mut form = form_for(profile_type(choice))?;
    let mut kind = Row::new(TYPE_KEY, "Type", Kind::Choice, Bind::Action(""));
    kind.options = &[];
    form.sections.insert(
        0,
        Section {
            title: "Type",
            rows: vec![kind],
        },
    );
    form.set_choices(
        TYPE_KEY,
        TYPES.iter().map(|(_, l)| (*l).to_owned()).collect(),
        TYPES.iter().map(|(id, _)| (*id).to_owned()).collect(),
    );
    let bean = fresh_bean(choice);
    let mut values = prepare(&mut form, &bean, db, settings, true);
    if let Some(label) = TYPES.iter().find(|(id, _)| *id == choice).map(|(_, l)| l) {
        set_by_key(&form, &mut values, TYPE_KEY, label);
    }
    Some((form, values, bean))
}

/// The choice the Type row shows now.
pub fn chosen(form: &Form, values: &[String]) -> Option<&'static str> {
    let label = form.index(TYPE_KEY).and_then(|i| values.get(i))?;
    TYPES.iter().find(|(_, l)| l == label).map(|(id, _)| *id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_type_but_the_chain_has_a_form_storing_nothing_new() {
        for (choice, _) in TYPES {
            let kind = profile_type(choice);
            let Some(form) = form_for(kind) else {
                assert_eq!(kind, "chain");
                continue;
            };
            let bean = fresh_bean(choice);
            let values = load(&form, &bean);
            assert_eq!(store(&form, &values, &bean), bean, "{choice}");
            assert_eq!(choice_of(&form, &bean), *choice);
        }
    }

    #[test]
    fn a_new_profile_starts_with_the_global_fingerprint() {
        let settings = throne_model::Settings {
            utls_fingerprint: "firefox".into(),
            ..Default::default()
        };
        for (kind, expected) in [("trojan", "firefox"), ("naive", ""), ("tuic", "")] {
            let form = form_for(kind).unwrap();
            let bean = fresh_bean(kind);
            let mut values = load(&form, &bean);
            apply_settings(&form, &mut values, &bean, &settings, true);
            let i = form.index("tls.utls.fingerprint").unwrap();
            assert_eq!(values[i], expected, "{kind}");
            // An existing profile keeps its own.
            let mut values = load(&form, &bean);
            apply_settings(&form, &mut values, &bean, &settings, false);
            assert_eq!(values[i], "", "{kind}");
        }
        // Turned on, the fingerprint is saved with TLS.
        let form = form_for("trojan").unwrap();
        let bean = fresh_bean("trojan");
        let mut values = load(&form, &bean);
        apply_settings(&form, &mut values, &bean, &settings, true);
        set_by_key(&form, &mut values, "tls.enabled", "tls");
        let out = store(&form, &values, &bean);
        assert_eq!(
            out["tls"]["utls"],
            serde_json::json!({"enabled": true, "fingerprint": "firefox"})
        );
    }

    #[test]
    fn custom_multiplex_starts_from_the_preset() {
        let settings = throne_model::Settings {
            mux_protocol: "h2mux".into(),
            mux_mode: "max_connections".into(),
            mux_max_connections: 4,
            mux_min_streams: 2,
            mux_padding: true,
            ..Default::default()
        };
        let form = form_for("vmess").unwrap();
        let bean = serde_json::json!({"type": "vmess", "server": "v.example.com", "server_port": 443,
                                       "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811",
                                       "multiplex": {"enabled": true}});
        let bean = bean.as_object().cloned().unwrap();
        let mut values = load(&form, &bean);
        apply_settings(&form, &mut values, &bean, &settings, false);
        assert_eq!(
            store(&form, &values, &bean),
            bean,
            "On keeps following the preset"
        );
        set_by_key(&form, &mut values, "multiplex", "Custom");
        let out = store(&form, &values, &bean);
        assert_eq!(
            out["multiplex"],
            serde_json::json!({"enabled": true, "protocol": "h2mux", "max_connections": 4,
                               "min_streams": 2, "padding": true})
        );
        // Own settings over the preset: the preset fills the protocol; padding and brutal are the profile's.
        let own = serde_json::json!({"type": "vmess", "server": "v.example.com", "server_port": 443,
                                      "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811",
                                      "multiplex": {"enabled": true, "max_streams": 8}});
        let own = own.as_object().cloned().unwrap();
        let mut values = load(&form, &own);
        apply_settings(&form, &mut values, &own, &settings, false);
        assert_eq!(
            store(&form, &values, &own)["multiplex"],
            serde_json::json!({"enabled": true, "protocol": "h2mux", "max_streams": 8})
        );
    }
}
