//! The window's keyboard shortcuts (`loadShortcuts`): 1.4.5's defaults from mainwindow.ui, replaced per action
//! by the `shortcuts` setting (`{"m<id>": "Ctrl+X"}`, the ids of `setActionsData`). Global hotkeys are not here.

use std::collections::HashMap;

/// mainwindow.ui's shortcuts, and Ctrl+K for the command palette.
const DEFAULTS: &[(&str, &str)] = &[
    ("menu_add_from_input", "Ctrl+N"),
    ("menu_start", "Return"),
    ("menu_stop", "Ctrl+S"),
    ("menu_add_from_clipboard", "Ctrl+V"),
    ("menu_delete", "Del"),
    ("menu_clear_test_result", "Ctrl+Shift+C"),
    ("menu_export_config", "Ctrl+E"),
    ("menu_reset_traffic", "Ctrl+R"),
    ("menu_scan_qr", "Ctrl+Shift+Q"),
    ("menu_copy_links_nkr", "Ctrl+Alt+C"),
    ("menu_copy_links", "Ctrl+C"),
    ("menu_select_all", "Ctrl+A"),
    ("menu_clone", "Ctrl+D"),
    ("menu_update_subscription", "Ctrl+U"),
    ("menu_resolve_domain", "Ctrl+Shift+I"),
    ("menu_stop_testing", "Ctrl+."),
    ("actionUrl_Test_Selected", "Ctrl+Shift+S"),
    ("actionUrl_Test_Group", "Ctrl+Shift+G"),
    ("actionSpeedtest_Current", "F6"),
    ("actionSpeedtest_Selected", "Ctrl+Shift+P"),
    ("actionSpeedtest_Group", "Ctrl+Alt+P"),
    ("actionHide_window", "Ctrl+H"),
    ("actionAdd_profile_from_File", "Ctrl+O"),
    ("palette_open", "Ctrl+K"),
    // `btnFilter->setShortcut(QKeySequence::Find)`: Enable Filter, which has no id to change it under.
    ("filter_toggle", "Ctrl+F"),
];

/// `setActionsData`: the ids shortcuts are saved under.
const IDS: &[(&str, &str)] = &[
    ("menu_add_from_input", "m2"),
    ("menu_clear_test_result", "m3"),
    ("menu_clone", "m4"),
    ("menu_delete_repeat", "m6"),
    ("menu_export_config", "m7"),
    ("menu_qr", "m8"),
    ("menu_remove_invalid", "m9"),
    ("menu_remove_unavailable", "m10"),
    ("menu_reset_traffic", "m11"),
    ("menu_resolve_domain", "m12"),
    ("menu_resolve_selected", "m13"),
    ("menu_scan_qr", "m14"),
    ("menu_stop_testing", "m15"),
    ("menu_update_subscription", "m16"),
    ("actionSpeedtest_Current", "m18"),
    ("actionSpeedtest_Group", "m19"),
    ("actionSpeedtest_Selected", "m20"),
    ("actionUrl_Test_Group", "m21"),
    ("actionUrl_Test_Selected", "m22"),
    ("actionHide_window", "m23"),
    ("actionAdd_profile_from_File", "m24"),
    ("actionRefresh_Column_Widths", "m25"),
    ("actionResolve_Out_IP", "m26"),
    ("actionResolve_Selected_Out_IP", "m27"),
    ("actionCopy_Test_Result", "m28"),
    ("actionClear_Test_Result", "m29"),
    ("menu_remove_insecure", "m30"),
    ("actionUpdate_All_Subscriptions", "m31"),
    ("palette_open", "m33"),
    ("actionService_Check_Selected", "m34"),
    ("actionService_Check_Group", "m35"),
    ("actionRule_Tester", "m37"),
    ("actionRestart_Proxy", "m38"),
    ("menu_stop", "m39"),
    ("actionUpdate_Rule_Sets", "m40"),
    ("menu_basic_settings", "m41"),
    ("menu_routing_settings", "m42"),
    ("menu_vpn_settings", "m43"),
    ("menu_preset_settings", "m44"),
    ("menu_integration_settings", "m45"),
    ("menu_manage_groups", "m46"),
    ("actionAdd_New_Group", "m47"),
    ("actionEdit_Group", "m48"),
    ("menu_otp_manager", "m49"),
    ("actionTraffic_Stats", "m50"),
    ("menu_open_dashboard", "m51"),
    ("actionAuto_Selector", "m52"),
    ("actionAdblock", "m53"),
    ("actionWarp", "m54"),
    ("menu_pin", "m55"),
    ("menu_edit", "m56"),
    ("menu_add_subscription", "m57"),
    ("menu_exit_server", "m58"),
    ("menu_exit_warp", "m59"),
    ("menu_edit_route", "m61"),
    ("menu_find_warp_endpoint", "m64"),
];

/// The actions with a shortcut id, in `setActionsData` order: (action, id).
pub fn ids() -> &'static [(&'static str, &'static str)] {
    IDS
}

/// The mainwindow.ui shortcut of the action saved under `id`.
pub fn default_for_id(id: &str) -> Option<&'static str> {
    let action = IDS.iter().find(|(_, i)| *i == id)?.0;
    DEFAULTS.iter().find(|(a, _)| *a == action).map(|(_, s)| *s)
}

/// A key sequence in one spelling: modifiers in a fixed order, the key's Qt name.
pub fn normalize(seq: &str) -> String {
    let parts: Vec<String> = seq.split('+').map(|p| p.trim().to_owned()).collect();
    // "Ctrl++" names the plus key.
    let (mods, key) = match parts.split_last() {
        Some((k, m)) if k.is_empty() && m.last().is_some_and(String::is_empty) => {
            (&m[..m.len() - 1], "+".to_owned())
        }
        Some((k, m)) => (m, k.clone()),
        None => return String::new(),
    };
    let has = |name: &str| mods.iter().any(|m| m.eq_ignore_ascii_case(name));
    let mut out = String::new();
    for (names, label) in [
        (&["ctrl", "control"][..], "Ctrl"),
        (&["alt"][..], "Alt"),
        (&["shift"][..], "Shift"),
        (&["meta", "super", "win"][..], "Meta"),
    ] {
        if names.iter().any(|n| has(n)) {
            out += label;
            out.push('+');
        }
    }
    let key = match key.to_lowercase().as_str() {
        "delete" => "Del".to_owned(),
        "enter" => "Return".to_owned(),
        "esc" => "Escape".to_owned(),
        _ if key.chars().count() == 1 => key.to_uppercase(),
        _ => {
            let mut c = key.chars();
            c.next()
                .map(|f| f.to_uppercase().chain(c).collect())
                .unwrap_or_default()
        }
    };
    out + &key
}

/// `loadShortcuts`: sequence → action, the `shortcuts` setting's entries replacing the defaults of their actions.
pub fn table(setting_json: &str) -> HashMap<String, String> {
    let custom: HashMap<String, String> = serde_json::from_str(setting_json).unwrap_or_default();
    let mut by_action: HashMap<&str, String> =
        DEFAULTS.iter().map(|(a, s)| (*a, s.to_string())).collect();
    for (action, id) in IDS {
        if let Some(seq) = custom.get(*id) {
            by_action.insert(action, seq.clone());
        }
    }
    by_action
        .into_iter()
        .filter(|(_, s)| !s.trim().is_empty())
        .map(|(a, s)| (normalize(&s), a.to_owned()))
        .collect()
}

/// The sequence of a key event: Slint's text for the key, and the modifiers.
pub fn from_event(text: &str, ctrl: bool, alt: bool, shift: bool, meta: bool) -> Option<String> {
    use crate::ui::platform::Key;
    let c = text.chars().next()?;
    let named = [
        (Key::Return, "Return"),
        (Key::Delete, "Del"),
        (Key::Escape, "Escape"),
        (Key::Tab, "Tab"),
        (Key::Backspace, "Backspace"),
        (Key::Insert, "Ins"),
        (Key::Home, "Home"),
        (Key::End, "End"),
        (Key::PageUp, "PgUp"),
        (Key::PageDown, "PgDown"),
        (Key::F1, "F1"),
        (Key::F2, "F2"),
        (Key::F3, "F3"),
        (Key::F4, "F4"),
        (Key::F5, "F5"),
        (Key::F6, "F6"),
        (Key::F7, "F7"),
        (Key::F8, "F8"),
        (Key::F9, "F9"),
        (Key::F10, "F10"),
        (Key::F11, "F11"),
        (Key::F12, "F12"),
    ];
    let key = match named.iter().find(|(k, _)| char::from(*k) == c) {
        Some((_, name)) => name.to_string(),
        None if c.is_control() || ('\u{F700}'..='\u{F8FF}').contains(&c) => return None,
        None => c.to_uppercase().collect(),
    };
    let mut seq = String::new();
    for (on, label) in [
        (ctrl, "Ctrl"),
        (alt, "Alt"),
        (shift, "Shift"),
        (meta, "Meta"),
    ] {
        if on {
            seq += label;
            seq.push('+');
        }
    }
    Some(normalize(&(seq + &key)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sequences() {
        assert_eq!(normalize("shift+ctrl+c"), "Ctrl+Shift+C");
        assert_eq!(normalize("Delete"), "Del");
        assert_eq!(normalize("Ctrl++"), "Ctrl++");
        let t = table("{\"m2\":\"Ctrl+Shift+N\",\"m39\":\"\"}");
        assert_eq!(
            t.get("Ctrl+Shift+N").map(String::as_str),
            Some("menu_add_from_input")
        );
        assert!(!t.contains_key("Ctrl+N"));
        assert!(!t.values().any(|a| a == "menu_stop"));
        assert_eq!(
            t.get("F6").map(String::as_str),
            Some("actionSpeedtest_Current")
        );
        assert_eq!(t.get("Ctrl+F").map(String::as_str), Some("filter_toggle"));
        let t = table("{\"m25\":\"Ctrl+Shift+W\",\"m38\":\"F9\",\"m54\":\"Ctrl+Alt+W\"}");
        assert_eq!(
            t.get("Ctrl+Shift+W").map(String::as_str),
            Some("actionRefresh_Column_Widths")
        );
        assert_eq!(t.get("F9").map(String::as_str), Some("actionRestart_Proxy"));
        assert_eq!(t.get("Ctrl+Alt+W").map(String::as_str), Some("actionWarp"));
        assert_eq!(
            from_event("c", true, false, true, false).as_deref(),
            Some("Ctrl+Shift+C")
        );
        let ret: char = crate::ui::platform::Key::Return.into();
        assert_eq!(
            from_event(&ret.to_string(), false, false, false, false).as_deref(),
            Some("Return")
        );
        assert_eq!(
            from_event(".", true, false, false, false).as_deref(),
            Some("Ctrl+.")
        );
    }
}
