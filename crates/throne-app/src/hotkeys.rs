//! `GlobalHotkeys` and `MainWindow::RegisterHotkey`: the Integration Settings' global hotkeys registered with the
//! desktop: X11, Windows and macOS through the `global-hotkey` crate; a KDE Wayland session through `kglobalaccel`
//! (`GlobalHotkeysKde.cpp`). Other Wayland sessions have none, as in 1.4.5.

use std::collections::HashMap;
use std::sync::Mutex;

use global_hotkey::hotkey::HotKey;
use global_hotkey::{GlobalHotKeyEvent, GlobalHotKeyManager, HotKeyState};

#[cfg(target_os = "linux")]
mod kde;

/// `GlobalHotkeyBackend_Taken`.
const TAKEN: &str = "Another application or a system shortcut already uses it.";

/// `RegisterHotkey`'s actions: id, label, stored key, and the window action each runs (`HotkeyEvent`).
pub const ACTIONS: &[(&str, &str, &str, &str)] = &[
    (
        "show-main-window",
        "Trigger main window",
        "hk_mw",
        "tray_toggle_window",
    ),
    (
        "show-groups",
        "Manage groups",
        "hk_group",
        "hotkey_show:menu_manage_groups",
    ),
    (
        "show-routes",
        "Open Routing Settings",
        "hk_route",
        "hotkey_show:menu_routing_settings",
    ),
    // 1.4.5 pops the Proxy mode menu up at the cursor; a Slint window cannot, so it shows the window.
    ("proxy-mode-menu", "Proxy mode", "hk_spmenu", "hotkey_show:"),
    (
        "toggle-system-proxy",
        "Toggle system proxy",
        "hk_toggle",
        "tray_system_proxy",
    ),
    (
        "toggle-connection",
        "Start/Stop Profile",
        "hk_startstop",
        "hotkey_toggle_connection",
    ),
    ("toggle-tun", "Toggle Tun mode", "hk_tun", "tray_tun"),
];

/// The window action of each registered hotkey's id.
static ROUTES: Mutex<Option<HashMap<u32, &'static str>>> = Mutex::new(None);

/// `GlobalHotkeys`: the backend, and what is registered now.
pub struct Hotkeys {
    manager: Option<GlobalHotKeyManager>,
    registered: Vec<HotKey>,
    #[cfg(target_os = "linux")]
    kde: Option<kde::Kde>,
    /// The KDE slots registered now.
    #[cfg(target_os = "linux")]
    kde_slots: Vec<usize>,
}

/// `GlobalHotkeyBackend_WaylandSession`: the session decides; under XWayland, X11 grabs only fire while an X11
/// window has focus.
fn wayland_session() -> bool {
    if !cfg!(target_os = "linux") {
        return false;
    }
    match std::env::var("XDG_SESSION_TYPE") {
        Ok(t) if !t.is_empty() => t == "wayland",
        _ => std::env::var_os("WAYLAND_DISPLAY").is_some_and(|d| !d.is_empty()),
    }
}

/// A stored sequence (Qt's spelling) as the crate's hotkey.
fn hotkey_of(seq: &str) -> Result<HotKey, String> {
    let normalized = crate::shortcuts::normalize(seq);
    let mut parts: Vec<&str> = normalized.split('+').collect();
    let key = parts.pop().unwrap_or_default();
    let key = match key {
        "Del" => "Delete",
        "Return" | "Enter" => "Enter",
        "Ins" => "Insert",
        "PgUp" => "PageUp",
        "PgDown" => "PageDown",
        "Esc" => "Escape",
        "Space" | " " => "Space",
        "Backspace" => "Backspace",
        k => k,
    };
    let mods: Vec<&str> = parts
        .iter()
        .map(|m| match *m {
            "Ctrl" => "control",
            "Alt" => "alt",
            "Shift" => "shift",
            _ => "super",
        })
        .collect();
    let text = if mods.is_empty() {
        key.to_owned()
    } else {
        format!("{}+{key}", mods.join("+"))
    };
    // `GlobalHotkeyBackend_Unsupported`.
    text.parse::<HotKey>()
        .map_err(|_| "This key can't be used in a global hotkey.".to_owned())
}

/// `QKeyCombination::toCombined()` of a stored sequence: Qt's key code with its modifier bits.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn qt_key(seq: &str) -> Result<i32, String> {
    const SHIFT: i32 = 0x0200_0000;
    const CTRL: i32 = 0x0400_0000;
    const ALT: i32 = 0x0800_0000;
    const META: i32 = 0x1000_0000;
    let normalized = crate::shortcuts::normalize(seq);
    let unsupported = || "This key can't be used in a global hotkey.".to_owned();
    let (mods, key) = match normalized.strip_suffix("++") {
        // `Ctrl++`: the plus key.
        Some(rest) => (rest, "+"),
        None => normalized
            .rsplit_once('+')
            .unwrap_or(("", normalized.as_str())),
    };
    let mut bits = 0;
    for m in mods.split('+').filter(|m| !m.is_empty()) {
        bits |= match m {
            "Ctrl" => CTRL,
            "Alt" => ALT,
            "Shift" => SHIFT,
            "Meta" => META,
            _ => return Err(unsupported()),
        };
    }
    let code = match key {
        "Esc" | "Escape" => 0x0100_0000,
        "Tab" => 0x0100_0001,
        "Backspace" => 0x0100_0003,
        "Return" => 0x0100_0004,
        "Enter" => 0x0100_0005,
        "Ins" | "Insert" => 0x0100_0006,
        "Del" | "Delete" => 0x0100_0007,
        "Pause" => 0x0100_0008,
        "Print" => 0x0100_0009,
        "Home" => 0x0100_0010,
        "End" => 0x0100_0011,
        "Left" => 0x0100_0012,
        "Up" => 0x0100_0013,
        "Right" => 0x0100_0014,
        "Down" => 0x0100_0015,
        "PgUp" | "PageUp" => 0x0100_0016,
        "PgDown" | "PageDown" => 0x0100_0017,
        "Space" => 0x20,
        k if k.len() > 1 && k.starts_with('F') => match k[1..].parse::<i32>() {
            Ok(n @ 1..=35) => 0x0100_0030 + n - 1,
            _ => return Err(unsupported()),
        },
        k => {
            let mut chars = k.chars();
            match (chars.next(), chars.next()) {
                (Some(c), None) if c.is_ascii_graphic() => c.to_ascii_uppercase() as i32,
                _ => return Err(unsupported()),
            }
        }
    };
    Ok(bits | code)
}

impl Hotkeys {
    /// The backend, with its presses sent to the window as `hotkey:<action>`.
    pub fn new(ui: crate::ui::Weak<crate::MainWindow>) -> Self {
        // `GlobalHotkeyBackend_WaylandSession() ? CreateKde() : CreateX11()`.
        #[cfg(target_os = "linux")]
        let kde = if wayland_session() {
            let ui = ui.clone();
            kde::Kde::new(move |slot| {
                if let Some((_, _, _, action)) = ACTIONS.get(slot) {
                    let _ = ui.upgrade_in_event_loop(move |ui| ui.invoke_action((*action).into()));
                }
            })
        } else {
            None
        };
        let manager = if wayland_session() {
            None
        } else {
            match GlobalHotKeyManager::new() {
                Ok(m) => Some(m),
                Err(e) => {
                    tracing::info!("No global hotkeys: {e}");
                    None
                }
            }
        };
        if manager.is_some() {
            GlobalHotKeyEvent::set_event_handler(Some(move |event: GlobalHotKeyEvent| {
                if event.state() != HotKeyState::Pressed {
                    return;
                }
                let route = ROUTES
                    .lock()
                    .ok()
                    .and_then(|r| r.as_ref().and_then(|r| r.get(&event.id()).copied()));
                if let Some(action) = route {
                    let _ = ui.upgrade_in_event_loop(move |ui| ui.invoke_action(action.into()));
                }
            }));
        }
        Self {
            manager,
            registered: Vec::new(),
            #[cfg(target_os = "linux")]
            kde,
            #[cfg(target_os = "linux")]
            kde_slots: Vec::new(),
        }
    }

    /// `isSupported`.
    pub fn supported(&self) -> bool {
        #[cfg(target_os = "linux")]
        if self.kde.is_some() {
            return true;
        }
        self.manager.is_some()
    }

    /// `setActions`: drops what was registered, then registers `stored` (key → sequence); one line per
    /// hotkey that could not be (`label (sequence): why`).
    pub fn set(&mut self, stored: &dyn Fn(&str) -> String) -> Vec<String> {
        if let Some(m) = &self.manager {
            let _ = m.unregister_all(&self.registered);
        }
        self.registered.clear();
        #[cfg(target_os = "linux")]
        if let Some(kde) = &self.kde {
            for slot in self.kde_slots.drain(..) {
                kde.remove(slot);
            }
            let mut failures = Vec::new();
            let mut owners: HashMap<i32, &str> = HashMap::new();
            for (slot, (name, label, key, _)) in ACTIONS.iter().enumerate() {
                let seq = stored(key).trim().to_owned();
                if seq.is_empty() {
                    continue;
                }
                let result = (|| {
                    if crate::settings_dialog::global_hotkey_problem(&seq).is_some() {
                        return Err("It needs Ctrl, Alt or Meta, otherwise it would block typing in other applications.".to_owned());
                    }
                    let code = qt_key(&seq)?;
                    if let Some(owner) = owners.get(&code) {
                        return Err(format!("\"{owner}\" already uses it."));
                    }
                    kde.add(slot, name, &crate::i18n::tr(label), code)?;
                    owners.insert(code, label);
                    Ok(())
                })();
                match result {
                    Ok(()) => self.kde_slots.push(slot),
                    Err(why) => failures.push(format!("{label} ({seq}): {why}")),
                }
            }
            return failures;
        }
        let mut routes = HashMap::new();
        let mut owners: HashMap<u32, &str> = HashMap::new();
        let mut failures = Vec::new();
        for (_, label, key, action) in ACTIONS {
            let seq = stored(key).trim().to_owned();
            if seq.is_empty() {
                continue;
            }
            let error = (|| {
                let Some(manager) = &self.manager else {
                    return Err(
                        "Global hotkeys are not supported in this desktop session.".to_owned()
                    );
                };
                if crate::settings_dialog::global_hotkey_problem(&seq).is_some() {
                    return Err("It needs Ctrl, Alt or Meta, otherwise it would block typing in other applications.".to_owned());
                }
                let hotkey = hotkey_of(&seq)?;
                if let Some(owner) = owners.get(&hotkey.id()) {
                    return Err(format!("\"{owner}\" already uses it."));
                }
                manager.register(hotkey).map_err(|e| match e {
                    // `GlobalHotkeyBackend_Taken`.
                    global_hotkey::Error::AlreadyRegistered(_) => TAKEN.to_owned(),
                    e => format!("Registration failed: {e}"),
                })?;
                owners.insert(hotkey.id(), label);
                routes.insert(hotkey.id(), *action);
                self.registered.push(hotkey);
                Ok(())
            })();
            if let Err(why) = error {
                failures.push(format!("{label} ({seq}): {why}"));
            }
        }
        if let Ok(mut r) = ROUTES.lock() {
            *r = Some(routes);
        }
        failures
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sequences() {
        use global_hotkey::hotkey::{Code, Modifiers};
        let k = hotkey_of("Ctrl+Alt+G").unwrap();
        assert_eq!(
            k,
            HotKey::new(Some(Modifiers::CONTROL | Modifiers::ALT), Code::KeyG)
        );
        assert_eq!(hotkey_of("F7").unwrap(), HotKey::new(None, Code::F7));
        assert_eq!(
            hotkey_of("Meta+Shift+Del").unwrap(),
            HotKey::new(Some(Modifiers::META | Modifiers::SHIFT), Code::Delete)
        );
        assert!(hotkey_of("Ctrl+Ü").is_err());
    }

    #[test]
    fn qt_codes() {
        assert_eq!(qt_key("Ctrl+Alt+G"), Ok(0x0400_0000 | 0x0800_0000 | 0x47));
        assert_eq!(qt_key("Meta+F7"), Ok(0x1000_0000 | 0x0100_0036));
        assert_eq!(
            qt_key("Ctrl+Shift+Del"),
            Ok(0x0400_0000 | 0x0200_0000 | 0x0100_0007)
        );
        assert_eq!(qt_key("Ctrl+t"), Ok(0x0400_0000 | 0x54));
        assert_eq!(qt_key("Alt+1"), Ok(0x0800_0000 | 0x31));
        assert!(qt_key("Ctrl+Ü").is_err());
    }
}
