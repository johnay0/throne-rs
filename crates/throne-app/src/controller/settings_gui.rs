//! The settings dialogs beyond reading and writing their fields: the rows' dependent states and status lines,
//! the DNS server lists, Routing Settings' Exit tab (`generate_warp_config`, `generate_amnezia_packets`,
//! `show_warp_advanced_editor` as a dialog over it), Basic Settings' Links and Files and custom icons, Core
//! APIs' Regenerate secret, Tun Settings' Restore default addresses, and what OK applies beyond saving
//! (`SettingsService::Apply`, `EngineHost::applySettingsEffects`, `MainWindow::applySettingsUi`).
//!
//! The buttons are `settings_extra:` actions, so `THRONE_GUI_ACTION` drives them too: `settings_extra:tab:<n>`
//! shows a tab, `settings_extra:status:<key>:<n>` clicks a status row's button, `settings_extra:dns:<key>:<op>`
//! edits a server list (`add:<address>`, `remove:<i>`, `edit:<i>:<address>`, `move:<from>:<gap>`),
//! `settings_extra:set:<key>:<value>` changes a field; debug builds add `settings_extra:ok` (the dialog's OK) and
//! `settings_extra:warp_demo` (a made-up registration answer, nothing is sent).

use std::collections::HashMap;
use std::rc::Rc;
use std::sync::Mutex;
use std::time::Duration;

use crate::ui::{Model, ModelRc, SharedString, VecModel};
use throne_sys::url_scheme::Association;

use super::{Ctx, SettingsState, profile_forms};
use crate::i18n::tr;
use crate::settings_dialog::{Dialog, Kind, value};
use crate::settings_states as states;

/// What rows show beside their values, read before the dialog's state is borrowed.
pub(super) struct Deco {
    api_status: String,
    warp_busy: String,
    histories: HashMap<&'static str, Vec<String>>,
    hwid_tip: String,
}

/// A registration's answer, waiting for the window's thread.
struct WarpDone {
    masque: bool,
    amnezia: bool,
    result: Result<throne_proto::WarpRegisterResponse, String>,
    packets: Option<Result<Vec<String>, String>>,
}

static WARP_DONE: Mutex<Option<WarpDone>> = Mutex::new(None);
static AMNEZIA_DONE: Mutex<Option<Result<Vec<String>, String>>> = Mutex::new(None);

const WARP_FAILED: &str = "Failed to generate WARP config";

fn json_list(text: &str) -> Vec<String> {
    serde_json::from_str(text).unwrap_or_default()
}

fn shared(list: Vec<String>) -> ModelRc<SharedString> {
    ModelRc::new(VecModel::from(
        list.into_iter().map(SharedString::from).collect::<Vec<_>>(),
    ))
}

/// The row's states beyond its value: enabled, a server list's entries and menu, a status and its buttons.
pub(super) fn decorate(
    deco: &Deco,
    st: &SettingsState,
    enabled: &[bool],
    f: usize,
    row: &mut crate::SettingRow,
) {
    let field = &st.fields[f];
    row.enabled = enabled[f];
    match field.kind {
        Kind::DnsServers {
            presets,
            history_key,
            primary_note,
        } => {
            let history = deco.histories.get(history_key).cloned().unwrap_or_default();
            let (offered, recent) = states::dns_add_menu(presets, &history, &st.values[f]);
            row.items = shared(throne_config::split_dns_addresses(&st.values[f]));
            row.presets = shared(offered);
            row.recent = shared(recent);
            if primary_note {
                row.note = tr("Also resolves proxy server addresses").into();
            }
        }
        Kind::Status(buttons) => {
            row.buttons = shared(buttons.iter().map(|b| tr(b)).collect());
            let role = |(text, installed): (&'static str, bool)| {
                (text.to_owned(), if installed { 1 } else { 2 })
            };
            let (text, role) = match field.key {
                "url_scheme_status" => role(states::association_status(Association::Links)),
                "file_assoc_status" => role(states::association_status(Association::ConfigFiles)),
                "remote_api_status" => (deco.api_status.clone(), 0),
                "warp_buttons" => (deco.warp_busy.clone(), 0),
                _ => (String::new(), 0),
            };
            row.text = tr(&text).into();
            row.status_role = role;
        }
        _ => {}
    }
    if field.key == "sub_send_hwid" {
        row.tip = deco.hwid_tip.as_str().into();
    }
}

impl Ctx {
    pub(super) fn settings_deco(&self) -> Deco {
        let db = self.db();
        let list = |key: &str| {
            db.as_ref()
                .and_then(|db| db.setting(key).ok().flatten())
                .map(|v| json_list(&v))
                .unwrap_or_default()
        };
        let view = self.view.borrow();
        let basic = view.settings.as_ref().map(|s| s.dialog) == Some(Dialog::Basic);
        Deco {
            api_status: states::api_status_text(&view.api_outcome),
            warp_busy: view.warp_busy.clone(),
            histories: ["remote_dns_history", "direct_dns_history"]
                .into_iter()
                .map(|k| (k, list(k)))
                .collect(),
            hwid_tip: if basic {
                states::hwid_tip(&throne_sub::device_details(&self.data_dir))
            } else {
                String::new()
            },
        }
    }

    /// After a field changed: the values its switch changes too, then every shown row's problem and enabled
    /// state; a server list or status row is rebuilt, and a change of WARP mode shows the mode's fields.
    pub(super) fn settings_refresh(&self, field: usize) {
        let saved = self.saved_ports();
        let deco = self.settings_deco();
        let (key, tab) = {
            let mut view = self.view.borrow_mut();
            let Some(st) = view.settings.as_mut() else {
                return;
            };
            let coerced = states::coerce(&st.fields, &mut st.values, field);
            let key = st.fields[field].key;
            if !states::relayout(key) {
                let problems = crate::settings_dialog::problems(&st.fields, &st.values, &saved);
                let warnings = crate::settings_dialog::warnings(&st.fields, &st.values);
                let enabled = states::enabled(&st.fields, &st.values);
                for (r, f) in st.row_fields.clone().into_iter().enumerate() {
                    let (Some(f), Some(mut data)) = (f, st.rows.row_data(r)) else {
                        continue;
                    };
                    let rebuild = coerced.contains(&f)
                        || (f == field
                            && matches!(
                                st.fields[f].kind,
                                Kind::DnsServers { .. } | Kind::Status(_)
                            ))
                        || matches!(st.fields[f].kind, Kind::Status(_));
                    if rebuild {
                        let mut row = super::settings_row(
                            &st.fields[f],
                            &st.values[f],
                            problems[f].clone(),
                            warnings[f].clone(),
                        );
                        decorate(&deco, st, &enabled, f, &mut row);
                        st.rows.set_row_data(r, row);
                        continue;
                    }
                    let error: SharedString = problems[f].clone().unwrap_or_default().into();
                    let warning: SharedString = warnings[f].clone().unwrap_or_default().into();
                    if data.enabled != enabled[f] || data.error != error || data.warning != warning
                    {
                        data.enabled = enabled[f];
                        data.error = error;
                        data.warning = warning;
                        st.rows.set_row_data(r, data);
                    }
                }
            }
            (key, st.tab)
        };
        if states::relayout(key) {
            self.settings_tab(tab);
        }
        if key == "warp_mode" {
            self.settings_amnezia_if_needed();
        }
    }

    /// The open dialog's field `key`, changed as if typed; its row shows the new value.
    fn settings_put(&self, key: &str, value: String) {
        if let Some(row) = self.settings_row_of(key) {
            self.settings_set(row, value);
            // A change of WARP mode lays the tab out again.
            if let Some(row) = self.settings_row_of(key) {
                self.settings_rebuild_row(row);
            }
            return;
        }
        let field = {
            let mut view = self.view.borrow_mut();
            let Some(st) = view.settings.as_mut() else {
                return;
            };
            let Some(i) = st.fields.iter().position(|f| f.key == key) else {
                return;
            };
            st.values[i] = value;
            i
        };
        self.settings_refresh(field);
    }

    /// Row `r` built again from its field (a value set by a button rather than typed into the row).
    fn settings_rebuild_row(&self, r: usize) {
        let saved = self.saved_ports();
        let deco = self.settings_deco();
        let view = self.view.borrow();
        let Some(st) = view.settings.as_ref() else {
            return;
        };
        let Some(Some(f)) = st.row_fields.get(r).copied() else {
            return;
        };
        let problems = crate::settings_dialog::problems(&st.fields, &st.values, &saved);
        let warnings = crate::settings_dialog::warnings(&st.fields, &st.values);
        let enabled = states::enabled(&st.fields, &st.values);
        let mut row = super::settings_row(
            &st.fields[f],
            &st.values[f],
            problems[f].clone(),
            warnings[f].clone(),
        );
        decorate(&deco, st, &enabled, f, &mut row);
        st.rows.set_row_data(r, row);
    }

    /// Re-renders the shown tab (a status changed).
    fn settings_rerender(&self) {
        let tab = self.view.borrow().settings.as_ref().map(|s| s.tab);
        if let Some(tab) = tab {
            self.settings_tab(tab);
        }
    }

    /// What a dialog does once open: Routing Settings makes AmneziaWG's packets when its mode has none.
    pub(super) fn settings_opened(&self) {
        self.settings_amnezia_if_needed();
    }

    /// `settings_extra:` actions the generic dialog leaves to this module.
    pub(super) fn settings_more(&self, what: &str) {
        let field_key = |row: &str| -> Option<&'static str> {
            let view = self.view.borrow();
            let st = view.settings.as_ref()?;
            // A row number from the dialog, or a field key from a test.
            match row.parse::<usize>() {
                Ok(r) => Some(st.fields[(*st.row_fields.get(r)?)?].key),
                Err(_) => st.fields.iter().find(|f| f.key == row).map(|f| f.key),
            }
        };
        if let Some(rest) = what.strip_prefix("status:") {
            let (row, button) = rest.rsplit_once(':').unwrap_or((rest, "0"));
            if let Some(key) = field_key(row) {
                self.settings_status_button(key, button.parse().unwrap_or(0));
            }
            return;
        }
        if let Some(rest) = what.strip_prefix("dns:") {
            let (row, op) = rest.split_once(':').unwrap_or((rest, ""));
            if let Some(key) = field_key(row) {
                self.settings_dns(key, op);
            }
            return;
        }
        if let Some(rest) = what.strip_prefix("set:") {
            if let Some((key, v)) = rest.split_once(':') {
                self.settings_put(key, v.replace('|', "\n"));
            }
            return;
        }
        // Debug builds: a Routing Profiles list event (`routes:move:<gap>:<index>`, `routes:delete:<id>`), for tests.
        if cfg!(debug_assertions)
            && let Some(rest) = what.strip_prefix("routes:")
            && let Some((what, id)) = rest.rsplit_once(':')
        {
            return self.routes_clicked(what, id.parse().unwrap_or(-1));
        }
        if let Some(tab) = what.strip_prefix("tab:").and_then(|t| t.parse().ok()) {
            return self.settings_tab(tab);
        }
        match what {
            // `on_restore_default_addresses_clicked`.
            "Restore default addresses" => {
                self.settings_put("vpn_tun_ipv4_cidr", "172.19.0.1/24".into());
                self.settings_put("vpn_tun_ipv6_cidr", "fdfe:dcba:9876::1/96".into());
            }
            "warp_terms_yes" => {
                if let Some(db) = self.db() {
                    let _ = db.set_setting("warp_tos_accepted", "true");
                }
                self.settings_warp_generate();
            }
            "warp_done" => self.settings_warp_done(),
            "warp_success_clear" => {
                self.view.borrow_mut().warp_busy.clear();
                self.settings_rerender();
            }
            "amnezia_done" => self.settings_amnezia_done(),
            // Debug builds: the dialog's OK, for tests.
            "ok" if cfg!(debug_assertions) => self.settings_accepted(),
            // A made-up registration answer for screenshots: the fields fill as a real one fills them.
            "warp_demo" if cfg!(debug_assertions) => {
                let mode = self.routing_value("warp_mode").unwrap_or_default();
                let reply = throne_proto::WarpRegisterResponse {
                    private_key: Some("yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=".into()),
                    peer_public_key: Some("bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=".into()),
                    endpoint: Some("162.159.192.1:2408".into()),
                    ipv4: Some("172.16.0.2".into()),
                    ipv6: Some("2606:4700:110:8a36::1".into()),
                    reserved: vec![12, 34, 56],
                    ..Default::default()
                };
                let amnezia = mode == "amnezia";
                if let Ok(mut slot) = WARP_DONE.lock() {
                    *slot = Some(WarpDone {
                        masque: mode == "masque",
                        amnezia,
                        result: Ok(reply),
                        packets: amnezia.then(|| Ok(vec!["<b 0xc0>".into()])),
                    });
                }
                self.settings_warp_done();
            }
            _ => {}
        }
    }

    fn settings_status_button(&self, key: &str, button: usize) {
        match (key, button) {
            ("url_scheme_status", b) => self.settings_association(Association::Links, b == 0),
            ("file_assoc_status", b) => self.settings_association(Association::ConfigFiles, b == 0),
            ("custom_icon_select", _) => self.settings_push(Dialog::CustomIcons, |_| String::new()),
            ("warp_buttons", 0) => self.settings_warp_generate(),
            ("warp_buttons", _) => self.settings_warp_advanced(),
            // `core_box_api_regen`: a new UUID without dashes.
            ("core_box_api_regen", _) => {
                let key = throne_api::protocol::generate_key();
                let hex: String = key.iter().take(16).map(|b| format!("{b:02x}")).collect();
                self.settings_put("core_box_api_secret", hex);
            }
            _ => {}
        }
    }

    /// The server list's edits; a typed address that does not parse is refused with its reason.
    fn settings_dns(&self, key: &str, op: &str) {
        let Some(current) = ({
            let view = self.view.borrow();
            view.settings.as_ref().and_then(|st| {
                let i = st.fields.iter().position(|f| f.key == key)?;
                Some(st.values[i].clone())
            })
        }) else {
            return;
        };
        let (op, arg) = op.split_once(':').unwrap_or((op, ""));
        let index = |s: &str| s.parse::<usize>().unwrap_or(usize::MAX);
        let typed_problem = |text: &str| {
            let list = throne_config::split_dns_addresses(text);
            if list.is_empty() {
                return Some(String::new());
            }
            list.iter()
                .find_map(|a| throne_config::parse_dns_address(a).err())
        };
        let next = match op {
            "add" => match typed_problem(arg) {
                Some(why) if !why.is_empty() => return self.message(why),
                Some(_) => return,
                None => states::dns_add(&current, arg),
            },
            "remove" => states::dns_remove(&current, index(arg)),
            "edit" => {
                let (i, text) = arg.split_once(':').unwrap_or((arg, ""));
                match typed_problem(text) {
                    Some(why) if !why.is_empty() => return self.message(why),
                    Some(_) => states::dns_remove(&current, index(i)),
                    None => states::dns_edit(&current, index(i), text),
                }
            }
            "move" => {
                let (from, gap) = arg.split_once(':').unwrap_or((arg, ""));
                match gap.parse::<i64>() {
                    Ok(g) if g >= 0 => states::dns_move(&current, index(from), g as usize),
                    _ => return,
                }
            }
            _ => return,
        };
        self.settings_put(key, next);
    }

    /// Opens `dialog` over the open one, its values from `value_of` (a field key → its text).
    fn settings_push(&self, dialog: Dialog, value_of: impl Fn(&str) -> String) {
        let fields = dialog.fields();
        let values: Vec<String> = fields.iter().map(|f| value_of(f.key)).collect();
        {
            let mut view = self.view.borrow_mut();
            let parent = view.settings.take().map(Box::new);
            view.settings = Some(SettingsState {
                dialog,
                loaded: values.clone(),
                values,
                fields,
                tab: 0,
                row_fields: Vec::new(),
                rows: Rc::new(VecModel::default()),
                parent,
            });
        }
        self.settings_show_titles(dialog);
        self.settings_tab(0);
    }

    fn settings_show_titles(&self, dialog: Dialog) {
        if let Some(ui) = self.ui.upgrade() {
            ui.set_settings_tabs(ModelRc::new(VecModel::from(
                dialog
                    .tabs()
                    .iter()
                    .map(|t| SharedString::from(tr(t)))
                    .collect::<Vec<_>>(),
            )));
            ui.set_settings_title(tr(dialog.title()).into());
        }
    }

    /// Closes a dialog opened over another and shows that one again; `accepted` copies Advanced WARP
    /// Settings' edited keys back (edited ones only: a Generate WARP config that finished meanwhile keeps the
    /// rest). False when the open dialog has none under it.
    pub(super) fn settings_pop(&self, accepted: bool) -> bool {
        let (dialog, tab) = {
            let mut view = self.view.borrow_mut();
            let Some(mut st) = view.settings.take() else {
                return false;
            };
            let Some(mut parent) = st.parent.take() else {
                view.settings = Some(st);
                return false;
            };
            if accepted && matches!(st.dialog, Dialog::WarpAdvanced { .. }) {
                for (i, f) in st.fields.iter().enumerate() {
                    if !states::WARP_DRAFT_KEYS.contains(&f.key) || st.values[i] == st.loaded[i] {
                        continue;
                    }
                    if let Some(p) = parent.fields.iter().position(|pf| pf.key == f.key) {
                        parent.values[p] = st.values[i].trim().to_owned();
                    }
                }
            }
            let shown = (parent.dialog, parent.tab);
            view.settings = Some(*parent);
            shown
        };
        self.settings_show_titles(dialog);
        self.settings_tab(tab);
        true
    }

    /// OK of a dialog opened over another: Advanced WARP Settings saves Registration at once (Generate WARP
    /// config reads it from the settings), the custom icons are copied. True when it was one of them.
    pub(super) fn settings_sub_accepted(&self) -> bool {
        let (dialog, problem, values) = {
            let view = self.view.borrow();
            let Some(st) = view.settings.as_ref() else {
                return false;
            };
            if st.parent.is_none() {
                return false;
            }
            let problems = crate::settings_dialog::problems(&st.fields, &st.values, &[]);
            let v = |k| value(&st.fields, &st.values, k).to_owned();
            let values = match st.dialog {
                Dialog::WarpAdvanced { .. } => states::warp_registration_settings(
                    &v("warp_api_hosts"),
                    &v("warp_api_fragment"),
                    &v("warp_api_tls_fragment_fallback_delay"),
                ),
                _ => vec![("custom_icon_files", v("custom_icon_files"))],
            };
            (st.dialog, problems.iter().any(Option::is_some), values)
        };
        if problem {
            return true;
        }
        match dialog {
            Dialog::WarpAdvanced { .. } => {
                if let Some(db) = self.db() {
                    for (key, v) in &values {
                        if db.setting(key).ok().flatten().as_deref() != Some(v.as_str())
                            && let Err(e) = db.set_setting(key, v)
                        {
                            self.message(format!("{}\n\n{e}", tr("Advanced WARP Settings")));
                            return true;
                        }
                    }
                }
            }
            _ => {
                let paths = values[0].1.clone();
                let (_, errors) = states::copy_custom_icons(&paths, &self.data_dir.join("icons"));
                if !paths.trim().is_empty() {
                    self.refresh_icons();
                }
                if !errors.is_empty() {
                    self.message(format!("Select custom image error\n\n{errors}"));
                }
            }
        }
        self.settings_pop(true);
        true
    }

    /// The Routing Settings' value of `key`, whether it shows or Advanced is open over it.
    fn routing_value(&self, key: &str) -> Option<String> {
        let view = self.view.borrow();
        let mut st = view.settings.as_ref();
        while let Some(s) = st {
            if s.dialog == Dialog::Routing {
                return Some(value(&s.fields, &s.values, key).to_owned());
            }
            st = s.parent.as_deref();
        }
        None
    }

    /// Sets Routing Settings' values, whether it shows or Advanced is open over it.
    fn routing_set(&self, pairs: &[(&str, String)]) {
        let mut view = self.view.borrow_mut();
        let mut st = view.settings.as_mut();
        while let Some(s) = st {
            if s.dialog == Dialog::Routing {
                for (key, v) in pairs {
                    if let Some(i) = s.fields.iter().position(|f| f.key == *key) {
                        s.values[i] = v.clone();
                    }
                }
                return;
            }
            st = s.parent.as_deref_mut();
        }
    }

    /// `show_warp_advanced_editor`: the shown mode's keys from the dialog's draft, Registration from the settings.
    fn settings_warp_advanced(&self) {
        let masque = self.routing_value("warp_mode").as_deref() == Some("masque");
        let db = self.db();
        let get = |k: &str| {
            db.as_ref()
                .and_then(|db| db.setting(k).ok().flatten())
                .unwrap_or_default()
        };
        let (hosts, fragment, delay) = states::warp_registration_values(
            &get("warp_api_hosts"),
            get("warp_api_tls_fragment") == "true",
            get("warp_api_tls_record_fragment") == "true",
            &get("warp_api_tls_fragment_fallback_delay"),
        );
        let parent: HashMap<&str, String> = (states::WARP_DRAFT_KEYS.iter())
            .chain(&["exit_through"])
            .map(|k| (*k, self.routing_value(k).unwrap_or_default()))
            .collect();
        self.settings_push(Dialog::WarpAdvanced { masque }, |key| match key {
            "warp_api_hosts" => hosts.clone(),
            "warp_api_fragment" => fragment.clone(),
            "warp_api_tls_fragment_fallback_delay" => delay.clone(),
            k => parent.get(k).cloned().unwrap_or_default(),
        });
    }

    /// `generate_warp_config`: `ConfirmWarpTerms`, then `RegisterWarp` in the mode's tunnel type (AmneziaWG also
    /// makes its packets); the endpoint, addresses, keys and reserved bytes fill in.
    fn settings_warp_generate(&self) {
        if !self.view.borrow().warp_busy.is_empty() {
            return;
        }
        let Some(db) = self.db() else { return };
        if db.setting("warp_tos_accepted").ok().flatten().as_deref() != Some("true") {
            let question = format!(
                "{}\n\n{}\n\n{} {}",
                tr("Cloudflare WARP"),
                tr("Generating a WARP identity registers a new device with Cloudflare."),
                tr("Do you accept the Cloudflare WARP terms of service?"),
                profile_forms::WARP_TERMS_URL
            );
            return self.confirm(&question, "settings_extra:warp_terms_yes");
        }
        let mode = self.routing_value("warp_mode").unwrap_or_default();
        let (masque, amnezia) = (mode == "masque", mode == "amnezia");
        let request = match profile_forms::warp_request(&db, masque) {
            Ok(r) => r,
            Err(e) => return self.message(format!("{}\n\n{e}", tr(WARP_FAILED))),
        };
        self.view.borrow_mut().warp_busy = tr("Generating config...");
        self.settings_rerender();
        let (engine, weak) = (self.engine.clone(), self.ui.clone());
        self.rt.spawn(async move {
            let result = profile_forms::warp_register(&engine, &request).await;
            let packets = if result.is_ok() && amnezia {
                Some(profile_forms::warp_camouflage(&engine).await)
            } else {
                None
            };
            if let Ok(mut slot) = WARP_DONE.lock() {
                *slot = Some(WarpDone {
                    masque,
                    amnezia,
                    result,
                    packets,
                });
            }
            let _ = weak.upgrade_in_event_loop(|ui| {
                ui.invoke_action("settings_extra:warp_done".into());
            });
        });
    }

    fn settings_warp_done(&self) {
        let Some(done) = WARP_DONE.lock().ok().and_then(|mut s| s.take()) else {
            return;
        };
        let reply = match done.result {
            Err(e) => {
                self.view.borrow_mut().warp_busy.clear();
                self.settings_rerender();
                return self.message(format!("{}\n\n{e}", tr(WARP_FAILED)));
            }
            Ok(r) => r,
        };
        let mut pairs: Vec<(&str, String)> = states::warp_registration_fill(
            done.masque,
            reply.endpoint(),
            reply.ipv4(),
            reply.ipv6(),
            reply.private_key(),
            reply.peer_public_key(),
            &reply.reserved,
        );
        let mut packet_error = None;
        if done.amnezia {
            match done.packets.unwrap_or_else(|| Ok(Vec::new())) {
                Ok(p) => {
                    pairs.push((
                        "warp_amnezia_packets",
                        serde_json::to_string(&p).unwrap_or_default(),
                    ));
                    pairs.push(("warp_buttons", String::new()));
                }
                Err(e) => {
                    pairs.push(("warp_buttons", format!("{}{e}", states::AMNEZIA_ERROR)));
                    packet_error = Some(e);
                }
            }
        }
        self.routing_set(&pairs);
        if let Some(e) = packet_error {
            self.view.borrow_mut().warp_busy.clear();
            self.settings_rerender();
            return self.message(format!("{}\n\n{e}", tr(WARP_FAILED)));
        }
        self.view.borrow_mut().warp_busy = tr("Success!");
        self.settings_rerender();
        let ctx = self.clone();
        crate::ui::Timer::single_shot(Duration::from_secs(2), move || {
            ctx.settings_more("warp_success_clear");
        });
    }

    /// `generate_amnezia_packets`: when AmneziaWG shows without its QUIC signature packets.
    fn settings_amnezia_if_needed(&self) {
        let (Some(mode), Some(packets), Some(state)) = (
            self.routing_value("warp_mode"),
            self.routing_value("warp_amnezia_packets"),
            self.routing_value("warp_buttons"),
        ) else {
            return;
        };
        if mode != "amnezia" || !json_list(&packets).is_empty() || state == states::AMNEZIA_PENDING
        {
            return;
        }
        self.routing_set(&[("warp_buttons", states::AMNEZIA_PENDING.into())]);
        self.settings_rerender();
        let (engine, weak) = (self.engine.clone(), self.ui.clone());
        self.rt.spawn(async move {
            let result = profile_forms::warp_camouflage(&engine).await;
            if let Ok(mut slot) = AMNEZIA_DONE.lock() {
                *slot = Some(result);
            }
            let _ = weak.upgrade_in_event_loop(|ui| {
                ui.invoke_action("settings_extra:amnezia_done".into());
            });
        });
    }

    fn settings_amnezia_done(&self) {
        let Some(result) = AMNEZIA_DONE.lock().ok().and_then(|mut s| s.take()) else {
            return;
        };
        let pairs = match result {
            Ok(p) => vec![
                (
                    "warp_amnezia_packets",
                    serde_json::to_string(&p).unwrap_or_default(),
                ),
                ("warp_buttons", String::new()),
            ],
            Err(e) => vec![("warp_buttons", format!("{}{e}", states::AMNEZIA_ERROR))],
        };
        self.routing_set(&pairs);
        self.settings_rerender();
    }

    /// Links and Files' Install and Uninstall (`UrlScheme_Install`, `UrlScheme_Uninstall`).
    fn settings_association(&self, a: Association, install: bool) {
        let Some(db) = self.db() else { return };
        let (mirror, auto) = association_keys(a);
        if install {
            let ok = url_scheme_install(&db, a);
            self.settings_rerender();
            if !ok {
                let failure = match a {
                    Association::Links => "Could not register the handler for throne:// links.",
                    Association::ConfigFiles => "Could not register the config file associations.",
                };
                self.message(format!("{}\n\n{}", tr("Links and Files"), tr(failure)));
            }
            return;
        }
        throne_sys::url_scheme::remove(a);
        let _ = db.set_setting(mirror, "");
        let _ = db.set_setting(auto, "false");
        // Uninstall saved auto registration off, so ticking the box again before OK counts as turning it on.
        {
            let mut view = self.view.borrow_mut();
            if let Some(st) = view.settings.as_mut()
                && let Some(i) = st.fields.iter().position(|f| f.key == auto)
            {
                st.loaded[i] = "false".into();
                st.values[i] = "false".into();
            }
        }
        self.settings_rerender();
    }

    /// The API's status line from how it last started.
    pub(super) fn api_outcome_of(
        &self,
        result: &Result<Option<crate::headless::GuiApi>, String>,
    ) -> states::ApiOutcome {
        let db = self.db();
        let get = |k: &str| {
            db.as_ref()
                .and_then(|db| db.setting(k).ok().flatten())
                .unwrap_or_default()
        };
        let port = get("remote_api_port")
            .trim()
            .parse::<u16>()
            .ok()
            .filter(|p| *p >= 1)
            .unwrap_or(9095);
        match result {
            Ok(None) => states::ApiOutcome::Off,
            Ok(Some(_)) => states::ApiOutcome::Listening {
                lan: get("remote_api_lan") == "true",
                port,
            },
            Err(_) if throne_api::protocol::key_from_text(&get("remote_api_key")).is_none() => {
                states::ApiOutcome::KeyInvalid
            }
            Err(e) => states::ApiOutcome::Failed {
                port,
                error: e.clone(),
            },
        }
    }

    /// Before the changes are saved (`SettingsService::Apply`): a random port is picked as the switch turns on,
    /// and a changed DNS server list goes first in its history (`DnsServerHistory::Remember`).
    pub(super) fn settings_effects_before(
        &self,
        dialog: Option<Dialog>,
        mut changed: Vec<(&'static str, String)>,
    ) -> Vec<(&'static str, String)> {
        let Some(db) = self.db() else { return changed };
        if changed
            .iter()
            .any(|(k, v)| *k == "random_inbound_port" && v == "true")
        {
            let address = changed
                .iter()
                .find(|(k, _)| *k == "inbound_address")
                .map(|(_, v)| v.clone())
                .or_else(|| db.setting("inbound_address").ok().flatten())
                .unwrap_or_else(|| "127.0.0.1".into());
            let port = match states::mk_port(&address) {
                Ok(p) => p,
                Err(e) => {
                    self.log(e);
                    0
                }
            };
            changed.retain(|(k, _)| *k != "inbound_socks_port");
            changed.push(("inbound_socks_port", port.to_string()));
        }
        if dialog == Some(Dialog::Routing) {
            for (key, history_key, presets) in [
                (
                    "remote_dns",
                    "remote_dns_history",
                    states::REMOTE_DNS_PRESETS,
                ),
                (
                    "direct_dns",
                    "direct_dns_history",
                    states::DIRECT_DNS_PRESETS,
                ),
            ] {
                let Some(servers) = changed
                    .iter()
                    .find(|(k, _)| *k == key)
                    .map(|(_, v)| v.clone())
                else {
                    continue;
                };
                let history =
                    json_list(&db.setting(history_key).ok().flatten().unwrap_or_default());
                if let Some(h) = states::remember_dns(&history, presets, &servers) {
                    changed.push((history_key, serde_json::to_string(&h).unwrap_or_default()));
                }
            }
        }
        changed
    }

    /// After the changes are saved (`applySettingsEffects`, `applySettingsUi`).
    pub(super) fn settings_effects(
        &self,
        dialog: Option<Dialog>,
        changed: &[(&'static str, String)],
        restart: bool,
    ) {
        let has = |key: &str| changed.iter().any(|(k, _)| *k == key);
        let turned_on = |key: &str| changed.iter().any(|(k, v)| *k == key && v == "true");
        let running = self.rt.block_on(self.engine.running_profile()).is_some();
        let tun = self.engine.tun();
        // A new random port: the system proxy moves to it.
        let port_picked = turned_on("random_inbound_port");
        if port_picked && self.engine.system_proxy() {
            let (engine, weak) = (self.engine.clone(), self.ui.clone());
            self.rt.spawn(async move {
                engine.set_system_proxy(false).await;
                engine.set_system_proxy(true).await;
                let _ = weak.upgrade_in_event_loop(|ui| ui.invoke_action("refresh_labels".into()));
            });
        }
        let tun_restart = restart && tun && (dialog == Some(Dialog::Tun) || has("kill_switch"));
        if tun_restart {
            self.message(format!(
                "{}\n\n{}",
                tr("Tun Settings changed"),
                tr("Restart Tun to take effect.")
            ));
        }
        if running {
            match dialog {
                // The Tun keys need no restart while Tun is off.
                Some(Dialog::Tun) if tun_restart => self.set_restart_reasons(vec!["Settings"]),
                Some(Dialog::Tun) => {}
                Some(Dialog::Routing) if restart => self.set_restart_reasons(vec!["Routing"]),
                _ if restart || port_picked => self.set_restart_reasons(vec!["Settings"]),
                _ => {}
            }
        }
        if has("disable_tray") {
            self.set_tray_visible(!turned_on("disable_tray"));
        }
        if has("use_custom_icons") || has("follow_status_in_taskbar") {
            self.refresh_icons();
        }
        // `UrlScheme_RegisterIfNeeded` when auto registration was turned on.
        if (turned_on("url_scheme_auto_register") || turned_on("file_assoc_auto_register"))
            && let Some(db) = self.db()
        {
            for line in url_scheme_register_if_needed(&db) {
                self.log(line);
            }
        }
    }

    /// `tray->setVisible`.
    fn set_tray_visible(&self, on: bool) {
        if !on {
            if let Some(tray) = self.tray.borrow_mut().take() {
                tray.shutdown();
            }
            return;
        }
        if self.tray.borrow().is_some() {
            return;
        }
        let weak = self.ui.clone();
        let dispatch: crate::tray::Dispatch = std::sync::Arc::new(move |name: String| {
            let _ = weak.upgrade_in_event_loop(move |ui| ui.invoke_action(name.into()));
        });
        let spawn = crate::tray::spawn(self.data_dir.clone(), dispatch);
        let tray = self
            .rt
            .block_on(async { tokio::time::timeout(Duration::from_secs(3), spawn).await })
            .ok()
            .flatten();
        *self.tray.borrow_mut() = tray;
    }

    /// `refreshTrayIcon`: the icon files are read again.
    fn refresh_icons(&self) {
        if let Some(tray) = self.tray.borrow().as_ref() {
            tray.reload_icon();
        }
        self.view.borrow_mut().window_icon = None;
        self.refresh_labels();
    }

    /// `QApplication::setWindowIcon(GetTaskbarIcon(iconStatus))`.
    pub(super) fn refresh_window_icon(&self, running: Option<i64>) {
        let busy = matches!(
            self.engine.state(),
            throne_engine::ConnectionState::Connecting | throne_engine::ConnectionState::Stopping
        );
        let status = if busy {
            crate::tray::IconStatus::Connecting
        } else if running.is_none() {
            crate::tray::IconStatus::None
        } else if self.engine.tun() {
            crate::tray::IconStatus::Vpn
        } else if self.engine.system_proxy() {
            crate::tray::IconStatus::SystemProxy
        } else {
            crate::tray::IconStatus::Running
        };
        let db = self.db();
        let get = |k: &str| db.as_ref().and_then(|db| db.setting(k).ok().flatten());
        let follow = get("follow_status_in_taskbar").is_none_or(|v| v == "true");
        let custom = get("use_custom_icons").as_deref() == Some("true");
        let shown = Some((status, custom, follow));
        if self.view.borrow().window_icon == shown {
            return;
        }
        self.view.borrow_mut().window_icon = shown;
        let png = crate::tray::taskbar_png(&self.data_dir, custom, follow, status);
        let Ok(img) = image::load_from_memory(&png) else {
            return;
        };
        let rgba = img.to_rgba8();
        let buffer = crate::ui::SharedPixelBuffer::<crate::ui::Rgba8Pixel>::clone_from_slice(
            rgba.as_raw(),
            rgba.width(),
            rgba.height(),
        );
        if let Some(ui) = self.ui.upgrade() {
            ui.set_window_icon(crate::ui::Image::from_rgba8(buffer));
        }
    }
}

/// The mirror and auto-registration keys of an association.
fn association_keys(a: Association) -> (&'static str, &'static str) {
    match a {
        Association::Links => ("url_scheme_mirror", "url_scheme_auto_register"),
        Association::ConfigFiles => ("file_assoc_mirror", "file_assoc_auto_register"),
    }
}

const THRONE_PNG: &[u8] = include_bytes!("../../icons/Throne.png");

/// `url_scheme_auto_register`, by default on where a package installed this binary
/// (`UrlScheme_AutoRegisterByDefault`); `file_assoc_auto_register` is off by default.
pub(crate) fn auto_register(db: &throne_db::Database, a: Association) -> bool {
    match db.setting(association_keys(a).1).ok().flatten() {
        Some(v) => v == "true",
        None => a == Association::Links && throne_sys::url_scheme::auto_register_by_default(),
    }
}

/// `UrlScheme_Install`: registered now, the mirror moved so startup neither redoes nor undoes it.
fn url_scheme_install(db: &throne_db::Database, a: Association) -> bool {
    let desired = throne_sys::url_scheme::desired_state(a);
    if desired.is_empty() {
        return false;
    }
    throne_sys::url_scheme::apply(a, THRONE_PNG);
    let _ = db.set_setting(association_keys(a).0, &desired);
    throne_sys::url_scheme::is_current(a)
}

/// `UrlScheme_RegisterIfNeeded`: each association whose auto registration is on is written again when its
/// mirror is stale or another install took it over; the log lines of the latter.
pub(crate) fn url_scheme_register_if_needed(db: &throne_db::Database) -> Vec<String> {
    let mut log = Vec::new();
    for a in [Association::Links, Association::ConfigFiles] {
        if !auto_register(db, a) {
            continue;
        }
        let desired = throne_sys::url_scheme::desired_state(a);
        if desired.is_empty() {
            continue;
        }
        let (mirror_key, _) = association_keys(a);
        let mirror_matches =
            db.setting(mirror_key).ok().flatten().as_deref() == Some(desired.as_str());
        if mirror_matches && throne_sys::url_scheme::is_current(a) {
            continue;
        }
        if mirror_matches {
            let what = match a {
                Association::Links => "url scheme",
                Association::ConfigFiles => "config file",
            };
            log.push(format!(
                "[Warn] {what} registration points elsewhere (another install?), reclaiming it"
            ));
        }
        throne_sys::url_scheme::apply(a, THRONE_PNG);
        let _ = db.set_setting(mirror_key, &desired);
    }
    log
}
