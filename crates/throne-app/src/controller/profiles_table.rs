//! The window's side of the profiles table (`ui/profiles_table.slint`), as Throne 1.4.5's main window drives
//! `ProfilesTableView`: the rows as displayed and filtered (`refresh_proxy_list`, `ProfilesFilterProxyModel`),
//! the selection and what the Profile menu's actions do with it (`get_now_selected_list`), dropped rows
//! (`rowDropped`), the header's context menu, and the column widths a group keeps (`sectionResized`,
//! Refresh column widths).
//!
//! The table's events arrive as `table:` actions; with `THRONE_GUI_ACTION` they also drive it in tests:
//! `table:select:ROW+ROW`, `table:press:ROW:CTRL:SHIFT`, `table:drop:FROM:TO:BELOW`, `table:header_menu:COLUMN`
//! then `table:header:show:COLUMN`, `table:show_menu:header` or `table:show_menu:space`.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::hash::{Hash, Hasher};

use crate::ui::{Model, ModelRc, SharedString, VecModel};
use throne_model::group_order::{self as order, COL_EXIT_IP, COL_LATENCY, COL_SPEED};
use throne_model::{Group, Profile};

use super::{Ctx, services_gui};
use crate::data_view::{TestKind, readable_size};
use crate::i18n::tr;
use crate::profile_columns as columns;
use crate::profile_filter::{Filter, Key, ServiceIndex};
use crate::profile_selection::Selection;
use crate::{HeaderMenuData, ProfileRow};

/// `TestRunner::kMaxServiceCheckProfiles`.
const MAX_SERVICE_CHECK_PROFILES: usize = 100;

thread_local! {
    /// Each group's selection, so a group shows its own again (`selectedProfilesIdIdxPairs`).
    static SELECTIONS: RefCell<HashMap<i64, Selection>> = RefCell::new(HashMap::new());
    /// The column the header menu was opened on.
    static HEADER_COLUMN: Cell<Option<usize>> = const { Cell::new(None) };
    /// Opening a menu for a screenshot (`table:show_menu:...`).
    static MENU_SERIAL: Cell<i32> = const { Cell::new(0) };
}

fn bool_text(s: &str) -> bool {
    s == "1"
}

fn model<T: Clone + 'static>(items: Vec<T>) -> ModelRc<T> {
    ModelRc::new(VecModel::from(items))
}

/// What a drop or its question checks again before moving (`rowDropped`): the order shown, pins and sort.
fn order_stamp(group: &Group, displayed: &[i64]) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    (
        group.id,
        displayed,
        &group.pinned,
        group.sort_method,
        group.sort_descending,
    )
        .hash(&mut h);
    h.finish()
}

impl Ctx {
    fn ids_shown(&self) -> Vec<i64> {
        self.view.borrow().profiles.iter().map(|p| p.id).collect()
    }

    /// Runs `f` on the current group's selection with the rows as shown.
    fn with_selection<T>(&self, f: impl FnOnce(&mut Selection, &[i64]) -> T) -> Option<T> {
        let gid = self.current_gid()?;
        let rows = self.ids_shown();
        Some(SELECTIONS.with_borrow_mut(|all| f(all.entry(gid).or_default(), &rows)))
    }

    /// `get_now_selected_list`: the selected profiles, top to bottom.
    pub(super) fn selected_profiles(&self) -> Vec<Profile> {
        let ids = self
            .with_selection(|s, rows| s.ids(rows))
            .unwrap_or_default();
        let view = self.view.borrow();
        ids.iter()
            .filter_map(|id| view.profiles.iter().find(|p| p.id == *id).cloned())
            .collect()
    }

    pub(super) fn selected_ids(&self) -> Vec<i64> {
        self.with_selection(|s, rows| s.ids(rows))
            .unwrap_or_default()
    }

    /// The one selected profile; None with none or several (`ents.count() != 1`).
    pub(super) fn single_selected(&self) -> Option<Profile> {
        match self.selected_profiles().as_slice() {
            [p] => Some(p.clone()),
            _ => None,
        }
    }

    /// `on_menu_edit_triggered`: the current row when selected, else the first selected.
    fn edit_target(&self) -> Option<Profile> {
        let (current, ids) = self.with_selection(|s, rows| (s.current_id(), s.ids(rows)))?;
        let id = current
            .filter(|c| ids.contains(c))
            .or_else(|| ids.first().copied())?;
        self.view
            .borrow()
            .profiles
            .iter()
            .find(|p| p.id == id)
            .cloned()
    }

    /// The rows' selection marks, the current row, the selection count and Start's state.
    fn apply_selection(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        let Some((selected, current, count)) = self.with_selection(|s, rows| {
            let selected: Vec<bool> = rows.iter().map(|id| s.is_selected(*id)).collect();
            (selected, s.current_row(rows), s.count())
        }) else {
            return;
        };
        let rows = ui.get_profiles();
        for (i, on) in selected.into_iter().enumerate() {
            if let Some(mut row) = rows.row_data(i)
                && row.selected != on
            {
                row.selected = on;
                rows.set_row_data(i, row);
            }
        }
        ui.set_current_profile(current.map_or(-1, |c| c as i32));
        let mut state = ui.get_profile_table();
        state.selected_count = count as i32;
        ui.set_profile_table(state);
        ui.set_can_start(self.profile_to_start().is_some());
    }

    /// Selects `rows` alone, the first current (the window's own picks and screenshots).
    pub(super) fn select_rows(&self, rows: &[usize]) {
        self.with_selection(|s, shown| {
            s.clear();
            for (n, row) in rows.iter().enumerate() {
                if n == 0 {
                    s.select_only(shown, *row);
                } else {
                    s.press(shown, *row, true, false);
                }
            }
        });
        self.apply_selection();
        self.refresh_sort_state();
    }

    /// `refresh_proxy_list`: the current group's rows as displayed (pins, then the kept sort or the
    /// arrangement) that pass the filter, their selection, the columns the group shows and their widths.
    pub(super) fn reload_profiles(&self) {
        self.render_sub_card();
        let Some(ui) = self.ui.upgrade() else { return };
        let Some(gid) = self.current_gid() else {
            ui.set_profiles(model(Vec::<ProfileRow>::new()));
            return;
        };
        let db = self.db();
        let table = services_gui::Table::new(db.as_ref(), gid);
        // A hidden column's filter field goes, and its text with it (`adjustPositions`).
        let fields = [
            order::COL_TYPE,
            order::COL_ADDRESS,
            order::COL_NAME,
            COL_EXIT_IP,
        ]
        .map(|c| table.shown.contains(&c));
        let filter_text = |shown: bool, text: SharedString, clear: &dyn Fn()| {
            if !shown && !text.is_empty() {
                clear();
            }
            if shown {
                text.to_string()
            } else {
                String::new()
            }
        };
        let filter = Filter::new(
            &filter_text(fields[0], ui.get_filter_type(), &|| {
                ui.set_filter_type("".into())
            }),
            &filter_text(fields[1], ui.get_filter_address(), &|| {
                ui.set_filter_address("".into())
            }),
            &filter_text(fields[2], ui.get_filter_name(), &|| {
                ui.set_filter_name("".into())
            }),
            &filter_text(fields[3], ui.get_filter_test(), &|| {
                ui.set_filter_test("".into())
            }),
        );
        // The Address column shows `DisplayEffectiveAddress`.
        let names: HashMap<i64, String> = (self.view.borrow().groups.iter())
            .map(|g| (g.id, g.name.clone()))
            .collect();
        let group_name = |gid: i64| names.get(&gid).cloned();
        let group = db.as_ref().and_then(|db| db.group(gid).ok().flatten());
        let all: Vec<(Profile, String, Key)> = db
            .as_ref()
            .map(|db| {
                db.with_endpoints(|endpoints| {
                    (db.displayed_profiles(gid).unwrap_or_default().into_iter())
                        .map(|p| {
                            let address = endpoints.display_effective_address(&p, &group_name);
                            let key = Key::of(&p, &endpoints.effective_host(&p), &table.disabled);
                            (p, address, key)
                        })
                        .collect()
                })
            })
            .unwrap_or_default();
        // `termPicksAnyService` asks the whole table, not the rows the filter leaves.
        let index = ServiceIndex::new(all.iter().map(|(_, _, k)| k));
        let (profiles, addresses): (Vec<Profile>, Vec<String>) = all
            .into_iter()
            .filter(|(_, _, key)| filter.accepts(key, &index))
            .map(|(p, address, _)| (p, address))
            .unzip();
        let running = self.rt.block_on(self.engine.running_profile());
        let (settings, show_security) = db
            .as_ref()
            .map(|db| {
                let on = db
                    .setting("show_config_security")
                    .ok()
                    .flatten()
                    .is_some_and(|v| v == "true");
                (crate::assemble::settings(db), on)
            })
            .unwrap_or_default();
        let pinned = |id: i64| group.as_ref().is_some_and(|g| order::is_pinned(g, id));
        let mut rows: Vec<ProfileRow> = profiles
            .iter()
            .zip(addresses)
            .map(|(p, address)| {
                // `ProfilesTableModel`'s Type column: `DisplayType`, with the security when shown.
                let mut kind = order::display_type(p);
                if show_security {
                    let sec = throne_model::security::display_security(&p.outbound, &settings);
                    if !sec.is_empty() {
                        kind = format!("{kind} ({sec})");
                    }
                }
                let traffic = if p.traffic_dl + p.traffic_up == 0 {
                    String::new()
                } else {
                    format!(
                        "{}↑ {}↓",
                        readable_size(p.traffic_up),
                        readable_size(p.traffic_dl)
                    )
                };
                let name = if running == Some(p.id) {
                    format!("✓ {}", p.name())
                } else {
                    p.name().to_owned()
                };
                // The flag and address behind `DisplayExitIP`'s left-to-right override, which Slint draws as a box.
                let exit_ip = p
                    .display_exit_ip()
                    .trim_start_matches('\u{202D}')
                    .to_owned();
                let speed = p.display_speed();
                let [(down, down_na), (up, up_na)] = columns::speed_runs(&speed);
                let cells = [
                    kind,
                    address,
                    name,
                    tr(&p.display_latency()),
                    exit_ip,
                    speed,
                    traffic,
                ];
                ProfileRow {
                    pinned: pinned(p.id),
                    latency_tone: columns::latency_tone(p.latency),
                    speed_down: down.into(),
                    speed_down_na: down_na,
                    speed_up: up.into(),
                    speed_up_na: up_na,
                    ..table.row(p, cells)
                }
            })
            .collect();
        // `endsPinnedBlock`: the divider goes under a pinned row followed by an unpinned one.
        for i in 0..rows.len().saturating_sub(1) {
            rows[i].ends_pinned = rows[i].pinned && !rows[i + 1].pinned;
        }
        table.apply(&ui, &rows);
        ui.set_profiles(model(rows));
        let shown_at = |c: usize| {
            table
                .shown
                .iter()
                .position(|s| *s == c)
                .map_or(-1, |i| i as i32)
        };
        let mut state = ui.get_profile_table();
        state.sort_column = table.sort.map_or(-1, |(c, _)| shown_at(c));
        state.sort_descending = table.sort.is_some_and(|(_, d)| d);
        state.latency_column = shown_at(COL_LATENCY);
        state.speed_column = shown_at(COL_SPEED);
        state.reorder = !filter.active();
        state.filter_fields = model(fields.to_vec());
        ui.set_profile_table(state);
        self.view.borrow_mut().profiles = profiles;
        // The selection follows its profiles; rows the filter hides leave it.
        let rows = self.ids_shown();
        SELECTIONS.with_borrow_mut(|all| all.entry(gid).or_default().retain(&rows));
        self.apply_selection();
        self.refresh_sort_state();
    }

    /// The `table:` actions, the Profile menu's actions on the selection, and Select all. False for others.
    pub(super) fn profiles_table_action(&self, name: &str) -> bool {
        if let Some(event) = name.strip_prefix("table:") {
            self.table_event(event);
            return true;
        }
        let selected = || self.selected_profiles();
        let ids = || self.selected_ids();
        match name {
            "menu_select_all" => {
                self.with_selection(|s, rows| s.select_all(rows));
                self.apply_selection();
                self.refresh_sort_state();
            }
            "menu_start" => self.profile_start(self.profile_to_start()),
            "menu_edit" => {
                if let Some(p) = self.edit_target() {
                    self.open_form_or_editor(&p);
                }
            }
            "actionUrl_Test_Selected" => self.url_test(ids()),
            "actionSpeedtest_Selected" => self.speed_test(ids()),
            "actionResolve_Selected_Out_IP" => self.ip_test(ids()),
            "actionService_Check_Selected" => self.start_service_checks(ids()),
            "actionService_Check_Group" => {
                let ids = self.view.borrow().profiles.iter().map(|p| p.id).collect();
                self.start_service_checks(ids);
            }
            "actionClear_Test_Result" => {
                self.clear_results(&ids(), None);
                self.reload_profiles();
            }
            "menu_resolve_selected" => {
                let profiles = selected();
                if !profiles.is_empty() {
                    self.resolve_domains(profiles);
                }
            }
            // `on_menu_copy_links_triggered` / `_nkr_`: one link a line.
            "menu_copy_links" | "menu_copy_links_nkr" => {
                let links: Vec<String> = selected()
                    .iter()
                    .map(|p| match name {
                        "menu_copy_links" => throne_model::export_link(&p.outbound)
                            .unwrap_or_else(|| throne_model::export_json_link(&p.outbound)),
                        _ => throne_model::export_json_link(&p.outbound),
                    })
                    .collect();
                if links.is_empty() {
                    return true;
                }
                match arboard::Clipboard::new().and_then(|mut c| c.set_text(links.join("\n"))) {
                    Ok(()) => {
                        self.log(tr("Copied %1 item(s)").replace("%1", &links.len().to_string()))
                    }
                    Err(e) => self.message(format!("Could not set the clipboard: {e}")),
                }
            }
            // `actionCopy_Test_Result`: the selected profiles' results, one a line.
            "actionCopy_Test_Result" => {
                let profiles = selected();
                if profiles.is_empty() || profiles.len() > 1000 {
                    return true;
                }
                let text: Vec<String> = profiles
                    .iter()
                    .map(|p| p.display_test_result().trim().to_owned())
                    .filter(|t| !t.is_empty())
                    .collect();
                let joined = text.iter().map(|t| format!("{t}\n")).collect::<String>();
                match arboard::Clipboard::new().and_then(|mut c| c.set_text(joined)) {
                    Ok(()) => self.log(format!(
                        "{}{}",
                        text.len(),
                        tr(" Test result(s) copied to clipboard!")
                    )),
                    Err(e) => self.message(format!("Could not set the clipboard: {e}")),
                }
            }
            "menu_clone" => {
                let ids = ids();
                if !ids.is_empty() {
                    let list = ids.iter().map(i64::to_string).collect::<Vec<_>>().join(",");
                    self.confirm(
                        &tr("Clone %1 item(s)").replace("%1", &ids.len().to_string()),
                        &format!("table:clone:{list}"),
                    );
                }
            }
            "menu_delete" => {
                let ids = ids();
                let Some(db) = self.db() else { return true };
                let warning = super::hop_warning(&db, &ids.iter().copied().collect(), -1);
                self.confirm_delete(
                    tr("Remove %1 item(s) ?").replace("%1", &ids.len().to_string()) + &warning,
                    &ids,
                    true,
                );
            }
            // `on_menu_reset_traffic_triggered`, then the traffic sort places them (`RepositionLater`).
            "menu_reset_traffic" => {
                let profiles = selected();
                if let Some(db) = self.db() {
                    for mut p in profiles.clone() {
                        p.traffic_dl = 0;
                        p.traffic_up = 0;
                        let _ = db.save_profile(&p);
                    }
                    let ids: Vec<i64> = profiles.iter().map(|p| p.id).collect();
                    let _ = db.reposition_profiles(&ids, order::SortInput::Traffic);
                }
                self.reload_profiles();
            }
            // `on_menu_pin_triggered`: unpin when every selected profile is pinned, else pin them.
            "menu_pin" => {
                if let (Some(db), Some(gid)) = (self.db(), self.current_gid())
                    && let Err(e) = db.toggle_pins(gid, &ids())
                {
                    self.message(e.to_string());
                }
                self.reload_profiles();
            }
            _ => return false,
        }
        true
    }

    fn table_event(&self, event: &str) {
        let parts: Vec<&str> = event.split(':').collect();
        let int = |i: usize| parts.get(i).and_then(|v| v.parse::<i64>().ok());
        let row = || int(1).and_then(|r| usize::try_from(r).ok());
        let flag = |i: usize| parts.get(i).is_some_and(|v| bool_text(v));
        match parts[0] {
            "press" => {
                if let Some(row) = row() {
                    self.with_selection(|s, rows| s.press(rows, row, flag(2), flag(3)));
                    self.apply_selection();
                }
            }
            "release" => {
                if let Some(row) = row() {
                    self.with_selection(|s, rows| s.release(rows, row));
                    self.apply_selection();
                    self.row_released(row);
                }
            }
            "context" => {
                if let Some(row) = row() {
                    self.with_selection(|s, rows| s.context_press(rows, row, flag(2)));
                    self.apply_selection();
                }
            }
            "key" => {
                if let Some(row) = row() {
                    self.with_selection(|s, rows| s.navigate(rows, row, flag(2), flag(3)));
                    self.apply_selection();
                    self.refresh_sort_state();
                }
            }
            "toggle" => {
                self.with_selection(|s, _| s.toggle_current());
                self.apply_selection();
            }
            // Esc: Select mode's cancel shortcut first, as the window's shortcut beats the table.
            "escape" => {
                if !self.select_cancel() {
                    self.with_selection(|s, _| s.clear());
                    self.apply_selection();
                }
            }
            "clear" => {
                self.with_selection(|s, _| s.clear_selection());
                self.apply_selection();
            }
            "select" => {
                let rows: Vec<usize> = parts
                    .get(1)
                    .unwrap_or(&"")
                    .split('+')
                    .filter_map(|r| r.parse().ok())
                    .collect();
                self.select_rows(&rows);
            }
            "drag" => {
                self.with_selection(|s, _| s.drag_started());
            }
            "drop" => {
                if let (Some(from), Some(target)) = (int(1), int(2)) {
                    self.row_dropped(from as usize, target as usize, flag(3), None);
                }
            }
            "move" => {
                if let (Some(from), Some(target), Some(stamp)) =
                    (int(1), int(2), parts.get(4).and_then(|s| s.parse().ok()))
                {
                    self.row_dropped(from as usize, target as usize, flag(3), Some(stamp));
                }
            }
            "resized" => self.save_widths(),
            "header_menu" => self.fill_header_menu(int(1).unwrap_or(-1)),
            "header" => self.header_chosen(&parts[1..]),
            "clone" => self.clone_profiles(&parse_ids(parts.get(1).copied())),
            "service_check" => self.service_check(parse_ids(parts.get(1).copied())),
            "act" => {
                if let Some(action) = parts.get(1) {
                    self.action(action);
                }
            }
            // Screenshots: `filter:FIELD:TEXT` types into a filter field (type, address, name, test).
            "filter" if cfg!(debug_assertions) => {
                if let Some(ui) = self.ui.upgrade() {
                    let text = parts.get(2..).map(|p| p.join(":")).unwrap_or_default();
                    ui.set_filter_open(true);
                    match parts.get(1).copied() {
                        Some("type") => ui.set_filter_type(text.into()),
                        Some("address") => ui.set_filter_address(text.into()),
                        Some("name") => ui.set_filter_name(text.into()),
                        _ => ui.set_filter_test(text.into()),
                    }
                    self.reload_profiles();
                }
            }
            // `width:SHOWN_COLUMN:PX`: a column sized by hand.
            "width" if cfg!(debug_assertions) => {
                if let (Some(ui), Some(at), Some(px)) = (self.ui.upgrade(), row(), int(2)) {
                    let columns = ui.get_profile_columns();
                    for i in 0..columns.row_count() {
                        if let Some(mut c) = columns.row_data(i) {
                            c.width = if i == at {
                                px as f32
                            } else {
                                c.width.max(c.min_width)
                            };
                            columns.set_row_data(i, c);
                        }
                    }
                    self.save_widths();
                }
            }
            // A screenshot of a menu: `show_menu:header` (after `header_menu:COLUMN`) or `show_menu:space`.
            "show_menu" if cfg!(debug_assertions) => {
                if let Some(ui) = self.ui.upgrade() {
                    let mut state = ui.get_profile_table();
                    state.menu_kind = i32::from(parts.get(1) == Some(&"space"));
                    state.menu_serial = MENU_SERIAL.with(|s| {
                        s.set(s.get() + 1);
                        s.get()
                    });
                    ui.set_profile_table(state);
                }
            }
            _ => {}
        }
    }

    /// A left click let go without a drag: the second of a double click edits the profile, or picks it in
    /// Select mode (`on_profilesTableView_doubleClicked`).
    fn row_released(&self, row: usize) {
        let now = std::time::Instant::now();
        let double = matches!(self.view.borrow().last_click,
            Some((r, at)) if r == row as i32 && now.duration_since(at) < std::time::Duration::from_millis(400));
        self.view.borrow_mut().last_click = if double {
            None
        } else {
            Some((row as i32, now))
        };
        if double && !self.select_pick_row(row) {
            let p = self.view.borrow().profiles.get(row).cloned();
            if let Some(p) = p {
                self.open_form_or_editor(&p);
            }
        }
    }

    /// `rowDropped`: refused while a filter is on or the rows shown are not the group's order any more; a
    /// drop among the unpinned rows of a sorted group asks first, as it replaces the order saved when the
    /// sort started. `stamp`: the order the question was asked over.
    fn row_dropped(&self, from: usize, target: usize, below: bool, stamp: Option<u64>) {
        let (Some(ui), Some(db), Some(gid)) = (self.ui.upgrade(), self.db(), self.current_gid())
        else {
            return;
        };
        if !ui.get_profile_table().reorder {
            return;
        }
        let Some(group) = db.group(gid).ok().flatten() else {
            return;
        };
        let displayed = order::displayed_profiles(&group);
        let now = order_stamp(&group, &displayed);
        if stamp.is_some_and(|s| s != now) {
            return;
        }
        match drop_plan(&group, &self.ids_shown(), from, target, below) {
            DropPlan::Nothing => return,
            DropPlan::Ask if stamp.is_none() => {
                return self.confirm(
                    &tr("Changing the order will prevent you from restoring the order before sorting. Are you sure you want to change the order?"),
                    &format!("table:move:{from}:{target}:{}:{now}", u8::from(below)),
                );
            }
            DropPlan::Ask | DropPlan::Move => {}
        }
        if let Err(e) =
            throne_db::health::notify("move_profile", db.move_profile(gid, from, target, below))
        {
            self.message(e.to_string());
        }
        self.reload_profiles();
    }

    /// `sectionResized`: every shown column keeps the width it shows now; hidden ones keep theirs.
    fn save_widths(&self) {
        let (Some(ui), Some(db), Some(gid)) = (self.ui.upgrade(), self.db(), self.current_gid())
        else {
            return;
        };
        let table = services_gui::Table::new(Some(&db), gid);
        let current: Vec<f32> = ui.get_profile_columns().iter().map(|c| c.width).collect();
        if current.len() != table.shown.len() {
            return;
        }
        let widths = columns::resized_widths(&table.widths, &table.shown, &current);
        if let Err(e) =
            throne_db::health::notify("set_column_widths", db.set_column_widths(gid, &widths))
        {
            self.log(e.to_string());
        }
        self.reload_profiles();
    }

    /// The header's `customContextMenuRequested` on shown column `at` (-1: beside the columns).
    fn fill_header_menu(&self, at: i64) {
        let (Some(ui), Some(db), Some(gid)) = (self.ui.upgrade(), self.db(), self.current_gid())
        else {
            return;
        };
        let Some(group) = db.group(gid).ok().flatten() else {
            return;
        };
        let table = services_gui::Table::new(Some(&db), gid);
        let column = usize::try_from(at)
            .ok()
            .and_then(|i| table.shown.get(i).copied());
        HEADER_COLUMN.with(|c| c.set(column));
        let keys = columns::HeaderKeys {
            show_config_security: db
                .setting("show_config_security")
                .ok()
                .flatten()
                .is_some_and(|v| v == "true"),
            type_sort_by: group.type_sort_by,
            test_sort_by: group.test_sort_by,
            traffic_sort_by: group.traffic_sort_by,
            show_services: table.show_services,
        };
        let menu = columns::header_menu(column, keys);
        // Results still arriving from a running test would fill the column again.
        let testing = self.view.borrow().test.is_some();
        let mut state = ui.get_profile_table();
        state.header_menu = HeaderMenuData {
            key_label: tr(menu.key_label).into(),
            keys: model(menu.keys.iter().map(|k| tr(k.0).into()).collect()),
            keys_checked: model(menu.keys.iter().map(|k| k.2).collect()),
            test_label: menu.test.map(|t| tr(t.1)).unwrap_or_default().into(),
            test_enabled: !testing && !group.profile_order.is_empty(),
            clear_enabled: !testing,
            restore: order::keeps_sorted(&group),
            columns: model(columns::TITLES.iter().map(|t| tr(t).into()).collect()),
            columns_checked: model(
                (0..columns::COUNT)
                    .map(|c| table.visible & (1 << c) != 0)
                    .collect(),
            ),
        };
        ui.set_profile_table(state);
    }

    /// A header menu item (`header:key:N`, `header:test`, `header:clear`, `header:restore`, `header:widths`,
    /// `header:show:COLUMN`).
    fn header_chosen(&self, choice: &[&str]) {
        let (Some(db), Some(gid)) = (self.db(), self.current_gid()) else {
            return;
        };
        let Some(group) = db.group(gid).ok().flatten() else {
            return;
        };
        let column = HEADER_COLUMN.with(Cell::get);
        let table = services_gui::Table::new(Some(&db), gid);
        let index = choice.get(1).and_then(|i| i.parse::<usize>().ok());
        match choice.first().copied() {
            Some("show") => {
                if let Some(c) = index.filter(|c| *c < columns::COUNT) {
                    let _ = db.set_visible_columns(gid, columns::toggle(table.visible, c));
                }
            }
            Some("key") => {
                let keys = columns::header_menu(
                    column,
                    columns::HeaderKeys {
                        show_config_security: true,
                        show_services: table.show_services,
                        ..Default::default()
                    },
                );
                let (Some(c), Some((_, value, _))) =
                    (column, index.and_then(|i| keys.keys.get(i).copied()))
                else {
                    return;
                };
                if c == COL_EXIT_IP {
                    let _ = db.set_show_services(gid, !table.show_services);
                } else if let Err(e) = throne_db::health::notify(
                    "sort_group_by_key",
                    db.sort_group_by_key(gid, c, value),
                ) {
                    self.message(e.to_string());
                }
            }
            Some("test") => {
                // The whole group as displayed, not just the rows a filter leaves.
                let ids = order::displayed_profiles(&group);
                match column {
                    Some(COL_LATENCY) => self.url_test(ids),
                    Some(COL_EXIT_IP) => self.ip_test(ids),
                    Some(COL_SPEED) => self.speed_test(ids),
                    _ => {}
                }
                return;
            }
            Some("clear") => {
                let kind = match column {
                    Some(COL_LATENCY) => TestKind::Url,
                    Some(COL_EXIT_IP) => TestKind::Ip,
                    Some(COL_SPEED) => TestKind::Speed,
                    _ => return,
                };
                self.clear_results(&group.profile_order, Some(kind));
                // The service icons share the Exit IP column.
                if kind == TestKind::Ip && table.show_services {
                    self.clear_results(&group.profile_order, Some(TestKind::Service));
                }
            }
            Some("restore") => {
                let _ = db.restore_original_order(gid);
            }
            // `actionRefresh_Column_Widths`: the fitted widths again.
            Some("widths") => {
                let _ = db.set_column_widths(gid, &[]);
            }
            _ => return,
        }
        self.reload_profiles();
    }

    /// `ProfileService::ClearTestResults`: every result, or one test's.
    fn clear_results(&self, ids: &[i64], kind: Option<TestKind>) {
        let Some(db) = self.db() else { return };
        if kind.is_none() {
            for id in ids {
                let _ = db.clear_test_results(*id);
            }
            return;
        }
        for (_, mut p) in db.profiles_by_ids(ids).unwrap_or_default() {
            match kind {
                Some(TestKind::Url) => {
                    p.latency = 0;
                    p.latency_at = 0;
                }
                Some(TestKind::Ip) => {
                    p.ip_out.clear();
                    p.test_country.clear();
                }
                Some(TestKind::Speed) => {
                    p.dl_speed.clear();
                    p.ul_speed.clear();
                }
                Some(TestKind::Service) => p.service_checks.clear(),
                None => {}
            }
            let _ = db.save_profile(&p);
        }
    }

    /// `startServiceChecks`: at most 100 profiles, and a question above 20.
    fn start_service_checks(&self, ids: Vec<i64>) {
        if ids.len() > MAX_SERVICE_CHECK_PROFILES {
            return self.message(format!(
                "{}\n\n{}",
                tr("Service check"),
                tr("A service check can test up to 100 profiles at a time. Select fewer profiles.")
            ));
        }
        if ids.len() > 20 {
            let list = ids.iter().map(i64::to_string).collect::<Vec<_>>().join(",");
            return self.confirm(
                &tr("This checks %1 profiles. Each one sends about 20 requests to the checked services. Continue?")
                    .replace("%1", &ids.len().to_string()),
                &format!("table:service_check:{list}"),
            );
        }
        self.service_check(ids);
    }

    /// `CloneProfiles`: each copy keeps the endpoint source.
    fn clone_profiles(&self, ids: &[i64]) {
        let Some(mut db) = self.db() else { return };
        let profiles = db.profiles_by_ids(ids).unwrap_or_default();
        for id in ids {
            if let Some(p) = profiles.get(id) {
                let mut copy = Profile::new(p.gid, p.outbound.clone());
                copy.endpoint = p.endpoint.clone();
                let _ = db.add_profile(&mut copy);
            }
        }
        self.reload_profiles();
    }
}

/// What a dropped row does (`rowDropped`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DropPlan {
    /// Out of range, the rows shown are not the group's order (a sort finished first), or it lands where it was.
    Nothing,
    Move,
    /// Among the unpinned rows of a group keeping a sort: the question first.
    Ask,
}

/// `rowDropped`'s checks: displayed row `from` dropped above or below displayed row `target` (the row
/// count: the end), with `shown` the rows the table shows.
fn drop_plan(group: &Group, shown: &[i64], from: usize, target: usize, below: bool) -> DropPlan {
    let displayed = order::displayed_profiles(group);
    let rows = displayed.len();
    if from >= rows || target > rows || shown != displayed {
        return DropPlan::Nothing;
    }
    let pinned_rows = order::pinned_count(group);
    let to_pinned = target < pinned_rows;
    let mut to = if below && target < rows {
        target + 1
    } else {
        target
    };
    if from < to {
        to -= 1;
    }
    if to == from && (from < pinned_rows) == to_pinned {
        DropPlan::Nothing
    } else if order::keeps_sorted(group) && !to_pinned {
        DropPlan::Ask
    } else {
        DropPlan::Move
    }
}

fn parse_ids(list: Option<&str>) -> Vec<i64> {
    list.unwrap_or_default()
        .split(',')
        .filter_map(|i| i.parse().ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use throne_model::group_order::SortMethod;

    fn group(order: &[i64], pinned: &[i64], sorted: bool) -> Group {
        Group {
            id: 1,
            profile_order: order.to_vec(),
            pinned: pinned.to_vec(),
            sort_method: if sorted {
                SortMethod::ByName.as_i64()
            } else {
                SortMethod::Raw.as_i64()
            },
            ..Default::default()
        }
    }

    #[test]
    fn drops() {
        let g = group(&[1, 2, 3, 4], &[3], false);
        let shown = order::displayed_profiles(&g);
        assert_eq!(shown, [3, 1, 2, 4]);
        // Onto itself, or just below the row above it.
        assert_eq!(drop_plan(&g, &shown, 2, 2, false), DropPlan::Nothing);
        assert_eq!(drop_plan(&g, &shown, 2, 1, true), DropPlan::Nothing);
        assert_eq!(drop_plan(&g, &shown, 2, 3, true), DropPlan::Move);
        // To the end, and out of range.
        assert_eq!(drop_plan(&g, &shown, 1, 4, true), DropPlan::Move);
        assert_eq!(drop_plan(&g, &shown, 4, 0, false), DropPlan::Nothing);
        assert_eq!(drop_plan(&g, &shown, 1, 5, false), DropPlan::Nothing);
        // Rows a filter left, or an order a sort changed since.
        assert_eq!(drop_plan(&g, &[3, 1, 2], 2, 0, false), DropPlan::Nothing);
        // The last pinned row dropped just below the pins stays put but is unpinned.
        assert_eq!(drop_plan(&g, &shown, 0, 1, false), DropPlan::Move);
        // A sorted group asks, unless the row goes among the pins.
        let sorted = group(&[1, 2, 3, 4], &[3], true);
        let shown = order::displayed_profiles(&sorted);
        assert_eq!(drop_plan(&sorted, &shown, 3, 1, false), DropPlan::Ask);
        assert_eq!(drop_plan(&sorted, &shown, 3, 0, false), DropPlan::Move);
    }
}
