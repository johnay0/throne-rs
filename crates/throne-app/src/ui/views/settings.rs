//! The settings dialogs (ui/settings_dialog.slint): tab buttons, then the current tab's `SettingRow`s (a section
//! header, a check box, a text field, a combo box, several lines, the service-check list, a key sequence recorder,
//! an editable combo box with its ▾ list, a JSON object's Edit button, a DNS server list, a status with buttons),
//! each with its tip, problem and warning under it, disabled while a switch it depends on is off; the dialog's own
//! buttons left of Cancel and OK. `SettingsReveal` scrolls a row a third down the view, focuses its field and
//! outlines it for 2.2 s. Basic Settings' Diagnostics tab is ui/diagnostics_tab.slint (`DiagnosticsState`).

use egui::{Id, RichText, Sense, Stroke, Ui, vec2};

use super::Pending;
use super::kit::{self, ERROR, Height, SUCCESS, WARNING, pressed_keys, transparentize};
use super::widgets::{palette, tr};
use crate::ui::core::*;
use crate::{DiagnosticsState, ServiceCheckLine, ServiceIconData, SettingRow, SettingsReveal};

const LABEL_WIDTH: f32 = 200.0;

/// The dialog's state between frames: the reveal last seen, the outline's start and where to scroll.
#[derive(Clone, Default)]
struct DialogState {
    reveal_serial: Option<i32>,
    reveal_row: i32,
    flash_start: Option<f64>,
    measure: bool,
    focus: bool,
    scroll_to: Option<f32>,
}

/// `DnsServerList`'s own state: the drag, and the custom address field.
#[derive(Clone, Default)]
struct DnsState {
    drag_from: Option<usize>,
    drop_gap: i32,
    custom_open: bool,
    editing: i32,
    custom_text: String,
    focus: bool,
}

/// The dialog buttons' tool tips (`xray_geoip_download`, `xray_geosite_download`, `restart_core`).
fn extra_tip(b: &str) -> String {
    match b {
        "Download geoip.dat" => tr("Download geoip.dat now from the URL on the left"),
        "Download geosite.dat" => tr("Download geosite.dat now from the URL on the left"),
        "Restart core" => {
            tr("Stop the running profile and restart the core, e.g. when Tun fails to start.")
        }
        _ => String::new(),
    }
}

pub fn draw(ctx: &egui::Context, w: &MainWindow, q: &mut Pending) {
    let (title, tabs, tab, extra, model) = {
        let p = w.state.props.borrow();
        (
            p.settings_title.clone(),
            p.settings_tabs.rows().clone(),
            p.settings_tab,
            p.settings_extra_buttons.rows().clone(),
            p.settings_rows.clone(),
        )
    };
    let id = Id::unique("settings_dialog");
    let session = kit::session(ctx, "settings");
    let mut st: DialogState = ctx.data(|d| d.get_temp(id)).unwrap_or_default();
    let now = ctx.input(|i| i.time);
    // `SettingsReveal`: each new serial reveals its row.
    let (reveal_row, reveal_serial) = {
        let g = w.global::<SettingsReveal>().inner.props.borrow();
        (g.row, g.serial)
    };
    match st.reveal_serial {
        None => st.reveal_serial = Some(reveal_serial),
        Some(s) if s != reveal_serial => {
            st.reveal_serial = Some(reveal_serial);
            st.reveal_row = reveal_row;
            if reveal_serial > 0 {
                st.flash_start = Some(now);
                st.measure = true;
                st.focus = true;
            }
        }
        _ => {}
    }
    // The outline: lit for 1.32 s, then fading for 0.88 s.
    let flash = st.flash_start.map_or(0.0, |t0| {
        let t = now - t0;
        if t < 1.32 {
            1.0
        } else {
            (1.0 - (t - 1.32) / 0.88).max(0.0) as f32
        }
    });
    if flash > 0.0 {
        ctx.request_repaint();
    } else {
        st.flash_start = None;
    }
    let mut cancelled = false;
    kit::box_overlay(ctx, "settings", 720.0, Height::Full, |ui| {
        let (_, (extra_clicked, ok_cancel)) = kit::with_footer(
            ui,
            |ui| {
                let mut clicked = None;
                for b in &extra {
                    let r = ui.button(b.as_str());
                    if kit::tip(r, &extra_tip(b)).clicked() {
                        clicked = Some(b.clone());
                    }
                }
                (
                    clicked,
                    kit::right_buttons(ui, &[&tr("Cancel"), &tr("OK")], 1),
                )
            },
            |ui| {
                ui.label(
                    RichText::new(&title)
                        .strong()
                        .family(crate::ui::views::widgets::bold()),
                );
                if tabs.len() > 1 {
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 2.0;
                        for (i, t) in tabs.iter().enumerate() {
                            if kit::button(ui, t, i as i32 == tab, true).clicked() {
                                q.push(move |w| w.invoke_settings_tab_selected(i as i32));
                            }
                        }
                    });
                }
                let mut area = egui::ScrollArea::vertical()
                    .id_salt("settings_rows")
                    .auto_shrink([false, false]);
                if let Some(off) = st.scroll_to.take() {
                    area = area.vertical_scroll_offset(off);
                }
                let mut measured = None;
                let out = area.show(ui, |ui| {
                    ui.set_width(ui.available_width() - 12.0);
                    let top = ui.min_rect().top();
                    let is_diag = usize::try_from(tab)
                        .ok()
                        .and_then(|t| tabs.get(t))
                        .is_some_and(|t| t == "Diagnostics");
                    if is_diag {
                        diagnostics(ui, w, q);
                    }
                    let mut rows = model.rows_mut();
                    let mut section = String::new();
                    for (i, row) in rows.iter_mut().enumerate() {
                        if row.kind == 0 {
                            section = row.label.clone();
                        }
                        let revealed = st.reveal_row == i as i32;
                        let bg = ui.painter().add(egui::Shape::Noop);
                        let focus = revealed && std::mem::take(&mut st.focus);
                        let rect = ui
                            .vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 2.0;
                                draw_row(ui, w, q, session, &section, i, row, focus);
                            })
                            .response
                            .rect;
                        if revealed && st.measure {
                            st.measure = false;
                            measured = Some(rect.top() - top);
                        }
                        if revealed && flash > 0.0 {
                            let p = palette();
                            let full = ui.max_rect();
                            let r = egui::Rect::from_x_y_ranges(
                                full.left()..=full.right(),
                                rect.top()..=rect.bottom(),
                            )
                            .expand2(vec2(5.0, 3.0));
                            ui.painter().set(
                                bg,
                                egui::Shape::rect_filled(
                                    r,
                                    4,
                                    transparentize(p.accent_background, 0.85).gamma_multiply(flash),
                                ),
                            );
                            ui.painter().rect_stroke(
                                r,
                                4,
                                Stroke::new(2.0, p.accent_background.gamma_multiply(flash)),
                                egui::StrokeKind::Inside,
                            );
                        }
                        ui.add_space(4.0);
                    }
                });
                if let Some(y) = measured {
                    st.scroll_to = Some((y - out.inner_rect.height() / 3.0).max(0.0));
                    ui.ctx().request_repaint();
                }
            },
        );
        if let Some(b) = extra_clicked {
            q.action(format!("settings_extra:{b}"));
        }
        match ok_cancel {
            Some(0) => cancelled = true,
            Some(_) => q.push(|w| w.invoke_settings_accepted()),
            None => {}
        }
    });
    ctx.data_mut(|d| d.insert_temp(id, st));
    if cancelled {
        w.state.props.borrow_mut().settings_title.clear();
        q.action("settings_closed");
    }
}

/// One `SettingRow`: its control by kind, then its tip, problem and warning. `section` is the header it is under.
#[allow(clippy::too_many_arguments)]
fn draw_row(
    ui: &mut Ui,
    w: &MainWindow,
    q: &mut Pending,
    session: u64,
    section: &str,
    i: usize,
    row: &mut SettingRow,
    focus: bool,
) {
    let index = i as i32;
    let enabled = row.enabled;
    let reveal = |r: &egui::Response, on: bool| {
        if focus && on {
            r.request_focus();
        }
    };
    match row.kind {
        0 => {
            kit::bold_label(ui, &row.label);
        }
        1 => {
            let mut on = row.checked;
            let r = ui.add_enabled(enabled, egui::Checkbox::new(&mut on, row.label.as_str()));
            reveal(&r, enabled);
            if r.changed() {
                row.checked = on;
                q.push(move |w| w.invoke_settings_toggled(index, on));
            }
        }
        2 => {
            let label = row.label.clone();
            let placeholder = row.placeholder.clone();
            kit::labeled(ui, &label, enabled, LABEL_WIDTH, |ui, label| {
                let r = kit::line_edit(ui, &mut row.text, &placeholder, enabled).labelled_by(label);
                reveal(&r, enabled);
                if r.changed() {
                    let t = row.text.clone();
                    q.push(move |w| w.invoke_settings_text_edited(index, t));
                }
            });
        }
        3 => {
            let label = row.label.clone();
            let options: Vec<String> = row.options.rows().clone();
            let current = row.index;
            kit::labeled(ui, &label, enabled, LABEL_WIDTH, |ui, label| {
                let width = ui.available_width();
                let r = ui.add_enabled_ui(enabled, |ui| {
                    kit::combo(
                        ui,
                        ("settings_choice", i),
                        label,
                        &options,
                        current,
                        width,
                        enabled,
                    )
                });
                reveal(&r.response, enabled);
                if let Some(k) = r.inner {
                    row.index = k as i32;
                    q.push(move |w| w.invoke_settings_chosen(index, k as i32));
                }
            });
        }
        // An editable combo box (`xray_geoip_url`, `vpn_mtu`): typed, or picked from its ▾ list.
        7 => {
            let label = row.label.clone();
            let placeholder = row.placeholder.clone();
            let options: Vec<String> = row.options.rows().clone();
            let hints: Vec<String> = row.hints.rows().clone();
            kit::labeled(ui, &label, true, LABEL_WIDTH, |ui, label| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let wide = !hints.is_empty();
                    let menu = ui.menu_button("▾", |ui| {
                        if wide {
                            ui.set_min_width(420.0);
                        }
                        for (k, o) in options.iter().enumerate() {
                            let hint = hints.get(k).filter(|h| !h.is_empty());
                            let title = match hint {
                                Some(h) => format!("{h} — {o}"),
                                None => o.clone(),
                            };
                            if ui.button(title).clicked() {
                                q.action(format!("settings_pick:{i}:{o}"));
                                ui.close();
                            }
                        }
                    });
                    menu.response.accessible_name(tr("Suggestions"));
                    let r =
                        kit::line_edit(ui, &mut row.text, &placeholder, true).labelled_by(label);
                    reveal(&r, true);
                    if r.changed() {
                        let t = row.text.clone();
                        q.push(move |w| w.invoke_settings_text_edited(index, t));
                    }
                });
            });
        }
        // `QtExtKeySequenceEdit`: click, then press the combination; Clear empties it.
        6 => {
            let label = row.label.clone();
            kit::labeled_h(ui, &label, true, LABEL_WIDTH, 28.0, |ui, label| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button(tr("Clear")).clicked() {
                        row.text.clear();
                        q.push(move |w| w.invoke_settings_text_edited(index, String::new()));
                    }
                    key_recorder(ui, w, q, i, &row.text, focus).labelled_by(label);
                });
            });
        }
        // A JSON object edited in the JSON editor (`custom_inbound_edit`).
        8 => {
            let label = row.label.clone();
            kit::labeled(ui, &label, true, LABEL_WIDTH, |ui, _| {
                if ui.button(tr("Edit")).clicked() {
                    q.action(format!("settings_extra:json:{i}"));
                }
            });
        }
        4 => {
            // Named by its label, or else by the section header above it, which has the same name.
            let label = (!row.label.is_empty())
                .then(|| kit::text(ui, &row.label, kit::enabled_color(enabled), 0.0).id);
            let r = ui.add_enabled(
                enabled,
                egui::TextEdit::multiline(&mut row.text)
                    .hint_text(row.placeholder.as_str())
                    .desired_width(f32::INFINITY)
                    .desired_rows(8),
            );
            let r = match label {
                Some(l) => r.labelled_by(l),
                None => r.accessible_name(section),
            };
            reveal(&r, enabled);
            if r.changed() {
                let t = row.text.clone();
                q.push(move |w| w.invoke_settings_text_edited(index, t));
            }
        }
        9 => {
            let label = row.label.clone();
            kit::labeled(ui, &label, enabled, LABEL_WIDTH, |ui, _| {
                ui.vertical(|ui| dns_server_list(ui, q, session, i, row));
            });
        }
        // A status with its buttons (Links and Files, the Throne API's status, the WARP buttons).
        10 => {
            let label = row.label.clone();
            let status = row.text.clone();
            let buttons: Vec<String> = row.buttons.rows().clone();
            let color = match row.status_role {
                1 => SUCCESS,
                2 => kit::muted(),
                _ => palette().foreground,
            };
            kit::labeled(ui, &label, enabled, LABEL_WIDTH, |ui, _| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    for (bi, b) in buttons.iter().enumerate().rev() {
                        if ui
                            .add_enabled(enabled, egui::Button::new(b.as_str()))
                            .clicked()
                        {
                            q.action(format!("settings_extra:status:{i}:{bi}"));
                        }
                    }
                    ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                        kit::text(ui, &status, color, 0.0);
                    });
                });
            });
        }
        5 => service_checks(ui, q, &row.text, &row.services.rows()),
        _ => {}
    }
    if !row.tip.is_empty() {
        kit::hint(ui, &row.tip);
    }
    if !row.error.is_empty() {
        kit::text(ui, &row.error, ERROR, 0.0);
    }
    if !row.warning.is_empty() {
        kit::text(ui, &row.warning, WARNING, 0.0);
    }
}

/// The key sequence field: focused by a click, it reports every key pressed with its modifiers.
/// It is a button to screen readers, its value the combination.
fn key_recorder(
    ui: &mut Ui,
    w: &MainWindow,
    q: &mut Pending,
    i: usize,
    text: &str,
    focus: bool,
) -> egui::Response {
    let p = palette();
    let id = Id::unique("settings_recorder").with(i);
    let height = 28.0;
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), height), Sense::hover());
    let r = ui.interact(rect, id, Sense::click());
    r.widget_info(|| {
        let mut info = egui::WidgetInfo::new(egui::Role::Button);
        info.current_text_value = Some(text.to_owned());
        info
    });
    if r.clicked() || focus {
        r.request_focus();
    }
    let has_focus = r.has_focus();
    if has_focus {
        // Every key is the recorder's, Tab and Escape too.
        ui.memory_mut(|m| {
            m.set_focus_lock_filter(
                id,
                egui::EventFilter {
                    tab: true,
                    horizontal_arrows: true,
                    vertical_arrows: true,
                    escape: true,
                },
            )
        });
        // `pressed_keys` also gives Ctrl+C, Ctrl+X and Ctrl+V, which egui delivers as clipboard events.
        for (t, c, a, s, m) in pressed_keys(ui.ctx(), w) {
            q.push(move |w| w.invoke_settings_key_recorded(i as i32, t, c, a, s, m));
        }
    }
    let stroke = if has_focus {
        Stroke::new(2.0, p.accent_background)
    } else {
        Stroke::new(1.0, p.border)
    };
    ui.painter().rect(
        rect,
        4,
        p.control_background,
        stroke,
        egui::StrokeKind::Inside,
    );
    let (shown, color) = if has_focus && text.is_empty() {
        (tr("Press a shortcut…"), transparentize(p.foreground, 0.5))
    } else {
        (text.to_owned(), p.foreground)
    };
    ui.painter().text(
        egui::pos2(rect.left() + 8.0, rect.center().y),
        egui::Align2::LEFT_CENTER,
        shown,
        egui::TextStyle::Body.resolve(ui.style()),
        color,
    );
    r
}

/// `DnsServerListEdit`: the servers one a row (drag to reorder, × to remove, double click to edit), Add server
/// with the presets, the recent servers and a custom address, and the "Queried together" hint. Each change is a
/// `settings_extra:dns:<row>:<op>` action.
fn dns_server_list(ui: &mut Ui, q: &mut Pending, session: u64, i: usize, row: &SettingRow) {
    let p = palette();
    let id = Id::unique(("settings_dns", session, i));
    let mut st: DnsState = ui.ctx().data(|d| d.get_temp(id)).unwrap_or(DnsState {
        drop_gap: -1,
        editing: -1,
        ..Default::default()
    });
    let items: Vec<String> = row.items.rows().clone();
    let presets: Vec<String> = row.presets.rows().clone();
    let recent: Vec<String> = row.recent.rows().clone();
    let enabled = row.enabled;
    let row_h = 28.0;
    let mut ops: Vec<String> = Vec::new();
    kit::bordered(ui, p.border, 4, 1, |ui| {
        kit::a11y::list(ui, egui::accesskit::Role::List, &row.label);
        ui.spacing_mut().item_spacing.y = 0.0;
        let list_top = ui.cursor().top();
        let left = ui.max_rect().left();
        let right = ui.max_rect().right();
        for (k, item) in items.iter().enumerate() {
            let (rect, resp) = ui.allocate_exact_size(
                vec2(ui.available_width(), row_h),
                if enabled {
                    Sense::click_and_drag()
                } else {
                    Sense::hover()
                },
            );
            let note = if k == 0 { row.note.as_str() } else { "" };
            kit::a11y::Item::list_item(kit::a11y::join([item.as_str(), note]))
                .enabled(enabled)
                .apply(&resp);
            if enabled && items.len() > 1 {
                if resp.drag_started() {
                    st.drag_from = Some(k);
                }
                if resp.dragged() && st.drag_from == Some(k) {
                    if let Some(pos) = resp.interact_pointer_pos() {
                        let gap = ((pos.y - list_top) / row_h + 0.5).floor() as i32;
                        st.drop_gap = gap.clamp(0, items.len() as i32);
                    }
                    ui.ctx().set_cursor_icon(egui::CursorIcon::Grabbing);
                } else if resp.hovered() {
                    ui.ctx().set_cursor_icon(egui::CursorIcon::Grab);
                }
                if resp.drag_stopped() && st.drag_from == Some(k) {
                    if st.drop_gap >= 0 {
                        ops.push(format!("move:{k}:{}", st.drop_gap));
                    }
                    st.drag_from = None;
                    st.drop_gap = -1;
                }
            }
            if resp.double_clicked() {
                st.editing = k as i32;
                st.custom_text = item.clone();
                st.custom_open = true;
                st.focus = true;
            }
            let mut child = ui.new_child(
                egui::UiBuilder::new()
                    .max_rect(rect.shrink2(vec2(0.0, 2.0)))
                    .layout(egui::Layout::left_to_right(egui::Align::Center))
                    .accessibility_parent(resp.id),
            );
            child.add_space(6.0);
            child.spacing_mut().item_spacing.x = 6.0;
            child.add(
                egui::Label::new(
                    RichText::new(if items.len() > 1 { "⠿" } else { "" })
                        .color(transparentize(p.foreground, 0.5)),
                )
                .selectable(false),
            );
            child.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.add_space(2.0);
                if ui
                    .add_enabled(enabled, egui::Button::new("×"))
                    .accessible_name(tr("Remove"))
                    .clicked()
                {
                    ops.push(format!("remove:{k}"));
                }
                if k == 0 && !row.note.is_empty() {
                    ui.label(
                        RichText::new(&row.note)
                            .size(11.0)
                            .color(transparentize(p.foreground, 0.4)),
                    );
                }
                ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                    ui.add(
                        egui::Label::new(RichText::new(item).color(kit::enabled_color(enabled)))
                            .truncate()
                            .selectable(false),
                    );
                });
            });
            if st.drop_gap == k as i32 {
                kit::drop_line(ui, left, right, rect.top() + 1.0);
            }
        }
        if st.drop_gap >= 0 && st.drop_gap == items.len() as i32 {
            let y = ui.cursor().top();
            kit::drop_line(ui, left, right, y);
            ui.add_space(2.0);
        }
        if items.is_empty() {
            ui.allocate_ui_with_layout(
                vec2(ui.available_width(), row_h),
                egui::Layout::left_to_right(egui::Align::Center),
                |ui| {
                    ui.add_space(8.0);
                    ui.label(
                        RichText::new(tr("Add at least one server."))
                            .color(transparentize(p.foreground, 0.4)),
                    );
                },
            );
        }
        ui.spacing_mut().item_spacing.y = 4.0;
        ui.add_space(2.0);
        if !st.custom_open {
            ui.horizontal(|ui| {
                ui.add_space(4.0);
                ui.add_enabled_ui(enabled, |ui| {
                    ui.menu_button(format!("+ {}", tr("Add server")), |ui| {
                        for preset in &presets {
                            if ui.button(preset.as_str()).clicked() {
                                ops.push(format!("add:{preset}"));
                                ui.close();
                            }
                        }
                        if !recent.is_empty() {
                            ui.separator();
                            ui.add_enabled(false, egui::Button::new(tr("Recent")));
                            for r in &recent {
                                if ui.button(r.as_str()).clicked() {
                                    ops.push(format!("add:{r}"));
                                    ui.close();
                                }
                            }
                        }
                        ui.separator();
                        if ui.button(tr("Custom address")).clicked() {
                            st.editing = -1;
                            st.custom_text.clear();
                            st.custom_open = true;
                            st.focus = true;
                            ui.close();
                        }
                    });
                });
            });
        } else {
            ui.horizontal(|ui| {
                ui.add_space(2.0);
                let mut done = false;
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.add_space(2.0);
                    if ui.button(tr("Cancel")).clicked() {
                        st.custom_open = false;
                    }
                    if ui.button(tr("OK")).clicked() {
                        done = true;
                    }
                    let r = ui
                        .add(
                            egui::TextEdit::singleline(&mut st.custom_text)
                                .hint_text(tr("Address, e.g. tls://1.1.1.1"))
                                .desired_width(f32::INFINITY),
                        )
                        .accessible_name(tr("Custom address"));
                    if std::mem::take(&mut st.focus) {
                        r.request_focus();
                    }
                    if kit::entered(ui, &r) {
                        done = true;
                    }
                });
                if done {
                    let t = st.custom_text.clone();
                    ops.push(if st.editing >= 0 {
                        format!("edit:{}:{t}", st.editing)
                    } else {
                        format!("add:{t}")
                    });
                    st.custom_open = false;
                }
            });
            ui.add_space(2.0);
        }
    });
    if items.len() > 1 {
        kit::hint(ui, &tr("Queried together; the fastest answer wins."));
    }
    for op in ops {
        q.action(format!("settings_extra:dns:{i}:{op}"));
    }
    ui.ctx().data_mut(|d| d.insert_temp(id, st));
}

/// A service's icon: its logo, or its colour with its initials (the main window's `ServiceIcon`).
pub fn service_tile(ui: &mut Ui, icon: &ServiceIconData, size: f32) -> egui::Response {
    let (rect, r) = ui.allocate_exact_size(vec2(size, size), Sense::hover());
    let pal = palette();
    super::main_area::service_icons::paint(ui, rect, icon, pal.foreground, pal.background);
    kit::tip(r, &icon.tip)
}

/// `ServiceCheckSelector`: one row per category, its services as check boxes with their tiles, four a row; each
/// change is a `settings_service:<0|1>:<id>` action.
fn service_checks(ui: &mut Ui, q: &mut Pending, message: &str, lines: &[ServiceCheckLine]) {
    if !message.is_empty() {
        kit::text(ui, message, palette().foreground, 0.0);
    }
    for line in lines {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            ui.allocate_ui_with_layout(
                vec2(96.0, 20.0),
                egui::Layout::left_to_right(egui::Align::Center),
                |ui| {
                    ui.set_width(96.0);
                    ui.add(egui::Label::new(line.label.as_str()).truncate());
                },
            );
            for choice in line.choices.rows().iter() {
                ui.allocate_ui_with_layout(
                    vec2(140.0, 20.0),
                    egui::Layout::left_to_right(egui::Align::Center),
                    |ui| {
                        ui.set_width(140.0);
                        ui.spacing_mut().item_spacing.x = 4.0;
                        let mut on = choice.checked;
                        let check = ui.checkbox(&mut on, "");
                        let mut changed = check.changed();
                        service_tile(ui, &choice.icon, 16.0);
                        let name = ui.add(
                            egui::Label::new(choice.name.as_str())
                                .truncate()
                                .sense(Sense::click()),
                        );
                        check.labelled_by(name.id);
                        if name.clicked() {
                            on = !on;
                            changed = true;
                        }
                        if changed {
                            let id = choice.icon.id.clone();
                            q.action(format!("settings_service:{}:{id}", if on { 1 } else { 0 }));
                        }
                    },
                );
            }
        });
    }
}

/// Basic Settings' Diagnostics tab (`DiagnosticsTab`): a performance profile of the core and the session's log
/// saved as one file; every button is a `diag_` action of `DiagnosticsState`, and it ticks (`diag_tick`) every
/// 250 ms while shown.
fn diagnostics(ui: &mut Ui, w: &MainWindow, q: &mut Pending) {
    let action = |q: &mut Pending, a: &'static str| {
        q.push(move |w| w.global::<DiagnosticsState>().invoke_action(a.into()));
    };
    let tick_id = Id::unique("diag_tick");
    let now = ui.input(|i| i.time);
    let last: f64 = ui.ctx().data(|d| d.get_temp(tick_id)).unwrap_or(f64::MIN);
    if now - last >= 0.25 {
        ui.ctx().data_mut(|d| d.insert_temp(tick_id, now));
        action(q, "diag_tick");
    }
    ui.ctx()
        .request_repaint_after(std::time::Duration::from_millis(250));
    let g = w.global::<DiagnosticsState>();
    let mut d = g.inner.props.borrow_mut();
    let status = |ui: &mut Ui, text: &str, tone: i32| {
        let color = match tone {
            1 => SUCCESS,
            2 => ERROR,
            _ => kit::muted(),
        };
        kit::text(ui, text, color, 0.0);
    };
    let fg = palette().foreground;
    kit::group_box(ui, &tr("Performance Profile"), |ui| {
        kit::text(
            ui,
            &tr(
                "Profiles the Core using pprof. The profile itself does not contain any information about your configs, but if you include the logs too, there will be information about your configs in them.",
            ),
            fg,
            0.0,
        );
        let busy = d.busy;
        ui.add_enabled(
            !busy,
            egui::Checkbox::new(&mut d.contention, tr("Lock contention")),
        );
        kit::hint(
            ui,
            &tr("Records where goroutines wait on locks and channels."),
        );
        ui.add_enabled(
            !busy,
            egui::Checkbox::new(&mut d.trace, tr("Execution trace (larger file)")),
        );
        ui.add_enabled(
            !busy,
            egui::Checkbox::new(&mut d.include_logs, tr("Include Throne logs")),
        );
        kit::hint(
            ui,
            &tr("Logs contain visited domains and server addresses."),
        );
        ui.horizontal(|ui| {
            if ui
                .add_enabled(d.can_start, egui::Button::new(tr("Start")))
                .clicked()
            {
                action(q, "diag_start");
            }
            if d.busy {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .add_enabled(!d.stopping, egui::Button::new(tr("Stop")))
                        .clicked()
                    {
                        action(q, "diag_stop");
                    }
                    let width = ui.available_width();
                    let progress = if d.indeterminate { -1.0 } else { d.progress };
                    kit::progress_bar(ui, progress, width, 6.0);
                });
            }
        });
        if !d.start_tip.is_empty() {
            kit::hint(ui, &d.start_tip);
        }
        ui.horizontal(|ui| {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button(tr("Open folder")).clicked() {
                    action(q, "diag_open");
                }
                if ui
                    .add_enabled(d.can_show, egui::Button::new(tr("Show in folder")))
                    .clicked()
                {
                    action(q, "diag_show");
                }
                ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                    status(ui, &d.status, d.status_tone);
                });
            });
        });
    });
    ui.add_space(4.0);
    kit::group_box(ui, &tr("Logs"), |ui| {
        kit::text(
            ui,
            &tr(
                "Saves the Throne log of this session as one file, including the core output shown in the Logs tab.",
            ),
            fg,
            0.0,
        );
        ui.horizontal(|ui| {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button(tr("Save logs")).clicked() {
                    action(q, "diag_save_logs");
                }
                ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                    status(ui, &d.logs_status, if d.logs_failed { 2 } else { 1 });
                });
            });
        });
        kit::hint(
            ui,
            &tr("Logs contain visited domains and server addresses."),
        );
        // `getSaveFileName`: the file to write, offered under the home directory.
        if d.saving {
            ui.horizontal(|ui| {
                ui.label(tr("Save logs"));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button(tr("Cancel")).clicked() {
                        d.saving = false;
                    }
                    if kit::button(ui, &tr("Save"), true, true).clicked() {
                        action(q, "diag_save_logs_ok");
                    }
                    let r = kit::line_edit(ui, &mut d.save_path, "", true);
                    if kit::entered(ui, &r) {
                        action(q, "diag_save_logs_ok");
                    }
                });
            });
        }
    });
    ui.add_space(4.0);
}
