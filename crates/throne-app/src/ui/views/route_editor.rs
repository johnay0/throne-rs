//! 1.4.5's routing-profile editor (ui/route_editor.slint, `RouteItem`): the name and the Final Exit, the remote
//! source of a remote profile, and the Rules, Endpoints and DNS tabs. The Rules tab is `RouteRulesPage`: the rows
//! in the order sing-box checks them with "Everything else" last (drag to reorder, keys, the row menu), and beside
//! them the selected row's editor — a rule's name, condition tree (chips, inline fields with completers, select
//! menus), Then picker, action settings, Connection options and sing-box JSON, a quick list's entries, or an
//! endpoint rule's note. Every control reports a `redit:` action; the controller owns the state and hands back
//! `RouteEditorView`. Over it: the Then picker, its questions, notes and the remote preview.

use egui::{Color32, Id, Rect, RichText, Sense, Stroke, Ui, vec2};

use super::Pending;
use super::completer::Completer;
use super::kit::{self, Height, faded, mix, route_role_color, transparentize};
use super::widgets::{palette, tr};
use crate::ui::core::*;
use crate::{
    ReChip, ReDns, ReEndpointPane, ReIssue, ReLeaf, ReQuickPane, ReRow, ReRulePane,
    RouteEditorMetrics, RouteEditorView,
};

fn act(q: &mut Pending, a: impl Into<String>) {
    q.action(a.into());
}

fn redit(q: &mut Pending, a: impl std::fmt::Display) {
    q.action(format!("redit:{a}"));
}

fn bit(on: bool) -> &'static str {
    if on { "1" } else { "0" }
}

/// The editor's own state between frames.
#[derive(Clone, Default)]
struct State {
    /// Which showing of the editor this is (`kit::session`), part of the ids of what it keeps.
    session: u64,
    /// The pressed row and the pointer's y then.
    press: Option<(i32, f32)>,
    dragging: bool,
    endpoint_pick: i32,
    endpoint_count: usize,
    quick_reset: bool,
    picker_was_open: bool,
    picker_search: String,
    picker_focus: bool,
    picker_scroll: bool,
}

// ---------------------------------------------------------------------------------------------------------------
// Small pieces

/// `RoleText`: a label in a ThemeManager role's colour.
fn role_text(ui: &mut Ui, text: &str, role: &str, size: f32, wrap: bool) -> egui::Response {
    let mut t = RichText::new(text).color(route_role_color(role));
    if size > 0.0 {
        t = t.size(size);
    }
    let l = egui::Label::new(t);
    ui.add(if wrap { l.wrap() } else { l.truncate() })
}

/// `Issues`: an issue line in its role's colour, nothing when empty.
fn issues(ui: &mut Ui, issue: &ReIssue) {
    if !issue.text.is_empty() {
        role_text(ui, &issue.text, &issue.role, 12.0, true);
    }
}

/// The base colour of a tone (`ColorsOf`).
fn tone_color(tone: &str) -> Color32 {
    let dark = palette().dark;
    let rgb = |d: u32, l: u32| {
        let c = if dark { d } else { l };
        Color32::from_rgb((c >> 16) as u8, (c >> 8) as u8, c as u8)
    };
    match tone {
        "proxy" | "profile" => rgb(0x64b5f6, 0x1565c0),
        "direct" => rgb(0x81c784, 0x2e7d32),
        "nowarp" => rgb(0xce93d8, 0x7b1fa2),
        "block" | "missing" => rgb(0xef5350, 0xc62828),
        _ => palette().foreground,
    }
}

/// `PaintPill`: a capsule in the tone's colours, at most `max` wide.
fn pill(ui: &mut Ui, text: &str, tone: &str, max: f32) -> egui::Response {
    let pal = palette();
    let base = tone_color(tone);
    let outlined = tone == "profile" || tone == "missing";
    let galley = egui::WidgetText::from(
        RichText::new(text)
            .size(12.0)
            .strong()
            .family(crate::ui::views::widgets::bold())
            .color(base),
    )
    .into_galley(
        ui,
        Some(egui::TextWrapMode::Truncate),
        (max - 20.0).max(20.0),
        egui::TextStyle::Body,
    );
    let size = vec2(galley.size().x + 20.0, galley.size().y + 4.0);
    let (rect, r) = ui.allocate_exact_size(size, Sense::hover());
    let radius = (size.y / 2.0) as u8;
    if outlined {
        ui.painter().rect_stroke(
            rect,
            radius,
            Stroke::new(1.0, mix(base, pal.background, 0.5)),
            egui::StrokeKind::Inside,
        );
    } else {
        let f = if tone == "neutral" { 0.09 } else { 0.15 };
        ui.painter()
            .rect_filled(rect, radius, mix(base, pal.background, f));
    }
    ui.painter()
        .galley(rect.center() - galley.size() / 2.0, galley, base);
    r
}

/// `FlatButton`: a borderless (or outlined, `dashed`) button whose text lights on hover.
fn flat_button(ui: &mut Ui, text: &str, dashed: bool) -> egui::Response {
    let pal = palette();
    let galley = egui::WidgetText::from(text).into_galley(
        ui,
        Some(egui::TextWrapMode::Extend),
        f32::INFINITY,
        egui::TextStyle::Body,
    );
    let (rect, r) = ui.allocate_exact_size(vec2(galley.size().x + 14.0, 24.0), Sense::click());
    r.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, text));
    if r.hovered() {
        ui.painter().rect_filled(rect, 5, faded(0.94));
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    if dashed {
        ui.painter().rect_stroke(
            rect,
            5,
            Stroke::new(1.0, mix(pal.foreground, pal.background, 0.28)),
            egui::StrokeKind::Inside,
        );
    }
    let color = if r.hovered() {
        pal.foreground
    } else {
        mix(pal.foreground, pal.background, 0.45)
    };
    ui.painter().text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        text,
        egui::TextStyle::Body.resolve(ui.style()),
        color,
    );
    r
}

/// `SettingLine`: a 120 px label and its controls, given the label's id to name themselves by.
fn setting_line(ui: &mut Ui, label: &str, add: impl FnOnce(&mut Ui, Id)) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 10.0;
        let (rect, r) = ui.allocate_exact_size(vec2(120.0, 20.0), Sense::hover());
        r.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Label, true, label));
        ui.painter().text(
            egui::pos2(rect.left(), rect.center().y),
            egui::Align2::LEFT_CENTER,
            label,
            egui::TextStyle::Body.resolve(ui.style()),
            palette().foreground,
        );
        add(ui, r.id);
    });
}

/// A drawer's box (`border-radius: 7px`, the foreground at 16 %).
fn drawer(ui: &mut Ui, add: impl FnOnce(&mut Ui)) {
    kit::bordered(ui, faded(0.84), 7, 10, |ui| {
        ui.spacing_mut().item_spacing.y = 4.0;
        add(ui);
    });
}

fn strings(m: &ModelRc<SharedString>) -> Vec<String> {
    m.rows().clone()
}

// ---------------------------------------------------------------------------------------------------------------
// The dialog

pub fn draw(ctx: &egui::Context, w: &MainWindow, q: &mut Pending) {
    let v: RouteEditorView = w.state.props.borrow().route_editor_view.clone();
    let row_h = w
        .global::<RouteEditorMetrics>()
        .inner
        .props
        .borrow()
        .row_height;
    let session = kit::session(ctx, "route_editor");
    let sid = Id::unique(("route_editor", session));
    let mut st: State = ctx.data(|d| d.get_temp(sid)).unwrap_or(State {
        endpoint_pick: -1,
        session,
        ..Default::default()
    });
    let screen = ctx.content_rect();
    kit::Overlay::new("route_editor", 1000.0, Height::Full)
        .margin(30.0)
        .spacing(kit::BOX_SPACING)
        .show(ctx, |ui| {
            let (_, footer) = kit::with_footer(
                ui,
                |ui| kit::right_buttons(ui, &[&tr("Cancel"), &tr("Save")], 1),
                |ui| {
                    kit::title(ui, &v.title);
                    for h in v.header.rows().iter() {
                        header(ui, q, &v, h);
                    }
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 2.0;
                        let mut tabs = vec![(tr("Rules"), 0)];
                        if v.endpoints_tab {
                            tabs.push((tr("Endpoints"), 1));
                        }
                        tabs.push((tr("DNS"), 2));
                        for (label, t) in tabs {
                            if kit::button(ui, &label, v.tab == t, true).clicked() {
                                redit(q, format!("tab:{t}"));
                            }
                        }
                    });
                    // The status line sits above the buttons.
                    let status_h = if v.status.is_empty() { 0.0 } else { 22.0 };
                    let body_h = (ui.available_height() - status_h).max(100.0);
                    ui.allocate_ui_with_layout(
                        vec2(ui.available_width(), body_h),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| {
                            ui.set_min_height(body_h);
                            match v.tab {
                                0 => rules_tab(ui, w, q, &v, &mut st, row_h),
                                1 => endpoints_tab(ui, q, &v, &mut st),
                                _ => {
                                    for d in v.dns.rows().iter() {
                                        dns_tab(ui, q, &v, d);
                                    }
                                }
                            }
                        },
                    );
                    if !v.status.is_empty() {
                        role_text(ui, &v.status, &v.status_role, 0.0, true);
                    }
                },
            );
            match footer {
                Some(1) => redit(q, "save"),
                Some(_) => redit(q, "cancel"),
                None => {}
            }
        });
    if v.picker_open {
        picker(ctx, q, &v, &mut st, screen);
    } else {
        st.picker_was_open = false;
    }
    if !v.ask_text.is_empty() {
        let (clicked, _) = kit::box_overlay(ctx, "re_ask", 520.0, Height::Bounded, |ui| {
            kit::title(ui, &v.ask_title);
            kit::text(ui, &v.ask_text, palette().foreground, 0.0);
            ui.horizontal(|ui| kit::right_buttons(ui, &[&v.ask_no, &v.ask_yes], 1))
                .inner
        });
        if let Some(i) = clicked {
            redit(q, format!("ask:{i}"));
        }
    }
    if !v.note_text.is_empty() {
        let (clicked, _) = kit::box_overlay(ctx, "re_note", 560.0, Height::Bounded, |ui| {
            kit::title(ui, &v.note_title);
            egui::ScrollArea::vertical()
                .max_height(ui.available_height() - 40.0)
                .show(ui, |ui| {
                    kit::text(ui, &v.note_text, palette().foreground, 0.0)
                });
            ui.horizontal(|ui| kit::right_buttons(ui, &[&tr("OK")], 0))
                .inner
        });
        if clicked.is_some() {
            redit(q, "note_close");
        }
    }
    // "Remote Routing Profile Preview".
    if !v.preview_text.is_empty() {
        let h = (screen.height() - 40.0).min(460.0);
        let (clicked, _) = kit::box_overlay(ctx, "re_preview", 560.0, Height::Max(h), |ui| {
            kit::with_footer(
                ui,
                |ui| kit::right_buttons(ui, &[&tr("Close")], -1),
                |ui| {
                    kit::title(ui, &tr("Remote Routing Profile Preview"));
                    ui.label(v.preview_title.as_str());
                    if !v.preview_warnings.is_empty() {
                        role_text(ui, &v.preview_warnings, "danger", 0.0, true);
                    }
                    read_only_text(
                        ui,
                        "re_preview_text",
                        &v.preview_title,
                        &v.preview_text,
                        ui.available_height(),
                    );
                },
            )
            .1
        });
        if clicked.is_some() {
            redit(q, "preview_close");
        }
    }
    ctx.data_mut(|d| d.insert_temp(sid, st));
}

/// A read-only text box `height` tall (`TextEdit { read-only: true; font-size: 12px }`), called `name`.
fn read_only_text(ui: &mut Ui, id: &str, name: &str, text: &str, height: f32) {
    let pal = palette();
    egui::Frame::new()
        .fill(pal.control_background)
        .stroke(Stroke::new(1.0, pal.border))
        .corner_radius(4)
        .inner_margin(4)
        .show(ui, |ui| {
            egui::ScrollArea::both()
                .id_salt(id)
                .max_height(height - 10.0)
                .min_scrolled_height(height - 10.0)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    let mut t = text;
                    ui.add(
                        egui::TextEdit::multiline(&mut t)
                            .font(egui::FontId::monospace(12.0))
                            .frame(egui::Frame::NONE)
                            .desired_width(f32::INFINITY),
                    )
                    .accessible_name(name);
                });
        });
}

/// The name and Final Exit, and a remote profile's source.
fn header(ui: &mut Ui, q: &mut Pending, v: &RouteEditorView, h: &crate::ReHeader) {
    ui.horizontal(|ui| {
        let label = ui.label(tr("Name")).id;
        let combo_w = 180.0;
        let name_w = ui.available_width() - combo_w - 90.0 - 12.0;
        let (typed, r) = kit::synced_edit(
            ui,
            Id::unique("re_profile_name"),
            &h.name,
            "",
            name_w,
            true,
            false,
        );
        r.labelled_by(label);
        if let Some(t) = typed {
            redit(q, format!("profile_name:{t}"));
        }
        ui.add_space(12.0);
        let label = ui.label(tr("Final Exit")).id;
        let opts = [
            tr("Proxy"),
            tr("Direct"),
            tr("Block"),
            tr("Proxy without exit"),
        ];
        if let Some(k) = kit::combo(
            ui,
            "re_default",
            label,
            &opts,
            v.default_index,
            combo_w,
            true,
        ) {
            redit(q, format!("default:{k}"));
        }
    });
    if !v.name_error.is_empty() {
        role_text(ui, &v.name_error, "danger", 0.0, true);
    }
    if !v.remote {
        return;
    }
    kit::bordered(ui, palette().border, 4, 8, |ui| {
        ui.label(
            RichText::new(tr("Remote profile"))
                .strong()
                .family(crate::ui::views::widgets::bold()),
        );
        ui.horizontal(|ui| {
            let label = ui.label(tr("URL")).id;
            let width = ui.available_width();
            let (typed, r) = kit::synced_edit(
                ui,
                Id::unique("re_url"),
                &h.url,
                &tr("https://... (throne://route link, base64, or JSON)"),
                width,
                true,
                false,
            );
            r.labelled_by(label);
            if let Some(t) = typed {
                redit(q, format!("url:{t}"));
            }
        });
        if !v.url_error.is_empty() {
            role_text(ui, &v.url_error, "danger", 0.0, true);
        }
        ui.horizontal(|ui| {
            let mut on = h.auto_update;
            let r = ui.checkbox(&mut on, tr("Auto update")).on_hover_text(tr(
                "Re-fetch this profile from the URL when subscriptions auto-update.",
            ));
            if r.changed() {
                redit(q, format!("auto_update:{}", bit(on)));
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let idle = v.fetching == 0;
                let fetch = if v.fetching == 2 {
                    tr("Fetching...")
                } else {
                    tr("Fetch now")
                };
                if ui
                    .add_enabled(idle, egui::Button::new(fetch))
                    .on_hover_text(tr(
                        "Fetch the URL and replace the current rules with the fetched ones.",
                    ))
                    .clicked()
                {
                    redit(q, "fetch:1");
                }
                let preview = if v.fetching == 1 {
                    tr("Fetching...")
                } else {
                    tr("Preview")
                };
                if ui
                    .add_enabled(idle, egui::Button::new(preview))
                    .on_hover_text(tr("Fetch the URL and preview the routing profile."))
                    .clicked()
                {
                    redit(q, "fetch:0");
                }
            });
        });
        role_text(
            ui,
            &tr(
                "Each update replaces the rules that came from the URL, so edits to them last until the next one. Rules added here are kept.",
            ),
            "muted",
            0.0,
            true,
        );
    });
}

// ---------------------------------------------------------------------------------------------------------------
// The Rules tab

fn rules_tab(
    ui: &mut Ui,
    w: &MainWindow,
    q: &mut Pending,
    v: &RouteEditorView,
    st: &mut State,
    row_h: f32,
) {
    let height = ui.available_height();
    let width = ui.available_width();
    let left_w = (width * 0.4).floor();
    ui.horizontal_top(|ui| {
        ui.spacing_mut().item_spacing.x = 12.0;
        ui.allocate_ui_with_layout(
            vec2(left_w, height),
            egui::Layout::top_down(egui::Align::Min),
            |ui| {
                ui.set_width(left_w);
                ui.set_height(height);
                rule_list(ui, q, v, st, row_h);
            },
        );
        ui.allocate_ui_with_layout(
            vec2(ui.available_width(), height),
            egui::Layout::top_down(egui::Align::Min),
            |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("re_pane")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width() - 12.0);
                        ui.add_space(2.0);
                        match v.pane {
                            1 => {
                                for p in v.rule.rows().iter() {
                                    rule_pane(ui, w, q, p, st.session);
                                }
                            }
                            2 => {
                                for p in v.quick.rows().iter() {
                                    quick_pane(ui, w, q, p, st);
                                }
                            }
                            3 => {
                                for p in v.endpoint.rows().iter() {
                                    endpoint_pane(ui, q, p);
                                }
                            }
                            _ => {
                                ui.vertical_centered(|ui| {
                                    role_text(
                                        ui,
                                        &tr("Select a rule to edit it."),
                                        "muted",
                                        0.0,
                                        true,
                                    );
                                });
                            }
                        }
                    });
            },
        );
    });
}

/// The rule rows with their toolbar, the "Everything else" row, the keys and the row menu.
fn rule_list(ui: &mut Ui, q: &mut Pending, v: &RouteEditorView, st: &mut State, row_h: f32) {
    let pal = palette();
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        if ui.button(tr("New rule")).clicked() {
            redit(q, "new_rule");
        }
        if ui
            .add_enabled(v.can_duplicate, egui::Button::new("⧉"))
            .clicked()
        {
            redit(q, "duplicate");
        }
        let del = ui.add_enabled(v.can_delete, egui::Button::new("🗑"));
        if kit::tip(del, &v.delete_tip).clicked() {
            redit(q, "delete");
        }
        // A new rule, or a problem shown on Save, clears the filter that would hide it.
        let width = ui.available_width();
        let (typed, _) = kit::synced_edit(
            ui,
            Id::unique("re_filter"),
            &v.filter,
            &tr("Filter rules"),
            width,
            true,
            false,
        );
        if let Some(t) = typed {
            redit(q, format!("filter:{t}"));
        }
    });
    let list_id = Id::unique("re_list");
    let focused = ui.memory(|m| m.has_focus(list_id));
    if focused {
        use egui::{Key, Modifiers};
        ui.memory_mut(|m| {
            m.set_focus_lock_filter(
                list_id,
                egui::EventFilter {
                    tab: false,
                    horizontal_arrows: true,
                    vertical_arrows: true,
                    escape: false,
                },
            )
        });
        ui.input_mut(|i| {
            if i.consume_key(Modifiers::NONE, Key::Delete) {
                redit(q, "delete");
            }
            if i.consume_key(Modifiers::NONE, Key::Space) {
                redit(q, "toggle_selected");
            }
            if i.consume_key(Modifiers::ALT, Key::ArrowUp) {
                redit(q, "move_selected:-1");
            }
            if i.consume_key(Modifiers::ALT, Key::ArrowDown) {
                redit(q, "move_selected:1");
            }
            if i.consume_key(Modifiers::NONE, Key::ArrowUp) {
                redit(q, "step:-1");
            }
            if i.consume_key(Modifiers::NONE, Key::ArrowDown) {
                redit(q, "step:1");
            }
        });
    }
    let frame_rect = Rect::from_min_size(ui.cursor().min, ui.available_size());
    ui.interact(frame_rect, list_id, Sense::focusable_noninteractive());
    let border = if focused {
        pal.accent_background
    } else {
        pal.border
    };
    ui.painter().rect_stroke(
        frame_rect,
        0,
        Stroke::new(1.0, border),
        egui::StrokeKind::Inside,
    );
    let inner = frame_rect.shrink(1.0);
    let mut ui = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(inner)
            .layout(egui::Layout::top_down(egui::Align::Min)),
    );
    ui.spacing_mut().item_spacing.y = 0.0;
    let rows: Vec<ReRow> = v.rows.rows().clone();
    let list_h = (inner.height() - row_h).max(row_h);
    egui::ScrollArea::vertical()
        .id_salt("re_rows")
        .max_height(list_h)
        .min_scrolled_height(list_h)
        .auto_shrink([false, false])
        .show_rows(&mut ui, row_h, rows.len(), |ui, range| {
            kit::a11y::list(ui, egui::accesskit::Role::List, &tr("Rules"));
            for i in range {
                rule_row(ui, q, v, st, &rows[i], row_h, list_id);
            }
        });
    // "Everything else": always last, never selected or moved.
    let (rect, r) = ui.allocate_exact_size(vec2(inner.width(), row_h), Sense::hover());
    kit::a11y::Item::list_item(kit::a11y::join([
        tr("Everything else").as_str(),
        &v.final_pill,
    ]))
    .apply(&r);
    ui.painter().rect_filled(rect, 0, faded(0.955));
    if v.drop_gap == rows.len() as i32 && !rows.is_empty() && !v.filtering {
        kit::drop_line(&ui, rect.left(), rect.right(), rect.top() + 1.0);
    }
    let mut child = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(Rect::from_min_max(
                egui::pos2(rect.left() + 52.0, rect.top()),
                egui::pos2(rect.right() - 10.0, rect.bottom()),
            ))
            .layout(egui::Layout::right_to_left(egui::Align::Center)),
    );
    pill(&mut child, &v.final_pill, &v.final_tone, 160.0);
    child.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
        ui.add(
            egui::Label::new(
                RichText::new(tr("Everything else"))
                    .strong()
                    .family(crate::ui::views::widgets::bold()),
            )
            .truncate(),
        );
    });
}

#[allow(clippy::too_many_arguments)]
fn rule_row(
    ui: &mut Ui,
    q: &mut Pending,
    v: &RouteEditorView,
    st: &mut State,
    r: &ReRow,
    row_h: f32,
    list_id: Id,
) {
    let pal = palette();
    let (rect, resp) =
        ui.allocate_exact_size(vec2(ui.available_width(), row_h), Sense::click_and_drag());
    let selected = r.row == v.selected;
    let title = format!("{}{}", r.title, r.suffix);
    let mut item = kit::a11y::Item::list_item(kit::a11y::join([&r.number, &title, &r.pill]))
        .selected(selected)
        .description(r.issue.as_str());
    if r.checkable {
        item = item.checked(r.checked);
    }
    item.apply(&resp);
    let bg = if selected {
        transparentize(pal.accent_background, 0.8)
    } else if resp.hovered() {
        faded(0.965)
    } else {
        Color32::TRANSPARENT
    };
    ui.painter().rect_filled(rect, 0, bg);
    let pointer = ui.input(|i| i.pointer.interact_pos());
    // Pressed: the check box (its first 30 px) toggles, elsewhere selects; then a drag may start.
    if resp.is_pointer_button_down_on() && ui.input(|i| i.pointer.primary_pressed()) {
        ui.memory_mut(|m| m.request_focus(list_id));
        let pos = pointer.unwrap_or(rect.min);
        st.press = Some((r.row, pos.y));
        st.dragging = false;
        if r.checkable && pos.x - rect.left() < 30.0 {
            redit(q, format!("toggle:{}", r.row));
        } else {
            redit(q, format!("select:{}", r.row));
        }
    }
    if resp.secondary_clicked() {
        ui.memory_mut(|m| m.request_focus(list_id));
        redit(q, format!("select:{}", r.row));
    }
    resp.context_menu(|ui| {
        if v.menu_duplicate {
            if ui.button(tr("Duplicate")).clicked() {
                redit(q, "duplicate");
            }
            ui.separator();
        }
        if ui
            .add_enabled(v.menu_top, egui::Button::new(tr("Move to top")))
            .clicked()
        {
            redit(q, "move_top");
        }
        if ui
            .add_enabled(v.menu_bottom, egui::Button::new(tr("Move to bottom")))
            .clicked()
        {
            redit(q, "move_bottom");
        }
        if !v.menu_toggle.is_empty() {
            ui.separator();
            if ui.button(v.menu_toggle.as_str()).clicked() {
                redit(q, "toggle_selected");
            }
        }
        ui.separator();
        if ui
            .add_enabled(
                v.menu_remove_enabled,
                egui::Button::new(v.menu_remove.as_str()),
            )
            .clicked()
        {
            redit(q, "delete");
        }
    });
    if let Some((row, y0)) = st.press
        && row == r.row
        && !v.filtering
    {
        let dy = pointer.map_or(0.0, |p| p.y - y0);
        if resp.dragged() && (st.dragging || dy.abs() > 8.0) {
            st.dragging = true;
            if resp.drag_delta().y != 0.0 {
                redit(q, format!("drag:{}:{}", r.row, dy.round() as i32));
            }
            ui.ctx().set_cursor_icon(egui::CursorIcon::Grabbing);
        }
        if resp.drag_stopped() {
            if st.dragging {
                redit(q, format!("drop:{}:{}", r.row, dy.round() as i32));
            }
            st.press = None;
            st.dragging = false;
        }
    }
    if v.drop_gap == r.row {
        kit::drop_line(ui, rect.left(), rect.right(), rect.top() + 1.0);
    }
    ui.painter().rect_filled(
        Rect::from_min_max(egui::pos2(rect.left(), rect.bottom() - 1.0), rect.max),
        0,
        faded(0.9),
    );
    // The check box or the endpoint mark, the number, the error dot, the title and the pill.
    let cy = rect.center().y;
    let mut x = rect.left() + 10.0;
    if r.checkable {
        let b = Rect::from_center_size(egui::pos2(x + 6.5, cy), vec2(13.0, 13.0));
        if r.checked {
            ui.painter().rect_filled(b, 3, pal.accent_background);
            ui.painter().text(
                b.center(),
                egui::Align2::CENTER_CENTER,
                "✓",
                egui::FontId::proportional(10.0),
                pal.accent_foreground,
            );
        } else {
            ui.painter().rect_stroke(
                b,
                3,
                Stroke::new(1.0, mix(pal.foreground, pal.background, 0.5)),
                egui::StrokeKind::Inside,
            );
        }
    }
    if r.endpoint {
        ui.painter().text(
            egui::pos2(x, cy),
            egui::Align2::LEFT_CENTER,
            "🔗",
            egui::FontId::proportional(11.0),
            route_role_color("muted"),
        );
    }
    x += 16.0 + 8.0;
    ui.painter().text(
        egui::pos2(x + 24.0, cy),
        egui::Align2::RIGHT_CENTER,
        &r.number,
        egui::FontId::proportional(12.0),
        route_role_color("muted"),
    );
    x += 24.0 + 8.0;
    if r.error {
        ui.painter().circle_filled(
            egui::pos2(x + 3.5, cy),
            3.5,
            Color32::from_rgb(0xc6, 0x28, 0x28),
        );
        x += 7.0 + 8.0;
    }
    let dim = |c: Color32| if r.dimmed { transparentize(c, 0.5) } else { c };
    // The pill at the right end.
    let mut pill_ui = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(Rect::from_min_max(
                egui::pos2(x, rect.top()),
                egui::pos2(rect.right() - 10.0, rect.bottom()),
            ))
            .layout(egui::Layout::right_to_left(egui::Align::Center)),
    );
    if r.dimmed {
        pill_ui.set_opacity(0.5);
    }
    let pill_w = pill(&mut pill_ui, &r.pill, &r.tone, 160.0).rect.width();
    let title_right = rect.right() - 10.0 - pill_w - 8.0;
    let mut title = RichText::new(&r.title).color(dim(route_role_color(if r.muted_title {
        "muted"
    } else {
        ""
    })));
    if r.italic {
        title = title.italics();
    }
    let mut job = egui::text::LayoutJob::default();
    title.append_to(
        &mut job,
        ui.style(),
        egui::FontSelection::Default,
        egui::Align::Center,
    );
    RichText::new(&r.suffix)
        .color(dim(route_role_color("muted")))
        .append_to(
            &mut job,
            ui.style(),
            egui::FontSelection::Default,
            egui::Align::Center,
        );
    job.wrap = egui::text::TextWrapping::truncate_at_width((title_right - x).max(10.0));
    let galley = ui.fonts_mut(|f| f.layout_job(job));
    ui.painter().galley(
        egui::pos2(x, cy - galley.size().y / 2.0),
        galley,
        pal.foreground,
    );
    if !r.issue.is_empty() {
        resp.on_hover_text(r.issue.as_str());
    }
}

/// `RuleEditorPane`: the selected rule's name, conditions, Then, action settings and drawers.
fn rule_pane(ui: &mut Ui, w: &MainWindow, q: &mut Pending, p: &ReRulePane, session: u64) {
    ui.spacing_mut().item_spacing.y = 10.0;
    let width = ui.available_width();
    let (typed, r) = kit::synced_edit(
        ui,
        Id::unique("re_rule_name"),
        &p.name,
        &tr("Rule name"),
        width,
        true,
        false,
    );
    r.accessible_name(tr("Rule name"));
    if let Some(t) = typed {
        redit(q, format!("name:{t}"));
    }
    // The condition tree: "AND" with Invert, then the conditions, then "+ Add condition".
    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = 4.0;
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 10.0;
            ui.label(
                RichText::new(tr("AND"))
                    .strong()
                    .family(crate::ui::views::widgets::bold())
                    .color(route_role_color("muted")),
            );
            let mut on = p.invert;
            if ui.checkbox(&mut on, tr("Invert")).changed() {
                redit(q, format!("invert:{}", bit(on)));
            }
        });
        for (li, leaf) in p.leaves.rows().iter().enumerate() {
            ui.horizontal_top(|ui| {
                ui.add_space(if leaf.indent { 36.0 } else { 18.0 });
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;
                    if leaf.kind == 1 {
                        ui.label(
                            RichText::new(tr("OR"))
                                .strong()
                                .family(crate::ui::views::widgets::bold())
                                .color(route_role_color("muted")),
                        );
                    } else {
                        condition(ui, w, q, session, li, leaf);
                        if !leaf.issues.is_empty() {
                            role_text(ui, &leaf.issues, &leaf.issues_role, 12.0, true);
                        }
                    }
                });
            });
        }
        ui.horizontal(|ui| {
            ui.add_space(18.0);
            let r = flat_button(ui, &tr("+ Add condition"), true);
            egui::Popup::menu(&r).show(|ui| {
                for m in p.add_menu.rows().iter() {
                    if ui
                        .add_enabled(m.enabled, egui::Button::new(m.title.as_str()))
                        .clicked()
                    {
                        redit(q, format!("add_condition:{}", m.value));
                    }
                }
            });
        });
    });
    // Then: the picker, the issues that belong to no setting, and the action's settings.
    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = 8.0;
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            ui.label(RichText::new("→").color(route_role_color("muted")));
            then_button(ui, q, p);
        });
        issues(ui, &p.then_issues);
        if p.show_extras {
            drawer(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 6.0;
                if p.show_reject {
                    setting_line(ui, &tr("Reject with"), |ui, label| {
                        let opts = strings(&p.method_options);
                        if let Some(k) =
                            kit::combo(ui, "re_method", label, &opts, p.method_index, 160.0, true)
                        {
                            redit(q, format!("method:{k}"));
                        }
                    });
                    let mut on = p.no_drop;
                    if ui.checkbox(&mut on, tr("Never switch to drop")).changed() {
                        redit(q, format!("no_drop:{}", bit(on)));
                    }
                    role_text(
                        ui,
                        &tr("Otherwise sing-box drops instead after 50 rejects in 30 s."),
                        "muted",
                        11.0,
                        true,
                    );
                    issues(ui, &p.reject_issues);
                }
                if p.show_sniff {
                    let mut on = p.sniff_override;
                    if ui
                        .checkbox(&mut on, tr("Use the sniffed domain as the destination"))
                        .changed()
                    {
                        redit(q, format!("sniff_override:{}", bit(on)));
                    }
                    issues(ui, &p.sniff_issues);
                }
                if p.show_resolve {
                    setting_line(ui, &tr("Strategy"), |ui, label| {
                        let opts = strings(&p.strategy_options);
                        if let Some(k) = kit::combo(
                            ui,
                            "re_strategy",
                            label,
                            &opts,
                            p.strategy_index,
                            160.0,
                            true,
                        ) {
                            redit(q, format!("strategy:{k}"));
                        }
                    });
                    issues(ui, &p.resolve_issues);
                }
            });
        }
    });
    // The drawers: Connection options and sing-box JSON.
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 14.0;
        let arrow = |open: bool| if open { "▾ " } else { "▸ " };
        if p.show_options_toggle
            && flat_button(
                ui,
                &format!("{}{}", arrow(p.options_open), tr("Connection options")),
                false,
            )
            .clicked()
        {
            redit(q, format!("options:{}", bit(!p.options_open)));
        }
        if flat_button(
            ui,
            &format!("{}{}", arrow(p.json_open), tr("sing-box JSON")),
            false,
        )
        .clicked()
        {
            redit(q, format!("json:{}", bit(!p.json_open)));
        }
    });
    if p.show_options_toggle && p.options_open {
        drawer(ui, |ui| {
            let text_line =
                |ui: &mut Ui, q: &mut Pending, label: &str, key: &str, value: &str, hint: &str| {
                    setting_line(ui, label, |ui, label| {
                        let width = ui.available_width();
                        let (typed, r) = kit::synced_edit(
                            ui,
                            Id::unique(("re_text", key)),
                            value,
                            hint,
                            width,
                            true,
                            false,
                        );
                        r.labelled_by(label);
                        if let Some(t) = typed {
                            redit(q, format!("text:{key}:{t}"));
                        }
                    });
                };
            let keep = tr("Keep the original");
            text_line(
                ui,
                q,
                &tr("Override address"),
                "override_address",
                &p.override_address,
                &keep,
            );
            issues(ui, &p.address_issues);
            text_line(
                ui,
                q,
                &tr("Override port"),
                "override_port",
                &p.override_port,
                &keep,
            );
            issues(ui, &p.port_issues);
            setting_line(ui, &tr("Fragment TLS"), |ui, label| {
                let opts = strings(&p.fragment_options);
                if let Some(k) = kit::combo(
                    ui,
                    "re_fragment",
                    label,
                    &opts,
                    p.fragment_index,
                    160.0,
                    true,
                ) {
                    redit(q, format!("fragment:{k}"));
                }
                if p.show_delay {
                    let (typed, r) = kit::synced_edit(
                        ui,
                        Id::unique("re_delay"),
                        &p.delay,
                        &tr("Fallback delay, such as 500ms"),
                        200.0,
                        true,
                        false,
                    );
                    r.accessible_name(tr("Fallback delay"));
                    if let Some(t) = typed {
                        redit(q, format!("text:tls_fragment_fallback_delay:{t}"));
                    }
                }
            });
            issues(ui, &p.fragment_issues);
            setting_line(ui, &tr("Spoof SNI"), |ui, label| {
                let width = (ui.available_width() - 150.0).max(80.0);
                let (typed, r) = kit::synced_edit(
                    ui,
                    Id::unique("re_spoof"),
                    &p.spoof,
                    &tr("Server name to send"),
                    width,
                    true,
                    false,
                );
                r.labelled_by(label);
                if let Some(t) = typed {
                    redit(q, format!("text:tls_spoof:{t}"));
                }
                let opts = strings(&p.spoof_methods);
                if let Some(k) = kit::combo(
                    ui,
                    "re_spoof_method",
                    &tr("Spoof method"),
                    &opts,
                    p.spoof_method_index,
                    130.0,
                    true,
                ) {
                    redit(q, format!("spoof_method:{k}"));
                }
            });
            issues(ui, &p.spoof_issues);
        });
    }
    if p.json_open {
        read_only_text(ui, "re_json", &tr("sing-box JSON"), &p.json, 220.0);
    }
}

/// The Then picker's button: the pill of the current choice and ▾.
fn then_button(ui: &mut Ui, q: &mut Pending, p: &ReRulePane) {
    let pal = palette();
    let base = ui.cursor().min;
    let bg = ui.painter().add(egui::Shape::Noop);
    let inner = ui
        .scope_builder(
            egui::UiBuilder::new()
                .max_rect(Rect::from_min_size(base, vec2(ui.available_width(), 30.0)))
                .layout(egui::Layout::left_to_right(egui::Align::Center)),
            |ui| {
                ui.add_space(6.0);
                ui.spacing_mut().item_spacing.x = 8.0;
                pill(ui, &p.then_label, &p.then_tone, 260.0);
                ui.label(RichText::new("▾").color(route_role_color("muted")));
                ui.add_space(0.0);
            },
        )
        .response;
    let rect = Rect::from_min_size(base, vec2(inner.rect.width() + 8.0, 30.0));
    let r = ui.interact(rect, Id::unique("re_then"), Sense::click());
    r.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, &p.then_label));
    let fill = if r.hovered() {
        mix(pal.foreground, pal.control_background, 0.06)
    } else {
        pal.control_background
    };
    ui.painter().set(
        bg,
        egui::epaint::RectShape::new(
            rect,
            4,
            fill,
            Stroke::new(1.0, pal.border),
            egui::StrokeKind::Inside,
        ),
    );
    let r = kit::tip(r, &p.then_tip);
    if r.clicked() {
        redit(q, "picker_open");
    }
}

/// A condition: its label, its values as chips in lines (the inline field among them while one is edited), and
/// its buttons.
fn condition(ui: &mut Ui, w: &MainWindow, q: &mut Pending, session: u64, li: usize, leaf: &ReLeaf) {
    let pal = palette();
    ui.horizontal_top(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        let (rect, _) = ui.allocate_exact_size(vec2(120.0, 24.0), Sense::hover());
        let galley = egui::WidgetText::from(RichText::new(&leaf.label).color(mix(
            pal.foreground,
            pal.background,
            0.3,
        )))
        .into_galley(
            ui,
            Some(egui::TextWrapMode::Wrap),
            120.0,
            egui::TextStyle::Body,
        );
        ui.painter().galley(
            egui::pos2(rect.left(), rect.top() + 3.0),
            galley,
            pal.foreground,
        );
        let menu_id = Id::unique(("re_select", li, leaf.attr.as_str()));
        let mut menu_anchor: Option<egui::Response> = None;
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 4.0;
            let lines = leaf.rows.rows().clone();
            for line in lines.iter() {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 4.0;
                    for chip in line.chips.rows().iter() {
                        if chip.editing {
                            inline_field(ui, w, q, session, leaf);
                        } else {
                            let (body, x) = chip_widget(ui, chip);
                            if x {
                                redit(q, format!("remove_value:{}:{}", leaf.attr, chip.index));
                            } else if body.clicked() {
                                if leaf.input == 1 {
                                    egui::Popup::toggle_id(ui.ctx(), menu_id);
                                } else if leaf.input == 0 {
                                    redit(q, format!("edit_value:{}:{}", leaf.attr, chip.index));
                                }
                            }
                            if leaf.input == 1 && menu_anchor.is_none() {
                                menu_anchor = Some(body);
                            }
                        }
                    }
                    if !line.last {
                        return;
                    }
                    if leaf.editing && leaf.edit_at < 0 {
                        inline_field(ui, w, q, session, leaf);
                    }
                    if !leaf.editing
                        && leaf.input == 0
                        && flat_button(ui, "+", false)
                            .accessible_name(tr("Add a value"))
                            .clicked()
                    {
                        redit(q, format!("add_value:{}", leaf.attr));
                    }
                    // "Pick a running program, or one that has used the network".
                    if matches!(
                        leaf.attr.as_str(),
                        "process_name" | "process_path" | "process_path_regex"
                    ) && flat_button(ui, &tr("Choose app"), false).clicked()
                    {
                        act(q, format!("pp:open:{}", leaf.attr));
                    }
                    if leaf.input == 1 && line.chips.is_empty() {
                        let r = flat_button(ui, "+", false).accessible_name(tr("Add a value"));
                        if r.clicked() {
                            egui::Popup::toggle_id(ui.ctx(), menu_id);
                        }
                        menu_anchor = Some(r);
                    }
                });
            }
        });
        // A select's menu, under its first chip.
        if let Some(anchor) = menu_anchor {
            egui::Popup::from_response(&anchor)
                .id(menu_id)
                .open_memory(None)
                .kind(egui::PopupKind::Menu)
                .layout(egui::Layout::top_down_justified(egui::Align::Min))
                .close_behavior(egui::PopupCloseBehavior::CloseOnClick)
                .show(|ui| {
                    for m in leaf.menu.rows().iter() {
                        let title = format!("{}{}", if m.checked { "✓ " } else { "" }, m.title);
                        if ui.button(title).clicked() {
                            redit(q, format!("select_value:{}:{}", leaf.attr, m.value));
                        }
                    }
                });
        }
    });
}

/// A value: the chip's body (a click edits it) and whether its × was clicked.
fn chip_widget(ui: &mut Ui, chip: &ReChip) -> (egui::Response, bool) {
    let pal = palette();
    let danger = route_role_color("danger");
    let warning = route_role_color("warning");
    let galley = egui::WidgetText::from(chip.text.as_str()).into_galley(
        ui,
        Some(egui::TextWrapMode::Truncate),
        260.0,
        egui::TextStyle::Body,
    );
    let size = vec2(8.0 + galley.size().x + 2.0 + 20.0 + 2.0, 24.0);
    let (rect, _) = ui.allocate_exact_size(size, Sense::hover());
    let (bg, border) = match chip.role.as_str() {
        "danger" => (transparentize(danger, 0.85), Some(danger)),
        "warning" => (transparentize(warning, 0.85), Some(warning)),
        _ => (faded(0.92), None),
    };
    ui.painter().rect_filled(rect, 4, bg);
    if let Some(b) = border {
        ui.painter()
            .rect_stroke(rect, 4, Stroke::new(1.0, b), egui::StrokeKind::Inside);
    }
    let x_rect = Rect::from_min_max(
        egui::pos2(rect.right() - 22.0, rect.top()),
        egui::pos2(rect.right() - 2.0, rect.bottom()),
    );
    let body_rect = Rect::from_min_max(rect.min, egui::pos2(x_rect.left(), rect.bottom()));
    let id = ui.scope_id().with(("chip", chip.index, chip.text.as_str()));
    let body = ui.interact(body_rect, id, Sense::click());
    body.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, &chip.text));
    let x = ui.interact(x_rect, id.with("x"), Sense::click());
    x.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, tr("Remove")));
    if body.hovered() || x.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    ui.painter().galley(
        egui::pos2(rect.left() + 8.0, rect.center().y - galley.size().y / 2.0),
        galley,
        pal.foreground,
    );
    let xc = if x.hovered() {
        pal.foreground
    } else {
        mix(pal.foreground, pal.background, 0.45)
    };
    ui.painter().text(
        x_rect.center(),
        egui::Align2::CENTER_CENTER,
        "×",
        egui::TextStyle::Body.resolve(ui.style()),
        xc,
    );
    let body = kit::tip(body, &chip.tip);
    let clicked_x = x.clicked();
    (body, clicked_x)
}

/// `InlineField`: a condition's value being typed. Enter adds its lines, Escape cancels, leaving it adds them too;
/// `rule_set`, `process_name` and `process_path` complete.
fn inline_field(ui: &mut Ui, w: &MainWindow, q: &mut Pending, session: u64, leaf: &ReLeaf) {
    let serial = leaf.edit_serial;
    let id = Id::unique(("re_inline", session, leaf.attr.as_str(), serial));
    let buf_id = id.with("text");
    let first = ui.ctx().data(|d| d.get_temp::<String>(buf_id)).is_none();
    let mut text: String = ui
        .ctx()
        .data(|d| d.get_temp(buf_id))
        .unwrap_or_else(|| leaf.edit_text.clone());
    if first {
        Completer::focus(ui.ctx(), id);
    }
    let source = match leaf.attr.as_str() {
        a @ ("rule_set" | "process_name" | "process_path") => a,
        _ => "",
    };
    let width = if leaf.wide { 300.0 } else { 190.0 };
    let list_was_open = Completer::is_open(ui.ctx(), id);
    let escape = ui.input(|i| i.key_pressed(egui::Key::Escape));
    let had_focus = ui.memory(|m| m.has_focus(id.with("field")));
    let out = Completer {
        id,
        name: leaf.label.as_str().into(),
        source,
        placeholder: &leaf.tip,
        debounce: 0.0,
        width,
    }
    .show(ui, w, q, &mut text);
    if leaf.edit_invalid
        && let Some(r) = out.rect
    {
        ui.painter().rect_stroke(
            r.expand(1.0),
            4,
            Stroke::new(1.0, Color32::from_rgb(0xc6, 0x28, 0x28)),
            egui::StrokeKind::Outside,
        );
    }
    if had_focus && escape && !list_was_open {
        redit(q, format!("cancel_inline:{serial}"));
    } else if let Some(t) = &out.accepted {
        redit(q, format!("commit:{serial}:{t}"));
    } else if out.lost_focus {
        redit(q, format!("blur:{serial}:{text}"));
    }
    ui.ctx().data_mut(|d| d.insert_temp(buf_id, text));
}

/// `QuickListPane`: a quick list's entries, with its add field.
fn quick_pane(ui: &mut Ui, w: &MainWindow, q: &mut Pending, p: &ReQuickPane, st: &mut State) {
    let pal = palette();
    ui.spacing_mut().item_spacing.y = 6.0;
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 8.0;
        ui.label(
            RichText::new(&p.title)
                .size(17.0)
                .strong()
                .family(crate::ui::views::widgets::bold()),
        );
        pill(ui, &p.pill, &p.tone, 200.0);
    });
    if !p.intro.is_empty() {
        role_text(ui, &p.intro, "muted", 0.0, true);
    }
    if p.off {
        role_text(
            ui,
            &tr("Off: kept in the profile but left out of the config."),
            "muted",
            0.0,
            true,
        );
    }
    if !p.rows_note.is_empty() {
        role_text(ui, &p.rows_note, "muted", 0.0, true);
    }
    let entries = p.entries.rows().clone();
    let list_h = (ui.available_height() - 80.0).max(220.0);
    egui::Frame::new()
        .stroke(Stroke::new(1.0, pal.border))
        .inner_margin(1)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.set_height(list_h);
            if entries.is_empty() {
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.add_space(8.0);
                    role_text(
                        ui,
                        &tr("No entries. An empty list is left out of the config."),
                        "muted",
                        0.0,
                        true,
                    );
                });
                return;
            }
            egui::ScrollArea::vertical()
                .id_salt("re_quick")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    kit::a11y::list(ui, egui::accesskit::Role::List, &p.title);
                    ui.spacing_mut().item_spacing.y = 0.0;
                    for (i, e) in entries.iter().enumerate() {
                        quick_entry(ui, q, p, i, e);
                    }
                });
        });
    // `EntryInput` with `completionModel`: Enter picks the highlighted completion, else adds.
    let id = Id::unique(("re_quick_add", st.session));
    let buf_id = id.with("text");
    let mut text: String = ui
        .ctx()
        .data(|d| d.get_temp(buf_id))
        .unwrap_or_else(|| p.add_rest.clone());
    if std::mem::take(&mut st.quick_reset) {
        text = p.add_rest.clone();
    }
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        let width = ui.available_width() - 50.0;
        let out = Completer {
            id,
            name: p.title.as_str().into(),
            source: "quick",
            placeholder: &tr("example.com, 10.0.0.0/8, app.exe or ruleset:name"),
            debounce: 0.0,
            width,
        }
        .show(ui, w, q, &mut text);
        let mut add = out.accepted.is_some();
        if ui.button(tr("Add")).clicked() {
            add = true;
        }
        if add {
            redit(q, format!("quick_add:{text}"));
            st.quick_reset = true;
        }
    });
    ui.ctx().data_mut(|d| d.insert_temp(buf_id, text));
    if !p.add_error.is_empty() {
        role_text(ui, &p.add_error, "danger", 0.0, true);
    }
}

fn quick_entry(ui: &mut Ui, q: &mut Pending, p: &ReQuickPane, i: usize, e: &crate::ReEntry) {
    let pal = palette();
    let h = if e.issue.is_empty() { 28.0 } else { 44.0 };
    let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), h), Sense::click());
    kit::a11y::Item::list_item(kit::a11y::join([&e.label, &e.value]))
        .selected(p.selected == i as i32)
        .description(e.issue.as_str())
        .apply(&resp);
    let issue_color = route_role_color(if e.error { "danger" } else { "warning" });
    let bg = if p.selected == i as i32 {
        pal.selection_background
    } else if !e.issue.is_empty() {
        transparentize(issue_color, 0.9)
    } else {
        Color32::TRANSPARENT
    };
    ui.painter().rect_filled(rect, 0, bg);
    if resp.clicked() {
        redit(q, format!("entry_select:{i}"));
    }
    if resp.double_clicked() {
        redit(q, format!("entry_edit:{i}"));
    }
    // The kind tag.
    let tag = Rect::from_min_size(
        egui::pos2(rect.left() + 6.0, rect.center().y - 9.0),
        vec2(64.0, 18.0),
    );
    ui.painter().rect_filled(tag, 3, faded(0.92));
    ui.painter().text(
        tag.center(),
        egui::Align2::CENTER_CENTER,
        &e.label,
        egui::FontId::proportional(11.0),
        mix(pal.foreground, pal.background, 0.45),
    );
    // ×.
    let x_rect = Rect::from_min_max(
        egui::pos2(rect.right() - 6.0 - 22.0, rect.top()),
        egui::pos2(rect.right() - 6.0, rect.bottom()),
    );
    let x = ui.interact(
        x_rect,
        ui.scope_id().with(("re_entry_x", i)),
        Sense::click(),
    );
    x.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, tr("Remove")));
    ui.painter().text(
        x_rect.center(),
        egui::Align2::CENTER_CENTER,
        "×",
        egui::TextStyle::Body.resolve(ui.style()),
        if x.hovered() {
            pal.foreground
        } else {
            mix(pal.foreground, pal.background, 0.45)
        },
    );
    if x.clicked() {
        redit(q, format!("entry_remove:{i}"));
    }
    let left = tag.right() + 6.0;
    let w = (x_rect.left() - 6.0 - left).max(10.0);
    let role = if e.issue.is_empty() {
        ""
    } else if e.error {
        "danger"
    } else {
        "warning"
    };
    let value = egui::WidgetText::from(RichText::new(&e.value).color(route_role_color(role)))
        .into_galley(
            ui,
            Some(egui::TextWrapMode::Truncate),
            w,
            egui::TextStyle::Body,
        );
    if e.issue.is_empty() {
        let y = rect.center().y - value.size().y / 2.0;
        ui.painter()
            .galley(egui::pos2(left, y), value, pal.foreground);
    } else {
        let issue = egui::WidgetText::from(
            RichText::new(&e.issue)
                .size(11.0)
                .color(route_role_color(role)),
        )
        .into_galley(
            ui,
            Some(egui::TextWrapMode::Truncate),
            w,
            egui::TextStyle::Body,
        );
        let total = value.size().y + issue.size().y;
        let y = rect.center().y - total / 2.0;
        let vh = value.size().y;
        ui.painter()
            .galley(egui::pos2(left, y), value, pal.foreground);
        ui.painter()
            .galley(egui::pos2(left, y + vh), issue, pal.foreground);
    }
}

/// `EndpointPane`: an endpoint rule's note; only movable here.
fn endpoint_pane(ui: &mut Ui, q: &mut Pending, p: &ReEndpointPane) {
    ui.spacing_mut().item_spacing.y = 6.0;
    ui.add(
        egui::Label::new(
            RichText::new(&p.title)
                .size(17.0)
                .strong()
                .family(crate::ui::views::widgets::bold()),
        )
        .wrap(),
    );
    if !p.subtitle.is_empty() {
        role_text(ui, &p.subtitle, "muted", 0.0, true);
    }
    role_text(
        ui,
        &tr(
            "The Endpoints tab adds and removes this rule. Here you can only move it, to choose which rules run before it.",
        ),
        "muted",
        0.0,
        true,
    );
    kit::text(ui, &p.text, palette().foreground, 0.0);
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 8.0;
        ui.label(tr("Then"));
        pill(ui, &p.pill, &p.tone, 260.0);
    });
    if ui.button(tr("Open the Endpoints tab")).clicked() {
        redit(q, "tab:1");
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The Endpoints and DNS tabs

fn endpoints_tab(ui: &mut Ui, q: &mut Pending, v: &RouteEditorView, st: &mut State) {
    let pal = palette();
    role_text(
        ui,
        &tr(
            "OpenVPN and OpenConnect profiles started together with this routing profile. Each one adds an endpoint rule to the list, which you can move but not edit.",
        ),
        "muted",
        0.0,
        true,
    );
    let candidates = strings(&v.endpoint_candidates);
    // The picker starts empty again when the profiles offered change.
    if candidates.len() != st.endpoint_count {
        st.endpoint_count = candidates.len();
        st.endpoint_pick = -1;
    }
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        let width = ui.available_width() - 60.0;
        let r = ui.add_enabled_ui(!candidates.is_empty(), |ui| {
            kit::combo(
                ui,
                "re_endpoint_pick",
                &tr("Choose a profile"),
                &candidates,
                st.endpoint_pick,
                width,
                !candidates.is_empty(),
            )
        });
        if let Some(k) = r.inner {
            st.endpoint_pick = k as i32;
        }
        // `endpointPicker`'s placeholder.
        if st.endpoint_pick < 0 {
            ui.painter().text(
                egui::pos2(r.response.rect.left() + 10.0, r.response.rect.center().y),
                egui::Align2::LEFT_CENTER,
                tr("Choose a profile"),
                egui::TextStyle::Body.resolve(ui.style()),
                faded(0.5),
            );
        }
        if ui
            .add_enabled(st.endpoint_pick >= 0, egui::Button::new(tr("Add")))
            .clicked()
        {
            redit(q, format!("endpoint_add:{}", st.endpoint_pick));
        }
    });
    egui::ScrollArea::vertical()
        .id_salt("re_endpoints")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            for ep in v.endpoint_rows.rows().iter() {
                kit::bordered(ui, pal.border, 4, 8, |ui| {
                    ui.horizontal(|ui| {
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.button(tr("Remove")).clicked() {
                                redit(q, format!("endpoint_remove:{}", ep.id));
                            }
                            if ep.offers_inner {
                                let mut on = ep.inner;
                                if ui
                                    .checkbox(&mut on, tr("Allow routing to inner hops"))
                                    .changed()
                                {
                                    redit(q, format!("endpoint_inner:{}:{}", ep.id, bit(on)));
                                }
                            }
                            ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
                                ui.spacing_mut().item_spacing.y = 2.0;
                                let role = if ep.missing { "danger" } else { "" };
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&ep.name)
                                            .strong()
                                            .family(crate::ui::views::widgets::bold())
                                            .color(route_role_color(role)),
                                    )
                                    .wrap(),
                                );
                                if !ep.subtitle.is_empty() {
                                    role_text(ui, &ep.subtitle, "muted", 0.0, false);
                                }
                            });
                        });
                    });
                });
            }
        });
}

/// The DNS tab (`RouteDnsEditor`).
fn dns_tab(ui: &mut Ui, q: &mut Pending, v: &RouteEditorView, d: &ReDns) {
    ui.spacing_mut().item_spacing.y = 8.0;
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 16.0;
        let mut global = !d.custom;
        if ui
            .checkbox(&mut global, tr("Use the global DNS settings"))
            .clicked()
        {
            redit(q, "dns_custom:0");
        }
        let mut custom = d.custom;
        if ui
            .checkbox(&mut custom, tr("Use custom DNS settings"))
            .clicked()
        {
            redit(q, "dns_custom:1");
        }
    });
    if v.dns_object_note {
        role_text(
            ui,
            &tr(
                "Routing Settings use a custom DNS object, so that object applies instead of the values below.",
            ),
            "muted",
            0.0,
            true,
        );
    }
    let on = d.custom;
    let field_w = ui.available_width() - 150.0;
    let placeholder = tr("DNS servers, e.g. tls://8.8.8.8, https://domain/path or localhost.");
    let flag =
        |ui: &mut Ui, q: &mut Pending, label: String, key: &str, value: bool, enabled: bool| {
            let mut v = value;
            if ui
                .add_enabled(enabled, egui::Checkbox::new(&mut v, label))
                .changed()
            {
                redit(q, format!("dns_flag:{key}:{}", bit(v)));
            }
        };
    egui::Grid::new("re_dns")
        .num_columns(2)
        .spacing([8.0, 8.0])
        .min_col_width(130.0)
        .show(ui, |ui| {
            for (label, key, value, error, v6, v6_key) in [
                (
                    tr("Remote DNS"),
                    "remote",
                    &d.remote,
                    &d.remote_error,
                    d.remote_v6,
                    "remote_v6",
                ),
                (
                    tr("Direct DNS"),
                    "direct",
                    &d.direct,
                    &d.direct_error,
                    d.direct_v6,
                    "direct_v6",
                ),
            ] {
                let label = ui.label(label).id;
                let (typed, r) = kit::synced_edit(
                    ui,
                    Id::unique(("re_dns", key)),
                    value,
                    &placeholder,
                    field_w,
                    on,
                    false,
                );
                r.labelled_by(label);
                if let Some(t) = typed {
                    redit(q, format!("dns_text:{key}:{t}"));
                }
                ui.end_row();
                ui.label("");
                ui.vertical(|ui| {
                    if !error.is_empty() {
                        role_text(ui, error, "danger", 0.0, true);
                    }
                    flag(ui, q, tr("Disable IPv6"), v6_key, v6, on);
                });
                ui.end_row();
            }
            let label = ui.label(tr("Default DNS server")).id;
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                let opts = ["remote".to_owned(), "direct".to_owned()];
                if let Some(k) =
                    kit::combo(ui, "re_dns_final", label, &opts, d.final_index, 120.0, on)
                {
                    redit(q, format!("dns_final:{k}"));
                }
                flag(ui, q, tr("Enable DNS routing"), "routing", d.routing, on);
            });
            ui.end_row();
            ui.label("");
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                flag(ui, q, tr("Enable FakeIP"), "fakeip", d.fakeip, on);
                flag(
                    ui,
                    q,
                    tr("Disable IPv6 for FakeIP"),
                    "fakeip_v6",
                    d.fakeip_v6,
                    on && d.fakeip,
                );
            });
            ui.end_row();
        });
    role_text(
        ui,
        &tr(
            "The resolver for DNS server names, the hosts file, predefined answers and the advanced DNS settings always come from Routing Settings > DNS.",
        ),
        "muted",
        0.0,
        true,
    );
}

// ---------------------------------------------------------------------------------------------------------------
// The Then picker

/// `ThenPickerPopup`: a search field over sections of options; a click outside closes it.
fn picker(ctx: &egui::Context, q: &mut Pending, v: &RouteEditorView, st: &mut State, screen: Rect) {
    let pal = palette();
    if !st.picker_was_open {
        st.picker_was_open = true;
        st.picker_search.clear();
        st.picker_focus = true;
    }
    let rows = v.picker.rows().clone();
    let w = (screen.width() - 40.0).min(380.0);
    let frame = egui::Frame::new()
        .fill(pal.background)
        .stroke(Stroke::new(1.0, pal.border))
        .corner_radius(6)
        .inner_margin(6);
    let search_id = Id::unique("re_picker_search");
    if ctx.memory(|m| m.has_focus(search_id)) {
        use egui::{Key, Modifiers};
        ctx.input_mut(|i| {
            for (k, n) in [
                (Key::ArrowUp, -1),
                (Key::ArrowDown, 1),
                (Key::PageUp, -5),
                (Key::PageDown, 5),
            ] {
                if i.consume_key(Modifiers::NONE, k) {
                    redit(q, format!("picker_move:{n}"));
                    st.picker_scroll = true;
                }
            }
            if i.consume_key(Modifiers::NONE, Key::Escape) {
                redit(q, "picker_close");
            }
        });
    }
    let r = egui::Modal::new(Id::unique("re_picker"))
        .backdrop_color(Color32::from_black_alpha(64))
        .frame(frame)
        .show(ctx, |ui| {
            ui.set_width(w - 12.0);
            ui.spacing_mut().item_spacing.y = 4.0;
            let r = ui.add(
                egui::TextEdit::singleline(&mut st.picker_search)
                    .id(search_id)
                    .hint_text(tr("Search profiles"))
                    .desired_width(f32::INFINITY)
                    .return_key(None::<egui::KeyboardShortcut>),
            );
            if std::mem::take(&mut st.picker_focus) {
                r.request_focus();
            }
            if r.changed() {
                redit(q, format!("picker_search:{}", st.picker_search));
            }
            if r.has_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                redit(q, format!("picker_pick:{}", v.picker_current));
            }
            let max_h = (screen.height() - 80.0 - 40.0).min(420.0);
            let scroll = std::mem::take(&mut st.picker_scroll);
            egui::ScrollArea::vertical()
                .id_salt("re_picker_rows")
                .max_height(max_h)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    kit::a11y::list(ui, egui::accesskit::Role::ListBox, &tr("Then"));
                    ui.spacing_mut().item_spacing.y = 0.0;
                    for (i, p) in rows.iter().enumerate() {
                        let option = p.kind == 1;
                        let h = if option { 28.0 } else { 24.0 };
                        let (rect, resp) = ui.allocate_exact_size(
                            vec2(ui.available_width(), h),
                            if option {
                                Sense::click()
                            } else {
                                Sense::hover()
                            },
                        );
                        let current = option && i as i32 == v.picker_current;
                        if option {
                            kit::a11y::Item::option(p.label.as_str())
                                .selected(current)
                                .checked(p.current)
                                .apply(&resp);
                        } else {
                            kit::a11y::Item::new(egui::accesskit::Role::Heading, p.label.as_str())
                                .apply(&resp);
                        }
                        if current {
                            ui.painter().rect_filled(
                                rect,
                                5,
                                transparentize(pal.accent_background, 0.84),
                            );
                            if scroll {
                                resp.scroll_to_me(None);
                            }
                        } else if option && resp.hovered() {
                            ui.painter().rect_filled(rect, 5, faded(0.95));
                        }
                        let (size, role) = if option { (13.0, "") } else { (11.0, "muted") };
                        let mut text = RichText::new(&p.label)
                            .size(size)
                            .color(route_role_color(role));
                        if p.kind == 0 {
                            text = text.strong().family(crate::ui::views::widgets::bold());
                        }
                        let galley = egui::WidgetText::from(text).into_galley(
                            ui,
                            Some(egui::TextWrapMode::Truncate),
                            rect.width() - 36.0,
                            egui::TextStyle::Body,
                        );
                        let y = if p.kind == 0 {
                            rect.bottom() - galley.size().y - 2.0
                        } else {
                            rect.center().y - galley.size().y / 2.0
                        };
                        ui.painter().galley(
                            egui::pos2(rect.left() + 8.0, y),
                            galley,
                            pal.foreground,
                        );
                        if p.current {
                            ui.painter().text(
                                egui::pos2(rect.right() - 8.0, rect.center().y),
                                egui::Align2::RIGHT_CENTER,
                                "✓",
                                egui::TextStyle::Body.resolve(ui.style()),
                                pal.accent_background,
                            );
                        }
                        if resp.clicked() {
                            redit(q, format!("picker_pick:{i}"));
                        }
                    }
                });
        });
    if r.backdrop_response.clicked() {
        redit(q, "picker_close");
    }
}
