//! IpListsDialog (ui/ip_lists.slint): IP Lists (`DialogIpLists`, `IpListItem`), every visible list with its
//! count, source, updates and last error; Refresh now, Edit (View for a scan's list) and Delete on the hovered
//! or selected row; a double click edits; a row dragged lands where `ipl_drag`/`ipl_drop` put it (the rows keep
//! the fixed heights the controller maps the offset with). New, Import (from text, file or URL, or the default
//! lists), Duplicate, Export and Close below; Ctrl+V makes a list from the clipboard's text.

use egui::{Align, RichText, Sense, vec2};

use super::Pending;
use super::kit::{
    DANGER, Height, body, button, faded, footer, framed, opened, overlay, set_state, state, title,
};
use super::widgets::{palette, tr};
use crate::ui::core::*;

/// What the list remembers between frames: the selection it last scrolled to, and the row being dragged.
#[derive(Clone, Default)]
struct View {
    scrolled_to: Option<i32>,
    dragging: Option<usize>,
    last_dy: f32,
}

pub fn draw(ctx: &egui::Context, w: &MainWindow, q: &mut Pending) {
    if opened(ctx, "ip-lists") {
        set_state(ctx, "ip-lists", View::default());
    }
    let mut st: View = state(ctx, "ip-lists");
    let mut p = w.state.props.borrow_mut();
    let rows: Vec<crate::IpListRow> = p.ipl_rows.rows().clone();
    let importing = p.ipl_importing;
    let drop_row = p.ipl_drop_row;
    let on_top = !p.ipe_open && p.sgp_kind.is_empty();
    let mut actions: Vec<String> = Vec::new();
    // `QKeySequence::Paste`: a new list from the clipboard's text.
    if on_top && ctx.memory(|m| m.focused().is_none()) {
        let pasted = ctx.input(|i| {
            i.events.iter().any(|e| {
                matches!(e, egui::Event::Paste(_))
                    || matches!(e, egui::Event::Key { key: egui::Key::V, pressed: true, modifiers, .. } if modifiers.command)
            })
        });
        if pasted {
            actions.push("ipl_from_text".into());
        }
    }
    let (clicked, close) = overlay(ctx, "ip-lists", 620.0, Height::Max(440.0), |ui| {
        let clicked = footer(ui, "ip-lists", |ui| {
            let mut clicked = None;
            ui.horizontal(|ui| {
                if ui.button(tr("New")).clicked() {
                    clicked = Some("ipl_new");
                }
                let text = if importing {
                    tr("Importing…")
                } else {
                    tr("Import")
                };
                let b = button(ui, &text, false, !importing);
                egui::Popup::menu(&b).show(|ui| {
                    for (t, a) in [
                        (tr("From text"), "ipl_from_text"),
                        (tr("From file"), "ipl_from_file"),
                        (tr("From URL"), "ipl_from_url"),
                    ] {
                        if ui.button(t).clicked() {
                            clicked = Some(a);
                        }
                    }
                    ui.separator();
                    if ui.button(tr("Add default lists")).clicked() {
                        clicked = Some("ipl_add_defaults");
                    }
                });
                let any = p.ipl_current >= 0;
                if button(ui, &tr("Duplicate"), false, any).clicked() {
                    clicked = Some("ipl_duplicate");
                }
                if button(ui, &tr("Export"), false, any).clicked() {
                    clicked = Some("ipl_export");
                }
                ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                    if ui.button(tr("Close")).clicked() {
                        clicked = Some("ipl_close");
                    }
                });
            });
            clicked
        });
        body(ui, |ui| {
            title(ui, &tr("IP Lists"));
            let size = ui.available_size();
            framed(ui, size, None, |ui| {
                let mut area = egui::ScrollArea::vertical()
                    .id_salt("ipl-rows")
                    .auto_shrink([false, false]);
                // `scrollToItem`: the selected row into view when the selection changes.
                if st.scrolled_to != Some(p.ipl_current) {
                    st.scrolled_to = Some(p.ipl_current);
                    if let Some(r) = usize::try_from(p.ipl_current)
                        .ok()
                        .and_then(|i| rows.get(i))
                    {
                        let h = if r.error.is_empty() { 46.0 } else { 64.0 };
                        let view_h = ui.available_height();
                        let off = ui
                            .ctx()
                            .data(|d| d.get_temp::<f32>(egui::Id::unique("ipl-offset")))
                            .unwrap_or(0.0);
                        if r.top < off {
                            area = area.vertical_scroll_offset(r.top);
                        } else if r.top + h > off + view_h {
                            area = area.vertical_scroll_offset(r.top + h - view_h);
                        }
                    }
                }
                let out = area.show(ui, |ui| {
                    super::kit::a11y::list(ui, egui::accesskit::Role::List, &tr("IP Lists"));
                    ui.spacing_mut().item_spacing.y = 0.0;
                    for (idx, r) in rows.iter().enumerate() {
                        ui.push_id(("ipl-row", r.id), |ui| {
                            row(
                                ui,
                                idx,
                                r,
                                &mut p.ipl_current,
                                drop_row,
                                rows.len(),
                                &mut st,
                                &mut actions,
                            )
                        });
                    }
                });
                let off = out.state.clamped_offset().y;
                ui.ctx()
                    .data_mut(|d| d.insert_temp(egui::Id::unique("ipl-offset"), off));
            });
        });
        clicked
    });
    set_state(ctx, "ip-lists", st);
    if let Some(a) = clicked {
        actions.push(a.into());
    } else if close.escape {
        actions.push("ipl_close".into());
    }
    drop(p);
    for a in actions {
        q.action(a);
    }
}

#[allow(clippy::too_many_arguments)]
fn row(
    ui: &mut egui::Ui,
    idx: usize,
    r: &crate::IpListRow,
    current: &mut i32,
    drop_row: i32,
    count: usize,
    st: &mut View,
    actions: &mut Vec<String>,
) {
    let pal = palette();
    let h = if r.error.is_empty() { 46.0 } else { 64.0 };
    let (rect, resp) =
        ui.allocate_exact_size(vec2(ui.available_width(), h), Sense::click_and_drag());
    let selected = *current == idx as i32;
    let refreshing = if r.refreshing {
        tr("Refreshing…")
    } else {
        String::new()
    };
    super::kit::a11y::Item::list_item(super::kit::a11y::join([
        r.name.as_str(),
        &r.subtitle,
        &r.error,
        &refreshing,
    ]))
    .selected(selected)
    .description(r.tooltip.as_str())
    .apply(&resp);
    let row_id = resp.id;
    let bg = if selected {
        Some(pal.selection_background)
    } else if drop_row == idx as i32 {
        Some(pal.accent_background.gamma_multiply(0.3))
    } else if idx % 2 == 1 {
        Some(pal.alternate_background)
    } else {
        None
    };
    if let Some(bg) = bg {
        ui.painter().rect_filled(rect, 0.0, bg);
    }
    // Press selects; a drag past 8px moves the row (`ipl_drag`), letting go drops it (`ipl_drop`).
    if resp.is_pointer_button_down_on() && ui.input(|i| i.pointer.primary_pressed()) {
        *current = idx as i32;
    }
    let dy = ui
        .input(|i| i.pointer.press_origin().zip(i.pointer.latest_pos()))
        .map_or(0.0, |(o, l)| l.y - o.y);
    if resp.dragged() && count > 1 && (st.dragging == Some(idx) || dy.abs() > 8.0) {
        if st.dragging != Some(idx) || (dy - st.last_dy).abs() >= 1.0 {
            actions.push(format!("ipl_drag:{idx}:{}", dy.round()));
        }
        st.dragging = Some(idx);
        st.last_dy = dy;
    }
    if resp.drag_stopped() && st.dragging == Some(idx) {
        st.dragging = None;
        actions.push(format!("ipl_drop:{idx}:{}", st.last_dy.round()));
    }
    if resp.double_clicked() {
        actions.push(format!("ipl_edit:{}", r.id));
    }
    let hovered = ui.rect_contains_pointer(rect) && st.dragging.is_none();
    if !r.tooltip.is_empty() && !resp.is_pointer_button_down_on() {
        resp.on_hover_text(r.tooltip.as_str());
    }
    let fg = if selected {
        pal.selection_foreground
    } else {
        pal.foreground
    };
    let mut child = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(rect.shrink2(vec2(6.0, 4.0)))
            .layout(egui::Layout::right_to_left(Align::Center))
            .accessibility_parent(row_id),
    );
    let ui = &mut child;
    ui.spacing_mut().item_spacing.x = 4.0;
    if hovered || selected {
        if ui.button(tr("Delete")).clicked() {
            actions.push(format!("ipl_delete:{}", r.id));
        }
        let edit = if r.user { tr("Edit") } else { tr("View") };
        if ui.button(edit).clicked() {
            actions.push(format!("ipl_edit:{}", r.id));
        }
        if r.can_refresh && !r.refreshing && ui.button(tr("Refresh now")).clicked() {
            actions.push(format!("ipl_refresh:{}", r.id));
        }
    }
    if r.refreshing {
        ui.add(
            egui::Label::new(RichText::new(tr("Refreshing…")).color(faded(0.4))).selectable(false),
        );
    }
    ui.with_layout(egui::Layout::top_down(Align::Min), |ui| {
        ui.spacing_mut().item_spacing.y = 1.0;
        let lines = if r.error.is_empty() { 2.0 } else { 3.0 };
        let line_h = ui.text_style_height(&egui::TextStyle::Body);
        ui.add_space(((ui.available_height() - lines * line_h - (lines - 1.0)) / 2.0).max(0.0));
        ui.add(
            egui::Label::new(
                RichText::new(r.name.as_str())
                    .strong()
                    .family(crate::ui::views::widgets::bold())
                    .color(fg),
            )
            .truncate()
            .selectable(false),
        );
        ui.add(
            egui::Label::new(RichText::new(r.subtitle.as_str()).color(fg.gamma_multiply(0.6)))
                .truncate()
                .selectable(false),
        );
        if !r.error.is_empty() {
            ui.add(
                egui::Label::new(RichText::new(r.error.as_str()).color(DANGER))
                    .truncate()
                    .selectable(false),
            );
        }
    });
}
