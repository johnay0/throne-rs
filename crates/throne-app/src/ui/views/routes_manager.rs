//! The Routing Profiles list (ui/routes_manager.slint, `DialogManageRoutes`): each profile with its kind; Use,
//! Edit, Clone, Export, Update (remote profiles) and Delete; New, Import and Update all; the IP Lists box. A row is
//! dragged to a new place, a double click edits it, and with a row selected Delete removes it, Ctrl+C exports it
//! and Ctrl+V imports.

use egui::{Id, RichText, Sense, Stroke, vec2};

use super::Pending;
use super::kit::{self, Height, transparentize};
use super::widgets::{palette, tr};
use crate::RouteRow;
use crate::ui::core::*;

const ROW_HEIGHT: f32 = 44.0;
const SPACING: f32 = 4.0;

#[derive(Clone, Default)]
struct DragState {
    from: Option<usize>,
    gap: i32,
}

fn clicked(q: &mut Pending, what: &str, id: i32) {
    let what = what.to_owned();
    q.push(move |w| w.invoke_routes_clicked(what, id));
}

pub fn draw(ctx: &egui::Context, w: &MainWindow, q: &mut Pending) {
    let (routes, update_text, mut selected) = {
        let p = w.state.props.borrow();
        (
            p.route_rows.rows().clone(),
            p.routes_update_text.clone(),
            p.routes_selected,
        )
    };
    let keys_id = Id::unique("routes_keys");
    let drag_id = Id::unique("routes_drag");
    let mut drag: DragState = ctx.data(|d| d.get_temp(drag_id)).unwrap_or(DragState {
        from: None,
        gap: -1,
    });
    let mut close = false;
    let update_tip = tr("Update the selected remote routing profile, or all of them");
    let update_label = |all: bool| {
        if !update_text.is_empty() {
            update_text.clone()
        } else if all {
            tr("Update all")
        } else {
            tr("Update")
        }
    };
    let (_, closing) = kit::box_overlay(ctx, "routes_manager", 760.0, Height::Full, |ui| {
        let (_, footer) = kit::with_footer(
            ui,
            |ui| {
                let mut what = None;
                ui.menu_button(tr("New"), |ui| {
                    if ui.button(tr("Structured profile")).clicked() {
                        what = Some("new");
                    }
                    if ui.button(tr("Raw profile")).clicked() {
                        what = Some("new_raw");
                    }
                    if ui.button(tr("Remote profile")).clicked() {
                        what = Some("new_remote");
                    }
                });
                if ui.button(tr("Import")).clicked() {
                    what = Some("import");
                }
                if ui
                    .button(update_label(true))
                    .on_hover_text(&update_tip)
                    .clicked()
                {
                    what = Some("update_all");
                }
                if kit::right_buttons(ui, &[&tr("Close")], 0).is_some() {
                    what = Some("close");
                }
                what
            },
            |ui| {
                kit::title(ui, &tr("Routing Profiles"));
                // The IP Lists box sits under the list.
                let ip_box_h = 70.0;
                let list_h = (ui.available_height() - ip_box_h - 30.0).max(60.0);
                ui.interact(
                    egui::Rect::from_min_size(ui.cursor().min, vec2(ui.available_width(), list_h)),
                    keys_id,
                    Sense::focusable_noninteractive(),
                );
                egui::ScrollArea::vertical()
                    .id_salt("routes_list")
                    .max_height(list_h)
                    .min_scrolled_height(list_h)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        kit::a11y::list(ui, egui::accesskit::Role::List, &tr("Routing Profiles"));
                        ui.add_space(SPACING);
                        let top = ui.cursor().top();
                        let left = ui.max_rect().left();
                        let right = ui.max_rect().right() - 8.0;
                        for (idx, r) in routes.iter().enumerate() {
                            route_row(
                                ui,
                                q,
                                idx,
                                r,
                                &mut selected,
                                &mut drag,
                                routes.len(),
                                top,
                                keys_id,
                                &update_label(false),
                                &update_tip,
                            );
                            if drag.gap == idx as i32 {
                                kit::drop_line(
                                    ui,
                                    left,
                                    right,
                                    top + idx as f32 * (ROW_HEIGHT + SPACING) - SPACING / 2.0 - 1.0,
                                );
                            }
                        }
                        if drag.gap >= 0 && drag.gap as usize == routes.len() && !routes.is_empty()
                        {
                            kit::drop_line(
                                ui,
                                left,
                                right,
                                top + routes.len() as f32 * (ROW_HEIGHT + SPACING) - SPACING / 2.0,
                            );
                        }
                    });
                ui.add_space(4.0);
                kit::group_box(ui, &tr("IP Lists"), |ui| {
                    ui.horizontal(|ui| {
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.button(tr("Manage IP lists")).clicked() {
                                q.action("ipl_open");
                            }
                            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                                kit::text(
                                    ui,
                                    &tr("Address and resolver lists that profiles, groups and DNS tunnels use."),
                                    kit::muted(),
                                    0.0,
                                );
                            });
                        });
                    });
                });
            },
        );
        match footer {
            Some("close") => close = true,
            Some(what) => clicked(q, what, -1),
            None => {}
        }
        // Delete, Ctrl+C and Ctrl+V while the list has the focus.
        if ui.memory(|m| m.has_focus(keys_id)) {
            let sel = usize::try_from(selected).ok().and_then(|s| routes.get(s));
            let clip = kit::clipboard_keys(ui);
            if clip.contains(&'v')
                || ui.input(|i| i.modifiers.command && i.key_pressed(egui::Key::V))
            {
                clicked(q, "import", -1);
            } else if let Some(r) = sel {
                if ui.input(|i| i.key_pressed(egui::Key::Delete)) {
                    clicked(q, "delete", r.id);
                } else if clip.contains(&'c')
                    || ui.input(|i| i.modifiers.command && i.key_pressed(egui::Key::C))
                {
                    clicked(q, "export", r.id);
                }
            }
        }
    });
    ctx.data_mut(|d| d.insert_temp(drag_id, drag));
    let mut p = w.state.props.borrow_mut();
    p.routes_selected = selected;
    if close || closing.escape {
        p.routes_open = false;
    }
}

#[allow(clippy::too_many_arguments)]
fn route_row(
    ui: &mut egui::Ui,
    q: &mut Pending,
    idx: usize,
    r: &RouteRow,
    selected: &mut i32,
    drag: &mut DragState,
    count: usize,
    top: f32,
    keys_id: Id,
    update_label: &str,
    update_tip: &str,
) {
    let p = palette();
    let (rect, resp) = ui.allocate_exact_size(
        vec2(ui.available_width(), ROW_HEIGHT),
        Sense::click_and_drag(),
    );
    let name = if r.owner.is_empty() {
        r.name.clone()
    } else {
        tr("{} (updated by subscription \"{}\")")
            .replacen("{}", &r.name, 1)
            .replacen("{}", &r.owner, 1)
    };
    // In use (the ✓) reads as checked.
    kit::a11y::Item::list_item(kit::a11y::join([&name, &r.kind]))
        .selected(idx as i32 == *selected)
        .checked(r.active)
        .apply(&resp);
    let border = if idx as i32 == *selected {
        p.accent_background
    } else {
        p.border
    };
    ui.painter()
        .rect_stroke(rect, 4, Stroke::new(1.0, border), egui::StrokeKind::Inside);
    let resp = kit::tip(resp, &r.tip);
    if resp.is_pointer_button_down_on() && ui.input(|i| i.pointer.primary_pressed()) {
        *selected = idx as i32;
        ui.memory_mut(|m| m.request_focus(keys_id));
    }
    if resp.double_clicked() {
        clicked(q, "edit", r.id);
    }
    if count > 1 {
        if resp.drag_started() {
            drag.from = Some(idx);
        }
        if resp.dragged() && drag.from == Some(idx) {
            if let Some(pos) = resp.interact_pointer_pos() {
                let gap = ((pos.y - top) / (ROW_HEIGHT + SPACING) + 0.5).floor() as i32;
                drag.gap = gap.clamp(0, count as i32);
            }
            ui.ctx().set_cursor_icon(egui::CursorIcon::Grabbing);
        }
        if resp.drag_stopped() && drag.from == Some(idx) {
            if drag.gap >= 0 {
                clicked(q, &format!("move:{}", drag.gap), idx as i32);
            }
            drag.from = None;
            drag.gap = -1;
        }
    }
    let mut child = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(rect.shrink2(vec2(8.0, 4.0)))
            .layout(egui::Layout::right_to_left(egui::Align::Center))
            .accessibility_parent(resp.id),
    );
    child.spacing_mut().item_spacing.x = 6.0;
    if child.button(tr("Delete")).clicked() {
        clicked(q, "delete", r.id);
    }
    if r.kind == "Remote"
        && child
            .button(update_label)
            .on_hover_text(update_tip)
            .clicked()
    {
        clicked(q, "update", r.id);
    }
    if child.button(tr("Export")).clicked() {
        clicked(q, "export", r.id);
    }
    if child.button(tr("Clone")).clicked() {
        clicked(q, "clone", r.id);
    }
    if child.button(tr("Edit")).clicked() {
        clicked(q, "edit", r.id);
    }
    if child
        .add_enabled(!r.active, egui::Button::new(tr("Use")))
        .clicked()
    {
        clicked(q, "use", r.id);
    }
    child.label(RichText::new(&r.kind).color(transparentize(p.foreground, 0.4)));
    let name = format!("{}{name}", if r.active { "✓ " } else { "" });
    child.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
        ui.add(
            egui::Label::new(
                RichText::new(name)
                    .strong()
                    .family(crate::ui::views::widgets::bold()),
            )
            .truncate()
            .selectable(false),
        );
    });
}
