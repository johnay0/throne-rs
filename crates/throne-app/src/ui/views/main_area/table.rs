//! The profiles table (ui/profiles_table.slint, `ProfilesTableView`): the header with its sort indicator, hand-sized
//! columns and context menu; rows selected with Ctrl and Shift clicks and keys, dragged into a new place, the
//! coloured Latency and Speed cells, the pinned rows' tint and divider, the Exit IP column's service strip with its
//! tool tips; the menu of the space below the rows. Everything goes to the window as `table:` actions.

use egui::accesskit::Role;
use egui::{Align, Color32, Id, PointerButton, Pos2, Rect, Sense, Stroke, Ui, Vec2, pos2, vec2};

use super::menus::{self, MenuState};
use super::{Focus, Keys};
use crate::ui::core::*;
use crate::ui::platform::Key;
use crate::ui::views::Pending;
use crate::ui::views::kit::{
    self, alpha, item, item_checked, item_enabled, item_label, menu_at, rgb, rgba,
};
use crate::ui::views::widgets::{palette, tr};

/// `TableTones`.
struct Tones {
    subtle_secondary: Color32,
    subtle_tertiary: Color32,
    text_secondary: Color32,
    divider: Color32,
    header_hover: Color32,
    header_pressed: Color32,
    info: Color32,
    success: Color32,
    muted: Color32,
    pinned: Color32,
}

fn tones(dark: bool) -> Tones {
    if dark {
        Tones {
            subtle_secondary: rgba(0xFFFFFF0F),
            subtle_tertiary: rgba(0xFFFFFF0A),
            text_secondary: rgba(0xFFFFFFC9),
            divider: rgba(0xFFFFFF14),
            header_hover: rgba(0xFFFFFF0A),
            header_pressed: rgba(0xFFFFFF14),
            info: rgb(0x4DA6FF),
            success: rgb(0x5DBB63),
            muted: rgb(0x9A9A9A),
            pinned: rgba(0x5DBB6324),
        }
    } else {
        Tones {
            subtle_secondary: rgba(0x0000000A),
            subtle_tertiary: rgba(0x00000005),
            text_secondary: rgba(0x00000099),
            divider: rgba(0x00000014),
            header_hover: rgba(0x00000005),
            header_pressed: rgba(0xF9F9F980),
            info: rgb(0x1F6FC5),
            success: rgb(0x2E7D32),
            muted: rgb(0x6E6E6E),
            pinned: rgba(0x2E7D3224),
        }
    }
}

/// The table's own state between frames (Slint's private properties).
#[derive(Default)]
pub struct TableLocal {
    press_row: Option<usize>,
    press_y: f32,
    dragging: bool,
    drop_row: usize,
    drop_below: bool,
    resizing: Option<(usize, f32)>,
    offset: Vec2,
    pending_offset: Option<f32>,
    menu_serial: i32,
    item_h: f32,
    view_h: f32,
    content_h: f32,
    /// Menus asked for, opened the next frame once the window has filled them: header, profile.
    defer_header: Option<Pos2>,
    defer_profile: Option<Pos2>,
}

fn flags(m: &egui::Modifiers) -> String {
    format!(
        "{}:{}",
        if m.command || m.ctrl { "1" } else { "0" },
        if m.shift { "1" } else { "0" }
    )
}

/// The columns' widths as Slint's layout gave them: fixed ones keep theirs, the others share what is left by
/// their stretch, never under their minimum.
fn widths(columns: &[TableColumn], avail: f32) -> Vec<f32> {
    let mins: Vec<f32> = columns
        .iter()
        .map(|c| if c.width >= 1.0 { c.width } else { c.min_width })
        .collect();
    let stretch: Vec<f32> = columns
        .iter()
        .map(|c| {
            if c.width >= 1.0 {
                0.0
            } else {
                c.horizontal_stretch
            }
        })
        .collect();
    let total: f32 = stretch.iter().sum();
    let extra = (avail - mins.iter().sum::<f32>()).max(0.0);
    mins.iter()
        .zip(&stretch)
        .map(|(m, s)| {
            if total > 0.0 {
                m + extra * s / total
            } else {
                *m
            }
        })
        .collect()
}

/// Scrolls `row` to the top (`scroll-to-top`), from the window's `scroll-profiles-to`.
pub fn scroll_to_top(l: &mut TableLocal, row: i32) {
    let max = (l.content_h - l.view_h).max(0.0);
    l.pending_offset = Some((row.max(0) as f32 * l.item_h).min(max));
}

pub fn draw(
    ui: &mut Ui,
    w: &MainWindow,
    q: &mut Pending,
    l: &mut TableLocal,
    keys: &mut Keys,
    focus: &mut Focus,
    menu: &MenuState,
) {
    let pal = palette();
    let t = tones(pal.dark);
    let ctx = ui.ctx().clone();
    let rect = ui.available_rect_before_wrap();
    ui.allocate_rect(rect, Sense::hover());
    let font = table_font(ui);
    let id = Id::unique("profiles-table");

    let (columns, rows_model, services_column, state, current_row) = {
        let p = w.state.props.borrow();
        (
            p.profile_columns.rows().clone(),
            p.profiles.clone(),
            p.profile_services_column,
            p.profile_table.clone(),
            p.current_profile,
        )
    };
    let rows = rows_model.rows();
    let n = rows.len();
    let row_h = (ctx.fonts_mut(|f| f.row_height(&font)) + 18.0)
        .max(34.0)
        .round();
    l.item_h = row_h;

    let header_h = 42.0;
    let col_w = widths(&columns, rect.width() - 6.0);
    let total_w = (col_w.iter().sum::<f32>() + 6.0).max(rect.width());

    // Menus opened by code (`menu-serial`) or by right clicks below.
    let mut open_header: Option<Pos2> = None;
    let mut open_space: Option<Pos2> = None;
    let open_profile: Option<Pos2> = l.defer_profile.take();
    open_header = open_header.or(l.defer_header.take());
    if state.menu_serial != l.menu_serial {
        if l.menu_serial != 0 || state.menu_serial != 0 {
            if state.menu_kind == 1 {
                open_space = Some(rect.min + vec2(40.0, 160.0));
            } else {
                open_header = Some(rect.min + vec2(40.0, 30.0));
            }
        }
        l.menu_serial = state.menu_serial;
    }

    // ---- The header.
    let header_rect = Rect::from_min_size(rect.min, vec2(rect.width(), header_h));
    let hp = ui
        .painter()
        .with_clip_rect(header_rect.intersect(ui.clip_rect()));
    hp.rect_filled(header_rect, 0.0, pal.background);
    let beside = ui.interact(header_rect, id.with("header-bg"), Sense::click());
    let mut x = header_rect.left() - l.offset.x;
    let mut header_cells = Vec::new();
    for (i, _) in columns.iter().enumerate() {
        let cell = Rect::from_min_size(pos2(x, header_rect.top()), vec2(col_w[i], header_h));
        header_cells.push(cell);
        x += col_w[i];
    }
    let mut column_widths_changed: Option<Vec<f32>> = None;
    for (i, c) in columns.iter().enumerate() {
        let cell = header_cells[i];
        let touch = Rect::from_min_max(cell.min, pos2(cell.right() - 5.0, cell.bottom()));
        let r = ui.interact(
            touch.intersect(header_rect),
            id.with(("hcell", i)),
            Sense::click(),
        );
        let sorted = i as i32 == state.sort_column;
        kit::a11y::column_header(&r, &c.title, sorted.then_some(!state.sort_descending));
        let bg = if r.is_pointer_button_down_on() {
            t.header_pressed
        } else if r.hovered() {
            t.header_hover
        } else {
            pal.background
        };
        hp.rect_filled(cell, 0.0, bg);
        let arrow_w = if sorted { 12.0 } else { 0.0 };
        let text_rect = Rect::from_min_max(
            pos2(cell.left() + 12.0, cell.top()),
            pos2(cell.right() - 12.0 - arrow_w, cell.bottom()),
        );
        let title_w = kit::text_width(ui, &c.title, &font).min(text_rect.width());
        kit::paint_elided(ui, text_rect, &c.title, &font, t.text_secondary, Align::Min);
        if sorted {
            let ax = text_rect.left() + title_w + 2.0;
            let ay = cell.center().y - 3.0;
            let pts = if state.sort_descending {
                vec![
                    pos2(ax + 1.0, ay + 5.0),
                    pos2(ax + 5.0, ay + 1.0),
                    pos2(ax + 9.0, ay + 5.0),
                ]
            } else {
                vec![
                    pos2(ax + 1.0, ay + 1.0),
                    pos2(ax + 5.0, ay + 5.0),
                    pos2(ax + 9.0, ay + 1.0),
                ]
            };
            hp.add(egui::Shape::line(pts, Stroke::new(1.2, t.text_secondary)));
        }
        if r.clicked() {
            q.push(move |w| w.invoke_sort_column(i as i32));
        }
        if r.secondary_clicked() {
            q.action(format!("table:header_menu:{i}"));
            l.defer_header = ctx.pointer_interact_pos();
        }
        // The resize handle on the right edge.
        let handle = Rect::from_min_max(
            pos2(cell.right() - 5.0, cell.top()),
            pos2(cell.right() + 5.0, cell.bottom()),
        );
        let hr = ui
            .interact(
                handle.intersect(header_rect),
                id.with(("resize", i)),
                Sense::drag(),
            )
            .on_hover_cursor(egui::CursorIcon::ResizeHorizontal);
        if hr.hovered() || hr.dragged() {
            hp.vline(
                cell.right() - 1.0,
                cell.y_range(),
                Stroke::new(1.0, t.header_pressed),
            );
        }
        if hr.drag_started() {
            // Every column takes the width it shows (`freeze-serial`).
            l.resizing = Some((i, col_w[i]));
            column_widths_changed = Some(
                columns
                    .iter()
                    .enumerate()
                    .map(|(k, c)| if c.width < 1.0 { col_w[k] } else { c.width })
                    .collect(),
            );
        }
        if hr.dragged()
            && let Some((col, start)) = l.resizing
            && col == i
        {
            let delta = hr.total_drag_delta().map_or(0.0, |d| d.x);
            let mut ws: Vec<f32> = column_widths_changed
                .take()
                .unwrap_or_else(|| columns.iter().map(|c| c.width).collect());
            ws[i] = (start + delta).max(16.0);
            column_widths_changed = Some(ws);
        }
        if hr.drag_stopped() {
            l.resizing = None;
            q.action("table:resized");
        }
    }
    hp.hline(
        header_rect.x_range(),
        header_rect.bottom() - 0.5,
        Stroke::new(1.0, t.divider),
    );
    if beside.secondary_clicked()
        && !header_cells
            .iter()
            .any(|c| c.contains(beside.interact_pointer_pos().unwrap_or_default()))
    {
        q.action("table:header_menu:-1");
        l.defer_header = ctx.pointer_interact_pos();
    }
    if let Some(ws) = column_widths_changed {
        let p = w.state.props.borrow();
        let mut cols = p.profile_columns.rows_mut();
        for (c, w) in cols.iter_mut().zip(ws) {
            c.width = w;
        }
    }

    // ---- The rows.
    let body_rect = Rect::from_min_max(pos2(rect.left(), header_rect.bottom()), rect.max);
    let mut body_ui = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(body_rect)
            .id_salt("profiles-body"),
    );
    let mut area = egui::ScrollArea::both()
        .id_salt("profiles-scroll")
        .auto_shrink([false, false]);
    if let Some(y) = l.pending_offset.take() {
        area = area.vertical_scroll_offset(y);
    }
    let pointer = ctx.pointer_hover_pos();
    let (primary_pressed, primary_released, secondary_pressed, mods) = ctx.input(|i| {
        (
            i.pointer.button_pressed(PointerButton::Primary),
            i.pointer.button_released(PointerButton::Primary),
            i.pointer.button_pressed(PointerButton::Secondary),
            i.modifiers,
        )
    });
    let out = area.show_viewport(&mut body_ui, |ui, viewport| {
        kit::a11y::list(ui, Role::Table, &tr("Profiles"));
        let content_h = n as f32 * row_h;
        ui.set_min_size(vec2(total_w, content_h));
        let origin = ui.max_rect().min;
        let painter = ui.painter().clone();
        let first = (viewport.min.y / row_h).floor().max(0.0) as usize;
        let last = ((viewport.max.y / row_h).ceil() as usize + 1).min(n);
        let space_top = origin.y + content_h;
        for i in first..last {
            let row = &rows[i];
            let rr =
                Rect::from_min_size(origin + vec2(0.0, i as f32 * row_h), vec2(total_w, row_h));
            let cells = row.cells.rows();
            let resp = kit::a11y::Item::row(cells.iter())
                .selected(row.selected)
                .interact(ui, rr, id.with(("row", i)), Sense::click_and_drag());
            let hovered =
                resp.hovered() && l.press_row.is_none() || resp.hovered() && l.press_row == Some(i);
            let pressed = l.press_row == Some(i) && ctx.input(|inp| inp.pointer.primary_down());
            let bg = if pressed {
                if row.selected {
                    t.subtle_secondary
                } else {
                    t.subtle_tertiary
                }
            } else if hovered {
                if row.selected {
                    t.subtle_tertiary
                } else {
                    t.subtle_secondary
                }
            } else if row.selected {
                t.subtle_secondary
            } else if row.pinned {
                t.pinned
            } else if i % 2 == 0 {
                pal.control_background
            } else {
                Color32::TRANSPARENT
            };
            painter.rect_filled(rr, 4.0, bg);
            let bar_h = ctx.animate_value_with_time(
                id.with(("bar", i)),
                if row.selected { 16.0 } else { 0.0 },
                0.15,
            );
            if bar_h > 0.5 {
                painter.rect_filled(
                    Rect::from_min_size(
                        pos2(rr.left(), rr.center().y - bar_h / 2.0),
                        vec2(3.0, bar_h),
                    ),
                    2.0,
                    pal.accent_background,
                );
            }
            if row.ends_pinned {
                painter.rect_filled(
                    Rect::from_min_max(pos2(rr.left(), rr.bottom() - 2.0), rr.max),
                    0.0,
                    t.muted,
                );
            }
            // The cells.
            let mut cx = rr.left();
            for (ci, cell) in cells.iter().enumerate() {
                let Some(cw) = col_w.get(ci).copied() else {
                    break;
                };
                let cell_rect = Rect::from_min_size(pos2(cx, rr.top()), vec2(cw, row_h));
                cx += cw;
                if cell_rect.right() < viewport.min.x + origin.x
                    || cell_rect.left() > origin.x + viewport.max.x
                {
                    continue;
                }
                let inner = cell_rect.shrink2(vec2(12.0, 9.0));
                let text_color = if i % 2 == 0 {
                    pal.control_foreground
                } else {
                    t.text_secondary
                };
                let is_services = ci as i32 == services_column;
                let services = row.services.rows();
                let strip = is_services && !services.is_empty();
                let strip_w = if strip {
                    services.len() as f32 * 16.0 + (services.len() as f32 - 1.0) * 4.0
                } else {
                    0.0
                };
                let text_rect = if strip {
                    Rect::from_min_max(
                        inner.min,
                        pos2(inner.right() - strip_w - 6.0, inner.bottom()),
                    )
                } else {
                    inner
                };
                let speed = ci as i32 == state.speed_column && !row.selected && !cell.is_empty();
                if speed {
                    let down_c = if row.speed_down_na { t.muted } else { t.info };
                    let up_c = if row.speed_up_na { t.muted } else { t.success };
                    let dw = kit::text_width(ui, &row.speed_down, &font);
                    kit::paint_elided(ui, text_rect, &row.speed_down, &font, down_c, Align::Min);
                    let up_rect = Rect::from_min_max(
                        pos2(text_rect.left() + dw, text_rect.top()),
                        text_rect.max,
                    );
                    kit::paint_elided(ui, up_rect, &row.speed_up, &font, up_c, Align::Min);
                } else {
                    let color = if ci as i32 == state.latency_column
                        && row.latency_tone != 0
                        && !row.selected
                    {
                        match row.latency_tone {
                            1 => rgb(0x008080),
                            2 => rgb(0x808080),
                            3 => rgb(0x008000),
                            4 => rgb(0x808000),
                            _ => rgb(0xFF0000),
                        }
                    } else {
                        text_color
                    };
                    let align = if is_services {
                        Align::Center
                    } else {
                        Align::Min
                    };
                    kit::paint_elided(ui, text_rect, cell, &font, color, align);
                }
                if strip {
                    let sx = inner.right() - strip_w;
                    let sy = inner.center().y - 8.0;
                    for (k, icon) in services.iter().enumerate() {
                        let ir =
                            Rect::from_min_size(pos2(sx + k as f32 * 20.0, sy), Vec2::splat(16.0));
                        super::service_icons::paint(
                            ui,
                            ir,
                            icon,
                            pal.control_foreground,
                            pal.background,
                        );
                    }
                }
                // The cell's tool tips: each icon's, else the check's summary line.
                if is_services
                    && !row.services_tip.is_empty()
                    && let Some(pos) = pointer
                    && cell_rect.contains(pos)
                    && resp.hovered()
                {
                    let sx = inner.right() - strip_w;
                    let k = ((pos.x - sx) / 20.0).floor();
                    let on_icon = strip
                        && k >= 0.0
                        && (k as usize) < services.len()
                        && pos.x - sx - k * 20.0 <= 16.0;
                    let tip = if on_icon {
                        services[k as usize].tip.clone()
                    } else {
                        row.services_tip.clone()
                    };
                    if !tip.is_empty() {
                        let _ = resp.clone().on_hover_text_at_pointer(tip);
                    }
                }
            }
            // Pointer events.
            if resp.hovered() && primary_pressed {
                *focus = Focus::Table;
                l.press_row = Some(i);
                l.press_y = pointer.map_or(0.0, |p| p.y);
                l.dragging = false;
                q.action(format!("table:press:{i}:{}", flags(&mods)));
            }
            if resp.hovered() && secondary_pressed {
                *focus = Focus::Table;
                let m = if mods.command || mods.ctrl || mods.shift {
                    "1"
                } else {
                    "0"
                };
                q.action(format!("table:context:{i}:{m}"));
            }
            if resp.secondary_clicked() {
                q.action("refresh_sort_state");
                l.defer_profile = ctx.pointer_interact_pos();
            }
        }
        // Below the rows: a left click clears the selection, a right click opens `menu_profiles_space`.
        let space = Rect::from_min_max(
            pos2(origin.x, space_top),
            pos2(
                origin.x + total_w.max(viewport.width()),
                origin.y + viewport.max.y.max(content_h),
            ),
        );
        if space.height() > 0.5 {
            let sr = ui.interact(space, id.with("space"), Sense::click());
            if sr.hovered() && primary_pressed {
                *focus = Focus::Table;
                q.action("table:clear");
            }
            if sr.secondary_clicked() {
                open_space = ctx.pointer_interact_pos();
            }
        }
        // A drag: where the row would land.
        if l.dragging {
            let y = origin.y
                + (l.drop_row + usize::from(l.drop_below && l.drop_row < n)) as f32 * row_h
                - 1.0;
            painter.rect_filled(
                Rect::from_min_size(
                    pos2(origin.x + viewport.min.x, y),
                    vec2(viewport.width(), 2.0),
                ),
                0.0,
                pal.accent_background,
            );
        }
        origin
    });
    let origin = out.inner;
    l.offset = out.state.clamped_offset();
    l.view_h = out.inner_rect.height();
    l.content_h = n as f32 * row_h;
    // The pointer moved with the left button down: past the drag distance a drag starts; near the edges the list
    // scrolls; the drop goes above or below the row under the pointer.
    if let (Some(_), Some(pos)) = (l.press_row, pointer.or(ctx.pointer_interact_pos()))
        && ctx.input(|i| i.pointer.primary_down())
    {
        if !l.dragging && state.reorder && (pos.y - l.press_y).abs() >= 10.0 {
            l.dragging = true;
            q.action("table:drag");
        }
        if l.dragging {
            let local_y = pos.y - out.inner_rect.top();
            let max = (l.content_h - l.view_h).max(0.0);
            if local_y < 16.0 {
                l.pending_offset = Some((l.offset.y - 8.0).max(0.0));
            } else if local_y > l.view_h - 16.0 {
                l.pending_offset = Some((l.offset.y + 8.0).min(max));
            }
            let content_y = pos.y - origin.y;
            if content_y < 0.0 {
                l.drop_row = 0;
                l.drop_below = false;
            } else {
                let row = (content_y / row_h).floor() as usize;
                if row >= n {
                    l.drop_row = n;
                    l.drop_below = true;
                } else {
                    l.drop_row = row;
                    l.drop_below = content_y - row as f32 * row_h >= row_h / 2.0;
                }
            }
            ctx.request_repaint();
        }
    }
    if primary_released && let Some(row) = l.press_row.take() {
        if l.dragging {
            l.dragging = false;
            q.action(format!(
                "table:drop:{row}:{}:{}",
                l.drop_row,
                if l.drop_below { "1" } else { "0" }
            ));
        } else {
            q.action(format!("table:release:{row}:{}", flags(&mods)));
        }
    }

    // The out-property and the keys while the table has the focus.
    {
        let mut p = w.state.props.borrow_mut();
        p.profile_first_visible = if n == 0 {
            -1
        } else {
            (l.offset.y / row_h).floor() as i32
        };
    }
    if *focus == Focus::Table && n > 0 {
        let page = ((l.view_h / row_h).floor() as i32).max(1);
        let cur = current_row;
        let mut nav: Option<i32> = None;
        keys.take(|k| {
            let key = k.0.as_str();
            let target = if key == String::from(Key::UpArrow) {
                Some(if cur < 0 { 0 } else { cur - 1 })
            } else if key == String::from(Key::DownArrow) {
                Some(if cur < 0 { 0 } else { cur + 1 })
            } else if key == String::from(Key::PageUp) {
                Some(if cur < 0 { 0 } else { cur - page })
            } else if key == String::from(Key::PageDown) {
                Some(if cur < 0 { 0 } else { cur + page })
            } else if key == String::from(Key::Home) {
                Some(0)
            } else if key == String::from(Key::End) {
                Some(n as i32 - 1)
            } else {
                None
            };
            if let Some(target) = target {
                let row = target.clamp(0, n as i32 - 1);
                q.action(format!(
                    "table:key:{row}:{}:{}",
                    if k.1 { "1" } else { "0" },
                    if k.3 { "1" } else { "0" }
                ));
                nav = Some(row);
                return true;
            }
            if key == " " && k.1 {
                q.action("table:toggle");
                return true;
            }
            if key == String::from(Key::Escape) && (state.selected_count > 0 || cur >= 0) {
                q.action("table:escape");
                return true;
            }
            false
        });
        if let Some(row) = nav {
            // `ensure-visible`.
            let top = row as f32 * row_h;
            if top < l.offset.y {
                l.pending_offset = Some(top);
            } else if top + row_h > l.offset.y + l.view_h {
                l.pending_offset = Some(top + row_h - l.view_h);
            }
        }
    }
    drop(rows);

    // ---- The menus.
    let hm = state.header_menu.clone();
    menu_at(ui, id.with("header-menu"), open_header, |ui| {
        if !hm.key_label.is_empty() {
            item_label(ui, &hm.key_label);
        }
        let checked = hm.keys_checked.rows().clone();
        for (i, key) in hm.keys.rows().iter().enumerate() {
            if item_checked(ui, checked.get(i).copied().unwrap_or(false), key) {
                q.action(format!("table:header:key:{i}"));
            }
        }
        // Qt drops a separator with nothing above it.
        if !hm.key_label.is_empty() {
            ui.separator();
        }
        if !hm.test_label.is_empty() {
            if item_enabled(ui, hm.test_enabled, &hm.test_label) {
                q.action("table:header:test");
            }
            if item_enabled(ui, hm.clear_enabled, &tr("Clear results")) {
                q.action("table:header:clear");
            }
            ui.separator();
        }
        if hm.restore && item(ui, &tr("Restore original order")) {
            q.action("table:header:restore");
        }
        if item(ui, &tr("Refresh column widths")) {
            q.action("table:header:widths");
        }
        ui.separator();
        item_label(ui, &tr("Show:"));
        let checked = hm.columns_checked.rows().clone();
        for (i, column) in hm.columns.rows().iter().enumerate() {
            if item_checked(ui, checked.get(i).copied().unwrap_or(false), column) {
                q.action(format!("table:header:show:{i}"));
            }
        }
    });
    menu_at(ui, id.with("space-menu"), open_space, |ui| {
        for (title, action) in [
            (tr("New profile"), "act:menu_add_from_input"),
            (tr("Paste from clipboard"), "act:menu_add_from_clipboard"),
            (tr("Import from file"), "act:actionAdd_profile_from_File"),
            (tr("Scan QR code"), "act:menu_scan_qr"),
        ] {
            if item(ui, &title) {
                q.action(format!("table:{action}"));
            }
        }
        ui.separator();
        if item(ui, &tr("Add subscription")) {
            q.action("table:act:menu_add_subscription");
        }
        ui.separator();
        if item(ui, &tr("Select all")) {
            q.action("table:act:menu_select_all");
        }
    });
    menu_at(ui, id.with("profile-menu"), open_profile, |ui| {
        menus::profile(ui, menu, q);
    });
    let _ = alpha;
}

/// Fluent's body text in tables (`14 * 0.0769rem`).
fn table_font(ui: &Ui) -> egui::FontId {
    egui::FontId::proportional(kit::body_size(ui) * 14.0 * 0.0769)
}
