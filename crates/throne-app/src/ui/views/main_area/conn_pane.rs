//! The Connections tab (ui/connections_pane.slint, `ConnectionsTreeModel` in a `QTreeView` with
//! `ConnectionsFilterHeader`): connections under their process (its program icon, a click folds it), the header's
//! sort arrow and tool tips, the filter fields under Process / Destination, Source, Protocol and Outbound, columns
//! sized to their contents with the widths dragged by hand kept, the header's Sort by menu and Refresh column widths,
//! the cells' tool tips, the row menu and the corner's buttons (`ConnCorner`). Everything goes out as `conn-action`
//! strings.

use egui::accesskit::Role;
use egui::{Align, Color32, Id, Pos2, Rect, Sense, Stroke, Ui, pos2, vec2};

use crate::ui::core::*;
use crate::ui::views::Pending;
use crate::ui::views::kit::{self, alpha, item, item_checked, item_enabled, item_label, menu_at};
use crate::ui::views::widgets::{palette, tr};

#[derive(Default)]
pub struct ConnLocal {
    resizing: Option<(usize, f32)>,
    resized: bool,
    /// The filter fields' texts, and the state's as last seen.
    texts: Vec<String>,
    seen: Vec<String>,
    focus_serial: Option<i32>,
    filters_shown: bool,
    /// A menu asked for, opened once the window has filled it (next frame): 0 header, 1 rows.
    open: Option<(u8, Pos2)>,
}

fn act(q: &mut Pending, a: impl Into<String>) {
    let a = a.into();
    q.push(move |w| w.invoke_conn_action(a));
}

/// `FoldIcon`: two chevrons pointing apart (expand) or together (collapse).
fn fold_icon(ui: &Ui, rect: Rect, expand: bool, color: Color32) {
    let o = rect.center() - vec2(8.0, 8.0);
    let p = |x: f32, y: f32| o + vec2(x, y);
    let s = Stroke::new(1.6, color);
    let (a, b) = if expand {
        (
            [p(4.0, 5.5), p(8.0, 2.5), p(12.0, 5.5)],
            [p(4.0, 10.5), p(8.0, 13.5), p(12.0, 10.5)],
        )
    } else {
        (
            [p(4.0, 2.5), p(8.0, 5.5), p(12.0, 2.5)],
            [p(4.0, 13.5), p(8.0, 10.5), p(12.0, 13.5)],
        )
    };
    ui.painter().line(a.to_vec(), s);
    ui.painter().line(b.to_vec(), s);
}

fn corner_button(ui: &mut Ui, tip: &str) -> (Rect, egui::Response) {
    let (rect, r) = ui.allocate_exact_size(vec2(26.0, 26.0), Sense::click());
    r.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, tip));
    if r.hovered() {
        ui.painter()
            .rect_filled(rect, 4.0, palette().alternate_background);
    }
    (rect, kit::tip(r, tip))
}

/// `ConnCorner`: Enable Filter, Expand / Collapse all, close everything listed (drawn right to left).
pub fn corner(ui: &mut Ui, state: &crate::ConnPaneState, q: &mut Pending) {
    let pal = palette();
    ui.spacing_mut().item_spacing.x = 2.0;
    let (rect, r) = corner_button(ui, &tr("Close every connection listed below"));
    ui.painter()
        .circle_filled(rect.center(), 8.0, pal.foreground);
    let o = rect.center() - vec2(8.0, 8.0);
    let s = Stroke::new(1.6, pal.background);
    ui.painter()
        .line_segment([o + vec2(5.2, 5.2), o + vec2(10.8, 10.8)], s);
    ui.painter()
        .line_segment([o + vec2(10.8, 5.2), o + vec2(5.2, 10.8)], s);
    if r.clicked() {
        act(q, "close_listed");
    }
    let tip = if state.expanded {
        tr("Collapse all")
    } else {
        tr("Expand all")
    };
    let (rect, r) = corner_button(ui, &tip);
    fold_icon(ui, rect, !state.expanded, pal.foreground);
    if r.clicked() {
        act(
            q,
            if state.expanded {
                "collapse_all"
            } else {
                "expand_all"
            },
        );
    }
    let tip = if state.filters_shown {
        tr("Disable Filter")
    } else {
        tr("Enable Filter")
    };
    if super::log_pane::funnel(ui, state.filters_shown, &tip).clicked() {
        act(
            q,
            if state.filters_shown {
                "filters:0"
            } else {
                "filters:1"
            },
        );
    }
}

fn get<T: Clone + Default>(m: &ModelRc<T>, i: usize) -> T {
    m.rows().get(i).cloned().unwrap_or_default()
}

pub fn draw(ui: &mut Ui, w: &MainWindow, q: &mut Pending, l: &mut ConnLocal) {
    let pal = palette();
    let ctx = ui.ctx().clone();
    let (state, rows_model, user_widths) = {
        let p = w.state.props.borrow();
        (
            p.conn_state.clone(),
            p.conn_rows.clone(),
            p.conn_user_widths.clone(),
        )
    };
    let rect = ui.available_rect_before_wrap();
    let id = Id::unique("conn-pane");
    let font = egui::TextStyle::Body.resolve(ui.style());
    let measure = |s: &str| kit::text_width(ui, s, &font);

    // `sectionSizeFromContents` and `fitOutboundSection`.
    let pad = 16.0;
    let lead = 44.0;
    let arrow_room = 18.0;
    let floor = |label: f32, col: usize| {
        let sort = if col as i32 == state.sort_column {
            arrow_room
        } else {
            0.0
        };
        let filter = if state.filters_shown && col <= 3 {
            120.0
        } else {
            0.0
        };
        (label + pad + sort).max(filter)
    };
    let title = |c: usize| get(&state.titles, c);
    let longest = |c: usize| get(&state.longest, c);
    let auto = |c: usize| floor(measure(&title(c)), c).max(measure(&longest(c)) + pad);
    let user = |c: usize| get(&user_widths, c);
    let pick = |c: usize| {
        let u = user(c);
        if u > 0.0 { u } else { auto(c) }
    };
    let view_w = rect.width();
    let w1 = if state.source_shown { pick(1) } else { 0.0 };
    let w2 = pick(2);
    let w4 = pick(4);
    let w5 = pick(5);
    let target_want = floor(measure(&title(0)), 0).max(measure(&longest(0)) + pad + lead);
    let f3 = floor(measure(&title(3)), 3);
    let w3 = if user(3) > 0.0 {
        user(3)
    } else {
        f3.max((view_w - target_want - w1 - w2 - w4 - w5).min(f3.max(measure(&longest(3)) + pad)))
    };
    let w0 = floor(measure(&title(0)), 0).max(view_w - w1 - w2 - w3 - w4 - w5);
    let widths = [w0, w1, w2, w3, w4, w5];
    let mut xs = [0.0; 6];
    for c in 1..6 {
        xs[c] = xs[c - 1] + widths[c - 1];
    }
    let total_w = widths.iter().sum::<f32>();

    // Menus asked for last frame, now filled.
    let mut open_header = None;
    let mut open_rows = None;
    match l.open.take() {
        Some((0, pos)) if state.header_menu.show => open_header = Some(pos),
        Some((1, pos)) => open_rows = Some(pos),
        _ => {}
    }

    // ---- The header (scrolls sideways with the rows).
    let offset_x = ctx
        .data(|d| d.get_temp::<f32>(id.with("offset-x")))
        .unwrap_or(0.0);
    let header = Rect::from_min_size(rect.min, vec2(rect.width(), 30.0));
    let hp = ui
        .painter()
        .with_clip_rect(header.intersect(ui.clip_rect()));
    hp.rect_filled(header, 0.0, pal.background);
    let titles = state.titles.rows().clone();
    for (col, t) in titles.iter().enumerate().take(6) {
        if col == 1 && !state.source_shown {
            continue;
        }
        let cell = Rect::from_min_size(
            pos2(header.left() + xs[col] - offset_x, header.top()),
            vec2(widths[col], header.height()),
        );
        let touch = Rect::from_min_max(cell.min, pos2(cell.right() - 6.0, cell.bottom()));
        let r = ui.interact(touch.intersect(header), id.with(("h", col)), Sense::click());
        if r.hovered() {
            hp.rect_filled(cell, 0.0, pal.alternate_background);
        }
        let sorted = col as i32 == state.sort_column;
        kit::a11y::column_header(&r, t, sorted.then_some(!state.sort_descending));
        let text_rect = Rect::from_min_max(
            pos2(cell.left() + 8.0, cell.top()),
            pos2(
                cell.right() - 8.0 - if sorted { 14.0 } else { 0.0 },
                cell.bottom(),
            ),
        );
        kit::paint_elided(ui, text_rect, t, &font, pal.foreground, Align::Center);
        if sorted {
            let ax = text_rect.right() + 4.0;
            let ay = cell.center().y - 3.0;
            let pts = if state.sort_descending {
                vec![
                    pos2(ax + 1.0, ay + 1.0),
                    pos2(ax + 5.0, ay + 5.0),
                    pos2(ax + 9.0, ay + 1.0),
                ]
            } else {
                vec![
                    pos2(ax + 1.0, ay + 5.0),
                    pos2(ax + 5.0, ay + 1.0),
                    pos2(ax + 9.0, ay + 5.0),
                ]
            };
            hp.line(pts, Stroke::new(1.2, pal.foreground));
        }
        hp.vline(
            cell.right() - 0.5,
            cell.y_range(),
            Stroke::new(1.0, pal.border),
        );
        let r = kit::tip(r, &get(&state.header_tips, col));
        if r.clicked() {
            act(q, format!("sort:{col}"));
        }
        if r.secondary_clicked() {
            act(q, format!("header_menu:{col}"));
            if let Some(pos) = ctx.pointer_interact_pos() {
                l.open = Some((0, pos));
            }
        }
        // The section's edge: dragged to size it by hand, double-clicked to size it again.
        if col > 0 {
            let edge = Rect::from_min_max(pos2(cell.right() - 6.0, cell.top()), cell.max);
            let er = ui
                .interact(
                    edge.intersect(header),
                    id.with(("edge", col)),
                    Sense::click_and_drag(),
                )
                .on_hover_cursor(egui::CursorIcon::ResizeHorizontal);
            if er.drag_started() {
                l.resizing = Some((col, widths[col]));
                l.resized = false;
            }
            if er.dragged()
                && let Some((c, from)) = l.resizing
                && c == col
            {
                let dx = er.total_drag_delta().map_or(0.0, |d| d.x);
                let nw = (from + dx).max(16.0);
                if let Some(slot) = user_widths.rows_mut().get_mut(col) {
                    *slot = nw;
                }
                l.resized |= (nw - from).abs() > 0.0;
            }
            if er.drag_stopped() {
                if l.resized && user(col) > 0.0 {
                    act(q, "resized");
                }
                l.resizing = None;
            }
            if er.double_clicked() {
                act(q, format!("reset_width:{col}"));
            }
        }
    }
    hp.hline(
        header.x_range(),
        header.bottom() - 0.5,
        Stroke::new(1.0, pal.border),
    );

    // ---- The filter fields under their columns.
    let mut top = header.bottom();
    let ft = state.filter_texts.rows().clone();
    if l.texts.len() < 4 {
        l.texts.resize(4, String::new());
    }
    if l.seen != *ft {
        if l.texts.len() < ft.len() {
            l.texts.resize(ft.len(), String::new());
        }
        for (i, t) in ft.iter().enumerate() {
            if l.seen.get(i) != Some(t) {
                l.texts[i] = t.clone();
            }
        }
        l.seen = ft.clone();
    }
    if state.filters_shown {
        let focus_now = !l.filters_shown || l.focus_serial != Some(state.focus_serial);
        for col in 0..4 {
            if col == 1 && !state.source_shown {
                continue;
            }
            let fr = Rect::from_min_size(
                pos2(rect.left() + xs[col] - offset_x + 2.0, top + 2.0),
                vec2(widths[col] - 4.0, 28.0),
            );
            let mut fui = ui.new_child(egui::UiBuilder::new().max_rect(fr));
            let r = fui.add(
                egui::TextEdit::singleline(&mut l.texts[col])
                    .id(id.with(("filter", col)))
                    .hint_text(tr("Filter..."))
                    .desired_width(fr.width()),
            );
            if r.changed() {
                act(q, format!("filter_text:{col}:{}", l.texts[col]));
            }
            if col == 0 && focus_now {
                r.request_focus();
            }
            if r.has_focus() && ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                act(q, "filters:0");
            }
        }
        top += 32.0;
    }
    l.filters_shown = state.filters_shown;
    l.focus_serial = Some(state.focus_serial);

    // ---- The rows.
    let list = Rect::from_min_max(pos2(rect.left(), top), rect.max);
    let mut lui = ui.new_child(egui::UiBuilder::new().max_rect(list).id_salt("conn-list"));
    let rows = rows_model.rows();
    let n = rows.len();
    let row_h = 26.0;
    let primary_pressed = ctx.input(|i| i.pointer.button_pressed(egui::PointerButton::Primary));
    let out = egui::ScrollArea::both()
        .id_salt("conn-scroll")
        .auto_shrink([false, false])
        .show_viewport(&mut lui, |ui, viewport| {
            kit::a11y::list(ui, Role::TreeGrid, &tr("Connections"));
            let content_w = total_w.max(viewport.width());
            ui.set_min_size(vec2(content_w, n as f32 * row_h));
            let origin = ui.max_rect().min;
            let first = (viewport.min.y / row_h).floor().max(0.0) as usize;
            let last = ((viewport.max.y / row_h).ceil() as usize + 1).min(n);
            let painter = ui.painter().clone();
            for i in first..last {
                let row = &rows[i];
                let rr = Rect::from_min_size(
                    origin + vec2(0.0, i as f32 * row_h),
                    vec2(content_w, row_h),
                );
                let cells = row.cells.rows();
                let shown = cells
                    .iter()
                    .take(6)
                    .enumerate()
                    .filter(|(col, _)| *col != 1 || state.source_shown)
                    .map(|(_, c)| c);
                let mut item = kit::a11y::Item::row(shown).selected(row.selected);
                if row.process {
                    item = item.expanded(row.expanded);
                }
                let resp = item.interact(ui, rr, id.with(("row", i)), Sense::click());
                let bg = if row.selected {
                    alpha(pal.selection_background, 0.45)
                } else if i % 2 == 1 {
                    alpha(pal.alternate_background, 0.5)
                } else {
                    Color32::TRANSPARENT
                };
                painter.rect_filled(rr, 0.0, bg);
                for (col, cell) in cells.iter().enumerate().take(6) {
                    if col == 1 && !state.source_shown {
                        continue;
                    }
                    let cr = Rect::from_min_size(
                        pos2(rr.left() + xs[col], rr.top()),
                        vec2(widths[col], row_h),
                    );
                    let cp = painter.with_clip_rect(cr.intersect(ui.clip_rect()));
                    if col == 0 && row.process {
                        cp.text(
                            pos2(cr.left() + 4.0, cr.center().y),
                            egui::Align2::LEFT_CENTER,
                            if row.expanded { "▾" } else { "▸" },
                            font.clone(),
                            pal.foreground,
                        );
                        let ir = Rect::from_min_size(
                            pos2(cr.left() + 20.0, cr.center().y - 8.0),
                            vec2(16.0, 16.0),
                        );
                        if row.has_icon {
                            if let Some(tex) = row.icon.texture(&ctx) {
                                cp.image(
                                    tex.id(),
                                    ir,
                                    Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, 1.0)),
                                    Color32::WHITE,
                                );
                            }
                        } else {
                            // `genericProgramIcon`.
                            let g = Rect::from_min_size(
                                pos2(cr.left() + 21.0, cr.center().y - 7.0),
                                vec2(14.0, 14.0),
                            );
                            let c = alpha(pal.foreground, 0.6);
                            cp.rect_stroke(g, 2.0, Stroke::new(1.0, c), egui::StrokeKind::Inside);
                            cp.rect_filled(Rect::from_min_size(g.min, vec2(14.0, 3.0)), 0.0, c);
                        }
                    }
                    let x = if col == 0 { lead } else { 8.0 };
                    let text_rect = Rect::from_min_max(
                        pos2(cr.left() + x, cr.top()),
                        pos2(cr.right() - 8.0, cr.bottom()),
                    );
                    kit::paint_elided(ui, text_rect, cell, &font, pal.foreground, Align::Min);
                    let tip = match col {
                        0 => &row.tip,
                        3 => &row.outbound_tip,
                        _ => continue,
                    };
                    if !tip.is_empty()
                        && resp.hovered()
                        && ctx.pointer_hover_pos().is_some_and(|p| cr.contains(p))
                    {
                        let _ = resp.clone().on_hover_text_at_pointer(tip.as_str());
                    }
                }
                if resp.hovered() && primary_pressed {
                    act(q, format!("press:{i}"));
                }
                if resp.secondary_clicked() {
                    act(q, format!("context:{i}"));
                    if let Some(pos) = ctx.pointer_interact_pos() {
                        l.open = Some((1, pos));
                    }
                }
            }
            // Below the rows: the menu with Expand all and Collapse all.
            let below = Rect::from_min_max(
                pos2(origin.x, origin.y + n as f32 * row_h),
                pos2(
                    origin.x + content_w,
                    origin.y + viewport.max.y.max(n as f32 * row_h),
                ),
            );
            if below.height() > 0.5 {
                let r = ui.interact(below, id.with("below"), Sense::click());
                if r.secondary_clicked() {
                    act(q, "context:-1");
                    if let Some(pos) = ctx.pointer_interact_pos() {
                        l.open = Some((1, pos));
                    }
                }
            }
        });
    drop(rows);
    let offset = out.state.clamped_offset();
    ctx.data_mut(|d| d.insert_temp(id.with("offset-x"), offset.x));

    // The short note ("Copied: …").
    if !state.tip.is_empty() {
        let galley = ui
            .painter()
            .layout_no_wrap(state.tip.clone(), font.clone(), pal.foreground);
        let size = galley.size() + vec2(16.0, 10.0);
        let r = Rect::from_min_size(
            pos2(list.center().x - size.x / 2.0, list.bottom() - size.y - 8.0),
            size,
        );
        ui.painter().rect_filled(r, 4.0, pal.alternate_background);
        ui.painter().rect_stroke(
            r,
            4.0,
            Stroke::new(1.0, pal.border),
            egui::StrokeKind::Inside,
        );
        ui.painter()
            .galley(r.min + vec2(8.0, 5.0), galley, pal.foreground);
    }

    // ---- The menus.
    let hm = state.header_menu.clone();
    menu_at(ui, id.with("header-menu"), open_header, |ui| {
        let keys = hm.sort_keys.rows().clone();
        let checked = hm.sort_checked.rows().clone();
        if !keys.is_empty() {
            item_label(ui, &tr("Sort by:"));
        }
        for (i, k) in keys.iter().enumerate() {
            if item_checked(ui, checked.get(i).copied().unwrap_or(false), k) {
                act(q, format!("header:key:{i}"));
            }
        }
        if !keys.is_empty() && hm.widths {
            ui.separator();
        }
        if hm.widths && item(ui, &tr("Refresh column widths")) {
            act(q, "header:widths");
        }
    });
    let m = state.menu.clone();
    menu_at(ui, id.with("row-menu"), open_rows, |ui| {
        if !m.matched.is_empty() {
            item_label(ui, &m.matched);
            ui.separator();
        }
        if !m.route_header.is_empty() {
            item_label(ui, &m.route_header);
            for (t, a) in [
                (tr("Direct"), "route:direct"),
                (tr("Proxy"), "route:proxy"),
                (tr("Block"), "route:block"),
                (tr("Specific profile"), "route:server"),
            ] {
                if item_enabled(ui, m.route_enabled, &t) {
                    act(q, a);
                }
            }
            ui.separator();
        }
        if !m.copy_dest.is_empty() && item(ui, &m.copy_dest) {
            act(q, "copy_dest");
        }
        if !m.copy_process.is_empty() && item(ui, &m.copy_process) {
            act(q, "copy_process");
        }
        if m.kind != 0 {
            ui.separator();
        }
        if !m.close.is_empty() && item(ui, &m.close) {
            act(q, "close");
        }
        if m.kind != 0 {
            ui.separator();
        }
        if item(ui, &tr("Expand all")) {
            act(q, "expand_all");
        }
        if item(ui, &tr("Collapse all")) {
            act(q, "collapse_all");
        }
    });
}
