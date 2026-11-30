//! The Logs tab (ui/log_pane.slint, `masterLogBrowser` with `LogHighlighter` and the filter bar): each line in its
//! colour runs, the level chips with their counts, Match case and Regex with the invalid pattern in red, "N / M",
//! follow mode, line selection with Ctrl+C and Ctrl+A, and the context menu (Copy, Select All, Clear); the corner's
//! Jump to latest and filter buttons (`LogCorner`). Everything goes out as `log-action` strings.

use egui::{Color32, FontFamily, FontId, Id, PointerButton, Rect, Sense, Stroke, Ui, pos2, vec2};

use super::{Focus, Keys};
use crate::ui::core::*;
use crate::ui::platform::Key;
use crate::ui::views::Pending;
use crate::ui::views::kit::{self, alpha, item, item_enabled, menu_at, rgb};
use crate::ui::views::widgets::{palette, tr};

#[derive(Default)]
pub struct LogLocal {
    match_case: bool,
    regex: bool,
    search: String,
    scroll_serial: Option<i32>,
    focus_serial: Option<i32>,
    filter_shown: bool,
    last_offset: f32,
    last_content: f32,
    family: Option<(String, FontFamily, u32)>,
}

fn send_search(l: &LogLocal, q: &mut Pending) {
    let a = format!(
        "search:{}:{}:{}",
        if l.match_case { "1" } else { "0" },
        if l.regex { "1" } else { "0" },
        l.search
    );
    q.push(move |w| w.invoke_log_action(a));
}

fn log_action(q: &mut Pending, a: impl Into<String>) {
    let a = a.into();
    q.push(move |w| w.invoke_log_action(a));
}

/// The log font (`log-font-family`), registered on first use; monospace while it loads or when unknown.
fn family(ctx: &egui::Context, l: &mut LogLocal, name: &str) -> FontFamily {
    match &mut l.family {
        Some((n, fam, tries)) if n == name => {
            if *fam == FontFamily::Monospace && *tries < 3 {
                *tries += 1;
                *fam = crate::ui::views::fonts::named_family(ctx, name);
            }
            fam.clone()
        }
        _ => {
            let fam = crate::ui::views::fonts::named_family(ctx, name);
            l.family = Some((name.to_owned(), fam.clone(), 0));
            fam
        }
    }
}

/// The funnel of 1.4.5's corner buttons; a toggle button named `tip` to screen readers.
pub fn funnel(ui: &mut Ui, checked: bool, tip: &str) -> egui::Response {
    let p = palette();
    let (rect, r) = ui.allocate_exact_size(vec2(26.0, 26.0), Sense::click());
    r.widget_info(|| egui::WidgetInfo::selected(egui::Role::Button, true, checked, tip));
    let bg = if checked {
        alpha(p.accent_background, 0.18)
    } else if r.hovered() {
        p.alternate_background
    } else {
        Color32::TRANSPARENT
    };
    ui.painter().rect_filled(rect, 4.0, bg);
    if checked {
        ui.painter().rect_stroke(
            rect,
            4.0,
            Stroke::new(1.0, p.accent_background),
            egui::StrokeKind::Inside,
        );
    }
    let o = rect.center() - vec2(7.0, 7.0);
    let pt = |x: f32, y: f32| o + vec2(x, y);
    ui.painter().add(egui::Shape::closed_line(
        vec![
            pt(1.5, 2.0),
            pt(12.5, 2.0),
            pt(8.2, 7.2),
            pt(8.2, 12.0),
            pt(5.8, 10.8),
            pt(5.8, 7.2),
        ],
        Stroke::new(1.3, p.foreground),
    ));
    kit::tip(r, tip)
}

/// `LogCorner`: Jump to latest while scrolled up, and the filter bar's toggle.
pub fn corner(ui: &mut Ui, state: &crate::LogPaneState, q: &mut Pending) {
    ui.spacing_mut().item_spacing.x = 2.0;
    let tip = if state.filter_shown {
        tr("Disable Filter")
    } else {
        tr("Enable Filter")
    };
    // Right to left: the funnel first.
    if funnel(ui, state.filter_shown, &tip).clicked() {
        log_action(
            q,
            if state.filter_shown {
                "filter:0"
            } else {
                "filter:1"
            },
        );
    }
    if !state.follow {
        let r = kit::flat_button(ui, state.jump_text.as_str(), 26.0, 16.0);
        if kit::tip(r, &tr("Scroll to the newest logs and keep following them.")).clicked() {
            log_action(q, "jump");
        }
    }
}

/// A level chip: its dot full while on, faded while off.
fn chip(ui: &mut Ui, text: &str, checked: bool, dot: Color32) -> bool {
    let p = palette();
    let font = egui::TextStyle::Body.resolve(ui.style());
    let w = kit::text_width(ui, text, &font) + 30.0;
    let (rect, r) = ui.allocate_exact_size(vec2(w, 24.0), Sense::click());
    r.widget_info(|| egui::WidgetInfo::selected(egui::Role::CheckBox, true, checked, text));
    if r.hovered() {
        ui.painter().rect_filled(rect, 4.0, p.alternate_background);
    }
    ui.painter().circle_filled(
        pos2(rect.left() + 12.0, rect.center().y),
        4.0,
        if checked { dot } else { alpha(dot, 0.35) },
    );
    ui.painter().text(
        pos2(rect.left() + 22.0, rect.center().y),
        egui::Align2::LEFT_CENTER,
        text,
        font,
        if checked {
            p.foreground
        } else {
            alpha(p.foreground, 0.5)
        },
    );
    r.clicked()
}

pub fn draw(
    ui: &mut Ui,
    w: &MainWindow,
    q: &mut Pending,
    l: &mut LogLocal,
    keys: &mut Keys,
    focus: &mut Focus,
) {
    let pal = palette();
    let ctx = ui.ctx().clone();
    let (state, rows_model, fam_name, font_size) = {
        let p = w.state.props.borrow();
        (
            p.log_state.clone(),
            p.log_rows.clone(),
            p.log_font_family.clone(),
            p.log_font_size,
        )
    };
    let colors: Vec<Color32> = state.colors.rows().iter().map(|c| c.to_egui()).collect();
    let rect = ui.available_rect_before_wrap();
    let id = Id::unique("log-pane");

    // ---- The filter bar.
    let mut top = rect.top();
    if state.filter_shown {
        let bar = Rect::from_min_size(rect.min, vec2(rect.width(), 34.0));
        let mut bui = ui.new_child(
            egui::UiBuilder::new()
                .max_rect(bar.shrink(4.0))
                .layout(egui::Layout::left_to_right(egui::Align::Center)),
        );
        bui.spacing_mut().item_spacing.x = 4.0;
        let chips = state.chips.rows().clone();
        let on = state.chips_on.rows().clone();
        for (i, text) in chips.iter().enumerate() {
            let dot = if colors.len() > 4 {
                colors[4 - i.min(4)]
            } else {
                pal.foreground
            };
            if chip(&mut bui, text, on.get(i).copied().unwrap_or(false), dot) {
                log_action(q, format!("chip:{}", 3 - i as i32));
            }
        }
        bui.add_space(8.0);
        // Right side first, so the field takes what is left.
        bui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.label(state.match_text.as_str());
            if kit::tool_toggle(ui, ".*", l.regex, 26.0, 26.0)
                .accessible_name(tr("Regular expression"))
                .on_hover_text(tr("Regular expression"))
                .clicked()
            {
                l.regex = !l.regex;
                send_search(l, q);
            }
            if kit::tool_toggle(ui, "Aa", l.match_case, 26.0, 26.0)
                .accessible_name(tr("Match case"))
                .on_hover_text(tr("Match case"))
                .clicked()
            {
                l.match_case = !l.match_case;
                send_search(l, q);
            }
            if !state.search_error.is_empty() {
                let (r, resp) = ui.allocate_exact_size(vec2(18.0, 24.0), Sense::hover());
                ui.painter().text(
                    r.center(),
                    egui::Align2::CENTER_CENTER,
                    "!",
                    FontId::proportional(kit::body_size(ui)),
                    rgb(0xe05252),
                );
                let _ = resp.on_hover_text(state.search_error.as_str());
            }
            let edit = egui::TextEdit::singleline(&mut l.search)
                .id(id.with("search"))
                .hint_text(tr("Filter logs"))
                .desired_width(ui.available_width());
            let r = ui.add(edit);
            if r.changed() {
                send_search(l, q);
            }
            // Shown by the funnel or asked for (`focus-serial`): the field takes the focus.
            if !l.filter_shown || l.focus_serial != Some(state.focus_serial) {
                r.request_focus();
            }
            if r.has_focus() && ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                log_action(q, "filter:0");
            }
        });
        top = bar.bottom();
        if !state.search_error.is_empty() {
            ui.painter().rect_filled(
                Rect::from_min_size(pos2(rect.left(), top), vec2(rect.width(), 2.0)),
                0.0,
                rgb(0xe05252),
            );
            top += 2.0;
        }
    }
    l.filter_shown = state.filter_shown;
    l.focus_serial = Some(state.focus_serial);

    // ---- The lines.
    let family = family(&ctx, l, &fam_name);
    let font = FontId::new(font_size.max(4.0), family);
    let line_h = ctx.fonts_mut(|f| f.row_height(&font)).ceil();
    let list_rect = Rect::from_min_max(pos2(rect.left(), top), rect.max);
    let mut lui = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(list_rect)
            .id_salt("log-list"),
    );
    lui.spacing_mut().item_spacing.y = 0.0;
    let rows = rows_model.rows();
    let n = rows.len();
    let mut area = egui::ScrollArea::vertical()
        .id_salt("log-scroll")
        .auto_shrink([false, false])
        .stick_to_bottom(true);
    let mut forced = false;
    if l.scroll_serial != Some(state.scroll_serial) {
        if l.scroll_serial.is_some() {
            area = area.vertical_scroll_offset(f32::MAX / 4.0);
            forced = true;
        }
        l.scroll_serial = Some(state.scroll_serial);
    }
    let (primary_pressed, secondary_pressed, mods) = ctx.input(|i| {
        (
            i.pointer.button_pressed(PointerButton::Primary),
            i.pointer.button_pressed(PointerButton::Secondary),
            i.modifiers,
        )
    });
    let mut open_menu = None;
    let out = area.show_rows(&mut lui, line_h, n, |ui, range| {
        kit::a11y::list(ui, egui::accesskit::Role::List, &tr("Logs"));
        for i in range {
            let row = &rows[i];
            let (rr, resp) =
                ui.allocate_exact_size(vec2(ui.available_width(), line_h), Sense::click());
            let text: String = row.spans.rows().iter().map(|s| s.text.as_str()).collect();
            kit::a11y::Item::list_item(text)
                .selected(row.selected)
                .apply(&resp);
            let painter = ui.painter().with_clip_rect(rr.intersect(ui.clip_rect()));
            if row.selected {
                painter.rect_filled(rr, 0.0, alpha(pal.selection_background, 0.45));
            }
            let mut x = rr.left() + 4.0;
            for s in row.spans.rows().iter() {
                let color = if s.color == 0 || s.color as usize >= colors.len() {
                    pal.foreground
                } else {
                    colors[s.color as usize]
                };
                let galley = painter.layout_no_wrap(s.text.clone(), font.clone(), color);
                let w = galley.size().x;
                if s.hit && colors.len() > 21 {
                    painter.rect_filled(
                        Rect::from_min_size(pos2(x, rr.top()), vec2(w, line_h)),
                        0.0,
                        colors[21],
                    );
                }
                let y = rr.center().y - galley.size().y / 2.0;
                if s.bold {
                    painter.galley(pos2(x + 0.5, y), galley.clone(), color);
                }
                painter.galley(pos2(x, y), galley, color);
                x += w;
                if x > rr.right() {
                    break;
                }
            }
            if resp.hovered() && (primary_pressed || (secondary_pressed && !row.selected)) {
                *focus = Focus::Log;
                log_action(
                    q,
                    format!(
                        "press:{i}:{}:{}",
                        if mods.shift { "1" } else { "0" },
                        if mods.command || mods.ctrl { "1" } else { "0" }
                    ),
                );
            }
            if resp.secondary_clicked() {
                open_menu = ctx.pointer_interact_pos();
            }
        }
    });
    drop(rows);
    // Below the lines, the context menu too.
    let below = Rect::from_min_max(
        pos2(
            list_rect.left(),
            (out.inner_rect.top() + n as f32 * line_h - out.state.clamped_offset().y)
                .max(list_rect.top()),
        ),
        list_rect.max,
    );
    if below.height() > 1.0 {
        let r = ui.interact(below, id.with("below"), Sense::click());
        if r.hovered() && primary_pressed {
            *focus = Focus::Log;
        }
        if r.secondary_clicked() {
            open_menu = ctx.pointer_interact_pos();
        }
    }
    // Follow mode tracks where the user leaves the list; new lines only snap it back down.
    let content = out.content_size.y;
    let view = out.inner_rect.height();
    let offset = out.state.clamped_offset().y;
    let at_end = offset >= content - view - 4.0;
    let user_scrolled =
        !forced && (content - l.last_content).abs() < 0.5 && (offset - l.last_offset).abs() > 0.5;
    if user_scrolled && at_end != state.follow {
        log_action(q, if at_end { "follow:1" } else { "follow:0" });
    }
    l.last_offset = offset;
    l.last_content = content;

    if *focus == Focus::Log {
        keys.take(|k| {
            let key = k.0.as_str();
            if k.1 && (key == "c" || key == "C") {
                log_action(q, "copy");
                true
            } else if k.1 && (key == "a" || key == "A") {
                log_action(q, "select_all");
                true
            } else if key == String::from(Key::End) {
                log_action(q, "jump");
                true
            } else {
                false
            }
        });
    }

    menu_at(ui, id.with("menu"), open_menu, |ui| {
        if item_enabled(ui, state.selected_count > 0, &tr("Copy")) {
            log_action(q, "copy");
        }
        if item(ui, &tr("Select All")) {
            log_action(q, "select_all");
        }
        ui.separator();
        if item(ui, &tr("Clear")) {
            log_action(q, "clear");
        }
    });
}
