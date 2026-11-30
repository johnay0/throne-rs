//! 1.4.5's JSON editor (ui/json_edit.slint: `JsonCodeEdit`, `JsonIssueList`, `JsonEditorDialog`): a monospace text
//! with line numbers and a gutter dot on each line holding a problem, the problems list (a click selects the
//! place), the status line and Format; Enter keeps the indentation, braces, brackets and quotes close as they are
//! typed (the controller edits, `key:`). Beside the text the outline (a click jumps there), and completion
//! (Ctrl+Space or Complete) listing what the schema allows at the cursor. Every event is a `je:` action for
//! `controller::json_edit_gui`; `pane` is shared with the profile editor's JSON modes.

use std::sync::Arc;

use egui::{Color32, Id, RichText, Sense, Ui, vec2};

use super::Pending;
use super::kit::{self, Height, byte_offset, char_index, faded, transparentize};
use super::widgets::{palette, tr};
use crate::JsonPaneView;
use crate::ui::core::*;

const FONT_SIZE: f32 = 12.0;
const ERROR_DOT: Color32 = Color32::from_rgb(0xc6, 0x28, 0x28);

#[derive(Clone)]
struct PaneState {
    show_outline: bool,
    selected: i32,
    jump_serial: Option<i32>,
    completion_serial: Option<i32>,
}

impl Default for PaneState {
    fn default() -> Self {
        Self {
            show_outline: true,
            selected: 0,
            jump_serial: None,
            completion_serial: None,
        }
    }
}

fn act(q: &mut Pending, a: String) {
    q.action(format!("je:{a}"));
}

/// `JsonPane`: the editor with its outline, completion list, problems and status line, editing `text`; screen
/// readers call the editor `name` (the dialog's title).
pub fn pane(
    ui: &mut Ui,
    q: &mut Pending,
    id: &str,
    name: &str,
    view: &JsonPaneView,
    text: &mut String,
) {
    let ctx = ui.ctx().clone();
    let pal = palette();
    let sid = Id::unique(("json_pane", id));
    let edit_id = sid.with("edit");
    let mut st: PaneState = ctx.data(|d| d.get_temp(sid)).unwrap_or_default();
    // The controller moved the cursor (a problem or outline row, or its own edit).
    let mut jump = None;
    match st.jump_serial {
        Some(s) if s == view.jump_serial => {}
        Some(_) => {
            st.jump_serial = Some(view.jump_serial);
            jump = Some((view.jump_start, view.jump_end));
        }
        None => st.jump_serial = Some(view.jump_serial),
    }
    if st.completion_serial != Some(view.completion_serial) {
        st.completion_serial = Some(view.completion_serial);
        st.selected = 0;
    }
    if let Some((a, b)) = jump {
        let mut s = egui::TextEdit::load_state(&ctx, edit_id).unwrap_or_default();
        let (a, b) = (
            char_index(text, a.max(0) as usize),
            char_index(text, b.max(0) as usize),
        );
        s.cursor.set_char_range(Some(egui::text::CCursorRange::two(
            egui::text::CCursor::new(a),
            egui::text::CCursor::new(b),
        )));
        egui::TextEdit::store_state(&ctx, edit_id, s);
        ctx.memory_mut(|m| m.request_focus(edit_id));
    }
    // The cursor and selection as the controller counts them (bytes).
    let (cursor, anchor) = egui::TextEdit::load_state(&ctx, edit_id)
        .and_then(|s| s.cursor.char_range())
        .map_or((text.len(), text.len()), |r| {
            (
                byte_offset(text, r.primary.index.0),
                byte_offset(text, r.secondary.index.0),
            )
        });
    // Keys the pane handles before the text sees them.
    if ctx.memory(|m| m.has_focus(edit_id)) {
        use egui::{Key, Modifiers};
        let n = view.completion.len() as i32;
        ui.input_mut(|i| {
            if view.completion_open {
                if i.consume_key(Modifiers::NONE, Key::ArrowUp) {
                    st.selected = (st.selected - 1).max(0);
                }
                if i.consume_key(Modifiers::NONE, Key::ArrowDown) {
                    st.selected = (st.selected + 1).min(n - 1).max(0);
                }
                if n > 0
                    && (i.consume_key(Modifiers::NONE, Key::Enter)
                        || i.consume_key(Modifiers::NONE, Key::Tab))
                {
                    act(q, format!("pick:{}", st.selected));
                }
                if i.consume_key(Modifiers::NONE, Key::Escape) {
                    act(q, "close".into());
                }
            }
            if i.consume_key(Modifiers::CTRL, Key::Space) {
                act(q, format!("complete:{cursor}"));
            }
            let m = i.modifiers;
            if view.read_only || cursor != anchor || m.ctrl || m.alt || m.mac_cmd {
                return;
            }
            if i.consume_key(Modifiers::NONE, Key::Enter) {
                act(q, format!("key:{cursor}:\n"));
            }
            if !m.shift && i.consume_key(Modifiers::NONE, Key::Backspace) {
                act(q, format!("key:{cursor}:\u{8}"));
            }
            // Braces, brackets and quotes as typed: the controller closes them.
            let mut typed = None;
            i.events.retain(|e| match e {
                egui::Event::Text(t)
                    if typed.is_none() && matches!(t.as_str(), "{" | "[" | "\"" | "}" | "]") =>
                {
                    typed = Some(t.clone());
                    false
                }
                _ => true,
            });
            if let Some(t) = typed {
                act(q, format!("key:{cursor}:{t}"));
            }
        });
    }
    let problems_h = if view.problems.is_empty() {
        0.0
    } else {
        (view.problems.len() as f32 * 22.0 + 4.0).min(110.0) + 6.0
    };
    let status_h = 28.0;
    let body_h = (ui.available_height() - problems_h - status_h).max(80.0);
    let width = ui.available_width();
    let outline_w = if st.show_outline { 220.0 + 6.0 } else { 0.0 };
    let mut caret: Option<egui::Pos2> = None;
    let mut code_rect = egui::Rect::NOTHING;
    ui.allocate_ui_with_layout(
        vec2(width, body_h),
        egui::Layout::left_to_right(egui::Align::Min),
        |ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            let code_w = width - outline_w;
            let (rect, _) = ui.allocate_exact_size(vec2(code_w, body_h), Sense::hover());
            code_rect = rect;
            let mut child = ui.new_child(
                egui::UiBuilder::new()
                    .max_rect(rect)
                    .layout(egui::Layout::top_down(egui::Align::Min)),
            );
            caret = code_text(&mut child, q, name, view, text, edit_id, cursor, rect);
            if st.show_outline {
                outline(ui, q, view, body_h);
            }
        },
    );
    // The completion list, under the cursor.
    if view.completion_open
        && let Some(c) = caret
    {
        completion_list(ui, q, view, &mut st, c, code_rect);
    }
    // `JsonIssueList`: shown while there are problems, a click goes to the place.
    if !view.problems.is_empty() {
        let h = problems_h - 6.0;
        let problems = view.problems.rows().clone();
        egui::ScrollArea::vertical()
            .id_salt((id, "problems"))
            .max_height(h)
            .min_scrolled_height(h)
            .auto_shrink([false, true])
            .show_rows(ui, 22.0, problems.len(), |ui, range| {
                kit::a11y::list(ui, egui::accesskit::Role::List, &tr("Problems"));
                ui.spacing_mut().item_spacing.y = 0.0;
                for i in range {
                    let p = &problems[i];
                    let (rect, r) =
                        ui.allocate_exact_size(vec2(ui.available_width(), 22.0), Sense::click());
                    let tone = if p.error { tr("Error") } else { tr("Warning") };
                    kit::a11y::Item::list_item(p.text.as_str())
                        .description(tone)
                        .apply(&r);
                    let bg = if r.hovered() {
                        faded(0.92)
                    } else if i % 2 == 1 {
                        pal.alternate_background
                    } else {
                        Color32::TRANSPARENT
                    };
                    ui.painter().rect_filled(rect, 0, bg);
                    let dot = if p.error { ERROR_DOT } else { kit::WARNING };
                    let font = egui::TextStyle::Body.resolve(ui.style());
                    ui.painter().text(
                        egui::pos2(rect.left() + 6.0, rect.center().y),
                        egui::Align2::LEFT_CENTER,
                        "●",
                        font.clone(),
                        dot,
                    );
                    let galley = egui::WidgetText::from(p.text.as_str()).into_galley(
                        ui,
                        Some(egui::TextWrapMode::Truncate),
                        rect.width() - 30.0,
                        egui::TextStyle::Body,
                    );
                    let y = rect.center().y - galley.size().y / 2.0;
                    ui.painter()
                        .galley(egui::pos2(rect.left() + 24.0, y), galley, pal.foreground);
                    if r.clicked() {
                        act(q, format!("problem:{i}"));
                    }
                }
            });
    }
    // The status line and its buttons.
    ui.horizontal(|ui| {
        let color = match view.status_tone {
            3 => kit::ERROR,
            2 => kit::WARNING,
            1 => kit::SUCCESS_TONE,
            _ => faded(0.4),
        };
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            if !view.read_only && small_button(ui, &tr("Format"), false).clicked() {
                act(q, "format".into());
            }
            if small_button(ui, &tr("Outline"), st.show_outline).clicked() {
                st.show_outline = !st.show_outline;
            }
            if view.can_complete
                && !view.read_only
                && small_button(ui, &tr("Complete (Ctrl+Space)"), false).clicked()
            {
                act(q, format!("complete:{cursor}"));
            }
            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                ui.add(egui::Label::new(RichText::new(&view.status).color(color)).truncate());
            });
        });
    });
    ctx.data_mut(|d| d.insert_temp(sid, st));
}

/// `SmallButton`: flat, lit while hovered or `active` (a toggle's pressed state to screen readers).
fn small_button(ui: &mut Ui, text: &str, active: bool) -> egui::Response {
    let pal = palette();
    let galley = egui::WidgetText::from(text).into_galley(
        ui,
        Some(egui::TextWrapMode::Extend),
        f32::INFINITY,
        egui::TextStyle::Body,
    );
    let size = vec2(galley.size().x + 16.0, 24.0);
    let (rect, r) = ui.allocate_exact_size(size, Sense::click());
    r.widget_info(|| {
        if active {
            egui::WidgetInfo::selected(egui::accesskit::Role::Button, true, true, text)
        } else {
            egui::WidgetInfo::labeled(egui::accesskit::Role::Button, true, text)
        }
    });
    if r.hovered() || active {
        ui.painter().rect_filled(rect, 4, faded(0.9));
    }
    ui.painter()
        .galley(rect.center() - galley.size() / 2.0, galley, pal.foreground);
    r
}

/// `CodeText`: the text with its gutter of line numbers and problem dots; where the caret is drawn.
#[allow(clippy::too_many_arguments)]
fn code_text(
    ui: &mut Ui,
    q: &mut Pending,
    name: &str,
    view: &JsonPaneView,
    text: &mut String,
    edit_id: Id,
    cursor: usize,
    rect: egui::Rect,
) -> Option<egui::Pos2> {
    let pal = palette();
    let font = egui::FontId::monospace(FONT_SIZE);
    let digits = view.digits.max(2) as f32;
    let gutter_w = 18.0 + FONT_SIZE * 0.62 * digits;
    let focused = ui.memory(|m| m.has_focus(edit_id));
    let border = if focused {
        pal.accent_background
    } else {
        pal.border
    };
    ui.painter().rect(
        rect,
        4,
        pal.control_background,
        egui::Stroke::new(1.0, border),
        egui::StrokeKind::Inside,
    );
    let inner = rect.shrink(1.0);
    let gutter = egui::Rect::from_min_size(inner.min, vec2(gutter_w, inner.height()));
    let text_rect = egui::Rect::from_min_max(egui::pos2(gutter.right(), inner.top()), inner.max);
    let mut child = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(text_rect)
            .layout(egui::Layout::top_down(egui::Align::Min)),
    );
    let mut caret = None;
    let mut rows: Vec<f32> = Vec::new();
    let before = text.clone();
    let out = egui::ScrollArea::both()
        .id_salt(edit_id.with("scroll"))
        .auto_shrink([false, false])
        .show(&mut child, |ui| {
            let fg = pal.foreground;
            let font2 = font.clone();
            let mut layouter =
                move |ui: &Ui, buf: &dyn egui::TextBuffer, _w: f32| -> Arc<egui::Galley> {
                    ui.fonts_mut(|f| f.layout_no_wrap(buf.as_str().to_owned(), font2.clone(), fg))
                };
            let o = egui::TextEdit::multiline(text)
                .id(edit_id)
                .font(font.clone())
                .code_editor()
                .frame(egui::Frame::NONE)
                .margin(egui::Margin::symmetric(6, 4))
                .interactive(true)
                .hint_text(view.placeholder.as_str())
                .desired_width(f32::INFINITY)
                .min_size(ui.available_size())
                .layouter(&mut layouter)
                .show(ui);
            for r in &o.galley.rows {
                rows.push(o.galley_pos.y + r.pos.y);
            }
            let at = o
                .cursor_range
                .map_or(egui::text::CCursor::new(char_index(&before, cursor)), |r| {
                    r.primary
                });
            let c = o.galley.pos_from_cursor(at);
            caret = Some(o.galley_pos + c.left_bottom().to_vec2());
            o.response.response.accessible_name(name)
        });
    let _ = out;
    if view.read_only && *text != before {
        *text = before;
    } else if *text != before {
        act(
            q,
            format!("edited:{}", cursor_after_edit(ui, edit_id, text, cursor)),
        );
    }
    // The gutter, following the text's scrolling.
    let painter = ui.painter().with_clip_rect(gutter);
    painter.rect_filled(gutter, 0, pal.alternate_background);
    let row_h = rows
        .windows(2)
        .next()
        .map_or(FONT_SIZE * 1.3, |w| w[1] - w[0]);
    let column = |s: &str, x: f32, align: egui::Align2, color: Color32| {
        for (i, line) in s.split('\n').enumerate() {
            if line.is_empty() {
                continue;
            }
            let Some(&y) = rows.get(i) else { break };
            if y + row_h < gutter.top() || y > gutter.bottom() {
                continue;
            }
            painter.text(egui::pos2(x, y), align, line, font.clone(), color);
        }
    };
    column(
        &view.error_marks,
        gutter.left() + 4.0,
        egui::Align2::LEFT_TOP,
        ERROR_DOT,
    );
    column(
        &view.warning_marks,
        gutter.left() + 4.0,
        egui::Align2::LEFT_TOP,
        kit::WARNING,
    );
    column(
        &view.lines,
        gutter.right() - 4.0,
        egui::Align2::RIGHT_TOP,
        faded(0.55),
    );
    caret.filter(|c| text_rect.contains(*c - vec2(0.0, 1.0)))
}

/// The cursor (bytes) after an edit, as the controller counts it.
fn cursor_after_edit(ui: &Ui, edit_id: Id, text: &str, fallback: usize) -> usize {
    egui::TextEdit::load_state(ui.ctx(), edit_id)
        .and_then(|s| s.cursor.char_range())
        .map_or(fallback, |r| byte_offset(text, r.primary.index.0))
}

/// The outline beside the text: a row per key, indented by depth, coloured by the problems inside.
fn outline(ui: &mut Ui, q: &mut Pending, view: &JsonPaneView, height: f32) {
    let pal = palette();
    let (rect, _) = ui.allocate_exact_size(vec2(220.0, height), Sense::hover());
    ui.painter().rect_stroke(
        rect,
        4,
        egui::Stroke::new(1.0, pal.border),
        egui::StrokeKind::Inside,
    );
    let mut ui = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(rect.shrink(4.0))
            .layout(egui::Layout::top_down(egui::Align::Min)),
    );
    ui.spacing_mut().item_spacing.y = 0.0;
    ui.allocate_ui_with_layout(
        vec2(212.0, 22.0),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            ui.label(
                RichText::new(tr("Outline"))
                    .strong()
                    .family(crate::ui::views::widgets::bold()),
            )
        },
    );
    let rows = view.outline.rows().clone();
    if rows.is_empty() {
        kit::text(&mut ui, &view.outline_note, faded(0.45), 11.0);
    }
    egui::ScrollArea::vertical()
        .id_salt("json_outline")
        .auto_shrink([false, false])
        .show_rows(&mut ui, 22.0, rows.len(), |ui, range| {
            kit::a11y::list(ui, egui::accesskit::Role::Tree, &tr("Outline"));
            for i in range {
                let row = &rows[i];
                let (rect, r) =
                    ui.allocate_exact_size(vec2(ui.available_width(), 22.0), Sense::click());
                kit::a11y::Item::new(
                    egui::accesskit::Role::TreeItem,
                    kit::a11y::join([&row.label, &row.detail]),
                )
                .level(row.depth.max(0) as usize + 1)
                .apply(&r);
                if r.hovered() {
                    ui.painter().rect_filled(rect, 0, faded(0.92));
                }
                let color = match row.problem {
                    2 => kit::ERROR,
                    1 => kit::WARNING,
                    _ => pal.foreground,
                };
                let x = rect.left() + 4.0 + row.depth as f32 * 12.0;
                let label = egui::WidgetText::from(RichText::new(&row.label).color(color))
                    .into_galley(
                        ui,
                        Some(egui::TextWrapMode::Truncate),
                        (rect.right() - x - 4.0).max(10.0),
                        egui::TextStyle::Body,
                    );
                let lw = label.size().x;
                ui.painter().galley(
                    egui::pos2(x, rect.center().y - label.size().y / 2.0),
                    label,
                    color,
                );
                let dx = x + lw + 6.0;
                if dx < rect.right() - 8.0 {
                    let detail = egui::WidgetText::from(
                        RichText::new(&row.detail).size(11.0).color(faded(0.5)),
                    )
                    .into_galley(
                        ui,
                        Some(egui::TextWrapMode::Truncate),
                        rect.right() - dx - 4.0,
                        egui::TextStyle::Body,
                    );
                    ui.painter().galley(
                        egui::pos2(dx, rect.center().y - detail.size().y / 2.0),
                        detail,
                        pal.foreground,
                    );
                }
                if r.clicked() {
                    act(q, format!("outline:{i}"));
                }
            }
        });
}

/// The completion list at the caret: below it, or above when there is no room.
fn completion_list(
    ui: &mut Ui,
    q: &mut Pending,
    view: &JsonPaneView,
    st: &mut PaneState,
    caret: egui::Pos2,
    area: egui::Rect,
) {
    let pal = palette();
    let items = view.completion.rows().clone();
    let w = (area.width() - 8.0).min(380.0);
    let h = if items.is_empty() {
        30.0
    } else {
        items.len().min(8) as f32 * 24.0 + 6.0
    };
    let x = caret.x.min(area.right() - w - 4.0).max(area.left());
    let below = caret.y + 4.0;
    let y = if below + h > area.bottom() {
        (caret.y - 18.0 - h - 2.0).max(area.top())
    } else {
        below
    };
    egui::Area::new(Id::unique("json_completion"))
        .order(egui::Order::Foreground)
        .fixed_pos(egui::pos2(x, y))
        .show(ui.ctx(), |ui| {
            egui::Frame::new()
                .fill(pal.background)
                .stroke(egui::Stroke::new(1.0, pal.border))
                .corner_radius(4)
                .inner_margin(egui::Margin::symmetric(0, 3))
                .shadow(egui::Shadow {
                    offset: [0, 2],
                    blur: 6,
                    spread: 0,
                    color: Color32::from_black_alpha(64),
                })
                .show(ui, |ui| {
                    ui.set_width(w);
                    if items.is_empty() {
                        ui.allocate_ui_with_layout(
                            vec2(w, 24.0),
                            egui::Layout::left_to_right(egui::Align::Center),
                            |ui| {
                                ui.add_space(8.0);
                                ui.label(RichText::new(&view.completion_note).color(faded(0.4)));
                            },
                        );
                        return;
                    }
                    egui::ScrollArea::vertical()
                        .max_height(h - 6.0)
                        .auto_shrink([false, true])
                        .show_rows(ui, 24.0, items.len(), |ui, range| {
                            kit::a11y::list(ui, egui::accesskit::Role::ListBox, &tr("Completions"));
                            ui.spacing_mut().item_spacing.y = 0.0;
                            for i in range {
                                let item = &items[i];
                                let (rect, r) =
                                    ui.allocate_exact_size(vec2(w, 24.0), Sense::click());
                                let sel = i as i32 == st.selected;
                                kit::a11y::Item::option(item.label.as_str())
                                    .selected(sel)
                                    .description(item.detail.as_str())
                                    .apply(&r);
                                let bg = if sel {
                                    pal.accent_background
                                } else if r.hovered() {
                                    faded(0.92)
                                } else {
                                    Color32::TRANSPARENT
                                };
                                ui.painter().rect_filled(rect, 0, bg);
                                let fg = if sel {
                                    pal.accent_foreground
                                } else {
                                    pal.foreground
                                };
                                let label = ui.fonts_mut(|f| {
                                    f.layout_no_wrap(
                                        item.label.clone(),
                                        egui::FontId::monospace(FONT_SIZE),
                                        fg,
                                    )
                                });
                                let lw = label.size().x;
                                ui.painter().galley(
                                    egui::pos2(
                                        rect.left() + 8.0,
                                        rect.center().y - label.size().y / 2.0,
                                    ),
                                    label,
                                    fg,
                                );
                                let dc = if sel {
                                    transparentize(fg, 0.2)
                                } else {
                                    faded(0.45)
                                };
                                let detail = egui::WidgetText::from(
                                    RichText::new(&item.detail).size(11.0).color(dc),
                                )
                                .into_galley(
                                    ui,
                                    Some(egui::TextWrapMode::Truncate),
                                    (rect.width() - lw - 34.0).max(10.0),
                                    egui::TextStyle::Body,
                                );
                                ui.painter().galley(
                                    egui::pos2(
                                        rect.right() - 8.0 - detail.size().x,
                                        rect.center().y - detail.size().y / 2.0,
                                    ),
                                    detail,
                                    dc,
                                );
                                if sel {
                                    r.scroll_to_me(None);
                                }
                                if r.clicked() {
                                    act(q, format!("pick:{i}"));
                                }
                            }
                        });
                });
        });
}

/// `JsonEditorDialog`: the editor on a JSON object, with OK and Cancel; closed when `je-title` is empty.
pub fn draw(ctx: &egui::Context, w: &MainWindow, q: &mut Pending) {
    let mut p = w.state.props.borrow_mut();
    let title = p.je_title.clone();
    let view = p.je_view.clone();
    let height = (ctx.content_rect().height() - 40.0).min(600.0);
    kit::box_overlay(ctx, "json_editor", 900.0, Height::Max(height), |ui| {
        let (_, clicked) = kit::with_footer(
            ui,
            |ui| kit::right_buttons(ui, &[&tr("Cancel"), &tr("OK")], 1),
            |ui| {
                kit::title(ui, &title);
                pane(ui, q, "dialog", &title, &view, &mut p.je_text);
            },
        );
        match clicked {
            Some(1) => act(q, "ok".into()),
            Some(_) => act(q, "cancel".into()),
            None => {}
        }
    });
}
