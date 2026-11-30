//! CommandPaletteDialog (ui/palette.slint, `CommandPalette`): a search field over menu commands and settings, the
//! matches below it under their headings; Up/Down move, Enter runs, Escape closes. A checkable command shows a
//! switch, a command with a shortcut its keys as caps (`PaletteDelegate`).

use std::cell::RefCell;

use egui::{Color32, FontId, Key, Modifiers, Rect, Sense, Stroke, Ui, pos2, vec2};

use super::Pending;
use super::kit::{self, Height, transparentize};
use super::widgets::{palette, tr};
use crate::ui::core::*;

#[derive(Default)]
struct Local {
    watch: Option<String>,
    current: Option<i32>,
}

thread_local! {
    static LOCAL: RefCell<Local> = RefCell::default();
}

/// A shortcut's key, drawn as a cap; its width.
fn key_cap(ui: &Ui, right: f32, cy: f32, text: &str, ink: Color32) -> f32 {
    let g = ui
        .painter()
        .layout_no_wrap(text.to_owned(), FontId::proportional(11.0), ink);
    let size = g.size() + vec2(10.0, 4.0);
    let r = Rect::from_min_size(pos2(right - size.x, cy - size.y / 2.0), size);
    ui.painter().rect_stroke(
        r,
        3.0,
        Stroke::new(1.0, transparentize(ink, 0.5)),
        egui::StrokeKind::Inside,
    );
    ui.painter().galley(r.min + vec2(5.0, 2.0), g, ink);
    size.x
}

/// A checkable command's state: a small track with its knob at the "on" or "off" end.
fn switch(ui: &Ui, right: f32, cy: f32, on: bool, selected: bool, dim: bool) {
    let p = palette();
    let k = if dim { 0.5 } else { 1.0 };
    let track = Rect::from_min_size(pos2(right - 26.0, cy - 6.5), vec2(26.0, 13.0));
    let bg = if on {
        if selected {
            p.selection_foreground
        } else {
            p.accent_background
        }
    } else {
        transparentize(p.foreground, 0.6)
    };
    ui.painter().rect_filled(track, 6.5, bg.gamma_multiply(k));
    let knob = if on {
        if selected {
            p.accent_background
        } else {
            p.accent_foreground
        }
    } else {
        p.foreground
    };
    let x = if on {
        track.right() - 2.0 - 4.5
    } else {
        track.left() + 2.0 + 4.5
    };
    ui.painter()
        .circle_filled(pos2(x, cy), 4.5, knob.gamma_multiply(k));
}

pub fn draw(ctx: &egui::Context, w: &MainWindow, q: &mut Pending) {
    LOCAL.with_borrow_mut(|l| draw_with(ctx, w, q, l));
}

fn draw_with(ctx: &egui::Context, w: &MainWindow, q: &mut Pending, l: &mut Local) {
    let pal = palette();
    let first = kit::opened(ctx, "palette");
    if first {
        l.watch = None;
        l.current = None;
    }
    let mut p = w.state.props.borrow_mut();
    // Something the rows show changed elsewhere: the rows are built again (`queueRefilter`).
    let watch = format!(
        "{}{}{}{}{}{}",
        if p.autorun { "a" } else { "" },
        if p.remember_last { "r" } else { "" },
        if p.allow_lan { "l" } else { "" },
        if p.adblock { "b" } else { "" },
        if p.exit_warp { "w" } else { "" },
        if p.updater_available { "u" } else { "" },
    );
    if l.watch.as_ref().is_some_and(|w| *w != watch) {
        q.action("palette_refresh");
    }
    l.watch = Some(watch);

    // Up/Down move, Enter runs, before the field sees them.
    let (up, down, enter) = ctx.input_mut(|i| {
        (
            i.consume_key(Modifiers::NONE, Key::ArrowUp),
            i.consume_key(Modifiers::NONE, Key::ArrowDown),
            i.consume_key(Modifiers::NONE, Key::Enter),
        )
    });
    if up {
        q.push(|w| w.invoke_palette_moved(-1));
    }
    if down {
        q.push(|w| w.invoke_palette_moved(1));
    }
    if enter {
        let cur = p.palette_current;
        q.push(move |w| w.invoke_palette_activated(cur));
    }
    let rows = p.palette_rows.rows().clone();
    let current = p.palette_current;
    let scroll_to_current = l.current != Some(current);
    l.current = Some(current);

    let screen_h = ctx.content_rect().height();
    let height = 460.0_f32.min(screen_h - 100.0);
    let (_, closing) = kit::Overlay::new("palette", 640.0, Height::Max(height))
        .top(60.0)
        .show(ctx, |ui| {
            ui.spacing_mut().item_spacing.y = 6.0;
            let r = ui
                .add(
                    egui::TextEdit::singleline(&mut p.palette_query)
                        .hint_text(tr("Search settings"))
                        .desired_width(f32::INFINITY),
                )
                .accessible_name(tr("Search settings"));
            if first || !r.has_focus() && ui.memory(|m| m.focused().is_none()) {
                r.request_focus();
            }
            if r.changed() {
                let t = p.palette_query.clone();
                q.push(move |w| w.invoke_palette_edited(t));
            }
            let footer_h = 18.0;
            let list_h = ui.available_height() - footer_h - 6.0;
            egui::ScrollArea::vertical()
                .id_salt("palette-list")
                .max_height(list_h)
                .min_scrolled_height(list_h)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    kit::a11y::list(ui, egui::accesskit::Role::ListBox, &tr("Commands"));
                    ui.spacing_mut().item_spacing.y = 0.0;
                    for (i, row) in rows.iter().enumerate() {
                        row_ui(ui, i as i32, row, current, scroll_to_current, q);
                    }
                });
            ui.add(
                egui::Label::new(
                    egui::RichText::new(tr(
                        "↑↓ move · Enter run · Esc close · > commands only · @ settings only",
                    ))
                    .size(11.0)
                    .color(transparentize(pal.foreground, 0.35)),
                )
                .truncate(),
            );
        });
    if closing.escape || closing.outside {
        p.palette_open = false;
    }
}

fn row_ui(
    ui: &mut Ui,
    i: i32,
    row: &crate::PaletteRow,
    current: i32,
    scroll_to_current: bool,
    q: &mut Pending,
) {
    let pal = palette();
    let h = if row.header { 26.0 } else { 34.0 };
    let sense = if row.header {
        Sense::hover()
    } else {
        Sense::click()
    };
    let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), h), sense);
    let selected = i == current;
    let label = format!("{}{}{}", row.before, row.matched, row.after);
    if row.header {
        kit::a11y::Item::new(egui::accesskit::Role::Heading, label).apply(&resp);
    } else {
        // The path (or why it is blocked) and the shortcut describe it; its switch is its checked state.
        let keys = row.keys.rows().join("+");
        let path = if row.blocked.is_empty() {
            &row.path
        } else {
            &row.blocked
        };
        let mut item = kit::a11y::Item::option(label)
            .selected(selected)
            .enabled(!row.disabled)
            .description(kit::a11y::join([path.as_str(), &keys]));
        if row.state >= 0 {
            item = item.checked(row.state == 1);
        }
        item.apply(&resp);
    }
    if selected {
        ui.painter()
            .rect_filled(rect, 4.0, pal.selection_background);
        if scroll_to_current {
            ui.scroll_to_rect(rect, None);
        }
    }
    if row.header {
        let g = ui.painter().layout_no_wrap(
            row.before.clone(),
            FontId::proportional(11.0),
            transparentize(pal.foreground, 0.4),
        );
        let pos = pos2(rect.left() + 6.0, rect.center().y - g.size().y / 2.0);
        ui.painter().galley(pos, g.clone(), pal.foreground);
        ui.painter().galley(pos + vec2(0.5, 0.0), g, pal.foreground);
        return;
    }
    let text_color = if !row.blocked.is_empty() || row.disabled {
        transparentize(pal.foreground, 0.55)
    } else if selected {
        pal.selection_foreground
    } else {
        pal.foreground
    };
    let inner = rect.shrink2(vec2(10.0, 0.0));
    let font = egui::TextStyle::Body.resolve(ui.style());
    // The label keeps its width; the path gives way.
    let mut x = inner.left();
    for (t, bold) in [
        (&row.before, false),
        (&row.matched, true),
        (&row.after, false),
    ] {
        if t.is_empty() {
            continue;
        }
        let g = ui
            .painter()
            .layout_no_wrap(t.clone(), font.clone(), text_color);
        let pos = pos2(x, inner.center().y - g.size().y / 2.0);
        if bold {
            ui.painter()
                .galley(pos + vec2(0.5, 0.0), g.clone(), text_color);
        }
        x += g.size().x;
        ui.painter().galley(pos, g, text_color);
    }
    let mut right = inner.right();
    if row.state >= 0 {
        switch(
            ui,
            right,
            inner.center().y,
            row.state == 1,
            selected,
            row.disabled,
        );
        right -= 26.0 + 12.0;
    }
    let keys = row.keys.rows().clone();
    if !keys.is_empty() {
        for k in keys.iter().rev() {
            right -= key_cap(ui, right, inner.center().y, k, text_color) + 4.0;
        }
        right -= 8.0;
    }
    let path = if row.blocked.is_empty() {
        &row.path
    } else {
        &row.blocked
    };
    let base = if selected {
        pal.selection_foreground
    } else {
        pal.foreground
    };
    kit::paint_elided(
        ui,
        Rect::from_min_max(pos2(x + 8.0, inner.top()), pos2(right, inner.bottom())),
        path,
        &FontId::proportional(11.0),
        transparentize(base, 0.4),
        egui::Align::Max,
    );
    let resp = kit::tip(resp, &row.tip);
    if resp.clicked() {
        q.push(move |w| w.invoke_palette_activated(i));
    }
}
