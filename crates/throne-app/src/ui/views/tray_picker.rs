//! TrayPicker (ui/tray_picker.slint, `TrayProfileSelector`): the tray's profile or routing picker. Profiles: the
//! groups (a click opens one), the running profile's Stop button, a search over every profile, twelve rows a page;
//! routing: the routing profiles, searched and paged the same way. A click (or Enter on the selected row) picks.

use egui::{Key, Modifiers, RichText, Sense, vec2};

use super::Pending;
use super::kit::{self, Height, transparentize};
use super::widgets::{palette, tr};
use crate::ui::core::*;

fn act(q: &mut Pending, a: impl Into<String>) {
    q.action(format!("tpk:{}", a.into()));
}

pub fn draw(ctx: &egui::Context, w: &MainWindow, q: &mut Pending) {
    let pal = palette();
    let mut p = w.state.props.borrow_mut();
    let view = p.tp_view.clone();
    let items = p.tp_items.rows().clone();
    let n = items.len() as i32;
    let (up, down, enter) = ctx.input_mut(|i| {
        (
            i.consume_key(Modifiers::NONE, Key::ArrowUp),
            i.consume_key(Modifiers::NONE, Key::ArrowDown),
            i.consume_key(Modifiers::NONE, Key::Enter),
        )
    });
    if down {
        p.tp_current = (p.tp_current + 1).min(n - 1);
    }
    if up {
        p.tp_current = (p.tp_current - 1).max(0);
    }
    if enter {
        act(q, format!("pick:{}", p.tp_current));
    }
    let first = kit::opened(ctx, "tray-picker");
    let height = 520.0_f32.min(ctx.content_rect().height() - 40.0);
    let (_, closing) = kit::overlay(ctx, "tray-picker", 340.0, Height::Max(height), |ui| {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            if view.back
                && ui
                    .add_sized(vec2(28.0, 24.0), egui::Button::new("◀"))
                    .clicked()
            {
                act(q, "back");
            }
            ui.add(
                egui::Label::new(
                    RichText::new(view.title.as_str())
                        .strong()
                        .family(crate::ui::views::widgets::bold()),
                )
                .truncate(),
            );
        });
        let r = ui.add(
            egui::TextEdit::singleline(&mut p.tp_query)
                .hint_text(tr("Search"))
                .desired_width(f32::INFINITY),
        );
        if first {
            r.request_focus();
        }
        if r.changed() {
            act(q, "search");
        }
        if !view.stop.is_empty()
            && ui
                .add_sized(
                    vec2(ui.available_width(), 26.0),
                    egui::Button::new(view.stop.as_str()),
                )
                .clicked()
        {
            act(q, "stop");
        }
        let current = p.tp_current;
        let pager_h = if view.page.is_empty() { 0.0 } else { 34.0 };
        let list_h = ui.available_height() - pager_h;
        let (list, _) = ui.allocate_exact_size(vec2(ui.available_width(), list_h), Sense::hover());
        let mut lui = ui.new_child(egui::UiBuilder::new().max_rect(list));
        let name = if view.title.is_empty() {
            tr("Select profile")
        } else {
            view.title.clone()
        };
        kit::a11y::list(&lui, egui::accesskit::Role::ListBox, &name);
        lui.spacing_mut().item_spacing.y = 0.0;
        for (i, item) in items.iter().enumerate() {
            let i = i as i32;
            let sense = if item.enabled {
                Sense::click()
            } else {
                Sense::hover()
            };
            let (rect, resp) = lui.allocate_exact_size(vec2(list.width(), 28.0), sense);
            kit::a11y::Item::option(item.text.as_str())
                .selected(i == current && item.enabled)
                .enabled(item.enabled)
                .apply(&resp);
            let bg = if i == current && item.enabled {
                pal.selection_background
            } else if resp.hovered() && item.enabled {
                pal.alternate_background
            } else {
                egui::Color32::TRANSPARENT
            };
            lui.painter().rect_filled(rect, 0.0, bg);
            let color = if !item.enabled {
                transparentize(pal.foreground, 0.5)
            } else if i == current {
                pal.selection_foreground
            } else {
                pal.foreground
            };
            kit::paint_elided(
                &lui,
                rect.shrink2(vec2(8.0, 0.0)),
                &item.text,
                &egui::TextStyle::Body.resolve(lui.style()),
                color,
                egui::Align::Min,
            );
            if resp.clicked() {
                act(q, format!("pick:{i}"));
            }
        }
        if !view.page.is_empty() {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                if ui
                    .add_enabled(view.prev, egui::Button::new("◀").min_size(vec2(36.0, 24.0)))
                    .clicked()
                {
                    act(q, "prev");
                }
                let mid = ui.available_width() - 42.0;
                ui.allocate_ui_with_layout(
                    vec2(mid, 24.0),
                    egui::Layout::centered_and_justified(egui::Direction::LeftToRight),
                    |ui| ui.label(view.page.as_str()),
                );
                if ui
                    .add_enabled(view.next, egui::Button::new("▶").min_size(vec2(36.0, 24.0)))
                    .clicked()
                {
                    act(q, "next");
                }
            });
        }
    });
    if closing.outside || closing.escape {
        act(q, "close");
    }
}
