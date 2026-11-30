//! UpdateDialog (ui/update_dialog.slint): `DialogUpdate`, the version, the release notes as `NoteLine`s (headings,
//! paragraphs, list items, links, code, quotes, rules; links open through `update_link:`), the notice, and
//! Update / Open in browser / Close.

use egui::{Color32, RichText, vec2};

use super::Pending;
use super::kit_tools::{Btn, Height, bar, body, faded, footer, overlay, px, title, wrapped};
use super::widgets::{palette, tr};
use crate::ui::core::*;

pub fn draw(ctx: &egui::Context, w: &MainWindow, q: &mut Pending) {
    let mut p = w.state.props.borrow_mut();
    let heading = p.update_title.clone();
    let sub = p.update_heading.clone();
    let notes = p.update_notes.clone();
    let notice = p.update_notice.clone();
    let can_update = p.update_can_update;
    let mut link = None;
    let (clicked, close) = overlay(ctx, "update", 720.0, Height::Max(520.0), |ui| {
        let clicked = footer(ui, "update", |ui| {
            if !notice.is_empty() {
                wrapped(ui, &notice);
            }
            let mut right = Vec::new();
            if can_update {
                right.push(Btn::new(tr("Update"), "update").primary());
            }
            right.push(Btn::new(tr("Open in browser"), "browser"));
            right.push(Btn::new(tr("Close"), "close"));
            bar(ui, &[], &right)
        });
        body(ui, |ui| {
            title(ui, &heading);
            wrapped(ui, &sub);
            ui.add_space(4.0);
            let pal = palette();
            let size = ui.available_size();
            egui::Frame::NONE
                .fill(pal.alternate_background)
                .stroke(egui::Stroke::new(1.0, pal.border))
                .inner_margin(egui::Margin {
                    left: 8,
                    right: 4,
                    top: 8,
                    bottom: 8,
                })
                .show(ui, |ui| {
                    ui.set_min_size(size - vec2(14.0, 18.0));
                    egui::ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width() - 12.0);
                            ui.spacing_mut().item_spacing.y = 6.0;
                            for line in notes.rows().iter() {
                                if let Some(url) = note_line(ui, line) {
                                    link = Some(url);
                                }
                            }
                        });
                });
        });
        clicked
    });
    if let Some(url) = link {
        q.action(format!("update_link:{url}"));
    }
    if let Some(what) = clicked.or(close.then_some("close")) {
        p.update_title.clear();
        q.action(format!("update_{what}"));
    }
}

/// One line of the notes; the address of a link clicked.
fn note_line(ui: &mut egui::Ui, line: &crate::NoteLine) -> Option<String> {
    let pal = palette();
    let bold = |t: &str, b: bool| {
        let r = RichText::new(t);
        if b {
            r.strong().family(crate::ui::views::widgets::bold())
        } else {
            r
        }
    };
    let mut opened = None;
    match line.kind.as_str() {
        "heading" => {
            let size = match line.level {
                ..=1 => 20.0,
                2 => 18.0,
                3 => 16.0,
                _ => 14.0,
            };
            ui.add(
                egui::Label::new(
                    RichText::new(line.text.as_str())
                        .strong()
                        .family(crate::ui::views::widgets::bold())
                        .size(px(ui, size)),
                )
                .wrap(),
            );
        }
        "paragraph" => {
            ui.add(egui::Label::new(bold(&line.text, line.bold)).wrap());
        }
        "item" => {
            ui.horizontal_top(|ui| {
                ui.add_space(20.0 * line.level.max(0) as f32);
                ui.spacing_mut().item_spacing.x = 6.0;
                let h = ui.text_style_height(&egui::TextStyle::Body);
                ui.allocate_ui_with_layout(
                    vec2(14.0, h),
                    egui::Layout::left_to_right(egui::Align::Min),
                    |ui| {
                        ui.set_min_width(14.0);
                        ui.label(line.marker.as_str());
                    },
                );
                if line.url.is_empty() {
                    ui.add(egui::Label::new(bold(&line.text, line.bold)).wrap());
                } else if link_text(ui, &line.text) {
                    opened = Some(line.url.clone());
                }
            });
        }
        "link" => {
            ui.horizontal_top(|ui| {
                ui.add_space(20.0 * line.level.max(0) as f32);
                if link_text(ui, &line.text) {
                    opened = Some(line.url.clone());
                }
            });
        }
        "code" => {
            egui::Frame::NONE
                .fill(pal.background)
                .corner_radius(3.0)
                .inner_margin(6)
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.add(egui::Label::new(RichText::new(line.text.as_str()).monospace()).wrap());
                });
        }
        "quote" => {
            ui.horizontal_top(|ui| {
                let h = ui.text_style_height(&egui::TextStyle::Body);
                ui.spacing_mut().item_spacing.x = 8.0;
                let (bar, _) = ui.allocate_exact_size(vec2(3.0, h), egui::Sense::hover());
                let r = ui.add(
                    egui::Label::new(RichText::new(line.text.as_str()).color(faded(0.3))).wrap(),
                );
                let full = egui::Rect::from_min_max(
                    bar.min,
                    egui::pos2(bar.max.x, r.rect.bottom().max(bar.bottom())),
                );
                ui.painter().rect_filled(full, 0.0, pal.border);
            });
        }
        "rule" => {
            let (r, _) =
                ui.allocate_exact_size(vec2(ui.available_width(), 1.0), egui::Sense::hover());
            ui.painter().rect_filled(r, 0.0, pal.border);
        }
        _ => {}
    }
    opened
}

/// `LinkText`: the accent colour, brighter while hovered, a pointer; whether it was clicked.
fn link_text(ui: &mut egui::Ui, text: &str) -> bool {
    let pal = palette();
    let id = ui.next_auto_id();
    let hovered = ui.ctx().read_response(id).is_some_and(|r| r.hovered());
    let color = if hovered {
        brighter(pal.accent_background, 0.2)
    } else {
        pal.accent_background
    };
    let r = ui
        .add(
            egui::Label::new(RichText::new(text).color(color))
                .wrap()
                .sense(egui::Sense::click()),
        )
        .on_hover_cursor(egui::CursorIcon::PointingHand);
    r.clicked()
}

/// Slint's `brighter(f)`.
fn brighter(c: Color32, f: f32) -> Color32 {
    let k = 1.0 + f;
    let ch = |v: u8| ((v as f32 * k).min(255.0)) as u8;
    Color32::from_rgba_unmultiplied(ch(c.r()), ch(c.g()), ch(c.b()), c.a())
}
