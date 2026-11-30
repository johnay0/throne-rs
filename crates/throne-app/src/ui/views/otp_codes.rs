//! OtpCodes (ui/otp_codes.slint, `TrayOtpCodes`): the tray's quick list of OTP codes, searched by name or issuer; a
//! click (or Enter on the first match) copies a code and the list stays open, so several can be taken in a row.

use egui::{FontId, Key, Modifiers, RichText, Sense, vec2};

use super::Pending;
use super::kit::{self, Height, transparentize};
use super::widgets::{palette, tr};
use crate::ui::core::*;

pub fn draw(ctx: &egui::Context, w: &MainWindow, q: &mut Pending) {
    let pal = palette();
    let mut p = w.state.props.borrow_mut();
    let rows = p.otp_codes_rows.rows().clone();
    let (empty, note) = (p.otp_codes_empty.clone(), p.otp_codes_note.clone());
    let enter = ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Enter));
    let height = 420.0_f32.min(ctx.content_rect().height() - 40.0);
    let (close, closing) = kit::overlay(ctx, "otp-codes", 380.0, Height::Max(height), |ui| {
        kit::title(ui, &tr("OTP codes"));
        let r = ui.add(
            egui::TextEdit::singleline(&mut p.otp_codes_query)
                .hint_text(tr("Search"))
                .desired_width(f32::INFINITY),
        );
        if r.changed() {
            q.action("otp_codes_search");
        }
        if r.has_focus() && enter {
            q.action("otp_codes_copy:");
        }
        let list_h = ui.available_height() - 36.0;
        egui::ScrollArea::vertical()
            .id_salt("otp-codes-list")
            .max_height(list_h)
            .min_scrolled_height(list_h)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                kit::a11y::list(ui, egui::accesskit::Role::List, &tr("OTP codes"));
                ui.spacing_mut().item_spacing.y = 0.0;
                if rows.is_empty() {
                    ui.vertical_centered(|ui| {
                        ui.label(
                            RichText::new(empty.as_str())
                                .color(transparentize(pal.foreground, 0.4)),
                        );
                    });
                }
                for row in &rows {
                    let (rect, resp) =
                        ui.allocate_exact_size(vec2(ui.available_width(), 44.0), Sense::click());
                    kit::a11y::Item::list_item(kit::a11y::join([&row.name, &row.code, &row.timer]))
                        .apply(&resp);
                    if resp.hovered() {
                        ui.painter()
                            .rect_filled(rect, 0.0, pal.alternate_background);
                    }
                    let inner = rect.shrink2(vec2(8.0, 0.0));
                    let timer_w = 34.0;
                    let code = ui.painter().layout_no_wrap(
                        row.code.clone(),
                        FontId::proportional(16.0),
                        pal.foreground,
                    );
                    let timer_rect = egui::Rect::from_min_max(
                        egui::pos2(inner.right() - timer_w, inner.top()),
                        inner.max,
                    );
                    kit::paint_elided(
                        ui,
                        timer_rect,
                        &row.timer,
                        &egui::TextStyle::Body.resolve(ui.style()),
                        transparentize(pal.foreground, 0.4),
                        egui::Align::Max,
                    );
                    let cx = timer_rect.left() - 8.0 - code.size().x;
                    let cpos = egui::pos2(cx, inner.center().y - code.size().y / 2.0);
                    ui.painter()
                        .galley(cpos + vec2(0.4, 0.0), code.clone(), pal.foreground);
                    ui.painter().galley(cpos, code, pal.foreground);
                    kit::paint_elided(
                        ui,
                        egui::Rect::from_min_max(inner.min, egui::pos2(cx - 8.0, inner.bottom())),
                        &row.name,
                        &egui::TextStyle::Body.resolve(ui.style()),
                        pal.foreground,
                        egui::Align::Min,
                    );
                    if resp.clicked() {
                        q.action(format!("otp_codes_copy:{}", row.id));
                    }
                }
            });
        let mut close = false;
        ui.horizontal(|ui| {
            ui.label(note.as_str());
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                close = ui.button(tr("Close")).clicked();
            });
        });
        close
    });
    if close || closing.outside || closing.escape {
        p.otp_codes_open = false;
    }
}
