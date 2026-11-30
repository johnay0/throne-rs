//! QrDialog (ui/qr_dialog.slint): `display_qr_link`'s QR code of a profile's link on white, the Deep link check
//! box and the text below; plain (an OTP export, `ShowQrDialog`): the code, or why the text does not fit one,
//! the text and Copy.

use egui::{Color32, TextEdit, vec2};

use super::Pending;
use super::kit::{Btn, Height, bar, overlay, title, wrapped};
use super::widgets::tr;
use crate::ui::core::*;

pub fn draw(ctx: &egui::Context, w: &MainWindow, q: &mut Pending) {
    let mut p = w.state.props.borrow_mut();
    let heading = p.qr_title.clone();
    let error = p.qr_error.clone();
    let plain = p.qr_plain;
    let code = p.qr_code.clone();
    let mut link = p.qr_link.clone();
    let mut toggled = None;
    let (clicked, close) = overlay(ctx, "qr", 460.0, Height::Fit, |ui| {
        title(ui, &heading);
        if !error.is_empty() {
            wrapped(ui, &error);
        } else {
            // `height: min(320px, parent.width - 24px)`, the image 12px smaller, centred on white.
            let side = 320.0_f32.min(ui.available_width() - 24.0);
            let (rect, _) =
                ui.allocate_exact_size(vec2(ui.available_width(), side), egui::Sense::hover());
            ui.painter().rect_filled(rect, 0.0, Color32::WHITE);
            // `image-rendering: pixelated`: each pixel of the code a square (the code has one per module).
            if let Some((iw, ih, rgba)) = code.rgba()
                && iw > 0
                && ih > 0
            {
                let img =
                    egui::Rect::from_center_size(rect.center(), vec2(side - 12.0, side - 12.0));
                let (sx, sy) = (img.width() / iw as f32, img.height() / ih as f32);
                let painter = ui.painter();
                for (i, px) in rgba.as_chunks::<4>().0.iter().enumerate() {
                    if px[3] == 0 || (px[0] == 255 && px[1] == 255 && px[2] == 255) {
                        continue;
                    }
                    let (x, y) = ((i as u32 % iw) as f32, (i as u32 / iw) as f32);
                    let cell = egui::Rect::from_min_size(
                        egui::pos2(img.left() + x * sx, img.top() + y * sy),
                        vec2(sx, sy),
                    )
                    .expand(0.25);
                    painter.rect_filled(
                        cell,
                        0.0,
                        Color32::from_rgba_unmultiplied(px[0], px[1], px[2], px[3]),
                    );
                }
            }
        }
        if !plain {
            let r = ui.checkbox(&mut p.qr_deep, tr("Deep link"));
            if r.changed() {
                toggled = Some(p.qr_deep);
            }
        }
        egui::ScrollArea::vertical()
            .id_salt("qr-link")
            .max_height(80.0)
            .show(ui, |ui| {
                ui.add(
                    TextEdit::multiline(&mut link)
                        .desired_width(f32::INFINITY)
                        .desired_rows(4),
                )
                .accessible_name(heading.as_str());
            });
        ui.add_space(4.0);
        let mut right = Vec::new();
        if plain {
            right.push(Btn::new(tr("Copy"), "copy"));
        }
        right.push(Btn::new(tr("Close"), "close").primary());
        bar(ui, &[], &right)
    });
    if let Some(on) = toggled {
        q.push(move |w| w.invoke_qr_deep_toggled(on));
    }
    match clicked {
        Some("copy") => q.action("otp_qr_copy"),
        Some(_) => p.qr_title.clear(),
        None if close.escape => p.qr_title.clear(),
        None => {}
    }
}
