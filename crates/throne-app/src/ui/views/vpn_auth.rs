//! VpnAuthDialog (ui/vpn_auth_dialog.slint): `DialogVpnAuth`, an OpenVPN/OpenConnect sign-in prompt (the
//! endpoint, the server's error, banner, message and URL, its fields, the deadline and status), and the "VPN
//! sign-in refused" restart question. Every button is a `vpn_auth_*` action.

use egui::{RichText, TextEdit};

use super::Pending;
use super::kit::{self, Btn, Height, bar, combo_mut, label_cell, overlay, title, wrapped};
use super::widgets::palette;
use crate::ui::core::*;

pub fn draw(ctx: &egui::Context, w: &MainWindow, q: &mut Pending) {
    let p = w.state.props.borrow_mut();
    let v = p.vpn_auth.clone();
    let fields = p.vpn_auth_fields.clone();
    drop(p);
    let mut submit_by_enter = false;
    let (clicked, _close) = overlay(ctx, "vpn-auth", 560.0, Height::Fit, |ui| {
        title(ui, &v.title);
        if !v.endpoint.is_empty() {
            wrapped(ui, &v.endpoint);
        }
        if !v.error.is_empty() {
            kit::text(ui, &v.error, egui::Color32::from_rgb(0xe0, 0x5a, 0x5a), 0.0);
        }
        if !v.banner.is_empty() {
            wrapped(ui, &v.banner);
        }
        if !v.message.is_empty() {
            wrapped(ui, &v.message);
        }
        if !v.url.is_empty() {
            kit::text(ui, &v.url, palette().accent_background, 0.0);
        }
        // The GridBox: labels in a column as wide as the widest.
        let label_w = {
            let font = egui::TextStyle::Body.resolve(ui.style());
            fields
                .rows()
                .iter()
                .map(|f| kit::text_width(ui, &f.label, &font))
                .fold(0.0, f32::max)
                .min(220.0)
                + 8.0
        };
        let mut rows = fields.rows_mut();
        for (i, f) in rows.iter_mut().enumerate() {
            ui.horizontal(|ui| {
                let label = label_cell(ui, label_w, RichText::new(f.label.as_str()));
                ui.add_enabled_ui(!v.busy, |ui| {
                    if f.kind == "select" {
                        let options: Vec<String> = f.options.rows().clone();
                        combo_mut(
                            ui,
                            ("vpn-auth-field", i),
                            label,
                            &options,
                            &mut f.option,
                            0.0,
                            true,
                        );
                    } else {
                        let r = ui
                            .add(
                                TextEdit::singleline(&mut f.value)
                                    .password(f.kind == "password")
                                    .desired_width(f32::INFINITY),
                            )
                            .labelled_by(label);
                        if r.lost_focus()
                            && ui.input(|i| i.key_pressed(egui::Key::Enter))
                            && !v.submit.is_empty()
                        {
                            submit_by_enter = true;
                        }
                    }
                });
            });
        }
        drop(rows);
        if !v.deadline.is_empty() {
            wrapped(ui, &v.deadline);
        }
        if !v.status.is_empty() {
            wrapped(ui, &v.status);
        }
        let mut right = Vec::new();
        if !v.open_url.is_empty() {
            right.push(Btn::new(v.open_url.as_str(), "open_url"));
        }
        if !v.dismiss.is_empty() {
            right.push(
                Btn::new(v.dismiss.as_str(), "dismiss")
                    .primary_if(v.submit.is_empty() || v.question),
            );
        }
        if !v.cancel.is_empty() {
            right.push(Btn::new(v.cancel.as_str(), "cancel"));
        }
        if !v.submit.is_empty() {
            right.push(
                Btn::new(v.submit.as_str(), "submit")
                    .primary_if(!v.question)
                    .enabled(!v.busy),
            );
        }
        ui.add_space(4.0);
        bar(ui, &[], &right)
    });
    if submit_by_enter {
        q.action("vpn_auth_submit");
    } else if let Some(a) = clicked {
        q.action(format!("vpn_auth_{a}"));
    }
}
