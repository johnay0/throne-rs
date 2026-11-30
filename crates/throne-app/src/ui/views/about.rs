//! AboutDialog (ui/about_dialog.slint, `DialogAbout`): the icon, the name, the description, the versions (sing-box,
//! Xray-core and Go from `ThroneCore --version`, "…" until it answers) and the GitHub, Telegram and Support buttons.

use std::cell::OnceCell;

use egui::{RichText, vec2};

use super::Pending;
use super::kit::{self, Height};
use super::widgets::tr;
use crate::ui::core::*;

thread_local! {
    static ICON: OnceCell<Image> = const { OnceCell::new() };
}

pub fn draw(ctx: &egui::Context, w: &MainWindow, q: &mut Pending) {
    let view = w.state.props.borrow().about_view.clone();
    let icon = ICON.with(|i| {
        i.get_or_init(|| {
            Image::load_from_memory(include_bytes!("../../../icons/Throne.png")).unwrap_or_default()
        })
        .clone()
    });
    let (clicked, closing) = kit::overlay(ctx, "about", 480.0, Height::Content, |ui| {
        let mut clicked = None;
        kit::title(ui, &tr("About Throne"));
        ui.add_space(4.0);
        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = 12.0;
            if let Some(tex) = icon.texture(ui.ctx()) {
                ui.add(egui::Image::new(&tex).fit_to_exact_size(vec2(64.0, 64.0)));
            }
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 6.0;
                ui.label(
                    RichText::new("Throne")
                        .strong().family(crate::ui::views::widgets::bold())
                        .size(kit::body_size(ui) * 1.5),
                );
                ui.add(egui::Label::new(tr("Open-source and cross platform Desktop Proxy management utility developed as a successor to Nekoray.")).wrap());
                egui::Grid::new("about-versions")
                    .num_columns(2)
                    .spacing(vec2(8.0, 4.0))
                    .show(ui, |ui| {
                        for (label, value) in [
                            (tr("Version:"), &view.version),
                            ("sing-box:".to_owned(), &view.sing_box),
                            ("Xray-core:".to_owned(), &view.xray),
                            ("egui:".to_owned(), &view.toolkit),
                            ("Go:".to_owned(), &view.go),
                        ] {
                            let label = ui.label(label).id;
                            // Read-only but selectable, as a read-only TextInput.
                            let mut text = value.as_str();
                            ui.add(
                                egui::TextEdit::singleline(&mut text)
                                    .frame(egui::Frame::NONE)
                                    .desired_width(f32::INFINITY),
                            )
                            .labelled_by(label);
                            ui.end_row();
                        }
                    });
            });
        });
        ui.add_space(8.0);
        ui.vertical_centered(|ui| {
            ui.horizontal(|ui| {
                // Centre the three buttons.
                let widths: f32 = ["GitHub", "Telegram", &tr("Support Throne")]
                    .iter()
                    .map(|t| {
                        kit::text_width(ui, t, &egui::TextStyle::Button.resolve(ui.style()))
                            + ui.spacing().button_padding.x * 2.0
                    })
                    .sum::<f32>()
                    + ui.spacing().item_spacing.x * 2.0;
                ui.add_space(((ui.available_width() - widths) / 2.0).max(0.0));
                if ui.button("GitHub").clicked() {
                    clicked = Some("github");
                }
                if ui.button("Telegram").clicked() {
                    clicked = Some("telegram");
                }
                if ui.button(tr("Support Throne")).clicked() {
                    clicked = Some("support");
                }
            });
        });
        ui.add_space(4.0);
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if kit::button(ui, &tr("Close"), true, true).clicked() {
                clicked = Some("close");
            }
        });
        clicked
    });
    // Escape closes, as 1.4.5's dialog does.
    let clicked = clicked.or(closing.escape.then_some("close"));
    if let Some(what) = clicked {
        q.action(format!("about_{what}"));
    }
}
