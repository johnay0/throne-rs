//! ProfileForm (ui/profile_form.slint): 1.4.5's per-type profile editor, drawn from the sections and rows
//! `profile_form::view` builds. Each section a titled group of rows (a check box, a text field with its ▾
//! suggestion list, a combo box, several lines with its JSON editor button, a button, or a note), hidden rows left
//! out, disabled ones greyed, with the row's tip, problem and warning below it; the form's own problem, Edit JSON,
//! Cancel and OK at the bottom. `form-scroll` follows the rows' scroll both ways (tests set it).

use egui::{RichText, TextEdit, vec2};

use super::Pending;
use super::kit::{
    self, ERROR, Height, WARNING, body, button, combo_mut, faded, footer, label_cell, opened,
    overlay, set_state, small, state, title,
};
use super::widgets::{palette, tr};
use crate::ProfileFormRow;
use crate::ui::core::*;

const LABEL: f32 = 200.0;

/// What a row asked for.
enum Event {
    Edited(i32, String),
    Toggled(i32, bool),
    Chosen(i32, i32),
    Button(String),
}

pub fn draw(ctx: &egui::Context, w: &MainWindow, q: &mut Pending) {
    if opened(ctx, "profile-form") {
        set_state(ctx, "profile-form", f32::NAN);
    }
    // The scroll offset this view last reported in `form-scroll`.
    let reported: f32 = state(ctx, "profile-form");
    let mut p = w.state.props.borrow_mut();
    let heading = p.form_title.clone();
    let error = p.form_error.clone();
    let sections = p.form_sections.clone();
    let wanted = -p.form_scroll;
    let mut events = Vec::new();
    let ((clicked, offset), close) = overlay(ctx, "profile-form", 760.0, Height::Full, |ui| {
        let clicked = footer(ui, "profile-form", |ui| {
            if !error.is_empty() {
                kit::text(ui, &error, ERROR, 0.0);
            }
            let mut clicked = None;
            ui.horizontal(|ui| {
                if ui.button(tr("Edit JSON")).clicked() {
                    clicked = Some("json");
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if button(ui, &tr("OK"), true, true).clicked() {
                        clicked = Some("ok");
                    }
                    if ui.button(tr("Cancel")).clicked() {
                        clicked = Some("cancel");
                    }
                });
            });
            clicked
        });
        let offset = body(ui, |ui| {
            title(ui, &heading);
            ui.add_space(4.0);
            let mut area = egui::ScrollArea::vertical()
                .id_salt("profile-form-rows")
                .auto_shrink([false, false]);
            // A `form-scroll` set from outside (Slint's `viewport-y`, negative) scrolls the rows.
            if reported.is_nan() || (wanted - reported).abs() > 0.5 {
                area = area.vertical_scroll_offset(wanted.max(0.0));
            }
            let out = area.show(ui, |ui| {
                ui.set_width(ui.available_width() - 14.0);
                for (s, section) in sections.rows().iter().enumerate() {
                    if !section.visible {
                        continue;
                    }
                    ui.push_id(("form-section", s), |ui| {
                        draw_section(ui, section, &mut events)
                    });
                }
            });
            out.state.clamped_offset().y
        });
        (clicked, offset)
    });
    p.form_scroll = -offset;
    set_state(ctx, "profile-form", offset);
    match clicked {
        Some("json") => q.push(|w| w.invoke_form_json()),
        Some("ok") => q.push(|w| w.invoke_form_accepted()),
        Some(_) => p.form_title.clear(),
        None if close.escape => p.form_title.clear(),
        None => {}
    }
    drop(p);
    for e in events {
        match e {
            Event::Edited(r, t) => q.push(move |w| w.invoke_form_edited(r, t)),
            Event::Toggled(r, b) => q.push(move |w| w.invoke_form_toggled(r, b)),
            Event::Chosen(r, i) => q.push(move |w| w.invoke_form_chosen(r, i)),
            Event::Button(a) => q.action(a),
        }
    }
}

fn draw_section(ui: &mut egui::Ui, section: &crate::ProfileFormSection, events: &mut Vec<Event>) {
    let pal = palette();
    ui.label(
        RichText::new(section.title.as_str())
            .strong()
            .family(crate::ui::views::widgets::bold()),
    );
    let (line, _) = ui.allocate_exact_size(vec2(ui.available_width(), 1.0), egui::Sense::hover());
    ui.painter().rect_filled(line, 0.0, pal.border);
    let mut rows = section.rows.rows_mut();
    for row in rows.iter_mut() {
        if !row.visible {
            continue;
        }
        ui.add_space(6.0 - ui.spacing().item_spacing.y);
        ui.push_id(("form-row", row.index), |ui| {
            ui.spacing_mut().item_spacing.y = 2.0;
            draw_row(ui, row, events);
        });
    }
    ui.add_space(8.0);
}

fn label_color(row: &ProfileFormRow) -> egui::Color32 {
    if row.enabled {
        palette().foreground
    } else {
        faded(0.5)
    }
}

fn draw_row(ui: &mut egui::Ui, row: &mut ProfileFormRow, events: &mut Vec<Event>) {
    match row.kind {
        1 => {
            let mut checked = row.checked;
            let r = ui.add_enabled(
                row.enabled,
                egui::Checkbox::new(&mut checked, row.label.as_str()),
            );
            if r.changed() {
                row.checked = checked;
                events.push(Event::Toggled(row.index, checked));
            }
        }
        2 | 5 | 6 => {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                let label = label_cell(
                    ui,
                    LABEL,
                    RichText::new(row.label.as_str()).color(label_color(row)),
                );
                let options: Vec<String> = row.options.rows().clone();
                let reserve = if options.is_empty() { 0.0 } else { 32.0 };
                let r = ui
                    .add_enabled(
                        row.enabled,
                        TextEdit::singleline(&mut row.text)
                            .desired_width((ui.available_width() - reserve).max(40.0)),
                    )
                    .labelled_by(label);
                if r.changed() {
                    events.push(Event::Edited(row.index, row.text.clone()));
                }
                // An editable combo box (`populateBindCombo`): typed, or picked from its list.
                if !options.is_empty() {
                    let b = ui
                        .add_enabled(row.enabled, egui::Button::new("▾"))
                        .accessible_name(tr("Suggestions"));
                    egui::Popup::menu(&b).show(|ui| {
                        egui::ScrollArea::vertical()
                            .max_height(320.0)
                            .show(ui, |ui| {
                                for o in &options {
                                    let shown = if o.is_empty() { " " } else { o.as_str() };
                                    if ui.button(shown).clicked() {
                                        row.text = o.clone();
                                        events.push(Event::Edited(row.index, o.clone()));
                                    }
                                }
                            });
                    });
                }
            });
        }
        3 => {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                let label = label_cell(
                    ui,
                    LABEL,
                    RichText::new(row.label.as_str()).color(label_color(row)),
                );
                let options: Vec<String> = row.options.rows().clone();
                let mut current = row.current;
                let changed = ui
                    .add_enabled_ui(row.enabled, |ui| {
                        combo_mut(
                            ui,
                            ("form-combo", row.index),
                            label,
                            &options,
                            &mut current,
                            0.0,
                            true,
                        )
                    })
                    .inner;
                if changed {
                    row.current = current;
                    events.push(Event::Chosen(row.index, current));
                }
            });
        }
        4 => {
            let label = ui
                .label(RichText::new(row.label.as_str()).color(label_color(row)))
                .id;
            let font = egui::FontId::monospace(
                12.0 * ui.style().text_styles[&egui::TextStyle::Body].size / 13.0,
            );
            let r = ui
                .add_enabled(
                    row.enabled,
                    TextEdit::multiline(&mut row.text)
                        .font(font)
                        .desired_width(f32::INFINITY)
                        .desired_rows(5)
                        .min_size(vec2(0.0, 90.0)),
                )
                .labelled_by(label);
            if r.changed() {
                events.push(Event::Edited(row.index, row.text.clone()));
            }
            if !row.json.is_empty() {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .add_enabled(row.enabled, egui::Button::new(row.json.as_str()))
                        .clicked()
                    {
                        events.push(Event::Button(format!("je:form:{}", row.index)));
                    }
                });
            }
        }
        7 => {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .add_enabled(row.enabled, egui::Button::new(row.label.as_str()))
                    .clicked()
                {
                    events.push(Event::Button(row.text.clone()));
                }
            });
        }
        8 => {
            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                if !row.label.is_empty() {
                    label_cell(
                        ui,
                        LABEL,
                        RichText::new(row.label.as_str()).color(label_color(row)),
                    );
                }
                ui.add(egui::Label::new(row.text.as_str()).wrap());
            });
        }
        _ => {}
    }
    if !row.tip.is_empty() {
        let tip = small(ui, row.tip.as_str()).color(faded(0.4));
        ui.add(egui::Label::new(tip).wrap());
    }
    if !row.error.is_empty() {
        kit::text(ui, &row.error, ERROR, 0.0);
    }
    if !row.warning.is_empty() {
        kit::text(ui, &row.warning, WARNING, 0.0);
    }
}
