//! GroupAdvancedDialog (ui/group_advanced.slint): Advanced Group Settings (`DialogEditGroupAdvanced`), the server
//! address of the group's profiles, and for a subscription its request identity, filters and updates. The form
//! is edited in place (`ga-form`, `ga-types`); text and choice edits report `ga_edited`, OK `ga_ok`.

use egui::{RichText, TextEdit};

use super::Pending;
use super::kit::{
    Btn, DANGER, Height, bar, body, combo_mut, combo_width, faded, footer, label_cell, overlay,
    small, title,
};
use super::widgets::{Name, tr};
use crate::ui::core::*;

/// `Field`: the label (140px), the control (given the label's id to name itself by), then the problem or else
/// the tip in small print.
fn field(
    ui: &mut egui::Ui,
    label: &str,
    error: &str,
    tip: &str,
    control: impl FnOnce(&mut egui::Ui, egui::Id) -> bool,
) -> bool {
    let changed = ui
        .horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            let label = label_cell(ui, 140.0, label);
            control(ui, label)
        })
        .inner;
    if !error.is_empty() {
        ui.add(egui::Label::new(small(ui, error).color(DANGER)).wrap());
    } else if !tip.is_empty() {
        ui.add(egui::Label::new(small(ui, tip).color(faded(0.4))).wrap());
    }
    changed
}

fn line<'n>(
    ui: &mut egui::Ui,
    name: impl Into<Name<'n>>,
    text: &mut String,
    placeholder: &str,
    enabled: bool,
) -> bool {
    let r = ui.add_enabled(
        enabled,
        TextEdit::singleline(text)
            .hint_text(placeholder)
            .desired_width(f32::INFINITY),
    );
    name.into().apply(r).changed()
}

fn heading(ui: &mut egui::Ui, text: &str) -> egui::Id {
    ui.label(
        RichText::new(text)
            .strong()
            .family(crate::ui::views::widgets::bold()),
    )
    .id
}

pub fn draw(ctx: &egui::Context, w: &MainWindow, q: &mut Pending) {
    let mut p = w.state.props.borrow_mut();
    let v = p.ga_view.clone();
    let types = p.ga_types.clone();
    let list = |m: &ModelRc<SharedString>| -> Vec<String> { m.rows().clone() };
    let errors = list(&v.errors);
    let err = |i: usize| errors.get(i).cloned().unwrap_or_default();
    let ph = list(&v.hwid_placeholders);
    let placeholder = |i: usize| ph.get(i).cloned().unwrap_or_default();
    let mut edited = false;
    let p = &mut *p;
    let f = &mut p.ga_form;
    let (clicked, close) = overlay(ctx, "group-advanced", 640.0, Height::Full, |ui| {
        let clicked = footer(ui, "group-advanced", |ui| {
            bar(
                ui,
                &[],
                &[
                    Btn::new(tr("Cancel"), "cancel"),
                    Btn::new(tr("OK"), "ok").primary(),
                ],
            )
        });
        body(ui, |ui| {
            title(ui, &tr("Advanced Group Settings"));
            egui::ScrollArea::vertical()
                .id_salt("ga-rows")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.set_width(ui.available_width() - 12.0);
                    ui.spacing_mut().item_spacing.y = 6.0;
                    let server = heading(ui, &tr("Server Address"));
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 8.0;
                        let modes = list(&v.endpoint_modes);
                        let cw = combo_width(ui, &modes);
                        edited |= combo_mut(ui, "ga-endpoint-mode", server, &modes, &mut f.endpoint_mode, cw, true);
                        match f.endpoint_mode {
                            1 => {
                                let host = tr("Host or IP address");
                                edited |= line(ui, &host, &mut f.endpoint_address, &host, true);
                            }
                            2 => {
                                let lists = list(&v.endpoint_lists);
                                edited |= combo_mut(ui, "ga-endpoint-list", &tr("IP list"), &lists, &mut f.endpoint_list, 0.0, true);
                            }
                            _ => {}
                        }
                    });
                    if !v.endpoint_error.is_empty() {
                        ui.add(egui::Label::new(small(ui, v.endpoint_error.as_str()).color(DANGER)).wrap());
                    }
                    if !v.endpoint_hint.is_empty() {
                        ui.add(egui::Label::new(small(ui, v.endpoint_hint.as_str()).color(faded(0.4))).wrap());
                    }
                    if !v.subscription {
                        return;
                    }
                    heading(ui, &tr("Request"));
                    edited |= field(
                        ui,
                        &tr("User Agent"),
                        &err(0),
                        &tr("Empty uses the User Agent from the Subscription settings."),
                        |ui, label| line(ui, label, &mut f.user_agent, &v.ua_placeholder, true),
                    );
                    edited |= field(
                        ui,
                        &tr("TLS Version"),
                        "",
                        &tr("TLS versions offered when fetching; TLS 1.2 often gets past blocks."),
                        |ui, label| {
                            let items = list(&v.tls_items);
                            combo_mut(ui, "ga-tls", label, &items, &mut f.tls_version, 0.0, true)
                        },
                    );
                    edited |= field(
                        ui,
                        &tr("HTTP Version"),
                        "",
                        &tr("HTTP version used to fetch this subscription; Auto prefers HTTP/2."),
                        |ui, label| {
                            let items = list(&v.http_items);
                            combo_mut(ui, "ga-http", label, &items, &mut f.http_version, 0.0, true)
                        },
                    );
                    edited |= field(
                        ui,
                        &tr("Send HWID"),
                        "",
                        &tr("Send HWID, OS and device model headers when fetching this subscription."),
                        |ui, label| {
                            let items = list(&v.hwid_items);
                            combo_mut(ui, "ga-hwid", label, &items, &mut f.send_hwid, 0.0, true)
                        },
                    );
                    edited |= field(ui, &tr("HWID"), &err(1), "", |ui, label| {
                        line(ui, label, &mut f.hwid, &placeholder(0), v.hwid_enabled)
                    });
                    edited |= field(ui, &tr("OS"), &err(2), "", |ui, label| {
                        line(ui, label, &mut f.hwid_os, &placeholder(1), v.hwid_enabled)
                    });
                    edited |= field(ui, &tr("OS Version"), &err(3), "", |ui, label| {
                        line(ui, label, &mut f.hwid_os_version, &placeholder(2), v.hwid_enabled)
                    });
                    edited |= field(ui, &tr("Device Model"), &err(4), "", |ui, label| {
                        line(ui, label, &mut f.hwid_model, &placeholder(3), v.hwid_enabled)
                    });

                    heading(ui, &tr("Filter"));
                    edited |= field(
                        ui,
                        &tr("Keep only matching"),
                        &err(5),
                        &tr("Keep only profiles whose name matches this regex (any case). Empty: keep all."),
                        |ui, label| line(ui, label, &mut f.name_filter, &tr("e.g. HK|Hong Kong"), true),
                    );
                    edited |= field(
                        ui,
                        &tr("Remove matching"),
                        &err(6),
                        &tr("Remove profiles whose name matches this regex (any case)."),
                        |ui, label| line(ui, label, &mut f.name_exclude, &tr("e.g. expire|traffic"), true),
                    );
                    ui.label(tr("Remove types"));
                    ui.label(small(ui, tr("Remove every profile of the ticked protocols.")).color(faded(0.4)));
                    for t in types.rows_mut().iter_mut() {
                        ui.checkbox(&mut t.checked, t.label.as_str());
                    }
                    let country_tip = if v.country_hint.is_empty() {
                        tr("Exit countries to keep, e.g. HK,JP, or to remove, e.g. !RU.")
                    } else {
                        v.country_hint.clone()
                    };
                    edited |= field(ui, &tr("Countries"), &err(7), &country_tip, |ui, label| {
                        line(ui, label, &mut f.country_filter, &tr("e.g. HK,JP or !RU"), true)
                    });

                    heading(ui, &tr("Update"));
                    edited |= field(ui, &tr("Update Interval"), &err(8), &v.interval_placeholder, |ui, label| {
                        let before = f.update_interval.clone();
                        let changed = line(ui, label, &mut f.update_interval, "", true);
                        // `input-type: number`.
                        if changed && !f.update_interval.chars().all(|c| c.is_ascii_digit() || c == '-' || c == '.') {
                            f.update_interval = before;
                            return false;
                        }
                        changed
                    });
                    edited |= field(
                        ui,
                        &tr("Server Interval"),
                        "",
                        &tr("Use the update interval the subscription server sends, if any."),
                        |ui, label| {
                            let items = list(&v.server_items);
                            combo_mut(ui, "ga-server-interval", label, &items, &mut f.server_interval, 0.0, true)
                        },
                    );
                    ui.checkbox(&mut f.keep_working, tr("Keep working profiles"));
                    ui.label(tr("After each update:"));
                    ui.checkbox(&mut f.remove_duplicates, tr("Remove duplicate profiles"));
                    ui.checkbox(&mut f.remove_insecure, tr("Remove insecure profiles"));
                    ui.checkbox(&mut f.remove_invalid, tr("Remove invalid profiles"));
                    ui.checkbox(&mut f.url_test, tr("Run URL test"));
                    ui.horizontal(|ui| {
                        ui.add_space(28.0);
                        ui.vertical(|ui| {
                            ui.add_enabled(
                                f.url_test,
                                egui::Checkbox::new(&mut f.remove_unavailable, tr("Remove unavailable profiles")),
                            );
                            ui.add_enabled(f.url_test, egui::Checkbox::new(&mut f.sort_by_latency, tr("Sort by latency")));
                        });
                    });
                });
        });
        clicked
    });
    match clicked {
        Some("ok") => q.action("ga_ok"),
        Some(_) => p.ga_open = false,
        None if close.escape => p.ga_open = false,
        None => {}
    }
    if edited {
        q.action("ga_edited");
    }
}
