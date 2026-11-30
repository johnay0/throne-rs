//! Route Lookup (ui/route_lookup.slint, `DialogRuleTester`): a connection's process (with the program completer
//! and the process picker), domain, address, port, network and sniffed protocol; the rule and outbound it would
//! take, and every rule that matched on the way.

use egui::RichText;
use egui_extras::{Column, TableBuilder};

use super::Pending;
use super::completer::Completer;
use super::kit::{self, Height};
use super::widgets::tr;
use crate::ui::core::*;

pub fn draw(ctx: &egui::Context, w: &MainWindow, q: &mut Pending) {
    let mut p = w.state.props.borrow_mut();
    let session = kit::session(ctx, "route_lookup");
    let mut close = false;
    let (_, closing) = kit::box_overlay(ctx, "route_lookup", 860.0, Height::Full, |ui| {
        let (_, closed) = kit::with_footer(
            ui,
            |ui| kit::right_buttons(ui, &[&tr("Close")], -1).is_some(),
            |ui| {
                kit::title(ui, &tr("Route Lookup"));
                if p.rt_running {
                    kit::text(ui, &p.rt_scope, super::widgets::palette().foreground, 0.0);
                } else {
                    ui.horizontal(|ui| {
                        let label = ui.label(tr("Routing profile")).id;
                        let routes: Vec<String> = p.rt_routes.rows().clone();
                        let width = ui.available_width();
                        if let Some(k) = kit::combo(
                            ui,
                            "rt_routes",
                            label,
                            &routes,
                            p.rt_route_index,
                            width,
                            true,
                        ) {
                            p.rt_route_index = k as i32;
                        }
                    });
                    kit::text(
                        ui,
                        &tr(
                            "Nothing is running, so the test builds the configuration this routing profile would start with. Outbounds are not dialed, endpoint rules are skipped and domains resolve with the system resolver.",
                        ),
                        kit::transparentize(super::widgets::palette().foreground, 0.3),
                        0.0,
                    );
                }
                let field_w = ui.available_width() - 130.0;
                egui::Grid::new("rt_grid")
                    .num_columns(2)
                    .spacing([12.0, 6.0])
                    .min_col_width(110.0)
                    .show(ui, |ui| {
                        let label = ui.label(tr("Process")).id;
                        ui.horizontal(|ui| {
                            // Program names and paths complete (`ProcessCompletionModel`).
                            let pick_w = 56.0;
                            Completer {
                                id: egui::Id::unique(("rt_process", session)),
                                name: label.into(),
                                source: "process",
                                placeholder: &tr("chrome.exe or full path"),
                                debounce: 0.0,
                                width: field_w - pick_w,
                            }
                            .show(ui, w, q, &mut p.rt_process);
                            if ui.button(tr("Pick")).clicked() {
                                q.action("pp:open_lookup");
                            }
                        });
                        ui.end_row();
                        let label = ui.label(tr("Domain")).id;
                        ui.add(
                            egui::TextEdit::singleline(&mut p.rt_domain)
                                .hint_text(tr("example.com"))
                                .desired_width(field_w),
                        )
                        .labelled_by(label);
                        ui.end_row();
                        let label = ui.label(tr("IP address")).id;
                        ui.add(
                            egui::TextEdit::singleline(&mut p.rt_ip)
                                .hint_text(tr("1.1.1.1 or 2606:4700::1111"))
                                .desired_width(field_w),
                        )
                        .labelled_by(label);
                        ui.end_row();
                        let label = ui.label(tr("Port")).id;
                        let before = p.rt_port.clone();
                        ui.add(egui::TextEdit::singleline(&mut p.rt_port).desired_width(field_w))
                            .labelled_by(label);
                        // `input-type: number`.
                        if p.rt_port != before && !p.rt_port.chars().all(|c| c.is_ascii_digit()) {
                            p.rt_port = before;
                        }
                        ui.end_row();
                        let label = ui.label(tr("Network")).id;
                        kit::combo_mut(
                            ui,
                            "rt_network",
                            label,
                            &["TCP", "UDP"],
                            &mut p.rt_network,
                            field_w,
                            true,
                        );
                        ui.end_row();
                        let label = ui.label(tr("Sniffed protocol")).id;
                        let (auto, none) = (tr("Auto (by port)"), tr("None"));
                        kit::combo_mut(
                            ui,
                            "rt_protocol",
                            label,
                            &[
                                &auto,
                                &none,
                                "TLS",
                                "HTTP",
                                "QUIC",
                                "DNS",
                                "STUN",
                                "BitTorrent",
                                "DTLS",
                                "SSH",
                                "RDP",
                                "NTP",
                            ],
                            &mut p.rt_protocol,
                            field_w,
                            true,
                        );
                        ui.end_row();
                    });
                ui.horizontal(|ui| {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if kit::button(ui, &tr("Test"), true, !p.rt_busy).clicked() {
                            q.action("rt_test");
                        }
                    });
                });
                if !p.rt_headline.is_empty() {
                    ui.add(
                        egui::Label::new(
                            RichText::new(&p.rt_headline)
                                .strong()
                                .family(crate::ui::views::widgets::bold()),
                        )
                        .wrap(),
                    );
                }
                if !p.rt_summary.is_empty() {
                    kit::text(
                        ui,
                        &p.rt_summary,
                        super::widgets::palette().foreground,
                        12.0,
                    );
                }
                if !p.rt_skipped.is_empty() {
                    kit::text(ui, &p.rt_skipped, super::widgets::palette().foreground, 0.0);
                }
                let steps: Vec<Vec<String>> = p
                    .rt_steps
                    .rows()
                    .iter()
                    .map(|r| r.rows().iter().map(|c| c.text.clone()).collect())
                    .collect();
                table(
                    ui,
                    "rt_steps",
                    &[
                        (tr("Rule"), 240.0),
                        (tr("Action"), 200.0),
                        (tr("Details"), 320.0),
                    ],
                    &steps,
                    None,
                );
            },
        );
        close = closed;
    });
    if close || closing.escape {
        p.rt_open = false;
    }
}

/// `StandardTableView`: a header and the rows, columns at least their widths (the last takes the rest), filling
/// the height left. With `current`, a click selects a row (`current-row`).
pub fn table(
    ui: &mut egui::Ui,
    id: &str,
    columns: &[(String, f32)],
    rows: &[Vec<String>],
    mut current: Option<&mut i32>,
) {
    let pal = super::widgets::palette();
    let height = ui.available_height();
    // A new overlay's first frame only measures; widths taken then would stay (the columns are resizable).
    if ui.is_sizing_pass() {
        ui.allocate_space(ui.available_size());
        return;
    }
    ui.push_id(id, |ui| {
        let mut b = TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .min_scrolled_height(0.0)
            .max_scroll_height(height - 24.0)
            .auto_shrink([false, false])
            .cell_layout(egui::Layout::left_to_right(egui::Align::Center));
        for (i, (_, w)) in columns.iter().enumerate() {
            b = b.column(if i + 1 == columns.len() {
                Column::remainder().at_least(*w)
            } else {
                Column::initial(*w).at_least(40.0).clip(true)
            });
        }
        if current.is_some() {
            b = b.sense(egui::Sense::click());
        }
        b.header(22.0, |mut h| {
            for (t, _) in columns {
                h.col(|ui| {
                    ui.label(
                        RichText::new(t)
                            .strong()
                            .family(crate::ui::views::widgets::bold()),
                    );
                });
            }
        })
        .body(|body| {
            body.rows(22.0, rows.len(), |mut row| {
                let i = row.index();
                let sel = current.as_deref().is_some_and(|c| *c == i as i32);
                row.set_selected(sel);
                for k in 0..columns.len() {
                    let text = rows[i].get(k).cloned().unwrap_or_default();
                    row.col(|ui| {
                        let color = if sel {
                            pal.selection_foreground
                        } else {
                            pal.foreground
                        };
                        ui.add(
                            egui::Label::new(RichText::new(text).color(color))
                                .truncate()
                                .selectable(false),
                        );
                    });
                }
                if row.response().clicked()
                    && let Some(c) = current.as_deref_mut()
                {
                    *c = i as i32;
                }
            });
        });
    });
}
