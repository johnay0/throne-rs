//! The Runtime Stats tab (ui/runtime_stats.slint, `RuntimeStatsWidget`): Process, Running Config, Network and System
//! as label/value rows, the Services row with its icons and Check, the CPU and RAM sparklines, and the VPN endpoint
//! table with its Details.

use egui::{Color32, FontId, Id, Rect, RichText, Sense, Ui, pos2, vec2};

use super::chart;
use crate::ui::core::*;
use crate::ui::views::Pending;
use crate::ui::views::kit::{self, transparentize};
use crate::ui::views::widgets::{palette, tr};

#[derive(Default)]
pub struct StatsLocal {
    last_scroll: Option<f32>,
    /// A scroll the window asked for, applied until the content is tall enough for it.
    pending: Option<(f32, u8)>,
}

/// `StatTones.of(tone)`.
pub fn tone(t: &str) -> Color32 {
    match t {
        "ok" => kit::rgb(0x34c98a),
        "bad" => kit::rgb(0xc62828),
        "accent" => kit::rgb(0x4f8af7),
        _ => palette().foreground,
    }
}

/// `stat-spark-width`: a sparkline's plot width for the tab's width (both are as wide).
pub fn spark_width(visible_w: f32) -> f32 {
    (visible_w - 16.0 - 12.0) / 2.0 - 10.0
}

/// A left-aligned label in a fixed width (`min-width`).
fn fixed_label(ui: &mut Ui, width: f32, text: RichText) {
    ui.allocate_ui_with_layout(
        vec2(width, 20.0),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            ui.set_min_width(width);
            ui.add(egui::Label::new(text).truncate());
        },
    );
}

/// A sparkline (`SparkPanel`): the plot, its ceiling, "0" and the caption.
fn spark_panel(ui: &mut Ui, spark: &crate::Spark, plot_w: f32, index: i32, q: &mut Pending) {
    let pal = palette();
    let (rect, _) = ui.allocate_exact_size(vec2(plot_w + 10.0, 100.0), Sense::hover());
    ui.painter()
        .rect_filled(rect, 4.0, pal.alternate_background);
    let plot = Rect::from_min_size(
        rect.min + vec2(5.0, 14.0),
        vec2(plot_w, rect.height() - 28.0),
    );
    let lines = spark.lines.rows().clone();
    let ev = chart::plot(
        ui,
        plot,
        Id::unique(("spark", index)),
        &lines,
        &spark.hover,
        true,
    );
    if let Some((x, y)) = ev.hovered {
        q.push(move |w| w.invoke_stat_spark_hovered(index, x, y));
    }
    let small = FontId::proportional(10.0);
    let dim = transparentize(pal.foreground, 0.45);
    ui.painter().text(
        rect.min + vec2(5.0, 1.0),
        egui::Align2::LEFT_TOP,
        &spark.ceiling,
        small.clone(),
        dim,
    );
    ui.painter().text(
        pos2(rect.left() + 5.0, rect.bottom() - 13.0),
        egui::Align2::LEFT_TOP,
        "0",
        small.clone(),
        dim,
    );
    let cap = transparentize(pal.foreground, 0.25);
    for dx in [0.0, 0.4] {
        ui.painter().text(
            pos2(rect.right() - 5.0 + dx, rect.bottom() - 13.0),
            egui::Align2::RIGHT_TOP,
            &spark.caption,
            small.clone(),
            cap,
        );
    }
}

/// The Services row: the icons, the network kind and listings (or Failed), Check and when it last ran.
fn services_value(ui: &mut Ui, s: &crate::StatServices, q: &mut Pending) {
    let pal = palette();
    ui.spacing_mut().item_spacing.x = 8.0;
    let icons = s.icons.rows().clone();
    if !icons.is_empty() {
        let w = icons.len() as f32 * 20.0 - 4.0;
        let (rect, r) = ui.allocate_exact_size(vec2(w, 16.0), Sense::hover());
        for (k, icon) in icons.iter().enumerate() {
            let ir = Rect::from_min_size(
                pos2(rect.left() + k as f32 * 20.0, rect.top()),
                vec2(16.0, 16.0),
            );
            super::service_icons::paint(ui, ir, icon, pal.foreground, pal.background);
        }
        if let Some(p) = r.hover_pos() {
            let k = ((p.x - rect.left()) / 20.0).floor() as usize;
            if let Some(icon) = icons.get(k)
                && !icon.tip.is_empty()
            {
                let _ = r.on_hover_text_at_pointer(icon.tip.as_str());
            }
        }
    }
    if !s.error.is_empty() {
        let r = ui.label(
            RichText::new(tr("Failed"))
                .color(super::service_icons::danger())
                .strong()
                .family(crate::ui::views::widgets::bold()),
        );
        let _ = r.on_hover_text(s.error.as_str());
    } else {
        ui.spacing_mut().item_spacing.x = 0.0;
        let kind = if s.kind.is_empty() && s.listed.is_empty() && icons.is_empty() {
            "—".to_owned()
        } else {
            s.kind.clone()
        };
        if !kind.is_empty() {
            ui.label(kind);
        }
        if !s.kind.is_empty() && !s.listed.is_empty() {
            ui.label(", ");
        }
        if !s.listed.is_empty() {
            ui.label(
                RichText::new(s.listed.as_str())
                    .color(super::service_icons::danger())
                    .strong()
                    .family(crate::ui::views::widgets::bold()),
            );
        }
        ui.spacing_mut().item_spacing.x = 8.0;
    }
    if ui
        .add_enabled(s.can_check, egui::Button::new(tr("Check")))
        .clicked()
    {
        q.action("runtime_service_check");
    }
    if !s.checked.is_empty() {
        ui.label(RichText::new(s.checked.as_str()).color(transparentize(pal.foreground, 0.35)));
    }
}

/// `endpointsTable`: name, state and Details; a double click opens the details too.
fn endpoints(ui: &mut Ui, rows: &[crate::EndpointRow], selected: &mut String, q: &mut Pending) {
    let pal = palette();
    kit::a11y::list(ui, egui::accesskit::Role::Table, &tr("Endpoints"));
    let width = ui.available_width();
    let bold = |t: String| {
        RichText::new(t)
            .strong()
            .family(crate::ui::views::widgets::bold())
    };
    ui.allocate_ui_with_layout(
        vec2(width, 24.0),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            ui.add_space(4.0);
            fixed_label(
                ui,
                (width - 160.0 - 80.0 - 36.0).max(40.0),
                bold(tr("Endpoint")),
            );
            ui.add_space(12.0);
            fixed_label(ui, 160.0, bold(tr("State")));
        },
    );
    for r in rows {
        let (rect, resp) = ui.allocate_exact_size(vec2(width, 32.0), Sense::click());
        kit::a11y::Item::row([&r.name, &r.state])
            .selected(r.tag == *selected)
            .description(r.hint.as_str())
            .apply(&resp);
        if r.tag == *selected {
            ui.painter()
                .rect_filled(rect, 0.0, transparentize(pal.selection_background, 0.6));
        }
        if resp.clicked() {
            *selected = r.tag.clone();
        }
        if resp.double_clicked() {
            *selected = r.tag.clone();
            q.action(format!("rts:details:{}", r.tag));
        }
        let inner = rect.shrink(4.0);
        let name_w = (inner.width() - 160.0 - 80.0 - 24.0).max(40.0);
        let name_rect = Rect::from_min_size(inner.min, vec2(name_w, inner.height()));
        let state_rect = Rect::from_min_size(
            pos2(name_rect.right() + 12.0, inner.top()),
            vec2(160.0, inner.height()),
        );
        let font = egui::TextStyle::Body.resolve(ui.style());
        kit::paint_elided(
            ui,
            name_rect,
            &r.name,
            &font,
            pal.foreground,
            egui::Align::Min,
        );
        kit::paint_elided(
            ui,
            state_rect,
            &r.state,
            &font,
            tone(&r.tone),
            egui::Align::Min,
        );
        if !r.hint.is_empty()
            && resp
                .hover_pos()
                .is_some_and(|p| name_rect.union(state_rect).contains(p))
        {
            let _ = resp.clone().on_hover_text_at_pointer(r.hint.as_str());
        }
        let button = Rect::from_min_size(
            pos2(inner.right() - 80.0, inner.top()),
            vec2(80.0, inner.height()),
        );
        let mut bui = ui.new_child(
            egui::UiBuilder::new()
                .max_rect(button)
                .accessibility_parent(resp.id),
        );
        if bui
            .add_sized(button.size(), egui::Button::new(tr("Details")))
            .clicked()
        {
            *selected = r.tag.clone();
            q.action(format!("rts:details:{}", r.tag));
        }
    }
}

pub fn draw(ui: &mut Ui, w: &MainWindow, q: &mut Pending, l: &mut StatsLocal) {
    let (rows, services, cpu, ram, eps, mut selected, scroll) = {
        let p = w.state.props.borrow();
        (
            p.stat_rows.rows().clone(),
            p.stat_services.clone(),
            p.stat_cpu.clone(),
            p.stat_ram.clone(),
            p.stat_endpoints.rows().clone(),
            p.stat_endpoint_selected.clone(),
            p.stat_scroll,
        )
    };
    let spark_w = spark_width(ui.available_width());
    let mut area = egui::ScrollArea::vertical()
        .id_salt("runtime-stats")
        .auto_shrink([false, false]);
    // `viewport-y <=> stat-scroll`: the window may scroll it.
    if l.last_scroll != Some(scroll) {
        l.pending = Some((-scroll, 0));
    }
    if let Some((y, _)) = l.pending {
        area = area.vertical_scroll_offset(y);
    }
    let before = selected.clone();
    let out = area.show(ui, |ui| {
        egui::Frame::NONE
            .inner_margin(egui::Margin::same(8))
            .show(ui, |ui| {
                rows_ui(
                    ui,
                    &rows,
                    &services,
                    &cpu,
                    &ram,
                    &eps,
                    &mut selected,
                    spark_w,
                    q,
                )
            });
    });
    let offset = out.state.clamped_offset().y;
    if let Some((y, tries)) = l.pending {
        l.pending = ((offset - y).abs() > 0.5 && tries < 5).then_some((y, tries + 1));
        if l.pending.is_some() {
            ui.ctx().request_repaint();
        }
    }
    let y = -offset;
    l.last_scroll = Some(y);
    let mut p = w.state.props.borrow_mut();
    if l.pending.is_none() {
        p.stat_scroll = y;
    }
    if selected != before {
        p.stat_endpoint_selected = selected;
    }
}

#[allow(clippy::too_many_arguments)]
fn rows_ui(
    ui: &mut Ui,
    rows: &[crate::StatRow],
    services: &crate::StatServices,
    cpu: &crate::Spark,
    ram: &crate::Spark,
    eps: &[crate::EndpointRow],
    selected: &mut String,
    spark_w: f32,
    q: &mut Pending,
) {
    let pal = palette();
    ui.set_width(ui.available_width());
    ui.spacing_mut().item_spacing.y = 4.0;
    {
        for r in rows {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 12.0;
                if r.section {
                    ui.label(
                        RichText::new(r.label.as_str())
                            .strong()
                            .family(crate::ui::views::widgets::bold()),
                    );
                    return;
                }
                if !r.charts && !r.endpoints {
                    fixed_label(
                        ui,
                        230.0,
                        RichText::new(r.label.as_str()).color(transparentize(pal.foreground, 0.35)),
                    );
                }
                if r.services {
                    services_value(ui, services, q);
                } else if r.charts {
                    spark_panel(ui, cpu, spark_w, 0, q);
                    spark_panel(ui, ram, spark_w, 1, q);
                } else if r.endpoints {
                    ui.vertical(|ui| endpoints(ui, eps, selected, q));
                } else {
                    ui.add(egui::Label::new(r.value.as_str()).truncate());
                }
            });
        }
    }
}
