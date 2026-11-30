//! `ChartPlot` (ui/live_chart.slint, `LiveChart`'s plot): the lines `live_chart.rs` traces (SVG path data in plot
//! pixels), their washes and end dots, and the crosshair with its card while the pointer is over it. The plot
//! reports the pointer in plot pixels, and -1, -1 once it leaves.

use egui::{Color32, FontId, Id, Mesh, Pos2, Rect, Sense, Stroke, Ui, pos2, vec2};

use crate::ui::views::kit::transparentize;
use crate::ui::views::widgets::palette;

/// The points of SVG path data (M, L, H, V, C, Q, Z, absolute or relative), curves flattened.
pub fn flatten(d: &str) -> Vec<Vec<Pos2>> {
    let mut out: Vec<Vec<Pos2>> = Vec::new();
    let mut cur: Vec<Pos2> = Vec::new();
    let mut nums: Vec<f32> = Vec::new();
    let mut cmd = ' ';
    let mut pen = Pos2::ZERO;
    let mut start = Pos2::ZERO;
    let mut tokens: Vec<Result<char, f32>> = Vec::new();
    let mut num = String::new();
    let flush = |num: &mut String, tokens: &mut Vec<Result<char, f32>>| {
        if !num.is_empty() {
            if let Ok(v) = num.parse::<f32>() {
                tokens.push(Err(v));
            }
            num.clear();
        }
    };
    for ch in d.chars() {
        if ch.is_ascii_alphabetic() && ch != 'e' && ch != 'E' {
            flush(&mut num, &mut tokens);
            tokens.push(Ok(ch));
        } else if ch == '-' && !num.is_empty() && !num.ends_with(['e', 'E']) {
            flush(&mut num, &mut tokens);
            num.push(ch);
        } else if ch.is_ascii_digit() || ch == '.' || ch == '-' || ch == 'e' || ch == 'E' {
            if ch == '.' && num.contains('.') {
                flush(&mut num, &mut tokens);
            }
            num.push(ch);
        } else {
            flush(&mut num, &mut tokens);
        }
    }
    flush(&mut num, &mut tokens);
    let run = |cmd: char,
               nums: &[f32],
               pen: &mut Pos2,
               start: &mut Pos2,
               cur: &mut Vec<Pos2>,
               out: &mut Vec<Vec<Pos2>>| {
        let rel = cmd.is_ascii_lowercase();
        let base = if rel { *pen } else { Pos2::ZERO };
        let p = |x: f32, y: f32| pos2(base.x + x, base.y + y);
        match cmd.to_ascii_uppercase() {
            'M' if nums.len() >= 2 => {
                if cur.len() > 1 {
                    out.push(std::mem::take(cur));
                }
                cur.clear();
                *pen = p(nums[0], nums[1]);
                *start = *pen;
                cur.push(*pen);
            }
            'L' if nums.len() >= 2 => {
                *pen = p(nums[0], nums[1]);
                cur.push(*pen);
            }
            'H' if !nums.is_empty() => {
                *pen = pos2(if rel { pen.x + nums[0] } else { nums[0] }, pen.y);
                cur.push(*pen);
            }
            'V' if !nums.is_empty() => {
                *pen = pos2(pen.x, if rel { pen.y + nums[0] } else { nums[0] });
                cur.push(*pen);
            }
            'C' if nums.len() >= 6 => {
                let (p0, c1, c2, p3) = (
                    *pen,
                    p(nums[0], nums[1]),
                    p(nums[2], nums[3]),
                    p(nums[4], nums[5]),
                );
                for k in 1..=8 {
                    let t = k as f32 / 8.0;
                    let u = 1.0 - t;
                    let x = u * u * u * p0.x
                        + 3.0 * u * u * t * c1.x
                        + 3.0 * u * t * t * c2.x
                        + t * t * t * p3.x;
                    let y = u * u * u * p0.y
                        + 3.0 * u * u * t * c1.y
                        + 3.0 * u * t * t * c2.y
                        + t * t * t * p3.y;
                    cur.push(pos2(x, y));
                }
                *pen = p3;
            }
            'Q' if nums.len() >= 4 => {
                let (p0, c, p2) = (*pen, p(nums[0], nums[1]), p(nums[2], nums[3]));
                for k in 1..=6 {
                    let t = k as f32 / 6.0;
                    let u = 1.0 - t;
                    cur.push(pos2(
                        u * u * p0.x + 2.0 * u * t * c.x + t * t * p2.x,
                        u * u * p0.y + 2.0 * u * t * c.y + t * t * p2.y,
                    ));
                }
                *pen = p2;
            }
            'Z' => {
                cur.push(*start);
                *pen = *start;
            }
            _ => {}
        }
    };
    let arity = |c: char| match c.to_ascii_uppercase() {
        'M' | 'L' => 2,
        'H' | 'V' => 1,
        'C' => 6,
        'Q' => 4,
        _ => 0,
    };
    for t in tokens {
        match t {
            Ok(c) => {
                if c == 'Z' || c == 'z' {
                    run(c, &[], &mut pen, &mut start, &mut cur, &mut out);
                }
                cmd = c;
                nums.clear();
            }
            Err(v) => {
                nums.push(v);
                if arity(cmd) > 0 && nums.len() == arity(cmd) {
                    run(cmd, &nums, &mut pen, &mut start, &mut cur, &mut out);
                    nums.clear();
                    // Coordinates after M continue as L.
                    if cmd == 'M' {
                        cmd = 'L';
                    } else if cmd == 'm' {
                        cmd = 'l';
                    }
                }
            }
        }
    }
    if cur.len() > 1 {
        out.push(cur);
    }
    out
}

/// The area between a traced line and its baseline (the fill path's lowest point), as trapezoids.
fn wash(ui: &Ui, origin: Pos2, line: &[Pos2], baseline: f32, color: Color32) {
    let mut mesh = Mesh::default();
    for w in line.windows(2) {
        let (a, b) = (w[0], w[1]);
        if (b.x - a.x).abs() < f32::EPSILON {
            continue;
        }
        let i = mesh.vertices.len() as u32;
        for p in [a, b, pos2(b.x, baseline), pos2(a.x, baseline)] {
            mesh.colored_vertex(origin + p.to_vec2(), color);
        }
        mesh.add_triangle(i, i + 1, i + 2);
        mesh.add_triangle(i, i + 2, i + 3);
    }
    ui.painter().add(egui::Shape::mesh(mesh));
}

fn dot(ui: &Ui, c: Pos2, r: f32, tint: Color32, ring: bool) {
    if ring {
        ui.painter().circle_filled(c, r + 2.0, palette().background);
    }
    ui.painter().circle_filled(c, r, tint);
}

/// Draws the plot in `rect`; the pointer in plot pixels when it moved over it, (-1, -1) once it left, and a right
/// click's point.
pub struct PlotEvents {
    pub hovered: Option<(f32, f32)>,
    pub context: Option<Pos2>,
}

pub fn plot(
    ui: &mut Ui,
    rect: Rect,
    id: Id,
    lines: &[crate::ChartLine],
    hover: &crate::ChartHover,
    compact: bool,
) -> PlotEvents {
    let pal = palette();
    let o = rect.min;
    let clip = ui.painter().clip_rect();
    let mut pui = ui.new_child(egui::UiBuilder::new().max_rect(rect));
    pui.set_clip_rect(rect.intersect(clip));
    let ui = &mut pui;
    for l in lines {
        if l.fill.is_empty() {
            continue;
        }
        let fill = flatten(&l.fill);
        let baseline = fill.iter().flatten().map(|p| p.y).fold(f32::MIN, f32::max);
        let stroke = flatten(&l.stroke);
        let color = transparentize(l.color.to_egui(), if compact { 0.86 } else { 0.9 });
        for s in &stroke {
            wash(ui, o, s, baseline, color);
        }
    }
    for l in lines {
        let color = if l.dashed {
            transparentize(l.color.to_egui(), 0.45)
        } else {
            l.color.to_egui()
        };
        let width = if compact {
            1.6
        } else if l.dashed {
            1.5
        } else {
            2.0
        };
        for s in flatten(&l.stroke) {
            let pts: Vec<Pos2> = s.iter().map(|p| o + p.to_vec2()).collect();
            ui.painter().line(pts, Stroke::new(width, color));
        }
    }
    if !hover.active {
        for l in lines.iter().filter(|l| l.has_end) {
            dot(
                ui,
                o + vec2(l.end_x, l.end_y),
                if compact { 2.2 } else { 3.5 },
                l.color.to_egui(),
                !compact,
            );
        }
    }
    let guide = transparentize(pal.foreground, 0.6);
    if hover.active {
        ui.painter()
            .vline(o.x + hover.x, rect.y_range(), Stroke::new(1.0, guide));
        if hover.has_y {
            ui.painter()
                .hline(rect.x_range(), o.y + hover.y, Stroke::new(1.0, guide));
        }
    }
    for d in hover.dots.rows().iter() {
        let r = if d.focus {
            if compact { 3.5 } else { 5.0 }
        } else if compact {
            2.5
        } else {
            3.0
        };
        dot(ui, o + vec2(d.x, d.y), r, d.color.to_egui(), true);
    }
    if hover.active && hover.has_y && !hover.value.is_empty() && !compact {
        let g = ui.painter().layout_no_wrap(
            hover.value.clone(),
            FontId::proportional(11.0),
            pal.foreground,
        );
        let w = g.size().x + 12.0;
        let y = (o.y + hover.y - 9.0).clamp(rect.top(), rect.bottom() - 18.0);
        let pill = Rect::from_min_size(pos2(o.x + 2.0, y), vec2(w, 18.0));
        ui.painter()
            .rect_filled(pill, 9.0, pal.alternate_background);
        ui.painter().rect_stroke(
            pill,
            9.0,
            Stroke::new(1.0, pal.border),
            egui::StrokeKind::Inside,
        );
        ui.painter()
            .galley(pill.center() - g.size() / 2.0, g.clone(), pal.foreground);
        ui.painter().galley(
            pill.center() - g.size() / 2.0 + vec2(0.4, 0.0),
            g,
            pal.foreground,
        );
    }
    if hover.active {
        card(ui, rect, hover, compact);
    }

    // The pointer.
    let r = ui.interact(rect, id, Sense::click());
    let mut ev = PlotEvents {
        hovered: None,
        context: None,
    };
    let last_id = id.with("last");
    let last: Option<(f32, f32)> = ui.ctx().data(|d| d.get_temp(last_id));
    let now = r
        .hover_pos()
        .map(|p| ((p.x - o.x).round(), (p.y - o.y).round()));
    match (now, last) {
        (Some(p), l) if l != Some(p) => ev.hovered = Some(p),
        (None, Some(_)) => ev.hovered = Some((-1.0, -1.0)),
        _ => {}
    }
    ui.ctx().data_mut(|d| match now {
        Some(p) => {
            d.insert_temp(last_id, p);
        }
        None => d.remove::<(f32, f32)>(last_id),
    });
    if r.secondary_clicked() {
        ev.context = r.interact_pointer_pos();
    }
    ev
}

/// The crosshair's card: the time, the arrows and a row per line.
fn card(ui: &mut Ui, rect: Rect, hover: &crate::ChartHover, compact: bool) {
    let pal = palette();
    let big = if compact { 11.0 } else { 13.0 };
    let small = if compact { 10.0 } else { 11.0 };
    let pad = if compact {
        vec2(8.0, 6.0)
    } else {
        vec2(10.0, 8.0)
    };
    let value_w = if compact { 0.0 } else { 64.0 };
    let painter = ui.painter().clone();
    let lay = |t: &str, size: f32, color: Color32| {
        painter.layout_no_wrap(t.to_owned(), FontId::proportional(size), color)
    };
    // Measure.
    let head = lay(&hover.head, big, pal.foreground);
    let sub = (!hover.sub.is_empty())
        .then(|| lay(&hover.sub, small, transparentize(pal.foreground, 0.4)));
    let arrows: Vec<_> = hover
        .arrows
        .rows()
        .iter()
        .map(|a| lay(a, big, pal.foreground))
        .collect();
    let lines = hover.lines.rows().clone();
    let mut rows = Vec::new();
    let mut width: f32 = head.size().x
        + sub.as_ref().map_or(0.0, |s| s.size().x + 8.0)
        + arrows
            .iter()
            .map(|a| a.size().x.max(64.0) + 8.0)
            .sum::<f32>();
    let mut height = head.size().y;
    for l in &lines {
        let color = if l.dot || !l.values.is_empty() {
            pal.foreground
        } else {
            transparentize(pal.foreground, 0.4)
        };
        let label = lay(&l.label, big, color);
        let kind =
            (!l.kind.is_empty()).then(|| lay(&l.kind, small, transparentize(pal.foreground, 0.45)));
        let values: Vec<_> = l
            .values
            .rows()
            .iter()
            .map(|v| lay(v, big, pal.foreground))
            .collect();
        let w = 8.0
            + 6.0
            + label.size().x
            + kind.as_ref().map_or(0.0, |k| k.size().x + 6.0)
            + 8.0
            + values
                .iter()
                .map(|v| v.size().x.max(value_w) + 6.0)
                .sum::<f32>();
        width = width.max(w);
        height += 2.0 + label.size().y;
        rows.push((l.clone(), label, kind, values));
    }
    let size = vec2(width, height) + pad * 2.0;
    let want = rect.left() + hover.x + 16.0;
    let x = if want + size.x > rect.right() - 4.0 {
        rect.left() + hover.x - 16.0 - size.x
    } else {
        want
    }
    .max(rect.left() + 2.0);
    let cy = if hover.has_y {
        rect.top() + hover.y
    } else {
        rect.center().y
    };
    let y = (cy - size.y / 2.0)
        .min(rect.bottom() - size.y - 2.0)
        .max(rect.top() + 2.0);
    let card = Rect::from_min_size(pos2(x, y), size);
    painter.rect_filled(card, 6.0, pal.alternate_background);
    painter.rect_stroke(
        card,
        6.0,
        Stroke::new(1.0, pal.border),
        egui::StrokeKind::Inside,
    );
    let inner = card.shrink2(pad);
    let mut yy = inner.top();
    painter.galley(pos2(inner.left(), yy), head.clone(), pal.foreground);
    painter.galley(pos2(inner.left() + 0.4, yy), head.clone(), pal.foreground);
    if let Some(s) = &sub {
        painter.galley(
            pos2(
                inner.left() + head.size().x + 8.0,
                yy + (head.size().y - s.size().y) / 2.0,
            ),
            s.clone(),
            pal.foreground,
        );
    }
    let mut ax = inner.right();
    for a in arrows.iter().rev() {
        painter.galley(pos2(ax - a.size().x, yy), a.clone(), pal.foreground);
        ax -= a.size().x.max(64.0) + 8.0;
    }
    yy += head.size().y + 2.0;
    for (l, label, kind, values) in rows {
        let h = label.size().y;
        if l.dot {
            painter.circle_filled(
                pos2(inner.left() + 4.0, yy + h / 2.0),
                4.0,
                l.color.to_egui(),
            );
        }
        let lx = inner.left() + 14.0;
        painter.galley(pos2(lx, yy), label.clone(), pal.foreground);
        if l.focus {
            painter.galley(pos2(lx + 0.4, yy), label.clone(), pal.foreground);
        }
        if let Some(k) = kind {
            painter.galley(
                pos2(lx + label.size().x + 6.0, yy + (h - k.size().y) / 2.0),
                k,
                pal.foreground,
            );
        }
        let mut vx = inner.right();
        for v in values.iter().rev() {
            painter.galley(pos2(vx - v.size().x, yy), v.clone(), pal.foreground);
            painter.galley(pos2(vx - v.size().x + 0.4, yy), v.clone(), pal.foreground);
            vx -= v.size().x.max(value_w) + 6.0;
        }
        yy += h + 2.0;
    }
}
