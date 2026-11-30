//! `StartStopButton` (ui/start_stop.slint): a ring in the mode's colour around a play triangle that morphs into a
//! stop square, an amber spinner while connecting or stopping, the kill switch's lock in the corner, and the
//! state's tool tip. Drawn with the painter.

use egui::{Color32, Pos2, Sense, Shape, Stroke, Ui, Vec2, pos2};

use super::kit::{alpha, rgb};
use crate::ui::views::widgets::{palette, tr};

pub struct Clicked {
    pub clicked: bool,
    pub context: bool,
}

fn lerp_color(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let [ar, ag, ab, aa] = a.to_srgba_unmultiplied();
    let [br, bg, bb, ba] = b.to_srgba_unmultiplied();
    let l = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t).round() as u8;
    Color32::from_rgba_unmultiplied(l(ar, br), l(ag, bg), l(ab, bb), l(aa, ba))
}

fn fade(c: Color32, k: f32) -> Color32 {
    let [r, g, b, a] = c.to_srgba_unmultiplied();
    Color32::from_rgba_unmultiplied(r, g, b, (a as f32 * k).round() as u8)
}

fn brighter(c: Color32, f: f32) -> Color32 {
    let [r, g, b, a] = c.to_srgba_unmultiplied();
    let m = |x: u8| ((x as f32) * (1.0 + f)).min(255.0) as u8;
    Color32::from_rgba_unmultiplied(m(r), m(g), m(b), a)
}

/// `state` 0 Disabled, 1 Idle, 2 Connecting, 3 Running, 4 Disconnecting; `mode` 0 Off, 1 Core, 2 System proxy,
/// 3 Tun; `lock` 0 none, 1 Pending, 2 Blocking, 3 Passing, 4 Fault.
pub fn button(ui: &mut Ui, state: i32, mode: i32, lock: i32, tip: &str) -> Clicked {
    let p = palette();
    let interactive = matches!(state, 1..=3);
    let working = state == 2 || state == 4;
    let (rect, mut r) = ui.allocate_exact_size(Vec2::splat(36.0), Sense::click());
    // Named by what a click does: the tip's first line ("Start", "Stop", …).
    let name = match tip.lines().next() {
        Some(t) if !t.is_empty() => t.to_owned(),
        _ if state == 3 => tr("Stop"),
        _ => tr("Start"),
    };
    r.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, interactive, &name));
    if interactive {
        r = r.on_hover_cursor(egui::CursorIcon::PointingHand);
    }
    if !tip.is_empty() {
        r = r.on_hover_text(tip.to_owned());
    }
    let ctx = ui.ctx().clone();
    let id = r.id;
    let morph = ctx.animate_value_with_time(
        id.with("morph"),
        if state == 1 || state == 0 { 0.0 } else { 1.0 },
        0.3,
    );
    let dim =
        ctx.animate_value_with_time(id.with("dim"), if state == 0 { 0.45 } else { 1.0 }, 0.22);
    let mode_color = match mode {
        1 => rgb(0x2EA051),
        2 => rgb(0x379BFF),
        _ => rgb(0x9C1A1A),
    };
    let idle_ring = alpha(p.foreground, 0.12);
    let ring_target = if working {
        rgb(0xFFB32C)
    } else if state == 3 && mode != 0 {
        mode_color
    } else {
        idle_ring
    };
    // `animate ring-color`: blend towards the target, remembering where it was.
    let ring_id = id.with("ring");
    let (from, to, t) = {
        let prev: Option<(Color32, Color32, f64)> = ctx.data(|d| d.get_temp(ring_id));
        let now = ctx.input(|i| i.time);
        match prev {
            Some((from, to, start)) if to == ring_target => {
                (from, to, ((now - start) / 0.32) as f32)
            }
            Some((from, to, start)) => {
                let cur = lerp_color(from, to, ((now - start) / 0.32) as f32);
                ctx.data_mut(|d| d.insert_temp(ring_id, (cur, ring_target, now)));
                (cur, ring_target, 0.0)
            }
            None => {
                ctx.data_mut(|d| d.insert_temp(ring_id, (ring_target, ring_target, now)));
                (ring_target, ring_target, 1.0)
            }
        }
    };
    if t < 1.0 {
        ctx.request_repaint();
    }
    let ring_color = lerp_color(from, to, t);

    let painter = ui.painter().with_clip_rect(rect.expand(4.0));
    if r.hovered() && interactive {
        painter.rect_filled(rect, 4.0, p.alternate_background);
    }
    let d = rect.width().min(rect.height());
    let pen = (d * 0.063).max(1.6);
    let rad = d * 0.34;
    let h = d * 0.136;
    let c = rect.center();

    // The halo of a running profile: a soft ring just outside.
    if state == 3 {
        let outer = rad + pen * 2.4;
        for k in 0..6 {
            let f = k as f32 / 5.0;
            let rr = outer * (0.66 + 0.3 * f);
            let a = 0.4 * (1.0 - (f - 0.12).abs() * 1.6).max(0.0);
            painter.circle_stroke(
                c,
                rr,
                Stroke::new(outer * 0.07, fade(alpha(mode_color, a), dim)),
            );
        }
    }
    // The ring, or the spinner's track.
    let track = if working {
        alpha(ring_color, 0.2 * ring_color.a() as f32 / 255.0)
    } else {
        ring_color
    };
    painter.circle_stroke(c, rad, Stroke::new(pen, fade(track, dim)));
    // The spinner: a 110° arc going round every 900 ms.
    if working {
        let time = ctx.input(|i| i.time);
        let spin = ((time * 1000.0) % 900.0) / 900.0 * std::f64::consts::TAU;
        let a0 = -spin as f32;
        let n = 24;
        let pts: Vec<Pos2> = (0..=n)
            .map(|i| {
                let a = a0 - (110f32.to_radians()) * i as f32 / n as f32;
                pos2(c.x + rad * a.cos(), c.y - rad * a.sin())
            })
            .collect();
        painter.add(Shape::line(pts, Stroke::new(pen, fade(ring_color, dim))));
        ctx.request_repaint();
    }
    // The glyph: the triangle's points slide onto the square's.
    let s = h / 3.0;
    let tt = morph;
    let x_left = c.x + (-h + s) * (1.0 - tt) - h * tt;
    let x_right = c.x + (h + s) * (1.0 - tt) + h * tt;
    let pts = vec![
        pos2(x_left, c.y - h),
        pos2(x_right, c.y - h * tt),
        pos2(x_right, c.y + h * tt),
        pos2(x_left, c.y + h),
    ];
    let glyph = if state != 1 && state != 0 {
        rgb(0x994646)
    } else {
        rgb(0x006400)
    };
    let glyph = fade(
        brighter(glyph, 0.03),
        dim * if state == 4 { 0.5 } else { 1.0 },
    );
    painter.add(Shape::convex_polygon(
        pts.clone(),
        glyph,
        Stroke::new(d * 0.04, glyph),
    ));

    // The kill switch's lock, outside the dimming so it stays legible.
    if lock != 0 {
        let dark = p.dark;
        let fill = match lock {
            1 => p.foreground,
            2 => rgb(if dark { 0xFFC13B } else { 0xC78400 }),
            4 => rgb(if dark { 0xFF5C5C } else { 0xD32F2F }),
            _ => rgb(if dark { 0x4AD67E } else { 0x1E8E45 }),
        };
        let op = match lock {
            1 => 0.55,
            3 => 0.75,
            _ => 1.0,
        };
        let fill = fade(fill, op);
        let lw = d * 0.31;
        let lx = rect.right() - lw - d * 0.01;
        let ly = rect.bottom() - lw - d * 0.01;
        // The shackle.
        let sh =
            egui::Rect::from_min_size(pos2(lx + lw * 0.285, ly), Vec2::new(lw * 0.43, lw * 0.6));
        painter.rect_stroke(
            sh,
            sh.width() / 2.0,
            Stroke::new(lw * 0.14, fill),
            egui::StrokeKind::Inside,
        );
        // The body, with its key hole (or the "!" while blocking).
        let body = egui::Rect::from_min_size(
            pos2(lx + lw * 0.11, ly + lw * 0.45),
            Vec2::new(lw * 0.78, lw * 0.55),
        );
        painter.rect_filled(body, lw * 0.12, fill);
        if lock == 4 {
            painter.rect_stroke(
                body,
                lw * 0.12,
                Stroke::new(
                    (lw * 0.06).max(1.0),
                    if dark {
                        rgb(0xFFFFFF).gamma_multiply(0.86)
                    } else {
                        rgb(0x5A0000)
                    },
                ),
                egui::StrokeKind::Inside,
            );
        }
        let kw = body.width() * 0.12;
        let kh = body.height() * if lock == 2 { 0.44 } else { 0.45 };
        let ky = body.top() + body.height() * if lock == 2 { 0.16 } else { 0.3 };
        let key =
            egui::Rect::from_min_size(pos2(body.center().x - kw / 2.0, ky), Vec2::new(kw, kh));
        painter.rect_filled(key, kw / 2.0, fade(p.background, op));
    }

    Clicked {
        clicked: interactive && r.clicked(),
        context: r.secondary_clicked(),
    }
}
