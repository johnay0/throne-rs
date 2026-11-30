//! Service Check icons (ui/service_icons.slint, `ServiceIcons::Pixmap`): each service's logo from its SVG path data
//! (rasterised once per size and colour), a letter tile for a service without one, and the badge for the check's
//! outcome. Drawn on a 24-unit grid; a badged logo keeps to 20.2 units, the badge sits at (19, 19).

use std::cell::RefCell;
use std::collections::HashMap;

use egui::{Color32, Rect, Stroke, Ui, pos2, vec2};

use super::logos::{COPILOT, LOGOS};
use crate::ServiceIconData;
use crate::ui::views::kit::{DANGER, SUCCESS_TONE, WARNING, rgb};

/// `ServiceTones`.
pub fn success() -> Color32 {
    SUCCESS_TONE
}
pub fn warning() -> Color32 {
    WARNING
}
pub fn danger() -> Color32 {
    DANGER
}
pub fn muted(dark: bool) -> Color32 {
    if dark { rgb(0x707070) } else { rgb(0xa0a0a0) }
}

fn hex(c: Color32) -> String {
    format!("#{:02x}{:02x}{:02x}", c.r(), c.g(), c.b())
}

/// The SVG of a logo in `fill` (None: copilot's own gradients).
fn svg(id: &str, fill: Option<Color32>, mono: Color32) -> Option<String> {
    if id == "copilot" {
        let (a, b) = match fill {
            Some(c) => (hex(c), hex(c)),
            None => ("url(#a)".into(), "url(#b)".into()),
        };
        return Some(format!(
            r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="-1 15 513 481"><defs><linearGradient id="a" x1="0" y1="0" x2="0" y2="1"><stop offset="0.001" stop-color="#109df2"/><stop offset="0.376" stop-color="#aad445"/><stop offset="0.751" stop-color="#ffd400"/></linearGradient><linearGradient id="b" x1="0" y1="0" x2="0" y2="1"><stop offset="0.251" stop-color="#8c48ff"/><stop offset="0.626" stop-color="#f2598a"/><stop offset="1" stop-color="#ffb152"/></linearGradient></defs><path fill="{a}" d="{}"/><path fill="{b}" d="{}"/></svg>"##,
            COPILOT[0], COPILOT[1]
        ));
    }
    let (_, vb, color, d) = LOGOS.iter().find(|(i, ..)| *i == id)?;
    let fill = match (fill, color) {
        (Some(c), _) => c,
        (None, Some(c)) => rgb(*c),
        (None, None) => mono,
    };
    Some(format!(
        r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {vb} {vb}"><path fill="{}" d="{d}"/></svg>"#,
        hex(fill)
    ))
}

thread_local! {
    static TEXTURES: RefCell<HashMap<String, Option<egui::TextureHandle>>> = RefCell::new(HashMap::new());
}

/// The logo rasterised at `px` pixels.
fn texture(ctx: &egui::Context, svg: &str, px: u32) -> Option<egui::TextureHandle> {
    let key = format!("{px}:{svg}");
    TEXTURES.with(|t| {
        if let Some(h) = t.borrow().get(&key) {
            return h.clone();
        }
        let h = (|| {
            let tree = resvg::usvg::Tree::from_str(svg, &resvg::usvg::Options::default()).ok()?;
            let mut pixmap = resvg::tiny_skia::Pixmap::new(px, px)?;
            let size = tree.size();
            let scale = px as f32 / size.width().max(size.height());
            let dy = (px as f32 - size.height() * scale) / 2.0;
            let dx = (px as f32 - size.width() * scale) / 2.0;
            resvg::render(
                &tree,
                resvg::tiny_skia::Transform::from_row(scale, 0.0, 0.0, scale, dx, dy),
                &mut pixmap.as_mut(),
            );
            let img = egui::ColorImage::from_rgba_premultiplied(
                [px as usize, px as usize],
                pixmap.data(),
            );
            Some(ctx.load_texture(format!("svc-{key}"), img, egui::TextureOptions::LINEAR))
        })();
        let mut t = t.borrow_mut();
        if t.len() > 256 {
            t.clear();
        }
        t.insert(key, h.clone());
        h
    })
}

/// Whether `id` has a logo (else a letter tile).
pub fn has_logo(id: &str) -> bool {
    id == "copilot" || LOGOS.iter().any(|(i, ..)| *i == id)
}

/// `ServiceIcon` in `rect` (square): `foreground` paints the monochrome logos, `backdrop` rings the badge.
pub fn paint(ui: &Ui, rect: Rect, icon: &ServiceIconData, foreground: Color32, backdrop: Color32) {
    let dark = super::super::widgets::palette().dark;
    let size = rect.width();
    let unit = size / 24.0;
    let is_muted = icon.state == 3 || icon.state == 4;
    let area = if icon.state == 0 {
        size
    } else {
        size * 20.2 / 24.0
    };
    let painter = ui.painter();
    let logo_rect = Rect::from_min_size(rect.min, vec2(area, area));
    if has_logo(&icon.id) {
        let fill = is_muted.then(|| muted(dark));
        let mono = if is_muted { muted(dark) } else { foreground };
        if let Some(s) = svg(&icon.id, fill, mono) {
            let ppp = ui.ctx().pixels_per_point();
            let px = (area * ppp).round().max(1.0) as u32;
            if let Some(tex) = texture(ui.ctx(), &s, px) {
                painter.image(
                    tex.id(),
                    logo_rect,
                    Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, 1.0)),
                    Color32::WHITE,
                );
            }
        }
    } else {
        let bg = if is_muted {
            muted(dark)
        } else {
            icon.tile.to_egui()
        };
        painter.rect_filled(logo_rect, area * 5.0 / 24.0, bg);
        painter.text(
            logo_rect.center(),
            egui::Align2::CENTER_CENTER,
            &icon.initials,
            egui::FontId::proportional(area * 0.46),
            Color32::WHITE,
        );
    }
    if (1..=3).contains(&icon.state) {
        let c = rect.min + vec2(19.0 * unit, 19.0 * unit);
        painter.circle_filled(c, 5.7 * unit, backdrop);
        let tone = match icon.state {
            1 => success(),
            2 => warning(),
            _ => danger(),
        };
        painter.circle_filled(c, 4.6 * unit, tone);
        let p = |x: f32, y: f32| rect.min + vec2(x * unit, y * unit);
        let stroke = Stroke::new(1.6 * unit, Color32::WHITE);
        match icon.state {
            1 => {
                painter.line(vec![p(16.6, 19.2), p(18.2, 20.8), p(21.2, 17.6)], stroke);
            }
            2 => {
                painter.line_segment([p(16.6, 19.0), p(21.4, 19.0)], stroke);
            }
            _ => {
                painter.line_segment([p(17.2, 17.2), p(20.8, 20.8)], stroke);
                painter.line_segment([p(20.8, 17.2), p(17.2, 20.8)], stroke);
            }
        }
    }
}
