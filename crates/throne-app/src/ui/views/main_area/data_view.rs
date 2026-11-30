//! The data view beside the top bar's switches (ui/data_view.slint, `ui->data_view`): two centred lines of the most
//! urgent panel, links that run window actions, and a tool tip for what does not fit.

use egui::{FontId, Rect, Sense, Ui, pos2};

use crate::ui::core::ModelRc;
use crate::ui::views::Pending;
use crate::ui::views::kit::{DANGER, SUCCESS_TONE, rgb, transparentize};
use crate::ui::views::widgets::palette;

pub fn draw(ui: &mut Ui, rect: Rect, lines: &ModelRc<crate::DataLine>, tip: &str, q: &mut Pending) {
    if rect.width() <= 0.0 {
        return;
    }
    let pal = palette();
    let r = ui.allocate_rect(rect, Sense::hover());
    let lines = lines.rows();
    let font = FontId::proportional(12.0);
    let strong = FontId::new(12.0, egui::FontFamily::Proportional);
    let line_h = ui.ctx().fonts_mut(|f| f.row_height(&font));
    let total_h = line_h * lines.len() as f32;
    let mut y = rect.center().y - total_h / 2.0;
    let painter = ui.painter().with_clip_rect(rect.intersect(ui.clip_rect()));
    for l in lines.iter() {
        let spans = l.spans.rows();
        let galleys: Vec<_> = spans
            .iter()
            .map(|s| {
                let mut color = match s.tone {
                    1 => rgb(0x3d8bfd),
                    2 => transparentize(pal.foreground, 0.45),
                    3 => DANGER,
                    4 => SUCCESS_TONE,
                    5 => pal.accent_background,
                    _ => pal.foreground,
                };
                if l.dim {
                    color = color.gamma_multiply(0.75);
                }
                let f = if s.action.is_empty() { &font } else { &strong };
                (
                    painter.layout_no_wrap(s.text.clone(), f.clone(), color),
                    color,
                )
            })
            .collect();
        let width: f32 = galleys.iter().map(|(g, _)| g.size().x).sum();
        let mut x = (rect.center().x - width / 2.0).max(rect.left());
        for ((g, color), s) in galleys.into_iter().zip(spans.iter()) {
            let size = g.size();
            let span_rect = Rect::from_min_size(pos2(x, y), size);
            if !s.action.is_empty() {
                // Links read a little heavier (`font-weight: 600`).
                painter.galley(pos2(x + 0.4, y), g.clone(), color);
                let id = ui
                    .scope_id()
                    .with(("data-span", &s.action, x as i32, y as i32));
                let lr = ui
                    .interact(span_rect.intersect(rect), id, Sense::click())
                    .on_hover_cursor(egui::CursorIcon::PointingHand);
                if lr.clicked() {
                    q.action(s.action.clone());
                }
            }
            painter.galley(pos2(x, y), g, color);
            x += size.x;
        }
        y += line_h;
    }
    if !tip.is_empty() {
        let _ = r.on_hover_text(tip.to_owned());
    }
}
