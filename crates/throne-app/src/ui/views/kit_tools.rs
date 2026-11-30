//! What the profile, group, scanner and statistics dialogs share: the overlay frame with a fixed or fitted
//! height, button bars, the colours their .slint files fixed, sortable header cells, the progress indicator,
//! labelled rows and simple tables.

use egui::{Align, Color32, Layout, RichText, Sense, Ui, Vec2, vec2};

use super::widgets::{Name, palette};

/// `#d32f2f`: a row's or the form's problem.
pub const ERROR: Color32 = Color32::from_rgb(0xd3, 0x2f, 0x2f);
/// `#e08600`: a warning that does not stop OK.
pub const WARNING: Color32 = Color32::from_rgb(0xe0, 0x86, 0x00);
/// `#e5484d`: the scanner's and group settings' problems.
pub const DANGER: Color32 = Color32::from_rgb(0xe5, 0x48, 0x4d);
/// `#30a46c`.
pub const SUCCESS: Color32 = Color32::from_rgb(0x30, 0xa4, 0x6c);

/// `Palette.foreground.transparentize(t)`.
pub fn faded(t: f32) -> Color32 {
    palette().foreground.gamma_multiply(1.0 - t)
}

/// `a.mix(b, factor)`: `factor` of `a`, the rest of `b`.
pub fn mix(a: Color32, b: Color32, factor: f32) -> Color32 {
    b.lerp_to_gamma(a, factor)
}

/// ThemeManager's colour roles (`RoleText`): danger, success, tag, muted, or the foreground.
pub fn role_color(role: &str) -> Color32 {
    let p = palette();
    match role {
        "danger" if p.dark => Color32::from_rgb(0xef, 0x53, 0x50),
        "danger" => Color32::from_rgb(0xc6, 0x28, 0x28),
        "success" if p.dark => Color32::from_rgb(0x66, 0xbb, 0x6a),
        "success" => Color32::from_rgb(0x2e, 0x7d, 0x32),
        "tag" if p.dark => Color32::from_rgb(0xfb, 0x72, 0x99),
        "tag" => Color32::from_rgb(0xc2, 0x18, 0x5b),
        "muted" => mix(p.foreground, p.background, 0.38),
        _ => p.foreground,
    }
}

/// A Slint pixel size scaled to the body font (Slint's default text was 13px).
pub fn px(ui: &Ui, n: f32) -> f32 {
    n * ui.style().text_styles[&egui::TextStyle::Body].size / 13.0
}

/// A small text (`font-size: 11px`).
pub fn small(ui: &Ui, text: impl Into<String>) -> RichText {
    RichText::new(text).size(px(ui, 11.0))
}

/// A word-wrapped coloured line.
pub fn colored(ui: &mut Ui, text: &str, color: Color32) {
    ui.add(egui::Label::new(RichText::new(text).color(color)).wrap());
}

/// A word-wrapped line.
pub fn wrapped(ui: &mut Ui, text: &str) {
    ui.add(egui::Label::new(text).wrap());
}

/// A bold line that elides.
pub fn title(ui: &mut Ui, text: &str) {
    ui.add(
        egui::Label::new(
            RichText::new(text)
                .strong()
                .family(crate::ui::views::widgets::bold()),
        )
        .truncate(),
    );
}

/// How tall an overlay is.
#[derive(Clone, Copy)]
pub enum Height {
    /// Its content's height, up to the window's less 40px (scrolls beyond).
    Fit,
    /// `min(px, parent.height - 40px)`.
    Max(f32),
    /// `parent.height - 40px`.
    Full,
}

const MARGIN: f32 = 12.0;

/// A Slint overlay: modal and centred, `min(width, parent.width - 40px)` wide, as tall as `height` says. The
/// content fills it (a fixed height leaves the stretching to the content, see `footer`); the result is what it
/// returned, plus whether Escape asked to close (Qt's `reject`; a click outside does nothing, as the backdrop's
/// `TouchArea` swallowed it).
pub fn overlay<T>(
    ctx: &egui::Context,
    id: &str,
    width: f32,
    height: Height,
    content: impl FnOnce(&mut Ui) -> T,
) -> (T, bool) {
    let p = palette();
    let screen = ctx.content_rect();
    let frame = egui::Frame::window(&ctx.global_style())
        .fill(p.background)
        .stroke(egui::Stroke::new(1.0, p.border))
        .corner_radius(6.0)
        .inner_margin(egui::Margin::same(MARGIN as i8));
    let w = width.min(screen.width() - 40.0) - 2.0 * MARGIN;
    let full = screen.height() - 40.0 - 2.0 * MARGIN;
    let r = egui::Modal::new(egui::Id::unique(("tools-overlay", id)))
        .frame(frame)
        .show(ctx, |ui| {
            ui.set_width(w);
            match height {
                // The area's room is last frame's size: the scroll area claims its height to grow it.
                Height::Fit => {
                    egui::ScrollArea::vertical()
                        .max_height(full)
                        .min_scrolled_height(full)
                        .auto_shrink([false, true])
                        .show(ui, content)
                        .inner
                }
                Height::Max(h) => {
                    let h = (h - 2.0 * MARGIN).min(full).max(60.0);
                    ui.set_height(h);
                    content(ui)
                }
                Height::Full => {
                    ui.set_height(full.max(60.0));
                    content(ui)
                }
            }
        });
    let close = r.is_top_modal
        && !r.any_popup_open
        && ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape));
    (r.inner, close)
}

/// The rows below a stretching area: drawn at the bottom of the space left, which `body` (drawn after) then fills.
pub fn footer<T>(ui: &mut Ui, id: &str, content: impl FnOnce(&mut Ui) -> T) -> T {
    egui::Panel::bottom(("tools-footer", id))
        .frame(egui::Frame::NONE.inner_margin(egui::Margin {
            top: 6,
            ..Default::default()
        }))
        .show_separator_line(false)
        .resizable(false)
        .show(ui, content)
        .inner
}

/// The area above the footer, filling what is left.
pub fn body<T>(ui: &mut Ui, content: impl FnOnce(&mut Ui) -> T) -> T {
    egui::CentralPanel::no_frame().show(ui, content).inner
}

/// A button of a bar.
pub struct Btn<'a> {
    pub text: String,
    pub key: &'a str,
    pub primary: bool,
    pub enabled: bool,
    pub tip: String,
}

impl<'a> Btn<'a> {
    pub fn new(text: impl Into<String>, key: &'a str) -> Self {
        Self {
            text: text.into(),
            key,
            primary: false,
            enabled: true,
            tip: String::new(),
        }
    }
    pub fn primary(mut self) -> Self {
        self.primary = true;
        self
    }
    pub fn primary_if(mut self, primary: bool) -> Self {
        self.primary = primary;
        self
    }
    pub fn enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }
    pub fn tip(mut self, tip: impl Into<String>) -> Self {
        self.tip = tip.into();
        self
    }
    fn show(&self, ui: &mut Ui) -> bool {
        let r = button(ui, &self.text, self.primary, self.enabled);
        let r = if self.tip.is_empty() {
            r
        } else {
            r.on_hover_text(&self.tip).on_disabled_hover_text(&self.tip)
        };
        r.clicked()
    }
}

/// A Slint `Button`: `primary` ones in the accent colours.
pub fn button(ui: &mut Ui, text: &str, primary: bool, enabled: bool) -> egui::Response {
    let b = if primary {
        let p = palette();
        egui::Button::new(RichText::new(text).color(p.accent_foreground)).fill(p.accent_background)
    } else {
        egui::Button::new(text)
    };
    ui.add_enabled(enabled, b)
}

/// A row of buttons: `left` from the left, `right` ending at the right edge, in their order; the key of the one
/// clicked.
pub fn bar<'a>(ui: &mut Ui, left: &[Btn<'a>], right: &[Btn<'a>]) -> Option<&'a str> {
    let mut clicked = None;
    ui.horizontal(|ui| {
        for b in left {
            if b.show(ui) {
                clicked = Some(b.key);
            }
        }
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            for b in right.iter().rev() {
                if b.show(ui) {
                    clicked = Some(b.key);
                }
            }
        });
    });
    clicked
}

/// A label in a column of `width` (at least), vertically centred, wrapping when longer; its id names the field
/// beside it (`Name::By`).
pub fn label_cell(ui: &mut Ui, width: f32, text: impl Into<RichText>) -> egui::Id {
    let h = ui.spacing().interact_size.y;
    ui.allocate_ui_with_layout(vec2(width, h), Layout::left_to_right(Align::Center), |ui| {
        ui.set_min_width(width);
        ui.add(egui::Label::new(text.into()).wrap()).id
    })
    .inner
}

/// A single-line field taking the room left but `reserve`.
pub fn line_edit(ui: &mut Ui, text: &mut String, reserve: f32) -> egui::Response {
    ui.add(
        egui::TextEdit::singleline(text).desired_width((ui.available_width() - reserve).max(40.0)),
    )
}

/// A combo box over `options`, called `name` for screen readers; whether `current` changed. `width` 0 takes the
/// room left.
pub fn combo<'n>(
    ui: &mut Ui,
    id: impl std::hash::Hash + std::fmt::Debug,
    name: impl Into<Name<'n>>,
    options: &[String],
    current: &mut i32,
    width: f32,
) -> bool {
    let shown = usize::try_from(*current)
        .ok()
        .and_then(|i| options.get(i))
        .cloned()
        .unwrap_or_default();
    let width = if width > 0.0 {
        width
    } else {
        ui.available_width().max(60.0)
    };
    let mut changed = false;
    let r = egui::ComboBox::from_id_salt(id)
        .selected_text(shown)
        .width(width)
        .truncate()
        .show_ui(ui, |ui| {
            for (i, o) in options.iter().enumerate() {
                if ui
                    .selectable_label(*current == i as i32, o.as_str())
                    .clicked()
                    && *current != i as i32
                {
                    *current = i as i32;
                    changed = true;
                }
            }
        });
    name.into().apply(r.response);
    changed
}

/// A combo box's preferred width for `options`.
pub fn combo_width(ui: &Ui, options: &[String]) -> f32 {
    let font = egui::TextStyle::Button.resolve(ui.style());
    let widest = options
        .iter()
        .map(|o| {
            ui.ctx().fonts_mut(|f| {
                f.layout_no_wrap(o.clone(), font.clone(), Color32::WHITE)
                    .size()
                    .x
            })
        })
        .fold(0.0, f32::max);
    widest + ui.spacing().icon_width + ui.spacing().button_padding.x * 2.0 + 8.0
}

/// A table header cell (`HeaderCell`): the title, " ▲"/" ▼" when sorted; whether it was clicked.
pub fn header_cell(
    ui: &mut Ui,
    rect: egui::Rect,
    text: &str,
    sorted: Option<bool>,
    align: Align,
) -> bool {
    let p = palette();
    let r = ui.interact(
        rect,
        ui.scope_id().with(("hdr", text, rect.min.x as i32)),
        Sense::click(),
    );
    ui.painter().rect_filled(rect, 0.0, p.alternate_background);
    let label = match sorted {
        Some(true) => format!("{text} ▲"),
        Some(false) => format!("{text} ▼"),
        None => text.to_owned(),
    };
    let inner = rect.shrink2(vec2(6.0, 0.0));
    text_in(
        ui,
        inner,
        &label,
        RichText::new(label.clone())
            .strong()
            .family(crate::ui::views::widgets::bold()),
        align,
    );
    r.clicked()
}

/// A line of text in `rect`, elided, vertically centred.
pub fn text_in(ui: &Ui, rect: egui::Rect, _plain: &str, text: RichText, align: Align) {
    let galley = egui::WidgetText::from(text).into_galley(
        ui,
        Some(egui::TextWrapMode::Truncate),
        rect.width().max(1.0),
        egui::TextStyle::Body,
    );
    let x = match align {
        Align::Min => rect.left(),
        Align::Center => rect.center().x - galley.size().x / 2.0,
        Align::Max => rect.right() - galley.size().x,
    };
    let pos = egui::pos2(x, rect.center().y - galley.size().y / 2.0);
    ui.painter()
        .with_clip_rect(rect.intersect(ui.clip_rect()))
        .galley(pos, galley, palette().foreground);
}

/// Slint's `ProgressIndicator`: `progress` 0..1, or a sweeping bar while negative (unknown total).
pub fn progress(ui: &mut Ui, progress: f32) {
    let p = palette();
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 6.0), Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, 3.0, mix(p.foreground, p.background, 0.15));
    if progress >= 0.0 {
        let mut done = rect;
        done.set_width(rect.width() * progress.clamp(0.0, 1.0));
        painter.rect_filled(done, 3.0, p.accent_background);
    } else {
        let t = ui.input(|i| i.time) as f32;
        let span = rect.width() * 0.3;
        let x = rect.left() + ((t * 0.8).fract() * (rect.width() + span)) - span;
        let seg = egui::Rect::from_min_max(
            egui::pos2(x.max(rect.left()), rect.top()),
            egui::pos2((x + span).min(rect.right()), rect.bottom()),
        );
        if seg.width() > 0.0 {
            painter.rect_filled(seg, 3.0, p.accent_background);
        }
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_millis(33));
    }
}

/// A framed area (`border-width: 1px; border-color: Palette.border`) filling `size`.
pub fn framed<T>(
    ui: &mut Ui,
    size: Vec2,
    fill: Option<Color32>,
    content: impl FnOnce(&mut Ui) -> T,
) -> T {
    let p = palette();
    let (rect, _) = ui.allocate_exact_size(size, Sense::hover());
    if let Some(fill) = fill {
        ui.painter().rect_filled(rect, 0.0, fill);
    }
    ui.painter().rect_stroke(
        rect,
        0.0,
        egui::Stroke::new(1.0, p.border),
        egui::StrokeKind::Inside,
    );
    let mut child = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(rect.shrink(1.0))
            .layout(Layout::top_down(Align::Min)),
    );
    child.set_clip_rect(rect.shrink(1.0).intersect(ui.clip_rect()));
    content(&mut child)
}

/// What a table did this frame.
#[derive(Default)]
pub struct TableEvents {
    pub clicked: Option<usize>,
    pub double_clicked: Option<usize>,
    /// A header click: the column and the order it asks for.
    pub sort: Option<(usize, bool)>,
}

/// A table column: its title, its least width, and whether its cells align right.
pub struct Col {
    pub title: String,
    pub min: f32,
    pub right: bool,
}

impl Col {
    pub fn new(title: impl Into<String>, min: f32) -> Self {
        Self {
            title: title.into(),
            min,
            right: false,
        }
    }
    pub fn right(mut self) -> Self {
        self.right = true;
        self
    }
}

/// Slint's `StandardTableView` over rows of texts: the header (a click sorts when `sort` holds the columns'
/// orders, Slint's: ascending unless already ascending), the striped rows, the current one selected.
pub fn std_table(
    ui: &mut Ui,
    id: &str,
    cols: &[Col],
    rows: &[Vec<String>],
    current: Option<i32>,
    sort: Option<&[i32]>,
) -> TableEvents {
    let mut ev = TableEvents::default();
    let p = palette();
    let row_h = ui.spacing().interact_size.y + 4.0;
    let spacing = ui.spacing().item_spacing.x;
    ui.spacing_mut().item_spacing.x = 0.0;
    let mut builder = egui_extras::TableBuilder::new(&mut *ui)
        .id_salt(id)
        .striped(true)
        .sense(Sense::click())
        .auto_shrink([false, false])
        .cell_layout(Layout::left_to_right(Align::Center));
    for (i, c) in cols.iter().enumerate() {
        builder = builder.column(if i + 1 == cols.len() {
            egui_extras::Column::remainder().at_least(c.min).clip(true)
        } else {
            egui_extras::Column::exact(c.min).clip(true)
        });
    }
    builder
        .header(row_h + 2.0, |mut header| {
            for (i, c) in cols.iter().enumerate() {
                header.col(|ui| {
                    let order = sort.and_then(|s| s.get(i)).copied().unwrap_or(0);
                    let rect = ui.max_rect();
                    let sorted = match order {
                        1 => Some(true),
                        -1 => Some(false),
                        _ => None,
                    };
                    let align = if c.right { Align::Max } else { Align::Min };
                    if header_cell(ui, rect, &c.title, sorted, align) && sort.is_some() {
                        ev.sort = Some((i, order != 1));
                    }
                });
            }
        })
        .body(|body| {
            body.rows(row_h, rows.len(), |mut row| {
                let i = row.index();
                let selected = current == Some(i as i32);
                row.set_selected(selected);
                for (c, col) in cols.iter().enumerate() {
                    row.col(|ui| {
                        let text = rows[i].get(c).map(String::as_str).unwrap_or("");
                        let color = if selected {
                            p.selection_foreground
                        } else {
                            p.foreground
                        };
                        let rich = RichText::new(text).color(color);
                        let rect = ui.max_rect().shrink2(vec2(4.0, 0.0));
                        let align = if col.right { Align::Max } else { Align::Min };
                        text_in(ui, rect, text, rich, align);
                    });
                }
                let r = row.response();
                if r.double_clicked() {
                    ev.double_clicked = Some(i);
                } else if r.clicked() {
                    ev.clicked = Some(i);
                }
            });
        });
    ui.spacing_mut().item_spacing.x = spacing;
    ev
}

/// The texts of `StandardListViewItem` rows.
pub fn item_rows(
    model: &crate::ui::core::ModelRc<
        crate::ui::core::ModelRc<crate::ui::core::StandardListViewItem>,
    >,
) -> Vec<Vec<String>> {
    model
        .rows()
        .iter()
        .map(|r| r.rows().iter().map(|c| c.text.clone()).collect())
        .collect()
}

/// Whether the overlay `id` shows this frame for the first time since it was last hidden (Slint created its
/// component anew then, resetting the state it kept).
pub fn opened_now(ctx: &egui::Context, id: &str) -> bool {
    let key = egui::Id::unique(("tools-opened", id));
    let now = ctx.cumulative_pass_nr();
    let last = ctx.data_mut(|d| {
        let last = d.get_temp::<u64>(key);
        d.insert_temp(key, now);
        last
    });
    last.is_none_or(|l| l + 1 < now)
}

/// View state kept between frames (Slint's private properties), reset with `opened_now`.
pub fn state<T: Clone + Default + Send + Sync + 'static>(ctx: &egui::Context, id: &str) -> T {
    ctx.data(|d| d.get_temp::<T>(egui::Id::unique(("tools-state", id))))
        .unwrap_or_default()
}

pub fn set_state<T: Clone + Send + Sync + 'static>(ctx: &egui::Context, id: &str, value: T) {
    ctx.data_mut(|d| d.insert_temp(egui::Id::unique(("tools-state", id)), value));
}

/// A one-line label taking `width`, left-aligned and elided.
pub fn elided(ui: &mut Ui, width: f32, text: impl Into<RichText>) {
    let h = ui.spacing().interact_size.y;
    ui.allocate_ui_with_layout(
        vec2(width.max(0.0), h),
        Layout::left_to_right(Align::Center),
        |ui| {
            ui.set_min_width(width.max(0.0));
            ui.add(egui::Label::new(text.into()).truncate());
        },
    );
}
