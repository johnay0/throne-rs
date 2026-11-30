//! Slint's `StandardTableView` over rows of texts, and its header cells.

use egui::accesskit::Role;
use egui::{Align, Layout, RichText, Sense, Ui, vec2};

use super::text::paint_rich_elided;
use crate::ui::views::widgets::{bold, palette};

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
    super::a11y::column_header(&r, text, sorted);
    ui.painter().rect_filled(rect, 0.0, p.alternate_background);
    let label = match sorted {
        Some(true) => format!("{text} ▲"),
        Some(false) => format!("{text} ▼"),
        None => text.to_owned(),
    };
    let inner = rect.shrink2(vec2(6.0, 0.0));
    paint_rich_elided(
        ui,
        inner,
        RichText::new(label).strong().family(bold()),
        align,
    );
    r.clicked()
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
/// orders, Slint's: ascending unless already ascending), the striped rows, the current one selected. `name` names
/// the table for screen readers; a row is named by its cells (its node is its first cell's, egui_extras's).
pub fn std_table(
    ui: &mut Ui,
    id: &str,
    name: &str,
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
        .body(|mut body| {
            super::a11y::list(body.ui_mut(), Role::Table, name);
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
                        paint_rich_elided(ui, rect, rich, align);
                    });
                }
                let r = row.response();
                let mut item = super::a11y::Item::row(&rows[i]);
                if current.is_some() {
                    item = item.selected(selected);
                }
                item.apply(&r);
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
