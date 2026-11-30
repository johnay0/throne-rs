//! Screen-reader semantics (AccessKit) for what the painter draws: lists, tables and tab strips, their rows,
//! items, tabs and header cells. egui gives a node only to widgets that report a `WidgetInfo`, so a row painted
//! over a bare `interact` or `allocate_exact_size` has none until these give it a role, a name (the text it
//! shows) and its state. They change nothing on screen and nothing in how the row reacts.
//!
//! A row's node is the parent of whatever a child `Ui` opened with `UiBuilder::accessibility_parent(r.id)` holds
//! (its buttons and labels); without that, those stay siblings of the row. A list's rows are children of the
//! `Ui` they were allocated in, which `list` turns into the list or table. Virtualized lists only name the rows
//! they draw.

use egui::accesskit::{Role, SortDirection, Toggled};
use egui::{Id, Rect, Response, Sense, Ui, WidgetInfo};

/// Makes `ui`'s own node the list, table, tree or tab strip (`role`) that the rows allocated in it belong to, and
/// names it.
pub fn list(ui: &Ui, role: Role, name: &str) {
    let name = name.to_owned();
    ui.ctx().accesskit_node_builder(ui.unique_id(), |n| {
        n.set_role(role);
        if !name.is_empty() {
            n.set_label(name);
        }
    });
}

/// A row, item or tab as a screen reader sees it: its role and name, and its state where the view has one.
#[derive(Clone, Debug)]
pub struct Item {
    role: Role,
    name: String,
    enabled: bool,
    selected: Option<bool>,
    checked: Option<bool>,
    expanded: Option<bool>,
    level: Option<usize>,
    description: Option<String>,
}

impl Item {
    pub fn new(role: Role, name: impl Into<String>) -> Self {
        Self {
            role,
            name: name.into(),
            enabled: true,
            selected: None,
            checked: None,
            expanded: None,
            level: None,
            description: None,
        }
    }
    /// A row of a table (`Row`), named by its cells' texts.
    pub fn row<S: AsRef<str>>(cells: impl IntoIterator<Item = S>) -> Self {
        Self::new(Role::Row, join(cells))
    }
    /// An item of a list (`ListItem`).
    pub fn list_item(name: impl Into<String>) -> Self {
        Self::new(Role::ListItem, name)
    }
    /// An option of a list to pick from (`ListBoxOption`): a picker's or a completion list's.
    pub fn option(name: impl Into<String>) -> Self {
        Self::new(Role::ListBoxOption, name)
    }
    /// Whether it is selected (the current row, or one of the rows selected); for lists with a selection.
    pub fn selected(mut self, selected: bool) -> Self {
        self.selected = Some(selected);
        self
    }
    /// The state of the check box it carries.
    pub fn checked(mut self, checked: bool) -> Self {
        self.checked = Some(checked);
        self
    }
    /// Whether its children show (a tree's or a tree table's folding row).
    pub fn expanded(mut self, expanded: bool) -> Self {
        self.expanded = Some(expanded);
        self
    }
    /// Its depth in a tree, from 1.
    pub fn level(mut self, level: usize) -> Self {
        self.level = Some(level);
        self
    }
    pub fn enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }
    /// What it says besides its name (a path, a note); skipped when empty.
    pub fn description(mut self, text: impl Into<String>) -> Self {
        let text = text.into();
        self.description = (!text.trim().is_empty()).then_some(text);
        self
    }

    /// Gives `r` this role, name and state.
    pub fn apply(self, r: &Response) {
        let (role, enabled, name) = (self.role, self.enabled, self.name.clone());
        r.widget_info(|| WidgetInfo::labeled(role, enabled, &name));
        r.ctx.accesskit_node_builder(r.id, |n| {
            if let Some(s) = self.selected {
                n.set_selected(s);
            }
            if let Some(c) = self.checked {
                n.set_toggled(if c { Toggled::True } else { Toggled::False });
            }
            if let Some(e) = self.expanded {
                n.set_expanded(e);
            }
            if let Some(l) = self.level {
                n.set_level(l);
            }
            if let Some(d) = self.description {
                n.set_description(d);
            }
        });
    }

    /// Interacts with the painted `rect` (`ui.interact`) and gives the response this role, name and state.
    pub fn interact(self, ui: &Ui, rect: Rect, id: Id, sense: Sense) -> Response {
        let r = ui.interact(rect, id, sense);
        self.apply(&r);
        r
    }
}

/// A table's column header (`ColumnHeader`), named by its title, with the order it sorts by.
pub fn column_header(r: &Response, title: &str, ascending: Option<bool>) {
    let title = title.to_owned();
    r.widget_info(|| WidgetInfo::labeled(Role::ColumnHeader, true, &title));
    if let Some(up) = ascending {
        r.ctx.accesskit_node_builder(r.id, |n| {
            n.set_sort_direction(if up {
                SortDirection::Ascending
            } else {
                SortDirection::Descending
            });
        });
    }
}

/// Cells' texts as one name: the non-empty ones, comma separated, so a screen reader pauses between them.
pub fn join<S: AsRef<str>>(cells: impl IntoIterator<Item = S>) -> String {
    let mut out = String::new();
    for c in cells {
        let c = c.as_ref().trim();
        if c.is_empty() {
            continue;
        }
        if !out.is_empty() {
            out.push_str(", ");
        }
        out.push_str(c);
    }
    out
}
