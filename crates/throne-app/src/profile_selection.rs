//! The profiles table's selection, as `QTableView` keeps it with `ExtendedSelection` and whole rows: a set of
//! selected rows, a current row and an anchor for Shift ranges. Profiles are held by id, so the selection
//! follows its rows through sorts and refreshes; rows a filter hides drop out of it, as they drop out of
//! the proxy model's selection.

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Selection {
    /// Selected profiles, in the order they were selected.
    ids: Vec<i64>,
    current: Option<i64>,
    anchor: Option<i64>,
    /// The left button went down on a row already selected, without modifiers: the release selects it
    /// alone unless a drag started (`pressedAlreadySelected`).
    press_on_selected: bool,
}

impl Selection {
    pub fn is_selected(&self, id: i64) -> bool {
        self.ids.contains(&id)
    }

    pub fn count(&self) -> usize {
        self.ids.len()
    }

    /// The selected rows of `rows` (the profile ids as displayed), top to bottom.
    pub fn rows(&self, rows: &[i64]) -> Vec<usize> {
        (0..rows.len())
            .filter(|r| self.is_selected(rows[*r]))
            .collect()
    }

    /// `get_now_selected_list`: the selected profiles, top to bottom.
    pub fn ids(&self, rows: &[i64]) -> Vec<i64> {
        self.rows(rows).into_iter().map(|r| rows[r]).collect()
    }

    pub fn current_row(&self, rows: &[i64]) -> Option<usize> {
        self.current
            .and_then(|id| rows.iter().position(|r| *r == id))
    }

    pub fn current_id(&self) -> Option<i64> {
        self.current
    }

    fn anchor_row(&self, rows: &[i64]) -> Option<usize> {
        self.anchor
            .and_then(|id| rows.iter().position(|r| *r == id))
            .or_else(|| self.current_row(rows))
    }

    /// Rows gone from the table (filtered, deleted, another group) leave the selection.
    pub fn retain(&mut self, rows: &[i64]) {
        self.ids.retain(|id| rows.contains(id));
        if self.current.is_some_and(|id| !rows.contains(&id)) {
            self.current = None;
        }
        if self.anchor.is_some_and(|id| !rows.contains(&id)) {
            self.anchor = None;
        }
    }

    /// `ClearAndSelect` of one row, which becomes current and the anchor.
    pub fn select_only(&mut self, rows: &[i64], row: usize) {
        let Some(&id) = rows.get(row) else { return };
        self.ids = vec![id];
        self.current = Some(id);
        self.anchor = Some(id);
    }

    fn select_range(&mut self, rows: &[i64], to: usize, keep: bool) {
        let from = self.anchor_row(rows).unwrap_or(to);
        let (lo, hi) = (from.min(to), from.max(to));
        if !keep {
            self.ids.clear();
        }
        for id in &rows[lo..=hi] {
            if !self.ids.contains(id) {
                self.ids.push(*id);
            }
        }
        if self.anchor.is_none() {
            self.anchor = rows.get(from).copied();
        }
        self.current = rows.get(to).copied();
    }

    fn toggle(&mut self, id: i64) {
        match self.ids.iter().position(|i| *i == id) {
            Some(at) => {
                self.ids.remove(at);
            }
            None => self.ids.push(id),
        }
    }

    /// The left button down on `row`: Shift selects from the anchor (Ctrl+Shift adds the range), Ctrl
    /// toggles the row, a plain press selects an unselected row alone and leaves a selected one for the
    /// release, so a selection can be dragged.
    pub fn press(&mut self, rows: &[i64], row: usize, ctrl: bool, shift: bool) {
        self.press_on_selected = false;
        let Some(&id) = rows.get(row) else { return };
        if shift {
            self.select_range(rows, row, ctrl);
        } else if ctrl {
            self.toggle(id);
            self.current = Some(id);
            self.anchor = Some(id);
        } else if self.is_selected(id) {
            self.press_on_selected = true;
            self.current = Some(id);
        } else {
            self.select_only(rows, row);
        }
    }

    /// The left button up on `row` without a drag in between.
    pub fn release(&mut self, rows: &[i64], row: usize) {
        if std::mem::take(&mut self.press_on_selected) {
            self.select_only(rows, row);
        }
    }

    /// A drag started: the press no longer narrows the selection.
    pub fn drag_started(&mut self) {
        self.press_on_selected = false;
    }

    /// The right button down on `row` (`showProfilesContextMenu`): an unselected row is selected alone; a
    /// selected one keeps the selection the menu acts on. With Shift or Ctrl nothing changes.
    pub fn context_press(&mut self, rows: &[i64], row: usize, modifiers: bool) {
        let Some(&id) = rows.get(row) else { return };
        if modifiers {
            return;
        }
        if self.is_selected(id) {
            self.current = Some(id);
        } else {
            self.select_only(rows, row);
        }
    }

    /// A key moved the current row to `row`: Shift selects from the anchor, Ctrl moves without selecting,
    /// a plain key selects the row alone.
    pub fn navigate(&mut self, rows: &[i64], row: usize, ctrl: bool, shift: bool) {
        let Some(&id) = rows.get(row) else { return };
        if shift {
            self.select_range(rows, row, ctrl);
        } else if ctrl {
            self.current = Some(id);
        } else {
            self.select_only(rows, row);
        }
    }

    /// Ctrl+Space: the current row in or out of the selection.
    pub fn toggle_current(&mut self) {
        if let Some(id) = self.current {
            self.toggle(id);
            self.anchor = Some(id);
        }
    }

    /// `selectAll`; the current row stays.
    pub fn select_all(&mut self, rows: &[i64]) {
        self.ids = rows.to_vec();
        if self.current.is_none() {
            self.current = rows.first().copied();
        }
        if self.anchor.is_none() {
            self.anchor = self.current;
        }
    }

    /// A click below the last row (`Clear`).
    pub fn clear_selection(&mut self) {
        self.ids.clear();
        self.press_on_selected = false;
    }

    /// Escape (`clearSelection`, `clearCurrentIndex`).
    pub fn clear(&mut self) {
        *self = Self::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROWS: [i64; 6] = [10, 11, 12, 13, 14, 15];

    #[test]
    fn plain_clicks_select_one_row() {
        let mut s = Selection::default();
        s.press(&ROWS, 2, false, false);
        s.release(&ROWS, 2);
        assert_eq!(s.ids(&ROWS), [12]);
        s.press(&ROWS, 4, false, false);
        assert_eq!(s.ids(&ROWS), [14]);
        assert_eq!(s.current_row(&ROWS), Some(4));
    }

    #[test]
    fn ctrl_and_shift() {
        let mut s = Selection::default();
        s.press(&ROWS, 1, false, false);
        s.press(&ROWS, 4, false, true);
        assert_eq!(s.ids(&ROWS), [11, 12, 13, 14]);
        // The anchor stays: a second Shift click replaces the range.
        s.press(&ROWS, 0, false, true);
        assert_eq!(s.ids(&ROWS), [10, 11]);
        s.press(&ROWS, 5, true, false);
        assert_eq!(s.ids(&ROWS), [10, 11, 15]);
        s.press(&ROWS, 0, true, false);
        assert_eq!(s.ids(&ROWS), [11, 15]);
        // Ctrl moved the anchor to row 0; Ctrl+Shift adds the range to it.
        s.press(&ROWS, 2, true, true);
        assert_eq!(s.ids(&ROWS), [10, 11, 12, 15]);
        assert_eq!(s.current_row(&ROWS), Some(2));
    }

    #[test]
    fn a_press_on_a_selected_row_waits_for_the_release() {
        let mut s = Selection::default();
        s.press(&ROWS, 1, false, false);
        s.press(&ROWS, 3, false, true);
        s.press(&ROWS, 2, false, false);
        assert_eq!(s.ids(&ROWS), [11, 12, 13]);
        s.drag_started();
        s.release(&ROWS, 2);
        assert_eq!(s.ids(&ROWS), [11, 12, 13]);
        s.press(&ROWS, 2, false, false);
        s.release(&ROWS, 2);
        assert_eq!(s.ids(&ROWS), [12]);
    }

    #[test]
    fn context_menu_keeps_or_replaces() {
        let mut s = Selection::default();
        s.press(&ROWS, 1, false, false);
        s.press(&ROWS, 3, true, false);
        s.context_press(&ROWS, 3, false);
        assert_eq!(s.ids(&ROWS), [11, 13]);
        s.context_press(&ROWS, 4, true);
        assert_eq!(s.ids(&ROWS), [11, 13]);
        s.context_press(&ROWS, 4, false);
        assert_eq!(s.ids(&ROWS), [14]);
    }

    #[test]
    fn keys() {
        let mut s = Selection::default();
        s.navigate(&ROWS, 2, false, false);
        s.navigate(&ROWS, 4, false, true);
        assert_eq!(s.ids(&ROWS), [12, 13, 14]);
        s.navigate(&ROWS, 5, true, false);
        assert_eq!((s.ids(&ROWS).len(), s.current_row(&ROWS)), (3, Some(5)));
        s.toggle_current();
        assert_eq!(s.ids(&ROWS), [12, 13, 14, 15]);
        s.navigate(&ROWS, 0, false, false);
        assert_eq!(s.ids(&ROWS), [10]);
    }

    #[test]
    fn follows_rows_and_clears() {
        let mut s = Selection::default();
        s.select_all(&ROWS);
        assert_eq!(s.count(), 6);
        assert_eq!(s.current_row(&ROWS), Some(0));
        // Sorted: the ids keep their selection in their new rows.
        let sorted = [15, 14, 13, 12, 11, 10];
        assert_eq!(s.current_row(&sorted), Some(5));
        // Filtered: hidden rows leave the selection.
        s.retain(&[11, 12]);
        assert_eq!(s.ids(&ROWS), [11, 12]);
        assert_eq!(s.current_row(&ROWS), None);
        s.clear_selection();
        assert_eq!(s.count(), 0);
        s.press(&ROWS, 3, false, false);
        s.clear();
        assert_eq!((s.count(), s.current_id()), (0, None));
    }
}
