//! The profiles table's columns (`ProfilesTableModel`'s order) and which of them a group shows
//! (`Group::visible_columns`, one bit per column; Exit IP and Speed start hidden and show once a test
//! fills them, `MainWindow::testPanelSeeded`).

use throne_model::group_order::{
    COL_ADDRESS, COL_EXIT_IP, COL_LATENCY, COL_NAME, COL_SPEED, COL_TRAFFIC, COL_TYPE,
};

/// `Group::visible_columns`' default: Type, Address, Name, Latency and Traffic.
pub const DEFAULT_VISIBLE: i64 = 0x4F;

pub const COUNT: usize = 7;

/// `ProfilesTableModel::headerData`.
pub const TITLES: [&str; COUNT] = [
    "Type", "Address", "Name", "Latency", "Exit IP", "Speed", "Traffic",
];

/// The narrowest each column starts.
pub const MIN_WIDTHS: [f32; COUNT] = [90.0, 190.0, 240.0, 90.0, 130.0, 120.0, 100.0];

/// The shown columns in order; a group that shows none gets the default ones.
pub fn shown(visible: i64) -> Vec<usize> {
    let pick = |bits: i64| (0..COUNT).filter(move |c| bits & (1 << c) != 0);
    let columns: Vec<usize> = pick(visible).collect();
    if columns.is_empty() {
        pick(DEFAULT_VISIBLE).collect()
    } else {
        columns
    }
}

/// The column a test fills (`testPanelSeeded`).
pub fn of_test(kind: crate::data_view::TestKind) -> usize {
    use crate::data_view::TestKind;
    match kind {
        TestKind::Url => COL_LATENCY,
        TestKind::Ip | TestKind::Service => COL_EXIT_IP,
        TestKind::Speed => COL_SPEED,
    }
}

/// The group's bits with `column` shown, or `None` when it already shows.
pub fn reveal(visible: i64, column: usize) -> Option<i64> {
    (visible & (1 << column) == 0).then_some(visible | (1 << column))
}

/// The Exit IP column wide enough for its flag, address and service strip (`ResizeToContents`).
pub fn exit_ip_width(text_chars: usize, icons: usize) -> f32 {
    let strip = if icons > 0 {
        6.0 + icons as f32 * 20.0 - 4.0
    } else {
        0.0
    };
    (24.0 + text_chars as f32 * 7.5 + strip).clamp(MIN_WIDTHS[COL_EXIT_IP], 480.0)
}

const _: () = assert!(
    COL_TYPE == 0
        && COL_ADDRESS == 1
        && COL_NAME == 2
        && COL_LATENCY == 3
        && COL_EXIT_IP == 4
        && COL_SPEED == 5
        && COL_TRAFFIC == 6
);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data_view::TestKind;

    #[test]
    fn shown_columns() {
        assert_eq!(shown(DEFAULT_VISIBLE), [0, 1, 2, 3, 6]);
        assert_eq!(shown(127), [0, 1, 2, 3, 4, 5, 6]);
        assert_eq!(shown(0), [0, 1, 2, 3, 6]);
        assert_eq!(shown(1 << 4 | 1 << 2), [2, 4]);
    }

    #[test]
    fn tests_reveal_their_column() {
        assert_eq!(reveal(DEFAULT_VISIBLE, of_test(TestKind::Ip)), Some(0x5F));
        assert_eq!(reveal(0x5F, of_test(TestKind::Service)), None);
        assert_eq!(
            reveal(DEFAULT_VISIBLE, of_test(TestKind::Speed)),
            Some(0x6F)
        );
        assert_eq!(reveal(DEFAULT_VISIBLE, of_test(TestKind::Url)), None);
    }

    #[test]
    fn exit_ip_widths() {
        assert_eq!(exit_ip_width(0, 0), 130.0);
        assert_eq!(exit_ip_width(16, 0), 144.0);
        assert_eq!(exit_ip_width(16, 3), 144.0 + 62.0);
        assert_eq!(exit_ip_width(40, 30), 480.0);
    }
}
