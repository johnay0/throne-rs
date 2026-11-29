//! The profiles table's columns (`ProfilesTableModel`'s order), which of them a group shows
//! (`Group::visible_columns`, one bit per column; Exit IP and Speed start hidden and show once a test
//! fills them, `MainWindow::testPanelSeeded`), the widths a group keeps (`Group::column_width`), the
//! header's context menu and the coloured Latency and Speed cells.

use throne_model::group_order::{
    COL_ADDRESS, COL_EXIT_IP, COL_LATENCY, COL_NAME, COL_SPEED, COL_TRAFFIC, COL_TYPE,
    TEST_BY_DL_SPEED, TEST_BY_UL_SPEED, TRAFFIC_BY_DL, TRAFFIC_BY_TOTAL, TRAFFIC_BY_UL,
    TYPE_BY_SECURITY, TYPE_BY_TYPE,
};

/// `Group::visible_columns`' default: Type, Address, Name, Latency and Traffic.
pub const DEFAULT_VISIBLE: i64 = 0x4F;

pub const COUNT: usize = 7;

/// `ProfilesTableModel::headerData`.
pub const TITLES: [&str; COUNT] = [
    "Type", "Address", "Name", "Latency", "Exit IP", "Speed", "Traffic",
];

/// The narrowest each column starts.
pub const MIN_WIDTHS: [f32; COUNT] = [90.0, 120.0, 140.0, 90.0, 130.0, 120.0, 100.0];

/// How the fitted widths share the room left (`QHeaderView::Stretch` for Address and Name, the others
/// sized to their contents).
pub fn stretch(column: usize) -> f32 {
    if column == COL_ADDRESS || column == COL_NAME {
        1.0
    } else {
        0.0
    }
}

/// The shown columns in order; every one can be turned off, the header staying to bring them back.
pub fn shown(visible: i64) -> Vec<usize> {
    (0..COUNT).filter(|c| visible & (1 << c) != 0).collect()
}

/// The header menu's "Show:" item for `column` toggled.
pub fn toggle(visible: i64, column: usize) -> i64 {
    visible ^ (1 << column)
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

/// A column wide enough for its longest text (`ResizeToContents`), at least its narrowest width.
pub fn content_width(column: usize, text_chars: usize) -> f32 {
    (24.0 + text_chars as f32 * 8.0).clamp(MIN_WIDTHS[column], 480.0)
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

/// `Group::column_width` as stored (`column_width_json`); five widths from before Exit IP and Speed were
/// split from the test column take their new places, and a list of another length is dropped
/// (`refresh_proxy_list_column_size` clears it).
pub fn parse_widths(json: &str) -> Vec<i64> {
    let widths: Vec<i64> = serde_json::from_str::<Vec<serde_json::Value>>(json)
        .unwrap_or_default()
        .iter()
        .map(|v| v.as_i64().unwrap_or(0))
        .collect();
    match widths.len() {
        5 => vec![widths[0], widths[1], widths[2], 0, 0, 0, widths[4]],
        COUNT => widths,
        _ => Vec::new(),
    }
}

/// `sectionResized`: every column's width once the user sizes one; a hidden column keeps the width it had.
/// `current` holds the shown columns' widths, in `shown` order.
pub fn resized_widths(saved: &[i64], shown: &[usize], current: &[f32]) -> Vec<i64> {
    (0..COUNT)
        .map(|c| match shown.iter().position(|s| *s == c) {
            Some(at) => current.get(at).map_or(0, |w| w.round() as i64),
            None => saved.get(c).copied().unwrap_or(0),
        })
        .collect()
}

/// The narrowest a column can be sized (`horizontalHeaderMinimumSectionSize`).
pub const MIN_SECTION: f32 = 16.0;

/// The width a shown column starts at: the kept one, or 0 to size it by its contents.
pub fn kept_width(saved: &[i64], column: usize) -> f32 {
    match saved.get(column) {
        Some(w) if *w > 0 => (*w as f32).max(MIN_SECTION),
        _ => 0.0,
    }
}

/// What the header's context menu holds for `column` (None: the header beside the columns).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderMenu {
    pub column: Option<usize>,
    /// "Sort by:" or "Include:", above `keys`; empty without keys.
    pub key_label: &'static str,
    /// The choices with their values, and whether each is checked.
    pub keys: Vec<(&'static str, i64, bool)>,
    /// "Test latency", "Test exit IP" or "Test speed", with "Clear results".
    pub test: Option<(crate::data_view::TestKind, &'static str)>,
}

/// The group state the header menu shows.
#[derive(Debug, Clone, Copy, Default)]
pub struct HeaderKeys {
    pub show_config_security: bool,
    pub type_sort_by: i64,
    pub test_sort_by: i64,
    pub traffic_sort_by: i64,
    pub show_services: bool,
}

/// The header's `customContextMenuRequested`: Type sorts by type or security (with
/// `show_config_security`), Exit IP includes the services, Speed sorts by download or upload, Traffic by
/// total, downloaded or uploaded; the test columns run and clear their test.
pub fn header_menu(column: Option<usize>, k: HeaderKeys) -> HeaderMenu {
    use crate::data_view::TestKind;
    let pick = |items: &[(&'static str, i64)], current: i64| {
        items
            .iter()
            .map(|(title, value)| (*title, *value, *value == current))
            .collect::<Vec<_>>()
    };
    let (key_label, keys) = match column {
        Some(COL_TYPE) if k.show_config_security => (
            "Sort by:",
            pick(
                &[("Type", TYPE_BY_TYPE), ("Security", TYPE_BY_SECURITY)],
                k.type_sort_by,
            ),
        ),
        Some(COL_EXIT_IP) => ("Include:", vec![("Services", 1, k.show_services)]),
        Some(COL_SPEED) => (
            "Sort by:",
            pick(
                &[
                    ("Download speed", TEST_BY_DL_SPEED),
                    ("Upload speed", TEST_BY_UL_SPEED),
                ],
                k.test_sort_by,
            ),
        ),
        Some(COL_TRAFFIC) => (
            "Sort by:",
            pick(
                &[
                    ("Total", TRAFFIC_BY_TOTAL),
                    ("Downloaded", TRAFFIC_BY_DL),
                    ("Uploaded", TRAFFIC_BY_UL),
                ],
                k.traffic_sort_by,
            ),
        ),
        _ => ("", Vec::new()),
    };
    let test = match column {
        Some(COL_LATENCY) => Some((TestKind::Url, "Test latency")),
        Some(COL_EXIT_IP) => Some((TestKind::Ip, "Test exit IP")),
        Some(COL_SPEED) => Some((TestKind::Speed, "Test speed")),
        _ => None,
    };
    HeaderMenu {
        column,
        key_label,
        keys,
        test,
    }
}

/// `DisplayLatencyColor` as a tone of the Latency cell: 0 the text colour, 1 connected only (dark cyan),
/// 2 failed (dark grey), 3 up to 100 ms (dark green), 4 up to 300 ms (dark yellow), 5 slower (red).
pub fn latency_tone(latency: i64) -> i32 {
    match latency {
        -2 => 1,
        l if l < 0 => 2,
        0 => 0,
        l if l <= 100 => 3,
        l if l <= 300 => 4,
        _ => 5,
    }
}

/// The Speed cell's download and upload runs (`paintSpeed`: split at the upload arrow), each with whether
/// it reads N/A, which shows muted.
pub fn speed_runs(text: &str) -> [(String, bool); 2] {
    let (down, up) = match text.find('↑') {
        Some(at) => text.split_at(at),
        None => (text, ""),
    };
    let na = |run: &str| run.chars().skip(1).collect::<String>().trim() == "N/A";
    [(down.to_owned(), na(down)), (up.to_owned(), na(up))]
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
        assert!(shown(0).is_empty());
        assert_eq!(shown(1 << 4 | 1 << 2), [2, 4]);
        assert_eq!(toggle(DEFAULT_VISIBLE, COL_TRAFFIC), 0x0F);
        assert_eq!(toggle(0x0F, COL_SPEED), 0x2F);
    }

    #[test]
    fn widths() {
        assert_eq!(parse_widths(""), Vec::<i64>::new());
        assert_eq!(parse_widths("[1,2,3]"), Vec::<i64>::new());
        assert_eq!(
            parse_widths("[90,200,300,120,100]"),
            [90, 200, 300, 0, 0, 0, 100]
        );
        assert_eq!(parse_widths("[1,2,3,4,5,6,7]"), [1, 2, 3, 4, 5, 6, 7]);
        let saved = [90, 200, 300, 0, 150, 0, 100];
        // Exit IP is hidden and keeps its width; the shown ones take what they show now.
        assert_eq!(
            resized_widths(&saved, &[0, 1, 2, 3, 6], &[91.4, 250.0, 260.0, 80.0, 99.6]),
            [91, 250, 260, 80, 150, 0, 100]
        );
        assert_eq!(resized_widths(&[], &[2], &[300.0]), [0, 0, 300, 0, 0, 0, 0]);
        assert_eq!(kept_width(&saved, 0), 90.0);
        assert_eq!(kept_width(&saved, 3), 0.0);
        assert_eq!(kept_width(&[4, 0, 0, 0, 0, 0, 0], 0), MIN_SECTION);
        assert_eq!(kept_width(&[], 1), 0.0);
    }

    #[test]
    fn header_menus() {
        let k = HeaderKeys {
            test_sort_by: TEST_BY_UL_SPEED,
            traffic_sort_by: TRAFFIC_BY_DL,
            ..Default::default()
        };
        let plain = header_menu(Some(COL_TYPE), k);
        assert!(plain.keys.is_empty() && plain.test.is_none());
        let typed = header_menu(
            Some(COL_TYPE),
            HeaderKeys {
                show_config_security: true,
                type_sort_by: TYPE_BY_SECURITY,
                ..k
            },
        );
        assert_eq!(
            typed.keys,
            [
                ("Type", TYPE_BY_TYPE, false),
                ("Security", TYPE_BY_SECURITY, true)
            ]
        );
        let speed = header_menu(Some(COL_SPEED), k);
        assert_eq!(speed.key_label, "Sort by:");
        assert!(speed.keys[1].2);
        assert_eq!(speed.test, Some((TestKind::Speed, "Test speed")));
        let exit = header_menu(Some(COL_EXIT_IP), k);
        assert_eq!(exit.key_label, "Include:");
        assert_eq!(exit.keys, [("Services", 1, false)]);
        assert_eq!(exit.test.map(|t| t.0), Some(TestKind::Ip));
        assert_eq!(
            header_menu(Some(COL_TRAFFIC), k).keys[1],
            ("Downloaded", TRAFFIC_BY_DL, true)
        );
        assert_eq!(
            header_menu(Some(COL_LATENCY), k).test.map(|t| t.0),
            Some(TestKind::Url)
        );
        assert!(header_menu(None, k).keys.is_empty());
    }

    #[test]
    fn coloured_cells() {
        assert_eq!(
            [-2, -1, 0, 100, 101, 300, 301].map(latency_tone),
            [1, 2, 0, 3, 4, 4, 5]
        );
        assert_eq!(
            speed_runs("↓12.5 Mbps ↑N/A"),
            [("↓12.5 Mbps ".to_owned(), false), ("↑N/A".to_owned(), true)]
        );
        assert_eq!(
            speed_runs("↑3 Mbps"),
            [(String::new(), false), ("↑3 Mbps".to_owned(), false)]
        );
        assert_eq!(
            speed_runs("↓N/A"),
            [("↓N/A".to_owned(), true), (String::new(), false)]
        );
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
        assert_eq!(content_width(COL_SPEED, 3), 120.0);
        assert_eq!(content_width(COL_SPEED, 20), 184.0);
    }
}
