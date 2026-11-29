//! The Connections tab's model (`ConnectionsTreeModel`, `ConnectionsTreeFilterProxyModel`, the lister's sort
//! and `mainwindow_connections.cpp`'s pure parts): connections grouped by process, alike sockets folded into one
//! row, the sort kept as `connection_sort` / `connection_sort_asc`, the per-column filters, the column widths
//! kept by name (`connection_column_widths`), the tool tips, the "Matched: rule → outbound" line and the
//! targets "Modify rules" offers. Nothing here touches the window; `controller::connections_pane` shows it.

use std::collections::HashMap;

use throne_engine::connections::Connection;
use unicode_segmentation::UnicodeSegmentation;

use crate::data_view::readable_size;
use crate::i18n::tr;

/// `Stats::ConnectionSort`, whose numbers are stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sort {
    Default = 0,
    ByDownload = 1,
    ByUpload = 2,
    ByProcess = 3,
    ByTraffic = 4,
    ByOutbound = 5,
    ByProtocol = 6,
    ByDownloadSpeed = 7,
    ByUploadSpeed = 8,
    BySpeed = 9,
    BySource = 10,
}

impl Sort {
    pub fn from_i64(v: i64) -> Option<Sort> {
        use Sort::*;
        Some(match v {
            0 => Default,
            1 => ByDownload,
            2 => ByUpload,
            3 => ByProcess,
            4 => ByTraffic,
            5 => ByOutbound,
            6 => ByProtocol,
            7 => ByDownloadSpeed,
            8 => ByUploadSpeed,
            9 => BySpeed,
            10 => BySource,
            _ => return None,
        })
    }

    /// `ColumnForSort`.
    pub fn column(self) -> Option<usize> {
        use Sort::*;
        match self {
            ByProcess => Some(COL_TARGET),
            BySource => Some(COL_SOURCE),
            ByProtocol => Some(COL_PROTOCOL),
            ByOutbound => Some(COL_OUTBOUND),
            ByTraffic | ByDownload | ByUpload => Some(COL_TRAFFIC),
            BySpeed | ByDownloadSpeed | ByUploadSpeed => Some(COL_SPEED),
            Default => None,
        }
    }

    /// The sort a header click starts (`sectionClicked`).
    pub fn for_column(column: usize) -> Option<Sort> {
        Some(match column {
            COL_TARGET => Sort::ByProcess,
            COL_SOURCE => Sort::BySource,
            COL_PROTOCOL => Sort::ByProtocol,
            COL_OUTBOUND => Sort::ByOutbound,
            COL_TRAFFIC => Sort::ByTraffic,
            COL_SPEED => Sort::BySpeed,
            _ => return None,
        })
    }
}

pub const COL_TARGET: usize = 0;
pub const COL_SOURCE: usize = 1;
pub const COL_PROTOCOL: usize = 2;
pub const COL_OUTBOUND: usize = 3;
pub const COL_TRAFFIC: usize = 4;
pub const COL_SPEED: usize = 5;
pub const COLUMN_COUNT: usize = 6;

/// `SortIsDescending`: unflipped sorts put the biggest number first but text A→Z.
pub fn sort_is_descending(sort: Sort, ascending: bool) -> bool {
    match sort {
        Sort::Default => false,
        Sort::ByProcess | Sort::ByOutbound | Sort::ByProtocol | Sort::BySource => ascending,
        _ => !ascending,
    }
}

/// The lister's sort and direction (`setSort`, `restoreSort`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SortState {
    pub sort: Sort,
    pub asc: bool,
}

impl Default for SortState {
    fn default() -> Self {
        SortState {
            sort: Sort::Default,
            asc: false,
        }
    }
}

impl SortState {
    /// `setSort`: the same sort again flips its direction.
    pub fn set(&mut self, sort: Sort) {
        if self.sort == sort {
            self.asc = !self.asc;
        } else {
            self.sort = sort;
            self.asc = false;
        }
    }

    /// `sectionClicked`: a third click on the same header falls back to the default order.
    pub fn header_clicked(&mut self, column: usize) -> bool {
        let Some(mut sort) = Sort::for_column(column) else {
            return false;
        };
        if self.sort == sort && self.asc {
            sort = Sort::Default;
        }
        self.set(sort);
        true
    }

    /// `restoreConnectionSort`: the stored pair, the Source sort dropped while its column is hidden.
    pub fn restore(stored: Option<i64>, asc: bool, source_shown: bool) -> SortState {
        let Some(sort) = stored.and_then(Sort::from_i64) else {
            return SortState::default();
        };
        if sort == Sort::BySource && !source_shown {
            return SortState {
                sort: Sort::Default,
                asc,
            };
        }
        SortState { sort, asc }
    }

    /// The header's arrow: the column and whether it points down.
    pub fn indicator(&self) -> (Option<usize>, bool) {
        (self.sort.column(), sort_is_descending(self.sort, self.asc))
    }
}

/// A connection as the tree shows it (`ConnectionMetadata` with its `sourceDisplay`).
#[derive(Debug, Clone)]
pub struct Meta {
    pub c: Connection,
    pub source_display: String,
}

/// `EndpointHost`.
pub fn endpoint_host(endpoint: &str) -> &str {
    if let Some(rest) = endpoint.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(rest);
    }
    endpoint.rsplit_once(':').map_or(endpoint, |(h, _)| h)
}

/// `DisplayDest`.
pub fn display_dest(dest: &str, domain: &str) -> String {
    if domain.is_empty() || dest.split(':').next() == Some(domain) {
        dest.to_owned()
    } else {
        format!("{dest} ({domain})")
    }
}

/// `ShortDisplayName`: at most `max` graphemes, the last one an ellipsis.
pub fn short_display_name(name: &str, max: usize) -> String {
    if name.encode_utf16().count() <= max {
        return name.to_owned();
    }
    let graphemes: Vec<&str> = name.graphemes(true).collect();
    if graphemes.len() <= max || max == 0 {
        return name.to_owned();
    }
    let kept: String = graphemes[..max - 1].concat();
    format!("{}…", kept.trim())
}

/// `ConnectionsTreeModel::displayProcessName`.
pub fn display_process_name(process: &str) -> String {
    if process.is_empty() {
        tr("System")
    } else {
        process.to_owned()
    }
}

/// The lister's ordering (`sortLargestFirst`, `sortSmallestFirst`): total, with the id breaking ties.
pub fn sort_rows(rows: &mut [Meta], sort: SortState) {
    fn by<K: PartialOrd>(
        rows: &mut [Meta],
        asc: bool,
        largest_first: bool,
        key: impl Fn(&Meta) -> K,
    ) {
        rows.sort_by(|a, b| {
            let (ka, kb) = (key(a), key(b));
            if ka == kb {
                return if asc {
                    b.c.id.cmp(&a.c.id)
                } else {
                    a.c.id.cmp(&b.c.id)
                };
            }
            let less = if largest_first == asc {
                ka < kb
            } else {
                ka > kb
            };
            if less {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Greater
            }
        });
    }
    let asc = sort.asc;
    match sort.sort {
        // Oldest first; `asc` is ignored.
        Sort::Default => by(rows, false, false, |m| m.c.created_at_ms),
        Sort::ByDownload => by(rows, asc, true, |m| m.c.download),
        Sort::ByUpload => by(rows, asc, true, |m| m.c.upload),
        Sort::ByTraffic => by(rows, asc, true, |m| m.c.upload + m.c.download),
        Sort::ByDownloadSpeed => by(rows, asc, true, |m| m.c.download_speed),
        Sort::ByUploadSpeed => by(rows, asc, true, |m| m.c.upload_speed),
        Sort::BySpeed => by(rows, asc, true, |m| m.c.upload_speed + m.c.download_speed),
        Sort::ByProcess => by(rows, asc, false, |m| m.c.process.clone()),
        Sort::ByOutbound => by(rows, asc, false, |m| m.c.outbound_name.clone()),
        Sort::ByProtocol => by(rows, asc, false, |m| m.c.protocol.clone()),
        Sort::BySource => by(rows, asc, false, |m| m.source_display.clone()),
    }
}

/// `ConnectionLeafItem`: alike sockets of one process.
#[derive(Debug, Clone)]
pub struct Leaf {
    /// The first socket; the rest share every field of `key`.
    pub meta: Meta,
    pub key: String,
    pub dest_text: String,
    pub protocol_text: String,
    pub outbound_text: String,
    pub count: usize,
    pub ids: Vec<String>,
    pub upload: i64,
    pub download: i64,
    pub upload_speed: i64,
    pub download_speed: i64,
}

/// `ProcessGroupItem`.
#[derive(Debug, Clone, Default)]
pub struct Group {
    /// Empty when the core could not tell the process.
    pub process: String,
    pub process_path: String,
    pub children: Vec<Leaf>,
    pub upload: i64,
    pub download: i64,
    pub upload_speed: i64,
    pub download_speed: i64,
    pub connections: usize,
    pub common_outbound: String,
    pub common_outbound_text: String,
    pub same_outbound: bool,
    pub common_source: String,
    pub same_source: bool,
}

impl Group {
    pub fn ids(&self) -> Vec<String> {
        self.children.iter().flat_map(|l| l.ids.clone()).collect()
    }
}

const OUTBOUND_NAME_GRAPHEMES: usize = 40;

/// `setConnections`: rows in the lister's order grouped by process, then the traffic, speed and process
/// sorts applied to groups and to the rows inside them.
pub fn build_tree(rows: &[Meta], sort: SortState) -> Vec<Group> {
    let mut groups: Vec<Group> = Vec::new();
    let mut group_at: HashMap<String, usize> = HashMap::new();
    let mut leaf_at: HashMap<String, (usize, usize)> = HashMap::new();
    for m in rows {
        let c = &m.c;
        let process = c.process.trim().to_owned();
        let g = *group_at.entry(process.clone()).or_insert_with(|| {
            groups.push(Group {
                process: process.clone(),
                common_outbound: c.outbound_name.clone(),
                common_outbound_text: short_display_name(&c.outbound_name, OUTBOUND_NAME_GRAPHEMES),
                common_source: m.source_display.clone(),
                same_outbound: true,
                same_source: true,
                ..Group::default()
            });
            groups.len() - 1
        });
        let group = &mut groups[g];
        if group.process_path.is_empty() {
            group.process_path = c.process_path.clone();
        }
        group.same_outbound &= group.common_outbound == c.outbound_name;
        group.same_source &= group.common_source == m.source_display;
        group.connections += 1;
        group.upload += c.upload;
        group.download += c.download;
        group.upload_speed += c.upload_speed;
        group.download_speed += c.download_speed;

        let dest = display_dest(&c.destination, &c.domain);
        let protocol = if c.protocol.is_empty() {
            c.network.clone()
        } else {
            format!("{} ({})", c.network, c.protocol)
        };
        let key = [
            dest.as_str(),
            &protocol,
            &c.outbound_tag,
            &m.source_display,
            &c.rule,
            &c.rule_item,
        ]
        .join("\t");
        let l = *leaf_at
            .entry(format!("{process}\n{key}"))
            .or_insert_with(|| {
                group.children.push(Leaf {
                    meta: m.clone(),
                    key: key.clone(),
                    dest_text: dest.clone(),
                    protocol_text: protocol.clone(),
                    outbound_text: short_display_name(&c.outbound_name, OUTBOUND_NAME_GRAPHEMES),
                    count: 0,
                    ids: Vec::new(),
                    upload: 0,
                    download: 0,
                    upload_speed: 0,
                    download_speed: 0,
                });
                (g, group.children.len() - 1)
            });
        let leaf = &mut groups[l.0].children[l.1];
        leaf.count += 1;
        if !c.id.is_empty() {
            leaf.ids.push(c.id.clone());
        }
        leaf.upload += c.upload;
        leaf.download += c.download;
        leaf.upload_speed += c.upload_speed;
        leaf.download_speed += c.download_speed;
    }

    // Rows arrive in the lister's order, which already implements Default, Source, Protocol and Outbound.
    let descending = sort_is_descending(sort.sort, sort.asc);
    fn tree<K: PartialOrd>(
        groups: &mut [Group],
        descending: bool,
        gk: impl Fn(&Group) -> K,
        lk: impl Fn(&Leaf) -> K,
    ) {
        let order = |a: K, b: K| {
            let less = if descending { b < a } else { a < b };
            let greater = if descending { a < b } else { b < a };
            if less {
                std::cmp::Ordering::Less
            } else if greater {
                std::cmp::Ordering::Greater
            } else {
                std::cmp::Ordering::Equal
            }
        };
        groups.sort_by(|a, b| order(gk(a), gk(b)));
        for g in groups.iter_mut() {
            g.children.sort_by(|a, b| order(lk(a), lk(b)));
        }
    }
    match sort.sort {
        Sort::ByTraffic => tree(
            &mut groups,
            descending,
            |g| g.upload + g.download,
            |l| l.upload + l.download,
        ),
        Sort::ByDownload => tree(&mut groups, descending, |g| g.download, |l| l.download),
        Sort::ByUpload => tree(&mut groups, descending, |g| g.upload, |l| l.upload),
        Sort::BySpeed => tree(
            &mut groups,
            descending,
            |g| g.upload_speed + g.download_speed,
            |l| l.upload_speed + l.download_speed,
        ),
        Sort::ByDownloadSpeed => tree(
            &mut groups,
            descending,
            |g| g.download_speed,
            |l| l.download_speed,
        ),
        Sort::ByUploadSpeed => tree(
            &mut groups,
            descending,
            |g| g.upload_speed,
            |l| l.upload_speed,
        ),
        Sort::ByProcess => tree(
            &mut groups,
            descending,
            |g| g.process.clone(),
            |l| l.dest_text.clone(),
        ),
        _ => {}
    }
    groups
}

/// The filter fields (`ConnectionsFilterHeader::Filters`); a hidden column's is empty.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Filters {
    pub target: String,
    pub source: String,
    pub protocol: String,
    pub outbound: String,
}

impl Filters {
    pub fn active(&self) -> bool {
        !self.target.is_empty()
            || !self.source.is_empty()
            || !self.protocol.is_empty()
            || !self.outbound.is_empty()
    }

    pub fn set(&mut self, column: usize, text: &str) {
        match column {
            COL_TARGET => self.target = text.to_owned(),
            COL_SOURCE => self.source = text.to_owned(),
            COL_PROTOCOL => self.protocol = text.to_owned(),
            COL_OUTBOUND => self.outbound = text.to_owned(),
            _ => {}
        }
    }
}

fn contains_ci(hay: &str, needle: &str) -> bool {
    hay.to_lowercase().contains(&needle.to_lowercase())
}

/// `leafMatches`.
pub fn leaf_matches(group: &Group, leaf: &Leaf, f: &Filters) -> bool {
    if !f.source.is_empty() && !contains_ci(&leaf.meta.source_display, &f.source) {
        return false;
    }
    if !f.protocol.is_empty() && !contains_ci(&leaf.protocol_text, &f.protocol) {
        return false;
    }
    if !f.outbound.is_empty()
        && !contains_ci(&leaf.meta.c.outbound_name, &f.outbound)
        && !contains_ci(&leaf.meta.c.outbound_tag, &f.outbound)
    {
        return false;
    }
    f.target.is_empty()
        || contains_ci(&leaf.dest_text, &f.target)
        || contains_ci(&display_process_name(&group.process), &f.target)
}

/// One row of the tree as listed: a process, or a connection under an expanded one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RowRef {
    Process(usize),
    Leaf(usize, usize),
}

/// The filter proxy and the expansion: the rows shown, top to bottom. A process shows while any of its rows
/// matches, and lists only the matching ones.
pub fn visible_rows(groups: &[Group], f: &Filters, expanded: impl Fn(&str) -> bool) -> Vec<RowRef> {
    let mut out = Vec::new();
    for (g, group) in groups.iter().enumerate() {
        let leaves: Vec<usize> = (0..group.children.len())
            .filter(|&l| !f.active() || leaf_matches(group, &group.children[l], f))
            .collect();
        if leaves.is_empty() && f.active() {
            continue;
        }
        out.push(RowRef::Process(g));
        if expanded(&group.process) {
            out.extend(leaves.into_iter().map(|l| RowRef::Leaf(g, l)));
        }
    }
    out
}

/// `listedConnectionIds`: every connection the filter lets through, expanded or not.
pub fn listed_ids(groups: &[Group], f: &Filters) -> Vec<String> {
    let mut ids = Vec::new();
    for group in groups {
        for leaf in &group.children {
            if !f.active() || leaf_matches(group, leaf, f) {
                ids.extend(leaf.ids.iter().cloned());
            }
        }
    }
    ids
}

fn traffic(up: i64, down: i64) -> String {
    format!("{}↑ {}↓", readable_size(up), readable_size(down))
}

fn speed(up: i64, down: i64) -> String {
    format!("{}/s↑ {}/s↓", readable_size(up), readable_size(down))
}

/// A process row's cells (`Qt::DisplayRole`).
pub fn group_cells(g: &Group) -> [String; COLUMN_COUNT] {
    [
        format!("{} ({})", display_process_name(&g.process), g.connections),
        if g.same_source {
            g.common_source.clone()
        } else {
            "-".into()
        },
        "-".into(),
        if g.same_outbound {
            g.common_outbound_text.clone()
        } else {
            "-".into()
        },
        traffic(g.upload, g.download),
        speed(g.upload_speed, g.download_speed),
    ]
}

/// A connection row's cells.
pub fn leaf_cells(l: &Leaf) -> [String; COLUMN_COUNT] {
    [
        if l.count > 1 {
            format!("{} ({})", l.dest_text, l.count)
        } else {
            l.dest_text.clone()
        },
        l.meta.source_display.clone(),
        l.protocol_text.clone(),
        l.outbound_text.clone(),
        traffic(l.upload, l.download),
        speed(l.upload_speed, l.download_speed),
    ]
}

fn outbound_tip(name: &str, tag: &str) -> String {
    if name == tag {
        name.to_owned()
    } else {
        format!("{name} ({tag})")
    }
}

/// A process row's tool tips: the Process / Destination cell's and the Outbound cell's.
pub fn group_tips(g: &Group) -> (String, String) {
    let target =
        tr("Process: %1\nActive connections: %2\nTotal traffic: %3↑ %4↓\nTotal speed: %5/s↑ %6/s↓");
    let target = fill(
        &target,
        &[
            &display_process_name(&g.process),
            &g.connections.to_string(),
            &readable_size(g.upload),
            &readable_size(g.download),
            &readable_size(g.upload_speed),
            &readable_size(g.download_speed),
        ],
    );
    let outbound = if g.same_outbound {
        g.common_outbound.clone()
    } else {
        String::new()
    };
    (target, outbound)
}

/// A connection row's tool tips.
pub fn leaf_tips(g: &Group, l: &Leaf) -> (String, String) {
    let c = &l.meta.c;
    let outbound = outbound_tip(&c.outbound_name, &c.outbound_tag);
    let process = display_process_name(&g.process);
    let target = if l.count > 1 {
        fill(
            &tr(
                "Destination: %1\nConnections: %2\nProcess: %3\nProtocol: %4\nOutbound: %5\nTotal traffic: %6↑ %7↓\nTotal speed: %8/s↑ %9/s↓",
            ),
            &[
                &l.dest_text,
                &l.count.to_string(),
                &process,
                &l.protocol_text,
                &outbound,
                &readable_size(l.upload),
                &readable_size(l.download),
                &readable_size(l.upload_speed),
                &readable_size(l.download_speed),
            ],
        )
    } else {
        fill(
            &tr("Destination: %1\nProcess: %2\nProtocol: %3\nOutbound: %4"),
            &[&l.dest_text, &process, &l.protocol_text, &outbound],
        )
    };
    (target, matched_rule_tip(c))
}

/// `QString::arg` for %1..%9, each filled once.
pub fn fill(template: &str, args: &[&str]) -> String {
    let mut out = String::new();
    let mut chars = template.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '%'
            && let Some(d) = chars.peek().and_then(|d| d.to_digit(10))
            && d >= 1
            && (d as usize) <= args.len()
        {
            chars.next();
            out.push_str(args[d as usize - 1]);
            continue;
        }
        out.push(c);
    }
    out
}

/// `routeTarget`: a well-known tag says where better than the profile behind it.
fn route_target(c: &Connection) -> &str {
    if matches!(c.outbound_tag.as_str(), "proxy" | "direct" | "warp-bypass")
        || c.outbound_name.is_empty()
    {
        &c.outbound_tag
    } else {
        &c.outbound_name
    }
}

/// `matchedPart`: the rule's entries that matched, else the whole rule, else sing-box's fallback.
fn matched_part(c: &Connection) -> &str {
    if !c.rule_item.is_empty() {
        &c.rule_item
    } else if c.rule.is_empty() {
        "final"
    } else {
        &c.rule
    }
}

/// `matchedRuleText`.
pub fn matched_rule_text(c: &Connection, max: usize) -> String {
    fill(
        &tr("Matched: %1 → %2"),
        &[
            &short_display_name(matched_part(c), max),
            &short_display_name(route_target(c), 15),
        ],
    )
}

/// `matchedRuleToolTip`.
pub fn matched_rule_tip(c: &Connection) -> String {
    fill(
        &tr("Matched: %1 → %2"),
        &[
            matched_part(c),
            &outbound_tip(&c.outbound_name, &c.outbound_tag),
        ],
    )
}

/// A target "Modify rules" offers: its check box label and the simple rule it stands for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteTarget {
    pub label: String,
    pub rule: String,
    pub separator_before: bool,
}

/// `DomainLevels`: tile.openstreetmap.org, openstreetmap.org, org.
pub fn domain_levels(host: &str) -> Vec<String> {
    let labels: Vec<&str> = host.split('.').filter(|l| !l.is_empty()).collect();
    (0..labels.len()).map(|i| labels[i..].join(".")).collect()
}

/// The menu's host: the domain, else the destination's address.
pub fn menu_host(c: &Connection) -> String {
    let domain = c.domain.trim();
    if domain.is_empty() {
        endpoint_host(c.destination.trim()).to_owned()
    } else {
        domain.to_owned()
    }
}

/// The targets of a connection row (`onConnectionContextMenu`): each domain level as a suffix rule (the bare
/// TLD apart), the name before the TLD as a keyword when it has 4 letters or more, an address as an IP rule,
/// and the process.
pub fn leaf_targets(host: &str, process: &str) -> Vec<RouteTarget> {
    let mut targets = Vec::new();
    if !host.is_empty() && host.parse::<std::net::IpAddr>().is_err() {
        let levels = domain_levels(&host.to_lowercase());
        let n = levels.len();
        for (i, level) in levels.iter().enumerate() {
            targets.push(RouteTarget {
                label: format!("*.{level}"),
                rule: format!("suffix:{level}"),
                separator_before: i > 0 && i == n - 1,
            });
        }
        if n > 1 {
            let name = levels[n - 2]
                .split('.')
                .next()
                .unwrap_or_default()
                .to_owned();
            if name.chars().count() >= 4 {
                targets.insert(
                    targets.len() - 1,
                    RouteTarget {
                        label: format!("*{name}*"),
                        rule: format!("keyword:{name}"),
                        separator_before: false,
                    },
                );
            }
        }
    } else if !host.is_empty() {
        targets.push(RouteTarget {
            label: host.to_owned(),
            rule: format!("ip:{host}"),
            separator_before: false,
        });
    }
    if !process.is_empty() {
        targets.push(RouteTarget {
            label: tr("Process %1").replace("%1", process),
            rule: format!("processName:{process}"),
            separator_before: true,
        });
    }
    targets
}

/// A process row's target.
pub fn process_targets(process: &str) -> Vec<RouteTarget> {
    if process.is_empty() {
        return Vec::new();
    }
    vec![RouteTarget {
        label: tr("Process %1").replace("%1", process),
        rule: format!("processName:{process}"),
        separator_before: false,
    }]
}

/// The columns' names in `connection_column_widths` (`kConnectionColumnKeys`).
pub const COLUMN_KEYS: [&str; COLUMN_COUNT] = [
    "target", "source", "protocol", "outbound", "traffic", "speed",
];

/// `ParseConnectionColumnWidths`: "name=width" entries; Target stretches, so it keeps none.
pub fn parse_widths(saved: &[String]) -> HashMap<usize, i32> {
    let mut widths = HashMap::new();
    for entry in saved {
        let (key, value) = entry.split_once('=').unwrap_or((entry, ""));
        let Some(column) = COLUMN_KEYS.iter().position(|k| *k == key) else {
            continue;
        };
        if let Ok(w) = value.trim().parse::<i32>()
            && w > 0
            && column > COL_TARGET
        {
            widths.insert(column, w);
        }
    }
    widths
}

/// `SerializeConnectionColumnWidths`.
pub fn serialize_widths(widths: &HashMap<usize, i32>) -> Vec<String> {
    (0..COLUMN_COUNT)
        .filter_map(|c| widths.get(&c).map(|w| format!("{}={w}", COLUMN_KEYS[c])))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conn(id: &str, process: &str, dest: &str, domain: &str, up: i64, down: i64) -> Meta {
        Meta {
            c: Connection {
                id: id.into(),
                created_at_ms: id.parse().unwrap_or(0),
                network: "tcp".into(),
                protocol: if domain.is_empty() {
                    String::new()
                } else {
                    "tls".into()
                },
                destination: dest.into(),
                domain: domain.into(),
                process: process.into(),
                process_path: format!("/usr/bin/{process}"),
                outbound_name: "My server".into(),
                outbound_tag: "proxy".into(),
                upload: up,
                download: down,
                upload_speed: up / 10,
                download_speed: down / 10,
                ..Connection::default()
            },
            source_display: "Local".into(),
        }
    }

    fn sample() -> Vec<Meta> {
        vec![
            conn("1", "curl", "1.1.1.1:443", "one.one", 10, 100),
            conn("2", "firefox", "2.2.2.2:443", "a.example.com", 50, 5000),
            conn("3", "curl", "1.1.1.1:443", "one.one", 20, 200),
            conn("4", "", "9.9.9.9:53", "", 1, 1),
            conn("5", "firefox", "3.3.3.3:443", "b.example.com", 5, 10),
        ]
    }

    #[test]
    fn sort_cycle() {
        let mut s = SortState::default();
        assert!(s.header_clicked(COL_TRAFFIC));
        assert_eq!((s.sort, s.asc), (Sort::ByTraffic, false));
        assert_eq!(s.indicator(), (Some(COL_TRAFFIC), true));
        s.header_clicked(COL_TRAFFIC);
        assert_eq!((s.sort, s.asc), (Sort::ByTraffic, true));
        assert_eq!(s.indicator(), (Some(COL_TRAFFIC), false));
        s.header_clicked(COL_TRAFFIC);
        assert_eq!(s.sort, Sort::Default);
        assert_eq!(s.indicator(), (None, false));
        s.header_clicked(COL_TARGET);
        assert_eq!(s.indicator(), (Some(COL_TARGET), false));
        // The menu's Downloaded keeps the Traffic column's arrow.
        s.set(Sort::ByDownload);
        assert_eq!(s.indicator(), (Some(COL_TRAFFIC), true));
        assert_eq!(
            SortState::restore(Some(10), true, false),
            SortState {
                sort: Sort::Default,
                asc: true
            }
        );
        assert_eq!(
            SortState::restore(Some(99), true, true),
            SortState::default()
        );
        assert_eq!(
            SortState::restore(Some(7), true, true),
            SortState {
                sort: Sort::ByDownloadSpeed,
                asc: true
            }
        );
    }

    #[test]
    fn lister_order() {
        let mut rows = sample();
        sort_rows(&mut rows, SortState::default());
        let ids = |rows: &[Meta]| rows.iter().map(|m| m.c.id.clone()).collect::<Vec<_>>();
        assert_eq!(ids(&rows), ["1", "2", "3", "4", "5"]);
        sort_rows(
            &mut rows,
            SortState {
                sort: Sort::ByDownload,
                asc: false,
            },
        );
        assert_eq!(ids(&rows), ["2", "3", "1", "5", "4"]);
        sort_rows(
            &mut rows,
            SortState {
                sort: Sort::ByProcess,
                asc: false,
            },
        );
        assert_eq!(ids(&rows), ["4", "1", "3", "2", "5"]);
        sort_rows(
            &mut rows,
            SortState {
                sort: Sort::ByProcess,
                asc: true,
            },
        );
        assert_eq!(ids(&rows), ["5", "2", "3", "1", "4"]);
    }

    #[test]
    fn tree_groups_and_folds() {
        let mut rows = sample();
        let sort = SortState {
            sort: Sort::ByTraffic,
            asc: false,
        };
        sort_rows(&mut rows, sort);
        let groups = build_tree(&rows, sort);
        let names: Vec<&str> = groups.iter().map(|g| g.process.as_str()).collect();
        assert_eq!(names, ["firefox", "curl", ""]);
        let curl = &groups[1];
        assert_eq!(curl.children.len(), 1);
        assert_eq!(curl.children[0].count, 2);
        assert_eq!(curl.children[0].ids, ["3", "1"]);
        assert_eq!(curl.connections, 2);
        assert_eq!(group_cells(curl)[0], "curl (2)");
        assert_eq!(
            leaf_cells(&curl.children[0])[0],
            "1.1.1.1:443 (one.one) (2)"
        );
        assert_eq!(leaf_cells(&curl.children[0])[2], "tcp (tls)");
        assert_eq!(group_cells(&groups[2])[0], "System (1)");
        assert_eq!(
            groups[0].children[0].dest_text,
            "2.2.2.2:443 (a.example.com)"
        );
        assert_eq!(curl.ids(), ["3", "1"]);
        let (tip, out) = leaf_tips(curl, &curl.children[0]);
        assert!(
            tip.starts_with("Destination: 1.1.1.1:443 (one.one)\nConnections: 2\nProcess: curl")
        );
        assert_eq!(out, "Matched: final → My server (proxy)");
        assert!(
            group_tips(curl)
                .0
                .starts_with("Process: curl\nActive connections: 2")
        );
        assert_eq!(group_tips(curl).1, "My server");
    }

    #[test]
    fn filters_and_rows() {
        let rows = sample();
        let groups = build_tree(&rows, SortState::default());
        let mut f = Filters::default();
        let all = visible_rows(&groups, &f, |_| false);
        assert_eq!(
            all,
            [RowRef::Process(0), RowRef::Process(1), RowRef::Process(2)]
        );
        let open = visible_rows(&groups, &f, |p| p == "firefox");
        assert_eq!(open.len(), 5);
        f.set(COL_TARGET, "B.EXAMPLE");
        assert_eq!(
            visible_rows(&groups, &f, |_| true),
            [RowRef::Process(1), RowRef::Leaf(1, 1)]
        );
        assert_eq!(listed_ids(&groups, &f), ["5"]);
        // The process name matches all of its rows.
        f.set(COL_TARGET, "system");
        assert_eq!(listed_ids(&groups, &f), ["4"]);
        f = Filters::default();
        f.set(COL_OUTBOUND, "prox");
        assert_eq!(listed_ids(&groups, &f).len(), 5);
        f.set(COL_PROTOCOL, "tls");
        assert_eq!(listed_ids(&groups, &f), ["1", "3", "2", "5"]);
        f.set(COL_SOURCE, "10.0");
        assert!(listed_ids(&groups, &f).is_empty());
    }

    #[test]
    fn route_targets() {
        let t = leaf_targets("Tile.OpenStreetMap.org", "firefox");
        let rules: Vec<&str> = t.iter().map(|t| t.rule.as_str()).collect();
        assert_eq!(
            rules,
            [
                "suffix:tile.openstreetmap.org",
                "suffix:openstreetmap.org",
                "keyword:openstreetmap",
                "suffix:org",
                "processName:firefox"
            ]
        );
        assert_eq!(t[2].label, "*openstreetmap*");
        assert_eq!(t[0].label, "*.tile.openstreetmap.org");
        assert!(t[3].separator_before && t[4].separator_before && !t[1].separator_before);
        assert_eq!(t[4].label, "Process firefox");
        // Short names give no keyword.
        let bbc = leaf_targets("bbc.co.uk", "");
        assert_eq!(bbc.len(), 3);
        let ip = leaf_targets("2001:db8::1", "");
        assert_eq!(ip[0].rule, "ip:2001:db8::1");
        assert_eq!(process_targets("curl")[0].rule, "processName:curl");
        assert!(process_targets("").is_empty());
        let mut c = Connection {
            destination: "[2001:db8::1]:443".into(),
            ..Connection::default()
        };
        assert_eq!(menu_host(&c), "2001:db8::1");
        c.domain = " a.com ".into();
        assert_eq!(menu_host(&c), "a.com");
    }

    #[test]
    fn matched_line() {
        let mut c = Connection {
            outbound_tag: "route-0".into(),
            outbound_name: "A very long server name indeed".into(),
            rule: "domain_suffix=[github.com] => route(route-0)".into(),
            rule_item: "domain_suffix=github.com".into(),
            ..Connection::default()
        };
        assert_eq!(
            matched_rule_text(&c, 48),
            "Matched: domain_suffix=github.com → A very long se…"
        );
        assert_eq!(
            matched_rule_tip(&c),
            "Matched: domain_suffix=github.com → A very long server name indeed (route-0)"
        );
        c.rule_item.clear();
        c.outbound_tag = "direct".into();
        assert!(matched_rule_text(&c, 10).starts_with("Matched: domain_su… → direct"));
        c.rule.clear();
        assert!(matched_rule_text(&c, 10).starts_with("Matched: final"));
    }

    #[test]
    fn widths_by_name() {
        let w = parse_widths(&[
            "source=120".into(),
            "outbound=0".into(),
            "target=300".into(),
            "speed=90".into(),
            "bogus=5".into(),
        ]);
        assert_eq!(w.len(), 2);
        assert_eq!(serialize_widths(&w), ["source=120", "speed=90"]);
        assert_eq!(short_display_name("🇩🇪 Germany Frankfurt", 5), "🇩🇪 Ge…");
        assert_eq!(short_display_name("abc", 15), "abc");
        assert_eq!(fill("%1 and %2 (%1)", &["a", "b"]), "a and b (a)");
    }
}
