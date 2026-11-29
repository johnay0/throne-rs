//! `TrayProfileSelector` without its widgets: what the tray's profile and routing picker lists for a mode, a
//! drilled-in group, a page and a search, with 1.4.5's labels ("✓ " before the current row, "   ▶" after a
//! group, "Stop: name", "Page 1/3", "No matches"). The tray's own submenus page their rows the same way.

/// Rows a page (`kPerPage`).
pub const PER_PAGE: usize = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Server,
    Routing,
}

/// A group the picker lists: shown in tab order, archived ones left out, with its profiles as displayed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Group {
    pub id: i64,
    pub name: String,
    pub profiles: Vec<(i64, String)>,
}

/// What the picker reads when it builds its rows.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Source {
    pub groups: Vec<Group>,
    pub routes: Vec<(i64, String)>,
    pub current_route: i64,
    /// The running profile: id, group and name.
    pub running: Option<(i64, i64, String)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A note ("No matches"), not clickable.
    None,
    Group,
    Profile,
    Route,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub kind: Kind,
    pub id: i64,
    pub text: String,
}

impl Row {
    pub fn enabled(&self) -> bool {
        self.kind != Kind::None
    }
}

/// The picker's place: the group it is in (`None`: the group list), the page and the search.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Picker {
    pub mode: Mode,
    pub group: Option<i64>,
    pub page: usize,
    pub query: String,
}

/// One page as the panel shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct View {
    pub title: String,
    pub back: bool,
    /// "Stop: name" while a profile runs and the group list shows.
    pub stop: Option<String>,
    pub rows: Vec<Row>,
    pub page: usize,
    pub pages: usize,
}

impl View {
    /// "Page 1/3"; empty with a single page.
    pub fn page_text(&self) -> String {
        if self.pages > 1 {
            crate::i18n::tr("Page %1/%2")
                .replacen("%1", &(self.page + 1).to_string(), 1)
                .replacen("%2", &self.pages.to_string(), 1)
        } else {
            String::new()
        }
    }
}

/// What a pick does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pick {
    /// The list changed (a group opened); nothing to run.
    Opened,
    Start(i64),
    Route(i64),
    Nothing,
}

fn tr(s: &str) -> String {
    crate::i18n::tr(s)
}

fn entry(kind: Kind, id: i64, text: &str, current: bool) -> Row {
    let mut label = String::new();
    if current {
        label.push_str("✓ ");
    }
    label.push_str(text);
    if kind == Kind::Group {
        label.push_str("   ▶");
    }
    Row {
        kind,
        id,
        text: label,
    }
}

fn note(text: &str) -> Row {
    Row {
        kind: Kind::None,
        id: -1,
        text: tr(text),
    }
}

impl Picker {
    pub fn new(mode: Mode) -> Self {
        Self {
            mode,
            group: None,
            page: 0,
            query: String::new(),
        }
    }

    /// `rebuild`: the rows for this place; a gone group falls back to the group list.
    pub fn view(&mut self, src: &Source) -> View {
        let q = self.query.trim().to_lowercase();
        let searching = !q.is_empty();
        let mut rows = Vec::new();
        let title;
        let (mut back, mut stop) = (false, None);
        let running_id = src.running.as_ref().map(|r| r.0);
        match self.mode {
            Mode::Routing => {
                title = tr("Select routing");
                for (id, name) in &src.routes {
                    if searching && !name.to_lowercase().contains(&q) {
                        continue;
                    }
                    rows.push(entry(Kind::Route, *id, name, *id == src.current_route));
                }
                if rows.is_empty() {
                    rows.push(note(if searching {
                        "No matches"
                    } else {
                        "No routing profiles"
                    }));
                }
            }
            Mode::Server if searching => {
                title = tr("Select profile");
                for (id, name) in src.groups.iter().flat_map(|g| &g.profiles) {
                    if name.to_lowercase().contains(&q) {
                        rows.push(entry(Kind::Profile, *id, name, Some(*id) == running_id));
                    }
                }
                if rows.is_empty() {
                    rows.push(note("No matches"));
                }
            }
            Mode::Server => match self
                .group
                .and_then(|gid| src.groups.iter().find(|g| g.id == gid))
            {
                Some(group) => {
                    back = true;
                    title = group.name.clone();
                    for (id, name) in &group.profiles {
                        rows.push(entry(Kind::Profile, *id, name, Some(*id) == running_id));
                    }
                    if rows.is_empty() {
                        rows.push(note("No profiles"));
                    }
                }
                None => {
                    self.group = None;
                    title = tr("Select profile");
                    if let Some((_, _, name)) = &src.running {
                        stop = Some(tr("Stop: %1").replace("%1", name));
                    }
                    let running_gid = src.running.as_ref().map(|r| r.1);
                    for g in src.groups.iter().filter(|g| !g.profiles.is_empty()) {
                        rows.push(entry(Kind::Group, g.id, &g.name, Some(g.id) == running_gid));
                    }
                    if rows.is_empty() {
                        rows.push(note("No profiles"));
                    }
                }
            },
        }
        let pages = rows.len().div_ceil(PER_PAGE).max(1);
        self.page = self.page.min(pages - 1);
        let start = self.page * PER_PAGE;
        let rows = rows.into_iter().skip(start).take(PER_PAGE).collect();
        View {
            title,
            back,
            stop,
            rows,
            page: self.page,
            pages,
        }
    }

    /// `activateItem`.
    pub fn pick(&mut self, row: &Row) -> Pick {
        match row.kind {
            Kind::Group => {
                self.group = Some(row.id);
                self.page = 0;
                Pick::Opened
            }
            Kind::Profile => Pick::Start(row.id),
            Kind::Route => Pick::Route(row.id),
            Kind::None => Pick::Nothing,
        }
    }

    /// `goBackToGroups`.
    pub fn back(&mut self) {
        self.group = None;
        self.page = 0;
    }

    /// `changePage`; the next `view` keeps it in range.
    pub fn turn(&mut self, delta: i32) {
        self.page = self.page.saturating_add_signed(delta as isize);
    }

    /// The search changed: back to the first page.
    pub fn search(&mut self, query: &str) {
        self.query = query.to_owned();
        self.page = 0;
    }
}

/// The tray's submenus: `items` cut into pages of [`PER_PAGE`], each labelled "Page k/N" when there are several.
pub fn tray_pages<T: Clone>(items: &[T]) -> Vec<(String, Vec<T>)> {
    let pages = items.len().div_ceil(PER_PAGE).max(1);
    items
        .chunks(PER_PAGE)
        .enumerate()
        .map(|(i, chunk)| {
            let label = if pages > 1 {
                tr("Page %1/%2")
                    .replacen("%1", &(i + 1).to_string(), 1)
                    .replacen("%2", &pages.to_string(), 1)
            } else {
                String::new()
            };
            (label, chunk.to_vec())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source() -> Source {
        let many: Vec<(i64, String)> = (100..126).map(|i| (i, format!("node {i}"))).collect();
        Source {
            groups: vec![
                Group {
                    id: 1,
                    name: "Default".into(),
                    profiles: vec![(10, "home socks".into()), (11, "office".into())],
                },
                Group {
                    id: 2,
                    name: "Empty".into(),
                    profiles: Vec::new(),
                },
                Group {
                    id: 3,
                    name: "Sub".into(),
                    profiles: many,
                },
            ],
            routes: vec![(1, "Default".into()), (2, "Russia".into())],
            current_route: 2,
            running: Some((11, 1, "office".into())),
        }
    }

    #[test]
    fn group_list_then_group_then_back() {
        let src = source();
        let mut p = Picker::new(Mode::Server);
        let v = p.view(&src);
        assert_eq!(v.title, "Select profile");
        assert_eq!(v.stop.as_deref(), Some("Stop: office"));
        assert!(!v.back);
        // Empty groups are left out; the running profile's group is ticked.
        let texts: Vec<_> = v.rows.iter().map(|r| r.text.as_str()).collect();
        assert_eq!(texts, ["✓ Default   ▶", "Sub   ▶"]);
        assert_eq!(p.pick(&v.rows[1]), Pick::Opened);
        let v = p.view(&src);
        assert!(v.back && v.stop.is_none());
        assert_eq!(v.title, "Sub");
        assert_eq!(
            (v.rows.len(), v.pages, v.page_text().as_str()),
            (12, 3, "Page 1/3")
        );
        p.turn(5);
        let v = p.view(&src);
        assert_eq!((v.page, v.rows.len()), (2, 2));
        assert_eq!(p.pick(&v.rows[0]), Pick::Start(124));
        p.back();
        let v = p.view(&src);
        assert_eq!((v.page, v.rows.len(), v.page_text()), (0, 2, String::new()));
        p.turn(-3);
        assert_eq!(p.page, 0);
    }

    #[test]
    fn search_covers_every_group() {
        let src = source();
        let mut p = Picker::new(Mode::Server);
        p.group = Some(1);
        p.search("O");
        let v = p.view(&src);
        let texts: Vec<_> = v.rows.iter().map(|r| r.text.as_str()).collect();
        assert_eq!(texts[..2], ["home socks", "✓ office"]);
        assert_eq!(v.rows.len(), 12);
        assert_eq!(v.pages, 3);
        p.search("zzz");
        let v = p.view(&src);
        assert_eq!(v.rows, [note("No matches")]);
        assert!(!v.rows[0].enabled());
        assert_eq!(p.pick(&v.rows[0]), Pick::Nothing);
    }

    #[test]
    fn a_gone_group_falls_back_and_routing_lists_routes() {
        let mut src = source();
        let mut p = Picker::new(Mode::Server);
        p.group = Some(9);
        assert_eq!(p.view(&src).title, "Select profile");
        assert_eq!(p.group, None);
        src.running = None;
        src.groups.clear();
        let v = p.view(&src);
        assert_eq!((v.stop, v.rows), (None, vec![note("No profiles")]));
        let mut r = Picker::new(Mode::Routing);
        let v = r.view(&src);
        assert_eq!(v.title, "Select routing");
        let texts: Vec<_> = v.rows.iter().map(|r| r.text.as_str()).collect();
        assert_eq!(texts, ["Default", "✓ Russia"]);
        assert_eq!(r.pick(&v.rows[0]), Pick::Route(1));
        src.routes.clear();
        assert_eq!(r.view(&src).rows, [note("No routing profiles")]);
    }

    #[test]
    fn tray_pages_label_only_several() {
        let items: Vec<i32> = (0..25).collect();
        let pages = tray_pages(&items);
        assert_eq!(pages.len(), 3);
        assert_eq!(pages[0].0, "Page 1/3");
        assert_eq!(pages[2].1, [24]);
        let one = tray_pages(&items[..3]);
        assert_eq!(one, [(String::new(), vec![0, 1, 2])]);
        assert!(tray_pages::<i32>(&[]).is_empty());
    }
}
