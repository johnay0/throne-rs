//! The command palette (`CommandPalette`, Ctrl+K "Search Settings"): menu commands, read from the window's
//! menus, and settings, read from the settings dialogs' fields, matched against what is typed.

use crate::i18n::tr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Command,
    Setting,
}

/// `CommandPalette::Entry`.
#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    pub kind: Kind,
    pub label: String,
    /// Where the entry lives: "Groups › Clean up", "Basic Settings › Logs".
    pub path: String,
    /// The heading used while browsing without a query.
    pub section: String,
    /// Matched but never shown: the action's name as words, an English fallback in a translated UI.
    pub keywords: String,
    /// The window action a command runs; for a setting, `settings:<dialog>:<tab>:<key>`.
    pub action: String,
}

/// One line of the list: a heading, or an entry with the part of its label the query matched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Row {
    Header(String),
    Entry {
        index: usize,
        match_start: usize,
        match_len: usize,
    },
}

/// `plainText`: no `&` mnemonics (`&&` is a literal ampersand), no trailing colon or ellipsis.
pub fn plain_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '&' {
            if chars.peek() == Some(&'&') {
                out.push('&');
                chars.next();
            }
            continue;
        }
        out.push(c);
    }
    let mut out = out.trim().to_owned();
    if let Some(s) = out.strip_suffix("...") {
        out = s.to_owned();
    } else if let Some(s) = out.strip_suffix('…') {
        out = s.to_owned();
    } else if let Some(s) = out.strip_suffix(':') {
        out = s.to_owned();
    }
    out.trim().to_owned()
}

/// `keywordsFor`: "actionUrl_Test_Group" → "Url Test Group".
pub fn keywords_for(object_name: &str) -> String {
    let words = object_name
        .strip_prefix("action")
        .or_else(|| object_name.strip_prefix("menu"))
        .unwrap_or(object_name);
    words
        .trim_start_matches('_')
        .replace('_', " ")
        .trim()
        .to_owned()
}

/// The text of the last `@tr("…")` in `expr` (a checked item's title ends with its plain form).
fn last_tr(expr: &str) -> Option<String> {
    let start = expr.rfind("@tr(\"")? + 5;
    let end = start + expr[start..].find('"')?;
    Some(expr[start..end].to_owned())
}

fn quoted_after(line: &str, key: &str) -> Option<String> {
    let start = line.find(key)? + key.len();
    let end = start + line[start..].find('"')?;
    Some(line[start..end].to_owned())
}

/// The commands of the toolbar menus and the Profile menu, in menu order, read from the window's source.
/// `skip` is left out, as the palette's own action is.
pub fn commands(slint: &str, skip: &str) -> Vec<Entry> {
    #[derive(Clone)]
    enum Frame {
        Button(String),
        Area(String),
        Menu(String),
        Other,
    }
    let mut stack: Vec<(i32, Frame)> = Vec::new();
    let mut depth = 0;
    let mut out = Vec::new();
    for line in slint.lines() {
        let t = line.trim();
        // A heading or a title names the frame opened just before it.
        if let Some((d, frame)) = stack.last_mut()
            && *d == depth - 1
        {
            match frame {
                Frame::Button(name) if name.is_empty() && t.starts_with("text:") => {
                    *name = last_tr(t).unwrap_or_default()
                }
                Frame::Menu(name) if name.is_empty() && t.starts_with("title:") => {
                    *name = last_tr(t).unwrap_or_default()
                }
                _ => {}
            }
        }
        if t.starts_with("MenuItem {") || t.contains(": MenuItem {") {
            if t.starts_with("for ") || t.contains("enabled: false") {
                // Generated items (routing profiles) and disabled captions are not commands.
            } else if let (Some(action), Some(title)) = (
                quoted_after(t, "root.action(\""),
                t.find("title:")
                    .and_then(|i| last_tr(&t[i..t.find("activated").unwrap_or(t.len())])),
            ) {
                let section = stack.iter().rev().find_map(|(_, f)| match f {
                    Frame::Button(n) => Some(tr(n)),
                    Frame::Area(id) if id == "profile-area" => Some(tr("Profile")),
                    _ => None,
                });
                if let Some(section) = section
                    && action != skip
                {
                    let mut path = section.clone();
                    for (_, f) in &stack {
                        if let Frame::Menu(n) = f
                            && !n.is_empty()
                        {
                            path += " › ";
                            path += &plain_text(&tr(n));
                        }
                    }
                    out.push(Entry {
                        kind: Kind::Command,
                        label: plain_text(&tr(&title)),
                        path,
                        section,
                        keywords: keywords_for(&action),
                        action,
                    });
                }
            }
        }
        let opens = t.matches('{').count() as i32;
        let closes = t.matches('}').count() as i32;
        if opens > closes {
            let frame = if t.contains("MenuButton {") {
                Frame::Button(String::new())
            } else if t.contains("ContextMenuArea {") {
                Frame::Area(t.split(":=").next().unwrap_or_default().trim().to_owned())
            } else if t == "Menu {" || t.ends_with(": Menu {") {
                Frame::Menu(String::new())
            } else {
                Frame::Other
            };
            stack.push((depth, frame));
        }
        depth += opens - closes;
        while stack.last().is_some_and(|(d, _)| *d >= depth) {
            stack.pop();
        }
    }
    out
}

/// The settings of every settings dialog: label, dialog › tab › section, opened at its tab.
pub fn settings() -> Vec<Entry> {
    use crate::settings_dialog::Dialog;
    let mut out = Vec::new();
    for (d, dialog) in [
        Dialog::Basic,
        Dialog::Routing,
        Dialog::Tun,
        Dialog::Preset,
        Dialog::Integration,
    ]
    .into_iter()
    .enumerate()
    {
        let title = tr(dialog.title());
        for field in dialog.fields() {
            // The Shortcuts tab's rows are made at runtime, so 1.4.5's index (read from the .ui files) has none.
            if field.label.is_empty() || field.key.starts_with("shortcut:") {
                continue;
            }
            let tab = dialog
                .tabs()
                .iter()
                .position(|t| *t == field.tab)
                .unwrap_or(0);
            let mut path = title.clone();
            if dialog.tabs().len() > 1 {
                path += " › ";
                path += &tr(field.tab);
            }
            if !field.section.is_empty() {
                path += " › ";
                path += &tr(field.section);
            }
            out.push(Entry {
                kind: Kind::Setting,
                label: plain_text(&tr(field.label)),
                path,
                section: title.clone(),
                keywords: field.key.replace('_', " "),
                action: format!("settings:{d}:{tab}:{}", field.key),
            });
        }
    }
    out
}

/// The checkable commands (`QAction::isCheckable`): their row shows a switch.
pub const CHECKABLE: &[&str] = &[
    "actionStart_with_system",
    "actionRemember_last_proxy",
    "actionAllow_LAN",
    "menu_exit_server",
    "menu_exit_warp",
    "actionAdblock",
];

/// A shortcut drawn as key caps (`PaletteDelegate::paint`): "Ctrl+Shift+C" → Ctrl, Shift, C; "Ctrl++" ends in "+".
pub fn key_caps(shortcut: &str) -> Vec<String> {
    let mut keys: Vec<String> = shortcut
        .split('+')
        .filter(|k| !k.is_empty())
        .map(str::to_owned)
        .collect();
    if shortcut.ends_with("++") {
        keys.push("+".into());
    }
    keys
}

/// `fillEntry`'s tool tip: the label, " (on)" or " (off)" for a checkable command, then the path.
pub fn tip(label: &str, state: Option<bool>, path: &str) -> String {
    let mut tip = label.to_owned();
    match state {
        Some(true) => tip += &tr(" (on)"),
        Some(false) => tip += &tr(" (off)"),
        None => {}
    }
    if !path.is_empty() {
        tip.push('\n');
        tip += path;
    }
    tip
}

/// `matchRows`: browsing lists the commands by menu; a query lists matches, commands first, best first.
/// `>` keeps commands only, `@` settings only (and lets an empty query browse them).
pub fn match_rows(entries: &[Entry], query: &str) -> Vec<Row> {
    let mut text = query.trim();
    let (mut commands_only, mut settings_only) = (false, false);
    if let Some(rest) = text.strip_prefix('>') {
        commands_only = true;
        text = rest.trim();
    } else if let Some(rest) = text.strip_prefix('@') {
        settings_only = true;
        text = rest.trim();
    }
    let wanted = |e: &Entry| {
        if commands_only {
            e.kind == Kind::Command
        } else if settings_only {
            e.kind == Kind::Setting
        } else {
            true
        }
    };
    let lower = text.to_lowercase();
    let terms: Vec<&str> = lower.split(' ').filter(|t| !t.is_empty()).collect();
    let mut out = Vec::new();
    if terms.is_empty() {
        let mut section = None;
        for (i, e) in entries.iter().enumerate() {
            if !wanted(e) || (e.kind == Kind::Setting && !settings_only) {
                continue;
            }
            if section.as_ref() != Some(&e.section) {
                section = Some(e.section.clone());
                out.push(Row::Header(e.section.clone()));
            }
            out.push(Row::Entry {
                index: i,
                match_start: 0,
                match_len: 0,
            });
        }
        return out;
    }
    let first = terms[0];
    let mut commands = Vec::new();
    let mut settings = Vec::new();
    for (i, e) in entries.iter().enumerate() {
        if !wanted(e) {
            continue;
        }
        let label = e.label.to_lowercase();
        let haystack = format!(
            "{label} {} {}",
            e.path.to_lowercase(),
            e.keywords.to_lowercase()
        );
        if !terms.iter().all(|t| haystack.contains(t)) {
            continue;
        }
        let start = label.find(first);
        let score = match start {
            Some(0) => 0,
            Some(s) if !label[..s].chars().last().is_some_and(char::is_alphanumeric) => 1,
            Some(_) => 2,
            None if e.path.to_lowercase().contains(first) => 3,
            None => 4,
        };
        let m = (i, score, start);
        if e.kind == Kind::Command {
            commands.push(m);
        } else {
            settings.push(m);
        }
    }
    commands.sort_by_key(|m| m.1);
    settings.sort_by_key(|m| m.1);
    let matched = |(index, _, start): (usize, i32, Option<usize>)| Row::Entry {
        index,
        match_start: start.unwrap_or(0),
        match_len: if start.is_some() { first.len() } else { 0 },
    };
    if !commands.is_empty() {
        out.push(Row::Header(tr("Commands")));
    }
    out.extend(commands.into_iter().map(matched));
    if !settings.is_empty() {
        out.push(Row::Header(tr("Settings")));
    }
    out.extend(settings.into_iter().map(matched));
    if out.is_empty() {
        out.push(Row::Header(tr("Nothing found")));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn texts() {
        assert_eq!(plain_text("&Save && Exit..."), "Save & Exit");
        assert_eq!(plain_text("Choose profile:"), "Choose profile");
        assert_eq!(keywords_for("actionUrl_Test_Group"), "Url Test Group");
        assert_eq!(keywords_for("menu_add_from_input"), "add from input");
    }

    #[test]
    fn window_commands() {
        let entries = commands(include_str!("../ui/main.slint"), "");
        let find = |a: &str| entries.iter().find(|e| e.action == a).cloned();
        let url = find("actionUrl_Test_Group").unwrap();
        assert_eq!(
            (url.label.as_str(), url.path.as_str()),
            ("URL test", "Groups › Test")
        );
        let lan = find("actionAllow_LAN").unwrap();
        assert_eq!(lan.label, "Allow other devices to connect");
        assert_eq!(find("menu_start").unwrap().section, "Profile");
        assert!(find("close_connection").is_none());
        assert!(entries.iter().all(|e| !e.label.contains("@tr")));
    }

    #[test]
    fn caps_and_tips() {
        assert_eq!(key_caps("Ctrl+Shift+C"), ["Ctrl", "Shift", "C"]);
        assert_eq!(key_caps("Ctrl++"), ["Ctrl", "+"]);
        assert_eq!(key_caps("F6"), ["F6"]);
        assert!(key_caps("").is_empty());
        assert_eq!(
            tip("Block ads", Some(true), "Routing"),
            "Block ads (on)\nRouting"
        );
        assert_eq!(tip("Block ads", Some(false), ""), "Block ads (off)");
        assert_eq!(tip("About", None, "Program"), "About\nProgram");
        let entries = commands(include_str!("../ui/main.slint"), "");
        assert!(
            CHECKABLE
                .iter()
                .all(|a| entries.iter().any(|e| e.action == *a))
        );
        let log = settings()
            .into_iter()
            .find(|e| e.action.ends_with(":log_level"))
            .unwrap();
        assert!(log.action.starts_with("settings:0:"));
    }

    #[test]
    fn matching() {
        let mut entries = commands(include_str!("../ui/main.slint"), "");
        entries.extend(settings());
        let rows = match_rows(&entries, "url test");
        assert_eq!(rows[0], Row::Header("Commands".into()));
        let Row::Entry {
            index,
            match_start,
            match_len,
        } = rows[1]
        else {
            panic!()
        };
        assert_eq!(entries[index].label, "URL test");
        assert_eq!((match_start, match_len), (0, 3));
        assert!(matches!(&match_rows(&entries, "zzqx")[0], Row::Header(h) if h == "Nothing found"));
        let browse = match_rows(&entries, "");
        assert!(matches!(&browse[0], Row::Header(h) if h == "Program"));
        assert!(browse.iter().all(|r| match r {
            Row::Entry { index, .. } => entries[*index].kind == Kind::Command,
            _ => true,
        }));
        let only = match_rows(&entries, "@ log level");
        assert!(only.iter().any(
            |r| matches!(r, Row::Entry { index, .. } if entries[*index].kind == Kind::Setting)
        ));
    }
}
