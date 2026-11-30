//! The completers' lists (`ProcessCompletionModel`, `ruleEditorRuleSetModel`, the quick lists' `completionModel`,
//! the group editor's profile names) and their filter (`QCompleter` with `Qt::CaseInsensitive` and
//! `Qt::MatchContains`): what each completer source offers, matched as typed, long paths elided in the middle.
//! The window's side (the program catalog, the Slint global) is `controller::completion_gui`.

use crate::process_picker::Program;

/// The quick lists' prefixes (`completionModel`'s head).
pub const QUICK_PREFIXES: &[&str] = &[
    "domain:",
    "suffix:",
    "regex:",
    "keyword:",
    "ip:",
    "processName:",
    "processPath:",
    "ruleset:",
];

/// `ProcessCompletionModel::Layout`: head, then the programs spelled as the core matches them, then tail.
#[derive(Debug, Default, Clone)]
pub struct Layout {
    pub head: Vec<String>,
    pub names: bool,
    pub name_prefix: &'static str,
    pub paths: bool,
    pub path_prefix: &'static str,
    pub tail: Vec<String>,
}

/// A completer's source, as the Slint component names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// The rule editor's `rule_set` field: built-in rule-set names.
    RuleSet,
    /// The rule editor's `process_name` field.
    ProcessName,
    /// The rule editor's `process_path` field.
    ProcessPath,
    /// Route Lookup's Process field: names and paths together.
    Process,
    /// The quick list's entry field.
    Quick,
    /// The group editor's Front and Landing Proxy: every profile's name.
    GroupProxies,
}

impl Source {
    pub fn parse(name: &str) -> Option<Source> {
        Some(match name {
            "rule_set" => Source::RuleSet,
            "process_name" => Source::ProcessName,
            "process_path" => Source::ProcessPath,
            "process" => Source::Process,
            "quick" => Source::Quick,
            "group_proxies" => Source::GroupProxies,
            _ => return None,
        })
    }

    /// Whether it lists programs, so opening it loads the catalog (`processCatalogRequest`).
    pub fn wants_programs(self) -> bool {
        matches!(
            self,
            Source::ProcessName | Source::ProcessPath | Source::Process | Source::Quick
        )
    }
}

/// The built-in rule-set names (`ruleSetList`), in its order.
pub fn rule_set_names() -> Vec<String> {
    throne_config::rules::rule_set_names()
        .map(str::to_owned)
        .collect()
}

/// The layout of a program source (`makeInlineEdit`, `completionModel`, `DialogRuleTester`).
pub fn layout(source: Source) -> Layout {
    match source {
        Source::ProcessName => Layout {
            names: true,
            ..Layout::default()
        },
        Source::ProcessPath => Layout {
            paths: true,
            ..Layout::default()
        },
        Source::Process => Layout {
            names: true,
            paths: true,
            ..Layout::default()
        },
        Source::Quick => Layout {
            head: QUICK_PREFIXES.iter().map(|p| (*p).to_owned()).collect(),
            names: true,
            name_prefix: "processName:",
            paths: true,
            path_prefix: "processPath:",
            tail: rule_set_names()
                .into_iter()
                .map(|n| format!("ruleset:{n}"))
                .collect(),
        },
        Source::RuleSet => Layout {
            tail: rule_set_names(),
            ..Layout::default()
        },
        Source::GroupProxies => Layout::default(),
    }
}

/// `ProcessCompletionModel::rebuild` and `data`: head, each program's name and path once (system-only programs
/// left out), tail.
pub fn items(layout: &Layout, programs: &[Program]) -> Vec<String> {
    let mut out = layout.head.clone();
    let (mut names, mut paths) = (
        std::collections::HashSet::new(),
        std::collections::HashSet::new(),
    );
    for p in programs.iter().filter(|p| !p.system_only()) {
        if layout.names && !p.name.is_empty() && names.insert(p.name.as_str()) {
            out.push(format!("{}{}", layout.name_prefix, p.name));
        }
        if layout.paths && !p.path.is_empty() && paths.insert(p.path.as_str()) {
            out.push(format!("{}{}", layout.path_prefix, p.path));
        }
    }
    out.extend(layout.tail.iter().cloned());
    out
}

/// `Qt::MatchContains` with `Qt::CaseInsensitive`: the items containing `query`, in their order; all of them for
/// an empty query (the popup opened with Down).
pub fn filter<'a>(items: &'a [String], query: &str) -> Vec<&'a str> {
    let needle = query.to_lowercase();
    items
        .iter()
        .filter(|i| needle.is_empty() || i.to_lowercase().contains(&needle))
        .map(String::as_str)
        .collect()
}

/// `Qt::ElideMiddle` by characters: the start and the end of `text` around "…" when it is longer than `max`.
pub fn elide_middle(text: &str, max: usize) -> String {
    let count = text.chars().count();
    if count <= max || max < 5 {
        return text.to_owned();
    }
    let keep = max - 1;
    let head = keep / 2;
    let tail = keep - head;
    let start: String = text.chars().take(head).collect();
    let end: String = text.chars().skip(count - tail).collect();
    format!("{start}…{end}")
}

/// The group editor's Front or Landing Proxy as typed (`resolve_proxy_selection` and the dialog's `proxyRule`): empty
/// or "None" is none, a listed name its profile, the text as loaded the loaded id (a profile outside the listed
/// groups); anything else is a problem.
pub fn resolve_proxy(
    text: &str,
    loaded_text: &str,
    loaded_id: i64,
    choices: &[(String, i64)],
) -> Result<i64, String> {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed == "None" || trimmed == crate::i18n::tr("None") {
        return Ok(-1);
    }
    if let Some((_, id)) = choices.iter().find(|(n, _)| n == text || n == trimmed) {
        return Ok(*id);
    }
    if text == loaded_text {
        return Ok(loaded_id);
    }
    Err(crate::i18n::tr("No profile named \"%1\". Pick one from the list.").replace("%1", trimmed))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn program(name: &str, path: &str, seen: i64) -> Program {
        Program {
            name: name.into(),
            path: path.into(),
            last_seen: seen,
            ..Program::default()
        }
    }

    #[test]
    fn layouts() {
        let programs = [
            program("firefox", "/usr/lib/firefox/firefox", 5),
            program("firefox", "/opt/firefox/firefox", 3),
            // Never seen, no path: system only.
            program("kworker", "", 0),
            program("curl", "/usr/bin/curl", 1),
        ];
        let names = items(&layout(Source::ProcessName), &programs);
        assert_eq!(names, ["firefox", "curl"]);
        let paths = items(&layout(Source::ProcessPath), &programs);
        assert_eq!(
            paths,
            [
                "/usr/lib/firefox/firefox",
                "/opt/firefox/firefox",
                "/usr/bin/curl"
            ]
        );
        let both = items(&layout(Source::Process), &programs);
        assert_eq!(
            both[..3],
            [
                "firefox",
                "/usr/lib/firefox/firefox",
                "/opt/firefox/firefox"
            ]
        );
        let quick = items(&layout(Source::Quick), &programs);
        assert_eq!(quick[..QUICK_PREFIXES.len()], *QUICK_PREFIXES);
        assert_eq!(quick[QUICK_PREFIXES.len()], "processName:firefox");
        assert_eq!(
            quick[QUICK_PREFIXES.len() + 1],
            "processPath:/usr/lib/firefox/firefox"
        );
        let rule_sets = quick.iter().filter(|i| i.starts_with("ruleset:")).count();
        // The "ruleset:" prefix itself, then every rule set.
        assert_eq!(rule_sets, 1 + rule_set_names().len());
        assert!(quick.last().unwrap().starts_with("ruleset:"));
        let sets = items(&layout(Source::RuleSet), &[]);
        assert!(sets.contains(&"geosite-cn".to_owned()));
        assert!(Source::parse("quick").unwrap().wants_programs());
        assert!(!Source::parse("rule_set").unwrap().wants_programs());
        assert_eq!(Source::parse("domain"), None);
    }

    #[test]
    fn filtering() {
        let items: Vec<String> = [
            "Chrome.exe",
            "chromium",
            "Firefox",
            "C:\\Apps\\CHROME\\x.exe",
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        assert_eq!(
            filter(&items, "chrom"),
            ["Chrome.exe", "chromium", "C:\\Apps\\CHROME\\x.exe"]
        );
        assert_eq!(filter(&items, "FOX"), ["Firefox"]);
        assert_eq!(filter(&items, "").len(), 4);
        assert!(filter(&items, "safari").is_empty());
    }

    #[test]
    fn proxies() {
        let choices = vec![
            ("None".to_owned(), -1),
            ("[g] a".to_owned(), 4),
            ("[g] b".to_owned(), 5),
            ("[g] a".to_owned(), 9),
        ];
        assert_eq!(resolve_proxy("", "[g] a", 4, &choices), Ok(-1));
        assert_eq!(resolve_proxy(" None ", "[g] a", 4, &choices), Ok(-1));
        // The first profile of a name wins.
        assert_eq!(resolve_proxy("[g] a ", "", -1, &choices), Ok(4));
        assert_eq!(resolve_proxy("[g] b", "", -1, &choices), Ok(5));
        // Untouched: a profile outside the list keeps its id.
        assert_eq!(resolve_proxy("[x] gone", "[x] gone", 7, &choices), Ok(7));
        assert_eq!(
            resolve_proxy("[g] c", "", -1, &choices),
            Err("No profile named \"[g] c\". Pick one from the list.".into())
        );
    }

    #[test]
    fn eliding() {
        assert_eq!(elide_middle("short", 10), "short");
        assert_eq!(elide_middle("abcdefghij", 7), "abc…hij");
        let path = "/usr/lib/very/long/folder/name/program";
        let e = elide_middle(path, 20);
        assert_eq!(e.chars().count(), 20);
        assert!(e.starts_with("/usr/lib/") && e.ends_with("program"));
        assert_eq!(elide_middle("ünïcödé-text", 6), "ün…ext");
    }
}
