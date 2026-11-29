//! The process picker (`ProcessPicker`, `ProcessRules`): programs running now (the core's `ListProcesses`), seen
//! connecting (the connections list) or in the app statistics, merged by path; the filter, the values a rule
//! takes for each match (program name, exact path, app folder) and the warnings about what a rule would catch.

use std::collections::HashMap;
use std::sync::LazyLock;

use crate::i18n::tr;

/// `ProcessPicker::Match`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Match {
    /// `process_name`.
    Name,
    /// `process_path`.
    Path,
    /// `process_path_regex`.
    Folder,
}

impl Match {
    /// `ruleEditorMatchOf`.
    pub fn of_attr(attr: &str) -> Match {
        match attr {
            "process_name" => Match::Name,
            "process_path" => Match::Path,
            _ => Match::Folder,
        }
    }
}

/// `ProcessPickerProgram`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Program {
    pub name: String,
    pub path: String,
    pub services: Vec<String>,
    /// Why a typed file may not be what connects.
    pub note: String,
    pub browsed: bool,
    pub connected_now: bool,
    pub instances: usize,
    /// Epoch seconds; 0: never seen on the network.
    pub last_seen: i64,
}

impl Program {
    /// `systemOnly`: hidden unless "Everything" is chosen.
    pub fn system_only(&self) -> bool {
        if self.browsed || self.connected_now || self.last_seen > 0 {
            return false;
        }
        self.path.is_empty() || !self.services.is_empty() || is_system_program(&self.path)
    }
}

/// What `processPickerCollect` reads.
#[derive(Debug, Default)]
pub struct Sources {
    /// The connections open now: process, path.
    pub active: Vec<(String, String)>,
    /// Closed ones: process, path, closed at (epoch seconds).
    pub closed: Vec<(String, String, i64)>,
    /// `ListProcesses`: name, path, service.
    pub processes: Vec<(String, String, String)>,
    /// `GetAllAppMeta`: process name, last path, last seen.
    pub app_meta: Vec<(String, String, i64)>,
}

/// `processPickerAgo`.
fn ago(epoch: i64, now: i64) -> String {
    let ago = (now - epoch).max(0);
    if ago < 60 {
        tr("just now")
    } else if ago < 3600 {
        tr("%n min ago").replace("%n", &(ago / 60).to_string())
    } else if ago < 86400 {
        tr("%n h ago").replace("%n", &(ago / 3600).to_string())
    } else {
        tr("%n d ago").replace("%n", &(ago / 86400).to_string())
    }
}

/// `processPickerStatus`: the Activity column.
pub fn status(p: &Program, now: i64) -> String {
    let mut parts = Vec::new();
    if !p.services.is_empty() {
        parts.push(tr("Service: %1").replace("%1", &p.services.join(", ")));
    }
    if p.browsed {
        parts.push(tr("Chosen file"));
    }
    if p.connected_now {
        parts.push(tr("Connected now"));
    } else if p.last_seen > 0 {
        parts.push(tr("Seen %1").replace("%1", &ago(p.last_seen, now)));
    }
    if p.instances > 1 && p.services.is_empty() {
        parts.push(tr("Running (%1)").replace("%1", &p.instances.to_string()));
    } else if p.instances > 0 {
        parts.push(tr("Running"));
    }
    parts.join(" · ")
}

/// `processPickerCollect`: one program per path (or per name without one), connected ones first, then the most
/// recently seen, then by name.
pub fn collect(src: &Sources, now: i64) -> Vec<Program> {
    let mut order: Vec<String> = Vec::new();
    let mut by_key: HashMap<String, Program> = HashMap::new();
    let mut entry = |name: &str, path: &str| -> String {
        let key = if path.is_empty() {
            format!("n:{name}")
        } else {
            format!("p:{path}")
        };
        by_key.entry(key.clone()).or_insert_with(|| {
            order.push(key.clone());
            Program {
                name: name.to_owned(),
                path: path.to_owned(),
                ..Program::default()
            }
        });
        key
    };
    let mut keys = Vec::new();
    for (name, path) in src.active.iter().filter(|(n, _)| !n.is_empty()) {
        keys.push((entry(name, path), 0, now, String::new()));
    }
    for (name, path, closed) in src.closed.iter().filter(|(n, ..)| !n.is_empty()) {
        keys.push((entry(name, path), 1, *closed, String::new()));
    }
    for (name, path, service) in src.processes.iter().filter(|(n, ..)| !n.is_empty()) {
        keys.push((entry(name, path), 2, 0, service.clone()));
    }
    for (name, path, seen) in src.app_meta.iter() {
        if name.is_empty() || path.is_empty() {
            continue;
        }
        keys.push((entry(name, path), 3, *seen, String::new()));
    }
    for (key, kind, at, service) in keys {
        let p = by_key.get_mut(&key).expect("entry");
        match kind {
            0 => {
                p.connected_now = true;
                p.last_seen = now;
            }
            2 => {
                p.instances += 1;
                if !service.is_empty() && !p.services.contains(&service) {
                    p.services.push(service);
                }
            }
            _ => p.last_seen = p.last_seen.max(at),
        }
    }
    let mut programs: Vec<Program> = order
        .into_iter()
        .filter_map(|k| by_key.remove(&k))
        .collect();
    programs.sort_by(|a, b| {
        b.connected_now
            .cmp(&a.connected_now)
            .then(b.last_seen.cmp(&a.last_seen))
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            .then_with(|| a.path.cmp(&b.path))
    });
    programs
}

/// `ProcessPickerModel::setPrograms`: typed programs stay, first, over a reload.
pub fn keep_browsed(previous: &[Program], mut programs: Vec<Program>) -> Vec<Program> {
    for row in previous.iter().filter(|p| p.browsed) {
        match programs.iter_mut().find(|p| p.path == row.path) {
            Some(same) => {
                same.browsed = true;
                same.note = row.note.clone();
            }
            None => programs.insert(0, row.clone()),
        }
    }
    programs
}

/// `ProcessPickerFilter`: the rows shown, by index.
pub fn filter(programs: &[Program], everything: bool, needle: &str) -> Vec<usize> {
    let needle = needle.trim().to_lowercase();
    programs
        .iter()
        .enumerate()
        .filter(|(_, p)| everything || !p.system_only())
        .filter(|(_, p)| {
            needle.is_empty()
                || p.name.to_lowercase().contains(&needle)
                || p.path.to_lowercase().contains(&needle)
                || p.services
                    .iter()
                    .any(|s| s.to_lowercase().contains(&needle))
        })
        .map(|(i, _)| i)
        .collect()
}

/// `values`: what the rule gets for the chosen programs, each once.
pub fn values(chosen: &[&Program], kind: Match) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for p in chosen {
        let value = match kind {
            Match::Name => p.name.clone(),
            Match::Path => p.path.clone(),
            Match::Folder => folder_pattern(&p.path).0,
        };
        if !value.is_empty() && !out.contains(&value) {
            out.push(value);
        }
    }
    out
}

/// `chosenProgram`: the path, else the name.
pub fn chosen_program(p: &Program) -> String {
    if p.path.is_empty() {
        p.name.clone()
    } else {
        p.path.clone()
    }
}

/// `updateSummary`: what OK adds and what to beware of.
pub fn summary(chosen: &[&Program], kind: Match, choose_one: bool) -> String {
    if choose_one {
        return chosen.first().map_or_else(
            || tr("Select a program, or browse for one."),
            |p| chosen_program(p),
        );
    }
    let picked = values(chosen, kind);
    let mut lines = Vec::new();
    if chosen.is_empty() {
        lines.push(tr("Select one or more programs, or browse for one."));
    } else if !picked.is_empty() {
        const SHOWN: usize = 5;
        let mut list = picked[..picked.len().min(SHOWN)].join(", ");
        if picked.len() > SHOWN {
            list += &format!(
                " {}",
                tr("and %n more").replace("%n", &(picked.len() - SHOWN).to_string())
            );
        }
        lines.push(tr("Adds: %1").replace("%1", &list));
    }
    let mut warnings: Vec<String> = Vec::new();
    let mut warn = |w: String| {
        if !warnings.contains(&w) {
            warnings.push(w);
        }
    };
    for p in chosen {
        if !p.note.is_empty() {
            warn(p.note.clone());
        }
        if is_shared_host(&p.name) {
            warn(
                tr("%1 runs many unrelated programs, so the rule catches all of them.")
                    .replace("%1", &p.name),
            );
        }
        if kind == Match::Name {
            continue;
        }
        if p.path.is_empty() {
            warn(
                tr("The core could not read where %1 is, so it can only be matched by name.")
                    .replace("%1", &p.name),
            );
        } else if kind == Match::Path && has_versioned_folder(&p.path) {
            warn(
                tr("The path of %1 has a version number in it, so the rule stops matching after an update.")
                    .replace("%1", &p.name),
            );
        } else if kind == Match::Folder {
            let folder = folder_pattern(&p.path).1;
            if is_shared_folder(&folder) {
                warn(
                    tr("%1 holds many other programs, and the rule catches all of them.")
                        .replace("%1", &folder),
                );
            }
        }
    }
    if warnings.len() > 3 {
        warnings.truncate(3);
        warnings.push(tr("More warnings for the other selected programs."));
    }
    lines.extend(warnings);
    lines.join("\n")
}

// ---- ProcessRules --------------------------------------------------------------------------------

fn is_windows_path(path: &str) -> bool {
    if path.starts_with("\\\\") {
        return true;
    }
    let b: Vec<char> = path.chars().take(3).collect();
    b.len() == 3 && b[0].is_alphabetic() && b[1] == ':' && b[2] == '\\'
}

fn windows_dir(variable: &str, fallback: &str) -> String {
    let dir = std::env::var(variable).unwrap_or_else(|_| fallback.to_owned());
    dir.trim_end_matches('\\').to_owned()
}

static VERSION_NAME: LazyLock<fancy_regex::Regex> = LazyLock::new(|| {
    fancy_regex::Regex::new(r"^(?:app-|v)?\d+(?:\.\d+)+(?:[-+_.][0-9A-Za-z.]+)?$").expect("regex")
});
static WINDOWS_APPS_PACKAGE: LazyLock<fancy_regex::Regex> = LazyLock::new(|| {
    fancy_regex::Regex::new(r"^(.+?)_\d+(?:\.\d+)+_[^_]*__([0-9A-Za-z]+)$").expect("regex")
});
static SNAP_REVISION: LazyLock<fancy_regex::Regex> =
    LazyLock::new(|| fancy_regex::Regex::new(r"^(?:\d+|x\d+|current)$").expect("regex"));
static SHARED_HOST: LazyLock<fancy_regex::Regex> = LazyLock::new(|| {
    fancy_regex::Regex::new(concat!(
        r"(?i)^(?:python[0-9.]*w?|pythonw[0-9.]*|java|javaw|node|nodejs|bun|deno|ruby|perl|php|dotnet|pwsh|powershell|cmd|bash|sh|zsh|",
        r"svchost|dllhost|rundll32|msedgewebview2|wscript|cscript|mshta|electron|com\.apple\.webkit\.networking|nsurlsessiond)(?:\.exe)?$"
    ))
    .expect("regex")
});

fn matches(re: &fancy_regex::Regex, text: &str) -> bool {
    re.is_match(text).unwrap_or(false)
}

#[derive(PartialEq)]
enum Versioned {
    No,
    Folder,
    Package,
    AppImage,
}

/// `versionedPart`: `parts[i]` is a directory of the split path.
fn versioned_part(parts: &[&str], i: usize) -> Versioned {
    let part = parts[i];
    if i > 0
        && parts[i - 1].eq_ignore_ascii_case("WindowsApps")
        && matches(&WINDOWS_APPS_PACKAGE, part)
    {
        return Versioned::Package;
    }
    if part.starts_with(".mount_") && part.chars().count() > 13 {
        return Versioned::AppImage;
    }
    // /snap/<name>/<revision>/...
    if i == 3 && parts[0].is_empty() && parts[1] == "snap" && matches(&SNAP_REVISION, part) {
        return Versioned::Folder;
    }
    if matches(&VERSION_NAME, part) {
        Versioned::Folder
    } else {
        Versioned::No
    }
}

/// `QuoteMeta`.
pub fn quote_meta(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 8);
    for c in text.chars() {
        if r"\.+*?()|[]{}^$".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// `FolderPattern`: the `process_path_regex` for the program's app folder, and that folder.
pub fn folder_pattern(path: &str) -> (String, String) {
    let sep = if is_windows_path(path) { '\\' } else { '/' };
    let sep_pattern = quote_meta(&sep.to_string());
    let parts: Vec<&str> = path.split(sep).collect();
    if parts.len() < 2 {
        return (String::new(), String::new());
    }
    let join = |count: usize| parts[..count].join(&sep.to_string());
    let prefix = |count: usize| {
        let dir = join(count);
        (format!("^{}{sep_pattern}", quote_meta(&dir)), dir)
    };
    let last_dir = parts.len() - 2;
    for (i, part) in parts.iter().enumerate().take(last_dir + 1) {
        if part.to_lowercase().ends_with(".app") {
            return prefix(i + 1);
        }
    }
    for i in 1..=last_dir {
        match versioned_part(&parts, i) {
            Versioned::No => continue,
            Versioned::Folder => return prefix(i),
            Versioned::Package => {
                let caps = WINDOWS_APPS_PACKAGE
                    .captures(parts[i])
                    .ok()
                    .flatten()
                    .expect("package");
                let not_sep = format!("[^{sep_pattern}]+");
                let pattern = format!(
                    "{}{}{not_sep}{}{sep_pattern}",
                    prefix(i).0,
                    quote_meta(&format!("{}_", &caps[1])),
                    quote_meta(&format!("__{}", &caps[2]))
                );
                return (pattern, join(i + 1));
            }
            Versioned::AppImage => {
                // .mount_ + the first six letters of the image's name + six random ones.
                let keep: String = {
                    let chars: Vec<char> = parts[i].chars().collect();
                    chars[..chars.len() - 6].iter().collect()
                };
                let pattern = format!("{}{}[^/]*/", prefix(i).0, quote_meta(&keep));
                return (pattern, join(i + 1));
            }
        }
    }
    prefix(parts.len() - 1)
}

/// `HasVersionedFolder`.
pub fn has_versioned_folder(path: &str) -> bool {
    let parts: Vec<&str> = path
        .split(if is_windows_path(path) { '\\' } else { '/' })
        .collect();
    (1..parts.len().saturating_sub(1)).any(|i| versioned_part(&parts, i) != Versioned::No)
}

/// `IsSharedHost`: interpreters and hosts that run many unrelated programs.
pub fn is_shared_host(name: &str) -> bool {
    matches(&SHARED_HOST, name)
}

/// `IsSystemProgram`.
pub fn is_system_program(path: &str) -> bool {
    if is_windows_path(path) {
        let root = windows_dir("SystemRoot", "C:\\Windows");
        return path
            .to_lowercase()
            .starts_with(&format!("{}\\", root.to_lowercase()));
    }
    [
        "/usr/sbin/",
        "/sbin/",
        "/usr/lib/systemd/",
        "/lib/systemd/",
        "/usr/libexec/",
        "/System/",
        "/Library/Apple/",
    ]
    .iter()
    .any(|p| path.starts_with(p))
}

/// `IsSharedFolder`.
pub fn is_shared_folder(folder: &str) -> bool {
    if is_windows_path(folder) {
        let root = windows_dir("SystemRoot", "C:\\Windows");
        let shared = [
            root.clone(),
            format!("{root}\\System32"),
            format!("{root}\\SysWOW64"),
            windows_dir("ProgramFiles", "C:\\Program Files"),
            windows_dir("ProgramFiles(x86)", "C:\\Program Files (x86)"),
        ];
        return shared.iter().any(|d| d.eq_ignore_ascii_case(folder));
    }
    [
        "/usr/bin",
        "/bin",
        "/usr/sbin",
        "/sbin",
        "/usr/local/bin",
        "/usr/libexec",
        "/usr/lib",
        "/usr/lib64",
        "/opt",
        "/Applications",
        "/tmp",
    ]
    .contains(&folder)
}

/// `processPickerCanonical` for a typed path: the file it resolves to, and why it may not be what connects
/// (a script; on macOS an app bundle's main program).
pub fn typed_program(typed: &str) -> Program {
    let typed = typed.trim().trim_matches('"');
    #[cfg_attr(windows, allow(unused_mut))]
    let mut note = String::new();
    #[allow(unused_mut)]
    let mut file = typed.to_owned();
    #[cfg(target_os = "macos")]
    if file.to_lowercase().ends_with(".app") && std::path::Path::new(&file).is_dir() {
        let plist =
            std::fs::read_to_string(format!("{file}/Contents/Info.plist")).unwrap_or_default();
        if let Some(exe) = plist
            .split("<key>CFBundleExecutable</key>")
            .nth(1)
            .and_then(|r| r.split("<string>").nth(1))
            .and_then(|r| r.split("</string>").next())
            .filter(|e| !e.is_empty())
        {
            file = format!("{file}/Contents/MacOS/{exe}");
            note = tr("Apps like %1 often connect from helper programs inside the bundle; match by app folder to catch them too.").replace("%1", exe);
        }
    }
    let canonical = std::fs::canonicalize(&file)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| file.clone());
    // Windows' verbatim prefix is not what the core reports.
    let path = canonical
        .strip_prefix(r"\\?\")
        .map(str::to_owned)
        .unwrap_or(canonical);
    #[cfg(not(windows))]
    {
        use std::io::Read;
        let mut head = [0u8; 2];
        if std::fs::File::open(&path)
            .and_then(|mut f| f.read_exact(&mut head))
            .is_ok()
            && &head == b"#!"
        {
            let name = std::path::Path::new(&path)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            note = tr("%1 is a script: what connects is the interpreter that runs it, which other scripts share.")
                .replace("%1", &name);
        }
    }
    let name = std::path::Path::new(&path)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    Program {
        name,
        path,
        note,
        browsed: true,
        ..Program::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folders() {
        assert_eq!(
            folder_pattern("/opt/Foo/bin/foo"),
            (r"^/opt/Foo/bin/".to_owned(), "/opt/Foo/bin".to_owned())
        );
        assert_eq!(
            folder_pattern("/Applications/Slack.app/Contents/MacOS/Slack").0,
            r"^/Applications/Slack\.app/"
        );
        assert_eq!(
            folder_pattern(r"C:\Users\a\AppData\Local\Discord\app-1.0.9030\Discord.exe").0,
            r"^C:\\Users\\a\\AppData\\Local\\Discord\\"
        );
        assert_eq!(
            folder_pattern(
                r"C:\Program Files\WindowsApps\Microsoft.Foo_1.21.2911.0_x64__8wekyb3d8bbwe\foo.exe"
            )
            .0,
            r"^C:\\Program Files\\WindowsApps\\Microsoft\.Foo_[^\\]+__8wekyb3d8bbwe\\"
        );
        assert_eq!(
            folder_pattern("/tmp/.mount_FirefoXabc123/usr/lib/firefox").0,
            r"^/tmp/\.mount_FirefoX[^/]*/"
        );
        assert_eq!(
            folder_pattern("/snap/firefox/4793/usr/lib/firefox").1,
            "/snap/firefox"
        );
        assert_eq!(folder_pattern("foo"), (String::new(), String::new()));
        assert!(has_versioned_folder("/opt/app/v2.3.1/bin/app"));
        assert!(!has_versioned_folder("/usr/bin/curl"));
        assert!(is_shared_host("Python3.11"));
        assert!(is_shared_host("svchost.exe"));
        assert!(!is_shared_host("firefox"));
        assert!(is_system_program("/usr/sbin/sshd"));
        assert!(is_shared_folder("/usr/bin"));
    }

    #[test]
    fn collect_merge_and_order() {
        let src = Sources {
            active: vec![("curl".into(), "/usr/bin/curl".into())],
            closed: vec![("firefox".into(), "/usr/lib/firefox/firefox".into(), 900)],
            processes: vec![
                (
                    "firefox".into(),
                    "/usr/lib/firefox/firefox".into(),
                    String::new(),
                ),
                (
                    "firefox".into(),
                    "/usr/lib/firefox/firefox".into(),
                    String::new(),
                ),
                ("sshd".into(), "/usr/sbin/sshd".into(), String::new()),
                ("zsh".into(), "/usr/bin/zsh".into(), String::new()),
            ],
            app_meta: vec![("Telegram".into(), "/opt/Telegram/Telegram".into(), 500)],
        };
        let all = collect(&src, 1000);
        let names: Vec<_> = all.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["curl", "firefox", "Telegram", "sshd", "zsh"]);
        assert_eq!(all[1].instances, 2);
        assert_eq!(status(&all[1], 1000), "Seen 1 min ago · Running (2)");
        assert_eq!(status(&all[0], 1000), "Connected now");
        // sshd sits in a system folder and never connected: only under Everything.
        let shown: Vec<_> = filter(&all, false, "")
            .iter()
            .map(|&i| all[i].name.clone())
            .collect();
        assert_eq!(shown, ["curl", "firefox", "Telegram", "zsh"]);
        assert_eq!(filter(&all, true, "SSH"), [3]);
        let chosen = [&all[1], &all[2]];
        assert_eq!(values(&chosen, Match::Name), ["firefox", "Telegram"]);
        assert_eq!(
            values(&chosen, Match::Folder),
            [r"^/usr/lib/firefox/", r"^/opt/Telegram/"]
        );
        assert_eq!(
            summary(&[&all[4]], Match::Folder, false),
            "Adds: ^/usr/bin/\nzsh runs many unrelated programs, so the rule catches all of them.\n/usr/bin holds many other programs, and the rule catches all of them."
        );
        assert_eq!(
            summary(&[], Match::Path, true),
            "Select a program, or browse for one."
        );
        let typed = Program {
            name: "x".into(),
            path: "/x".into(),
            browsed: true,
            ..Program::default()
        };
        let kept = keep_browsed(&[typed], all);
        assert_eq!(kept[0].path, "/x");
    }

    #[cfg(unix)]
    #[test]
    fn typed_scripts() {
        let dir = std::env::temp_dir().join(format!("throne-pp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("run.sh");
        std::fs::write(&script, "#!/bin/sh\n").unwrap();
        let p = typed_program(&script.to_string_lossy());
        assert_eq!(p.name, "run.sh");
        assert!(p.note.contains("is a script"));
        assert!(p.browsed);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
