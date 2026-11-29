//! The Logs tab's model (`mainwindow_log.cpp` and `LogHighlighter`): each line's level read from its sing-box,
//! Xray or Throne prefix (`ClassifyLogLine`), the colour runs the highlighter paints (`highlightBlock`), the
//! level chips' counts, the search (`applyLogSearch`: plain or regular expression, case sensitive or not, the
//! last valid pattern kept while one is half-typed), the "N / M" match count, follow mode with the lines held
//! while scrolled up (`m_logHeld`, "Jump to latest (N new)"), the line limit (`max_log_line`) and the colours
//! (`logLevelColors`, `connectionColors`). Nothing here touches the window; `controller::log_pane` shows it.

use std::collections::VecDeque;
use std::sync::OnceLock;

use fancy_regex::Regex;

/// `LogLevel`, in its order (the chips' bits).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Debug = 0,
    Info = 1,
    Warn = 2,
    Error = 3,
}

pub const ALL_LEVELS: u8 = 0x0F;

pub fn level_bit(level: Level) -> u8 {
    1 << level as u8
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Span {
    start: usize,
    len: usize,
}

#[derive(Debug, Default)]
struct Prefix {
    level: Option<Level>,
    time: Option<Span>,
    level_word: Option<Span>,
    counter: Option<Span>,
    connection: Option<Span>,
    id: Option<Span>,
    connection_id: u64,
    body_start: usize,
}

fn re(pattern: &str) -> Regex {
    Regex::new(pattern).expect("a valid built-in pattern")
}

/// sing-box: optional "-0700 date time", LEVEL, optional "[secs]" counter, optional "[id duration]", optional "tag: ".
fn sing_box_prefix() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        re(r"^(?:([+-][0-9]{4} [0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?) )?(TRACE|DEBUG|INFO|WARN|ERROR|FATAL|PANIC)(?=[\[ ]|$)(\[[0-9]+\])? ?(?:(\[([0-9]+) [0-9][0-9.m]*s\]) )?(?:[a-z][A-Za-z0-9_-]*(?:/[A-Za-z0-9_-]+)?(?:\[[^\]]*\])?: )?")
    })
}

/// Xray and Go's standard logger: "yyyy/mm/dd hh:mm:ss[.us]", optional "[Level]", "[id]" and "component/path: ".
fn xray_prefix() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        re(r"^([0-9]{4}/[0-9]{2}/[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?) (?:\[(Debug|Info|Warning|Error)\] )?(?:(\[([0-9]+)\]) )?(?:(?:[A-Za-z0-9_-]+/)+[A-Za-z0-9_-]+: )?")
    })
}

fn throne_parts() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| re(r"^\[([A-Za-z][A-Za-z ]{0,20})\] "))
}

fn body_tokens() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        re(r"(\b(?:NXDOMAIN|SERVFAIL|REFUSED|FORMERR|NOTIMP)\b)|(=> (?:reject|block)\b|\brejected\b)")
    })
}

fn level_from_word(word: &str) -> Level {
    let upper = word.to_ascii_uppercase();
    if upper == "DEBUG" || upper == "TRACE" {
        Level::Debug
    } else if upper.starts_with("WARN") {
        Level::Warn
    } else if upper.ends_with("ERROR") || upper == "FATAL" || upper == "PANIC" {
        Level::Error
    } else {
        Level::Info
    }
}

fn span(caps: &fancy_regex::Captures<str>, group: usize) -> Option<Span> {
    caps.get(group).map(|m| Span {
        start: m.start(),
        len: m.end() - m.start(),
    })
}

fn read_connection(p: &mut Prefix, caps: &fancy_regex::Captures<str>, bracket: usize, id: usize) {
    let Some(m) = caps.get(id) else { return };
    p.connection = span(caps, bracket);
    p.id = span(caps, id);
    p.connection_id = m.as_str().parse().unwrap_or_else(|_| {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        m.as_str().hash(&mut h);
        h.finish()
    });
}

fn parse_prefix(text: &str) -> Prefix {
    let mut p = Prefix::default();
    let Some(first) = text.chars().next() else {
        return p;
    };
    let caps = |re: &Regex| re.captures(text).ok().flatten();
    if first == '[' {
        if let Some(c) = caps(throne_parts()) {
            let whole = c.get(0).map_or(0, |m| m.end());
            p.level = Some(level_from_word(c.get(1).map_or("", |m| m.as_str())));
            p.level_word = Some(Span {
                start: 0,
                len: whole - 1,
            });
            p.body_start = whole;
        }
    } else if first.is_ascii_digit() {
        if let Some(c) = caps(xray_prefix()) {
            p.time = span(&c, 1);
            if let Some(m) = c.get(2) {
                p.level = Some(level_from_word(m.as_str()));
                p.level_word = span(&c, 2);
            }
            read_connection(&mut p, &c, 3, 4);
            p.body_start = c.get(0).map_or(0, |m| m.end());
        }
    } else if (first.is_uppercase() || first == '+' || first == '-')
        && let Some(c) = caps(sing_box_prefix())
    {
        p.time = span(&c, 1);
        p.level = Some(level_from_word(c.get(2).map_or("", |m| m.as_str())));
        p.level_word = span(&c, 2);
        p.counter = span(&c, 3);
        read_connection(&mut p, &c, 4, 5);
        p.body_start = c.get(0).map_or(0, |m| m.end());
    }
    p
}

/// `ClassifyLogLine`: Info when no prefix says otherwise.
pub fn classify(line: &str) -> Level {
    parse_prefix(line).level.unwrap_or(Level::Info)
}

/// What a run of text is painted with. `color` indexes `Colors::list` (0: the text's own colour).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Style {
    pub color: u8,
    pub bold: bool,
    /// A search hit: `searchFormat`'s background and foreground.
    pub hit: bool,
}

#[cfg_attr(not(test), allow(dead_code))]
pub const COLOR_TEXT: u8 = 0;
pub const COLOR_MUTED: u8 = 1;
pub const COLOR_INFO: u8 = 2;
pub const COLOR_WARN: u8 = 3;
pub const COLOR_ERROR: u8 = 4;
/// The first of `CONNECTION_COLORS` per-connection colours.
pub const COLOR_CONNECTION: u8 = 5;
pub const CONNECTION_COLORS: usize = 16;
/// The search hit's background and foreground.
pub const COLOR_HIT_BG: u8 = 21;
pub const COLOR_HIT_FG: u8 = 22;

/// `SyntaxHighlighter::highlightBlock`: the line cut into runs of one style each.
pub fn highlight(text: &str, search: Option<&Regex>) -> Vec<(String, Style)> {
    let mut styles = vec![Style::default(); text.len()];
    let paint = |s: Option<Span>, style: Style, styles: &mut Vec<Style>| {
        if let Some(s) = s {
            for st in styles.iter_mut().skip(s.start).take(s.len) {
                *st = style;
            }
        }
    };
    let p = parse_prefix(text);
    let level = p.level.unwrap_or(Level::Info);
    let muted = Style {
        color: COLOR_MUTED,
        ..Style::default()
    };
    paint(p.time, muted, &mut styles);
    let word = match level {
        Level::Debug => muted,
        Level::Info => Style {
            color: COLOR_INFO,
            ..Style::default()
        },
        Level::Warn => Style {
            color: COLOR_WARN,
            bold: true,
            hit: false,
        },
        Level::Error => Style {
            color: COLOR_ERROR,
            bold: true,
            hit: false,
        },
    };
    paint(p.level_word, word, &mut styles);
    paint(p.counter, muted, &mut styles);
    paint(p.connection, muted, &mut styles);
    paint(
        p.id,
        Style {
            color: COLOR_CONNECTION + (p.connection_id % CONNECTION_COLORS as u64) as u8,
            ..Style::default()
        },
        &mut styles,
    );
    let body = p.body_start.min(text.len());
    if matches!(level, Level::Warn | Level::Error) {
        // The cause trails the last ": "; a message without one is the cause itself.
        let from = match text.rfind(": ") {
            Some(colon) if colon >= body => colon + 2,
            _ => body,
        };
        let color = if level == Level::Warn {
            COLOR_WARN
        } else {
            COLOR_ERROR
        };
        if from < text.len() {
            paint(
                Some(Span {
                    start: from,
                    len: text.len() - from,
                }),
                Style {
                    color,
                    ..Style::default()
                },
                &mut styles,
            );
        }
    }
    for m in body_tokens().captures_iter(text).flatten() {
        let Some(whole) = m.get(0) else { continue };
        if whole.start() < body {
            continue;
        }
        let nxdomain = m.get(1).is_some_and(|g| g.as_str() == "NXDOMAIN");
        paint(
            Some(Span {
                start: whole.start(),
                len: whole.end() - whole.start(),
            }),
            Style {
                color: if nxdomain { COLOR_WARN } else { COLOR_ERROR },
                ..Style::default()
            },
            &mut styles,
        );
    }
    // Last, so search hits paint over the syntax colours.
    if let Some(search) = search {
        for m in search.find_iter(text).flatten() {
            if m.end() > m.start() {
                paint(
                    Some(Span {
                        start: m.start(),
                        len: m.end() - m.start(),
                    }),
                    Style {
                        color: COLOR_HIT_FG,
                        bold: false,
                        hit: true,
                    },
                    &mut styles,
                );
            }
        }
    }
    let mut runs: Vec<(String, Style)> = Vec::new();
    for (i, c) in text.char_indices() {
        let style = styles[i];
        match runs.last_mut() {
            Some((run, s)) if *s == style => run.push(c),
            _ => runs.push((c.to_string(), style)),
        }
    }
    runs
}

/// The search as `applyLogSearch` builds it: the pattern (escaped unless Regex is on), case-insensitive unless
/// Match case is on. `Ok(None)` without text; `Err` with the pattern's error while it is not valid.
pub fn compile_search(text: &str, match_case: bool, regex: bool) -> Result<Option<Search>, String> {
    if text.is_empty() {
        return Ok(None);
    }
    let pattern = if regex {
        text.to_owned()
    } else {
        fancy_regex::escape(text).into_owned()
    };
    let compiled = fancy_regex::RegexBuilder::new(&pattern)
        .case_insensitive(!match_case)
        .build()
        .map_err(|e| e.to_string())?;
    Ok(Some(Search {
        pattern,
        match_case,
        regex: compiled,
    }))
}

#[derive(Debug, Clone)]
pub struct Search {
    pattern: String,
    match_case: bool,
    pub regex: Regex,
}

impl PartialEq for Search {
    fn eq(&self, other: &Self) -> bool {
        self.pattern == other.pattern && self.match_case == other.match_case
    }
}

impl Search {
    fn matches(&self, text: &str) -> bool {
        self.regex.is_match(text).unwrap_or(false)
    }
}

/// `log_exclude_regex` joined by `|`, as `updateLogFilterFields` compiles it; `None` when empty or invalid.
pub fn exclude_pattern(patterns: &[String]) -> Option<Regex> {
    let joined = patterns.join("|");
    if joined.is_empty() {
        return None;
    }
    Regex::new(&joined).ok()
}

/// `shouldPrintLog`: blank lines and those the exclusion matches stay out of the window.
pub fn should_print(line: &str, hide: Option<&Regex>) -> bool {
    !line.trim().is_empty() && !hide.is_some_and(|h| h.is_match(line).unwrap_or(false))
}

/// `log_process_loop`'s line clean-up: each log line stays one row.
pub fn one_row(line: &str) -> String {
    line.chars()
        .map(|c| match c {
            '\r' | '\u{2029}' | '\u{fdd0}' | '\u{fdd1}' => ' ',
            c => c,
        })
        .collect()
}

#[derive(Debug, Clone)]
pub struct Line {
    pub text: String,
    pub level: Level,
    pub visible: bool,
}

/// What the view must do after a change.
#[derive(Debug, PartialEq)]
pub enum Update {
    /// Nothing visible changed (the status may have).
    Status,
    /// Drop this many rows from the top, then add these at the bottom.
    Append { drop: usize, lines: Vec<String> },
    /// Show these lines in place of all rows.
    Rebuild(Vec<String>),
}

/// The Logs tab's lines and filter (`m_logLines`, `m_logHeld`, `m_logLevelCounts`, `m_logSearch`, ...).
#[derive(Debug)]
pub struct LogModel {
    pub lines: VecDeque<Line>,
    pub held: VecDeque<String>,
    pub counts: [usize; 4],
    pub search: Option<Search>,
    /// The levels shown (`m_logLevelFilter`): every level while the bar is hidden.
    pub levels: u8,
    /// The chips' choice, kept while the bar is hidden (`m_logLevelChoice`).
    pub level_choice: u8,
    pub follow: bool,
    pub limit: usize,
}

impl Default for LogModel {
    fn default() -> Self {
        Self {
            lines: VecDeque::new(),
            held: VecDeque::new(),
            counts: [0; 4],
            search: None,
            levels: ALL_LEVELS,
            level_choice: ALL_LEVELS,
            follow: true,
            limit: 500,
        }
    }
}

impl LogModel {
    fn visible(&self, line: &Line) -> bool {
        self.levels & level_bit(line.level) != 0
            && self.search.as_ref().is_none_or(|s| s.matches(&line.text))
    }

    /// `pushLogLine`.
    fn push_line(&mut self, text: String) -> bool {
        let level = classify(&text);
        self.counts[level as usize] += 1;
        let mut line = Line {
            text,
            level,
            visible: true,
        };
        line.visible = self.visible(&line);
        let visible = line.visible;
        self.lines.push_back(line);
        visible
    }

    /// `trimLogLines`: the visible lines dropped.
    fn trim(&mut self) -> usize {
        let mut dropped = 0;
        while self.lines.len() > self.limit {
            if let Some(front) = self.lines.pop_front() {
                if front.visible {
                    dropped += 1;
                }
                self.counts[front.level as usize] -= 1;
            }
        }
        while self.held.len() > self.limit {
            self.held.pop_front();
        }
        dropped
    }

    /// `flush_log_batch`: new lines go through the hold queue, which only accumulates while scrolled up.
    pub fn add(&mut self, lines: Vec<String>) -> Update {
        self.held.extend(lines);
        while self.held.len() > self.limit {
            self.held.pop_front();
        }
        if self.follow {
            self.release()
        } else {
            Update::Status
        }
    }

    /// `releaseHeldLogs`: follow again, the held lines shown.
    pub fn release(&mut self) -> Update {
        self.follow = true;
        if self.held.is_empty() {
            return Update::Status;
        }
        let mut shown = Vec::new();
        for text in std::mem::take(&mut self.held) {
            if self.push_line(text.clone()) {
                shown.push(text);
            }
        }
        let drop = self.trim();
        Update::Append { drop, lines: shown }
    }

    /// `rebuildLogView`.
    fn rebuild(&mut self) -> Update {
        let mut shown = Vec::new();
        for i in 0..self.lines.len() {
            let visible = self.visible(&self.lines[i]);
            self.lines[i].visible = visible;
            if visible {
                shown.push(self.lines[i].text.clone());
            }
        }
        self.follow = true;
        Update::Rebuild(shown)
    }

    /// `applyLogSearch` once the pattern compiled: nothing when neither the search nor the levels changed.
    pub fn apply(&mut self, search: Option<Search>, levels: u8) -> Update {
        if search == self.search && levels == self.levels {
            return Update::Status;
        }
        self.search = search;
        self.levels = levels;
        // A new filter jumps to the newest results, so fold in whatever was held.
        for text in std::mem::take(&mut self.held) {
            self.push_line(text);
        }
        self.trim();
        self.rebuild()
    }

    /// The context menu's Clear.
    pub fn clear(&mut self) -> Update {
        self.lines.clear();
        self.held.clear();
        self.counts = [0; 4];
        self.follow = true;
        Update::Rebuild(Vec::new())
    }

    /// The bar's "N / M", empty while nothing filters.
    pub fn match_text(&self) -> String {
        if self.search.is_none() && self.levels == ALL_LEVELS {
            return String::new();
        }
        let matched = self.lines.iter().filter(|l| l.visible).count();
        format!("{matched} / {}", self.lines.len())
    }

    /// The jump button's text: "Jump to latest" or "Jump to latest (N new)".
    pub fn jump_text(&self) -> String {
        if self.held.is_empty() {
            crate::i18n::tr("Jump to latest")
        } else {
            crate::i18n::tr("Jump to latest (%1 new)").replace("%1", &self.held.len().to_string())
        }
    }
}

// ---- colours --------------------------------------------------------------------------------------------

/// An RGB colour with float channels in 0..=1.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Rgb(pub f64, pub f64, pub f64);

impl Rgb {
    pub fn from_u8(r: u8, g: u8, b: u8) -> Self {
        Rgb(r as f64 / 255.0, g as f64 / 255.0, b as f64 / 255.0)
    }

    pub fn to_u8(self) -> (u8, u8, u8) {
        let c = |v: f64| (v.clamp(0.0, 1.0) * 255.0).round() as u8;
        (c(self.0), c(self.1), c(self.2))
    }

    fn hsl(self) -> (f64, f64, f64) {
        let (r, g, b) = (self.0, self.1, self.2);
        let max = r.max(g).max(b);
        let min = r.min(g).min(b);
        let l = (max + min) / 2.0;
        if (max - min).abs() < f64::EPSILON {
            return (0.0, 0.0, l);
        }
        let d = max - min;
        let s = if l > 0.5 {
            d / (2.0 - max - min)
        } else {
            d / (max + min)
        };
        let h = if max == r {
            (g - b) / d + if g < b { 6.0 } else { 0.0 }
        } else if max == g {
            (b - r) / d + 2.0
        } else {
            (r - g) / d + 4.0
        };
        (h / 6.0, s, l)
    }

    fn from_hsl(h: f64, s: f64, l: f64) -> Self {
        if s <= 0.0 {
            return Rgb(l, l, l);
        }
        let q = if l < 0.5 {
            l * (1.0 + s)
        } else {
            l + s - l * s
        };
        let p = 2.0 * l - q;
        let f = |mut t: f64| {
            if t < 0.0 {
                t += 1.0;
            }
            if t > 1.0 {
                t -= 1.0;
            }
            if t < 1.0 / 6.0 {
                p + (q - p) * 6.0 * t
            } else if t < 0.5 {
                q
            } else if t < 2.0 / 3.0 {
                p + (q - p) * (2.0 / 3.0 - t) * 6.0
            } else {
                p
            }
        };
        Rgb(f(h + 1.0 / 3.0), f(h), f(h - 1.0 / 3.0))
    }

    fn luminance(self) -> f64 {
        let ch = |v: f64| {
            if v <= 0.03928 {
                v / 12.92
            } else {
                ((v + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * ch(self.0) + 0.7152 * ch(self.1) + 0.0722 * ch(self.2)
    }
}

fn contrast(a: Rgb, b: Rgb) -> f64 {
    let (la, lb) = (a.luminance(), b.luminance());
    (la.max(lb) + 0.05) / (la.min(lb) + 0.05)
}

/// `blendToward`.
fn blend(from: Rgb, to: Rgb, keep: f64) -> Rgb {
    Rgb(
        from.0 * keep + to.0 * (1.0 - keep),
        from.1 * keep + to.1 * (1.0 - keep),
        from.2 * keep + to.2 * (1.0 - keep),
    )
}

/// `separate` (`ContrastSeparated`): lightness walked away from the surface until the ratio is met.
fn separate(mut c: Rgb, surface: Rgb, target: f64) -> Rgb {
    let dir = if surface.luminance() > 0.5 { -1.0 } else { 1.0 };
    for _ in 0..24 {
        if contrast(c, surface) >= target {
            break;
        }
        let (h, s, l) = c.hsl();
        let next = ((l * 255.0).round() + dir * 10.0).clamp(0.0, 255.0) / 255.0;
        if (next - l).abs() < 1e-9 {
            break;
        }
        c = Rgb::from_hsl(h, s, next);
    }
    c
}

/// `mixColors`.
fn mix(a: Rgb, b: Rgb, amount: f64) -> Rgb {
    Rgb(
        a.0 + (b.0 - a.0) * amount,
        a.1 + (b.1 - a.1) * amount,
        a.2 + (b.2 - a.2) * amount,
    )
}

/// `calmLogColor`: desaturated and drawn toward the text colour.
fn calm(color: Rgb, text: Rgb, max_saturation: f64) -> Rgb {
    let (h, s, l) = color.hsl();
    mix(Rgb::from_hsl(h, s.min(max_saturation), l), text, 0.2)
}

/// Every colour the log paints with, indexed by `Style::color` (`logLevelColors`, `connectionColors` and the
/// search hit's): index 0 is the text's own colour.
pub fn colors(surface: Rgb, on_surface: Rgb) -> Vec<Rgb> {
    let muted = separate(blend(on_surface, surface, 0.62), surface, 4.0);
    let info = separate(Rgb::from_u8(0x32, 0x99, 0xFF), surface, 4.0);
    let warning = separate(Rgb::from_u8(0xE0, 0x9B, 0x1A), surface, 3.0);
    let danger = separate(Rgb::from_u8(0xC6, 0x28, 0x28), surface, 4.5);
    let mut list = vec![
        on_surface,
        muted,
        calm(info, on_surface, 0.38),
        calm(warning, on_surface, 0.55),
        calm(danger, on_surface, 0.55),
    ];
    let dark = surface.hsl().2 < 0.5;
    let lightness = if dark { 0.66 } else { 0.42 };
    for i in 0..CONNECTION_COLORS {
        let hue = Rgb::from_hsl(i as f64 / CONNECTION_COLORS as f64, 0.5, lightness);
        list.push(separate(hue, surface, 4.0));
    }
    debug_assert_eq!(list.len(), COLOR_HIT_BG as usize);
    if dark {
        list.push(Rgb::from_u8(150, 110, 0));
        list.push(Rgb::from_u8(255, 255, 255));
    } else {
        list.push(Rgb::from_u8(255, 225, 90));
        list.push(Rgb::from_u8(0, 0, 0));
    }
    list
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(runs: &[(String, Style)]) -> Vec<&str> {
        runs.iter().map(|(t, _)| t.as_str()).collect()
    }

    #[test]
    fn levels_from_prefixes() {
        assert_eq!(
            classify("+0800 2026-11-29 10:00:00 ERROR [123 1.2s] dns: lookup failed"),
            Level::Error
        );
        assert_eq!(classify("DEBUG[0012] router: match"), Level::Debug);
        assert_eq!(classify("WARN inbound/mixed[mixed-in]: x"), Level::Warn);
        assert_eq!(
            classify("2026/11/29 10:00:00 [Warning] [42] app/dns: slow"),
            Level::Warn
        );
        assert_eq!(classify("2026/11/29 10:00:00 core started"), Level::Info);
        assert_eq!(
            classify("[ERROR] Closing connections failed: x"),
            Level::Error
        );
        assert_eq!(classify("[Routing] note"), Level::Info);
        assert_eq!(classify("[Warning] careful"), Level::Warn);
        assert_eq!(classify("plain text"), Level::Info);
        assert_eq!(classify("INFOMATION"), Level::Info);
        assert_eq!(classify(""), Level::Info);
    }

    #[test]
    fn highlighted_runs() {
        let line = "+0800 2026-11-29 10:00:00 ERROR [77 1.2s] outbound/direct: dial tcp: connection refused";
        let runs = highlight(line, None);
        assert_eq!(runs.iter().map(|(t, _)| t.len()).sum::<usize>(), line.len());
        let style_of = |needle: &str| {
            runs.iter()
                .find(|(t, _)| t.contains(needle))
                .map(|(_, s)| *s)
                .unwrap()
        };
        assert_eq!(style_of("2026").color, COLOR_MUTED);
        let error = style_of("ERROR");
        assert_eq!((error.color, error.bold), (COLOR_ERROR, true));
        assert_eq!(
            style_of("77").color,
            COLOR_CONNECTION + (77 % CONNECTION_COLORS) as u8
        );
        assert_eq!(style_of("connection refused").color, COLOR_ERROR);
        assert_eq!(style_of("dial tcp").color, COLOR_TEXT);

        let dns = highlight("INFO dns: exchanged NXDOMAIN for a.example", None);
        let nx = dns.iter().find(|(t, _)| t == "NXDOMAIN").unwrap().1;
        assert_eq!(nx.color, COLOR_WARN);
        let reject = highlight("INFO router: match => reject", None);
        assert_eq!(reject.last().unwrap().0, "=> reject");
        assert_eq!(reject.last().unwrap().1.color, COLOR_ERROR);
    }

    #[test]
    fn search_hits_paint_last() {
        let s = compile_search("err", false, false).unwrap().unwrap();
        let runs = highlight("[ERROR] an error", Some(&s.regex));
        assert_eq!(texts(&runs), ["[", "ERR", "OR]", " ", "an ", "err", "or"]);
        assert!(runs[1].1.hit && runs[5].1.hit);
        assert_eq!((runs[2].1.color, runs[2].1.bold), (COLOR_ERROR, true));
        assert_eq!((runs[4].1.color, runs[4].1.bold), (COLOR_ERROR, false));
        // Multibyte text keeps its characters whole.
        let s = compile_search("é", true, false).unwrap().unwrap();
        let runs = highlight("café ok", Some(&s.regex));
        assert_eq!(texts(&runs), ["caf", "é", " ok"]);
    }

    #[test]
    fn search_options() {
        assert!(compile_search("", true, true).unwrap().is_none());
        let plain = compile_search("a.c", true, false).unwrap().unwrap();
        assert!(plain.matches("xa.c") && !plain.matches("abc"));
        let regex = compile_search("a.c", true, true).unwrap().unwrap();
        assert!(regex.matches("abc"));
        let case = compile_search("ABC", true, false).unwrap().unwrap();
        assert!(!case.matches("abc"));
        let nocase = compile_search("ABC", false, false).unwrap().unwrap();
        assert!(nocase.matches("abc"));
        assert!(compile_search("a(", false, true).is_err());
        assert!(compile_search("a(", false, false).is_ok());
    }

    #[test]
    fn exclusion() {
        let hide = exclude_pattern(&["foo|bar".into()]).unwrap();
        assert!(!should_print("a foo b", Some(&hide)));
        assert!(should_print("a baz b", Some(&hide)));
        assert!(!should_print("   ", None));
        assert!(exclude_pattern(&[]).is_none());
        assert!(exclude_pattern(&["(".into()]).is_none());
        assert_eq!(one_row("a\rb\u{2029}c"), "a b c");
    }

    fn lines(n: std::ops::Range<usize>) -> Vec<String> {
        n.map(|i| {
            if i % 2 == 0 {
                format!("[ERROR] line {i}")
            } else {
                format!("line {i}")
            }
        })
        .collect()
    }

    #[test]
    fn follow_hold_and_limit() {
        let mut m = LogModel {
            limit: 5,
            ..LogModel::default()
        };
        assert_eq!(
            m.add(lines(0..3)),
            Update::Append {
                drop: 0,
                lines: lines(0..3)
            }
        );
        assert_eq!(
            m.add(lines(3..7)),
            Update::Append {
                drop: 2,
                lines: lines(3..7)
            }
        );
        assert_eq!(m.lines.len(), 5);
        assert_eq!(m.counts, [0, 2, 0, 3]);
        // Scrolled up: lines are held, the newest `limit` kept.
        m.follow = false;
        assert_eq!(m.add(lines(7..14)), Update::Status);
        assert_eq!(m.held.len(), 5);
        assert_eq!(m.jump_text(), "Jump to latest (5 new)");
        let Update::Append { drop, lines: shown } = m.release() else {
            panic!()
        };
        assert_eq!((drop, shown), (5, lines(9..14)));
        assert!(m.follow);
        assert_eq!(m.jump_text(), "Jump to latest");
    }

    #[test]
    fn filters_and_counts() {
        let mut m = LogModel::default();
        m.add(lines(0..10));
        assert_eq!(m.match_text(), "");
        let errors = level_bit(Level::Error);
        let Update::Rebuild(shown) = m.apply(None, errors) else {
            panic!()
        };
        assert_eq!(shown.len(), 5);
        assert_eq!(m.match_text(), "5 / 10");
        let s = compile_search("line 1", false, false).unwrap();
        let Update::Rebuild(shown) = m.apply(s.clone(), ALL_LEVELS) else {
            panic!()
        };
        assert_eq!(shown, ["line 1"]);
        assert_eq!(m.match_text(), "1 / 10");
        // The same filter again changes nothing.
        assert_eq!(m.apply(s, ALL_LEVELS), Update::Status);
        // New lines are filtered as they come.
        let Update::Append { lines: added, .. } = m.add(vec!["line 1x".into(), "other".into()])
        else {
            panic!()
        };
        assert_eq!(added, ["line 1x"]);
        assert_eq!(m.clear(), Update::Rebuild(Vec::new()));
        assert_eq!(m.counts, [0; 4]);
    }

    #[test]
    fn palette() {
        let light = colors(Rgb::from_u8(0xEF, 0xEF, 0xEF), Rgb::from_u8(0, 0, 0));
        let dark = colors(
            Rgb::from_u8(0x1E, 0x1E, 0x1E),
            Rgb::from_u8(0xE6, 0xE6, 0xE6),
        );
        assert_eq!(light.len(), COLOR_HIT_FG as usize + 1);
        assert_eq!(dark.len(), light.len());
        let surface = Rgb::from_u8(0xEF, 0xEF, 0xEF);
        for c in &light[COLOR_CONNECTION as usize..COLOR_HIT_BG as usize] {
            assert!(contrast(*c, surface) >= 3.9);
        }
        assert_eq!(light[COLOR_HIT_BG as usize].to_u8(), (255, 225, 90));
        assert_eq!(dark[COLOR_HIT_BG as usize].to_u8(), (150, 110, 0));
        let (h, s, l) = Rgb::from_u8(0x32, 0x99, 0xFF).hsl();
        assert_eq!(Rgb::from_hsl(h, s, l).to_u8(), (0x32, 0x99, 0xFF));
    }
}
