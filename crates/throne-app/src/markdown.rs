//! Release notes as `QTextBrowser::setMarkdown` shows them (`DialogUpdate`), cut down to what a Slint `Text`
//! can draw: one line per block (headings, paragraphs, list items, code, quotes, rules) with its inline
//! markup removed, and the block's http(s) links as clickable lines after it.

/// What a line is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `#` to `######`, or an underlined (setext) heading.
    Heading(u8),
    Paragraph,
    /// A list item at its nesting depth (0 = top level); `marker` holds its "•" or "1.".
    Item(u8),
    Code,
    Quote,
    Rule,
    /// A link of the block before it, indented as far as that block's text (a list item's depth + 1, else
    /// 0); `url` says where it goes.
    Link(u8),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    pub kind: Kind,
    /// The text without its markup; a list item's marker is in `marker`.
    pub text: String,
    pub marker: String,
    /// The whole block is strong (`**…**`).
    pub bold: bool,
    pub url: String,
}

impl Line {
    fn new(kind: Kind, text: String) -> Self {
        Self {
            kind,
            text,
            marker: String::new(),
            bold: false,
            url: String::new(),
        }
    }
}

/// A block's inline content: the shown text and its links (text, url).
#[derive(Debug, Default, PartialEq, Eq)]
struct Inline {
    text: String,
    links: Vec<(String, String)>,
    /// Every visible character sits inside `**…**` / `__…__`.
    bold: bool,
}

fn opens_web(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    lower.starts_with("https://") || lower.starts_with("http://")
}

/// `&amp;` and the like; numeric references too.
fn entity(s: &str) -> Option<(char, usize)> {
    let end = s.find(';').filter(|&e| e <= 10)?;
    let name = &s[1..end];
    let c = match name {
        "amp" => '&',
        "lt" => '<',
        "gt" => '>',
        "quot" => '"',
        "apos" => '\'',
        "nbsp" => '\u{a0}',
        _ => {
            let n = name.strip_prefix('#')?;
            let code = if let Some(hex) = n.strip_prefix(['x', 'X']) {
                u32::from_str_radix(hex, 16).ok()?
            } else {
                n.parse().ok()?
            };
            char::from_u32(code)?
        }
    };
    Some((c, end + 1))
}

/// A bare URL's end (GFM's autolink extension): up to whitespace or `<`, less trailing punctuation and an
/// unbalanced closing bracket.
fn bare_url_len(s: &str) -> usize {
    let mut end = s
        .find(|c: char| c.is_whitespace() || c == '<')
        .unwrap_or(s.len());
    loop {
        let trimmed =
            s[..end].trim_end_matches(['.', ',', ':', ';', '!', '?', '"', '\'', '*', '_', '~']);
        end = trimmed.len();
        if trimmed.ends_with(')') && trimmed.matches('(').count() < trimmed.matches(')').count() {
            end -= 1;
            continue;
        }
        return end;
    }
}

/// `[text](url "title")` at `s`: the text, url and length.
fn link_at(s: &str) -> Option<(String, String, usize)> {
    let mut depth = 0;
    let mut close = None;
    for (i, c) in s.char_indices().skip(1) {
        match c {
            '[' => depth += 1,
            ']' if depth == 0 => {
                close = Some(i);
                break;
            }
            ']' => depth -= 1,
            _ => {}
        }
    }
    let close = close?;
    let rest = s[close + 1..].strip_prefix('(')?;
    let end = rest.find(')')?;
    let target = rest[..end].trim();
    let url = target
        .split_once(char::is_whitespace)
        .map_or(target, |(u, _)| u)
        .trim_start_matches('<')
        .trim_end_matches('>');
    Some((
        s[1..close].to_owned(),
        url.to_owned(),
        close + 1 + 1 + end + 1,
    ))
}

/// Inline markup removed: emphasis markers, code spans, links (their text stays), images (their alt text),
/// autolinks, HTML tags, escapes and entities.
fn inline(src: &str) -> Inline {
    let mut out = Inline::default();
    let mut bold_depth = 0;
    let mut plain_outside_bold = false;
    let chars: Vec<(usize, char)> = src.char_indices().collect();
    let mut i = 0;
    let push_text = |out: &mut Inline, t: &str, bold_depth: i32, plain: &mut bool| {
        if bold_depth == 0 && t.chars().any(|c| !c.is_whitespace()) {
            *plain = true;
        }
        out.text.push_str(t);
    };
    while i < chars.len() {
        let (at, c) = chars[i];
        let rest = &src[at..];
        let prev = if i > 0 { Some(chars[i - 1].1) } else { None };
        match c {
            '\\' if i + 1 < chars.len() && chars[i + 1].1.is_ascii_punctuation() => {
                let t = chars[i + 1].1.to_string();
                push_text(&mut out, &t, bold_depth, &mut plain_outside_bold);
                i += 2;
                continue;
            }
            '`' => {
                let ticks = rest.chars().take_while(|&c| c == '`').count();
                let fence = &rest[..ticks];
                if let Some(end) = rest[ticks..].find(fence) {
                    let code = rest[ticks..ticks + end].trim();
                    push_text(&mut out, code, bold_depth, &mut plain_outside_bold);
                    let len = ticks + end + ticks;
                    i += src[at..at + len].chars().count();
                    continue;
                }
                push_text(&mut out, fence, bold_depth, &mut plain_outside_bold);
                i += ticks;
                continue;
            }
            '!' if rest.starts_with("![") => {
                if let Some((alt, _, len)) = link_at(&rest[1..]) {
                    push_text(
                        &mut out,
                        &inline(&alt).text,
                        bold_depth,
                        &mut plain_outside_bold,
                    );
                    i += src[at..at + 1 + len].chars().count();
                    continue;
                }
            }
            '[' => {
                if let Some((text, url, len)) = link_at(rest) {
                    let shown = inline(&text);
                    push_text(&mut out, &shown.text, bold_depth, &mut plain_outside_bold);
                    if opens_web(&url) {
                        out.links.push((shown.text, url));
                    }
                    i += rest[..len].chars().count();
                    continue;
                }
            }
            '<' => {
                if let Some(end) = rest.find('>') {
                    let inner = &rest[1..end];
                    if opens_web(inner) && !inner.contains(char::is_whitespace) {
                        push_text(&mut out, inner, bold_depth, &mut plain_outside_bold);
                        out.links.push((inner.to_owned(), inner.to_owned()));
                        i += rest[..=end].chars().count();
                        continue;
                    }
                    let tag = inner
                        .strip_prefix('/')
                        .unwrap_or(inner)
                        .to_ascii_lowercase();
                    if tag.starts_with(|c: char| c.is_ascii_alphabetic()) || inner.starts_with('!')
                    {
                        if tag == "br" || tag.starts_with("br ") || tag.starts_with("br/") {
                            out.text.push('\n');
                        }
                        i += rest[..=end].chars().count();
                        continue;
                    }
                }
            }
            '&' => {
                if let Some((c, len)) = entity(rest) {
                    push_text(
                        &mut out,
                        &c.to_string(),
                        bold_depth,
                        &mut plain_outside_bold,
                    );
                    i += rest[..len].chars().count();
                    continue;
                }
            }
            'h' | 'H' if opens_web(rest) && !prev.is_some_and(|p| p.is_alphanumeric()) => {
                let len = bare_url_len(rest);
                let url = &rest[..len];
                push_text(&mut out, url, bold_depth, &mut plain_outside_bold);
                out.links.push((url.to_owned(), url.to_owned()));
                i += url.chars().count();
                continue;
            }
            '*' | '_' => {
                let run = rest.chars().take_while(|&x| x == c).count();
                let next = chars.get(i + run).map(|&(_, n)| n);
                // An underscore inside a word (snake_case) is text, as in GFM.
                let intraword = c == '_'
                    && prev.is_some_and(|p| p.is_alphanumeric())
                    && next.is_some_and(|n| n.is_alphanumeric());
                // A lone marker between spaces ("2 * 3") is text too.
                let isolated =
                    prev.is_none_or(char::is_whitespace) && next.is_none_or(char::is_whitespace);
                if !intraword && !isolated {
                    if run >= 2 {
                        let opening = next.is_some_and(|n| !n.is_whitespace())
                            && (bold_depth == 0 || prev.is_none_or(|p| p.is_whitespace()));
                        bold_depth = if opening {
                            bold_depth + 1
                        } else {
                            (bold_depth - 1).max(0)
                        };
                    }
                    i += run;
                    continue;
                }
            }
            _ => {}
        }
        let mut buf = [0u8; 4];
        push_text(
            &mut out,
            c.encode_utf8(&mut buf),
            bold_depth,
            &mut plain_outside_bold,
        );
        i += 1;
    }
    out.bold = !plain_outside_bold && !out.text.trim().is_empty();
    out
}

fn is_rule(line: &str) -> bool {
    let t: String = line.chars().filter(|c| !c.is_whitespace()).collect();
    t.len() >= 3
        && ["-", "*", "_"]
            .iter()
            .any(|m| t.chars().all(|c| c.to_string() == *m))
}

/// A list item's start: its indent, marker and text.
fn list_item(line: &str) -> Option<(usize, String, &str)> {
    let indent = line.len() - line.trim_start().len();
    let t = line.trim_start();
    for bullet in ['-', '*', '+'] {
        if let Some(rest) = t.strip_prefix(bullet)
            && (rest.is_empty() || rest.starts_with([' ', '\t']))
        {
            let rest = rest.trim_start();
            // A task list's box.
            let rest = if let Some(r) = rest.strip_prefix("[ ] ") {
                return Some((indent, "☐".into(), r));
            } else if let Some(r) = rest
                .strip_prefix("[x] ")
                .or_else(|| rest.strip_prefix("[X] "))
            {
                return Some((indent, "☑".into(), r));
            } else {
                rest
            };
            return Some((indent, "•".into(), rest));
        }
    }
    let digits = t.chars().take_while(char::is_ascii_digit).count();
    if (1..=9).contains(&digits) {
        let rest = &t[digits..];
        for delim in ['.', ')'] {
            if let Some(r) = rest.strip_prefix(delim)
                && (r.is_empty() || r.starts_with([' ', '\t']))
            {
                return Some((indent, format!("{}{delim}", &t[..digits]), r.trim_start()));
            }
        }
    }
    None
}

fn heading(line: &str) -> Option<(u8, &str)> {
    let t = line.trim_start();
    if line.len() - t.len() > 3 {
        return None;
    }
    let level = t.chars().take_while(|&c| c == '#').count();
    if !(1..=6).contains(&level) {
        return None;
    }
    let rest = &t[level..];
    if !rest.is_empty() && !rest.starts_with([' ', '\t']) {
        return None;
    }
    let text = rest.trim();
    // A closing run of #s.
    let text = match text.trim_end_matches('#') {
        stripped if stripped.is_empty() || stripped.ends_with([' ', '\t']) => stripped.trim_end(),
        _ => text,
    };
    Some((level as u8, text))
}

fn table_row(line: &str) -> Option<Vec<String>> {
    let t = line.trim();
    if !t.starts_with('|') || t.len() < 2 {
        return None;
    }
    let inner = t.trim_start_matches('|').trim_end_matches('|');
    Some(inner.split('|').map(|c| c.trim().to_owned()).collect())
}

fn is_table_separator(cells: &[String]) -> bool {
    cells
        .iter()
        .all(|c| !c.is_empty() && c.chars().all(|ch| matches!(ch, '-' | ':' | ' ')))
}

/// A block in the making: its kind, list marker and source lines.
struct Pending {
    kind: Kind,
    marker: String,
    lines: Vec<String>,
    /// A list item's text indent: continuation lines indented this far belong to it.
    content_indent: usize,
}

fn finish(out: &mut Vec<Line>, block: Pending) {
    if block.kind == Kind::Code {
        out.push(Line::new(Kind::Code, block.lines.join("\n")));
        return;
    }
    let mut src = String::new();
    let mut hard = false;
    for (i, l) in block.lines.iter().enumerate() {
        if i > 0 {
            // A hard break (two trailing spaces or a backslash) or a soft one.
            src.push(if hard { '\n' } else { ' ' });
        }
        let t = l.trim();
        hard = l.ends_with("  ") || t.ends_with('\\');
        src.push_str(t.strip_suffix('\\').unwrap_or(t));
    }
    let shown = inline(&src);
    let text = shown.text.trim().to_owned();
    if text.is_empty() {
        return;
    }
    // A block that is nothing but its one link becomes that link.
    if let [(link_text, url)] = &shown.links[..]
        && link_text.trim() == text
        && !matches!(block.kind, Kind::Heading(_))
    {
        let mut line = Line::new(Kind::Link(0), text);
        line.marker = block.marker;
        line.url = url.clone();
        // A list item keeps its place in the list.
        if let Kind::Item(depth) = block.kind {
            line.kind = Kind::Item(depth);
        }
        out.push(line);
        return;
    }
    let mut line = Line::new(block.kind, text);
    line.marker = block.marker;
    line.bold = shown.bold;
    out.push(line);
    let indent = match block.kind {
        Kind::Item(depth) => depth.saturating_add(1),
        _ => 0,
    };
    for (text, url) in shown.links {
        let mut link = Line::new(Kind::Link(indent), text);
        link.url = url;
        out.push(link);
    }
}

/// The notes as lines, in order.
pub fn render(markdown: &str) -> Vec<Line> {
    let mut out = Vec::new();
    let mut pending: Option<Pending> = None;
    let mut fence: Option<String> = None;
    let flush = |out: &mut Vec<Line>, pending: &mut Option<Pending>| {
        if let Some(block) = pending.take() {
            finish(out, block);
        }
    };
    for raw in markdown.split('\n') {
        let line = raw.strip_suffix('\r').unwrap_or(raw).replace('\t', "    ");
        let trimmed = line.trim_start();
        if let Some(marker) = &fence {
            if trimmed.starts_with(marker.as_str())
                && trimmed
                    .trim_start_matches(marker.as_str())
                    .trim()
                    .is_empty()
            {
                fence = None;
                let block = pending.take().unwrap_or(Pending {
                    kind: Kind::Code,
                    marker: String::new(),
                    lines: Vec::new(),
                    content_indent: 0,
                });
                finish(&mut out, block);
            } else if let Some(block) = pending.as_mut() {
                block.lines.push(line.clone());
            }
            continue;
        }
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            flush(&mut out, &mut pending);
            let ch = trimmed.chars().next().unwrap_or('`');
            let run = trimmed.chars().take_while(|&c| c == ch).count();
            fence = Some(ch.to_string().repeat(run));
            pending = Some(Pending {
                kind: Kind::Code,
                marker: String::new(),
                lines: Vec::new(),
                content_indent: 0,
            });
            continue;
        }
        if trimmed.is_empty() {
            flush(&mut out, &mut pending);
            continue;
        }
        let indent = line.len() - trimmed.len();
        // Setext headings underline the paragraph before them.
        if let Some(block) = pending.as_mut()
            && block.kind == Kind::Paragraph
            && indent < 4
        {
            let t = trimmed.trim_end();
            let level = if !t.is_empty() && t.chars().all(|c| c == '=') {
                Some(1)
            } else if t.len() >= 2 && t.chars().all(|c| c == '-') {
                Some(2)
            } else {
                None
            };
            if let Some(level) = level {
                block.kind = Kind::Heading(level);
                flush(&mut out, &mut pending);
                continue;
            }
        }
        // Before a list item: "- - -" is a rule.
        if indent < 4 && is_rule(trimmed) {
            flush(&mut out, &mut pending);
            out.push(Line::new(Kind::Rule, String::new()));
            continue;
        }
        if let Some((level, text)) = heading(&line) {
            flush(&mut out, &mut pending);
            let mut block = Pending {
                kind: Kind::Heading(level),
                marker: String::new(),
                lines: vec![text.to_owned()],
                content_indent: 0,
            };
            block.lines.retain(|l| !l.is_empty());
            finish(&mut out, block);
            continue;
        }
        if let Some(quoted) = trimmed.strip_prefix('>') {
            let quoted = quoted.strip_prefix(' ').unwrap_or(quoted);
            match pending.as_mut() {
                Some(block) if block.kind == Kind::Quote => block.lines.push(quoted.to_owned()),
                _ => {
                    flush(&mut out, &mut pending);
                    pending = Some(Pending {
                        kind: Kind::Quote,
                        marker: String::new(),
                        lines: vec![quoted.to_owned()],
                        content_indent: 0,
                    });
                }
            }
            continue;
        }
        if let Some((item_indent, marker, text)) = list_item(&line) {
            // Nested by two spaces or more under the item before.
            let depth = match pending.as_ref().map(|p| (p.kind, p.content_indent)) {
                Some((Kind::Item(d), content)) if item_indent >= content => d.saturating_add(1),
                Some((Kind::Item(d), _)) => (item_indent / 2).min(usize::from(d)) as u8,
                _ => (item_indent / 2).min(6) as u8,
            };
            flush(&mut out, &mut pending);
            pending = Some(Pending {
                kind: Kind::Item(depth),
                content_indent: item_indent + marker.chars().count() + 1,
                marker,
                lines: vec![text.to_owned()],
            });
            continue;
        }
        if let Some(cells) = table_row(&line) {
            flush(&mut out, &mut pending);
            if !is_table_separator(&cells) {
                finish(
                    &mut out,
                    Pending {
                        kind: Kind::Paragraph,
                        marker: String::new(),
                        lines: vec![cells.join("  │  ")],
                        content_indent: 0,
                    },
                );
            }
            continue;
        }
        match pending.as_mut() {
            // A lazy continuation of a paragraph, quote or list item.
            Some(block) if block.kind != Kind::Code => block.lines.push(trimmed.to_owned()),
            _ => {
                flush(&mut out, &mut pending);
                pending = Some(Pending {
                    kind: Kind::Paragraph,
                    marker: String::new(),
                    lines: vec![trimmed.to_owned()],
                    content_indent: 0,
                });
            }
        }
    }
    flush(&mut out, &mut pending);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(lines: &[Line]) -> Vec<Kind> {
        lines.iter().map(|l| l.kind).collect()
    }

    #[test]
    fn blocks() {
        let md = "#### 1.0.1\n\nSome *fixes*:\nmore text\\\nnext\n\n- one\n- two with `code`\n  - nested\n1. first\n\n```\nlet a = 1;\n  b\n```\n\n> quoted\n> text\n\n---\n\nTitle\n=====\n";
        let lines = render(md);
        assert_eq!(
            kinds(&lines),
            [
                Kind::Heading(4),
                Kind::Paragraph,
                Kind::Item(0),
                Kind::Item(0),
                Kind::Item(1),
                Kind::Item(0),
                Kind::Code,
                Kind::Quote,
                Kind::Rule,
                Kind::Heading(1),
            ]
        );
        assert_eq!(lines[0].text, "1.0.1");
        assert_eq!(lines[1].text, "Some fixes: more text\nnext");
        assert_eq!(lines[2].marker, "•");
        assert_eq!(lines[3].text, "two with code");
        assert_eq!(lines[5].marker, "1.");
        assert_eq!(lines[6].text, "let a = 1;\n  b");
        assert_eq!(lines[7].text, "quoted text");
        assert_eq!(lines[9].text, "Title");
    }

    #[test]
    fn emphasis() {
        let l = inline("**Full Changelog**");
        assert_eq!(l.text, "Full Changelog");
        assert!(l.bold);
        let l = inline("**Note:** read this");
        assert_eq!(l.text, "Note: read this");
        assert!(!l.bold);
        assert_eq!(
            inline("snake_case_name and 2 * 3").text,
            "snake_case_name and 2 * 3"
        );
        assert_eq!(inline("_it_ and __b__ \\*x\\*").text, "it and b *x*");
        assert_eq!(
            inline("a &amp; b &#65;<br>c <b>d</b> 1 < 2 > 0").text,
            "a & b A\nc d 1 < 2 > 0"
        );
    }

    #[test]
    fn links() {
        let l = inline(
            "see [the docs](https://example.com/a \"t\") and https://x.org/p(1)., not [local](#x)",
        );
        assert_eq!(l.text, "see the docs and https://x.org/p(1)., not local");
        assert_eq!(
            l.links,
            [
                ("the docs".to_owned(), "https://example.com/a".to_owned()),
                (
                    "https://x.org/p(1)".to_owned(),
                    "https://x.org/p(1)".to_owned()
                ),
            ]
        );
        assert_eq!(inline("![logo](https://x/i.png)").text, "logo");
        assert_eq!(inline("<https://a.b/c>").links.len(), 1);

        let lines = render(
            "* Fix by @me in https://github.com/o/r/pull/1\n\n[Release](https://github.com/o/r)",
        );
        assert_eq!(kinds(&lines), [Kind::Item(0), Kind::Link(1), Kind::Link(0)]);
        assert_eq!(lines[1].url, "https://github.com/o/r/pull/1");
        assert_eq!(lines[2].text, "Release");
        assert_eq!(lines[2].url, "https://github.com/o/r");
        // An item that is only a link stays an item, and opens it.
        let lines = render("- https://a.b/c");
        assert_eq!(kinds(&lines), [Kind::Item(0)]);
        assert_eq!(lines[0].url, "https://a.b/c");
    }

    #[test]
    fn tables_and_headings() {
        let lines = render("| a | b |\n|---|:-:|\n| 1 | 2 |\n## Title ##\n#nospace\n\n- - -");
        assert_eq!(lines[0].text, "a  │  b");
        assert_eq!(lines[1].text, "1  │  2");
        assert_eq!(lines[2].kind, Kind::Heading(2));
        assert_eq!(lines[2].text, "Title");
        assert_eq!(lines[3].kind, Kind::Paragraph);
        assert_eq!(lines[4].kind, Kind::Rule);
    }
}
