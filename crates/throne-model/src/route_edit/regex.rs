//! `Validation::GoRegex` (`src/global/Validation.cpp`): a pattern the core's RE2 engine takes. A copy is judged
//! by PCRE where Go is laxer, then the RE2-only refusals are scanned for.

use std::collections::HashSet;

fn ascii_alnum(c: char) -> bool {
    c.is_ascii_alphanumeric()
}

fn digit(c: char) -> bool {
    c.is_ascii_digit()
}

fn hex_digit(c: char) -> bool {
    c.is_ascii_hexdigit()
}

fn find(p: &[char], needle: &[char], from: usize) -> Option<usize> {
    if needle.is_empty() || from > p.len() {
        return None;
    }
    (from..=p.len().saturating_sub(needle.len())).find(|&i| p[i..].starts_with(needle))
}

fn find_char(p: &[char], c: char, from: usize) -> Option<usize> {
    p.iter()
        .enumerate()
        .skip(from)
        .find(|(_, x)| **x == c)
        .map(|(i, _)| i)
}

/// `QString::mid(pos, n)`, clamped.
fn mid(p: &[char], pos: usize, n: usize) -> String {
    let start = pos.min(p.len());
    let end = pos.saturating_add(n).min(p.len());
    p[start..end].iter().collect()
}

fn from(p: &[char], pos: usize) -> String {
    p[pos.min(p.len())..].iter().collect()
}

/// `validationRe2Escape`: advances `i` past the escape, returns the offending token.
fn re2_escape(p: &[char], i: &mut usize, in_class: bool) -> String {
    let d = p[*i + 1];
    let escape = format!("\\{d}");
    let at = *i + 2;
    *i = at;
    if (d as u32) < 0x80 && !ascii_alnum(d) {
        return String::new();
    }
    match d {
        'p' | 'P' => {
            let mut name: Vec<char> = Vec::new();
            if at < p.len() && p[at] == '{' {
                let Some(close) = find_char(p, '}', at) else {
                    return String::new();
                };
                name = p[at + 1..close].to_vec();
                *i = close + 1;
            } else if at < p.len() {
                name = vec![p[at]];
                *i = at + 1;
            }
            let mut name: &[char] = &name;
            if name.first() == Some(&'^') {
                name = &name[1..];
            }
            while let Some(c) = name.first()
                && matches!(c, '_' | '-' | ' ')
            {
                name = &name[1..];
            }
            if name.first().is_some_and(|c| c.eq_ignore_ascii_case(&'X'))
                || name.iter().any(|c| matches!(c, '&' | ':' | '='))
            {
                return escape + &mid(p, at, *i - at);
            }
            String::new()
        }
        'x' => {
            if at < p.len() && p[at] == '{' {
                let Some(close) = find_char(p, '}', at) else {
                    *i = p.len();
                    return escape + &from(p, at);
                };
                *i = close + 1;
                let digits = &p[at + 1..close];
                let ok = !digits.is_empty()
                    && digits.iter().all(|c| hex_digit(*c))
                    && u32::from_str_radix(&digits.iter().collect::<String>(), 16)
                        .is_ok_and(|v| v <= 0x10FFFF);
                return if ok {
                    String::new()
                } else {
                    escape + &mid(p, at, *i - at)
                };
            }
            if at + 1 < p.len() && hex_digit(p[at]) && hex_digit(p[at + 1]) {
                *i = at + 2;
                return String::new();
            }
            escape + &mid(p, at, 2)
        }
        'd' | 'D' | 's' | 'S' | 'w' | 'W' | 'a' | 'f' | 'n' | 'r' | 't' | 'v' | '0' => {
            String::new()
        }
        'A' | 'b' | 'B' | 'z' if !in_class => String::new(),
        '1'..='7' if at < p.len() && ('0'..='7').contains(&p[at]) => String::new(),
        _ => escape,
    }
}

fn go_capture_name(name: &[char]) -> bool {
    !name.is_empty() && name.iter().all(|c| ascii_alnum(*c) || *c == '_')
}

struct Re2Group {
    bad: String,
    length: usize,
    opens: bool,
}

/// `validationRe2Group`: after "(?".
fn re2_group(rest: &[char]) -> Re2Group {
    let at = |k: usize| rest.get(k).copied().unwrap_or('\0');
    let token = |length: usize| Re2Group {
        bad: format!("(?{}", mid(rest, 0, length)),
        length: 0,
        opens: true,
    };
    let (c0, c1) = (at(0), at(1));
    if (c0 == 'P' && c1 == '<') || (c0 == '<' && c1 != '=' && c1 != '!') {
        let name_start = if c0 == 'P' { 2 } else { 1 };
        let close = find_char(rest, '>', 0);
        if let Some(close) = close
            && !go_capture_name(rest.get(name_start..close).unwrap_or(&[]))
        {
            return token(close + 1);
        }
        return Re2Group {
            bad: String::new(),
            length: close.map_or(0, |c| c + 1),
            opens: true,
        };
    }
    if c0 == '<' || (c0 == 'P' && (c1 == '=' || c1 == '>')) || (c0 == '-' && digit(c1)) {
        return token(2);
    }
    if matches!(
        c0,
        '=' | '!' | '>' | '(' | '#' | '|' | '\'' | 'R' | '&' | '+'
    ) || digit(c0)
    {
        return token(1);
    }
    let mut negated = false;
    let mut saw_flag = false;
    for (k, f) in rest.iter().enumerate() {
        match f {
            ':' | ')' => {
                if negated && !saw_flag {
                    return token(k + 1);
                }
                return Re2Group {
                    bad: String::new(),
                    length: k + 1,
                    opens: *f == ':',
                };
            }
            '-' => {
                if negated {
                    return token(k + 1);
                }
                negated = true;
                saw_flag = false;
            }
            'i' | 'm' | 's' | 'U' => saw_flag = true,
            _ => return token(k + 1),
        }
    }
    Re2Group {
        bad: String::new(),
        length: 0,
        opens: true,
    }
}

/// `validationRepeatEnd`: the exclusive end of a `{n}`, `{n,}` or `{n,m}` repeat at `i`, with min and max
/// (-1 when unbounded); `None` when the brace is a literal.
fn repeat_end(p: &[char], i: usize) -> Option<(usize, i64, i64)> {
    let mut j = i + 1;
    let number = |j: &mut usize| -> Option<i64> {
        let start = *j;
        while *j < p.len() && digit(p[*j]) {
            *j += 1;
        }
        if *j == start || (*j - start > 1 && p[start] == '0') {
            return None;
        }
        Some(if *j - start > 7 {
            100_000_000
        } else {
            p[start..*j].iter().collect::<String>().parse().unwrap_or(0)
        })
    };
    let min = number(&mut j)?;
    let mut max = min;
    if j < p.len() && p[j] == ',' {
        j += 1;
        if j < p.len() && p[j] == '}' {
            max = -1;
        } else {
            max = number(&mut j)?;
        }
    }
    if j >= p.len() || p[j] != '}' {
        return None;
    }
    Some((j + 1, min, max))
}

/// `validationGoOnlyProperty`: `unicode.CategoryAliases` and Assigned, which only Go knows.
fn go_only_property(name: &[char]) -> bool {
    const NAMES: &[&str] = &[
        "assigned",
        "casedletter",
        "closepunctuation",
        "cntrl",
        "combiningmark",
        "connectorpunctuation",
        "control",
        "currencysymbol",
        "dashpunctuation",
        "decimalnumber",
        "digit",
        "enclosingmark",
        "finalpunctuation",
        "format",
        "initialpunctuation",
        "letter",
        "letternumber",
        "lineseparator",
        "lowercaseletter",
        "mark",
        "mathsymbol",
        "modifierletter",
        "modifiersymbol",
        "nonspacingmark",
        "number",
        "openpunctuation",
        "other",
        "otherletter",
        "othernumber",
        "otherpunctuation",
        "othersymbol",
        "paragraphseparator",
        "privateuse",
        "punct",
        "punctuation",
        "separator",
        "spaceseparator",
        "spacingmark",
        "surrogate",
        "symbol",
        "titlecaseletter",
        "unassigned",
        "uppercaseletter",
    ];
    let mut canonical = String::new();
    for c in name {
        if matches!(c, '_' | '-' | ' ') {
            continue;
        }
        if !ascii_alnum(*c) {
            return false;
        }
        canonical.push(c.to_ascii_lowercase());
    }
    NAMES.contains(&canonical.as_str())
}

/// `validationPcreCopy`: a copy PCRE judges like Go where Go is laxer.
fn pcre_copy(p: &[char]) -> String {
    let n = p.len();
    let flag_groups_end = |mut i: usize| {
        while i + 1 < n && p[i] == '(' && p[i + 1] == '?' {
            let group = re2_group(&p[i + 2..]);
            if !group.bad.is_empty() || group.opens {
                break;
            }
            i += 2 + group.length;
        }
        i
    };
    let quantifier_end = |i: usize| -> Option<usize> {
        if i >= n {
            return None;
        }
        let mut end = None;
        if matches!(p[i], '*' | '+' | '?') {
            end = Some(i + 1);
        } else if p[i] == '{' {
            end = repeat_end(p, i).map(|(e, _, _)| e);
        }
        let mut end = end?;
        if end < n && (p[end] == '?' || p[end] == '+') {
            end += 1;
        }
        Some(end)
    };
    let mut out = String::new();
    let mut names: HashSet<String> = HashSet::new();
    let mut renamed = 0;
    let mut in_class = false;
    let mut after_class = false;
    let mut class_start = 0;
    let mut i = 0;
    let property = |i: &mut usize, out: &mut String| {
        let mut end = n.min(*i + 3);
        let mut name: &[char] = &p[(*i + 2).min(n)..end];
        if *i + 2 < n && p[*i + 2] == '{' {
            let Some(close) = find_char(p, '}', *i + 2) else {
                out.push_str(&from(p, *i));
                *i = n;
                return;
            };
            end = close + 1;
            name = &p[*i + 3..close];
        }
        if name.first() == Some(&'^') {
            name = &name[1..];
        }
        if go_only_property(name) {
            out.push_str("\\pL");
        } else {
            out.push_str(&mid(p, *i, end - *i));
        }
        *i = end;
    };
    let assertion = |i: &mut usize, out: &mut String, length: usize| {
        let token = mid(p, *i, length);
        *i += length;
        if quantifier_end(flag_groups_end(*i)).is_some() {
            out.push_str(&format!("(?:{token})"));
        } else {
            out.push_str(&token);
        }
    };
    while i < n {
        let c = p[i];
        if in_class {
            if c == '\\' && i + 1 < n {
                let d = p[i + 1];
                if d == 'p' || d == 'P' {
                    property(&mut i, &mut out);
                    after_class = true;
                    continue;
                }
                out.push_str(&mid(p, i, 2));
                i += 2;
                after_class = "dDsSwW".contains(d);
                continue;
            }
            if c == '['
                && i + 1 < n
                && p[i + 1] == ':'
                && let Some(end) = find(p, &[':', ']'], i + 2)
            {
                out.push_str(&mid(p, i, end + 2 - i));
                i = end + 2;
                after_class = true;
                continue;
            }
            if c == '-' && after_class {
                out.push_str("\\-");
            } else if c == '[' && i + 1 < n && (p[i + 1] == '.' || p[i + 1] == '=') {
                out.push_str("\\[");
            } else {
                if c == ']' && i > class_start {
                    in_class = false;
                }
                out.push(c);
            }
            after_class = false;
            i += 1;
            continue;
        }
        if c == '\\' && i + 1 < n {
            let d = p[i + 1];
            if d == 'Q' {
                let stop = find(p, &['\\', 'E'], i + 2).map_or(n, |e| e + 2);
                out.push_str(&mid(p, i, stop - i));
                i = stop;
            } else if d == 'p' || d == 'P' {
                property(&mut i, &mut out);
            } else if matches!(d, 'b' | 'B' | 'A' | 'z') {
                assertion(&mut i, &mut out, 2);
            } else if "xogkN".contains(d) && i + 2 < n && p[i + 2] == '{' {
                let stop = find_char(p, '}', i + 3).map_or(n, |c| c + 1);
                out.push_str(&mid(p, i, stop - i));
                i = stop;
            } else {
                out.push_str(&mid(p, i, 2));
                i += 2;
            }
            continue;
        }
        if c == '^' || c == '$' {
            assertion(&mut i, &mut out, 1);
            continue;
        }
        if c == '[' {
            out.push(c);
            i += 1;
            if i < n && p[i] == '^' {
                out.push(p[i]);
                i += 1;
            }
            if i < n && matches!(p[i], ':' | '.' | '=') {
                out.push('\\');
            }
            in_class = true;
            after_class = false;
            class_start = i;
            continue;
        }
        if c == '(' && i + 1 < n && p[i + 1] == '?' {
            let flags = flag_groups_end(i);
            if flags > i {
                if let Some(repeat) = quantifier_end(flags) {
                    out.push_str(&mid(p, flags, repeat - flags));
                    out.push_str(&mid(p, i, flags - i));
                    i = repeat;
                } else {
                    out.push_str(&mid(p, i, flags - i));
                    i = flags;
                }
                continue;
            }
            let rest = &p[i + 2..];
            let angle = rest.first() == Some(&'<')
                && !rest.starts_with(&['<', '='])
                && !rest.starts_with(&['<', '!']);
            let name_start = if rest.starts_with(&['P', '<']) {
                2
            } else if angle {
                1
            } else {
                0
            };
            let close = if name_start > 0 {
                find_char(rest, '>', 0)
            } else {
                None
            };
            if let Some(close) = close
                && close > name_start
            {
                let name: String = rest[name_start..close].iter().collect();
                let name_chars: Vec<char> = name.chars().collect();
                if go_capture_name(&name_chars)
                    && (digit(name_chars[0]) || name_chars.len() > 32 || names.contains(&name))
                {
                    let mut fresh;
                    loop {
                        renamed += 1;
                        fresh = format!("_{renamed}");
                        if !names.contains(&fresh) {
                            break;
                        }
                    }
                    names.insert(fresh.clone());
                    out.push_str(&mid(p, i, 2 + name_start));
                    out.push_str(&fresh);
                    out.push('>');
                } else {
                    names.insert(name);
                    out.push_str(&mid(p, i, 2 + close + 1));
                }
                i += 2 + close + 1;
                continue;
            }
            out.push_str(&mid(p, i, 2));
            i += 2;
            continue;
        }
        if c == '{' && repeat_end(p, i).is_none() {
            out.push_str("\\{");
            i += 1;
            continue;
        }
        out.push(c);
        i += 1;
    }
    out
}

/// `validationRe2Unsupported`.
fn re2_unsupported(p: &[char]) -> Option<String> {
    let unsupported = |token: &str| {
        Some(format!(
            "The core's regex engine (RE2) does not support \"{token}\"."
        ))
    };
    let too_many = || {
        Some("The core's regex engine (RE2) allows at most 1000 repetitions, counting nested repeats multiplied together.".to_owned())
    };
    let n = p.len();
    let mut groups: Vec<i64> = vec![1];
    let mut last: i64 = 0;
    let commit = |groups: &mut Vec<i64>, last: &mut i64| {
        let top = groups.last_mut().expect("a group");
        *top = (*top).max(*last);
        *last = 0;
    };
    let mut in_class = false;
    let mut class_start = 0;
    let mut i = 0;
    while i < n {
        let c = p[i];
        if c == '\\' {
            if i + 1 >= n {
                return None;
            }
            if !in_class {
                commit(&mut groups, &mut last);
                last = 1;
            }
            if !in_class && p[i + 1] == 'Q' {
                let end = find(p, &['\\', 'E'], i + 2)?;
                i = end + 2;
                continue;
            }
            let bad = re2_escape(p, &mut i, in_class);
            if !bad.is_empty() {
                return unsupported(&bad);
            }
            continue;
        }
        if in_class {
            if c == '['
                && i + 1 < n
                && p[i + 1] == ':'
                && let Some(end) = find(p, &[':', ']'], i + 2)
            {
                i = end + 2;
                continue;
            }
            if c == ']' && i > class_start {
                in_class = false;
            }
            i += 1;
            continue;
        }
        match c {
            '[' => {
                commit(&mut groups, &mut last);
                last = 1;
                in_class = true;
                i += 1;
                if i < n && p[i] == '^' {
                    i += 1;
                }
                class_start = i;
                continue;
            }
            '(' => {
                if i + 1 < n && p[i + 1] == '*' {
                    return match find_char(p, ')', i) {
                        None => unsupported(&mid(p, i, 2)),
                        Some(close) => unsupported(&mid(p, i, close - i + 1)),
                    };
                }
                commit(&mut groups, &mut last);
                if i + 1 < n && p[i + 1] == '?' {
                    let group = re2_group(&p[i + 2..]);
                    if !group.bad.is_empty() {
                        return unsupported(&group.bad);
                    }
                    if group.opens {
                        groups.push(1);
                    }
                    i += 2 + group.length;
                    continue;
                }
                groups.push(1);
                i += 1;
                continue;
            }
            ')' => {
                commit(&mut groups, &mut last);
                if groups.len() > 1 {
                    last = groups.pop().expect("a group");
                }
                i += 1;
                continue;
            }
            '|' => {
                commit(&mut groups, &mut last);
                i += 1;
                continue;
            }
            '*' | '+' | '?' => {
                if i + 1 < n && p[i + 1] == '+' {
                    return unsupported(&mid(p, i, 2));
                }
                i += 1;
                if i < n && p[i] == '?' {
                    i += 1;
                }
                continue;
            }
            '{' => {
                if let Some((end, min, max)) = repeat_end(p, i) {
                    if min > 1000 || max > 1000 {
                        return too_many();
                    }
                    if end < n && p[end] == '+' {
                        return unsupported(&mid(p, i, end - i + 1));
                    }
                    if max == 0 {
                        last = 1;
                    } else {
                        let m = if max < 0 { min } else { max };
                        if m > 1 {
                            last *= m;
                            if last > 1000 {
                                return too_many();
                            }
                        }
                    }
                    i = end;
                    if i < n && p[i] == '?' {
                        i += 1;
                    }
                    continue;
                }
            }
            _ => {}
        }
        commit(&mut groups, &mut last);
        last = 1;
        i += 1;
    }
    None
}

/// `QRegularExpression::errorString()` (PCRE2's wording) for the common mistakes fancy-regex reports.
pub(crate) fn pcre_message(e: &fancy_regex::Error) -> String {
    let text = e.to_string();
    let detail = text.split_once(": ").map_or(text.as_str(), |(_, d)| d);
    match detail {
        "Opening parenthesis without closing parenthesis" => "missing closing parenthesis",
        "General parsing error: end of string not reached" => "unmatched closing parenthesis",
        "Invalid character class" => "missing terminating ] for character class",
        "Target of repeat operator is invalid" => "quantifier does not follow a repeatable item",
        "Backslash without following character" => "\\ at end of pattern",
        "Could not parse group name" => "syntax error in subpattern name (missing terminator?)",
        "Invalid back reference" => "reference to non-existent subpattern",
        "Invalid codepoint for hex or unicode escape" => {
            "character code point value in \\x{} or \\o{} is too large"
        }
        other if other.starts_with("Invalid back reference") => {
            "reference to non-existent subpattern"
        }
        other => other,
    }
    .to_owned()
}

/// What PCRE2 reads differently from fancy-regex, settled before fancy-regex compiles the rest: leading
/// `(*VERB)` options are dropped, `\Q…\E` quoting becomes escaped literals, and a `{n,m}` repeat with n > m
/// is PCRE2's error. Returns the pattern to compile, or PCRE2's error text.
fn pcre_prepare(t: &str) -> Result<String, String> {
    let mut p: Vec<char> = t.chars().collect();
    // (*UTF), (*UCP), (*LIMIT_MATCH=10), ...: start-of-pattern options.
    while p.starts_with(&['(', '*']) {
        let Some(close) = find_char(&p, ')', 2) else {
            break;
        };
        let verb = &p[2..close];
        if verb.is_empty()
            || !verb
                .iter()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || matches!(c, '_' | '='))
        {
            break;
        }
        p.drain(..=close);
    }
    let mut out = String::new();
    let mut in_class = false;
    let mut i = 0;
    while i < p.len() {
        let c = p[i];
        if c == '\\' && i + 1 < p.len() {
            if p[i + 1] == 'Q' {
                let end = find(&p, &['\\', 'E'], i + 2).unwrap_or(p.len());
                for x in &p[i + 2..end] {
                    if "\\.+*?()|[]{}^$#&-~".contains(*x) {
                        out.push('\\');
                    }
                    out.push(*x);
                }
                i = (end + 2).min(p.len());
                continue;
            }
            if p[i + 1] == 'E' {
                i += 2;
                continue;
            }
            // The braces of \x{…}, \p{…} and the like belong to the escape.
            if "xogkNpP".contains(p[i + 1]) && p.get(i + 2) == Some(&'{') {
                let stop = find_char(&p, '}', i + 3).map_or(p.len(), |c| c + 1);
                out.extend(&p[i..stop]);
                i = stop;
                continue;
            }
            out.push(c);
            out.push(p[i + 1]);
            i += 2;
            continue;
        }
        if in_class {
            if c == ']' {
                in_class = false;
            }
        } else if c == '[' {
            in_class = true;
            out.push(c);
            i += 1;
            if p.get(i) == Some(&'^') {
                out.push('^');
                i += 1;
            }
            if p.get(i) == Some(&']') {
                out.push_str("\\]");
                i += 1;
            }
            continue;
        } else if c == '{'
            && let Some((_, min, max)) = repeat_end(&p, i)
        {
            if min > 65535 || max > 65535 {
                return Err("number too big in {} quantifier".into());
            }
            if max >= 0 && min > max {
                return Err("numbers out of order in {} quantifier".into());
            }
        }
        out.push(c);
        i += 1;
    }
    Ok(out)
}

/// `Validation::Regex`.
pub(crate) fn regex(pattern: &str) -> Option<String> {
    let t = pattern.trim();
    if t.is_empty() {
        return None;
    }
    let (message, _) = regex_error(t)?;
    Some(format!("Invalid regular expression: {message}."))
}

/// Where PCRE2 reports `message` in `p` (`QRegularExpression::patternErrorOffset`), in characters; `None` for an
/// error this scan does not place.
fn pcre_error_offset(p: &[char], message: &str) -> Option<usize> {
    if message.starts_with("missing closing parenthesis")
        || message.starts_with("missing terminating ]")
        || message.starts_with("\\ at end of pattern")
        || message.starts_with("syntax error in subpattern name")
    {
        return Some(p.len());
    }
    // Capture groups and their names, for the references.
    let mut groups = 0usize;
    let mut names: Vec<String> = Vec::new();
    let mut k = 0;
    while k < p.len() {
        match p[k] {
            '\\' => k += 1,
            '[' => {
                k += 1;
                if p.get(k) == Some(&'^') {
                    k += 1;
                }
                if p.get(k) == Some(&']') {
                    k += 1;
                }
                while k < p.len() && p[k] != ']' {
                    if p[k] == '\\' {
                        k += 1;
                    }
                    k += 1;
                }
            }
            '(' if p.get(k + 1) != Some(&'?') && p.get(k + 1) != Some(&'*') => groups += 1,
            '(' => {
                let rest = &p[k + 2..];
                let start = if rest.starts_with(&['P', '<']) {
                    Some(2)
                } else if (rest.first() == Some(&'<')
                    && !matches!(rest.get(1), Some('=') | Some('!')))
                    || rest.first() == Some(&'\'')
                {
                    Some(1)
                } else {
                    None
                };
                if let Some(start) = start {
                    groups += 1;
                    let close = if rest.first() == Some(&'\'') {
                        '\''
                    } else {
                        '>'
                    };
                    if let Some(end) = find_char(rest, close, start) {
                        names.push(rest[start..end].iter().collect());
                    }
                }
            }
            _ => {}
        }
        k += 1;
    }
    let mut depth = 0usize;
    // Whether the item before can take a quantifier, and how far into a quantifier we are (1: after one, 2: after
    // its lazy or possessive mark).
    let mut can_repeat = false;
    let mut quant = 0;
    let mut i = 0;
    while i < p.len() {
        let c = p[i];
        // An item that can take a quantifier ends at `next`.
        macro_rules! atom {
            ($next:expr) => {{
                let next = $next;
                i = next;
                can_repeat = true;
                quant = 0;
            }};
        }
        match c {
            '\\' if i + 1 >= p.len() => return Some(p.len()),
            '\\' => {
                let d = p[i + 1];
                match d {
                    'Q' => {
                        let end = find(p, &['\\', 'E'], i + 2).unwrap_or(p.len());
                        if end > i + 2 {
                            can_repeat = true;
                            quant = 0;
                        }
                        i = (end + 2).min(p.len());
                    }
                    'E' => i += 2,
                    'b' | 'B' | 'A' | 'z' | 'Z' | 'G' | 'K' => {
                        i += 2;
                        can_repeat = false;
                        quant = 0;
                    }
                    '1'..='9' => {
                        let mut j = i + 1;
                        while j < p.len() && digit(p[j]) {
                            j += 1;
                        }
                        let n: usize = p[i + 1..j].iter().collect::<String>().parse().unwrap_or(0);
                        if message.starts_with("reference to non-existent subpattern") && n > groups
                        {
                            return Some(i + 1);
                        }
                        atom!(j);
                    }
                    'k' | 'g' if matches!(p.get(i + 2), Some('<') | Some('{') | Some('\'')) => {
                        let close = match p[i + 2] {
                            '<' => '>',
                            '{' => '}',
                            _ => '\'',
                        };
                        let end = find_char(p, close, i + 3).unwrap_or(p.len());
                        let name: String = p[i + 3..end].iter().collect();
                        let missing = match name.parse::<usize>() {
                            Ok(n) => n > groups,
                            Err(_) => !names.contains(&name),
                        };
                        if message.starts_with("reference to non-existent subpattern") && missing {
                            return Some(i + 3);
                        }
                        atom!((end + 1).min(p.len()));
                    }
                    'x' | 'o' | 'p' | 'P' | 'N' if p.get(i + 2) == Some(&'{') => {
                        let end = find_char(p, '}', i + 3).unwrap_or(p.len());
                        if d == 'x'
                            && message.starts_with("character code point value")
                            && u32::from_str_radix(&p[i + 3..end].iter().collect::<String>(), 16)
                                .map_or(true, |v| v > 0x10FFFF)
                        {
                            return Some(end);
                        }
                        atom!((end + 1).min(p.len()));
                    }
                    _ => atom!(i + 2),
                }
            }
            '[' => {
                let mut j = i + 1;
                if p.get(j) == Some(&'^') {
                    j += 1;
                }
                if p.get(j) == Some(&']') {
                    j += 1;
                }
                let mut prev: Option<char> = None;
                while j < p.len() && p[j] != ']' {
                    let mut ch = p[j];
                    let at = j;
                    if ch == '\\' {
                        j += 1;
                        ch = p.get(j).copied().unwrap_or('\\');
                    }
                    // A range: "x-y" with y below x.
                    if ch == '-' && prev.is_some() && p.get(j + 1).is_some_and(|n| *n != ']') {
                        let hi = p[j + 1];
                        if hi != '\\'
                            && message.starts_with("range out of order")
                            && prev.is_some_and(|lo| lo > hi)
                        {
                            return Some(j + 1);
                        }
                        j += 2;
                        prev = None;
                        continue;
                    }
                    let _ = at;
                    prev = Some(ch);
                    j += 1;
                }
                if j >= p.len() {
                    return Some(p.len());
                }
                atom!(j + 1);
            }
            // `(*VERB)`.
            '(' if p.get(i + 1) == Some(&'*') => {
                i = find_char(p, ')', i + 2).map_or(p.len(), |e| e + 1);
            }
            '(' => {
                depth += 1;
                let mut j = i + 1;
                if p.get(j) == Some(&'?') {
                    j += 1;
                    // `(?i)`: options alone open nothing.
                    let mut k = j;
                    while k < p.len() && (p[k].is_ascii_alphabetic() || p[k] == '-' || p[k] == '^')
                    {
                        k += 1;
                    }
                    if k > j && p.get(k) == Some(&')') {
                        depth -= 1;
                        i = k + 1;
                        can_repeat = false;
                        quant = 0;
                        continue;
                    }
                    if k > j && p.get(k) == Some(&':') {
                        j = k + 1;
                    } else {
                        match (p.get(j), p.get(j + 1)) {
                            (Some(':' | '=' | '!' | '>' | '|'), _) => j += 1,
                            (Some('<'), Some('=' | '!')) => j += 2,
                            (Some('<' | '\''), _) | (Some('P'), Some('<')) => {
                                let close = if p[j] == '\'' { '\'' } else { '>' };
                                j = find_char(p, close, j + 1).map_or(p.len(), |e| e + 1);
                            }
                            (Some('P'), Some('=')) => {
                                let end = find_char(p, ')', j + 2).unwrap_or(p.len());
                                let name: String = p[j + 2..end].iter().collect();
                                if message.starts_with("reference to non-existent subpattern")
                                    && !names.contains(&name)
                                {
                                    return Some(j + 2);
                                }
                                depth -= 1;
                                atom!((end + 1).min(p.len()));
                                continue;
                            }
                            _ => {}
                        }
                    }
                }
                i = j;
                can_repeat = false;
                quant = 0;
            }
            ')' => {
                if depth == 0 {
                    return message
                        .starts_with("unmatched closing parenthesis")
                        .then_some(i);
                }
                depth -= 1;
                atom!(i + 1);
            }
            '|' | '^' | '$' => {
                i += 1;
                can_repeat = false;
                quant = 0;
            }
            '*' | '+' | '?' | '{' => {
                let end = if c == '{' {
                    match repeat_end(p, i) {
                        Some((end, min, max)) => {
                            if message.starts_with("number too big") && (min > 65535 || max > 65535)
                                || message.starts_with("numbers out of order")
                                    && max >= 0
                                    && min > max
                            {
                                return Some(end - 1);
                            }
                            end
                        }
                        // Not a repeat: a literal brace.
                        None => {
                            atom!(i + 1);
                            continue;
                        }
                    }
                } else {
                    i + 1
                };
                if quant == 1 && (c == '?' || c == '+') {
                    quant = 2;
                } else if !can_repeat || quant > 0 {
                    return message
                        .starts_with("quantifier does not follow")
                        .then_some(end - 1);
                } else {
                    quant = 1;
                }
                i = end;
            }
            _ => atom!(i + 1),
        }
    }
    None
}

/// `QRegularExpression::errorString()` and `patternErrorOffset()` of the trimmed pattern: PCRE2's message and
/// where it points, in UTF-16 code units as Qt counts them.
pub(crate) fn regex_error(pattern: &str) -> Option<(String, usize)> {
    let t = pattern.trim();
    if t.is_empty() {
        return None;
    }
    let p: Vec<char> = t.chars().collect();
    let (message, parse_at) = match pcre_prepare(t) {
        Err(message) => (message, None),
        Ok(prepared) => {
            let Some(e) = fancy_regex::Regex::new(&prepared).err() else {
                // fancy-regex repeats what PCRE2 calls unrepeatable ("^*", "(?i)+", "a{1}{2}").
                let message = "quantifier does not follow a repeatable item";
                let at = pcre_error_offset(&p, message)?;
                return Some((
                    message.to_owned(),
                    p[..at].iter().map(|c| c.len_utf16()).sum(),
                ));
            };
            // fancy-regex's byte position, of use only when nothing was rewritten.
            let at = match &e {
                fancy_regex::Error::ParseError(at, _) if prepared == t => {
                    Some(t[..(*at).min(t.len())].chars().count())
                }
                _ => None,
            };
            (pcre_message(&e), at)
        }
    };
    let at = pcre_error_offset(&p, &message)
        .or(parse_at)
        .unwrap_or(p.len())
        .min(p.len());
    Some((message, p[..at].iter().map(|c| c.len_utf16()).sum()))
}

/// `Validation::GoRegex`.
pub(crate) fn go_regex(pattern: &str) -> Option<String> {
    let t: Vec<char> = pattern.trim().chars().collect();
    if let Some(message) = regex(&pcre_copy(&t)) {
        return Some(message);
    }
    re2_unsupported(&t)
}

#[cfg(test)]
mod tests {
    use super::{go_regex, regex_error};

    /// Offsets libpcre2 reports for these patterns (UTF mode, so one unit per character here).
    #[test]
    fn pcre_offsets() {
        let at = regex_error;
        for (pattern, offset, message) in [
            ("(abc", 4, "missing closing parenthesis"),
            ("abc)", 3, "unmatched closing parenthesis"),
            ("a)b)", 1, "unmatched closing parenthesis"),
            ("[abc", 4, "missing terminating ] for character class"),
            ("[]a", 3, "missing terminating ] for character class"),
            ("*a", 0, "quantifier does not follow a repeatable item"),
            ("a**", 2, "quantifier does not follow a repeatable item"),
            ("x+++", 3, "quantifier does not follow a repeatable item"),
            ("^*", 1, "quantifier does not follow a repeatable item"),
            ("(?i)*", 4, "quantifier does not follow a repeatable item"),
            ("a|*", 2, "quantifier does not follow a repeatable item"),
            (
                "a{1,2}{3}",
                8,
                "quantifier does not follow a repeatable item",
            ),
            ("a{2,1}", 5, "numbers out of order in {} quantifier"),
            ("a{99999}", 7, "number too big in {} quantifier"),
            ("\\", 1, "\\ at end of pattern"),
            ("x\\1", 2, "reference to non-existent subpattern"),
            ("(a)(b)\\3", 7, "reference to non-existent subpattern"),
            (
                "\\x{110000}",
                9,
                "character code point value in \\x{} or \\o{} is too large",
            ),
            ("\\Qa)\\E)", 6, "unmatched closing parenthesis"),
        ] {
            assert_eq!(at(pattern), Some((message.to_owned(), offset)), "{pattern}");
        }
        // Qt counts UTF-16 units: an emoji is two.
        assert_eq!(regex_error("\u{1F600}(").map(|e| e.1), Some(3));
        assert_eq!(regex_error("ok|fine"), None);
        for valid in [
            r"\d+?",
            r"a{2}?",
            r"(?:a|b)+",
            r"[a-z]*",
            r"\p{L}+",
            r"(?<n>x)*\k<n>",
            r"(*UTF)a+",
            r"x{,3}",
            r"[[:alpha:]]+",
            r"(?i)abc",
            r"(?i:a)*",
            r"^\Q*\E+$",
            r"a++b*+",
        ] {
            assert_eq!(regex_error(valid), None, "{valid}");
        }
    }

    #[test]
    fn go_regex_checks() {
        assert_eq!(go_regex(r"^(www\.)?example\.com$"), None);
        assert_eq!(go_regex(r"\pL+"), None);
        assert_eq!(
            go_regex("(abc"),
            Some("Invalid regular expression: missing closing parenthesis.".into())
        );
        assert_eq!(
            go_regex(r"a(?=b)"),
            Some("The core's regex engine (RE2) does not support \"(?=\".".into())
        );
        assert_eq!(
            go_regex(r"a{2000}"),
            Some("The core's regex engine (RE2) allows at most 1000 repetitions, counting nested repeats multiplied together.".into())
        );
        assert_eq!(
            go_regex(r"(a{100}){100}"),
            Some("The core's regex engine (RE2) allows at most 1000 repetitions, counting nested repeats multiplied together.".into())
        );
        assert_eq!(go_regex(r"\Qa.b\E"), None);
        assert_eq!(
            go_regex(r"\x{110000}").as_deref(),
            Some(
                "Invalid regular expression: character code point value in \\x{} or \\o{} is too large."
            )
        );
        assert_eq!(
            go_regex("(*UTF)x").as_deref(),
            Some("The core's regex engine (RE2) does not support \"(*UTF)\".")
        );
        assert_eq!(
            go_regex("a{2,1}").as_deref(),
            Some("Invalid regular expression: numbers out of order in {} quantifier.")
        );
        assert_eq!(
            go_regex(r"\1"),
            Some("Invalid regular expression: reference to non-existent subpattern.".into())
        );
    }
}
