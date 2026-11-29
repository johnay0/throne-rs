//! `JsonCodeEdit::handleAutoEdit`: Enter keeps the line's indentation (and opens a block between braces), a
//! brace, bracket or quote is closed as it is typed, typing the closer that already follows steps over it, and
//! Backspace between an empty pair removes both. Offsets are byte offsets; the caller has no selection.

/// A key the editor hands over: what `KeyEvent.text` holds.
pub const RETURN: &str = "\n";
pub const BACKSPACE: &str = "\u{8}";

/// The text and the cursor after the edit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edited {
    pub text: String,
    pub cursor: usize,
}

fn line_start(text: &str, cursor: usize) -> usize {
    text[..cursor].rfind('\n').map_or(0, |i| i + 1)
}

/// The character before the cursor on its line (`charBeforeCursor`).
fn before(text: &str, cursor: usize) -> Option<char> {
    text[line_start(text, cursor)..cursor].chars().next_back()
}

/// The character after the cursor on its line (`charAfterCursor`).
fn after(text: &str, cursor: usize) -> Option<char> {
    text[cursor..].chars().next().filter(|c| *c != '\n')
}

fn insert(text: &str, cursor: usize, what: &str, moved: usize) -> Edited {
    let mut out = String::with_capacity(text.len() + what.len());
    out.push_str(&text[..cursor]);
    out.push_str(what);
    out.push_str(&text[cursor..]);
    Edited {
        text: out,
        cursor: cursor + moved,
    }
}

/// What `key` does at `cursor`: 1.4.5's typing aids, or the key's plain effect.
pub fn key(text: &str, cursor: usize, key: &str) -> Edited {
    let cursor = floor_boundary(text, cursor.min(text.len()));
    if key == RETURN || key == "\r" {
        let start = line_start(text, cursor);
        let indent: String = text[start..]
            .chars()
            .take_while(|c| *c == ' ' || *c == '\t')
            .collect();
        let (b, a) = (before(text, cursor), after(text, cursor));
        let pair = matches!((b, a), (Some('{'), Some('}')) | (Some('['), Some(']')));
        let opens = matches!(b, Some('{' | '['));
        return if pair {
            let what = format!("\n{indent}  \n{indent}");
            insert(text, cursor, &what, 1 + indent.len() + 2)
        } else if opens {
            let what = format!("\n{indent}  ");
            insert(text, cursor, &what, what.len())
        } else {
            let what = format!("\n{indent}");
            insert(text, cursor, &what, what.len())
        };
    }
    if key == BACKSPACE {
        let Some(b) = text[..cursor].chars().next_back() else {
            return Edited {
                text: text.to_owned(),
                cursor,
            };
        };
        let a = after(text, cursor);
        let pair = matches!(
            (before(text, cursor), a),
            (Some('{'), Some('}')) | (Some('['), Some(']')) | (Some('"'), Some('"'))
        );
        let start = cursor - b.len_utf8();
        let end = if pair { cursor + 1 } else { cursor };
        let mut out = text[..start].to_owned();
        out.push_str(&text[end..]);
        return Edited {
            text: out,
            cursor: start,
        };
    }
    let Some(typed) = key.chars().next() else {
        return Edited {
            text: text.to_owned(),
            cursor,
        };
    };
    if matches!(typed, '}' | ']' | '"') && after(text, cursor) == Some(typed) {
        return Edited {
            text: text.to_owned(),
            cursor: cursor + 1,
        };
    }
    if matches!(typed, '{' | '[' | '"')
        && !(typed == '"' && after(text, cursor).is_some_and(char::is_alphanumeric))
    {
        let close = match typed {
            '{' => '}',
            '[' => ']',
            _ => '"',
        };
        return insert(text, cursor, &format!("{typed}{close}"), 1);
    }
    insert(text, cursor, key, key.len())
}

/// The nearest character boundary at or before `at`.
pub fn floor_boundary(text: &str, mut at: usize) -> usize {
    at = at.min(text.len());
    while !text.is_char_boundary(at) {
        at -= 1;
    }
    at
}

/// `text[start..end]` replaced by `what`, the cursor `moved` bytes into it.
pub fn replace(text: &str, start: usize, end: usize, what: &str, moved: usize) -> Edited {
    let start = floor_boundary(text, start);
    let end = floor_boundary(text, end.max(start));
    let mut out = String::with_capacity(text.len() + what.len());
    out.push_str(&text[..start]);
    out.push_str(what);
    out.push_str(&text[end..]);
    Edited {
        text: out,
        cursor: start + moved.min(what.len()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(text: &str) -> (String, usize) {
        let c = text.find('|').unwrap();
        (text.replacen('|', "", 1), c)
    }

    fn run(before: &str, k: &str) -> String {
        let (t, c) = at(before);
        let e = key(&t, c, k);
        let mut s = e.text;
        s.insert(e.cursor, '|');
        s
    }

    #[test]
    fn enter_keeps_and_opens_indentation() {
        assert_eq!(run("  {|}", RETURN), "  {\n    |\n  }");
        assert_eq!(run("  [|", RETURN), "  [\n    |");
        assert_eq!(run("    \"a\": 1,|", RETURN), "    \"a\": 1,\n    |");
        assert_eq!(run("\t\"a\"|", RETURN), "\t\"a\"\n\t|");
    }

    #[test]
    fn pairs_close_and_step_over() {
        assert_eq!(run("{|", "["), "{[|]");
        assert_eq!(run("{|", "{"), "{{|}");
        assert_eq!(run("{|}", "\""), "{\"|\"}");
        assert_eq!(run("|abc", "\""), "\"|abc");
        assert_eq!(run("{\"a|\"}", "\""), "{\"a\"|}");
        assert_eq!(run("{|}", "}"), "{}|");
        assert_eq!(run("{|", "x"), "{x|");
        assert_eq!(run("é|", "x"), "éx|");
    }

    #[test]
    fn backspace_removes_empty_pairs() {
        assert_eq!(run("{[|]}", BACKSPACE), "{|}");
        assert_eq!(run("\"|\"", BACKSPACE), "|");
        assert_eq!(run("ab|c", BACKSPACE), "a|c");
        assert_eq!(run("é|", BACKSPACE), "|");
        assert_eq!(run("|x", BACKSPACE), "|x");
    }

    #[test]
    fn replacing() {
        let e = replace("{\"se\"}", 1, 5, "\"server\": ", 10);
        assert_eq!(e.text, "{\"server\": }");
        assert_eq!(e.cursor, 11);
    }
}
