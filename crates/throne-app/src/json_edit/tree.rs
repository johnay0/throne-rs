//! `JsonEdit::Parse` (JsonTree.cpp): a tolerant JSON reader that keeps where every value and key sits, so the
//! schema checks can point at them. Comments are skipped as whitespace. Offsets are byte offsets into the text
//! (1.4.5 counts UTF-16 units; the lines are the same, and `line_column` gives 1.4.5's columns).

use crate::i18n::tr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ValueType {
    Null,
    Bool,
    Number,
    String,
    Array,
    Object,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Span {
    pub offset: usize,
    pub length: usize,
}

impl Span {
    pub const fn new(offset: usize, length: usize) -> Self {
        Self { offset, length }
    }
}

#[derive(Debug, Clone)]
pub struct Node {
    pub kind: ValueType,
    pub span: Span,
    pub boolean: bool,
    pub number: f64,
    pub integral: bool,
    pub string: String,
    pub keys: Vec<String>,
    pub key_spans: Vec<Span>,
    pub members: Vec<Node>,
    pub elements: Vec<Node>,
}

impl Default for Node {
    fn default() -> Self {
        Self {
            kind: ValueType::Null,
            span: Span::default(),
            boolean: false,
            number: 0.0,
            integral: false,
            string: String::new(),
            keys: Vec::new(),
            key_spans: Vec::new(),
            members: Vec::new(),
            elements: Vec::new(),
        }
    }
}

impl Node {
    /// `indexOfKey`: the last member with this key, as a duplicate key overrides the earlier one.
    pub fn index_of_key(&self, key: &str) -> Option<usize> {
        self.keys.iter().rposition(|k| k == key)
    }

    pub fn member(&self, key: &str) -> Option<&Node> {
        self.index_of_key(key).map(|i| &self.members[i])
    }

    /// The value as `serde_json` holds it (`jsonOf`); a later duplicate key wins.
    pub fn to_json(&self) -> serde_json::Value {
        use serde_json::Value;
        match self.kind {
            ValueType::Null => Value::Null,
            ValueType::Bool => Value::Bool(self.boolean),
            ValueType::Number => {
                if self.integral && self.number.abs() < 9.0e15 {
                    Value::from(self.number as i64)
                } else {
                    serde_json::Number::from_f64(self.number).map_or(Value::Null, Value::Number)
                }
            }
            ValueType::String => Value::String(self.string.clone()),
            ValueType::Array => Value::Array(self.elements.iter().map(Node::to_json).collect()),
            ValueType::Object => Value::Object(
                self.keys
                    .iter()
                    .zip(&self.members)
                    .map(|(k, v)| (k.clone(), v.to_json()))
                    .collect(),
            ),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ParseResult {
    pub ok: bool,
    pub root: Node,
    pub error: String,
    pub error_span: Span,
}

/// `TypeName`.
pub fn type_name(kind: ValueType) -> String {
    tr(match kind {
        ValueType::Null => "null",
        ValueType::Bool => "boolean",
        ValueType::Number => "number",
        ValueType::String => "string",
        ValueType::Array => "array",
        ValueType::Object => "object",
    })
}

/// `OffsetToLineColumn`: 1-based line and column (in UTF-16 units, as 1.4.5 counts) of a byte offset.
pub fn line_column(text: &str, offset: usize) -> (usize, usize) {
    let mut line = 1;
    let mut column = 1;
    for (i, c) in text.char_indices() {
        if i >= offset {
            break;
        }
        if c == '\n' {
            line += 1;
            column = 1;
        } else {
            column += c.len_utf16();
        }
    }
    (line, column)
}

const MAX_PARSE_DEPTH: usize = 96;

struct Parser<'a> {
    text: &'a str,
    pos: usize,
    error: String,
    error_span: Span,
}

/// `Parse`.
pub fn parse(text: &str) -> ParseResult {
    let mut p = Parser {
        text,
        pos: 0,
        error: String::new(),
        error_span: Span::default(),
    };
    let mut res = ParseResult::default();
    p.skip_trivia();
    if p.at_end() {
        res.error = tr("Empty document");
        res.error_span = Span::new(p.pos, 0);
        return res;
    }
    if !p.parse_value(0, &mut res.root) {
        res.error = p.error;
        res.error_span = p.error_span;
        return res;
    }
    p.skip_trivia();
    if !p.at_end() {
        res.error = tr("Unexpected content after the end of the document");
        res.error_span = Span::new(p.pos, 1);
        return res;
    }
    res.ok = true;
    res
}

impl Parser<'_> {
    fn at_end(&self) -> bool {
        self.pos >= self.text.len()
    }

    fn peek(&self) -> char {
        self.text[self.pos..].chars().next().unwrap_or('\0')
    }

    fn byte(&self, at: usize) -> u8 {
        self.text.as_bytes().get(at).copied().unwrap_or(0)
    }

    fn fail(&mut self, message: &str, offset: usize, length: usize) -> bool {
        if self.error.is_empty() {
            self.error = tr(message);
            self.error_span = Span::new(offset, length);
        }
        false
    }

    fn skip_trivia(&mut self) {
        let b = self.text.as_bytes();
        while self.pos < b.len() {
            match b[self.pos] {
                b' ' | b'\t' | b'\n' | b'\r' => self.pos += 1,
                b'/' if self.pos + 1 < b.len() && b[self.pos + 1] == b'/' => {
                    self.pos += 2;
                    while self.pos < b.len() && b[self.pos] != b'\n' {
                        self.pos += 1;
                    }
                }
                b'/' if self.pos + 1 < b.len() && b[self.pos + 1] == b'*' => {
                    self.pos += 2;
                    while self.pos + 1 < b.len()
                        && !(b[self.pos] == b'*' && b[self.pos + 1] == b'/')
                    {
                        self.pos += 1;
                    }
                    self.pos = if self.pos + 1 < b.len() {
                        self.pos + 2
                    } else {
                        b.len()
                    };
                }
                _ => break,
            }
        }
    }

    fn expect(&mut self, c: u8, message: &str) -> bool {
        self.skip_trivia();
        if self.byte(self.pos) != c || self.at_end() {
            return self.fail(message, self.pos, 1);
        }
        self.pos += 1;
        true
    }

    fn parse_value(&mut self, depth: usize, out: &mut Node) -> bool {
        if depth > MAX_PARSE_DEPTH {
            return self.fail("The document is nested too deeply", self.pos, 1);
        }
        self.skip_trivia();
        if self.at_end() {
            return self.fail("Unexpected end of document", self.pos, 0);
        }
        match self.byte(self.pos) {
            b'{' => self.parse_object(depth, out),
            b'[' => self.parse_array(depth, out),
            b'"' => self.parse_string(out),
            b't' => self.parse_keyword("true", out),
            b'f' => self.parse_keyword("false", out),
            b'n' => self.parse_keyword("null", out),
            _ => self.parse_number(out),
        }
    }

    fn parse_object(&mut self, depth: usize, out: &mut Node) -> bool {
        let start = self.pos;
        self.pos += 1;
        out.kind = ValueType::Object;
        self.skip_trivia();
        if self.byte(self.pos) == b'}' && !self.at_end() {
            self.pos += 1;
            out.span = Span::new(start, self.pos - start);
            return true;
        }
        loop {
            self.skip_trivia();
            if self.byte(self.pos) != b'"' || self.at_end() {
                return self.fail("Expected a property name in quotes", self.pos, 1);
            }
            let mut key = Node::default();
            if !self.parse_string(&mut key) {
                return false;
            }
            if !self.expect(b':', "Expected a colon after the property name") {
                return false;
            }
            let mut member = Node::default();
            if !self.parse_value(depth + 1, &mut member) {
                return false;
            }
            out.keys.push(key.string);
            out.key_spans.push(key.span);
            out.members.push(member);
            self.skip_trivia();
            match self.byte(self.pos) {
                b',' if !self.at_end() => {
                    self.pos += 1;
                    self.skip_trivia();
                    if self.byte(self.pos) == b'}' && !self.at_end() {
                        return self.fail("Trailing comma", self.pos - 1, 1);
                    }
                }
                b'}' if !self.at_end() => {
                    self.pos += 1;
                    out.span = Span::new(start, self.pos - start);
                    return true;
                }
                _ => return self.fail("Expected a comma or a closing brace", self.pos, 1),
            }
        }
    }

    fn parse_array(&mut self, depth: usize, out: &mut Node) -> bool {
        let start = self.pos;
        self.pos += 1;
        out.kind = ValueType::Array;
        self.skip_trivia();
        if self.byte(self.pos) == b']' && !self.at_end() {
            self.pos += 1;
            out.span = Span::new(start, self.pos - start);
            return true;
        }
        loop {
            let mut element = Node::default();
            if !self.parse_value(depth + 1, &mut element) {
                return false;
            }
            out.elements.push(element);
            self.skip_trivia();
            match self.byte(self.pos) {
                b',' if !self.at_end() => {
                    self.pos += 1;
                    self.skip_trivia();
                    if self.byte(self.pos) == b']' && !self.at_end() {
                        return self.fail("Trailing comma", self.pos - 1, 1);
                    }
                }
                b']' if !self.at_end() => {
                    self.pos += 1;
                    out.span = Span::new(start, self.pos - start);
                    return true;
                }
                _ => return self.fail("Expected a comma or a closing bracket", self.pos, 1),
            }
        }
    }

    fn parse_string(&mut self, out: &mut Node) -> bool {
        let start = self.pos;
        self.pos += 1;
        let mut text = String::new();
        // A \u escape's UTF-16 unit waiting for its low surrogate.
        let mut high: Option<u16> = None;
        loop {
            if self.at_end() {
                return self.fail("Unterminated string", start, 1);
            }
            let c = self.peek();
            if c != '\\'
                && let Some(h) = high.take()
            {
                text.push(char::from_u32(u32::from(h)).unwrap_or('\u{fffd}'));
            }
            if c == '"' {
                self.pos += 1;
                out.kind = ValueType::String;
                out.string = text;
                out.span = Span::new(start, self.pos - start);
                return true;
            }
            if c == '\\' {
                if self.pos + 1 >= self.text.len() {
                    return self.fail("Unterminated escape sequence", self.pos, 1);
                }
                let esc = self.text[self.pos + 1..].chars().next().unwrap_or('\0');
                self.pos += 1 + esc.len_utf8();
                if esc != 'u'
                    && let Some(h) = high.take()
                {
                    text.push(char::from_u32(u32::from(h)).unwrap_or('\u{fffd}'));
                }
                match esc {
                    '"' => text.push('"'),
                    '\\' => text.push('\\'),
                    '/' => text.push('/'),
                    'b' => text.push('\u{8}'),
                    'f' => text.push('\u{c}'),
                    'n' => text.push('\n'),
                    'r' => text.push('\r'),
                    't' => text.push('\t'),
                    'u' => {
                        if self.pos + 4 > self.text.len()
                            || !self.text.is_char_boundary(self.pos + 4)
                        {
                            return self.fail(
                                "Incomplete unicode escape sequence",
                                self.pos - 2,
                                2,
                            );
                        }
                        let digits = &self.text[self.pos..self.pos + 4];
                        let Ok(code) = u16::from_str_radix(digits, 16) else {
                            return self.fail("Invalid unicode escape sequence", self.pos - 2, 6);
                        };
                        self.pos += 4;
                        match (high.take(), code) {
                            (Some(h), 0xDC00..=0xDFFF) => {
                                let c = 0x10000
                                    + ((u32::from(h) - 0xD800) << 10)
                                    + (u32::from(code) - 0xDC00);
                                text.push(char::from_u32(c).unwrap_or('\u{fffd}'));
                            }
                            (previous, 0xD800..=0xDBFF) => {
                                if previous.is_some() {
                                    text.push('\u{fffd}');
                                }
                                high = Some(code);
                            }
                            (previous, _) => {
                                if previous.is_some() {
                                    text.push('\u{fffd}');
                                }
                                text.push(char::from_u32(u32::from(code)).unwrap_or('\u{fffd}'));
                            }
                        }
                    }
                    _ => {
                        return self.fail(
                            "Invalid escape sequence",
                            self.pos - 1 - esc.len_utf8(),
                            2,
                        );
                    }
                }
                continue;
            }
            if (c as u32) < 0x20 {
                return self.fail("Control character in string", self.pos, 1);
            }
            text.push(c);
            self.pos += c.len_utf8();
        }
    }

    fn parse_keyword(&mut self, keyword: &str, out: &mut Node) -> bool {
        let start = self.pos;
        if !self.text[self.pos..].starts_with(keyword) {
            return self.fail("Invalid value", self.pos, 1);
        }
        self.pos += keyword.len();
        out.span = Span::new(start, self.pos - start);
        if keyword == "null" {
            out.kind = ValueType::Null;
        } else {
            out.kind = ValueType::Bool;
            out.boolean = keyword == "true";
        }
        true
    }

    fn parse_number(&mut self, out: &mut Node) -> bool {
        let start = self.pos;
        if matches!(self.byte(self.pos), b'-' | b'+') {
            self.pos += 1;
        }
        let mut fractional = false;
        while !self.at_end() {
            let c = self.peek();
            if c.is_numeric() {
                self.pos += c.len_utf8();
                continue;
            }
            if matches!(c, '.' | 'e' | 'E') {
                fractional = true;
                self.pos += 1;
                if !self.at_end() && matches!(self.byte(self.pos), b'-' | b'+') {
                    self.pos += 1;
                }
                continue;
            }
            break;
        }
        if self.pos == start {
            return self.fail("Invalid value", self.pos, 1);
        }
        let Some(number) = qt_to_double(&self.text[start..self.pos]) else {
            return self.fail("Invalid number", start, self.pos - start);
        };
        out.kind = ValueType::Number;
        out.number = number;
        out.integral = !fractional;
        out.span = Span::new(start, self.pos - start);
        true
    }
}

/// `QString::toDouble`: a sign, digits with an optional fraction and exponent ("1.", ".5" and "+1" pass).
fn qt_to_double(s: &str) -> Option<f64> {
    if !s.is_ascii() {
        return None;
    }
    let body = s.strip_prefix(['+', '-']).unwrap_or(s);
    let (mantissa, exponent) = match body.find(['e', 'E']) {
        Some(i) => (&body[..i], Some(&body[i + 1..])),
        None => (body, None),
    };
    let digits = mantissa.bytes().filter(u8::is_ascii_digit).count();
    let dots = mantissa.bytes().filter(|b| *b == b'.').count();
    if digits == 0 || dots > 1 || digits + dots != mantissa.len() {
        return None;
    }
    if let Some(e) = exponent {
        let e = e.strip_prefix(['+', '-']).unwrap_or(e);
        if e.is_empty() || !e.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
    }
    s.parse::<f64>().ok().filter(|f| f.is_finite())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn err(text: &str) -> (String, Span) {
        let r = parse(text);
        assert!(!r.ok, "{text}");
        (r.error, r.error_span)
    }

    #[test]
    fn values_and_spans() {
        let r = parse(
            "{\n  \"a\": [1, 2.5, true, null],\n  // note\n  \"b\": {\"c\": \"x\\u00e9\"} /* end */\n}",
        );
        assert!(r.ok, "{}", r.error);
        let root = &r.root;
        assert_eq!(root.kind, ValueType::Object);
        assert_eq!(root.keys, ["a", "b"]);
        assert_eq!(root.key_spans[0], Span::new(4, 3));
        let a = &root.members[0];
        assert_eq!(a.elements.len(), 4);
        assert!(a.elements[0].integral);
        assert!(!a.elements[1].integral);
        assert_eq!(a.elements[1].number, 2.5);
        assert_eq!(root.members[1].members[0].string, "xé");
        assert_eq!(root.span, Span::new(0, r.root.span.length));
        assert_eq!(
            root.to_json(),
            serde_json::json!({"a": [1, 2.5, true, null], "b": {"c": "xé"}})
        );
    }

    #[test]
    fn errors_as_1_4_5_reports_them() {
        assert_eq!(err("  "), ("Empty document".into(), Span::new(2, 0)));
        assert_eq!(
            err("{\"a\": 1,}"),
            ("Trailing comma".into(), Span::new(7, 1))
        );
        assert_eq!(err("[1,]"), ("Trailing comma".into(), Span::new(2, 1)));
        assert_eq!(
            err("{a: 1}"),
            ("Expected a property name in quotes".into(), Span::new(1, 1))
        );
        assert_eq!(
            err("{\"a\" 1}"),
            (
                "Expected a colon after the property name".into(),
                Span::new(5, 1)
            )
        );
        assert_eq!(
            err("{\"a\": 1 \"b\": 2}"),
            (
                "Expected a comma or a closing brace".into(),
                Span::new(8, 1)
            )
        );
        assert_eq!(
            err("[1 2]"),
            (
                "Expected a comma or a closing bracket".into(),
                Span::new(3, 1)
            )
        );
        assert_eq!(
            err("{\"a\": \"b"),
            ("Unterminated string".into(), Span::new(6, 1))
        );
        assert_eq!(
            err("{\"a\": tru}"),
            ("Invalid value".into(), Span::new(6, 1))
        );
        assert_eq!(
            err("{\"a\": 1.2.3}"),
            ("Invalid number".into(), Span::new(6, 5))
        );
        assert_eq!(
            err("{\"a\": \"\\q\"}"),
            ("Invalid escape sequence".into(), Span::new(7, 2))
        );
        assert_eq!(
            err("{\"a\": \"\\u12x4\"}"),
            ("Invalid unicode escape sequence".into(), Span::new(7, 6))
        );
        assert_eq!(
            err("{} x"),
            (
                "Unexpected content after the end of the document".into(),
                Span::new(3, 1)
            )
        );
        assert_eq!(
            err("{\"a\": "),
            ("Unexpected end of document".into(), Span::new(6, 0))
        );
        assert_eq!(
            err("{\"a\": \"\t\"}"),
            ("Control character in string".into(), Span::new(7, 1))
        );
        let deep = "[".repeat(100);
        assert_eq!(err(&deep).0, "The document is nested too deeply");
    }

    #[test]
    fn numbers_as_qt_reads_them() {
        for (t, n) in [("1.", 1.0), (".5", 0.5), ("+1", 1.0), ("-2e3", -2000.0)] {
            let r = parse(&format!("[{t}]"));
            assert!(r.ok, "{t}");
            assert_eq!(r.root.elements[0].number, n);
        }
        assert!(!parse("[-]").ok);
        assert!(!parse("[1e]").ok);
    }

    #[test]
    fn lines_and_columns() {
        let t = "{\n  \"é\": x\n}";
        assert_eq!(line_column(t, 0), (1, 1));
        let x = t.find('x').unwrap();
        assert_eq!(line_column(t, x), (2, 8));
    }
}
