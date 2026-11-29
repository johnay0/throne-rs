//! `QJsonDocument::fromJson` (Qt 6's `QJsonPrivate::Parser`): what it accepts, and for what it refuses the
//! `QJsonParseError` text and byte offset 1.4.5's messages quote. Only an object or an array is a document.

use serde_json::{Map, Number, Value};

/// A refused document: `QJsonParseError::errorString()` and `offset`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QtJsonError {
    pub message: String,
    pub offset: usize,
}

const NESTING_LIMIT: usize = 1024;

#[derive(Clone, Copy)]
enum Kind {
    UnterminatedObject,
    MissingNameSeparator,
    UnterminatedArray,
    MissingValueSeparator,
    IllegalValue,
    TerminationByNumber,
    IllegalNumber,
    IllegalEscapeSequence,
    UnterminatedString,
    MissingObject,
    DeepNesting,
    GarbageAtEnd,
}

impl Kind {
    fn text(self) -> &'static str {
        match self {
            Kind::UnterminatedObject => "unterminated object",
            Kind::MissingNameSeparator => "missing name separator",
            Kind::UnterminatedArray => "unterminated array",
            Kind::MissingValueSeparator => "missing value separator",
            Kind::IllegalValue => "illegal value",
            Kind::TerminationByNumber => "invalid termination by number",
            Kind::IllegalNumber => "illegal number",
            Kind::IllegalEscapeSequence => "invalid escape sequence",
            Kind::UnterminatedString => "unterminated string",
            Kind::MissingObject => "object is missing after a comma",
            Kind::DeepNesting => "too deeply nested document",
            Kind::GarbageAtEnd => "garbage at the end of the document",
        }
    }
}

struct Parser<'a> {
    b: &'a [u8],
    pos: usize,
    nesting: usize,
}

type Step<T> = Result<T, Kind>;

impl Parser<'_> {
    fn eat_space(&mut self) -> bool {
        while self.pos < self.b.len() && matches!(self.b[self.pos], b' ' | b'\t' | b'\n' | b'\r') {
            self.pos += 1;
        }
        self.pos < self.b.len()
    }

    fn next_token(&mut self) -> u8 {
        if !self.eat_space() {
            return 0;
        }
        let token = self.b[self.pos];
        self.pos += 1;
        match token {
            b'[' | b'{' | b':' | b',' | b']' | b'}' | b'"' => token,
            _ => 0,
        }
    }

    fn object(&mut self) -> Step<Value> {
        self.nesting += 1;
        if self.nesting > NESTING_LIMIT {
            return Err(Kind::DeepNesting);
        }
        let mut map = Map::new();
        let mut token = self.next_token();
        while token == b'"' {
            let key = self.string()?;
            if self.next_token() != b':' {
                return Err(Kind::MissingNameSeparator);
            }
            if !self.eat_space() {
                return Err(Kind::UnterminatedObject);
            }
            let value = self.value()?;
            map.insert(key, value);
            token = self.next_token();
            if token != b',' {
                break;
            }
            token = self.next_token();
            if token == b'}' {
                return Err(Kind::MissingObject);
            }
        }
        if token != b'}' {
            return Err(Kind::UnterminatedObject);
        }
        self.nesting -= 1;
        Ok(Value::Object(map))
    }

    fn array(&mut self) -> Step<Value> {
        self.nesting += 1;
        if self.nesting > NESTING_LIMIT {
            return Err(Kind::DeepNesting);
        }
        let mut items = Vec::new();
        if !self.eat_space() {
            return Err(Kind::UnterminatedArray);
        }
        if self.b[self.pos] == b']' {
            self.next_token();
        } else {
            loop {
                if !self.eat_space() {
                    return Err(Kind::UnterminatedArray);
                }
                items.push(self.value()?);
                let token = self.next_token();
                if token == b']' {
                    break;
                }
                if token != b',' {
                    return Err(if self.eat_space() {
                        Kind::MissingValueSeparator
                    } else {
                        Kind::UnterminatedArray
                    });
                }
            }
        }
        self.nesting -= 1;
        Ok(Value::Array(items))
    }

    fn literal(&mut self, rest: &[u8], need: usize, value: Value) -> Step<Value> {
        if self.b.len() - self.pos < need {
            return Err(Kind::IllegalValue);
        }
        for &c in rest {
            let got = self.b[self.pos];
            self.pos += 1;
            if got != c {
                return Err(Kind::IllegalValue);
            }
        }
        Ok(value)
    }

    fn value(&mut self) -> Step<Value> {
        let c = self.b[self.pos];
        self.pos += 1;
        match c {
            b'n' => self.literal(b"ull", 4, Value::Null),
            b't' => self.literal(b"rue", 4, Value::Bool(true)),
            b'f' => self.literal(b"alse", 5, Value::Bool(false)),
            b'"' => self.string().map(Value::String),
            b'[' => self.array(),
            b'{' => self.object(),
            b',' => Err(Kind::IllegalValue),
            b'}' | b']' => Err(Kind::MissingObject),
            _ => {
                self.pos -= 1;
                self.number()
            }
        }
    }

    fn number(&mut self) -> Step<Value> {
        let start = self.pos;
        let b = self.b;
        let mut is_int = true;
        if self.pos < b.len() && b[self.pos] == b'-' {
            self.pos += 1;
        }
        if self.pos < b.len() && b[self.pos] == b'0' {
            self.pos += 1;
        } else {
            while self.pos < b.len() && b[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }
        if self.pos < b.len() && b[self.pos] == b'.' {
            self.pos += 1;
            while self.pos < b.len() && b[self.pos].is_ascii_digit() {
                is_int = is_int && b[self.pos] == b'0';
                self.pos += 1;
            }
        }
        if self.pos < b.len() && (b[self.pos] == b'e' || b[self.pos] == b'E') {
            is_int = false;
            self.pos += 1;
            if self.pos < b.len() && (b[self.pos] == b'-' || b[self.pos] == b'+') {
                self.pos += 1;
            }
            while self.pos < b.len() && b[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }
        if self.pos >= b.len() {
            return Err(Kind::TerminationByNumber);
        }
        let text = std::str::from_utf8(&b[start..self.pos]).unwrap_or_default();
        if is_int {
            // "1.000" is a whole number to Qt; its integer part is what toLongLong reads first.
            let whole = text.split('.').next().unwrap_or_default();
            if !text.contains('.')
                && let Ok(n) = whole.parse::<i64>()
            {
                return Ok(Value::Number(n.into()));
            }
        }
        match text.parse::<f64>() {
            Ok(d) if d.is_finite() && !text.is_empty() => Ok(Number::from_f64(d)
                .map(Value::Number)
                .unwrap_or(Value::Null)),
            _ => Err(Kind::IllegalNumber),
        }
    }

    fn hex_digit(c: u8) -> u32 {
        match c {
            b'0'..=b'9' => u32::from(c - b'0'),
            _ => u32::from((c | 0x20).wrapping_sub(b'a')).wrapping_add(10),
        }
    }

    fn escape(&mut self) -> Step<u32> {
        self.pos += 1;
        if self.pos >= self.b.len() {
            return Err(Kind::IllegalEscapeSequence);
        }
        let escaped = self.b[self.pos];
        self.pos += 1;
        Ok(match escaped {
            b'"' => 0x22,
            b'\\' => 0x5c,
            b'/' => 0x2f,
            b'b' => 0x08,
            b'f' => 0x0c,
            b'n' => 0x0a,
            b'r' => 0x0d,
            b't' => 0x09,
            b'u' => {
                if self.pos + 4 > self.b.len() {
                    return Err(Kind::IllegalEscapeSequence);
                }
                let mut ch: u32 = 0;
                for _ in 0..4 {
                    ch = (ch << 4) | (Self::hex_digit(self.b[self.pos]) & 0xf);
                    self.pos += 1;
                }
                ch
            }
            other => u32::from(other),
        })
    }

    fn string(&mut self) -> Step<String> {
        let mut units: Vec<u16> = Vec::new();
        let mut out = String::new();
        let flush = |units: &mut Vec<u16>, out: &mut String| {
            out.push_str(&String::from_utf16_lossy(units));
            units.clear();
        };
        while self.pos < self.b.len() {
            let c = self.b[self.pos];
            if c == b'"' {
                break;
            }
            if c == b'\\' {
                let ch = self.escape()?;
                units.push(ch as u16);
                continue;
            }
            flush(&mut units, &mut out);
            let len = match c {
                0x00..=0x7f => 1,
                0xc0..=0xdf => 2,
                0xe0..=0xef => 3,
                _ => 4,
            };
            let end = (self.pos + len).min(self.b.len());
            out.push_str(&String::from_utf8_lossy(&self.b[self.pos..end]));
            self.pos = end;
        }
        flush(&mut units, &mut out);
        self.pos += 1;
        if self.pos >= self.b.len() {
            return Err(Kind::UnterminatedString);
        }
        Ok(out)
    }

    fn document(&mut self) -> Step<Value> {
        if self.b.starts_with(&[0xef, 0xbb, 0xbf]) && self.b.len() > 3 {
            self.pos = 3;
        }
        let value = match self.next_token() {
            b'[' => self.array()?,
            b'{' => self.object()?,
            _ => return Err(Kind::IllegalValue),
        };
        self.eat_space();
        if self.pos < self.b.len() {
            return Err(Kind::GarbageAtEnd);
        }
        Ok(value)
    }
}

/// `QJsonDocument::fromJson(text)`: the object or array, or Qt's error.
pub fn parse(text: &str) -> Result<Value, QtJsonError> {
    let mut p = Parser {
        b: text.as_bytes(),
        pos: 0,
        nesting: 0,
    };
    p.document().map_err(|kind| QtJsonError {
        message: kind.text().to_owned(),
        offset: p.pos,
    })
}

/// `QJsonDocument(document).toJson(QJsonDocument::Indented)`: four spaces, keys in order.
pub fn indented(document: &Value) -> String {
    crate::xray::json::qt_indented_value(document)
}

/// `QJsonDocument(document).toJson(QJsonDocument::Compact)`.
pub fn compact(document: &Value) -> String {
    crate::xray::json::qt_compact_value(document)
}

/// `Validation::JsonObject`: "Not valid JSON: … (line L, column C)." or "Must be a JSON object.".
pub fn object_problem(text: &str) -> Option<String> {
    match parse(text) {
        Ok(Value::Object(_)) => None,
        Ok(_) => Some("Must be a JSON object.".into()),
        Err(e) => {
            let offset = e.offset.min(text.len());
            let bytes = text.as_bytes();
            let mut line = 1;
            let mut line_start = 0;
            for (i, &c) in bytes.iter().enumerate().take(offset) {
                if c == b'\n' {
                    line += 1;
                    line_start = i + 1;
                }
            }
            let column = String::from_utf8_lossy(&bytes[line_start..offset])
                .encode_utf16()
                .count()
                + 1;
            Some(format!(
                "Not valid JSON: {} (line {line}, column {column}).",
                e.message
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn err(t: &str) -> String {
        parse(t).unwrap_err().message
    }

    #[test]
    fn qt_errors() {
        assert_eq!(err("abc"), "illegal value");
        assert_eq!(err(""), "illegal value");
        assert_eq!(err("{\"a\": abc}"), "illegal number");
        assert_eq!(err("{\"a\": 1"), "invalid termination by number");
        assert_eq!(err("{\"a\" 1}"), "missing name separator");
        assert_eq!(err("{\"a\": 1,}"), "object is missing after a comma");
        assert_eq!(err("[1 2]"), "missing value separator");
        assert_eq!(err("{} x"), "garbage at the end of the document");
        assert_eq!(err("{\"a\": \"b"), "unterminated string");
        assert_eq!(
            parse("{\"a\": [1, 2.5, \"\\u00e9\"]}").unwrap()["a"][2],
            "é"
        );
        assert_eq!(
            object_problem("{\n  \"a\": x\n}").as_deref(),
            Some("Not valid JSON: illegal number (line 2, column 8).")
        );
    }
}
