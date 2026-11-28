//! Subscription and file import, ported from `src/configs/sub/SubscriptionParser.cpp` (`ParseDocument`,
//! `Parser::document`, `documentBody`, `link`) and `include/configs/sub/SubscriptionScan.hpp`.
//!
//! Status: share-link lists (plain, base64, wrapped base64, base64 per line) are ported. JSON (sing-box,
//! Xray, SIP008), Clash YAML, WireGuard/OpenVPN/OpenConnect files and json:// / throne:// / vpn:// links
//! are recognised and reported as unported, never misread as links.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use crate::Outbound;
use crate::links::{LinkError, parse_link};

/// What one import produced, counted the way Throne's import report counts.
#[derive(Debug, Default)]
pub struct ImportOutcome {
    pub outbounds: Vec<Outbound>,
    /// Entries refused: unknown link types, links that do not parse, profiles that fail validation.
    pub failed: Vec<(String, String)>,
    /// Entries Throne imports that throne-rs cannot yet: (profile type, name, what).
    pub unported: Vec<(String, String, String)>,
}

const MAX_DEPTH: usize = 8;

fn is_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r' | '\u{0B}' | '\u{0C}')
}

/// `scan::trim`: ASCII whitespace, NBSP and the UTF-8 BOM at both ends.
fn trim(s: &str) -> &str {
    s.trim_matches(|c| is_space(c) || c == '\u{A0}' || c == '\u{FEFF}')
}

fn is_base64_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '='
}

/// `scan::looksLikeBase64`: only standard-alphabet characters, no whitespace.
fn looks_like_base64(s: &str) -> bool {
    !s.is_empty() && s.chars().all(is_base64_char)
}

/// `scan::looksLikeWrappedBase64`: two or more equal-width lines (a width divisible by 4), the last
/// possibly shorter, every character in the standard alphabet.
fn looks_like_wrapped_base64(s: &str) -> bool {
    let (mut width, mut lines, mut saw_short) = (0usize, 0usize, false);
    for raw in s.split('\n') {
        let line = raw.trim_end_matches(is_space);
        if line.is_empty() {
            continue;
        }
        if !line.chars().all(is_base64_char) {
            return false;
        }
        lines += 1;
        if width == 0 {
            width = line.len();
            continue;
        }
        if line.len() > width || saw_short {
            return false;
        }
        if line.len() < width {
            saw_short = true;
        }
    }
    lines >= 2 && width.is_multiple_of(4)
}

/// `scan::decodeBase64`: strict standard base64 (padding optional, as Qt accepts), empty on any error.
fn decode_base64(s: &str) -> Option<Vec<u8>> {
    let padded = match s.len() % 4 {
        2 => format!("{s}=="),
        3 => format!("{s}="),
        _ => s.to_owned(),
    };
    STANDARD.decode(padded).ok().filter(|b| !b.is_empty())
}

/// `QByteArray::fromBase64` (lenient): characters outside the alphabet are skipped, decoding stops at '='.
fn decode_base64_lenient(s: &str) -> Vec<u8> {
    let mut bits: u32 = 0;
    let mut nbits = 0;
    let mut out = Vec::new();
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            _ => continue,
        };
        bits = (bits << 6) | u32::from(v);
        nbits += 6;
        if nbits >= 8 {
            nbits -= 8;
            out.push((bits >> nbits) as u8);
            bits &= (1 << nbits) - 1;
        }
    }
    out
}

/// `ParseDocument(body)`.
pub fn parse_document(body: &str) -> ImportOutcome {
    let mut out = ImportOutcome::default();
    let mut text = trim(body).to_owned();
    if text.is_empty() {
        return out;
    }
    if looks_like_base64(&text) {
        if let Some(decoded) = decode_base64(&text) {
            text = String::from_utf8_lossy(&decoded).into_owned();
        }
    } else if looks_like_wrapped_base64(&text) {
        let decoded = decode_base64_lenient(&text);
        if !decoded.is_empty() {
            text = String::from_utf8_lossy(&decoded).into_owned();
        }
    }
    document(&mut out, &text, false, true, 0);
    out
}

/// `Parser::document`.
fn document(
    out: &mut ImportOutcome,
    raw: &str,
    allow_base64: bool,
    need_parse: bool,
    depth: usize,
) {
    if depth > MAX_DEPTH {
        return;
    }
    let text = trim(raw);
    if text.is_empty() {
        return;
    }
    if allow_base64
        && looks_like_base64(text)
        && let Some(decoded) = decode_base64(text)
    {
        document(
            out,
            &String::from_utf8_lossy(&decoded),
            false,
            true,
            depth + 1,
        );
        return;
    }
    if (text.starts_with('{') || text.starts_with('['))
        && serde_json::from_str::<serde_json::Value>(text).is_ok()
    {
        out.unported.push((
            "json".into(),
            String::new(),
            "sing-box, Xray or SIP008 JSON documents".into(),
        ));
        return;
    }
    document_body(out, text, need_parse, depth);
}

/// `Parser::documentBody`.
fn document_body(out: &mut ImportOutcome, text: &str, need_parse: bool, depth: usize) {
    if text.contains("proxies:") {
        out.unported
            .push(("clash".into(), String::new(), "Clash/Mihomo YAML".into()));
        return;
    }
    let lower = text.to_ascii_lowercase();
    if lower.contains("[interface]") && lower.contains("[peer]") {
        out.unported.push((
            "wireguard".into(),
            String::new(),
            "WireGuard configuration files".into(),
        ));
        return;
    }
    if (lower.starts_with("client") || lower.contains("\nclient")) && lower.contains("remote ") {
        out.unported.push((
            "openvpn".into(),
            String::new(),
            "OpenVPN configuration files".into(),
        ));
        return;
    }
    if need_parse && text.contains('\n') {
        for item in items(text) {
            document(out, item, true, false, depth + 1);
        }
        return;
    }
    link(out, text);
}

/// `scan::forEachItem`: one item per line, except that a line opening a bracket yields the whole balanced block.
fn items(s: &str) -> Vec<&str> {
    let bytes = s.as_bytes();
    let mut res = Vec::new();
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx] == b'\n' {
            idx += 1;
            continue;
        }
        if (bytes[idx] == b'{' || bytes[idx] == b'[')
            && let Some(end) = matching_close(s, idx)
        {
            res.push(&s[idx..=end]);
            idx = end + 1;
            continue;
        }
        let nl = s[idx..].find('\n').map_or(bytes.len(), |n| idx + n);
        res.push(&s[idx..nl]);
        idx = nl + 1;
    }
    res
}

/// `scan::matchingClose`: the bracket closing the one at `open`, honouring JSON string escapes.
fn matching_close(s: &str, open: usize) -> Option<usize> {
    let (mut depth, mut in_string, mut escaped) = (0i32, false, false);
    for (i, c) in s.bytes().enumerate().skip(open) {
        if in_string {
            if escaped {
                escaped = false;
            } else if c == b'\\' {
                escaped = true;
            } else if c == b'"' {
                in_string = false;
            }
            continue;
        }
        match c {
            b'"' => in_string = true,
            b'{' | b'[' => depth += 1,
            b'}' | b']' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

/// `Parser::link`.
fn link(out: &mut ImportOutcome, line: &str) {
    if line.starts_with("//") || line.starts_with('#') || line.chars().count() < 2 {
        return;
    }
    let lower = line.to_ascii_lowercase();
    for (prefix, what) in [
        ("json://", "json:// links"),
        ("throne://add/", "throne://add/ links"),
        ("vpn://", "Amnezia vpn:// links"),
    ] {
        if lower.starts_with(prefix) {
            out.unported
                .push((String::new(), String::new(), what.into()));
            return;
        }
    }
    match parse_link(line) {
        Ok(outbound) => out.outbounds.push(outbound),
        Err(LinkError::NoScheme) => {}
        Err(LinkError::RoutingLink) => {}
        Err(LinkError::Unported { kind, name }) => {
            out.unported
                .push((kind.clone(), name, format!("{kind} links")))
        }
        Err(e) => out.failed.push((line.to_owned(), e.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_detection() {
        assert!(
            looks_like_base64("dHJvamFuOi8v")
                && !looks_like_base64("dHJv amFu")
                && !looks_like_base64("ab-_")
        );
        assert!(looks_like_wrapped_base64("AAAA\nBBBB\nCC\n"));
        assert!(
            !looks_like_wrapped_base64("AAAA\nBB\nCCCC\n"),
            "a short line must be last"
        );
        assert!(
            !looks_like_wrapped_base64("AAA\nBBB"),
            "width must divide by 4"
        );
        assert_eq!(decode_base64_lenient("aGVs-bG8="), b"hello");
        assert_eq!(decode_base64("aGVsbG8"), Some(b"hello".to_vec()));
    }

    #[test]
    fn lines_comments_and_unknown_schemes() {
        let out = parse_document(
            "# c\n  trojan://pw@t:443?sni=t#A\n\nnot a link\nftp://x/y\ntuic://u:p@t:443#T\n",
        );
        assert_eq!(out.outbounds.len(), 1);
        assert_eq!(
            out.failed.len(),
            1,
            "ftp:// is refused, plain text is ignored"
        );
        assert_eq!(out.unported.len(), 1);
    }

    #[test]
    fn nested_base64_line() {
        let inner = STANDARD.encode("trojan://pw@t:443?sni=t#B");
        let out = parse_document(&format!("socks5://1.2.3.4:1080#S\n{inner}\n"));
        assert_eq!(
            out.outbounds.iter().map(Outbound::name).collect::<Vec<_>>(),
            ["S", "B"]
        );
    }
}
