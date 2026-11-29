//! IP list text as 1.4.5 reads and writes it (`src/scanner/IpListParse.cpp`): lines, CSV or whitespace
//! separated; ip, cidr, ip:port, [v6]:port, "cidr port", a-b ranges; '#', "//" and ';' comments.

use std::collections::HashSet;

use super::IpListEntry;

/// `kIpListParseMaxSamples`.
const MAX_SAMPLES: usize = 5;
/// `kIpListParseSampleChars`.
const SAMPLE_CHARS: usize = 64;

/// `ParseResult`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParseResult {
    pub entries: Vec<IpListEntry>,
    pub rejected: usize,
    pub duplicates: usize,
    /// The first few rejected tokens, cut to 64 characters.
    pub samples: Vec<String>,
}

/// `IpListParseAddr`: IPv4 lives in the low 32 bits of `lo`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Addr {
    v6: bool,
    hi: u64,
    lo: u64,
}

impl Addr {
    fn bits(&self) -> u32 {
        if self.v6 { 128 } else { 32 }
    }

    fn is_mapped(&self) -> bool {
        self.v6 && self.hi == 0 && (self.lo >> 32) == 0xffff
    }

    fn unmapped(&self) -> Self {
        Self {
            v6: false,
            hi: 0,
            lo: self.lo & 0xffff_ffff,
        }
    }

    fn less(&self, other: &Self) -> bool {
        (self.hi, self.lo) < (other.hi, other.lo)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Address,
    Port,
    Other,
}

struct Token<'a> {
    text: &'a str,
    field: usize,
    kind: Kind,
    cidrs: Vec<String>,
    port: i32,
    consumed: bool,
}

/// `ipListParseDecimal`: 1..=max_digits ASCII digits.
fn decimal(text: &str, max_digits: usize) -> Option<u32> {
    if text.is_empty() || text.len() > max_digits || !text.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    Some(text.bytes().fold(0u32, |v, c| v * 10 + u32::from(c - b'0')))
}

fn hex_digit(c: u8) -> Option<u16> {
    (c as char).to_digit(16).map(|d| d as u16)
}

/// `ipListParsePort`.
fn parse_port(text: &str) -> Option<i32> {
    decimal(text, 5).filter(|&v| v <= 65535).map(|v| v as i32)
}

/// `ipListParseV4`: inet_aton's short, integer and octal forms are refused, as Go's netip does.
fn parse_v4(text: &str) -> Option<u32> {
    let mut value = 0u32;
    let mut parts = 0;
    for part in text.split('.') {
        let octet = decimal(part, 3).filter(|&o| o <= 255)?;
        if part.len() > 1 && part.starts_with('0') {
            return None;
        }
        parts += 1;
        if parts > 4 {
            return None;
        }
        value = (value << 8) | octet;
    }
    (parts == 4).then_some(value)
}

/// `ipListParseV6Part`.
fn parse_v6_part(
    text: &str,
    allow_v4_tail: bool,
    groups: &mut [u16; 8],
    count: &mut usize,
) -> bool {
    if text.is_empty() {
        return true;
    }
    let parts: Vec<&str> = text.split(':').collect();
    for (i, group) in parts.iter().enumerate() {
        let last = i + 1 == parts.len();
        if last && allow_v4_tail && group.contains('.') {
            if *count > 6 {
                return false;
            }
            let Some(v4) = parse_v4(group) else {
                return false;
            };
            groups[*count] = (v4 >> 16) as u16;
            groups[*count + 1] = (v4 & 0xffff) as u16;
            *count += 2;
            return true;
        }
        if group.is_empty() || group.len() > 4 || *count >= 8 {
            return false;
        }
        let mut value = 0u16;
        for c in group.bytes() {
            let Some(d) = hex_digit(c) else {
                return false;
            };
            value = (value << 4) | d;
        }
        groups[*count] = value;
        *count += 1;
    }
    true
}

/// `ipListParseV6`.
fn parse_v6(text: &str) -> Option<(u64, u64)> {
    let mut head = [0u16; 8];
    let mut tail = [0u16; 8];
    let (mut head_count, mut tail_count) = (0usize, 0usize);
    match text.find("::") {
        None => {
            if !parse_v6_part(text, true, &mut head, &mut head_count) || head_count != 8 {
                return None;
            }
        }
        Some(gap) => {
            if text[gap + 1..].contains("::") {
                return None;
            }
            if !parse_v6_part(&text[..gap], false, &mut head, &mut head_count)
                || !parse_v6_part(&text[gap + 2..], true, &mut tail, &mut tail_count)
                || head_count + tail_count > 7
            {
                return None;
            }
        }
    }
    let mut groups = [0u16; 8];
    groups[..head_count].copy_from_slice(&head[..head_count]);
    groups[8 - tail_count..].copy_from_slice(&tail[..tail_count]);
    let hi = groups[..4]
        .iter()
        .fold(0u64, |v, &g| (v << 16) | u64::from(g));
    let lo = groups[4..]
        .iter()
        .fold(0u64, |v, &g| (v << 16) | u64::from(g));
    Some((hi, lo))
}

/// `ipListParseAddress`: an IPv6 zone is dropped.
fn parse_address(text: &str) -> Option<Addr> {
    if text.contains(':') {
        let text = text.split('%').next().unwrap_or_default();
        let (hi, lo) = parse_v6(text)?;
        return Some(Addr { v6: true, hi, lo });
    }
    Some(Addr {
        v6: false,
        hi: 0,
        lo: u64::from(parse_v4(text)?),
    })
}

/// `ipListParseMask`.
fn mask(addr: &mut Addr, prefix: u32) {
    if !addr.v6 {
        addr.lo &= (0xffff_ffffu64 << (32 - prefix)) & 0xffff_ffff;
    } else if prefix < 64 {
        addr.hi &= if prefix == 0 {
            0
        } else {
            !0u64 << (64 - prefix)
        };
        addr.lo = 0;
    } else if prefix == 64 {
        addr.lo = 0;
    } else if prefix < 128 {
        addr.lo &= !0u64 << (128 - prefix);
    }
}

/// `ipListParseFormat`: RFC 5952, as Go's netip prints it.
fn format_addr(addr: &Addr) -> String {
    if !addr.v6 {
        let v = addr.lo as u32;
        return format!(
            "{}.{}.{}.{}",
            v >> 24,
            (v >> 16) & 0xff,
            (v >> 8) & 0xff,
            v & 0xff
        );
    }
    let mut groups = [0u16; 8];
    for i in 0..4 {
        groups[i] = (addr.hi >> (48 - 16 * i)) as u16;
        groups[4 + i] = (addr.lo >> (48 - 16 * i)) as u16;
    }
    // The first longest run of two or more zero groups becomes "::".
    let (mut best_start, mut best_len) = (usize::MAX, 1usize);
    let mut i = 0;
    while i < 8 {
        if groups[i] != 0 {
            i += 1;
            continue;
        }
        let mut j = i;
        while j < 8 && groups[j] == 0 {
            j += 1;
        }
        if j - i > best_len {
            best_start = i;
            best_len = j - i;
        }
        i = j;
    }
    let mut out = String::new();
    let mut i = 0;
    while i < 8 {
        if i == best_start {
            out.push_str("::");
            i += best_len;
            continue;
        }
        if !out.is_empty() && !out.ends_with(':') {
            out.push(':');
        }
        out.push_str(&format!("{:x}", groups[i]));
        i += 1;
    }
    out
}

/// `ipListParseCidr`: a host prints without its suffix.
fn format_cidr(addr: &Addr, prefix: u32) -> String {
    let address = format_addr(addr);
    if prefix >= addr.bits() {
        address
    } else {
        format!("{address}/{prefix}")
    }
}

/// `ipListParseNetwork`.
fn parse_network(text: &str) -> Option<(Addr, u32)> {
    let text = text.trim();
    let mut body = text;
    let mut suffix = "";
    if let Some(rest) = text.strip_prefix('[') {
        let close = rest.find(']')?;
        body = &rest[..close];
        suffix = &rest[close + 1..];
        if !suffix.is_empty() && !suffix.starts_with('/') {
            return None;
        }
    }
    let mut prefix_text = None;
    if let Some(slash) = body.find('/') {
        if !suffix.is_empty() {
            return None;
        }
        prefix_text = Some(&body[slash + 1..]);
        body = &body[..slash];
    } else if !suffix.is_empty() {
        prefix_text = Some(&suffix[1..]);
    }
    let mut addr = parse_address(body)?;
    let bits = addr.bits();
    let mut prefix = bits;
    if let Some(p) = prefix_text {
        prefix = decimal(p, 3).filter(|&v| v <= bits)?;
    }
    if addr.is_mapped() && prefix >= 96 {
        addr = addr.unmapped();
        prefix -= 96;
    }
    if prefix == 0 {
        return None;
    }
    mask(&mut addr, prefix);
    Some((addr, prefix))
}

/// `ipListParseCoverRange`: the fewest CIDRs covering first..=last; false for the whole address space.
fn cover_range(mut first: Addr, last: &Addr, out: &mut Vec<String>) -> bool {
    let bits = first.bits();
    let top_hi = if first.v6 { !0u64 } else { 0 };
    let top_lo = if first.v6 { !0u64 } else { 0xffff_ffff };
    if first.hi == 0 && first.lo == 0 && last.hi == top_hi && last.lo == top_lo {
        return false;
    }
    loop {
        let align = if first.lo != 0 {
            first.lo.trailing_zeros()
        } else if first.hi != 0 {
            64 + first.hi.trailing_zeros()
        } else {
            128
        }
        .min(bits);
        let diff_lo = last.lo.wrapping_sub(first.lo);
        let diff_hi = last
            .hi
            .wrapping_sub(first.hi)
            .wrapping_sub(u64::from(last.lo < first.lo));
        let size_lo = diff_lo.wrapping_add(1);
        let size_hi = diff_hi.wrapping_add(u64::from(size_lo == 0));
        let fit = if size_hi != 0 {
            64 + (64 - size_hi.leading_zeros()) - 1
        } else {
            (64 - size_lo.leading_zeros()) - 1
        };
        let k = align.min(fit);
        out.push(format_cidr(&first, bits - k));
        // first is aligned to 2^k, so OR-ing 2^k - 1 yields the block's last address without a carry.
        let mut end = first;
        if k >= 64 {
            end.lo = !0;
            if k > 64 {
                end.hi |= (1u64 << (k - 64)) - 1;
            }
        } else if k > 0 {
            end.lo |= (1u64 << k) - 1;
        }
        if end.hi == last.hi && end.lo == last.lo {
            return true;
        }
        first.lo = end.lo.wrapping_add(1);
        first.hi = end.hi + u64::from(first.lo == 0);
    }
}

/// `ipListParseRangeEnd`.
fn parse_range_end(text: &str) -> Option<Addr> {
    let text = if text.starts_with('[') && text.ends_with(']') && text.len() >= 2 {
        &text[1..text.len() - 1]
    } else {
        text
    };
    if text.contains('/') {
        return None;
    }
    let addr = parse_address(text)?;
    Some(if addr.is_mapped() {
        addr.unmapped()
    } else {
        addr
    })
}

/// `ipListParseRangeToken`.
fn parse_range_token(token: &str, cidrs: &mut Vec<String>, port: &mut i32) -> bool {
    let dash = token.find('-').expect("range tokens hold a dash");
    let left = &token[..dash];
    let mut right = &token[dash + 1..];
    if right.starts_with('[') {
        let Some(close) = right.find(']') else {
            return false;
        };
        let rest = &right[close + 1..];
        if !rest.is_empty() {
            match rest.strip_prefix(':').and_then(parse_port) {
                Some(p) => *port = p,
                None => return false,
            }
        }
        right = &right[..close + 1];
    } else if right.matches(':').count() == 1 {
        let colon = right.find(':').expect("one colon");
        match parse_port(&right[colon + 1..]) {
            Some(p) => *port = p,
            None => return false,
        }
        right = &right[..colon];
    }
    let Some(mut first) = parse_range_end(left) else {
        return false;
    };
    let mut last;
    if let Some(octet) = decimal(right, 3).filter(|_| !first.v6) {
        if octet > 255 || (right.len() > 1 && right.starts_with('0')) {
            return false;
        }
        last = first;
        last.lo = (first.lo & !0xff) | u64::from(octet);
    } else {
        match parse_range_end(right) {
            Some(a) if a.v6 == first.v6 => last = a,
            _ => return false,
        }
    }
    if last.less(&first) {
        std::mem::swap(&mut first, &mut last);
    }
    cover_range(first, &last, cidrs)
}

/// `ipListParseAddressToken`: the CIDRs a token covers and its port (-1 for none).
fn parse_address_token(token: &str) -> Option<(Vec<String>, i32)> {
    let mut port = -1;
    if token.is_empty() {
        return None;
    }
    let mut cidrs = Vec::new();
    if token.contains('-') {
        return parse_range_token(token, &mut cidrs, &mut port).then_some((cidrs, port));
    }
    let mut network = token;
    if token.starts_with('[') {
        let close = token.find(']')?;
        if let Some(p) = token[close + 1..].strip_prefix(':') {
            port = parse_port(p)?;
            network = &token[..close + 1];
        }
    } else if token.matches(':').count() == 1 {
        let colon = token.find(':').expect("one colon");
        port = parse_port(&token[colon + 1..])?;
        network = &token[..colon];
    }
    let (addr, prefix) = parse_network(network)?;
    cidrs.push(format_cidr(&addr, prefix));
    Some((cidrs, port))
}

/// `ipListParseLooksLikeAddress`: tabular rows ignore unrelated columns, but a field shaped like an
/// address that fails to parse is reported.
fn looks_like_address(token: &str) -> bool {
    if token.is_empty() {
        return false;
    }
    if token.starts_with('[') || token.contains("::") || token.matches(':').count() >= 7 {
        return true;
    }
    if token.matches('.').count() < 2 || !token.as_bytes()[0].is_ascii_digit() {
        return false;
    }
    token
        .chars()
        .all(|c| c.is_ascii_digit() || matches!(c, '.' | '/' | ':' | '-'))
}

/// `ipListParseIsColumnName`: a header must name a column.
fn is_column_name(token: &str) -> bool {
    const NAMES: [&str; 11] = [
        "address", "host", "hostname", "cidr", "subnet", "network", "prefix", "range", "endpoint",
        "server", "target",
    ];
    let lower = token.to_ascii_lowercase();
    lower.starts_with("ip")
        || lower.starts_with("addr")
        || lower.contains("port")
        || NAMES.contains(&lower.as_str())
}

fn is_separator(c: char) -> bool {
    matches!(c, ',' | ';' | '\t' | '|')
}

fn is_range_char(c: char) -> bool {
    c.is_ascii_hexdigit() || matches!(c, '.' | ':' | '[' | ']')
}

/// `ipListParseJoinRanges`: "a - b" and "a – b" become "a-b" between address characters.
fn join_ranges(line: &str) -> String {
    let chars: Vec<char> = line.chars().collect();
    let mut out: Vec<char> = Vec::with_capacity(chars.len());
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '-' || c == '\u{2013}' {
            let mut end = out.len();
            while end > 0 && out[end - 1].is_whitespace() {
                end -= 1;
            }
            let mut next = i + 1;
            while next < chars.len() && chars[next].is_whitespace() {
                next += 1;
            }
            if end > 0
                && next < chars.len()
                && is_range_char(out[end - 1])
                && is_range_char(chars[next])
            {
                out.truncate(end);
                out.push('-');
                i = next;
                continue;
            }
        }
        out.push(c);
        i += 1;
    }
    out.into_iter().collect()
}

/// `ipListParseUnquote`.
fn unquote(text: &str) -> &str {
    text.trim()
        .trim_start_matches(['"', '\''])
        .trim_end_matches(['"', '\''])
        .trim()
}

/// `ipListParseSplit`: separated fields keep their empty cells so column indexes line up with the header.
fn split(text: &str, by_separator: bool) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0;
    for (i, c) in text.char_indices() {
        let boundary = if by_separator {
            is_separator(c)
        } else {
            c.is_whitespace()
        };
        if boundary {
            let part = &text[start..i];
            if by_separator || !part.is_empty() {
                out.push(part);
            }
            start = i + c.len_utf8();
        }
    }
    let part = &text[start..];
    if by_separator || !part.is_empty() {
        out.push(part);
    }
    out
}

/// `NormalizeCidr`: the canonical form, `None` when invalid (IPv4 needs all four octets, IPv6 a ':').
pub fn normalize_cidr(text: &str) -> Option<String> {
    let (addr, prefix) = parse_network(text)?;
    Some(format_cidr(&addr, prefix))
}

/// `ParseIpListText`.
pub fn parse_ip_list_text(text: &[u8], default_port: i32) -> ParseResult {
    let mut result = ParseResult::default();
    let default_port = if (0..=65535).contains(&default_port) {
        default_port
    } else {
        0
    };
    let content = String::from_utf8_lossy(text);
    let content = content.strip_prefix('\u{feff}').unwrap_or(&content);

    let mut seen: HashSet<String> = HashSet::new();
    let mut first_content_line = true;
    let mut tabular_file = false;
    let mut port_column: Option<usize> = None;

    let reject = |result: &mut ParseResult, token: &str| {
        result.rejected += 1;
        if result.samples.len() < MAX_SAMPLES {
            result
                .samples
                .push(token.chars().take(SAMPLE_CHARS).collect());
        }
    };
    let add =
        |result: &mut ParseResult, seen: &mut HashSet<String>, cidrs: &[String], port: i32| {
            let port = if port <= 0 { default_port } else { port };
            for cidr in cidrs {
                if !seen.insert(format!("{cidr} {port}")) {
                    result.duplicates += 1;
                    continue;
                }
                result.entries.push(IpListEntry::new(cidr, port));
            }
        };

    for raw in content.split('\n') {
        let mut line = raw;
        if let Some(hash) = line.find('#') {
            line = &line[..hash];
        }
        if let Some(slashes) = line.find("//") {
            line = &line[..slashes];
        }
        let line = line.trim();
        if line.is_empty() || line.starts_with(';') {
            continue;
        }
        let joined;
        let line = if line.contains('-') || line.contains('\u{2013}') {
            joined = join_ranges(line);
            joined.as_str()
        } else {
            line
        };

        let separated = line.chars().any(is_separator);
        let mut fields = split(line, separated);
        let mut tokens: Vec<Token> = Vec::new();
        for (f, field) in fields.iter_mut().enumerate() {
            *field = unquote(field);
            for word in split(field, false) {
                let text = unquote(word);
                if text.is_empty() {
                    continue;
                }
                let mut token = Token {
                    text,
                    field: f,
                    kind: Kind::Other,
                    cidrs: Vec::new(),
                    port: -1,
                    consumed: false,
                };
                if let Some((cidrs, port)) = parse_address_token(text) {
                    token.kind = Kind::Address;
                    token.cidrs = cidrs;
                    token.port = port;
                } else if let Some(port) = parse_port(text) {
                    token.kind = Kind::Port;
                    token.port = port;
                }
                tokens.push(token);
            }
        }
        if tokens.is_empty() {
            continue;
        }

        let tabular = separated || tabular_file;
        let addresses = tokens.iter().filter(|t| t.kind == Kind::Address).count();
        let address_shaped = tokens
            .iter()
            .any(|t| t.kind != Kind::Address && looks_like_address(t.text));
        let names_column = tokens.iter().any(|t| is_column_name(t.text));

        if addresses == 0 {
            if first_content_line && !address_shaped && names_column {
                first_content_line = false;
                tabular_file = true;
                port_column = fields
                    .iter()
                    .position(|f| f.to_ascii_lowercase().contains("port"));
                continue;
            }
            first_content_line = false;
            if !tabular {
                for token in &tokens {
                    reject(&mut result, token.text);
                }
            } else if address_shaped {
                for token in tokens.iter().filter(|t| looks_like_address(t.text)) {
                    reject(&mut result, token.text);
                }
            } else {
                reject(&mut result, line);
            }
            continue;
        }
        first_content_line = false;

        for i in 0..tokens.len() {
            if tokens[i].consumed {
                continue;
            }
            match tokens[i].kind {
                Kind::Address => {
                    let mut port = tokens[i].port;
                    if port < 0 && tabular_file {
                        if let Some(column) = port_column
                            && column < fields.len()
                            && column != tokens[i].field
                            && let Some(p) = parse_port(fields[column])
                        {
                            port = p;
                        }
                    } else if port < 0 && i + 1 < tokens.len() && tokens[i + 1].kind == Kind::Port {
                        port = tokens[i + 1].port;
                        tokens[i + 1].consumed = true;
                    }
                    let cidrs = std::mem::take(&mut tokens[i].cidrs);
                    add(&mut result, &mut seen, &cidrs, port);
                }
                Kind::Port => {
                    if !tabular {
                        reject(&mut result, tokens[i].text);
                    }
                }
                Kind::Other => {
                    if !tabular || looks_like_address(tokens[i].text) {
                        reject(&mut result, tokens[i].text);
                    }
                }
            }
        }
    }
    result
}

/// `FormatTarget`: `address:port`, IPv6 bracketed; the bare address without a port.
pub fn format_target(address: &str, port: i32) -> String {
    if port <= 0 {
        address.to_owned()
    } else if address.contains(':') {
        format!("[{address}]:{port}")
    } else {
        format!("{address}:{port}")
    }
}

/// `FormatEntry`: must round-trip through [`parse_ip_list_text`].
pub fn format_entry(entry: &IpListEntry) -> String {
    if is_host_cidr(&entry.cidr) {
        let host = entry.cidr.split('/').next().unwrap_or_default();
        return format_target(host, entry.port);
    }
    if entry.port <= 0 {
        entry.cidr.clone()
    } else {
        format!("{} {}", entry.cidr, entry.port)
    }
}

/// `IsHostCidr`: a bare address, /32 or /128.
pub fn is_host_cidr(cidr: &str) -> bool {
    if cidr.is_empty() {
        return false;
    }
    match cidr.split_once('/') {
        None => true,
        Some((address, prefix)) => prefix == if address.contains(':') { "128" } else { "32" },
    }
}

/// `AddressCount`: saturates at 2^63.
pub fn address_count(cidr: &str) -> u64 {
    if cidr.is_empty() {
        return 0;
    }
    let Some((address, prefix)) = cidr.split_once('/') else {
        return 1;
    };
    let bits = if address.contains(':') { 128 } else { 32 };
    let Some(prefix) = decimal(prefix, 3).filter(|&p| p <= bits) else {
        return 0;
    };
    let host_bits = bits - prefix;
    if host_bits >= 63 {
        1u64 << 63
    } else {
        1u64 << host_bits
    }
}

/// `EntriesFromCidrs`: the valid CIDRs, canonical and deduplicated, at `default_port`.
pub fn entries_from_cidrs<S: AsRef<str>>(cidrs: &[S], default_port: i32) -> Vec<IpListEntry> {
    let default_port = if (0..=65535).contains(&default_port) {
        default_port
    } else {
        0
    };
    let mut seen = HashSet::new();
    let mut entries = Vec::with_capacity(cidrs.len());
    for text in cidrs {
        let Some(cidr) = normalize_cidr(text.as_ref()) else {
            continue;
        };
        if seen.insert(cidr.clone()) {
            entries.push(IpListEntry::new(&cidr, default_port));
        }
    }
    entries
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cidrs(text: &str) -> Vec<(String, i32)> {
        parse_ip_list_text(text.as_bytes(), 0)
            .entries
            .into_iter()
            .map(|e| (e.cidr, e.port))
            .collect()
    }

    fn e(cidr: &str, port: i32) -> (String, i32) {
        (cidr.to_owned(), port)
    }

    #[test]
    fn normalizes() {
        assert_eq!(normalize_cidr("1.2.3.4").as_deref(), Some("1.2.3.4"));
        assert_eq!(normalize_cidr("1.2.3.4/32").as_deref(), Some("1.2.3.4"));
        assert_eq!(normalize_cidr("1.2.3.4/24").as_deref(), Some("1.2.3.0/24"));
        assert_eq!(
            normalize_cidr(" 10.0.0.0/8 ").as_deref(),
            Some("10.0.0.0/8")
        );
        assert_eq!(normalize_cidr("1.2.3"), None);
        assert_eq!(normalize_cidr("010.0.0.1"), None);
        assert_eq!(normalize_cidr("1.2.3.4/0"), None);
        assert_eq!(normalize_cidr("1.2.3.4/33"), None);
        assert_eq!(
            normalize_cidr("2606:4700:D0::/64").as_deref(),
            Some("2606:4700:d0::/64")
        );
        assert_eq!(
            normalize_cidr("[2606:4700::1]").as_deref(),
            Some("2606:4700::1")
        );
        assert_eq!(
            normalize_cidr("[2606:4700::]/32").as_deref(),
            Some("2606:4700::/32")
        );
        assert_eq!(normalize_cidr("::ffff:1.2.3.4").as_deref(), Some("1.2.3.4"));
        assert_eq!(
            normalize_cidr("::ffff:1.2.3.0/120").as_deref(),
            Some("1.2.3.0/24")
        );
        assert_eq!(
            normalize_cidr("2001:db8:0:0:1:0:0:1").as_deref(),
            Some("2001:db8::1:0:0:1")
        );
        assert_eq!(normalize_cidr("fe80::1%eth0").as_deref(), Some("fe80::1"));
        assert_eq!(
            normalize_cidr("1:2:3:4:5:6:7:8").as_deref(),
            Some("1:2:3:4:5:6:7:8")
        );
        assert_eq!(
            normalize_cidr("1:0:3:4:5:6:7:8").as_deref(),
            Some("1:0:3:4:5:6:7:8")
        );
        assert_eq!(normalize_cidr(":::1"), None);
        assert_eq!(normalize_cidr("1::2::3"), None);
        assert_eq!(normalize_cidr("::").as_deref(), Some("::"));
    }

    #[test]
    fn parses_lines_and_comments() {
        let text = "\u{feff}# list\n1.1.1.1\n8.8.8.0/24 53\n9.9.9.9:853 // dot\n; skipped\n[2606:4700::1111]:443\n\
                    1.1.1.1\n2001:db8::/32\r\n";
        let r = parse_ip_list_text(text.as_bytes(), 0);
        assert_eq!(
            r.entries
                .iter()
                .map(|e| (e.cidr.clone(), e.port))
                .collect::<Vec<_>>(),
            vec![
                e("1.1.1.1", 0),
                e("8.8.8.0/24", 53),
                e("9.9.9.9", 853),
                e("2606:4700::1111", 443),
                e("2001:db8::/32", 0)
            ]
        );
        assert_eq!(r.duplicates, 1);
        assert_eq!(r.rejected, 0);
    }

    #[test]
    fn default_port_applies_to_portless() {
        let r = parse_ip_list_text(b"1.1.1.1\n2.2.2.2:80", 53);
        assert_eq!(r.entries[0].port, 53);
        assert_eq!(r.entries[1].port, 80);
        assert_eq!(parse_ip_list_text(b"1.1.1.1", 70000).entries[0].port, 0);
    }

    #[test]
    fn ranges() {
        assert_eq!(cidrs("10.0.0.0-10.0.0.255"), vec![e("10.0.0.0/24", 0)]);
        assert_eq!(
            cidrs("10.0.0.1 - 10.0.0.6"),
            vec![
                e("10.0.0.1", 0),
                e("10.0.0.2/31", 0),
                e("10.0.0.4/31", 0),
                e("10.0.0.6", 0)
            ]
        );
        assert_eq!(
            cidrs("10.0.0.10-12"),
            vec![e("10.0.0.10/31", 0), e("10.0.0.12", 0)]
        );
        assert_eq!(cidrs("10.0.0.3\u{2013}10.0.0.2"), vec![e("10.0.0.2/31", 0)]);
        assert_eq!(cidrs("1.0.0.0-1.0.0.3:53"), vec![e("1.0.0.0/30", 53)]);
        assert_eq!(
            cidrs("2001:db8::-2001:db8::ffff"),
            vec![e("2001:db8::/112", 0)]
        );
        assert_eq!(
            cidrs("[2001:db8::1]-[2001:db8::1]:53"),
            vec![e("2001:db8::1", 53)]
        );
        // The whole space is refused.
        let r = parse_ip_list_text(b"0.0.0.0-255.255.255.255", 0);
        assert!(r.entries.is_empty());
        assert_eq!(r.rejected, 1);
    }

    #[test]
    fn tabular_files() {
        let csv = "ip,port,country\n1.1.1.1,53,AU\n\"8.8.8.8\",,US\n9.9.9.999,53,CH\n";
        let r = parse_ip_list_text(csv.as_bytes(), 0);
        assert_eq!(
            r.entries
                .iter()
                .map(|e| (e.cidr.clone(), e.port))
                .collect::<Vec<_>>(),
            vec![e("1.1.1.1", 53), e("8.8.8.8", 0)]
        );
        assert_eq!(r.rejected, 1);
        assert_eq!(r.samples, vec!["9.9.9.999".to_owned()]);
        // Whitespace rows after a header take the port column too.
        let r = parse_ip_list_text(b"address port\n1.2.3.4 80\n", 0);
        assert_eq!(r.entries[0].port, 80);
        // Unrelated words in a separated row are ignored; a row of them is rejected whole.
        let r = parse_ip_list_text(b"1.1.1.1,cloudflare\nfoo,bar\n", 0);
        assert_eq!(r.entries.len(), 1);
        assert_eq!(r.rejected, 1);
        assert_eq!(r.samples, vec!["foo,bar".to_owned()]);
    }

    #[test]
    fn rejects_words() {
        let r = parse_ip_list_text(b"hello world\n1.1.1.1 extra\n80\n", 0);
        assert_eq!(r.entries.len(), 1);
        assert_eq!(r.rejected, 4);
        assert_eq!(r.samples, vec!["hello", "world", "extra", "80"]);
        let long = "x".repeat(100);
        let r = parse_ip_list_text(long.as_bytes(), 0);
        assert_eq!(r.samples[0].len(), SAMPLE_CHARS);
    }

    #[test]
    fn format_round_trips() {
        for (cidr, port) in [
            ("1.2.3.4", 0),
            ("1.2.3.4", 53),
            ("1.2.3.0/24", 0),
            ("1.2.3.0/24", 443),
            ("2606:4700::1", 443),
            ("2606:4700::/32", 2408),
        ] {
            let entry = IpListEntry::new(cidr, port);
            let text = format_entry(&entry);
            let back = parse_ip_list_text(text.as_bytes(), 0);
            assert_eq!(back.entries, vec![entry], "{text}");
        }
        assert_eq!(format_target("::1", 53), "[::1]:53");
        assert_eq!(format_target("1.1.1.1", 0), "1.1.1.1");
    }

    #[test]
    fn counts() {
        assert!(is_host_cidr("1.2.3.4"));
        assert!(is_host_cidr("1.2.3.4/32"));
        assert!(is_host_cidr("::1/128"));
        assert!(!is_host_cidr("::1/64"));
        assert!(!is_host_cidr(""));
        assert_eq!(address_count("1.2.3.0/24"), 256);
        assert_eq!(address_count("1.2.3.4"), 1);
        assert_eq!(address_count("2001:db8::/32"), 1 << 63);
        assert_eq!(address_count("1.2.3.0/40"), 0);
        assert_eq!(
            entries_from_cidrs(&["1.1.1.1/32", "1.1.1.1", "bad", "10.0.0.5/8"], 7),
            vec![
                IpListEntry::new("1.1.1.1", 7),
                IpListEntry::new("10.0.0.0/8", 7)
            ]
        );
    }
}
