//! Subscription and file import, ported from `src/configs/sub/SubscriptionParser.cpp` (`ParseDocument`,
//! `Parser::document`, `documentBody`, `link`) and `include/configs/sub/SubscriptionScan.hpp`.
//!
//! Status: share-link lists (plain, base64, wrapped base64, base64 per line), sing-box JSON (full
//! configs, outbound arrays, single outbounds), Clash YAML, Xray JSON, WireGuard `.conf` files and the
//! OpenVPN / OpenConnect / AnyConnect files, SIP008 JSON, json:// and throne://add/ links of every type 1.4.5
//! imports and Amnezia vpn:// links are ported.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use serde_json::Value;

use crate::Outbound;
use crate::diag::report::ParseReport;
use crate::diag::{Issue, Scope};
use crate::links::{LinkError, parse_link};
use crate::{clash, singbox};

/// What one import produced, counted the way Throne's import report counts.
#[derive(Debug, Default)]
pub struct ImportOutcome {
    pub outbounds: Vec<Outbound>,
    /// Entries refused: unknown link types, links that do not parse, profiles that fail validation.
    pub failed: Vec<(String, String)>,
    /// Entries Throne imports that throne-rs cannot yet: (profile type, name, what).
    pub unported: Vec<(String, String, String)>,
    /// `ParseReport`s, in document order: every refused item and every imported one with issues.
    pub reports: Vec<ParseReport>,
    /// Profile types met whose import diagnostics throne-rs does not port: their issues may be missing.
    pub diagnostics_unported: Vec<String>,
}

/// What a diagnostics scope gathered around one item.
pub(crate) struct ItemDiag {
    pub issues: Vec<Issue>,
    /// Whether `Validate` ran (a refusal before it is a parse failure).
    pub validated: bool,
    pub unported: Vec<String>,
    pub bean: Option<serde_json::Map<String, Value>>,
}

impl ItemDiag {
    pub(crate) fn of(scope: &Scope) -> Self {
        Self {
            issues: scope.issues(),
            validated: scope.validated(),
            unported: scope.unported(),
            bean: scope.bean(),
        }
    }
}

/// Runs `parse` under its own diagnostics scope.
pub(crate) fn scoped<T>(parse: impl FnOnce() -> T) -> (T, ItemDiag) {
    let scope = Scope::new();
    let result = parse();
    let diag = ItemDiag::of(&scope);
    (result, diag)
}

impl ImportOutcome {
    fn note(&mut self, diag: &ItemDiag) {
        for kind in &diag.unported {
            if !self.diagnostics_unported.contains(kind) {
                self.diagnostics_unported.push(kind.clone());
            }
        }
    }

    /// `Parser::report`.
    fn report(&mut self, source: String, imported: bool, issues: Vec<Issue>) {
        self.reports.push(ParseReport {
            source,
            imported,
            issues,
            document: false,
        });
    }

    /// `Parser::reportDocument`.
    fn report_document(&mut self, source: String, issues: Vec<Issue>) {
        self.reports.push(ParseReport {
            source,
            imported: false,
            issues,
            document: true,
        });
    }
}

/// `kMaxDepth`.
const MAX_DEPTH: usize = 16;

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
    let text = decoded_document(body.as_bytes());
    if text.is_empty() {
        return out;
    }
    document(&mut out, &text, false, true, 0, "");
    out
}

thread_local! {
    /// The file a document came from (`Parser::fileName`), for the profiles it names.
    static FILE_NAME: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
}

fn file_name() -> String {
    FILE_NAME.with(|f| f.borrow().clone())
}

/// `ParseDocument(body, sink, fileName)`: a file's lone unnamed profile takes the file's name, and an OpenVPN or
/// OpenConnect file without a name of its own is named after the file.
pub fn parse_document_named(body: &str, file_name: &str) -> ImportOutcome {
    let name = file_name.trim().to_owned();
    FILE_NAME.with(|f| *f.borrow_mut() = name.clone());
    let mut out = parse_document(body);
    FILE_NAME.with(|f| f.borrow_mut().clear());
    if !name.is_empty()
        && produced(&out) == 1
        && let Some(o) = out.outbounds.first_mut()
        && o.name().trim().is_empty()
    {
        o.set_name(&name);
    }
    out
}

/// At a file's top level: the file's name for a VPN profile the config leaves unnamed (`fallbackName`).
fn file_named(entry: &mut singbox::Entry, name: &mut String, depth: usize) {
    if depth != 0 || !name.is_empty() {
        return;
    }
    *name = file_name();
    if let singbox::Entry::Profile(o) = entry
        && o.name().trim().is_empty()
        && !name.is_empty()
    {
        o.set_name(name);
    }
}

/// `Parser::produced`: the profiles taken so far (those throne-rs lists as unported included).
fn produced(out: &ImportOutcome) -> usize {
    out.outbounds.len() + out.unported.len()
}

/// The trimmed body, decoded when it is base64, as `ParseDocument` and `ShippedRoutingLink` read it.
pub(crate) fn decoded_document(body: &[u8]) -> String {
    let mut text = trim(&String::from_utf8_lossy(body)).to_owned();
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
    text
}

/// `Parser::document`; `override_name` names WireGuard profiles of a vpn:// link.
fn document(
    out: &mut ImportOutcome,
    raw: &str,
    allow_base64: bool,
    need_parse: bool,
    depth: usize,
    override_name: &str,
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
            override_name,
        );
        return;
    }
    if text.starts_with('{') || text.starts_with('[') {
        // `QJsonDocument::fromJson`; serde_json reads what it accepts the same way, the Qt port the rest.
        let parsed = serde_json::from_str::<Value>(text).or_else(|_| crate::qtjson::parse(text));
        match parsed {
            Ok(doc) => {
                json(out, &doc, text);
                return;
            }
            // Whole documents only: the per-line split of a broken one would repeat the error for every brace line.
            Err(error) if need_parse && looks_like_json(text) => {
                let (before, reported_before) = (produced(out), out.reports.len());
                document_body(out, text, need_parse, depth, override_name);
                if produced(out) == before && out.reports.len() == reported_before {
                    report_json_syntax(out, text, &error);
                }
                return;
            }
            Err(_) => {}
        }
    }
    document_body(out, text, need_parse, depth, override_name);
}

/// `looksLikeJson`: INI sections ("[Interface]", "[General]") also open with '['; JSON arrays hold values, not
/// bare words.
fn looks_like_json(text: &str) -> bool {
    if text.starts_with('{') {
        return true;
    }
    let rest = trim(&text[1..]);
    rest.chars()
        .next()
        .is_some_and(|c| matches!(c, '{' | '[' | '"' | ']' | '-') || c.is_ascii_digit())
}

/// `Parser::reportJsonSyntax`.
fn report_json_syntax(out: &mut ImportOutcome, text: &str, error: &crate::qtjson::QtJsonError) {
    let offset = error.offset.min(text.len());
    let mut line = 1;
    let mut line_start = 0;
    for (i, &c) in text.as_bytes()[..offset].iter().enumerate() {
        if c == b'\n' {
            line += 1;
            line_start = i + 1;
        }
    }
    let message = format!(
        "Not valid JSON: {} at line {line}, column {}.",
        error.message,
        offset - line_start + 1
    );
    out.report_document(String::new(), vec![Issue::error("", message.clone())]);
    out.failed.push((String::new(), message));
}

/// `Parser::json`: Xray first (it shares the `outbounds` wrapper), then sing-box, then SIP008.
fn json(out: &mut ImportOutcome, doc: &Value, text: &str) {
    if let Some(sub) = crate::xray::document::sub_type(doc) {
        for (source, name, entry, issues) in crate::xray::document::entries(doc, sub) {
            let diag = ItemDiag {
                issues,
                validated: true,
                unported: Vec::new(),
                bean: None,
            };
            accept(out, entry, source, name, diag);
        }
        return;
    }
    match doc {
        Value::Object(o) if o.contains_key("outbounds") || o.contains_key("endpoints") => {
            let list = |key| {
                o.get(key)
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default()
            };
            sing_box(out, &list("outbounds"), false);
            sing_box(out, &list("endpoints"), true);
        }
        Value::Object(_) if doc.get("type").is_some() => {
            // A single sing-box outbound imports as a custom profile holding the text as written.
            let source = sing_box_source(false, singbox_tag(doc), 1);
            let mut issues = Vec::new();
            let profile = crate::custom::Custom {
                name: String::new(),
                subtype: crate::custom::OUTBOUND.into(),
                config: text.to_owned(),
            }
            .accept(&mut issues);
            let diag = ItemDiag {
                issues,
                validated: true,
                unported: Vec::new(),
                bean: None,
            };
            accept(
                out,
                singbox::Entry::Profile(profile),
                source,
                String::new(),
                diag,
            );
        }
        Value::Array(a) if a.first().is_some_and(|f| f.get("type").is_some()) => {
            sing_box(out, a, false);
        }
        _ => {
            if text.contains("version") && text.contains("servers") {
                sip008(out, doc);
            }
        }
    }
}

/// `Parser::sip008`: each server a Shadowsocks profile.
fn sip008(out: &mut ImportOutcome, doc: &Value) {
    let servers = doc
        .as_object()
        .and_then(|o| o.get("servers"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let empty = serde_json::Map::new();
    for (index, server) in servers.iter().enumerate() {
        let server = server.as_object().unwrap_or(&empty);
        let (entry, diag) = scoped(|| {
            if server.is_empty() {
                crate::clash::refused_warning("Empty server object.".into())
            } else {
                singbox::sip008(server)
            }
        });
        let source = format!("SIP008 server #{}", index + 1);
        accept(out, entry, source, String::new(), diag);
    }
}

fn singbox_tag(v: &Value) -> &str {
    v.get("tag").and_then(Value::as_str).unwrap_or_default()
}

/// `singBoxSource`: how the import report names an entry.
fn sing_box_source(endpoint: bool, tag: &str, index: usize) -> String {
    let what = if endpoint { "endpoint" } else { "outbound" };
    if tag.trim().is_empty() {
        format!("sing-box {what} #{index}")
    } else {
        format!("sing-box {what} \"{}\"", tag.trim())
    }
}

/// `Parser::singBox` over one list.
fn sing_box(out: &mut ImportOutcome, items: &[Value], endpoint: bool) {
    for (index, item) in items.iter().enumerate() {
        let tag = singbox_tag(item).to_owned();
        let source = sing_box_source(endpoint, &tag, index + 1);
        let (entry, diag) = scoped(|| singbox::entry(item));
        accept(out, entry, source, tag, diag);
    }
}

/// `Parser::accept`: an Error refuses the item, warnings travel with an imported one.
fn accept(
    out: &mut ImportOutcome,
    entry: singbox::Entry,
    source: String,
    name: String,
    diag: ItemDiag,
) {
    out.note(&diag);
    let mut issues = diag.issues;
    // `Parser::accept`: an Error reported while parsing refuses the profile too.
    let entry = match entry {
        singbox::Entry::Profile(_) if crate::diag::has_error(&issues) => {
            let first = issues
                .iter()
                .find(|i| i.is_error())
                .map(|i| i.message.clone());
            singbox::Entry::Refused(first.unwrap_or_default())
        }
        other => other,
    };
    match entry {
        singbox::Entry::Profile(o) => {
            if !issues.is_empty() {
                out.report(source, true, issues);
            }
            out.outbounds.push(o);
        }
        singbox::Entry::Refused(reason) => {
            // A reason 1.4.5 reports itself (an empty object, an unknown type) is already in the list.
            let reported = issues.iter().any(|i| i.message == reason);
            if !reported && !crate::diag::has_error(&issues) {
                issues.push(Issue::error("", reason.clone()));
            }
            out.report(source.clone(), false, issues);
            out.failed.push((source, reason));
        }
        singbox::Entry::Unported(kind, what) => out.unported.push((kind, name, what)),
        singbox::Entry::Skip => {}
    }
}

/// The proxy name back out of a `Clash proxy "name"` source label.
fn clash_name(source: &str) -> String {
    source
        .strip_prefix("Clash proxy \"")
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or_default()
        .to_owned()
}

/// `Parser::documentBody`.
fn document_body(
    out: &mut ImportOutcome,
    text: &str,
    need_parse: bool,
    depth: usize,
    override_name: &str,
) {
    if text.contains("proxies:") {
        match clash::document(text) {
            clash::Document::Proxies(items) => {
                for (source, entry, diag) in items {
                    let name = match &entry {
                        singbox::Entry::Unported(..) => clash_name(&source),
                        _ => String::new(),
                    };
                    accept(out, entry, source, name, diag);
                }
            }
            clash::Document::Refused(reason) => {
                out.report_document(String::new(), vec![Issue::error("", reason.clone())]);
                out.failed.push((String::new(), reason));
            }
        }
        return;
    }
    if crate::wireguard::has_sections(text) {
        // Parser::wireguardFile: the whole text is one configuration.
        // A failed one is labelled with the name it was given.
        let mut name = override_name.to_owned();
        let (entry, diag) = scoped(|| {
            crate::diag::parse_ext::wireguard_conf(text, true);
            match crate::wireguard::parse_conf(text, override_name) {
                Ok(bean) => {
                    name = bean.name.clone();
                    let json = bean.export();
                    match singbox::validate(&json) {
                        Ok(()) => singbox::Entry::Profile(Outbound::from_json(json)),
                        Err(singbox::Problem::Refused(r)) => singbox::Entry::Refused(r),
                        Err(singbox::Problem::Unported(w)) => {
                            singbox::Entry::Unported("wireguard".into(), w)
                        }
                    }
                }
                Err(reason) => singbox::Entry::Refused(reason),
            }
        });
        accept(
            out,
            entry,
            named_file_source("WireGuard config", &name),
            String::new(),
            diag,
        );
        return;
    }
    // Parser::openVpnFile: the whole text is one configuration.
    if crate::vpn::looks_like_ovpn_config(text) {
        let ((entry, mut name), diag) = scoped(|| crate::vpn::import_ovpn(text));
        let mut entry = vpn_entry(entry);
        file_named(&mut entry, &mut name, depth);
        accept(
            out,
            entry,
            named_file_source("OpenVPN config", &name),
            String::new(),
            diag,
        );
        return;
    }
    // Parser::openConnectProfile: an AnyConnect XML profile gives a profile per host; a document problem
    // is no failed entry.
    if crate::vpn::looks_like_openconnect_profile(text) {
        const KIND: &str = "OpenConnect profile";
        let (parsed, diag) = scoped(|| crate::vpn::import_openconnect(text));
        match parsed {
            crate::vpn::OpenConnectImport::Failed => {
                let mut issues = diag.issues;
                if !crate::diag::has_error(&issues) {
                    issues.push(Issue::error("", "Could not be parsed."));
                }
                out.report_document(KIND.into(), issues);
            }
            crate::vpn::OpenConnectImport::Hosts(hosts) => {
                if !diag.issues.is_empty() {
                    out.report_document(KIND.into(), diag.issues);
                }
                for host in hosts {
                    let ((entry, name), diag) = scoped(|| crate::vpn::accept_openconnect(host));
                    accept(
                        out,
                        vpn_entry(entry),
                        named_file_source(KIND, &name),
                        String::new(),
                        diag,
                    );
                }
            }
            crate::vpn::OpenConnectImport::Profile(entry, mut name) => {
                let mut entry = vpn_entry(entry);
                file_named(&mut entry, &mut name, depth);
                accept(
                    out,
                    entry,
                    named_file_source(KIND, &name),
                    String::new(),
                    diag,
                );
            }
        }
        return;
    }
    if need_parse && text.contains('\n') {
        for item in items(text) {
            document(out, item, true, false, depth + 1, override_name);
        }
        return;
    }
    link(out, text, depth, override_name);
}

fn vpn_entry(entry: crate::vpn::VpnEntry) -> singbox::Entry {
    match entry {
        crate::vpn::VpnEntry::Profile(json) => singbox::Entry::Profile(Outbound::from_json(json)),
        crate::vpn::VpnEntry::Refused(reason) => singbox::Entry::Refused(reason),
    }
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
fn link(out: &mut ImportOutcome, line: &str, depth: usize, override_name: &str) {
    if line.starts_with("//") || line.starts_with('#') || line.chars().count() < 2 {
        return;
    }
    let lower = line.to_ascii_lowercase();
    if line.starts_with("json://") {
        json_link(out, line, false);
        return;
    }
    if lower.starts_with("throne://add/") {
        json_link(out, line, true);
        return;
    }
    if lower.starts_with("vpn://") {
        vpn_link(out, line, depth);
        return;
    }
    let (parsed, diag) = scoped(|| parse_link(line));
    match parsed {
        Ok(mut outbound) => {
            // A WireGuard link without a name of its own takes the one it was given.
            let given = override_name.trim();
            if outbound.kind() == "wireguard"
                && outbound.name().trim().is_empty()
                && !given.is_empty()
            {
                outbound.set_name(given);
            }
            let source = link_source(line, Some(outbound.json()));
            accept(
                out,
                singbox::Entry::Profile(outbound),
                source,
                String::new(),
                diag,
            );
        }
        Err(LinkError::NoScheme) => {}
        Err(LinkError::RoutingLink) => {}
        Err(LinkError::Unported { kind, name }) => {
            out.note(&diag);
            out.unported
                .push((kind.clone(), name, format!("{kind} links")))
        }
        Err(LinkError::Unsupported(scheme)) if !scheme.contains(' ') => {
            // `Parser::link`: an unknown scheme is refused with a warning.
            let lower = scheme.to_lowercase();
            let known = lower == "json" || crate::links::is_link_scheme(&format!("{lower}://"));
            let message = if known {
                format!("Write the link type in lower case: \"{lower}://\", not \"{scheme}://\".")
            } else {
                format!("Unsupported link type \"{scheme}://\".")
            };
            out.report(
                link_source(line, None),
                false,
                vec![Issue::warning("", message)],
            );
            out.failed.push((
                line.to_owned(),
                format!("Unsupported link type \"{scheme}://\"."),
            ));
        }
        Err(e) => {
            let mut reason = match &e {
                LinkError::Invalid(r) => r.clone(),
                other => other.to_string(),
            };
            // A ported type refused before `Validate` failed its parse: 1.4.5 says so in these words.
            if crate::links::link_kind(line).is_some_and(crate::diag::validate::ported)
                && !diag.validated
                && !crate::diag::has_error(&diag.issues)
            {
                reason = "Could not be parsed.".into();
            }
            let source = link_source(line, diag.bean.as_ref());
            accept(
                out,
                singbox::Entry::Refused(reason),
                source,
                String::new(),
                diag,
            );
        }
    }
}

/// `Protocols::Find`: the profile types 1.4.5 knows, aliases included.
fn known_protocol(kind: &str) -> bool {
    matches!(
        kind,
        "autoselector"
            | "socks"
            | "http"
            | "shadowsocks"
            | "trojan"
            | "vmess"
            | "vless"
            | "xrayvless"
            | "hysteria"
            | "hysteria2"
            | "tuic"
            | "naive"
            | "trusttunnel"
            | "anytls"
            | "mieru"
            | "snell"
            | "shadowtls"
            | "wireguard"
            | "masque"
            | "openvpn"
            | "openconnect"
            | "tailscale"
            | "ssh"
            | "dnstt"
            | "masterdns"
            | "direct"
            | "custom"
            | "extracore"
            | "chain"
    )
}

/// Whether `QUrl` (tolerant mode) calls the link valid: a scheme, and an authority whose host and port parse.
fn qurl_valid(link: &str) -> bool {
    let Some((scheme, rest)) = link.split_once(':') else {
        return false;
    };
    let mut chars = scheme.chars();
    if !chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        || !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    {
        return false;
    }
    let Some(rest) = rest.strip_prefix("//") else {
        return true;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let hostport = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let (host, port) = if let Some(inner) = hostport.strip_prefix('[') {
        match inner.split_once(']') {
            Some((h, after)) if h.parse::<std::net::Ipv6Addr>().is_ok() => {
                match after.strip_prefix(':') {
                    Some(p) => ("", Some(p)),
                    None if after.is_empty() => ("", None),
                    None => return false,
                }
            }
            _ => return false,
        }
    } else {
        match hostport.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (hostport, None),
        }
    };
    let host_ok = !host
        .chars()
        .any(|c| c.is_ascii_control() || " \"<>[\\]^`{|}".contains(c));
    let port_ok = port.is_none_or(|p| p.is_empty() || p.parse::<u16>().is_ok());
    host_ok && port_ok
}

/// The path and fragment of a link, fully decoded, as `QUrl::path()` and `QUrl::fragment()` give them.
fn link_path_and_fragment(link: &str) -> (String, String) {
    let decode = |s: &str| {
        percent_encoding::percent_decode_str(s)
            .decode_utf8_lossy()
            .into_owned()
    };
    let (rest, fragment) = link.split_once('#').unwrap_or((link, ""));
    let rest = rest.split_once('?').map_or(rest, |(r, _)| r);
    let after_scheme = rest.split_once("://").map_or("", |(_, r)| r);
    let path = after_scheme.find('/').map_or("", |i| &after_scheme[i..]);
    (decode(path), decode(fragment))
}

/// `DecodeB64IfValid`: strict base64, empty on any error.
fn decode_b64_if_valid(text: &str, url: bool) -> Vec<u8> {
    crate::dnstunnel::qt_base64_abort(text.as_bytes(), url).unwrap_or_default()
}

/// `Parser::jsonLink`: a profile's `ExportToJson` in a `throne://add/` link (base64 path) or a `json://`
/// one (base64url fragment), parsed with `ParseFromJson` and taken by `accept`.
fn json_link(out: &mut ImportOutcome, line: &str, throne_add: bool) {
    let mut kind = String::new();
    let mut name = String::new();
    let source = |kind: &str, name: &str| {
        let mut label = String::from(if throne_add {
            "throne://add/"
        } else {
            "json://"
        });
        label += kind;
        let shown = elide(name);
        if !shown.is_empty() {
            label += " #";
            label += &shown;
        }
        label
    };
    let damaged = |out: &mut ImportOutcome, label: String, message: &str| {
        out.report(label.clone(), false, vec![Issue::error("", message)]);
        out.failed.push((label, message.to_owned()));
    };
    if !qurl_valid(line) {
        damaged(
            out,
            source(&kind, &name),
            "The link is damaged: it is not a valid URL.",
        );
        return;
    }
    let (path, fragment) = link_path_and_fragment(line);
    let mut data = if throne_add {
        decode_b64_if_valid(path.get(1..).unwrap_or_default(), false)
    } else {
        decode_b64_if_valid(&fragment, true)
    };
    // ExportJsonLink emits the url-safe alphabet, which the standard decoder rejects whenever '-' or '_' occurs.
    if data.is_empty() && throne_add {
        data = decode_b64_if_valid(path.get(1..).unwrap_or_default(), true);
    }
    if data.is_empty() {
        damaged(
            out,
            source(&kind, &name),
            "The link is damaged: its payload is not valid base64.",
        );
        return;
    }
    let data = match crate::qtjson::parse(&String::from_utf8_lossy(&data)) {
        Ok(Value::Object(o)) if !o.is_empty() => o,
        _ => {
            damaged(
                out,
                source(&kind, &name),
                "The link is damaged: its payload is not a JSON object.",
            );
            return;
        }
    };
    let text_of = |key: &str| {
        data.get(key)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    name = text_of("tag");
    let registry = if data.contains_key("protocol") {
        kind = format!("xray{}", text_of("protocol"));
        kind.clone()
    } else {
        kind = text_of("type");
        if let Some(refusal) = crate::route_share::refused_foreign_type(&kind) {
            damaged(out, source(&kind, &name), refusal);
            return;
        }
        crate::registry_id(&kind).to_owned()
    };
    if !known_protocol(&registry) {
        let message = if kind.is_empty() {
            "Missing \"type\".".to_owned()
        } else {
            format!("Unsupported profile type \"{kind}\".")
        };
        damaged(out, source(&kind, &name), &message);
        return;
    }
    let label = source(&kind, &name);
    let (entry, diag) = match registry.as_str() {
        "xrayvless" => {
            let (parsed, diag) = scoped(|| crate::xray::XrayVless::parse_import(&data));
            match parsed {
                Some(v) => {
                    let mut issues = diag.issues;
                    let profile = v.accept(&mut issues);
                    let diag = ItemDiag {
                        issues,
                        validated: true,
                        unported: diag.unported,
                        bean: None,
                    };
                    (singbox::Entry::Profile(profile), diag)
                }
                None => (singbox::Entry::Refused("Could not be parsed.".into()), diag),
            }
        }
        "custom" => {
            // Only an empty object fails `Custom::ParseFromJson`, and that was refused above.
            let mut issues = Vec::new();
            let profile = crate::custom::Custom::from_json(&data)
                .unwrap_or(crate::custom::Custom {
                    name: String::new(),
                    subtype: String::new(),
                    config: String::new(),
                })
                .accept(&mut issues);
            let diag = ItemDiag {
                issues,
                validated: true,
                unported: Vec::new(),
                bean: None,
            };
            (singbox::Entry::Profile(profile), diag)
        }
        "openvpn" | "openconnect" => scoped(|| match crate::vpn::import_json(&registry, &data) {
            Some(entry) => vpn_entry(entry),
            None => singbox::Entry::Refused("Could not be parsed.".into()),
        }),
        "tailscale" => scoped(|| match crate::tailscale::Tailscale::from_json(&data) {
            Some(t) => {
                // `tailscale::Validate`; it has no foreign state to strip.
                for issue in t.issues() {
                    crate::diag::report(issue);
                }
                singbox::Entry::Profile(Outbound::from_json(t.to_json()))
            }
            None => singbox::Entry::Refused("Could not be parsed.".into()),
        }),
        "direct" => scoped(|| singbox::direct(&data)),
        // The sing-box types: their `ExportToJson` is what `ParseFromJson` reads from a sing-box outbound.
        _ => scoped(|| match singbox::entry(&Value::Object(data.clone())) {
            // The outbound's own type is the link's, so only a parse that returned nothing lands here.
            singbox::Entry::Skip => singbox::Entry::Refused("Could not be parsed.".into()),
            other => other,
        }),
    };
    accept(out, entry, label, name, diag);
}

/// `QUrl::fromPercentEncoding`: `%XX` decoded, anything else kept, then read as UTF-8.
fn from_percent_encoding(text: &str) -> String {
    percent_encoding::percent_decode_str(text)
        .decode_utf8_lossy()
        .into_owned()
}

/// `uncompressVpnPayload`: `qUncompress` of a payload whose size header and zlib header look right; empty
/// otherwise or when it does not inflate.
fn uncompress_vpn_payload(data: &[u8]) -> Vec<u8> {
    const MAX_SIZE: u32 = 16 * 1024 * 1024;
    if data.len() < 6 {
        return Vec::new();
    }
    let expected = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    let (cmf, flg) = (u32::from(data[4]), u32::from(data[5]));
    if expected == 0 || expected > MAX_SIZE || cmf & 0x0F != 8 || ((cmf << 8) | flg) % 31 != 0 {
        return Vec::new();
    }
    // `qUncompress` grows its buffer past the header's size as needed; this bounds what a hostile stream inflates to.
    miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(&data[4..], 16 * MAX_SIZE as usize)
        .unwrap_or_default()
}

/// One config an Amnezia export holds.
struct VpnConfig {
    text: String,
    container: String,
    wireguard: bool,
}

/// `Parser::vpnLink`: an Amnezia `vpn://` link, base64 (either alphabet) of a qCompress'd JSON export whose
/// containers hold the configs (each read as a document), or of a document itself.
fn vpn_link(out: &mut ImportOutcome, line: &str, depth: usize) {
    let mut raw = &line[6..];
    let mut fragment_name = String::new();
    if let Some(frag) = raw.find('#') {
        fragment_name = from_percent_encoding(&raw[frag + 1..]).trim().to_owned();
        raw = &raw[..frag];
    }
    let source = named_file_source("vpn://", &fragment_name);
    let raw = from_percent_encoding(raw);
    let mut data = decode_b64_if_valid(&raw, false);
    if data.is_empty() {
        data = decode_b64_if_valid(&raw, true);
    }
    if data.is_empty() {
        let message = "The vpn:// link could not be decoded.";
        out.report(source.clone(), false, vec![Issue::error("", message)]);
        out.failed.push((source, message.into()));
        return;
    }
    let uncompressed = uncompress_vpn_payload(&data);
    if !uncompressed.is_empty() {
        data = uncompressed;
    }
    let (before, reported_before) = (produced(out), out.reports.len());
    let text = String::from_utf8_lossy(&data).into_owned();
    match crate::qtjson::parse(&text) {
        Ok(Value::Object(root)) if root.contains_key("containers") => {
            let text_of = |o: &serde_json::Map<String, Value>, key: &str| {
                o.get(key)
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .trim()
                    .to_owned()
            };
            let mut json_name = text_of(&root, "description");
            if json_name.is_empty() {
                json_name = text_of(&root, "name");
            }
            let target_name = if fragment_name.is_empty() {
                json_name
            } else {
                fragment_name.clone()
            };
            let mut configs = Vec::new();
            let containers = root.get("containers").and_then(Value::as_array);
            for container in containers
                .into_iter()
                .flatten()
                .filter_map(Value::as_object)
            {
                let kind = text_of(container, "container");
                // Every protocol object of the container, in key order as `QJsonObject::keys()` lists them.
                for proto in container.values().filter_map(Value::as_object) {
                    let conf = match proto.get("last_config") {
                        Some(Value::String(last)) => match crate::qtjson::parse(last) {
                            Ok(Value::Object(inner)) if inner.contains_key("config") => inner
                                .get("config")
                                .and_then(Value::as_str)
                                .unwrap_or_default()
                                .to_owned(),
                            _ => last.clone(),
                        },
                        Some(Value::Object(last)) => last
                            .get("config")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_owned(),
                        _ => String::new(),
                    };
                    if conf.is_empty() {
                        continue;
                    }
                    configs.push(VpnConfig {
                        wireguard: crate::wireguard::has_sections(&conf),
                        text: conf,
                        container: kind.clone(),
                    });
                }
            }
            let wireguard_count = configs.iter().filter(|c| c.wireguard).count();
            for config in &configs {
                // Several WireGuard confs in one export would share a single name, so each is tagged with its container type.
                let mut name = target_name.clone();
                if config.wireguard
                    && wireguard_count > 1
                    && !name.is_empty()
                    && !config.container.is_empty()
                {
                    name = format!("{name} ({})", config.container);
                }
                document(out, &config.text, false, true, depth + 1, &name);
            }
        }
        _ => document(out, &text, false, true, depth + 1, &fragment_name),
    }
    // Inner items that failed already said why.
    if produced(out) == before && out.reports.len() == reported_before {
        let message = "No importable profile was found in the vpn:// link.";
        out.report(source.clone(), false, vec![Issue::error("", message)]);
        out.failed.push((source, message.into()));
    }
}

/// `namedFileSource`.
fn named_file_source(kind: &str, name: &str) -> String {
    let shown = elide(name);
    if shown.is_empty() {
        kind.to_owned()
    } else {
        format!("{kind} \"{shown}\"")
    }
}

/// `parserElide`: trimmed, at most 64 characters.
pub(crate) fn elide(text: &str) -> String {
    let t = text.trim();
    if t.chars().count() > 64 {
        t.chars().take(64).collect::<String>() + "\u{2026}"
    } else {
        t.to_owned()
    }
}

/// `linkSource`: "scheme://host:port #name", never the raw link; the address from the parsed bean when there is one.
pub(crate) fn link_source(link: &str, bean: Option<&serde_json::Map<String, Value>>) -> String {
    let mut label = match link.find("://") {
        Some(sep) if sep > 0 => format!("{}://", link[..sep].to_lowercase()),
        _ => String::new(),
    };
    let s = |k: &str| {
        bean.and_then(|b| b.get(k))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    let mut host = s("server").trim().to_owned();
    let mut port = bean
        .and_then(|b| b.get("server_port"))
        .and_then(Value::as_i64)
        .unwrap_or(0);
    // WireGuard's `ParseFromLink` sets the server from its peer.
    if let Some(peer) = bean
        .and_then(|b| b.get("peers"))
        .and_then(Value::as_array)
        .and_then(|p| p.first())
        .and_then(Value::as_object)
        && host.is_empty()
    {
        host = peer
            .get("address")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .trim()
            .to_owned();
        port = peer.get("port").and_then(Value::as_i64).unwrap_or(0);
    }
    let mut name = bean
        .map(|b| {
            b.get("tag")
                .or_else(|| b.get("name"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned()
        })
        .unwrap_or_default();
    if host.is_empty() || name.trim().is_empty() {
        let url = url::Url::parse(link).ok();
        if host.is_empty()
            && let Some(u) = &url
            && let (Some(h), Some(p)) = (u.host_str(), u.port())
            && p > 0
            && !h.is_empty()
        {
            host = h.trim_start_matches('[').trim_end_matches(']').to_owned();
            port = i64::from(p);
        }
        if name.trim().is_empty() {
            name = link
                .split_once('#')
                .map(|(_, f)| {
                    percent_encoding::percent_decode_str(f)
                        .decode_utf8_lossy()
                        .into_owned()
                })
                .unwrap_or_default();
        }
    }
    if !host.is_empty() {
        label += &if host.contains(':') {
            format!("[{host}]")
        } else {
            host
        };
        if port > 0 {
            label += &format!(":{port}");
        }
    }
    let shown = elide(&name);
    if !shown.is_empty() {
        label += &format!(" #{shown}");
    }
    label
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_name_their_lone_unnamed_profile() {
        let one = parse_document_named("socks5://127.0.0.1:1080", "home proxy");
        assert_eq!(one.outbounds[0].name(), "home proxy");
        // A named profile keeps its name; several are left as they are.
        let named = parse_document_named("socks5://127.0.0.1:1080#mine", "file");
        assert_eq!(named.outbounds[0].name(), "mine");
        let two = parse_document_named("socks5://127.0.0.1:1080\nsocks5://127.0.0.1:1081", "file");
        assert!(two.outbounds.iter().all(|o| o.name().is_empty()));
        // An OpenVPN file names its profile after its server; one without a server takes the file's name.
        let ovpn = "client\ndev tun\n<ca>\nCA\n</ca>\n";
        let vpn = parse_document_named(ovpn, "office");
        assert_eq!(
            vpn.failed.first().map(|f| f.0.as_str()),
            Some("OpenVPN config \"office\""),
            "{:?}",
            vpn.failed
        );
        let plain = parse_document(ovpn);
        assert_eq!(
            plain.failed.first().map(|f| f.0.as_str()),
            Some("OpenVPN config")
        );
    }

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
            "# c\n  trojan://pw@t:443?sni=t#A\n\nnot a link\nftp://x/y\ndnst://t:443#T\n",
        );
        assert_eq!(out.outbounds.len(), 1);
        assert_eq!(
            out.failed.len(),
            2,
            "ftp:// and a damaged dnst:// are refused, plain text is ignored"
        );
        assert!(out.unported.is_empty());
    }

    fn throne_add(bean: &serde_json::Value) -> String {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        format!(
            "throne://add/{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_string(bean).unwrap())
        )
    }

    #[test]
    fn json_links_strip_foreign_state() {
        let custom = serde_json::json!({"type": "custom", "name": "c", "subtype": "fullconfig",
            "config": r#"{"log": {"output": "/tmp/box.log"}, "outbounds": [{"type": "tor", "extra_args": ["-f", "x"]}]}"#});
        let vless = serde_json::json!({"tag": "v", "protocol": "vless",
            "settings": {"address": "v.example.com", "port": 443, "id": "11111111-2222-3333-4444-555555555555", "encryption": "none"},
            "streamSettings": {"network": "xhttp", "security": "tls", "tlsSettings": {"serverName": "v.example.com"},
                "xhttpSettings": {"path": "/x", "extra": {"downloadSettings": {"address": "d.example.com", "port": 443, "network": "xhttp",
                    "security": "tls", "tlsSettings": {"serverName": "d.example.com", "masterKeyLog": "/tmp/keys"},
                    "sockopt": {"dialerProxy": "other", "domainStrategy": "UseIPv4", "mark": 1}}}}}});
        let out = parse_document(&format!(
            "{}\n{}\n",
            throne_add(&custom),
            throne_add(&vless)
        ));
        assert_eq!(out.outbounds.len(), 2, "{:?}", out.reports);
        assert!(out.unported.is_empty());
        let sources: Vec<&str> = out.reports.iter().map(|r| r.source.as_str()).collect();
        assert_eq!(
            sources,
            ["throne://add/custom", "throne://add/xrayvless #v"]
        );
        let fields = |i: usize| -> Vec<String> {
            out.reports[i]
                .issues
                .iter()
                .map(|i| i.field.clone())
                .collect()
        };
        assert_eq!(fields(0), ["log.output", "outbounds[0].extra_args"]);
        assert!(
            fields(1).contains(
                &"streamSettings.xhttpSettings.extra.downloadSettings.tlsSettings.masterKeyLog"
                    .to_owned()
            )
        );
        let config = out.outbounds[0].json()["config"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(!config.contains("box.log") && !config.contains("extra_args"));
        let stored = serde_json::to_string(out.outbounds[1].json()).unwrap();
        assert!(
            !stored.contains("masterKeyLog")
                && !stored.contains("dialerProxy")
                && !stored.contains("UseIPv4")
                && stored.contains("mark"),
            "{stored}"
        );
    }

    #[test]
    fn damaged_and_refused_json_links() {
        let out = parse_document(
            "throne://add/!!!\njson://x#e30\nJSON://x#e30\nthrone://add/eyJ0eXBlIjogImNoYWluIn0\n",
        );
        let lines: Vec<(String, String)> = out
            .reports
            .iter()
            .map(|r| (r.source.clone(), r.issues[0].message.clone()))
            .collect();
        assert_eq!(
            lines,
            [
                (
                    "throne://add/".into(),
                    "The link is damaged: its payload is not valid base64.".into()
                ),
                (
                    "json://".into(),
                    "The link is damaged: its payload is not a JSON object.".into()
                ),
                (
                    "json:// #e30".into(),
                    "Write the link type in lower case: \"json://\", not \"JSON://\".".into()
                ),
                (
                    "throne://add/chain".into(),
                    "Refused to import a Proxy Chain profile: its hops are profiles of another installation.".into()
                ),
            ]
        );
        let out = parse_document(&format!(
            "{}\n{}\n",
            throne_add(&serde_json::json!({"protocol": "trojan"})),
            throne_add(
                &serde_json::json!({"type": "socks", "tag": "s", "server": "s", "server_port": 1})
            )
        ));
        assert_eq!(
            out.reports[0].issues[0].message,
            "Unsupported profile type \"xraytrojan\"."
        );
        assert!(out.unported.is_empty());
        assert_eq!(out.outbounds.len(), 1, "a socks link imports");
    }

    fn messages(out: &ImportOutcome) -> Vec<(String, String)> {
        out.reports
            .iter()
            .map(|r| (r.source.clone(), r.issues[0].message.clone()))
            .collect()
    }

    #[test]
    fn sip008_servers() {
        let out = parse_document(
            r#"{"version": 1, "servers": [
                {"remarks": "One", "tag": "ignored", "server": "198.51.100.1", "server_port": 8388, "password": "p",
                 "method": " AES-256-GCM ", "plugin": "simple-obfs", "plugin_opts": "  obfs=http  ", "uot": {"enabled": true},
                 "udp_over_tcp": false},
                {"tag": "Two", "server": "s.example.com", "server_port": 8389, "password": "p", "method": "none", "uot": true},
                {},
                7,
                {"remarks": "No server", "server_port": 1, "password": "p", "method": "aes-256-gcm"},
                {"remarks": "Bad method", "server": "s.example.com", "server_port": 1, "password": "p", "method": "rot13"}
            ], "bytes_used": 1}"#,
        );
        assert_eq!(
            out.outbounds.iter().map(Outbound::name).collect::<Vec<_>>(),
            ["One", "Two"]
        );
        let one = out.outbounds[0].json();
        assert_eq!(one["method"], "aes-256-gcm");
        assert_eq!(one["plugin"], "obfs-local");
        assert_eq!(one["plugin_opts"], "obfs=http");
        assert_eq!(one["udp_over_tcp"], true);
        assert_eq!(out.outbounds[1].json()["udp_over_tcp"], true);
        let lines = messages(&out);
        assert_eq!(
            lines[0],
            ("SIP008 server #3".into(), "Empty server object.".into())
        );
        assert_eq!(
            lines[1],
            ("SIP008 server #4".into(), "Empty server object.".into())
        );
        assert_eq!(
            lines[2],
            ("SIP008 server #5".into(), "Could not be parsed.".into())
        );
        assert_eq!(lines[3].0, "SIP008 server #6");
        assert_eq!(out.failed.len(), 4);
        assert!(out.unported.is_empty());
        // Neither "version" nor "servers" as a list: nothing at all.
        assert!(
            parse_document(r#"{"servers": [{"server": "x"}]}"#)
                .reports
                .is_empty()
        );
        assert!(
            parse_document(r#"{"version": 1, "servers": {"server": "x"}}"#)
                .outbounds
                .is_empty()
        );
    }

    #[test]
    fn broken_json_document() {
        let out =
            parse_document("{\"version\": 1,\n \"servers\": [\n {\"server\": \"a\" \"x\": 1}]}");
        assert_eq!(
            messages(&out),
            [(
                String::new(),
                "Not valid JSON: unterminated object at line 3, column 18.".into()
            )]
        );
        assert!(out.reports[0].document);
        // A broken JSON line among links is only that line's business.
        let out = parse_document("[Interface]\nPrivateKey = x\n");
        assert!(
            out.reports
                .iter()
                .all(|r| !r.issues[0].message.starts_with("Not valid JSON"))
        );
    }

    fn vpn(data: &[u8], compress: bool, fragment: &str) -> String {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let payload = if compress {
            let mut p = (data.len() as u32).to_be_bytes().to_vec();
            p.extend(miniz_oxide::deflate::compress_to_vec_zlib(data, 6));
            p
        } else {
            data.to_vec()
        };
        let mut link = format!("vpn://{}", URL_SAFE_NO_PAD.encode(payload));
        if !fragment.is_empty() {
            link = format!("{link}#{fragment}");
        }
        link
    }

    const WG_CONF: &str = "[Interface]\nPrivateKey = eCtXsJZ27+4PbhDkHnB923tkUn2Gj59wZw5wFA75MnU=\nAddress = 10.8.1.2/32\n\n[Peer]\nPublicKey = bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=\nEndpoint = 203.0.113.5:51820\nAllowedIPs = 0.0.0.0/0\n";

    #[test]
    fn amnezia_vpn_links() {
        let last = serde_json::json!({"config": WG_CONF}).to_string();
        let export = serde_json::json!({"description": "Dual", "containers": [
            {"container": "amnezia-wireguard", "wireguard": {"last_config": last}},
            {"container": "amnezia-awg", "awg": {"last_config": {"config": WG_CONF}}, "dns": {"port": 53}},
            {"container": "amnezia-dns"},
        ]})
        .to_string();
        let out = parse_document(&vpn(export.as_bytes(), true, ""));
        assert_eq!(
            out.outbounds.iter().map(Outbound::name).collect::<Vec<_>>(),
            ["Dual (amnezia-wireguard)", "Dual (amnezia-awg)"]
        );
        // The fragment names the profile, a single WireGuard conf keeps the name as it is.
        let single = serde_json::json!({"description": "D", "containers": [
            {"container": "amnezia-awg", "awg": {"last_config": last}}]})
        .to_string();
        let out = parse_document(&vpn(single.as_bytes(), true, "My%20VPN"));
        assert_eq!(out.outbounds[0].name(), "My VPN");
        // Uncompressed text, upper-case scheme, standard alphabet with padding.
        let plain = STANDARD.encode("socks5://198.51.100.8:1080#S\n");
        let out = parse_document(&format!("VPN://{}", plain.replace('=', "%3D")));
        assert_eq!(out.outbounds[0].name(), "S");
        // A bare WireGuard link takes the fragment's name.
        let wg = "wg://203.0.113.9:51820?publickey=bmXOC%2BF1FxEMF9dyiK2H5%2F1SUtzH0JuVo51h2wPfgyo%3D&privatekey=eCtXsJZ27%2B4PbhDkHnB923tkUn2Gj59wZw5wFA75MnU%3D&address=10.9.0.2%2F32";
        let out = parse_document(&vpn(wg.as_bytes(), false, "Link"));
        assert_eq!(out.outbounds[0].name(), "Link");
    }

    #[test]
    fn damaged_vpn_links() {
        let empty = serde_json::json!({"containers": [{"container": "amnezia-awg", "awg": {}}]})
            .to_string();
        let broken =
            serde_json::json!({"description": "B", "containers": [{"container": "amnezia-awg",
            "awg": {"last_config": WG_CONF.replace("PrivateKey", "# PrivateKey")}}]})
            .to_string();
        let out = parse_document(&format!(
            "vpn://\nvpn://!!\n{}\n{}\n{}\n",
            vpn(b"no profile here", false, "Words"),
            vpn(empty.as_bytes(), true, ""),
            vpn(broken.as_bytes(), true, "")
        ));
        assert_eq!(
            messages(&out),
            [
                (
                    "vpn://".into(),
                    "The vpn:// link could not be decoded.".into()
                ),
                (
                    "vpn://".into(),
                    "The vpn:// link could not be decoded.".into()
                ),
                (
                    "vpn:// \"Words\"".into(),
                    "No importable profile was found in the vpn:// link.".into()
                ),
                (
                    "vpn://".into(),
                    "No importable profile was found in the vpn:// link.".into()
                ),
                (
                    "WireGuard config \"B\"".into(),
                    "The [Interface] section has no PrivateKey.".into()
                ),
            ]
        );
        assert_eq!(out.failed.len(), 5);
    }

    #[test]
    fn vpn_payload_headers() {
        let body = br#"{"containers": []}"#;
        let mut good = (body.len() as u32).to_be_bytes().to_vec();
        good.extend(miniz_oxide::deflate::compress_to_vec_zlib(body, 6));
        assert_eq!(uncompress_vpn_payload(&good), body);
        // The size header is a hint: a wrong one still inflates.
        let mut hint = good.clone();
        hint[3] = 1;
        assert_eq!(uncompress_vpn_payload(&hint), body);
        let mut zero = good.clone();
        zero[..4].copy_from_slice(&[0, 0, 0, 0]);
        assert!(uncompress_vpn_payload(&zero).is_empty());
        let mut huge = good.clone();
        huge[..4].copy_from_slice(&(64u32 << 20).to_be_bytes());
        assert!(uncompress_vpn_payload(&huge).is_empty());
        let mut not_zlib = good.clone();
        not_zlib[4] = 0x79;
        assert!(uncompress_vpn_payload(&not_zlib).is_empty());
        assert!(uncompress_vpn_payload(&good[..good.len() / 2]).is_empty());
        let mut checksum = good.clone();
        *checksum.last_mut().unwrap() ^= 0xFF;
        assert!(uncompress_vpn_payload(&checksum).is_empty());
        assert!(uncompress_vpn_payload(b"short").is_empty());
    }

    #[test]
    fn json_links_of_every_type() {
        let links = [
            serde_json::json!({"type": "socks", "tag": "s", "server": "192.0.2.1", "server_port": 1080}),
            serde_json::json!({"type": "hysteria2", "tag": "h", "server": "h.example.com", "server_port": 443,
                "password": "p", "tls": {"enabled": true}}),
            serde_json::json!({"type": "tailscale", "tag": "ts", "advertise_routes": ["10.0.0.0/8", ""]}),
            serde_json::json!({"type": "direct", "tag": "d", "bind_interface": "eth0", "inet4_bind_address": "bad"}),
            serde_json::json!({"type": "openvpn", "tag": "o", "server": "vpn.example.com", "server_port": 1194,
                "otp_profile_id": 3, "tls": {"peer_fingerprint": ["AA".repeat(32)]}}),
            serde_json::json!({"type": "tailscale", "tag": "bad ts", "control_url": "ftp://x"}),
            serde_json::json!({"type": "openvpn-client", "tag": "alias"}),
            serde_json::json!({"type": "selector", "tag": "sel"}),
        ];
        let body: Vec<String> = links
            .iter()
            .enumerate()
            .map(|(i, l)| {
                if i % 2 == 0 {
                    throne_add(l)
                } else {
                    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
                    format!("json://x#{}", URL_SAFE_NO_PAD.encode(l.to_string()))
                }
            })
            .collect();
        let out = parse_document(&body.join("\n"));
        assert!(out.unported.is_empty());
        assert_eq!(
            out.outbounds
                .iter()
                .map(|o| (o.kind(), o.name()))
                .collect::<Vec<_>>(),
            [
                ("socks", "s"),
                ("hysteria2", "h"),
                ("tailscale", "ts"),
                ("direct", "d"),
                ("openvpn", "o")
            ]
        );
        assert_eq!(
            out.outbounds[2].json()["advertise_routes"],
            serde_json::json!(["10.0.0.0/8"])
        );
        assert!(!out.outbounds[3].json().contains_key("inet4_bind_address"));
        assert!(!out.outbounds[4].json().contains_key("otp_profile_id"));
        let fields: Vec<(String, String)> = out
            .reports
            .iter()
            .map(|r| (r.source.clone(), r.issues[0].field.clone()))
            .collect();
        assert_eq!(
            fields,
            [
                ("json://direct #d".into(), "inet4_bind_address".into()),
                ("throne://add/openvpn #o".into(), "otp_profile_id".into()),
                ("json://tailscale #bad ts".into(), "control_url".into()),
                ("throne://add/openvpn-client #alias".into(), String::new()),
                ("json://selector #sel".into(), String::new()),
            ]
        );
    }

    #[test]
    fn routing_links_of_any_scheme() {
        let out = parse_document(
            "happ://routing/onadd/e30\nHAPP://ROUTING/add/e30\nfoo://routing/x\nhapp://routingx/e30\nhapp://crypt/abc\n",
        );
        assert_eq!(
            messages(&out),
            [
                (
                    "happ://".into(),
                    "Unsupported link type \"happ://\".".into()
                ),
                (
                    "happ://".into(),
                    "Unsupported link type \"happ://\".".into()
                ),
            ]
        );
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
