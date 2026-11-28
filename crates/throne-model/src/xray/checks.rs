//! `Validation::*` and the `Checks::Xray*` rules (`src/global/Validation.cpp`,
//! `src/configs/common/xrayStreamSetting.cpp`, `xrayVless.cpp`, `xrayMultiplex.cpp`): `None` is acceptable,
//! `Some(message)` a problem.

use base64::Engine;
use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};

pub(crate) type Check = Option<String>;

/// Returns the problem of a check from the enclosing check, if it has one.
macro_rules! check {
    ($e:expr) => {
        if let Some(problem) = $e {
            return Some(problem);
        }
    };
}
pub(crate) use check;

fn bad(message: &str) -> Check {
    Some(message.to_owned())
}

// ---- Validation:: -----------------------------------------------------------------------------------

fn all_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit())
}

fn signed_digits(s: &str) -> bool {
    all_digits(s.strip_prefix('-').unwrap_or(s))
}

/// `validationParseInt`: an optional '-' and decimal digits, within qint64.
fn parse_int(s: &str) -> Option<i64> {
    let (neg, digits) = match s.strip_prefix('-') {
        Some(d) => (true, d),
        None => (false, s),
    };
    if !all_digits(digits) {
        return None;
    }
    let limit: u64 = i64::MAX as u64 + u64::from(neg);
    let mut v: u64 = 0;
    for c in digits.bytes() {
        let d = u64::from(c - b'0');
        if v > (limit - d) / 10 {
            return None;
        }
        v = v * 10 + d;
    }
    Some(if !neg {
        v as i64
    } else if v == limit {
        i64::MIN
    } else {
        -(v as i64)
    })
}

/// `Validation::ToInt`.
pub(crate) fn to_int(text: &str) -> Option<i64> {
    parse_int(text.trim())
}

/// `Validation::Int` (empty allowed).
pub(crate) fn int(text: &str, min: i64, max: i64) -> Check {
    let t = text.trim();
    if t.is_empty() {
        return None;
    }
    match parse_int(t) {
        Some(v) if v >= min && v <= max => None,
        Some(_) => Some(format!("Must be from {min} to {max}.")),
        None if signed_digits(t) => Some(format!("Must be from {min} to {max}.")),
        None => bad("Must be a whole number."),
    }
}

/// `Validation::Port`.
pub(crate) fn port(text: &str, required: bool) -> Check {
    let t = text.trim();
    if t.is_empty() {
        return if required {
            bad("This field is required.")
        } else {
            None
        };
    }
    match parse_int(t) {
        Some(v) if (1..=65535).contains(&v) => None,
        _ => bad("Must be a port from 1 to 65535."),
    }
}

/// `Validation::IntOrRange` (empty allowed).
pub(crate) fn int_or_range(text: &str, min: i64, max: i64, allow_reversed: bool) -> Check {
    let t = text.trim();
    if t.is_empty() {
        return None;
    }
    let negative = min < 0;
    let skip = usize::from(negative && t.starts_with('-'));
    let dash = t[skip..].find('-').map(|i| i + skip);
    let (a, b) = match dash {
        Some(d) => (&t[..d], &t[d + 1..]),
        None => (t, t),
    };
    let mut values = [0i64; 2];
    for (k, part) in [a, b].into_iter().enumerate() {
        if !signed_digits(part) || (!negative && part.starts_with('-')) {
            return bad("Must be a whole number or a range like 10-20.");
        }
        match parse_int(part) {
            Some(v) if v >= min && v <= max => values[k] = v,
            _ => return Some(format!("Must be from {min} to {max}.")),
        }
    }
    if !allow_reversed && values[0] > values[1] {
        return bad("The range starts after it ends; put the smaller number first.");
    }
    None
}

/// `Validation::OneOf` (trimmed, case-sensitive, empty allowed).
pub(crate) fn one_of(text: &str, allowed: &[&str]) -> Check {
    let t = text.trim();
    if t.is_empty() || allowed.contains(&t) {
        return None;
    }
    Some(format!("Unknown value \"{t}\"."))
}

fn base64_char(c: u8, url: bool) -> bool {
    c.is_ascii_alphanumeric()
        || if url {
            c == b'-' || c == b'_'
        } else {
            c == b'+' || c == b'/'
        }
}

/// `Validation::Base64Key`.
pub(crate) fn base64_key(
    text: &str,
    bytes: usize,
    url: bool,
    padded: bool,
    required: bool,
) -> Check {
    let t = text.trim();
    if t.is_empty() {
        return if required {
            bad("This field is required.")
        } else {
            None
        };
    }
    let rem = bytes % 3;
    let data = bytes / 3 * 4 + if rem > 0 { rem + 1 } else { 0 };
    let total = data + if padded && rem > 0 { 3 - rem } else { 0 };
    let b = t.as_bytes();
    let ok = b.len() == total
        && b.iter().enumerate().all(|(i, &c)| {
            if i < data {
                base64_char(c, url)
            } else {
                c == b'='
            }
        });
    if ok {
        None
    } else {
        Some(format!(
            "Must be a {bytes}-byte key in base64 ({total} characters)."
        ))
    }
}

/// Qt's lenient `fromBase64` decoding: trailing bits and missing padding are accepted.
pub(crate) fn decode_lenient(text: &str, url: bool) -> Option<Vec<u8>> {
    let config = GeneralPurposeConfig::new()
        .with_decode_allow_trailing_bits(true)
        .with_decode_padding_mode(DecodePaddingMode::Indifferent);
    let engine = GeneralPurpose::new(
        if url {
            &alphabet::URL_SAFE
        } else {
            &alphabet::STANDARD
        },
        config,
    );
    engine.decode(text.trim()).ok()
}

/// `Validation::Hex` (empty allowed).
pub(crate) fn hex(text: &str, min: usize, max: usize, even: bool) -> Check {
    let t = text.trim();
    if t.is_empty() {
        return None;
    }
    if !t.bytes().all(|c| c.is_ascii_hexdigit()) {
        return bad("Must be hexadecimal (0-9, a-f).");
    }
    if even && !t.len().is_multiple_of(2) {
        return bad("Must have an even number of characters.");
    }
    if max > 0 && t.len() > max {
        return Some(format!("Must be at most {max} characters long."));
    }
    if min > 0 && t.len() < min {
        return Some(format!("Must be at least {min} characters long."));
    }
    None
}

/// `Validation::XrayId`: Xray's `uuid.ParseString`, or a custom ID of at most 30 bytes.
pub(crate) fn xray_id(text: &str) -> Check {
    let t = text.trim();
    if t.is_empty() {
        return bad("This field is required.");
    }
    let b = t.as_bytes();
    let l = b.len();
    let ok = if !(32..=36).contains(&l) {
        l <= 30
    } else {
        let mut p = 0;
        let mut ok = true;
        for group in [8usize, 4, 4, 4, 12] {
            if p < l && b[p] == b'-' {
                p += 1;
            }
            if l - p < group || !b[p..p + group].iter().all(u8::is_ascii_hexdigit) {
                ok = false;
                break;
            }
            p += group;
        }
        ok
    };
    if ok {
        None
    } else {
        bad("Must be a UUID, or a custom ID of at most 30 bytes.")
    }
}

/// `Validation::Ip`.
pub(crate) fn is_ip(text: &str) -> bool {
    let t = text.trim();
    crate::singbox::is_ipv4(t) || crate::singbox::is_ipv6(t)
}

/// `Validation::Host` (required).
pub(crate) fn host(text: &str) -> Check {
    let t = text.trim();
    if t.is_empty() {
        return bad("This field is required.");
    }
    crate::singbox::host_problem(t).map(str::to_owned)
}

/// `Validation::EachItem` over comma-separated items.
fn each_comma(text: &str, rule: impl Fn(&str) -> Check) -> Check {
    text.split(',')
        .map(str::trim)
        .filter(|i| !i.is_empty())
        .find_map(rule)
}

// ---- TLS / REALITY ----------------------------------------------------------------------------------

/// `Checks::RealityPublicKey`.
pub(crate) fn reality_public_key(key: &str, required: bool) -> Check {
    let t = key.trim();
    if t.is_empty() {
        return if required {
            bad("REALITY needs the server's public key (43 characters, as printed by xray x25519).")
        } else {
            None
        };
    }
    base64_key(t, 32, true, false, true)
}

/// `Checks::RealityShortId`.
pub(crate) fn reality_short_id(short_id: &str) -> Check {
    hex(short_id, 0, 16, true)
}

/// `ImportRealityPublicKey`: trailing `=` padding removed when the rest is a valid key.
pub(crate) fn import_reality_key(raw: &str) -> String {
    let key = raw.trim();
    if !key.ends_with('=') {
        return key.to_owned();
    }
    let unpadded = key.trim_end_matches('=');
    if unpadded.is_empty() || reality_public_key(unpadded, false).is_some() {
        key.to_owned()
    } else {
        unpadded.to_owned()
    }
}

/// `splitCipherSuites`: colon (or comma) separated, trimmed, blanks dropped.
pub(crate) fn split_cipher_suites(value: &str) -> Vec<String> {
    value
        .replace(',', ":")
        .split(':')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Xray `transport/internet/tls/tls.go`: Preset, Modern and Other fingerprints, matched lower-cased.
const XRAY_FINGERPRINTS: &[&str] = &[
    "chrome",
    "firefox",
    "safari",
    "ios",
    "android",
    "edge",
    "360",
    "qq",
    "random",
    "randomized",
    "randomizednoalpn",
    "unsafe",
    "hellofirefox_120",
    "hellofirefox_148",
    "hellochrome_120",
    "hellochrome_131",
    "hellochrome_133",
    "helloios_13",
    "helloios_14",
    "helloedge_106",
    "hellosafari_26_3",
    "hello360_11_0",
    "helloqq_11_1",
    "hellogolang",
    "hellorandomized",
    "hellorandomizedalpn",
    "hellorandomizednoalpn",
    "hellofirefox_auto",
    "hellofirefox_55",
    "hellofirefox_56",
    "hellofirefox_63",
    "hellofirefox_65",
    "hellofirefox_99",
    "hellofirefox_102",
    "hellofirefox_105",
    "hellochrome_auto",
    "hellochrome_58",
    "hellochrome_62",
    "hellochrome_70",
    "hellochrome_72",
    "hellochrome_83",
    "hellochrome_87",
    "hellochrome_96",
    "hellochrome_100",
    "hellochrome_102",
    "hellochrome_106_shuffle",
    "helloios_auto",
    "helloios_11_1",
    "helloios_12_1",
    "helloandroid_11_okhttp",
    "helloedge_85",
    "helloedge_auto",
    "hellosafari_16_0",
    "hellosafari_auto",
    "hello360_auto",
    "hello360_7_5",
    "helloqq_auto",
    "hellochrome_100_psk",
    "hellochrome_112_psk_shuf",
    "hellochrome_114_padding_psk_shuf",
    "hellochrome_115_pq",
    "hellochrome_115_pq_psk",
    "hellochrome_120_pq",
];

/// `Checks::XrayFingerprint`.
pub(crate) fn xray_fingerprint(fingerprint: &str, reality: bool) -> Check {
    let t = fingerprint.trim().to_lowercase();
    if t.is_empty() {
        return None;
    }
    if reality && t == "hellogolang" {
        return bad("REALITY cannot use the hellogolang fingerprint; choose another one.");
    }
    if XRAY_FINGERPRINTS.contains(&t.as_str()) {
        return None;
    }
    Some(format!(
        "Xray does not know the fingerprint \"{}\".",
        fingerprint.trim()
    ))
}

/// `xrayStreamKnownFingerprint`: an unknown name is dropped.
pub(crate) fn known_fingerprint(raw: &str, reality: bool) -> String {
    let fingerprint = raw.trim();
    if xray_fingerprint(fingerprint, reality).is_none() {
        fingerprint.to_owned()
    } else {
        String::new()
    }
}

/// `Checks::XrayPinnedSha256`.
pub(crate) fn xray_pinned_sha256(text: &str) -> Check {
    each_comma(text, |item| {
        let hex_text: String = item.chars().filter(|&c| c != ':').collect();
        let ok = !hex_text.is_empty() && hex(&hex_text, 64, 64, true).is_none();
        (!ok)
            .then(|| "Must be a SHA-256 in hexadecimal (64 characters, colons allowed).".to_owned())
    })
}

/// `Checks::XraySpiderX`.
pub(crate) fn xray_spider_x(spider_x: &str) -> Check {
    let t = spider_x.trim();
    if t.is_empty() || t.starts_with('/') {
        None
    } else {
        bad("Must start with /, for example /search?q=1.")
    }
}

/// `Checks::XrayMldsa65Verify`.
pub(crate) fn xray_mldsa65_verify(key: &str) -> Check {
    base64_key(key, 1952, true, false, false)
}

/// `Checks::XrayHeadersHost`.
pub(crate) fn xray_headers_host(pairs: &[String]) -> Check {
    pairs
        .iter()
        .step_by(2)
        .any(|name| name.trim().eq_ignore_ascii_case("host"))
        .then(|| "Remove the Host header and put the host in the Host field instead.".to_owned())
}

// ---- Stream ----------------------------------------------------------------------------------------

pub(crate) const XRAY_NETWORKS: &[&str] =
    &["raw", "xhttp", "ws", "httpupgrade", "grpc", "kcp", "xdrive"];

/// `NormalizeXrayNetwork`: Xray's own aliases folded, case-insensitively.
pub(crate) fn normalize_network(network: &str) -> String {
    let lower = network.to_lowercase();
    match lower.as_str() {
        "tcp" => "raw".into(),
        "splithttp" => "xhttp".into(),
        "websocket" => "ws".into(),
        "mkcp" => "kcp".into(),
        _ => lower,
    }
}

/// `XrayLower`: Go's `strings.ToLower` for comparing against ASCII names.
pub(crate) fn xray_lower(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            'A'..='Z' => c.to_ascii_lowercase(),
            '\u{130}' => 'i',
            '\u{212A}' => 'k',
            c => c,
        })
        .collect()
}

/// `Checks::XrayNetwork`.
pub(crate) fn xray_network(network: &str) -> Check {
    let t = network.trim();
    if t.is_empty() || XRAY_NETWORKS.contains(&normalize_network(t).as_str()) {
        return None;
    }
    Some(format!(
        "Throne does not support the Xray transport \"{t}\". Use raw, xhttp, ws, httpupgrade, grpc, kcp or xdrive."
    ))
}

/// `Checks::XraySecurity`.
pub(crate) fn xray_security(security: &str) -> Check {
    let t = security.trim();
    if ["", "none", "tls", "reality"].contains(&t.to_lowercase().as_str()) {
        return None;
    }
    Some(format!(
        "Xray does not support the security \"{t}\". Use none, tls or reality."
    ))
}

/// `Checks::XrayRealityNetwork`.
pub(crate) fn xray_reality_network(security: &str, network: &str) -> Check {
    let t = normalize_network(network.trim());
    if security.trim().to_lowercase() != "reality"
        || matches!(t.as_str(), "" | "raw" | "xhttp" | "grpc")
    {
        return None;
    }
    bad("REALITY works only with the raw, xhttp or grpc transport.")
}

/// `xrayStreamRange`: Xray's `ParseRangeString` with `ensureOrder`; `None` where Xray refuses the text.
pub(crate) fn xray_stream_range(text: &str) -> Option<(i64, i64)> {
    let t = text.trim();
    if t.is_empty() {
        return Some((0, 0));
    }
    if int_or_range(t, i64::from(i32::MIN), i64::from(i32::MAX), true).is_some() {
        return None;
    }
    let skip = usize::from(t.starts_with('-'));
    let dash = t[skip..].find('-').map(|i| i + skip);
    let (a, b) = match dash {
        Some(d) => (&t[..d], &t[d + 1..]),
        None => (t, t),
    };
    let (mut from, mut to) = (to_int(a).unwrap_or(0), to_int(b).unwrap_or(0));
    if from > to {
        std::mem::swap(&mut from, &mut to);
    }
    Some((from, to))
}

/// `Checks::XrayInt32Range`.
pub(crate) fn xray_int32_range(text: &str) -> Check {
    int_or_range(text, i64::from(i32::MIN), i64::from(i32::MAX), true)
}

/// `Checks::XrayXPaddingBytes`.
pub(crate) fn xray_x_padding_bytes(text: &str) -> Check {
    let Some((from, to)) = xray_stream_range(text) else {
        return xray_int32_range(text);
    };
    if (from == 0 && to == 0) || (from > 0 && to > 0) {
        None
    } else {
        bad("Both bounds must be greater than 0, for example 100-1000.")
    }
}

pub(crate) fn xray_xhttp_mode(mode: &str) -> Check {
    one_of(mode, &["", "auto", "packet-up", "stream-up", "stream-one"])
}

pub(crate) fn xray_padding_method(method: &str) -> Check {
    one_of(method, &["", "repeat-x", "tokenish"])
}

pub(crate) fn xray_padding_placement(placement: &str) -> Check {
    one_of(
        placement,
        &["", "queryInHeader", "cookie", "header", "query"],
    )
}

pub(crate) fn xray_meta_placement(placement: &str) -> Check {
    one_of(placement, &["", "path", "cookie", "header", "query"])
}

pub(crate) const UPLINK_DATA_PLACEMENTS: &[&str] = &["", "auto", "body", "cookie", "header"];

/// `Checks::XrayUplinkDataPlacement`.
pub(crate) fn xray_uplink_data_placement(placement: &str, mode: &str) -> Check {
    check!(one_of(placement, UPLINK_DATA_PLACEMENTS));
    let t = placement.trim();
    if (t == "cookie" || t == "header") && mode.trim() != "packet-up" {
        return bad("Cookie and header placement need the packet-up mode.");
    }
    None
}

/// `Checks::XrayUplinkMethod`.
pub(crate) fn xray_uplink_method(method: &str, mode: &str) -> Check {
    if method.trim().to_uppercase() != "GET" || mode.trim() == "packet-up" {
        return None;
    }
    bad("GET uploads need the packet-up mode.")
}

/// `Checks::XraySessionId`: Xray's `roomSize` must reach 2^31 IDs.
pub(crate) fn xray_session_id(table: &str, length: &str) -> Check {
    if table.is_empty() {
        return None;
    }
    let predefined = match table {
        "ALPHABET" => "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        "Alphabet" => "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
        "BASE36" => "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        "Base62" => "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
        "HEX" => "0123456789ABCDEF",
        "alphabet" => "abcdefghijklmnopqrstuvwxyz",
        "base36" => "0123456789abcdefghijklmnopqrstuvwxyz",
        "hex" => "0123456789abcdef",
        "number" => "0123456789",
        other => other,
    };
    let bytes = predefined.as_bytes();
    let (from, to) = xray_stream_range(length)?;
    if from <= 0 {
        return bad("Set a session ID length that starts above 0, for example 8-16.");
    }
    const ROOM: f64 = 2_147_483_648.0;
    let mut room = 0.0;
    if bytes.len() == 1 {
        room = (to - from + 1) as f64;
    } else {
        let mut k = from;
        while k <= to && room < ROOM {
            room += (bytes.len() as f64).powf(k as f64);
            k += 1;
        }
    }
    if room < ROOM {
        return bad("The table and length allow too few session IDs.");
    }
    if bytes.iter().any(|&c| c >= 0x80) {
        return bad("The table must contain only ASCII characters.");
    }
    None
}

/// `Checks::XrayXmuxExclusive`.
pub(crate) fn xray_xmux_exclusive(max_connections: &str, max_concurrency: &str) -> Check {
    let (Some((_, a)), Some((_, b))) = (
        xray_stream_range(max_connections),
        xray_stream_range(max_concurrency),
    ) else {
        return None;
    };
    if a <= 0 || b <= 0 {
        return None;
    }
    bad("Set either Max Connections or Max Concurrency, not both.")
}

// ---- XDRIVE ----------------------------------------------------------------------------------------

pub(crate) const XDRIVE_SERVICES: &[&str] = &["google-drive", "s3", "template", "local"];

/// Go `httpguts.ValidHeaderFieldValue`.
fn header_value(text: &str) -> bool {
    !text
        .chars()
        .any(|c| ((c as u32) < 0x20 && c != '\t') || c as u32 == 0x7f)
}

/// Xray `validS3Name`.
fn s3_name(name: &str) -> bool {
    if name
        .chars()
        .any(|c| (c as u32) < 0x20 || c as u32 == 0x7f || c == '\\')
    {
        return false;
    }
    name.split('/')
        .all(|p| !p.is_empty() && p != "." && p != "..")
}

pub(crate) fn xray_xdrive_service(service: &str) -> Check {
    if XDRIVE_SERVICES.contains(&service.trim()) {
        None
    } else {
        bad("Must be google-drive, s3, template or local.")
    }
}

pub(crate) fn xray_xdrive_folder(service: &str, folder: &str) -> Check {
    let s = service.trim();
    if s == "s3" {
        let mut prefix = folder.trim();
        if prefix.is_empty() {
            return bad("Enter the key prefix both ends share in the bucket.");
        }
        prefix = prefix.strip_suffix('/').unwrap_or(prefix);
        return if s3_name(prefix) {
            None
        } else {
            bad("The key prefix must be relative, without empty, \".\" or \"..\" parts.")
        };
    }
    if !folder.trim().is_empty() || (s != "google-drive" && s != "local") {
        return None;
    }
    bad("Enter the folder both ends share.")
}

pub(crate) fn xray_xdrive_secrets(service: &str, secrets: &[String]) -> Check {
    match service.trim() {
        "s3" => {
            if secrets.len() < 2
                || secrets.len() > 3
                || secrets[0].trim().is_empty()
                || secrets[1].trim().is_empty()
            {
                return bad("S3 needs the access key ID and the secret access key.");
            }
            if !secrets.iter().all(|s| header_value(s)) {
                return bad("The S3 keys cannot contain control characters.");
            }
            if secrets[0].contains(['/', ' ', ',', '\t']) {
                return bad("The access key ID cannot contain spaces, commas or slashes.");
            }
            None
        }
        "google-drive" => {
            if secrets.len() == 3 && secrets.iter().all(|s| !s.trim().is_empty()) {
                None
            } else {
                bad("Google Drive needs the client ID, client secret and refresh token.")
            }
        }
        _ => None,
    }
}

pub(crate) fn xray_xdrive_template(service: &str, template_empty: bool) -> Check {
    if service.trim() != "template" || !template_empty {
        None
    } else {
        bad("The template service needs a template describing the storage API.")
    }
}

pub(crate) fn xray_xdrive_s3_endpoint(service: &str, endpoint: &str) -> Check {
    if service.trim() != "s3" {
        return None;
    }
    let text = endpoint.trim();
    if text.is_empty() {
        return bad("Enter the S3 endpoint URL, such as https://s3.example.com.");
    }
    let ok = url::Url::parse(text).is_ok_and(|u| {
        matches!(u.scheme(), "http" | "https")
            && u.host_str().is_some_and(|h| !h.is_empty())
            && u.username().is_empty()
            && u.password().is_none()
            && u.query().is_none()
            && u.fragment().is_none()
    });
    if ok {
        None
    } else {
        bad("The endpoint must be an http or https URL without credentials, query or fragment.")
    }
}

pub(crate) fn xray_xdrive_s3_region(service: &str, region: &str) -> Check {
    if service.trim() != "s3" || (header_value(region) && !region.contains(['/', ',', ' ', '\t'])) {
        None
    } else {
        bad("The signing region cannot contain spaces, commas, slashes or control characters.")
    }
}

pub(crate) fn xray_xdrive_s3_bucket(
    service: &str,
    bucket: &str,
    endpoint: &str,
    path_style: bool,
) -> Check {
    if service.trim() != "s3" {
        return None;
    }
    if bucket.is_empty() {
        return bad("Enter the bucket both ends share.");
    }
    if bucket.contains('/') || !s3_name(bucket) {
        return bad(
            "The bucket name cannot be \".\" or \"..\", nor contain slashes or control characters.",
        );
    }
    if path_style {
        return None;
    }
    let dns = bucket
        .bytes()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'.' || c == b'-');
    if !dns || bucket.contains("..") || bucket.starts_with('.') || bucket.ends_with('.') {
        return bad("Virtual-hosted addressing needs a DNS-compatible bucket name.");
    }
    let host = url::Url::parse(endpoint.trim())
        .ok()
        .and_then(|u| u.host_str().map(|h| h.trim_matches(['[', ']']).to_owned()))
        .unwrap_or_default();
    if is_ip(&host) {
        return bad("Virtual-hosted addressing needs a DNS endpoint, not an IP address.");
    }
    None
}

pub(crate) fn xray_xdrive_tuning(text: &str) -> Check {
    int(text, 0, i64::from(u32::MAX))
}

// ---- mKCP ------------------------------------------------------------------------------------------

pub(crate) const KCP_DEFAULT_MTU: i64 = 1350;

/// `xrayKCPCheck`.
pub(crate) fn xray_kcp(key: &str, text: &str, mtu: i64) -> Check {
    match key {
        "mtu" => int(text, 21, 8192),
        "tti" => int(text, 10, 1000),
        "cwndMultiplier" => int(text, 1, i64::from(u32::MAX)),
        "maxSendingWindow" => {
            check!(int(text, 0, i64::from(u32::MAX)));
            let window = to_int(text);
            let packet = mtu;
            match window {
                Some(w) if packet > 0 && w < packet => {
                    Some(format!("Must be at least the MTU ({packet})."))
                }
                _ => None,
            }
        }
        _ => int(text, 0, i64::from(u32::MAX)),
    }
}

// ---- VLESS -----------------------------------------------------------------------------------------

pub(crate) const XRAY_FLOWS: &[&str] = &["xtls-rprx-vision", "xtls-rprx-vision-udp443"];

/// `IsVlessEncrypted`.
pub(crate) fn vless_encrypted(encryption: &str) -> bool {
    !encryption.is_empty() && encryption != "none"
}

/// FIPS 203 modulus check of an ML-KEM-768 encapsulation key.
fn mlkem768_key_valid(key: &[u8]) -> bool {
    const Q: u32 = 3329;
    if key.len() != 1184 {
        return false;
    }
    let mut i = 0;
    while i < 1152 {
        let (b0, b1, b2) = (
            u32::from(key[i]),
            u32::from(key[i + 1]),
            u32::from(key[i + 2]),
        );
        if (b0 | ((b1 & 0x0F) << 8)) >= Q || ((b1 >> 4) | (b2 << 4)) >= Q {
            return false;
        }
        i += 3;
    }
    true
}

/// `xrayPaddingNumber`: strconv.Atoi with an optional '+'.
fn padding_number(text: &str) -> Option<i64> {
    let digits = text.strip_prefix('+').unwrap_or(text);
    if !all_digits(digits) {
        return None;
    }
    digits.parse::<i64>().ok()
}

/// `xrayVlessPaddingProblem`.
fn vless_padding_problem(padding: &[&str]) -> Check {
    const MAX_TOTAL: i64 = 18 + 65535;
    let mut total: i64 = 0;
    for (i, part) in padding.iter().enumerate() {
        let fields: Vec<&str> = part.split('-').collect();
        let mut y = [0i64; 3];
        for (j, slot) in y.iter_mut().enumerate() {
            match fields.get(j).and_then(|f| padding_number(f)) {
                Some(v) => *slot = v,
                None => return bad("Each padding part must be three numbers joined by dashes."),
            }
        }
        if i == 0 && (y[0] < 100 || y[1] < 35 || y[2] < 35) {
            return bad(
                "The first padding part needs a chance of at least 100 and lengths of at least 35.",
            );
        }
        if i % 2 == 0 {
            total = (total + y[1].max(y[2]).min(MAX_TOTAL + 1)).min(MAX_TOTAL + 1);
        }
    }
    if total > MAX_TOTAL {
        return bad("The padding lengths can add up to more than 65553 bytes.");
    }
    None
}

/// `Checks::XrayVlessEncryption`.
pub(crate) fn xray_vless_encryption(encryption: &str) -> Check {
    if encryption.is_empty() {
        return bad("Write none when the server does not use VLESS encryption.");
    }
    if encryption == "none" {
        return None;
    }
    let parts: Vec<&str> = encryption.split('.').collect();
    if parts.len() < 4 || parts[0] != "mlkem768x25519plus" {
        return bad("Must be none, or the mlkem768x25519plus string the server gives.");
    }
    if !matches!(parts[1], "native" | "xorpub" | "random") {
        return bad("The part after mlkem768x25519plus must be native, xorpub or random.");
    }
    if !matches!(parts[2], "1rtt" | "0rtt") {
        return bad("The part after the mode must be 1rtt or 0rtt.");
    }
    let mut padding = Vec::new();
    let mut keys = 0;
    for part in &parts[3..] {
        if part.encode_utf16().count() < 20 {
            if keys > 0 {
                return bad("Put the padding parts before the keys.");
            }
            padding.push(*part);
            continue;
        }
        keys += 1;
        if base64_key(part, 32, true, false, true).is_none() {
            continue;
        }
        if base64_key(part, 1184, true, false, true).is_some() {
            return bad(
                "Each key in the string must be URL-safe base64 of 32 or 1184 bytes, without padding.",
            );
        }
        if !decode_lenient(part, true).is_some_and(|k| mlkem768_key_valid(&k)) {
            return bad("A 1184-byte key in the string is not a valid ML-KEM-768 key.");
        }
    }
    if keys == 0 {
        return bad("The string has no key: copy the whole string the server gives.");
    }
    vless_padding_problem(&padding)
}

/// `Checks::XrayVlessVision`.
pub(crate) fn xray_vless_vision(
    flow: &str,
    encryption: &str,
    network: &str,
    security: &str,
) -> Check {
    if !flow.starts_with("xtls-rprx-vision") || vless_encrypted(encryption) {
        return None;
    }
    let normalized = normalize_network(network);
    if (normalized.is_empty() || normalized == "raw")
        && (security == "tls" || security == "reality")
    {
        return None;
    }
    bad("XTLS Vision needs the raw network with TLS or REALITY, or VLESS encryption.")
}

pub(crate) fn xray_xdrive_encryption(encryption: &str, network: &str) -> Check {
    if normalize_network(network.trim()) != "xdrive" || vless_encrypted(encryption.trim()) {
        return None;
    }
    bad("XDRIVE needs VLESS encryption: enter the mlkem768x25519plus string the server gives.")
}

pub(crate) fn xray_xdrive_flow(flow: &str, network: &str) -> Check {
    let f = flow.trim();
    if normalize_network(network.trim()) != "xdrive"
        || f.is_empty()
        || f.eq_ignore_ascii_case("none")
    {
        return None;
    }
    bad("XDRIVE does not support a flow; clear it.")
}

pub(crate) fn xray_xdrive_mux(mux_state: i32, network: &str) -> Check {
    if normalize_network(network.trim()) != "xdrive" || mux_state != 2 {
        return None;
    }
    bad("XDRIVE needs Multiplex: set it to On or Keep default.")
}

pub(crate) const XUDP_PROXY_UDP443_MODES: &[&str] = &["reject", "allow", "skip"];

/// The largest mux count Xray decodes (an int16).
pub(crate) const XRAY_MUX_MAX_COUNT: i64 = 32767;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ints_and_ranges() {
        assert_eq!(to_int(" -12 "), Some(-12));
        assert_eq!(to_int("+1"), None);
        assert!(int("70000", 0, 65535).is_some() && int("", 1, 2).is_none());
        assert_eq!(xray_stream_range("20-10"), Some((10, 20)));
        assert_eq!(xray_stream_range("-5"), Some((-5, -5)));
        assert!(
            xray_x_padding_bytes("0-100").is_some() && xray_x_padding_bytes("100-1000").is_none()
        );
        assert!(xray_session_id("hex", "").is_some() && xray_session_id("hex", "8-16").is_none());
    }

    #[test]
    fn ids_and_keys() {
        assert!(xray_id("11111111-2222-3333-4444-555555555555").is_none());
        assert!(xray_id("short-id").is_none());
        assert!(xray_id("11111111-2222-3333-4444-55555555555x").is_some());
        assert!(reality_public_key("SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc", true).is_none());
        assert!(xray_vless_encryption("none").is_none() && xray_vless_encryption("aes").is_some());
    }
}
