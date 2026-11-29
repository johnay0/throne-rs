//! One-time passwords (`src/global/OTP.cpp`): base32 secrets, RFC 4226/6238 codes, otpauth:// links,
//! Google Authenticator's otpauth-migration:// export, the JSON export and bare secrets.

use base64::Engine;
use hmac::{Hmac, KeyInit, Mac};
use serde_json::{Map, Value, json};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Algorithm {
    #[default]
    Sha1 = 0,
    Sha256 = 1,
    Sha512 = 2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Type {
    #[default]
    Totp = 0,
    Hotp = 1,
}

pub const DEFAULT_DIGITS: i64 = 6;
pub const DEFAULT_PERIOD: i64 = 30;
pub const MIN_DIGITS: i64 = 4;
pub const MAX_DIGITS: i64 = 10;
pub const MIN_PERIOD: i64 = 1;
pub const MAX_PERIOD: i64 = 3600;
const MIN_BARE_SECRET_BYTES: usize = 10;
const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// `OTP::Entry` (`OtpProfile` without its id).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub issuer: String,
    pub secret: String,
    pub algorithm: Algorithm,
    pub kind: Type,
    pub digits: i64,
    pub period: i64,
    pub counter: i64,
}

impl Default for Entry {
    fn default() -> Self {
        Self {
            name: String::new(),
            issuer: String::new(),
            secret: String::new(),
            algorithm: Algorithm::Sha1,
            kind: Type::Totp,
            digits: DEFAULT_DIGITS,
            period: DEFAULT_PERIOD,
            counter: 0,
        }
    }
}

impl Algorithm {
    pub fn from_index(i: i64) -> Self {
        match i {
            1 => Self::Sha256,
            2 => Self::Sha512,
            _ => Self::Sha1,
        }
    }

    /// `AlgorithmToString`.
    pub fn name(self) -> &'static str {
        match self {
            Self::Sha256 => "SHA256",
            Self::Sha512 => "SHA512",
            Self::Sha1 => "SHA1",
        }
    }

    /// `AlgorithmFromString`: `None` for an unsupported name; empty is SHA1.
    pub fn parse(name: &str) -> Option<Self> {
        match name.trim().to_uppercase().replace('-', "").as_str() {
            "SHA256" => Some(Self::Sha256),
            "SHA512" => Some(Self::Sha512),
            "SHA1" | "" => Some(Self::Sha1),
            _ => None,
        }
    }
}

impl Type {
    pub fn from_index(i: i64) -> Self {
        if i == 1 { Self::Hotp } else { Self::Totp }
    }

    /// `TypeToString`.
    pub fn name(self) -> &'static str {
        match self {
            Self::Hotp => "hotp",
            Self::Totp => "totp",
        }
    }

    /// `TypeFromString`: empty is TOTP.
    pub fn parse(name: &str) -> Option<Self> {
        match name.trim().to_lowercase().as_str() {
            "hotp" => Some(Self::Hotp),
            "totp" | "" => Some(Self::Totp),
            _ => None,
        }
    }
}

/// `Base32Decode`: separators and padding skipped; `None` on any other character.
pub fn base32_decode(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut buffer, mut bits) = (0u32, 0);
    for c in input.chars() {
        if matches!(c, ' ' | '-' | '_' | '\t' | '\r' | '\n' | '=') {
            continue;
        }
        let v = match c {
            'A'..='Z' => c as u32 - 'A' as u32,
            'a'..='z' => c as u32 - 'a' as u32,
            '2'..='7' => c as u32 - '2' as u32 + 26,
            _ => return None,
        };
        buffer = (buffer << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xFF) as u8);
        }
    }
    Some(out)
}

/// `Base32Encode`: no padding.
pub fn base32_encode(input: &[u8]) -> String {
    let mut out = String::new();
    let (mut buffer, mut bits) = (0u32, 0);
    for &b in input {
        buffer = (buffer << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(BASE32[((buffer >> bits) & 0x1F) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(BASE32[((buffer << (5 - bits)) & 0x1F) as usize] as char);
    }
    out
}

/// `NormalizeSecret`: canonical base32, empty when unusable.
pub fn normalize_secret(secret: &str) -> String {
    match base32_decode(secret) {
        Some(d) if !d.is_empty() => base32_encode(&d),
        _ => String::new(),
    }
}

/// `Validate`: why the entry cannot make codes.
pub fn validate(e: &Entry) -> Option<String> {
    if e.secret.trim().is_empty() {
        return Some("Secret is empty".into());
    }
    let Some(key) = base32_decode(&e.secret) else {
        return Some("Secret is not valid base32".into());
    };
    if key.is_empty() {
        return Some("Secret is too short".into());
    }
    if !(MIN_DIGITS..=MAX_DIGITS).contains(&e.digits) {
        return Some(format!(
            "Digits must be between {MIN_DIGITS} and {MAX_DIGITS}"
        ));
    }
    if e.kind == Type::Totp && !(MIN_PERIOD..=MAX_PERIOD).contains(&e.period) {
        return Some(format!(
            "Period must be between {MIN_PERIOD} and {MAX_PERIOD} seconds"
        ));
    }
    None
}

fn mac(algorithm: Algorithm, key: &[u8], message: &[u8]) -> Vec<u8> {
    macro_rules! run {
        ($d:ty) => {{
            let mut m = <Hmac<$d> as KeyInit>::new_from_slice(key).expect("any key length");
            m.update(message);
            m.finalize().into_bytes().to_vec()
        }};
    }
    match algorithm {
        Algorithm::Sha1 => run!(sha1::Sha1),
        Algorithm::Sha256 => run!(sha2::Sha256),
        Algorithm::Sha512 => run!(sha2::Sha512),
    }
}

/// `GenerateHOTP`: RFC 4226 with dynamic truncation, zero-padded.
pub fn generate_hotp(key: &[u8], counter: u64, algorithm: Algorithm, digits: i64) -> String {
    if key.is_empty() || !(MIN_DIGITS..=MAX_DIGITS).contains(&digits) {
        return String::new();
    }
    let h = mac(algorithm, key, &counter.to_be_bytes());
    let offset = (h[h.len() - 1] & 0x0F) as usize;
    let binary = (u32::from(h[offset]) & 0x7F) << 24
        | u32::from(h[offset + 1]) << 16
        | u32::from(h[offset + 2]) << 8
        | u32::from(h[offset + 3]);
    let modulus = 10u64.pow(digits as u32);
    format!(
        "{:0width$}",
        u64::from(binary) % modulus,
        width = digits as usize
    )
}

/// `GenerateCode` at `unix_time`.
pub fn generate_code(e: &Entry, unix_time: i64) -> String {
    if validate(e).is_some() {
        return String::new();
    }
    let key = base32_decode(&e.secret).unwrap_or_default();
    let counter = match e.kind {
        Type::Hotp => e.counter as u64,
        Type::Totp => (unix_time / e.period) as u64,
    };
    generate_hotp(&key, counter, e.algorithm, e.digits)
}

/// `SecondsRemaining`: 0 for HOTP.
pub fn seconds_remaining(e: &Entry, unix_time: i64) -> i64 {
    if e.kind == Type::Hotp || e.period < MIN_PERIOD {
        return 0;
    }
    e.period - unix_time % e.period
}

/// `DisplayName`: "issuer (name)".
pub fn display_name(e: &Entry) -> String {
    match (e.issuer.is_empty(), e.name.is_empty()) {
        (true, _) => e.name.clone(),
        (false, true) => e.issuer.clone(),
        (false, false) => format!("{} ({})", e.issuer, e.name),
    }
}

fn label(e: &Entry) -> String {
    if !e.name.is_empty() {
        e.name.clone()
    } else if !e.issuer.is_empty() {
        e.issuer.clone()
    } else {
        "Unnamed entry".into()
    }
}

fn bad_algorithm(e: &Entry, v: &str) -> String {
    format!(
        "{}: algorithm \"{v}\" is not supported (only SHA1, SHA256 and SHA512), so its codes would be wrong.",
        label(e)
    )
}
fn bad_digits(e: &Entry, v: &str) -> String {
    format!(
        "{}: {v} digits are not supported (use {MIN_DIGITS} to {MAX_DIGITS}).",
        label(e)
    )
}
fn bad_period(e: &Entry, v: &str) -> String {
    format!(
        "{}: a period of \"{v}\" seconds is not supported (use {MIN_PERIOD} to {MAX_PERIOD}).",
        label(e)
    )
}
fn bad_counter(e: &Entry, v: &str) -> String {
    format!(
        "{}: the counter \"{v}\" is not a whole number of 0 or more.",
        label(e)
    )
}
fn bad_type(e: &Entry, v: &str) -> String {
    format!(
        "{}: type \"{v}\" is not supported (only totp and hotp).",
        label(e)
    )
}
fn no_secret(e: &Entry) -> String {
    format!("{}: there is no secret.", label(e))
}
fn bad_secret(e: &Entry) -> String {
    format!(
        "{}: the secret is not valid base32 (letters A-Z and digits 2-7).",
        label(e)
    )
}

/// The characters `QUrl::FullyEncoded` leaves as they are in a path or query value.
fn encode(s: &str, keep: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) || keep.as_bytes().contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// `ExportToLink`.
pub fn export_link(e: &Entry) -> String {
    let path = if e.issuer.is_empty() {
        e.name.clone()
    } else {
        format!("{}:{}", e.issuer, e.name)
    };
    let mut query = vec![("secret", e.secret.clone())];
    if !e.issuer.is_empty() {
        query.push(("issuer", e.issuer.clone()));
    }
    query.push(("algorithm", e.algorithm.name().into()));
    query.push(("digits", e.digits.to_string()));
    match e.kind {
        Type::Hotp => query.push(("counter", e.counter.to_string())),
        Type::Totp => query.push(("period", e.period.to_string())),
    }
    let query: Vec<String> = query
        .iter()
        .map(|(k, v)| format!("{k}={}", encode(v, "!$'()*,;:@/?")))
        .collect();
    format!(
        "otpauth://{}/{}?{}",
        e.kind.name(),
        encode(&path, "!$&'()*+,;=:@"),
        query.join("&")
    )
}

/// `ParseFromLink`: `Ok(None)` when it is not an otpauth link; `Err` when its values would give wrong codes.
pub fn parse_link(link: &str) -> Result<Option<Entry>, String> {
    let Ok(url) = url::Url::parse(link.trim()) else {
        return Ok(None);
    };
    if !url.scheme().eq_ignore_ascii_case("otpauth") {
        return Ok(None);
    }
    let mut e = Entry::default();
    let path = percent_encoding_decode(url.path().trim_start_matches('/'));
    match path.split_once(':') {
        Some((issuer, name)) => {
            e.issuer = issuer.trim().into();
            e.name = name.trim().into();
        }
        None => e.name = path.trim().into(),
    }
    let query: Vec<(String, String)> = url
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    let get = |k: &str| {
        query
            .iter()
            .find(|(key, _)| key == k)
            .map(|(_, v)| v.clone())
    };
    if let Some(issuer) = get("issuer")
        .map(|i| i.trim().to_owned())
        .filter(|i| !i.is_empty())
    {
        e.issuer = issuer;
    }
    if e.name.is_empty() {
        e.name = e.issuer.clone();
    }
    let host = url.host_str().unwrap_or_default();
    e.kind = Type::parse(host).ok_or_else(|| bad_type(&e, host))?;
    let secret = get("secret").unwrap_or_default();
    if secret.trim().is_empty() {
        return Err(no_secret(&e));
    }
    e.secret = normalize_secret(&secret);
    if e.secret.is_empty() {
        return Err(bad_secret(&e));
    }
    if let Some(a) = get("algorithm") {
        e.algorithm = Algorithm::parse(&a).ok_or_else(|| bad_algorithm(&e, &a))?;
    }
    if let Some(d) = get("digits") {
        let d = d.trim().to_owned();
        e.digits = d
            .parse()
            .ok()
            .filter(|v| (MIN_DIGITS..=MAX_DIGITS).contains(v))
            .ok_or_else(|| bad_digits(&e, &d))?;
    }
    // period applies only to TOTP and counter only to HOTP; the other type's parameter is ignored.
    if e.kind == Type::Totp
        && let Some(p) = get("period")
    {
        let p = p.trim().to_owned();
        e.period = p
            .parse()
            .ok()
            .filter(|v| (MIN_PERIOD..=MAX_PERIOD).contains(v))
            .ok_or_else(|| bad_period(&e, &p))?;
    }
    if e.kind == Type::Hotp
        && let Some(c) = get("counter")
    {
        let c = c.trim().to_owned();
        e.counter = c
            .parse()
            .ok()
            .filter(|v| *v >= 0)
            .ok_or_else(|| bad_counter(&e, &c))?;
    }
    Ok(Some(e))
}

fn percent_encoding_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let hex = |b: u8| (b as char).to_digit(16);
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = (hex(bytes[i + 1]), hex(bytes[i + 2]))
        {
            out.push((h * 16 + l) as u8);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

// ---- otpauth-migration:// (protobuf) ----------------------------------------------------------------

fn pb_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let mut b = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}
fn pb_bytes(out: &mut Vec<u8>, field: u64, v: &[u8]) {
    pb_varint(out, (field << 3) | 2);
    pb_varint(out, v.len() as u64);
    out.extend_from_slice(v);
}
fn pb_uint(out: &mut Vec<u8>, field: u64, v: u64) {
    pb_varint(out, field << 3);
    pb_varint(out, v);
}
fn pb_read_varint(input: &[u8], pos: &mut usize) -> Option<u64> {
    let (mut v, mut shift) = (0u64, 0);
    while *pos < input.len() {
        let b = input[*pos];
        *pos += 1;
        v |= u64::from(b & 0x7F) << shift;
        if b & 0x80 == 0 {
            return Some(v);
        }
        shift += 7;
        if shift > 63 {
            return None;
        }
    }
    None
}
/// One field: (number, wire type, varint, bytes).
fn pb_read_field(input: &[u8], pos: &mut usize) -> Option<(u64, u64, u64, Vec<u8>)> {
    let tag = pb_read_varint(input, pos)?;
    let (field, wire) = (tag >> 3, tag & 7);
    match wire {
        0 => Some((field, wire, pb_read_varint(input, pos)?, Vec::new())),
        1 | 5 => {
            let n = if wire == 1 { 8 } else { 4 };
            if *pos + n > input.len() {
                return None;
            }
            *pos += n;
            Some((field, wire, 0, Vec::new()))
        }
        2 => {
            let len = pb_read_varint(input, pos)? as usize;
            if len > input.len() - *pos {
                return None;
            }
            let b = input[*pos..*pos + len].to_vec();
            *pos += len;
            Some((field, wire, 0, b))
        }
        _ => None,
    }
}

/// `ExportToMigrationLink`: Google's format pins the step to 30 s.
pub fn export_migration_link(entries: &[Entry]) -> String {
    let mut payload = Vec::new();
    for e in entries {
        let Some(key) = base32_decode(&e.secret).filter(|k| !k.is_empty()) else {
            continue;
        };
        let mut p = Vec::new();
        pb_bytes(&mut p, 1, &key);
        pb_bytes(&mut p, 2, e.name.as_bytes());
        if !e.issuer.is_empty() {
            pb_bytes(&mut p, 3, e.issuer.as_bytes());
        }
        pb_uint(
            &mut p,
            4,
            match e.algorithm {
                Algorithm::Sha256 => 2,
                Algorithm::Sha512 => 3,
                Algorithm::Sha1 => 1,
            },
        );
        pb_uint(&mut p, 5, if e.digits == 8 { 2 } else { 1 });
        pb_uint(&mut p, 6, if e.kind == Type::Hotp { 1 } else { 2 });
        if e.kind == Type::Hotp {
            pb_uint(&mut p, 7, e.counter as u64);
        }
        pb_bytes(&mut payload, 1, &p);
    }
    if payload.is_empty() {
        return String::new();
    }
    pb_uint(&mut payload, 2, 1);
    pb_uint(&mut payload, 3, 1);
    pb_uint(&mut payload, 4, 0);
    let data = base64::engine::general_purpose::STANDARD.encode(&payload);
    format!(
        "otpauth-migration://offline?data={}",
        encode(&data, "!$'()*,;:@/?")
    )
}

/// `ParseFromMigrationLink`: the usable entries, with a line per skipped one in `problems`.
pub fn parse_migration_link(link: &str, problems: &mut Vec<String>) -> Option<Vec<Entry>> {
    let url = url::Url::parse(link.trim()).ok()?;
    if !url.scheme().eq_ignore_ascii_case("otpauth-migration") {
        return None;
    }
    let data = url
        .query_pairs()
        .find(|(k, _)| k == "data")
        .map(|(_, v)| v.into_owned())?;
    // `QByteArray::fromBase64`: lenient, stops at padding.
    let payload = base64::engine::general_purpose::STANDARD
        .decode(
            data.trim_end_matches('=').to_owned()
                + &"=".repeat((4 - data.trim_end_matches('=').len() % 4) % 4),
        )
        .ok()
        .filter(|p| !p.is_empty())?;
    let (mut entries, mut skipped) = (Vec::new(), Vec::new());
    let mut pos = 0;
    while pos < payload.len() {
        let (field, wire, _, bytes) = pb_read_field(&payload, &mut pos)?;
        if field != 1 || wire != 2 {
            continue;
        }
        let mut e = Entry::default();
        let (mut have_secret, mut bad_alg, mut bad_dig, mut bad_typ) = (false, None, None, None);
        let mut inner = 0;
        while inner < bytes.len() {
            let (f, _, v, b) = pb_read_field(&bytes, &mut inner)?;
            match f {
                1 => {
                    e.secret = base32_encode(&b);
                    have_secret = !b.is_empty();
                }
                2 => e.name = String::from_utf8_lossy(&b).into_owned(),
                3 => e.issuer = String::from_utf8_lossy(&b).into_owned(),
                4 => match v {
                    0 | 1 => e.algorithm = Algorithm::Sha1,
                    2 => e.algorithm = Algorithm::Sha256,
                    3 => e.algorithm = Algorithm::Sha512,
                    other => bad_alg = Some(other),
                },
                5 if v <= 2 => e.digits = if v == 2 { 8 } else { DEFAULT_DIGITS },
                5 => bad_dig = Some(v),
                6 if v <= 2 => e.kind = if v == 1 { Type::Hotp } else { Type::Totp },
                6 => bad_typ = Some(v),
                7 => e.counter = v as i64,
                _ => {}
            }
        }
        if e.name.is_empty() {
            e.name = e.issuer.clone();
        }
        if !have_secret {
            skipped.push(no_secret(&e));
        } else if let Some(a) = bad_alg {
            skipped.push(bad_algorithm(
                &e,
                &if a == 4 {
                    "MD5".to_owned()
                } else {
                    a.to_string()
                },
            ));
        } else if let Some(d) = bad_dig {
            skipped.push(format!(
                "{}: the digit count code {d} is not supported.",
                label(&e)
            ));
        } else if let Some(t) = bad_typ {
            skipped.push(bad_type(&e, &t.to_string()));
        } else {
            entries.push(e);
        }
    }
    problems.extend(skipped);
    (!entries.is_empty()).then_some(entries)
}

// ---- JSON export --------------------------------------------------------------------------------------

/// `otpJsonInteger`: a number or a numeric string.
fn json_int(v: &Value) -> Option<i64> {
    match v {
        Value::String(s) => s.trim().parse().ok(),
        Value::Number(n) => n
            .as_i64()
            .or_else(|| n.as_f64().filter(|f| f.fract() == 0.0).map(|f| f as i64)),
        _ => None,
    }
}

fn json_text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        other => other.to_string().chars().take(40).collect(),
    }
}

fn entry_from_json(o: &Map<String, Value>) -> Result<Entry, String> {
    let s = |k: &str| {
        o.get(k)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    let mut e = Entry {
        name: s("name"),
        issuer: s("issuer"),
        ..Entry::default()
    };
    let secret = s("secret");
    if secret.trim().is_empty() {
        return Err(no_secret(&e));
    }
    e.secret = normalize_secret(&secret);
    if e.secret.is_empty() {
        return Err(bad_secret(&e));
    }
    let a = s("algorithm");
    e.algorithm = Algorithm::parse(&a).ok_or_else(|| bad_algorithm(&e, &a))?;
    let t = s("type");
    e.kind = Type::parse(&t).ok_or_else(|| bad_type(&e, &t))?;
    if let Some(v) = o.get("digits") {
        e.digits = json_int(v)
            .filter(|d| (MIN_DIGITS..=MAX_DIGITS).contains(d))
            .ok_or_else(|| bad_digits(&e, &json_text(v)))?;
    }
    if e.kind == Type::Totp
        && let Some(v) = o.get("period")
    {
        e.period = json_int(v)
            .filter(|p| (MIN_PERIOD..=MAX_PERIOD).contains(p))
            .ok_or_else(|| bad_period(&e, &json_text(v)))?;
    }
    if e.kind == Type::Hotp
        && let Some(v) = o.get("counter")
    {
        e.counter = json_int(v)
            .filter(|c| *c >= 0)
            .ok_or_else(|| bad_counter(&e, &json_text(v)))?;
    }
    Ok(e)
}

/// `ExportToJson`.
pub fn export_json(entries: &[Entry]) -> String {
    let otp: Vec<Value> = entries
        .iter()
        .map(|e| {
            let mut o = Map::new();
            o.insert("name".into(), e.name.clone().into());
            if !e.issuer.is_empty() {
                o.insert("issuer".into(), e.issuer.clone().into());
            }
            o.insert("secret".into(), e.secret.clone().into());
            o.insert("algorithm".into(), e.algorithm.name().into());
            o.insert("type".into(), e.kind.name().into());
            o.insert("digits".into(), e.digits.into());
            match e.kind {
                Type::Totp => o.insert("period".into(), e.period.into()),
                Type::Hotp => o.insert("counter".into(), e.counter.into()),
            };
            Value::Object(o)
        })
        .collect();
    serde_json::to_string_pretty(&json!({"version": 1, "otp": otp})).unwrap_or_default()
}

/// `ParseFromJson`.
pub fn parse_json(text: &str, problems: &mut Vec<String>) -> Option<Vec<Entry>> {
    let doc: Value = serde_json::from_str(text).ok()?;
    let array = match &doc {
        Value::Array(a) => a.clone(),
        Value::Object(o) => o
            .get("otp")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default(),
        _ => Vec::new(),
    };
    if array.is_empty() {
        return None;
    }
    let mut entries = Vec::new();
    for v in &array {
        match v.as_object().map(entry_from_json) {
            Some(Ok(e)) => entries.push(e),
            Some(Err(p)) => problems.push(p),
            None => problems.push("Skipped an item that is not an OTP entry.".into()),
        }
    }
    (!entries.is_empty()).then_some(entries)
}

/// `LooksLikeBareSecret`: one token, or evenly sized groups of at most 8.
fn looks_like_bare_secret(line: &str) -> bool {
    let groups: Vec<&str> = line
        .split(|c: char| c.is_whitespace() || c == '-')
        .filter(|g| !g.is_empty())
        .collect();
    match groups.as_slice() {
        [] => false,
        [_] => true,
        [first, ..] => first.len() <= 8 && groups.iter().all(|g| g.len() == first.len()),
    }
}

/// `ParseAny`: JSON exports, otpauth and otpauth-migration links, and bare base32 secrets, one per line.
pub fn parse_any(text: &str, problems: &mut Vec<String>) -> Vec<Entry> {
    let mut result = Vec::new();
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return result;
    }
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        let mut skipped = Vec::new();
        let parsed = parse_json(trimmed, &mut skipped);
        if parsed.is_none() && skipped.is_empty() {
            problems.push("Not a readable OTP export".into());
        }
        problems.extend(skipped);
        return parsed.unwrap_or_default();
    }
    for line in trimmed
        .split(['\r', '\n'])
        .map(str::trim)
        .filter(|l| !l.is_empty())
    {
        if line.to_lowercase().starts_with("otpauth-migration://") {
            let mut skipped = Vec::new();
            match parse_migration_link(line, &mut skipped) {
                Some(batch) => result.extend(batch),
                None if skipped.is_empty() => problems.push("Unreadable migration link".into()),
                None => {}
            }
            problems.extend(skipped);
            continue;
        }
        match parse_link(line) {
            Ok(Some(e)) => {
                result.push(e);
                continue;
            }
            Err(p) => {
                problems.push(p);
                continue;
            }
            // Never echo an otpauth line: it holds the secret.
            Ok(None) if line.to_lowercase().starts_with("otpauth://") => {
                problems.push("An otpauth link could not be read.".into());
                continue;
            }
            Ok(None) => {}
        }
        let secret = if looks_like_bare_secret(line) {
            normalize_secret(line)
        } else {
            String::new()
        };
        if !secret.is_empty() {
            if base32_decode(&secret).map_or(0, |k| k.len()) >= MIN_BARE_SECRET_BYTES {
                result.push(Entry {
                    secret,
                    ..Entry::default()
                });
            } else {
                problems.push(format!(
                    "Skipped a base32 secret shorter than {} characters.",
                    (MIN_BARE_SECRET_BYTES * 8).div_ceil(5)
                ));
            }
            continue;
        }
        // A lone token may be a mistyped secret, so only prose is echoed.
        problems.push(if looks_like_bare_secret(line) {
            "Skipped a secret that is not valid base32 (letters A-Z and digits 2-7).".into()
        } else {
            format!(
                "Not an otpauth link or secret: {}",
                line.chars().take(40).collect::<String>()
            )
        });
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_vectors() {
        // RFC 4226 appendix D (secret "12345678901234567890").
        let key = b"12345678901234567890";
        let want = ["755224", "287082", "359152", "969429", "338314"];
        for (i, w) in want.iter().enumerate() {
            assert_eq!(generate_hotp(key, i as u64, Algorithm::Sha1, 6), *w);
        }
        // RFC 6238 appendix B, T = 59 s, 8 digits.
        let totp = |alg, key: &[u8]| {
            let e = Entry {
                secret: base32_encode(key),
                algorithm: alg,
                digits: 8,
                ..Entry::default()
            };
            generate_code(&e, 59)
        };
        assert_eq!(totp(Algorithm::Sha1, b"12345678901234567890"), "94287082");
        assert_eq!(
            totp(Algorithm::Sha256, b"12345678901234567890123456789012"),
            "46119246"
        );
        assert_eq!(
            totp(
                Algorithm::Sha512,
                b"1234567890123456789012345678901234567890123456789012345678901234"
            ),
            "90693936"
        );
    }

    #[test]
    fn links_and_exports() {
        let e = parse_link("otpauth://totp/ACME%20Co:john@example.com?secret=jbsw y3dp ehpk 3pxp&issuer=ACME%20Co&digits=8&period=60")
            .unwrap()
            .unwrap();
        assert_eq!(
            (e.issuer.as_str(), e.name.as_str(), e.secret.as_str()),
            ("ACME Co", "john@example.com", "JBSWY3DPEHPK3PXP")
        );
        assert_eq!((e.digits, e.period), (8, 60));
        assert_eq!(display_name(&e), "ACME Co (john@example.com)");
        assert_eq!(parse_link(&export_link(&e)).unwrap().unwrap(), e);
        assert_eq!(
            parse_link("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=12").unwrap_err(),
            "x: 12 digits are not supported (use 4 to 10)."
        );
        assert_eq!(parse_link("https://example.com").unwrap(), None);
        let mut problems = Vec::new();
        let back = parse_migration_link(
            &export_migration_link(std::slice::from_ref(&e)),
            &mut problems,
        )
        .unwrap();
        assert_eq!(
            (back[0].secret.as_str(), back[0].digits),
            ("JBSWY3DPEHPK3PXP", 8)
        );
        assert_eq!(
            parse_json(&export_json(std::slice::from_ref(&e)), &mut problems).unwrap(),
            vec![e]
        );
        let any = parse_any(
            "JBSW Y3DP EHPK 3PXP JBSW\nhello there friend\nAB",
            &mut problems,
        );
        assert_eq!(any.len(), 1);
        assert!(
            problems
                .iter()
                .any(|p| p.starts_with("Not an otpauth link or secret: hello"))
        );
    }
}
