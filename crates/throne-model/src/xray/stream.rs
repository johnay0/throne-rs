//! `xrayStreamSetting` and its parts (`src/configs/common/xrayStreamSetting.cpp`): parsed from share links,
//! Xray JSON and Clash, stored in Xray's `streamSettings` shape, checked as 1.4.5's `Validate` does.

use serde_json::{Value, json};

use super::checks::{self as ck, Check};
use super::finalmask;
use super::json::{
    Obj, array_strings, flag, int, integer, keys_named, object, object_to_pairs, pairs_to_object,
    parse_object, qt_compact, remove_named, string_array, text, variant_long, variant_text,
};
use super::{Diag, Issues};
use crate::tls::LinkQuery;
use crate::to_ace_host;

fn put(o: &mut Obj, key: &str, value: &str) {
    if value.is_empty() {
        o.remove(key);
    } else {
        o.insert(key.into(), value.into());
    }
}

fn put_flag(o: &mut Obj, key: &str, value: bool) {
    if value {
        o.insert(key.into(), true.into());
    } else {
        o.remove(key);
    }
}

fn put_long(o: &mut Obj, key: &str, value: i64) {
    if value != 0 {
        o.insert(key.into(), value.into());
    } else {
        o.remove(key);
    }
}

/// `SplitAndTrim(raw, ",", false)`.
fn split_trim(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

/// `JsonStringList`: one string or a list of strings; other items are skipped.
pub(crate) fn json_string_list(v: Option<&Value>, field: &str, diag: &mut Diag) -> Vec<String> {
    match v {
        Some(Value::String(s)) => vec![s.clone()],
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(a)) => {
            if a.iter().any(|i| !i.is_string()) {
                diag.warn(field, "List items that are not text were ignored.", "");
            }
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        }
        Some(_) => {
            diag.warn(
                field,
                "Expected text or a list of text, so the value was ignored.",
                "",
            );
            Vec::new()
        }
    }
}

/// `xrayStreamKnownFingerprint`: an unknown name is dropped with a warning.
pub(crate) fn known_fingerprint(raw: &str, reality: bool, field: &str, diag: &mut Diag) -> String {
    let fingerprint = raw.trim();
    if diag.accept(
        field,
        ck::xray_fingerprint(fingerprint, reality),
        fingerprint,
    ) {
        fingerprint.to_owned()
    } else {
        String::new()
    }
}

/// `QUrl::fromPercentEncoding`: %XX decoded as UTF-8, stray '%' kept.
fn from_percent(raw: &str) -> String {
    percent_encoding::percent_decode_str(raw)
        .decode_utf8_lossy()
        .into_owned()
}

/// `queryValueDecodings`: the readings of a form-encoded or literal value, likelier one first.
pub(crate) fn value_decodings(raw: &str, space_first: bool, depth: u32) -> Vec<String> {
    let spaced = raw.replace('+', "%20");
    let literal = from_percent(raw);
    let form = from_percent(&spaced);
    let escaped_plus = raw.contains("%2B") || raw.contains("%2b");
    let form_first = raw.contains('+') && (escaped_plus || (space_first && !raw.contains("%20")));
    let order = if form_first {
        [form, literal]
    } else {
        [literal, form]
    };
    let mut result: Vec<String> = Vec::new();
    for t in order {
        let trimmed = t.trim();
        if depth < 2 && trimmed.starts_with('%') {
            result.extend(value_decodings(trimmed, space_first, depth + 1));
        } else {
            result.push(t);
        }
    }
    let mut unique = Vec::new();
    for r in result {
        if !unique.contains(&r) {
            unique.push(r);
        }
    }
    unique
}

/// `value.replace("1", "true") == "true"`.
fn one_or_true(v: &str) -> bool {
    v.replace('1', "true") == "true"
}

// ---- TLS / REALITY ----------------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct XrayTls {
    pub server_name: String,
    pub pinned_peer_cert_sha256: String,
    pub verify_peer_cert_by_name: String,
    pub alpn: Vec<String>,
    pub fingerprint: String,
    pub cipher_suites: String,
    pub ech_config_list: String,
    pub use_system_ca: bool,
}

impl XrayTls {
    fn read_link(&mut self, q: &LinkQuery, diag: &mut Diag) {
        for key in ["sni", "peer", "server_name"] {
            if let Some(v) = q.get(key) {
                self.server_name = v;
            }
        }
        if let Some(v) = q.full("pcs") {
            self.pinned_peer_cert_sha256 = v;
        } else if let Some(v) = q.full("pinSHA256") {
            self.pinned_peer_cert_sha256 = v;
        }
        if let Some(v) = q.full("vcn") {
            self.verify_peer_cert_by_name = v;
        }
        if let Some(v) = q.full("alpn") {
            self.alpn = split_trim(&v);
        }
        if let Some(v) = q.get("fp") {
            self.fingerprint = known_fingerprint(&v, false, "fp", diag);
        }
        if let Some(v) = q.full("cs") {
            self.cipher_suites = ck::split_cipher_suites(&v).join(":");
        }
        if let Some(v) = q.full("ech") {
            self.ech_config_list = v.trim().to_owned();
        }
    }

    fn read_json(&mut self, o: &Obj, diag: &mut Diag) {
        let importing = diag.importing;
        if o.contains_key("serverName") {
            self.server_name = text(o.get("serverName"));
        }
        if o.contains_key("pinnedPeerCertSha256") {
            self.pinned_peer_cert_sha256 = text(o.get("pinnedPeerCertSha256"));
        }
        if o.contains_key("verifyPeerCertByName") {
            self.verify_peer_cert_by_name = text(o.get("verifyPeerCertByName"));
        }
        if o.contains_key("alpn") {
            self.alpn = json_string_list(o.get("alpn"), "tlsSettings.alpn", diag);
            if importing {
                self.alpn = split_trim(&self.alpn.join(","));
            }
        }
        if o.contains_key("fingerprint") {
            let v = text(o.get("fingerprint"));
            self.fingerprint = if importing {
                known_fingerprint(&v, false, "tlsSettings.fingerprint", diag)
            } else {
                v
            };
        }
        if o.contains_key("cipherSuites") {
            self.cipher_suites = text(o.get("cipherSuites"));
        }
        if o.contains_key("echConfigList") {
            self.ech_config_list = text(o.get("echConfigList"));
        }
        if o.contains_key("useSystemCA") {
            self.use_system_ca = flag(o.get("useSystemCA"));
        }
    }

    pub fn export(&self) -> Obj {
        let mut o = Obj::new();
        o.insert("serverName".into(), to_ace_host(&self.server_name).into());
        put(
            &mut o,
            "pinnedPeerCertSha256",
            &self.pinned_peer_cert_sha256,
        );
        put(
            &mut o,
            "verifyPeerCertByName",
            &self.verify_peer_cert_by_name,
        );
        if !self.alpn.is_empty() {
            o.insert("alpn".into(), string_array(&self.alpn));
        }
        put(&mut o, "fingerprint", &self.fingerprint);
        put(&mut o, "cipherSuites", &self.cipher_suites);
        put(&mut o, "echConfigList", &self.ech_config_list);
        if self.use_system_ca {
            o.insert("useSystemCA".into(), true.into());
        }
        o
    }

    /// `xrayTLS::Build`: the global uTLS fingerprint fills an empty one.
    fn build(&self, utls: &str) -> Obj {
        let mut o = self.export();
        if self.fingerprint.is_empty() && !utls.is_empty() {
            o.insert("fingerprint".into(), utls.into());
        }
        o
    }
}

#[derive(Debug, Clone, Default)]
pub struct XrayReality {
    pub server_name: String,
    pub fingerprint: String,
    pub password: String,
    pub short_id: String,
    pub spider_x: String,
    pub mldsa65_verify: String,
}

impl XrayReality {
    fn read_link(&mut self, q: &LinkQuery, diag: &mut Diag) {
        for key in ["sni", "peer"] {
            if let Some(v) = q.get(key) {
                self.server_name = v;
            }
        }
        if let Some(v) = q.get("pbk") {
            self.password = ck::import_reality_key(&v);
        }
        if let Some(v) = q.get("fp") {
            self.fingerprint = known_fingerprint(&v, true, "fp", diag);
        }
        if let Some(v) = q.get("sid") {
            self.short_id = v.trim().to_owned();
        }
        if let Some(v) = q.full("spx")
            && diag.accept("spx", ck::xray_spider_x(&v), &v)
        {
            self.spider_x = v;
        }
        if let Some(v) = q.full("pqv") {
            self.mldsa65_verify = v.trim().to_owned();
        }
    }

    fn read_json(&mut self, o: &Obj, diag: &mut Diag) {
        let importing = diag.importing;
        if o.contains_key("serverName") {
            self.server_name = text(o.get("serverName"));
        }
        if o.contains_key("fingerprint") {
            let v = text(o.get("fingerprint"));
            self.fingerprint = if importing {
                known_fingerprint(&v, true, "realitySettings.fingerprint", diag)
            } else {
                v
            };
        }
        if o.contains_key("password") || o.contains_key("publicKey") {
            let field = if text(o.get("password")).trim().is_empty() {
                "publicKey"
            } else {
                "password"
            };
            let key = text(o.get(field));
            self.password = if importing {
                ck::import_reality_key(&key)
            } else {
                key.trim().to_owned()
            };
        }
        if o.contains_key("shortId") {
            self.short_id = text(o.get("shortId")).trim().to_owned();
        }
        if o.contains_key("spiderX") {
            let v = text(o.get("spiderX"));
            if !importing || diag.accept("realitySettings.spiderX", ck::xray_spider_x(&v), &v) {
                self.spider_x = v;
            }
        }
        if o.contains_key("mldsa65Verify") {
            self.mldsa65_verify = text(o.get("mldsa65Verify")).trim().to_owned();
        }
    }

    pub fn export(&self) -> Obj {
        let mut o = Obj::new();
        o.insert("serverName".into(), to_ace_host(&self.server_name).into());
        put(&mut o, "fingerprint", &self.fingerprint);
        put(&mut o, "password", &self.password);
        put(&mut o, "shortId", &self.short_id);
        put(&mut o, "spiderX", &self.spider_x);
        put(&mut o, "mldsa65Verify", &self.mldsa65_verify);
        o
    }

    /// `xrayReality::Build`: the global fingerprint fills an empty one, and "unsafe" leaves Xray's default.
    fn build(&self, utls: &str) -> Obj {
        let mut o = self.export();
        if self.fingerprint.is_empty() && !utls.is_empty() {
            o.insert("fingerprint".into(), utls.into());
        }
        if text(o.get("fingerprint")).to_lowercase() == "unsafe" {
            o.remove("fingerprint");
        }
        o
    }
}

// ---- XHTTP -----------------------------------------------------------------------------------------

const EXTRA_KEYS: &[&str] = &[
    "headers",
    "xPaddingBytes",
    "xPaddingObfsMode",
    "xPaddingKey",
    "xPaddingHeader",
    "xPaddingPlacement",
    "xPaddingMethod",
    "uplinkHTTPMethod",
    "sessionPlacement",
    "sessionKey",
    "sessionIDPlacement",
    "sessionIDKey",
    "sessionIDTable",
    "sessionIDLength",
    "seqPlacement",
    "seqKey",
    "uplinkDataPlacement",
    "uplinkDataKey",
    "uplinkChunkSize",
    "noGRPCHeader",
    "noSSEHeader",
    "scMaxEachPostBytes",
    "scMinPostsIntervalMs",
    "scMaxBufferedPosts",
    "scStreamUpServerSecs",
    "serverMaxHeaderBytes",
    "xmux",
    "downloadSettings",
];

const XMUX_KEYS: &[&str] = &[
    "maxConcurrency",
    "maxConnections",
    "cMaxReuseTimes",
    "hMaxRequestTimes",
    "hMaxReusableSecs",
    "hKeepAlivePeriod",
];

fn fold_key(key: &str) -> String {
    key.chars()
        .filter(|&c| c != '_' && c != '-')
        .flat_map(char::to_lowercase)
        .collect()
}

/// `canonicalXHTTPKeys`: every spelling becomes Xray's name; exact beats case-folded beats underscored.
fn canonical_keys(o: &Obj, known: &[&str]) -> Obj {
    let mut result = Obj::new();
    let mut rank: Vec<(&str, i32)> = Vec::new();
    for (key, value) in o {
        let folded = fold_key(key);
        let Some(&name) = known.iter().find(|n| fold_key(n) == folded) else {
            result.insert(key.clone(), value.clone());
            continue;
        };
        let r = if key == name {
            2
        } else if key.to_lowercase() == name.to_lowercase() {
            1
        } else {
            0
        };
        let prev = rank
            .iter()
            .find(|(n, _)| *n == name)
            .map_or(-1, |(_, r)| *r);
        if prev > r {
            continue;
        }
        rank.retain(|(n, _)| *n != name);
        rank.push((name, r));
        result.insert(name.to_owned(), value.clone());
    }
    result
}

/// `rangeText`: a number or "a-b"; sing-box forks also write {"from": a, "to": b}.
fn range_text(v: Option<&Value>) -> String {
    let Some(Value::Object(o)) = v else {
        return variant_text(v);
    };
    let from = variant_text(o.get("from"));
    let to = variant_text(o.get("to"));
    if from.is_empty() || to.is_empty() || from == to {
        return if from.is_empty() { to } else { from };
    }
    format!("{from}-{to}")
}

/// `parseBool`: loose generators write 1 or "true".
fn loose_bool(v: Option<&Value>) -> bool {
    match v {
        Some(Value::Number(n)) => n.as_f64().is_some_and(|d| d != 0.0),
        Some(Value::String(s)) => {
            let t = s.trim();
            t.eq_ignore_ascii_case("true") || t == "1"
        }
        other => flag(other),
    }
}

/// `pythonReprToJson`: a Python dict repr's quotes and True/False/None rewritten outside strings.
fn python_repr_to_json(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len());
    let mut quote: Option<char> = None;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if let Some(q) = quote {
            if c == '\\' && i + 1 < chars.len() {
                i += 1;
                let next = chars[i];
                if next != '\'' {
                    out.push(c);
                }
                out.push(next);
            } else if c == q {
                out.push('"');
                quote = None;
            } else {
                if c == '"' {
                    out.push('\\');
                }
                out.push(c);
            }
        } else if c == '\'' || c == '"' {
            quote = Some(c);
            out.push('"');
        } else if c.is_alphabetic() {
            let mut end = i;
            while end < chars.len() && (chars[end].is_alphanumeric() || chars[end] == '_') {
                end += 1;
            }
            let word: String = chars[i..end].iter().collect();
            out.push_str(match word.as_str() {
                "True" => "true",
                "False" => "false",
                "None" => "null",
                w => w,
            });
            i = end - 1;
        } else {
            out.push(c);
        }
        i += 1;
    }
    out
}

#[derive(Debug, Clone)]
pub struct XrayXhttp {
    pub host: String,
    pub path: String,
    pub mode: String,
    pub raw_extra: Obj,
    pub headers: Vec<String>,
    pub x_padding_bytes: String,
    pub x_padding_obfs_mode: bool,
    pub x_padding_key: String,
    pub x_padding_header: String,
    pub x_padding_placement: String,
    pub x_padding_method: String,
    pub uplink_http_method: String,
    pub session_id_placement: String,
    pub session_id_key: String,
    pub session_id_table: String,
    pub session_id_length: String,
    pub seq_placement: String,
    pub seq_key: String,
    pub uplink_data_placement: String,
    pub uplink_data_key: String,
    pub uplink_chunk_size: String,
    pub no_grpc_header: bool,
    pub no_sse_header: bool,
    pub sc_max_each_post_bytes: String,
    pub sc_min_posts_interval_ms: String,
    pub sc_max_buffered_posts: i64,
    pub sc_stream_up_server_secs: String,
    pub server_max_header_bytes: i64,
    pub raw_xmux: Obj,
    pub max_concurrency: String,
    pub max_connections: String,
    pub c_max_reuse_times: String,
    pub h_max_request_times: String,
    pub h_max_reusable_secs: String,
    pub h_keep_alive_period: i64,
    pub download_settings: String,
}

impl Default for XrayXhttp {
    fn default() -> Self {
        Self {
            host: String::new(),
            path: String::new(),
            mode: "auto".into(),
            raw_extra: Obj::new(),
            headers: Vec::new(),
            x_padding_bytes: String::new(),
            x_padding_obfs_mode: false,
            x_padding_key: String::new(),
            x_padding_header: String::new(),
            x_padding_placement: String::new(),
            x_padding_method: String::new(),
            uplink_http_method: String::new(),
            session_id_placement: String::new(),
            session_id_key: String::new(),
            session_id_table: String::new(),
            session_id_length: String::new(),
            seq_placement: String::new(),
            seq_key: String::new(),
            uplink_data_placement: String::new(),
            uplink_data_key: String::new(),
            uplink_chunk_size: String::new(),
            no_grpc_header: false,
            no_sse_header: false,
            sc_max_each_post_bytes: String::new(),
            sc_min_posts_interval_ms: String::new(),
            sc_max_buffered_posts: 0,
            sc_stream_up_server_secs: String::new(),
            server_max_header_bytes: 0,
            raw_xmux: Obj::new(),
            max_concurrency: String::new(),
            max_connections: String::new(),
            c_max_reuse_times: String::new(),
            h_max_request_times: String::new(),
            h_max_reusable_secs: String::new(),
            h_keep_alive_period: 0,
            download_settings: String::new(),
        }
    }
}

/// `xrayXHTTP` string fields that hold an Int32 range, by their Xray name.
macro_rules! range_fields {
    ($x:expr) => {
        [
            ("sessionIDLength", &mut $x.session_id_length),
            ("uplinkChunkSize", &mut $x.uplink_chunk_size),
            ("scMaxEachPostBytes", &mut $x.sc_max_each_post_bytes),
            ("scMinPostsIntervalMs", &mut $x.sc_min_posts_interval_ms),
            ("scStreamUpServerSecs", &mut $x.sc_stream_up_server_secs),
            ("xmux.maxConcurrency", &mut $x.max_concurrency),
            ("xmux.maxConnections", &mut $x.max_connections),
            ("xmux.cMaxReuseTimes", &mut $x.c_max_reuse_times),
            ("xmux.hMaxRequestTimes", &mut $x.h_max_request_times),
            ("xmux.hMaxReusableSecs", &mut $x.h_max_reusable_secs),
        ]
    };
}

impl XrayXhttp {
    fn parse_xmux(&mut self, source: &Obj) {
        let o = canonical_keys(source, XMUX_KEYS);
        for (k, v) in &o {
            if !XMUX_KEYS.contains(&k.as_str()) {
                self.raw_xmux.insert(k.clone(), v.clone());
            }
        }
        let range = |o: &Obj, key: &str, target: &mut String| {
            if o.contains_key(key) {
                *target = range_text(o.get(key));
            }
        };
        range(&o, "maxConcurrency", &mut self.max_concurrency);
        range(&o, "maxConnections", &mut self.max_connections);
        range(&o, "cMaxReuseTimes", &mut self.c_max_reuse_times);
        range(&o, "hMaxRequestTimes", &mut self.h_max_request_times);
        range(&o, "hMaxReusableSecs", &mut self.h_max_reusable_secs);
        if o.contains_key("hKeepAlivePeriod") {
            self.h_keep_alive_period = variant_long(o.get("hKeepAlivePeriod"));
        }
    }

    /// `parseXHTTPExtraObject`.
    fn parse_extra(&mut self, source: &Obj) {
        let o = canonical_keys(source, EXTRA_KEYS);
        for (k, v) in &o {
            if !EXTRA_KEYS.contains(&k.as_str()) {
                self.raw_extra.insert(k.clone(), v.clone());
            }
        }
        match o.get("headers") {
            Some(Value::Object(h)) => self.headers = object_to_pairs(h),
            Some(Value::Array(a)) => self.headers = array_strings(a),
            _ => {}
        }
        let s = |key: &str, target: &mut String| {
            if o.contains_key(key) {
                *target = text(o.get(key));
            }
        };
        let r = |key: &str, target: &mut String| {
            if o.contains_key(key) {
                *target = range_text(o.get(key));
            }
        };
        let b = |key: &str, target: &mut bool| {
            if o.contains_key(key) {
                *target = loose_bool(o.get(key));
            }
        };
        r("xPaddingBytes", &mut self.x_padding_bytes);
        b("xPaddingObfsMode", &mut self.x_padding_obfs_mode);
        s("xPaddingKey", &mut self.x_padding_key);
        s("xPaddingHeader", &mut self.x_padding_header);
        s("xPaddingPlacement", &mut self.x_padding_placement);
        s("xPaddingMethod", &mut self.x_padding_method);
        s("uplinkHTTPMethod", &mut self.uplink_http_method);
        s("sessionPlacement", &mut self.session_id_placement);
        s("sessionIDPlacement", &mut self.session_id_placement);
        s("sessionKey", &mut self.session_id_key);
        s("sessionIDKey", &mut self.session_id_key);
        s("sessionIDTable", &mut self.session_id_table);
        r("sessionIDLength", &mut self.session_id_length);
        s("seqPlacement", &mut self.seq_placement);
        s("seqKey", &mut self.seq_key);
        s("uplinkDataPlacement", &mut self.uplink_data_placement);
        s("uplinkDataKey", &mut self.uplink_data_key);
        r("uplinkChunkSize", &mut self.uplink_chunk_size);
        b("noGRPCHeader", &mut self.no_grpc_header);
        b("noSSEHeader", &mut self.no_sse_header);
        r("scMaxEachPostBytes", &mut self.sc_max_each_post_bytes);
        r("scMinPostsIntervalMs", &mut self.sc_min_posts_interval_ms);
        if o.contains_key("scMaxBufferedPosts") {
            self.sc_max_buffered_posts = variant_long(o.get("scMaxBufferedPosts"));
        }
        r("scStreamUpServerSecs", &mut self.sc_stream_up_server_secs);
        if o.contains_key("serverMaxHeaderBytes") {
            self.server_max_header_bytes = variant_long(o.get("serverMaxHeaderBytes"));
        }
        match o.get("downloadSettings") {
            Some(Value::Object(d)) => self.download_settings = qt_compact(d),
            Some(Value::String(s)) => self.download_settings = s.clone(),
            _ => {}
        }
        let xmux = object(o.get("xmux"));
        if !xmux.is_empty() {
            self.parse_xmux(&xmux);
        }
    }

    /// `xrayXHTTP::ParseExtraJson`: JSON, else a Python dict repr.
    fn parse_extra_text(&mut self, text: &str) -> bool {
        let mut o = parse_object(text);
        if o.is_empty() {
            o = parse_object(&python_repr_to_json(text));
        }
        if o.is_empty() {
            return false;
        }
        self.parse_extra(&o);
        true
    }

    /// `dropUnusableXHTTPValues`.
    pub(crate) fn drop_unusable(&mut self, diag: &mut Diag) {
        if !diag.accept("mode", ck::xray_xhttp_mode(&self.mode), &self.mode) {
            self.mode = "auto".into();
        }
        let mut i = 0;
        while i + 1 < self.headers.len() {
            if !self.headers[i].trim().eq_ignore_ascii_case("host") {
                i += 2;
                continue;
            }
            if self.host.is_empty() {
                self.host = to_ace_host(self.headers[i + 1].trim());
            }
            self.headers.drain(i..i + 2);
        }
        let mut drop = |field: &str, check: Check, value: &mut String| {
            if !diag.accept(field, check, value) {
                value.clear();
            }
        };
        drop(
            "xPaddingBytes",
            ck::xray_x_padding_bytes(&self.x_padding_bytes),
            &mut self.x_padding_bytes,
        );
        drop(
            "xPaddingMethod",
            ck::xray_padding_method(&self.x_padding_method),
            &mut self.x_padding_method,
        );
        drop(
            "xPaddingPlacement",
            ck::xray_padding_placement(&self.x_padding_placement),
            &mut self.x_padding_placement,
        );
        drop(
            "uplinkDataPlacement",
            ck::one_of(&self.uplink_data_placement, ck::UPLINK_DATA_PLACEMENTS),
            &mut self.uplink_data_placement,
        );
        drop(
            "sessionIDPlacement",
            ck::xray_meta_placement(&self.session_id_placement),
            &mut self.session_id_placement,
        );
        drop(
            "seqPlacement",
            ck::xray_meta_placement(&self.seq_placement),
            &mut self.seq_placement,
        );
        for (name, field) in range_fields!(self) {
            let check = ck::xray_int32_range(field);
            drop(name, check, field);
        }
    }

    fn read_link(&mut self, q: &LinkQuery, diag: &mut Diag) {
        if let Some(v) = q.get("host") {
            self.host = v;
        }
        if let Some(v) = q.full("path") {
            self.path = v;
        }
        if let Some(v) = q.get("mode") {
            self.mode = v;
        }
        if let Some(raw) = q.raw("extra") {
            // Header values such as a User-Agent make a space likelier than a literal '+'.
            let readings = value_decodings(raw, true, 0);
            if !readings
                .iter()
                .any(|reading| self.parse_extra_text(reading))
            {
                warn_unparsable_extra(readings.first().map_or("", String::as_str), diag);
            }
        }
        if q.has("headers") {
            self.headers = link_headers(q, diag);
        }
        if let Some(v) = q.get("x_padding_bytes") {
            self.x_padding_bytes = v;
        }
        if let Some(v) = q.get("no_grpc_header") {
            self.no_grpc_header = one_or_true(&v);
        }
        for (key, target) in [
            ("sc_max_each_post_bytes", &mut self.sc_max_each_post_bytes),
            (
                "sc_min_posts_interval_ms",
                &mut self.sc_min_posts_interval_ms,
            ),
            ("max_concurrency", &mut self.max_concurrency),
            ("max_connections", &mut self.max_connections),
            ("max_reuse_times", &mut self.c_max_reuse_times),
            ("max_request_times", &mut self.h_max_request_times),
            ("max_reusable_secs", &mut self.h_max_reusable_secs),
        ] {
            if let Some(v) = q.get(key) {
                *target = v;
            }
        }
        if let Some(v) = q.get("keep_alive_period") {
            let v = v.trim();
            if diag.accept("keep_alive_period", ck::int(v, i64::MIN, i64::MAX), v) {
                self.h_keep_alive_period = ck::to_int(v).unwrap_or(0);
            }
        }
        self.drop_unusable(diag);
    }

    fn read_json(&mut self, o: &Obj, diag: &mut Diag) {
        if o.contains_key("host") {
            self.host = text(o.get("host"));
        }
        if o.contains_key("path") {
            self.path = text(o.get("path"));
        }
        if o.contains_key("mode") {
            self.mode = text(o.get("mode"));
        }
        let top: Obj = o
            .iter()
            .filter(|(k, _)| !matches!(k.as_str(), "host" | "path" | "mode" | "extra"))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        if !top.is_empty() {
            self.parse_extra(&top);
        }
        match o.get("extra") {
            Some(Value::Object(e)) if !e.is_empty() => self.parse_extra(e),
            Some(Value::String(s)) if !self.parse_extra_text(s) => warn_unparsable_extra(s, diag),
            _ => {}
        }
        if diag.importing {
            self.drop_unusable(diag);
        }
    }

    /// `xrayXHTTP::ExportExtra`, for the editor's Extra JSON.
    pub fn extra(&self) -> Obj {
        self.export_extra()
    }

    /// `xrayXHTTP::SetExtra`: the extra settings replaced by `extra`'s; host, path, mode and headers kept.
    pub fn set_extra(&mut self, extra: &Obj) {
        let mut parsed = Self::default();
        parsed.parse_extra(extra);
        parsed.host = std::mem::take(&mut self.host);
        parsed.path = std::mem::take(&mut self.path);
        parsed.mode = std::mem::take(&mut self.mode);
        parsed.headers = std::mem::take(&mut self.headers);
        *self = parsed;
    }

    /// `xrayXHTTP::ExportExtra`: the extra object minus headers.
    fn export_extra(&self) -> Obj {
        let mut e = self.raw_extra.clone();
        put(&mut e, "xPaddingBytes", &self.x_padding_bytes);
        put_flag(&mut e, "xPaddingObfsMode", self.x_padding_obfs_mode);
        put(&mut e, "xPaddingKey", &self.x_padding_key);
        put(&mut e, "xPaddingHeader", &self.x_padding_header);
        put(&mut e, "xPaddingPlacement", &self.x_padding_placement);
        put(&mut e, "xPaddingMethod", &self.x_padding_method);
        put(&mut e, "uplinkHTTPMethod", &self.uplink_http_method);
        put(&mut e, "sessionIDPlacement", &self.session_id_placement);
        put(&mut e, "sessionIDKey", &self.session_id_key);
        put(&mut e, "sessionIDTable", &self.session_id_table);
        put(&mut e, "sessionIDLength", &self.session_id_length);
        put(&mut e, "seqPlacement", &self.seq_placement);
        put(&mut e, "seqKey", &self.seq_key);
        put(&mut e, "uplinkDataPlacement", &self.uplink_data_placement);
        put(&mut e, "uplinkDataKey", &self.uplink_data_key);
        put(&mut e, "uplinkChunkSize", &self.uplink_chunk_size);
        put_flag(&mut e, "noGRPCHeader", self.no_grpc_header);
        put_flag(&mut e, "noSSEHeader", self.no_sse_header);
        put(&mut e, "scMaxEachPostBytes", &self.sc_max_each_post_bytes);
        put(
            &mut e,
            "scMinPostsIntervalMs",
            &self.sc_min_posts_interval_ms,
        );
        put_long(&mut e, "scMaxBufferedPosts", self.sc_max_buffered_posts);
        put(
            &mut e,
            "scStreamUpServerSecs",
            &self.sc_stream_up_server_secs,
        );
        put_long(
            &mut e,
            "serverMaxHeaderBytes",
            i64::from(self.server_max_header_bytes as i32),
        );
        if !self.download_settings.is_empty() {
            let d = parse_object(&self.download_settings);
            if !d.is_empty() {
                e.insert("downloadSettings".into(), d.into());
            }
        } else {
            e.remove("downloadSettings");
        }
        let mut xmux = self.raw_xmux.clone();
        put(&mut xmux, "maxConcurrency", &self.max_concurrency);
        put(&mut xmux, "maxConnections", &self.max_connections);
        put(&mut xmux, "cMaxReuseTimes", &self.c_max_reuse_times);
        put(&mut xmux, "hMaxRequestTimes", &self.h_max_request_times);
        put(&mut xmux, "hMaxReusableSecs", &self.h_max_reusable_secs);
        put_long(&mut xmux, "hKeepAlivePeriod", self.h_keep_alive_period);
        if xmux.is_empty() {
            e.remove("xmux");
        } else {
            e.insert("xmux".into(), xmux.into());
        }
        e
    }

    pub fn export(&self) -> Obj {
        let mut o = Obj::new();
        put(&mut o, "host", &to_ace_host(&self.host));
        put(&mut o, "path", &self.path);
        put(&mut o, "mode", &self.mode);
        let mut extra = self.export_extra();
        if self.headers.is_empty() {
            extra.remove("headers");
        } else {
            extra.insert("headers".into(), pairs_to_object(&self.headers).into());
        }
        // Xray refuses downloadSettings in stream-one mode under any spelling.
        if self.mode == "stream-one" {
            remove_named(&mut extra, "downloadSettings");
        }
        if !extra.is_empty() {
            o.insert("extra".into(), extra.into());
        }
        o
    }

    /// The XHTTP part of `xrayStreamSetting::Validate`.
    fn issues(&self, out: &mut Issues) {
        let root = "streamSettings.";
        let extra = "streamSettings.xhttpSettings.extra.";
        out.err(
            &format!("{root}xhttpSettings.mode"),
            ck::xray_xhttp_mode(&self.mode),
            &self.mode,
        );
        out.err(
            &format!("{extra}headers"),
            ck::xray_headers_host(&self.headers),
            "",
        );
        out.err(
            &format!("{extra}xPaddingBytes"),
            ck::xray_x_padding_bytes(&self.x_padding_bytes),
            &self.x_padding_bytes,
        );
        out.err(
            &format!("{extra}xPaddingMethod"),
            ck::xray_padding_method(&self.x_padding_method),
            &self.x_padding_method,
        );
        out.err(
            &format!("{extra}xPaddingPlacement"),
            ck::xray_padding_placement(&self.x_padding_placement),
            &self.x_padding_placement,
        );
        out.err(
            &format!("{extra}uplinkHTTPMethod"),
            ck::xray_uplink_method(&self.uplink_http_method, &self.mode),
            &self.uplink_http_method,
        );
        out.warn(
            &format!("{extra}uplinkHTTPMethod"),
            ck::http_token(&self.uplink_http_method),
            &self.uplink_http_method,
        );
        out.err(
            &format!("{extra}uplinkDataPlacement"),
            ck::xray_uplink_data_placement(&self.uplink_data_placement, &self.mode),
            &self.uplink_data_placement,
        );
        out.err(
            &format!("{extra}sessionIDPlacement"),
            ck::xray_meta_placement(&self.session_id_placement),
            &self.session_id_placement,
        );
        out.err(
            &format!("{extra}seqPlacement"),
            ck::xray_meta_placement(&self.seq_placement),
            &self.seq_placement,
        );
        out.err(
            &format!("{extra}sessionIDTable"),
            ck::xray_session_id(&self.session_id_table, &self.session_id_length),
            "",
        );
        let server_max_header_bytes = self.server_max_header_bytes as i32;
        if server_max_header_bytes < 0 {
            let shown = server_max_header_bytes.to_string();
            out.err(
                &format!("{extra}serverMaxHeaderBytes"),
                ck::int(&shown, 0, i64::from(i32::MAX)),
                "",
            );
        }
        let mut copy = self.clone();
        for (name, field) in range_fields!(copy) {
            out.err(
                &format!("{extra}{name}"),
                ck::xray_int32_range(field),
                field,
            );
        }
        out.err(
            &format!("{extra}xmux.maxConnections"),
            ck::xray_xmux_exclusive(&self.max_connections, &self.max_concurrency),
            "",
        );
        let outbound =
            json!({"streamSettings": {"network": "xhttp", "xhttpSettings": self.export()}});
        super::legs::download_leg_issues(&object(Some(&outbound)), "", out);
    }
}

/// `CanonicalXHTTPExtra`: the known extra and xmux keys under Xray's spelling.
pub fn canonical_xhttp_extra(extra: &Obj) -> Obj {
    let mut o = canonical_keys(extra, EXTRA_KEYS);
    if let Some(Value::Object(xmux)) = o.get("xmux") {
        let xmux = canonical_keys(xmux, XMUX_KEYS);
        o.insert("xmux".into(), xmux.into());
    }
    o
}

/// `warnUnparsableExtra`: an empty JSON object is no loss.
fn warn_unparsable_extra(value: &str, diag: &mut Diag) {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return;
    }
    if matches!(serde_json::from_str::<Value>(trimmed), Ok(Value::Object(o)) if o.is_empty()) {
        return;
    }
    diag.warn(
        "extra",
        "The extra value is not a valid JSON object, so it was ignored.",
        "",
    );
}

/// `linkHeaders`: name|value|name|value; an odd count is ignored.
fn link_headers(q: &LinkQuery, diag: &mut Diag) -> Vec<String> {
    let raw = q.full("headers").unwrap_or_default();
    if raw.is_empty() {
        return Vec::new();
    }
    let headers: Vec<String> = raw.split('|').map(str::to_owned).collect();
    if headers.len().is_multiple_of(2) {
        headers
    } else {
        diag.warn(
            "headers",
            "The headers must alternate names and values separated by |, for example User-Agent|curl, so they were ignored.",
            "",
        );
        Vec::new()
    }
}

/// `ReadQueryInt(query, key, target)` with the default 0..INT_MAX.
fn read_query_int(q: &LinkQuery, key: &str, target: &mut i64, diag: &mut Diag) {
    if let Some(v) = q.get(key) {
        let t = v.trim();
        if diag.accept(key, ck::int(t, 0, i64::from(i32::MAX)), t)
            && let Some(n) = ck::to_int(t)
        {
            *target = n;
        }
    }
}

/// The "?ed=" suffix of a ws or httpupgrade path.
fn split_early_data(path: &mut String, ed: &mut i64) {
    if let Some(at) = path.find("?ed=") {
        let rest = path[at + 4..].to_owned();
        // QString::split takes the text up to the next "?ed=".
        let num = rest.split("?ed=").next().unwrap_or_default();
        *ed = num.trim().parse::<i32>().map_or(0, i64::from);
        path.truncate(at);
    }
}

// ---- ws / httpupgrade / grpc -----------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct XrayWs {
    pub path: String,
    pub host: String,
    pub ed: i64,
    pub headers: Vec<String>,
    pub heartbeat_period: i64,
    /// httpupgrade has no heartbeat.
    upgrade: bool,
}

impl XrayWs {
    fn read_link(&mut self, q: &LinkQuery, diag: &mut Diag) {
        if let Some(v) = q.get("host") {
            self.host = v;
        }
        if let Some(v) = q.full("path") {
            self.path = v;
        }
        read_query_int(q, "ed", &mut self.ed, diag);
        if q.has("headers") {
            self.headers = link_headers(q, diag);
        }
        if !self.upgrade {
            read_query_int(q, "heartbeat_period", &mut self.heartbeat_period, diag);
        }
    }

    fn read_json(&mut self, o: &Obj) {
        if o.contains_key("path") {
            self.path = text(o.get("path"));
            split_early_data(&mut self.path, &mut self.ed);
        }
        if o.contains_key("host") {
            self.host = text(o.get("host"));
        }
        if let Some(Value::Object(h)) = o.get("headers") {
            self.headers = object_to_pairs(h);
        }
        if !self.upgrade && o.contains_key("heartbeatPeriod") {
            self.heartbeat_period = int(o.get("heartbeatPeriod"));
        }
    }

    pub fn export(&self) -> Obj {
        let mut o = Obj::new();
        if !self.path.is_empty() {
            let mut full = self.path.clone();
            if self.ed > 0 {
                full.push_str(&format!("?ed={}", self.ed));
            }
            o.insert("path".into(), full.into());
        }
        put(&mut o, "host", &to_ace_host(&self.host));
        if !self.headers.is_empty() {
            o.insert("headers".into(), pairs_to_object(&self.headers).into());
        }
        if !self.upgrade && self.heartbeat_period > 0 {
            o.insert("heartbeatPeriod".into(), self.heartbeat_period.into());
        }
        o
    }
}

#[derive(Debug, Clone, Default)]
pub struct XrayGrpc {
    pub authority: String,
    pub service_name: String,
    pub multi_mode: bool,
}

impl XrayGrpc {
    pub fn export(&self) -> Obj {
        let mut o = Obj::new();
        put(&mut o, "authority", &to_ace_host(&self.authority));
        put(&mut o, "serviceName", &self.service_name);
        if self.multi_mode {
            o.insert("multiMode".into(), true.into());
        }
        o
    }
}

// ---- XDRIVE / mKCP ---------------------------------------------------------------------------------

const XDRIVE_TUNING: &[&str] = &[
    "segmentBytes",
    "flushIntervalMs",
    "pollIntervalMs",
    "maxPollIntervalMs",
    "sessionTtlSeconds",
    "concurrency",
    "eagerWindowMs",
    "holeTimeoutMs",
];

#[derive(Debug, Clone)]
pub struct XrayXdrive {
    pub service: String,
    pub remote_folder: String,
    pub secrets: Vec<String>,
    pub template: Obj,
    pub s3_endpoint: String,
    pub s3_region: String,
    pub s3_bucket: String,
    pub s3_path_style: bool,
    pub front_address: String,
    pub front_port: i64,
    /// In `XDRIVE_TUNING` order; 0 keeps Xray's default.
    pub tuning: [i64; 8],
    pub xmux: Obj,
}

impl Default for XrayXdrive {
    fn default() -> Self {
        Self {
            service: "google-drive".into(),
            remote_folder: String::new(),
            secrets: Vec::new(),
            template: Obj::new(),
            s3_endpoint: String::new(),
            s3_region: String::new(),
            s3_bucket: String::new(),
            s3_path_style: true,
            front_address: String::new(),
            front_port: 0,
            tuning: [0; 8],
            xmux: Obj::new(),
        }
    }
}

impl XrayXdrive {
    fn read_json(&mut self, o: &Obj, diag: &mut Diag) {
        if o.contains_key("service") {
            self.service = text(o.get("service"));
            if self.service == "Google Drive" {
                self.service = "google-drive".into();
            }
        }
        if o.contains_key("remoteFolder") {
            self.remote_folder = text(o.get("remoteFolder"));
        }
        if o.contains_key("secrets") {
            self.secrets = json_string_list(o.get("secrets"), "xdriveSettings.secrets", diag);
        }
        if let Some(Value::Object(t)) = o.get("template") {
            self.template = t.clone();
        }
        if let Some(Value::Object(s3)) = o.get("s3") {
            self.s3_endpoint = text(s3.get("endpoint"));
            self.s3_region = text(s3.get("region"));
            self.s3_bucket = text(s3.get("bucket"));
            self.s3_path_style = s3.get("pathStyle").and_then(Value::as_bool).unwrap_or(true);
        }
        for (i, key) in XDRIVE_TUNING.iter().enumerate() {
            if o.contains_key(*key) {
                self.tuning[i] = integer(o.get(*key));
            }
        }
        if let Some(Value::Object(x)) = o.get("xmux") {
            self.xmux = x.clone();
        }
    }

    pub fn export(&self) -> Obj {
        let mut o = Obj::new();
        o.insert("service".into(), self.service.clone().into());
        put(&mut o, "remoteFolder", &self.remote_folder);
        if !self.secrets.is_empty() {
            o.insert("secrets".into(), string_array(&self.secrets));
        }
        if !self.template.is_empty() {
            o.insert("template".into(), self.template.clone().into());
        }
        if self.service == "s3" {
            let mut s3 = Obj::new();
            s3.insert("endpoint".into(), self.s3_endpoint.clone().into());
            put(&mut s3, "region", &self.s3_region);
            s3.insert("bucket".into(), self.s3_bucket.clone().into());
            if !self.s3_path_style {
                s3.insert("pathStyle".into(), false.into());
            }
            o.insert("s3".into(), s3.into());
        }
        for (i, key) in XDRIVE_TUNING.iter().enumerate() {
            if self.tuning[i] != 0 {
                o.insert((*key).into(), self.tuning[i].into());
            }
        }
        if !self.xmux.is_empty() {
            o.insert("xmux".into(), self.xmux.clone().into());
        }
        o
    }

    /// The XDRIVE part of `xrayStreamSetting::Validate`.
    fn issues(&self, out: &mut Issues) {
        let key = "streamSettings.xdriveSettings.";
        let service = &self.service;
        out.err(
            &format!("{key}service"),
            ck::xray_xdrive_service(service),
            service,
        );
        out.err(
            &format!("{key}remoteFolder"),
            ck::xray_xdrive_folder(service, &self.remote_folder),
            "",
        );
        out.err(
            &format!("{key}secrets"),
            ck::xray_xdrive_secrets(service, &self.secrets),
            "",
        );
        out.err(
            &format!("{key}template"),
            ck::xray_xdrive_template(service, self.template.is_empty()),
            "",
        );
        out.err(
            &format!("{key}s3.endpoint"),
            ck::xray_xdrive_s3_endpoint(service, &self.s3_endpoint),
            &self.s3_endpoint,
        );
        out.err(
            &format!("{key}s3.region"),
            ck::xray_xdrive_s3_region(service, &self.s3_region),
            &self.s3_region,
        );
        out.err(
            &format!("{key}s3.bucket"),
            ck::xray_xdrive_s3_bucket(
                service,
                &self.s3_bucket,
                &self.s3_endpoint,
                self.s3_path_style,
            ),
            &self.s3_bucket,
        );
        for (i, name) in XDRIVE_TUNING.iter().enumerate() {
            let value = self.tuning[i].to_string();
            out.err(
                &format!("{key}{name}"),
                ck::xray_xdrive_tuning(&value),
                &value,
            );
        }
        let front_port = if self.front_port == 0 {
            String::new()
        } else {
            self.front_port.to_string()
        };
        out.err(
            "streamSettings.port",
            ck::xray_xdrive_front_port(&front_port),
            &front_port,
        );
        out.warn(
            "streamSettings.port",
            ck::xray_xdrive_front_port_alone(&self.front_address, &front_port),
            &front_port,
        );
    }
}

const KCP_KEYS: &[&str] = &[
    "mtu",
    "tti",
    "uplinkCapacity",
    "downlinkCapacity",
    "cwndMultiplier",
    "maxSendingWindow",
];

#[derive(Debug, Clone)]
pub struct XrayKcp {
    /// In `KCP_KEYS` order.
    pub values: [i64; 6],
}

impl Default for XrayKcp {
    fn default() -> Self {
        Self {
            values: [ck::KCP_DEFAULT_MTU, 50, 5, 20, 1, 2_097_152],
        }
    }
}

/// `xrayKCPJsonText`: whole numbers as text; null and other non-numbers keep Xray's default.
fn kcp_json_text(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => s.trim().to_owned(),
        Some(Value::Number(n)) => match n.as_i64() {
            Some(i) => i.to_string(),
            None => super::json::number_text(n.as_f64().unwrap_or(0.0)),
        },
        _ => String::new(),
    }
}

impl XrayKcp {
    fn read_link(&mut self, q: &LinkQuery, diag: &mut Diag) {
        for (i, key) in [(0usize, "mtu"), (1, "tti")] {
            let Some(v) = q.get(key) else { continue };
            let t = v.trim();
            if !diag.accept(key, ck::xray_kcp(key, t, self.values[0]), t) {
                continue;
            }
            if let Some(n) = ck::to_int(t) {
                self.values[i] = n;
            }
        }
    }

    fn read_json(&mut self, o: &Obj, diag: &mut Diag) {
        for (i, key) in KCP_KEYS.iter().enumerate() {
            if !o.contains_key(*key) {
                continue;
            }
            let t = kcp_json_text(o.get(*key));
            if diag.importing
                && !diag.accept(
                    &format!("kcpSettings.{key}"),
                    ck::xray_kcp(key, &t, self.values[0]),
                    &t,
                )
            {
                continue;
            }
            if let Some(n) = ck::to_int(&t) {
                self.values[i] = n;
            }
        }
    }

    pub fn export(&self) -> Obj {
        KCP_KEYS
            .iter()
            .zip(self.values)
            .map(|(k, v)| ((*k).to_owned(), Value::from(v)))
            .collect()
    }

    /// The mKCP part of `xrayStreamSetting::Validate`.
    fn issues(&self, out: &mut Issues) {
        for (i, key) in KCP_KEYS.iter().enumerate() {
            let text = self.values[i].to_string();
            out.err(
                &format!("streamSettings.kcpSettings.{key}"),
                ck::xray_kcp(key, &text, self.values[0]),
                &text,
            );
        }
    }
}

// ---- The stream --------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct XrayStream {
    pub network: String,
    pub security: String,
    pub raw_settings: Obj,
    pub finalmask: Obj,
    pub sockopt: Obj,
    pub tls: XrayTls,
    pub reality: XrayReality,
    pub xhttp: XrayXhttp,
    pub ws: XrayWs,
    pub httpupgrade: XrayWs,
    pub grpc: XrayGrpc,
    pub xdrive: XrayXdrive,
    pub kcp: XrayKcp,
    /// XDNS resolver lines (Throne-only keys).
    pub xdns_lines: Vec<String>,
    pub xdns_list_id: i64,
}

impl Default for XrayStream {
    fn default() -> Self {
        Self {
            network: "raw".into(),
            security: "none".into(),
            raw_settings: Obj::new(),
            finalmask: Obj::new(),
            sockopt: Obj::new(),
            tls: XrayTls::default(),
            reality: XrayReality::default(),
            xhttp: XrayXhttp::default(),
            ws: XrayWs::default(),
            httpupgrade: XrayWs {
                upgrade: true,
                ..XrayWs::default()
            },
            grpc: XrayGrpc::default(),
            xdrive: XrayXdrive::default(),
            kcp: XrayKcp::default(),
            xdns_lines: Vec::new(),
            xdns_list_id: -1,
        }
    }
}

/// The note of `xrayKCPImportLegacy` about a header type Xray never had.
fn kcp_header_warning(field: &str, kind: &str, diag: &mut Diag) {
    if !finalmask::kcp_header_known(kind) {
        diag.warn(
            field,
            format!(
                "Xray does not know the mKCP header type \"{}\", so it was ignored.",
                kind.trim()
            ),
            kind,
        );
    }
}

/// `splitList`: comma list, trimmed, blanks dropped.
fn split_list(value: &str) -> Vec<String> {
    split_trim(value)
}

impl XrayStream {
    /// `xrayStreamSetting::ParseFromLink`; false refuses the link (`diag` holds why).
    pub(crate) fn read_link(&mut self, q: &LinkQuery, diag: &mut Diag) -> bool {
        let fm_key = if q.has("fm") {
            Some("fm")
        } else if q.has("finalmask") {
            Some("finalmask")
        } else {
            None
        };
        if let Some(key) = fm_key {
            // Mask values are mostly base64 and hex, where a bare '+' is more likely literal than a space.
            let raw = q.raw(key).unwrap_or_default();
            let mut parsed: Result<Value, String> = Err(String::new());
            for reading in value_decodings(raw, false, 0) {
                parsed = crate::qtjson::parse(&reading).map_err(|e| e.message.clone());
                if parsed.is_ok() {
                    break;
                }
            }
            match parsed {
                Ok(Value::Object(o)) => self.finalmask = o,
                Err(e) => diag.warn(
                    key,
                    format!("The finalmask value is not valid JSON ({e}), so it was ignored."),
                    "",
                ),
                Ok(_) => diag.warn(
                    key,
                    "The finalmask value must be a JSON object, so it was ignored.",
                    "",
                ),
            }
        }
        finalmask::upgrade(&mut self.finalmask);

        let kind = q.value("type");
        if !kind.is_empty() {
            self.network = ck::normalize_network(&kind);
        }
        if !ck::XRAY_NETWORKS.contains(&self.network.as_str()) {
            let network = self.network.clone();
            diag.error(
                "type",
                ck::xray_network(&network).unwrap_or_default(),
                &network,
            );
            return false;
        }
        if self.network == "xdrive" {
            diag.error(
                "type",
                "XDRIVE has no share-link format. Import the server's JSON configuration instead.",
                "xdrive",
            );
            return false;
        }
        if self.network == "raw" && q.value("headerType") == "http" {
            let mut request = Obj::new();
            let paths = split_list(&q.full("path").unwrap_or_default());
            if !paths.is_empty() {
                request.insert("path".into(), string_array(&paths));
            }
            let hosts: Vec<String> = split_list(&q.full("host").unwrap_or_default())
                .iter()
                .map(|h| to_ace_host(h))
                .collect();
            if !hosts.is_empty() {
                request.insert("headers".into(), json!({"Host": string_array(&hosts)}));
            }
            let mut header = json!({"type": "http"});
            if !request.is_empty() {
                header["request"] = request.into();
            }
            self.raw_settings = object(Some(&json!({"header": header})));
        }
        if let Some(v) = q.get("security") {
            self.security = v.trim().to_lowercase();
        }
        if self.security == "tls" {
            self.tls.read_link(q, diag);
        } else if self.security == "reality" {
            self.reality.read_link(q, diag);
        }
        match self.network.as_str() {
            "xhttp" => self.xhttp.read_link(q, diag),
            "ws" => self.ws.read_link(q, diag),
            "httpupgrade" => self.httpupgrade.read_link(q, diag),
            "grpc" => {
                if let Some(v) = q.full("authority") {
                    self.grpc.authority = v;
                }
                if let Some(v) = q.full("serviceName") {
                    self.grpc.service_name = v;
                }
                if q.has("mode") && q.value("mode") == "multi" {
                    self.grpc.multi_mode = true;
                }
            }
            "kcp" => {
                self.kcp.read_link(q, diag);
                let header = q.full("headerType").unwrap_or_default();
                kcp_header_warning("headerType", &header, diag);
                finalmask::kcp_import_legacy(
                    &mut self.finalmask,
                    &header,
                    "",
                    &q.full("seed").unwrap_or_default(),
                );
            }
            _ => {}
        }
        true
    }

    /// `xrayStreamSetting::ParseFromJson` (the DB loader too: `importing` off); false for a network
    /// Throne does not model.
    pub(crate) fn read_json(&mut self, o: &Obj, diag: &mut Diag) -> bool {
        let importing = diag.importing;
        if let Some(Value::Object(fm)) = o.get("finalmask") {
            self.finalmask = fm.clone();
        }
        if importing {
            finalmask::upgrade(&mut self.finalmask);
        }
        if let Some(Value::Object(s)) = o.get("sockopt") {
            self.sockopt = s.clone();
            remove_named(&mut self.sockopt, "dialerProxy");
            remove_named(&mut self.sockopt, "domainStrategy");
        }
        if o.contains_key("method") {
            self.network = text(o.get("method"));
        } else if o.contains_key("network") {
            self.network = text(o.get("network"));
        }
        self.network = ck::normalize_network(&self.network);
        if !ck::XRAY_NETWORKS.contains(&self.network.as_str()) {
            return false;
        }
        if self.network == "raw" {
            if let Some(Value::Object(r)) = o.get("rawSettings") {
                self.raw_settings = r.clone();
            } else if let Some(Value::Object(r)) = o.get("tcpSettings") {
                self.raw_settings = r.clone();
            }
        }
        if o.contains_key("security") {
            self.security = text(o.get("security")).trim().to_lowercase();
        }
        if self.security == "tls"
            && let Some(Value::Object(t)) = o.get("tlsSettings")
        {
            self.tls.read_json(t, diag);
        } else if self.security == "reality"
            && let Some(Value::Object(r)) = o.get("realitySettings")
        {
            self.reality.read_json(r, diag);
        }
        match self.network.as_str() {
            "xhttp" => {
                let settings = match o.get("xhttpSettings") {
                    Some(Value::Object(x)) => Some(x),
                    _ => o.get("splithttpSettings").and_then(Value::as_object),
                };
                if let Some(x) = settings.filter(|x| !x.is_empty()) {
                    self.xhttp.read_json(x, diag);
                }
            }
            "ws" => {
                if let Some(Value::Object(w)) = o
                    .get("wsSettings")
                    .filter(|w| w.as_object().is_some_and(|w| !w.is_empty()))
                {
                    self.ws.read_json(w);
                }
            }
            "httpupgrade" => {
                if let Some(Value::Object(w)) = o
                    .get("httpupgradeSettings")
                    .filter(|w| w.as_object().is_some_and(|w| !w.is_empty()))
                {
                    self.httpupgrade.read_json(w);
                }
            }
            "grpc" => {
                if let Some(Value::Object(g)) = o
                    .get("grpcSettings")
                    .filter(|g| g.as_object().is_some_and(|g| !g.is_empty()))
                {
                    if g.contains_key("authority") {
                        self.grpc.authority = text(g.get("authority"));
                    }
                    if g.contains_key("serviceName") {
                        self.grpc.service_name = text(g.get("serviceName"));
                    }
                    if g.contains_key("multiMode") {
                        self.grpc.multi_mode = flag(g.get("multiMode"));
                    }
                }
            }
            "kcp" => {
                let settings = object(o.get("kcpSettings"));
                self.kcp.read_json(&settings, diag);
                if importing {
                    let header = object(settings.get("header"));
                    kcp_header_warning("kcpSettings.header.type", &text(header.get("type")), diag);
                    finalmask::kcp_import_legacy(
                        &mut self.finalmask,
                        &text(header.get("type")),
                        &text(header.get("domain")),
                        &text(settings.get("seed")),
                    );
                }
            }
            "xdrive" => {
                if let Some(Value::Object(x)) = o
                    .get("xdriveSettings")
                    .filter(|x| x.as_object().is_some_and(|x| !x.is_empty()))
                {
                    self.xdrive.read_json(x, diag);
                }
                if o.contains_key("address") {
                    self.xdrive.front_address = text(o.get("address"));
                }
                if o.contains_key("port") {
                    self.xdrive.front_port = int(o.get("port"));
                }
            }
            _ => {}
        }
        if let Some(value) = o.get("xdnsResolvers") {
            let items = match value {
                Value::Array(a) => a.clone(),
                other => vec![other.clone()],
            };
            let mut lines = Vec::new();
            for item in items {
                match item {
                    Value::String(s) => lines.push(s),
                    Value::Null => {}
                    _ => diag.warn(
                        "xdnsResolvers",
                        "List items that are not text were ignored.",
                        "",
                    ),
                }
            }
            self.xdns_lines = if importing {
                // ImportResolverLines: blank lines dropped, bad ones ignored with a warning, at most 4096 kept.
                let mut kept = Vec::new();
                let mut truncated = false;
                for raw in &lines {
                    let line = raw.trim();
                    if line.is_empty() {
                        continue;
                    }
                    if kept.len() >= 4096 {
                        truncated = true;
                        break;
                    }
                    if diag.accept(
                        "xdnsResolvers",
                        crate::dnstunnel::xdns_line_problem(line),
                        line,
                    ) {
                        kept.push(line.to_owned());
                    }
                }
                if truncated {
                    diag.warn(
                        "xdnsResolvers",
                        "Only the first 4096 resolvers were kept.",
                        "",
                    );
                }
                kept
            } else {
                lines
            };
        }
        if o.contains_key("xdnsResolverList") && importing {
            diag.warn(
                "xdnsResolverList",
                "The resolver IP list belongs to another installation, so it was not imported.",
                "",
            );
        }
        if o.contains_key("xdnsResolverList") && !importing {
            self.xdns_list_id = super::json::int(o.get("xdnsResolverList"));
            if !o.get("xdnsResolverList").is_some_and(Value::is_number) {
                self.xdns_list_id = -1;
            }
        }
        true
    }

    /// `xrayStreamSetting::ParseFromClash`.
    pub(crate) fn read_clash(&mut self, p: &super::clash::Proxy, diag: &mut Diag) -> bool {
        if !p.network.is_empty() {
            self.network = p.network.clone();
        }
        if self.network == "tcp" {
            self.network = "raw".into();
        }
        if !matches!(self.network.as_str(), "raw" | "ws" | "grpc" | "xhttp") {
            return false;
        }
        if p.tls {
            if p.reality_public_key.is_empty() {
                self.security = "tls".into();
                self.tls = p.xray_tls(diag);
            } else {
                self.security = "reality".into();
                self.reality = p.xray_reality(diag);
            }
        }
        match self.network.as_str() {
            "xhttp" => p.xhttp(&mut self.xhttp, diag),
            "ws" => {
                if p.ws_upgrade {
                    self.network = "httpupgrade".into();
                    p.ws(&mut self.httpupgrade);
                } else {
                    p.ws(&mut self.ws);
                }
            }
            "grpc" if !p.grpc_service_name.is_empty() => {
                self.grpc.service_name = p.grpc_service_name.clone();
            }
            _ => {}
        }
        true
    }

    pub fn export(&self) -> Obj {
        let mut o = Obj::new();
        o.insert("network".into(), self.network.clone().into());
        o.insert("security".into(), self.security.clone().into());
        if !self.finalmask.is_empty() {
            o.insert("finalmask".into(), self.finalmask.clone().into());
        }
        if !self.sockopt.is_empty() {
            o.insert("sockopt".into(), self.sockopt.clone().into());
        }
        if self.network == "raw" && !self.raw_settings.is_empty() {
            o.insert("rawSettings".into(), self.raw_settings.clone().into());
        }
        if self.security == "tls" {
            o.insert("tlsSettings".into(), self.tls.export().into());
        } else if self.security == "reality" {
            o.insert("realitySettings".into(), self.reality.export().into());
        }
        match self.network.as_str() {
            "xhttp" => {
                o.insert("xhttpSettings".into(), self.xhttp.export().into());
            }
            "ws" => {
                o.insert("wsSettings".into(), self.ws.export().into());
            }
            "httpupgrade" => {
                o.insert(
                    "httpupgradeSettings".into(),
                    self.httpupgrade.export().into(),
                );
            }
            "grpc" => {
                o.insert("grpcSettings".into(), self.grpc.export().into());
            }
            "kcp" => {
                o.insert("kcpSettings".into(), self.kcp.export().into());
            }
            "xdrive" => {
                o.insert("xdriveSettings".into(), self.xdrive.export().into());
                if !self.xdrive.front_address.is_empty() {
                    o.insert(
                        "address".into(),
                        to_ace_host(&self.xdrive.front_address).into(),
                    );
                }
                if self.xdrive.front_port > 0 {
                    o.insert("port".into(), self.xdrive.front_port.into());
                }
            }
            _ => {}
        }
        if self.is_xdns() {
            if !self.xdns_lines.is_empty() {
                o.insert("xdnsResolvers".into(), string_array(&self.xdns_lines));
            }
            if self.xdns_list_id >= 0 {
                o.insert("xdnsResolverList".into(), self.xdns_list_id.into());
            }
        }
        o
    }

    /// `xrayStreamSetting::ExportIdentity`: what tells two servers apart, without values a subscription rotates.
    pub(crate) fn export_identity(&self) -> Obj {
        let mut o = Obj::new();
        o.insert("network".into(), self.network.clone().into());
        o.insert("security".into(), self.security.clone().into());
        if self.security == "reality" {
            if !self.reality.server_name.is_empty() {
                o.insert("sni".into(), to_ace_host(&self.reality.server_name).into());
            }
            put(&mut o, "fingerprint", &self.reality.fingerprint);
        } else if self.security == "tls" {
            if !self.tls.server_name.is_empty() {
                o.insert("sni".into(), to_ace_host(&self.tls.server_name).into());
            }
            put(&mut o, "fingerprint", &self.tls.fingerprint);
            if !self.tls.ech_config_list.is_empty() {
                let ech = if self.tls.ech_config_list.contains("://") {
                    self.tls.ech_config_list.clone()
                } else {
                    "static".into()
                };
                o.insert("ech".into(), ech.into());
            }
        }
        if self.network == "xdrive" {
            o.insert("service".into(), self.xdrive.service.clone().into());
            put(&mut o, "folder", &self.xdrive.remote_folder);
            if self.xdrive.service == "s3" {
                o.insert("endpoint".into(), self.xdrive.s3_endpoint.clone().into());
                o.insert("bucket".into(), self.xdrive.s3_bucket.clone().into());
            }
        }
        if self.is_xdns() {
            let mut names: Vec<String> = Vec::new();
            let udp =
                super::json::array(finalmask::stream_value(&self.finalmask, "udp", true).as_ref());
            for mask in &udp {
                if finalmask::mask_type(mask) != "xdns" {
                    continue;
                }
                let settings =
                    object(finalmask::stream_value(&object(Some(mask)), "settings", true).as_ref());
                names.extend(
                    finalmask::xdns_names(&settings)
                        .iter()
                        .map(|n| ck::xray_lower(n)),
                );
            }
            names.sort();
            names.dedup();
            o.insert("xdns".into(), names.into());
        }
        o
    }

    /// `IsXdns`: network kcp with an xdns mask.
    pub fn is_xdns(&self) -> bool {
        ck::normalize_network(&self.network) == "kcp" && finalmask::has_xdns(&self.finalmask)
    }

    /// `ResolverSource::IsEmpty` of the xdns resolvers: no list and no line other than blanks and comments.
    fn xdns_source_empty(&self) -> bool {
        self.xdns_list_id < 0
            && self.xdns_lines.iter().all(|l| {
                let t = l.trim();
                t.is_empty() || t.starts_with('#')
            })
    }

    /// `xrayStreamSetting::Build(owner)`: resolver lines or a resolver IP list stand in for the xdns mask's own
    /// resolvers; `Err` is Throne's refusal of a bad resolver line.
    pub fn build(&self, utls: &str, owner: &str) -> Result<Obj, String> {
        let mut o = self.export();
        o.remove("xdnsResolvers");
        o.remove("xdnsResolverList");
        if self.is_xdns() && !self.xdns_source_empty() {
            use crate::dnstunnel::{
                ResolverBuildError, ResolverFlavor, ResolverSource, build_resolvers,
            };
            let source = ResolverSource {
                lines: self.xdns_lines.clone(),
                ip_list_id: self.xdns_list_id,
            };
            let built = build_resolvers(&source, ResolverFlavor::Xdns, owner, "")
                .map_err(|ResolverBuildError::Refused(m)| m)?;
            if !built.is_empty() {
                let mut mask = self.finalmask.clone();
                finalmask::xdns_replace_resolvers(&mut mask, &built);
                o.insert("finalmask".into(), mask.into());
            }
        }
        if self.security == "tls" {
            o.insert("tlsSettings".into(), self.tls.build(utls).into());
        } else if self.security == "reality" {
            o.insert("realitySettings".into(), self.reality.build(utls).into());
        }
        Ok(o)
    }

    /// `xrayStreamSetting::Validate`; `utls` is the global uTLS fingerprint.
    pub(crate) fn issues(&self, out: &mut Issues, server_address: &str, utls: &str) {
        let root = "streamSettings.";
        out.err(
            &format!("{root}network"),
            ck::xray_network(&self.network),
            &self.network,
        );
        out.err(
            &format!("{root}security"),
            ck::xray_security(&self.security),
            &self.security,
        );
        out.err(
            &format!("{root}security"),
            ck::xray_reality_network(&self.security, &self.network),
            "",
        );
        match self.security.trim().to_lowercase().as_str() {
            "tls" => {
                let key = "streamSettings.tlsSettings.";
                let t = &self.tls;
                let fingerprint = if t.fingerprint.is_empty() {
                    utls
                } else {
                    &t.fingerprint
                };
                out.warn(
                    &format!("{key}serverName"),
                    ck::server_name(&t.server_name),
                    &t.server_name,
                );
                out.err(
                    &format!("{key}fingerprint"),
                    ck::xray_fingerprint(&t.fingerprint, false),
                    &t.fingerprint,
                );
                out.err(
                    &format!("{key}pinnedPeerCertSha256"),
                    ck::xray_pinned_sha256(&t.pinned_peer_cert_sha256),
                    "",
                );
                out.warn(
                    &format!("{key}cipherSuites"),
                    ck::xray_cipher_suites(&t.cipher_suites),
                    "",
                );
                out.warn(
                    &format!("{key}cipherSuites"),
                    ck::xray_cipher_suites_need_unsafe(&t.cipher_suites, fingerprint),
                    "",
                );
                let sni = if t.server_name.is_empty() {
                    server_address
                } else {
                    &t.server_name
                };
                out.warn(
                    &format!("{key}echConfigList"),
                    ck::xray_ech_config_list(&t.ech_config_list, sni),
                    "",
                );
            }
            "reality" => {
                let key = "streamSettings.realitySettings.";
                let r = &self.reality;
                out.warn(
                    &format!("{key}serverName"),
                    ck::server_name(&r.server_name),
                    &r.server_name,
                );
                out.err(
                    &format!("{key}fingerprint"),
                    ck::xray_fingerprint(&r.fingerprint, true),
                    &r.fingerprint,
                );
                out.err(
                    &format!("{key}password"),
                    ck::reality_public_key(&r.password, true),
                    "",
                );
                out.err(
                    &format!("{key}shortId"),
                    ck::reality_short_id(&r.short_id),
                    "",
                );
                out.err(
                    &format!("{key}spiderX"),
                    ck::xray_spider_x(&r.spider_x),
                    &r.spider_x,
                );
                out.err(
                    &format!("{key}mldsa65Verify"),
                    ck::xray_mldsa65_verify(&r.mldsa65_verify),
                    "",
                );
            }
            _ => {}
        }
        let xdns = self.is_xdns();
        finalmask::issues(
            out,
            "streamSettings.finalmask.",
            &self.finalmask,
            xdns && !self.xdns_source_empty(),
        );
        if xdns {
            for line in &self.xdns_lines {
                if let Some(message) = crate::dnstunnel::xdns_line_problem(line) {
                    out.err(&format!("{root}xdnsResolvers"), Some(message), line.trim());
                    break;
                }
            }
        }
        match ck::normalize_network(&self.network).as_str() {
            "httpupgrade" => out.err(
                &format!("{root}httpupgradeSettings.headers"),
                ck::xray_headers_host(&self.httpupgrade.headers),
                "",
            ),
            "kcp" => self.kcp.issues(out),
            "xdrive" => self.xdrive.issues(out),
            "xhttp" => self.xhttp.issues(out),
            _ => {}
        }
    }

    /// `xrayVless::StripForeignState`: the download leg's TLS key logs and dialer state, and the xdns
    /// resolvers' key logs, removed; the key logs reported.
    pub(crate) fn strip_foreign_state(&mut self, out: &mut Issues) {
        let x = &mut self.xhttp;
        let at = "streamSettings.xhttpSettings.extra.";
        let mut strip = |download: &mut Obj, download_at: &str| {
            let key_log = super::document::strip_stream_key_log(download, download_at, out);
            super::legs::strip_dialer_state(download) || key_log
        };
        let mut download = parse_object(&x.download_settings);
        if !download.is_empty() && strip(&mut download, &format!("{at}downloadSettings.")) {
            x.download_settings = qt_compact(&download);
        }
        for key in keys_named(&x.raw_extra, "downloadSettings") {
            let mut download = object(x.raw_extra.get(&key));
            if strip(&mut download, &format!("{at}{key}.")) {
                x.raw_extra.insert(key, download.into());
            }
        }
        finalmask::strip_key_log(&mut self.finalmask, "streamSettings.finalmask.", out);
    }
}
