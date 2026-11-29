//! Backups on a WebDAV server (`src/engine/services/WebDavBackup.cpp`), shared with ThroneForAndroid: one
//! folder of `.thrbackup` files plus a `throne_backups.json` index. Every operation but [`from_settings`]
//! may run on any thread and returns an error text on failure; [`gui`] is Basic Settings' WebDAV part.

pub mod gui;
#[cfg(test)]
mod server;
#[cfg(test)]
mod tests;

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use reqwest::Method;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use url::Url;

use crate::i18n::tr;

const TIMEOUT: Duration = Duration::from_millis(30_000);
/// Idle timeout of the archive transfers: a server may go quiet while it stores a large upload.
const TRANSFER_TIMEOUT: Duration = Duration::from_millis(120_000);
const INDEX_MAX_BYTES: u64 = 4 * 1024 * 1024;
const LISTING_MAX_BYTES: u64 = 32 * 1024 * 1024;
const ARCHIVE_MAX_BYTES: u64 = 1024 * 1024 * 1024;
const INDEX_MAX_ENTRIES: usize = 1000;
const INDEX_ROUNDS: u32 = 4;
const MAX_REDIRECTS: u32 = 5;
const INDEX_FORMAT: i64 = 1;
pub const INDEX_NAME: &str = "throne_backups.json";
const DEFAULT_FOLDER: &str = "Throne";
const PROPFIND_BODY: &str = r#"<?xml version="1.0" encoding="utf-8"?><d:propfind xmlns:d="DAV:"><d:prop><d:resourcetype/><d:getcontentlength/><d:getlastmodified/><d:getetag/></d:prop></d:propfind>"#;
/// `NKR_VERSION`: throne-rs 1.0.0 stands in for 1.4.5 (as in `.thrbackup` metadata).
const APP_VERSION: &str = "1.4.5";
const UPLOAD_CHUNK: usize = 64 * 1024;

/// `Config`.
#[derive(Debug, Clone, Default)]
pub struct Config {
    pub server: String,
    pub user: String,
    pub pass: String,
    /// '/'-separated folder under the server URL; empty means "Throne".
    pub path: String,
    pub use_proxy: bool,
    pub device_id: String,
    pub device_name: String,
    /// `RequestUsesMixedInbound`, decided on the UI thread: the mixed inbound's URL when requests go
    /// through it, or why they cannot be made (`proxy_error`).
    pub proxy: Option<String>,
    pub proxy_error: String,
    /// `net_insecure`.
    pub insecure: bool,
}

/// `Entry`.
#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    pub file: String,
    /// UTC; `None` when unknown.
    pub created_at: Option<DateTime<Utc>>,
    /// -1 when unknown.
    pub size: i64,
    pub sha256: String,
    pub device_id: String,
    pub device_name: String,
    pub platform: String,
    pub app_version: String,
    pub parts: Vec<String>,
    /// Described by the index; otherwise synthesized from the folder listing alone.
    pub indexed: bool,
}

impl Default for Entry {
    fn default() -> Self {
        Self {
            file: String::new(),
            created_at: None,
            size: -1,
            sha256: String::new(),
            device_id: String::new(),
            device_name: String::new(),
            platform: String::new(),
            app_version: String::new(),
            parts: Vec::new(),
            indexed: false,
        }
    }
}

/// What `Upload` reports besides its error.
#[derive(Debug, Clone, Default)]
pub struct Uploaded {
    pub file_name: String,
    /// Why only the index update failed: the backup itself is uploaded.
    pub index_warning: String,
    /// Lines for the log (`MW_show_log`).
    pub log: Vec<String>,
}

/// What `List` reports besides its error.
#[derive(Debug, Clone, Default)]
pub struct Listed {
    /// Newest first.
    pub entries: Vec<Entry>,
    /// Why the index could not be read.
    pub index_warning: String,
}

/// What `Delete` reports besides its error.
#[derive(Debug, Clone, Default)]
pub struct Deleted {
    pub index_warning: String,
    pub log: Vec<String>,
}

/// `RequestUsesMixedInbound` + `MixedInboundProxy`: the proxy URL requests use, or why they cannot be made.
pub struct ProxyInputs<'a> {
    pub settings: &'a throne_model::Settings,
    pub use_proxy: bool,
    pub system_proxy: bool,
    pub tun: bool,
    pub running: bool,
}

pub fn mixed_inbound(p: &ProxyInputs<'_>) -> Result<Option<String>, String> {
    let s = p.settings;
    // The kill switch (`BlocksAppTraffic`) is not ported.
    if !s.net_use_proxy && !p.system_proxy && !p.use_proxy {
        return Ok(None);
    }
    if !p.running {
        return Err(tr("Request with proxy but no profile started."));
    }
    if !s.disable_mixed_inbound {
        // `LocalNetwork::InboundConnectHost`.
        let host = match s.inbound_address.trim() {
            "" | "0.0.0.0" | "::" => "127.0.0.1".to_owned(),
            h if h.contains(':') => format!("[{h}]"),
            h => h.to_owned(),
        };
        let creds = if s.inbound_auth {
            format!(
                "{}:{}@",
                throne_model::export::to_percent_encoding(&s.inbound_user),
                throne_model::export::to_percent_encoding(&s.inbound_pass)
            )
        } else {
            String::new()
        };
        return Ok(Some(format!(
            "http://{creds}{host}:{}",
            s.inbound_socks_port
        )));
    }
    if !p.tun {
        return Err(tr(
            "Request with proxy but the mixed inbound is disabled and Tun mode is off.",
        ));
    }
    Ok(None)
}

/// `FromSettings` (the caller adds the proxy): the saved settings and this device's identity (generated on
/// first use).
pub fn from_settings(db: &throne_db::Database) -> Config {
    let (device_id, device_name) = crate::backup::this_device(db);
    let get = |k: &str| db.setting(k).ok().flatten();
    Config {
        server: get("webdav_server").unwrap_or_default(),
        user: get("webdav_user").unwrap_or_default(),
        pass: get("webdav_pass").unwrap_or_default(),
        path: get("webdav_path").unwrap_or_else(|| DEFAULT_FOLDER.to_owned()),
        use_proxy: get("webdav_use_proxy").is_some_and(|v| v == "true"),
        device_id,
        device_name,
        insecure: get("net_insecure").is_some_and(|v| v == "true"),
        ..Config::default()
    }
}

// ---- HTTP ------------------------------------------------------------------------------------------------

/// Where a 200 answer goes instead of the response body: a file, hashed on the way.
struct Sink {
    file: std::fs::File,
    hash: Sha256,
}

enum Body {
    None,
    Text(String),
    /// Streamed with a Content-Length, each chunk counting as progress.
    Upload(Arc<Vec<u8>>),
}

struct Request<'a> {
    verb: Method,
    url: Url,
    headers: Vec<(&'static str, String)>,
    body: Body,
    sink: Option<&'a mut Sink>,
    max_bytes: u64,
    timeout: Duration,
    with_auth: bool,
}

impl Request<'_> {
    fn new(verb: Method, url: Url) -> Self {
        Self {
            verb,
            url,
            headers: Vec::new(),
            body: Body::None,
            sink: None,
            max_bytes: INDEX_MAX_BYTES,
            timeout: TIMEOUT,
            with_auth: true,
        }
    }
}

#[derive(Debug, Default)]
struct Response {
    status: u16,
    /// Set when no usable HTTP answer arrived.
    error: String,
    body: Vec<u8>,
    etag: String,
    location: String,
    sunk: u64,
}

impl Response {
    fn failed(error: String) -> Self {
        Self {
            error,
            ..Self::default()
        }
    }
}

/// The last activity of a request, in milliseconds since it started.
#[derive(Clone)]
struct Progress {
    start: Instant,
    last: Arc<AtomicU64>,
}

impl Progress {
    fn new() -> Self {
        Self {
            start: Instant::now(),
            last: Arc::new(AtomicU64::new(0)),
        }
    }

    fn bump(&self) {
        self.last
            .store(self.start.elapsed().as_millis() as u64, Ordering::Relaxed);
    }

    fn idle_deadline(&self, idle: Duration) -> Instant {
        self.start + Duration::from_millis(self.last.load(Ordering::Relaxed)) + idle
    }
}

/// An upload body in chunks; each chunk taken is progress.
struct Chunks {
    data: Arc<Vec<u8>>,
    pos: usize,
    progress: Progress,
}

impl futures_core::Stream for Chunks {
    type Item = Result<Vec<u8>, std::io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = &mut *self;
        if this.pos >= this.data.len() {
            return Poll::Ready(None);
        }
        let end = (this.pos + UPLOAD_CHUNK).min(this.data.len());
        let chunk = this.data[this.pos..end].to_vec();
        this.pos = end;
        this.progress.bump();
        Poll::Ready(Some(Ok(chunk)))
    }
}

fn install_crypto() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// `QNetworkReply::errorString` for a request that got no usable answer.
fn describe(e: &reqwest::Error, host: &str) -> String {
    if e.is_timeout() {
        return tr("The server did not answer in time.");
    }
    let mut chain = vec![e.to_string()];
    let mut source = std::error::Error::source(e);
    while let Some(s) = source {
        chain.push(s.to_string());
        source = s.source();
    }
    let all = chain.join(": ").to_lowercase();
    if all.contains("dns error") || all.contains("failed to lookup address") {
        return format!("Host {host} not found");
    }
    if all.contains("connection refused") {
        return "Connection refused".into();
    }
    let last = chain.last().cloned().unwrap_or_default();
    let last = match last.find(" (os error") {
        Some(at) => last[..at].to_owned(),
        None => last,
    };
    let mut c = last.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => tr("The server could not be reached."),
    }
}

fn same_origin(a: &Url, b: &Url) -> bool {
    a.scheme().eq_ignore_ascii_case(b.scheme())
        && a.host_str().unwrap_or_default().to_lowercase()
            == b.host_str().unwrap_or_default().to_lowercase()
        && a.port_or_known_default() == b.port_or_known_default()
}

/// `QUrl::toPercentEncoding`: everything but the unreserved characters.
fn percent_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Some(v) = std::str::from_utf8(&bytes[i + 1..i + 3])
                .ok()
                .and_then(|h| u8::from_str_radix(h, 16).ok())
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn trim_slashes(path: &str) -> &str {
    path.trim_end_matches('/')
}

/// One operation's connection to the server.
struct Session {
    client: reqwest::Client,
    host: String,
    base: Url,
    base_path: String,
    segments: Vec<String>,
    folder: Url,
    auth: Option<String>,
}

impl Session {
    fn new(config: &Config) -> Result<Self, String> {
        if !config.proxy_error.is_empty() {
            return Err(config.proxy_error.clone());
        }
        let server = config.server.trim();
        if server.is_empty() {
            return Err(tr("Enter the WebDAV server URL in the WebDAV settings."));
        }
        let bad_url = || tr("The WebDAV server URL must start with http:// or https://.");
        let mut base = Url::parse(server).map_err(|_| bad_url())?;
        if !matches!(base.scheme(), "http" | "https") || base.host_str().is_none_or(str::is_empty) {
            return Err(bad_url());
        }
        let _ = base.set_username("");
        let _ = base.set_password(None);
        base.set_query(None);
        base.set_fragment(None);
        let mut base_path = base.path().to_owned();
        if !base_path.ends_with('/') {
            base_path.push('/');
        }
        let mut segments: Vec<String> = config
            .path
            .split('/')
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        if segments.is_empty() {
            segments.push(DEFAULT_FOLDER.to_owned());
        }
        let auth = (!config.user.is_empty() || !config.pass.is_empty()).then(|| {
            use base64::Engine as _;
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD
                    .encode(format!("{}:{}", config.user, config.pass))
            )
        });
        install_crypto();
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(format!("Throne/{APP_VERSION}"))
            .tls_danger_accept_invalid_certs(config.insecure);
        builder = match &config.proxy {
            Some(p) => builder.proxy(reqwest::Proxy::all(p).map_err(|e| e.to_string())?),
            None => builder.no_proxy(),
        };
        let client = builder.build().map_err(|e| e.to_string())?;
        let mut session = Self {
            client,
            host: base.host_str().unwrap_or_default().to_owned(),
            folder: base.clone(),
            base,
            base_path,
            segments,
            auth,
        };
        session.folder = session.collection(session.segments.len());
        Ok(session)
    }

    /// The folder made of the first `count` segments, with its trailing slash.
    fn collection(&self, count: usize) -> Url {
        let mut path = self.base_path.clone();
        for s in &self.segments[..count] {
            path += &percent_encode(s);
            path.push('/');
        }
        let mut url = self.base.clone();
        url.set_path(&path);
        url
    }

    fn file(&self, name: &str) -> Url {
        let mut url = self.folder.clone();
        url.set_path(&format!("{}{}", self.folder.path(), percent_encode(name)));
        url
    }

    /// One request, abandoned once nothing moved for its timeout.
    async fn send(&self, r: &mut Request<'_>) -> Response {
        let progress = Progress::new();
        let idle = r.timeout;
        let work = self.exchange(r, progress.clone());
        tokio::pin!(work);
        loop {
            let deadline = progress.idle_deadline(idle);
            tokio::select! {
                out = &mut work => return out,
                () = tokio::time::sleep_until(deadline.into()) => {
                    if Instant::now() >= progress.idle_deadline(idle) {
                        return Response::failed(tr("The server did not answer in time."));
                    }
                }
            }
        }
    }

    async fn exchange(&self, r: &mut Request<'_>, progress: Progress) -> Response {
        let mut builder = self.client.request(r.verb.clone(), r.url.clone());
        if r.with_auth
            && let Some(auth) = &self.auth
        {
            builder = builder.header(reqwest::header::AUTHORIZATION, auth);
        }
        for (name, value) in &r.headers {
            builder = builder.header(*name, value);
        }
        builder = match &r.body {
            Body::None => builder,
            Body::Text(t) => builder.body(t.clone()),
            Body::Upload(data) => builder
                .header(reqwest::header::CONTENT_LENGTH, data.len())
                .body(reqwest::Body::wrap_stream(Chunks {
                    data: data.clone(),
                    pos: 0,
                    progress: progress.clone(),
                })),
        };
        let reply = match builder.send().await {
            Ok(reply) => reply,
            Err(e) => return Response::failed(describe(&e, &self.host)),
        };
        progress.bump();
        let header = |name: &str| {
            reply
                .headers()
                .get(name)
                .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
                .unwrap_or_default()
        };
        let mut out = Response {
            status: reply.status().as_u16(),
            etag: header("etag"),
            location: header("location"),
            ..Response::default()
        };
        let mut reply = reply;
        let mut received = 0u64;
        let mut too_large = false;
        let mut write_failed = None;
        let mut read_error = None;
        loop {
            match reply.chunk().await {
                Ok(Some(chunk)) => {
                    progress.bump();
                    received += chunk.len() as u64;
                    if received > r.max_bytes {
                        too_large = true;
                        break;
                    }
                    match r.sink.as_deref_mut() {
                        Some(sink) if out.status == 200 => {
                            use std::io::Write;
                            if let Err(e) = sink.file.write_all(&chunk) {
                                write_failed = Some(e.to_string());
                                break;
                            }
                            sink.hash.update(&chunk);
                            out.sunk += chunk.len() as u64;
                        }
                        _ => out.body.extend_from_slice(&chunk),
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    read_error = Some(describe(&e, &self.host));
                    break;
                }
            }
        }
        if too_large {
            out.error = tr("The server sent more than %1 MB.").replacen(
                "%1",
                &(r.max_bytes / (1024 * 1024)).to_string(),
                1,
            );
        } else if let Some(e) = write_failed {
            out.error = tr("Could not write the downloaded backup: %1").replacen("%1", &e, 1);
        } else if let Some(e) = read_error
            && (200..300).contains(&out.status)
        {
            // A 2xx that still failed was cut off mid-transfer.
            out.error = e;
        }
        out
    }

    /// Follows redirects, never from https down to http; credentials go to the original origin only.
    async fn get(&self, r: &mut Request<'_>) -> Response {
        r.verb = Method::GET;
        let origin = r.url.clone();
        let mut hop = 0;
        loop {
            let response = self.send(r).await;
            let s = response.status;
            let redirect = response.error.is_empty() && matches!(s, 301 | 302 | 303 | 307 | 308);
            let location = response.location.trim();
            if !redirect || hop >= MAX_REDIRECTS || location.is_empty() {
                return response;
            }
            let Ok(next) = r.url.join(location) else {
                return response;
            };
            let from_https = r.url.scheme() == "https";
            let scheme = next.scheme();
            if next.host_str().is_none_or(str::is_empty)
                || (scheme != "https" && (scheme != "http" || from_https))
            {
                return response;
            }
            if !same_origin(&next, &origin) {
                r.with_auth = false;
            }
            r.url = next;
            hop += 1;
        }
    }
}

/// `WebDavFailure`.
fn failure(r: &Response) -> String {
    if !r.error.is_empty() {
        return r.error.clone();
    }
    let s = r.status;
    if (300..400).contains(&s) {
        let location: String = r
            .location
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .chars()
            .take(200)
            .collect();
        if location.is_empty() {
            return tr("The server answered with a redirect (HTTP %1); check the server URL.")
                .replacen("%1", &s.to_string(), 1);
        }
        return tr("The server redirected to %1; check the server URL.")
            .replacen("%1", &location, 1);
    }
    match s {
        401 => tr("Wrong username or password."),
        403 => tr("Permission denied."),
        404 => tr("Not found."),
        500..=599 => tr("Server error (HTTP %1).").replacen("%1", &s.to_string(), 1),
        _ => tr("HTTP %1").replacen("%1", &s.to_string(), 1),
    }
}

fn multi_status(status: u16) -> bool {
    status == 207 || status == 200
}

fn safe_file_name(name: &str) -> bool {
    !name.is_empty()
        && !name.contains('/')
        && !name.contains('\\')
        && name != "."
        && name != ".."
        && name.to_lowercase().ends_with(".thrbackup")
}

/// Newest first; unknown dates sort last.
fn newer(a: Option<DateTime<Utc>>, b: Option<DateTime<Utc>>) -> std::cmp::Ordering {
    use std::cmp::Ordering::{Equal, Greater, Less};
    match (a, b) {
        (Some(a), Some(b)) => b.cmp(&a),
        (Some(_), None) => Less,
        (None, Some(_)) => Greater,
        (None, None) => Equal,
    }
}

/// RFC 1123, as getlastmodified carries it.
fn http_date(text: &str) -> Option<DateTime<Utc>> {
    let t = text.trim();
    if t.is_empty() {
        return None;
    }
    if let Ok(d) = DateTime::parse_from_rfc2822(t) {
        return Some(d.with_timezone(&Utc));
    }
    chrono::NaiveDateTime::parse_from_str(t, "%a, %d %b %Y %H:%M:%S GMT")
        .ok()
        .map(|n| n.and_utc())
}

/// `QDateTime::fromString(Qt::ISODate)` in UTC; a time without a zone is local time.
fn iso_date(value: Option<&Value>) -> Option<DateTime<Utc>> {
    let t = value?.as_str()?.trim();
    if let Ok(d) = DateTime::parse_from_rfc3339(t) {
        return Some(d.with_timezone(&Utc));
    }
    for format in ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%dT%H:%M"] {
        if let Ok(n) = chrono::NaiveDateTime::parse_from_str(t, format) {
            use chrono::TimeZone;
            return chrono::Local
                .from_local_datetime(&n)
                .earliest()
                .map(|d| d.with_timezone(&Utc));
        }
    }
    None
}

fn iso_string(d: DateTime<Utc>) -> String {
    d.format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

/// The UTC `yyyyMMdd_HHmmss` stamp Throne puts in its file names.
fn name_stamp(name: &str) -> Option<DateTime<Utc>> {
    let b = name.as_bytes();
    (0..b.len().saturating_sub(14)).find_map(|i| {
        let w = &b[i..i + 15];
        let digits = |r: std::ops::Range<usize>| w[r].iter().all(u8::is_ascii_digit);
        if !(digits(0..8) && w[8] == b'_' && digits(9..15)) {
            return None;
        }
        let s = std::str::from_utf8(w).ok()?;
        chrono::NaiveDateTime::parse_from_str(s, "%Y%m%d_%H%M%S")
            .ok()
            .map(|n| n.and_utc())
    })
}

fn new_file_name(utc: DateTime<Utc>) -> String {
    let version: String = APP_VERSION
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let random = &crate::backup::uuid_v4()[..4];
    format!(
        "throne_backup_{version}_{}_{random}.thrbackup",
        utc.format("%Y%m%d_%H%M%S")
    )
}

#[derive(Debug, Clone, PartialEq)]
struct ListedFile {
    name: String,
    size: i64,
    modified: Option<DateTime<Utc>>,
}

/// The folder's `.thrbackup` children; `None` when the body is not a readable multistatus.
fn parse_listing(xml: &[u8], folder: &Url) -> Option<Vec<ListedFile>> {
    const DAV: &str = "DAV:";
    let text = std::str::from_utf8(xml).ok()?;
    let doc = roxmltree::Document::parse(text).ok()?;
    let is = |n: &roxmltree::Node, name: &str| {
        n.is_element() && n.tag_name().namespace() == Some(DAV) && n.tag_name().name() == name
    };
    if !doc.descendants().any(|n| is(&n, "multistatus")) {
        return None;
    }
    let folder_path = percent_decode(trim_slashes(folder.path()));
    let mut seen = HashSet::new();
    let mut files = Vec::new();
    for response in doc.descendants().filter(|n| is(n, "response")) {
        let mut collection = false;
        let (mut href, mut length, mut modified) = (String::new(), String::new(), String::new());
        for n in response.descendants().skip(1) {
            if is(&n, "collection") {
                collection = true;
                continue;
            }
            let target = if is(&n, "href") {
                &mut href
            } else if is(&n, "getcontentlength") {
                &mut length
            } else if is(&n, "getlastmodified") {
                &mut modified
            } else {
                continue;
            };
            // `readElementText(SkipChildElements)`.
            let own: String = n
                .children()
                .filter(roxmltree::Node::is_text)
                .filter_map(|t| t.text())
                .collect();
            if target.is_empty() {
                *target = own.trim().to_owned();
            }
        }
        if href.is_empty() || collection {
            continue;
        }
        let Ok(resolved) = folder.join(&href) else {
            continue;
        };
        let encoded = resolved.path();
        if percent_decode(trim_slashes(encoded)) == folder_path || encoded.ends_with('/') {
            continue;
        }
        let name = percent_decode(&encoded[encoded.rfind('/').map_or(0, |i| i + 1)..]);
        if !safe_file_name(&name) || !seen.insert(name.clone()) {
            continue;
        }
        files.push(ListedFile {
            name,
            size: length.parse::<i64>().ok().filter(|s| *s >= 0).unwrap_or(-1),
            modified: http_date(&modified),
        });
    }
    Some(files)
}

fn propfind(url: Url, depth: &str) -> Request<'static> {
    let mut r = Request::new(Method::from_bytes(b"PROPFIND").expect("method"), url);
    r.headers = vec![
        ("Depth", depth.to_owned()),
        ("Content-Type", "application/xml; charset=utf-8".to_owned()),
    ];
    r.body = Body::Text(PROPFIND_BODY.to_owned());
    r.max_bytes = LISTING_MAX_BYTES;
    r
}

/// The folder's files; `Ok(None)` when the folder does not exist yet.
async fn list_folder(session: &Session) -> Result<Option<Vec<ListedFile>>, String> {
    let response = session
        .send(&mut propfind(session.folder.clone(), "1"))
        .await;
    if !response.error.is_empty() {
        return Err(response.error);
    }
    if response.status == 404 {
        return Ok(None);
    }
    if !multi_status(response.status) {
        return Err(failure(&response));
    }
    parse_listing(&response.body, &session.folder)
        .map(Some)
        .ok_or_else(|| tr("The server's folder listing could not be read."))
}

async fn ensure_folder(session: &Session) -> Result<(), String> {
    let probe = session
        .send(&mut propfind(session.folder.clone(), "0"))
        .await;
    if !probe.error.is_empty() {
        return Err(probe.error);
    }
    if multi_status(probe.status) {
        return Ok(());
    }
    if probe.status != 404 {
        return Err(failure(&probe));
    }
    for count in 1..=session.segments.len() {
        let url = session.collection(count);
        let made = session
            .send(&mut Request::new(
                Method::from_bytes(b"MKCOL").expect("method"),
                url.clone(),
            ))
            .await;
        if !made.error.is_empty() {
            return Err(made.error);
        }
        if (200..300).contains(&made.status) || made.status == 405 {
            continue;
        }
        // Some servers refuse MKCOL on a folder that is already there with something other than 405.
        let exists = session.send(&mut propfind(url, "0")).await;
        if exists.error.is_empty() && multi_status(exists.status) {
            continue;
        }
        return Err(
            tr("Could not create the folder on the server: %1").replacen("%1", &failure(&made), 1),
        );
    }
    Ok(())
}

#[derive(Default)]
struct Index {
    root: Map<String, Value>,
    existed: bool,
    /// Strong ETag only.
    etag: String,
}

/// A missing index reads as empty with `existed` false, a malformed one as empty.
async fn fetch_index(session: &Session) -> Result<Index, String> {
    let mut request = Request::new(Method::GET, session.file(INDEX_NAME));
    request.max_bytes = INDEX_MAX_BYTES;
    let response = session.get(&mut request).await;
    if !response.error.is_empty() {
        return Err(response.error);
    }
    let mut index = Index::default();
    if response.status == 404 {
        return Ok(index);
    }
    if response.status != 200 {
        return Err(failure(&response));
    }
    index.existed = true;
    if !response.etag.is_empty() && !response.etag.starts_with("W/") {
        index.etag = response.etag;
    }
    if let Ok(Value::Object(root)) = serde_json::from_slice(&response.body) {
        index.root = root;
    }
    Ok(index)
}

/// `QJsonValue::toString`: a string, otherwise empty.
fn json_str(object: &Map<String, Value>, key: &str) -> String {
    object
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

fn entry_from_json(object: &Map<String, Value>) -> Option<Entry> {
    let file = json_str(object, "file");
    if !safe_file_name(&file) {
        return None;
    }
    let size = match object.get("size") {
        Some(Value::Number(n)) => n
            .as_i64()
            .or_else(|| {
                n.as_f64()
                    .filter(|f| f.fract() == 0.0 && f.abs() < 9.0e18)
                    .map(|f| f as i64)
            })
            .filter(|s| *s >= 0)
            .unwrap_or(-1),
        _ => -1,
    };
    let hash = json_str(object, "sha256").to_lowercase();
    let valid_hash = hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit());
    Some(Entry {
        file,
        created_at: iso_date(object.get("created_at")),
        size,
        sha256: if valid_hash { hash } else { String::new() },
        device_id: json_str(object, "device_id"),
        device_name: json_str(object, "device_name"),
        platform: json_str(object, "platform"),
        app_version: json_str(object, "app_version"),
        parts: object
            .get("parts")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default(),
        indexed: true,
    })
}

/// `QJsonValue::toInt(default)`.
fn json_int(value: Option<&Value>, default: i64) -> i64 {
    value
        .and_then(Value::as_f64)
        .filter(|f| f.fract() == 0.0 && f.abs() <= f64::from(i32::MAX))
        .map_or(default, |f| f as i64)
}

/// An index record with its `created_at`.
type Dated = (Option<DateTime<Utc>>, Map<String, Value>);

/// Records `added` for `file`, or drops `file` from the index when `added` is `None`. Returns why the index
/// could not be updated (empty on success) and lines for the log.
async fn update_index(
    session: &Session,
    file: &str,
    added: Option<&Map<String, Value>>,
    log: &mut Vec<String>,
) -> String {
    let url = session.file(INDEX_NAME);
    for round in 1..=INDEX_ROUNDS {
        // After three conflicts, one unconditional write for servers that mishandle conditional requests.
        let conditional = round < INDEX_ROUNDS;
        let index = match fetch_index(session).await {
            Ok(i) => i,
            Err(e) => return e,
        };
        let format = json_int(index.root.get("format"), INDEX_FORMAT);
        if format > INDEX_FORMAT {
            log.push(format!(
                "[Backup] The WebDAV backup list uses format {format}, newer than this Throne writes; left it unchanged."
            ));
            return String::new();
        }
        let present: HashSet<String> = match list_folder(session).await {
            Ok(files) => files
                .unwrap_or_default()
                .into_iter()
                .map(|f| f.name)
                .collect(),
            Err(e) => return e,
        };
        let mut kept: Vec<Dated> = Vec::new();
        if let Some(added) = added {
            kept.push((iso_date(added.get("created_at")), added.clone()));
        }
        let mut seen = HashSet::from([file.to_owned()]);
        for value in index
            .root
            .get("backups")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let Some(object) = value.as_object() else {
                continue;
            };
            let name = json_str(object, "file");
            if seen.contains(&name) || !present.contains(&name) {
                continue;
            }
            seen.insert(name);
            kept.push((iso_date(object.get("created_at")), object.clone()));
        }
        kept.sort_by(|a, b| newer(a.0, b.0));
        kept.truncate(INDEX_MAX_ENTRIES);
        let mut root = index.root.clone();
        root.insert("format".into(), json!(INDEX_FORMAT));
        root.insert(
            "backups".into(),
            Value::Array(kept.into_iter().map(|(_, o)| Value::Object(o)).collect()),
        );

        let mut request = Request::new(Method::PUT, url.clone());
        request.headers = vec![("Content-Type", "application/json".to_owned())];
        if conditional && !index.etag.is_empty() {
            request.headers.push(("If-Match", index.etag.clone()));
        } else if conditional && !index.existed {
            request.headers.push(("If-None-Match", "*".to_owned()));
        }
        request.body = Body::Text(Value::Object(root).to_string());
        let response = session.send(&mut request).await;
        if !response.error.is_empty() {
            return response.error;
        }
        if response.status == 412 && conditional {
            continue;
        }
        if !(200..300).contains(&response.status) {
            return failure(&response);
        }
        return String::new();
    }
    tr("The backup list kept changing while it was being updated.")
}

// ---- Operations ------------------------------------------------------------------------------------------

/// `Test`: reaches the server and creates the folder when it is missing.
pub async fn test(config: &Config) -> Result<(), String> {
    let session = Session::new(config)?;
    ensure_folder(&session).await
}

/// `Upload`: the archive at `local_path` under a new name, then recorded in the index.
pub async fn upload(
    config: &Config,
    local_path: &Path,
    parts: &[String],
) -> Result<Uploaded, String> {
    let session = Session::new(config)?;
    ensure_folder(&session).await?;
    let data = std::fs::read(local_path)
        .map_err(|e| tr("Could not read the backup file: %1").replacen("%1", &io_text(&e), 1))?;
    let sha256 = hex(&Sha256::digest(&data));
    let size = data.len();

    let now = DateTime::from_timestamp(Utc::now().timestamp(), 0).unwrap_or_default();
    let name = new_file_name(now);
    let mut request = Request::new(Method::PUT, session.file(&name));
    request.headers = vec![("Content-Type", "application/octet-stream".to_owned())];
    request.body = Body::Upload(Arc::new(data));
    request.timeout = TRANSFER_TIMEOUT;
    let response = session.send(&mut request).await;
    if !response.error.is_empty() {
        return Err(response.error);
    }
    if !(200..300).contains(&response.status) {
        return Err(failure(&response));
    }

    let entry = json!({
        "file": name,
        "created_at": iso_string(now),
        "size": size,
        "sha256": sha256,
        "device_id": config.device_id,
        "device_name": config.device_name,
        "platform": crate::backup::kernel_type(),
        "app_version": APP_VERSION,
        "parts": parts,
    });
    let mut log = Vec::new();
    let index_warning = update_index(&session, &name, entry.as_object(), &mut log).await;
    Ok(Uploaded {
        file_name: name,
        index_warning,
        log,
    })
}

/// `List`: the folder's backups, newest first.
pub async fn list(config: &Config) -> Result<Listed, String> {
    let session = Session::new(config)?;
    let files = list_folder(&session).await?.unwrap_or_default();
    if files.is_empty() {
        return Ok(Listed::default());
    }
    let (index, index_warning) = match fetch_index(&session).await {
        Ok(i) => (i, String::new()),
        Err(e) => (Index::default(), e),
    };
    let mut indexed: HashMap<String, Entry> = HashMap::new();
    for value in index
        .root
        .get("backups")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(entry) = value.as_object().and_then(entry_from_json) {
            indexed.entry(entry.file.clone()).or_insert(entry);
        }
    }
    let mut entries: Vec<Entry> = files
        .into_iter()
        .map(|file| {
            let mut entry = match indexed.get(&file.name) {
                Some(e) => {
                    let mut e = e.clone();
                    if e.size < 0 {
                        e.size = file.size;
                    }
                    e
                }
                None => Entry {
                    file: file.name.clone(),
                    device_name: tr("Unknown device"),
                    size: file.size,
                    ..Entry::default()
                },
            };
            if entry.created_at.is_none() {
                entry.created_at = file.modified.or_else(|| name_stamp(&file.name));
            }
            entry
        })
        .collect();
    entries.sort_by(|a, b| newer(a.created_at, b.created_at));
    Ok(Listed {
        entries,
        index_warning,
    })
}

/// `Download`: the backup written to `local_path` and checked against the index's size and SHA-256;
/// `local_path` is removed on failure.
pub async fn download(config: &Config, entry: &Entry, local_path: &Path) -> Result<(), String> {
    if !safe_file_name(&entry.file) {
        return Err(tr("The backup's file name is not safe to use."));
    }
    let session = Session::new(config)?;
    let file = std::fs::File::create(local_path)
        .map_err(|e| tr("Could not create a temporary file: %1").replacen("%1", &io_text(&e), 1))?;
    let mut sink = Sink {
        file,
        hash: Sha256::new(),
    };
    let mut request = Request::new(Method::GET, session.file(&entry.file));
    request.max_bytes = ARCHIVE_MAX_BYTES;
    request.timeout = TRANSFER_TIMEOUT;
    request.sink = Some(&mut sink);
    let response = session.get(&mut request).await;
    drop(request);
    let flushed = sink.file.sync_all();

    let error = if !response.error.is_empty() {
        Some(response.error.clone())
    } else if response.status != 200 {
        Some(failure(&response))
    } else if let Err(e) = flushed {
        Some(tr("Could not write the downloaded backup: %1").replacen("%1", &io_text(&e), 1))
    } else if entry.indexed
        && ((entry.size >= 0 && response.sunk != entry.size as u64)
            || (!entry.sha256.is_empty() && hex(&sink.hash.finalize()) != entry.sha256))
    {
        Some(tr(
            "The downloaded backup does not match the backup list; it may have been replaced or damaged.",
        ))
    } else {
        None
    };
    match error {
        Some(e) => {
            let _ = std::fs::remove_file(local_path);
            Err(e)
        }
        None => Ok(()),
    }
}

/// `Delete`: the backup, then its index record.
pub async fn delete(config: &Config, entry: &Entry) -> Result<Deleted, String> {
    if !safe_file_name(&entry.file) {
        return Err(tr("The backup's file name is not safe to use."));
    }
    let session = Session::new(config)?;
    let response = session
        .send(&mut Request::new(Method::DELETE, session.file(&entry.file)))
        .await;
    if !response.error.is_empty() {
        return Err(response.error);
    }
    if response.status != 404 && !(200..300).contains(&response.status) {
        return Err(failure(&response));
    }
    let mut log = Vec::new();
    let index_warning = update_index(&session, &entry.file, None, &mut log).await;
    Ok(Deleted { index_warning, log })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `QFile::errorString`, without Rust's "(os error N)".
fn io_text(e: &std::io::Error) -> String {
    let s = e.to_string();
    match s.find(" (os error") {
        Some(at) => s[..at].to_owned(),
        None => s,
    }
}
