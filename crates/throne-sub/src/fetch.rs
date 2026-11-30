//! `GroupUpdater::fetch` over `NetworkRequestHelper::HttpGet` (`src/global/HTTPRequestHelper.cpp`).

use std::io::Read;
use std::sync::Once;
use std::time::Duration;

use throne_model::subscription::{RequestIdentity, SubUserInfo, sub_info_from_response};

/// `kMaxSubscriptionBytes`.
const MAX_BYTES: u64 = 64 * 1024 * 1024;

/// `HttpGet`'s `setTransferTimeout(10000)`: no data for this long aborts the request, however long it runs.
const HTTP_GET_IDLE: Duration = Duration::from_secs(10);
/// `QNetworkReply::errorString` of a reply its transfer timeout aborted.
const CANCELED: &str = "Operation canceled";
/// `kDownloadAssetIdleTimeoutMs`.
const DOWNLOAD_ASSET_IDLE: Duration = Duration::from_secs(30);

/// Where a download goes when it must use the running profile (`MixedInboundProxy`).
#[derive(Debug, Clone)]
pub struct MixedProxy {
    pub host: String,
    pub port: u16,
    pub auth: Option<(String, String)>,
}

/// What decides whether a request goes through the running profile (`RequestUsesMixedInbound`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RequestState {
    /// A profile is running.
    pub running: bool,
    /// `spmode_system_proxy`.
    pub system_proxy: bool,
    /// `spmode_vpn`.
    pub tun: bool,
    /// `KillSwitch::BlocksAppTraffic`: a guard is armed or arming, so a direct request would be dropped.
    pub guarded: bool,
}

/// `RequestUsesMixedInbound` with `MixedInboundProxy`: `Ok(Some)` through the running profile's mixed inbound,
/// `Ok(None)` direct (Tun mode carries it when the mixed inbound is off), `Err` when the request cannot be made.
/// `use_proxy` asks for the proxy whatever `net_use_proxy` says.
pub fn request_route(
    settings: &throne_model::Settings,
    use_proxy: bool,
    state: RequestState,
) -> Result<Option<MixedProxy>, String> {
    if !settings.net_use_proxy && !state.system_proxy && !use_proxy && !state.guarded {
        return Ok(None);
    }
    if !state.running {
        return Err(if state.guarded {
            "The kill switch blocks this request while no profile is running.".into()
        } else {
            "Request with proxy but no profile started.".into()
        });
    }
    if settings.disable_mixed_inbound {
        if state.tun {
            return Ok(None);
        }
        return Err(
            "Request with proxy but the mixed inbound is disabled and Tun mode is off.".into(),
        );
    }
    // `InboundConnectHost`: a wildcard listens on loopback too.
    let address = settings.inbound_address.trim();
    let host = match address.parse::<std::net::IpAddr>() {
        Ok(ip) if !ip.is_unspecified() => ip.to_string(),
        _ => "127.0.0.1".to_owned(),
    };
    Ok(Some(MixedProxy {
        host,
        port: settings.inbound_socks_port as u16,
        auth: settings
            .inbound_auth
            .then(|| (settings.inbound_user.clone(), settings.inbound_pass.clone())),
    }))
}

fn with_proxy(
    builder: reqwest::blocking::ClientBuilder,
    proxy: Option<&MixedProxy>,
) -> Result<reqwest::blocking::ClientBuilder, String> {
    Ok(match proxy {
        Some(p) => {
            let host = if p.host.contains(':') {
                format!("[{}]", p.host)
            } else {
                p.host.clone()
            };
            let mut proxy = reqwest::Proxy::all(format!("http://{host}:{}", p.port))
                .map_err(|e| e.to_string())?;
            if let Some((user, pass)) = &p.auth {
                proxy = proxy.basic_auth(user, pass);
            }
            builder.proxy(proxy)
        }
        None => builder.no_proxy(),
    })
}

/// How the download is sent besides the request identity.
#[derive(Debug, Clone, Default)]
pub struct FetchOptions {
    /// `net_insecure`: accept any certificate.
    pub insecure: bool,
    /// Through the running profile's mixed inbound.
    pub proxy: Option<MixedProxy>,
}

/// A downloaded subscription.
#[derive(Debug, Clone)]
pub struct Fetched {
    pub status: u16,
    pub body: Vec<u8>,
    pub info: SubUserInfo,
    /// The `routing` header (a Happ routing link), trimmed.
    pub routing: String,
}

fn install_crypto() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// The host a URL names, as `QUrl::host` gives it (for log lines and error texts without the token).
pub fn url_host(url: &str) -> String {
    reqwest::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .unwrap_or_default()
}

/// A failed download: the reason (without the URL) and whatever body the server sent with it.
#[derive(Debug, Clone, Default)]
pub struct FetchError {
    pub reason: String,
    pub body: Vec<u8>,
}

impl std::fmt::Display for FetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.reason)
    }
}

impl From<String> for FetchError {
    fn from(reason: String) -> Self {
        Self {
            reason,
            body: Vec::new(),
        }
    }
}

/// `withoutUrls`: `url` and every other URL in `text` replaced by its host (`…` for one without a host).
pub fn without_urls(text: &str, url: &str) -> String {
    let host_of = |u: &str| {
        let host = url_host(u);
        if host.is_empty() {
            "\u{2026}".to_owned()
        } else {
            host
        }
    };
    let mut redacted = text.to_owned();
    if !url.is_empty() {
        let host = host_of(url);
        redacted = redacted.replace(url, &host);
        if let Ok(parsed) = reqwest::Url::parse(url) {
            redacted = redacted.replace(parsed.as_str(), &host);
        }
    }
    // `[A-Za-z][A-Za-z0-9+.\-]*://[^\s"'<>]+`.
    let bytes = redacted.as_bytes();
    let mut out = String::with_capacity(redacted.len());
    let mut last = 0;
    let mut i = 0;
    while let Some(found) = redacted[i..].find("://") {
        let sep = i + found;
        let mut start = sep;
        while start > last
            && (bytes[start - 1].is_ascii_alphanumeric() || b"+.-".contains(&bytes[start - 1]))
        {
            start -= 1;
        }
        // The scheme starts with a letter: skip leading digits and signs.
        while start < sep && !bytes[start].is_ascii_alphabetic() {
            start += 1;
        }
        let mut end = sep + 3;
        while end < bytes.len()
            && !bytes[end].is_ascii_whitespace()
            && !b"\"'<>".contains(&bytes[end])
        {
            end += 1;
        }
        if start == sep || end == sep + 3 {
            i = sep + 3;
            continue;
        }
        out.push_str(&redacted[last..start]);
        out.push_str(&host_of(&redacted[start..end]));
        last = end;
        i = end;
    }
    out.push_str(&redacted[last..]);
    out
}

/// Whether a read failed because no data arrived in time.
fn timed_out(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::TimedOut
        || e.get_ref()
            .and_then(|inner| inner.downcast_ref::<reqwest::Error>())
            .is_some_and(reqwest::Error::is_timeout)
}

/// `GroupUpdater::fetch`: [`fetch`] with its log lines, which `log` gets: the request, its failure with the body
/// the server sent (URLs removed), or its end and the server's update interval. `name` is the group's (the
/// URL's host for an import); `route` is [`request_route`]'s answer, whose refusal fails the request.
pub fn fetch_logged(
    url: &str,
    name: &str,
    identity: &RequestIdentity,
    insecure: bool,
    route: Result<Option<MixedProxy>, String>,
    log: &dyn Fn(String),
) -> Result<Fetched, String> {
    log(format!(">>>>>>>> Requesting subscription: {name}"));
    let fetched = route
        .map_err(FetchError::from)
        .and_then(|proxy| fetch(url, identity, &FetchOptions { insecure, proxy }));
    match fetched {
        Ok(fetched) => {
            log(format!("<<<<<<<< Subscription request fininshed: {name}"));
            if fetched.info.server_interval > 0 {
                log(format!(
                    "Subscription server update interval: {} hour(s)",
                    fetched.info.server_interval
                ));
            }
            Ok(fetched)
        }
        Err(e) => {
            let reason = without_urls(&e.reason, url);
            let body = without_urls(&String::from_utf8_lossy(&e.body), url);
            log(format!(
                "<<<<<<<< Requesting subscription {name} error: {reason}\n{body}"
            ));
            Err(reason)
        }
    }
}

/// Downloads `url` the way 1.4.5 does; the error text never contains the URL.
pub fn fetch(
    url: &str,
    identity: &RequestIdentity,
    options: &FetchOptions,
) -> Result<Fetched, FetchError> {
    install_crypto();
    let host = url_host(url);
    let mut builder = reqwest::blocking::Client::builder()
        .user_agent(identity.user_agent.clone())
        .connect_timeout(HTTP_GET_IDLE)
        // The blocking client applies this to the request and to each read of the body apart, so it is an idle
        // timeout like Qt's transfer timeout, not a cap on the whole download.
        .timeout(HTTP_GET_IDLE)
        // NoLessSafeRedirectPolicy: follow redirects, but never from https down to http.
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            let downgrade = attempt
                .previous()
                .last()
                .is_some_and(|p| p.scheme() == "https")
                && attempt.url().scheme() == "http";
            if downgrade || attempt.previous().len() >= 50 {
                attempt.stop()
            } else {
                attempt.follow()
            }
        }))
        .tls_danger_accept_invalid_certs(options.insecure);
    match identity.tls_version {
        1 => {
            builder = builder
                .tls_version_min(reqwest::tls::Version::TLS_1_2)
                .tls_version_max(reqwest::tls::Version::TLS_1_2);
        }
        2 => {
            builder = builder.tls_version_min(reqwest::tls::Version::TLS_1_3);
        }
        _ => {}
    }
    if identity.http_version == 1 {
        builder = builder.http1_only();
    }
    builder = with_proxy(builder, options.proxy.as_ref())?;
    let client = builder.build().map_err(|e| e.to_string())?;
    let mut request = client.get(url);
    for (name, value) in identity.headers() {
        request = request.header(name, value);
    }
    let redact = |e: &dyn std::fmt::Display| e.to_string().replace(url, &host);
    // Qt's transfer timeout aborts the reply, which then reads "Operation canceled".
    let response = request.send().map_err(|e| {
        if e.is_timeout() {
            CANCELED.to_owned()
        } else {
            redact(&e)
        }
    })?;
    let status = response.status();
    let headers: Vec<(String, String)> = response
        .headers()
        .iter()
        .map(|(k, v)| {
            (
                k.as_str().to_owned(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            )
        })
        .collect();
    let mut body = Vec::new();
    response
        .take(MAX_BYTES + 1)
        .read_to_end(&mut body)
        .map_err(|e| {
            if timed_out(&e) {
                CANCELED.to_owned()
            } else {
                redact(&e)
            }
        })?;
    if body.len() as u64 > MAX_BYTES {
        return Err(format!("Response larger than {} MB", MAX_BYTES / (1024 * 1024)).into());
    }
    if status.is_client_error() || status.is_server_error() {
        return Err(FetchError {
            reason: format!(
                "Error transferring {host} - server replied: {}",
                status.canonical_reason().unwrap_or("error")
            ),
            body,
        });
    }
    let routing = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("routing"))
        .map(|(_, v)| v.trim().to_owned())
        .unwrap_or_default();
    Ok(Fetched {
        status: status.as_u16(),
        info: sub_info_from_response(&headers, &body),
        body,
        routing,
    })
}

/// Status, headers and body of `http_get`.
pub type HttpResponse = (u16, Vec<(String, String)>, Vec<u8>);

/// A plain GET (`NetworkRequestHelper::HttpGet` with `HttpGetOptions`), direct: status, headers and at most
/// `max_bytes` of body; a 304 is an answer, not an error.
pub fn http_get(
    url: &str,
    headers: &[(&str, String)],
    max_bytes: u64,
    user_agent: &str,
    insecure: bool,
) -> Result<HttpResponse, String> {
    http_get_via(url, headers, max_bytes, user_agent, insecure, Ok(None))
}

/// `http_get` the way `request_route` sent it: through `route`'s proxy, or failing with its error.
pub fn http_get_via(
    url: &str,
    headers: &[(&str, String)],
    max_bytes: u64,
    user_agent: &str,
    insecure: bool,
    route: Result<Option<MixedProxy>, String>,
) -> Result<HttpResponse, String> {
    get(
        url,
        headers,
        max_bytes,
        user_agent,
        insecure,
        route,
        (HTTP_GET_IDLE, false),
        &mut |_, _| {},
    )
}

/// `DownloadAsset`'s GET: `http_get_via` with a 30 s idle timeout ("Download stalled"), telling `progress` the
/// bytes received so far and the total the server announced (`QNetworkReply::downloadProgress`), after each read.
pub fn http_get_progress(
    url: &str,
    headers: &[(&str, String)],
    max_bytes: u64,
    user_agent: &str,
    insecure: bool,
    route: Result<Option<MixedProxy>, String>,
    progress: &mut dyn FnMut(u64, Option<u64>),
) -> Result<HttpResponse, String> {
    get(
        url,
        headers,
        max_bytes,
        user_agent,
        insecure,
        route,
        (DOWNLOAD_ASSET_IDLE, true),
        progress,
    )
}

/// `DownloadAsset`'s answer to its idle timeout firing.
fn stalled(idle: Duration) -> String {
    format!(
        "Download stalled: no data arrived for {} seconds.",
        idle.as_secs()
    )
}

/// A GET that fails once no data arrives for `idle` (Qt's transfer timeout); for an asset download (`asset`),
/// that failure reads "Download stalled".
#[allow(clippy::too_many_arguments)]
fn get(
    url: &str,
    headers: &[(&str, String)],
    max_bytes: u64,
    user_agent: &str,
    insecure: bool,
    route: Result<Option<MixedProxy>, String>,
    (idle, asset): (Duration, bool),
    progress: &mut dyn FnMut(u64, Option<u64>),
) -> Result<HttpResponse, String> {
    install_crypto();
    let host = url_host(url);
    let proxy = route?;
    let builder = reqwest::blocking::Client::builder()
        .user_agent(user_agent.to_owned())
        .connect_timeout(idle)
        // Per request and per read of the body (see `fetch`): an idle timeout.
        .timeout(idle)
        .tls_danger_accept_invalid_certs(insecure);
    let client = with_proxy(builder, proxy.as_ref())?
        .build()
        .map_err(|e| e.to_string())?;
    let mut request = client.get(url);
    for (name, value) in headers {
        request = request.header(*name, value);
    }
    let redact = |e: &dyn std::fmt::Display| e.to_string().replace(url, &host);
    let response = request.send().map_err(|e| {
        if asset && e.is_timeout() {
            stalled(idle)
        } else {
            redact(&e)
        }
    })?;
    let status = response.status().as_u16();
    let response_headers: Vec<(String, String)> = response
        .headers()
        .iter()
        .map(|(k, v)| {
            (
                k.as_str().to_owned(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            )
        })
        .collect();
    let total = response.content_length();
    let mut body = Vec::new();
    let mut reader = response.take(max_bytes + 1);
    let mut chunk = vec![0u8; 64 * 1024];
    progress(0, total);
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                body.extend_from_slice(&chunk[..n]);
                progress(body.len() as u64, total);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) if asset && timed_out(&e) => return Err(stalled(idle)),
            Err(e) => return Err(redact(&e)),
        }
    }
    if body.len() as u64 > max_bytes {
        return Err(format!("Response larger than {max_bytes} bytes"));
    }
    if status >= 400 {
        return Err(format!(
            "Error transferring {host} - server replied: {status}"
        ));
    }
    Ok((status, response_headers, body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_become_hosts() {
        let url = "https://panel.example.com/sub/SECRET?x=1";
        assert_eq!(
            without_urls(
                &format!("Error transferring {url} - server replied: Not Found"),
                url
            ),
            "Error transferring panel.example.com - server replied: Not Found"
        );
        assert_eq!(
            without_urls(
                "see <a href=\"http://other.example.org/token/abc\">here</a> or 1ftp://h.net/x y",
                url
            ),
            "see <a href=\"other.example.org\">here</a> or 1h.net y"
        );
        assert_eq!(without_urls("bad mailto://", url), "bad mailto://");
        assert_eq!(without_urls("odd x://", url), "odd x://");
        assert_eq!(without_urls("file:///etc/passwd", url), "\u{2026}");
        assert_eq!(without_urls("ünï http://h.io/ä ok", url), "ünï h.io ok");
    }

    /// A server that sends its headers and a few bytes, then nothing.
    fn stalling_server() -> String {
        use std::io::Write;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut held = Vec::new();
            for mut stream in listener.incoming().flatten() {
                let mut buf = [0u8; 4096];
                let _ = std::io::Read::read(&mut stream, &mut buf);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\nConnection: close\r\n\r\nabc",
                );
                let _ = stream.flush();
                held.push(stream);
            }
        });
        format!("http://{addr}/asset")
    }

    #[test]
    fn idle_timeouts_end_stalled_transfers() {
        let url = stalling_server();
        let started = std::time::Instant::now();
        let asset = get(
            &url,
            &[],
            1 << 20,
            "t",
            false,
            Ok(None),
            (Duration::from_secs(1), true),
            &mut |_, _| {},
        );
        assert_eq!(
            asset.err().as_deref(),
            Some("Download stalled: no data arrived for 1 seconds.")
        );
        let plain = get(
            &url,
            &[],
            1 << 20,
            "t",
            false,
            Ok(None),
            (Duration::from_secs(1), false),
            &mut |_, _| {},
        );
        assert!(plain.is_err());
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn a_failed_route_is_logged_like_a_failed_request() {
        let lines = std::cell::RefCell::new(Vec::new());
        let identity = RequestIdentity::default();
        let got = fetch_logged(
            "https://h.example/s",
            "G",
            &identity,
            false,
            Err("Request with proxy but no profile started.".into()),
            &|l| lines.borrow_mut().push(l),
        );
        assert_eq!(
            got.err().as_deref(),
            Some("Request with proxy but no profile started.")
        );
        assert_eq!(
            lines.into_inner(),
            [
                ">>>>>>>> Requesting subscription: G",
                "<<<<<<<< Requesting subscription G error: Request with proxy but no profile started.\n"
            ]
        );
    }
}
