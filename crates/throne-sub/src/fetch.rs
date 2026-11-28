//! `GroupUpdater::fetch` over `NetworkRequestHelper::HttpGet` (`src/global/HTTPRequestHelper.cpp`).

use std::io::Read;
use std::sync::Once;
use std::time::Duration;

use throne_model::subscription::{RequestIdentity, SubUserInfo, sub_info_from_response};

/// `kMaxSubscriptionBytes`.
const MAX_BYTES: u64 = 64 * 1024 * 1024;

/// Where a download goes when it must use the running profile (`MixedInboundProxy`).
#[derive(Debug, Clone)]
pub struct MixedProxy {
    pub host: String,
    pub port: u16,
    pub auth: Option<(String, String)>,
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

/// Downloads `url` the way 1.4.5 does; the error text never contains the URL.
pub fn fetch(
    url: &str,
    identity: &RequestIdentity,
    options: &FetchOptions,
) -> Result<Fetched, String> {
    install_crypto();
    let host = url_host(url);
    let mut builder = reqwest::blocking::Client::builder()
        .user_agent(identity.user_agent.clone())
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(120))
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
    builder = match &options.proxy {
        Some(p) => {
            let mut proxy = reqwest::Proxy::all(format!("http://{}:{}", p.host, p.port))
                .map_err(|e| e.to_string())?;
            if let Some((user, pass)) = &p.auth {
                proxy = proxy.basic_auth(user, pass);
            }
            builder.proxy(proxy)
        }
        None => builder.no_proxy(),
    };
    let client = builder.build().map_err(|e| e.to_string())?;
    let mut request = client.get(url);
    for (name, value) in identity.headers() {
        request = request.header(name, value);
    }
    let redact = |e: &dyn std::fmt::Display| e.to_string().replace(url, &host);
    let response = request.send().map_err(|e| redact(&e))?;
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
        .map_err(|e| redact(&e))?;
    if body.len() as u64 > MAX_BYTES {
        return Err(format!(
            "Response larger than {} MB",
            MAX_BYTES / (1024 * 1024)
        ));
    }
    if status.is_client_error() || status.is_server_error() {
        return Err(format!(
            "Error transferring {host} - server replied: {}",
            status.canonical_reason().unwrap_or("error")
        ));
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

/// A plain GET (`NetworkRequestHelper::HttpGet` with `HttpGetOptions`): status, headers and at most
/// `max_bytes` of body; a 304 is an answer, not an error.
pub fn http_get(
    url: &str,
    headers: &[(&str, String)],
    max_bytes: u64,
    user_agent: &str,
    insecure: bool,
) -> Result<HttpResponse, String> {
    install_crypto();
    let host = url_host(url);
    let client = reqwest::blocking::Client::builder()
        .user_agent(user_agent.to_owned())
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(60))
        .tls_danger_accept_invalid_certs(insecure)
        .no_proxy()
        .build()
        .map_err(|e| e.to_string())?;
    let mut request = client.get(url);
    for (name, value) in headers {
        request = request.header(*name, value);
    }
    let redact = |e: &dyn std::fmt::Display| e.to_string().replace(url, &host);
    let response = request.send().map_err(|e| redact(&e))?;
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
    let mut body = Vec::new();
    response
        .take(max_bytes + 1)
        .read_to_end(&mut body)
        .map_err(|e| redact(&e))?;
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
