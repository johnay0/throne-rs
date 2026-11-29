//! Share-link import, ported from `src/configs/outbounds/*.cpp` `ParseFromLink` and
//! `src/configs/common/{TLS,transport}.cpp`.
//!
//! Status: first slice. socks, http(s), ss, trojan, vless (sing-box flavour), vmess and
//! hysteria2 with the common TLS/Reality/uTLS/transport parameters. Everything else returns
//! [`LinkError::Unsupported`] so nothing is imported half-understood. See docs/PARITY.md.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use percent_encoding::percent_decode_str;
use serde_json::{Map, Value, json};
use url::Url;

use crate::Outbound;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum LinkError {
    /// Refused by Throne too: unparsable, or a profile that fails validation.
    #[error("not a valid link: {0}")]
    Invalid(String),
    /// A scheme Throne does not import ("Unsupported link type").
    #[error("Unsupported link type \"{0}://\".")]
    Unsupported(String),
    /// A profile type Throne imports that throne-rs cannot parse yet.
    #[error("{kind} links are not supported by throne-rs yet")]
    Unported { kind: String, name: String },
    /// No `scheme://`: Throne skips the line silently.
    #[error("not a link")]
    NoScheme,
    /// A routing-profile link, which an import of profiles skips.
    #[error("routing link")]
    RoutingLink,
}

/// `Protocols::ForLink`: case-sensitive scheme prefixes and the profile type each imports as.
const SCHEMES: &[(&str, &str)] = &[
    ("socks5://", "socks"),
    ("socks4://", "socks"),
    ("socks4a://", "socks"),
    ("socks://", "socks"),
    ("http://", "http"),
    ("https://", "http"),
    ("ss://", "shadowsocks"),
    ("trojan://", "trojan"),
    ("vmess://", "vmess"),
    ("vless://", "vless"),
    ("hysteria://", "hysteria"),
    ("hysteria2://", "hysteria"),
    ("hy2://", "hysteria"),
    ("tuic://", "tuic"),
    ("naive+https://", "naive"),
    ("naive+quic://", "naive"),
    ("tt://", "trusttunnel"),
    ("anytls://", "anytls"),
    ("mierus://", "mieru"),
    ("mieru://", "mieru"),
    ("snell://", "snell"),
    ("shadowtls://", "shadowtls"),
    ("awg://", "wireguard"),
    ("wg://", "wireguard"),
    ("wireguard://", "wireguard"),
    ("ssh://", "ssh"),
    ("dnst://", "dnstt"),
    ("slipnet://", "dnstt"),
    ("slipnet-enc://", "dnstt"),
    ("slipnet-bundle-enc://", "dnstt"),
    ("masterdns://", "masterdns"),
    ("stormdns://", "masterdns"),
];

/// The profile type a link's scheme imports as (`Protocols::ForLink`).
pub(crate) fn link_kind(link: &str) -> Option<&'static str> {
    SCHEMES
        .iter()
        .find(|(p, _)| link.trim().starts_with(p))
        .map(|(_, k)| *k)
}

/// Whether `link` starts with a scheme `Protocols::ForLink` knows.
pub(crate) fn is_link_scheme(link: &str) -> bool {
    SCHEMES.iter().any(|(p, _)| link.starts_with(p))
}

/// The name a link carries in its fragment.
fn link_name(link: &str) -> String {
    link.split_once('#')
        .map(|(_, f)| decode(f))
        .unwrap_or_default()
}

/// One share link (`Parser::link` after the json/throne/vpn special cases).
pub fn parse_link(link: &str) -> Result<Outbound, LinkError> {
    let link = link.trim();
    let Some((prefix, kind)) = SCHEMES.iter().find(|(p, _)| link.starts_with(p)) else {
        let Some((scheme, _)) = link.split_once("://") else {
            return Err(LinkError::NoScheme);
        };
        // `linkScheme`: a letter, then letters, digits, '+', '.' or '-'; anything else is no link at all.
        if !scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            || !scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-'))
        {
            return Err(LinkError::NoScheme);
        }
        // `isRoutingLink`: "<scheme>://routing/…" (Happ's routing profile) is read by `ShippedRoutingLink`, not here.
        let rest = &link[scheme.len() + 3..];
        if rest
            .get(..8)
            .is_some_and(|r| r.eq_ignore_ascii_case("routing/"))
        {
            return Err(LinkError::RoutingLink);
        }
        return Err(LinkError::Unsupported(scheme.to_owned()));
    };
    let unported = |kind: &str| {
        Err(LinkError::Unported {
            kind: kind.to_owned(),
            name: link_name(link),
        })
    };
    let xray = *prefix == "vless://" && use_xray_vless(link);
    crate::diag::note_type(if xray { "xrayvless" } else { kind });
    if !xray {
        crate::diag::parse::link(kind, link);
    }
    match (*prefix, *kind) {
        ("vless://", _) if xray => crate::xray::parse_link(link),
        (_, "socks") => parse_socks(link).and_then(checked),
        (_, "http") => parse_http(link).and_then(checked),
        (_, "shadowsocks") => parse_shadowsocks(link).and_then(checked),
        (_, "trojan") => parse_trojan(link).and_then(checked),
        (_, "vless") => parse_vless(link).and_then(checked),
        (_, "vmess") => parse_vmess(link).and_then(checked),
        (_, "hysteria") => crate::links2::parse_hysteria(link),
        (_, "tuic") => crate::links2::parse_tuic(link),
        (_, "anytls") => crate::links2::parse_anytls(link),
        (_, "shadowtls") => crate::links2::parse_shadowtls(link),
        (_, "ssh") => crate::links2::parse_ssh(link),
        (_, "wireguard") => crate::links2::parse_wireguard(link),
        (_, "naive") => crate::links2::parse_naive(link),
        (_, "snell") => crate::links2::parse_snell(link),
        (_, "mieru") => crate::links2::parse_mieru(link),
        (_, "trusttunnel") => crate::links2::parse_trusttunnel(link),
        (_, kind @ ("dnstt" | "masterdns")) => crate::dnstunnel::parse_link(link, kind),
        (_, kind) => unported(kind),
    }
}

/// `outbound->ParseFromLink(link)` of a profile of type `kind`, whatever the link's scheme (the API's
/// config edit), then the import's `Validate()`.
pub(crate) fn parse_link_as(kind: &str, link: &str) -> Result<Outbound, LinkError> {
    crate::diag::note_type(kind);
    crate::diag::parse::link(kind, link);
    match kind {
        "socks" => parse_socks(link).and_then(checked),
        "http" => parse_http(link).and_then(checked),
        "shadowsocks" => parse_shadowsocks(link).and_then(checked),
        "trojan" => parse_trojan(link).and_then(checked),
        "vless" => parse_vless(link).and_then(checked),
        "vmess" => parse_vmess(link).and_then(checked),
        "tuic" => crate::links2::parse_tuic(link),
        "anytls" => crate::links2::parse_anytls(link),
        "shadowtls" => crate::links2::parse_shadowtls(link),
        "hysteria" => crate::links2::parse_hysteria(link),
        "wireguard" if crate::wireguard::has_sections(link) => {
            crate::diag::parse_ext::wireguard_conf(link, false);
            match crate::wireguard::parse_conf(link, "") {
                // Only an import names the profile after the file's comments.
                Ok(mut bean) => {
                    bean.name.clear();
                    checked(Outbound::from_json(bean.export()))
                }
                Err(reason) => Err(LinkError::Invalid(reason)),
            }
        }
        "wireguard" => crate::links2::parse_wireguard(link),
        "ssh" => crate::links2::parse_ssh(link),
        "naive" => crate::links2::parse_naive(link),
        "snell" => crate::links2::parse_snell(link),
        "mieru" => crate::links2::parse_mieru(link),
        "trusttunnel" => crate::links2::parse_trusttunnel(link),
        "dnstt" | "masterdns" => crate::dnstunnel::parse_link_as(link, kind == "masterdns"),
        other => Err(LinkError::Unported {
            kind: other.to_owned(),
            name: link_name(link),
        }),
    }
}

/// The import's `Validate()` after a link parse: an Error refuses the profile.
fn checked(o: Outbound) -> Result<Outbound, LinkError> {
    match crate::singbox::validate(o.json()) {
        Ok(()) => Ok(o),
        Err(crate::singbox::Problem::Refused(reason)) => Err(LinkError::Invalid(reason)),
        Err(crate::singbox::Problem::Unported(_)) => Err(LinkError::Unported {
            kind: crate::registry_id(o.kind()).to_owned(),
            name: o.name().to_owned(),
        }),
    }
}

/// `useXrayVless(link)` with the current VLESS preference.
fn use_xray_vless(link: &str) -> bool {
    let Ok(p) = Parsed::new(link) else {
        return false;
    };
    let q = |k: &str| p.q(k).unwrap_or_default();
    let transport = match q("type").to_lowercase().as_str() {
        "tcp" => "raw".to_owned(),
        "splithttp" => "xhttp".to_owned(),
        "websocket" => "ws".to_owned(),
        "mkcp" => "kcp".to_owned(),
        other => other.to_owned(),
    };
    let reality = q("security").trim().to_lowercase() == "reality";
    let encryption = q("encryption");
    let xray_only = p.has("fm")
        || p.has("finalmask")
        || p.has("vcn")
        || p.has("cs")
        || q("flow").trim().to_lowercase() == "xtls-rprx-vision-udp443"
        || (!encryption.is_empty() && encryption != "none")
        || !q("extra").is_empty()
        || (reality && !q("pqv").trim().is_empty());
    let security = q("security").trim().to_lowercase();
    let tls_on = match security.as_str() {
        "tls" | "true" | "1" | "reality" => true,
        "none" | "false" | "0" => false,
        _ => !(if p.has("peer") { q("peer") } else { q("sni") }).is_empty(),
    };
    let raw_http_over_tls =
        (transport.is_empty() || transport == "raw") && q("headerType") == "http" && tls_on;
    use_xray_vless_traits(&transport, reality, xray_only, raw_http_over_tls)
}

/// `XrayVlessPreference`: which VLESS links and profiles go to Xray rather than sing-box (the
/// `xray_vless_preference` setting: 0 XHTTP only, 1 XHTTP and REALITY, 2 all VLESS).
static XRAY_VLESS_PREFERENCE: std::sync::atomic::AtomicU8 =
    std::sync::atomic::AtomicU8::new(XRAY_VLESS_XHTTP_AND_REALITY);
pub const XRAY_VLESS_XHTTP_ONLY: u8 = 0;
pub const XRAY_VLESS_XHTTP_AND_REALITY: u8 = 1;
pub const XRAY_VLESS_ALL: u8 = 2;

/// `settingsRepo->xray_vless_preference`, as stored (an index; anything else reads as the default).
pub fn set_xray_vless_preference(stored: &str) {
    let value = match stored.trim().parse::<u8>() {
        Ok(v) if v <= XRAY_VLESS_ALL => v,
        _ => XRAY_VLESS_XHTTP_AND_REALITY,
    };
    XRAY_VLESS_PREFERENCE.store(value, std::sync::atomic::Ordering::Relaxed);
}

pub fn xray_vless_preference() -> u8 {
    XRAY_VLESS_PREFERENCE.load(std::sync::atomic::Ordering::Relaxed)
}

/// `useXrayVless(VlessTraits)` with the current preference.
pub(crate) fn use_xray_vless_traits(
    transport: &str,
    reality: bool,
    xray_only: bool,
    raw_http_over_tls: bool,
) -> bool {
    use_xray_vless_with(
        xray_vless_preference(),
        transport,
        reality,
        xray_only,
        raw_http_over_tls,
    )
}

/// `useXrayVless(VlessTraits)` under `preference`.
pub fn use_xray_vless_with(
    preference: u8,
    transport: &str,
    reality: bool,
    xray_only: bool,
    raw_http_over_tls: bool,
) -> bool {
    const XRAY_NETWORKS: &[&str] = &["raw", "xhttp", "ws", "httpupgrade", "grpc", "kcp", "xdrive"];
    if !transport.is_empty() && !XRAY_NETWORKS.contains(&transport) {
        return xray_only;
    }
    if transport == "kcp" {
        return true;
    }
    // Xray refuses REALITY over ws and httpupgrade, which sing-box carries.
    let reality_network_ok = transport.is_empty() || matches!(transport, "raw" | "xhttp" | "grpc");
    if !xray_only && reality && !reality_network_ok {
        return false;
    }
    xray_only
        || preference == XRAY_VLESS_ALL
        || raw_http_over_tls
        || transport == "xhttp"
        || transport == "xdrive"
        || (reality && preference == XRAY_VLESS_XHTTP_AND_REALITY)
}

/// A subscription body or file (`ParseDocument`); see [`crate::import`].
pub fn parse_subscription(body: &str) -> crate::import::ImportOutcome {
    crate::import::parse_document(body)
}

fn decode_b64(s: &str) -> Option<String> {
    let compact: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    for engine in [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD] {
        if let Ok(bytes) = engine.decode(&compact)
            && let Ok(text) = String::from_utf8(bytes)
        {
            return Some(text);
        }
    }
    None
}

fn decode(s: &str) -> String {
    percent_decode_str(s).decode_utf8_lossy().into_owned()
}

struct Parsed {
    url: Url,
}

impl Parsed {
    fn new(link: &str) -> Result<Self, LinkError> {
        Url::parse(link)
            .map(|url| Self { url })
            .map_err(|e| LinkError::Invalid(format!("{e}")))
    }

    /// `queryItemValue(key)` (PrettyDecoded; `+` stays a plus).
    fn q(&self, key: &str) -> Option<String> {
        crate::tls::LinkQuery::new(self.url.query().unwrap_or_default()).get(key)
    }

    /// `queryItemValue(key, QUrl::FullyDecoded)`.
    fn qf(&self, key: &str) -> Option<String> {
        crate::tls::LinkQuery::new(self.url.query().unwrap_or_default()).full(key)
    }

    fn has(&self, key: &str) -> bool {
        self.q(key).is_some()
    }

    fn host(&self) -> Result<String, LinkError> {
        let host = self
            .url
            .host_str()
            .ok_or_else(|| LinkError::Invalid("missing server".into()))?;
        // `QUrl::host()` lowercases a domain; the url crate keeps non-special schemes' hosts as written.
        Ok(host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase())
    }

    fn port(&self, default: Option<u16>) -> Result<u16, LinkError> {
        self.url
            .port()
            .or(default)
            .ok_or_else(|| LinkError::Invalid("missing port".into()))
    }

    fn user(&self) -> String {
        decode(self.url.username())
    }

    fn password(&self) -> Option<String> {
        self.url.password().map(decode)
    }

    fn name(&self) -> String {
        self.url.fragment().map(decode).unwrap_or_default()
    }

    fn base(&self, kind: &str, default_port: Option<u16>) -> Result<Outbound, LinkError> {
        let mut o = Outbound::new(kind);
        o.set_name(&self.name());
        o.set("server", self.host()?);
        o.json_mut().insert(
            "server_port".into(),
            self.port(default_port).unwrap_or(0).into(),
        );
        Ok(o)
    }
}

fn truthy(v: &str) -> bool {
    matches!(v.trim(), "1" | "true")
}

/// `TLS::ParseFromLink`; `default_on` is TLS a scheme implies (`https://`) unless `security` says otherwise.
fn tls_from_query(p: &Parsed, default_on: bool) -> Result<Map<String, Value>, LinkError> {
    let q = crate::tls::LinkQuery::new(p.url.query().unwrap_or_default());
    let mut tls =
        crate::tls::TlsBean::from_link(&q, p.url.scheme(), true).map_err(LinkError::Invalid)?;
    if default_on && q.value("security").trim().is_empty() {
        tls.enabled = true;
    }
    Ok(tls.export())
}

/// `Transport::ParseFromLink` for the transports sing-box shares with xray links.
fn transport_from_query(p: &Parsed) -> Result<Map<String, Value>, LinkError> {
    let mut t = Map::new();
    let raw_type = p.q("type").unwrap_or_default().to_ascii_lowercase();
    let header_http = p.q("headerType").as_deref() == Some("http");
    let kind = match raw_type.as_str() {
        "" | "tcp" | "raw" if header_http => "http",
        "" | "tcp" | "raw" => return Ok(t),
        "h2" | "http" => "http",
        "ws" | "websocket" => "ws",
        "grpc" | "gun" => "grpc",
        "httpupgrade" => "httpupgrade",
        "quic" => "quic",
        other => return Err(LinkError::Unsupported(format!("{other} transport"))),
    };
    t.insert("type".into(), kind.into());
    if kind == "http" && (header_http || raw_type == "h2") {
        t.insert("method".into(), "GET".into());
    }
    let host = p.qf("host").unwrap_or_default();
    let mut path = p.qf("path").unwrap_or_default();
    if header_http {
        path = path
            .split(',')
            .map(str::trim)
            .find(|s| !s.is_empty())
            .unwrap_or_default()
            .to_owned();
    }
    if kind == "ws" {
        if let Some((base, ed)) = path.split_once("?ed=") {
            t.insert(
                "max_early_data".into(),
                ed.parse::<u32>().unwrap_or(0).into(),
            );
            t.insert(
                "early_data_header_name".into(),
                "Sec-WebSocket-Protocol".into(),
            );
            path = base.to_owned();
        }
        if !host.is_empty() {
            t.insert("headers".into(), json!({"Host": host}));
        }
    } else if matches!(kind, "http" | "httpupgrade") && !host.is_empty() {
        // Stored as typed; Build splits an http host list.
        t.insert("host".into(), host.into());
    }
    if kind == "grpc" {
        if let Some(service) = p.qf("serviceName").filter(|s| !s.is_empty()) {
            t.insert("service_name".into(), service.into());
        }
    } else if !path.is_empty() {
        t.insert("path".into(), path.into());
    }
    Ok(t)
}

/// `vlessImportPacketEncoding`: only the encodings the core knows survive; `none` is empty.
fn packet_encoding(raw: &str) -> String {
    match raw.trim() {
        v @ ("xudp" | "packetaddr") => v.to_owned(),
        _ => String::new(),
    }
}

fn parse_socks(link: &str) -> Result<Outbound, LinkError> {
    let p = Parsed::new(link)?;
    let mut o = p.base("socks", Some(1080))?;
    // `socks::ParseFromLink`: a version parameter wins over the scheme; only 4 and 4a are stored.
    let scheme = p.url.scheme().to_owned();
    let version = match p.q("version") {
        Some(v) => v.trim().to_lowercase(),
        None => match scheme.as_str() {
            "socks4" => "4".into(),
            "socks4a" => "4a".into(),
            _ => String::new(),
        },
    };
    if version == "4" || version == "4a" {
        o.set("version", version);
    }
    if let Some(uot) = p.q("uot")
        && (uot == "true" || uot.trim().parse::<i32>().is_ok_and(|n| n > 0))
    {
        o.set("uot", true);
    }
    let (user, pass) = match p.password() {
        Some(pass) => (p.user(), pass),
        // v2rayN style: base64("user:pass") in the user part.
        None => match decode_b64(&p.user())
            .and_then(|s| s.split_once(':').map(|(u, p)| (u.to_owned(), p.to_owned())))
        {
            Some(pair) => pair,
            None => (p.user(), String::new()),
        },
    };
    o.set("username", user);
    o.set("password", pass);
    Ok(o)
}

/// `vmess::ParseFromLink`'s standard URL form: `vmess://uuid@host:port?encryption=…&security=…`.
fn parse_vmess_url(link: &str) -> Result<Outbound, LinkError> {
    let p = Parsed::new(link)?;
    let mut o = p.base("vmess", Some(443))?;
    let uuid = p.user();
    o.set("uuid", uuid.as_str());
    let security = p.q("encryption").unwrap_or_default().trim().to_lowercase();
    if crate::diag::validate::VMESS_SECURITY.contains(&security.as_str()) && security != "auto" {
        o.set("security", security);
    }
    if let Some(aid) = p.q("alterId") {
        o.set("alter_id", aid.trim().parse::<i64>().unwrap_or(0).max(0));
    }
    if p.q("globalPadding").as_deref() == Some("true") {
        o.set("global_padding", true);
    }
    if p.q("authenticatedLength").as_deref() == Some("true") {
        o.set("authenticated_length", true);
    }
    let encoding = match p.q("packetEncoding") {
        None => "xudp".to_owned(),
        Some(e) => packet_encoding(&e),
    };
    o.json_mut()
        .insert("packet_encoding".into(), encoding.into());
    o.set("transport", transport_from_query(&p)?);
    o.set("tls", tls_from_query(&p, false)?);
    if uuid.is_empty() || o.server().is_empty() {
        return Err(LinkError::Invalid("Could not be parsed.".into()));
    }
    Ok(o)
}

fn parse_http(link: &str) -> Result<Outbound, LinkError> {
    let p = Parsed::new(link)?;
    let https = p.url.scheme().eq_ignore_ascii_case("https");
    let mut o = p.base("http", Some(if https { 443 } else { 80 }))?;
    let (mut user, mut pass) = (p.user(), p.password().unwrap_or_default());
    // v2rayN base64s "user:pass" into the user name.
    if pass.is_empty()
        && !user.is_empty()
        && let Some((u, pw)) = decode_b64(&user)
            .and_then(|d| d.split_once(':').map(|(a, b)| (a.to_owned(), b.to_owned())))
    {
        user = u;
        pass = pw;
    }
    // Some providers set only the password (http://:token@host); the user name must equal it.
    if user.is_empty() && !pass.is_empty() {
        user = pass.clone();
    }
    o.set("username", user);
    o.set("password", pass);
    let mut tls = tls_from_query(&p, https)?;
    if https && tls.is_empty() {
        tls.insert("enabled".into(), true.into());
    }
    o.set("tls", tls);
    Ok(o)
}

fn parse_shadowsocks(link: &str) -> Result<Outbound, LinkError> {
    let rest = &link[link.find("://").map_or(0, |i| i + 3)..];
    // Legacy form: ss://base64(method:password@host:port)#name
    let (body, frag) = rest
        .split_once('#')
        .map_or((rest, None), |(b, f)| (b, Some(f)));
    let normalized = if !body.contains('@') {
        let (b64, query) = body
            .split_once('?')
            .map_or((body, None), |(b, q)| (b, Some(q)));
        let decoded = decode_b64(b64.trim_end_matches('/'))
            .ok_or_else(|| LinkError::Invalid("ss: bad base64".into()))?;
        let (userinfo, hostport) = decoded
            .rsplit_once('@')
            .ok_or_else(|| LinkError::Invalid("ss: missing server".into()))?;
        let mut s = format!("ss://{}@{}", encode_userinfo(userinfo), hostport);
        if let Some(q) = query {
            s.push('?');
            s.push_str(q);
        }
        s
    } else {
        format!("ss://{body}")
    };
    let p = Parsed::new(&normalized)?;
    let mut o = Outbound::new("shadowsocks");
    o.set_name(&frag.map(decode).unwrap_or_default());
    o.set("server", p.host()?);
    o.json_mut()
        .insert("server_port".into(), p.port(None).unwrap_or(0).into());
    let (method, password) = match p.password() {
        Some(pass) => (p.user(), pass),
        None => {
            let info = decode_b64(&p.user())
                .ok_or_else(|| LinkError::Invalid("ss: bad userinfo".into()))?;
            let (m, pw) = info
                .split_once(':')
                .ok_or_else(|| LinkError::Invalid("ss: userinfo needs method:password".into()))?;
            (m.to_owned(), pw.to_owned())
        }
    };
    let method = method.trim().to_ascii_lowercase();
    o.set("method", method);
    o.set("password", password);
    if let Some(plugin) = p.qf("plugin") {
        let (name, opts) = plugin
            .split_once(';')
            .map_or((plugin.as_str(), ""), |(n, o)| (n, o));
        let name = match name.trim() {
            "simple-obfs" | "obfs" => "obfs-local",
            other => other,
        };
        o.set("plugin", name);
        o.set("plugin_opts", opts);
    }
    if p.q("uot").is_some_and(|v| truthy(&v)) {
        o.set("udp_over_tcp", true);
    }
    Ok(o)
}

fn encode_userinfo(userinfo: &str) -> String {
    match userinfo.split_once(':') {
        Some((m, p)) => format!(
            "{}:{}",
            percent_encoding::utf8_percent_encode(m, percent_encoding::NON_ALPHANUMERIC),
            percent_encoding::utf8_percent_encode(p, percent_encoding::NON_ALPHANUMERIC)
        ),
        None => percent_encoding::utf8_percent_encode(userinfo, percent_encoding::NON_ALPHANUMERIC)
            .to_string(),
    }
}

fn parse_trojan(link: &str) -> Result<Outbound, LinkError> {
    let p = Parsed::new(link)?;
    let mut o = p.base("trojan", Some(443))?;
    o.set("password", p.user());
    // TLS only through security= or an SNI; Throne warns that most Trojan servers need it.
    o.set("tls", tls_from_query(&p, false)?);
    o.set("transport", transport_from_query(&p)?);
    Ok(o)
}

fn parse_vless(link: &str) -> Result<Outbound, LinkError> {
    let p = Parsed::new(link)?;
    let mut o = p.base("vless", Some(443))?;
    o.set("uuid", p.user());
    let flow = p.q("flow").unwrap_or_default().trim().to_lowercase();
    // `vless::ParseFromLink`: absent means xudp; `none` (Throne's own links) and unknown values mean none.
    // Stored even when empty, as `ExportToJson` does.
    let enc = match p.q("packetEncoding").map(|e| e.trim().to_owned()) {
        None => "xudp".to_owned(),
        Some(e) if e.is_empty() => "xudp".to_owned(),
        Some(e) => packet_encoding(&e),
    };
    o.json_mut().insert("packet_encoding".into(), enc.into());
    let tls = tls_from_query(&p, false)?;
    let transport = transport_from_query(&p)?;
    // `dropUnusableVlessFlow`: an unknown flow, or Vision off TLS-over-TCP, is dropped.
    let tls_on = tls.get("enabled").and_then(Value::as_bool).unwrap_or(false);
    let transport_type = transport
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if flow != "none"
        && (flow == "xtls-rprx-vision-udp443"
            || crate::diag::validate::vless_flow(&flow, tls_on, transport_type).is_none())
    {
        o.set("flow", flow);
    }
    o.set("tls", tls);
    o.set("transport", transport);
    Ok(o)
}

fn parse_vmess(link: &str) -> Result<Outbound, LinkError> {
    let payload = link.split_once("://").map(|x| x.1).unwrap_or_default();
    // v2rayN JSON when the payload decodes to a non-empty object, else the standard URL form.
    let v = match decode_b64(payload.split('#').next().unwrap_or_default())
        .and_then(|d| serde_json::from_str::<Value>(&d).ok())
    {
        Some(v @ Value::Object(_)) if v.as_object().is_some_and(|o| !o.is_empty()) => v,
        _ => return parse_vmess_url(link),
    };
    let s = |k: &str| match v.get(k) {
        Some(Value::String(s)) => s.trim().to_owned(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    };
    let port: u16 = s("port")
        .parse()
        .map_err(|_| LinkError::Invalid("vmess: bad port".into()))?;
    // Rebuild as a query so TLS/transport share the vless/trojan code path.
    let mut q = url::form_urlencoded::Serializer::new(String::new());
    let net = s("net");
    let header = s("type");
    // v2rayN's h2 is sing-box's http transport, without the raw header's GET.
    q.append_pair("type", if net == "h2" { "http" } else { &net });
    if net == "tcp" && header == "http" {
        q.append_pair("headerType", "http");
    }
    for (from, to) in [
        ("host", "host"),
        ("path", "path"),
        ("sni", "sni"),
        ("alpn", "alpn"),
        ("fp", "fp"),
    ] {
        let val = s(from);
        if !val.is_empty() {
            q.append_pair(to, &val);
        }
    }
    if net == "grpc" {
        q.append_pair("serviceName", &s("path"));
    }
    let tls = s("tls");
    q.append_pair("security", if tls.is_empty() { "none" } else { &tls });
    let server = s("add");
    let host = if server.contains(':') {
        format!("[{server}]")
    } else {
        server.clone()
    };
    let p = Parsed::new(&format!("vmess://x@{host}:{port}?{}", q.finish()))?;
    let mut o = Outbound::new("vmess");
    o.set_name(&s("ps"));
    o.set("server", server);
    o.set("server_port", port);
    o.set("uuid", s("id"));
    // `vmess::ExportToJson` leaves the default "auto" out.
    let security = s("scy");
    if !security.is_empty() && security != "auto" {
        o.set("security", security);
    }
    let aid: i64 = s("aid").parse().unwrap_or(0);
    if aid > 0 {
        o.set("alter_id", aid);
    }
    // v2rayN JSON has no packet encoding; the bean default applies.
    o.json_mut().insert("packet_encoding".into(), "xudp".into());
    o.set("tls", tls_from_query(&p, false)?);
    o.set("transport", transport_from_query(&p)?);
    Ok(o)
}

#[cfg(test)]
mod tests {
    #[test]
    fn xray_vless_preference() {
        use super::{
            XRAY_VLESS_ALL, XRAY_VLESS_XHTTP_AND_REALITY, XRAY_VLESS_XHTTP_ONLY,
            use_xray_vless_with,
        };
        // REALITY over raw: Xray unless the preference is XHTTP only.
        assert!(use_xray_vless_with(
            XRAY_VLESS_XHTTP_AND_REALITY,
            "raw",
            true,
            false,
            false
        ));
        assert!(!use_xray_vless_with(
            XRAY_VLESS_XHTTP_ONLY,
            "raw",
            true,
            false,
            false
        ));
        // Plain ws: sing-box, unless all VLESS goes to Xray.
        assert!(!use_xray_vless_with(
            XRAY_VLESS_XHTTP_AND_REALITY,
            "ws",
            false,
            false,
            false
        ));
        assert!(use_xray_vless_with(
            XRAY_VLESS_ALL,
            "ws",
            false,
            false,
            false
        ));
        // xhttp always, and REALITY over ws never (Xray refuses it).
        assert!(use_xray_vless_with(
            XRAY_VLESS_XHTTP_ONLY,
            "xhttp",
            false,
            false,
            false
        ));
        assert!(!use_xray_vless_with(
            XRAY_VLESS_ALL,
            "ws",
            true,
            false,
            false
        ));
        // A network Xray's stream lacks: only for what sing-box cannot carry.
        assert!(!use_xray_vless_with(
            XRAY_VLESS_ALL,
            "quic",
            false,
            false,
            false
        ));
    }

    use super::*;

    fn j(o: &Outbound) -> Value {
        Value::Object(o.json().clone())
    }

    // Expectations below are what Throne 1.4.5 stores for the same links (parity/import corpus).

    #[test]
    fn shadowsocks_sip002_legacy_and_2022_keys() {
        let a = parse_link("ss://YWVzLTEyOC1nY206dGVzdA@192.168.100.1:8888#Example1").unwrap();
        assert_eq!(
            j(&a),
            json!({"type":"shadowsocks","tag":"Example1","server":"192.168.100.1","server_port":8888,"method":"aes-128-gcm","password":"test"})
        );
        let b = parse_link("ss://YWVzLTEyOC1nY206dGVzdEAxOTIuMTY4LjEwMC4xOjg4ODg#Legacy").unwrap();
        assert_eq!(
            (b.str("method"), b.str("password"), b.server_port()),
            ("aes-128-gcm", "test", 8888)
        );
        let c = parse_link("ss://2022-blake3-aes-128-gcm:AAAAAAAAAAAAAAAAAAAAAA%3D%3D@[2001:db8::1]:443?plugin=simple-obfs%3Bobfs%3Dhttp#v6").unwrap();
        assert_eq!(
            (c.server(), c.str("plugin"), c.str("plugin_opts")),
            ("2001:db8::1", "obfs-local", "obfs=http")
        );
        assert!(matches!(
            parse_link("ss://2022-blake3-aes-128-gcm:a%2Bb%3D@h:443#short"),
            Err(LinkError::Invalid(_))
        ));
    }

    #[test]
    fn vless_sing_box_or_xray() {
        let o = parse_link("vless://u@example.com:443?security=tls&sni=example.com&type=ws&host=cdn.example.com&path=%2Fv#W").unwrap();
        assert_eq!(
            j(&o),
            json!({"type":"vless","tag":"W","server":"example.com","server_port":443,"uuid":"u","packet_encoding":"xudp",
                   "tls":{"enabled":true,"server_name":"example.com"},
                   "transport":{"type":"ws","path":"/v","headers":{"Host":"cdn.example.com"}}})
        );
        assert_eq!(
            parse_link("vless://u@h:443?packetEncoding=none")
                .unwrap()
                .json()["packet_encoding"],
            json!("")
        );
        // REALITY, xhttp and Xray-only flows go to the Xray-format bean.
        for link in [
            "vless://u@h:443?security=reality&pbk=SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc#R",
            "vless://u@h:443?type=xhttp#X",
            "vless://u@h:443?flow=xtls-rprx-vision-udp443&security=tls#F",
        ] {
            assert_eq!(
                parse_link(link).unwrap().json()["protocol"],
                json!("vless"),
                "{link}"
            );
        }
        assert!(matches!(
            parse_link("vless://u@h:443?security=reality&pbk=k#R"),
            Err(LinkError::Invalid(_))
        ));
    }

    #[test]
    fn trojan_tls_only_when_asked() {
        let o = parse_link("trojan://pa%40ss@t.example:8443?type=ws&host=cdn.example&path=%2Fws%3Fed%3D2048&allowInsecure=1#T").unwrap();
        assert_eq!(o.str("password"), "pa@ss");
        assert!(
            o.json().get("tls").is_none(),
            "no security and no sni: no TLS"
        );
        assert_eq!(
            j(&o)["transport"],
            json!({"type":"ws","path":"/ws","max_early_data":2048,"early_data_header_name":"Sec-WebSocket-Protocol","headers":{"Host":"cdn.example"}})
        );
        let h2 =
            parse_link("trojan://pw@t:443?security=tls&type=http&host=a.example%2Cb.example#H")
                .unwrap();
        assert_eq!(j(&h2)["transport"]["host"], json!("a.example,b.example"));
    }

    #[test]
    fn vmess_v2rayn() {
        let body = r#"{"v":"2","ps":"VM","add":"1.2.3.4","port":"10086","id":"uuid-1","aid":"0","scy":"auto","net":"ws","type":"none","host":"h.example","path":"/p","tls":"tls","sni":"s.example"}"#;
        let o = parse_link(&format!("vmess://{}", STANDARD.encode(body))).unwrap();
        assert_eq!(
            (o.name(), o.server(), o.server_port(), o.str("uuid")),
            ("VM", "1.2.3.4", 10086, "uuid-1")
        );
        assert!(
            o.json().get("security").is_none(),
            "auto is the default and not stored"
        );
        assert_eq!(
            j(&o)["tls"],
            json!({"enabled":true,"server_name":"s.example"})
        );
    }

    #[test]
    fn hysteria2_obfs_ports_and_pins() {
        let o = parse_link("hy2://secret@h.example:443?obfs=salamander&obfs-password=x&sni=s&insecure=1&mport=20000-30000#H").unwrap();
        assert_eq!(
            j(&o),
            json!({"type":"hysteria2","tag":"H","server":"h.example","server_port":443,"password":"secret",
                   "server_ports":["20000:30000"],"obfs":{"type":"salamander","password":"x","min_packet_size":0,"max_packet_size":0},
                   "tls":{"enabled":true,"server_name":"s","insecure":true}})
        );
        // A bad pin is reported as an Error, which refuses the profile on import; the parse goes on.
        let scope = crate::diag::Scope::new();
        let pinned = parse_link("hysteria2://s@h:443?pinSHA256=AB:CD#P").unwrap();
        assert!(pinned.json()["tls"].get("certificate_sha256").is_none());
        assert_eq!(
            scope.issues()[0].line(),
            "pinSHA256: The certificate pin must be a SHA-256 hash in hex (64 characters) or base64 (44 characters)."
        );
    }

    #[test]
    fn socks_versions_and_http() {
        let s = parse_link("socks5://user:pass@127.0.0.1:1080#S").unwrap();
        assert_eq!(
            (s.kind(), s.str("username"), s.str("password")),
            ("socks", "user", "pass")
        );
        assert_eq!(
            parse_link("socks4a://1.2.3.4:1080").unwrap().str("version"),
            "4a"
        );
        assert!(
            parse_link("socks://1.2.3.4:1080")
                .unwrap()
                .json()
                .get("version")
                .is_none()
        );
        let h = parse_link("https://proxy.example#H").unwrap();
        assert_eq!(
            (h.server_port(), j(&h)["tls"]["enabled"].clone()),
            (443, json!(true))
        );
    }

    #[test]
    fn schemes() {
        assert_eq!(parse_link("not a link"), Err(LinkError::NoScheme));
        assert_eq!(
            parse_link("ftp://x"),
            Err(LinkError::Unsupported("ftp".into()))
        );
        assert!(
            matches!(
                parse_link("TROJAN://pw@t:443"),
                Err(LinkError::Unsupported(_))
            ),
            "schemes are case-sensitive"
        );
        assert!(matches!(
            parse_link("dnst://t:443#T"),
            Err(LinkError::Invalid(_))
        ));
    }

    #[test]
    fn subscription_base64_mixed() {
        let list =
            "trojan://p@a.example:443#A\ndnst://b:443#B\n\nss://YWVzLTEyOC1nY206dGVzdA@c:1#C\n";
        let out = parse_subscription(&STANDARD.encode(list));
        assert_eq!(
            out.outbounds.iter().map(Outbound::name).collect::<Vec<_>>(),
            ["A", "C"]
        );
        assert_eq!(out.failed.len(), 1);
        assert!(out.unported.is_empty());
    }
}
