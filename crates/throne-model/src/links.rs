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
        if scheme.eq_ignore_ascii_case("happ")
            && link.to_ascii_lowercase().starts_with("happ://routing")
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
    match (*prefix, *kind) {
        ("vless://", _) if use_xray_vless(link) => unported("xrayvless"),
        ("dnst://", _) => unported("dnstt"),
        (_, "socks") => parse_socks(link),
        (_, "http") => parse_http(link),
        (_, "shadowsocks") => parse_shadowsocks(link),
        (_, "trojan") => parse_trojan(link),
        (_, "vless") => parse_vless(link),
        (_, "vmess") => parse_vmess(link),
        ("hysteria2://" | "hy2://", _) => parse_hysteria2(link),
        (_, kind) => unported(kind),
    }
}

/// `useXrayVless(link)` with the default VLESS preference (Xray for xhttp and REALITY).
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

/// `useXrayVless(VlessTraits)` with the default preference (xhttp and REALITY on Xray).
pub(crate) fn use_xray_vless_traits(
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
    xray_only || raw_http_over_tls || transport == "xhttp" || transport == "xdrive" || reality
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

    fn q(&self, key: &str) -> Option<String> {
        self.url
            .query_pairs()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.into_owned())
    }

    fn has(&self, key: &str) -> bool {
        self.q(key).is_some()
    }

    fn host(&self) -> Result<String, LinkError> {
        let host = self
            .url
            .host_str()
            .ok_or_else(|| LinkError::Invalid("missing server".into()))?;
        Ok(host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned())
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
        o.set("server", checked_server(&self.host()?)?);
        o.set("server_port", self.port(default_port)?);
        Ok(o)
    }
}

/// The server check of `outbound::Validate`: something that looks like IPv4 has to be one.
fn checked_server(host: &str) -> Result<String, LinkError> {
    if !host.is_empty() && host.bytes().all(|c| c.is_ascii_digit() || c == b'.') {
        let octets: Vec<&str> = host.split('.').collect();
        let canonical = octets.len() == 4
            && octets.iter().all(|o| {
                !o.is_empty()
                    && o.len() <= 3
                    && !(o.len() > 1 && o.starts_with('0'))
                    && o.parse::<u16>().is_ok_and(|v| v <= 255)
            });
        if !canonical {
            return Err(LinkError::Invalid(
                "Not a valid IPv4 address (four numbers from 0 to 255 separated by dots).".into(),
            ));
        }
    }
    Ok(host.to_owned())
}

fn truthy(v: &str) -> bool {
    matches!(v.trim(), "1" | "true")
}

fn list(v: &str) -> Vec<Value> {
    v.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| Value::String(s.to_owned()))
        .collect()
}

/// `TLS::ParseFromLink`: `security`, `sni`/`peer`, insecure flags, `alpn`, `fp`, Reality `pbk`/`sid`.
fn tls_from_query(p: &Parsed, default_on: bool) -> Result<Map<String, Value>, LinkError> {
    let security = p
        .q("security")
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let off = matches!(security.as_str(), "none" | "false" | "0");
    let mut enabled = if security.is_empty() {
        default_on
    } else {
        matches!(security.as_str(), "tls" | "true" | "1" | "reality")
    };
    let server_name = p.q("peer").or_else(|| p.q("sni")).unwrap_or_default();
    if !off && !server_name.is_empty() {
        enabled = true;
    }
    let mut tls = Map::new();
    if !enabled {
        return Ok(tls);
    }
    tls.insert("enabled".into(), true.into());
    if !server_name.is_empty() {
        tls.insert("server_name".into(), server_name.into());
    }
    for key in ["allowInsecure", "allow_insecure", "insecure"] {
        if let Some(v) = p.q(key) {
            if truthy(&v) {
                tls.insert("insecure".into(), true.into());
            } else {
                tls.remove("insecure");
            }
        }
    }
    if let Some(alpn) = p.q("alpn") {
        let alpn = list(&alpn);
        if !alpn.is_empty() {
            tls.insert("alpn".into(), alpn.into());
        }
    }
    if let Some(fp) = p
        .q("fp")
        .map(|f| f.trim().to_ascii_lowercase())
        .filter(|f| !f.is_empty() && f != "none")
    {
        tls.insert("utls".into(), json!({"enabled": true, "fingerprint": fp}));
    }
    if security == "reality" {
        let pbk = p.q("pbk").filter(|k| !k.is_empty()).ok_or_else(|| {
            LinkError::Invalid("REALITY needs the server's public key (pbk)".into())
        })?;
        let mut reality = Map::new();
        reality.insert("enabled".into(), true.into());
        reality.insert("public_key".into(), pbk.into());
        if let Some(sid) = p.q("sid").filter(|s| !s.is_empty()) {
            reality.insert("short_id".into(), sid.into());
        }
        tls.insert("reality".into(), reality.into());
    }
    Ok(tls)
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
    let host = p.q("host").unwrap_or_default();
    let mut path = p.q("path").unwrap_or_default();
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
        if let Some(service) = p.q("serviceName").filter(|s| !s.is_empty()) {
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

fn parse_http(link: &str) -> Result<Outbound, LinkError> {
    let p = Parsed::new(link)?;
    let https = p.url.scheme().eq_ignore_ascii_case("https");
    let mut o = p.base("http", Some(if https { 443 } else { 80 }))?;
    o.set("username", p.user());
    o.set("password", p.password().unwrap_or_default());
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
    o.set("server", checked_server(&p.host()?)?);
    o.set("server_port", p.port(None)?);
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
    if let Some(problem) = shadowsocks_2022_key_problem(&method, &password) {
        return Err(LinkError::Invalid(problem));
    }
    o.set("method", method);
    o.set("password", password);
    if let Some(plugin) = p.q("plugin") {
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

/// Shadowsocks 2022 takes base64 keys of the cipher's exact size (each of a multi-user `key:key` pair).
pub(crate) fn shadowsocks_2022_key_problem(method: &str, password: &str) -> Option<String> {
    let bytes: usize = match method {
        "2022-blake3-aes-128-gcm" => 16,
        "2022-blake3-aes-256-gcm" | "2022-blake3-chacha20-poly1305" => 32,
        _ => return None,
    };
    let chars = 4 * bytes.div_ceil(3);
    let bad = password
        .split(':')
        .any(|key| STANDARD.decode(key).map_or(true, |k| k.len() != bytes));
    bad.then(|| format!("Must be a {bytes}-byte key in base64 ({chars} characters)."))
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
    if let Some(flow) = p.q("flow").filter(|f| !f.is_empty() && f != "none") {
        o.set("flow", flow);
    }
    // `vless::ParseFromLink`: absent means xudp; `none` (Throne's own links) and unknown values mean none.
    // Stored even when empty, as `ExportToJson` does.
    let enc = match p.q("packetEncoding").map(|e| e.trim().to_owned()) {
        None => "xudp".to_owned(),
        Some(e) if e.is_empty() => "xudp".to_owned(),
        Some(e) => packet_encoding(&e),
    };
    o.json_mut().insert("packet_encoding".into(), enc.into());
    o.set("tls", tls_from_query(&p, false)?);
    o.set("transport", transport_from_query(&p)?);
    Ok(o)
}

fn parse_vmess(link: &str) -> Result<Outbound, LinkError> {
    let payload = link.split_once("://").map(|x| x.1).unwrap_or_default();
    let decoded = decode_b64(payload.split('#').next().unwrap_or_default())
        .ok_or_else(|| LinkError::Unsupported("non-v2rayN vmess".into()))?;
    let v: Value = serde_json::from_str(&decoded)
        .map_err(|e| LinkError::Invalid(format!("vmess json: {e}")))?;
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

fn parse_hysteria2(link: &str) -> Result<Outbound, LinkError> {
    let p = Parsed::new(link)?;
    let mut o = p.base("hysteria2", Some(443))?;
    let auth = match p.password() {
        Some(pass) => format!("{}:{pass}", p.user()),
        None => p.user(),
    };
    o.set("password", auth);
    if let Some(mport) = p.q("mport").filter(|m| !m.is_empty()) {
        o.set("server_ports", Value::Array(list(&mport.replace('-', ":"))));
    }
    if let Some(obfs) = p.q("obfs").filter(|v| !v.is_empty() && v != "none") {
        // `hysteria::ExportToJson` keeps the gecko packet sizes, 0 when unset.
        o.set(
            "obfs",
            json!({"type": obfs, "password": p.q("obfs-password").unwrap_or_default(), "min_packet_size": 0, "max_packet_size": 0}),
        );
    }
    let mut tls = tls_from_query(&p, true)?;
    if let Some(pin) = p.q("pinSHA256").filter(|v| !v.is_empty()) {
        let hex = pin.replace(':', "");
        let ok_hex = hex.len() == 64 && hex.bytes().all(|c| c.is_ascii_hexdigit());
        let ok_b64 = pin.len() == 44 && STANDARD.decode(&pin).is_ok_and(|b| b.len() == 32);
        if !ok_hex && !ok_b64 {
            return Err(LinkError::Invalid(
                "The certificate pin must be a SHA-256 hash in hex (64 characters) or base64 (44 characters).".into(),
            ));
        }
        tls.insert(
            "certificate_sha256".into(),
            Value::Array(list(&pin.replace(':', "").to_ascii_lowercase())),
        );
    }
    o.set("tls", tls);
    Ok(o)
}

#[cfg(test)]
mod tests {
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
        // REALITY, xhttp and Xray-only flows go to the Xray-format bean, not ported yet.
        for link in [
            "vless://u@h:443?security=reality&pbk=k#R",
            "vless://u@h:443?type=xhttp#X",
            "vless://u@h:443?flow=xtls-rprx-vision-udp443#F",
        ] {
            assert!(
                matches!(parse_link(link), Err(LinkError::Unported { ref kind, .. }) if kind == "xrayvless"),
                "{link}"
            );
        }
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
        assert!(matches!(
            parse_link("hysteria2://s@h:443?pinSHA256=AB:CD#P"),
            Err(LinkError::Invalid(_))
        ));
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
        assert!(
            matches!(parse_link("tuic://u:p@t:443#T"), Err(LinkError::Unported { ref kind, ref name }) if kind == "tuic" && name == "T")
        );
    }

    #[test]
    fn subscription_base64_mixed() {
        let list = "trojan://p@a.example:443#A\nwireguard://x@b:1#B\n\nss://YWVzLTEyOC1nY206dGVzdA@c:1#C\n";
        let out = parse_subscription(&STANDARD.encode(list));
        assert_eq!(
            out.outbounds.iter().map(Outbound::name).collect::<Vec<_>>(),
            ["A", "C"]
        );
        assert!(out.failed.is_empty());
        assert_eq!(out.unported.len(), 1);
    }
}
