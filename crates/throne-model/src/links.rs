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
    #[error("not a valid link: {0}")]
    Invalid(String),
    #[error("{0} links are not supported by throne-rs yet")]
    Unsupported(String),
}

/// Schemes Throne 1.4.5 imports that this crate does not handle yet.
const KNOWN_UNPORTED: &[&str] = &[
    "socks4",
    "socks4a",
    "hysteria",
    "tuic",
    "naive+https",
    "naive+quic",
    "tt",
    "anytls",
    "mieru",
    "mierus",
    "snell",
    "shadowtls",
    "wg",
    "wireguard",
    "awg",
    "ssh",
    "dnst",
    "slipnet",
    "slipnet-enc",
    "slipnet-bundle-enc",
    "masterdns",
    "stormdns",
    "json",
    "throne",
    "vpn",
    "happ",
];

pub fn parse_link(link: &str) -> Result<Outbound, LinkError> {
    let link = link.trim();
    let scheme = link
        .split_once("://")
        .map(|(s, _)| s.to_ascii_lowercase())
        .ok_or_else(|| LinkError::Invalid(link.into()))?;
    match scheme.as_str() {
        "socks" | "socks5" | "socks5h" => parse_socks(link),
        "http" | "https" => parse_http(link),
        "ss" => parse_shadowsocks(link),
        "trojan" => parse_trojan(link),
        "vless" => parse_vless(link),
        "vmess" => parse_vmess(link),
        "hysteria2" | "hy2" => parse_hysteria2(link),
        s if KNOWN_UNPORTED.contains(&s) => Err(LinkError::Unsupported(s.into())),
        s => Err(LinkError::Invalid(format!("unknown scheme {s}"))),
    }
}

/// A subscription body: a plain or base64-encoded list of links, one per line.
/// Returns every outbound that parsed plus the errors for lines that did not.
pub fn parse_subscription(body: &str) -> (Vec<Outbound>, Vec<(String, LinkError)>) {
    let text = match decode_b64(body.trim()) {
        Some(decoded) if decoded.contains("://") => decoded,
        _ => body.to_owned(),
    };
    let mut ok = Vec::new();
    let mut errors = Vec::new();
    for line in text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        match parse_link(line) {
            Ok(o) => ok.push(o),
            Err(e) => errors.push((line.to_owned(), e)),
        }
    }
    (ok, errors)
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
        o.set("server", self.host()?);
        o.set("server_port", self.port(default_port)?);
        Ok(o)
    }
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
        t.insert(
            "host".into(),
            if kind == "http" {
                Value::Array(list(&host))
            } else {
                host.into()
            },
        );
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
    o.set("server", p.host()?);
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
    o.set("method", method.trim().to_ascii_lowercase());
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
    o.set("tls", tls_from_query(&p, true)?);
    o.set("transport", transport_from_query(&p)?);
    Ok(o)
}

fn parse_vless(link: &str) -> Result<Outbound, LinkError> {
    let p = Parsed::new(link)?;
    let ty = p.q("type").unwrap_or_default().to_ascii_lowercase();
    // Throne switches these to its xray-backed vless bean; not ported yet.
    if matches!(ty.as_str(), "xhttp" | "splithttp" | "kcp" | "mkcp") || p.has("extra") {
        return Err(LinkError::Unsupported(format!("vless over {ty} (xray)")));
    }
    let mut o = p.base("vless", Some(443))?;
    o.set("uuid", p.user());
    if let Some(flow) = p.q("flow").filter(|f| !f.is_empty() && f != "none") {
        o.set("flow", flow.trim_end_matches("-udp443").to_owned());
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
    q.append_pair("type", &net);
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
    let security = s("scy");
    o.set(
        "security",
        if security.is_empty() {
            "auto".to_owned()
        } else {
            security
        },
    );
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
        o.set(
            "obfs",
            json!({"type": obfs, "password": p.q("obfs-password").unwrap_or_default()}),
        );
    }
    let mut tls = tls_from_query(&p, true)?;
    if let Some(pin) = p.q("pinSHA256").filter(|v| !v.is_empty()) {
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

    #[test]
    fn shadowsocks_sip002_and_legacy() {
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
        let c = parse_link("ss://2022-blake3-aes-128-gcm:a%2Bb%3D@[2001:db8::1]:443?plugin=simple-obfs%3Bobfs%3Dhttp#v6").unwrap();
        assert_eq!(
            (
                c.server(),
                c.str("password"),
                c.str("plugin"),
                c.str("plugin_opts")
            ),
            ("2001:db8::1", "a+b=", "obfs-local", "obfs=http")
        );
    }

    #[test]
    fn vless_reality_grpc() {
        let o = parse_link(
            "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=reality&sni=www.microsoft.com&fp=chrome&pbk=PUBKEY&sid=ab&type=grpc&serviceName=svc&flow=xtls-rprx-vision#R%20one",
        )
        .unwrap();
        assert_eq!(
            j(&o),
            json!({
                "type":"vless","tag":"R one","server":"example.com","server_port":443,
                "uuid":"11111111-2222-3333-4444-555555555555","flow":"xtls-rprx-vision","packet_encoding":"xudp",
                "tls":{"enabled":true,"server_name":"www.microsoft.com","utls":{"enabled":true,"fingerprint":"chrome"},
                       "reality":{"enabled":true,"public_key":"PUBKEY","short_id":"ab"}},
                "transport":{"type":"grpc","service_name":"svc"}
            })
        );
        let none = parse_link("vless://u@h:443?packetEncoding=none").unwrap();
        assert_eq!(none.json()["packet_encoding"], json!(""));
        assert!(matches!(
            parse_link("vless://u@h:443?security=reality"),
            Err(LinkError::Invalid(_))
        ));
        assert!(matches!(
            parse_link("vless://u@h:443?type=xhttp"),
            Err(LinkError::Unsupported(_))
        ));
    }

    #[test]
    fn trojan_ws_early_data() {
        let o = parse_link("trojan://pa%40ss@t.example:8443?type=ws&host=cdn.example&path=%2Fws%3Fed%3D2048&allowInsecure=1#T").unwrap();
        assert_eq!(o.str("password"), "pa@ss");
        assert_eq!(j(&o)["tls"], json!({"enabled":true,"insecure":true}));
        assert_eq!(
            j(&o)["transport"],
            json!({"type":"ws","path":"/ws","max_early_data":2048,"early_data_header_name":"Sec-WebSocket-Protocol","headers":{"Host":"cdn.example"}})
        );
    }

    #[test]
    fn vmess_v2rayn() {
        let body = r#"{"v":"2","ps":"VM","add":"1.2.3.4","port":"10086","id":"uuid-1","aid":"0","scy":"auto","net":"ws","type":"none","host":"h.example","path":"/p","tls":"tls","sni":"s.example"}"#;
        let o = parse_link(&format!("vmess://{}", STANDARD.encode(body))).unwrap();
        assert_eq!(
            (
                o.name(),
                o.server(),
                o.server_port(),
                o.str("uuid"),
                o.str("security")
            ),
            ("VM", "1.2.3.4", 10086, "uuid-1", "auto")
        );
        assert_eq!(
            j(&o)["tls"],
            json!({"enabled":true,"server_name":"s.example"})
        );
        assert_eq!(
            j(&o)["transport"],
            json!({"type":"ws","path":"/p","headers":{"Host":"h.example"}})
        );
    }

    #[test]
    fn hysteria2_obfs_and_ports() {
        let o = parse_link("hy2://secret@h.example:443?obfs=salamander&obfs-password=x&sni=s&insecure=1&mport=20000-30000#H").unwrap();
        assert_eq!(
            j(&o),
            json!({"type":"hysteria2","tag":"H","server":"h.example","server_port":443,"password":"secret",
                   "server_ports":["20000:30000"],"obfs":{"type":"salamander","password":"x"},
                   "tls":{"enabled":true,"server_name":"s","insecure":true}})
        );
    }

    #[test]
    fn socks_and_http() {
        let s = parse_link("socks5://user:pass@127.0.0.1:1080#S").unwrap();
        assert_eq!(
            (s.kind(), s.str("username"), s.str("password")),
            ("socks", "user", "pass")
        );
        let h = parse_link("https://proxy.example#H").unwrap();
        assert_eq!(
            (h.server_port(), j(&h)["tls"]["enabled"].clone()),
            (443, json!(true))
        );
    }

    #[test]
    fn subscription_base64_mixed() {
        let list = "trojan://p@a.example:443#A\nwireguard://x@b:1#B\n\nss://YWVzLTEyOC1nY206dGVzdA@c:1#C\n";
        let (ok, errs) = parse_subscription(&STANDARD.encode(list));
        assert_eq!(
            ok.iter().map(Outbound::name).collect::<Vec<_>>(),
            ["A", "C"]
        );
        assert_eq!(errs.len(), 1);
        assert_eq!(errs[0].1, LinkError::Unsupported("wireguard".into()));
    }
}
