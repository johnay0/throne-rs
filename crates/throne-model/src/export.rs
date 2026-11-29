//! Share-link export (`ExportToLink`, `src/configs/outbounds/*.cpp` and `src/configs/common/*.cpp`),
//! with the percent-encoding `QUrl::toString(QUrl::FullyEncoded)` produces.

use std::collections::BTreeMap;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use serde_json::{Map, Value};

use crate::Outbound;

type Obj = Map<String, Value>;

fn hex_val(c: u8) -> bool {
    c.is_ascii_hexdigit()
}

/// `QUrl::toPercentEncoding`: everything but ALPHA DIGIT `-._~` as `%XX`.
pub fn to_percent_encoding(s: &str) -> String {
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

/// Percent-encodes the bytes of `s` that `keep` rejects; a `%XX` escape already present is kept as written
/// (Qt's tolerant user input), a lone `%` becomes `%25`.
fn encode_component(s: &str, keep: impl Fn(u8) -> bool) -> String {
    let b = s.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c == b'%' && i + 2 < b.len() && hex_val(b[i + 1]) && hex_val(b[i + 2]) {
            out.push('%');
            out.push((b[i + 1] as char).to_ascii_uppercase());
            out.push((b[i + 2] as char).to_ascii_uppercase());
            i += 3;
            continue;
        }
        if c != b'%' && c.is_ascii() && !c.is_ascii_control() && c != b' ' && keep(c) {
            out.push(c as char);
        } else {
            out.push_str(&format!("%{c:02X}"));
        }
        i += 1;
    }
    out
}

/// Characters `QUrl` never leaves bare in FullyEncoded output.
fn always_encoded(c: u8) -> bool {
    matches!(
        c,
        b'"' | b'<' | b'>' | b'\\' | b'^' | b'`' | b'{' | b'|' | b'}'
    )
}

/// A query item value or key as `QUrlQuery::addQueryItem` stores it and FullyEncoded writes it.
fn query_part(s: &str) -> String {
    encode_component(s, |c| {
        !always_encoded(c) && !matches!(c, b'&' | b'=' | b'#' | b'[' | b']')
    })
}

/// A query value written as the bare key (`QUrlQuery` with a null value).
const BARE: &str = "\u{0}";

/// A URL being built the way the exporters build a `QUrl`.
#[derive(Default)]
pub(crate) struct UrlOut {
    scheme: String,
    user: Option<String>,
    password: Option<String>,
    host: String,
    port: Option<i64>,
    query: Vec<(String, String)>,
    fragment: Option<String>,
}

impl UrlOut {
    fn new(scheme: &str) -> Self {
        Self {
            scheme: scheme.to_owned(),
            ..Default::default()
        }
    }

    fn q(&mut self, key: &str, value: impl Into<String>) {
        self.query.push((key.to_owned(), value.into()));
    }

    fn q_bool(&mut self, key: &str, on: bool) {
        if on {
            self.q(key, "true");
        }
    }

    fn q_str(&mut self, key: &str, value: &str) {
        if !value.is_empty() {
            self.q(key, value);
        }
    }

    fn host_text(&self) -> String {
        let h = &self.host;
        if h.contains(':') {
            format!("[{h}]")
        } else {
            // QUrl::setHost lowercases.
            crate::to_ace_host(h).to_lowercase()
        }
    }

    /// `url.authority(QUrl::FullyEncoded)`.
    fn authority(&self) -> String {
        let mut out = String::new();
        if self.user.is_some() || self.password.is_some() {
            if let Some(u) = &self.user {
                out += &encode_component(u, |c| {
                    !always_encoded(c)
                        && !matches!(c, b':' | b'@' | b'/' | b'?' | b'#' | b'[' | b']')
                });
            }
            if let Some(p) = &self.password {
                out.push(':');
                out += &encode_component(p, |c| {
                    !always_encoded(c) && !matches!(c, b'@' | b'/' | b'?' | b'#' | b'[' | b']')
                });
            }
            out.push('@');
        }
        out += &self.host_text();
        if let Some(p) = self.port.filter(|p| *p >= 0) {
            out += &format!(":{p}");
        }
        out
    }

    /// `url.toString(QUrl::FullyEncoded)`.
    fn to_string_with(&self, ports_suffix: Option<&str>) -> String {
        let mut out = format!("{}://{}", self.scheme, self.authority());
        if let Some(s) = ports_suffix {
            out += s;
        }
        if !self.query.is_empty() {
            out.push('?');
            let items: Vec<String> = self
                .query
                .iter()
                .map(|(k, v)| {
                    if v == BARE {
                        query_part(k)
                    } else {
                        format!("{}={}", query_part(k), query_part(v))
                    }
                })
                .collect();
            out += &items.join("&");
        }
        if let Some(f) = &self.fragment {
            out.push('#');
            out += &encode_component(f, |c| {
                !always_encoded(c) && c != b'#' && c != b'[' && c != b']'
            });
        }
        out
    }

    fn finish(&self) -> String {
        self.to_string_with(None)
    }

    fn set_name(&mut self, bean: &Obj) {
        let name = s(bean, "tag");
        if !name.is_empty() {
            self.fragment = Some(name.to_owned());
        }
    }

    fn set_server(&mut self, bean: &Obj) {
        self.host = s(bean, "server").to_owned();
        self.port = Some(int(bean, "server_port"));
    }
}

fn s<'a>(o: &'a Obj, k: &str) -> &'a str {
    o.get(k).and_then(Value::as_str).unwrap_or_default()
}

fn b(o: &Obj, k: &str) -> bool {
    o.get(k).and_then(Value::as_bool).unwrap_or(false)
}

fn int(o: &Obj, k: &str) -> i64 {
    o.get(k).and_then(Value::as_i64).unwrap_or(0)
}

fn sub<'a>(o: &'a Obj, k: &str) -> std::borrow::Cow<'a, Obj> {
    match o.get(k).and_then(Value::as_object) {
        Some(m) => std::borrow::Cow::Borrowed(m),
        None => std::borrow::Cow::Owned(Obj::new()),
    }
}

fn list(o: &Obj, k: &str) -> Vec<String> {
    o.get(k)
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

/// `DialFields::ExportToLink` (via `outbound::ExportToLink`).
fn dial(u: &mut UrlOut, bean: &Obj) {
    u.q_bool("reuse_addr", b(bean, "reuse_addr"));
    u.q_str("connect_timeout", s(bean, "connect_timeout"));
    u.q_bool("tcp_fast_open", b(bean, "tcp_fast_open"));
    u.q_bool("tcp_multi_path", b(bean, "tcp_multi_path"));
    u.q_bool("udp_fragment", b(bean, "udp_fragment"));
    u.q_bool("quic_opener", b(bean, "quic_opener"));
    u.q_str("bind_interface", s(bean, "bind_interface"));
    u.q_str("inet4_bind_address", s(bean, "inet4_bind_address"));
    u.q_str("inet6_bind_address", s(bean, "inet6_bind_address"));
}

/// `pcsFromCertificateSha256`: base64 pins back to hex.
fn pcs(pins: &[String]) -> String {
    pins.iter()
        .filter_map(|p| STANDARD.decode(p.trim()).ok().filter(|r| r.len() == 32))
        .map(|r| r.iter().map(|x| format!("{x:02x}")).collect::<String>())
        .collect::<Vec<_>>()
        .join(",")
}

/// `ECH::ExportToLink`, as query items.
fn ech_items(tls: &Obj) -> Vec<(String, String)> {
    let mut u = UrlOut::default();
    let ech = sub(tls, "ech");
    if b(&ech, "enabled") {
        let b64: String = list(&ech, "config")
            .iter()
            .filter(|l| !l.contains("-----"))
            .map(|l| l.trim().to_owned())
            .collect();
        let server_name = s(&ech, "query_server_name");
        let resolver = s(&ech, "resolver");
        u.q("ech_enabled", "true");
        u.q_str("ech_config", &b64);
        u.q_str("ech_config_path", s(&ech, "config_path"));
        u.q_str("ech_server_name", server_name);
        if !server_name.is_empty() && !resolver.is_empty() {
            u.q("ech", format!("{server_name}+{resolver}"));
        } else if server_name.is_empty() && !b64.is_empty() {
            u.q("ech", b64.clone());
        } else if server_name.is_empty() && !resolver.is_empty() {
            u.q("ech", resolver);
        }
    }
    u.query
}

/// `TLS::ExportToLink` (with ECH, uTLS and REALITY), as query items.
fn tls_items(tls: &Obj) -> Vec<(String, String)> {
    let mut u = UrlOut::default();
    if !b(tls, "enabled") {
        return Vec::new();
    }
    let reality = sub(tls, "reality");
    u.q(
        "security",
        if b(&reality, "enabled") {
            "reality"
        } else {
            "tls"
        },
    );
    u.q_bool("disable_sni", b(tls, "disable_sni"));
    u.q_str("sni", s(tls, "server_name"));
    u.q_bool("allowInsecure", b(tls, "insecure"));
    let join = |k: &str, sep: &str| list(tls, k).join(sep);
    u.q_str("alpn", &join("alpn", ","));
    u.q_str("tls_min_version", s(tls, "min_version"));
    u.q_str("tls_max_version", s(tls, "max_version"));
    u.q_str("cs", &join("cipher_suites", ":"));
    u.q_str("tls_curve_preferences", &join("curve_preferences", ","));
    u.q_str("tls_certificate", &join("certificate", ","));
    u.q_str("tls_certificate_path", s(tls, "certificate_path"));
    u.q_str("pcs", &pcs(&list(tls, "certificate_sha256")));
    u.q_str(
        "tls_certificate_public_key_sha256",
        &join("certificate_public_key_sha256", ","),
    );
    u.q_str("tls_client_certificate", &join("client_certificate", ","));
    u.q_str(
        "tls_client_certificate_path",
        s(tls, "client_certificate_path"),
    );
    u.q_str("tls_client_key", &join("client_key", ","));
    u.q_str("tls_client_key_path", s(tls, "client_key_path"));
    if let Some(f) = tls.get("fragment").and_then(Value::as_bool) {
        u.q("tls_fragment", if f { "true" } else { "false" });
    }
    u.q_str(
        "tls_fragment_fallback_delay",
        s(tls, "fragment_fallback_delay"),
    );
    u.q_bool("tls_record_fragment", b(tls, "record_fragment"));
    if let Some(v) = tls.get("spoof_enabled").and_then(Value::as_bool) {
        u.q("tls_spoof_enabled", if v { "true" } else { "false" });
    }
    if !s(tls, "spoof").is_empty() {
        u.q("tls_spoof", s(tls, "spoof"));
        u.q_str("tls_spoof_method", s(tls, "spoof_method"));
    }
    if let Some(t) = tls.get("tls_tricks").and_then(Value::as_object) {
        u.q(
            "tls_tricks",
            if b(t, "mixedcase_sni") {
                "true"
            } else {
                "false"
            },
        );
    }
    u.query.extend(ech_items(tls));
    let utls = sub(tls, "utls");
    if b(&utls, "enabled") {
        u.q_str("fp", s(&utls, "fingerprint"));
    }
    if b(&reality, "enabled") {
        u.q("pbk", s(&reality, "public_key"));
        // An empty short ID is a null QString: QUrlQuery writes the bare key.
        let sid = s(&reality, "short_id");
        u.q("sid", if sid.is_empty() { BARE } else { sid });
    }
    u.query
}

/// `Transport::ExportToLink(tlsEnabled)`.
fn transport_items(t: &Obj, tls_enabled: bool) -> Vec<(String, String)> {
    let mut u = UrlOut::default();
    let kind = s(t, "type");
    if kind.is_empty() || kind == "tcp" {
        return Vec::new();
    }
    if kind == "http" && !tls_enabled {
        u.q("type", "tcp");
        u.q("headerType", "http");
    } else {
        u.q("type", kind);
    }
    // The bean keeps the ws Host header in `host`.
    let headers = sub(t, "headers");
    let host = if kind == "ws" {
        s(&headers, "Host").to_owned()
    } else {
        s(t, "host").to_owned()
    };
    u.q_str("host", &host);
    u.q_str("path", s(t, "path"));
    u.q_str("method", s(t, "method"));
    let pairs: Vec<String> = headers
        .iter()
        .filter(|(k, _)| !(kind == "ws" && k.as_str() == "Host"))
        .flat_map(|(k, v)| [k.clone(), v.as_str().unwrap_or_default().to_owned()])
        .collect();
    if !pairs.is_empty() {
        u.q("headers", pairs.join("|"));
    }
    u.q_str("idle_timeout", s(t, "idle_timeout"));
    u.q_str("ping_timeout", s(t, "ping_timeout"));
    if int(t, "max_early_data") > 0 {
        u.q("max_early_data", int(t, "max_early_data").to_string());
    }
    u.q_str("early_data_header_name", s(t, "early_data_header_name"));
    u.q_str("serviceName", s(t, "service_name"));
    u.query
}

/// `Multiplex::ExportToLink`.
fn mux_items(m: &Obj) -> Vec<(String, String)> {
    let mut u = UrlOut::default();
    let Some(enabled) = m.get("enabled").and_then(Value::as_bool) else {
        return Vec::new();
    };
    u.q("mux", if enabled { "true" } else { "false" });
    if enabled {
        u.q_str("mux_protocol", s(m, "protocol"));
        for (k, q) in [
            ("max_connections", "mux_max_connections"),
            ("min_streams", "mux_min_streams"),
            ("max_streams", "mux_max_streams"),
        ] {
            if int(m, k) > 0 {
                u.q(q, int(m, k).to_string());
            }
        }
        u.q_bool("mux_padding", b(m, "padding"));
        let brutal = sub(m, "brutal");
        if b(&brutal, "enabled") {
            u.q("brutal_enabled", "true");
            for (k, q) in [
                ("up_mbps", "brutal_up_mbps"),
                ("down_mbps", "brutal_down_mbps"),
            ] {
                if int(&brutal, k) > 0 {
                    u.q(q, int(&brutal, k).to_string());
                }
            }
        }
    }
    u.query
}

/// `QUICFields::ExportToLink`.
fn quic_items(bean: &Obj) -> Vec<(String, String)> {
    let mut u = UrlOut::default();
    u.q_str("quic_idle_timeout", s(bean, "idle_timeout"));
    u.q_str("quic_keep_alive_period", s(bean, "keep_alive_period"));
    u.q_str(
        "quic_stream_receive_window",
        s(bean, "stream_receive_window"),
    );
    u.q_str(
        "quic_connection_receive_window",
        s(bean, "connection_receive_window"),
    );
    if int(bean, "max_concurrent_streams") > 0 {
        u.q(
            "quic_max_concurrent_streams",
            int(bean, "max_concurrent_streams").to_string(),
        );
    }
    if int(bean, "initial_packet_size") > 0 {
        u.q(
            "quic_initial_packet_size",
            int(bean, "initial_packet_size").to_string(),
        );
    }
    if let Some(v) = bean
        .get("disable_path_mtu_discovery")
        .and_then(Value::as_bool)
    {
        u.q(
            "quic_disable_path_mtu_discovery",
            if v { "true" } else { "false" },
        );
    }
    u.query
}

/// The share link of a stored bean (`ExportToLink`), `None` for a type without one.
pub fn export_link(outbound: &Outbound) -> Option<String> {
    let bean = outbound.json();
    let link = match outbound.kind() {
        "socks" => socks(bean),
        "http" => http(bean),
        "shadowsocks" => shadowsocks(bean),
        "trojan" => trojan(bean),
        "vless" => vless(bean),
        "vmess" => vmess(bean),
        "tuic" => tuic(bean),
        "anytls" => anytls(bean),
        "naive" => naive(bean),
        "snell" => snell(bean),
        "mieru" => mieru(bean),
        "trusttunnel" => trusttunnel(bean),
        "tailscale" => tailscale(
            &crate::tailscale::Tailscale::from_json(bean)
                .unwrap_or_default()
                .to_json(),
        ),
        "shadowtls" => shadowtls(bean),
        "ssh" => ssh(bean),
        "hysteria" | "hysteria2" => hysteria(bean)?,
        "wireguard" => wireguard(bean),
        "dnstt" | "masterdns" => crate::dnstunnel::export_link(bean),
        _ if crate::xray::is_xray_bean(bean) => xray_vless(bean)?,
        _ => return None,
    };
    link.contains("://").then_some(link)
}

/// `ExportJsonLink`: the bean as compact JSON in a `throne://add/` link, for types without a share link.
pub fn export_json_link(outbound: &Outbound) -> String {
    let json = crate::xray::json::qt_compact(outbound.json());
    format!("throne://add/{}", URL_SAFE_NO_PAD.encode(json))
}

/// `queryLiteral`: a value written into a query as is, '%' and '+' escaped.
fn query_literal(s: &str) -> String {
    s.replace('%', "%25").replace('+', "%2B")
}

/// `mergeUrlQuery` of a sub-exporter's `toString(FullyEncoded)`: the value as `queryItems()` reads it back
/// (PrettyDecoded), which the final query encodes again.
fn merged(v: &str) -> String {
    crate::tls::LinkQuery::new(&format!("x={}", query_part(v))).value("x")
}

/// `xrayStreamSetting::ExportToLink` and the transport and security exporters it merges.
fn xray_stream_items(st: &crate::xray::XrayStream) -> Vec<(String, String)> {
    let mut q: Vec<(String, String)> = Vec::new();
    let mut add = |k: &str, v: String| q.push((k.to_owned(), v));
    if !st.network.is_empty() {
        add(
            "type",
            if st.network == "raw" {
                "tcp".into()
            } else {
                st.network.clone()
            },
        );
    }
    let shared = crate::xray::share_finalmask(&st.finalmask);
    if !shared.is_empty() {
        add("fm", query_literal(&crate::xray::json::qt_compact(&shared)));
    }
    let header = sub(&st.raw_settings, "header");
    if st.network == "raw" && s(&header, "type") == "http" {
        add("headerType", "http".into());
        let request = sub(&header, "request");
        let paths =
            crate::xray::json::array_strings(&crate::xray::json::array(request.get("path")));
        if !paths.is_empty() {
            add("path", paths.join(","));
        }
        let hosts = crate::xray::json::array_strings(&crate::xray::json::array(
            sub(&request, "headers").get("Host"),
        ));
        if !hosts.is_empty() {
            add("host", hosts.join(","));
        }
    }
    if !st.security.is_empty() {
        add("security", st.security.clone());
    }
    if st.security == "tls" {
        let t = &st.tls;
        add("sni", t.server_name.clone());
        for (k, v) in [
            ("pcs", &t.pinned_peer_cert_sha256),
            ("vcn", &t.verify_peer_cert_by_name),
        ] {
            if !v.is_empty() {
                add(k, v.clone());
            }
        }
        if !t.alpn.is_empty() {
            add("alpn", t.alpn.join(","));
        }
        for (k, v) in [
            ("fp", &t.fingerprint),
            ("cs", &t.cipher_suites),
            ("ech", &t.ech_config_list),
        ] {
            if !v.is_empty() {
                add(k, v.clone());
            }
        }
    }
    if st.security == "reality" {
        let r = &st.reality;
        add("sni", r.server_name.clone());
        for (k, v) in [
            ("fp", &r.fingerprint),
            ("pbk", &r.password),
            ("sid", &r.short_id),
            ("spx", &r.spider_x),
            ("pqv", &r.mldsa65_verify),
        ] {
            if !v.is_empty() {
                add(k, v.clone());
            }
        }
    }
    match st.network.as_str() {
        "xhttp" => {
            let x = &st.xhttp;
            for (k, v) in [("host", &x.host), ("path", &x.path), ("mode", &x.mode)] {
                if !v.is_empty() {
                    add(k, v.clone());
                }
            }
            let extra = sub(&x.export(), "extra").into_owned();
            if !extra.is_empty() {
                add(
                    "extra",
                    query_literal(&crate::xray::json::qt_compact(&extra)),
                );
            }
            if !x.headers.is_empty() {
                add("headers", query_literal(&x.headers.join("|")));
            }
        }
        "ws" | "httpupgrade" => {
            let w = if st.network == "ws" {
                &st.ws
            } else {
                &st.httpupgrade
            };
            if !w.host.is_empty() {
                add("host", w.host.clone());
            }
            if !w.path.is_empty() && w.path != "/" {
                add("path", w.path.clone());
            }
            if w.ed > 0 {
                add("ed", w.ed.to_string());
            }
            if !w.headers.is_empty() {
                add("headers", w.headers.join("|"));
            }
            if st.network == "ws" && w.heartbeat_period > 0 {
                add("heartbeat_period", w.heartbeat_period.to_string());
            }
        }
        "grpc" => {
            let g = &st.grpc;
            if !g.authority.is_empty() {
                add("authority", g.authority.clone());
            }
            if !g.service_name.is_empty() {
                add("serviceName", g.service_name.clone());
            }
            if g.multi_mode {
                add("mode", "multi".into());
            }
        }
        "kcp" => {
            add("mtu", st.kcp.values[0].to_string());
            add("tti", st.kcp.values[1].to_string());
        }
        _ => {}
    }
    q
}

/// `xrayMultiplex::ExportToLink`.
fn xray_mux_items(m: &crate::xray::XrayMux) -> Vec<(String, String)> {
    let mut q = Vec::new();
    if m.use_default {
        return q;
    }
    q.push((
        "mux".into(),
        if m.enabled { "true" } else { "false" }.into(),
    ));
    if !m.enabled {
        return q;
    }
    for (k, v) in [
        ("mux_concurrency", m.concurrency),
        ("mux_max_connections", m.max_connections),
        ("mux_xudp_concurrency", m.xudp_concurrency),
    ] {
        if let Some(v) = v {
            q.push((k.into(), v.to_string()));
        }
    }
    if !m.xudp_proxy_udp443.is_empty() {
        q.push(("mux_xudp_proxy_udp443".into(), m.xudp_proxy_udp443.clone()));
    }
    q
}

/// `xrayVless::ExportToLink`; XDRIVE has none (its storage secrets travel as JSON).
fn xray_vless(bean: &Obj) -> Option<String> {
    let v = crate::xray::XrayVless::load(bean);
    if v.stream.network.to_lowercase() == "xdrive" {
        return None;
    }
    let mut u = UrlOut::new("vless");
    u.user = Some(v.uuid.clone());
    u.host = v.server.clone();
    u.port = Some(v.server_port);
    if !v.name.is_empty() {
        u.fragment = Some(v.name.clone());
    }
    u.q("encryption", v.encryption.clone());
    u.q_str("flow", &v.flow);
    // Each sub-exporter's query is merged in through a FullyEncoded round trip.
    for (k, value) in xray_stream_items(&v.stream)
        .into_iter()
        .chain(xray_mux_items(&v.mux))
    {
        u.q(&k, merged(&value));
    }
    u.q_str("bind_interface", &v.bind_interface);
    // The query is set as `toString(FullyEncoded).replace('+', "%2B")` on the QUrl, whose own query
    // encoding leaves '[' and ']' bare.
    let link = u.finish();
    let (head, fragment) = match link.find('#') {
        Some(i) => link.split_at(i),
        None => (link.as_str(), ""),
    };
    let (base, query) = match head.find('?') {
        Some(i) => head.split_at(i),
        None => (head, ""),
    };
    let query = query
        .replace('+', "%2B")
        .replace("%5B", "[")
        .replace("%5D", "]");
    Some(format!("{base}{query}{}", decode_unreserved(fragment)))
}

/// QUrl decodes an escaped unreserved character (ALPHA DIGIT `-._~`) in the fragment it was given.
fn decode_unreserved(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16)
            && (v.is_ascii_alphanumeric() || matches!(v, b'-' | b'.' | b'_' | b'~'))
        {
            out.push(v as char);
            i += 3;
            continue;
        }
        let c = s[i..].chars().next().unwrap_or_default();
        out.push(c);
        i += c.len_utf8();
    }
    out
}

fn socks(bean: &Obj) -> String {
    let scheme = match s(bean, "version") {
        "4a" => "socks4a",
        "4" => "socks4",
        _ => "socks5",
    };
    let mut u = UrlOut::new(scheme);
    u.set_server(bean);
    u.set_name(bean);
    if !s(bean, "username").is_empty() {
        u.user = Some(s(bean, "username").to_owned());
    }
    if !s(bean, "password").is_empty() {
        u.password = Some(s(bean, "password").to_owned());
    }
    if b(bean, "uot") {
        u.q("uot", "1");
    }
    dial(&mut u, bean);
    u.finish()
}

fn http(bean: &Obj) -> String {
    let tls = sub(bean, "tls");
    let mut u = UrlOut::new(if b(&tls, "enabled") { "https" } else { "http" });
    u.set_server(bean);
    u.set_name(bean);
    if !s(bean, "username").is_empty() {
        u.user = Some(s(bean, "username").to_owned());
    }
    if !s(bean, "password").is_empty() {
        u.password = Some(s(bean, "password").to_owned());
    }
    u.q_str("path", s(bean, "path"));
    let headers = sub(bean, "headers");
    if !headers.is_empty() {
        // Bare commas separate the items, so a comma inside one goes out as %2C.
        let items: Vec<String> = headers
            .iter()
            .flat_map(|(k, v)| [k.clone(), v.as_str().unwrap_or_default().to_owned()])
            .map(|i| i.replace('%', "%25").replace(',', "%2C"))
            .collect();
        u.q("headers", items.join(","));
    }
    u.query.extend(tls_items(&tls));
    dial(&mut u, bean);
    u.finish()
}

fn shadowsocks(bean: &Obj) -> String {
    let mut u = UrlOut::new("ss");
    let method = s(bean, "method");
    let password = s(bean, "password");
    if method.starts_with("2022-") {
        u.user = Some(method.to_owned());
        u.password = Some(password.to_owned());
    } else {
        u.user = Some(URL_SAFE.encode(format!("{method}:{password}")));
    }
    u.set_server(bean);
    u.set_name(bean);
    let plugin = s(bean, "plugin");
    if !plugin.is_empty() {
        let mut text = plugin.to_owned();
        if !s(bean, "plugin_opts").is_empty() {
            text = format!("{text};{}", s(bean, "plugin_opts"));
        }
        u.q("plugin", to_percent_encoding(&text));
    }
    if b(bean, "udp_over_tcp") {
        u.q("uot", "1");
    }
    u.query.extend(mux_items(&sub(bean, "multiplex")));
    dial(&mut u, bean);
    u.finish()
}

fn trojan(bean: &Obj) -> String {
    let mut u = UrlOut::new("trojan");
    u.set_server(bean);
    u.set_name(bean);
    u.user = Some(s(bean, "password").to_owned());
    let tls = sub(bean, "tls");
    let tls_on = b(&tls, "enabled");
    if tls_on {
        u.query.extend(tls_items(&tls));
    }
    u.query
        .extend(transport_items(&sub(bean, "transport"), tls_on));
    u.query.extend(mux_items(&sub(bean, "multiplex")));
    dial(&mut u, bean);
    u.finish()
}

fn vless(bean: &Obj) -> String {
    let mut u = UrlOut::new("vless");
    u.user = Some(s(bean, "uuid").to_owned());
    u.set_server(bean);
    u.set_name(bean);
    u.q("encryption", "none");
    u.q_str("flow", s(bean, "flow"));
    let tls = sub(bean, "tls");
    u.query.extend(tls_items(&tls));
    u.query
        .extend(transport_items(&sub(bean, "transport"), b(&tls, "enabled")));
    u.query.extend(mux_items(&sub(bean, "multiplex")));
    let pe = s(bean, "packet_encoding");
    u.q("packetEncoding", if pe.is_empty() { "none" } else { pe });
    dial(&mut u, bean);
    u.finish()
}

/// `QUrlQuery::toString(QUrl::FullyEncoded)` of items.
fn query_string(items: &[(String, String)]) -> String {
    items
        .iter()
        .map(|(k, v)| format!("{}={}", query_part(k), query_part(v)))
        .collect::<Vec<_>>()
        .join("&")
}

fn vmess(bean: &Obj) -> String {
    let tls = sub(bean, "tls");
    let tls_on = b(&tls, "enabled");
    let transport = sub(bean, "transport");
    let kind = s(&transport, "type");
    let raw_http = kind == "http" && !tls_on;
    let network = if kind.is_empty() || kind == "tcp" || raw_http {
        "tcp"
    } else if kind == "http" {
        "h2"
    } else {
        kind
    };
    let path = if network == "grpc" {
        s(&transport, "service_name")
    } else {
        s(&transport, "path")
    };
    let host = if kind == "ws" {
        s(&sub(&transport, "headers"), "Host").to_owned()
    } else {
        s(&transport, "host").to_owned()
    };
    // What the V2RayN schema has no room for; other clients ignore the unknown key.
    let mut extra = transport_items(&transport, tls_on);
    extra.extend(mux_items(&sub(bean, "multiplex")));
    if b(bean, "global_padding") {
        extra.push(("globalPadding".into(), "true".into()));
    }
    if b(bean, "authenticated_length") {
        extra.push(("authenticatedLength".into(), "true".into()));
    }
    let pe = s(bean, "packet_encoding");
    if pe != "xudp" {
        extra.push((
            "packetEncoding".into(),
            if pe.is_empty() {
                "none".into()
            } else {
                pe.into()
            },
        ));
    }
    const V2RAYN_TLS: &[&str] = &["security", "sni", "allowInsecure", "alpn", "cs", "fp"];
    extra.extend(
        tls_items(&tls)
            .into_iter()
            .filter(|(k, _)| !V2RAYN_TLS.contains(&k.as_str())),
    );
    let mut d = UrlOut::default();
    dial(&mut d, bean);
    extra.extend(d.query);

    let security = s(bean, "security");
    let mut o: BTreeMap<&str, Value> = BTreeMap::new();
    o.insert("v", "2".into());
    o.insert("ps", s(bean, "tag").into());
    o.insert("add", s(bean, "server").into());
    o.insert("port", int(bean, "server_port").to_string().into());
    o.insert("id", s(bean, "uuid").into());
    o.insert("aid", int(bean, "alter_id").to_string().into());
    o.insert(
        "scy",
        (if security.is_empty() {
            "auto"
        } else {
            security
        })
        .into(),
    );
    o.insert("net", network.into());
    o.insert("type", (if raw_http { "http" } else { "none" }).into());
    o.insert("host", host.into());
    o.insert("path", path.into());
    o.insert("tls", (if tls_on { "tls" } else { "" }).into());
    o.insert("sni", s(&tls, "server_name").into());
    o.insert("alpn", list(&tls, "alpn").join(",").into());
    o.insert("fp", s(&sub(&tls, "utls"), "fingerprint").into());
    let suites = list(&tls, "cipher_suites");
    if !suites.is_empty() {
        o.insert("cs", suites.join(":").into());
    }
    if b(&tls, "insecure") {
        o.insert("allowInsecure", "1".into());
    }
    if !extra.is_empty() {
        o.insert("throneExtra", query_string(&extra).into());
    }
    let payload = serde_json::to_string(&o).unwrap_or_default();
    format!("vmess://{}", STANDARD.encode(payload))
}

fn tuic(bean: &Obj) -> String {
    let mut u = UrlOut::new("tuic");
    u.user = Some(s(bean, "uuid").to_owned());
    if !s(bean, "password").is_empty() {
        u.password = Some(s(bean, "password").to_owned());
    }
    u.set_server(bean);
    u.set_name(bean);
    u.q_str("congestion_control", s(bean, "congestion_control"));
    let over_stream = b(bean, "udp_over_stream");
    if !over_stream {
        u.q_str("udp_relay_mode", s(bean, "udp_relay_mode"));
    }
    u.q_bool("udp_over_stream", over_stream);
    u.q_bool("zero_rtt_handshake", b(bean, "zero_rtt_handshake"));
    u.q_str("heartbeat", s(bean, "heartbeat"));
    u.query.extend(tls_items(&sub(bean, "tls")));
    u.query.extend(quic_items(bean));
    dial(&mut u, bean);
    u.finish()
}

fn anytls(bean: &Obj) -> String {
    let mut u = UrlOut::new("anytls");
    u.user = Some(s(bean, "password").to_owned());
    u.set_server(bean);
    u.set_name(bean);
    u.q_str(
        "idle_session_check_interval",
        s(bean, "idle_session_check_interval"),
    );
    u.q_str("idle_session_timeout", s(bean, "idle_session_timeout"));
    if let Some(m) = bean
        .get("min_idle_session")
        .and_then(Value::as_i64)
        .filter(|m| *m >= 0)
    {
        u.q("min_idle_session", m.to_string());
    }
    u.query.extend(tls_items(&sub(bean, "tls")));
    dial(&mut u, bean);
    u.finish()
}

/// `naive::ExportToLink`.
fn naive(bean: &Obj) -> String {
    let quic = b(bean, "quic");
    let mut u = UrlOut::new(if quic { "naive+quic" } else { "naive+https" });
    u.user = Some(s(bean, "username").to_owned()).filter(|v| !v.is_empty());
    u.password = Some(s(bean, "password").to_owned()).filter(|v| !v.is_empty());
    u.host = s(bean, "server").to_owned();
    u.port = Some(int(bean, "server_port")).filter(|p| *p > 0);
    u.set_name(bean);
    let tls = sub(bean, "tls");
    u.q_str("sni", s(&tls, "server_name"));
    if let Some(headers) = bean.get("extra_headers").and_then(Value::as_object)
        && !headers.is_empty()
    {
        let lines: Vec<String> = headers
            .iter()
            .map(|(k, v)| format!("{k}:{}", v.as_str().unwrap_or_default()))
            .collect();
        // Pre-encoded: a literal '+' would read back as a space.
        u.q("extra-headers", to_percent_encoding(&lines.join("\r\n")));
    }
    let concurrency = int(bean, "insecure_concurrency");
    if concurrency > 0 {
        u.q("insecure-concurrency", concurrency.to_string());
    }
    if b(bean, "udp_over_tcp") {
        u.q("uot", "1");
    }
    if quic {
        u.q_str("congestion_control", s(bean, "quic_congestion_control"));
    }
    let certs = list(&tls, "certificate");
    if !certs.is_empty() {
        u.q("tls_certificate", certs.join(","));
    }
    u.q_str("tls_certificate_path", s(&tls, "certificate_path"));
    if let Some(f) = tls.get("fragment").and_then(Value::as_bool) {
        u.q("tls_fragment", if f { "true" } else { "false" });
    }
    u.query.extend(ech_items(&tls));
    dial(&mut u, bean);
    u.finish()
}

/// `tailscale::ExportToLink`: `ts://tailscale`, text values pre-encoded.
fn tailscale(bean: &Obj) -> String {
    let mut u = UrlOut::new("ts");
    u.host = "tailscale".into();
    u.set_name(bean);
    let enc = |k: &str| to_percent_encoding(s(bean, k));
    if !s(bean, "auth_key").is_empty() {
        u.q("auth_key", enc("auth_key"));
    }
    let control_url = if bean.contains_key("control_url") {
        enc("control_url")
    } else {
        to_percent_encoding("https://controlplane.tailscale.com")
    };
    if !control_url.is_empty() {
        u.q("control_url", control_url);
    }
    u.q_bool("ephemeral", b(bean, "ephemeral"));
    if !s(bean, "hostname").is_empty() {
        u.q("hostname", enc("hostname"));
    }
    u.q_bool("accept_routes", b(bean, "accept_routes"));
    u.q_str("exit_node", s(bean, "exit_node"));
    u.q_bool(
        "exit_node_allow_lan_access",
        b(bean, "exit_node_allow_lan_access"),
    );
    let routes = list(bean, "advertise_routes");
    if !routes.is_empty() {
        u.q("advertise_routes", to_percent_encoding(&routes.join(",")));
    }
    u.q_bool("advertise_exit_node", b(bean, "advertise_exit_node"));
    u.q_bool("global_dns", b(bean, "globalDNS"));
    u.finish()
}

/// `trusttunnel::ExportToLink`.
fn trusttunnel(bean: &Obj) -> String {
    let mut u = UrlOut::new("tt");
    u.user = Some(s(bean, "username").to_owned()).filter(|v| !v.is_empty());
    u.password = Some(s(bean, "password").to_owned()).filter(|v| !v.is_empty());
    u.set_server(bean);
    u.set_name(bean);
    u.q_bool("health_check", b(bean, "health_check"));
    if b(bean, "quic") {
        let cc = s(bean, "quic_congestion_control");
        u.q("congestion_control", if cc.is_empty() { "bbr" } else { cc });
    }
    u.q_str("custom_sni", s(bean, "custom_sni"));
    u.q_str("client_random", s(bean, "client_random"));
    u.q_str("client_random_auth_key", s(bean, "client_random_auth_key"));
    u.query.extend(tls_items(&sub(bean, "tls")));
    dial(&mut u, bean);
    u.finish()
}

/// `mieru::ExportToLink`: no authority port, every port a repeated `port` item with its `protocol`.
fn mieru(bean: &Obj) -> String {
    let mut u = UrlOut::new("mierus");
    u.user = Some(s(bean, "username").to_owned()).filter(|v| !v.is_empty());
    u.password = Some(s(bean, "password").to_owned()).filter(|v| !v.is_empty());
    u.host = s(bean, "server").to_owned();
    u.set_name(bean);
    u.q("profile", "default");
    let transport = s(bean, "transport");
    let protocol = if transport.is_empty() {
        "TCP".to_owned()
    } else {
        transport.to_uppercase()
    };
    let port = int(bean, "server_port");
    if port > 0 {
        u.q("port", port.to_string());
        u.q("protocol", protocol.clone());
    }
    for range in list(bean, "server_ports") {
        let range = range.trim();
        if !range.is_empty() {
            u.q("port", range);
            u.q("protocol", protocol.clone());
        }
    }
    u.q_str("multiplexing", s(bean, "multiplexing"));
    u.q_str("traffic-pattern", s(bean, "traffic_pattern"));
    dial(&mut u, bean);
    u.finish()
}

/// `snell::ExportToLink`.
fn snell(bean: &Obj) -> String {
    let mut u = UrlOut::new("snell");
    u.user = Some(s(bean, "psk").to_owned()).filter(|v| !v.is_empty());
    u.set_server(bean);
    u.set_name(bean);
    let version = bean.get("version").and_then(Value::as_i64).unwrap_or(4);
    u.q("version", version.to_string());
    u.q_str("userkey", s(bean, "userkey"));
    if b(bean, "reuse") {
        u.q("reuse", "1");
    }
    u.q_str("network", s(bean, "network"));
    if version == 6 {
        u.q_str("mode", s(bean, "mode"));
    } else {
        u.q_str("obfs", s(bean, "obfs_mode"));
        u.q_str("obfs-host", s(bean, "obfs_host"));
    }
    dial(&mut u, bean);
    u.finish()
}

fn shadowtls(bean: &Obj) -> String {
    let mut u = UrlOut::new("shadowtls");
    let version = bean.get("version").and_then(Value::as_i64).unwrap_or(1);
    if version > 1 && !s(bean, "password").is_empty() {
        u.password = Some(s(bean, "password").to_owned());
    }
    u.set_server(bean);
    u.set_name(bean);
    u.q("version", version.to_string());
    u.query.extend(tls_items(&sub(bean, "tls")));
    dial(&mut u, bean);
    u.finish()
}

fn ssh(bean: &Obj) -> String {
    let mut u = UrlOut::new("ssh");
    u.set_server(bean);
    u.set_name(bean);
    u.q_str("user", s(bean, "user"));
    u.q_str("password", s(bean, "password"));
    if !s(bean, "private_key").is_empty() {
        u.q(
            "private_key",
            STANDARD_NO_PAD.encode(s(bean, "private_key")),
        );
    }
    u.q_str("private_key_path", s(bean, "private_key_path"));
    u.q_str("private_key_passphrase", s(bean, "private_key_passphrase"));
    for key in ["host_key", "host_key_algorithms"] {
        let items = list(bean, key);
        if !items.is_empty() {
            let b64: Vec<String> = items.iter().map(|i| STANDARD_NO_PAD.encode(i)).collect();
            u.q(key, b64.join("-"));
        }
    }
    u.q_str("client_version", s(bean, "client_version"));
    dial(&mut u, bean);
    u.finish()
}

fn hysteria(bean: &Obj) -> Option<String> {
    // No hysteria2:// form carries realm.
    if bean.get("realm").is_some() {
        return None;
    }
    let v1 = s(bean, "type") == "hysteria";
    let mut u = UrlOut::new(if v1 { "hysteria" } else { "hysteria2" });
    u.host = s(bean, "server").to_owned();
    u.set_name(bean);
    let mut quic = quic_items(bean);
    if v1 {
        let obfs = s(bean, "obfs");
        if !obfs.is_empty() {
            u.q("obfsParam", to_percent_encoding(obfs));
        }
        if !s(bean, "auth_str").is_empty() {
            u.q("auth", s(bean, "auth_str"));
        } else if !s(bean, "auth").is_empty() {
            u.q("auth_base64", s(bean, "auth"));
        }
        let window = |k: &str| {
            s(bean, k)
                .trim()
                .parse::<u64>()
                .ok()
                .filter(|v| *v > 0)
                .map(|v| v.to_string())
        };
        if let Some(w) = window("connection_receive_window") {
            u.q("recv_window_conn", w);
            quic.retain(|(k, _)| k != "quic_connection_receive_window");
        }
        if let Some(w) = window("stream_receive_window") {
            u.q("recv_window", w);
            quic.retain(|(k, _)| k != "quic_stream_receive_window");
        }
        if b(bean, "disable_path_mtu_discovery") {
            u.q("disable_mtu_discovery", "true");
            quic.retain(|(k, _)| k != "quic_disable_path_mtu_discovery");
        }
    } else {
        let password = s(bean, "password");
        match password.split_once(':') {
            Some((user, pass)) => {
                u.user = Some(user.to_owned());
                u.password = Some(pass.to_owned());
            }
            None => u.user = Some(password.to_owned()),
        }
        let obfs = sub(bean, "obfs");
        if !s(&obfs, "password").is_empty() && !s(&obfs, "type").is_empty() {
            u.q("obfs", to_percent_encoding(s(&obfs, "type")));
            u.q("obfs-password", to_percent_encoding(s(&obfs, "password")));
            for k in ["min_packet_size", "max_packet_size"] {
                if int(&obfs, k) > 0 {
                    u.q(k, int(&obfs, k).to_string());
                }
            }
        }
        u.q_str("hop_interval_max", s(bean, "hop_interval_max"));
        u.q_str("bbr_profile", s(bean, "bbr_profile"));
        u.q_bool("disable_chrome_parrot", b(bean, "disable_chrome_parrot"));
    }
    for (k, q) in [("up_mbps", "upmbps"), ("down_mbps", "downmbps")] {
        if int(bean, k) > 0 {
            u.q(q, int(bean, k).to_string());
        }
    }
    u.q_str("hop_interval", s(bean, "hop_interval"));
    u.query.extend(tls_items(&sub(bean, "tls")));
    u.query.extend(quic);
    dial(&mut u, bean);
    let ports = list(bean, "server_ports");
    if ports.is_empty() {
        u.port = Some(int(bean, "server_port"));
        Some(u.finish())
    } else {
        let joined: Vec<String> = ports.iter().map(|p| p.replace(':', "-")).collect();
        Some(u.to_string_with(Some(&format!(":{}", joined.join(",")))))
    }
}

fn wireguard(bean: &Obj) -> String {
    let mut u = UrlOut::new("wg");
    let peer = bean
        .get("peers")
        .and_then(Value::as_array)
        .and_then(|p| p.first())
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    u.host = s(&peer, "address").to_owned();
    u.port = Some(int(&peer, "port"));
    u.set_name(bean);
    u.q_str("private_key", s(bean, "private_key"));
    let address = list(bean, "address");
    if !address.is_empty() {
        u.q("local_address", address.join("-"));
    }
    let mtu = bean.get("mtu").and_then(Value::as_i64).unwrap_or(0);
    if mtu > 0 && mtu != 1420 {
        u.q("mtu", mtu.to_string());
    }
    u.q_bool("use_system_interface", b(bean, "system"));
    if int(bean, "worker_count") > 0 {
        u.q("workers", int(bean, "worker_count").to_string());
    }
    u.q_str("udp_timeout", s(bean, "udp_timeout"));
    let a = sub(bean, "amnezia_wg");
    if !a.is_empty() {
        u.q("enable_amnezia", "true");
        for k in ["jc", "jmin", "jmax", "s1", "s2", "s3", "s4"] {
            if int(&a, k) > 0 {
                u.q(k, int(&a, k).to_string());
            }
        }
        for k in [
            "h1",
            "h2",
            "h3",
            "h4",
            "i1",
            "i2",
            "i3",
            "i4",
            "i5",
            "header_protection_key",
            "content_padding_addition",
            "rekey_after_time",
            "rekey_timeout",
            "reject_after_time",
            "keepalive_timeout",
            "max_handshake_attempts",
        ] {
            u.q_str(k, s(&a, k));
        }
        u.q_bool("random_trailers", b(&a, "random_trailers"));
        u.q_bool("disable_cookies", b(&a, "disable_cookies"));
    }
    dial(&mut u, bean);
    u.q_str("public_key", s(&peer, "public_key"));
    u.q_str("pre_shared_key", s(&peer, "pre_shared_key"));
    if let Some(r) = peer
        .get("reserved")
        .and_then(Value::as_array)
        .filter(|r| !r.is_empty())
    {
        let parts: Vec<String> = r
            .iter()
            .map(|v| v.as_i64().unwrap_or(0).to_string())
            .collect();
        u.q("reserved", parts.join("-"));
    }
    match peer.get("persistent_keepalive_interval") {
        Some(Value::Number(n)) => u.q("persistent_keepalive_interval", n.to_string()),
        Some(Value::String(t)) if !t.is_empty() => u.q("persistent_keepalive_interval", t.clone()),
        _ => {}
    }
    u.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xray_vless_links_as_1_4_5_writes_them() {
        // From the import corpus: 1.4.5's GET /v1/profiles/{id}/config for these links.
        let link = "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls&flow=xtls-rprx-vision-udp443#vision%20udp443";
        let o = crate::parse_link(link).unwrap();
        assert_eq!(
            export_link(&o).unwrap(),
            "vless://11111111-2222-3333-4444-555555555555@example.com:443?encryption=none&flow=xtls-rprx-vision-udp443&type=tcp&security=tls&sni=#vision%20udp443"
        );
        let kcp = crate::parse_link(
            "vless://11111111-2222-3333-4444-555555555555@k.example.com:443?type=kcp&mtu=1200&tti=20&headerType=wechat-video&seed=s33d#kcp%20legacy",
        )
        .unwrap();
        assert_eq!(
            export_link(&kcp).unwrap(),
            "vless://11111111-2222-3333-4444-555555555555@k.example.com:443?encryption=none&type=kcp&fm=%7B%22udp%22:[%7B%22settings%22:%7B%22value%22:%22s33d%22%7D,%22type%22:%22mkcp-legacy%22%7D,%7B%22settings%22:%7B%22header%22:%22wechat%22%7D,%22type%22:%22mkcp-legacy%22%7D]%7D&security=none&mtu=1200&tti=20#kcp%20legacy"
        );
    }

    #[test]
    fn xdrive_has_only_a_json_link() {
        let bean = serde_json::json!({"protocol": "vless", "settings": {"address": "0.0.0.0", "port": 443, "id": "u", "encryption": "x"},
            "streamSettings": {"network": "xdrive", "security": "none"}});
        let o = Outbound::from_json(bean.as_object().unwrap().clone());
        assert_eq!(export_link(&o), None);
        let json = export_json_link(&o);
        let payload = json.strip_prefix("throne://add/").unwrap();
        let decoded: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap();
        assert_eq!(decoded, bean);
    }
}
