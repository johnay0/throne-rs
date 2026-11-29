//! Outbound `Build()` per type, ported from `src/configs/outbounds/*.cpp` and the shared blocks in
//! `src/configs/common` (Outbound, DialFields, TLS/uTLS/Reality/ECH, Transport, Multiplex, QUICFields).
//!
//! Each builder reads the stored bean the way the bean's `ParseFromJson` does (so keys a bean does not
//! know are dropped, defaults apply, and Qt's lenient conversions hold) and emits what its `Build()`
//! emits, global presets included.

use serde_json::{Map, Value, json};
use throne_model::{Outbound, Settings};

use crate::BuildError;
use crate::net::to_ace_host;

type Obj = Map<String, Value>;

// ---- Qt-style readers: a missing or mistyped value reads as the type's default -------------------

fn s(o: &Obj, k: &str) -> String {
    o.get(k)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

fn b(o: &Obj, k: &str) -> bool {
    o.get(k).and_then(Value::as_bool).unwrap_or(false)
}

/// `QJsonValue::toInt`: integral numbers only, else 0.
fn i(o: &Obj, k: &str) -> i64 {
    o.get(k)
        .and_then(Value::as_f64)
        .filter(|f| f.fract() == 0.0 && f.abs() < 2_147_483_648.0)
        .map_or(0, |f| f as i64)
}

fn obj(o: &Obj, k: &str) -> Obj {
    o.get(k)
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default()
}

/// `JsonStringList`: a bare string is one item; non-string items are dropped.
fn list(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
        _ => Vec::new(),
    }
}

/// `tlsPemLines`: every item split into its non-empty lines.
fn pem_lines(v: Option<&Value>) -> Vec<String> {
    list(v)
        .iter()
        .flat_map(|item| {
            item.split('\n')
                .filter(|l| !l.is_empty())
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .collect()
}

fn put_str(out: &mut Obj, k: &str, v: &str) {
    if !v.is_empty() {
        out.insert(k.into(), v.into());
    }
}

fn put_list(out: &mut Obj, k: &str, v: &[String]) {
    if !v.is_empty() {
        out.insert(k.into(), v.to_vec().into());
    }
}

// ---- outbound base + dial fields -------------------------------------------------------------------

/// `outbound::ParseFromJson` + `outbound::Build` (the custom TLS fragment is added by the caller).
fn base(bean: &Obj) -> Obj {
    let mut out = Obj::new();
    put_str(&mut out, "server", &to_ace_host(&s(bean, "server")));
    let port = i(bean, "server_port");
    if port > 0 {
        out.insert("server_port".into(), port.into());
    }
    out.extend(dial_fields(bean));
    out
}

/// `DialFields::Build`: flags written when on, text when set.
fn dial_fields(bean: &Obj) -> Obj {
    let mut out = Obj::new();
    for k in [
        "reuse_addr",
        "tcp_fast_open",
        "tcp_multi_path",
        "udp_fragment",
        "quic_opener",
    ] {
        if b(bean, k) {
            out.insert(k.into(), true.into());
        }
    }
    put_str(
        &mut out,
        "connect_timeout",
        s(bean, "connect_timeout").trim(),
    );
    put_str(&mut out, "bind_interface", &s(bean, "bind_interface"));
    put_str(
        &mut out,
        "inet4_bind_address",
        s(bean, "inet4_bind_address").trim(),
    );
    put_str(
        &mut out,
        "inet6_bind_address",
        s(bean, "inet6_bind_address").trim(),
    );
    out
}

// ---- TLS ---------------------------------------------------------------------------------------------

/// `TLS` after `ParseFromJson` (absent object = defaults), enough to build it and to decide the fragment.
struct Tls {
    obj: Obj,
    enabled: bool,
    fragment: bool,
    fragment_unspecified: bool,
    spoof_enabled: bool,
    spoof_unspecified: bool,
    tls_tricks: bool,
    tls_tricks_unspecified: bool,
}

impl Tls {
    fn parse(bean: &Obj) -> Self {
        let present = bean
            .get("tls")
            .and_then(Value::as_object)
            .filter(|o| !o.is_empty());
        let obj = present.cloned().unwrap_or_default();
        let has = |k: &str| present.is_some() && obj.contains_key(k);
        Tls {
            enabled: b(&obj, "enabled"),
            fragment: b(&obj, "fragment"),
            fragment_unspecified: !has("fragment"),
            spoof_enabled: b(&obj, "spoof_enabled"),
            spoof_unspecified: !has("spoof_enabled"),
            tls_tricks: obj
                .get("tls_tricks")
                .and_then(Value::as_object)
                .is_some_and(|t| b(t, "mixedcase_sni")),
            tls_tricks_unspecified: !has("tls_tricks"),
            obj,
        }
    }

    fn fragment_effectively_on(&self, st: &Settings) -> bool {
        self.fragment || (self.fragment_unspecified && st.fragment_default_on)
    }

    fn spoof_effectively_on(&self, st: &Settings) -> bool {
        if !self.spoof_unspecified {
            return self.spoof_enabled;
        }
        // A profile that carries its own SNI predates the tri-state and stays on.
        !s(&self.obj, "spoof").is_empty() || st.tls_spoof_default_on
    }

    /// `TLS::Build`; empty when TLS is off.
    fn build(&self, st: &Settings, utls_supported: bool) -> Result<Obj, BuildError> {
        if !self.enabled {
            return Ok(Obj::new());
        }
        let t = &self.obj;
        let mut out = Obj::new();
        out.insert("enabled".into(), true.into());
        let disable_sni = b(t, "disable_sni");
        if disable_sni {
            out.insert("disable_sni".into(), true.into());
        }
        let server_name = s(t, "server_name");
        put_str(&mut out, "server_name", &to_ace_host(&server_name));
        if b(t, "insecure") || st.skip_cert {
            out.insert("insecure".into(), true.into());
        }
        put_list(&mut out, "alpn", &list(t.get("alpn")));
        put_str(&mut out, "min_version", s(t, "min_version").trim());
        put_str(&mut out, "max_version", s(t, "max_version").trim());
        for k in ["cipher_suites", "curve_preferences"] {
            put_list(&mut out, k, &list(t.get(k)));
        }
        put_list(&mut out, "certificate", &pem_lines(t.get("certificate")));
        put_str(&mut out, "certificate_path", &s(t, "certificate_path"));
        for k in ["certificate_sha256", "certificate_public_key_sha256"] {
            put_list(&mut out, k, &list(t.get(k)));
        }
        put_list(
            &mut out,
            "client_certificate",
            &pem_lines(t.get("client_certificate")),
        );
        put_str(
            &mut out,
            "client_certificate_path",
            &s(t, "client_certificate_path"),
        );
        put_list(&mut out, "client_key", &pem_lines(t.get("client_key")));
        put_str(&mut out, "client_key_path", &s(t, "client_key_path"));
        // The "custom" implementation is emitted at the dialer level instead.
        if self.fragment_effectively_on(st) && st.fragment_implementation != "custom" {
            out.insert("fragment".into(), true.into());
            put_str(
                &mut out,
                "fragment_fallback_delay",
                s(t, "fragment_fallback_delay").trim(),
            );
        }
        if b(t, "record_fragment") {
            out.insert("record_fragment".into(), true.into());
        }
        let reality = obj(t, "reality");
        let reality_enabled = b(&reality, "enabled");
        let public_key = s(&reality, "public_key").trim().to_owned();
        let spoof = s(t, "spoof");
        let preset = st.tls_spoof.trim();
        // The global preset stays off where the core would refuse it.
        let preset_refused = reality_enabled
            || !public_key.is_empty()
            || disable_sni
            || (!server_name.is_empty()
                && spoof_server_name_problem(preset, &to_ace_host(&server_name)));
        if self.spoof_effectively_on(st) && (!spoof.is_empty() || !preset_refused) {
            let sni = if spoof.is_empty() {
                preset.to_owned()
            } else {
                spoof
            };
            if !sni.is_empty() {
                out.insert("spoof".into(), sni.into());
                let own = s(t, "spoof_method").trim().to_owned();
                let method = if own.is_empty() {
                    st.tls_spoof_method.trim().to_owned()
                } else {
                    own
                };
                put_str(&mut out, "spoof_method", &method);
            }
        }
        if self.tls_tricks || (self.tls_tricks_unspecified && st.tls_tricks_default_on) {
            out.insert("tls_tricks".into(), json!({"mixedcase_sni": true}));
        }
        // ECH: everything but the resolver.
        let ech = obj(t, "ech");
        if b(&ech, "enabled") {
            let mut e = Obj::new();
            e.insert("enabled".into(), true.into());
            put_list(&mut e, "config", &ech_config(ech.get("config")));
            put_str(&mut e, "config_path", &s(&ech, "config_path"));
            put_str(
                &mut e,
                "query_server_name",
                &to_ace_host(&s(&ech, "query_server_name")),
            );
            out.insert("ech".into(), e.into());
        }
        // uTLS, with the global default fingerprint; "unsafe" turns it off.
        let utls = obj(t, "utls");
        if let Some(u) = build_utls(&utls, st, utls_supported) {
            out.insert("utls".into(), u.into());
        } else if reality_enabled {
            out.insert(
                "utls".into(),
                json!({"enabled": true, "fingerprint": "random"}),
            );
        }
        // Reality: the key always, the short ID only when it is even-length hex of at most 8 bytes.
        if !public_key.is_empty() || reality_enabled {
            let short_id = s(&reality, "short_id").trim().to_owned();
            let mut r = Obj::new();
            r.insert("enabled".into(), true.into());
            r.insert("public_key".into(), public_key.into());
            let valid = short_id.len() <= 16
                && short_id.len().is_multiple_of(2)
                && short_id.bytes().all(|c| c.is_ascii_hexdigit());
            if !valid {
                return Err(BuildError::Refused(
                    "The REALITY short ID is invalid: it must be at most 16 hexadecimal characters, an even number of them.".into(),
                ));
            }
            put_str(&mut r, "short_id", &short_id);
            out.insert("reality".into(), r.into());
        }
        Ok(out)
    }
}

/// `ECH::NormalizeConfig` keeps PEM text as it is; anything else is left for the core to decode.
fn ech_config(v: Option<&Value>) -> Vec<String> {
    pem_lines(v)
}

/// What `collectEchQueryName` records for a hop whose ECH list the core fetches over DNS (ECH on, no static
/// config): the name it queries, and the hop's own resolver when `ParseDnsAddress` takes it and it is not dhcp.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EchNeed {
    pub name: String,
    pub resolver: Option<String>,
}

/// `collectEchQueryName` for one sing-box hop.
pub(crate) fn ech_need(o: &Outbound) -> Option<EchNeed> {
    // `HasTLS()`.
    let kind = o.kind();
    if !matches!(
        kind,
        "anytls"
            | "http"
            | "hysteria"
            | "hysteria2"
            | "masque"
            | "naive"
            | "shadowtls"
            | "trojan"
            | "trusttunnel"
            | "tuic"
            | "vless"
            | "vmess"
    ) {
        return None;
    }
    let bean = o.json();
    let tls = obj(bean, "tls");
    // MASQUE always runs TLS, and a Naive bean starts with it on.
    let enabled = match kind {
        "masque" => true,
        "naive" => tls.get("enabled").is_none_or(|v| v.as_bool() == Some(true)),
        _ => b(&tls, "enabled"),
    };
    let ech = obj(&tls, "ech");
    if !enabled || !b(&ech, "enabled") {
        return None;
    }
    // `NormalizeConfig`: base64 lines without a PEM block count only when they join to something.
    let config = ech_config(ech.get("config"));
    let has_config = if config.iter().any(|l| l.contains("-----BEGIN")) {
        !config.is_empty()
    } else {
        !config.concat().trim().is_empty()
    };
    if has_config || !s(&ech, "config_path").is_empty() {
        return None;
    }
    // The core queries query_server_name when set, else the TLS server name, else the dial host.
    let mut name = s(&ech, "query_server_name");
    if name.is_empty() {
        name = s(&tls, "server_name");
    }
    if name.is_empty() {
        name = s(bean, "server");
    }
    let name = to_ace_host(name.trim());
    let is_ip = name.parse::<std::net::IpAddr>().is_ok()
        || name
            .split_once('%')
            .is_some_and(|(a, _)| a.parse::<std::net::Ipv6Addr>().is_ok());
    if name.is_empty() || is_ip {
        return None;
    }
    let resolver = s(&ech, "resolver");
    let usable = crate::dns::parse_dns_address(&resolver).is_ok_and(|a| a.kind != "dhcp");
    Some(EchNeed {
        name,
        resolver: usable.then_some(resolver),
    })
}

/// `Checks::SpoofServerName`: the preset is refused when the SNI is not a domain or equals the spoof.
fn spoof_server_name_problem(spoof: &str, server_name: &str) -> bool {
    let fake = spoof.trim();
    if fake.is_empty() {
        return false;
    }
    let mut name = server_name.trim();
    if let Some(inner) = name.strip_prefix('[').and_then(|n| n.strip_suffix(']')) {
        name = inner;
    }
    let is_ip = name
        .split_once('%')
        .map_or(name, |(a, _)| a)
        .parse::<std::net::IpAddr>()
        .is_ok();
    name.is_empty() || is_ip || fake.eq_ignore_ascii_case(name)
}

/// `uTLS::Build`.
fn build_utls(utls: &Obj, st: &Settings, supported: bool) -> Option<Obj> {
    if !supported {
        return None;
    }
    let enabled = b(utls, "enabled");
    let fingerprint = s(utls, "fingerprint");
    let mut out = Obj::new();
    if enabled {
        out.insert("enabled".into(), true.into());
        put_str(&mut out, "fingerprint", &fingerprint);
    }
    if (!enabled || fingerprint.is_empty()) && !st.utls_fingerprint.is_empty() {
        out.insert("enabled".into(), true.into());
        out.insert("fingerprint".into(), st.utls_fingerprint.clone().into());
    }
    if out.get("fingerprint").and_then(Value::as_str) == Some("unsafe") || out.is_empty() {
        return None;
    }
    Some(out)
}

/// `TlsForTransport`: sing-quic refuses a uTLS config unless REALITY needs it.
fn tls_for_transport(mut tls: Obj, transport_type: &str) -> Obj {
    if transport_type == "quic" && !tls.contains_key("reality") {
        tls.remove("utls");
    }
    tls
}

// ---- transport ---------------------------------------------------------------------------------------

/// `Transport::ParseFromJson` + `Build`; returns the transport type and its object (empty for none).
fn transport(bean: &Obj) -> (String, Obj) {
    let t = obj(bean, "transport");
    if t.is_empty() {
        return (String::new(), Obj::new());
    }
    let kind = {
        let k = s(&t, "type").trim().to_lowercase();
        if k == "websocket" { "ws".to_owned() } else { k }
    };
    let mut host = match t.get("host") {
        Some(Value::Array(a)) => a
            .iter()
            .map(|v| v.as_str().unwrap_or_default())
            .collect::<Vec<_>>()
            .join(","),
        Some(v) => v.as_str().unwrap_or_default().to_owned(),
        None => String::new(),
    };
    let path = s(&t, "path");
    let method = s(&t, "method").trim().to_owned();
    // Headers as name/value pairs; a WebSocket Host header is the host.
    let mut headers: Vec<(String, String)> = Vec::new();
    if let Some(Value::Object(h)) = t.get("headers") {
        let mut h = h.clone();
        if kind == "ws"
            && let Some(hv) = h.remove("Host")
        {
            match hv {
                Value::String(v) => host = v,
                Value::Array(a) => {
                    if let Some(first) = a.iter().find_map(Value::as_str) {
                        host = first.to_owned();
                    }
                }
                _ => {}
            }
        }
        let mut keys: Vec<_> = h.keys().cloned().collect();
        keys.sort();
        headers = keys
            .into_iter()
            .map(|k| (k.clone(), h[&k].as_str().unwrap_or_default().to_owned()))
            .collect();
    }
    let idle_timeout = s(&t, "idle_timeout").trim().to_owned();
    let ping_timeout = s(&t, "ping_timeout").trim().to_owned();
    let max_early_data = i(&t, "max_early_data");
    let early_data_header_name = s(&t, "early_data_header_name");
    let service_name = s(&t, "service_name");
    if kind.is_empty() || kind == "tcp" {
        return (kind, Obj::new());
    }
    // ExportToJson
    let mut out = Obj::new();
    out.insert("type".into(), kind.clone().into());
    if let Some((p, ed)) = path
        .split_once("?ed=")
        .map(|(a, b)| (a.to_owned(), b.to_owned()))
    {
        out.insert("path".into(), p.clone().into());
        out.insert(
            "max_early_data".into(),
            ed.trim().parse::<i32>().unwrap_or(0).into(),
        );
        out.insert(
            "early_data_header_name".into(),
            "Sec-WebSocket-Protocol".into(),
        );
    } else {
        put_str(&mut out, "path", &path);
        if max_early_data > 0 {
            out.insert("max_early_data".into(), max_early_data.into());
        }
        put_str(&mut out, "early_data_header_name", &early_data_header_name);
    }
    put_str(&mut out, "method", &method);
    if !headers.is_empty() {
        out.insert(
            "headers".into(),
            headers
                .iter()
                .map(|(k, v)| (k.clone(), Value::from(v.clone())))
                .collect::<Obj>()
                .into(),
        );
    }
    if !host.is_empty() {
        if kind == "http" || kind == "httpupgrade" {
            out.insert("host".into(), to_ace_host(&host).into());
        }
        if kind == "ws" {
            let mut h = out
                .get("headers")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            h.insert("Host".into(), to_ace_host(&host).into());
            out.insert("headers".into(), h.into());
        }
    }
    put_str(&mut out, "idle_timeout", &idle_timeout);
    put_str(&mut out, "ping_timeout", &ping_timeout);
    put_str(&mut out, "service_name", &service_name);
    // Build: http takes a host list; each type keeps only the keys the core decodes for it.
    if kind == "http"
        && let Some(h) = out
            .get("host")
            .and_then(Value::as_str)
            .filter(|h| h.contains(','))
    {
        let hosts: Vec<String> = h
            .split(',')
            .map(str::trim)
            .filter(|x| !x.is_empty())
            .map(str::to_owned)
            .collect();
        out.insert("host".into(), hosts.into());
    }
    let allowed: Option<&[&str]> = match kind.as_str() {
        "http" => Some(&[
            "host",
            "path",
            "method",
            "headers",
            "idle_timeout",
            "ping_timeout",
        ]),
        "ws" => Some(&[
            "path",
            "headers",
            "max_early_data",
            "early_data_header_name",
        ]),
        "quic" => Some(&[]),
        "grpc" => Some(&[
            "service_name",
            "idle_timeout",
            "ping_timeout",
            "permit_without_stream",
        ]),
        "httpupgrade" => Some(&["host", "path", "headers"]),
        _ => None,
    };
    if let Some(keys) = allowed {
        out.retain(|k, _| k == "type" || keys.contains(&k.as_str()));
    }
    (kind, out)
}

// ---- multiplex ---------------------------------------------------------------------------------------

/// `Multiplex::Build`: the profile's own settings over the preset, or the preset when it keeps the default.
fn multiplex(bean: &Obj, st: &Settings) -> Option<Obj> {
    let m = bean
        .get("multiplex")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let unspecified = m.is_empty() || !m.contains_key("enabled");
    let enabled = b(&m, "enabled");
    if !(enabled || (unspecified && st.mux_default_on)) {
        return None;
    }
    let protocol = s(&m, "protocol");
    let (max_connections, min_streams, max_streams) = (
        i(&m, "max_connections"),
        i(&m, "min_streams"),
        i(&m, "max_streams"),
    );
    let padding = b(&m, "padding");
    let brutal = obj(&m, "brutal");
    let brutal_on = b(&brutal, "enabled");
    // MuxSettings::Preset
    let mut proto = st.mux_protocol.clone();
    let mut by_connections = st.mux_mode == "max_connections";
    let (mut p_streams, mut p_conns, mut p_min) = (
        st.mux_concurrency,
        st.mux_max_connections,
        st.mux_min_streams,
    );
    let (mut p_padding, mut p_brutal, mut up, mut down) = (
        st.mux_padding,
        st.mux_brutal,
        st.mux_brutal_up_mbps,
        st.mux_brutal_down_mbps,
    );
    let has_own = !protocol.is_empty()
        || max_connections > 0
        || min_streams > 0
        || max_streams > 0
        || padding
        || brutal_on;
    if !unspecified && enabled && has_own {
        // CustomSettings
        if !protocol.is_empty() {
            proto = protocol;
        }
        if max_connections > 0 {
            by_connections = true;
            p_conns = max_connections;
            p_min = min_streams;
        } else if max_streams > 0 {
            by_connections = false;
            p_streams = max_streams;
        }
        p_padding = padding;
        p_brutal = brutal_on;
        if brutal_on {
            up = i(&brutal, "up_mbps");
            down = i(&brutal, "down_mbps");
        }
    }
    let mut out = Obj::new();
    out.insert("enabled".into(), true.into());
    put_str(&mut out, "protocol", &proto);
    if by_connections {
        if p_conns > 0 {
            out.insert("max_connections".into(), p_conns.into());
        }
        if p_min > 0 {
            out.insert("min_streams".into(), p_min.into());
        }
    } else if p_streams > 0 {
        out.insert("max_streams".into(), p_streams.into());
    }
    if p_padding {
        out.insert("padding".into(), true.into());
    }
    if p_brutal {
        out.insert("brutal".into(), json!({"enabled": true, "up_mbps": if up <= 0 { 1 } else { up }, "down_mbps": if down <= 0 { 1 } else { down }}));
    }
    Some(out)
}

// ---- QUIC fields -------------------------------------------------------------------------------------

/// `memoryBytesText`.
fn memory_bytes_text(o: &Obj, k: &str) -> String {
    match o.get(k) {
        Some(Value::Number(n)) => n
            .as_f64()
            .filter(|f| *f >= 0.0)
            .map(|f| format!("{}", f as i64))
            .unwrap_or_default(),
        Some(v) => v.as_str().unwrap_or_default().to_owned(),
        None => String::new(),
    }
}

/// `memoryBytesJson`: a plain byte count as a number, a size such as 8m as text.
fn memory_bytes_json(text: &str) -> Value {
    if !text.is_empty()
        && text.bytes().all(|c| c.is_ascii_digit())
        && let Ok(n) = text.parse::<i64>()
    {
        return n.into();
    }
    text.into()
}

#[derive(Default)]
struct Quic {
    idle_timeout: String,
    keep_alive_period: String,
    stream_receive_window: String,
    connection_receive_window: String,
    max_concurrent_streams: i64,
    initial_packet_size: i64,
    disable_path_mtu_discovery: bool,
    disable_path_mtu_discovery_unspecified: bool,
}

impl Quic {
    fn parse(bean: &Obj) -> Self {
        Quic {
            idle_timeout: s(bean, "idle_timeout").trim().to_owned(),
            keep_alive_period: s(bean, "keep_alive_period").trim().to_owned(),
            stream_receive_window: memory_bytes_text(bean, "stream_receive_window"),
            connection_receive_window: memory_bytes_text(bean, "connection_receive_window"),
            max_concurrent_streams: i(bean, "max_concurrent_streams"),
            initial_packet_size: i(bean, "initial_packet_size"),
            disable_path_mtu_discovery: b(bean, "disable_path_mtu_discovery"),
            disable_path_mtu_discovery_unspecified: !bean
                .contains_key("disable_path_mtu_discovery"),
        }
    }

    /// `QUICFields::Build`: own values, else the HTTP/2 & QUIC preset; merged into the outbound.
    fn build_into(&self, out: &mut Obj, st: &Settings) {
        let pick = |own: &str, preset: &str| {
            if own.is_empty() {
                preset.trim().to_owned()
            } else {
                own.to_owned()
            }
        };
        put_str(
            out,
            "idle_timeout",
            &pick(&self.idle_timeout, &st.h2_idle_timeout),
        );
        put_str(
            out,
            "keep_alive_period",
            &pick(&self.keep_alive_period, &st.h2_keep_alive_period),
        );
        for (k, own, preset) in [
            (
                "stream_receive_window",
                &self.stream_receive_window,
                &st.h2_stream_receive_window,
            ),
            (
                "connection_receive_window",
                &self.connection_receive_window,
                &st.h2_connection_receive_window,
            ),
        ] {
            let v = pick(own, preset);
            if !v.is_empty() {
                out.insert(k.into(), memory_bytes_json(v.trim()));
            }
        }
        let streams = if self.max_concurrent_streams > 0 {
            self.max_concurrent_streams
        } else {
            st.h2_max_concurrent_streams
        };
        if streams > 0 {
            out.insert("max_concurrent_streams".into(), streams.into());
        }
        let packet = if self.initial_packet_size > 0 {
            self.initial_packet_size
        } else {
            st.quic_initial_packet_size
        };
        if packet > 0 {
            out.insert("initial_packet_size".into(), packet.into());
        }
        if !self.disable_path_mtu_discovery_unspecified {
            out.insert(
                "disable_path_mtu_discovery".into(),
                self.disable_path_mtu_discovery.into(),
            );
        } else if st.quic_disable_path_mtu_discovery {
            out.insert("disable_path_mtu_discovery".into(), true.into());
        }
    }
}

// ---- custom (dialer-level) TLS fragment ----------------------------------------------------------------

/// `Validation::IntOrRange`: "n" or "a-b" with a ≤ b, all ≥ 0.
fn int_or_range(spec: &str) -> Option<(u64, u64)> {
    let t = spec.trim();
    let (a, c) = t.split_once('-').unwrap_or((t, t));
    let (a, c) = (a.trim().parse::<u64>().ok()?, c.trim().parse::<u64>().ok()?);
    (a <= c).then_some((a, c))
}

/// `outbound::Build`'s custom fragment: a sibling of "tls" on TCP dials when the profile's fragment is on.
fn custom_fragment(
    out: &mut Obj,
    tls: &Tls,
    dials_tcp: bool,
    st: &Settings,
) -> Result<(), BuildError> {
    if st.fragment_implementation != "custom"
        || !tls.enabled
        || !tls.fragment_effectively_on(st)
        || !dials_tcp
    {
        return Ok(());
    }
    let size = if st.fragment_size.trim().is_empty() {
        "10-100".to_owned()
    } else {
        st.fragment_size.trim().to_owned()
    };
    let sleep = if st.fragment_sleep.trim().is_empty() {
        "2-5".to_owned()
    } else {
        st.fragment_sleep.trim().to_owned()
    };
    if !int_or_range(&size).is_some_and(|(_, max)| max >= 1) || int_or_range(&sleep).is_none() {
        return Err(BuildError::NotPorted(
            "the custom TLS fragment with these Preset Settings values".into(),
        ));
    }
    // The core rejects tls_fragment combined with tcp_fast_open.
    out.remove("tcp_fast_open");
    out.insert(
        "tls_fragment".into(),
        json!({"enabled": true, "size": size, "sleep": sleep}),
    );
    Ok(())
}

// ---- per type --------------------------------------------------------------------------------------

/// Types with a ported `Build()`.
pub const BUILT_TYPES: &[&str] = &[
    "socks",
    "http",
    "shadowsocks",
    "trojan",
    "vless",
    "vmess",
    "hysteria",
    "hysteria2",
    "tuic",
    "anytls",
    "shadowtls",
    "ssh",
    "wireguard",
    "naive",
    "snell",
    "mieru",
    "trusttunnel",
    "masque",
    "tailscale",
    "dnstt",
    "masterdns",
    "custom",
    "openvpn",
    "openconnect",
    "direct",
    "extracore",
];

/// Types sing-box runs as endpoints (`IsEndpoint`): they go in `endpoints` and resolve server names via DNS rules.
pub fn is_endpoint(kind: &str) -> bool {
    matches!(
        kind,
        "wireguard" | "masque" | "tailscale" | "openvpn" | "openconnect"
    )
}

/// `IsEndpoint()` for a profile: its type, or a custom outbound's own type.
pub fn outbound_is_endpoint(o: &Outbound) -> bool {
    if o.kind() == "custom" {
        return o.str("subtype").trim() == "outbound"
            && matches!(
                custom_object(o.json()).get("type").and_then(Value::as_str),
                Some("wireguard" | "tailscale" | "masque")
            );
    }
    is_endpoint(o.kind())
}

/// `QString2QJsonObject(config)`: the custom profile's JSON text, `{}` unless it is an object.
pub fn custom_object(bean: &Obj) -> Obj {
    match serde_json::from_str::<Value>(&s(bean, "config")) {
        Ok(Value::Object(o)) => o,
        _ => Obj::new(),
    }
}

/// The outbound sing-box gets for a stored bean (`<type>::Build()`).
pub fn build(outbound: &Outbound, st: &Settings) -> Result<Obj, BuildError> {
    let bean = outbound.json();
    let kind = outbound.kind();
    if kind == "wireguard" {
        return Ok(wireguard(bean));
    }
    if kind == "masque" {
        return masque(bean, st);
    }
    if kind == "tailscale" {
        return Ok(tailscale(bean));
    }
    // `Custom::Build`: the user's own outbound JSON as written.
    if kind == "custom" {
        return Ok(custom_object(bean));
    }
    if kind == "dnstt" || kind == "masterdns" {
        return dns_tunnel(bean, st);
    }
    if kind == "openvpn" || kind == "openconnect" {
        return Ok(vpn(bean));
    }
    // `direct::Build`: the dial fields alone.
    if kind == "direct" {
        let mut out = Obj::new();
        out.insert("type".into(), "direct".into());
        out.extend(dial_fields(bean));
        return Ok(out);
    }
    // `extracore::Build`: the extra core's local socks server, 127.0.0.1:1080 unless set.
    if kind == "extracore" {
        let mut out = Obj::new();
        out.insert("type".into(), "socks".into());
        let address = match bean.get("socks_address") {
            Some(v) => v.as_str().unwrap_or_default(),
            None => "127.0.0.1",
        };
        out.insert("server".into(), address.into());
        let port = if bean.contains_key("socks_port") {
            i(bean, "socks_port")
        } else {
            1080
        };
        out.insert("server_port".into(), port.into());
        return Ok(out);
    }
    let mut out = Obj::new();
    out.insert("type".into(), kind.into());
    out.extend(base(bean));
    let tls = Tls::parse(bean);
    match kind {
        "socks" => {
            put_str(&mut out, "username", &s(bean, "username"));
            put_str(&mut out, "password", &s(bean, "password"));
            if let Some(v) = crate::chain::socks_version(outbound) {
                out.insert("version".into(), v.into());
            }
            let uot = b(bean, "uot")
                | match bean.get("udp_over_tcp") {
                    Some(Value::Bool(v)) => *v,
                    Some(Value::Object(u)) => b(u, "enabled"),
                    _ => false,
                };
            if uot {
                out.insert("udp_over_tcp".into(), true.into());
            }
        }
        "http" => {
            put_str(&mut out, "username", &s(bean, "username"));
            put_str(&mut out, "password", &s(bean, "password"));
            put_str(&mut out, "path", &s(bean, "path"));
            if let Some(Value::Object(h)) = bean.get("headers")
                && !h.is_empty()
            {
                out.insert(
                    "headers".into(),
                    h.iter()
                        .map(|(k, v)| (k.clone(), Value::from(v.as_str().unwrap_or_default())))
                        .collect::<Obj>()
                        .into(),
                );
            }
            custom_fragment(&mut out, &tls, true, st)?;
            let t = tls.build(st, true)?;
            if !t.is_empty() {
                out.insert("tls".into(), t.into());
            }
        }
        "shadowsocks" => {
            let mut plugin = s(bean, "plugin");
            let mut plugin_opts = s(bean, "plugin_opts");
            if let Some((p, opts)) = plugin.clone().split_once(';') {
                plugin_opts = opts.to_owned();
                plugin = p.to_owned();
            }
            put_str(&mut out, "method", &s(bean, "method"));
            put_str(&mut out, "password", &s(bean, "password"));
            put_str(&mut out, "plugin", &plugin);
            put_str(&mut out, "plugin_opts", &plugin_opts);
            let uot = match bean.get("udp_over_tcp") {
                Some(Value::Bool(v)) => *v,
                Some(Value::Object(u)) => b(u, "enabled"),
                _ => false,
            };
            if uot {
                out.insert("udp_over_tcp".into(), true.into());
            }
            if let Some(m) = multiplex(bean, st) {
                out.insert("multiplex".into(), m.into());
            }
        }
        "trojan" | "vless" | "vmess" => {
            match kind {
                "trojan" => put_str(&mut out, "password", &s(bean, "password")),
                "vless" => {
                    put_str(&mut out, "uuid", &s(bean, "uuid"));
                    put_str(&mut out, "flow", &s(bean, "flow"));
                }
                _ => {
                    put_str(&mut out, "uuid", &s(bean, "uuid"));
                    let security = if bean.contains_key("security") {
                        s(bean, "security")
                    } else {
                        "auto".into()
                    };
                    if security != "auto" {
                        out.insert("security".into(), security.into());
                    }
                    let alter_id = if bean.contains_key("alter-id") {
                        i(bean, "alter-id")
                    } else {
                        i(bean, "alter_id")
                    };
                    if alter_id > 0 {
                        out.insert("alter_id".into(), alter_id.into());
                    }
                    if b(bean, "global_padding") || b(bean, "global-padding") {
                        out.insert("global_padding".into(), true.into());
                    }
                    if b(bean, "authenticated_length") {
                        out.insert("authenticated_length".into(), true.into());
                    }
                }
            }
            if kind != "trojan" {
                // Always emitted; the bean defaults to xudp.
                let enc = if bean.contains_key("packet_encoding") {
                    s(bean, "packet_encoding")
                } else {
                    "xudp".into()
                };
                out.insert("packet_encoding".into(), enc.into());
            }
            let (transport_type, transport_obj) = transport(bean);
            custom_fragment(&mut out, &tls, transport_type != "quic", st)?;
            let t = tls.build(st, true)?;
            if !t.is_empty() {
                out.insert("tls".into(), tls_for_transport(t, &transport_type).into());
            }
            if !transport_obj.is_empty() {
                out.insert("transport".into(), transport_obj.into());
            }
            if let Some(m) = multiplex(bean, st) {
                out.insert("multiplex".into(), m.into());
            }
        }
        "hysteria" | "hysteria2" => hysteria(bean, kind == "hysteria", &tls, st, &mut out)?,
        "tuic" => {
            put_str(&mut out, "uuid", &s(bean, "uuid"));
            put_str(&mut out, "password", &s(bean, "password"));
            put_str(
                &mut out,
                "congestion_control",
                &legacy_combo(
                    &s(bean, "congestion_control"),
                    &["cubic", "new_reno", "bbr"],
                ),
            );
            let relay = legacy_combo(&s(bean, "udp_relay_mode"), &["native", "quic"]);
            let udp_over_stream = b(bean, "udp_over_stream");
            if !udp_over_stream && matches!(relay.as_str(), "native" | "quic") {
                out.insert("udp_relay_mode".into(), relay.into());
            }
            if udp_over_stream {
                out.insert("udp_over_stream".into(), true.into());
            }
            if b(bean, "zero_rtt_handshake") {
                out.insert("zero_rtt_handshake".into(), true.into());
            }
            put_str(&mut out, "heartbeat", s(bean, "heartbeat").trim());
            if tls.enabled {
                out.insert("tls".into(), tls.build(st, false)?.into());
            }
            Quic::parse(bean).build_into(&mut out, st);
        }
        "anytls" => {
            // The core refuses an AnyTLS outbound with tcp_fast_open.
            out.remove("tcp_fast_open");
            put_str(&mut out, "password", &s(bean, "password"));
            let interval = if bean.contains_key("idle_session_check_interval") {
                s(bean, "idle_session_check_interval")
            } else {
                "30s".into()
            };
            let timeout = if bean.contains_key("idle_session_timeout") {
                s(bean, "idle_session_timeout")
            } else {
                "30s".into()
            };
            put_str(&mut out, "idle_session_check_interval", &interval);
            put_str(&mut out, "idle_session_timeout", &timeout);
            let min_idle = if bean.contains_key("min_idle_session") {
                i(bean, "min_idle_session")
            } else {
                5
            };
            if min_idle > 0 {
                out.insert("min_idle_session".into(), min_idle.into());
            }
            custom_fragment(&mut out, &tls, true, st)?;
            if st.fragment_implementation == "custom" && out.contains_key("tls_fragment") {
                // The custom fragment drops tcp_fast_open itself; nothing else to adjust.
            }
            out.insert("tls".into(), tls.build(st, true)?.into());
        }
        "shadowtls" => {
            let version = match bean.get("version") {
                Some(Value::Number(n)) => n.as_f64().map_or(0, |f| f as i64),
                Some(Value::String(v)) => v.trim().parse().unwrap_or(0),
                Some(Value::Bool(v)) => i64::from(*v),
                _ => 1,
            };
            out.insert("version".into(), version.into());
            let password = s(bean, "password");
            if version > 1 && !password.is_empty() {
                out.insert("password".into(), password.into());
            }
            custom_fragment(&mut out, &tls, true, st)?;
            if tls.enabled {
                out.insert("tls".into(), tls.build(st, true)?.into());
            }
        }
        "trusttunnel" => {
            let quic = b(bean, "quic");
            custom_fragment(&mut out, &tls, !quic, st)?;
            put_str(&mut out, "username", &s(bean, "username"));
            put_str(&mut out, "password", &s(bean, "password"));
            if b(bean, "health_check") {
                out.insert("health_check".into(), true.into());
            }
            if quic {
                out.insert("quic".into(), true.into());
                let cc = legacy_combo(
                    &s(bean, "quic_congestion_control"),
                    &[
                        "bbr",
                        "cubic",
                        "reno",
                        "bbr_standard",
                        "bbr2",
                        "bbr_variant",
                    ],
                );
                put_str(&mut out, "quic_congestion_control", &cc);
            }
            put_str(&mut out, "custom_sni", &to_ace_host(&s(bean, "custom_sni")));
            put_str(&mut out, "client_random", &s(bean, "client_random"));
            let auth_key = s(bean, "client_random_auth_key");
            put_str(&mut out, "client_random_auth_key", &auth_key);
            if tls.enabled {
                let mut t = tls.build(st, true)?;
                // QUIC dials through qtls: uTLS and REALITY would fail on every connection.
                if quic {
                    t.remove("utls");
                    t.remove("reality");
                } else if !t.contains_key("utls") {
                    // The official client mimics Chrome by default.
                    t.insert(
                        "utls".into(),
                        json!({"enabled": true, "fingerprint": "chrome"}),
                    );
                }
                if !auth_key.is_empty() {
                    t.remove("tls_tricks");
                }
                out.insert("tls".into(), t.into());
            }
        }
        "mieru" => {
            let transport = s(bean, "transport");
            let transport = if transport.is_empty() {
                "TCP".to_owned()
            } else {
                transport
            };
            out.insert("transport".into(), transport.into());
            put_str(&mut out, "username", &s(bean, "username"));
            put_str(&mut out, "password", &s(bean, "password"));
            put_str(&mut out, "multiplexing", &s(bean, "multiplexing"));
            put_str(&mut out, "traffic_pattern", &s(bean, "traffic_pattern"));
            let ports: Vec<String> = list(bean.get("server_ports"))
                .join(",")
                .split(',')
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .map(str::to_owned)
                .collect();
            put_list(&mut out, "server_ports", &ports);
        }
        "snell" => {
            let version = if bean.contains_key("version") {
                i(bean, "version")
            } else {
                4
            };
            out.insert("version".into(), version.into());
            put_str(&mut out, "psk", &s(bean, "psk"));
            put_str(&mut out, "userkey", &s(bean, "userkey"));
            if b(bean, "reuse") {
                out.insert("reuse".into(), true.into());
            }
            put_str(&mut out, "network", &s(bean, "network"));
            if version == 6 {
                put_str(&mut out, "mode", &s(bean, "mode"));
            } else {
                put_str(&mut out, "obfs_mode", &s(bean, "obfs_mode"));
                put_str(&mut out, "obfs_host", &s(bean, "obfs_host"));
            }
        }
        "naive" => {
            put_str(&mut out, "username", &s(bean, "username"));
            put_str(&mut out, "password", &s(bean, "password"));
            let concurrency = i(bean, "insecure_concurrency");
            if concurrency > 0 {
                out.insert("insecure_concurrency".into(), concurrency.into());
            }
            if let Some(h) = bean.get("extra_headers").and_then(Value::as_object)
                && !h.is_empty()
            {
                let headers: Obj = h
                    .iter()
                    .map(|(k, v)| {
                        (
                            k.clone(),
                            Value::String(v.as_str().unwrap_or_default().to_owned()),
                        )
                    })
                    .collect();
                out.insert("extra_headers".into(), headers.into());
            }
            let uot = match bean.get("udp_over_tcp") {
                Some(Value::Bool(v)) => *v,
                Some(Value::Object(u)) => b(u, "enabled"),
                _ => false,
            };
            if uot {
                out.insert("udp_over_tcp".into(), true.into());
            }
            let quic = b(bean, "quic");
            if quic {
                out.insert("quic".into(), true.into());
                put_str(
                    &mut out,
                    "quic_congestion_control",
                    &s(bean, "quic_congestion_control"),
                );
            }
            // naive keeps TLS enabled whatever the stored object says (its constructor).
            let naive_tls = Tls {
                enabled: true,
                ..Tls::parse(bean)
            };
            custom_fragment(&mut out, &naive_tls, !quic, st)?;
            // Not TLS::Build (skip_cert and fragment defaults are refused by the core's naive outbound).
            let t = &naive_tls.obj;
            let mut tls_out = Obj::new();
            tls_out.insert("enabled".into(), true.into());
            put_str(
                &mut tls_out,
                "server_name",
                &to_ace_host(&s(t, "server_name")),
            );
            put_list(
                &mut tls_out,
                "certificate",
                &pem_lines(t.get("certificate")),
            );
            put_str(&mut tls_out, "certificate_path", &s(t, "certificate_path"));
            let ech = obj(t, "ech");
            if b(&ech, "enabled") {
                let mut e = Obj::new();
                e.insert("enabled".into(), true.into());
                put_list(&mut e, "config", &ech_config(ech.get("config")));
                put_str(&mut e, "config_path", &s(&ech, "config_path"));
                put_str(
                    &mut e,
                    "query_server_name",
                    &to_ace_host(&s(&ech, "query_server_name")),
                );
                tls_out.insert("ech".into(), e.into());
            }
            out.insert("tls".into(), tls_out.into());
        }
        "ssh" => {
            put_str(&mut out, "user", &s(bean, "user"));
            put_str(&mut out, "password", &s(bean, "password"));
            put_str(
                &mut out,
                "private_key",
                &list(bean.get("private_key")).join("\n"),
            );
            put_str(&mut out, "private_key_path", &s(bean, "private_key_path"));
            put_str(
                &mut out,
                "private_key_passphrase",
                &s(bean, "private_key_passphrase"),
            );
            for k in ["host_key", "host_key_algorithms"] {
                let items: Vec<String> = list(bean.get(k))
                    .iter()
                    .map(|x| x.trim().to_owned())
                    .filter(|x| !x.is_empty())
                    .collect();
                put_list(&mut out, k, &items);
            }
            put_str(&mut out, "client_version", &s(bean, "client_version"));
        }
        other => return Err(crate::unported_type(other)),
    }
    Ok(out)
}

/// `LegacyComboValue`: translated combo labels saved by older builds back to identifiers.
fn legacy_combo(value: &str, identifiers: &[&str]) -> String {
    let folded = value.trim().to_lowercase();
    let translated = match folded.as_str() {
        "нативный" => "native".to_owned(),
        "bbr v2" => "bbr2".to_owned(),
        "вариант bbr" | "bbr变体" => "bbr_variant".to_owned(),
        "标准bbr" => "bbr_standard".to_owned(),
        _ => folded.clone(),
    };
    for candidate in [
        translated,
        folded.replace(' ', "_"),
        folded.replace(' ', ""),
    ] {
        if identifiers.contains(&candidate.as_str()) {
            return candidate;
        }
    }
    value.trim().to_owned()
}

/// `portsToPorts`: "a-b" or "a:b" ranges, a single port as "p:p".
fn ports_to_ports(ports: &[String]) -> Vec<String> {
    ports
        .iter()
        .map(|p| p.trim())
        .filter(|p| !p.is_empty())
        .map(|p| {
            let parts: Vec<&str> = p.split([':', '-']).collect();
            if parts.len() == 2 {
                format!("{}:{}", parts[0], parts[1])
            } else {
                format!("{p}:{p}")
            }
        })
        .collect()
}

/// `hysteriaSpeedUnit`.
fn speed_unit(unit: &str) -> f64 {
    const PREFIXES: &str = "KMGTPE";
    if unit == "Bps" {
        return 1.0;
    }
    let chars: Vec<char> = unit.chars().collect();
    if chars.len() == 4
        && unit.ends_with("ps")
        && let Some(idx) = PREFIXES.find(chars[0])
    {
        let scale = 1000f64.powi(idx as i32 + 1);
        if chars[1] == 'B' {
            return scale;
        }
        if chars[1] == 'b' {
            return scale / 8.0;
        }
    }
    let lower = unit.to_lowercase();
    if lower == "b" {
        return 1.0;
    }
    let Some(first) = lower.chars().next() else {
        return 0.0;
    };
    let Some(idx) = PREFIXES.find(first.to_ascii_uppercase()) else {
        return 0.0;
    };
    let power = idx as i32 + 1;
    match &lower[first.len_utf8()..] {
        "" | "b" => 1000f64.powi(power),
        "i" | "ib" => 1024f64.powi(power),
        _ => 0.0,
    }
}

/// `hysteriaJsonSpeedMbps`: a speed in bytes per second (number) or with a unit (text), as whole Mbps.
fn speed_mbps(v: &Value) -> Option<i64> {
    let bytes = match v {
        Value::Number(n) => {
            let f = n.as_f64()?;
            if f < 0.0 || f.fract() != 0.0 {
                return None;
            }
            f
        }
        Value::String(t) => {
            let digits = t.bytes().take_while(u8::is_ascii_digit).count();
            if digits == 0 || digits == t.len() {
                return None;
            }
            let number: u64 = t[..digits].parse().ok()?;
            let unit = speed_unit(t[digits..].trim());
            if unit == 0.0 {
                return None;
            }
            number as f64 * unit
        }
        _ => return None,
    };
    if bytes <= 0.0 {
        return Some(0);
    }
    let mbps = (bytes / 125_000.0).min(i32::MAX as f64);
    Some((mbps.round() as i64).max(1))
}

fn hysteria(
    bean: &Obj,
    v1: bool,
    tls: &Tls,
    st: &Settings,
    out: &mut Obj,
) -> Result<(), BuildError> {
    let server_ports = list(bean.get("server_ports"));
    let hop_interval = s(bean, "hop_interval").trim().to_owned();
    let mut up = i(bean, "up_mbps");
    let mut down = i(bean, "down_mbps");
    let mut quic = Quic::parse(bean);
    let realm = !v1 && bean.get("realm").is_some_and(Value::is_object);
    if !server_ports.is_empty() {
        out.insert("server_ports".into(), ports_to_ports(&server_ports).into());
    }
    if !hop_interval.is_empty() && !realm {
        out.insert("hop_interval".into(), hop_interval.clone().into());
    }
    if v1 {
        // The core prefers up/down over up_mbps/down_mbps.
        for (key, target) in [("up", &mut up), ("down", &mut down)] {
            if let Some(v) = bean.get(key)
                && let Some(mbps) = speed_mbps(v)
                && mbps > 0
            {
                *target = mbps;
            }
        }
        // QUIC windows and MTU discovery of a v1 bean fold into the shared QUIC fields.
        let window = |k: &str| {
            bean.get(k)
                .and_then(Value::as_f64)
                .map(|f| f as i64)
                .filter(|n| *n > 0)
                .map(|n| n.to_string())
                .unwrap_or_default()
        };
        if !window("recv_window_conn").is_empty()
            && quic.connection_receive_window.trim().is_empty()
        {
            quic.connection_receive_window = window("recv_window_conn");
        }
        if !window("recv_window").is_empty() && quic.stream_receive_window.trim().is_empty() {
            quic.stream_receive_window = window("recv_window");
        }
        if b(bean, "disable_mtu_discovery") {
            quic.disable_path_mtu_discovery = true;
            quic.disable_path_mtu_discovery_unspecified = false;
        }
    }
    if up > 0 || v1 {
        out.insert("up_mbps".into(), (if up > 0 { up } else { 10 }).into());
    }
    if down > 0 || v1 {
        out.insert(
            "down_mbps".into(),
            (if down > 0 { down } else { 50 }).into(),
        );
    }
    if v1 {
        put_str(out, "obfs", &s(bean, "obfs"));
        if bean.contains_key("auth_str") {
            put_str(out, "auth_str", &s(bean, "auth_str"));
        } else if bean.contains_key("auth") {
            put_str(out, "auth", &s(bean, "auth"));
        }
    } else {
        let mut obfs = String::new();
        let mut obfs_type = "salamander".to_owned();
        let (mut min_packet, mut max_packet) = (0, 0);
        if bean.contains_key("obfs") {
            let o = obj(bean, "obfs");
            obfs = s(&o, "password");
            obfs_type = if o.contains_key("type") {
                let t = s(&o, "type").trim().to_lowercase();
                if t == "none" || t == "plain" {
                    String::new()
                } else {
                    t
                }
            } else {
                "salamander".into()
            };
            min_packet = i(&o, "min_packet_size");
            max_packet = i(&o, "max_packet_size");
        }
        if bean.contains_key("obfsPassword") {
            obfs = s(bean, "obfsPassword");
        }
        if !obfs.is_empty() && !obfs_type.trim().is_empty() {
            let t = obfs_type.trim().to_lowercase();
            let value = match t.as_str() {
                "gecko" => {
                    json!({"type": t, "password": obfs, "min_packet_size": min_packet, "max_packet_size": max_packet})
                }
                "salamander" => json!({"type": t, "password": obfs}),
                _ => json!({"type": "salamander", "password": obfs}),
            };
            out.insert("obfs".into(), value);
        }
        put_str(out, "password", &s(bean, "password"));
        let hop_max = s(bean, "hop_interval_max").trim().to_owned();
        if !hop_max.is_empty() && !hop_interval.is_empty() && !realm {
            out.insert("hop_interval_max".into(), hop_max.into());
        }
        let bbr = s(bean, "bbr_profile").trim().to_owned();
        if matches!(bbr.as_str(), "standard" | "conservative" | "aggressive") {
            out.insert("bbr_profile".into(), bbr.into());
        }
        if b(bean, "disable_chrome_parrot") {
            out.insert("disable_chrome_parrot".into(), true.into());
        }
        if realm {
            // realm replaces the server address; the core refuses a config carrying both.
            out.remove("server");
            out.remove("server_port");
            out.remove("server_ports");
            out.insert("realm".into(), realm_object(&obj(bean, "realm")).into());
        }
    }
    out.insert("tls".into(), tls.build(st, false)?.into());
    quic.build_into(out, st);
    Ok(())
}

/// `buildRealmObject` from the stored realm.
fn realm_object(r: &Obj) -> Obj {
    let mut out = Obj::new();
    out.insert("server_url".into(), s(r, "server_url").trim().into());
    put_str(&mut out, "token", &s(r, "token"));
    out.insert("realm_id".into(), s(r, "realm_id").into());
    let stun: Vec<String> = match r.get("stun_servers") {
        Some(Value::Array(a)) => a
            .iter()
            .map(|v| v.as_str().unwrap_or_default().trim().to_owned())
            .collect(),
        Some(v) => vec![v.as_str().unwrap_or_default().trim().to_owned()],
        None => Vec::new(),
    };
    put_list(&mut out, "stun_servers", &stun);
    let ip_version = i(r, "ip_version");
    let ip_version = if matches!(ip_version, 0 | 4 | 6) {
        ip_version
    } else {
        0
    };
    if ip_version == 4 || ip_version == 6 {
        out.insert("ip_version".into(), ip_version.into());
    }
    let pm = obj(r, "port_mapping");
    if b(&pm, "enabled") && ip_version != 6 {
        let mut m = Obj::new();
        m.insert("enabled".into(), true.into());
        put_str(&mut m, "timeout", s(&pm, "timeout").trim());
        put_str(&mut m, "lifetime", s(&pm, "lifetime").trim());
        out.insert("port_mapping".into(), m.into());
    }
    let http_client = obj(r, "http_client");
    if !http_client.is_empty() {
        out.insert("http_client".into(), http_client.into());
    }
    out
}

/// Whether a hysteria2 bean runs Hysteria realm (`RealmActive`).
pub fn realm_active(outbound: &Outbound) -> bool {
    outbound.kind() == "hysteria2" && outbound.json().get("realm").is_some_and(Value::is_object)
}

// ---- WireGuard -----------------------------------------------------------------------------------

/// Reads a JSON number the way `QJsonValue::toInt` does.
fn int_of(v: &Value) -> i64 {
    v.as_f64()
        .filter(|f| f.fract() == 0.0 && f.abs() < 2_147_483_648.0)
        .map_or(0, |f| f as i64)
}

/// `wireguard::ParseFromJson` + `Build`: an endpoint whose single peer carries the server.
fn wireguard(bean: &Obj) -> Obj {
    let mut out = Obj::new();
    out.insert("type".into(), "wireguard".into());
    // Dial fields only: an endpoint has no server of its own and no outbound-level fragment.
    for (k, v) in base(bean) {
        if k != "server" && k != "server_port" {
            out.insert(k, v);
        }
    }
    put_str(&mut out, "private_key", &s(bean, "private_key"));
    // FixAddress: a bare address gets its full prefix length.
    let address: Vec<String> = list(bean.get("address"))
        .iter()
        .map(|a| a.trim())
        .filter(|a| !a.is_empty())
        .map(|a| {
            if a.contains('/') {
                a.to_owned()
            } else if a.contains(':') {
                format!("{a}/128")
            } else {
                format!("{a}/32")
            }
        })
        .collect();
    put_list(&mut out, "address", &address);
    let mtu = if bean.contains_key("mtu") {
        i(bean, "mtu")
    } else {
        1420
    };
    if mtu > 0 {
        out.insert("mtu".into(), mtu.into());
    }
    if b(bean, "system") {
        out.insert("system".into(), true.into());
    }
    let workers = if bean.contains_key("workers") {
        i(bean, "workers")
    } else {
        i(bean, "worker_count")
    };
    if workers > 0 {
        out.insert("workers".into(), workers.into());
    }
    put_str(&mut out, "udp_timeout", s(bean, "udp_timeout").trim());
    let amnezia = obj(bean, "amnezia_wg");
    if !amnezia.is_empty() {
        let a = amnezia_object(&amnezia);
        if !a.is_empty() {
            out.insert("amnezia_wg".into(), a.into());
        }
    }
    let peer = bean
        .get("peers")
        .and_then(Value::as_array)
        .and_then(|p| p.first())
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let reserved = match peer.get("reserved") {
        Some(Value::String(text)) => base64_reserved(text).unwrap_or_default(),
        Some(Value::Array(a)) => a.iter().map(int_of).collect(),
        _ => Vec::new(),
    };
    let keepalive = match peer.get("persistent_keepalive_interval") {
        Some(Value::String(t)) => t.clone(),
        Some(v) => int_of(v).to_string(),
        None => String::new(),
    };
    let peer_obj = wireguard_peer(
        &s(&peer, "address"),
        i(&peer, "port"),
        &s(&peer, "public_key"),
        &s(&peer, "pre_shared_key"),
        &reserved,
        &keepalive,
    );
    out.insert("peers".into(), json!([peer_obj]));
    out
}

/// Go decodes a JSON string into []uint8 as base64; Throne keeps it only when it is exactly three bytes.
fn base64_reserved(text: &str) -> Option<Vec<i64>> {
    use base64::Engine;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(text.trim())
        .ok()?;
    (bytes.len() == 3).then(|| bytes.into_iter().map(i64::from).collect())
}

/// `Peer::Build`: always all traffic; the keepalive as seconds, or a "lo-hi" range as text.
fn wireguard_peer(
    address: &str,
    port: i64,
    public_key: &str,
    psk: &str,
    reserved: &[i64],
    keepalive: &str,
) -> Obj {
    let mut out = Obj::new();
    put_str(&mut out, "address", address);
    if port > 0 {
        out.insert("port".into(), port.into());
    }
    put_str(&mut out, "public_key", public_key);
    put_str(&mut out, "pre_shared_key", psk);
    if !reserved.is_empty() {
        out.insert("reserved".into(), reserved.to_vec().into());
    }
    if !keepalive.is_empty() {
        if let Ok(seconds) = keepalive.parse::<i32>() {
            if seconds > 0 {
                out.insert("persistent_keepalive_interval".into(), seconds.into());
            }
        } else {
            let parts: Vec<&str> = keepalive.split('-').collect();
            if parts.len() == 2
                && parts
                    .iter()
                    .all(|p| !p.is_empty() && p.bytes().all(|c| c.is_ascii_digit()))
            {
                out.insert("persistent_keepalive_interval".into(), keepalive.into());
            }
        }
    }
    out.insert("allowed_ips".into(), json!(["0.0.0.0/0", "::/0"]));
    out
}

/// `AmneziaFromJson` + `AmneziaToJson`.
fn amnezia_object(a: &Obj) -> Obj {
    let range = |k: &str| match a.get(k) {
        Some(Value::String(t)) => t.clone(),
        Some(v) => int_of(v).to_string(),
        None => String::new(),
    };
    let mut out = Obj::new();
    for k in ["jc", "jmin", "jmax", "s1", "s2", "s3", "s4"] {
        let v = i(a, k);
        if v > 0 {
            out.insert(k.into(), v.into());
        }
    }
    for k in ["h1", "h2", "h3", "h4"] {
        put_str(&mut out, k, s(a, k).trim());
    }
    for k in ["i1", "i2", "i3", "i4", "i5", "header_protection_key"] {
        put_str(&mut out, k, &s(a, k));
    }
    for k in [
        "content_padding_addition",
        "rekey_after_time",
        "rekey_timeout",
        "reject_after_time",
        "keepalive_timeout",
        "max_handshake_attempts",
    ] {
        put_str(&mut out, k, &range(k));
    }
    for k in ["random_trailers", "disable_cookies"] {
        if b(a, k) {
            out.insert(k.into(), true.into());
        }
    }
    out
}

/// `splitWarpEndpoint`: host, host:port, [v6] and [v6]:port; a bare IPv6 address takes the default port.
fn split_warp_endpoint(endpoint: &str, default_port: i64) -> (String, i64) {
    let ep = endpoint.trim();
    let (host, port_text) = if let Some(rest) = ep.strip_prefix('[') {
        match rest.find(']') {
            Some(close) => (
                rest[..close].to_owned(),
                rest[close + 1..].strip_prefix(':').unwrap_or("").to_owned(),
            ),
            None => return (ep.to_owned(), default_port),
        }
    } else if ep.matches(':').count() == 1 {
        let (h, p) = ep.rsplit_once(':').expect("one colon");
        (h.to_owned(), p.to_owned())
    } else {
        (ep.to_owned(), String::new())
    };
    let port = port_text
        .trim()
        .parse::<i64>()
        .ok()
        .filter(|p| (1..=65535).contains(p))
        .unwrap_or(default_port);
    (host, port)
}

/// `dnstt::Build` / `masterdns::Build`: the dial fields without a server (the tunnel only dials its
/// resolvers), the common fields and the resolvers built from the resolver source.
fn dns_tunnel(bean: &Obj, st: &Settings) -> Result<Obj, BuildError> {
    use throne_model::dnstunnel::{Dnstt, MasterDns, ResolverBuildError};
    let mut out = Obj::new();
    out.insert("type".into(), s(bean, "type").into());
    out.extend(base(bean));
    out.remove("server");
    out.remove("server_port");
    let fields = if s(bean, "type") == "masterdns" {
        MasterDns::from_json(bean, false).build_fields()
    } else {
        Dnstt::from_json(bean, false)
            .map_err(BuildError::Refused)?
            .build_fields(&st.utls_fingerprint)
    };
    out.extend(fields.map_err(|ResolverBuildError::Refused(m)| BuildError::Refused(m))?);
    Ok(out)
}

/// `openvpn::Build` / `openconnect::Build`: the dial fields, then the bean's own fields; the profile id a chain
/// build attached ([`throne_model::vpn_auth::PROFILE_ID_KEY`]) finds the in-memory credentials.
fn vpn(bean: &Obj) -> Obj {
    use throne_model::vpn::{OpenConnect, OpenVpn};
    let profile_id = bean
        .get(throne_model::vpn_auth::PROFILE_ID_KEY)
        .and_then(Value::as_i64)
        .unwrap_or(-1);
    let mut out = base(bean);
    out.remove("server");
    out.remove("server_port");
    out.extend(if s(bean, "type") == "openvpn" {
        OpenVpn::from_json(bean, false)
            .unwrap_or_default()
            .build_fields_for(profile_id)
    } else {
        OpenConnect::from_json(bean, false)
            .unwrap_or_default()
            .build_fields_for(profile_id)
    });
    out
}

/// `tailscale::Build`: no server or dial fields; the control URL defaults to Tailscale's.
fn tailscale(bean: &Obj) -> Obj {
    let mut out = Obj::new();
    out.insert("type".into(), "tailscale".into());
    put_str(&mut out, "auth_key", &s(bean, "auth_key"));
    let control_url = if bean.contains_key("control_url") {
        s(bean, "control_url")
    } else {
        "https://controlplane.tailscale.com".to_owned()
    };
    put_str(&mut out, "control_url", &control_url);
    for k in ["ephemeral", "accept_routes"] {
        if b(bean, k) {
            out.insert(k.into(), true.into());
        }
    }
    put_str(&mut out, "hostname", &s(bean, "hostname"));
    put_str(&mut out, "exit_node", &s(bean, "exit_node"));
    if b(bean, "exit_node_allow_lan_access") {
        out.insert("exit_node_allow_lan_access".into(), true.into());
    }
    let routes: Vec<String> = list(bean.get("advertise_routes"))
        .iter()
        .map(|r| r.trim().to_owned())
        .filter(|r| !r.is_empty())
        .collect();
    put_list(&mut out, "advertise_routes", &routes);
    if b(bean, "advertise_exit_node") {
        out.insert("advertise_exit_node".into(), true.into());
    }
    out
}

/// `masque::Build`: an endpoint; TLS always on (REALITY dropped), the QUIC fields with the preset.
fn masque(bean: &Obj, st: &Settings) -> Result<Obj, BuildError> {
    let name = s(bean, "tag");
    let shown = if name.is_empty() {
        String::new()
    } else {
        format!(" {name}")
    };
    let private_key = s(bean, "private_key");
    if private_key.is_empty() {
        return Err(BuildError::Refused(format!(
            "[MASQUE]{shown}: the private key is empty"
        )));
    }
    let address = list(bean.get("address"));
    if address.is_empty() {
        return Err(BuildError::Refused(format!(
            "[MASQUE]{shown}: no address is set"
        )));
    }
    let mut out = Obj::new();
    out.insert("type".into(), "masque".into());
    put_str(&mut out, "tag", &name);
    let mut b0 = bean.clone();
    if !b0.contains_key("server_port") {
        b0.insert("server_port".into(), 443.into());
    }
    out.extend(base(&b0));
    let http_version = i(bean, "http_version");
    let no_fallback = b(bean, "disable_version_fallback");
    let mut tls = Tls::parse(bean);
    tls.enabled = true;
    if !bean.contains_key("tls") {
        tls.obj.insert(
            "server_name".into(),
            "consumer-masque.cloudflareclient.com".into(),
        );
    }
    // warpmasque falls back to HTTP/2 over TCP unless that is turned off.
    custom_fragment(&mut out, &tls, http_version == 2 || !no_fallback, st)?;
    out.insert("private_key".into(), private_key.into());
    put_str(&mut out, "peer_public_key", &s(bean, "peer_public_key"));
    put_list(&mut out, "address", &address);
    let mtu = if bean.contains_key("mtu") {
        i(bean, "mtu")
    } else {
        1280
    };
    if mtu > 0 {
        out.insert("mtu".into(), mtu.into());
    }
    if http_version != 0 {
        out.insert("http_version".into(), http_version.into());
    }
    if no_fallback {
        out.insert("disable_version_fallback".into(), true.into());
    }
    let mut t = match tls.build(st, true) {
        Ok(t) => t,
        // TLS::Build fails only on the REALITY short ID; its partial object (forced uTLS included) is kept,
        // and REALITY is dropped below.
        Err(_) => {
            if let Some(Value::Object(r)) = tls.obj.get_mut("reality") {
                r.remove("short_id");
            }
            tls.build(st, true)?
        }
    };
    t.remove("reality");
    out.insert("tls".into(), t.into());
    Quic::parse(bean).build_into(&mut out, st);
    Ok(out)
}

/// `WarpConfigured(mode)`.
pub fn warp_configured(st: &Settings) -> bool {
    if st.warp_mode == "masque" {
        return !st.warp_masque_private_key.is_empty()
            && !st.warp_masque_peer_public_key.is_empty()
            && !st.warp_masque_ep.is_empty()
            && !st.warp_masque_ifc_addrs.is_empty();
    }
    !st.warp_private_key.is_empty()
        && !st.warp_public_key.is_empty()
        && !st.warp_ep.is_empty()
        && !st.warp_ifc_addrs.is_empty()
        && !(st.warp_mode == "amnezia" && st.warp_amnezia_packets.is_empty())
}

/// `warpExitProfile` built: the WARP WireGuard (or AmneziaWG) endpoint from the saved identity.
pub fn warp_exit(st: &Settings) -> Result<Obj, BuildError> {
    if st.warp_mode == "masque" {
        let (host, port) = split_warp_endpoint(&st.warp_masque_ep, 443);
        let mut bean = Obj::new();
        bean.insert("type".into(), "masque".into());
        bean.insert("tag".into(), "warp".into());
        put_str(&mut bean, "server", &host);
        bean.insert("server_port".into(), port.into());
        put_str(&mut bean, "private_key", &st.warp_masque_private_key);
        put_str(
            &mut bean,
            "peer_public_key",
            &st.warp_masque_peer_public_key,
        );
        put_list(&mut bean, "address", &st.warp_masque_ifc_addrs);
        bean.insert("mtu".into(), 1280.into());
        match st.warp_masque_http_mode {
            1 => {
                bean.insert("http_version".into(), 3.into());
                bean.insert("disable_version_fallback".into(), true.into());
            }
            2 => {
                bean.insert("http_version".into(), 2.into());
            }
            _ => {}
        }
        // An empty setting keeps the constructor's WARP SNI.
        let sni = if st.warp_masque_sni.is_empty() {
            "consumer-masque.cloudflareclient.com"
        } else {
            st.warp_masque_sni.as_str()
        };
        bean.insert("tls".into(), json!({"enabled": true, "server_name": sni}));
        return masque(&bean, st);
    }
    let (host, port) = split_warp_endpoint(&st.warp_ep, 2408);
    let mut out = Obj::new();
    out.insert("type".into(), "wireguard".into());
    put_str(&mut out, "private_key", &st.warp_private_key);
    put_list(&mut out, "address", &st.warp_ifc_addrs);
    out.insert("mtu".into(), 1280.into());
    if st.warp_mode == "amnezia" {
        let mut a = Obj::new();
        a.insert("jc".into(), 4.into());
        a.insert("jmin".into(), 40.into());
        a.insert("jmax".into(), 70.into());
        // Cloudflare expects the standard WireGuard headers.
        for (k, v) in [("h1", "1"), ("h2", "2"), ("h3", "3"), ("h4", "4")] {
            a.insert(k.into(), v.into());
        }
        for (idx, k) in ["i1", "i2", "i3", "i4", "i5"].iter().enumerate() {
            put_str(
                &mut a,
                k,
                st.warp_amnezia_packets.get(idx).map_or("", String::as_str),
            );
        }
        out.insert("amnezia_wg".into(), a.into());
    }
    let reserved: Vec<i64> = st
        .warp_reserved
        .iter()
        .map(|r| r.trim().parse::<i32>().map_or(0, i64::from))
        .collect();
    out.insert(
        "peers".into(),
        json!([wireguard_peer(
            &host,
            port,
            &st.warp_public_key,
            "",
            &reserved,
            "10"
        )]),
    );
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bean(v: Value) -> Outbound {
        Outbound::from_json(v.as_object().unwrap().clone())
    }

    #[test]
    fn unknown_keys_are_dropped_and_presets_apply() {
        let st = Settings {
            mux_default_on: true,
            utls_fingerprint: "chrome".into(),
            skip_cert: true,
            ..Settings::default()
        };
        let o = bean(
            json!({"type": "trojan", "tag": "x", "server": "t", "server_port": 443, "password": "p", "junk": 1,
            "tls": {"enabled": true, "server_name": "t"}}),
        );
        assert_eq!(
            Value::Object(build(&o, &st).unwrap()),
            json!({"type": "trojan", "server": "t", "server_port": 443, "password": "p",
                "tls": {"enabled": true, "server_name": "t", "insecure": true, "utls": {"enabled": true, "fingerprint": "chrome"}},
                "multiplex": {"enabled": true, "protocol": "smux", "max_streams": 8}})
        );
    }

    #[test]
    fn reality_refuses_bad_short_id() {
        let o = bean(
            json!({"type": "vless", "server": "v", "server_port": 443, "tls": {"enabled": true, "reality": {"enabled": true, "public_key": "k", "short_id": "abc"}}}),
        );
        assert!(matches!(
            build(&o, &Settings::default()),
            Err(BuildError::Refused(_))
        ));
    }

    #[test]
    fn hysteria_speeds() {
        assert_eq!(speed_mbps(&json!("100 Mbps")), Some(100));
        assert_eq!(speed_mbps(&json!("50 MBps")), Some(400));
        assert_eq!(speed_mbps(&json!(12_500_000)), Some(100));
        assert_eq!(speed_mbps(&json!("fast")), None);
    }

    #[test]
    fn warp_endpoints_and_keepalive() {
        assert_eq!(
            split_warp_endpoint("engage.cloudflareclient.com:2408", 2408),
            ("engage.cloudflareclient.com".into(), 2408)
        );
        assert_eq!(
            split_warp_endpoint("[2606:4700:d0::a29f:c001]:500", 2408),
            ("2606:4700:d0::a29f:c001".into(), 500)
        );
        assert_eq!(
            split_warp_endpoint("2606:4700:d0::a29f:c001", 2408),
            ("2606:4700:d0::a29f:c001".into(), 2408)
        );
        assert_eq!(
            split_warp_endpoint("162.159.192.1:99999", 2408),
            ("162.159.192.1".into(), 2408)
        );
        let peer = |k: &str| Value::Object(wireguard_peer("a", 1, "", "", &[], k));
        assert_eq!(peer("25")["persistent_keepalive_interval"], json!(25));
        assert_eq!(
            peer("10-20")["persistent_keepalive_interval"],
            json!("10-20")
        );
        assert!(peer("soon").get("persistent_keepalive_interval").is_none());
        assert!(peer("0").get("persistent_keepalive_interval").is_none());
        assert_eq!(base64_reserved("AQID"), Some(vec![1, 2, 3]));
        assert_eq!(base64_reserved("AQ=="), None);
    }
}
