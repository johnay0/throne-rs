//! Share links of tuic, anytls, shadowtls, ssh, hysteria (v1 and v2) and WireGuard, read the way
//! 1.4.5's `ParseFromLink` reads them (on `QUrl` and `QUrlQuery`), stored in the `ExportToJson` shape
//! and checked by the same `Validate` as every import path.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use percent_encoding::percent_decode_str;
use serde_json::{Map, Value, json};

use crate::links::LinkError;
use crate::singbox::{
    Problem, cidr_ok, import_duration_text, int_or_range_ok, legacy_combo_value, one_of,
    ports_to_ports, put_list, put_positive, put_str, put_true, validate, wireguard_reserved,
};
use crate::tls::{LinkQuery, TlsBean, dial_from_link, quic_from_link};
use crate::{Outbound, to_ace_host};

type Obj = Map<String, Value>;

fn decode(s: &str) -> String {
    percent_decode_str(s).decode_utf8_lossy().into_owned()
}

/// The parts of a link as `QUrl` gives them.
pub(crate) struct QtUrl {
    pub(crate) scheme: String,
    /// `userName()`, fully decoded.
    pub(crate) user: String,
    /// `password()`, fully decoded; `None` without a `:` in the userinfo.
    pub(crate) password: Option<String>,
    /// `host(FullyEncoded)`: IDN as ACE, IPv6 without brackets.
    pub(crate) host: String,
    /// `port(0)`; 0 also when the port is not a number (a Hysteria range).
    pub(crate) port: u16,
    /// The text after the host's `:` when `QUrl` calls the port invalid.
    pub(crate) bad_port: Option<String>,
    pub(crate) query: LinkQuery,
    pub(crate) fragment: Option<String>,
}

impl QtUrl {
    pub(crate) fn parse(link: &str) -> Result<Self, LinkError> {
        let invalid = || LinkError::Invalid("Could not be parsed.".into());
        let (scheme, rest) = link.split_once("://").ok_or_else(invalid)?;
        let (rest, fragment) = match rest.split_once('#') {
            Some((r, f)) => (r, Some(decode(f))),
            None => (rest, None),
        };
        let (rest, query) = match rest.split_once('?') {
            Some((r, q)) => (r, q),
            None => (rest, ""),
        };
        let authority = rest.split('/').next().unwrap_or_default();
        let (userinfo, hostport) = match authority.rsplit_once('@') {
            Some((u, h)) => (Some(u), h),
            None => (None, authority),
        };
        let (user, password) = match userinfo {
            Some(u) => match u.split_once(':') {
                Some((n, p)) => (decode(n), Some(decode(p))),
                None => (decode(u), None),
            },
            None => (String::new(), None),
        };
        let (host, port_text) = if let Some(inner) = hostport.strip_prefix('[') {
            let (h, after) = inner.split_once(']').ok_or_else(invalid)?;
            (h.to_owned(), after.strip_prefix(':').map(str::to_owned))
        } else {
            match hostport.rsplit_once(':') {
                Some((h, p)) => (h.to_owned(), Some(p.to_owned())),
                None => (hostport.to_owned(), None),
            }
        };
        let host = decode(&host);
        if host.is_empty() && userinfo.is_none() && port_text.is_none() {
            return Err(invalid());
        }
        let (port, bad_port) = match port_text.as_deref() {
            None | Some("") => (0, None),
            Some(p) => match p.parse::<u16>() {
                Ok(n) => (n, None),
                Err(_) => (0, Some(p.to_owned())),
            },
        };
        let host = if host.contains(':') {
            host
        } else {
            to_ace_host(&host).to_lowercase()
        };
        Ok(Self {
            scheme: scheme.to_owned(),
            user,
            password,
            host,
            port,
            bad_port,
            query: LinkQuery::new(query),
            fragment,
        })
    }

    /// `outbound::ParseFromLink`: name, server, port and the dial fields.
    fn base(&self, kind: &str) -> Obj {
        let mut out = Obj::new();
        out.insert("type".into(), kind.into());
        if let Some(name) = &self.fragment {
            put_str(&mut out, "tag", name);
        }
        put_str(&mut out, "server", &self.host);
        put_positive(&mut out, "server_port", i64::from(self.port));
        dial_from_link(&self.query, &mut out);
        out
    }
}

fn not_parsed() -> LinkError {
    LinkError::Invalid("Could not be parsed.".into())
}

/// A failed parse that still names what it read: the import report's label is taken from it.
fn failed_with(out: &Obj) -> LinkError {
    crate::diag::stash_bean(out);
    not_parsed()
}

/// A failed deep link: the address and name read so far label the report.
fn deep_fail(server: &str, port: i64, name: &str) -> LinkError {
    let mut out = Obj::new();
    put_str(&mut out, "tag", name);
    put_str(&mut out, "server", server);
    put_positive(&mut out, "server_port", port);
    failed_with(&out)
}

fn finish(out: Obj, kind: &str, name: String) -> Result<Outbound, LinkError> {
    match validate(&out) {
        Ok(()) => Ok(Outbound::from_json(crate::singbox::stored(out))),
        Err(Problem::Refused(reason)) => Err(LinkError::Invalid(reason)),
        Err(Problem::Unported(_)) => Err(LinkError::Unported {
            kind: crate::registry_id(kind).into(),
            name,
        }),
    }
}

fn tls_forced(u: &QtUrl, utls_supported: bool) -> Result<Obj, LinkError> {
    let mut tls =
        TlsBean::from_link(&u.query, &u.scheme, utls_supported).map_err(LinkError::Invalid)?;
    tls.enabled = true;
    Ok(tls.export())
}

/// `naive::ParseFromLink` (`naive+https://` and `naive+quic://`).
pub(crate) fn parse_naive(link: &str) -> Result<Outbound, LinkError> {
    use crate::singbox::{NAIVE_CONGESTION_CONTROLS, header_pairs_object, naive_tls};
    let u = QtUrl::parse(link)?;
    if u.bad_port.is_some() {
        return Err(not_parsed());
    }
    let q = &u.query;
    let mut out = u.base("naive");
    put_str(&mut out, "username", &u.user);
    put_str(
        &mut out,
        "password",
        u.password.as_deref().unwrap_or_default(),
    );
    if u.port == 0 {
        out.insert("server_port".into(), 443.into());
    }
    if let Some(v) = q.get("insecure-concurrency") {
        let v = v.trim();
        if let Ok(n) = v.parse::<i32>()
            && n >= 0
        {
            put_positive(&mut out, "insecure_concurrency", i64::from(n));
        }
    }
    // Form-encoded like Go's url.Values: '+' is a space; lines split by CRLF or LF.
    if let Some(raw) = q.raw("extra-headers") {
        let text = decode(&raw.replace('+', " "));
        let pairs: Vec<(String, String)> = text
            .split('\n')
            .filter(|l| !l.is_empty())
            .filter_map(|line| {
                let line = line.strip_suffix('\r').unwrap_or(line);
                let colon = line.find(':').filter(|c| *c > 0)?;
                let name = line[..colon].trim();
                (!name.is_empty()).then(|| (name.to_owned(), line[colon + 1..].trim().to_owned()))
            })
            .collect();
        if !pairs.is_empty() {
            out.insert("extra_headers".into(), header_pairs_object(&pairs).into());
        }
    }
    if let Some(v) = q.get("uot") {
        put_true(
            &mut out,
            "udp_over_tcp",
            v == "true" || v.trim().parse::<i32>().is_ok_and(|n| n > 0),
        );
    }
    if u.scheme == "naive+quic" {
        out.insert("quic".into(), true.into());
        if let Some(v) = q.get("congestion_control") {
            let cc = legacy_combo_value(&v, NAIVE_CONGESTION_CONTROLS);
            if one_of(&cc, NAIVE_CONGESTION_CONTROLS) {
                put_str(&mut out, "quic_congestion_control", &cc);
            }
        }
    }
    let mut tls = TlsBean {
        enabled: true,
        ..TlsBean::default()
    };
    if let Some(v) = q.get("sni") {
        tls.server_name = v;
    }
    if let Some(v) = q.full("tls_certificate") {
        tls.certificate = v
            .split(',')
            .filter(|c| !c.is_empty())
            .map(str::to_owned)
            .collect();
    }
    if let Some(v) = q.full("tls_certificate_path") {
        tls.certificate_path = v;
    }
    if let Some(v) = q.get("tls_fragment") {
        tls.fragment = Some(v == "true");
    }
    tls.ech_from_link(q);
    out.insert("tls".into(), naive_tls(&tls.export(), true).into());
    if u.host.is_empty() {
        return Err(not_parsed());
    }
    finish(out, "naive", u.fragment.clone().unwrap_or_default())
}

/// RFC 9000 variable-length integer (the TrustTunnel deep link TLV).
fn read_varint(data: &[u8], pos: &mut usize) -> Option<u64> {
    let first = *data.get(*pos)?;
    let length = 1usize << (first >> 6);
    if *pos + length > data.len() {
        return None;
    }
    let mut value = u64::from(first & 0x3f);
    for i in 1..length {
        value = (value << 8) | u64::from(data[*pos + i]);
    }
    *pos += length;
    Some(value)
}

/// `derChainToPem`: concatenated DER certificates as PEM lines; empty when the chain does not parse.
fn der_chain_to_pem(chain: &[u8]) -> Vec<String> {
    let mut lines = Vec::new();
    let mut pos = 0usize;
    while pos + 2 <= chain.len() && chain[pos] == 0x30 {
        let mut header = 2usize;
        let mut length = u64::from(chain[pos + 1]);
        if length & 0x80 != 0 {
            let bytes = (length & 0x7f) as usize;
            if bytes == 0 || bytes > 4 || pos + 2 + bytes > chain.len() {
                return Vec::new();
            }
            length = 0;
            for i in 0..bytes {
                length = (length << 8) | u64::from(chain[pos + 2 + i]);
            }
            header += bytes;
        }
        let total = header as u64 + length;
        if pos as u64 + total > chain.len() as u64 {
            return Vec::new();
        }
        let total = total as usize;
        lines.push("-----BEGIN CERTIFICATE-----".to_owned());
        let encoded = STANDARD.encode(&chain[pos..pos + total]);
        for piece in encoded.as_bytes().chunks(64) {
            lines.push(String::from_utf8_lossy(piece).into_owned());
        }
        lines.push("-----END CERTIFICATE-----".to_owned());
        pos += total;
    }
    if pos == chain.len() {
        lines
    } else {
        Vec::new()
    }
}

/// `QByteArray::fromBase64(Base64UrlEncoding | OmitTrailingEquals)`: lenient, skipping other characters.
fn lenient_base64url(text: &str) -> Vec<u8> {
    let mut bits = 0u32;
    let mut count = 0u32;
    let mut out = Vec::new();
    for c in text.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => continue,
        };
        bits = (bits << 6) | u32::from(v);
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
            bits &= (1 << count) - 1;
        }
    }
    out
}

/// `trusttunnel::ParseFromDeepLink`: `tt://?<base64url TLV>` (DEEP_LINK.md, version 2).
fn parse_trusttunnel_deep_link(payload: &str) -> Result<Outbound, LinkError> {
    use crate::singbox::TrustTunnel;
    let data = lenient_base64url(payload);
    if data.is_empty() {
        return Err(not_parsed());
    }
    let mut tt = TrustTunnel {
        username: String::new(),
        password: String::new(),
        health_check: false,
        quic: false,
        congestion: String::new(),
        custom_sni: String::new(),
        client_random: String::new(),
        client_random_auth_key: String::new(),
    };
    let mut tls = TlsBean::default();
    let (mut server, mut port, mut name) = (String::new(), 0i64, String::new());
    let mut have_address = false;
    let mut extra_addresses = 0;
    let mut pos = 0usize;
    while pos < data.len() {
        let (Some(tag), Some(length)) =
            (read_varint(&data, &mut pos), read_varint(&data, &mut pos))
        else {
            return Err(deep_fail(&server, port, &name));
        };
        if length > (data.len() - pos) as u64 {
            return Err(deep_fail(&server, port, &name));
        }
        let value = &data[pos..pos + length as usize];
        pos += length as usize;
        let text = String::from_utf8_lossy(value).into_owned();
        let flag = value.first().is_some_and(|v| *v != 0);
        match tag {
            0x00 => {
                let mut at = 0;
                if read_varint(value, &mut at).is_none_or(|v| v > 2) {
                    return Err(deep_fail(&server, port, &name));
                }
            }
            0x01 => tls.server_name = text,
            0x02 => {
                if have_address {
                    extra_addresses += 1;
                } else {
                    let address = QtUrl::parse(&format!("tt://{text}"))
                        .map_err(|_| deep_fail(&server, port, &name))?;
                    if address.host.is_empty() || address.bad_port.is_some() {
                        return Err(deep_fail(&server, port, &name));
                    }
                    server = address.host;
                    // QUrl::port(443): the default only when no port is written.
                    let zero = text
                        .rsplit_once(':')
                        .is_some_and(|(_, p)| !p.is_empty() && p.bytes().all(|c| c == b'0'));
                    port = match address.port {
                        0 if zero => 0,
                        0 => 443,
                        p => i64::from(p),
                    };
                    have_address = true;
                }
            }
            0x03 => tt.custom_sni = text.trim().to_owned(),
            0x05 => tt.username = text,
            0x06 => tt.password = text,
            0x07 => tls.insecure = flag,
            0x08 => {
                tls.certificate = der_chain_to_pem(value);
                if tls.certificate.is_empty() {
                    return Err(deep_fail(&server, port, &name));
                }
            }
            0x09 => tt.quic = value.first() == Some(&2),
            0x0A => {
                if flag {
                    tls.fragment = Some(true);
                }
            }
            0x0B => tt.client_random = text.trim().to_owned(),
            0x0C => name = text,
            0x0E => {
                if !text.starts_with("https://") {
                    return Err(deep_fail(&server, port, &name));
                }
            }
            0x0F => tt.client_random_auth_key = text.trim().to_owned(),
            _ => {}
        }
    }
    if !tt.client_random_auth_key.is_empty() {
        tt.client_random.clear();
    }
    if extra_addresses > 0 {
        crate::diag::warn(
            "address",
            format!(
                "The link lists {extra_addresses} more server address(es); only the first one was imported."
            ),
            "",
        );
    }
    if !have_address
        || tls.server_name.is_empty()
        || tt.username.is_empty()
        || tt.password.is_empty()
    {
        return Err(deep_fail(&server, port, &name));
    }
    tls.enabled = true;
    let mut out = Obj::new();
    out.insert("type".into(), "trusttunnel".into());
    put_str(&mut out, "tag", &name);
    put_str(&mut out, "server", &server);
    put_positive(&mut out, "server_port", port);
    tt.export_into(&mut out);
    out.insert("tls".into(), tls.export().into());
    finish(out, "trusttunnel", name)
}

/// `trusttunnel::ParseFromLink`.
pub(crate) fn parse_trusttunnel(link: &str) -> Result<Outbound, LinkError> {
    use crate::singbox::{TrustTunnel, trusttunnel_import_congestion};
    let rest = link.split_once("://").map(|(_, r)| r).unwrap_or_default();
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    if authority_end == 0 && rest.starts_with('?') {
        let query = rest[1..].split('#').next().unwrap_or_default();
        return parse_trusttunnel_deep_link(query);
    }
    let u = QtUrl::parse(link)?;
    if u.bad_port.is_some() {
        return Err(not_parsed());
    }
    let q = &u.query;
    let mut out = u.base("trusttunnel");
    let congestion = q.get("congestion_control");
    let tt = TrustTunnel {
        username: u.user.clone(),
        password: u.password.clone().unwrap_or_default(),
        health_check: q.value("health_check") == "true",
        quic: congestion.is_some(),
        congestion: congestion
            .map(|c| trusttunnel_import_congestion(&c))
            .unwrap_or_default(),
        custom_sni: q.value("custom_sni").trim().to_owned(),
        client_random: q.value("client_random").trim().to_owned(),
        client_random_auth_key: q.value("client_random_auth_key").trim().to_owned(),
    };
    let mut tls = TlsBean::from_link(q, &u.scheme, true).map_err(LinkError::Invalid)?;
    tls.enabled = true;
    if u.port == 0 {
        out.insert("server_port".into(), 443.into());
    }
    if tt.username.is_empty() || tt.password.is_empty() || u.host.is_empty() {
        return Err(failed_with(&out));
    }
    tt.export_into(&mut out);
    out.insert("tls".into(), tls.export().into());
    finish(out, "trusttunnel", u.fragment.clone().unwrap_or_default())
}

/// `mieru::ParseFromLink`: the "simple" link only (`mieru://`, `mierus://`).
pub(crate) fn parse_mieru(link: &str) -> Result<Outbound, LinkError> {
    use crate::singbox::{mieru_fields, mieru_import_tuning, mieru_port_range_ok};
    let u = QtUrl::parse(link)?;
    let query_text = link
        .split_once('?')
        .map(|(_, q)| q.split('#').next().unwrap_or_default())
        .unwrap_or_default();
    if u.bad_port.is_some() || u.host.is_empty() || query_text.is_empty() {
        return Err(not_parsed());
    }
    let q = &u.query;
    let mut out = u.base("mieru");
    out.remove("server_port");
    let transport = q
        .all("protocol")
        .first()
        .map(|p| p.to_uppercase())
        .unwrap_or_else(|| "TCP".into());
    let mut ranges = Vec::new();
    let mut single: Option<i64> = None;
    for port in q.all("port") {
        let port = port.trim().to_owned();
        if port.is_empty() {
            continue;
        }
        if port.contains('-') {
            if mieru_port_range_ok(&port) {
                ranges.push(port);
            }
            continue;
        }
        let valid = port
            .parse::<i64>()
            .ok()
            .filter(|p| (1..=65535).contains(p) && !port.starts_with('+'));
        let Some(p) = valid else { continue };
        if single.is_none() {
            single = Some(p);
        } else {
            ranges.push(format!("{port}-{port}"));
        }
    }
    if let Some(p) = single {
        out.insert("server_port".into(), p.into());
    }
    let (multiplexing, pattern) = mieru_import_tuning(
        &q.get("multiplexing").unwrap_or_default(),
        &q.full("traffic-pattern").unwrap_or_default(),
    );
    mieru_fields(
        &mut out,
        &transport,
        &u.user,
        u.password.as_deref().unwrap_or_default(),
        &multiplexing,
        &pattern,
        &ranges.join(","),
    );
    finish(out, "mieru", u.fragment.clone().unwrap_or_default())
}

/// `snell::ParseFromLink`.
pub(crate) fn parse_snell(link: &str) -> Result<Outbound, LinkError> {
    use crate::singbox::{snell_fields, snell_import_network, snell_version_problem};
    let u = QtUrl::parse(link)?;
    if u.bad_port.is_some() || u.host.is_empty() {
        return Err(not_parsed());
    }
    let q = &u.query;
    let mut out = u.base("snell");
    let mut psk = u.user.clone();
    if psk.is_empty()
        && let Some(v) = q.full("psk")
    {
        psk = v;
    }
    let version = q
        .get("version")
        .map_or(4, |v| crate::settings::parse_int(&v));
    if let Some(Problem::Refused(reason) | Problem::Unported(reason)) =
        snell_version_problem(version)
    {
        return Err(LinkError::Invalid(reason));
    }
    let reuse = q
        .get("reuse")
        .is_some_and(|raw| raw.is_empty() || (raw != "0" && !raw.eq_ignore_ascii_case("false")));
    snell_fields(
        &mut out,
        version,
        &psk,
        &q.full("userkey").unwrap_or_default(),
        reuse,
        &q.get("network")
            .map(|v| snell_import_network(&v))
            .unwrap_or_default(),
        &q.get("obfs")
            .map(|v| v.trim().to_lowercase())
            .unwrap_or_default(),
        q.full("obfs-host").unwrap_or_default().trim(),
        q.get("mode").unwrap_or_default().trim(),
    );
    finish(out, "snell", u.fragment.clone().unwrap_or_default())
}

/// `tuic::ParseFromLink`.
pub(crate) fn parse_tuic(link: &str) -> Result<Outbound, LinkError> {
    if QtUrl::parse(link)?.bad_port.is_some() {
        return Err(not_parsed());
    }
    const CC: &[&str] = &["cubic", "new_reno", "bbr"];
    let u = QtUrl::parse(link)?;
    let q = &u.query;
    let mut out = u.base("tuic");
    put_str(&mut out, "uuid", &u.user);
    put_str(
        &mut out,
        "password",
        u.password.as_deref().unwrap_or_default(),
    );
    if let Some(v) = q.get("congestion_control") {
        let cc = legacy_combo_value(&v, CC);
        if one_of(&cc, CC) {
            put_str(&mut out, "congestion_control", &cc);
        }
    }
    let udp_over_stream = q.value("udp_over_stream") == "true";
    if let Some(v) = q.get("udp_relay_mode") {
        let mode = legacy_combo_value(&v, &["native", "quic"]);
        if !udp_over_stream && (mode == "native" || mode == "quic") {
            out.insert("udp_relay_mode".into(), mode.into());
        }
    }
    put_true(&mut out, "udp_over_stream", udp_over_stream);
    put_true(
        &mut out,
        "zero_rtt_handshake",
        q.value("zero_rtt_handshake") == "true",
    );
    if let Some(v) = q.get("heartbeat") {
        put_str(&mut out, "heartbeat", &import_duration_text(&v));
    }
    out.insert("tls".into(), tls_forced(&u, false)?.into());
    quic_from_link(q, &mut out);
    if u.port == 0 {
        out.insert("server_port".into(), 443.into());
    }
    if u.user.is_empty() || u.host.is_empty() {
        return Err(not_parsed());
    }
    finish(out, "tuic", u.fragment.clone().unwrap_or_default())
}

/// `anyTLS::ParseFromLink`.
pub(crate) fn parse_anytls(link: &str) -> Result<Outbound, LinkError> {
    if QtUrl::parse(link)?.bad_port.is_some() {
        return Err(not_parsed());
    }
    let u = QtUrl::parse(link)?;
    let q = &u.query;
    let mut out = u.base("anytls");
    out.remove("tcp_fast_open");
    put_str(&mut out, "password", &u.user);
    if u.port == 0 {
        out.insert("server_port".into(), 443.into());
    }
    for key in ["idle_session_check_interval", "idle_session_timeout"] {
        let value = match q.get(key) {
            Some(v) if crate::settings::is_valid_duration(v.trim()) => v.trim().to_owned(),
            _ => "30s".to_owned(),
        };
        put_str(&mut out, key, &value);
    }
    let min_idle = q
        .get("min_idle_session")
        .and_then(|v| v.trim().parse::<i32>().ok())
        .filter(|v| *v >= 0)
        .map_or(5, i64::from);
    out.insert("min_idle_session".into(), min_idle.into());
    out.insert("tls".into(), tls_forced(&u, true)?.into());
    finish(out, "anytls", u.fragment.clone().unwrap_or_default())
}

/// `shadowtls::ParseFromLink`.
pub(crate) fn parse_shadowtls(link: &str) -> Result<Outbound, LinkError> {
    if QtUrl::parse(link)?.bad_port.is_some() {
        return Err(not_parsed());
    }
    let u = QtUrl::parse(link)?;
    let q = &u.query;
    let mut out = u.base("shadowtls");
    let mut version = 1;
    let raw = q.value("version").trim().to_owned();
    if !raw.is_empty() {
        match raw.parse::<i64>() {
            Ok(v) if (0..=3).contains(&v) => version = v,
            _ => {
                return Err(LinkError::Invalid(
                    "Use ShadowTLS version 1, 2 or 3.".into(),
                ));
            }
        }
    }
    out.insert("version".into(), version.into());
    if version > 1 {
        put_str(
            &mut out,
            "password",
            u.password.as_deref().unwrap_or_default(),
        );
    }
    out.insert("tls".into(), tls_forced(&u, true)?.into());
    if u.port == 0 {
        out.insert("server_port".into(), 443.into());
    }
    if u.host.is_empty() {
        return Err(not_parsed());
    }
    finish(out, "shadowtls", u.fragment.clone().unwrap_or_default())
}

/// `QByteArray::fromBase64` without options: skips foreign characters, stops at `=`.
fn lenient_base64(s: &str) -> Vec<u8> {
    let cleaned: String = s
        .chars()
        .take_while(|&c| c != '=')
        .filter(|c| c.is_ascii_alphanumeric() || *c == '+' || *c == '/')
        .collect();
    let usable = cleaned.len() - cleaned.len() % 4;
    let mut out = STANDARD.decode(&cleaned[..usable]).unwrap_or_default();
    let rest = &cleaned[usable..];
    if rest.len() >= 2 {
        let padded = format!("{rest}{}", "=".repeat(4 - rest.len()));
        if let Ok(tail) = STANDARD.decode(padded) {
            out.extend(tail);
        }
    }
    out
}

/// `sshLinkItems`: each item its own unpadded base64 text, joined by `-`.
fn ssh_link_items(raw: &str) -> Vec<String> {
    raw.split('-')
        .filter(|i| !i.is_empty())
        .filter_map(|item| {
            let mut padded = item.to_owned();
            while padded.len() % 4 != 0 {
                padded.push('=');
            }
            STANDARD
                .decode(padded)
                .ok()
                .filter(|d| !d.is_empty())
                .map(|d| String::from_utf8_lossy(&d).trim().to_owned())
        })
        .collect()
}

/// `ssh::ParseFromLink`.
pub(crate) fn parse_ssh(link: &str) -> Result<Outbound, LinkError> {
    if QtUrl::parse(link)?.bad_port.is_some() {
        return Err(not_parsed());
    }
    let u = QtUrl::parse(link)?;
    let q = &u.query;
    let mut out = u.base("ssh");
    let mut user = q.full("user").unwrap_or_default();
    let mut password = q.full("password").unwrap_or_default();
    if !q.has("user") && !u.user.is_empty() {
        user = u.user.clone();
    }
    if !q.has("password") && u.password.as_deref().is_some_and(|p| !p.is_empty()) {
        password = u.password.clone().unwrap_or_default();
    }
    put_str(&mut out, "user", &user);
    put_str(&mut out, "password", &password);
    let key = q.value("private_key");
    if !key.is_empty() {
        put_str(
            &mut out,
            "private_key",
            &String::from_utf8_lossy(&lenient_base64(&key)),
        );
    }
    put_str(
        &mut out,
        "private_key_path",
        &q.full("private_key_path").unwrap_or_default(),
    );
    put_str(
        &mut out,
        "private_key_passphrase",
        &q.value("private_key_passphrase"),
    );
    put_list(&mut out, "host_key", &ssh_link_items(&q.value("host_key")));
    put_list(
        &mut out,
        "host_key_algorithms",
        &ssh_link_items(&q.value("host_key_algorithms")),
    );
    put_str(
        &mut out,
        "client_version",
        q.full("client_version").unwrap_or_default().trim(),
    );
    if u.host.is_empty() {
        return Err(not_parsed());
    }
    finish(out, "ssh", u.fragment.clone().unwrap_or_default())
}

/// `clashBandwidthToMbps`, shared with the Clash reader.
fn bandwidth(text: &str) -> i64 {
    crate::clash::bandwidth_mbps(text)
}

/// `hysteria::ParseFromLink`, both versions.
pub(crate) fn parse_hysteria(link: &str) -> Result<Outbound, LinkError> {
    let u = QtUrl::parse(link)?;
    let q = &u.query;
    let v1 = u.scheme == "hysteria";
    let mut out = u.base(if v1 { "hysteria" } else { "hysteria2" });
    let mut server_ports: Vec<String> = Vec::new();
    // A port range in the authority, which QUrl calls an invalid port.
    if let Some(bad) = &u.bad_port {
        let ranges: String = bad
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == ',' || *c == '-')
            .collect();
        if !ranges.is_empty() {
            server_ports = ranges
                .split(',')
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect();
        }
    }
    let (mut obfs, mut obfs_type) = (String::new(), "salamander".to_owned());
    let (mut min_size, mut max_size) = (0, 0);
    if v1 {
        // `hysteriaRejectTransport` reports a protocol other than udp, which refuses the profile.
        if let Some(v) = q.full("obfsParam") {
            obfs = v;
        }
        if let Some(v) = q.full("auth_base64") {
            out.insert("auth".into(), v.into());
        }
        if let Some(v) = q.get("auth") {
            out.remove("auth");
            out.insert("auth_str".into(), v.into());
        }
        out.retain(|k, v| !(matches!(k.as_str(), "auth" | "auth_str") && v.as_str() == Some("")));
    } else {
        let password = match &u.password {
            Some(p) if !p.is_empty() => format!("{}:{p}", u.user),
            _ => u.user.clone(),
        };
        put_str(&mut out, "password", &password);
        if let Some(v) = q.full("obfs-password") {
            obfs = v;
        }
        obfs_type = if let Some(t) = q.get("obfs") {
            match t.trim().to_lowercase().as_str() {
                "none" | "plain" => String::new(),
                other => other.to_owned(),
            }
        } else if q.has("min_packet_size") || q.has("max_packet_size") {
            "gecko".to_owned()
        } else {
            "salamander".to_owned()
        };
        for (key, target) in [
            ("min_packet_size", &mut min_size),
            ("max_packet_size", &mut max_size),
        ] {
            if let Some(v) = q.get(key)
                && let Ok(n) = v.trim().parse::<i64>()
                && (0..=2048).contains(&n)
            {
                *target = n;
            }
        }
        // `hysteriaDropBadGeckoSizes`: sizes the core would refuse are reported and dropped.
        if obfs_type == "gecko"
            && crate::diag::validate_ext::hysteria_gecko_sizes(min_size, max_size).is_some()
        {
            (min_size, max_size) = (0, 0);
        }
        if let Some(v) = q.get("hop_interval_max") {
            put_str(&mut out, "hop_interval_max", &import_duration_text(&v));
        }
        if let Some(v) = q.get("bbr_profile") {
            let v = v.trim();
            if one_of(v, &["standard", "conservative", "aggressive"]) {
                put_str(&mut out, "bbr_profile", v);
            }
        }
        put_true(
            &mut out,
            "disable_chrome_parrot",
            q.value("disable_chrome_parrot") == "true",
        );
    }
    for (key, field) in [("upmbps", "up_mbps"), ("downmbps", "down_mbps")] {
        if let Some(v) = q.full(key) {
            put_positive(&mut out, field, bandwidth(&v));
        }
    }
    if let Some(v) = q.get("hop_interval") {
        put_str(&mut out, "hop_interval", &import_duration_text(&v));
    }
    if let Some(v) = q.full("mport") {
        server_ports = v
            .split(',')
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
    }
    put_list(&mut out, "server_ports", &ports_to_ports(&server_ports));
    if !obfs.is_empty() {
        if v1 {
            out.insert("obfs".into(), obfs.into());
        } else {
            out.insert(
                "obfs".into(),
                json!({"type": obfs_type, "password": obfs, "min_packet_size": min_size, "max_packet_size": max_size}),
            );
        }
    }
    let mut tls = TlsBean::from_link(q, &u.scheme, false).map_err(LinkError::Invalid)?;
    tls.enabled = true;
    // Hex here, base64 in sing-box; the official client strips ':' and '-'.
    if let Some(pins) = q.full("pinSHA256") {
        for pin in pins.split(',').map(str::trim).filter(|p| !p.is_empty()) {
            let hex: String = pin.chars().filter(|&c| c != ':' && c != '-').collect();
            let hash = if hex.len() == 64 && hex.bytes().all(|c| c.is_ascii_hexdigit()) {
                let bytes: Vec<u8> = (0..32)
                    .map(|k| u8::from_str_radix(&hex[2 * k..2 * k + 2], 16).unwrap_or(0))
                    .collect();
                STANDARD.encode(bytes)
            } else if crate::singbox::base64_key_ok(pin, 32)
                || base64::engine::general_purpose::STANDARD_NO_PAD
                    .decode(pin)
                    .is_ok_and(|b| b.len() == 32 && pin.len() == 43)
            {
                STANDARD.encode(lenient_base64(pin))
            } else {
                // Reported, and the report refuses the profile.
                continue;
            };
            if !tls.certificate_sha256.contains(&hash) {
                tls.certificate_sha256.push(hash);
            }
        }
    }
    out.insert("tls".into(), tls.export().into());
    quic_from_link(q, &mut out);
    if v1 {
        // hysteriaFoldV1Quic: the deprecated windows fill only unset QUIC fields.
        let window = |key: &str| {
            q.value(key)
                .trim()
                .parse::<u64>()
                .ok()
                .filter(|b| *b > 0)
                .map(|b| b.to_string())
        };
        if let Some(b) = window("recv_window_conn")
            && !out.contains_key("connection_receive_window")
        {
            out.insert("connection_receive_window".into(), b.into());
        }
        if let Some(b) = window("recv_window")
            && !out.contains_key("stream_receive_window")
        {
            out.insert("stream_receive_window".into(), b.into());
        }
        if q.value("disable_mtu_discovery") == "true" {
            out.insert("disable_path_mtu_discovery".into(), true.into());
        }
    }
    if u.port == 0 && server_ports.is_empty() {
        out.insert("server_port".into(), 443.into());
    }
    finish(
        out,
        if v1 { "hysteria" } else { "hysteria2" },
        u.fragment.clone().unwrap_or_default(),
    )
}

/// `wireguard::ParseFromLink` (the URL form).
pub(crate) fn parse_wireguard(link: &str) -> Result<Outbound, LinkError> {
    if QtUrl::parse(link)?.bad_port.is_some() {
        return Err(not_parsed());
    }
    let u = QtUrl::parse(link)?;
    let q = &u.query;
    let name = u.fragment.clone().unwrap_or_default();
    // AmneziaWG: the alternative spellings first, so the primary one wins as in 1.4.5.
    const AMNEZIA: &[&str] = &[
        "jc",
        "jmin",
        "jmax",
        "s1",
        "s2",
        "s3",
        "s4",
        "h1",
        "h2",
        "h3",
        "h4",
        "i1",
        "i2",
        "i3",
        "i4",
        "i5",
        "headerprotectionkey",
        "header_protection_key",
        "contentpaddingaddition",
        "content_padding_addition",
        "rekey_after_time",
        "rekey_timeout",
        "reject_after_time",
        "keepalive_timeout",
        "max_handshake_attempts",
        "random_trailers",
        "disable_cookies",
    ];
    let mut amnezia: Option<crate::wireguard::Amnezia> =
        (q.full("enable_amnezia").unwrap_or_default() == "true").then(Default::default);
    for key in AMNEZIA {
        if let Some(v) = q.full(key) {
            let a = amnezia.get_or_insert_with(Default::default);
            // A bad S1-S4 is reported (`wireguardAmneziaInt`) and refuses the profile through the report.
            let _ = a.set_text(key, &v);
        }
    }
    let mut out = Obj::new();
    out.insert("type".into(), "wireguard".into());
    put_str(&mut out, "tag", &name);
    dial_from_link(q, &mut out);
    let private_key = q
        .full("private_key")
        .or_else(|| q.full("privatekey"))
        .unwrap_or_else(|| u.user.clone());
    put_str(&mut out, "private_key", &private_key);
    let first = |keys: &[&str]| keys.iter().find_map(|k| q.full(k)).unwrap_or_default();
    let public_key = first(&["public_key", "publickey", "peer_public_key"]);
    let psk = first(&["pre_shared_key", "preshared_key", "presharedkey", "psk"]);
    let address_text = if let Some(v) = q.full("local_address") {
        v.replace(' ', "").replace('-', ",")
    } else if let Some(v) = q.full("address") {
        v.replace(' ', "")
    } else {
        q.full("ip").map(|v| v.replace(' ', "")).unwrap_or_default()
    };
    let address: Vec<String> = address_text
        .split(',')
        .map(str::trim)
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
        .filter(|a| cidr_ok(a))
        .collect();
    put_list(&mut out, "address", &address);
    let mut mtu = 1420;
    let mut workers = 0;
    for (key, target) in [("mtu", &mut mtu), ("workers", &mut workers)] {
        if let Some(v) = q.full(key)
            && let Ok(n) = v.trim().parse::<i32>()
            && n >= 0
        {
            *target = i64::from(n);
        }
    }
    put_positive(&mut out, "mtu", mtu);
    put_true(
        &mut out,
        "system",
        q.full("use_system_interface").unwrap_or_default() == "true",
    );
    put_positive(&mut out, "worker_count", workers);
    if let Some(v) = q.full("udp_timeout") {
        put_str(&mut out, "udp_timeout", &import_duration_text(&v));
    }
    let port = if u.port == 0 {
        51820
    } else {
        i64::from(u.port)
    };
    let mut peer = Obj::new();
    put_str(&mut peer, "address", &u.host);
    put_positive(&mut peer, "port", port);
    put_str(&mut peer, "public_key", &public_key);
    put_str(&mut peer, "pre_shared_key", &psk);
    if let Some(raw) = q.full("reserved")
        && let Some(bytes) = wireguard_reserved(&raw)
    {
        peer.insert("reserved".into(), json!(bytes));
    }
    for key in [
        "persistent_keepalive_interval",
        "persistent_keepalive",
        "keepalive",
    ] {
        let Some(v) = q.full(key) else { continue };
        let v = v.trim().to_owned();
        if !v.is_empty() && int_or_range_ok(&v, i64::from(i32::MAX)) {
            if let Ok(seconds) = v.parse::<i32>() {
                put_positive(
                    &mut peer,
                    "persistent_keepalive_interval",
                    i64::from(seconds),
                );
            } else if v.contains('-') {
                peer.insert("persistent_keepalive_interval".into(), v.into());
            }
        }
        break;
    }
    if let Some(a) = &amnezia {
        let o = a.export();
        if !o.is_empty() {
            out.insert("amnezia_wg".into(), o.into());
        }
    }
    if !peer.is_empty() {
        out.insert("peers".into(), json!([peer]));
    }
    if private_key.is_empty() || public_key.is_empty() || u.host.is_empty() {
        return Err(not_parsed());
    }
    finish(out, "wireguard", name)
}
