//! The WireGuard / AmneziaWG bean (`src/configs/outbounds/wireguard.cpp`): its fields, the
//! `.conf` file reader, the AmneziaWG readers of every import path, `ExportToJson` and the AmneziaWG
//! part of `Validate`.

use serde_json::{Map, Value, json};

use crate::singbox::{base64_key_ok, cidr_ok, int_or_range_ok, put_positive, put_str, put_true};

type Obj = Map<String, Value>;

const INT_MAX: i64 = i32::MAX as i64;
const UINT32_MAX: i64 = u32::MAX as i64;

/// The AmneziaWG fields; `None` on the bean means plain WireGuard.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct Amnezia {
    pub jc: i64,
    pub jmin: i64,
    pub jmax: i64,
    pub s: [i64; 4],
    pub h: [String; 4],
    pub i: [String; 5],
    pub header_protection_key: String,
    pub content_padding_addition: String,
    pub rekey_after_time: String,
    pub rekey_timeout: String,
    pub reject_after_time: String,
    pub keepalive_timeout: String,
    pub max_handshake_attempts: String,
    pub random_trailers: bool,
    pub disable_cookies: bool,
}

impl Amnezia {
    /// `AmneziaToJson`.
    pub fn export(&self) -> Obj {
        let mut o = Obj::new();
        put_positive(&mut o, "jc", self.jc);
        put_positive(&mut o, "jmin", self.jmin);
        put_positive(&mut o, "jmax", self.jmax);
        for (k, v) in ["s1", "s2", "s3", "s4"].iter().zip(self.s) {
            put_positive(&mut o, k, v);
        }
        for (k, v) in ["h1", "h2", "h3", "h4"].iter().zip(&self.h) {
            put_str(&mut o, k, v);
        }
        for (k, v) in ["i1", "i2", "i3", "i4", "i5"].iter().zip(&self.i) {
            put_str(&mut o, k, v);
        }
        for (k, v) in [
            ("header_protection_key", &self.header_protection_key),
            ("content_padding_addition", &self.content_padding_addition),
            ("rekey_after_time", &self.rekey_after_time),
            ("rekey_timeout", &self.rekey_timeout),
            ("reject_after_time", &self.reject_after_time),
            ("keepalive_timeout", &self.keepalive_timeout),
            ("max_handshake_attempts", &self.max_handshake_attempts),
        ] {
            put_str(&mut o, k, v);
        }
        put_true(&mut o, "random_trailers", self.random_trailers);
        put_true(&mut o, "disable_cookies", self.disable_cookies);
        o
    }

    /// `AmneziaFromJson` (sing-box `amnezia_wg`).
    pub fn from_json(o: &Obj) -> Self {
        let int = |k: &str| match o.get(k).and_then(Value::as_f64) {
            Some(f) if f.fract() == 0.0 && f.abs() <= INT_MAX as f64 => f as i64,
            _ => 0,
        };
        let text = |k: &str| {
            o.get(k)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned()
        };
        // AmneziaRangeFromJson: text as written, a number as its decimal form.
        let range = |k: &str| match o.get(k) {
            None => String::new(),
            Some(Value::String(s)) => s.clone(),
            Some(v) => match v.as_f64() {
                Some(f) if f.fract() == 0.0 && f.abs() <= INT_MAX as f64 => format!("{}", f as i64),
                _ => "0".to_owned(),
            },
        };
        Self {
            jc: int("jc"),
            jmin: int("jmin"),
            jmax: int("jmax"),
            s: [int("s1"), int("s2"), int("s3"), int("s4")],
            h: ["h1", "h2", "h3", "h4"].map(|k| text(k).trim().to_owned()),
            i: ["i1", "i2", "i3", "i4", "i5"].map(text),
            header_protection_key: text("header_protection_key"),
            content_padding_addition: range("content_padding_addition"),
            rekey_after_time: range("rekey_after_time"),
            rekey_timeout: range("rekey_timeout"),
            reject_after_time: range("reject_after_time"),
            keepalive_timeout: range("keepalive_timeout"),
            max_handshake_attempts: range("max_handshake_attempts"),
            random_trailers: o
                .get("random_trailers")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            disable_cookies: o
                .get("disable_cookies")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        }
    }

    /// Reads one AmneziaWG key of a link or `.conf` file (`wireguard::ParseFromLink`); `None` for other keys.
    /// An S value out of range must match the server, so it refuses the profile.
    pub fn set_text(&mut self, key: &str, value: &str) -> Option<Result<(), String>> {
        let int = |max: i64, must: bool| -> Result<i64, String> {
            match value.trim().parse::<i64>() {
                Ok(v) if (0..=max).contains(&v) => Ok(v),
                _ if must => Err(format!("{key} must be a whole number from 0 to {max}.")),
                _ => Ok(0),
            }
        };
        let r = match key {
            "jc" => int(INT_MAX, false).map(|v| self.jc = v),
            "jmin" => int(INT_MAX, false).map(|v| self.jmin = v),
            "jmax" => int(INT_MAX, false).map(|v| self.jmax = v),
            "s1" | "s2" | "s3" | "s4" => {
                let idx = usize::from(key.as_bytes()[1] - b'1');
                int(65535, true).map(|v| self.s[idx] = v)
            }
            "h1" | "h2" | "h3" | "h4" => {
                self.h[usize::from(key.as_bytes()[1] - b'1')] = value.trim().to_owned();
                Ok(())
            }
            "i1" | "i2" | "i3" | "i4" | "i5" => {
                self.i[usize::from(key.as_bytes()[1] - b'1')] = value.to_owned();
                Ok(())
            }
            "header_protection_key" | "headerprotectionkey" => {
                self.header_protection_key = value.to_owned();
                Ok(())
            }
            "content_padding_addition" | "contentpaddingaddition" => {
                self.content_padding_addition = value.to_owned();
                Ok(())
            }
            "rekey_after_time" | "rekeyaftertime" => {
                self.rekey_after_time = value.to_owned();
                Ok(())
            }
            "rekey_timeout" | "rekeytimeout" => {
                self.rekey_timeout = value.to_owned();
                Ok(())
            }
            "reject_after_time" | "rejectaftertime" => {
                self.reject_after_time = value.to_owned();
                Ok(())
            }
            "keepalive_timeout" | "keepalivetimeout" => {
                self.keepalive_timeout = value.to_owned();
                Ok(())
            }
            "max_handshake_attempts" | "maxhandshakeattempts" => {
                self.max_handshake_attempts = value.to_owned();
                Ok(())
            }
            "random_trailers" | "randomtrailers" => {
                self.random_trailers = amnezia_bool(value);
                Ok(())
            }
            "disable_cookies" | "disablecookies" => {
                self.disable_cookies = amnezia_bool(value);
                Ok(())
            }
            _ => return None,
        };
        Some(r)
    }
}

/// `ParseAmneziaBool`.
fn amnezia_bool(v: &str) -> bool {
    matches!(
        v.trim().to_lowercase().as_str(),
        "true" | "1" | "on" | "yes"
    )
}

/// The WireGuard bean.
#[derive(Debug, Clone)]
pub(crate) struct WgBean {
    pub name: String,
    pub dial: Obj,
    pub private_key: String,
    pub address: Vec<String>,
    pub mtu: i64,
    pub system: bool,
    pub worker_count: i64,
    pub udp_timeout: String,
    pub peer_address: String,
    pub peer_port: i64,
    pub public_key: String,
    pub pre_shared_key: String,
    pub reserved: Vec<i64>,
    pub keepalive: String,
    pub amnezia: Option<Amnezia>,
}

impl Default for WgBean {
    fn default() -> Self {
        Self {
            name: String::new(),
            dial: Obj::new(),
            private_key: String::new(),
            address: Vec::new(),
            mtu: 1420,
            system: false,
            worker_count: 0,
            udp_timeout: String::new(),
            peer_address: String::new(),
            peer_port: 0,
            public_key: String::new(),
            pre_shared_key: String::new(),
            reserved: Vec::new(),
            keepalive: String::new(),
            amnezia: None,
        }
    }
}

impl WgBean {
    /// `FixAddress` then `wireguardDropBadAddresses`.
    pub fn fix_address(&mut self) {
        self.address = self
            .address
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
            .filter(|a| cidr_ok(a))
            .collect();
    }

    /// Stores `text` as the keepalive when `Checks::WireguardKeepalive` takes it.
    pub fn set_keepalive(&mut self, text: &str) {
        let t = text.trim();
        if !t.is_empty() && int_or_range_ok(t, INT_MAX) {
            self.keepalive = t.to_owned();
        }
    }

    /// `wireguard::ExportToJson`.
    pub fn export(&self) -> Obj {
        let mut out = Obj::new();
        out.insert("type".into(), "wireguard".into());
        put_str(&mut out, "tag", &self.name);
        for (k, v) in &self.dial {
            out.insert(k.clone(), v.clone());
        }
        put_str(&mut out, "private_key", &self.private_key);
        if !self.address.is_empty() {
            out.insert("address".into(), json!(self.address));
        }
        put_positive(&mut out, "mtu", self.mtu);
        put_true(&mut out, "system", self.system);
        put_positive(&mut out, "worker_count", self.worker_count);
        put_str(&mut out, "udp_timeout", &self.udp_timeout);
        if let Some(a) = &self.amnezia {
            let o = a.export();
            if !o.is_empty() {
                out.insert("amnezia_wg".into(), o.into());
            }
        }
        let mut peer = Obj::new();
        put_str(&mut peer, "address", &self.peer_address);
        put_positive(&mut peer, "port", self.peer_port);
        put_str(&mut peer, "public_key", &self.public_key);
        put_str(&mut peer, "pre_shared_key", &self.pre_shared_key);
        if !self.reserved.is_empty() {
            peer.insert("reserved".into(), json!(self.reserved));
        }
        // Peer::WriteKeepalive: a positive number as a number, a range as text.
        if !self.keepalive.is_empty() {
            if let Ok(seconds) = self.keepalive.parse::<i32>() {
                put_positive(
                    &mut peer,
                    "persistent_keepalive_interval",
                    i64::from(seconds),
                );
            } else if self.keepalive.split_once('-').is_some_and(|(a, z)| {
                !a.is_empty()
                    && !z.is_empty()
                    && a.bytes().chain(z.bytes()).all(|c| c.is_ascii_digit())
            }) {
                peer.insert(
                    "persistent_keepalive_interval".into(),
                    self.keepalive.clone().into(),
                );
            }
        }
        if !peer.is_empty() {
            out.insert("peers".into(), json!([peer]));
        }
        out
    }
}

/// The AmneziaWG part of `wireguard::Validate` (`AmneziaIssues`), over the stored `amnezia_wg`.
pub(crate) fn amnezia_problem(a: &Obj) -> Option<String> {
    let int = |k: &str| a.get(k).and_then(Value::as_i64).unwrap_or(0);
    let text = |k: &str| {
        a.get(k)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    for k in ["s1", "s2", "s3", "s4"] {
        if int(k) > 65535 {
            return Some(format!("{k} must be a whole number from 0 to 65535."));
        }
    }
    let headers = ["h1", "h2", "h3", "h4"].map(text);
    for (n, h) in headers.iter().enumerate() {
        if !int_or_range_ok(h, UINT32_MAX) {
            return Some(format!(
                "H{} must be a whole number or a range like 10-20.",
                n + 1
            ));
        }
    }
    // AmneziaHeaders: the four magic headers must not overlap (unset ones are 1, 2, 3 and 4).
    let ranges: Vec<(i64, i64)> = headers
        .iter()
        .enumerate()
        .map(|(n, h)| {
            let t = h.trim();
            if t.is_empty() {
                return (n as i64 + 1, n as i64 + 1);
            }
            match t.split_once('-') {
                Some((lo, hi)) => (lo.parse().unwrap_or(0), hi.parse().unwrap_or(0)),
                None => {
                    let v = t.parse().unwrap_or(0);
                    (v, v)
                }
            }
        })
        .collect();
    for i in 0..ranges.len() {
        for j in i + 1..ranges.len() {
            if ranges[i].0 <= ranges[j].1 && ranges[j].0 <= ranges[i].1 {
                return Some(format!(
                    "H{} and H{} overlap; each magic header needs its own number or range (unset ones are 1, 2, 3 and 4).",
                    i + 1,
                    j + 1
                ));
            }
        }
    }
    for k in ["i1", "i2", "i3", "i4", "i5"] {
        if let Some(p) = signature_problem(&text(k)) {
            return Some(p);
        }
    }
    let hpk = text("header_protection_key");
    if !hpk.trim().is_empty() {
        if !base64_key_ok(&hpk, 32) {
            return Some("Must be a 32-byte key in base64 (44 characters).".into());
        }
        for (n, k) in ["s1", "s2", "s3", "s4"].iter().enumerate() {
            if int(k) < 12 {
                return Some(format!(
                    "Header protection needs S1 to S4 of at least 12 each; S{} is {}.",
                    n + 1,
                    int(k)
                ));
            }
        }
    }
    for k in [
        "content_padding_addition",
        "rekey_after_time",
        "rekey_timeout",
        "reject_after_time",
        "keepalive_timeout",
        "max_handshake_attempts",
    ] {
        if !int_or_range_ok(&text(k), UINT32_MAX) {
            return Some(format!("{k} must be a whole number or a range like 10-20."));
        }
    }
    None
}

/// `Checks::AmneziaSignature`: `<b 0x…>`, `<r N>`, `<rc N>`, `<rd N>`, `<dz N>`, `<t>`, `<d>`, `<ds>` tags.
fn signature_problem(spec: &str) -> Option<String> {
    let mut rest = spec;
    loop {
        let Some(start) = rest.find('<') else {
            return None;
        };
        let Some(end_rel) = rest[start..].find('>') else {
            return Some("A tag is missing its closing >.".into());
        };
        let inner = &rest[start + 1..start + end_rel];
        rest = &rest[start + end_rel + 1..];
        let parts: Vec<&str> = inner.split_whitespace().collect();
        let Some(tag) = parts.first() else {
            return Some("Empty tag <>.".into());
        };
        let arg = parts.get(1).copied().unwrap_or_default();
        match *tag {
            "b" => {
                let hex = arg.strip_prefix("0x").unwrap_or(arg);
                if hex.is_empty()
                    || hex.len() % 2 != 0
                    || !hex.bytes().all(|c| c.is_ascii_hexdigit())
                {
                    return Some(
                        "<b> needs an even number of hex digits, for example <b 0x1a2b>.".into(),
                    );
                }
            }
            "r" | "rc" | "rd" | "dz" => {
                let n = arg.strip_prefix('+').unwrap_or(arg);
                if n.parse::<u64>().is_err() {
                    return Some(format!(
                        "<{tag}> needs a whole number of bytes, for example <{tag} 16>."
                    ));
                }
            }
            "t" | "d" | "ds" => {}
            other => return Some(format!("Unknown tag <{other}>.")),
        }
    }
}

// ---- `.conf` files -------------------------------------------------------------------------------------

/// `hasWireGuardSections`.
pub(crate) fn has_sections(text: &str) -> bool {
    text.contains("[Interface]") && text.contains("[Peer]")
}

/// `looksLikeName`: has a letter or digit and a word other than the generic ones.
fn looks_like_name(comment: &str) -> bool {
    const GENERIC: &[&str] = &[
        "peer",
        "server",
        "wireguard",
        "configuration",
        "config",
        "interface",
        "client",
        "wg",
    ];
    if !comment.chars().any(char::is_alphanumeric) {
        return false;
    }
    comment
        .to_lowercase()
        .split(|c: char| c.is_whitespace() || matches!(c, '_' | '-' | '.' | ':'))
        .map(|w| w.trim_end_matches(|c: char| c.is_ascii_digit()))
        .filter(|w| !w.is_empty())
        .any(|w| !GENERIC.contains(&w))
}

/// `extractWireGuardNames`: `# Name = …` anywhere, or the comment right above the last `[Peer]`.
fn names(text: &str) -> (String, String) {
    let (mut explicit, mut peer_comment, mut last) = (String::new(), String::new(), String::new());
    for raw in text.lines() {
        let line = raw.trim();
        let comment = line.starts_with('#') || line.starts_with(';');
        if !comment {
            if line.to_lowercase().starts_with("[peer]") {
                peer_comment = last.clone();
            }
            last.clear();
            continue;
        }
        let c = line
            .trim_start_matches(|ch: char| ch == '#' || ch == ';' || ch.is_whitespace())
            .trim();
        if explicit.is_empty() {
            let lower = c.to_lowercase();
            for key in ["name", "remarks", "remark"] {
                if let Some(rest) = lower.strip_prefix(key) {
                    let rest_trim = rest.trim_start();
                    if rest_trim.starts_with(':') || rest_trim.starts_with('=') {
                        let offset = c.len() - rest_trim.len() + 1;
                        let value = c[offset..].trim();
                        if !value.is_empty() {
                            explicit = value.to_owned();
                        }
                        break;
                    }
                }
            }
        }
        // directiveRe `^\w+\s*=`: a commented-out option such as "# DNS = 1.1.1.1" is no name.
        let word = c
            .bytes()
            .take_while(|ch| ch.is_ascii_alphanumeric() || *ch == b'_')
            .count();
        let directive = word > 0 && c[word..].trim_start().starts_with('=');
        last = if !directive && looks_like_name(c) {
            c.to_owned()
        } else {
            String::new()
        };
    }
    (explicit, peer_comment)
}

/// `wireguard::ParseFromLink`'s `.conf` branch, named as `Parser::wireguardFile` names it.
/// `Err(None)` is "could not be parsed" without a reason of its own.
pub(crate) fn parse_conf(text: &str, override_name: &str) -> Result<WgBean, String> {
    let mut b = WgBean::default();
    let mut server = String::new();
    for line in text.lines() {
        // wg and wg-quick cut every line at '#'.
        let line = line.split('#').next().unwrap_or_default().trim();
        if line.is_empty() || line.starts_with(';') || line == "[Peer]" || line == "[Interface]" {
            continue;
        }
        let Some((raw_key, value)) = line.split_once('=') else {
            continue;
        };
        let raw_key = raw_key.trim();
        let key = raw_key.to_lowercase();
        let value = value.trim();
        match key.as_str() {
            "privatekey" => b.private_key = value.to_owned(),
            "address" => b.address.extend(
                value
                    .replace(' ', "")
                    .split(',')
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned),
            ),
            "mtu" => {
                if let Ok(v) = value.parse::<i64>()
                    && (0..=INT_MAX).contains(&v)
                {
                    b.mtu = v;
                }
            }
            "publickey" => b.public_key = value.to_owned(),
            "presharedkey" | "preshared_key" | "psk" => b.pre_shared_key = value.to_owned(),
            "persistentkeepalive" | "persistent_keepalive" => b.set_keepalive(value),
            "endpoint" => {
                if let Some(colon) = value.rfind(':') {
                    let mut host = value[..colon].trim();
                    if host.starts_with('[') && host.ends_with(']') {
                        host = &host[1..host.len() - 1];
                    }
                    let port_text = value[colon + 1..].trim();
                    let port = match port_text.parse::<i64>() {
                        Ok(p) if (1..=65535).contains(&p) => p,
                        _ => return Err("Must be a port from 1 to 65535.".into()),
                    };
                    b.peer_address = host.to_owned();
                    b.peer_port = port;
                    server = host.to_owned();
                }
            }
            _ => {
                if let Some(r) = b.amnezia_mut_for(&key, value) {
                    r?;
                }
            }
        }
    }
    b.fix_address();
    if b.private_key.is_empty() {
        return Err("The [Interface] section has no PrivateKey.".into());
    }
    if b.public_key.is_empty() {
        return Err("The [Peer] section has no PublicKey.".into());
    }
    if server.is_empty() {
        return Err("The [Peer] section has no Endpoint such as vpn.example.com:51820.".into());
    }
    let (explicit, peer_comment) = names(text);
    b.name = [override_name, explicit.as_str(), peer_comment.as_str()]
        .into_iter()
        .map(str::trim)
        .find(|n| !n.is_empty())
        .unwrap_or_default()
        .to_owned();
    Ok(b)
}

impl WgBean {
    /// Routes an AmneziaWG key to the AmneziaWG fields, turning them on.
    fn amnezia_mut_for(&mut self, key: &str, value: &str) -> Option<Result<(), String>> {
        let mut probe = self.amnezia.clone().unwrap_or_default();
        let r = probe.set_text(key, value)?;
        self.amnezia = Some(probe);
        Some(r)
    }
}

/// `wireguardNoiseOn`: GFW-knocker Xray's noise presets, or a custom hex header.
pub(crate) fn noise_on(wnoise: &str) -> bool {
    if wnoise.is_empty() || wnoise == "none" {
        return false;
    }
    if matches!(wnoise, "quic" | "quicv1" | "quicinit" | "random") {
        return true;
    }
    let head: String = wnoise.chars().take(100).collect();
    !head.is_empty() && head.len() % 2 == 0 && head.bytes().all(|c| c.is_ascii_hexdigit())
}

/// `wireguardNoiseRange`: `n` or `lo-hi` in either order, capped; anything else is the default.
pub(crate) fn noise_range(text: &str, mut low: i64, mut high: i64, cap: i64) -> (i64, i64) {
    let parts: Vec<&str> = text.split('-').collect();
    if parts.len() <= 2 {
        let from = parts.first().and_then(|p| p.trim().parse::<i64>().ok());
        let to = parts.last().and_then(|p| p.trim().parse::<i64>().ok());
        if let (Some(f), Some(t)) = (from, to)
            && f >= 0
            && t >= 0
        {
            low = f;
            high = t;
        }
    }
    (low.min(high).min(cap), low.max(high).min(cap))
}
