//! 1.4.5's Xray VLESS editor (`edit_xrayvless.cpp`) with the dialog's Xray stream part
//! (`dialog_edit_profile_xray.cpp`, `_xhttp.cpp`, `_kcp.cpp`, `_xdrive.cpp`) and the Xray multiplex.
//!
//! Every row reads and writes the bean through `XrayVless` (the database loader and `ExportToJson`), so a save
//! stores what 1.4.5's `onEnd` + `saveXrayStream` store. The sub-dialogs (Finalmask, XHTTP Extra, XDRIVE
//! Template, Custom Multiplex) are rows of their own: the JSON ones as several lines.

use serde_json::Value;
use throne_model::xray::XrayVless;

use super::{
    Bind, Cond, Ctx, FINGERPRINTS, Form, HEADER_PAIRS, JsonRow, Kind, NONE, Obj, Section, common,
    custom, parse_header_pairs, parse_int,
};

/// A row whose codec works on the loaded `XrayVless`: `get` reads it, `set` changes it before it is exported
/// back over the stored bean.
macro_rules! xr {
    ($key:expr, $label:expr, $kind:expr, |$v:ident| $get:expr, |$w:ident, $t:tt, $c:tt| $set:expr) => {
        custom(
            $key,
            $label,
            $kind,
            |o| {
                let $v = XrayVless::load(o);
                $get
            },
            |o, $t, $c| {
                let mut $w = XrayVless::load(o);
                $set;
                *o = $w.export();
            },
        )
    };
}

const NET: &str = "streamSettings.network";
const SEC: &str = "streamSettings.security";
const SERVICE: &str = "xdrive.service";
const NETWORKS: &[&str] = &["raw", "xhttp", "ws", "httpupgrade", "grpc", "kcp", "xdrive"];
const XHTTP_MODES: &[&str] = &["auto", "packet-up", "stream-up", "stream-one"];
const XDRIVE_SERVICES: &[&str] = &["google-drive", "s3", "template", "local"];
const FLOWS: &[&str] = &["", "xtls-rprx-vision", "xtls-rprx-vision-udp443"];
const MUX_STATES: &[&str] = &["Keep default", "Enabled", "Disabled", "Custom"];
const UDP443: &[&str] = &["Reject", "Allow", "Skip"];
const UDP443_MODES: &[&str] = &["reject", "allow", "skip"];
/// `xrayKCP`'s defaults in the editor's order: mtu, tti, uplink, downlink, cwnd multiplier, max sending window.
const KCP_DEFAULTS: [i64; 6] = [1350, 50, 5, 20, 1, 2_097_152];

fn positive(n: i64) -> String {
    if n == 0 { String::new() } else { n.to_string() }
}

fn split_trim(text: &str) -> Vec<String> {
    text.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

/// `getHeadersString` of a name/value list.
fn headers_text(headers: &[String]) -> String {
    if !headers.len().is_multiple_of(2) {
        return String::new();
    }
    headers
        .chunks(2)
        .map(|p| format!("{}=\"{}\"", p[0], p[1]))
        .collect::<Vec<_>>()
        .join(" ")
}

/// `parseHeaderPairs` as a name/value list.
fn header_list(text: &str) -> Option<Vec<String>> {
    Some(
        parse_header_pairs(text)?
            .into_iter()
            .flat_map(|(k, v)| [k, v])
            .collect(),
    )
}

/// `Checks::HeaderPairs`.
fn header_pairs_check(text: &str) -> Option<String> {
    let t = text.trim();
    if t.is_empty() {
        return None;
    }
    if t.contains('|') {
        return Some("Must not contain \"|\", which separates headers in share links.".into());
    }
    let ok = t.matches('"').count().is_multiple_of(2)
        && parse_header_pairs(t).is_some_and(|p| !p.is_empty());
    (!ok).then(|| HEADER_PAIRS.into())
}

/// A JSON object field (what 1.4.5's JSON editor dialog accepts): empty, or an object.
fn json_object_check(text: &str) -> Option<String> {
    if text.trim().is_empty() {
        return None;
    }
    match serde_json::from_str::<Value>(text) {
        Ok(Value::Object(_)) => None,
        Ok(_) => Some("Must be a JSON object.".into()),
        Err(e) => Some(format!("Not valid JSON: {e}")),
    }
}

fn json_text(o: &Obj) -> String {
    if o.is_empty() {
        String::new()
    } else {
        serde_json::to_string_pretty(o).unwrap_or_default()
    }
}

/// The object a JSON field holds; `None` while it is not one (the row's check says so).
fn json_object(text: &str) -> Option<Obj> {
    if text.trim().is_empty() {
        return Some(Obj::new());
    }
    match serde_json::from_str::<Value>(text) {
        Ok(Value::Object(o)) => Some(o),
        _ => None,
    }
}

/// The Finalmask row's object, upgraded as the editor upgrades it.
fn finalmask_of(v: &XrayVless) -> Obj {
    let mut fm = v.stream.finalmask.clone();
    throne_model::xray::upgrade_finalmask(&mut fm);
    fm
}

/// The resolvers row: mKCP with an xdns mask in the Finalmask row.
fn xdns_shown(ctx: &Ctx) -> bool {
    ctx.get(NET) == "kcp"
        && json_object(ctx.get("streamSettings.finalmask"))
            .is_some_and(|fm| throne_model::xray::finalmask_has_xdns(&fm))
}

/// `getMuxState`.
fn mux_state(v: &XrayVless) -> usize {
    let m = &v.mux;
    let own = m.concurrency.is_some()
        || m.max_connections.is_some()
        || m.xudp_concurrency.is_some()
        || !m.xudp_proxy_udp443.is_empty();
    if m.use_default {
        0
    } else if !m.enabled {
        2
    } else if own {
        3
    } else {
        1
    }
}

/// `xdriveSecretsFromUi`: the secrets as the chosen service's rows give them.
fn xdrive_secrets(ctx: &Ctx, stored: &[String]) -> Vec<String> {
    let t = |k: &str| ctx.get(k).trim().to_owned();
    match ctx.get(SERVICE) {
        "template" => split_trim(ctx.get("xdrive.secrets")),
        "s3" => {
            let mut keys = vec![t("xdrive.s3_access_key"), t("xdrive.s3_secret_key")];
            let token = t("xdrive.s3_session_token");
            if !token.is_empty() {
                keys.push(token);
            }
            keys
        }
        // Xray takes exactly these three, so entries a list carried past them are dropped.
        "google-drive" => vec![
            t("xdrive.client_id"),
            t("xdrive.client_secret"),
            t("xdrive.refresh_token"),
        ],
        _ => stored.to_vec(),
    }
}

/// What `saveXrayStream` does beside the rows: the finalmask upgraded and the XDRIVE secrets taken from the
/// service's rows.
fn finish(o: &mut Obj, ctx: &Ctx) {
    let mut v = XrayVless::load(o);
    throne_model::xray::upgrade_finalmask(&mut v.stream.finalmask);
    if v.stream.network == "xdrive" {
        v.stream.xdrive.secrets = xdrive_secrets(ctx, &v.stream.xdrive.secrets);
    }
    *o = v.export();
}

/// A KCP row: Xray's default shows empty, and an empty row stores it.
macro_rules! kcp_row {
    ($i:expr, $key:expr, $label:expr, $tip:expr) => {
        xr!(
            $key,
            $label,
            Kind::Number,
            |v| {
                let n = v.stream.kcp.values[$i];
                if n == KCP_DEFAULTS[$i] {
                    String::new()
                } else {
                    n.to_string()
                }
            },
            |w, t, _| {
                if t.is_empty() {
                    w.stream.kcp.values[$i] = KCP_DEFAULTS[$i];
                } else if let Some(n) = parse_int(t) {
                    w.stream.kcp.values[$i] = n;
                }
            }
        )
        .tip($tip)
    };
}

/// An XDRIVE tuning row (`XDRIVE_TUNING` order): 0 keeps Xray's default and shows empty.
macro_rules! tuning_row {
    ($i:expr, $key:expr, $label:expr, $tip:expr) => {
        xr!(
            $key,
            $label,
            Kind::Number,
            |v| positive(v.stream.xdrive.tuning[$i]),
            |w, t, _| w.stream.xdrive.tuning[$i] = parse_int(t).unwrap_or(0)
        )
        .tip($tip)
    };
}

pub(super) fn form() -> Form {
    const XNET: &[&str] = &["xnet"];
    const XSEC: &[&str] = &["xsec"];
    const XMUX: &[&str] = &["xmux"];
    let net = |n: &'static [&'static str]| Cond::Is(NET, n);
    let common_box = Cond::Not(NET, &["raw", "xdrive", "kcp"]);
    let xdrive = net(&["xdrive"]);
    let kcp = net(&["kcp"]);
    let service =
        |s: &'static [&'static str]| Cond::All(vec![net(&["xdrive"]), Cond::Is(SERVICE, s)]);
    let tls = Cond::Is(SEC, &["tls"]);
    let reality = Cond::Is(SEC, &["reality"]);
    let security_box = Cond::Is(SEC, &["tls", "reality"]);
    let mux_custom = Cond::Is("mux", &["Custom"]);

    let server = Bind::Custom(super::Codec {
        get: |o| XrayVless::load(o).server,
        set: |o, t, _| {
            let mut w = XrayVless::load(o);
            w.server = t.to_owned();
            *o = w.export();
        },
    });
    let port = Bind::Custom(super::Codec {
        get: |o| positive(XrayVless::load(o).server_port),
        set: |o, t, _| {
            let mut w = XrayVless::load(o);
            w.server_port = parse_int(t).unwrap_or(0);
            *o = w.export();
        },
    });
    let common_section = common(NONE, server, port);

    let mut flow = xr!(
        "flow",
        "Flow",
        Kind::Choice,
        |v| {
            // Matching ignores case, so saving canonicalises it; an unknown flow stays for the rule to flag.
            let flow = v.flow.trim();
            match FLOWS.iter().find(|f| f.eq_ignore_ascii_case(flow)) {
                Some(f) => (*f).to_owned(),
                None if flow.eq_ignore_ascii_case("none") => String::new(),
                None => flow.to_owned(),
            }
        },
        |w, t, _| w.flow = t.to_owned()
    );
    flow.options = FLOWS;
    let vless = Section {
        title: "VLESS (Xray)",
        rows: vec![
            xr!("id", "UUID", Kind::Text, |v| v.uuid, |w, t, _| w.uuid =
                t.to_owned()),
            xr!(
                "encryption",
                "Encryption",
                Kind::Text,
                |v| v.encryption,
                |w, t, _| w.encryption = t.to_owned()
            ),
            flow,
        ],
    };

    let mut network = xr!(
        NET,
        "Network",
        Kind::Choice,
        |v| v.stream.network,
        |w, t, _| w.stream.network = t.to_owned()
    )
    .resets("xnet");
    network.options = NETWORKS;
    let mut security = xr!(
        SEC,
        "Security",
        Kind::Choice,
        |v| {
            let s = v.stream.security.to_lowercase();
            if s == "none" { String::new() } else { s }
        },
        |w, t, _| w.stream.security = t.to_owned()
    )
    .resets("xsec");
    security.options = &["", "tls", "reality"];
    let mut finalmask = xr!(
        "streamSettings.finalmask",
        "Finalmask",
        Kind::Lines,
        |v| json_text(&finalmask_of(&v)),
        |w, t, _| {
            if let Some(mut fm) = json_object(t) {
                throne_model::xray::upgrade_finalmask(&mut fm);
                w.stream.finalmask = fm;
            }
        }
    )
    .tip("finalmask: Xray's finalmask object, as JSON.")
    .fields(&["streamSettings.finalmask.*"]);
    finalmask.check = Some(json_object_check);
    finalmask.json = Some(JsonRow::Xray);
    let mut mux = xr!(
        "mux",
        "Multiplex",
        Kind::Choice,
        |v| MUX_STATES[mux_state(&v)].into(),
        |w, t, _| {
            // `saveMuxState`: every state but Custom drops the own settings.
            let state = MUX_STATES.iter().position(|s| *s == t).unwrap_or(0);
            w.mux.use_default = state == 0;
            w.mux.enabled = state == 1 || state == 3;
            if state != 3 {
                w.mux.concurrency = None;
                w.mux.max_connections = None;
                w.mux.xudp_concurrency = None;
                w.mux.xudp_proxy_udp443.clear();
            }
        }
    );
    mux.options = MUX_STATES;
    let settings = Section {
        title: "Settings",
        rows: vec![network, security, finalmask, mux],
    };

    // The Custom Multiplex dialog: `CustomSettings()` shown, `SetCustomSettings()` stored whole.
    let mut udp443 = xr!(
        "mux.xudpProxyUDP443",
        "UDP/443",
        Kind::Choice,
        |v| {
            let mode = if v.mux.xudp_proxy_udp443.is_empty() {
                "reject"
            } else {
                v.mux.xudp_proxy_udp443.as_str()
            };
            UDP443[UDP443_MODES.iter().position(|m| *m == mode).unwrap_or(0)].into()
        },
        |w, t, _| {
            let i = UDP443.iter().position(|l| *l == t).unwrap_or(0);
            w.mux.xudp_proxy_udp443 = UDP443_MODES[i].into();
        }
    )
    .tip("How the mux handles UDP to port 443 (QUIC). Default: Reject.")
    .show(&mux_custom)
    .groups(XMUX);
    udp443.options = UDP443;
    let multiplex = Section {
        title: "Multiplex",
        rows: vec![
            xr!(
                "mux.concurrency",
                "Concurrency",
                Kind::Number,
                |v| v.mux.concurrency.unwrap_or(8).to_string(),
                |w, t, _| w.mux.concurrency = Some(parse_int(t).unwrap_or(0))
            )
            .tip("Streams per connection. 0: Xray's default 8; -1: TCP skips the mux.")
            .show(&mux_custom)
            .groups(XMUX),
            xr!(
                "mux.maxConnections",
                "Max Connections",
                Kind::Number,
                |v| positive(v.mux.max_connections.unwrap_or(0)),
                |w, t, _| w.mux.max_connections = Some(parse_int(t).unwrap_or(0))
            )
            .tip("Most connections for TCP and for XUDP each. Empty: no limit.")
            .show(&mux_custom)
            .groups(XMUX),
            xr!(
                "mux.xudpConcurrency",
                "XUDP Concurrency",
                Kind::Number,
                |v| v.mux.xudp_concurrency.unwrap_or(16).to_string(),
                |w, t, _| w.mux.xudp_concurrency = Some(parse_int(t).unwrap_or(0))
            )
            .tip("UDP streams per XUDP connection. 0: use TCP connections; -1: skip the mux.")
            .show(&mux_custom)
            .groups(XMUX),
            udp443,
        ],
    };

    let mut fingerprint = xr!(
        "xray.fingerprint",
        "Fingerprint",
        Kind::Choice,
        |v| if v.stream.security == "tls" {
            v.stream.tls.fingerprint
        } else {
            v.stream.reality.fingerprint
        },
        |w, t, _| match w.stream.security.as_str() {
            "tls" => w.stream.tls.fingerprint = t.to_owned(),
            "reality" => w.stream.reality.fingerprint = t.to_owned(),
            _ => {}
        }
    )
    .show(&security_box)
    .groups(XSEC)
    .fields(&[
        "streamSettings.tlsSettings.fingerprint",
        "streamSettings.realitySettings.fingerprint",
    ]);
    fingerprint.options = FINGERPRINTS;
    let security_settings = Section {
        title: "Security Settings",
        rows: vec![
            xr!(
                "xray.sni",
                "SNI",
                Kind::Text,
                |v| if v.stream.security == "tls" {
                    v.stream.tls.server_name
                } else {
                    v.stream.reality.server_name
                },
                |w, t, _| match w.stream.security.as_str() {
                    "tls" => w.stream.tls.server_name = t.to_owned(),
                    "reality" => w.stream.reality.server_name = t.to_owned(),
                    _ => {}
                }
            )
            .show(&security_box)
            .groups(XSEC)
            .fields(&[
                "streamSettings.tlsSettings.serverName",
                "streamSettings.realitySettings.serverName",
            ]),
            fingerprint,
            xr!(
                "streamSettings.tlsSettings.alpn",
                "ALPN",
                Kind::Text,
                |v| v.stream.tls.alpn.join(","),
                |w, t, _| w.stream.tls.alpn = split_trim(t)
            )
            .show(&tls)
            .groups(XSEC),
            xr!(
                "streamSettings.tlsSettings.pinnedPeerCertSha256",
                "Pinned Cert SHA256",
                Kind::Text,
                |v| v.stream.tls.pinned_peer_cert_sha256,
                |w, t, _| w.stream.tls.pinned_peer_cert_sha256 = t.to_owned()
            )
            .tip("pinnedPeerCertSha256: hex SHA-256 of the peer certificate, comma-separated.")
            .show(&tls)
            .groups(XSEC),
            xr!(
                "streamSettings.tlsSettings.verifyPeerCertByName",
                "Verify Cert Name",
                Kind::Text,
                |v| v.stream.tls.verify_peer_cert_by_name,
                |w, t, _| w.stream.tls.verify_peer_cert_by_name = t.to_owned()
            )
            .tip("verifyPeerCertByName: verify the certificate against this name, not the SNI.")
            .show(&tls)
            .groups(XSEC),
            xr!(
                "streamSettings.tlsSettings.echConfigList",
                "ECH Config List",
                Kind::Text,
                |v| v.stream.tls.ech_config_list,
                |w, t, _| w.stream.tls.ech_config_list = t.to_owned()
            )
            .tip("echConfigList: base64 ECHConfigList, or domain+https://dns/dns-query.")
            .show(&tls)
            .groups(XSEC),
            xr!(
                "streamSettings.tlsSettings.cipherSuites",
                "Cipher Suites",
                Kind::Text,
                |v| v.stream.tls.cipher_suites,
                |w, t, _| {
                    // `splitCipherSuites(..).join(':')`.
                    w.stream.tls.cipher_suites = t
                        .split([':', ','])
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .collect::<Vec<_>>()
                        .join(":")
                }
            )
            .tip("cipherSuites: colon-separated TLS 1.2 suites; needs the \"unsafe\" fingerprint.")
            .show(&tls)
            .groups(XSEC),
            xr!(
                "streamSettings.realitySettings.password",
                "Reality Pbk",
                Kind::Text,
                |v| v.stream.reality.password,
                |w, t, _| w.stream.reality.password = t.to_owned()
            )
            .show(&reality)
            .groups(XSEC),
            xr!(
                "streamSettings.realitySettings.shortId",
                "Reality SID",
                Kind::Text,
                |v| v.stream.reality.short_id,
                |w, t, _| w.stream.reality.short_id = t.to_owned()
            )
            .show(&reality)
            .groups(XSEC),
            xr!(
                "streamSettings.realitySettings.spiderX",
                "Reality SpiderX",
                Kind::Text,
                |v| v.stream.reality.spider_x,
                |w, t, _| w.stream.reality.spider_x = t.to_owned()
            )
            .show(&reality)
            .groups(XSEC),
        ],
    };

    let mut headers = xr!(
        "xray.headers",
        "Headers",
        Kind::Text,
        |v| match v.stream.network.as_str() {
            "xhttp" => headers_text(&v.stream.xhttp.headers),
            "ws" => headers_text(&v.stream.ws.headers),
            "httpupgrade" => headers_text(&v.stream.httpupgrade.headers),
            _ => String::new(),
        },
        |w, t, _| {
            if let Some(h) = header_list(t) {
                match w.stream.network.as_str() {
                    "xhttp" => w.stream.xhttp.headers = h,
                    "ws" => w.stream.ws.headers = h,
                    "httpupgrade" => w.stream.httpupgrade.headers = h,
                    _ => {}
                }
            }
        }
    )
    .show(&Cond::All(vec![
        common_box.clone(),
        Cond::Not(NET, &["grpc"]),
    ]))
    .groups(XNET)
    .fields(&[
        "streamSettings.httpupgradeSettings.headers",
        "streamSettings.xhttpSettings.extra.headers",
    ]);
    headers.check = Some(header_pairs_check);
    let mut mode = xr!(
        "streamSettings.xhttpSettings.mode",
        "Mode",
        Kind::Choice,
        |v| v.stream.xhttp.mode,
        |w, t, _| w.stream.xhttp.mode = t.to_owned()
    )
    .tip("mode: XHTTP mode; auto picks packet-up, or stream-one with REALITY.")
    .show(&net(&["xhttp"]))
    .groups(XNET);
    mode.options = XHTTP_MODES;
    let mut extra = xr!(
        "xray.extra",
        "Extra",
        Kind::Lines,
        |v| {
            let mut e = v.stream.xhttp.extra();
            if v.stream.xhttp.mode == "stream-one" {
                e.remove("downloadSettings");
            }
            json_text(&e)
        },
        |w, t, ctx| {
            let Some(typed) = json_object(t) else { return };
            let mut typed = throne_model::xray::canonical_xhttp_extra(&typed);
            // Headers have their own row.
            match typed.remove("headers") {
                Some(Value::Object(h)) => {
                    w.stream.xhttp.headers = h
                        .iter()
                        .flat_map(|(k, v)| [k.clone(), v.as_str().unwrap_or_default().to_owned()])
                        .collect();
                }
                Some(Value::Array(a)) => {
                    w.stream.xhttp.headers = a
                        .iter()
                        .map(|v| v.as_str().unwrap_or_default().to_owned())
                        .collect();
                }
                _ => {}
            }
            // Stream-one hides downloadSettings without dropping it until the profile is saved.
            let stored = w.stream.xhttp.extra();
            let shown_without = ctx.get("streamSettings.xhttpSettings.mode") == "stream-one";
            if shown_without
                && !typed.contains_key("downloadSettings")
                && let Some(hidden) = stored.get("downloadSettings")
            {
                typed.insert("downloadSettings".into(), hidden.clone());
            }
            w.stream.xhttp.set_extra(&typed);
        }
    )
    .tip("XHTTP extra settings as JSON: padding, upload tuning, session keys, xmux and downloadSettings. Keys: xPaddingBytes, xPaddingObfsMode, xPaddingKey, xPaddingHeader, xPaddingPlacement, xPaddingMethod, uplinkHTTPMethod, uplinkDataPlacement, uplinkDataKey, uplinkChunkSize, noGRPCHeader, sessionIDPlacement, sessionIDKey, sessionIDTable, sessionIDLength, seqPlacement, seqKey, scMaxEachPostBytes, scMinPostsIntervalMs, xmux: {maxConcurrency, maxConnections, cMaxReuseTimes, hMaxRequestTimes, hMaxReusableSecs, hKeepAlivePeriod}, downloadSettings")
    .show(&net(&["xhttp"]))
    .groups(XNET)
    .fields(&["streamSettings.xhttpSettings.extra.*"]);
    extra.check = Some(json_object_check);
    extra.json = Some(JsonRow::XhttpExtra);
    let resolvers = xr!(
        "streamSettings.xdnsResolvers",
        "Resolvers",
        Kind::Lines,
        |v| v.stream.xdns_lines.join("\n"),
        |w, t, _| {
            w.stream.xdns_lines = t
                .split('\n')
                .map(|l| l.trim_end_matches('\r'))
                .filter(|l| !l.trim().is_empty())
                .map(str::to_owned)
                .collect();
        }
    )
    .tip("One per line. Replaces the resolvers in Finalmask; empty keeps them.")
    .show(&Cond::All(vec![kcp.clone(), Cond::Test(xdns_shown)]))
    .groups(XNET);
    // `ResolverSourceWidget`'s IP list, filled by `fill_choices`.
    let resolver_list = xr!(
        "streamSettings.xdnsResolverList",
        "IP list",
        Kind::Choice,
        |v| if v.stream.xdns_list_id >= 0 {
            v.stream.xdns_list_id.to_string()
        } else {
            String::new()
        },
        |w, t, _| {
            w.stream.xdns_list_id = t.parse::<i64>().ok().filter(|n| *n >= 0).unwrap_or(-1);
        }
    )
    .tip("Resolvers from this IP list, used after the lines above. Default port: 53.")
    .show(&Cond::All(vec![kcp.clone(), Cond::Test(xdns_shown)]))
    .groups(XNET);
    let network_settings = Section {
        title: "Network Settings",
        rows: vec![
            xr!(
                "xray.host",
                "Host",
                Kind::Text,
                |v| match v.stream.network.as_str() {
                    "xhttp" => v.stream.xhttp.host,
                    "grpc" => v.stream.grpc.authority,
                    "ws" => v.stream.ws.host,
                    "httpupgrade" => v.stream.httpupgrade.host,
                    _ => String::new(),
                },
                |w, t, _| match w.stream.network.as_str() {
                    "xhttp" => w.stream.xhttp.host = t.to_owned(),
                    "grpc" => w.stream.grpc.authority = t.to_owned(),
                    "ws" => w.stream.ws.host = t.to_owned(),
                    "httpupgrade" => w.stream.httpupgrade.host = t.to_owned(),
                    _ => {}
                }
            )
            .show(&common_box)
            .groups(XNET),
            xr!(
                "xray.path",
                "Path",
                Kind::Text,
                |v| match v.stream.network.as_str() {
                    "xhttp" => v.stream.xhttp.path,
                    "grpc" => v.stream.grpc.service_name,
                    "ws" => v.stream.ws.path,
                    "httpupgrade" => v.stream.httpupgrade.path,
                    _ => String::new(),
                },
                |w, t, _| match w.stream.network.as_str() {
                    "xhttp" => w.stream.xhttp.path = t.to_owned(),
                    "grpc" => w.stream.grpc.service_name = t.to_owned(),
                    "ws" => w.stream.ws.path = t.to_owned(),
                    "httpupgrade" => w.stream.httpupgrade.path = t.to_owned(),
                    _ => {}
                }
            )
            .show(&common_box)
            .groups(XNET),
            headers,
            xr!(
                "xray.ed",
                "EarlyData Length",
                Kind::Number,
                |v| match v.stream.network.as_str() {
                    "ws" => v.stream.ws.ed.to_string(),
                    "httpupgrade" => v.stream.httpupgrade.ed.to_string(),
                    _ => "0".into(),
                },
                |w, t, _| {
                    let n = parse_int(t).unwrap_or(0);
                    match w.stream.network.as_str() {
                        "ws" => w.stream.ws.ed = n,
                        "httpupgrade" => w.stream.httpupgrade.ed = n,
                        _ => {}
                    }
                }
            )
            .show(&Cond::All(vec![
                common_box.clone(),
                Cond::Not(NET, &["xhttp", "grpc"]),
            ]))
            .groups(XNET)
            .fields(&[
                "streamSettings.wsSettings.ed",
                "streamSettings.httpupgradeSettings.ed",
            ]),
            xr!(
                "streamSettings.grpcSettings.multiMode",
                "Multi mode",
                Kind::Check,
                |v| v.stream.grpc.multi_mode.to_string(),
                |w, t, _| w.stream.grpc.multi_mode = t == "true"
            )
            .show(&net(&["grpc"]))
            .groups(XNET),
            mode,
            extra,
            kcp_row!(
                0,
                "streamSettings.kcpSettings.mtu",
                "MTU",
                "mtu: Largest packet mKCP sends, in bytes, from 21 to 8192. Default: 1350."
            )
            .show(&kcp)
            .groups(XNET),
            kcp_row!(
                1,
                "streamSettings.kcpSettings.tti",
                "TTI",
                "tti: How often mKCP sends, in milliseconds, from 10 to 1000. Default: 50."
            )
            .show(&kcp)
            .groups(XNET),
            resolvers,
            resolver_list,
            // `ResolverSourceWidget`'s Find resolvers, on the profile as last saved.
            super::find_resolvers().show(&Cond::All(vec![kcp.clone(), Cond::Test(xdns_shown)])),
        ],
    };

    let mut service_row = xr!(
        SERVICE,
        "Service",
        Kind::Choice,
        |v| v.stream.xdrive.service,
        |w, t, _| w.stream.xdrive.service = t.to_owned()
    )
    .tip("service: Where both ends exchange the stream: google-drive uses a Google Drive folder, s3 a bucket of any S3-compatible storage, template any HTTP storage API described by Template, local a folder on this machine.")
    .show(&xdrive)
    .groups(XNET)
    .fields(&["streamSettings.xdriveSettings.service"]);
    service_row.options = XDRIVE_SERVICES;
    let secret_row =
        |key: &'static str, label: &'static str, i: usize, tip: &'static str, shown: &Cond| {
            let get: fn(&Obj) -> String = match i {
                0 => |o| {
                    XrayVless::load(o)
                        .stream
                        .xdrive
                        .secrets
                        .first()
                        .cloned()
                        .unwrap_or_default()
                },
                1 => |o| {
                    XrayVless::load(o)
                        .stream
                        .xdrive
                        .secrets
                        .get(1)
                        .cloned()
                        .unwrap_or_default()
                },
                _ => |o| {
                    XrayVless::load(o)
                        .stream
                        .xdrive
                        .secrets
                        .get(2)
                        .cloned()
                        .unwrap_or_default()
                },
            };
            // The secrets are taken from the service's rows when the form is saved (`finish`).
            custom(key, label, Kind::Text, get, |_, _, _| {})
                .tip(tip)
                .show(shown)
                .groups(XNET)
                .fields(&["streamSettings.xdriveSettings.secrets"])
        };
    let gd = service(&["google-drive"]);
    let s3 = service(&["s3"]);
    let template = service(&["template"]);
    let mut template_row = xr!(
        "streamSettings.xdriveSettings.template",
        "Template",
        Kind::Lines,
        |v| json_text(&v.stream.xdrive.template),
        |w, t, _| {
            if let Some(o) = json_object(t) {
                w.stream.xdrive.template = o;
            }
        }
    )
    .tip("template: The storage API's auth, put, get, list and delete operations, as JSON.")
    .show(&template)
    .groups(XNET);
    template_row.check = Some(json_object_check);
    template_row.json = Some(JsonRow::Xray);
    let not_local = Cond::All(vec![xdrive.clone(), Cond::Not(SERVICE, &["local"])]);
    let storage = Section {
        title: "Storage",
        rows: vec![
            service_row,
            xr!(
                "streamSettings.xdriveSettings.remoteFolder",
                "Folder",
                Kind::Text,
                |v| v.stream.xdrive.remote_folder,
                |w, t, _| w.stream.xdrive.remote_folder = t.to_owned()
            )
            .tip("remoteFolder: google-drive: the folder ID. s3: the key prefix inside the bucket. local: a directory path. template: read as {folder}.")
            .show(&xdrive)
            .groups(XNET),
            secret_row("xdrive.client_id", "Client ID", 0, "secrets[0]: The Google Drive OAuth client ID.", &gd),
            secret_row("xdrive.client_secret", "Client Secret", 1, "secrets[1]: The Google Drive OAuth client secret.", &gd),
            secret_row("xdrive.refresh_token", "Refresh Token", 2, "secrets[2]: The OAuth refresh token for the Google account that owns the folder.", &gd),
            xr!(
                "streamSettings.xdriveSettings.s3.endpoint",
                "Endpoint",
                Kind::Text,
                |v| v.stream.xdrive.s3_endpoint,
                |w, t, _| w.stream.xdrive.s3_endpoint = t.to_owned()
            )
            .tip("s3.endpoint: The S3 API URL, such as https://s3.us-east-1.amazonaws.com or a MinIO or R2 endpoint.")
            .show(&s3)
            .groups(XNET),
            xr!(
                "streamSettings.xdriveSettings.s3.region",
                "Region",
                Kind::Text,
                |v| v.stream.xdrive.s3_region,
                |w, t, _| w.stream.xdrive.s3_region = t.to_owned()
            )
            .tip("s3.region: The region requests are signed for. Default: us-east-1.")
            .show(&s3)
            .groups(XNET),
            xr!(
                "streamSettings.xdriveSettings.s3.bucket",
                "Bucket",
                Kind::Text,
                |v| v.stream.xdrive.s3_bucket,
                |w, t, _| w.stream.xdrive.s3_bucket = t.to_owned()
            )
            .tip("s3.bucket: The bucket both ends share.")
            .show(&s3)
            .groups(XNET),
            xr!(
                "streamSettings.xdriveSettings.s3.pathStyle",
                "Path-style addressing",
                Kind::Check,
                |v| v.stream.xdrive.s3_path_style.to_string(),
                |w, t, _| w.stream.xdrive.s3_path_style = t == "true"
            )
            .tip("s3.pathStyle: Puts the bucket in the URL path. When off, the bucket becomes part of the endpoint's host name, which needs a DNS endpoint and a DNS-compatible bucket name. Default: on.")
            .show(&s3)
            .groups(XNET),
            secret_row("xdrive.s3_access_key", "Access Key ID", 0, "secrets[0]: The S3 access key ID.", &s3),
            secret_row("xdrive.s3_secret_key", "Secret Access Key", 1, "secrets[1]: The S3 secret access key.", &s3),
            secret_row("xdrive.s3_session_token", "Session Token", 2, "secrets[2]: Optional: the session token of temporary credentials.", &s3),
            custom(
                "xdrive.secrets",
                "Secrets",
                Kind::Text,
                |o| XrayVless::load(o).stream.xdrive.secrets.join(", "),
                |_, _, _| {},
            )
            .tip("secrets: Values the template reads as {secret0}, {secret1}, …, separated by commas.")
            .show(&template)
            .groups(XNET)
            .fields(&["streamSettings.xdriveSettings.secrets"]),
            template_row,
            xr!(
                "xdrive.front",
                "Front Address",
                Kind::Text,
                |v| v.stream.xdrive.front_address,
                |w, t, _| w.stream.xdrive.front_address = t.to_owned()
            )
            .tip("address: Optional domain front: the storage API is dialed at this address while TLS still names the API host.")
            .show(&not_local)
            .groups(XNET)
            .fields(&["streamSettings.address"]),
            xr!(
                "streamSettings.port",
                "Front Port",
                Kind::Number,
                |v| positive(v.stream.xdrive.front_port),
                |w, t, _| w.stream.xdrive.front_port = parse_int(t).unwrap_or(0)
            )
            .tip("port: Port of the front address. Default: 443.")
            .show(&not_local)
            .groups(XNET),
        ],
    };

    let tuning = Section {
        title: "Tuning",
        rows: vec![
            tuning_row!(0, "streamSettings.xdriveSettings.segmentBytes", "Segment Bytes",
                "segmentBytes: Largest upload per file, in bytes. Default: 524288; Xray caps it at 16 MiB.")
            .show(&xdrive).groups(XNET),
            tuning_row!(1, "streamSettings.xdriveSettings.flushIntervalMs", "Flush Interval",
                "flushIntervalMs: How long writes are gathered before an upload, in milliseconds. Default: 20.")
            .show(&xdrive).groups(XNET),
            tuning_row!(2, "streamSettings.xdriveSettings.pollIntervalMs", "Poll Interval",
                "pollIntervalMs: Shortest wait between checks for new files, in milliseconds. Default: 50.")
            .show(&xdrive).groups(XNET),
            tuning_row!(3, "streamSettings.xdriveSettings.maxPollIntervalMs", "Max Poll Interval",
                "maxPollIntervalMs: Longest wait between checks while the stream is idle, in milliseconds. Default: 500.")
            .show(&xdrive).groups(XNET),
            tuning_row!(6, "streamSettings.xdriveSettings.eagerWindowMs", "Eager Window",
                "eagerWindowMs: How long after traffic polling stays at the shortest wait, in milliseconds. Default: 2000.")
            .show(&xdrive).groups(XNET),
            tuning_row!(7, "streamSettings.xdriveSettings.holeTimeoutMs", "Hole Timeout",
                "holeTimeoutMs: How long a missing segment is waited for before the stream fails, in milliseconds. Default: 30000.")
            .show(&xdrive).groups(XNET),
            tuning_row!(4, "streamSettings.xdriveSettings.sessionTtlSeconds", "Session TTL",
                "sessionTtlSeconds: How long an idle session lives before its files are cleaned up, in seconds. Default: 300.")
            .show(&xdrive).groups(XNET),
            tuning_row!(5, "streamSettings.xdriveSettings.concurrency", "Concurrency",
                "concurrency: Parallel storage requests per stream. Default: 8; Xray caps it at 64.")
            .show(&xdrive).groups(XNET),
            kcp_row!(2, "streamSettings.kcpSettings.uplinkCapacity", "Uplink Capacity",
                "uplinkCapacity: Most data sent per second, in MB/s; 0 means very little. Default: 5.")
            .show(&kcp).groups(XNET),
            kcp_row!(3, "streamSettings.kcpSettings.downlinkCapacity", "Downlink Capacity",
                "downlinkCapacity: Most data received per second, in MB/s; 0 means very little. Default: 20.")
            .show(&kcp).groups(XNET),
            kcp_row!(4, "streamSettings.kcpSettings.cwndMultiplier", "CWND Multiplier",
                "cwndMultiplier: Multiplies how many packets may be in flight at once. Default: 1.")
            .show(&kcp).groups(XNET),
            kcp_row!(5, "streamSettings.kcpSettings.maxSendingWindow", "Max Sending Window",
                "maxSendingWindow: Most data waiting to be sent or acknowledged, in bytes; at least the MTU. Default: 2097152.")
            .show(&kcp).groups(XNET),
        ],
    };

    // Xray has no dial fields: only the interface travels, as streamSettings.sockopt.interface.
    let advanced = Section {
        title: "Advanced: Dial Fields",
        rows: vec![xr!(
            "bind_interface",
            "Bind Interface",
            Kind::Text,
            |v| v.bind_interface,
            |w, t, _| w.bind_interface = t.to_owned()
        )],
    };

    Form {
        profile_type: "xrayvless".into(),
        title: "VLESS (Xray)".into(),
        sections: vec![
            common_section,
            vless,
            settings,
            multiplex,
            security_settings,
            network_settings,
            storage,
            tuning,
            advanced,
        ],
        finish: Some(finish),
        always: &["xmux"],
        choices: Vec::new(),
        rules: None,
    }
}

/// The Custom Multiplex rows show `CustomSettings()`: the profile's own settings over the Preset Settings'
/// Xray mux (`XrayMuxSettings::Preset`), as the dialog opens.
pub(super) fn apply_mux_settings(
    form: &Form,
    values: &mut [String],
    original: &Obj,
    st: &throne_model::Settings,
) {
    if form.profile_type != "xrayvless" {
        return;
    }
    let m = XrayVless::load(original).mux;
    let concurrency = m.concurrency.unwrap_or(st.xray_mux_concurrency);
    let max_connections = m.max_connections.unwrap_or(st.xray_mux_max_connections);
    let xudp = m.xudp_concurrency.unwrap_or(st.xray_mux_xudp_concurrency);
    let udp443 = if m.xudp_proxy_udp443.is_empty() {
        st.xray_mux_xudp_proxy_udp443.clone()
    } else {
        m.xudp_proxy_udp443
    };
    let mut set = |key: &str, v: String| {
        if let Some(i) = form.index(key) {
            values[i] = v;
        }
    };
    set("mux.concurrency", concurrency.to_string());
    set("mux.maxConnections", positive(max_connections));
    set("mux.xudpConcurrency", xudp.to_string());
    let i = UDP443_MODES.iter().position(|m| *m == udp443).unwrap_or(0);
    set("mux.xudpProxyUDP443", UDP443[i].into());
}

#[cfg(test)]
mod tests {
    use super::super::{check, load, states, store};
    use super::*;
    use serde_json::json;
    use throne_model::diag::config::apply_window;
    use throne_model::{Outbound, Profile};

    const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
    const PBK: &str = "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0";

    fn obj(v: Value) -> Obj {
        v.as_object().cloned().unwrap()
    }

    fn set(f: &Form, values: &mut [String], key: &str, v: &str) {
        let i = f.index(key).unwrap_or_else(|| panic!("no row {key}"));
        values[i] = v.into();
    }

    fn row<'a>(f: &Form, list: &'a [String], key: &str) -> &'a str {
        &list[f.index(key).unwrap_or_else(|| panic!("no row {key}"))]
    }

    fn shown(f: &Form, values: &[String], key: &str) -> bool {
        states(f, values)[f.index(key).unwrap()].visible
    }

    /// What the window saves (`apply_window`).
    fn saves(bean: &Obj) -> Result<Obj, String> {
        let mut p = Profile::new(1, Outbound::from_json(bean.clone()));
        p.id = 1;
        p.profile_type = "xrayvless".into();
        let none = |_: i64| None;
        apply_window(&p, bean.clone(), &none)
            .map(|(o, _)| o.json().clone())
            .map_err(|e| format!("{e:?}"))
    }

    /// 1.4.5's fresh `xrayVless` as `ExportToJson` writes it.
    fn fresh() -> Obj {
        XrayVless::default().export()
    }

    fn round_trip(sample: Value) -> (Form, Obj, Vec<String>) {
        let f = form();
        let o = obj(sample);
        let v = load(&f, &o);
        assert_eq!(store(&f, &v, &o), o, "round trip");
        let c = check(&f, &v, &o);
        assert!(!c.has_error, "{c:?}");
        assert_eq!(saves(&o).unwrap(), o);
        (f, o, v)
    }

    #[test]
    fn fresh_bean_loads_and_saves() {
        let f = form();
        let o = fresh();
        assert_eq!(
            Value::Object(o.clone()),
            json!({"protocol": "vless", "settings": {"address": "", "port": 0, "id": "", "encryption": "none"},
                   "streamSettings": {"network": "raw", "security": "none"}})
        );
        let mut v = load(&f, &o);
        assert_eq!(store(&f, &v, &o), o);
        assert_eq!(row(&f, &v, NET), "raw");
        assert_eq!(row(&f, &v, SEC), "");
        assert_eq!(row(&f, &v, "mux"), "Keep default");
        assert_eq!(row(&f, &v, "encryption"), "none");
        assert!(!shown(&f, &v, "xray.host"));
        assert!(!shown(&f, &v, "xray.sni"));
        // A fresh bean has no server or id yet.
        let c = check(&f, &v, &o);
        assert!(c.has_error);
        assert!(!row(&f, &c.errors, "id").is_empty(), "{c:?}");
        assert!(!row(&f, &c.errors, "server").is_empty(), "{c:?}");
        set(&f, &mut v, "name", "x");
        set(&f, &mut v, "server", "v.example.com");
        set(&f, &mut v, "server_port", "443");
        set(&f, &mut v, "id", UUID);
        let out = store(&f, &v, &o);
        assert_eq!(
            Value::Object(out.clone()),
            json!({"tag": "x", "protocol": "vless",
                   "settings": {"address": "v.example.com", "port": 443, "id": UUID, "encryption": "none"},
                   "streamSettings": {"network": "raw", "security": "none"}})
        );
        assert!(!check(&f, &v, &o).has_error);
        assert_eq!(saves(&out).unwrap(), out);
    }

    fn reality_sample() -> Value {
        json!({"tag": "r", "protocol": "vless",
               "settings": {"address": "r.example.com", "port": 443, "id": UUID, "encryption": "none",
                            "flow": "xtls-rprx-vision"},
               "streamSettings": {"network": "raw", "security": "reality",
                                  "realitySettings": {"serverName": "www.microsoft.com", "fingerprint": "chrome",
                                                      "password": PBK, "shortId": "0123abcd"}}})
    }

    #[test]
    fn reality_round_trip_and_issues() {
        let (f, o, mut v) = round_trip(reality_sample());
        assert_eq!(row(&f, &v, "flow"), "xtls-rprx-vision");
        assert_eq!(row(&f, &v, SEC), "reality");
        assert_eq!(row(&f, &v, "xray.sni"), "www.microsoft.com");
        assert_eq!(row(&f, &v, "xray.fingerprint"), "chrome");
        assert_eq!(row(&f, &v, "streamSettings.realitySettings.password"), PBK);
        assert!(shown(&f, &v, "streamSettings.realitySettings.shortId"));
        assert!(!shown(&f, &v, "streamSettings.tlsSettings.alpn"));
        set(
            &f,
            &mut v,
            "streamSettings.realitySettings.password",
            "nope",
        );
        set(&f, &mut v, "streamSettings.realitySettings.shortId", "xyz");
        let c = check(&f, &v, &o);
        assert!(c.has_error);
        assert!(
            !row(&f, &c.errors, "streamSettings.realitySettings.password").is_empty(),
            "{c:?}"
        );
        assert!(
            !row(&f, &c.errors, "streamSettings.realitySettings.shortId").is_empty(),
            "{c:?}"
        );
        // Vision over xhttp is refused, on the flow row.
        let mut v = load(&f, &o);
        set(&f, &mut v, NET, "xhttp");
        let c = check(&f, &v, &o);
        assert!(!row(&f, &c.errors, "flow").is_empty(), "{c:?}");
    }

    #[test]
    fn switching_to_tls_moves_sni_and_fingerprint() {
        let (f, o, mut v) = round_trip(reality_sample());
        set(&f, &mut v, SEC, "tls");
        set(
            &f,
            &mut v,
            "streamSettings.tlsSettings.alpn",
            "h2, http/1.1",
        );
        let out = store(&f, &v, &o);
        assert_eq!(
            out["streamSettings"]["tlsSettings"],
            json!({"serverName": "www.microsoft.com", "fingerprint": "chrome", "alpn": ["h2", "http/1.1"]})
        );
        assert!(out["streamSettings"].get("realitySettings").is_none());
        set(&f, &mut v, SEC, "");
        let out = store(&f, &v, &o);
        assert_eq!(out["streamSettings"]["security"], "");
        assert!(out["streamSettings"].get("tlsSettings").is_none());
    }

    #[test]
    fn flow_and_none_security_are_shown_as_1_4_5_shows_them() {
        let f = form();
        let mut o = obj(reality_sample());
        o["settings"]["flow"] = "XTLS-RPRX-Vision".into();
        o["streamSettings"]["security"] = "none".into();
        let v = load(&f, &o);
        assert_eq!(row(&f, &v, "flow"), "xtls-rprx-vision");
        assert_eq!(row(&f, &v, SEC), "");
        o["settings"]["flow"] = "none".into();
        assert_eq!(row(&f, &load(&f, &o), "flow"), "");
    }

    fn xhttp_sample() -> Value {
        json!({"tag": "x", "protocol": "vless",
               "settings": {"address": "x.example.com", "port": 443, "id": UUID, "encryption": "none"},
               "streamSettings": {"network": "xhttp", "security": "tls",
                                  "tlsSettings": {"serverName": "x.example.com"},
                                  "xhttpSettings": {"host": "cdn.example.com", "path": "/x", "mode": "packet-up",
                                                    "extra": {"headers": {"X-A": "1"}, "xPaddingBytes": "100-1000",
                                                              "downloadSettings": {"address": "d.example.com", "port": 443,
                                                                                   "network": "xhttp",
                                                                                   "xhttpSettings": {"path": "/d"}}}}}})
    }

    #[test]
    fn xhttp_round_trip_and_extra() {
        let (f, o, mut v) = round_trip(xhttp_sample());
        assert_eq!(row(&f, &v, "xray.host"), "cdn.example.com");
        assert_eq!(row(&f, &v, "xray.path"), "/x");
        assert_eq!(row(&f, &v, "xray.headers"), "X-A=\"1\"");
        assert_eq!(
            row(&f, &v, "streamSettings.xhttpSettings.mode"),
            "packet-up"
        );
        let extra: Value = serde_json::from_str(row(&f, &v, "xray.extra")).unwrap();
        assert_eq!(extra["xPaddingBytes"], "100-1000");
        assert!(extra.get("headers").is_none(), "headers have their own row");
        assert!(extra.get("downloadSettings").is_some());
        assert!(!shown(&f, &v, "xray.ed"));
        assert!(!shown(&f, &v, "streamSettings.grpcSettings.multiMode"));
        // Headers typed into Extra move to their row; key spellings are canonicalised.
        set(
            &f,
            &mut v,
            "xray.extra",
            r#"{"headers": {"X-B": "2"}, "xpaddingbytes": "10-20", "downloadSettings": {"address": "d.example.com", "port": 443, "network": "xhttp", "xhttpSettings": {"path": "/d"}}}"#,
        );
        let out = store(&f, &v, &o);
        let x = &out["streamSettings"]["xhttpSettings"];
        assert_eq!(x["extra"]["headers"], json!({"X-B": "2"}));
        assert_eq!(x["extra"]["xPaddingBytes"], "10-20");
        assert!(x["extra"].get("xpaddingbytes").is_none());
        // Bad JSON is the row's own error.
        set(&f, &mut v, "xray.extra", "{nope");
        let c = check(&f, &v, &o);
        assert!(
            row(&f, &c.errors, "xray.extra").starts_with("Not valid JSON"),
            "{c:?}"
        );
    }

    #[test]
    fn stream_one_hides_download_settings_and_issues_land_on_extra() {
        let (f, o, mut v) = round_trip(xhttp_sample());
        set(
            &f,
            &mut v,
            "streamSettings.xhttpSettings.mode",
            "stream-one",
        );
        let out = store(&f, &v, &o);
        assert!(
            out["streamSettings"]["xhttpSettings"]["extra"]
                .get("downloadSettings")
                .is_none()
        );
        let shown_extra = row(&f, &load(&f, &out), "xray.extra").to_owned();
        assert!(!shown_extra.contains("downloadSettings"));
        // An extra issue is listed under Extra with its key, as 1.4.5's rule lists it.
        let mut v = load(&f, &o);
        set(&f, &mut v, "xray.extra", r#"{"xPaddingMethod": "bogus"}"#);
        let c = check(&f, &v, &o);
        assert!(
            row(&f, &c.errors, "xray.extra").starts_with("xPaddingMethod: "),
            "{c:?}"
        );
        // The header check is the row's.
        let mut v = load(&f, &o);
        set(&f, &mut v, "xray.headers", "lonely");
        let c = check(&f, &v, &o);
        assert!(row(&f, &c.errors, "xray.headers").starts_with("Write Name=value pairs"));
    }

    #[test]
    fn switching_network_carries_the_shown_fields() {
        let f = form();
        let o = obj(json!({"protocol": "vless",
            "settings": {"address": "w.example.com", "port": 443, "id": UUID, "encryption": "none"},
            "streamSettings": {"network": "ws", "security": "tls", "tlsSettings": {"serverName": "w.example.com"},
                               "wsSettings": {"path": "/ws?ed=2048", "host": "cdn.example.com",
                                              "headers": {"X-A": "1"}}}}));
        let mut v = load(&f, &o);
        assert_eq!(row(&f, &v, "xray.path"), "/ws");
        assert_eq!(row(&f, &v, "xray.ed"), "2048");
        assert!(shown(&f, &v, "xray.ed"));
        assert_eq!(store(&f, &v, &o), o);
        set(&f, &mut v, NET, "grpc");
        set(&f, &mut v, "streamSettings.grpcSettings.multiMode", "true");
        let out = store(&f, &v, &o);
        assert_eq!(
            out["streamSettings"]["grpcSettings"],
            json!({"authority": "cdn.example.com", "serviceName": "/ws", "multiMode": true})
        );
        assert!(out["streamSettings"].get("wsSettings").is_none());
        assert!(saves(&out).is_ok());
    }

    #[test]
    fn kcp_defaults_show_empty_and_xdns_resolvers() {
        let f = form();
        let o = obj(json!({"protocol": "vless",
            "settings": {"address": "k.example.com", "port": 443, "id": UUID, "encryption": "none"},
            "streamSettings": {"network": "kcp", "security": "none",
                               "kcpSettings": {"mtu": 1350, "tti": 20, "uplinkCapacity": 5, "downlinkCapacity": 20,
                                               "cwndMultiplier": 1, "maxSendingWindow": 2097152}}}));
        let mut v = load(&f, &o);
        assert_eq!(store(&f, &v, &o), o);
        assert_eq!(row(&f, &v, "streamSettings.kcpSettings.mtu"), "");
        assert_eq!(row(&f, &v, "streamSettings.kcpSettings.tti"), "20");
        assert!(!shown(&f, &v, "xray.host"));
        assert!(!shown(&f, &v, "streamSettings.xdnsResolvers"));
        set(&f, &mut v, "streamSettings.kcpSettings.mtu", "1200");
        set(&f, &mut v, "streamSettings.kcpSettings.tti", "");
        let out = store(&f, &v, &o);
        assert_eq!(out["streamSettings"]["kcpSettings"]["mtu"], 1200);
        assert_eq!(out["streamSettings"]["kcpSettings"]["tti"], 50);
        // An xdns mask brings the resolvers row; a mask without domains is flagged under Finalmask.
        set(
            &f,
            &mut v,
            "streamSettings.finalmask",
            r#"{"udp": [{"type": "xdns", "settings": {}}]}"#,
        );
        assert!(shown(&f, &v, "streamSettings.xdnsResolvers"));
        set(
            &f,
            &mut v,
            "streamSettings.xdnsResolvers",
            "8.8.8.8\n\n1.1.1.1",
        );
        let c = check(&f, &v, &o);
        let fm = row(&f, &c.errors, "streamSettings.finalmask");
        assert!(fm.contains(": Add the tunnel domain"), "{c:?}");
        let out = store(&f, &v, &o);
        assert_eq!(
            out["streamSettings"]["xdnsResolvers"],
            json!(["8.8.8.8", "1.1.1.1"])
        );
        // The resolvers' IP list, by id.
        let mut f = f;
        f.set_choices(
            "streamSettings.xdnsResolverList",
            vec!["None".into(), "Lab".into()],
            vec![String::new(), "4".into()],
        );
        assert!(shown(&f, &v, "streamSettings.xdnsResolverList"));
        set(&f, &mut v, "streamSettings.xdnsResolverList", "Lab");
        let out = store(&f, &v, &o);
        assert_eq!(out["streamSettings"]["xdnsResolverList"], 4);
        assert_eq!(
            row(&f, &load(&f, &out), "streamSettings.xdnsResolverList"),
            "Lab"
        );
    }

    fn xdrive_sample() -> Value {
        json!({"protocol": "vless",
               "settings": {"address": "127.0.0.1", "port": 443, "id": UUID, "encryption": "none"},
               "streamSettings": {"network": "xdrive", "security": "none",
                                  "xdriveSettings": {"service": "google-drive", "remoteFolder": "folder-id",
                                                     "secrets": ["id", "secret", "token", "extra"],
                                                     "concurrency": 4}}})
    }

    #[test]
    fn xdrive_secrets_follow_the_service() {
        let f = form();
        let o = obj(xdrive_sample());
        let mut v = load(&f, &o);
        assert_eq!(store(&f, &v, &o), o, "nothing touched, nothing written");
        assert_eq!(row(&f, &v, "xdrive.client_id"), "id");
        assert_eq!(row(&f, &v, "xdrive.refresh_token"), "token");
        assert_eq!(
            row(&f, &v, "streamSettings.xdriveSettings.concurrency"),
            "4"
        );
        assert!(shown(&f, &v, "xdrive.client_secret"));
        assert!(!shown(&f, &v, "xdrive.s3_access_key"));
        assert!(!shown(&f, &v, "xray.path"));
        // Any save takes exactly the three Google Drive secrets.
        set(&f, &mut v, "streamSettings.xdriveSettings.concurrency", "");
        let out = store(&f, &v, &o);
        let x = &out["streamSettings"]["xdriveSettings"];
        assert_eq!(x["secrets"], json!(["id", "secret", "token"]));
        assert!(x.get("concurrency").is_none());
        // S3: the access and secret key, the token only when given.
        set(&f, &mut v, SERVICE, "s3");
        set(
            &f,
            &mut v,
            "streamSettings.xdriveSettings.s3.endpoint",
            "https://s3.example.com",
        );
        set(
            &f,
            &mut v,
            "streamSettings.xdriveSettings.s3.bucket",
            "bucket",
        );
        set(&f, &mut v, "xdrive.s3_access_key", "AK");
        set(&f, &mut v, "xdrive.s3_secret_key", "SK");
        set(&f, &mut v, "xdrive.s3_session_token", "");
        set(&f, &mut v, "streamSettings.port", "8443");
        let out = store(&f, &v, &o);
        let s = &out["streamSettings"];
        assert_eq!(s["xdriveSettings"]["secrets"], json!(["AK", "SK"]));
        assert_eq!(
            s["xdriveSettings"]["s3"],
            json!({"endpoint": "https://s3.example.com", "bucket": "bucket"})
        );
        assert_eq!(s["port"], 8443);
        // The front port alone is a warning on its row.
        let c = check(&f, &v, &o);
        assert!(
            !row(&f, &c.warnings, "streamSettings.port").is_empty(),
            "{c:?}"
        );
        // Template: a comma list and a JSON template.
        set(&f, &mut v, SERVICE, "template");
        set(&f, &mut v, "xdrive.secrets", "a, b");
        set(
            &f,
            &mut v,
            "streamSettings.xdriveSettings.template",
            r#"{"put": {"url": "https://x/{folder}"}}"#,
        );
        let out = store(&f, &v, &o);
        let x = &out["streamSettings"]["xdriveSettings"];
        assert_eq!(x["secrets"], json!(["a", "b"]));
        assert_eq!(x["template"], json!({"put": {"url": "https://x/{folder}"}}));
    }

    #[test]
    fn custom_mux_starts_from_the_preset() {
        let f = form();
        let o = obj(json!({"protocol": "vless",
            "settings": {"address": "m.example.com", "port": 443, "id": UUID, "encryption": "none"},
            "streamSettings": {"network": "raw", "security": "none"}, "mux": {"enabled": true}}));
        let st = throne_model::Settings {
            xray_mux_concurrency: 4,
            xray_mux_max_connections: 2,
            xray_mux_xudp_concurrency: -1,
            xray_mux_xudp_proxy_udp443: "allow".into(),
            ..Default::default()
        };
        let mut v = load(&f, &o);
        apply_mux_settings(&f, &mut v, &o, &st);
        assert_eq!(row(&f, &v, "mux"), "Enabled");
        assert!(!shown(&f, &v, "mux.concurrency"));
        assert_eq!(store(&f, &v, &o), o, "On keeps no settings of its own");
        set(&f, &mut v, "mux", "Custom");
        assert_eq!(row(&f, &v, "mux.xudpProxyUDP443"), "Allow");
        let out = store(&f, &v, &o);
        assert_eq!(
            out["mux"],
            json!({"enabled": true, "concurrency": 4, "maxConnections": 2, "xudpConcurrency": -1,
                   "xudpProxyUDP443": "allow"})
        );
        assert!(saves(&out).is_ok());
        // Own settings over the preset; back to Off drops them.
        let mut own = o.clone();
        own["mux"] = json!({"enabled": true, "concurrency": 16});
        let mut v = load(&f, &own);
        apply_mux_settings(&f, &mut v, &own, &st);
        assert_eq!(row(&f, &v, "mux"), "Custom");
        assert_eq!(row(&f, &v, "mux.concurrency"), "16");
        assert_eq!(row(&f, &v, "mux.maxConnections"), "2");
        let out = store(&f, &v, &own);
        assert_eq!(
            out["mux"],
            json!({"enabled": true, "concurrency": 16, "maxConnections": 2, "xudpConcurrency": -1,
                   "xudpProxyUDP443": "allow"})
        );
        set(&f, &mut v, "mux", "Disabled");
        assert_eq!(store(&f, &v, &own)["mux"], json!({"enabled": false}));
        // XDRIVE needs the mux and VLESS encryption: on their rows.
        let mut x = obj(xdrive_sample());
        x.insert("mux".into(), json!({"enabled": false}));
        let v = load(&f, &x);
        let c = check(&f, &v, &x);
        assert!(
            row(&f, &c.errors, "mux").starts_with("XDRIVE needs Multiplex"),
            "{c:?}"
        );
        assert!(
            row(&f, &c.errors, "encryption").starts_with("XDRIVE needs VLESS encryption"),
            "{c:?}"
        );
        assert!(!row(&f, &c.errors, "xdrive.client_id").is_empty(), "{c:?}");
    }

    #[test]
    fn the_window_stores_what_the_api_refuses() {
        // A download leg's TLS key log is window-only state: ApplyConfig refuses it, the window keeps it.
        let mut o = obj(xhttp_sample());
        o["streamSettings"]["xhttpSettings"]["extra"]["downloadSettings"]["security"] =
            "tls".into();
        o["streamSettings"]["xhttpSettings"]["extra"]["downloadSettings"]["tlsSettings"] =
            json!({"serverName": "d.example.com", "masterKeyLog": "/tmp/keys"});
        let saved = saves(&o).unwrap();
        assert_eq!(
            saved["streamSettings"]["xhttpSettings"]["extra"]["downloadSettings"]["tlsSettings"]["masterKeyLog"],
            "/tmp/keys"
        );
        let mut p = Profile::new(1, Outbound::from_json(o.clone()));
        p.profile_type = "xrayvless".into();
        let none = |_: i64| None;
        assert!(
            throne_model::diag::config::apply(
                &p,
                &throne_model::diag::config::ConfigInput::Outbound(o),
                &none
            )
            .is_err()
        );
    }

    #[test]
    fn bind_interface_and_unknown_values_are_kept() {
        let f = form();
        let o = obj(json!({"protocol": "vless",
            "settings": {"address": "b.example.com", "port": 443, "id": UUID, "encryption": "none"},
            "streamSettings": {"network": "raw", "security": "tls",
                               "tlsSettings": {"serverName": "b.example.com", "fingerprint": "weird"},
                               "sockopt": {"interface": "eth0", "mark": 5}}}));
        let mut v = load(&f, &o);
        assert_eq!(row(&f, &v, "bind_interface"), "eth0");
        assert_eq!(row(&f, &v, "xray.fingerprint"), "weird");
        let c = check(&f, &v, &o);
        assert!(!row(&f, &c.errors, "xray.fingerprint").is_empty(), "{c:?}");
        set(&f, &mut v, "xray.fingerprint", "firefox");
        set(&f, &mut v, "bind_interface", "");
        let out = store(&f, &v, &o);
        assert_eq!(out["streamSettings"]["sockopt"], json!({"mark": 5}));
        assert_eq!(
            out["streamSettings"]["tlsSettings"]["fingerprint"],
            "firefox"
        );
    }
}
