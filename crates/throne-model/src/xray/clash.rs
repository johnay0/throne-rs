//! Clash/mihomo VLESS proxies Throne runs on Xray: `clashUsesXrayVless`, the `clash::Proxies` fields they
//! read, and `xrayVless::ParseFromClash` with the stream and XHTTP parts (download settings included).

use serde_json::Value;
use yaml_rust2::{Yaml, yaml::Hash};

use super::checks::{self as ck};
use super::json::{Obj, object, qt_compact};
use super::stream::{XrayReality, XrayTls, XrayWs, XrayXhttp, known_fingerprint};
use super::{Diag, XrayVless, import_encryption, import_flow};
use crate::clash::{Unreadable, get, my_bool, my_int, number_text, str_list, str_map, string, sub};
use crate::singbox::Entry;
use crate::to_ace_host;

/// `IsClashNoFingerprint`: mihomo's "none".
fn no_fingerprint(fp: &str) -> bool {
    fp.trim().eq_ignore_ascii_case("none")
}

/// `load_present<std::string>`: unset when missing or null.
fn present(h: &Hash, key: &str) -> Option<String> {
    match get(h, key) {
        None | Some(Yaml::Null) => None,
        Some(y) => Some(number_text(y).unwrap_or_default()),
    }
}

/// The `clash::Proxies` fields an Xray VLESS proxy reads.
pub(crate) struct Proxy {
    pub name: String,
    pub server: String,
    pub port: i64,
    pub uuid: String,
    pub flow: String,
    pub encryption: String,
    pub network: String,
    pub tls: bool,
    pub servername: String,
    pub sni: String,
    pub alpn: Vec<String>,
    pub fingerprint: String,
    pub client_fingerprint: String,
    pub reality_public_key: String,
    pub reality_short_id: String,
    pub ws_path: String,
    pub ws_headers: Vec<(String, String)>,
    pub ws_upgrade: bool,
    pub grpc_service_name: String,
    xhttp: Hash,
    smux: Hash,
}

impl Proxy {
    pub(crate) fn read(h: &Hash) -> Result<Self, Unreadable> {
        let xhttp = sub(h, "xhttp-opts").into_owned();
        // fkYAML throws on these download-settings values of the wrong type.
        if let Some(d) = get(&xhttp, "download-settings").filter(|d| !matches!(d, Yaml::Null))
            && let Yaml::Hash(d) = d
        {
            if present(d, "headers").is_some() {
                str_map(d, "headers")?;
            }
            if let Some(Yaml::Array(_)) = get(d, "alpn") {
                str_list(d, "alpn")?;
            }
        }
        let reality = sub(h, "reality-opts");
        let ws = sub(h, "ws-opts");
        Ok(Self {
            name: string(h, "name"),
            server: string(h, "server"),
            port: my_int(h, "port"),
            uuid: string(h, "uuid"),
            flow: string(h, "flow"),
            encryption: string(h, "encryption"),
            network: string(h, "network"),
            tls: my_bool(h, "tls"),
            servername: string(h, "servername"),
            sni: string(h, "sni"),
            alpn: str_list(h, "alpn").unwrap_or_default(),
            fingerprint: string(h, "fingerprint"),
            client_fingerprint: string(h, "client-fingerprint"),
            reality_public_key: string(&reality, "public-key"),
            reality_short_id: string(&reality, "short-id"),
            ws_path: string(&ws, "path"),
            ws_headers: str_map(&ws, "headers").unwrap_or_default(),
            ws_upgrade: my_bool(&ws, "v2ray-http-upgrade"),
            grpc_service_name: string(&sub(h, "grpc-opts"), "grpc-service-name"),
            xhttp,
            smux: sub(h, "smux").into_owned(),
        })
    }

    fn server_name(&self) -> String {
        [&self.servername, &self.sni, &self.server]
            .into_iter()
            .find(|v| !v.is_empty())
            .cloned()
            .unwrap_or_default()
    }

    /// `xrayTLS::ParseFromClash`.
    pub(crate) fn xray_tls(&self, diag: &mut Diag) -> XrayTls {
        let mut t = XrayTls {
            server_name: self.server_name(),
            ..XrayTls::default()
        };
        t.alpn = self
            .alpn
            .iter()
            .map(|a| a.trim())
            .filter(|a| !a.is_empty())
            .map(str::to_owned)
            .collect();
        if !self.fingerprint.is_empty() {
            t.pinned_peer_cert_sha256 = self.fingerprint.trim().to_owned();
        }
        if no_fingerprint(&self.client_fingerprint) {
            t.fingerprint = "unsafe".into();
        } else if !self.client_fingerprint.is_empty() {
            t.fingerprint =
                known_fingerprint(&self.client_fingerprint, false, "client-fingerprint", diag);
        }
        t
    }

    /// `xrayReality::ParseFromClash`.
    pub(crate) fn xray_reality(&self, diag: &mut Diag) -> XrayReality {
        let mut r = XrayReality {
            server_name: self.server_name(),
            ..XrayReality::default()
        };
        if !self.client_fingerprint.is_empty() && !no_fingerprint(&self.client_fingerprint) {
            r.fingerprint =
                known_fingerprint(&self.client_fingerprint, true, "client-fingerprint", diag);
        }
        if !self.reality_public_key.is_empty() {
            r.password = ck::import_reality_key(&self.reality_public_key);
        }
        if !self.reality_short_id.is_empty() {
            r.short_id = self.reality_short_id.trim().to_owned();
        }
        r
    }

    /// `xrayWS::ParseFromClash` / `xrayHttpUpgrade::ParseFromClash`.
    pub(crate) fn ws(&self, w: &mut XrayWs) {
        if !self.ws_path.is_empty() {
            w.path = self.ws_path.clone();
            if let Some(at) = w.path.find("?ed=") {
                let rest = w.path[at + 4..].to_owned();
                w.ed = rest
                    .split("?ed=")
                    .next()
                    .unwrap_or_default()
                    .trim()
                    .parse::<i32>()
                    .map_or(0, i64::from);
                w.path.truncate(at);
            }
        }
        // mihomo sends the ws-opts Host header as the HTTP Host and uses servername only for the SNI.
        let mut host = String::new();
        for (name, value) in &self.ws_headers {
            if name.eq_ignore_ascii_case("host") {
                if host.is_empty() {
                    host = value.clone();
                }
                continue;
            }
            w.headers.push(name.clone());
            w.headers.push(value.clone());
        }
        if !host.is_empty() {
            w.host = host;
        } else if !self.servername.is_empty() {
            w.host = self.servername.clone();
        }
    }

    /// `xrayXHTTP::ParseFromClash`.
    pub(crate) fn xhttp(&self, x: &mut XrayXhttp, diag: &mut Diag) {
        let o = &self.xhttp;
        x.host = string(o, "host");
        x.path = string(o, "path");
        let mode = string(o, "mode");
        x.mode = if mode.is_empty() { "auto".into() } else { mode };
        x.headers.clear();
        for (k, v) in str_map(o, "headers").unwrap_or_default() {
            x.headers.push(k);
            x.headers.push(v);
        }
        x.no_grpc_header = my_bool(o, "no-grpc-header");
        x.x_padding_bytes = string(o, "x-padding-bytes");
        x.x_padding_obfs_mode = my_bool(o, "x-padding-obfs-mode");
        x.x_padding_key = string(o, "x-padding-key");
        x.x_padding_header = string(o, "x-padding-header");
        x.x_padding_placement = string(o, "x-padding-placement");
        x.x_padding_method = string(o, "x-padding-method");
        x.uplink_http_method = string(o, "uplink-http-method");
        // 3x-ui writes session-id-*, which mihomo ignores; mihomo's own names win.
        let session = |id: &str, own: &str| {
            let mut v = String::new();
            for key in [id, own] {
                if let Some(s) = get(o, key).and_then(number_text) {
                    v = s;
                }
            }
            v
        };
        x.session_id_placement = session("session-id-placement", "session-placement");
        x.session_id_key = session("session-id-key", "session-key");
        x.session_id_table = session("session-id-table", "session-table");
        x.session_id_length = session("session-id-length", "session-length");
        x.seq_placement = string(o, "seq-placement");
        x.seq_key = string(o, "seq-key");
        x.uplink_data_placement = string(o, "uplink-data-placement");
        x.uplink_data_key = string(o, "uplink-data-key");
        x.uplink_chunk_size = string(o, "uplink-chunk-size");
        x.sc_max_each_post_bytes = string(o, "sc-max-each-post-bytes");
        x.sc_min_posts_interval_ms = string(o, "sc-min-posts-interval-ms");
        let reuse = sub(o, "reuse-settings");
        x.max_concurrency = string(&reuse, "max-concurrency");
        x.max_connections = string(&reuse, "max-connections");
        x.c_max_reuse_times = string(&reuse, "c-max-reuse-times");
        x.h_max_request_times = string(&reuse, "h-max-request-times");
        x.h_max_reusable_secs = string(&reuse, "h-max-reusable-secs");
        let keep_alive = string(&reuse, "h-keep-alive-period");
        if !keep_alive.is_empty() {
            x.h_keep_alive_period = keep_alive.trim().parse::<i64>().unwrap_or(0);
        }
        // Dropped first, so the download leg inherits only usable values.
        x.drop_unusable(diag);
        if let Some(d) = get(o, "download-settings").filter(|d| !matches!(d, Yaml::Null)) {
            let d = match d {
                Yaml::Hash(d) => d.clone(),
                _ => Hash::new(),
            };
            let extra = object(x.export().get("extra"));
            x.download_settings = qt_compact(&self.download_settings(&d, extra, diag));
        }
    }

    /// `buildDownloadSettingsObject`: mihomo takes every unset value from the proxy itself.
    fn download_settings(&self, d: &Hash, mut extra: Obj, diag: &mut Diag) -> Obj {
        let mut object = Obj::new();
        let server = to_ace_host(
            present(d, "server")
                .unwrap_or_else(|| self.server.clone())
                .trim(),
        );
        if !server.is_empty() {
            object.insert("address".into(), server.into());
        }
        let port = match get(d, "port") {
            None | Some(Yaml::Null) => self.port,
            Some(_) => my_int(d, "port"),
        };
        object.insert("port".into(), port.into());
        object.insert("network".into(), "xhttp".into());

        let upload_reality = self.tls && !self.reality_public_key.is_empty();
        let own_reality = match get(d, "reality-opts") {
            None | Some(Yaml::Null) => None,
            Some(Yaml::Hash(r)) => Some((string(r, "public-key"), string(r, "short-id"))),
            Some(_) => Some((String::new(), String::new())),
        };
        let (public_key, short_id) = own_reality.clone().unwrap_or_else(|| {
            if self.tls {
                (
                    self.reality_public_key.clone(),
                    self.reality_short_id.clone(),
                )
            } else {
                (String::new(), String::new())
            }
        });
        let server_name = present(d, "servername")
            .unwrap_or_else(|| {
                if self.servername.is_empty() {
                    self.sni.clone()
                } else {
                    self.servername.clone()
                }
            })
            .trim()
            .to_owned();
        let own_fp = present(d, "client-fingerprint");
        let client_fp = own_fp
            .clone()
            .unwrap_or_else(|| self.client_fingerprint.clone());
        // Unknown names are dropped as on the upload leg, which has already reported an inherited one it refuses too.
        let known = |reality: bool, diag: &mut Diag| {
            let fingerprint = client_fp.trim().to_owned();
            let Some(message) = ck::xray_fingerprint(&fingerprint, reality) else {
                return fingerprint;
            };
            if own_fp.is_some()
                || !self.tls
                || ck::xray_fingerprint(&fingerprint, upload_reality).is_none()
            {
                let field = if own_fp.is_some() {
                    "xhttp-opts.download-settings.client-fingerprint"
                } else {
                    "client-fingerprint"
                };
                diag.accept(field, Some(message), &fingerprint);
            }
            String::new()
        };

        if !public_key.is_empty() {
            object.insert("security".into(), "reality".into());
            let mut reality = Obj::new();
            reality.insert("show".into(), false.into());
            if !server_name.is_empty() {
                reality.insert("serverName".into(), to_ace_host(&server_name).into());
            }
            if !no_fingerprint(&client_fp) {
                let fp = known(true, diag);
                if !fp.is_empty() && fp.to_lowercase() != "unsafe" {
                    reality.insert("fingerprint".into(), fp.into());
                }
            }
            let key = ck::import_reality_key(&public_key);
            if own_reality.is_some() {
                let at = "xhttp-opts.download-settings.reality-opts.";
                if let Some(problem) = ck::reality_public_key(&key, true) {
                    diag.error(&format!("{at}public-key"), problem, "");
                }
                if let Some(problem) = ck::reality_short_id(short_id.trim()) {
                    diag.error(&format!("{at}short-id"), problem, "");
                }
            }
            reality.insert("publicKey".into(), key.into());
            let sid = short_id.trim();
            if !sid.is_empty() {
                reality.insert("shortId".into(), sid.into());
            }
            object.insert("realitySettings".into(), reality.into());
        } else if match get(d, "tls") {
            None | Some(Yaml::Null) => self.tls,
            Some(_) => my_bool(d, "tls"),
        } {
            object.insert("security".into(), "tls".into());
            let mut tls = Obj::new();
            if !server_name.is_empty() {
                tls.insert("serverName".into(), to_ace_host(&server_name).into());
            }
            let alpn_source = match get(d, "alpn") {
                Some(Yaml::String(s)) => vec![s.clone()],
                Some(Yaml::Array(_)) => str_list(d, "alpn").unwrap_or_default(),
                _ => self.alpn.clone(),
            };
            let alpn: Vec<Value> = alpn_source
                .iter()
                .map(|a| a.trim())
                .filter(|a| !a.is_empty())
                .map(|a| Value::String(a.to_owned()))
                .collect();
            if !alpn.is_empty() {
                tls.insert("alpn".into(), alpn.into());
            }
            if no_fingerprint(&client_fp) {
                tls.insert("fingerprint".into(), "unsafe".into());
            } else {
                let fp = known(false, diag);
                if !fp.is_empty() {
                    tls.insert("fingerprint".into(), fp.into());
                }
            }
            let own_pin = present(d, "fingerprint");
            let pin = own_pin
                .clone()
                .unwrap_or_else(|| self.fingerprint.clone())
                .trim()
                .to_owned();
            if !pin.is_empty() {
                tls.insert("pinnedPeerCertSha256".into(), pin.clone().into());
                // An inherited pin on a TLS upload leg is already checked there by Validate.
                let upload_pinned = self.tls && !upload_reality;
                if let Some(problem) = ck::xray_pinned_sha256(&pin)
                    && (own_pin.is_some() || !upload_pinned)
                {
                    let field = if own_pin.is_some() {
                        "xhttp-opts.download-settings.fingerprint"
                    } else {
                        "fingerprint"
                    };
                    diag.error(field, problem, "");
                }
            }
            object.insert("tlsSettings".into(), tls.into());
        }

        let mut xhttp = Obj::new();
        let host = present(d, "host").unwrap_or_else(|| string(&self.xhttp, "host"));
        if !host.is_empty() {
            xhttp.insert("host".into(), to_ace_host(&host).into());
        }
        let path = present(d, "path").unwrap_or_else(|| string(&self.xhttp, "path"));
        if !path.is_empty() {
            xhttp.insert("path".into(), path.into());
        }
        let mode = string(d, "mode");
        xhttp.insert(
            "mode".into(),
            if mode.is_empty() { "auto".into() } else { mode }.into(),
        );

        extra.remove("downloadSettings");
        if matches!(get(d, "headers"), Some(y) if !matches!(y, Yaml::Null)) {
            let mut headers = Obj::new();
            for (k, v) in str_map(d, "headers").unwrap_or_default() {
                // Xray refuses a Host header; it is the host field.
                if !k.eq_ignore_ascii_case("host") {
                    headers.insert(k, v.into());
                } else if !xhttp.contains_key("host") && !v.is_empty() {
                    xhttp.insert("host".into(), to_ace_host(&v).into());
                }
            }
            if headers.is_empty() {
                extra.remove("headers");
            } else {
                extra.insert("headers".into(), headers.into());
            }
        }
        if my_bool(d, "x-padding-obfs-mode") {
            extra.insert("xPaddingObfsMode".into(), true.into());
        }
        for (key, name) in [
            ("x-padding-key", "xPaddingKey"),
            ("x-padding-header", "xPaddingHeader"),
            ("x-padding-placement", "xPaddingPlacement"),
            ("x-padding-method", "xPaddingMethod"),
        ] {
            let v = string(d, key);
            if !v.is_empty() {
                extra.insert(name.into(), v.into());
            }
        }
        let reuse = sub(d, "reuse-settings");
        let mut xmux = Obj::new();
        for (key, name) in [
            ("max-concurrency", "maxConcurrency"),
            ("max-connections", "maxConnections"),
            ("c-max-reuse-times", "cMaxReuseTimes"),
            ("h-max-request-times", "hMaxRequestTimes"),
            ("h-max-reusable-secs", "hMaxReusableSecs"),
        ] {
            let v = string(&reuse, key);
            if !v.is_empty() {
                xmux.insert(name.into(), v.into());
            }
        }
        let keep_alive = string(&reuse, "h-keep-alive-period");
        if !keep_alive.is_empty() {
            xmux.insert(
                "hKeepAlivePeriod".into(),
                keep_alive.trim().parse::<i64>().unwrap_or(0).into(),
            );
        }
        if !xmux.is_empty() {
            extra.insert("xmux".into(), xmux.into());
        }
        if !extra.is_empty() {
            xhttp.insert("extra".into(), extra.into());
        }
        object.insert("xhttpSettings".into(), xhttp.into());
        object
    }

    /// `xrayMultiplex::ParseFromClash`.
    fn mux(&self, m: &mut super::XrayMux) {
        m.enabled = my_bool(&self.smux, "enabled");
        m.use_default = false;
        let max_streams = my_int(&self.smux, "max-streams");
        let max_connections = my_int(&self.smux, "max-connections");
        if max_streams > 0 {
            m.concurrency = Some(max_streams);
        } else if max_connections > 0 {
            // Under a cap, concurrency is when another connection opens: sing-mux's min_streams.
            m.max_connections = Some(max_connections);
            let min_streams = my_int(&self.smux, "min-streams");
            if min_streams > 0 {
                m.concurrency = Some(min_streams);
            }
        }
    }
}

/// `xrayVless::ParseFromClash`, then the import checks.
pub(crate) fn proxy(p: &Proxy) -> Entry {
    let mut diag = Diag::import();
    let mut v = XrayVless {
        name: p.name.clone(),
        server: to_ace_host(&p.server),
        server_port: p.port,
        uuid: p.uuid.clone(),
        ..XrayVless::default()
    };
    if !p.flow.is_empty() {
        v.flow = import_flow(&p.flow);
    }
    if !p.encryption.is_empty() {
        v.encryption = import_encryption(&p.encryption);
    }
    v.stream.read_clash(p, &mut diag);
    p.mux(&mut v.mux);
    v.drop_unusable_flow(&mut diag);
    match v.accept_reported() {
        Ok(o) => Entry::Profile(o),
        Err(reason) => Entry::Refused(reason),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use yaml_rust2::YamlLoader;

    fn entry(yaml: &str) -> Value {
        let doc = YamlLoader::load_from_str(yaml).unwrap().remove(0);
        let Yaml::Hash(h) = doc else { panic!() };
        match proxy(&Proxy::read(&h).ok().unwrap()) {
            Entry::Profile(o) => Value::Object(o.into_json()),
            Entry::Refused(r) => panic!("{r}"),
            _ => panic!(),
        }
    }

    #[test]
    fn reality_vision() {
        let v = entry(
            "name: R\ntype: vless\nserver: r.example.com\nport: 443\nuuid: 11111111-2222-3333-4444-555555555555\nflow: xtls-rprx-vision\ntls: true\nservername: www.example.com\nclient-fingerprint: chrome\nreality-opts: {public-key: SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc, short-id: ab}\n",
        );
        assert_eq!(
            v,
            json!({"tag": "R", "protocol": "vless", "mux": {"enabled": false},
                "settings": {"address": "r.example.com", "port": 443, "id": "11111111-2222-3333-4444-555555555555", "encryption": "none", "flow": "xtls-rprx-vision"},
                "streamSettings": {"network": "raw", "security": "reality",
                    "realitySettings": {"serverName": "www.example.com", "fingerprint": "chrome", "password": "SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc", "shortId": "ab"}}})
        );
    }
}
