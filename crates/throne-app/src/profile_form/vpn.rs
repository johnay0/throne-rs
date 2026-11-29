//! 1.4.5's OpenVPN and OpenConnect editors (`edit_openvpn.cpp`, `edit_openconnect.cpp` with
//! `edit_openconnect_advanced.cpp`), and the Interface box `EditAdvanced` shows for both.
//!
//! The PEM buttons become several-line rows, OpenVPN's Advanced JSON editor a several-line row holding
//! `ExportAdvancedJson` (applied as `ApplyAdvancedJson`), and OpenConnect's TNCC certificate and form entry
//! tables several-line rows holding their JSON arrays. OK stores the bean as `ExportToJson` writes it
//! (`diag::config::apply_window`).

use serde_json::Value;
use throne_model::diag::Issue;
use throne_model::vpn::editor as ed;

use super::*;

const TUNNEL_DNS_LABELS: &[&str] = &["None", "Prefer", "Strict"];
const TUNNEL_DNS: &[&str] = &["none", "prefer", "strict"];
const UDP_NAT: &[&str] = &[
    "",
    "endpoint_independent",
    "address_dependent",
    "address_and_port_dependent",
];

/// The profile name is the `tag`; `name` is the system interface's.
fn tag_name() -> Codec {
    Codec {
        get: |o| get_str(o, "tag"),
        set: |o, v, _| put_str(o, "tag", v),
    }
}

/// `tunnel_dns`: an unknown value opens as Prefer (`findData` falls back to it).
fn tunnel_dns() -> Row {
    let mut r = custom(
        "tunnel_dns",
        "Tunnel DNS",
        Kind::Choice,
        |o| {
            let v = get_str(o, "tunnel_dns");
            let i = TUNNEL_DNS.iter().position(|t| *t == v).unwrap_or(1);
            TUNNEL_DNS_LABELS[i].into()
        },
        |o, v, _| {
            let i = TUNNEL_DNS_LABELS.iter().position(|l| *l == v).unwrap_or(1);
            o.insert("tunnel_dns".into(), TUNNEL_DNS[i].into());
        },
    )
    .tip("How DNS uses the resolvers the VPN server pushes.");
    r.options = TUNNEL_DNS_LABELS;
    r
}

/// Checked unless the bean turns it off; always stored.
fn only_advertised_routes() -> Row {
    custom(
        "only_advertised_routes",
        "Only route advertised network",
        Kind::Check,
        |o| {
            get(o, "only_advertised_routes")
                .and_then(Value::as_bool)
                .unwrap_or(true)
                .to_string()
        },
        |o, v, _| {
            o.insert("only_advertised_routes".into(), (v == "true").into());
        },
    )
    .tip("Block traffic outside the subnets the VPN server advertises.")
}

/// The OTP entry bound to the profile: None (stored as no key) or an entry of `fill_choices`.
fn otp(tip: &'static str) -> Row {
    custom(
        "otp_profile_id",
        "OTP",
        Kind::Choice,
        |o| match get(o, "otp_profile_id").and_then(Value::as_i64) {
            Some(id) if id >= 0 => id.to_string(),
            _ => String::new(),
        },
        |o, v, _| {
            put(
                o,
                "otp_profile_id",
                v.parse::<i64>().ok().filter(|id| *id >= 0).map(Value::from),
            )
        },
    )
    .tip(tip)
}

/// A JSON array at `path`, shown pretty-printed; text that is not an array is left for the rules to report.
fn json_rows_get(o: &Obj, path: &str) -> String {
    match get(o, path) {
        Some(v @ Value::Array(a)) if !a.is_empty() => {
            serde_json::to_string_pretty(v).unwrap_or_default()
        }
        _ => String::new(),
    }
}

fn json_rows_set(o: &mut Obj, path: &str, v: &str) {
    if v.trim().is_empty() {
        put(o, path, None);
    } else if let Ok(a @ Value::Array(_)) = serde_json::from_str::<Value>(v) {
        put(o, path, Some(a));
    }
}

fn json_rows_issue(field: &str, text: &str) -> Option<Issue> {
    if text.trim().is_empty() {
        return None;
    }
    let m = match serde_json::from_str::<Value>(text) {
        Err(e) => format!("Not valid JSON: {e}"),
        Ok(Value::Array(a)) if a.iter().all(Value::is_object) => return None,
        Ok(_) => "Write a JSON array of objects.".into(),
    };
    Some(Issue::error(field, m))
}

/// `EditAdvanced`'s Interface box (`GetInterfaceFields`).
fn interface_section() -> Section {
    let mut mapping = choice("udp_mapping", "UDP Mapping", UDP_NAT)
        .tip("UDP NAT mapping behavior. endpoint_independent is used by default.");
    mapping.default = "";
    let mut filtering = choice("udp_filtering", "UDP Filtering", UDP_NAT)
        .tip("UDP NAT filtering behavior. endpoint_independent is used by default.");
    filtering.default = "";
    Section {
        title: "Advanced: Interface",
        rows: vec![
            checkbox("system", "Use system interface")
                .tip("Use a system network interface instead of the internal stack; needs admin."),
            Row::new(
                "interface_name",
                "Interface Name",
                Kind::Text,
                Bind::Str("name"),
            )
            .tip("Custom system interface name. A generated name is used by default."),
            text("udp_timeout", "UDP Timeout").tip("UDP NAT expiration time. Empty: 5m."),
            mapping,
            filtering,
            number("udp_nat_max", "UDP NAT Max").tip("Maximum number of UDP NAT entries."),
        ],
    }
}

fn finish_form(mut form: Form, rules: Rules) -> Form {
    if let Some(name) = form.sections[0].rows.iter_mut().find(|r| r.key == "name") {
        name.bind = Bind::Custom(tag_name());
    }
    form.rules = Some(rules);
    form
}

/// The text of the row `key`.
fn value<'a>(form: &Form, values: &'a [String], key: &str) -> &'a str {
    form.index(key)
        .and_then(|i| values.get(i))
        .map_or("", String::as_str)
}

fn otp_id(bean: &Obj) -> i64 {
    get(bean, "otp_profile_id")
        .and_then(Value::as_i64)
        .unwrap_or(-1)
}

/// Rules both editors share: the interface's NAT limit, and `{otp}` without an OTP entry as an error on the
/// credentials.
fn common_rules(form: &Form, values: &[String], bean: &Obj, out: &mut Vec<Issue>) {
    let id = otp_id(bean);
    for key in ["username", "password"] {
        if let Some(m) = ed::otp_unbound(&get_str(bean, key), id) {
            out.push(Issue::error(key, m));
        }
    }
    if let Some(m) = ed::int_rule(value(form, values, "udp_nat_max"), 0, i64::from(i32::MAX)) {
        out.push(Issue::error("udp_nat_max", m));
    }
}

// ---- OpenVPN ---------------------------------------------------------------------------------------------

fn advanced_get(o: &Obj) -> String {
    let advanced = ed::export_advanced(o);
    if advanced.is_empty() {
        String::new()
    } else {
        serde_json::to_string_pretty(&Value::Object(advanced)).unwrap_or_default()
    }
}

fn advanced_set(o: &mut Obj, v: &str, _: &Ctx) {
    let parsed = if v.trim().is_empty() {
        Some(Obj::new())
    } else {
        match serde_json::from_str::<Value>(v) {
            Ok(Value::Object(a)) if ed::shape_issues(&Value::Object(a.clone())).is_empty() => {
                Some(a)
            }
            _ => None,
        }
    };
    if let Some(a) = parsed {
        ed::apply_advanced(o, &a);
    }
}

/// `EditOpenVPN::bindValidation`'s rules beyond `Validate`, and the Advanced editor's checks.
fn openvpn_rules(form: &Form, values: &[String], bean: &Obj) -> Vec<Issue> {
    let mut out = Vec::new();
    common_rules(form, values, bean, &mut out);
    if let Some(m) = ed::int_rule(value(form, values, "mtu"), 0, 65535) {
        out.push(Issue::error("mtu", m));
    }
    let text = value(form, values, "advanced");
    if !text.trim().is_empty() {
        match serde_json::from_str::<Value>(text) {
            Err(e) => out.push(Issue::error("advanced", format!("Not valid JSON: {e}"))),
            Ok(root) => {
                for m in ed::shape_issues(&root) {
                    out.push(Issue::error("advanced", m));
                }
            }
        }
    }
    out.extend(ed::advanced_issues(bean, true));
    out
}

fn openvpn() -> Form {
    let mut network = choice(
        "network",
        "Network",
        &["", "udp", "udp4", "udp6", "tcp", "tcp4", "tcp6"],
    )
    .tip("Default transport network. Leave empty to use the core default (udp).");
    network.default = "";
    let mut wrap_type = choice(
        "tls.control_wrap.type",
        "Control Channel Wrap Type",
        &["", "tls_auth", "tls_crypt", "tls_crypt_v2"],
    )
    .tip("Control channel wrapping: tls-auth, tls-crypt or tls-crypt-v2. Empty: off.")
    .fields(&["tls.control_wrap"]);
    wrap_type.default = "";
    let mut wrap_direction = choice(
        "tls.control_wrap.direction",
        "Control Channel Wrap Direction",
        &["", "server", "client"],
    )
    .tip("tls-auth key direction. Empty: bidirectional.");
    wrap_direction.default = "";
    let own = vec![
        Section {
            title: "OpenVPN",
            rows: vec![
                network,
                text("username", "Username"),
                secret("password", "Password").tip("{otp} is replaced at connect time"),
                // Kept as typed, spaces included.
                secret("static_challenge", "Static Challenge")
                    .tip("The server's static challenge text; a bound OTP entry answers it."),
                checkbox("static_challenge_echo", "Echo challenge response")
                    .tip("Show the static challenge response as plain text."),
                number("mtu", "MTU").tip("Tunnel MTU. Empty uses 1500 until the server pushes a value."),
                otp("OTP entry whose code replaces {otp} and answers static challenges."),
                only_advertised_routes(),
                tunnel_dns(),
                custom("advanced", "Advanced", Kind::Lines, advanced_get, advanced_set)
                    .json(JsonRow::OpenVpnAdvanced)
                    .tip("OpenVPN options not on this page, edited as JSON. Keys: mode, topology, auth_retry, remote_random, address, peer_address, peer_address_ipv6, servers: [{server, server_port, network}], static_key, static_key_path, key_direction, cipher, tls: {server_name, server_name_type, certificate_path, client_certificate_path, client_key_path, control_wrap: {key_path}, peer_fingerprint, crl_path, remote_certificate_ku, remote_certificate_eku, remote_certificate_tls, certificate_profile, ns_certificate_type, version_min, version_max, cipher, groups}, data_ciphers, data_ciphers_fallback, auth, mss_fix, mss_fix_disabled, mss_fix_mode, fragment, replay_window, replay_window_time, compression, compression_lzo, allow_compression, route_no_pull, routes, route_gateway, route_metric, redirect_gateway, redirect_gateway_flags, redirect_private, block_ipv6, pull_filters: [{action, text}], ping_interval, ping_restart, ping_restart_disabled, renegotiate_interval, renegotiate_disabled, renegotiate_bytes, renegotiate_packets, tls_timeout, handshake_window, explicit_exit_notify.")
                    .fields(ed::ADVANCED_PATHS),
            ],
        },
        Section {
            title: "TLS",
            rows: vec![
                lines("tls.certificate", "CA Certificate").tip("Trusted CA certificate content (PEM)."),
                lines("tls.client_certificate", "Client Certificate"),
                lines("tls.client_key", "Client Key"),
                wrap_type,
                lines("tls.control_wrap.key", "Control Channel Wrap Key"),
                wrap_direction,
            ],
        },
        interface_section(),
    ];
    let form = assemble_with(
        "openvpn",
        "OpenVPN",
        NONE,
        Bind::Str("server"),
        Bind::Pos("server_port"),
        own,
    );
    finish_form(form, openvpn_rules)
}

// ---- OpenConnect -----------------------------------------------------------------------------------------

/// `EditOpenConnect::bindValidation` and `EditOpenConnectAdvanced::bindValidation` beyond `Validate`.
fn openconnect_rules(form: &Form, values: &[String], bean: &Obj) -> Vec<Issue> {
    let mut out = Vec::new();
    common_rules(form, values, bean, &mut out);
    let id = otp_id(bean);
    let flavor = get_str(bean, "flavor");
    let os = get_str(bean, "reported_os");
    if ed::reported_os(flavor.trim(), os.trim()).is_some() {
        out.push(Issue::error(
            "flavor",
            format!(
                "This protocol does not accept the reported OS \"{}\" set under Advanced.",
                os.trim()
            ),
        ));
    }
    let mut advanced = vec![get_str(bean, "token.pin"), get_str(bean, "token.password")];
    if let Some(Value::Array(entries)) = get(bean, "form_entries") {
        advanced.extend(entries.iter().map(|e| {
            e.get("value")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned()
        }));
    }
    if advanced.iter().any(|v| ed::otp_unbound(v, id).is_some()) {
        out.push(Issue::error(
            "otp_profile_id",
            "The token or form entries under Advanced use {otp}; select an OTP entry.",
        ));
    }
    for key in ["token.pin", "token.password"] {
        if let Some(m) = ed::otp_unbound(&get_str(bean, key), id) {
            out.push(Issue::new(
                throne_model::diag::Severity::Warning,
                key,
                m,
                "",
            ));
        }
    }
    for (key, max) in [
        ("token.counter", i64::MAX),
        ("queue_length", i64::from(i32::MAX)),
    ] {
        if let Some(m) = ed::int_rule(value(form, values, key), 0, max) {
            out.push(Issue::error(key, m));
        }
    }
    for key in ["tncc.certificates", "form_entries"] {
        out.extend(json_rows_issue(key, value(form, values, key)));
    }
    // The pasted counterparts are on the page, so the conflict is fixed there as well.
    for (inline, path) in [
        (
            "tls.certificate_authority",
            "tls.certificate_authority_path",
        ),
        ("tls.client_certificate", "tls.client_certificate_path"),
        ("tls.client_key", "tls.client_key_path"),
    ] {
        let pasted: Vec<String> = match get(bean, inline) {
            Some(Value::Array(a)) => a
                .iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect(),
            Some(Value::String(s)) if !s.is_empty() => vec![s.clone()],
            _ => Vec::new(),
        };
        if let Some(m) =
            throne_model::vpn::ovpn_checks::material_conflict(&pasted, &get_str(bean, path))
        {
            out.push(Issue::new(
                throne_model::diag::Severity::Warning,
                path,
                m,
                "",
            ));
        }
    }
    out
}

fn openconnect() -> Form {
    let mut flavor = choice(
        "flavor",
        "Flavor",
        &["", "anyconnect", "gp", "fortinet", "f5", "pulse", "nc"],
    )
    .tip("OpenConnect protocol flavor. Leave empty to use the core default (anyconnect).");
    flavor.default = "";
    let mut token_mode = choice(
        "token.mode",
        "Mode",
        &["", "totp", "hotp", "stoken", "oidc"],
    )
    .tip("Token type: TOTP/HOTP code, RSA SecurID (stoken) or OIDC bearer token.")
    .fields(&["token"]);
    token_mode.default = "";
    let mut compression = choice(
        "compression_mode",
        "Compression Mode",
        &["", "stateless", "all"],
    )
    .tip("Compression to offer; all adds stateful deflate. Default: stateless.");
    compression.default = "";
    let json_rows =
        |key: &'static str,
         label: &'static str,
         get: fn(&Obj) -> String,
         set: fn(&mut Obj, &str, &Ctx)| { custom(key, label, Kind::Lines, get, set) };
    let own = vec![
        Section {
            title: "OpenConnect",
            rows: vec![
                flavor,
                text("username", "Username")
                    .tip("Username used to fill matching authentication form fields."),
                secret("password", "Password").tip(
                    "Password used to fill matching authentication form fields. {otp} is replaced at connect time",
                ),
                text("auth_group", "Auth Group")
                    .tip("Group, realm, domain or gateway to preselect at login."),
                text("server_path", "Server Path")
                    .tip("Path appended to the server address; matters on gp, f5 and fortinet. For example /gateway."),
                number("mtu", "MTU").tip("Preferred tunnel MTU, from 576 to 65535."),
                otp("OTP entry whose code replaces {otp} in credentials and form fields."),
                only_advertised_routes(),
                tunnel_dns(),
            ],
        },
        Section {
            title: "TLS",
            rows: vec![
                checkbox("tls.insecure", "Allow insecure")
                    .tip("Skip server certificate and hostname checks (unsafe)."),
                text("tls.server_name", "Server Name")
                    .tip("Name for SNI and certificate checks. Empty: the address's hostname."),
                lines("tls.certificate_authority", "CA Certificate")
                    .tip("Extra trusted CA certificate in PEM, added to the system pool."),
                lines("tls.client_certificate", "Client Certificate"),
                lines("tls.client_key", "Client Key"),
                secret("tls.client_key_password", "Client Key Password")
                    .tip("Password for the encrypted client private key."),
            ],
        },
        Section {
            title: "Advanced: Session",
            rows: vec![
                text("cookie", "Cookie")
                    .tip("Existing session cookie, to connect without logging in again."),
                text("reported_os", "Reported OS")
                    .tip("OS reported to the server, e.g. win or linux-64. Empty: this system."),
                text("user_agent", "User Agent")
                    .tip("User agent reported to the server. The default is flavor specific."),
                text("version", "Version").tip(
                    "Client version reported for AnyConnect XML authentication. Empty: v9.21.",
                ),
                text("local_hostname", "Local Hostname").tip(
                    "Local hostname reported to the server. The system hostname is used by default.",
                ),
            ],
        },
        Section {
            title: "Advanced: Software Token",
            rows: vec![
                token_mode,
                text("token.secret", "Secret").tip(
                    "Base32 secret or otpauth:// URI; CTF data for stoken; access token for oidc.",
                ),
                text("token.secret_path", "Secret Path")
                    .tip("File holding the token secret or access token."),
                secret("token.pin", "PIN").tip("RSA SecurID PIN for stoken mode."),
                secret("token.password", "Password")
                    .tip("Password for decrypting a password-protected RSA SecurID token."),
                text("token.device_id", "Device ID")
                    .tip("Device ID for decrypting a device-bound RSA SecurID token."),
                number("token.counter", "Counter")
                    .tip("Initial HOTP counter. Empty: from the otpauth:// URI, else 0."),
            ],
        },
        Section {
            title: "Advanced: TLS",
            rows: vec![
                lines("tls.peer_fingerprint", "Peer Fingerprint")
                    .tip("Allowed server certificate fingerprints, one per line."),
                checkbox("tls.system_trust_disabled", "Disable the system CA certificate pool")
                    .tip("Trust only your CA certificate or peer fingerprints, not the system's."),
                text("tls.certificate_authority_path", "CA Certificate Path")
                    .tip("Conflicts with the inline CA certificate above."),
                text("tls.client_certificate_path", "Client Certificate Path")
                    .tip("Conflicts with the inline client certificate above."),
                text("tls.client_key_path", "Client Key Path")
                    .tip("Conflicts with the inline client key above."),
                lines("tls.mca_certificate", "MCA Certificate")
                    .tip("AnyConnect multiple-certificate authentication chain, in PEM."),
                text("tls.mca_certificate_path", "MCA Certificate Path")
                    .tip("Conflicts with the inline MCA certificate."),
                lines("tls.mca_key", "MCA Key")
                    .tip("AnyConnect multiple-certificate authentication key, in PEM."),
                text("tls.mca_key_path", "MCA Key Path").tip("Conflicts with the inline MCA key."),
                secret("tls.mca_key_password", "MCA Key Password")
                    .tip("Password for the encrypted MCA private key."),
            ],
        },
        Section {
            title: "Advanced: Mobile Identity",
            rows: vec![
                text("mobile.platform_version", "Platform Version")
                    .tip("Mobile operating system version reported to the AnyConnect server. All three fields are required when a mobile identity is configured.")
                    .fields(&["mobile"]),
                text("mobile.device_type", "Device Type")
                    .tip("Mobile device model or type reported to the AnyConnect server."),
                text("mobile.device_unique_id", "Device Unique ID")
                    .tip("Mobile device identifier reported to the AnyConnect server."),
            ],
        },
        Section {
            title: "Advanced: Compliance",
            rows: vec![
                text("csd.wrapper_path", "CSD Wrapper Path")
                    .tip("AnyConnect CSD/host scan wrapper program. Empty: built-in handling."),
                text("hip.wrapper_path", "HIP Wrapper Path")
                    .tip("GlobalProtect HIP report wrapper program. Empty: built-in reporting."),
                text("fortinet_host_check.hostcheck", "Fortinet Hostcheck")
                    .tip("Fortinet hostcheck result, e.g. 0100,10.0.19042. Empty: no hostcheck."),
                text("fortinet_host_check.check_virtual_desktop", "Fortinet Virtual Desktop")
                    .tip("Fortinet virtual desktop check result: MAC addresses joined by |."),
            ],
        },
        Section {
            title: "Advanced: TNCC",
            rows: vec![
                text("tncc.wrapper_path", "Wrapper Path")
                    .tip("External Network Connect TNCC wrapper program."),
                text("tncc.device_id", "Device ID")
                    .tip("Device ID reported by the built-in TNCC handler."),
                text("tncc.user_agent", "User Agent").tip(
                    "User agent used by the built-in TNCC handler. Neoteris HC Http is used by default.",
                ),
                checkbox("tncc.machine_identification_enabled", "Enable machine identification")
                    .tip("Report platform, hostname and MAC addresses; needed for machine certificates."),
                json_rows(
                    "tncc.certificates",
                    "TNCC Machine Certificates",
                    |o| json_rows_get(o, "tncc.certificates"),
                    |o, v, _| json_rows_set(o, "tncc.certificates", v),
                )
                .tip("Machine certificates the built-in TNCC handler presents, as a JSON array: [{\"certificate\": [PEM lines], \"certificate_path\": \"...\"}]."),
            ],
        },
        Section {
            title: "Advanced: Authentication Forms",
            rows: vec![json_rows(
                "form_entries",
                "Authentication Forms",
                |o| json_rows_get(o, "form_entries"),
                |o, v, _| json_rows_set(o, "form_entries", v),
            )
            .tip("Login form answers, matched by submission key or by form ID and name, as a JSON array: [{\"form_id\", \"submission_key\", \"name\", \"value\", \"promote\"}].")],
        },
        Section {
            title: "Advanced: Transport",
            rows: vec![
                checkbox("no_udp", "Disable the DTLS or ESP data channel")
                    .tip("Uses the TLS data channel only."),
                number("dtls_local_port", "DTLS Local Port")
                    .tip("Local UDP port for the DTLS channel. Default: random."),
                checkbox("compression_disabled", "Disable compression negotiation")
                    .tip("Don't negotiate compression, which can weaken confidentiality."),
                compression,
                checkbox("ipv6_disabled", "Disable IPv6 tunnel configuration"),
                checkbox("http_keepalive_disabled", "Disable HTTP connection reuse")
                    .tip("Applies to authentication and configuration requests."),
                checkbox("xml_post_disabled", "Disable XML POST authentication")
                    .tip("Starts AnyConnect authentication with the legacy GET flow."),
                checkbox("external_auth_disabled", "Disable external browser authentication")
                    .tip("Don't offer browser (SSO/SAML) login; reject such requests."),
                checkbox("password_authentication_disabled", "Abort on a non-success authentication form")
                    .tip("Abort instead of answering a password form (OpenConnect --no-passwd)."),
                checkbox("tcp_keep_alive_enabled", "Enable TCP keep alive")
                    .tip("Disabled by default to match OpenConnect."),
                checkbox("pfs", "Require forward-secret cipher suites")
                    .tip("Applies to TLS 1.2 and earlier. Default: off."),
                checkbox("allow_insecure_crypto", "Allow legacy TLS and DTLS crypto")
                    .tip("Allow weak cipher suites and TLS 1.0."),
                number("base_mtu", "Base MTU")
                    .tip("Path MTU the tunnel MTU is derived from; at least 1280. Empty: 1406."),
                text("dpd_interval", "DPD Interval").tip("Dead peer detection interval, at least 2s."),
                text("reconnect_timeout", "Reconnect Timeout").tip(
                    "Maximum accumulated backoff time after failed reconnect attempts. Empty: 300s.",
                ),
                text("trojan_interval", "Trojan Interval")
                    .tip("Interval between GlobalProtect HIP reports or TNCC checks."),
                number("queue_length", "Queue Length").tip(
                    "Packet queue length between the VPN transport and the tunnel. Empty: 32.",
                ),
            ],
        },
        interface_section(),
    ];
    let form = assemble_with(
        "openconnect",
        "OpenConnect",
        NONE,
        Bind::Str("server"),
        Bind::Pos("server_port"),
        own,
    );
    finish_form(form, openconnect_rules)
}

pub(super) fn form(profile_type: &str) -> Option<Form> {
    match profile_type {
        "openvpn" => Some(openvpn()),
        "openconnect" => Some(openconnect()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use throne_model::diag::config::apply_window;
    use throne_model::vpn::{OpenConnect, OpenVpn};
    use throne_model::{Outbound, Profile};

    fn row<'a>(f: &Form, list: &'a [String], key: &str) -> &'a str {
        &list[f.index(key).unwrap_or_else(|| panic!("no row {key}"))]
    }

    fn set(f: &Form, values: &mut [String], key: &str, v: &str) {
        values[f.index(key).unwrap_or_else(|| panic!("no row {key}"))] = v.into();
    }

    /// What the window saves: `apply_window` on the stored bean.
    fn saved(kind: &str, bean: &Obj) -> Result<Obj, String> {
        let mut p = Profile::new(1, Outbound::from_json(bean.clone()));
        p.id = 1;
        p.profile_type = kind.into();
        apply_window(&p, bean.clone(), &|_| None)
            .map(|(o, _)| o.json().clone())
            .map_err(|e| format!("{e:?}"))
    }

    /// 1.4.5's `NewProfile("openvpn")` as `ExportToJson` writes it, with a server and a CA.
    fn openvpn_bean() -> Obj {
        let mut o = OpenVpn::default().to_json();
        o.insert("tag".into(), "vpn".into());
        o.insert("server".into(), "vpn.example.com".into());
        o.insert("server_port".into(), 1194.into());
        o.insert(
            "tls".into(),
            json!({"certificate": ["-----BEGIN CERTIFICATE-----", "AAAA"]}),
        );
        o
    }

    fn openconnect_bean() -> Obj {
        let mut o = OpenConnect::default().to_json();
        o.insert("tag".into(), "oc".into());
        o.insert("server".into(), "vpn.example.com".into());
        o
    }

    #[test]
    fn fresh_beans_store_nothing_new() {
        for (kind, bean) in [
            ("openvpn", OpenVpn::default().to_json()),
            ("openconnect", OpenConnect::default().to_json()),
        ] {
            let f = form_for(kind).unwrap();
            let v = load(&f, &bean);
            assert_eq!(row(&f, &v, "tunnel_dns"), "Prefer");
            assert_eq!(row(&f, &v, "only_advertised_routes"), "true");
            assert_eq!(row(&f, &v, "otp_profile_id"), "");
            assert_eq!(store(&f, &v, &bean), bean, "{kind}");
        }
    }

    #[test]
    fn openvpn_round_trip_and_page_edits() {
        let f = form_for("openvpn").unwrap();
        let o = openvpn_bean();
        let mut v = load(&f, &o);
        assert_eq!(row(&f, &v, "name"), "vpn");
        assert_eq!(
            row(&f, &v, "tls.certificate"),
            "-----BEGIN CERTIFICATE-----\nAAAA"
        );
        assert_eq!(store(&f, &v, &o), o);
        assert!(!check(&f, &v, &o).has_error, "{:?}", check(&f, &v, &o));
        assert_eq!(saved("openvpn", &o).unwrap(), o);

        set(&f, &mut v, "network", "tcp");
        set(&f, &mut v, "username", " bob ");
        set(&f, &mut v, "password", " p w ");
        set(&f, &mut v, "static_challenge", " Enter PIN ");
        set(&f, &mut v, "mtu", "1400");
        set(&f, &mut v, "only_advertised_routes", "false");
        set(&f, &mut v, "tunnel_dns", "Strict");
        set(&f, &mut v, "tls.control_wrap.type", "tls_crypt");
        set(&f, &mut v, "tls.control_wrap.key", "KEY1\nKEY2");
        set(&f, &mut v, "interface_name", "tun9");
        let out = saved("openvpn", &store(&f, &v, &o)).unwrap();
        assert_eq!(out["network"], "tcp");
        assert_eq!(out["username"], "bob");
        assert_eq!(out["password"], " p w ", "the password is kept as typed");
        assert_eq!(out["static_challenge"], " Enter PIN ");
        assert_eq!(out["mtu"], 1400);
        assert_eq!(out["only_advertised_routes"], false);
        assert_eq!(out["tunnel_dns"], "strict");
        assert_eq!(
            out["tls"]["control_wrap"],
            json!({"type": "tls_crypt", "key": ["KEY1", "KEY2"]})
        );
        assert_eq!(out["name"], "tun9");
        assert_eq!(
            out["tag"], "vpn",
            "the interface name is not the profile name"
        );
    }

    #[test]
    fn openvpn_otp_binding() {
        let mut f = form_for("openvpn").unwrap();
        f.set_choices(
            "otp_profile_id",
            vec!["None".into(), "Work".into()],
            vec![String::new(), "7".into()],
        );
        let mut o = openvpn_bean();
        o.insert("otp_profile_id".into(), 7.into());
        let mut v = load(&f, &o);
        assert_eq!(row(&f, &v, "otp_profile_id"), "Work");
        set(&f, &mut v, "otp_profile_id", "None");
        set(&f, &mut v, "password", "{otp}");
        let out = store(&f, &v, &o);
        assert!(!out.contains_key("otp_profile_id"));
        // `{otp}` with no entry is an error on the page, a warning in `Validate`, shown once.
        let c = check(&f, &v, &o);
        assert!(c.has_error);
        assert_eq!(
            row(&f, &c.errors, "password"),
            "{otp} is replaced by a one-time code only when an OTP entry is selected."
        );
        assert_eq!(row(&f, &c.warnings, "password"), "");
        set(&f, &mut v, "otp_profile_id", "Work");
        assert!(!check(&f, &v, &o).has_error);
        assert_eq!(
            saved("openvpn", &store(&f, &v, &o)).unwrap()["otp_profile_id"],
            7
        );
    }

    #[test]
    fn openvpn_advanced_json() {
        let f = form_for("openvpn").unwrap();
        let mut o = openvpn_bean();
        o.insert("routes".into(), json!(["10.0.0.0/8"]));
        o.insert("mss_fix".into(), 1300.into());
        let mut v = load(&f, &o);
        let shown: Value = serde_json::from_str(row(&f, &v, "advanced")).unwrap();
        assert_eq!(shown, json!({"routes": ["10.0.0.0/8"], "mss_fix": 1300}));
        assert_eq!(store(&f, &v, &o), o);

        // Applied as `ApplyAdvancedJson`: what is left out goes back to its default.
        set(
            &f,
            &mut v,
            "advanced",
            r#"{"servers": [{"server": "b.example.com", "server_port": 443, "network": "tcp"}], "cipher": "AES-256-GCM"}"#,
        );
        let c = check(&f, &v, &o);
        assert!(c.has_error, "cipher outside static key mode");
        assert!(!row(&f, &c.errors, "advanced").is_empty(), "{c:?}");
        set(
            &f,
            &mut v,
            "advanced",
            r#"{"servers": [{"server": "b.example.com", "server_port": 443, "network": "tcp"}]}"#,
        );
        assert!(!check(&f, &v, &o).has_error, "{:?}", check(&f, &v, &o));
        let out = saved("openvpn", &store(&f, &v, &o)).unwrap();
        assert!(out.get("routes").is_none() && out.get("mss_fix").is_none());
        assert_eq!(out["servers"][0]["server"], "b.example.com");

        // Shape problems and broken JSON are errors under the row, and change nothing.
        set(
            &f,
            &mut v,
            "advanced",
            r#"{"username": "x", "mss_fix": "big"}"#,
        );
        let c = check(&f, &v, &o);
        let errors = row(&f, &c.errors, "advanced");
        assert!(
            errors.contains("/username: Set \"username\" on the profile page."),
            "{errors}"
        );
        assert!(
            errors.contains("/mss_fix: Expected integer, got string"),
            "{errors}"
        );
        assert_eq!(store(&f, &v, &o), o);
        set(&f, &mut v, "advanced", "{");
        assert!(row(&f, &check(&f, &v, &o).errors, "advanced").starts_with("Not valid JSON"));

        // A list entry's issue lands under the Advanced row.
        set(
            &f,
            &mut v,
            "advanced",
            r#"{"servers": [{"server": "bad host", "server_port": 443}]}"#,
        );
        let c = check(&f, &v, &o);
        assert!(!row(&f, &c.errors, "advanced").is_empty(), "{c:?}");
        assert!(c.general.is_empty(), "{c:?}");
        // Clearing the text clears every option.
        set(&f, &mut v, "advanced", "");
        let out = saved("openvpn", &store(&f, &v, &o)).unwrap();
        assert!(out.get("routes").is_none());
    }

    #[test]
    fn openvpn_validate_lands_on_page_rows() {
        let f = form_for("openvpn").unwrap();
        let mut o = openvpn_bean();
        o.remove("tls");
        let mut v = load(&f, &o);
        let c = check(&f, &v, &o);
        assert!(!row(&f, &c.errors, "tls.certificate").is_empty(), "{c:?}");
        set(&f, &mut v, "tls.certificate", "CA");
        set(&f, &mut v, "tls.client_certificate", "CERT");
        let c = check(&f, &v, &o);
        assert_eq!(
            row(&f, &c.errors, "tls.client_certificate"),
            "Add the client key that belongs to this certificate."
        );
        set(&f, &mut v, "mtu", "70000");
        assert!(!row(&f, &check(&f, &v, &o).errors, "mtu").is_empty());
        set(&f, &mut v, "mtu", "");
        set(
            &f,
            &mut v,
            "advanced",
            r#"{"mode": "static_key", "static_key": ["K"], "cipher": "AES-256-CBC"}"#,
        );
        let c = check(&f, &v, &o);
        // Static key mode refuses the page's certificates.
        assert!(!row(&f, &c.errors, "tls.certificate").is_empty(), "{c:?}");
        assert!(!row(&f, &c.warnings, "advanced").is_empty(), "{c:?}");
    }

    #[test]
    fn openconnect_round_trip_and_advanced_rows() {
        let f = form_for("openconnect").unwrap();
        let mut o = openconnect_bean();
        o.insert("flavor".into(), "gp".into());
        o.insert(
            "token".into(),
            json!({"mode": "totp", "secret": "JBSWY3DPEHPK3PXP"}),
        );
        o.insert(
            "form_entries".into(),
            json!([{"submission_key": "group", "value": "staff"}]),
        );
        let o = saved("openconnect", &o).unwrap();
        let mut v = load(&f, &o);
        assert_eq!(row(&f, &v, "token.mode"), "totp");
        assert!(row(&f, &v, "form_entries").contains("\"staff\""));
        assert_eq!(store(&f, &v, &o), o);
        assert!(!check(&f, &v, &o).has_error, "{:?}", check(&f, &v, &o));

        set(&f, &mut v, "auth_group", "Staff");
        set(&f, &mut v, "tls.insecure", "true");
        set(&f, &mut v, "tls.client_key_password", " pw ");
        set(&f, &mut v, "cookie", "c00kie");
        set(&f, &mut v, "fortinet_host_check.hostcheck", "0100");
        set(&f, &mut v, "no_udp", "true");
        set(&f, &mut v, "compression_mode", "all");
        set(
            &f,
            &mut v,
            "tncc.certificates",
            r#"[{"certificate_path": "/m.pem"}]"#,
        );
        set(&f, &mut v, "system", "true");
        set(&f, &mut v, "udp_mapping", "address_dependent");
        let out = saved("openconnect", &store(&f, &v, &o)).unwrap();
        assert_eq!(out["auth_group"], "Staff");
        assert_eq!(out["tls"]["insecure"], true);
        assert_eq!(out["tls"]["client_key_password"], " pw ");
        assert_eq!(out["cookie"], "c00kie");
        assert_eq!(out["fortinet_host_check"], json!({"hostcheck": "0100"}));
        assert_eq!(out["no_udp"], true);
        assert_eq!(out["compression_mode"], "all");
        assert_eq!(
            out["tncc"]["certificates"],
            json!([{"certificate_path": "/m.pem"}])
        );
        assert_eq!(out["system"], true);
        assert_eq!(out["udp_mapping"], "address_dependent");

        // Clearing the token mode drops the token, as `ExportToJson` does.
        set(&f, &mut v, "token.mode", "");
        let c = check(&f, &v, &o);
        assert!(!row(&f, &c.warnings, "token.mode").is_empty(), "{c:?}");
        let out = saved("openconnect", &store(&f, &v, &o)).unwrap();
        assert!(out.get("token").is_none());
    }

    #[test]
    fn openconnect_rules() {
        let f = form_for("openconnect").unwrap();
        let o = openconnect_bean();
        let mut v = load(&f, &o);
        set(&f, &mut v, "flavor", "anyconnect");
        set(&f, &mut v, "reported_os", "beos");
        set(&f, &mut v, "token.mode", "stoken");
        set(&f, &mut v, "token.secret", "x");
        set(&f, &mut v, "token.pin", "{otp}");
        set(&f, &mut v, "form_entries", "[1]");
        set(&f, &mut v, "mobile.device_type", "phone");
        let c = check(&f, &v, &o);
        assert!(row(&f, &c.errors, "flavor").contains("\"beos\""), "{c:?}");
        assert!(!row(&f, &c.errors, "reported_os").is_empty());
        assert!(row(&f, &c.errors, "otp_profile_id").contains("select an OTP entry"));
        assert!(!row(&f, &c.warnings, "token.pin").is_empty());
        assert_eq!(
            row(&f, &c.errors, "form_entries"),
            "Write a JSON array of objects."
        );
        assert!(
            !row(&f, &c.errors, "mobile.platform_version").is_empty(),
            "{c:?}"
        );
        set(&f, &mut v, "form_entries", r#"[{"form_id": "main"}]"#);
        let c = check(&f, &v, &o);
        assert!(
            !row(&f, &c.errors, "form_entries").is_empty(),
            "form_entries[0] lands on its row: {c:?}"
        );
    }

    #[test]
    fn keys_unique_and_choices_hidden() {
        for kind in ["openvpn", "openconnect"] {
            let f = form_for(kind).unwrap();
            let s = states(&f, &load(&f, &Obj::new()));
            assert!(
                s.iter().all(|r| r.visible && r.enabled),
                "{kind}: every row shows"
            );
        }
    }
}
