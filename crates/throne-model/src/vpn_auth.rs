//! The OpenVPN/OpenConnect sign-in side that needs no runtime: `include/engine/vpn/VpnAuth.h` (challenges and
//! answers as the core reports them), the OTP placeholder (`src/global/OtpPlaceholder.cpp`), the in-memory
//! credential overrides (`src/global/VpnCredentialOverride.cpp`), and the pure parts of
//! `src/engine/vpn/VpnAuthController.cpp` (answering an OpenConnect form with an OTP code) and
//! `src/engine/vpn/VpnEndpoints.cpp` (the endpoint panel's lists).
//!
//! A config build reads its OTP codes and whether it is a test build from the [`BuildEnv`] the caller installs
//! with [`with_build_env`]; a build outside one resolves no codes, which leaves `{otp}` in place as 1.4.5's
//! config dump and validity checks do (`ScopedOtpSuppression`).

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

/// `kOtpPlaceholder`.
pub const OTP_PLACEHOLDER: &str = "{otp}";

/// The key a config build adds to a stored OpenVPN/OpenConnect bean to carry its profile id to the bean's
/// build (`outbound->profile_id`); never written anywhere.
pub const PROFILE_ID_KEY: &str = "\u{1}profile_id";

/// `SubstituteOtp`: every `{otp}` replaced by `code`; the text unchanged without a code.
pub fn substitute_otp(text: &str, code: &str) -> String {
    if code.is_empty() || text.is_empty() {
        return text.to_owned();
    }
    text.replace(OTP_PLACEHOLDER, code)
}

// ---- The build environment -----------------------------------------------------------------------

/// Mints the code of an OTP entry (`ResolveOtpCode`): empty when the entry is gone or invalid. A HOTP entry
/// advances and saves its counter on every call.
pub type OtpResolver = Arc<dyn Fn(i64) -> String + Send + Sync>;

/// What a config build reads beyond the profiles.
#[derive(Clone, Default)]
pub struct BuildEnv {
    /// `None`: no code is resolved (1.4.5's dump, validity checks and route-only builds).
    pub otp: Option<OtpResolver>,
    /// `BuildingTestConfig`: a test box has no poller, so its codes are built in.
    pub test: bool,
}

thread_local! {
    static ENV: std::cell::RefCell<Option<BuildEnv>> = const { std::cell::RefCell::new(None) };
}

/// Runs `f` with `env` as this thread's build environment.
pub fn with_build_env<R>(env: BuildEnv, f: impl FnOnce() -> R) -> R {
    struct Restore(Option<BuildEnv>);
    impl Drop for Restore {
        fn drop(&mut self) {
            let previous = self.0.take();
            ENV.with(|e| *e.borrow_mut() = previous);
        }
    }
    let previous = ENV.with(|e| e.borrow_mut().replace(env));
    let _restore = Restore(previous);
    f()
}

/// This thread's build environment, the default outside one.
pub fn current_env() -> BuildEnv {
    ENV.with(|e| e.borrow().clone().unwrap_or_default())
}

/// `ResolveOtpCode` in the current build: empty outside a build environment with a resolver.
pub fn resolve_otp_code(otp_profile_id: i64) -> String {
    if otp_profile_id < 0 {
        return String::new();
    }
    let resolver = ENV.with(|e| e.borrow().as_ref().and_then(|env| env.otp.clone()));
    resolver.map(|r| r(otp_profile_id)).unwrap_or_default()
}

/// `BuildingTestConfig`.
pub fn building_test() -> bool {
    ENV.with(|e| e.borrow().as_ref().is_some_and(|env| env.test))
}

// ---- Credential overrides ------------------------------------------------------------------------

/// `VpnCredentials`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Credentials {
    pub username: String,
    pub password: String,
}

fn overrides() -> &'static Mutex<HashMap<i64, Credentials>> {
    static OVERRIDES: std::sync::OnceLock<Mutex<HashMap<i64, Credentials>>> =
        std::sync::OnceLock::new();
    OVERRIDES.get_or_init(Mutex::default)
}

/// `SetVpnCredentialOverride`: in memory only, dropped when the user stops the profile.
pub fn set_credential_override(profile_id: i64, credentials: Credentials) {
    if profile_id < 0 {
        return;
    }
    overrides()
        .lock()
        .expect("credential overrides")
        .insert(profile_id, credentials);
}

/// `ClearVpnCredentialOverride`.
pub fn clear_credential_override(profile_id: i64) {
    overrides()
        .lock()
        .expect("credential overrides")
        .remove(&profile_id);
}

/// `ResolveVpnCredentials`: the override of `profile_id`, else the stored credentials.
pub fn resolve_credentials(profile_id: i64, username: &str, password: &str) -> Credentials {
    if profile_id >= 0
        && let Some(c) = overrides()
            .lock()
            .expect("credential overrides")
            .get(&profile_id)
    {
        return c.clone();
    }
    Credentials {
        username: username.to_owned(),
        password: password.to_owned(),
    }
}

// ---- Challenges ----------------------------------------------------------------------------------

/// `VpnAuthField`, a mirror of `libcore::VPNChallengeField`; options are (value, label).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Field {
    pub submission_key: String,
    pub name: String,
    pub label: String,
    pub kind: String,
    pub value: String,
    pub options: Vec<(String, String)>,
}

/// `VpnAuthChallenge`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Challenge {
    pub endpoint_tag: String,
    pub id: String,
    /// openvpn: credentials | secret | message | open-url; openconnect: form | browser.
    pub kind: String,
    pub username: String,
    pub message: String,
    pub banner: String,
    pub error: String,
    pub url: String,
    pub echo: bool,
    /// Epoch seconds, 0 for none.
    pub deadline: i64,
    pub fields: Vec<Field>,
}

/// `VpnAuthAnswer`: an empty answer acknowledges the challenge.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Answer {
    pub username: String,
    pub password: String,
    pub secret: String,
    pub form_values: BTreeMap<String, String>,
}

/// `VpnEndpointState`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EndpointState {
    pub tag: String,
    pub state: String,
    pub error: String,
    pub connected: bool,
    pub auth_failed: bool,
}

/// An OpenConnect form entry as `vpnAuthControllerBuildFormAnswer` reads it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FormEntry {
    pub submission_key: String,
    pub name: String,
    pub value: String,
    pub promote: bool,
}

fn haystack(field: &Field) -> String {
    format!("{} {}", field.name, field.label).to_lowercase()
}

/// `vpnAuthControllerLooksLikeToken`.
pub fn looks_like_token(field: &Field) -> bool {
    const HINTS: &[&str] = &[
        "token",
        "otp",
        "passcode",
        "one-time",
        "onetime",
        "second",
        "challenge",
        "verification",
        "authenticator",
    ];
    let h = haystack(field);
    HINTS.iter().any(|hint| h.contains(hint))
}

/// `vpnAuthControllerLooksLikeUsername`.
pub fn looks_like_username(field: &Field) -> bool {
    let h = haystack(field);
    h.contains("user") || h.contains("login") || h.contains("account")
}

/// `vpnAuthControllerBuildFormAnswer`: the form values that answer `challenge` with the profile's entries,
/// credentials and the one-time `code`; `None` when a field stays unanswered.
pub fn build_form_answer(
    challenge: &Challenge,
    entries: &[FormEntry],
    user: &str,
    pass: &str,
    code: &str,
) -> Option<BTreeMap<String, String>> {
    if challenge.fields.is_empty() {
        return None;
    }
    let mut out = BTreeMap::new();
    let mut password_used = false;
    for field in &challenge.fields {
        let mut value = None;
        for entry in entries.iter().filter(|e| !e.promote) {
            let by_key =
                !entry.submission_key.is_empty() && entry.submission_key == field.submission_key;
            // A field reaches a challenge only when the core matched no entry, so a name match can only be the
            // withheld {otp} entry.
            let by_name = entry.submission_key.is_empty()
                && !entry.name.is_empty()
                && entry.name == field.name
                && entry.value.contains(OTP_PLACEHOLDER);
            if by_key || by_name {
                value = Some(substitute_otp(&entry.value, code));
            }
        }
        if value.is_none() && field.kind == "password" {
            value = Some(
                if !password_used && !looks_like_token(field) && !pass.is_empty() {
                    password_used = true;
                    substitute_otp(pass, code)
                } else {
                    code.to_owned()
                },
            );
        }
        if value.is_none() && looks_like_username(field) && !user.is_empty() {
            value = Some(substitute_otp(user, code));
        }
        if value.is_none() && !field.value.is_empty() {
            value = Some(field.value.clone());
        }
        out.insert(field.submission_key.clone(), value?);
    }
    (!out.is_empty()).then_some(out)
}

/// `endpointDetailsToStringList`: trimmed, empty ones dropped.
pub fn trimmed_list(values: &[String]) -> Vec<String> {
    values
        .iter()
        .map(|v| v.trim())
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
        .collect()
}

/// `endpointDetailsNormalizeDomains`: pushed suffixes arrive raw (any case, maybe a trailing dot), and "." alone
/// means every domain.
pub fn normalize_domains(values: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for value in values {
        let mut text = value.trim().to_owned();
        if text.is_empty() {
            continue;
        }
        if text != "." {
            while text.ends_with('.') {
                text.pop();
            }
            text = text.to_lowercase();
        }
        if text.is_empty() || out.contains(&text) {
            continue;
        }
        out.push(text);
    }
    out
}

/// `HumanizeDuration`: days, hours and minutes, seconds only under an hour.
pub fn humanize_duration(seconds: i64) -> String {
    let mut s = seconds.max(0);
    let d = s / 86400;
    s %= 86400;
    let h = s / 3600;
    s %= 3600;
    let m = s / 60;
    s %= 60;
    let mut parts = Vec::new();
    if d > 0 {
        parts.push(format!("{d}d"));
    }
    if h > 0 {
        parts.push(format!("{h}h"));
    }
    if m > 0 {
        parts.push(format!("{m}m"));
    }
    if d == 0 && h == 0 {
        parts.push(format!("{s}s"));
    }
    parts.join(" ")
}

/// `vpnAuthRemainingText`: a sign-in prompt's time left.
pub fn remaining_text(seconds: i64) -> String {
    let seconds = seconds.max(0);
    let (m, s) = (seconds / 60, seconds % 60);
    if m > 0 {
        format!("{m}m {s}s")
    } else {
        format!("{s}s")
    }
}

/// What a poll's endpoint states amount to (`updateEndpointStates`), the texts given by the caller.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Summary {
    /// "VPN endpoint[ problem]: name: state; name: state (+N)", empty when every endpoint is connected.
    pub summary: String,
    pub detail: String,
    pub problem: bool,
    /// The exit endpoint's ("proxy") state text.
    pub exit_state: String,
}

/// The texts [`summarize`] needs; translated by the caller.
pub struct SummaryTexts<'a> {
    pub name: &'a dyn Fn(&str) -> String,
    /// `VpnStateText`.
    pub state: &'a dyn Fn(&str) -> String,
    /// `VpnExitStateText`.
    pub exit_state: &'a dyn Fn(&str, &str) -> String,
    pub endpoint: &'a str,
    pub endpoint_problem: &'a str,
}

/// `updateEndpointStates`' status line: the first two endpoints not connected, the count of the rest, and up
/// to three details.
pub fn summarize(states: &[EndpointState], t: &SummaryTexts) -> Summary {
    let mut out = Summary::default();
    let mut summary_parts = Vec::new();
    let mut detail_parts = Vec::new();
    for state in states {
        let name = (t.name)(&state.tag);
        if state.tag == "proxy" {
            out.exit_state = (t.exit_state)(&state.state, &state.error);
        }
        if state.connected {
            continue;
        }
        if state.auth_failed || state.state == "error" {
            out.problem = true;
        }
        let text = (t.state)(&state.state);
        summary_parts.push(format!("{name}: {text}"));
        detail_parts.push(if state.error.is_empty() {
            format!("{name}: {text}")
        } else {
            format!("{name}: {}", state.error)
        });
    }
    if !summary_parts.is_empty() {
        let head = if out.problem {
            t.endpoint_problem
        } else {
            t.endpoint
        };
        out.summary = format!(
            "{head}: {}",
            summary_parts[..summary_parts.len().min(2)].join("; ")
        );
        if summary_parts.len() > 2 {
            out.summary += &format!(" (+{})", summary_parts.len() - 2);
        }
    }
    out.detail = detail_parts[..detail_parts.len().min(3)].join(" | ");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field(key: &str, name: &str, label: &str, kind: &str) -> Field {
        Field {
            submission_key: key.into(),
            name: name.into(),
            label: label.into(),
            kind: kind.into(),
            ..Field::default()
        }
    }

    #[test]
    fn substitution() {
        assert_eq!(substitute_otp("pw{otp}", "123456"), "pw123456");
        assert_eq!(substitute_otp("pw{otp}", ""), "pw{otp}");
        assert_eq!(substitute_otp("", "1"), "");
        assert_eq!(substitute_otp("{otp}{otp}", "1"), "11");
    }

    #[test]
    fn build_env_scopes() {
        assert_eq!(resolve_otp_code(1), "");
        assert!(!building_test());
        let env = BuildEnv {
            otp: Some(Arc::new(|id| format!("code{id}"))),
            test: true,
        };
        with_build_env(env, || {
            assert_eq!(resolve_otp_code(3), "code3");
            assert_eq!(resolve_otp_code(-1), "");
            assert!(building_test());
            with_build_env(BuildEnv::default(), || {
                assert_eq!(resolve_otp_code(3), "");
                assert!(!building_test());
            });
            assert!(building_test());
        });
        assert_eq!(resolve_otp_code(3), "");
    }

    #[test]
    fn overrides_by_profile() {
        let stored = resolve_credentials(91_001, "u", "p");
        assert_eq!(
            (stored.username.as_str(), stored.password.as_str()),
            ("u", "p")
        );
        set_credential_override(
            91_001,
            Credentials {
                username: "x".into(),
                password: "y".into(),
            },
        );
        assert_eq!(resolve_credentials(91_001, "u", "p").username, "x");
        assert_eq!(resolve_credentials(91_002, "u", "p").username, "u");
        assert_eq!(resolve_credentials(-1, "u", "p").username, "u");
        clear_credential_override(91_001);
        assert_eq!(resolve_credentials(91_001, "u", "p").username, "u");
        set_credential_override(-1, Credentials::default());
        assert_eq!(resolve_credentials(-1, "u", "p").username, "u");
    }

    #[test]
    fn form_answers() {
        let challenge = Challenge {
            kind: "form".into(),
            fields: vec![
                field("username", "username", "Username", "text"),
                field("password", "password", "Password", "password"),
                field(
                    "secondary_password",
                    "secondary_password",
                    "Token",
                    "password",
                ),
                field("group", "group_list", "Group", "select"),
            ],
            ..Challenge::default()
        };
        let mut with_group = challenge.clone();
        with_group.fields[3].value = "staff".into();
        let answer = build_form_answer(&with_group, &[], "bob", "pw{otp}", "424242").unwrap();
        assert_eq!(answer["username"], "bob");
        assert_eq!(answer["password"], "pw424242");
        assert_eq!(answer["secondary_password"], "424242");
        assert_eq!(answer["group"], "staff");
        // An unanswerable field (a select without a value) fails the whole answer.
        assert_eq!(build_form_answer(&challenge, &[], "bob", "pw", "1"), None);
        // A matching entry wins; a promoted one is skipped.
        let entries = [
            FormEntry {
                submission_key: "group".into(),
                value: "ops".into(),
                ..FormEntry::default()
            },
            FormEntry {
                submission_key: "username".into(),
                value: "promoted".into(),
                promote: true,
                ..FormEntry::default()
            },
        ];
        let answer = build_form_answer(&challenge, &entries, "bob", "pw", "1").unwrap();
        assert_eq!(answer["group"], "ops");
        assert_eq!(answer["username"], "bob");
        // A name match only for the withheld {otp} entry.
        let otp_challenge = Challenge {
            fields: vec![field("k1", "answer", "Answer", "text")],
            ..Challenge::default()
        };
        let by_name = [FormEntry {
            name: "answer".into(),
            value: "x{otp}".into(),
            ..FormEntry::default()
        }];
        assert_eq!(
            build_form_answer(&otp_challenge, &by_name, "", "", "9").unwrap()["k1"],
            "x9"
        );
        let plain = [FormEntry {
            name: "answer".into(),
            value: "x".into(),
            ..FormEntry::default()
        }];
        assert_eq!(build_form_answer(&otp_challenge, &plain, "", "", "9"), None);
        assert_eq!(
            build_form_answer(&Challenge::default(), &[], "u", "p", "1"),
            None
        );
        // A second password field, or one without a stored password, takes the code.
        let two = Challenge {
            fields: vec![
                field("a", "pass", "Password", "password"),
                field("b", "pass2", "Password", "password"),
            ],
            ..Challenge::default()
        };
        let answer = build_form_answer(&two, &[], "", "secret", "77").unwrap();
        assert_eq!(
            (answer["a"].as_str(), answer["b"].as_str()),
            ("secret", "77")
        );
        let answer = build_form_answer(&two, &[], "", "", "77").unwrap();
        assert_eq!((answer["a"].as_str(), answer["b"].as_str()), ("77", "77"));
    }

    fn counting(calls: &Arc<std::sync::atomic::AtomicUsize>) -> BuildEnv {
        let calls = calls.clone();
        BuildEnv {
            otp: Some(Arc::new(move |id| {
                calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                format!("{id}{id}{id}")
            })),
            test: false,
        }
    }

    #[test]
    fn openvpn_builds() {
        use serde_json::json;
        let bean = |extra: serde_json::Value| {
            let mut o =
                json!({"type": "openvpn", "server": "v", "server_port": 1194, "otp_profile_id": 7})
                    .as_object()
                    .unwrap()
                    .clone();
            o.extend(extra.as_object().unwrap().clone());
            crate::vpn::OpenVpn::from_json(&o, false).unwrap()
        };
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        // Live: the whole login is asked for, no code minted.
        let live = with_build_env(counting(&calls), || {
            bean(json!({"username": "bob", "password": "pw{otp}"})).build_fields_for(-1)
        });
        assert_eq!(live["query_credentials"], json!(true));
        assert_eq!(live["username"], json!("bob"));
        assert!(!live.contains_key("password"));
        assert_eq!(live["auth_nocache"], json!(true));
        assert_eq!(live["auth_retry"], json!("interact"));
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        // A test box builds the code in; beside a static challenge it is packed as SCRV1.
        let mut env = counting(&calls);
        env.test = true;
        let test = with_build_env(env.clone(), || {
            bean(json!({"username": "bob", "password": "pw", "static_challenge": "Code"}))
                .build_fields_for(-1)
        });
        assert_eq!(test["password"], json!("SCRV1:cHc=:Nzc3"));
        assert!(!test.contains_key("static_challenge"));
        assert!(!test.contains_key("auth_nocache"));
        let test = with_build_env(env, || {
            bean(json!({"password": "pw{otp}"})).build_fields_for(-1)
        });
        assert_eq!(test["password"], json!("pw777"));
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
        // The session's credentials replace the stored ones.
        set_credential_override(
            91_100,
            Credentials {
                username: "carol".into(),
                password: "secret".into(),
            },
        );
        let unbound = |p: crate::vpn::OpenVpn| crate::vpn::OpenVpn {
            otp_profile_id: -1,
            ..p
        };
        let built =
            unbound(bean(json!({"username": "bob", "password": "pw"}))).build_fields_for(91_100);
        assert_eq!(
            (built["username"].clone(), built["password"].clone()),
            (json!("carol"), json!("secret"))
        );
        let built =
            unbound(bean(json!({"username": "bob", "password": "pw"}))).build_fields_for(91_101);
        assert_eq!(built["username"], json!("bob"));
        clear_credential_override(91_100);
    }

    #[test]
    fn openconnect_builds() {
        use serde_json::json;
        let o = json!({
            "type": "openconnect", "server": "oc", "username": "u{otp}", "password": "p",
            "token": {"mode": "totp", "secret": "S", "pin": "{otp}"},
            "form_entries": [
                {"form_id": "f", "name": "otp", "value": "{otp}"},
                {"submission_key": "group", "value": "ops"}
            ],
            "otp_profile_id": 4
        });
        let p = crate::vpn::OpenConnect::from_json(o.as_object().unwrap(), false).unwrap();
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        // OpenConnect reads credentials once, so even a live build mints a code; its {otp} form entry is withheld.
        let live = with_build_env(counting(&calls), || p.build_fields_for(-1));
        assert_eq!(live["username"], json!("u444"));
        assert_eq!(live["token"]["pin"], json!("444"));
        assert_eq!(
            live["form_entries"],
            json!([{"submission_key": "group", "value": "ops"}])
        );
        let mut env = counting(&calls);
        env.test = true;
        let test = with_build_env(env, || p.build_fields_for(-1));
        assert_eq!(test["form_entries"][0]["value"], json!("444"));
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
        // Outside a build environment nothing is resolved.
        let plain = p.build_fields_for(-1);
        assert_eq!(plain["username"], json!("u{otp}"));
        assert_eq!(p.auth_form_entries()[1].submission_key, "group");
    }

    #[test]
    fn field_hints() {
        assert!(looks_like_token(&field("", "otp", "", "")));
        assert!(looks_like_token(&field("", "", "Second Password", "")));
        assert!(!looks_like_token(&field("", "password", "Password", "")));
        assert!(looks_like_username(&field("", "", "Login", "")));
        assert!(looks_like_username(&field("", "Account", "", "")));
        assert!(!looks_like_username(&field("", "pin", "PIN", "")));
    }

    #[test]
    fn lists_and_durations() {
        let raw: Vec<String> = [" Corp.Example. ", "corp.example", ".", "", "LAB.."]
            .into_iter()
            .map(String::from)
            .collect();
        assert_eq!(normalize_domains(&raw), ["corp.example", ".", "lab"]);
        assert_eq!(
            trimmed_list(&raw),
            ["Corp.Example.", "corp.example", ".", "LAB.."]
        );
        assert_eq!(humanize_duration(-5), "0s");
        assert_eq!(humanize_duration(59), "59s");
        assert_eq!(humanize_duration(3599), "59m 59s");
        assert_eq!(humanize_duration(3600), "1h");
        assert_eq!(humanize_duration(90061), "1d 1h 1m");
        assert_eq!(remaining_text(125), "2m 5s");
        assert_eq!(remaining_text(-1), "0s");
    }

    #[test]
    fn summaries() {
        let texts = SummaryTexts {
            name: &|tag| format!("<{tag}>"),
            state: &|s| s.to_uppercase(),
            exit_state: &|s, e| format!("{s}/{e}"),
            endpoint: "VPN endpoint",
            endpoint_problem: "VPN endpoint problem",
        };
        let st = |tag: &str, state: &str, error: &str, connected: bool| EndpointState {
            tag: tag.into(),
            state: state.into(),
            error: error.into(),
            connected,
            auth_failed: false,
        };
        let all_up = summarize(&[st("proxy", "connected", "", true)], &texts);
        assert_eq!(
            all_up,
            Summary {
                exit_state: "connected/".into(),
                ..Summary::default()
            }
        );
        let s = summarize(
            &[
                st("proxy", "connecting", "", false),
                st("aux-0", "error", "boom", false),
                st("aux-1", "auth-pending", "", false),
                st("aux-2", "connecting", "", false),
            ],
            &texts,
        );
        assert!(s.problem);
        assert_eq!(
            s.summary,
            "VPN endpoint problem: <proxy>: CONNECTING; <aux-0>: ERROR (+2)"
        );
        assert_eq!(
            s.detail,
            "<proxy>: CONNECTING | <aux-0>: boom | <aux-1>: AUTH-PENDING"
        );
        assert_eq!(s.exit_state, "connecting/");
        let s = summarize(&[st("aux-0", "connecting", "", false)], &texts);
        assert!(!s.problem);
        assert_eq!(s.summary, "VPN endpoint: <aux-0>: CONNECTING");
        assert_eq!(s.exit_state, "");
    }
}
