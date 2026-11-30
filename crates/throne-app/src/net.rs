//! The app's own requests: `RequestUsesMixedInbound` against this process's engine, and `LookupExit`
//! (`src/global/ExitLookup.cpp`), the exit country shown under the running profile after it connects.

use std::sync::OnceLock;
use std::time::{Duration, Instant};

use serde_json::Value;
use throne_engine::{ConnectionState, Engine};
use throne_model::Settings;
use throne_sub::{MixedProxy, RequestState};

static ENGINE: OnceLock<Engine> = OnceLock::new();

/// The engine whose running profile carries requests that use the proxy; one per process.
pub fn register(engine: &Engine) {
    let _ = ENGINE.set(engine.clone());
}

/// Whether a profile runs and which modes are on; nothing runs before an engine is registered.
pub fn request_state() -> RequestState {
    ENGINE
        .get()
        .map_or_else(RequestState::default, |e| RequestState {
            running: matches!(e.state(), ConnectionState::Running),
            system_proxy: e.system_proxy(),
            tun: e.tun(),
            guarded: throne_engine::killswitch::blocks_app_traffic(),
        })
}

/// `RequestUsesMixedInbound` + `MixedInboundProxy` for a request made now.
pub fn route(settings: &Settings, use_proxy: bool) -> Result<Option<MixedProxy>, String> {
    throne_sub::request_route(settings, use_proxy, request_state())
}

/// `GetUserAgent`.
pub fn user_agent(settings: &Settings) -> String {
    if settings.user_agent.trim().is_empty() {
        throne_sub::DEFAULT_USER_AGENT.to_owned()
    } else {
        settings.user_agent.clone()
    }
}

/// `ExitInfo`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExitInfo {
    pub ip: String,
    /// Upper-case ISO 3166 alpha-2, or empty.
    pub country_code: String,
    pub country: String,
    pub city: String,
}

impl ExitInfo {
    pub fn has_country(&self) -> bool {
        !self.country_code.is_empty() || !self.country.is_empty()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    IpApi,
    IpWho,
    IpInfo,
    IpApiCo,
    Ip2Location,
    FreeIpApi,
    CloudflareTrace,
}

/// `exitLookupEntries`: id, label, URL.
const PROVIDERS: &[(&str, &str, &str, Format)] = &[
    (
        "ip-api",
        "ip-api.com",
        "http://ip-api.com/json/",
        Format::IpApi,
    ),
    ("ipwho", "ipwho.is", "https://ipwho.is/", Format::IpWho),
    (
        "ipinfo",
        "ipinfo.io",
        "https://ipinfo.io/json",
        Format::IpInfo,
    ),
    (
        "ipapi-co",
        "ipapi.co",
        "https://ipapi.co/json/",
        Format::IpApiCo,
    ),
    (
        "ip2location",
        "IP2Location.io",
        "https://api.ip2location.io/",
        Format::Ip2Location,
    ),
    (
        "freeipapi",
        "FreeIPAPI",
        "https://free.freeipapi.com/api/v1/json",
        Format::FreeIpApi,
    ),
    (
        "cloudflare",
        "Cloudflare",
        "https://www.cloudflare.com/cdn-cgi/trace",
        Format::CloudflareTrace,
    ),
];

/// "auto" (or an unknown id) tries these in turn: ip2location first, as the IP & country test asks it too.
const AUTO_CHAIN: &[&str] = &["ip2location", "ip-api", "ipwho", "ipinfo", "cloudflare"];

/// `kExitLookupAutoBudgetMs`: no further provider is asked after this long, once one has failed.
const AUTO_BUDGET: Duration = Duration::from_secs(20);

/// `exitLookupCountryCode`: two ASCII letters, upper-cased; Cloudflare's "XX" (unknown) is none.
fn country_code(raw: &str) -> String {
    let code = raw.trim();
    if code.chars().count() != 2 || !code.chars().all(|c| c.is_ascii_alphabetic()) {
        return String::new();
    }
    let upper = code.to_ascii_uppercase();
    if upper == "XX" { String::new() } else { upper }
}

/// `exitLookupParse`: fills `info` from one answer; the reason the provider gives when it signals a failure.
fn parse(format: Format, body: &[u8], info: &mut ExitInfo) -> Option<String> {
    if format == Format::CloudflareTrace {
        for line in String::from_utf8_lossy(body).split('\n') {
            let Some(eq) = line.find('=').filter(|&i| i > 0) else {
                continue;
            };
            let value = line[eq + 1..].trim().to_owned();
            match line[..eq].trim() {
                "ip" => info.ip = value,
                "loc" => info.country_code = value,
                _ => {}
            }
        }
        return None;
    }
    let Ok(Value::Object(obj)) = serde_json::from_slice::<Value>(body) else {
        return Some("unparsable answer".into());
    };
    let field = |key: &str| {
        let value = obj
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .trim();
        // IP2Location answers "-" for whatever it does not know.
        if value == "-" {
            String::new()
        } else {
            value.to_owned()
        }
    };
    let failure = |reason: String| {
        Some(if reason.is_empty() {
            "the service reported a failure".to_owned()
        } else {
            reason
        })
    };
    let set = |info: &mut ExitInfo, ip: &str, code: &str, country: &str, city: &str| {
        *info = ExitInfo {
            ip: field(ip),
            country_code: field(code),
            country: if country.is_empty() {
                String::new()
            } else {
                field(country)
            },
            city: field(city),
        };
    };
    match format {
        Format::IpApi => {
            if field("status") != "success" {
                return failure(field("message"));
            }
            set(info, "query", "countryCode", "country", "city");
        }
        Format::IpWho => {
            if obj.get("success") == Some(&Value::Bool(false)) {
                return failure(field("message"));
            }
            set(info, "ip", "country_code", "country", "city");
        }
        Format::IpInfo => set(info, "ip", "country", "", "city"),
        Format::IpApiCo => {
            if obj.get("error").and_then(Value::as_bool) == Some(true) {
                return failure(field("reason"));
            }
            set(info, "ip", "country_code", "country_name", "city");
        }
        Format::Ip2Location => {
            if let Some(Value::Object(error)) = obj.get("error") {
                return failure(
                    error
                        .get("error_message")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .trim()
                        .to_owned(),
                );
            }
            set(info, "ip", "country_code", "country_name", "city_name");
        }
        Format::FreeIpApi => set(info, "ipAddress", "countryCode", "countryName", "cityName"),
        Format::CloudflareTrace => {}
    }
    None
}

/// `exitLookupTry` on one answer (or the request's error): the info, or the reason it names no country.
fn judge(format: Format, answer: Result<Vec<u8>, String>) -> (ExitInfo, Option<String>) {
    let mut info = ExitInfo::default();
    let mut reason = match answer {
        Ok(body) => parse(format, &body, &mut info),
        Err(e) => Some(e),
    };
    info.country_code = country_code(&info.country_code);
    if info.country.is_empty() && !info.country_code.is_empty() {
        info.country = throne_model::country::code_to_name(&info.country_code).to_owned();
    }
    if reason.is_none() && !info.has_country() {
        reason = Some("no country in the answer".into());
    }
    (info, reason)
}

/// `LookupExit` (blocking), through the running profile: the first provider that names a country. A failure
/// carries the IP of an answer that named none, and every provider's reason.
pub fn lookup(provider: &str, settings: &Settings) -> Result<ExitInfo, (ExitInfo, String)> {
    let chain: Vec<_> = match PROVIDERS.iter().find(|p| p.0 == provider) {
        Some(p) => vec![p],
        None => AUTO_CHAIN
            .iter()
            .filter_map(|id| PROVIDERS.iter().find(|p| p.0 == *id))
            .collect(),
    };
    let started = Instant::now();
    let mut errors = Vec::new();
    let mut answered_ip = String::new();
    let agent = user_agent(settings);
    for (_, label, url, format) in chain {
        if !errors.is_empty() && started.elapsed() >= AUTO_BUDGET {
            break;
        }
        let answer = throne_sub::http_get_via(
            url,
            &[],
            1024 * 1024,
            &agent,
            settings.net_insecure,
            route(settings, true),
        )
        .map(|(_, _, body)| body);
        let (info, reason) = judge(*format, answer);
        match reason {
            None => return Ok(info),
            Some(r) => {
                errors.push(format!("{label}: {r}"));
                if answered_ip.is_empty() {
                    answered_ip = info.ip;
                }
            }
        }
    }
    Err((
        ExitInfo {
            ip: answered_ip,
            ..Default::default()
        },
        errors.join("; "),
    ))
}

/// `ExitLocationText`: "<flag> <country>, <city>" without the unknown parts; empty when no country is known.
pub fn location_text(info: &ExitInfo) -> String {
    let mut text = if info.country.is_empty() {
        info.country_code.clone()
    } else {
        info.country.clone()
    };
    if text.is_empty() {
        return text;
    }
    if !info.city.is_empty() {
        text += ", ";
        text += &info.city;
    }
    if !info.country_code.is_empty() {
        text = format!(
            "{} {text}",
            throne_model::country::code_to_flag(&info.country_code)
        );
    }
    text
}

/// `VpnExitEndpoint` != nullptr: the profile, or a chain's last hop, is an OpenVPN or OpenConnect endpoint,
/// which answers the probe itself ("Only route advertised network" rejects it).
pub fn exits_through_vpn_endpoint(
    db: &throne_db::Database,
    profile: &throne_model::Profile,
) -> bool {
    let is_endpoint = |t: &str| matches!(t, "openvpn" | "openconnect");
    if profile.profile_type != "chain" {
        return is_endpoint(&profile.profile_type);
    }
    let last = profile
        .outbound
        .json()
        .get("list")
        .and_then(Value::as_array)
        .and_then(|l| l.last())
        .and_then(Value::as_i64);
    last.and_then(|id| db.profile(id).ok().flatten())
        .is_some_and(|hop| is_endpoint(&hop.profile_type))
}

/// `StartCoordinator::lookupExitCountry` after a start: the exit location under the running profile, unless the
/// lookup is off or the exit is a VPN endpoint ("Only route advertised network" rejects the probe).
pub fn spawn_exit_lookup(
    db_path: &std::path::Path,
    profile_id: i64,
    serial: u64,
    ui: crate::ui::Weak<crate::MainWindow>,
) {
    let db_path = db_path.to_path_buf();
    std::thread::spawn(move || {
        let Ok(db) = throne_db::Database::open(&db_path) else {
            return;
        };
        if db.setting("exit_country_lookup").ok().flatten().as_deref() == Some("false") {
            return;
        }
        let Some(profile) = db.profile(profile_id).ok().flatten() else {
            return;
        };
        if exits_through_vpn_endpoint(&db, &profile) {
            return;
        }
        let settings = crate::assemble::settings(&db);
        let provider = db
            .setting("exit_lookup_provider")
            .ok()
            .flatten()
            .unwrap_or_default();
        drop(db);
        match lookup(provider.trim(), &settings) {
            Ok(info) => {
                let text = location_text(&info);
                let _ = ui.upgrade_in_event_loop(move |ui| {
                    ui.invoke_action(format!("running_detail:{serial}:{text}").into());
                });
            }
            Err((_, error)) => tracing::debug!("[ExitLookup] no exit country: {error}"),
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers() {
        let (info, reason) = judge(
            Format::IpApi,
            Ok(br#"{"status":"success","query":"192.0.2.1","countryCode":"de","country":"Germany","city":"Berlin"}"#.to_vec()),
        );
        assert_eq!(reason, None);
        assert_eq!(
            (
                info.ip.as_str(),
                info.country_code.as_str(),
                info.city.as_str()
            ),
            ("192.0.2.1", "DE", "Berlin")
        );
        assert_eq!(location_text(&info), "\u{1F1E9}\u{1F1EA} Germany, Berlin");

        let (info, reason) = judge(
            Format::CloudflareTrace,
            Ok(b"fl=1\nip=198.51.100.7\nloc=XX\n".to_vec()),
        );
        assert_eq!(reason.as_deref(), Some("no country in the answer"));
        assert_eq!(info.ip, "198.51.100.7");

        // IpInfo names no country: the code's name stands in.
        let (info, _) = judge(
            Format::IpInfo,
            Ok(br#"{"ip":"x","country":"FR","city":"-"}"#.to_vec()),
        );
        assert_eq!((info.country.as_str(), info.city.as_str()), ("France", ""));
        assert_eq!(location_text(&info), "\u{1F1EB}\u{1F1F7} France");

        let (_, reason) = judge(
            Format::IpApi,
            Ok(br#"{"status":"fail","message":"private range"}"#.to_vec()),
        );
        assert_eq!(reason.as_deref(), Some("private range"));
        let (_, reason) = judge(Format::IpWho, Ok(br#"{"success":false}"#.to_vec()));
        assert_eq!(reason.as_deref(), Some("the service reported a failure"));
        let (_, reason) = judge(
            Format::Ip2Location,
            Ok(br#"{"error":{"error_message":"quota"}}"#.to_vec()),
        );
        assert_eq!(reason.as_deref(), Some("quota"));
        let (_, reason) = judge(Format::FreeIpApi, Ok(b"<html>".to_vec()));
        assert_eq!(reason.as_deref(), Some("unparsable answer"));
        let (_, reason) = judge(Format::IpApiCo, Err("timed out".into()));
        assert_eq!(reason.as_deref(), Some("timed out"));
        assert_eq!(country_code("T1"), "");
    }

    #[test]
    fn routes() {
        let mut s = Settings::default();
        let idle = RequestState::default();
        let running = RequestState {
            running: true,
            ..idle
        };
        assert!(matches!(
            throne_sub::request_route(&s, false, idle),
            Ok(None)
        ));
        assert_eq!(
            throne_sub::request_route(&s, true, idle).unwrap_err(),
            "Request with proxy but no profile started."
        );
        s.inbound_address = "0.0.0.0".into();
        s.inbound_socks_port = 2080;
        let p = throne_sub::request_route(&s, true, running)
            .unwrap()
            .unwrap();
        assert_eq!((p.host.as_str(), p.port, p.auth), ("127.0.0.1", 2080, None));
        s.inbound_address = "::1".into();
        assert_eq!(
            throne_sub::request_route(&s, true, running)
                .unwrap()
                .unwrap()
                .host,
            "::1"
        );
        s.disable_mixed_inbound = true;
        assert!(throne_sub::request_route(&s, true, running).is_err());
        let tun = RequestState {
            tun: true,
            ..running
        };
        assert!(matches!(throne_sub::request_route(&s, true, tun), Ok(None)));
        s.disable_mixed_inbound = false;
        // System proxy mode sends every request through the profile, as `net_use_proxy` does.
        let sp = RequestState {
            system_proxy: true,
            ..idle
        };
        assert!(throne_sub::request_route(&s, false, sp).is_err());
        // An armed kill switch sends every request through the profile, and refuses it while none runs.
        let guarded = RequestState {
            guarded: true,
            ..idle
        };
        assert_eq!(
            throne_sub::request_route(&s, false, guarded).unwrap_err(),
            "The kill switch blocks this request while no profile is running."
        );
        let guarded = RequestState {
            running: true,
            ..guarded
        };
        assert!(matches!(
            throne_sub::request_route(&s, false, guarded),
            Ok(Some(_))
        ));
        s.disable_mixed_inbound = true;
        assert!(throne_sub::request_route(&s, false, guarded).is_err());
        let tun = RequestState {
            tun: true,
            ..guarded
        };
        assert!(matches!(
            throne_sub::request_route(&s, false, tun),
            Ok(None)
        ));
    }
}
