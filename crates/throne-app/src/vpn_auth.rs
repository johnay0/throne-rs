//! OpenVPN/OpenConnect sign-in while a profile runs (`src/engine/vpn/VpnAuthController.cpp`): polls the running
//! config's endpoints every 2 s, answers OTP-bound challenges with a fresh code, hands the rest to the window or
//! headless policy, restarts for a rejected OTP login, keeps the status line of the data view and the running
//! label, and holds the in-memory credentials entered after a rejected login (`VpnCredentialOverride`).
//! Also the OTP code a config build mints (`ResolveOtpCode`) and the endpoint names (`VpnEndpoints.cpp`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use throne_engine::{ConnectionState, Engine, Notice, StartOutcome};
use throne_model::vpn_auth::{self as model, Answer, Challenge, EndpointState, Field};
use throne_proto as pb;
use tokio::sync::mpsc;

use crate::i18n::tr;

pub mod gui;

pub const POLL_INTERVAL: Duration = Duration::from_millis(2000);
pub const MAX_OTP_REJECTS: i32 = 3;
pub const MAX_AUTO_RESTARTS: i32 = 3;
pub const AUTO_RESTART_COOLDOWN_SECS: i64 = 20;
pub const STABLE_CONNECTED_SECS: i64 = 60;
pub const MAX_CREDENTIAL_PROMPTS: i32 = 3;
/// `kHeadlessPolicyChallengeCapSec`: a prompt nothing here can answer is cancelled at its deadline, or after this.
pub const HEADLESS_CHALLENGE_CAP_SECS: i64 = 300;

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

fn log(line: String) {
    crate::logbuf::push(&line);
}

// ---- OTP codes for config builds -----------------------------------------------------------------

/// `ResolveOtpCode`: the current code of an OTP entry, empty when it is gone or invalid. HOTP has no time window, so
/// every call advances and saves its counter; calls are serialised so each takes its own step.
pub fn resolve_otp_code(db_path: &Path, otp_profile_id: i64) -> String {
    static LOCK: Mutex<()> = Mutex::new(());
    if otp_profile_id < 0 {
        return String::new();
    }
    let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let Ok(db) = throne_db::Database::open(db_path) else {
        return String::new();
    };
    let Some(mut otp) = db.otp_profile(otp_profile_id).ok().flatten() else {
        return String::new();
    };
    if throne_model::otp::validate(&otp.entry).is_some() {
        return String::new();
    }
    if otp.entry.kind == throne_model::otp::Type::Hotp {
        otp.entry.counter += 1;
        if let Err(e) = throne_db::health::notify("save_otp_profile", db.save_otp_profile(&otp)) {
            tracing::warn!("saving the HOTP counter: {e}");
        }
    }
    throne_model::otp::generate_code(&otp.entry, now())
}

/// The build environment of a start or a test: OTP codes from the database at `db_path`.
pub fn otp_env(db_path: &Path) -> model::BuildEnv {
    let db_path = db_path.to_path_buf();
    model::BuildEnv {
        otp: Some(Arc::new(move |id| resolve_otp_code(&db_path, id))),
        test: false,
    }
}

/// Runs a build that may mint OTP codes (a start, a test).
pub fn with_otp<R>(db_path: &Path, f: impl FnOnce() -> R) -> R {
    model::with_build_env(otp_env(db_path), f)
}

// ---- Endpoint names ------------------------------------------------------------------------------

fn endpoint_profiles() -> &'static Mutex<BTreeMap<String, i64>> {
    static MAP: OnceLock<Mutex<BTreeMap<String, i64>>> = OnceLock::new();
    MAP.get_or_init(Mutex::default)
}

/// `SetVpnEndpointProfiles`: tag → profile id of the running config.
pub fn set_endpoint_profiles(map: BTreeMap<String, i64>) {
    *endpoint_profiles().lock().expect("endpoint profiles") = map;
}

/// The running config's tag → profile id map (`RunningRouteRules::vpnEndpointProfiles`).
pub fn endpoint_profiles_snapshot() -> BTreeMap<String, i64> {
    endpoint_profiles()
        .lock()
        .expect("endpoint profiles")
        .clone()
}

/// `VpnEndpointProfileID`: -1 for a tag of no known profile.
pub fn endpoint_profile_id(tag: &str) -> i64 {
    endpoint_profiles()
        .lock()
        .expect("endpoint profiles")
        .get(tag)
        .copied()
        .unwrap_or(-1)
}

/// `VpnEndpointDisplayName`: the profile's display name, else the tag.
pub fn endpoint_display_name(db_path: &Path, tag: &str) -> String {
    let id = endpoint_profile_id(tag);
    if id < 0 {
        return tag.to_owned();
    }
    throne_db::Database::open(db_path)
        .ok()
        .and_then(|db| db.profile(id).ok().flatten())
        .map_or_else(
            || tag.to_owned(),
            |p| throne_model::subscription::display_name(&p.outbound),
        )
}

/// `VpnStateText`.
pub fn state_text(state: &str) -> String {
    match state {
        "connected" => tr("Connected"),
        "connecting" => tr("Connecting…"),
        "auth-pending" => tr("Waiting for sign-in"),
        "error" => tr("Error"),
        "" => tr("Unknown"),
        other => other.to_owned(),
    }
}

/// `VpnExitStateText`.
pub fn exit_state_text(state: &str, error: &str) -> String {
    match state {
        "connected" => tr("Connect OK"),
        "connecting" => tr("Connecting"),
        "auth-pending" => tr("Waiting for authentication"),
        "error" if error.is_empty() => tr("Tunnel error"),
        "error" => format!("{}: {error}", tr("Tunnel error")),
        other => other.to_owned(),
    }
}

/// `LiveVpnStateText`: the running profile's VPN exit state, empty without one (or with `connected_only`, until it
/// is connected: `LiveVpnConnectOkText`).
pub async fn live_state_text(engine: &Engine, db_path: &Path, connected_only: bool) -> String {
    let Some(id) = engine.running_profile().await else {
        return String::new();
    };
    let exits = throne_db::Database::open(db_path)
        .ok()
        .and_then(|db| {
            let p = db.profile(id).ok().flatten()?;
            Some(crate::net::exits_through_vpn_endpoint(&db, &p))
        })
        .unwrap_or(false);
    if !exits {
        return String::new();
    }
    let Some(client) = engine.client(Duration::ZERO).await else {
        return String::new();
    };
    let req = pb::VpnStatusRequest {
        endpoint_tags: vec!["proxy".into()],
        timeout_ms: Some(0),
    };
    let Ok(resp) = client.query_vpn_status(&req).await else {
        return String::new();
    };
    let Some(r) = resp.results.first() else {
        return String::new();
    };
    if connected_only && !r.connected() {
        return String::new();
    }
    exit_state_text(r.state(), r.error())
}

// ---- The controller ------------------------------------------------------------------------------

/// What the controller asks of the window or the headless policy (`EnginePolicy`'s VPN calls).
#[derive(Debug, Clone)]
pub enum Event {
    /// `endpointStatusChanged` + `exitStateChanged`.
    Status {
        summary: String,
        detail: String,
        problem: bool,
    },
    /// `vpnChallenge`: a prompt nothing answered on its own.
    Challenge(Challenge),
    /// `vpnCredentialsRejected`: ask for credentials for this session; [`Controller::retry_with_credentials`] retries.
    CredentialsRejected {
        running_id: i64,
        profile_id: i64,
        challenge: Challenge,
    },
    /// `offerVpnSignInRestart`: [`Controller::restart_answered`] gets the answer.
    OfferRestart {
        run: u64,
        running_id: i64,
        profile_id: i64,
        name: String,
        error: String,
    },
    /// `vpnChallengesCleared`: the run ended; its prompts and question go.
    Cleared,
}

#[derive(Default)]
struct State {
    running: Option<i64>,
    polling: bool,
    run_serial: u64,
    // Per run (`resetTracking`).
    challenge_seen: HashSet<String>,
    exit_state: String,
    trouble_summary: String,
    trouble_detail: String,
    /// Endpoint display names, looked up once a run.
    names: HashMap<String, String>,
    last_state: HashMap<String, String>,
    otp_last_code: HashMap<String, String>,
    otp_rejects: HashMap<String, i32>,
    otp_reject_at: HashMap<String, i64>,
    answering: HashSet<String>,
    pending: Vec<Challenge>,
    cancel_timers: HashSet<String>,
    auth_failed: bool,
    restart_offered: bool,
    // Across runs.
    auto_restarts: HashMap<i64, i32>,
    auto_restart_at: i64,
    auth_prompted: HashMap<i64, i32>,
    auth_restart_id: i64,
}

impl State {
    /// `resetTracking`: per run only; the auto-restart budget must survive the restart it counts.
    fn reset_tracking(&mut self) {
        self.challenge_seen.clear();
        self.exit_state.clear();
        self.last_state.clear();
        self.trouble_summary.clear();
        self.trouble_detail.clear();
        self.names.clear();
        self.otp_last_code.clear();
        self.otp_rejects.clear();
        self.otp_reject_at.clear();
        self.answering.clear();
        self.pending.clear();
        self.cancel_timers.clear();
        self.auth_failed = false;
        self.restart_offered = false;
        self.run_serial += 1;
    }
}

fn key(tag: &str, id: &str) -> String {
    format!("{tag}\u{1f}{id}")
}

/// `VpnAuthController`: one per engine.
pub struct Controller {
    engine: Engine,
    db_path: PathBuf,
    state: Mutex<State>,
    events: mpsc::UnboundedSender<Event>,
    /// `vpnPromptOpen`: the window shows a sign-in prompt.
    prompt_open: AtomicBool,
    poll_busy: AtomicBool,
    /// The headless policy reads the events.
    headless: AtomicBool,
}

static CONTROLLER: OnceLock<Arc<Controller>> = OnceLock::new();

/// The process's controller, once [`install`] ran.
pub fn get() -> Option<Arc<Controller>> {
    CONTROLLER.get().cloned()
}

/// Creates the controller of `engine` and follows its runs; the policy reads the events. Must run inside the
/// engine's runtime.
pub fn install(
    engine: &Engine,
    db_path: PathBuf,
) -> (Arc<Controller>, mpsc::UnboundedReceiver<Event>) {
    let (tx, rx) = mpsc::unbounded_channel();
    let c = Arc::new(Controller {
        engine: engine.clone(),
        db_path,
        state: Mutex::new(State {
            auth_restart_id: -1,
            ..State::default()
        }),
        events: tx,
        prompt_open: AtomicBool::new(false),
        poll_busy: AtomicBool::new(false),
        headless: AtomicBool::new(false),
    });
    let _ = CONTROLLER.set(c.clone());
    let mut notices = engine.subscribe();
    let follow = c.clone();
    tokio::spawn(async move {
        // A profile that started before the subscription (a resume) is followed too.
        if let Some(id) = follow.engine.running_profile().await
            && follow.st().running.is_none()
        {
            follow.note_run_started(id);
        }
        loop {
            match notices.recv().await {
                Ok(Notice::Running(Some(id))) => follow.note_run_started(id),
                Ok(Notice::Running(None)) | Ok(Notice::State(ConnectionState::Idle)) => {
                    follow.stop_poll();
                }
                Ok(_) => {}
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(_) => break,
            }
        }
    });
    (c, rx)
}

impl Controller {
    fn st(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().expect("vpn auth state")
    }

    fn emit(&self, e: Event) {
        let _ = self.events.send(e);
    }

    fn name(&self, tag: &str) -> String {
        if let Some(n) = self.st().names.get(tag) {
            return n.clone();
        }
        let n = endpoint_display_name(&self.db_path, tag);
        self.st().names.insert(tag.to_owned(), n.clone());
        n
    }

    /// `noteRunStarted`: polling starts over for the new run.
    pub fn note_run_started(self: &Arc<Self>, profile_id: i64) {
        let serial = {
            let mut s = self.st();
            s.running = Some(profile_id);
            // The restart's own start consumed the marker.
            if s.auth_restart_id == profile_id {
                s.auth_restart_id = -1;
            }
            s.reset_tracking();
            s.polling = true;
            s.run_serial
        };
        self.emit(Event::Status {
            summary: String::new(),
            detail: String::new(),
            problem: false,
        });
        let c = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(POLL_INTERVAL).await;
                {
                    let s = c.st();
                    if !s.polling || s.run_serial != serial {
                        return;
                    }
                }
                c.poll(serial).await;
            }
        });
    }

    /// `noteRunStopped` of a manual stop: only the sign-in restart's own switch keeps the session credentials.
    pub fn note_stopping(&self, profile_id: i64, switching: bool) {
        let clear = {
            let mut s = self.st();
            let restarting_for_auth = switching && profile_id == s.auth_restart_id;
            s.auth_restart_id = -1;
            !restarting_for_auth
        };
        if clear {
            self.clear_credential_overrides();
        }
        if !switching {
            self.stop_poll();
        }
    }

    /// `stopPoll`.
    pub fn stop_poll(&self) {
        let was = {
            let mut s = self.st();
            let was = s.polling || s.running.is_some();
            s.polling = false;
            s.running = None;
            s.reset_tracking();
            was
        };
        if !was {
            return;
        }
        set_endpoint_profiles(BTreeMap::new());
        self.emit(Event::Status {
            summary: String::new(),
            detail: String::new(),
            problem: false,
        });
        self.emit(Event::Cleared);
    }

    pub fn set_prompt_open(&self, open: bool) {
        self.prompt_open.store(open, Ordering::SeqCst);
    }

    /// `exitStateText`: the exit endpoint's state while it reports one.
    pub fn exit_state_text(&self) -> String {
        self.st().exit_state.clone()
    }

    /// `pendingChallenges`.
    pub fn pending_challenges(&self) -> Vec<Challenge> {
        self.st().pending.clone()
    }

    /// `authFailed`: an endpoint reported an authentication failure on the last poll.
    pub fn auth_failed(&self) -> bool {
        self.st().auth_failed
    }

    /// `answer`: the core's error, empty when it accepted.
    pub async fn answer(&self, tag: &str, id: &str, reply: &Answer) -> String {
        self.submit(tag, id, reply)
            .await
            .unwrap_or_else(|e| format!("rpc: {e}"))
    }

    /// `SubmitVPNChallenge`: the core's error (empty when accepted), or why the core could not be asked.
    async fn submit(&self, tag: &str, id: &str, reply: &Answer) -> Result<String, String> {
        let Some(client) = self.engine.client(Duration::from_secs(2)).await else {
            return Err(tr("the core is not running"));
        };
        let req = pb::SubmitVpnChallengeRequest {
            endpoint_tag: Some(tag.to_owned()),
            challenge_id: Some(id.to_owned()),
            username: Some(reply.username.clone()),
            password: Some(reply.password.clone()),
            secret: Some(reply.secret.clone()),
            form_values: reply.form_values.clone().into_iter().collect(),
        };
        client
            .submit_vpn_challenge(&req)
            .await
            .map(|r| r.error().to_owned())
            .map_err(|e| e.to_string())
    }

    /// `cancel`.
    pub async fn cancel(&self, tag: &str, id: &str) {
        let Some(client) = self.engine.client(Duration::from_secs(2)).await else {
            return;
        };
        let req = pb::SubmitVpnChallengeRequest {
            endpoint_tag: Some(tag.to_owned()),
            challenge_id: Some(id.to_owned()),
            ..Default::default()
        };
        let _ = client.cancel_vpn_challenge(&req).await;
    }

    /// `cancelAtDeadline`: cancels at the earlier of the challenge's own deadline and now + `cap_secs`, unless it is
    /// no longer pending or the run ended.
    pub fn cancel_at_deadline(self: &Arc<Self>, challenge: &Challenge, cap_secs: i64) {
        if challenge.id.is_empty() {
            return;
        }
        let k = key(&challenge.endpoint_tag, &challenge.id);
        let run = {
            let mut s = self.st();
            if !s.cancel_timers.insert(k.clone()) {
                return;
            }
            s.run_serial
        };
        let mut delay = cap_secs.max(0);
        if challenge.deadline > 0 {
            delay = (challenge.deadline - now()).clamp(0, delay);
        }
        let (tag, id) = (challenge.endpoint_tag.clone(), challenge.id.clone());
        let c = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(delay as u64)).await;
            let pending = {
                let mut s = c.st();
                if s.run_serial != run {
                    return;
                }
                s.cancel_timers.remove(&k);
                s.pending
                    .iter()
                    .any(|p| p.endpoint_tag == tag && p.id == id)
            };
            if !pending {
                return;
            }
            log(format!(
                "[VPN] {}: sign-in prompt cancelled at its deadline",
                c.name(&tag)
            ));
            c.cancel(&tag, &id).await;
        });
    }

    async fn poll(self: &Arc<Self>, serial: u64) {
        if self.engine.running_profile().await.is_none() {
            return;
        }
        if self.poll_busy.swap(true, Ordering::SeqCst) {
            return;
        }
        let resp = match self.engine.client(Duration::ZERO).await {
            Some(client) => client
                .query_vpn_status(&pb::VpnStatusRequest {
                    endpoint_tags: Vec::new(),
                    timeout_ms: Some(0),
                })
                .await
                .ok(),
            None => None,
        };
        self.poll_busy.store(false, Ordering::SeqCst);
        let (states, pending, failures) = resp.map(read_status).unwrap_or_default();
        {
            let s = self.st();
            if !s.polling || s.run_serial != serial {
                return;
            }
        }
        self.update_endpoint_states(&states);
        self.st().pending.clear();
        for challenge in pending {
            if !self.auto_answer(&challenge) {
                self.show_challenge(challenge);
            }
        }
        for (tag, error) in failures {
            self.show_auth_failure(&tag, &error);
        }
    }

    /// `updateEndpointStates`.
    fn update_endpoint_states(&self, states: &[EndpointState]) {
        let names: HashMap<String, String> = states
            .iter()
            .map(|s| (s.tag.clone(), self.name(&s.tag)))
            .collect();
        let name = |tag: &str| names.get(tag).cloned().unwrap_or_else(|| tag.to_owned());
        let (endpoint, problem_text) = (tr("VPN endpoint"), tr("VPN endpoint problem"));
        let summary = model::summarize(
            states,
            &model::SummaryTexts {
                name: &name,
                state: &state_text,
                exit_state: &exit_state_text,
                endpoint: &endpoint,
                endpoint_problem: &problem_text,
            },
        );
        let mut lines = Vec::new();
        let changed = {
            let mut s = self.st();
            s.auth_failed = states.iter().any(|st| st.auth_failed);
            let t = now();
            let mut seen = HashMap::new();
            for st in states {
                // A renegotiation keeps the old keys up while its answer is judged, so a rejected one still polls as
                // connected; only a link that outlived its last attempt refills the budgets.
                if st.connected {
                    if t - s.otp_reject_at.get(&st.tag).copied().unwrap_or(0)
                        >= STABLE_CONNECTED_SECS
                    {
                        s.otp_rejects.remove(&st.tag);
                    }
                    if t - s.auto_restart_at >= STABLE_CONNECTED_SECS {
                        s.auto_restarts.remove(&endpoint_profile_id(&st.tag));
                    }
                }
                let previous = s.last_state.get(&st.tag).cloned().unwrap_or_default();
                if previous != st.state && !previous.is_empty() {
                    lines.push(format!(
                        "[VPN] {}: {}",
                        name(&st.tag),
                        exit_state_text(&st.state, &st.error)
                    ));
                }
                seen.insert(st.tag.clone(), st.state.clone());
            }
            s.last_state = seen;
            let changed = summary.summary != s.trouble_summary
                || summary.detail != s.trouble_detail
                || summary.exit_state != s.exit_state;
            if changed {
                s.trouble_summary = summary.summary.clone();
                s.trouble_detail = summary.detail.clone();
                s.exit_state = summary.exit_state.clone();
            }
            changed
        };
        for l in lines {
            log(l);
        }
        if changed {
            self.emit(Event::Status {
                summary: summary.summary,
                detail: summary.detail,
                problem: summary.problem,
            });
        }
    }

    /// `autoAnswer`: true when the challenge is answered (or held) here.
    fn auto_answer(self: &Arc<Self>, challenge: &Challenge) -> bool {
        let tag = &challenge.endpoint_tag;
        if challenge.id.is_empty() {
            return false;
        }
        {
            let s = self.st();
            if s.running.is_none() {
                return false;
            }
            if s.answering.contains(tag) {
                return true;
            }
        }
        let profile_id = endpoint_profile_id(tag);
        if profile_id < 0 {
            return false;
        }
        let Ok(db) = throne_db::Database::open(&self.db_path) else {
            return false;
        };
        let Some(profile) = db.profile(profile_id).ok().flatten() else {
            return false;
        };
        let bean = profile.outbound.json();
        let ovpn = (profile.kind() == "openvpn")
            .then(|| throne_model::vpn::OpenVpn::from_json(bean, false))
            .flatten();
        let ocon = (profile.kind() == "openconnect")
            .then(|| throne_model::vpn::OpenConnect::from_json(bean, false))
            .flatten();
        let (otp_id, stored_user, stored_pass) = match (&ovpn, &ocon) {
            (Some(p), _) => (p.otp_profile_id, p.username.clone(), p.password.clone()),
            (_, Some(p)) => (p.otp_profile_id, p.username.clone(), p.password.clone()),
            _ => (-1, String::new(), String::new()),
        };
        if otp_id < 0 {
            return false;
        }
        let Some(otp) = db.otp_profile(otp_id).ok().flatten() else {
            return false;
        };
        drop(db);
        if throne_model::otp::validate(&otp.entry).is_some() {
            return false;
        }
        if !challenge.error.is_empty() {
            let s = self.st();
            if s.otp_rejects.get(tag).copied().unwrap_or(0) >= MAX_OTP_REJECTS {
                return false;
            }
            // The same digits were just refused; hold until the TOTP window rolls instead of replaying.
            if otp.entry.kind == throne_model::otp::Type::Totp
                && s.otp_last_code.get(tag).map(String::as_str)
                    == Some(throne_model::otp::generate_code(&otp.entry, now()).as_str())
            {
                return true;
            }
        }
        let creds = model::resolve_credentials(profile_id, &stored_user, &stored_pass);
        let credentials_kind = ovpn.is_some() && challenge.kind == "credentials";
        // Settle the shape before minting: resolving a HOTP code spends a counter step.
        if ovpn.is_some() {
            if challenge.kind != "secret" && !credentials_kind {
                return false;
            }
            if credentials_kind && creds.username.is_empty() && creds.password.is_empty() {
                return false;
            }
        } else if challenge.kind != "form" {
            return false;
        }
        let code = resolve_otp_code(&self.db_path, otp_id);
        if code.is_empty() {
            return false;
        }
        let mut reply = Answer::default();
        if ovpn.is_some() {
            // A static challenge packs the secret as SCRV1; a query_credentials login stages user and password raw.
            reply.secret = code.clone();
            if credentials_kind {
                reply.username = model::substitute_otp(&creds.username, &code);
                reply.password = model::substitute_otp(&creds.password, &code);
            }
        } else {
            let entries = ocon
                .as_ref()
                .map(throne_model::vpn::OpenConnect::auth_form_entries)
                .unwrap_or_default();
            match model::build_form_answer(
                challenge,
                &entries,
                &creds.username,
                &creds.password,
                &code,
            ) {
                Some(values) => reply.form_values = values,
                None => return false,
            }
        }
        {
            let mut s = self.st();
            if !challenge.error.is_empty() {
                *s.otp_rejects.entry(tag.clone()).or_default() += 1;
                s.otp_reject_at.insert(tag.clone(), now());
            }
            s.otp_last_code.insert(tag.clone(), code);
            s.answering.insert(tag.clone());
        }
        let (c, tag, id) = (self.clone(), tag.clone(), challenge.id.clone());
        tokio::spawn(async move {
            let name = c.name(&tag);
            let line = match c.submit(&tag, &id, &reply).await {
                Err(_) => format!("[VPN] {name}: the core did not answer the sign-in prompt."),
                Ok(error) if error.is_empty() => {
                    format!("[VPN] {name}: signed in again with a new one-time code.")
                }
                Ok(error) => format!("[VPN] {name}: could not answer the sign-in prompt: {error}"),
            };
            c.st().answering.remove(&tag);
            log(line);
        });
        true
    }

    /// `showChallenge`.
    fn show_challenge(&self, challenge: Challenge) {
        if challenge.id.is_empty() {
            return;
        }
        {
            let mut s = self.st();
            s.pending.push(challenge.clone());
            if self.prompt_open.load(Ordering::SeqCst) {
                return;
            }
            if !s
                .challenge_seen
                .insert(key(&challenge.endpoint_tag, &challenge.id))
            {
                return;
            }
        }
        self.emit(Event::Challenge(challenge));
    }

    /// `showAuthFailure`.
    fn show_auth_failure(self: &Arc<Self>, tag: &str, error: &str) {
        let running = self.st().running;
        let Some(running_id) = running else { return };
        if self.prompt_open.load(Ordering::SeqCst) {
            return;
        }
        let profile_id = endpoint_profile_id(tag);
        if profile_id < 0 {
            return;
        }
        let k = key(tag, "auth-failed");
        if self.st().challenge_seen.contains(&k) {
            return;
        }
        let Some(profile) = throne_db::Database::open(&self.db_path)
            .ok()
            .and_then(|db| db.profile(profile_id).ok().flatten())
        else {
            return;
        };
        let bean = profile.outbound.json();
        let ovpn = (profile.kind() == "openvpn")
            .then(|| throne_model::vpn::OpenVpn::from_json(bean, false))
            .flatten();
        let ocon = (profile.kind() == "openconnect")
            .then(|| throne_model::vpn::OpenConnect::from_json(bean, false))
            .flatten();
        // The core reports a refused password-less login the same way, and neither a restart nor credentials fix it.
        if (ovpn.is_none() && ocon.is_none())
            || ocon
                .as_ref()
                .is_some_and(|o| o.password_authentication_disabled)
        {
            self.st().challenge_seen.insert(k);
            return;
        }
        // Only the exit's failure has already cut the proxy off; a restart for any other endpoint drops working
        // connections.
        let is_exit = tag == "proxy";
        // OpenConnect reads credentials once, at build time, so only a rebuild hands it a new code. OpenVPN asks the
        // poller on every session, so its terminal failure goes to the credentials prompt.
        if let Some(o) = &ocon
            && o.otp_profile_id >= 0
            && self
                .st()
                .auto_restarts
                .get(&profile_id)
                .copied()
                .unwrap_or(0)
                < MAX_AUTO_RESTARTS
        {
            if is_exit {
                self.auto_restart_for_auth(tag, profile_id, running_id);
            } else if !self.st().restart_offered {
                self.offer_restart_for_auth(tag, profile_id, running_id, error);
            }
            return;
        }
        {
            let mut s = self.st();
            s.challenge_seen.insert(k);
            let prompted = s.auth_prompted.entry(profile_id).or_default();
            if *prompted >= MAX_CREDENTIAL_PROMPTS {
                return;
            }
            *prompted += 1;
        }
        let username = match (&ovpn, &ocon) {
            (Some(p), _) => p.username.clone(),
            (_, Some(p)) => p.username.clone(),
            _ => String::new(),
        };
        let message = if is_exit {
            tr(
                "The server refused the credentials saved with this profile. Enter the ones to use for this session; the profile itself is left unchanged.",
            )
        } else {
            tr(
                "The server refused the credentials saved with this profile. Enter the ones to use for this session; the profile itself is left unchanged. Reconnecting restarts the running profile and drops its open connections.",
            )
        };
        let challenge = Challenge {
            endpoint_tag: tag.to_owned(),
            kind: "credentials".into(),
            username,
            error: error.to_owned(),
            message,
            ..Challenge::default()
        };
        log(format!(
            "[VPN] {} rejected the saved credentials.",
            self.name(tag)
        ));
        self.emit(Event::CredentialsRejected {
            running_id,
            profile_id,
            challenge,
        });
    }

    /// `autoRestartForAuth`.
    fn auto_restart_for_auth(self: &Arc<Self>, tag: &str, profile_id: i64, running_id: i64) {
        let t = now();
        {
            let mut s = self.st();
            if t - s.auto_restart_at < AUTO_RESTART_COOLDOWN_SECS {
                return;
            }
            *s.auto_restarts.entry(profile_id).or_default() += 1;
            s.auto_restart_at = t;
            s.restart_offered = true;
        }
        log(format!(
            "[VPN] {} rejected the saved credentials; restarting the profile with a new one-time code.",
            self.name(tag)
        ));
        self.restart_for_auth(running_id, false);
    }

    /// `offerRestartForAuth`.
    fn offer_restart_for_auth(&self, tag: &str, profile_id: i64, running_id: i64, error: &str) {
        let run = {
            let mut s = self.st();
            s.restart_offered = true;
            s.run_serial
        };
        let name = self.name(tag);
        log(format!(
            "[VPN] {name} rejected its sign-in; it stays down until the profile restarts."
        ));
        self.emit(Event::OfferRestart {
            run,
            running_id,
            profile_id,
            name,
            error: error.to_owned(),
        });
    }

    /// The answer to [`Event::OfferRestart`].
    pub fn restart_answered(
        self: &Arc<Self>,
        run: u64,
        running_id: i64,
        profile_id: i64,
        restart: bool,
    ) {
        if !restart {
            return;
        }
        {
            let mut s = self.st();
            if s.run_serial != run || s.running != Some(running_id) {
                return;
            }
            *s.auto_restarts.entry(profile_id).or_default() += 1;
        }
        self.restart_for_auth(running_id, true);
    }

    /// `retryWithCredentials`: the credentials for this session, then a restart.
    pub fn retry_with_credentials(
        self: &Arc<Self>,
        running_id: i64,
        profile_id: i64,
        username: &str,
        password: &str,
    ) {
        if self.st().running != Some(running_id) {
            return;
        }
        model::set_credential_override(
            profile_id,
            model::Credentials {
                username: username.to_owned(),
                password: password.to_owned(),
            },
        );
        self.restart_for_auth(running_id, true);
    }

    /// `restartForAuth`.
    fn restart_for_auth(self: &Arc<Self>, running_id: i64, interactive: bool) {
        self.st().auth_restart_id = running_id;
        let c = self.clone();
        tokio::spawn(async move {
            let outcome = c.engine.start(running_id).await;
            // A refused start never reached its switch stop, so the marker would linger.
            {
                let mut s = c.st();
                if s.auth_restart_id == running_id {
                    s.auth_restart_id = -1;
                }
            }
            if outcome != StartOutcome::Started && interactive {
                log(format!("[VPN] restarting the profile failed: {outcome:?}"));
            }
        });
    }

    /// `clearCredentialOverrides`.
    fn clear_credential_overrides(&self) {
        let mut s = self.st();
        for id in s.auth_prompted.keys() {
            model::clear_credential_override(*id);
        }
        s.auth_prompted.clear();
        s.auto_restarts.clear();
        s.auto_restart_at = 0;
    }
}

/// A poll's endpoint states, the challenges they carry and the authentication failures.
#[allow(clippy::type_complexity)]
fn read_status(
    resp: pb::VpnStatusResponse,
) -> (Vec<EndpointState>, Vec<Challenge>, Vec<(String, String)>) {
    let mut states = Vec::new();
    let mut pending = Vec::new();
    let mut failures = Vec::new();
    for r in resp.results {
        let tag = r.tag().to_owned();
        let state = EndpointState {
            tag: tag.clone(),
            state: r.state().to_owned(),
            error: r.error().to_owned(),
            connected: r.connected(),
            auth_failed: r.auth_failed(),
        };
        if state.auth_failed {
            failures.push((tag.clone(), state.error.clone()));
        }
        states.push(state);
        if let Some(raw) = r.challenge {
            pending.push(challenge_of(&raw, &tag));
        }
    }
    (states, pending, failures)
}

fn challenge_of(raw: &pb::VpnChallenge, tag: &str) -> Challenge {
    let endpoint_tag = if raw.endpoint_tag().is_empty() {
        tag.to_owned()
    } else {
        raw.endpoint_tag().to_owned()
    };
    Challenge {
        endpoint_tag,
        id: raw.id().to_owned(),
        kind: raw.kind().to_owned(),
        username: raw.username().to_owned(),
        message: raw.message().to_owned(),
        banner: raw.banner().to_owned(),
        error: raw.error().to_owned(),
        url: raw.url().to_owned(),
        echo: raw.echo(),
        deadline: raw.deadline(),
        fields: raw
            .fields
            .iter()
            .map(|f| Field {
                submission_key: f.submission_key().to_owned(),
                name: f.name().to_owned(),
                label: if f.label().is_empty() {
                    f.name().to_owned()
                } else {
                    f.label().to_owned()
                },
                kind: f.kind().to_owned(),
                value: f.value().to_owned(),
                options: f
                    .options
                    .iter()
                    .map(|o| (o.value().to_owned(), o.label().to_owned()))
                    .collect(),
            })
            .collect(),
    }
}

/// `degradedReason`'s VPN part, headless only: an endpoint refused its sign-in, or a prompt waits.
pub fn degraded_reason() -> Option<&'static str> {
    let c = get()?;
    if !c.headless.load(Ordering::SeqCst) {
        return None;
    }
    if c.auth_failed() {
        Some("vpn_auth_failed")
    } else if !c.pending_challenges().is_empty() {
        Some("vpn_challenge_pending")
    } else {
        None
    }
}

/// `HeadlessPolicy`'s VPN calls: nothing here can answer a prompt.
pub fn run_headless_policy(c: Arc<Controller>, mut events: mpsc::UnboundedReceiver<Event>) {
    c.headless.store(true, Ordering::SeqCst);
    tokio::spawn(async move {
        while let Some(e) = events.recv().await {
            match e {
                Event::Challenge(ch) => {
                    log(format!(
                        "[VPN] {} asks for a {} sign-in that nothing here can answer; it is cancelled at its deadline (at most {HEADLESS_CHALLENGE_CAP_SECS} s).",
                        c.name(&ch.endpoint_tag),
                        ch.kind
                    ));
                    c.cancel_at_deadline(&ch, HEADLESS_CHALLENGE_CAP_SECS);
                }
                Event::CredentialsRejected {
                    profile_id,
                    challenge,
                    ..
                } => log(format!(
                    "[VPN] {} (profile {profile_id}) rejected the saved credentials; update them in the profile (status: vpn_auth_failed).",
                    c.name(&challenge.endpoint_tag)
                )),
                Event::OfferRestart { name, .. } => log(format!(
                    "[VPN] {name}: restart the profile to sign it in again (status: vpn_auth_failed)."
                )),
                Event::Status { .. } | Event::Cleared => {}
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn texts() {
        assert_eq!(exit_state_text("connected", ""), "Connect OK");
        assert_eq!(exit_state_text("error", ""), "Tunnel error");
        assert_eq!(exit_state_text("error", "boom"), "Tunnel error: boom");
        assert_eq!(exit_state_text("weird", ""), "weird");
        assert_eq!(state_text(""), "Unknown");
        assert_eq!(state_text("auth-pending"), "Waiting for sign-in");
    }

    #[test]
    fn status_read() {
        let resp = pb::VpnStatusResponse {
            results: vec![pb::VpnEndpointStatus {
                tag: Some("proxy".into()),
                state: Some("auth-pending".into()),
                challenge: Some(pb::VpnChallenge {
                    id: Some("c1".into()),
                    kind: Some("form".into()),
                    fields: vec![pb::VpnChallengeField {
                        submission_key: Some("k".into()),
                        name: Some("answer".into()),
                        options: vec![pb::VpnChallengeChoice {
                            value: Some("v".into()),
                            label: Some("V".into()),
                        }],
                        ..Default::default()
                    }],
                    ..Default::default()
                }),
                ..Default::default()
            }],
        };
        let (states, pending, failures) = read_status(resp);
        assert_eq!(states[0].state, "auth-pending");
        assert!(failures.is_empty());
        assert_eq!(
            pending[0].endpoint_tag, "proxy",
            "an empty tag is the endpoint's"
        );
        assert_eq!(
            pending[0].fields[0].label, "answer",
            "an empty label is the name"
        );
        assert_eq!(pending[0].fields[0].options, [("v".into(), "V".into())]);
    }

    #[test]
    fn hotp_codes_step_and_save() {
        let dir = std::env::temp_dir().join(format!("throne-vpn-otp-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("throne.db");
        let db = throne_db::Database::open(&db_path).unwrap();
        let entry = throne_model::otp::Entry {
            name: "h".into(),
            secret: "JBSWY3DPEHPK3PXP".into(),
            kind: throne_model::otp::Type::Hotp,
            counter: 4,
            ..Default::default()
        };
        let id = db.add_otp_profile(entry.clone()).unwrap().id;
        let first = resolve_otp_code(&db_path, id);
        let second = resolve_otp_code(&db_path, id);
        let at = |counter: i64| {
            throne_model::otp::generate_code(
                &throne_model::otp::Entry {
                    counter,
                    ..entry.clone()
                },
                0,
            )
        };
        assert_eq!((first, second), (at(5), at(6)));
        assert_eq!(db.otp_profile(id).unwrap().unwrap().entry.counter, 6);
        assert_eq!(resolve_otp_code(&db_path, id + 100), "");
        assert_eq!(resolve_otp_code(&db_path, -1), "");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
