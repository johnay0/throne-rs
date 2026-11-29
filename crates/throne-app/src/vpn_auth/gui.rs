//! The window's side of the sign-in controller (`MainWindow`'s `EnginePolicy` VPN calls and `DialogVpnAuth`):
//! the prompt, the "VPN sign-in refused" question, the data view's endpoint panel and the running label's exit
//! state, plus `url_test_current`, whose failed probe shows the VPN exit's state instead of "Unavailable".

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel, Weak};
use throne_engine::Engine;
use throne_model::vpn_auth::{Answer, Challenge, Field};
use throne_proto as pb;
use tokio::runtime::Handle;

use super::{Controller, Event};
use crate::i18n::tr;
use crate::{MainWindow, VpnAuthField, VpnAuthView};

/// What a prompt row answers.
enum Role {
    Username,
    Password,
    Secret,
    /// A form field: its submission key and, for a select, the option values.
    Form(String, Vec<String>),
}

/// `DialogVpnAuth::CloseAction`: what closing the prompt tells the core.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Close {
    Cancel,
    Acknowledge,
    Nothing,
}

enum Mode {
    Challenge,
    /// `localOnly`: no challenge exists core-side; Reconnect restarts with these credentials.
    Credentials {
        running_id: i64,
        profile_id: i64,
    },
    Question {
        run: u64,
        running_id: i64,
        profile_id: i64,
    },
}

struct Prompt {
    challenge: Challenge,
    mode: Mode,
    roles: Vec<Role>,
    close: Close,
    submitting: bool,
    serial: u64,
}

pub struct Gui {
    ui: Weak<MainWindow>,
    rt: Handle,
    engine: Engine,
    db_path: PathBuf,
    ctl: Arc<Controller>,
    queue: Arc<Mutex<VecDeque<Event>>>,
    prompt: RefCell<Option<Prompt>>,
    fields: Rc<VecModel<VpnAuthField>>,
    deadline_timer: slint::Timer,
    serial: Cell<u64>,
    /// `setVpnEndpointStatus`: summary, detail, problem.
    trouble: RefCell<Option<(String, String, bool)>>,
    /// `last_test_time`: the running label keeps a test's text for 2 s.
    last_test: Cell<Option<Instant>>,
    /// The editor's OTP row: the entry id of each item.
    editor_otp: RefCell<Vec<i64>>,
    /// Prompts that arrived while another one showed.
    deferred: RefCell<VecDeque<Event>>,
}

impl Gui {
    /// The window's side of `ctl` ([`super::install`]), its events delivered as `vpn_auth_event`.
    pub fn new(
        ui: &MainWindow,
        rt: Handle,
        engine: &Engine,
        db_path: PathBuf,
        (ctl, mut rx): (Arc<Controller>, tokio::sync::mpsc::UnboundedReceiver<Event>),
    ) -> Rc<Self> {
        let queue: Arc<Mutex<VecDeque<Event>>> = Arc::default();
        {
            let queue = queue.clone();
            let weak = ui.as_weak();
            rt.spawn(async move {
                while let Some(e) = rx.recv().await {
                    queue.lock().expect("vpn events").push_back(e);
                    let _ =
                        weak.upgrade_in_event_loop(|ui| ui.invoke_action("vpn_auth_event".into()));
                }
            });
        }
        let fields = Rc::new(VecModel::default());
        ui.set_vpn_auth_fields(ModelRc::from(fields.clone()));
        Rc::new(Self {
            ui: ui.as_weak(),
            rt,
            engine: engine.clone(),
            db_path,
            ctl,
            queue,
            prompt: RefCell::new(None),
            fields,
            deadline_timer: slint::Timer::default(),
            serial: Cell::new(0),
            trouble: RefCell::new(None),
            last_test: Cell::new(None),
            editor_otp: RefCell::default(),
            deferred: RefCell::default(),
        })
    }

    /// The running label's detail: the VPN exit's state while it reports one (`runningContextOf`).
    pub fn exit_state(&self) -> String {
        self.ctl.exit_state_text()
    }

    /// The data view's VPN endpoint panel.
    pub fn trouble(&self) -> Option<(String, String, bool)> {
        self.trouble.borrow().clone()
    }

    /// Whether a current-profile test's text still holds the running label.
    pub fn label_held(&self) -> bool {
        self.last_test
            .get()
            .is_some_and(|t| t.elapsed() <= Duration::from_secs(2))
    }

    /// The `vpn_auth_*` actions and `url_test_current`; false for another action.
    pub fn action(self: &Rc<Self>, name: &str) -> bool {
        match name {
            "vpn_auth_event" => self.drain(),
            "vpn_auth_submit" => self.submit(),
            "vpn_auth_cancel" => self.close(Some(Close::Cancel)),
            "vpn_auth_dismiss" => self.dismiss(),
            "vpn_auth_open_url" => self.open_url(),
            "vpn_auth_tick" => self.tick(),
            "url_test_current" => self.url_test_current(),
            a if a.starts_with("vpn_auth_answered:") => {
                let (serial, error) = a["vpn_auth_answered:".len()..]
                    .split_once(':')
                    .unwrap_or_default();
                self.answered(serial.parse().unwrap_or(0), error);
            }
            a if a.starts_with("url_test_result:") => {
                if let Some(ui) = self.ui.upgrade() {
                    self.last_test.set(Some(Instant::now()));
                    ui.set_running_label(a["url_test_result:".len()..].into());
                }
            }
            a if a.starts_with("vpn_auth_demo_") => self.demo(&a["vpn_auth_demo_".len()..]),
            _ => return false,
        }
        true
    }

    fn drain(self: &Rc<Self>) {
        loop {
            let next = self.queue.lock().expect("vpn events").pop_front();
            let Some(e) = next else { break };
            self.handle(e);
        }
    }

    fn handle(self: &Rc<Self>, e: Event) {
        match e {
            Event::Status {
                summary,
                detail,
                problem,
            } => {
                *self.trouble.borrow_mut() =
                    (!summary.is_empty()).then_some((summary, detail, problem));
                // Posted: this runs inside the `action` callback, which does not re-enter.
                let _ = self
                    .ui
                    .upgrade_in_event_loop(|ui| ui.invoke_action("refresh_labels".into()));
            }
            // One prompt at a time; the next shows once it closes.
            e @ (Event::Challenge(_) | Event::CredentialsRejected { .. })
                if self.prompt.borrow().is_some() =>
            {
                self.deferred.borrow_mut().push_back(e);
            }
            Event::Challenge(c) => self.open(c, Mode::Challenge),
            Event::CredentialsRejected {
                running_id,
                profile_id,
                challenge,
            } => self.open(
                challenge,
                Mode::Credentials {
                    running_id,
                    profile_id,
                },
            ),
            Event::OfferRestart {
                run,
                running_id,
                profile_id,
                name,
                error,
            } => {
                if self.prompt.borrow().is_some() {
                    return;
                }
                let challenge = Challenge {
                    message: tr("%1 refused its sign-in, so traffic routed through it fails. Restarting the profile signs it in again with a new one-time code, but drops every open connection.\n\nError: %2")
                        .replacen("%1", &name, 1)
                        .replacen("%2", &error, 1),
                    ..Challenge::default()
                };
                self.open(
                    challenge,
                    Mode::Question {
                        run,
                        running_id,
                        profile_id,
                    },
                );
            }
            // `vpnChallengesCleared`: the prompt and the question belong to the run that ended.
            Event::Cleared => {
                self.deferred.borrow_mut().clear();
                self.close(None);
            }
        }
    }

    /// `DialogVpnAuth`'s constructor (or the restart question).
    fn open(self: &Rc<Self>, challenge: Challenge, mode: Mode) {
        let Some(ui) = self.ui.upgrade() else { return };
        let serial = self.serial.get() + 1;
        self.serial.set(serial);
        let mut view = VpnAuthView {
            title: tr("VPN Authentication").into(),
            ..VpnAuthView::default()
        };
        let mut rows: Vec<VpnAuthField> = Vec::new();
        let mut roles = Vec::new();
        let mut close = Close::Cancel;
        let text = |label: &str, kind: &str, value: &str| VpnAuthField {
            label: label.into(),
            kind: kind.into(),
            value: value.into(),
            options: ModelRc::default(),
            option: 0,
        };
        let secret_kind = if challenge.echo { "text" } else { "password" };
        let mut message = challenge.message.clone();
        let mut url = String::new();
        if let Mode::Question { .. } = mode {
            view.title = tr("VPN sign-in refused").into();
            view.submit = tr("Restart profile").into();
            view.dismiss = tr("Not now").into();
            view.question = true;
            close = Close::Nothing;
        } else {
            let name = super::endpoint_display_name(&self.db_path, &challenge.endpoint_tag);
            view.endpoint = tr("Endpoint: %1").replacen("%1", &name, 1).into();
            view.error = challenge.error.clone().into();
            view.banner = challenge.banner.clone().into();
            let local = matches!(mode, Mode::Credentials { .. });
            match challenge.kind.as_str() {
                "credentials" | "secret" | "form" => {
                    if challenge.kind == "credentials" {
                        rows.push(text(&tr("Username"), "text", &challenge.username));
                        roles.push(Role::Username);
                        rows.push(text(&tr("Password"), "password", ""));
                        roles.push(Role::Password);
                        if !local {
                            // The core packs this answer into SCRV1 alongside the password; omitting it fails the attempt.
                            let label = if challenge.message.is_empty() {
                                tr("Answer")
                            } else {
                                std::mem::take(&mut message)
                            };
                            rows.push(text(&label, secret_kind, ""));
                            roles.push(Role::Secret);
                        }
                    } else if challenge.kind == "secret" {
                        rows.push(text(&tr("Answer"), secret_kind, ""));
                        roles.push(Role::Secret);
                    } else {
                        for f in &challenge.fields {
                            let (row, role) = form_row(f);
                            rows.push(row);
                            roles.push(role);
                        }
                    }
                    view.submit = if local { tr("Reconnect") } else { tr("Submit") }.into();
                    view.cancel = tr("Cancel").into();
                    close = if local { Close::Nothing } else { Close::Cancel };
                }
                "message" => {
                    if challenge.message.is_empty() && challenge.banner.is_empty() {
                        message = tr("The VPN server sent a message.");
                    }
                    view.dismiss = tr("OK").into();
                    close = Close::Acknowledge;
                }
                "open-url" => {
                    url = challenge.url.clone();
                    if message.is_empty() {
                        message = tr(
                            "Finish signing in at the address shown below, then close this window. The connection continues on its own once the server accepts it.",
                        );
                    }
                    view.dismiss = tr("Close").into();
                    view.cancel = tr("Cancel").into();
                    if !challenge.url.is_empty() {
                        view.open_url = tr("Open in browser").into();
                    }
                    // The server resolves this one out of band, so dismissing must not cancel it.
                    close = Close::Nothing;
                }
                "browser" => {
                    url = challenge.url.clone();
                    message = tr(
                        "This server requires single sign-on in a browser, which Throne does not support yet. Cancel here and use a profile with direct credentials, or supply an authentication cookie in the profile's advanced settings.",
                    );
                    view.cancel = tr("Cancel").into();
                }
                other => {
                    url = challenge.url.clone();
                    message = tr("Unsupported authentication request: %1").replacen("%1", other, 1);
                    view.cancel = tr("Cancel").into();
                }
            }
        }
        view.message = message.into();
        view.url = url.into();
        let deadline = challenge.deadline;
        *self.prompt.borrow_mut() = Some(Prompt {
            challenge,
            mode,
            roles,
            close,
            submitting: false,
            serial,
        });
        self.fields.set_vec(rows);
        ui.set_vpn_auth(view);
        self.ctl.set_prompt_open(true);
        self.deadline_timer.stop();
        if deadline > 0 {
            self.tick();
            let weak = ui.as_weak();
            self.deadline_timer.start(
                slint::TimerMode::Repeated,
                Duration::from_secs(1),
                move || {
                    if let Some(ui) = weak.upgrade() {
                        ui.invoke_action("vpn_auth_tick".into());
                    }
                },
            );
        }
    }

    fn set_view(&self, f: impl FnOnce(&mut VpnAuthView)) {
        if let Some(ui) = self.ui.upgrade() {
            let mut v = ui.get_vpn_auth();
            f(&mut v);
            ui.set_vpn_auth(v);
        }
    }

    /// `refreshDeadline`.
    fn tick(&self) {
        let deadline = match &*self.prompt.borrow() {
            Some(p) if p.challenge.deadline > 0 => p.challenge.deadline,
            _ => return self.deadline_timer.stop(),
        };
        let remaining = deadline - super::now();
        if remaining <= 0 {
            self.deadline_timer.stop();
            // The core drops an expired challenge itself, so cancelling it would only error.
            self.set_view(|v| v.status = tr("This request expired.").into());
            return self.close(Some(Close::Nothing));
        }
        let text = tr("Expires in %1").replacen(
            "%1",
            &throne_model::vpn_auth::remaining_text(remaining),
            1,
        );
        self.set_view(|v| v.deadline = text.into());
    }

    /// The dialog goes; `how` overrides its close action, `None` closes quietly (the run ended).
    fn close(&self, how: Option<Close>) {
        let Some(p) = self.prompt.borrow_mut().take() else {
            return;
        };
        self.deadline_timer.stop();
        self.ctl.set_prompt_open(false);
        if let Some(next) = self.deferred.borrow_mut().pop_front() {
            self.queue.lock().expect("vpn events").push_front(next);
            let _ = self
                .ui
                .upgrade_in_event_loop(|ui| ui.invoke_action("vpn_auth_event".into()));
        }
        self.fields.set_vec(Vec::new());
        if let Some(ui) = self.ui.upgrade() {
            ui.set_vpn_auth(VpnAuthView::default());
        }
        let action = match (how, &p.mode) {
            (_, Mode::Credentials { .. } | Mode::Question { .. }) | (None, _) => Close::Nothing,
            (Some(a), _) => a,
        };
        let (ctl, tag, id) = (self.ctl.clone(), p.challenge.endpoint_tag, p.challenge.id);
        match action {
            Close::Nothing => {}
            Close::Acknowledge => {
                self.rt.spawn(async move {
                    ctl.answer(&tag, &id, &Answer::default()).await;
                });
            }
            Close::Cancel => {
                self.rt.spawn(async move { ctl.cancel(&tag, &id).await });
            }
        }
    }

    fn dismiss(&self) {
        let close = self.prompt.borrow().as_ref().map(|p| p.close);
        if let Some(close) = close {
            self.close(Some(close));
        }
    }

    fn open_url(&self) {
        let url = match &*self.prompt.borrow() {
            Some(p) => p.challenge.url.clone(),
            None => return,
        };
        let opener = if cfg!(windows) {
            "explorer"
        } else if cfg!(target_os = "macos") {
            "open"
        } else {
            "xdg-open"
        };
        if let Err(e) = std::process::Command::new(opener).arg(&url).spawn() {
            crate::logbuf::push(&format!("[VPN] opening {url}: {e}"));
        }
    }

    fn submit(self: &Rc<Self>) {
        let mut borrow = self.prompt.borrow_mut();
        let Some(p) = borrow.as_mut() else { return };
        if p.submitting {
            return;
        }
        let values: Vec<VpnAuthField> = self.fields.iter().collect();
        let mut answer = Answer::default();
        for (role, row) in p.roles.iter().zip(&values) {
            match role {
                Role::Username => answer.username = row.value.to_string(),
                Role::Password => answer.password = row.value.to_string(),
                Role::Secret => answer.secret = row.value.to_string(),
                Role::Form(key, options) => {
                    let value = if options.is_empty() {
                        row.value.to_string()
                    } else {
                        options
                            .get(usize::try_from(row.option).unwrap_or(0))
                            .cloned()
                            .unwrap_or_default()
                    };
                    answer.form_values.insert(key.clone(), value);
                }
            }
        }
        match p.mode {
            Mode::Question {
                run,
                running_id,
                profile_id,
            } => {
                drop(borrow);
                self.close(None);
                let _guard = self.rt.enter();
                self.ctl.restart_answered(run, running_id, profile_id, true);
            }
            Mode::Credentials {
                running_id,
                profile_id,
            } => {
                drop(borrow);
                self.close(None);
                let _guard = self.rt.enter();
                self.ctl.retry_with_credentials(
                    running_id,
                    profile_id,
                    &answer.username,
                    &answer.password,
                );
            }
            Mode::Challenge => {
                p.submitting = true;
                let (serial, tag, id) = (
                    p.serial,
                    p.challenge.endpoint_tag.clone(),
                    p.challenge.id.clone(),
                );
                drop(borrow);
                self.set_view(|v| {
                    v.busy = true;
                    v.status = tr("Submitting...").into();
                });
                let (ctl, weak) = (self.ctl.clone(), self.ui.clone());
                self.rt.spawn(async move {
                    let error = ctl.answer(&tag, &id, &answer).await;
                    let _ = weak.upgrade_in_event_loop(move |ui| {
                        ui.invoke_action(format!("vpn_auth_answered:{serial}:{error}").into());
                    });
                });
            }
        }
    }

    fn answered(&self, serial: u64, error: &str) {
        {
            let mut borrow = self.prompt.borrow_mut();
            let Some(p) = borrow.as_mut().filter(|p| p.serial == serial) else {
                return;
            };
            p.submitting = false;
        }
        if error.is_empty() {
            return self.close(Some(Close::Nothing));
        }
        self.set_view(|v| {
            v.busy = false;
            v.status = error.into();
        });
    }

    /// `url_test_current`: a URL test through the running profile; a failed one shows the VPN exit's state.
    fn url_test_current(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        let running = self.rt.block_on(self.engine.running_profile());
        if running.is_none() {
            return;
        }
        self.last_test.set(Some(Instant::now()));
        ui.set_running_label(tr("Testing").into());
        let url = throne_db::Database::open(&self.db_path)
            .map(|db| crate::assemble::settings(&db).test_latency_url)
            .unwrap_or_default();
        let (engine, db_path, weak) = (self.engine.clone(), self.db_path.clone(), self.ui.clone());
        self.rt.spawn(async move {
            let Some(client) = engine.client(Duration::from_secs(2)).await else {
                return;
            };
            let req = pb::TestReq {
                test_current: Some(true),
                url: Some(url),
                ..Default::default()
            };
            let Ok(resp) = client.test(&req).await else {
                return;
            };
            let Some(r) = resp.results.first() else {
                return;
            };
            if !r.error().is_empty() {
                crate::logbuf::push(&format!("URL test error: {}", r.error()));
            }
            let latency = r.latency_ms();
            let text = if latency > 0 {
                format!("{latency} ms")
            } else {
                let vpn = super::live_state_text(&engine, &db_path, false).await;
                if vpn.is_empty() {
                    tr("Unavailable")
                } else {
                    vpn
                }
            };
            let label = format!("{}: {text}", tr("Test Result"));
            let _ = weak.upgrade_in_event_loop(move |ui| {
                ui.invoke_action(format!("url_test_result:{label}").into());
            });
        });
    }

    /// The editor's OTP row for an OpenVPN/OpenConnect profile (`edit_openvpn`'s `otp_profile`): the binding moves
    /// out of the JSON, which may not set it, into the row. Other types hide the row.
    pub fn editor_opened(
        &self,
        p: &throne_model::Profile,
        outbound: &mut serde_json::Map<String, serde_json::Value>,
    ) {
        let Some(ui) = self.ui.upgrade() else { return };
        let mut ids = self.editor_otp.borrow_mut();
        ids.clear();
        if !matches!(p.kind(), "openvpn" | "openconnect") {
            ui.set_editor_otp_entries(ModelRc::default());
            return;
        }
        let bound = outbound
            .remove("otp_profile_id")
            .and_then(|v| v.as_i64())
            .unwrap_or(-1);
        let mut names: Vec<SharedString> = vec![tr("None").into()];
        ids.push(-1);
        for otp in throne_db::Database::open(&self.db_path)
            .and_then(|db| db.otp_profiles())
            .unwrap_or_default()
        {
            names.push(throne_model::otp::display_name(&otp.entry).into());
            ids.push(otp.id);
        }
        let index = ids.iter().position(|id| *id == bound).unwrap_or(0);
        ui.set_editor_otp_entries(ModelRc::new(VecModel::from(names)));
        ui.set_editor_otp_index(i32::try_from(index).unwrap_or(0));
    }

    /// Writes the chosen OTP entry into the outbound the editor saves; with one chosen, the "only when an OTP entry
    /// is selected" reminder no longer applies.
    pub fn editor_accepted(
        &self,
        outbound: &mut throne_model::Outbound,
        warnings: &mut Vec<String>,
    ) {
        let Some(ui) = self.ui.upgrade() else { return };
        if !matches!(outbound.kind(), "openvpn" | "openconnect") {
            return;
        }
        let ids = self.editor_otp.borrow();
        let index = usize::try_from(ui.get_editor_otp_index()).unwrap_or(0);
        let id = ids.get(index).copied().unwrap_or(-1);
        let mut json = outbound.json().clone();
        if id >= 0 {
            json.insert("otp_profile_id".into(), id.into());
            warnings.retain(|w| {
                !w.contains("is replaced by a one-time code only when an OTP entry is selected")
            });
        } else {
            json.remove("otp_profile_id");
        }
        *outbound = throne_model::Outbound::from_json(json);
    }

    /// `THRONE_GUI_ACTION` previews: `vpn_auth_demo_{form,credentials,secret,message,open_url,question,status,clear}`.
    fn demo(self: &Rc<Self>, what: &str) {
        let field = |key: &str, label: &str, kind: &str, value: &str| Field {
            submission_key: key.into(),
            name: key.into(),
            label: label.into(),
            kind: kind.into(),
            value: value.into(),
            options: Vec::new(),
        };
        let base = Challenge {
            endpoint_tag: "proxy".into(),
            id: "demo".into(),
            deadline: super::now() + 95,
            ..Challenge::default()
        };
        let e = match what {
            "form" => Event::Challenge(Challenge {
                kind: "form".into(),
                banner: "Welcome to the corporate VPN.".into(),
                message: "Please enter your credentials.".into(),
                fields: vec![
                    Field {
                        options: vec![
                            ("staff".into(), "Staff".into()),
                            ("ops".into(), "Operations".into()),
                        ],
                        ..field("group_list", "GROUP", "select", "ops")
                    },
                    field("username", "Username", "text", "bob"),
                    field("password", "Password", "password", ""),
                    field("secondary_password", "Token code", "password", ""),
                ],
                ..base
            }),
            "credentials" => Event::Challenge(Challenge {
                kind: "credentials".into(),
                username: "bob".into(),
                message: "Enter the code from your authenticator".into(),
                error: "AUTH_FAILED".into(),
                ..base
            }),
            "rejected" => Event::CredentialsRejected {
                running_id: -1,
                profile_id: -1,
                challenge: Challenge {
                    kind: "credentials".into(),
                    username: "bob".into(),
                    error: "authentication failed".into(),
                    message: tr(
                        "The server refused the credentials saved with this profile. Enter the ones to use for this session; the profile itself is left unchanged.",
                    ),
                    id: String::new(),
                    deadline: 0,
                    ..base
                },
            },
            "secret" => Event::Challenge(Challenge {
                kind: "secret".into(),
                message: "Enter the one-time password".into(),
                ..base
            }),
            "message" => Event::Challenge(Challenge {
                kind: "message".into(),
                deadline: 0,
                ..base
            }),
            "open_url" => Event::Challenge(Challenge {
                kind: "open-url".into(),
                url: "https://sso.example.com/auth?session=42".into(),
                ..base
            }),
            "question" => Event::OfferRestart {
                run: 0,
                running_id: -1,
                profile_id: -1,
                name: "Office VPN".into(),
                error: "authentication failed".into(),
            },
            "status" => Event::Status {
                summary: format!(
                    "{}: Office VPN: {}; Lab: {}",
                    tr("VPN endpoint problem"),
                    super::state_text("error"),
                    super::state_text("auth-pending")
                ),
                detail: "Office VPN: authentication failed | Lab: Waiting for sign-in".into(),
                problem: true,
            },
            _ => Event::Cleared,
        };
        self.handle(e);
    }
}

/// A form field's row: a select shows its options' labels and keeps their values.
fn form_row(f: &Field) -> (VpnAuthField, Role) {
    let label = if f.label.is_empty() {
        &f.submission_key
    } else {
        &f.label
    };
    let (options, values): (Vec<SharedString>, Vec<String>) = if f.kind == "select" {
        f.options
            .iter()
            .map(|(value, label)| {
                let shown = if label.is_empty() { value } else { label };
                (SharedString::from(shown.as_str()), value.clone())
            })
            .unzip()
    } else {
        (Vec::new(), Vec::new())
    };
    let option = values.iter().position(|v| *v == f.value).unwrap_or(0);
    (
        VpnAuthField {
            label: label.as_str().into(),
            kind: if f.kind == "select" || f.kind == "password" {
                f.kind.as_str()
            } else {
                "text"
            }
            .into(),
            value: f.value.as_str().into(),
            options: ModelRc::new(VecModel::from(options)),
            option: i32::try_from(option).unwrap_or(0),
        },
        Role::Form(f.submission_key.clone(), values),
    )
}
