//! What the app shows of the kill switch (`throne_engine::killswitch`): the Throne API's status fields
//! (`killSwitchName`, `killSwitchCapability` in `src/api/remote/Router.cpp`), the headless policy's log lines
//! (`HeadlessPolicy::killSwitchProblem`), the tray tool tip (`refresh_tray_tooltip`) and the start/stop button's
//! lock (`refresh_startstop_button`, `StartStopButton::updateToolTip`), which throne-rs shows in the data view.

use throne_engine::Engine;
use throne_engine::killswitch::{State, Status, code};

/// `killSwitchName`: the API's `kill_switch`.
pub fn state_name(setting_on: bool, status: &Status) -> &'static str {
    if !setting_on {
        return "off";
    }
    match status.state {
        State::Arming => "arming",
        State::Armed => "armed",
        State::Failed => "failed",
        State::Disabled => "off",
    }
}

/// The API's `kill_switch_error`: the failure code while failed.
pub fn error_code(setting_on: bool, status: &Status) -> Option<String> {
    (state_name(setting_on, status) == "failed" && !status.failure_code.is_empty())
        .then(|| status.failure_code.clone())
}

/// `killSwitchSupported`: optimistic until the guard has run once.
fn supported(status: &Status) -> bool {
    cfg!(any(windows, target_os = "linux", target_os = "macos"))
        && status.failure_code != code::UNSUPPORTED
}

/// `killSwitchCapability`: the API's `capabilities.kill_switch`.
pub fn capability(engine: &Engine) -> bool {
    if !supported(&engine.kill_switch().status()) {
        return false;
    }
    #[cfg(windows)]
    {
        let _ = engine;
        static ELEVATED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *ELEVATED.get_or_init(crate::preflight::windows_elevated)
    }
    #[cfg(not(windows))]
    {
        // `KnownCapabilities`: unknown until a core answered the privilege probe.
        match engine.core_kill_switch_privilege() {
            None => true,
            Some(privilege) => privilege.unwrap_or_else(|| engine.core_privileged()),
        }
    }
}

/// `degradedReason`'s kill switch part.
pub fn degraded(setting_on: bool, status: &Status) -> Option<&'static str> {
    (setting_on && status.state == State::Failed).then_some("kill_switch_failed")
}

/// `RuntimeStatus::healthy`'s kill switch part: a restart cannot fix a persistent failure, so a probe must not
/// loop on it.
pub fn healthy(status: &Status) -> bool {
    status.state != State::Failed || status.failed_persistently()
}

/// `HeadlessPolicy::killSwitchProblem`: the log line of a kill switch that entered Failed, if any.
pub fn headless_problem(status: &Status) -> Option<String> {
    if status.state != State::Failed || status.failed_for_identity() {
        return None;
    }
    let mut hint = "";
    if status.failed_for_privileges() {
        hint = if cfg!(windows) {
            "run Throne as a service or elevated"
        } else {
            "it needs root (euid 0)"
        };
    }
    // The core's guard reports a capabilities-only install as unsupported.
    if cfg!(target_os = "linux")
        && status.failure_code == code::UNSUPPORTED
        && !status.identity_unsupported
    {
        hint = "a unit that grants capabilities instead of root cannot use it";
    }
    let text = status
        .failure_text()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    Some(format!(
        "[Kill switch] Not active ({}): {text}{}",
        status.failure_code,
        if hint.is_empty() {
            String::new()
        } else {
            format!(" Hint: {hint}.")
        }
    ))
}

/// `refresh_tray_tooltip`'s kill switch line.
pub fn tray_line(setting_on: bool, status: &Status) -> Option<String> {
    if !setting_on {
        return None;
    }
    match status.state {
        State::Armed => Some(format!("[{}]", crate::i18n::tr("Kill switch"))),
        State::Failed => Some(format!(
            "[{}]",
            crate::i18n::tr(if status.failed_for_identity() {
                "Kill switch is blocking traffic"
            } else {
                "Kill switch: not active"
            })
        )),
        _ => None,
    }
}

/// `StartStopButton::Lock`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lock {
    Pending,
    Blocking,
    Passing,
    Fault,
}

/// `refresh_startstop_button`'s lock.
pub fn lock(setting_on: bool, status: &Status, running_tun: bool) -> Option<Lock> {
    if !setting_on {
        return None;
    }
    match status.state {
        State::Disabled => None,
        State::Arming => Some(Lock::Pending),
        State::Armed if running_tun => Some(Lock::Passing),
        State::Armed => Some(Lock::Blocking),
        State::Failed => Some(Lock::Fault),
    }
}

/// `StartStopButton::updateToolTip`'s lock line.
pub fn lock_text(lock: Lock, status: &Status) -> &'static str {
    match lock {
        Lock::Pending => "Kill switch: starting…",
        Lock::Blocking => "Kill switch: most traffic blocked while Tun is off",
        Lock::Passing => "Kill switch: on",
        Lock::Fault if status.failed_for_identity() => "Kill switch is blocking traffic",
        Lock::Fault => "Kill switch is not active",
    }
}

/// `killSwitchProblem`'s box: title, text and the fix button's label (`None`: no fix, the identity case).
pub fn problem_box(status: &Status) -> Option<(&'static str, String, Option<&'static str>)> {
    if status.state != State::Failed {
        return None;
    }
    let identity = status.failed_for_identity();
    let title = if identity {
        "Kill switch is blocking traffic"
    } else {
        "Kill switch is not active"
    };
    // The guard still blocks and the core cannot join its group: neither a retry nor more privileges changes that.
    // throne-rs grants no Windows core, so an administrator restart is the fix there.
    let fix = (!identity).then_some(if !status.failed_for_privileges() {
        "Retry"
    } else if cfg!(windows) {
        "Restart as administrator"
    } else {
        "Grant privileges"
    });
    Some((title, status.failure_text(), fix))
}

/// The data view's kill switch line (the start/stop button's lock): shown while the kill switch is not disabled.
pub fn data_view_line(
    status: &Status,
    running_tun: bool,
) -> Option<crate::data_view::KillSwitchLine> {
    use crate::data_view::Tone;
    let lock = lock(status.state != State::Disabled, status, running_tun)?;
    Some(crate::data_view::KillSwitchLine {
        text: lock_text(lock, status).to_owned(),
        tone: match lock {
            Lock::Pending => Tone::Muted,
            Lock::Blocking => Tone::Info,
            Lock::Passing => Tone::Success,
            Lock::Fault => Tone::Danger,
        },
        fault: lock == Lock::Fault,
    })
}

/// The titles of the boxes below, so a resolved problem closes its own box only.
const BOX_TITLES: [&str; 3] = [
    "Kill switch is blocking traffic",
    "Kill switch is not active",
    "Disable kill switch",
];

fn choice(text: &str, action: &str, primary: bool) -> crate::ChoiceButton {
    crate::ChoiceButton {
        text: crate::i18n::tr(text).into(),
        action: action.into(),
        primary,
    }
}

fn show_box(ui: &crate::MainWindow, title: &str, text: &str, buttons: Vec<crate::ChoiceButton>) {
    use crate::ui::{ModelRc, VecModel};
    ui.set_choice_title(crate::i18n::tr(title).into());
    ui.set_choice_buttons(ModelRc::new(VecModel::from(buttons)));
    ui.set_choice_text(text.into());
}

/// The window's kill switch actions (`killSwitchProblem`, `killSwitchProblemResolved`,
/// `confirm_disable_kill_switch`, `disableKillSwitch`); false for any other action.
pub fn gui_action(
    ui: &crate::MainWindow,
    engine: &Engine,
    rt: &tokio::runtime::Handle,
    db_path: &std::path::Path,
    action: &str,
) -> bool {
    let ks = engine.kill_switch();
    match action {
        "kill_switch_problem" => {
            let Some((title, text, fix)) = problem_box(&ks.status()) else {
                return true;
            };
            let mut buttons = Vec::new();
            if let Some(fix) = fix {
                let what = match fix {
                    "Retry" => "kill_switch_retry",
                    "Grant privileges" => "kill_switch_grant",
                    _ => "kill_switch_admin",
                };
                buttons.push(choice(fix, what, true));
            }
            buttons.push(choice("Disable kill switch", "kill_switch_disable", false));
            buttons.push(choice("Cancel", "", fix.is_none()));
            show_box(ui, title, &text, buttons);
        }
        "kill_switch_resolved" => {
            let open = ui.get_choice_title().to_string();
            if BOX_TITLES[..2].iter().any(|t| crate::i18n::tr(t) == open) {
                ui.set_choice_text("".into());
            }
        }
        // `show_startstop_menu` → `confirm_disable_kill_switch`: Cancel is the default.
        "kill_switch_disable_confirm" => show_box(
            ui,
            BOX_TITLES[2],
            &crate::i18n::tr(
                "Turn off the kill switch? Traffic that does not go through Throne will no longer be blocked.",
            ),
            vec![
                choice("Disable kill switch", "kill_switch_disable", false),
                choice("Cancel", "", true),
            ],
        ),
        // `disableKillSwitch`.
        "kill_switch_disable" => {
            match throne_db::Database::open(db_path) {
                Ok(db) => {
                    if let Err(e) = throne_db::health::notify(
                        "set_setting",
                        db.set_setting("kill_switch", "false"),
                    ) {
                        ui.set_message(format!("Could not save kill_switch: {e}").into());
                        return true;
                    }
                }
                Err(e) => {
                    ui.set_message(format!("database: {e}").into());
                    return true;
                }
            }
            ks.apply();
            ui.invoke_action("refresh_labels".into());
        }
        "kill_switch_retry" => ks.apply(),
        // `ensureTunPrivileges`: the core becomes setuid root, restarts, and the kill switch retries once it is up.
        "kill_switch_grant" => {
            let (engine, core, weak) = (
                engine.clone(),
                ks.program().to_owned(),
                crate::ui::ComponentHandle::as_weak(ui),
            );
            rt.spawn(async move {
                let granted =
                    tokio::task::spawn_blocking(move || throne_sys::privileges::grant_core(&core))
                        .await
                        .unwrap_or_else(|e| Err(e.to_string()));
                match granted {
                    Ok(()) => engine.restart_core(None).await,
                    Err(e) => {
                        let _ = weak.upgrade_in_event_loop(move |ui| {
                            ui.set_message(format!("Kill switch\n\n{e}").into());
                        });
                    }
                }
            });
        }
        // `RestartElevated` is not ported: throne-rs has no elevated restart on Windows yet.
        "kill_switch_admin" => ui.set_message(
            crate::i18n::tr("The kill switch needs the core to run as administrator.").into(),
        ),
        _ => return false,
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn failed(code: &str, message: &str) -> Status {
        Status {
            state: State::Failed,
            failure_code: code.into(),
            failure_message: message.into(),
            ..Status::default()
        }
    }

    #[test]
    fn api_fields() {
        let armed = Status {
            state: State::Armed,
            ..Status::default()
        };
        assert_eq!(state_name(false, &armed), "off");
        assert_eq!(state_name(true, &armed), "armed");
        assert_eq!(state_name(true, &Status::default()), "off");
        let f = failed("privilege", "x");
        assert_eq!(error_code(true, &f).as_deref(), Some("privilege"));
        assert_eq!(error_code(false, &f), None);
        assert_eq!(degraded(true, &f), Some("kill_switch_failed"));
        assert!(healthy(&f));
        assert!(!healthy(&failed("crash", "x")));
    }

    #[test]
    fn headless_lines() {
        let line = headless_problem(&failed(
            "privilege",
            "the kill switch needs the core to have root privileges",
        ))
        .unwrap();
        if cfg!(all(unix, not(target_os = "macos"))) {
            assert_eq!(
                line,
                "[Kill switch] Not active (privilege): The kill switch needs the core to have root privileges. Details: the kill switch needs the core to have root privileges Hint: it needs root (euid 0)."
            );
        }
        let identity = Status {
            identity_unsupported: true,
            guard_running: true,
            ..failed("unsupported", "x")
        };
        assert!(headless_problem(&identity).is_none());
        assert_eq!(
            tray_line(true, &identity).as_deref(),
            Some("[Kill switch is blocking traffic]")
        );
        assert_eq!(
            tray_line(true, &failed("crash", "")).as_deref(),
            Some("[Kill switch: not active]")
        );
        assert_eq!(lock(true, &identity, false), Some(Lock::Fault));
        assert_eq!(
            lock_text(Lock::Fault, &identity),
            "Kill switch is blocking traffic"
        );
        let (title, _, fix) = problem_box(&identity).unwrap();
        assert_eq!((title, fix), ("Kill switch is blocking traffic", None));
        let (_, _, fix) = problem_box(&failed("timeout", "")).unwrap();
        assert_eq!(fix, Some("Retry"));
    }
}
