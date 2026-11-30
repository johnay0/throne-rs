//! The window's side of the JSON editor (`crate::json_edit` holds the logic): the profile editor's JSON pane
//! (a profile's JSON, a routing profile's body, and a raw routing profile's route as `RawRouteItem` edits it,
//! with the route schema, profile ids allowed for `outbound`/`final`, outbound completion and "Save anyway?"),
//! and the JSON editor dialog (`JsonEditorDialog`) for Basic Settings' Custom Inbound
//! (`C_EDIT_JSON_ALLOW_EMPTY`) and the profile form's JSON rows (custom config, Xray finalmask, XHTTP extra,
//! XDRIVE template, OpenVPN Advanced). Every event is a `je:` action, so `THRONE_GUI_ACTION` drives it too:
//! `je:complete:<cursor>`, `je:pick:<i>`, `je:problem:<i>`, `je:outline:<i>`, `je:format`, `je:ok`, and for tests
//! `je:settings:custom_inbound`, `je:set:<text>` (`|` for a line break, `~` for a comma) and `je:caret:<offset>`.

use std::cell::RefCell;

use crate::ui::{Model, ModelRc, SharedString, VecModel};

use super::{Ctx, EditTarget};
use crate::i18n::tr;
use crate::json_edit::{self as je, Accepted, Issue, Severity, Validator, complete, edit, store};
use crate::profile_form::JsonRow;
use crate::{JsonCompletionItem, JsonOutlineRow, JsonPaneView, JsonProblem};

/// Where the text lives and what OK does with it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Target {
    /// The profile editor's text (`editor-text`): JSON, checked for syntax.
    Editor,
    /// The profile editor's text holding a raw routing profile's route.
    RawRoute,
    /// A settings dialog row (`custom_inbound`), written back compact as 1.4.5 stores it.
    Setting(usize),
    /// A JSON row of the profile form, by its value index.
    FormRow(usize, JsonRow),
}

impl Target {
    fn in_dialog(self) -> bool {
        matches!(self, Target::Setting(_) | Target::FormRow(..))
    }
}

struct Session {
    target: Target,
    validator: Option<Box<dyn Validator>>,
    /// The raw route's outbounds: "[Group] Name" and the id written.
    outbounds: Vec<(String, String)>,
    placeholder: String,
    issues: Vec<Issue>,
    parsed: Option<je::Node>,
    completion: Option<complete::Completion>,
    /// Opened by typing in an outbound's place (1.4.5's completer pops up by itself there).
    auto: bool,
    completion_serial: i32,
    jump: (i32, i32, i32),
    debounce: crate::ui::Timer,
}

thread_local! {
    static SESSION: RefCell<Option<Session>> = const { RefCell::new(None) };
}

fn with<R>(f: impl FnOnce(&mut Session) -> R) -> Option<R> {
    SESSION.with(|s| s.borrow_mut().as_mut().map(f))
}

/// The raw route's validator: profile ids are numbers where sing-box writes outbound tags.
fn route_validator() -> Option<Box<dyn Validator>> {
    let mut v = store::sing_box_validator(store::ROUTE)?;
    v.allow_extra_type("outbound", je::ValueType::Number);
    v.allow_extra_type("final", je::ValueType::Number);
    Some(Box::new(v))
}

/// 1.4.5's text for a raw routing profile without a route yet.
const RAW_TEMPLATE: &str = "{\n  \"rules\": [\n    {\n      \"domain_suffix\": [\".example.com\"],\n      \"outbound\": -2\n    }\n  ],\n  \"final\": -1\n}";

/// `QString2QJsonObject` shown as `QJsonDocument::toJson(Indented)`: empty unless the text is an object.
fn object_text(text: &str) -> Option<String> {
    match throne_model::qtjson::parse(text) {
        Ok(v @ serde_json::Value::Object(_)) if v.as_object().is_some_and(|o| !o.is_empty()) => {
            Some(throne_model::qtjson::indented(&v))
        }
        Ok(serde_json::Value::Object(_)) => Some(String::new()),
        _ => None,
    }
}

impl Ctx {
    fn je_text(&self, target: Target) -> String {
        let Some(ui) = self.ui.upgrade() else {
            return String::new();
        };
        if target.in_dialog() {
            ui.get_je_text().to_string()
        } else {
            ui.get_editor_text().to_string()
        }
    }

    fn je_set_text(&self, target: Target, text: &str) {
        let Some(ui) = self.ui.upgrade() else { return };
        if target.in_dialog() {
            ui.set_je_text(text.into());
        } else {
            ui.set_editor_text(text.into());
        }
    }

    fn je_start(
        &self,
        target: Target,
        validator: Option<Box<dyn Validator>>,
        outbounds: Vec<(String, String)>,
        placeholder: String,
    ) {
        SESSION.with(|s| {
            *s.borrow_mut() = Some(Session {
                target,
                validator,
                outbounds,
                placeholder,
                issues: Vec::new(),
                parsed: None,
                completion: None,
                auto: false,
                completion_serial: 0,
                jump: (0, 0, 0),
                debounce: crate::ui::Timer::default(),
            });
        });
        self.je_refresh();
    }

    /// The pane's view from the session: problems, gutter, outline, status and the completion list.
    fn je_refresh(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        let Some(target) = with(|s| s.target) else {
            let mut view = ui.get_je_view();
            view.enabled = false;
            return ui.set_je_view(view);
        };
        let text = self.je_text(target);
        let view = with(|s| {
            let (issues, parsed) = je::check(&text, s.validator.as_deref());
            s.parsed = parsed.filter(|p| p.ok).map(|p| p.root);
            s.issues = issues;
            Self::je_view(s, &text)
        });
        if let Some(view) = view {
            ui.set_je_view(view);
        }
    }

    /// Only the gutter, as a keystroke changes the lines; the checks run 200 ms after the last one.
    fn je_typed(&self, cursor: usize) {
        let Some(ui) = self.ui.upgrade() else { return };
        let Some(target) = with(|s| s.target) else {
            return;
        };
        let text = self.je_text(target);
        self.je_follow_completion(&text, cursor);
        let view = with(|s| Self::je_view(s, &text));
        if let Some(view) = view {
            ui.set_je_view(view);
        }
        let ctx = self.clone();
        with(|s| {
            s.debounce.start(
                crate::ui::TimerMode::SingleShot,
                std::time::Duration::from_millis(200),
                move || ctx.je_refresh(),
            );
        });
    }

    fn je_view(s: &Session, text: &str) -> JsonPaneView {
        let line_count = text.split('\n').count();
        let mut errors = vec![false; line_count];
        let mut warnings = vec![false; line_count];
        for i in &s.issues {
            let (line, _) = je::line_column(text, i.span.offset.min(text.len()));
            let at = (line - 1).min(line_count - 1);
            if i.severity == Severity::Error {
                errors[at] = true;
            } else {
                warnings[at] = true;
            }
        }
        let marks = |set: &[bool], skip: &[bool]| -> String {
            set.iter()
                .zip(skip)
                .map(|(on, other)| if *on && !*other { "●" } else { " " })
                .collect::<Vec<_>>()
                .join("\n")
        };
        let none = vec![false; line_count];
        let lines = (1..=line_count)
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
            .join("\n");
        let problems: Vec<JsonProblem> = s
            .issues
            .iter()
            .map(|i| JsonProblem {
                text: je::problem_line(text, i).into(),
                error: i.severity == Severity::Error,
            })
            .collect();
        let outline: Vec<JsonOutlineRow> = s
            .parsed
            .as_ref()
            .map(|root| je::outline::rows(root, &s.issues))
            .unwrap_or_default()
            .into_iter()
            .map(|r| JsonOutlineRow {
                depth: r.depth as i32,
                label: r.label.into(),
                detail: r.detail.into(),
                problem: i32::from(r.problem),
            })
            .collect();
        let status_tone = if text.trim().is_empty() {
            0
        } else if je::has_errors(&s.issues) {
            3
        } else if s.issues.is_empty() {
            1
        } else {
            2
        };
        let completion: Vec<JsonCompletionItem> = s
            .completion
            .as_ref()
            .map(|c| {
                c.items
                    .iter()
                    .map(|i| JsonCompletionItem {
                        label: i.label.clone().into(),
                        detail: i.detail.clone().into(),
                    })
                    .collect()
            })
            .unwrap_or_default();
        JsonPaneView {
            enabled: true,
            read_only: false,
            placeholder: s.placeholder.clone().into(),
            lines: lines.into(),
            error_marks: marks(&errors, &none).into(),
            warning_marks: marks(&warnings, &errors).into(),
            digits: line_count.to_string().len() as i32,
            problems: ModelRc::new(VecModel::from(problems)),
            status: je::status_text(text, &s.issues).into(),
            status_tone,
            outline: ModelRc::new(VecModel::from(outline)),
            outline_note: if text.trim().is_empty() {
                SharedString::new()
            } else {
                tr("The outline shows once the document parses.").into()
            },
            can_complete: s.validator.as_ref().is_some_and(|v| v.schema().is_some())
                || !s.outbounds.is_empty(),
            completion_open: s.completion.is_some(),
            completion: ModelRc::new(VecModel::from(completion)),
            completion_note: tr("Nothing to complete here.").into(),
            completion_serial: s.completion_serial,
            jump_start: s.jump.0,
            jump_end: s.jump.1,
            jump_serial: s.jump.2,
        }
    }

    fn je_push_view(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        let Some(target) = with(|s| s.target) else {
            return;
        };
        let text = self.je_text(target);
        if let Some(view) = with(|s| Self::je_view(s, &text)) {
            ui.set_je_view(view);
        }
    }

    fn je_jump(&self, start: usize, end: usize) {
        with(|s| s.jump = (start as i32, end as i32, s.jump.2 + 1));
        self.je_push_view();
    }

    /// What completion offers at `cursor`: the raw route's outbounds where 1.4.5 offers them, else the schema's.
    fn je_completion(s: &Session, text: &str, cursor: usize) -> Option<complete::Completion> {
        if s.target == Target::RawRoute
            && let Some(c) = complete::outbounds(text, cursor, &s.outbounds)
        {
            return Some(c);
        }
        let schema = s.validator.as_ref()?.schema()?;
        complete::schema(schema, text, cursor, s.parsed.as_ref())
    }

    /// After a keystroke: an open list follows what is typed; in the raw route an outbound's place opens it.
    fn je_follow_completion(&self, text: &str, cursor: usize) {
        with(|s| {
            let in_outbound =
                s.target == Target::RawRoute && complete::outbound_context(text, cursor).is_some();
            if s.completion.is_some() || in_outbound {
                let next = Self::je_completion(s, text, cursor);
                if s.completion.is_none() {
                    s.auto = true;
                    s.completion_serial += 1;
                }
                s.completion = next.filter(|c| !(s.auto && c.items.is_empty()));
                if s.completion.is_none() {
                    s.auto = false;
                }
            }
        });
    }

    fn je_apply(&self, target: Target, e: edit::Edited) {
        self.je_set_text(target, &e.text);
        with(|s| s.jump = (e.cursor as i32, e.cursor as i32, s.jump.2 + 1));
        self.je_typed(e.cursor);
    }

    /// The `je:` actions of the pane and the dialog.
    pub(super) fn json_edit_action(&self, action: &str) {
        let (name, rest) = action.split_once(':').unwrap_or((action, ""));
        // Opening the dialog (tests drive these; the rows' buttons send them).
        match name {
            "form" => return self.je_open_form_row(rest.parse().unwrap_or(usize::MAX)),
            "settings" => return self.je_open_setting(rest),
            "save_anyway" => return self.je_raw_route_accepted(true),
            // Tests: a profile's form or editor, its JSON, a raw routing profile, a settings tab, a form row by key.
            "open_profile" | "open_json" => {
                let Some(p) = rest
                    .parse()
                    .ok()
                    .and_then(|id| self.db()?.profile(id).ok().flatten())
                else {
                    return;
                };
                if name == "open_profile" {
                    return self.open_form_or_editor(&p);
                }
                self.open_editor(&p);
                if let Some(ui) = self.ui.upgrade() {
                    let last = ui.get_editor_modes().row_count() as i32 - 1;
                    ui.set_editor_mode(last);
                    self.editor_mode(last);
                }
                return;
            }
            "route" => return self.routes_clicked("edit", rest.parse().unwrap_or(0)),
            "route_new" => return self.routes_clicked("new_raw", 0),
            "mode" => {
                if let Some(ui) = self.ui.upgrade() {
                    let mode = rest.parse().unwrap_or(0);
                    ui.set_editor_mode(mode);
                    self.editor_mode(mode);
                }
                return;
            }
            "tab" => return self.settings_tab(rest.parse().unwrap_or(0)),
            "accept" => return self.editor_accepted(),
            "form_key" => {
                let index = (self.view.borrow().form.as_ref()).and_then(|st| {
                    st.form
                        .sections
                        .iter()
                        .flat_map(|s| s.rows.iter())
                        .position(|r| r.key == rest)
                });
                if let Some(i) = index {
                    self.je_open_form_row(i);
                }
                return;
            }
            _ => {}
        }
        let Some(target) = with(|s| s.target) else {
            return;
        };
        let text = self.je_text(target);
        match name {
            "edited" => self.je_typed(rest.parse().unwrap_or(text.len())),
            "key" => {
                let (cursor, key) = rest.split_once(':').unwrap_or((rest, ""));
                let cursor = cursor.parse().unwrap_or(text.len());
                self.je_apply(target, edit::key(&text, cursor, key));
            }
            "complete" => {
                let cursor = rest.parse().unwrap_or(text.len());
                with(|s| {
                    s.completion = Some(Self::je_completion(s, &text, cursor).unwrap_or_default());
                    s.auto = false;
                    s.completion_serial += 1;
                });
                self.je_push_view();
            }
            "pick" => {
                let picked = with(|s| {
                    let c = s.completion.take()?;
                    s.auto = false;
                    let item = c.items.get(rest.parse::<usize>().ok()?)?;
                    Some(edit::replace(
                        &text,
                        c.start,
                        c.end,
                        &item.insert,
                        item.cursor,
                    ))
                })
                .flatten();
                match picked {
                    Some(e) => self.je_apply(target, e),
                    None => self.je_push_view(),
                }
            }
            "close" => {
                with(|s| {
                    s.completion = None;
                    s.auto = false;
                });
                self.je_push_view();
            }
            "problem" => {
                let span = with(|s| {
                    rest.parse::<usize>()
                        .ok()
                        .and_then(|i| s.issues.get(i))
                        .map(|i| i.span)
                })
                .flatten();
                if let Some(span) = span {
                    let start = edit::floor_boundary(&text, span.offset);
                    let end = edit::floor_boundary(&text, span.offset + span.length);
                    self.je_jump(start, end);
                }
            }
            "outline" => {
                let offset = with(|s| {
                    let root = s.parsed.as_ref()?;
                    let rows = je::outline::rows(root, &s.issues);
                    rows.get(rest.parse::<usize>().ok()?).map(|r| r.offset)
                })
                .flatten();
                if let Some(o) = offset {
                    self.je_jump(o, o);
                }
            }
            "format" => match je::format_document(&text) {
                Some(formatted) => {
                    self.je_set_text(target, &formatted);
                    self.je_refresh();
                }
                None if target == Target::RawRoute => {
                    self.message("Raw routing profile\n\nThe route must be a valid JSON object");
                }
                None => {
                    self.message("Invalid JSON\n\nFix the errors before formatting the document.")
                }
            },
            // Tests: the whole text ("|" for a line break, "~" for a comma), and the cursor.
            "set" => {
                self.je_set_text(target, &rest.replace('|', "\n").replace('~', ","));
                self.je_refresh();
            }
            "caret" => {
                let at = rest.parse().unwrap_or(0);
                self.je_jump(at, at);
            }
            "ok" => self.je_dialog_ok(target, &text),
            "cancel" => self.je_close_dialog(),
            _ => {}
        }
    }

    fn je_close_dialog(&self) {
        if let Some(ui) = self.ui.upgrade() {
            ui.set_je_title(SharedString::new());
        }
        SESSION.with(|s| *s.borrow_mut() = None);
    }

    fn je_open_dialog(
        &self,
        title: &str,
        text: String,
        target: Target,
        validator: Option<Box<dyn Validator>>,
        placeholder: String,
    ) {
        let Some(ui) = self.ui.upgrade() else { return };
        ui.set_je_text(text.into());
        ui.set_je_title(tr(title).into());
        self.je_start(target, validator, Vec::new(), placeholder);
    }

    /// Basic Settings' Custom Inbound "Edit" (`C_EDIT_JSON_ALLOW_EMPTY(custom_inbound, SingBox::Config)`).
    fn je_open_setting(&self, key: &str) {
        let Some(row) = self.settings_row_of(key) else {
            return;
        };
        let value = self.settings_value(key).unwrap_or_default();
        let text = object_text(&value).unwrap_or_default();
        let validator =
            store::sing_box_validator(store::CONFIG).map(|v| Box::new(v) as Box<dyn Validator>);
        self.je_open_dialog(
            "JSON Editor",
            text,
            Target::Setting(row),
            validator,
            String::new(),
        );
    }

    /// A JSON row's button in the profile form.
    fn je_open_form_row(&self, index: usize) {
        let found = self.view.borrow().form.as_ref().and_then(|st| {
            let row = st
                .form
                .sections
                .iter()
                .flat_map(|s| s.rows.iter())
                .nth(index)?;
            let kind = row.json?;
            let subtype = st
                .original
                .get("subtype")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let bean = (kind == JsonRow::OpenVpnAdvanced)
                .then(|| crate::profile_form::store(&st.form, &st.values, &st.original));
            let tip = row.tip;
            Some((
                kind,
                st.values.get(index).cloned().unwrap_or_default(),
                subtype,
                bean,
                tip,
            ))
        });
        let Some((kind, value, subtype, bean, tip)) = found else {
            return;
        };
        // Shown as 1.4.5 shows the object it holds; a text that is not one yet stays as typed.
        let text = object_text(&value).unwrap_or(value);
        let schema = |v: Option<je::SchemaValidator>| v.map(|v| Box::new(v) as Box<dyn Validator>);
        let (title, validator, placeholder) = match kind {
            JsonRow::CustomConfig => (
                "JSON Editor",
                match subtype.as_str() {
                    "outbound" => {
                        schema(store::sing_box_union(&[store::OUTBOUND, store::ENDPOINT]))
                    }
                    "fullconfig" => schema(store::sing_box_validator(store::CONFIG)),
                    _ => None,
                },
                String::new(),
            ),
            JsonRow::Xray => ("JSON Editor", None, String::new()),
            JsonRow::XhttpExtra => (
                "JSON Editor",
                None,
                tr("No extra settings are set. Available keys:")
                    + "\nxPaddingBytes, xPaddingObfsMode, xPaddingKey, xPaddingHeader, xPaddingPlacement, xPaddingMethod, \
                       uplinkHTTPMethod, uplinkDataPlacement, uplinkDataKey, uplinkChunkSize, noGRPCHeader, \
                       sessionIDPlacement, sessionIDKey, sessionIDTable, sessionIDLength, seqPlacement, seqKey, \
                       scMaxEachPostBytes, scMinPostsIntervalMs, \
                       xmux: {maxConcurrency, maxConnections, cMaxReuseTimes, hMaxRequestTimes, hMaxReusableSecs, hKeepAlivePeriod}, \
                       downloadSettings",
            ),
            JsonRow::OpenVpnAdvanced => (
                "OpenVPN Advanced",
                bean.map(|bean| {
                    Box::new(je::openvpn::AdvancedValidator { bean }) as Box<dyn Validator>
                }),
                tr("No advanced options are set. Available keys:")
                    + "\n"
                    + tip
                        .split_once("Keys: ")
                        .map_or("", |(_, k)| k.trim_end_matches('.')),
            ),
        };
        self.je_open_dialog(
            title,
            text,
            Target::FormRow(index, kind),
            validator,
            placeholder,
        );
    }

    /// `JsonEditorDialog::OpenEditor`'s OK: an object (or nothing) closes the dialog and is written back; a text
    /// that is not one, or the accept check's problems, keep it open.
    fn je_dialog_ok(&self, target: Target, text: &str) {
        let object = match je::accept(text) {
            Accepted::Invalid(m) => return self.message(format!("{}\n\n{m}", tr("Invalid JSON"))),
            Accepted::Empty => None,
            Accepted::Object(o) => Some(o),
        };
        if let Target::FormRow(_, JsonRow::OpenVpnAdvanced) = target {
            let problems = je::openvpn::shape_problems(text);
            if object.is_some() && !problems.is_empty() {
                return self.message(format!(
                    "{}\n\n{}\n\n{}",
                    tr("OpenVPN Advanced"),
                    tr("Fix these before saving:"),
                    problems.join("\n")
                ));
            }
        }
        self.je_close_dialog();
        match target {
            Target::Setting(row) => {
                // `QJsonObject2QString(result, true)`; cleared, the setting is empty.
                let value = object
                    .map(|o| throne_model::qtjson::compact(&serde_json::Value::Object(o)))
                    .unwrap_or_default();
                self.settings_set(row, value);
                let tab = self.view.borrow().settings.as_ref().map_or(0, |st| st.tab);
                self.settings_tab(tab);
            }
            Target::FormRow(index, kind) => {
                let value = match object {
                    Some(o) => throne_model::qtjson::indented(&serde_json::Value::Object(o)),
                    // `EditCustom::on_as_json_clicked` keeps the config when the editor comes back empty.
                    None if kind == JsonRow::CustomConfig => return,
                    None => String::new(),
                };
                if let Some(st) = self.view.borrow_mut().form.as_mut() {
                    crate::profile_form::edit(&mut st.values, index, &value);
                    // Drawn anew: a several-line field typed into keeps its own text otherwise.
                    st.rows.clear();
                }
                self.render_form(None);
            }
            Target::Editor | Target::RawRoute => {}
        }
    }

    /// The profile editor's pane for its current mode: JSON for a profile's JSON mode and a routing profile's
    /// body, the raw route with its checks in a raw routing profile's Route mode, none for a share link.
    pub(super) fn je_sync_editor(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        let Some((target, raw, has_link)) = self
            .view
            .borrow()
            .editor
            .as_ref()
            .map(|e| (e.target, e.raw, !e.link.is_empty()))
        else {
            return;
        };
        let mode = ui.get_editor_mode();
        let pane = match target {
            EditTarget::Profile(_) if has_link && mode == 0 => None,
            EditTarget::Profile(_) => Some(Target::Editor),
            EditTarget::Route(_) | EditTarget::NewRoute if raw && mode == 0 => {
                Some(Target::RawRoute)
            }
            EditTarget::Route(_) | EditTarget::NewRoute => Some(Target::Editor),
        };
        match pane {
            None => {
                SESSION.with(|s| *s.borrow_mut() = None);
                self.je_refresh();
            }
            Some(Target::RawRoute) => {
                let outbounds = self.je_outbounds();
                self.je_start(
                    Target::RawRoute,
                    route_validator(),
                    outbounds,
                    String::new(),
                );
            }
            Some(t) => self.je_start(t, None, Vec::new(), String::new()),
        }
    }

    /// `RawRouteItem`'s outbound list: proxy, direct, warp-bypass, then each group's shown profiles.
    fn je_outbounds(&self) -> Vec<(String, String)> {
        use throne_model::route::{DIRECT_ID, PROXY_ID, WARP_BYPASS_ID};
        let mut items = vec![
            ("proxy".to_owned(), PROXY_ID.to_string()),
            ("direct".to_owned(), DIRECT_ID.to_string()),
            ("warp-bypass".to_owned(), WARP_BYPASS_ID.to_string()),
        ];
        let Some(db) = self.db() else { return items };
        let names: std::collections::HashMap<i64, String> = db
            .all_profiles()
            .unwrap_or_default()
            .into_iter()
            .map(|p| (p.id, p.name().to_owned()))
            .collect();
        for g in db.groups().unwrap_or_default() {
            for id in throne_model::group_order::displayed_profiles(&g) {
                if let Some(name) = names.get(&id) {
                    items.push((format!("[{}] {name}", g.name), id.to_string()));
                }
            }
        }
        items
    }

    /// Opens the profile editor on a raw routing profile: its route (Route) and the rest of it as JSON
    /// (Settings: name, Prevent modifications and the DNS tab's fields).
    pub(super) fn je_open_raw_route(
        &self,
        target: EditTarget,
        title: String,
        mut body: serde_json::Map<String, serde_json::Value>,
    ) {
        let Some(ui) = self.ui.upgrade() else { return };
        let route = match body.remove("raw_route") {
            Some(serde_json::Value::String(s)) if !s.trim().is_empty() => s,
            _ => RAW_TEMPLATE.to_owned(),
        };
        body.remove("kind");
        if target == EditTarget::NewRoute {
            body.insert("kind".into(), "raw".into());
        }
        let settings =
            serde_json::to_string_pretty(&serde_json::Value::Object(body)).unwrap_or_default();
        ui.set_editor_modes(ModelRc::new(VecModel::from(vec![
            SharedString::from(tr("Route")),
            SharedString::from(tr("Settings")),
        ])));
        ui.set_editor_mode(0);
        ui.set_editor_text(route.as_str().into());
        ui.set_editor_error(SharedString::new());
        ui.set_editor_otp_entries(ModelRc::default());
        ui.set_editor_title(title.into());
        self.view.borrow_mut().editor = Some(super::EditorState {
            target,
            link: route,
            json: settings,
            raw: true,
        });
        self.je_sync_editor();
    }

    /// `RawRouteItem::accept`: the route must be an object; schema problems ask "Save anyway?" first.
    pub(super) fn je_raw_route_accepted(&self, force: bool) {
        let Some(ui) = self.ui.upgrade() else { return };
        let Some((target, link, json)) = self
            .view
            .borrow()
            .editor
            .as_ref()
            .filter(|e| e.raw)
            .map(|e| (e.target, e.link.clone(), e.json.clone()))
        else {
            return;
        };
        let text = ui.get_editor_text().to_string();
        let (route, settings) = if ui.get_editor_mode() == 0 {
            (text, json)
        } else {
            (link, text)
        };
        let mut body = match serde_json::from_str::<serde_json::Value>(&settings) {
            Ok(serde_json::Value::Object(o)) => o,
            Ok(_) => {
                return ui
                    .set_editor_error(tr("The routing profile must be a JSON object.").into());
            }
            Err(e) => return ui.set_editor_error(format!("Not valid JSON: {e}").into()),
        };
        if !matches!(
            throne_model::qtjson::parse(&route),
            Ok(serde_json::Value::Object(_))
        ) {
            return ui.set_editor_error(tr("The route must be a valid JSON object").into());
        }
        if !force {
            let problems = route_validator()
                .map(|v| je::check(&route, Some(v.as_ref())).0)
                .unwrap_or_default()
                .iter()
                .filter(|i| i.severity == Severity::Error)
                .count();
            if problems > 0 {
                let text = tr("The route has %n schema problem(s), and the core will likely refuse to start with it. Save anyway?")
                    .replace("%n", &problems.to_string());
                return self.confirm(&text, "je:save_anyway");
            }
        }
        body.insert("raw_route".into(), route.into());
        if target == EditTarget::NewRoute {
            body.insert("kind".into(), "raw".into());
        }
        self.route_editor_accepted(target, &serde_json::Value::Object(body).to_string());
    }
}
