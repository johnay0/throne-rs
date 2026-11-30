//! The window's side of 1.4.5's routing-profile editor (`RouteItem`, `src/ui/setting/RouteItem.cpp`, and the
//! pages under `src/ui/setting/route/`). The working copy and every edit are
//! `throne_model::route_edit::editor`; this module keeps what the widgets kept (the selection, the filter, the
//! inline field, the open drawers, the Then picker, the questions) and fills `RouteEditorView`.
//!
//! Every control is a `redit:` action, so `THRONE_GUI_ACTION` drives it too, for example `redit:new_rule`,
//! `redit:add_condition:domain_suffix`, `redit:commit:<serial>:example.com`, `redit:picker_open`,
//! `redit:picker_search:direct`, `redit:picker_pick:<row>`, `redit:select:<row>`, `redit:quick_add:<line>`,
//! `redit:tab:<n>` and `redit:save`; `redit:settings_key:<key>:<value>` sets an open settings dialog's field.

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Mutex;

use crate::ui::{Model, ModelRc, SharedString, VecModel};
use throne_db::Database;
use throne_model::route::{BLOCK_ID, DIRECT_ID, PROXY_ID, WARP_BYPASS_ID};
use throne_model::route_edit::editor::{
    self as ed, Editor, Entry, Names, PickerItem, RowKind, RuleIssue, Then,
};
use throne_model::route_edit::{RouteDraft, RouteEnv, SimpleAction, rule_type};
use throne_model::{Profile, RouteRule};

use super::Ctx;
use crate::i18n::tr;
use crate::{
    ReChip, ReChipLine, ReDns, ReEndpointPane, ReEndpointRow, ReEntry, ReHeader, ReIssue, ReLeaf,
    ReMenuItem, RePickerRow, ReQuickPane, ReRow, ReRulePane, RouteEditorView,
};

/// The Final Exit choices, in the combo box's order.
const FINAL_EXITS: [i64; 4] = [PROXY_ID, DIRECT_ID, BLOCK_ID, WARP_BYPASS_ID];

/// What a question's accept button does.
#[derive(Clone)]
enum Ask {
    DeleteRule(u64),
    ClearList(u64),
    RemoveEndpoint(i64),
    InnerHopsOff(i64),
    Discard,
    Fetch,
}

/// `RouteRuleEditor::Inline`: the open field of one condition.
struct Inline {
    attr: String,
    replacing: Option<String>,
    /// What it shows when (re)built: the value being replaced, or the lines that failed.
    text: String,
    error: String,
}

/// Where the profile goes on Save.
#[derive(Clone, Copy, PartialEq)]
enum Target {
    Edit(i64),
    New,
}

struct State {
    editor: Editor,
    names: Names,
    target: Target,
    tab: i32,
    /// The first rule of the selected row.
    selected: Option<u64>,
    filter: String,
    drop_gap: i32,
    // The rule editor.
    pending: Vec<String>,
    inline: Option<Inline>,
    serial: i32,
    options_open: bool,
    json_open: bool,
    picker: Option<(String, usize)>,
    // The quick list editor.
    entry_selected: i32,
    add_error: String,
    add_rest: String,
    // The dialog's boxes.
    ask: Option<(String, String, String, String, Ask)>,
    note: Option<(String, String)>,
    preview: Option<(String, String, String)>,
    fetching: i32,
    /// `routeItemEndpointCandidates`: label and id, by label.
    candidates: Vec<(String, i64)>,
    // Models kept across renders, so their fields keep what is typed; each is replaced when it must show
    // other values (another rule, a fetch, a DNS mode).
    header: Rc<VecModel<ReHeader>>,
    rule_pane: (Option<u64>, Rc<VecModel<ReRulePane>>),
    quick_pane: (Option<u64>, Rc<VecModel<ReQuickPane>>),
    dns: Rc<VecModel<ReDns>>,
    rows: Rc<VecModel<ReRow>>,
}

thread_local! {
    static STATE: RefCell<Option<State>> = const { RefCell::new(None) };
}

/// The routing profile this editor saves back on OK (`EditLock(Routes, id)`); none for a new one.
pub(super) fn locked_route() -> Option<i64> {
    STATE.with(|s| {
        s.try_borrow().ok().and_then(|s| match s.as_ref()?.target {
            Target::Edit(id) => Some(id),
            Target::New => None,
        })
    })
}

/// The result of a Preview or Fetch now, handed from the worker to the window.
type Fetched = (bool, Result<(RouteDraft, String), String>);
static FETCHED: Mutex<Option<Fetched>> = Mutex::new(None);

fn with<T>(f: impl FnOnce(&mut State) -> T) -> Option<T> {
    STATE.with(|s| s.borrow_mut().as_mut().map(f))
}

fn bool_arg(s: &str) -> bool {
    s == "1" || s == "true"
}

fn issue(text: String, error: bool) -> ReIssue {
    ReIssue {
        role: if text.is_empty() {
            "".into()
        } else if error {
            "danger".into()
        } else {
            "warning".into()
        },
        text: text.into(),
    }
}

fn model<T: Clone + 'static>(items: Vec<T>) -> ModelRc<T> {
    ModelRc::new(VecModel::from(items))
}

fn strings(items: Vec<String>) -> ModelRc<SharedString> {
    model(items.into_iter().map(SharedString::from).collect())
}

/// `outbound->DisplayName()`.
fn display_name(p: &Profile) -> String {
    throne_model::autoselector::display_name(&p.outbound)
}

/// `outbound->DisplayType()`.
fn display_type(p: &Profile) -> String {
    throne_model::group_order::display_type(p)
}

/// `ruleEditorSelectData`'s choices for a select setting: (label, stored value), the rule's own value added
/// when the list lacks it.
fn select_options(attr: &str, current: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = match attr {
        "method" => vec![
            (tr("Default"), String::new()),
            (tr("Drop"), "drop".into()),
            (tr("Reply"), "reply".into()),
        ],
        "strategy" => ed::values_for("strategy")
            .into_iter()
            .map(|v| {
                let label = match v {
                    "" => "Default",
                    "ipv4_only" => "IPv4 only",
                    "ipv6_only" => "IPv6 only",
                    "prefer_ipv4" => "Prefer IPv4",
                    "prefer_ipv6" => "Prefer IPv6",
                    other => other,
                };
                (tr(label), v.to_owned())
            })
            .collect(),
        _ => ed::values_for(attr)
            .into_iter()
            .map(|v| {
                let label = if v.is_empty() {
                    tr("Default method")
                } else {
                    v.to_owned()
                };
                (label, v.to_owned())
            })
            .collect(),
    };
    if !out.iter().any(|(_, v)| v == current) {
        out.push((current.to_owned(), current.to_owned()));
    }
    out
}

/// The value a select setting shows (`loadThenSection`).
fn select_current(rule: &RouteRule, attr: &str) -> String {
    match attr {
        "method" => {
            let m = rule.reject_method.trim().to_lowercase();
            if m == "default" { String::new() } else { m }
        }
        "strategy" => rule.strategy.trim().to_owned(),
        _ => rule.tls_spoof_method.trim().to_owned(),
    }
}

/// The Fragment TLS choices: handshake and records bits; both only where route-options does not refuse them.
fn fragment_modes(rule: &RouteRule) -> Vec<(String, u8)> {
    let mode = u8::from(rule.tls_fragment) | (u8::from(rule.tls_record_fragment) << 1);
    let mut out = vec![(tr("Off"), 0), (tr("Handshake"), 1), (tr("Records"), 2)];
    if mode == 3 || ed::then_of(rule) != Then::RouteOptions {
        out.push((tr("Handshake + Records"), 3));
    }
    out
}

/// Chips laid out in lines of about this many characters (Qt's `FlowLayout` wraps by width).
const LINE_CHARS: usize = 46;

impl State {
    fn env<'a>(db: &'a Database, path: &std::path::Path) -> crate::headless::RouteEnv<'a> {
        crate::headless::RouteEnv::new(db, path)
    }

    fn rows(&self) -> Vec<ed::Row> {
        self.editor.rows()
    }

    fn selected_row(&self) -> Option<usize> {
        self.selected.and_then(|k| self.editor.row_of(k))
    }

    /// The rows the filter leaves (`setFilter` with each row's haystack).
    fn shown(&self, env: &dyn RouteEnv) -> Vec<bool> {
        let needle = self.filter.trim().to_lowercase();
        self.rows()
            .iter()
            .map(|r| needle.is_empty() || self.look(env, r).1.to_lowercase().contains(&needle))
            .collect()
    }

    /// `computeLook`: the row, and what the filter searches.
    fn look(&self, env: &dyn RouteEnv, row: &ed::Row) -> (ReRow, String) {
        let rules = &self.editor.rules;
        let mut look = ReRow::default();
        let mut hay: Vec<String> = Vec::new();
        match row.kind {
            RowKind::QuickList => {
                let entries = ed::entries(env, rules, row.first, row.count);
                let any_on = rules
                    .iter()
                    .skip(row.first)
                    .take(row.count)
                    .any(|r| !r.rule.disabled);
                let then = ed::then_of_list(row.list);
                look.title = tr("Quick list").into();
                look.suffix = format!(
                    " · {}",
                    match entries.len() {
                        0 => tr("empty"),
                        1 => tr("1 entry"),
                        n => format!("{n} entries"),
                    }
                )
                .into();
                look.muted_title = true;
                look.italic = true;
                let summary = ed::summary(&entries);
                look.summary = if any_on {
                    summary
                } else {
                    format!("Off · {summary}")
                }
                .into();
                look.pill = tr(ed::then_label(then)).into();
                look.tone = ed::tone_of(then).key().into();
                look.dimmed = entries.is_empty() || !any_on;
                look.checkable = true;
                look.checked = any_on;
                hay.push(look.pill.to_string());
                for e in &entries {
                    hay.push(e.value.clone());
                    if !look.error
                        && let Some((true, m)) = &e.issue
                        && !m.is_empty()
                    {
                        look.error = true;
                        look.issue = format!("Entry \"{}\": {m}", e.value).into();
                    }
                }
            }
            RowKind::Endpoint => {
                let rule = &rules[row.first].rule;
                look.title = tr("Endpoint").into();
                look.muted_title = true;
                look.italic = true;
                look.endpoint = true;
                look.summary = self.endpoint_summary(env, rule.outbound_id).into();
                look.pill = ed::rule_then_label(&self.names, rule).into();
                look.tone = ed::rule_tone(&self.names, rule).key().into();
                hay.push(look.pill.to_string());
            }
            RowKind::Rule => {
                let rule = &rules[row.first].rule;
                let summary = ed::rule_summary(rule);
                let named = !rule.name.trim().is_empty();
                look.title = if named {
                    rule.name.clone()
                } else {
                    summary.clone()
                }
                .into();
                look.muted_title = !named;
                look.summary = if rule.disabled {
                    format!("Off · {summary}")
                } else {
                    summary
                }
                .into();
                look.pill = ed::rule_then_label(&self.names, rule).into();
                look.tone = ed::rule_tone(&self.names, rule).key().into();
                look.dimmed = rule.disabled;
                look.checkable = true;
                look.checked = !rule.disabled;
                if let Some(i) = ed::rule_problems(env, rule).into_iter().find(|i| i.error) {
                    look.error = true;
                    look.issue = i.message.into();
                }
                for attr in ed::set_conditions(rule) {
                    hay.extend(ed::values_of(rule, &attr));
                }
                hay.push(look.pill.to_string());
            }
        }
        hay.push(look.title.to_string());
        hay.push(look.summary.to_string());
        (look, hay.join("\n"))
    }

    /// `ruleListEndpointSummary`.
    fn endpoint_summary(&self, env: &dyn RouteEnv, id: i64) -> String {
        if let Some(owner) = self.editor.inner_hop_owner(env, id) {
            return format!(
                "Inner hop of {}, from the Endpoints tab",
                self.names.name(owner)
            );
        }
        match env.profile(id) {
            Some(p) => format!("{} endpoint, from the Endpoints tab", display_type(&p)),
            None => tr("From the Endpoints tab"),
        }
    }

    /// Selects the row holding `key` (or nothing); a rule loaded anew drops its unfilled conditions.
    fn select(&mut self, _env: &dyn RouteEnv, key: Option<u64>) {
        let key = key.filter(|k| self.editor.row_of(*k).is_some());
        if key != self.selected {
            self.pending.clear();
            self.inline = None;
            self.picker = None;
            self.entry_selected = -1;
            self.add_error.clear();
            self.add_rest.clear();
            self.options_open = key
                .and_then(|k| self.editor.rule(k))
                .is_some_and(|r| ed::OPTION_ATTRS.iter().any(|a| ed::is_set(r, a)));
        }
        self.selected = key;
    }

    /// `neighbourOf`: the first rule of the nearest shown row after `row`, else before it.
    fn neighbour(&self, env: &dyn RouteEnv, row: usize) -> Option<u64> {
        let shown = self.shown(env);
        (row + 1..shown.len())
            .chain((0..row).rev())
            .find(|i| shown[*i])
            .and_then(|i| self.editor.first_key(i))
    }

    // ---- the inline field ----

    fn current_rule(&mut self) -> Option<&mut RouteRule> {
        let key = self.selected?;
        self.editor.rule_mut(key)
    }

    /// `startInline`.
    fn start_inline(&mut self, env: &dyn RouteEnv, attr: &str, replacing: Option<String>) {
        if let Some(open) = &self.inline {
            if !open.text.trim().is_empty() {
                let text = open.text.clone();
                self.commit_inline(env, &text, false);
                if self.inline.is_some() {
                    return;
                }
            } else {
                self.drop_inline();
            }
        }
        self.inline = Some(Inline {
            attr: attr.to_owned(),
            text: replacing.clone().unwrap_or_default(),
            replacing,
            error: String::new(),
        });
    }

    /// Closes the field; a condition just added and still empty goes with it (`cancelInline`).
    fn drop_inline(&mut self) {
        let Some(open) = self.inline.take() else {
            return;
        };
        let empty = self
            .selected
            .and_then(|k| self.editor.rule(k))
            .is_some_and(|r| {
                ed::values_of(r, &open.attr)
                    .iter()
                    .all(|v| v.trim().is_empty())
            });
        if empty {
            self.pending.retain(|a| *a != open.attr);
        }
    }

    /// `commitInline`.
    fn commit_inline(&mut self, env: &dyn RouteEnv, text: &str, keep_open: bool) {
        let Some(open) = self.inline.take() else {
            return;
        };
        let Some(key) = self.selected else { return };
        let Some(rule) = self.editor.rule_mut(key) else {
            return;
        };
        let done = ed::commit_values(env, rule, &open.attr, text, open.replacing.as_deref());
        if done.edited {
            self.pending.retain(|a| *a != open.attr);
        }
        let failed = !done.failed.is_empty();
        if failed || keep_open {
            self.inline = Some(Inline {
                attr: open.attr,
                replacing: if done.replaced { None } else { open.replacing },
                text: done.failed.join("\n"),
                error: done.error,
            });
        }
    }

    /// `pendingIssue`: typed values that failed their check.
    fn pending_issue(&self) -> Option<RuleIssue> {
        let open = self.inline.as_ref().filter(|i| !i.error.is_empty())?;
        let rule = self.editor.rule(self.selected?)?;
        Some(RuleIssue {
            error: !rule.disabled,
            attr: open.attr.clone(),
            message: open.error.clone(),
            value: String::new(),
        })
    }
}

impl Ctx {
    /// Routing Settings' DNS Object "Format" and "Document" (`show_dns_object_editor`).
    pub(super) fn dns_object_button(&self, which: &str) {
        if which == "Document" {
            return self.message("DNS\n\nhttps://sing-box.sagernet.org/configuration/dns/");
        }
        let Some(row) = self.settings_row_of("dns_object") else {
            return;
        };
        let text = self.settings_value("dns_object").unwrap_or_default();
        match throne_model::qtjson::parse(&text) {
            Ok(serde_json::Value::Object(o)) if !o.is_empty() => {
                self.settings_set(row, ed::qt_indented(&o));
                // The text field shows the new text only once its row is drawn again.
                let tab = self.view.borrow().settings.as_ref().map_or(0, |st| st.tab);
                self.settings_tab(tab);
            }
            _ => self.message("Invalid input\n\nThe DNS object is not a valid JSON object"),
        }
    }

    fn re_env(&self) -> Option<(Database, std::path::PathBuf)> {
        Some((self.db()?, self.db_path.clone()))
    }

    /// `ProfileChoices` and the endpoint candidates, read once when the editor opens.
    fn re_names(db: &Database, env: &dyn RouteEnv) -> (Names, Vec<(String, i64)>) {
        let profiles = db.all_profiles().unwrap_or_default();
        let names = profiles
            .iter()
            .map(|p| {
                let name = if p.name().trim().is_empty() {
                    display_name(p)
                } else {
                    p.name().to_owned()
                };
                (p.id, name)
            })
            .collect();
        let groups: Vec<(String, Vec<i64>)> = db
            .groups()
            .unwrap_or_default()
            .into_iter()
            .map(|g| {
                let ids = throne_model::group_order::displayed_profiles(&g);
                (g.name, ids)
            })
            .collect();
        let mut candidates: Vec<(String, i64)> = profiles
            .iter()
            .filter(|p| matches!(p.kind(), "openvpn" | "openconnect" | "chain"))
            .filter(|p| ed::can_be_endpoint(env, p))
            .map(|p| (format!("[{}] {}", display_type(p), display_name(p)), p.id))
            .collect();
        candidates.sort_by_key(|(l, _)| l.to_lowercase());
        (Names::new(names, &groups), candidates)
    }

    /// Opens the editor on a routing profile (`RouteItem::RouteItem`).
    pub(super) fn open_route_editor(&self, draft: &RouteDraft, edit: bool) {
        let Some((db, path)) = self.re_env() else {
            return;
        };
        let env = State::env(&db, &path);
        let (names, candidates) = Self::re_names(&db, &env);
        let editor = Editor::open(&env, draft);
        let state = State {
            editor,
            names,
            target: if edit {
                Target::Edit(draft.id)
            } else {
                Target::New
            },
            tab: 0,
            selected: None,
            filter: String::new(),
            drop_gap: -1,
            pending: Vec::new(),
            inline: None,
            serial: 0,
            options_open: false,
            json_open: false,
            picker: None,
            entry_selected: -1,
            add_error: String::new(),
            add_rest: String::new(),
            ask: None,
            note: None,
            preview: None,
            fetching: 0,
            candidates,
            header: Rc::new(VecModel::default()),
            rule_pane: (None, Rc::new(VecModel::default())),
            quick_pane: (None, Rc::new(VecModel::default())),
            dns: Rc::new(VecModel::default()),
            rows: Rc::new(VecModel::default()),
        };
        STATE.with(|s| *s.borrow_mut() = Some(state));
        self.re_render(true, true);
        if let Some(ui) = self.ui.upgrade() {
            ui.set_route_editor_open(true);
        }
    }

    fn re_close(&self) {
        STATE.with(|s| *s.borrow_mut() = None);
        if let Some(ui) = self.ui.upgrade() {
            ui.set_route_editor_open(false);
        }
    }

    /// A `redit:` action.
    pub(super) fn route_editor_action(&self, cmd: &str) {
        // A field losing focus as the view replaces it reports while the view is being set: later, then.
        if cmd.starts_with("blur:") {
            let (ctx, cmd) = (self.clone(), format!("later_{cmd}"));
            crate::ui::Timer::single_shot(std::time::Duration::ZERO, move || {
                ctx.route_editor_action(&cmd);
            });
            return;
        }
        let cmd = cmd.strip_prefix("later_").unwrap_or(cmd);
        // Tests: a settings field set by its key, as typing would (`redit:settings_key:<key>:<value>`).
        if let Some(rest) = cmd.strip_prefix("settings_key:")
            && cfg!(debug_assertions)
        {
            let (key, value) = rest.split_once(':').unwrap_or((rest, ""));
            if let Some(row) = self.settings_row_of(key) {
                self.settings_set(row, value.replace("\\n", "\n"));
            }
            return;
        }
        let Some((db, path)) = self.re_env() else {
            return;
        };
        let env = State::env(&db, &path);
        let (verb, rest) = cmd.split_once(':').unwrap_or((cmd, ""));
        let num = || rest.parse::<i64>().unwrap_or(-1);
        let (mut header, mut dns) = (false, false);
        match verb {
            "save" => return self.re_save(&db, &env),
            "cancel" => {
                let changed = with(|s| s.editor.changed(&env)).unwrap_or(false);
                if !changed {
                    return self.re_close();
                }
                with(|s| {
                    s.ask = Some((
                        tr("Unsaved changes"),
                        tr("Discard the changes to this routing profile?"),
                        tr("Discard"),
                        tr("Keep editing"),
                        Ask::Discard,
                    ))
                });
            }
            "ask" => {
                let Some(Some((.., what))) = with(|s| s.ask.take()) else {
                    return;
                };
                if rest == "1" {
                    match self.re_answer(&env, what) {
                        Some(true) => return self.re_close(),
                        Some(false) => {}
                        None => return,
                    }
                }
            }
            "note_close" => {
                with(|s| s.note = None);
            }
            "preview_close" => {
                with(|s| s.preview = None);
            }
            "fetched" => header = self.re_fetched(&db, &path, &env),
            "fetch" => return self.re_fetch(&env, rest == "1"),
            "tab" => {
                with(|s| {
                    s.tab = num() as i32;
                    s.picker = None;
                });
            }
            "profile_name" => {
                with(|s| s.editor.name = rest.to_owned());
            }
            "url" => {
                with(|s| s.editor.remote_url = rest.to_owned());
            }
            "auto_update" => {
                with(|s| s.editor.auto_update = bool_arg(rest));
            }
            "default" => {
                with(|s| {
                    s.editor.default_outbound =
                        FINAL_EXITS.get(num() as usize).copied().unwrap_or(PROXY_ID)
                });
            }
            "dns_custom" => {
                with(|s| s.editor.set_dns_custom(&env, bool_arg(rest)));
                dns = true;
            }
            "dns_text" => {
                let (which, text) = rest.split_once(':').unwrap_or((rest, ""));
                with(|s| match which {
                    "remote" => s.editor.dns.remote_dns = text.to_owned(),
                    _ => s.editor.dns.direct_dns = text.to_owned(),
                });
            }
            "dns_flag" => {
                let (which, on) = rest.split_once(':').unwrap_or((rest, ""));
                let on = bool_arg(on);
                with(|s| {
                    let d = &mut s.editor.dns;
                    match which {
                        "remote_v6" => d.remote_dns_disable_ipv6 = on,
                        "direct_v6" => d.direct_dns_disable_ipv6 = on,
                        "routing" => d.enable_dns_routing = on,
                        "fakeip" => d.fake_dns = on,
                        _ => d.fakeip_disable_ipv6 = on,
                    }
                });
                dns = which == "fakeip";
            }
            "dns_final" => {
                with(|s| {
                    s.editor.dns.dns_final_out = if num() == 1 { "direct" } else { "remote" }.into()
                });
            }
            "endpoint_add" => {
                with(|s| {
                    let used: Vec<i64> = s.editor.endpoints.iter().map(|r| r.profile_id).collect();
                    let free: Vec<i64> = s
                        .candidates
                        .iter()
                        .filter(|(_, id)| !used.contains(id))
                        .map(|(_, id)| *id)
                        .collect();
                    if let Some(id) = free.get(num() as usize) {
                        s.editor.add_endpoint(&env, *id);
                    }
                });
            }
            "endpoint_remove" => {
                with(|s| s.editor.remove_endpoint(&env, num()));
            }
            "endpoint_inner" => {
                let (id, on) = rest.split_once(':').unwrap_or((rest, ""));
                let id = id.parse().unwrap_or(-1);
                with(|s| s.editor.set_inner_hops(&env, id, bool_arg(on)));
            }
            _ => {
                if !self.re_rules_action(&env, verb, rest) {
                    return;
                }
            }
        }
        self.re_render(header, dns);
    }

    /// The Rules tab's actions; false when nothing needs drawing again.
    fn re_rules_action(&self, env: &dyn RouteEnv, verb: &str, rest: &str) -> bool {
        let num = || rest.parse::<i64>().unwrap_or(-1);
        with(|s| {
            match verb {
                "filter" => s.filter = rest.to_owned(),
                "select" => {
                    let key = usize::try_from(num())
                        .ok()
                        .and_then(|r| s.editor.first_key(r));
                    s.select(env, key);
                }
                "step" => {
                    let shown = s.shown(env);
                    let rows: Vec<usize> = (0..shown.len()).filter(|i| shown[*i]).collect();
                    let at = s
                        .selected_row()
                        .and_then(|r| rows.iter().position(|x| *x == r));
                    let next = match at {
                        None => rows.first().copied(),
                        Some(i) => {
                            let j = (i as i64 + num()).clamp(0, rows.len() as i64 - 1) as usize;
                            rows.get(j).copied()
                        }
                    };
                    if let Some(r) = next {
                        let key = s.editor.first_key(r);
                        s.select(env, key);
                    }
                }
                "toggle" | "toggle_selected" => {
                    let row = if verb == "toggle" {
                        usize::try_from(num()).ok()
                    } else {
                        s.selected_row()
                    };
                    if let Some(row) = row {
                        let off = s.editor.row_disabled(row);
                        s.editor.set_row_disabled(row, !off);
                    }
                }
                "new_rule" => {
                    let key = s.editor.add_rule(s.selected_row());
                    // The new row must show, and a filter would hide it.
                    s.filter.clear();
                    s.select(env, Some(key));
                }
                "duplicate" => {
                    if let Some(key) = s.selected_row().and_then(|r| s.editor.duplicate_row(r)) {
                        s.select(env, Some(key));
                    }
                }
                "delete" => re_ask_delete(s, env),
                "move_top" | "move_bottom" | "move_selected" => {
                    let rows = s.rows().len();
                    if let Some(row) = s.selected_row() {
                        let to = match verb {
                            "move_top" => 0,
                            "move_bottom" => rows.saturating_sub(1),
                            _ if !s.filter.trim().is_empty() => row,
                            _ => (row as i64 + num()).clamp(0, rows as i64 - 1) as usize,
                        };
                        s.editor.move_row(row, to);
                    }
                }
                "drag" | "drop" => {
                    let (row, dy) = rest.split_once(':').unwrap_or((rest, "0"));
                    let row: usize = row.parse().unwrap_or(0);
                    let dy: f32 = dy.parse().unwrap_or(0.0);
                    let count = s.rows().len();
                    // The gap the pointer is over: 0..=count, count being the one above "Everything else".
                    let centre = row as f32 + 0.5 + dy / ROW_HEIGHT;
                    let gap = (centre.round() as i64).clamp(0, count as i64) as usize;
                    if verb == "drag" {
                        s.drop_gap = gap as i32;
                    } else {
                        s.drop_gap = -1;
                        let to = if gap > row { gap - 1 } else { gap };
                        if to != row && s.filter.trim().is_empty() {
                            s.editor.move_row(row, to);
                        }
                    }
                }
                // The rule editor.
                "name" => {
                    if let Some(r) = s.current_rule() {
                        r.name = rest.to_owned();
                    }
                }
                "invert" => {
                    if let Some(r) = s.current_rule() {
                        r.invert = bool_arg(rest);
                    }
                }
                "add_condition" => {
                    let Some(r) = s.current_rule() else {
                        return true;
                    };
                    let has = ed::is_set(r, rest);
                    if ed::is_bool(rest) {
                        if !has {
                            ed::set_value(r, rest, "true");
                        }
                    } else {
                        if !has && !s.pending.iter().any(|a| a == rest) {
                            s.pending.push(rest.to_owned());
                        }
                        if !ed::is_select(rest) {
                            s.start_inline(env, rest, None);
                        }
                    }
                }
                "add_value" => s.start_inline(env, rest, None),
                "edit_value" => {
                    let (attr, i) = rest.split_once(':').unwrap_or((rest, ""));
                    let value = s.selected.and_then(|k| s.editor.rule(k)).and_then(|r| {
                        ed::values_of(r, attr)
                            .get(i.parse::<usize>().ok()?)
                            .cloned()
                    });
                    if let Some(v) = value {
                        s.start_inline(env, attr, Some(v));
                    }
                }
                "remove_value" => {
                    let (attr, i) = rest.split_once(':').unwrap_or((rest, ""));
                    if let Some(r) = s.current_rule() {
                        let value = ed::values_of(r, attr)
                            .get(i.parse::<usize>().unwrap_or(usize::MAX))
                            .cloned()
                            .unwrap_or_default();
                        ed::remove_value(r, attr, &value);
                        s.pending.retain(|a| a != attr);
                    }
                }
                // The process picker's programs for a process condition (`chooseApps`).
                "pick_values" => {
                    let (attr, text) = rest.split_once(':').unwrap_or((rest, ""));
                    if let Some(r) = s.current_rule() {
                        ed::commit_values(env, r, attr, text, None);
                        s.pending.retain(|a| a != attr);
                    }
                }
                "select_value" => {
                    let (attr, value) = rest.split_once(':').unwrap_or((rest, ""));
                    if let Some(r) = s.current_rule() {
                        ed::set_value(r, attr, value);
                        s.pending.retain(|a| a != attr);
                    }
                }
                "commit" | "blur" | "cancel_inline" => {
                    let (serial, text) = rest.split_once(':').unwrap_or((rest, ""));
                    if serial.parse::<i32>().ok() != Some(s.serial) || s.inline.is_none() {
                        return false;
                    }
                    let replacing = s.inline.as_ref().is_some_and(|i| i.replacing.is_some());
                    match verb {
                        "commit" if replacing || !text.trim().is_empty() => {
                            s.commit_inline(env, text, !replacing)
                        }
                        "blur" if !text.trim().is_empty() => s.commit_inline(env, text, false),
                        _ => s.drop_inline(),
                    }
                }
                "method" | "strategy" | "spoof_method" => {
                    let attr = if verb == "spoof_method" {
                        "tls_spoof_method"
                    } else {
                        verb
                    };
                    if let Some(r) = s.current_rule() {
                        let options = select_options(attr, &select_current(r, attr));
                        if let Some((_, v)) = options.get(num() as usize) {
                            ed::set_value(r, attr, v);
                        }
                    }
                }
                "no_drop" | "sniff_override" => {
                    let attr = if verb == "no_drop" {
                        "no_drop"
                    } else {
                        "override_destination"
                    };
                    if let Some(r) = s.current_rule() {
                        ed::set_value(r, attr, if bool_arg(rest) { "true" } else { "false" });
                    }
                }
                "text" => {
                    let (attr, text) = rest.split_once(':').unwrap_or((rest, ""));
                    if let Some(r) = s.current_rule() {
                        ed::set_value(r, attr, text);
                    }
                }
                "fragment" => {
                    let Some(key) = s.selected else { return true };
                    let Some(r) = s.editor.rule(key) else {
                        return true;
                    };
                    if let Some((_, mode)) = fragment_modes(r).get(num() as usize) {
                        s.editor.set_fragment(key, mode & 1 != 0, mode & 2 != 0);
                    }
                }
                "options" => s.options_open = bool_arg(rest),
                "json" => s.json_open = bool_arg(rest),
                "picker_open" => {
                    s.picker = Some((String::new(), usize::MAX));
                    re_picker_fix(s);
                }
                "picker_close" => s.picker = None,
                "picker_search" => {
                    s.picker = Some((rest.to_owned(), usize::MAX));
                    re_picker_fix(s);
                }
                "picker_move" => {
                    let items = re_picker_items(s);
                    if let Some((_, current)) = s.picker.as_mut() {
                        let options: Vec<usize> = (0..items.len())
                            .filter(|i| matches!(items[*i], PickerItem::Option { .. }))
                            .collect();
                        if let Some(at) = options.iter().position(|i| i == current) {
                            let j = (at as i64 + num()).clamp(0, options.len() as i64 - 1);
                            *current = options[j as usize];
                        }
                    }
                }
                "picker_pick" => {
                    let items = re_picker_items(s);
                    if let (Some(key), Some(PickerItem::Option { then, profile, .. })) =
                        (s.selected, items.get(num() as usize))
                    {
                        s.editor.pick_then(key, *then, *profile);
                    }
                    s.picker = None;
                }
                // The quick list editor.
                "quick_add" => re_quick_add(s, env, rest),
                "entry_select" => s.entry_selected = num() as i32,
                "entry_remove" | "entry_edit" => {
                    let Some(row) = s.selected_row() else {
                        return true;
                    };
                    let entries = s.editor.quick_entries(env, row);
                    let Some(entry) = entries.get(num() as usize).cloned() else {
                        return true;
                    };
                    s.editor.quick_remove(&entry);
                    if verb == "entry_edit" {
                        s.add_rest = format!("{}:{}", entry.prefix, entry.value);
                        // The add field shows it: a new pane.
                        s.quick_pane.0 = None;
                        s.entry_selected = -1;
                    } else if s.entry_selected > num() as i32 {
                        s.entry_selected -= 1;
                    }
                }
                _ => return false,
            }
            true
        })
        .unwrap_or(false)
    }

    /// Runs the accepted question; `Some(true)` closes the editor.
    fn re_answer(&self, env: &dyn RouteEnv, what: Ask) -> Option<bool> {
        match what {
            Ask::Discard => return Some(true),
            Ask::Fetch => {
                self.re_start_fetch(env, true);
                return None;
            }
            Ask::DeleteRule(key) => {
                with(|s| {
                    let row = s.editor.row_of(key)?;
                    let next = s.neighbour(env, row);
                    s.editor.delete_rule(key);
                    s.select(env, next);
                    Some(())
                });
            }
            Ask::ClearList(key) => {
                with(|s| {
                    let row = s.editor.row_of(key)?;
                    s.editor.clear_quick_list(row);
                    Some(())
                });
            }
            Ask::RemoveEndpoint(id) => {
                with(|s| s.editor.remove_endpoint(env, id));
            }
            Ask::InnerHopsOff(owner) => {
                with(|s| s.editor.set_inner_hops(env, owner, false));
            }
        }
        Some(false)
    }

    /// `fetchRemote`: the URL checked, then the question when fetched rules would replace edited ones.
    fn re_fetch(&self, env: &dyn RouteEnv, apply: bool) {
        let url = with(|s| s.editor.remote_url.trim().to_owned()).unwrap_or_default();
        if throne_model::validation::url(&url, &["http", "https"], true).is_some() {
            with(|s| s.note = Some((tr("Invalid URL"), tr("Enter a valid http(s) URL first."))));
            return self.re_render(false, false);
        }
        let ask = apply && with(|s| s.editor.has_remote_rules()).unwrap_or(false);
        if ask {
            with(|s| {
                s.ask = Some((
                    tr("Fetch from remote"),
                    tr(
                        "This will replace the rules that came from the URL, edits to them included, with the ones fetched now. Rules added here are kept. Continue?",
                    ),
                    tr("Yes"),
                    tr("No"),
                    Ask::Fetch,
                ))
            });
            return self.re_render(false, false);
        }
        self.re_start_fetch(env, apply);
    }

    fn re_start_fetch(&self, env: &dyn RouteEnv, apply: bool) {
        let Some(target) = with(|s| {
            s.fetching = if apply { 2 } else { 1 };
            let url = s.editor.remote_url.trim().to_owned();
            s.editor.fetch_target(env, &url)
        }) else {
            return;
        };
        self.re_render(false, false);
        let (db_path, weak) = (self.db_path.clone(), self.ui.clone());
        self.rt.spawn_blocking(move || {
            let mut target = target;
            let result = match Database::open(&db_path) {
                Ok(db) => crate::routes_remote::update_profile(&db, &db_path, &mut target)
                    .map(|warnings| (target, warnings)),
                Err(e) => Err(e.to_string()),
            };
            *FETCHED.lock().expect("fetched") = Some((apply, result));
            let _ = weak.upgrade_in_event_loop(|ui| ui.invoke_action("redit:fetched".into()));
        });
    }

    /// The worker's result: the rules taken over, or the preview shown; true when the header changed.
    fn re_fetched(&self, db: &Database, path: &std::path::Path, env: &dyn RouteEnv) -> bool {
        let Some((apply, result)) = FETCHED.lock().expect("fetched").take() else {
            return false;
        };
        with(|s| {
            s.fetching = 0;
            let (mut target, warnings) = match result {
                Ok(r) => r,
                Err(e) => {
                    s.note = Some((tr("Could not fetch routing profile"), e));
                    return false;
                }
            };
            let count = target.rules.iter().filter(|r| r.remote).count();
            if apply {
                s.editor.apply_fetched(env, &target);
                s.select(env, None);
                let msg = format!("Loaded {count} rule(s) from the remote URL.");
                s.note = Some(if warnings.is_empty() {
                    (tr("Fetched"), msg)
                } else {
                    (
                        tr("Fetched with warnings"),
                        format!("{msg}\n\n{}", warnings.trim()),
                    )
                });
                return true;
            }
            // Only what the URL serves: the local rules and endpoints merged into the copy are not part of it.
            target.rules.retain(|r| r.remote);
            target.endpoint_profile_ids.clear();
            target.inner_hop_endpoint_ids.clear();
            let share = crate::routes_remote::ShareDb::new(db, path, -1);
            let (obj, _) = throne_model::route_share::to_share_object(&share, &target);
            let text =
                serde_json::to_string_pretty(&serde_json::Value::Object(obj)).unwrap_or_default();
            let name = if target.name.is_empty() {
                tr("(unnamed)")
            } else {
                target.name.clone()
            };
            s.preview = Some((
                format!("{name} — {count} rule(s)"),
                warnings.trim().to_owned(),
                text,
            ));
            false
        })
        .unwrap_or(false)
    }

    /// `RouteItem::accept`: the checks, then the save (`RouteService::Commit` / `Save`).
    fn re_save(&self, db: &Database, env: &dyn RouteEnv) {
        let checked = with(|s| {
            let mut issues = s.editor.issues(env);
            if let (Some(p), Some(key)) = (s.pending_issue(), s.selected) {
                let row = s.editor.row_of(key).unwrap_or(0);
                let name = s
                    .editor
                    .rule(key)
                    .map(|r| r.name.clone())
                    .unwrap_or_default();
                let at = issues
                    .iter()
                    .position(|i| i.rule_key == Some(key))
                    .unwrap_or(issues.len());
                issues.insert(
                    at,
                    ed::FormIssue {
                        error: p.error,
                        label: format!(
                            "Rule {} \"{name}\" › {}",
                            row + 1,
                            ed::condition_label(&p.attr)
                        ),
                        message: p.message,
                        rule_key: Some(key),
                        attr: p.attr,
                        value: String::new(),
                    },
                );
            }
            let errors: Vec<&ed::FormIssue> = issues.iter().filter(|i| i.error).collect();
            let Some(first) = errors.first() else {
                return Ok(());
            };
            // `reveal`: the first error's place, then the summary (`summarize`).
            match (first.rule_key, first.label.as_str()) {
                (Some(key), _) => {
                    s.tab = 0;
                    if !s.shown(env)[s.editor.row_of(key).unwrap_or(0)] {
                        s.filter.clear();
                    }
                    let row = s.editor.row_of(key);
                    let first_key = row.and_then(|r| s.editor.first_key(r));
                    s.select(env, first_key);
                }
                (None, "Remote DNS" | "Direct DNS") => s.tab = 2,
                _ => {}
            }
            const SHOWN: usize = 8;
            let mut text = format!(
                "{}\n\n{}",
                tr("Fix these before saving:"),
                errors
                    .iter()
                    .take(SHOWN)
                    .map(|i| format!("• {}: {}", i.label, i.message))
                    .collect::<Vec<_>>()
                    .join("\n")
            );
            if errors.len() > SHOWN {
                text += &format!("\n…and {} more", errors.len() - SHOWN);
            }
            s.note = Some((tr("Invalid input"), text));
            Err(())
        });
        match checked {
            Some(Ok(())) => {}
            Some(Err(())) => return self.re_render(false, false),
            None => return,
        }
        let Some(Some((route, missing, target))) = with(|s| {
            let (route, missing) = s.editor.accept(env);
            Some((route, missing, s.target))
        }) else {
            return;
        };
        let saved = match target {
            Target::Edit(id) => {
                if !db.has_route_profile(id).unwrap_or(false) {
                    self.re_close();
                    return self.message("The routing profile was deleted meanwhile");
                }
                db.save_route_draft(&route).map(|()| id)
            }
            Target::New => {
                let mut route = route;
                db.add_route_draft(&mut route)
            }
        };
        let id = match saved {
            Ok(id) => id,
            Err(e) => {
                with(|s| s.note = Some((tr("Routing Profile"), e.to_string())));
                return self.re_render(false, false);
            }
        };
        self.re_close();
        if missing > 0 {
            self.message(format!(
                "{missing} endpoint profile(s) no longer exist and were removed from this routing profile."
            ));
        }
        // `noteRestartNeeded(Routing)` when the running profile uses this routing profile.
        let running = self.rt.block_on(self.engine.running_profile());
        if crate::routes_remote::running_route_id(db, running) == Some(id) {
            self.set_restart_reasons(vec!["Routing"]);
        }
        self.render_routes();
        self.refresh_labels();
    }

    /// Fills `RouteEditorView`; `header` and `dns` rebuild those parts, dropping what their fields hold.
    fn re_render(&self, header: bool, dns: bool) {
        let Some(ui) = self.ui.upgrade() else { return };
        let Some((db, path)) = self.re_env() else {
            return;
        };
        let env = State::env(&db, &path);
        let global_dns_object = crate::assemble::settings(&db).use_dns_object;
        let view = with(|s| build_view(s, &env, header, dns, global_dns_object));
        if let Some(view) = view {
            ui.set_route_editor_view(view);
        }
    }
}

/// Row height in the Slint list (`RouteEditorMetrics.row-height`).
const ROW_HEIGHT: f32 = 34.0;

fn re_picker_items(s: &State) -> Vec<PickerItem> {
    let Some(rule) = s.selected.and_then(|k| s.editor.rule(k)) else {
        return Vec::new();
    };
    let search = s.picker.as_ref().map(|p| p.0.as_str()).unwrap_or_default();
    ed::picker_items(&s.names, rule, search)
}

/// The highlighted option after a rebuild: the current choice, else the first option.
fn re_picker_fix(s: &mut State) {
    let items = re_picker_items(s);
    let mut row = None;
    for (i, item) in items.iter().enumerate() {
        if let PickerItem::Option { current, .. } = item {
            if row.is_none() || *current {
                row = Some(i);
            }
            if *current {
                break;
            }
        }
    }
    if let Some((_, at)) = s.picker.as_mut() {
        *at = row.unwrap_or(usize::MAX);
    }
}

/// `deleteRow`: the question each kind of row asks first.
fn re_ask_delete(s: &mut State, env: &dyn RouteEnv) {
    let Some(row) = s.selected_row() else { return };
    let Some(r) = s.rows().get(row).copied() else {
        return;
    };
    let key = s.editor.rules[r.first].key;
    match r.kind {
        RowKind::Rule => {
            let name = s.editor.rules[r.first].rule.name.clone();
            s.ask = Some((
                tr("Delete rule"),
                format!("Delete the rule \"{name}\"?"),
                tr("Delete"),
                tr("Cancel"),
                Ask::DeleteRule(key),
            ));
        }
        RowKind::QuickList => {
            let count = s.editor.quick_entries(env, row).len();
            if count == 0 {
                return;
            }
            s.ask = Some((
                tr("Remove all entries"),
                format!(
                    "Remove all {count} entries from the {} list?",
                    ed::list_name(r.list)
                ),
                tr("Remove all entries"),
                tr("Cancel"),
                Ask::ClearList(key),
            ));
        }
        RowKind::Endpoint => {
            let id = s.editor.rules[r.first].rule.outbound_id;
            let title = tr("Endpoint rule");
            if let Some(owner) = s.editor.inner_hop_owner(env, id) {
                s.ask = Some((
                    title,
                    format!(
                        "This rule belongs to \"{}\", an inner hop of the endpoint \"{}\".\n\nStop routing to that endpoint's inner hops?",
                        s.names.name(id),
                        s.names.name(owner)
                    ),
                    tr("Yes"),
                    tr("No"),
                    Ask::InnerHopsOff(owner),
                ));
            } else {
                s.ask = Some((
                    title,
                    format!(
                        "This rule belongs to the endpoint \"{}\" and cannot be deleted on its own.\n\nRemove that endpoint from this routing profile as well?",
                        s.names.name(id)
                    ),
                    tr("Yes"),
                    tr("No"),
                    Ask::RemoveEndpoint(id),
                ));
            }
        }
    }
}

/// `QuickListEditor::submit`: each line added; the lines that fail stay in the field, the first failure under it.
fn re_quick_add(s: &mut State, env: &dyn RouteEnv, text: &str) {
    let Some(first) = s.selected else { return };
    let mut failed = Vec::new();
    let mut first_error = String::new();
    let mut last_added = None;
    for raw in text.split(['\r', '\n', '\u{2028}', '\u{2029}']) {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        match s.editor.quick_add(env, first, line) {
            Ok(()) => last_added = ed::canonical(env, line).ok().flatten(),
            Err(e) => {
                failed.push(line.to_owned());
                if first_error.is_empty() {
                    first_error = e;
                }
            }
        }
    }
    s.add_rest = failed.join("\n");
    s.add_error = first_error;
    if let Some(added) = last_added
        && let Some(row) = s.selected_row()
    {
        let (prefix, value) = added.split_once(':').unwrap_or_default();
        let value = if matches!(prefix, "domain" | "suffix" | "keyword") {
            value.to_lowercase()
        } else {
            value.to_owned()
        };
        s.entry_selected = s
            .editor
            .quick_entries(env, row)
            .iter()
            .position(|e| e.prefix == prefix && e.value == value)
            .map_or(-1, |i| i as i32);
    }
}

fn build_view(
    s: &mut State,
    env: &dyn RouteEnv,
    header: bool,
    dns: bool,
    dns_object: bool,
) -> RouteEditorView {
    let rows = s.rows();
    let shown = s.shown(env);
    let selected_row = s.selected_row();
    // The rows.
    let looks: Vec<ReRow> = rows
        .iter()
        .enumerate()
        .filter(|(i, _)| shown[*i])
        .map(|(i, r)| {
            let mut look = s.look(env, r).0;
            look.number = (i + 1).to_string().into();
            look.row = i as i32;
            look
        })
        .collect();
    s.rows.set_vec(looks);
    // The header and the DNS tab, rebuilt only when asked or still empty.
    if header || s.header.row_count() == 0 {
        s.header = Rc::new(VecModel::from(vec![ReHeader {
            name: s.editor.name.clone().into(),
            url: s.editor.remote_url.clone().into(),
            auto_update: s.editor.auto_update,
        }]));
    }
    let d = &s.editor.dns;
    let dns_errors = |text: &str| {
        if s.editor.dns_custom {
            env.dns_list_problem(text)
        } else {
            String::new()
        }
    };
    let dns_row = ReDns {
        custom: s.editor.dns_custom,
        remote: d.remote_dns.clone().into(),
        remote_v6: d.remote_dns_disable_ipv6,
        direct: d.direct_dns.clone().into(),
        direct_v6: d.direct_dns_disable_ipv6,
        final_index: i32::from(d.dns_final_out == "direct"),
        routing: d.enable_dns_routing,
        fakeip: d.fake_dns,
        fakeip_v6: d.fakeip_disable_ipv6,
        remote_error: dns_errors(&d.remote_dns).into(),
        direct_error: dns_errors(&d.direct_dns).into(),
    };
    if dns || s.dns.row_count() == 0 {
        s.dns = Rc::new(VecModel::from(vec![dns_row]));
    } else {
        s.dns.set_row_data(0, dns_row);
    }
    // The pane beside the list.
    let mut view = RouteEditorView {
        title: tr("Routing Profile").into(),
        tab: s.tab,
        remote: s.editor.is_remote(),
        header: ModelRc::from(s.header.clone()),
        fetching: s.fetching,
        default_index: FINAL_EXITS
            .iter()
            .position(|id| *id == s.editor.default_outbound)
            .unwrap_or(0) as i32,
        rows: ModelRc::from(s.rows.clone()),
        selected: selected_row.map_or(-1, |r| r as i32),
        final_pill: tr(ed::then_label(ed::then_of_outbound(
            s.editor.default_outbound,
        )))
        .into(),
        final_tone: ed::tone_of(ed::then_of_outbound(s.editor.default_outbound))
            .key()
            .into(),
        filter: s.filter.clone().into(),
        filtering: !s.filter.trim().is_empty(),
        drop_gap: s.drop_gap,
        dns: ModelRc::from(s.dns.clone()),
        dns_object_note: !s.editor.dns_custom && dns_object,
        ..Default::default()
    };
    let kind = selected_row.and_then(|r| rows.get(r)).map(|r| r.kind);
    view.can_duplicate = kind == Some(RowKind::Rule);
    view.can_delete = match (kind, selected_row) {
        (Some(RowKind::QuickList), Some(r)) => !s.editor.row_empty(r),
        (Some(_), _) => true,
        _ => false,
    };
    view.delete_tip = tr(match kind {
        Some(RowKind::QuickList) => "Remove all entries",
        Some(RowKind::Endpoint) => "Remove endpoint",
        _ => "Delete",
    })
    .into();
    view.menu_duplicate = kind == Some(RowKind::Rule);
    view.menu_top = selected_row.is_some_and(|r| r > 0);
    view.menu_bottom = selected_row.is_some_and(|r| r + 1 < rows.len());
    view.menu_toggle = match (kind, selected_row) {
        (Some(RowKind::Endpoint), _) | (None, _) => "".into(),
        (_, Some(r)) => tr(if s.editor.row_disabled(r) {
            "Enable"
        } else {
            "Disable"
        })
        .into(),
        _ => "".into(),
    };
    view.menu_remove = view.delete_tip.clone();
    view.menu_remove_enabled = view.can_delete;
    view.pane = match kind {
        None => 0,
        Some(RowKind::Rule) => 1,
        Some(RowKind::QuickList) => 2,
        Some(RowKind::Endpoint) => 3,
    };
    match (kind, selected_row, s.selected) {
        (Some(RowKind::Rule), _, Some(key)) => {
            let pane = rule_pane(s, env, key);
            if s.rule_pane.0 != Some(key) {
                s.rule_pane = (Some(key), Rc::new(VecModel::from(vec![pane])));
            } else {
                s.rule_pane.1.set_row_data(0, pane);
            }
            view.rule = ModelRc::from(s.rule_pane.1.clone());
            if let Some((_, current)) = &s.picker {
                view.picker_open = true;
                view.picker_current = if *current == usize::MAX {
                    -1
                } else {
                    *current as i32
                };
                view.picker = model(
                    re_picker_items(s)
                        .into_iter()
                        .map(|i| match i {
                            PickerItem::Section(t) => RePickerRow {
                                kind: 0,
                                label: tr(&t).into(),
                                current: false,
                            },
                            PickerItem::Option {
                                label,
                                current,
                                then,
                                ..
                            } => RePickerRow {
                                kind: 1,
                                label: if then == Then::Profile {
                                    label
                                } else {
                                    tr(&label)
                                }
                                .into(),
                                current,
                            },
                            PickerItem::Note(t) => RePickerRow {
                                kind: 2,
                                label: t.into(),
                                current: false,
                            },
                        })
                        .collect(),
                );
            }
        }
        (Some(RowKind::QuickList), Some(row), Some(key)) => {
            let pane = quick_pane(s, env, row);
            if s.quick_pane.0 != Some(key) {
                s.quick_pane = (Some(key), Rc::new(VecModel::from(vec![pane])));
            } else {
                s.quick_pane.1.set_row_data(0, pane);
            }
            view.quick = ModelRc::from(s.quick_pane.1.clone());
        }
        (Some(RowKind::Endpoint), _, Some(key)) => {
            view.endpoint = model(vec![endpoint_pane(s, env, key)]);
        }
        _ => {}
    }
    if kind != Some(RowKind::Rule) {
        s.rule_pane.0 = None;
    }
    if kind != Some(RowKind::QuickList) {
        s.quick_pane.0 = None;
    }
    // The Endpoints tab.
    let used: Vec<i64> = s.editor.endpoints.iter().map(|r| r.profile_id).collect();
    view.endpoint_candidates = strings(
        s.candidates
            .iter()
            .filter(|(_, id)| !used.contains(id))
            .map(|(l, _)| l.clone())
            .collect(),
    );
    view.endpoints_tab = !s.editor.endpoints.is_empty() || !s.candidates.is_empty();
    let numbers: Vec<(i64, usize)> = s
        .editor
        .rules
        .iter()
        .filter(|r| r.rule.kind == rule_type::ENDPOINT_PREFERRED_BY)
        .filter_map(|r| Some((r.rule.outbound_id, s.editor.row_of(r.key)? + 1)))
        .collect();
    view.endpoint_rows = model(
        s.editor
            .endpoints
            .iter()
            .map(|r| {
                let p = env.profile(r.profile_id);
                let number = numbers
                    .iter()
                    .find(|(id, _)| *id == r.profile_id)
                    .map(|(_, n)| *n);
                ReEndpointRow {
                    id: r.profile_id as i32,
                    name: p
                        .as_ref()
                        .map_or_else(
                            || {
                                format!(
                                    "Profile #{} — deleted, dropped when you save",
                                    r.profile_id
                                )
                            },
                            display_name,
                        )
                        .into(),
                    missing: p.is_none(),
                    subtitle: p
                        .as_ref()
                        .map(|p| match number {
                            Some(n) => format!("{} · rule {n} in the list", display_type(p)),
                            None => display_type(p),
                        })
                        .unwrap_or_default()
                        .into(),
                    offers_inner: s.editor.offers_inner_hops(env, r.profile_id),
                    inner: r.inner_hops,
                }
            })
            .collect(),
    );
    // The name and URL checks under their fields, and the dialog's status line.
    let mut issues = s.editor.issues(env);
    if let Some(p) = s.pending_issue() {
        issues.insert(
            0,
            ed::FormIssue {
                error: p.error,
                label: ed::condition_label(&p.attr).to_owned(),
                message: p.message,
                rule_key: s.selected,
                attr: p.attr,
                value: String::new(),
            },
        );
    }
    for i in &issues {
        match i.label.as_str() {
            "Name" => view.name_error = i.message.clone().into(),
            "URL" => view.url_error = i.message.clone().into(),
            _ => {}
        }
    }
    if let Some(i) = issues.iter().find(|i| i.error).or_else(|| issues.first()) {
        view.status = format!("{}: {}", i.label, i.message).into();
        view.status_role = if i.error { "danger" } else { "warning" }.into();
    }
    if let Some((title, text, yes, no, _)) = &s.ask {
        view.ask_title = title.clone().into();
        view.ask_text = text.clone().into();
        view.ask_yes = yes.clone().into();
        view.ask_no = no.clone().into();
    }
    if let Some((title, text)) = &s.note {
        view.note_title = title.clone().into();
        view.note_text = text.clone().into();
    }
    if let Some((title, warnings, text)) = &s.preview {
        view.preview_title = title.clone().into();
        view.preview_warnings = warnings.clone().into();
        view.preview_text = text.clone().into();
    }
    view
}

/// `RouteRuleEditor::loadRule` / `refreshIssues`.
fn rule_pane(s: &mut State, env: &dyn RouteEnv, key: u64) -> ReRulePane {
    let rule = s.editor.rule(key).cloned().unwrap_or_default();
    let then = ed::then_of(&rule);
    let problems = ed::rule_problems(env, &rule);
    let mut placed = vec![false; problems.len()];
    let mut collect = |attrs: &[&str], labelled: bool| {
        let mut texts = Vec::new();
        let mut error = false;
        for (i, p) in problems.iter().enumerate() {
            if !attrs.contains(&p.attr.as_str()) {
                continue;
            }
            placed[i] = true;
            let text = ed::issue_text(p);
            texts.push(if labelled {
                format!("{}: {text}", ed::condition_label(&p.attr))
            } else {
                text
            });
            error |= p.error;
        }
        (texts.join("\n"), error)
    };
    // The condition tree.
    let mut attrs = ed::set_conditions(&rule);
    for a in &s.pending {
        if !attrs.contains(a) {
            attrs.push(a.clone());
        }
    }
    let editing_now = s.inline.as_ref().map(|i| i.attr.clone());
    if editing_now.is_some() {
        s.serial += 1;
    }
    let mut leaves = Vec::new();
    for b in ed::boxes_for(&attrs) {
        let group = b.grouped && b.attrs.len() > 1;
        if group {
            leaves.push(ReLeaf {
                kind: 1,
                ..Default::default()
            });
        }
        for attr in &b.attrs {
            let (mut text, mut error) = collect(&[attr.as_str()], false);
            if let Some(open) = s
                .inline
                .as_ref()
                .filter(|i| i.attr == *attr && !i.error.is_empty())
            {
                text = if text.is_empty() {
                    open.error.clone()
                } else {
                    format!("{}\n{text}", open.error)
                };
                error = true;
            }
            leaves.push(leaf(s, env, &rule, attr, group, text, error));
        }
    }
    // The settings of the action, each with its issues; a hidden one's go under Then.
    let reject = ed::then_uses(then, "method");
    let sniff = ed::then_uses(then, "override_destination");
    let resolve = ed::then_uses(then, "strategy");
    let options_toggle = ed::then_uses(then, "override_address");
    let options_shown = options_toggle && s.options_open;
    let mut shown_issue = |show: bool, attrs: &[&str]| {
        if !show {
            return ReIssue::default();
        }
        let (text, error) = collect(attrs, attrs.len() > 1);
        issue(text, error)
    };
    let reject_issues = shown_issue(reject, &["method", "no_drop"]);
    let sniff_issues = shown_issue(sniff, &["override_destination"]);
    let resolve_issues = shown_issue(resolve, &["strategy"]);
    let address_issues = shown_issue(options_shown, &["override_address"]);
    let port_issues = shown_issue(options_shown, &["override_port"]);
    let fragment_issues = shown_issue(
        options_shown,
        &[
            "tls_fragment",
            "tls_record_fragment",
            "tls_fragment_fallback_delay",
        ],
    );
    let spoof_issues = shown_issue(options_shown, &["tls_spoof", "tls_spoof_method"]);
    let mut rest = Vec::new();
    let mut rest_error = false;
    for (i, p) in problems.iter().enumerate() {
        if placed[i] {
            continue;
        }
        let whole = p.attr.is_empty() || p.attr == "action" || p.attr == "outbound";
        let text = ed::issue_text(p);
        rest.push(if whole {
            text
        } else {
            format!("{}: {text}", ed::condition_label(&p.attr))
        });
        rest_error |= p.error;
    }
    let options = |attr: &str| select_options(attr, &select_current(&rule, attr));
    let index_of = |attr: &str| {
        let current = select_current(&rule, attr);
        options(attr)
            .iter()
            .position(|(_, v)| *v == current)
            .unwrap_or(0) as i32
    };
    let modes = fragment_modes(&rule);
    let mode = u8::from(rule.tls_fragment) | (u8::from(rule.tls_record_fragment) << 1);
    let mut add_menu = Vec::new();
    for (title, group) in ed::condition_menu() {
        add_menu.push(ReMenuItem {
            title: tr(title).into(),
            enabled: false,
            ..Default::default()
        });
        for attr in group {
            add_menu.push(ReMenuItem {
                title: format!("    {}", tr(ed::condition_label(attr))).into(),
                value: attr.into(),
                enabled: true,
                checked: false,
            });
        }
    }
    ReRulePane {
        name: rule.name.clone().into(),
        invert: rule.invert,
        then_label: if then == Then::Profile || then == Then::Other {
            ed::rule_then_label(&s.names, &rule)
        } else {
            tr(ed::then_label(then))
        }
        .into(),
        then_tone: ed::rule_tone(&s.names, &rule).key().into(),
        then_tip: if then == Then::Profile {
            s.names.label(rule.outbound_id)
        } else {
            String::new()
        }
        .into(),
        then_issues: issue(rest.join("\n"), rest_error),
        leaves: model(leaves),
        add_menu: model(add_menu),
        show_extras: reject || sniff || resolve,
        show_reject: reject,
        method_options: strings(options("method").into_iter().map(|(l, _)| l).collect()),
        method_index: index_of("method"),
        no_drop: rule.no_drop,
        reject_issues,
        show_sniff: sniff,
        sniff_override: rule.sniff_override_dest,
        sniff_issues,
        show_resolve: resolve,
        strategy_options: strings(options("strategy").into_iter().map(|(l, _)| l).collect()),
        strategy_index: index_of("strategy"),
        resolve_issues,
        show_options_toggle: options_toggle,
        options_open: s.options_open,
        override_address: rule.override_address.clone().into(),
        address_issues,
        override_port: rule.override_port.clone().into(),
        port_issues,
        fragment_options: strings(modes.iter().map(|(l, _)| l.clone()).collect()),
        fragment_index: modes.iter().position(|(_, m)| *m == mode).unwrap_or(0) as i32,
        show_delay: rule.tls_fragment || !rule.tls_fragment_fallback_delay.trim().is_empty(),
        delay: rule.tls_fragment_fallback_delay.clone().into(),
        fragment_issues,
        spoof: rule.tls_spoof.clone().into(),
        spoof_methods: strings(
            options("tls_spoof_method")
                .into_iter()
                .map(|(l, _)| l)
                .collect(),
        ),
        spoof_method_index: index_of("tls_spoof_method"),
        spoof_issues,
        json_open: s.json_open,
        json: if s.json_open {
            ed::rule_json_text(env, &s.names, &rule).into()
        } else {
            SharedString::default()
        },
    }
}

/// `buildLeaf` / `fillLine`: a condition's values as chips, wrapped into lines.
fn leaf(
    s: &State,
    env: &dyn RouteEnv,
    rule: &RouteRule,
    attr: &str,
    indent: bool,
    issues: String,
    error: bool,
) -> ReLeaf {
    let input = if ed::is_bool(attr) {
        2
    } else if ed::is_select(attr) {
        1
    } else {
        0
    };
    let open = s.inline.as_ref().filter(|i| i.attr == attr);
    let mut chips = Vec::new();
    let mut edit_at = -1;
    match input {
        2 => {
            if ed::set_conditions(rule).iter().any(|a| a == attr) {
                chips.push((ed::value_text(attr, "true"), String::new(), false));
            }
        }
        1 => {
            let value = ed::values_of(rule, attr)
                .first()
                .map(|v| v.trim().to_owned())
                .unwrap_or_default();
            if !value.is_empty() {
                chips.push((ed::value_text(attr, &value), String::new(), false));
            }
        }
        _ => {
            let mut placed = false;
            for value in ed::values_of(rule, attr) {
                let editing =
                    !placed && open.is_some_and(|o| o.replacing.as_deref() == Some(value.as_str()));
                if editing {
                    placed = true;
                    edit_at = chips.len() as i32;
                }
                // A turned-off rule never blocks saving, so its values are only flagged.
                let role = if ed::is_list_attribute(attr) {
                    match ed::check(env, attr, &value) {
                        Some(i) if i.error && !rule.disabled => "danger",
                        Some(_) => "warning",
                        None => "",
                    }
                } else {
                    ""
                };
                chips.push((value, role.to_owned(), editing));
            }
        }
    }
    // Wrapped as Qt's FlowLayout would, by an estimate of each chip's width.
    let mut lines: Vec<ReChipLine> = Vec::new();
    let mut line: Vec<ReChip> = Vec::new();
    let mut used = 0;
    for (index, (text, role, editing)) in chips.into_iter().enumerate() {
        let width = if editing {
            24
        } else {
            text.chars().count().min(32) + 3
        };
        if !line.is_empty() && used + width > LINE_CHARS {
            lines.push(ReChipLine {
                chips: model(std::mem::take(&mut line)),
                last: false,
            });
            used = 0;
        }
        used += width;
        line.push(ReChip {
            index: index as i32,
            editing,
            text: text.into(),
            role: role.into(),
            tip: SharedString::default(),
        });
    }
    lines.push(ReChipLine {
        chips: model(line),
        last: true,
    });
    let menu = if input == 1 {
        let current = ed::values_of(rule, attr)
            .first()
            .map(|v| v.trim().to_owned())
            .unwrap_or_default();
        ed::values_for(attr)
            .into_iter()
            .filter(|v| !v.trim().is_empty())
            .map(|v| ReMenuItem {
                title: ed::value_text(attr, v).into(),
                value: v.into(),
                enabled: true,
                checked: v == current,
            })
            .collect()
    } else {
        Vec::new()
    };
    let label = ed::short_condition_label(attr);
    ReLeaf {
        kind: 0,
        attr: attr.into(),
        label: tr(label).into(),
        tip: tr(ed::condition_label(attr)).into(),
        indent,
        input,
        rows: model(lines),
        menu: model(menu),
        editing: open.is_some(),
        edit_at,
        edit_text: open.map(|o| o.text.clone()).unwrap_or_default().into(),
        edit_serial: s.serial,
        edit_invalid: open.is_some_and(|o| !o.error.is_empty()),
        wide: matches!(
            attr,
            "process_path" | "process_path_regex" | "domain_regex" | "rule_set"
        ),
        issues: issues.clone().into(),
        issues_role: if issues.is_empty() {
            ""
        } else if error {
            "danger"
        } else {
            "warning"
        }
        .into(),
    }
}

/// `QuickListEditor::reload`.
fn quick_pane(s: &State, env: &dyn RouteEnv, row: usize) -> ReQuickPane {
    let rows = s.rows();
    let r = rows[row];
    let then = ed::then_of_list(r.list);
    let entries: Vec<Entry> = s.editor.quick_entries(env, row);
    let others: Vec<String> = rows
        .iter()
        .enumerate()
        .filter(|(_, o)| o.kind == RowKind::QuickList && o.list == r.list && o.first != r.first)
        .map(|(i, _)| format!("#{}", i + 1))
        .collect();
    ReQuickPane {
        title: format!("{} list", tr(ed::list_name(r.list))).into(),
        pill: tr(ed::then_label(then)).into(),
        tone: ed::tone_of(then).key().into(),
        // The pill already says where entries go; only Proxy without exit needs a word on when it differs.
        intro: if r.list == SimpleAction::WarpBypass {
            tr(ed::NO_WARP_HINT)
        } else {
            String::new()
        }
        .into(),
        off: s.editor.row_disabled(row),
        rows_note: if others.is_empty() {
            String::new()
        } else {
            format!(
                "The {} list also has rows at {}.",
                ed::list_name(r.list),
                others.join(", ")
            )
        }
        .into(),
        entries: model(
            entries
                .iter()
                .map(|e| ReEntry {
                    label: tr(ed::type_label(e.prefix)).into(),
                    value: e.value.clone().into(),
                    issue: e
                        .issue
                        .as_ref()
                        .map(|i| i.1.clone())
                        .unwrap_or_default()
                        .into(),
                    error: e.issue.as_ref().is_some_and(|i| i.0),
                })
                .collect(),
        ),
        selected: s.entry_selected,
        add_error: s.add_error.clone().into(),
        add_rest: s.add_rest.clone().into(),
    }
}

/// `EndpointRulePanel::setRule`.
fn endpoint_pane(s: &State, env: &dyn RouteEnv, key: u64) -> ReEndpointPane {
    let id = s.editor.rule(key).map_or(-1, |r| r.outbound_id);
    let p = env.profile(id);
    let name = p.as_ref().map_or_else(|| s.names.name(id), display_name);
    let mut body = tr("Traffic to the networks this endpoint advertises goes into its tunnel.");
    if let Some(owner) = s.editor.inner_hop_owner(env, id) {
        body += &format!(" An inner hop of {}.", s.names.name(owner));
    }
    ReEndpointPane {
        title: name.clone().into(),
        subtitle: p
            .as_ref()
            .map(|p| format!("{} endpoint, from the Endpoints tab", display_type(p)))
            .unwrap_or_default()
            .into(),
        text: body.into(),
        pill: name.into(),
        tone: if p.is_some() { "profile" } else { "missing" }.into(),
    }
}
