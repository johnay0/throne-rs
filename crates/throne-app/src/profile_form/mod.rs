//! 1.4.5's per-type profile editors (`src/ui/profile/dialog_edit_profile*.cpp`, `edit_*.cpp`) as data: the
//! sections and rows each type shows, what outbound JSON (the stored `outbound_json` shape) each row edits,
//! when a row is hidden or disabled, and where `Validate`'s issues land.
//!
//! The controller keeps one `Vec<String>` of row values (what the widgets show: text, `"true"`/`"false"` for
//! a check box, the option text for a combo box), changes it through [`edit`], [`toggle`] and [`choose`],
//! renders [`view`], and on OK saves [`store`]'s outbound through `diag::config::apply`.
//!
//! [`store`] writes only rows whose value changed (and the rows a changed row resets, such as the TLS rows
//! when Security turns to tls), so fields the form does not show, and fields it shows but nobody touched,
//! keep their stored form, as `fragmentLoadedIndex` does for the fragment combo in 1.4.5.

pub mod autoselector;
pub mod extras;
pub mod new;
mod simple;

use serde_json::{Map, Value};
use throne_model::diag::{Issue, Severity, validate};

pub type Obj = Map<String, Value>;

/// What a row shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Text,
    /// 1.4.5 shows these unmasked too; the kind only tells the value is a secret.
    Password,
    Number,
    Check,
    Choice,
    Lines,
    /// A push button; its value is the window action it runs.
    Button,
    /// Text only: the label, and the value as a wrapped note beside it.
    Note,
}

impl Kind {
    /// The `kind` the Slint `ProfileFormRow` takes: 1 check box, 2 text, 3 choice, 4 several lines,
    /// 5 password, 6 number, 7 button, 8 note.
    pub fn code(self) -> i32 {
        match self {
            Kind::Check => 1,
            Kind::Text => 2,
            Kind::Choice => 3,
            Kind::Lines => 4,
            Kind::Password => 5,
            Kind::Number => 6,
            Kind::Button => 7,
            Kind::Note => 8,
        }
    }
}

/// When a row is shown or enabled, from the other rows' current values (by key).
#[derive(Debug, Clone)]
pub enum Cond {
    Always,
    Never,
    /// The row's value is one of these.
    Is(&'static str, &'static [&'static str]),
    /// The row's value is none of these.
    Not(&'static str, &'static [&'static str]),
    /// A non-empty text, or a ticked check box.
    Set(&'static str),
    Unset(&'static str),
    All(Vec<Cond>),
    Any(Vec<Cond>),
    /// A test over the other rows that the cases above cannot express.
    Test(fn(&Ctx) -> bool),
}

/// The other rows' values while a codec writes.
pub struct Ctx<'a> {
    form: &'a Form,
    values: &'a [String],
}

impl Ctx<'_> {
    pub fn get(&self, key: &str) -> &str {
        self.form
            .index(key)
            .and_then(|i| self.values.get(i))
            .map_or("", String::as_str)
    }

    fn set(&self, key: &str) -> bool {
        let v = self.get(key);
        !v.is_empty() && v != "false"
    }

    fn eval(&self, c: &Cond) -> bool {
        match c {
            Cond::Always => true,
            Cond::Never => false,
            Cond::Is(k, any) => any.contains(&self.get(k)),
            Cond::Not(k, any) => !any.contains(&self.get(k)),
            Cond::Set(k) => self.set(k),
            Cond::Unset(k) => !self.set(k),
            Cond::All(cs) => cs.iter().all(|c| self.eval(c)),
            Cond::Any(cs) => cs.iter().any(|c| self.eval(c)),
            Cond::Test(f) => f(self),
        }
    }
}

/// How a row reads and writes the outbound. Paths are dotted (`tls.server_name`, `peers.0.address`).
#[derive(Clone, Copy)]
pub enum Bind {
    /// A string; an empty value removes the key.
    Str(&'static str),
    /// A string written even when empty.
    Text(&'static str),
    /// An integer; empty removes the key, zero is kept.
    Int(&'static str),
    /// A positive integer; empty or zero removes the key.
    Pos(&'static str),
    /// `true`, or the key removed.
    Flag(&'static str),
    /// A string list shown joined by the first separator and split at any of them.
    List(&'static str, &'static str),
    /// A string list, one item per line.
    Lines(&'static str),
    /// A combo box whose labels stand for stored values (`currentData()`): `(path, labels, values)`.
    /// An empty value removes the key; a stored value without a label is shown as it is.
    Map(
        &'static str,
        &'static [&'static str],
        &'static [&'static str],
    ),
    Custom(Codec),
    /// A button: the window action it runs; nothing is stored.
    Action(&'static str),
}

#[derive(Clone, Copy)]
pub struct Codec {
    pub get: fn(&Obj) -> String,
    pub set: fn(&mut Obj, &str, &Ctx),
}

#[derive(Clone)]
pub struct Row {
    /// Unique in the form; the outbound path for plain rows, which is also `Validate`'s issue field.
    pub key: &'static str,
    pub label: &'static str,
    pub kind: Kind,
    pub options: &'static [&'static str],
    pub bind: Bind,
    /// Shown when the outbound lacks the field.
    pub default: &'static str,
    pub tip: &'static str,
    pub show: Cond,
    pub enable: Cond,
    /// Rows written again when a row resetting one of these groups changes.
    pub groups: &'static [&'static str],
    pub resets: &'static str,
    /// `Validate` issue fields shown under this row besides `key`.
    /// `Validate` issue fields shown under this row besides `key`; one ending in `*` takes every field
    /// starting with what precedes it, shown as "rest: message" as 1.4.5's sub-dialog rules list them.
    pub fields: &'static [&'static str],
    /// The widget's own check of the shown text (a JSON object field, say), before anything is stored.
    pub check: Option<fn(&str) -> Option<String>>,
    /// A JSON row 1.4.5 edits in its JSON editor (`JsonEditorDialog`), with the checks it runs there.
    pub json: Option<JsonRow>,
}

/// What 1.4.5's JSON editor checks a JSON row against (`controller::json_edit_gui` opens it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonRow {
    /// `EditCustom`'s config: sing-box's outbound or endpoint schema, or its whole config, by the subtype.
    CustomConfig,
    /// An Xray object (finalmask, the XDRIVE template): syntax only.
    Xray,
    /// XHTTP extra settings, with the keys as the empty editor's placeholder.
    XhttpExtra,
    /// OpenVPN Advanced: `AdvancedValidator` and `advancedShapeProblems`.
    OpenVpnAdvanced,
}

impl JsonRow {
    /// The row's button (1.4.5's "JSON Editor" beside the custom config, "Edit" elsewhere).
    pub fn button(self) -> &'static str {
        match self {
            JsonRow::CustomConfig => "JSON Editor",
            _ => "Edit",
        }
    }
}

impl Row {
    fn new(key: &'static str, label: &'static str, kind: Kind, bind: Bind) -> Self {
        Self {
            key,
            label,
            kind,
            options: &[],
            bind,
            default: "",
            tip: "",
            show: Cond::Always,
            enable: Cond::Always,
            groups: &[],
            resets: "",
            fields: &[],
            check: None,
            json: None,
        }
    }
    fn tip(mut self, tip: &'static str) -> Self {
        self.tip = tip;
        self
    }
    fn show(mut self, c: &Cond) -> Self {
        self.show = c.clone();
        self
    }
    fn enable(mut self, c: &Cond) -> Self {
        self.enable = c.clone();
        self
    }
    fn groups(mut self, g: &'static [&'static str]) -> Self {
        self.groups = g;
        self
    }
    fn resets(mut self, g: &'static str) -> Self {
        self.resets = g;
        self
    }
    fn fields(mut self, f: &'static [&'static str]) -> Self {
        self.fields = f;
        self
    }
    fn default(mut self, d: &'static str) -> Self {
        self.default = d;
        self
    }
    fn json(mut self, j: JsonRow) -> Self {
        self.json = Some(j);
        self
    }
}

fn text(key: &'static str, label: &'static str) -> Row {
    Row::new(key, label, Kind::Text, Bind::Str(key))
}
fn secret(key: &'static str, label: &'static str) -> Row {
    Row::new(key, label, Kind::Password, Bind::Str(key))
}
fn number(key: &'static str, label: &'static str) -> Row {
    Row::new(key, label, Kind::Number, Bind::Pos(key))
}
fn checkbox(key: &'static str, label: &'static str) -> Row {
    Row::new(key, label, Kind::Check, Bind::Flag(key))
}
fn lines(key: &'static str, label: &'static str) -> Row {
    Row::new(key, label, Kind::Lines, Bind::Lines(key))
}
fn choice(key: &'static str, label: &'static str, options: &'static [&'static str]) -> Row {
    let mut r = Row::new(key, label, Kind::Choice, Bind::Str(key));
    r.options = options;
    r
}
fn custom(
    key: &'static str,
    label: &'static str,
    kind: Kind,
    get: fn(&Obj) -> String,
    set: fn(&mut Obj, &str, &Ctx),
) -> Row {
    Row::new(key, label, kind, Bind::Custom(Codec { get, set }))
}

/// A line of text (a QLabel in the editor).
fn note(key: &'static str, text: &'static str) -> Row {
    Row::new(key, text, Kind::Note, Bind::Action(""))
}

/// A push button running the window action `action`.
fn button(key: &'static str, label: &'static str, action: &'static str) -> Row {
    Row::new(key, label, Kind::Button, Bind::Action(action))
}

/// `ResolverSourceWidget`'s "Find resolvers": the scan dialog on the profile as last saved.
fn find_resolvers() -> Row {
    button("find_resolvers", "Find resolvers", "scan_form_find")
        .tip("Scan for resolvers that relay this profile's tunnel, as last saved.")
}

/// `ResolverSourceWidget`'s IP list: None or one of the IP lists ([`fill_choices`]), stored as its id.
fn resolver_list() -> Row {
    custom(
        "resolver_list",
        "IP list",
        Kind::Choice,
        |o| match get(o, "resolver_list").and_then(Value::as_i64) {
            Some(n) if n >= 0 => n.to_string(),
            _ => String::new(),
        },
        |o, v, _| {
            let id = v.parse::<i64>().ok().filter(|n| *n >= 0);
            put(o, "resolver_list", id.map(Value::from));
        },
    )
    .tip("Resolvers from this IP list, used after the lines above. Default port: 53.")
}

/// What a resolver IP list that is gone shows as (`ResolverSourceWidget::setIpList`).
const MISSING_LIST: &str = "Missing list";

/// The rows picking a resolver IP list.
const RESOLVER_LISTS: [&str; 2] = ["resolver_list", "streamSettings.xdnsResolverList"];

pub struct Section {
    pub title: &'static str,
    pub rows: Vec<Row>,
}

pub struct Form {
    pub profile_type: String,
    pub title: String,
    pub sections: Vec<Section>,
    /// Run after an edit is written (what the type's `onEnd` keeps consistent across rows).
    pub finish: Option<fn(&mut Obj, &Ctx)>,
    /// Groups whose shown rows are written on every save, as 1.4.5 writes a whole sub-dialog's cache back.
    pub always: &'static [&'static str],
    /// The editor's own rules beyond `Validate` (1.4.5's `bindValidation` rules), on the values and the bean
    /// they store; their issues are placed like `Validate`'s.
    pub rules: Option<Rules>,
    /// Combo boxes whose items come from the database (OTP entries, IP lists, …), by row key.
    pub choices: Vec<(&'static str, Choices)>,
}

/// An editor's own rules: the form, its values and the bean they store, to the issues found.
pub type Rules = fn(&Form, &[String], &Obj) -> Vec<Issue>;

/// A combo box's items read at run time: the labels shown and the values stored (`currentData()`).
#[derive(Debug, Clone, Default)]
pub struct Choices {
    pub labels: Vec<String>,
    pub stored: Vec<String>,
}

impl Choices {
    fn label(&self, stored: &str) -> Option<&str> {
        let i = self.stored.iter().position(|s| s == stored)?;
        self.labels.get(i).map(String::as_str)
    }

    fn stored(&self, label: &str) -> Option<&str> {
        let i = self.labels.iter().position(|l| l == label)?;
        self.stored.get(i).map(String::as_str)
    }
}

impl Form {
    pub fn rows(&self) -> impl Iterator<Item = &Row> {
        self.sections.iter().flat_map(|s| s.rows.iter())
    }

    pub fn len(&self) -> usize {
        self.rows().count()
    }

    pub fn row(&self, index: usize) -> Option<&Row> {
        self.rows().nth(index)
    }

    pub fn index(&self, key: &str) -> Option<usize> {
        self.rows().position(|r| r.key == key)
    }

    /// Sets the items of the combo box `key` (labels shown, values stored).
    pub fn set_choices(&mut self, key: &'static str, labels: Vec<String>, stored: Vec<String>) {
        self.choices.retain(|(k, _)| *k != key);
        self.choices.push((key, Choices { labels, stored }));
    }

    pub fn choices(&self, key: &str) -> Option<&Choices> {
        self.choices.iter().find(|(k, _)| *k == key).map(|(_, c)| c)
    }
}

// ---- JSON paths ----------------------------------------------------------------------------------------

fn get<'a>(o: &'a Obj, path: &str) -> Option<&'a Value> {
    let mut parts = path.split('.');
    let mut cur = o.get(parts.next()?)?;
    for p in parts {
        cur = match cur {
            Value::Object(m) => m.get(p)?,
            Value::Array(a) => a.get(p.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    Some(cur)
}

fn get_str(o: &Obj, path: &str) -> String {
    match get(o, path) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        _ => String::new(),
    }
}

fn get_bool(o: &Obj, path: &str) -> bool {
    get(o, path).and_then(Value::as_bool).unwrap_or(false)
}

/// Sets (or with `None` removes) the value at `path`, creating objects on the way and dropping the ones
/// a removal leaves empty.
fn put(o: &mut Obj, path: &str, v: Option<Value>) {
    let parts: Vec<&str> = path.split('.').collect();
    put_in(o, &parts, v);
}

fn put_in(o: &mut Obj, parts: &[&str], v: Option<Value>) {
    let (head, rest) = (parts[0], &parts[1..]);
    if rest.is_empty() {
        match v {
            Some(v) => {
                o.insert(head.into(), v);
            }
            None => {
                o.remove(head);
            }
        }
        return;
    }
    if v.is_none() && !o.contains_key(head) {
        return;
    }
    let index = rest[0].parse::<usize>().ok();
    let fresh = || match index {
        Some(_) => Value::Array(Vec::new()),
        None => Value::Object(Obj::new()),
    };
    let entry = o.entry(head).or_insert_with(fresh);
    let wrong_shape = match entry {
        Value::Object(_) => index.is_some(),
        Value::Array(_) => index.is_none(),
        _ => true,
    };
    if wrong_shape {
        if v.is_none() {
            return;
        }
        *entry = fresh();
    }
    match entry {
        Value::Object(m) => put_in(m, rest, v),
        Value::Array(a) => {
            let i = index.unwrap_or(0);
            if rest.len() == 1 {
                if let Some(v) = v {
                    while a.len() <= i {
                        a.push(Value::Null);
                    }
                    a[i] = v;
                } else if i < a.len() {
                    a.remove(i);
                }
            } else {
                if v.is_none() && i >= a.len() {
                    return;
                }
                while a.len() <= i {
                    a.push(Value::Object(Obj::new()));
                }
                if !a[i].is_object() {
                    a[i] = Value::Object(Obj::new());
                }
                if let Value::Object(m) = &mut a[i] {
                    put_in(m, &rest[1..], v);
                }
                if a.len() == 1 && a[0].as_object().is_some_and(Obj::is_empty) {
                    a.clear();
                }
            }
        }
        _ => {}
    }
    let empty = match o.get(head) {
        Some(Value::Object(m)) => m.is_empty(),
        Some(Value::Array(a)) => a.is_empty(),
        _ => false,
    };
    if empty {
        o.remove(head);
    }
}

fn put_str(o: &mut Obj, path: &str, v: &str) {
    put(o, path, (!v.is_empty()).then(|| Value::from(v)));
}

fn list_text(v: Option<&Value>, sep: &str) -> String {
    match v {
        Some(Value::Array(a)) => a
            .iter()
            .map(|x| match x {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            })
            .collect::<Vec<_>>()
            .join(sep),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

fn split_list(text: &str, seps: &str) -> Vec<String> {
    text.split(|c| seps.contains(c))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

fn parse_int(text: &str) -> Option<i64> {
    let t = text.trim();
    let digits = t.strip_prefix('-').unwrap_or(t);
    if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    t.parse().ok()
}

// ---- Reading and writing rows ------------------------------------------------------------------------

fn read(form: &Form, row: &Row, o: &Obj) -> String {
    let raw = read_raw(row, o);
    match form.choices(row.key) {
        Some(c) => c.label(&raw).map_or(raw.clone(), str::to_owned),
        None => raw,
    }
}

fn read_raw(row: &Row, o: &Obj) -> String {
    let path = match row.bind {
        Bind::Custom(c) => return (c.get)(o),
        Bind::Action(a) => return a.into(),
        Bind::Str(p) | Bind::Text(p) | Bind::Int(p) | Bind::Pos(p) | Bind::Flag(p) => p,
        Bind::List(p, _) | Bind::Lines(p) | Bind::Map(p, _, _) => p,
    };
    let Some(value) = get(o, path) else {
        return match row.bind {
            Bind::Flag(_) => "false".into(),
            _ => row.default.into(),
        };
    };
    match row.bind {
        Bind::Flag(_) => value.as_bool().unwrap_or(false).to_string(),
        Bind::List(_, sep) => list_text(Some(value), &sep[..1]),
        Bind::Lines(_) => list_text(Some(value), "\n"),
        Bind::Map(_, labels, stored) => {
            let v = get_str(o, path);
            match stored.iter().position(|s| *s == v) {
                Some(i) => labels[i].into(),
                None => v,
            }
        }
        _ => get_str(o, path),
    }
}

fn write(row: &Row, o: &mut Obj, value: &str, ctx: &Ctx) {
    let keep_spaces = matches!(row.kind, Kind::Password | Kind::Lines);
    let v = if keep_spaces { value } else { value.trim() };
    let v = match ctx.form.choices(row.key) {
        Some(c) => c.stored(v).unwrap_or(v),
        None => v,
    };
    match row.bind {
        Bind::Custom(c) => (c.set)(o, v, ctx),
        Bind::Action(_) => {}
        Bind::Str(p) => put_str(o, p, v),
        Bind::Text(p) => put(o, p, Some(v.into())),
        Bind::Int(p) => {
            if v.is_empty() {
                put(o, p, None);
            } else if let Some(n) = parse_int(v) {
                put(o, p, Some(n.into()));
            }
        }
        Bind::Pos(p) => match parse_int(v) {
            Some(n) if n > 0 => put(o, p, Some(n.into())),
            Some(_) => put(o, p, None),
            None if v.is_empty() => put(o, p, None),
            None => {}
        },
        Bind::Flag(p) => put(o, p, (v == "true").then_some(Value::Bool(true))),
        Bind::List(p, seps) => {
            let items = split_list(v, seps);
            put(o, p, (!items.is_empty()).then(|| items.into()));
        }
        Bind::Lines(p) => {
            let items: Vec<String> = v
                .split('\n')
                .map(|l| l.trim_end_matches('\r'))
                .filter(|l| !l.trim().is_empty())
                .map(str::to_owned)
                .collect();
            put(o, p, (!items.is_empty()).then(|| items.into()));
        }
        Bind::Map(p, labels, stored) => {
            let v = labels.iter().position(|l| *l == v).map_or(v, |i| stored[i]);
            put_str(o, p, v);
        }
    }
}

/// The values the widgets show for `outbound`.
pub fn load(form: &Form, outbound: &Obj) -> Vec<String> {
    form.rows().map(|r| read(form, r, outbound)).collect()
}

/// The edited outbound: `original` with the shown rows that changed (and the rows they reset) written.
pub fn store(form: &Form, values: &[String], original: &Obj) -> Obj {
    let loaded = load(form, original);
    let ctx = Ctx { form, values };
    let mut out = original.clone();
    let mut forced: Vec<&str> = Vec::new();
    let mut wrote = false;
    for (i, row) in form.rows().enumerate() {
        let Some(value) = values.get(i) else { break };
        if !ctx.eval(&row.show) {
            continue;
        }
        let changed = *value != loaded[i];
        let force = row
            .groups
            .iter()
            .any(|g| forced.contains(g) || form.always.contains(g));
        if changed || force {
            write(row, &mut out, value, &ctx);
            wrote = true;
        }
        if changed && !row.resets.is_empty() {
            forced.push(row.resets);
        }
    }
    if wrote && let Some(finish) = form.finish {
        finish(&mut out, &ctx);
    }
    out
}

/// The form's values as the editor opens on `original`: the combo boxes filled from the database, the rows
/// loaded, then what the editor reads from the settings ([`apply_settings`]).
pub fn prepare(
    form: &mut Form,
    original: &Obj,
    db: &throne_db::Database,
    settings: &throne_model::Settings,
    new_profile: bool,
) -> Vec<String> {
    fill_choices(form, db, original);
    let mut values = load(form, original);
    apply_settings(form, &mut values, original, settings, new_profile);
    values
}

/// The items of the rows whose combo boxes list database rows.
fn fill_choices(form: &mut Form, db: &throne_db::Database, original: &Obj) {
    // `ResolverSourceWidget::setIpList`: None, the lists, and a gone list kept selected.
    for key in RESOLVER_LISTS {
        let Some(row) = form.index(key).and_then(|i| form.row(i)) else {
            continue;
        };
        let current = read_raw(row, original);
        let (mut labels, mut stored) = (vec!["None".to_owned()], vec![String::new()]);
        for list in db.ip_lists(false).unwrap_or_default() {
            labels.push(list.name);
            stored.push(list.id.to_string());
        }
        if !current.is_empty() && !stored.contains(&current) {
            labels.insert(1, MISSING_LIST.into());
            stored.insert(1, current);
        }
        form.set_choices(key, labels, stored);
    }
    extras::fill_bind_choices(form, db);
    // `otp_profile`: None, then the OTP entries by their display names.
    if form.index("otp_profile_id").is_some() {
        let (mut labels, mut stored) = (vec!["None".to_owned()], vec![String::new()]);
        for p in db.otp_profiles().unwrap_or_default() {
            labels.push(throne_model::otp::display_name(&p.entry));
            stored.push(p.id.to_string());
        }
        form.set_choices("otp_profile_id", labels, stored);
    }
}

/// What a 1.4.5 editor reads from the settings when it opens: the multiplex rows show `CustomSettings()` (the
/// profile's own settings over the Preset Settings' multiplex, all of them when it has none, as the Custom dialog
/// opens), and a new profile starts with the global uTLS fingerprint where the type can use one.
pub fn apply_settings(
    form: &Form,
    values: &mut [String],
    original: &Obj,
    st: &throne_model::Settings,
    new_profile: bool,
) {
    let mut set = |key: &str, v: String| {
        if let Some(i) = form.index(key) {
            values[i] = v;
        }
    };
    if form.index("multiplex.protocol").is_some() {
        let positive = |n: i64| if n > 0 { n.to_string() } else { String::new() };
        let (mut protocol, mut by_connections) =
            (st.mux_protocol.clone(), st.mux_mode == "max_connections");
        let (mut streams, mut connections, mut min) = (
            st.mux_concurrency,
            st.mux_max_connections,
            st.mux_min_streams,
        );
        let (mut padding, mut brutal) = (st.mux_padding, st.mux_brutal);
        let (mut up, mut down) = (st.mux_brutal_up_mbps, st.mux_brutal_down_mbps);
        if mux_own(original) {
            let int = |k: &str| {
                get(original, &format!("multiplex.{k}"))
                    .and_then(Value::as_i64)
                    .unwrap_or(0)
            };
            let own = get_str(original, "multiplex.protocol");
            if !own.is_empty() {
                protocol = own;
            }
            if int("max_connections") > 0 {
                by_connections = true;
                connections = int("max_connections");
                min = int("min_streams");
            } else if int("max_streams") > 0 {
                by_connections = false;
                streams = int("max_streams");
            }
            padding = get_bool(original, "multiplex.padding");
            brutal = get_bool(original, "multiplex.brutal.enabled");
            if brutal {
                up = int("brutal.up_mbps");
                down = int("brutal.down_mbps");
            }
        }
        set("multiplex.protocol", protocol);
        set(
            "multiplex.mode",
            MUX_MODES[usize::from(by_connections)].into(),
        );
        set("multiplex.max_streams", positive(streams));
        set("multiplex.max_connections", positive(connections));
        set("multiplex.min_streams", positive(min));
        set("multiplex.padding", padding.to_string());
        set("multiplex.brutal", brutal.to_string());
        set("multiplex.brutal.up_mbps", positive(up));
        set("multiplex.brutal.down_mbps", positive(down));
    }
    xray::apply_mux_settings(form, values, original, st);
    if new_profile && let Some(i) = form.index("tls.utls.fingerprint") {
        // Only where the row is enabled: a type without uTLS, or with limited TLS, starts with none.
        let usable = form
            .row(i)
            .is_some_and(|r| !matches!(r.enable, Cond::Never));
        if usable {
            values[i] = st.utls_fingerprint.trim().to_owned();
        }
    }
}

/// Whether each row is shown and enabled for these values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RowState {
    pub visible: bool,
    pub enabled: bool,
}

pub fn states(form: &Form, values: &[String]) -> Vec<RowState> {
    let ctx = Ctx { form, values };
    form.rows()
        .map(|r| RowState {
            visible: ctx.eval(&r.show),
            enabled: ctx.eval(&r.enable),
        })
        .collect()
}

/// The options a combo box shows: the row's, plus a stored value they lack (1.4.5 adds an unknown
/// transport the same way, so it is shown and flagged rather than silently replaced).
pub fn options(form: &Form, row: &Row, value: &str) -> Vec<String> {
    let mut out: Vec<String> = match form.choices(row.key) {
        Some(c) => c.labels.clone(),
        None => row.options.iter().map(|s| (*s).to_owned()).collect(),
    };
    if row.kind == Kind::Choice && !out.iter().any(|o| o == value) {
        out.push(value.to_owned());
    }
    out
}

/// Typed text.
pub fn edit(values: &mut [String], row: usize, text: &str) {
    if let Some(v) = values.get_mut(row) {
        *v = text.to_owned();
    }
}

/// The row `key`'s text (a button filling a field, or a test).
pub fn set_by_key(form: &Form, values: &mut [String], key: &str, text: &str) {
    if let Some(i) = form.index(key) {
        edit(values, i, text);
    }
}

/// `QUuid::createUuid()` without braces: a random (version 4) UUID.
pub fn new_uuid() -> String {
    let mut b = throne_api::protocol::random_bytes::<16>();
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

/// A check box.
pub fn toggle(values: &mut [String], row: usize, checked: bool) {
    edit(values, row, if checked { "true" } else { "false" });
}

/// A combo box item, by its index in [`options`].
pub fn choose(form: &Form, values: &mut [String], row: usize, index: usize) {
    let Some(r) = form.row(row) else { return };
    let current = values.get(row).cloned().unwrap_or_default();
    if let Some(option) = options(form, r, &current).get(index) {
        edit(values, row, option);
    }
}

// ---- Validation ----------------------------------------------------------------------------------------

/// The problems found, per row and for the form as a whole.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Checked {
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
    /// Problems no shown row owns, as "field: message".
    pub general: Vec<String>,
    pub has_error: bool,
}

fn join(list: &mut String, message: &str) {
    if list.split('\n').any(|l| l == message) {
        return;
    }
    if !list.is_empty() {
        list.push('\n');
    }
    list.push_str(message);
}

impl Checked {
    fn new(n: usize) -> Self {
        Self {
            errors: vec![String::new(); n],
            warnings: vec![String::new(); n],
            ..Default::default()
        }
    }

    fn place(&mut self, form: &Form, shown: &[RowState], issue: &Issue) {
        // A row naming the field itself wins over one owning the whole list it is an entry of.
        let row = (form.rows().enumerate())
            .find(|(i, r)| shown[*i].visible && owns_exactly(r, &issue.field))
            .or_else(|| {
                (form.rows().enumerate()).find(|(i, r)| shown[*i].visible && owns(r, &issue.field))
            });
        let error = issue.is_error();
        self.has_error |= error;
        let message = |r: &Row| match prefix_rest(r, &issue.field) {
            Some(rest) if !rest.is_empty() => format!("{rest}: {}", issue.message),
            _ => issue.message.clone(),
        };
        match row {
            Some((i, r)) if error => join(&mut self.errors[i], &message(r)),
            // A rule raising a `Validate` warning as an error shows it once.
            Some((i, r)) if self.errors[i].split('\n').any(|l| l == message(r)) => {}
            Some((i, r)) => join(&mut self.warnings[i], &message(r)),
            None => {
                let line = issue.line();
                if !self.general.contains(&line) {
                    self.general.push(line);
                }
            }
        }
    }
}

const HEADER_PAIRS: &str = "Write Name=value pairs separated by spaces, quoting values that contain spaces, for example User-Agent=\"Mozilla/5.0\" X-Token=abc.";

/// The form's own widget checks (what a stored bean cannot show, such as text in a number field).
fn local_issue(row: &Row, value: &str) -> Option<String> {
    let t = value.trim();
    if t.is_empty() {
        return None;
    }
    if row.kind == Kind::Number && parse_int(t).is_none() {
        return Some("Must be a whole number.".into());
    }
    if let Some(check) = row.check {
        return check(value);
    }
    if row.key == "transport.headers" || row.key == "extra_headers" {
        if t.contains('|') {
            return Some(
                "Must not contain \"|\", which separates headers in share links.".to_owned(),
            );
        }
        let ok = t.matches('"').count().is_multiple_of(2)
            && parse_header_pairs(t).is_some_and(|p| !p.is_empty());
        if !ok {
            return Some(HEADER_PAIRS.into());
        }
    }
    None
}

/// `Validate()` on the edited outbound plus the form's own checks, placed under the rows they concern.
/// Run it inside `validate::with_env` to apply the settings `Validate` reads.
pub fn check(form: &Form, values: &[String], original: &Obj) -> Checked {
    let shown = states(form, values);
    let mut out = Checked::new(form.len());
    for (i, row) in form.rows().enumerate() {
        if !shown[i].visible {
            continue;
        }
        if let Some(m) = values.get(i).and_then(|v| local_issue(row, v)) {
            out.place(form, &shown, &Issue::error(row.key, m));
        }
    }
    for key in RESOLVER_LISTS {
        if let Some(i) = form.index(key)
            && shown[i].visible
            && values.get(i).is_some_and(|v| v == MISSING_LIST)
        {
            out.place(
                form,
                &shown,
                &Issue::new(
                    Severity::Warning,
                    key,
                    "This IP list no longer exists, so it adds no resolvers.",
                    "",
                ),
            );
        }
    }
    // `EditCustom::onEnd`.
    if form.profile_type == "custom"
        && let Some(i) = form.index("name")
        && shown[i].visible
        && values.get(i).is_some_and(|v| v.trim().is_empty())
    {
        out.place(form, &shown, &Issue::error("name", "Name cannot be empty."));
    }
    if out.has_error {
        return out;
    }
    let bean = store(form, values, original);
    if let Some(rules) = form.rules {
        for issue in rules(form, values, &bean) {
            out.place(form, &shown, &issue);
        }
    }
    for issue in validate::window_issues(&form.profile_type, &bean) {
        out.place(form, &shown, &issue);
    }
    out
}

/// A refusal's "field: message" lines (`diag::config::apply`), placed under the rows they concern.
pub fn place_refusal(form: &Form, values: &[String], message: &str) -> Checked {
    let shown = states(form, values);
    let mut out = Checked::new(form.len());
    for line in message.lines() {
        let issue = match line.split_once(": ") {
            Some((field, m)) if !field.contains(' ') && form.rows().any(|r| owns(r, field)) => {
                Issue::new(Severity::Error, field, m, "")
            }
            _ => Issue::error("", line),
        };
        out.place(form, &shown, &issue);
    }
    out
}

/// Whether the row shows `field`'s issues; a list entry (`servers[1].server`) goes where its list does.
fn owns_exactly(r: &Row, field: &str) -> bool {
    r.key == field || r.fields.contains(&field) || prefix_rest(r, field).is_some()
}

fn owns(r: &Row, field: &str) -> bool {
    let list = field.split('[').next().unwrap_or(field);
    r.key == field
        || r.fields.contains(&field)
        || (list != field && (r.key == list || r.fields.contains(&list)))
        || prefix_rest(r, field).is_some()
}

/// What follows a `prefix*` entry of the row's fields in `field`, when one matches.
fn prefix_rest<'a>(r: &Row, field: &'a str) -> Option<&'a str> {
    if r.key == field || r.fields.contains(&field) {
        return None;
    }
    r.fields
        .iter()
        .filter_map(|f| f.strip_suffix('*'))
        .find_map(|p| field.strip_prefix(p))
}

// ---- The view --------------------------------------------------------------------------------------------

/// One row as the Slint `ProfileFormRow` takes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RowView {
    /// The row's index in the values (what the callbacks pass back).
    pub index: usize,
    pub kind: i32,
    pub label: String,
    pub text: String,
    pub checked: bool,
    pub options: Vec<String>,
    pub current: i32,
    pub visible: bool,
    pub enabled: bool,
    pub error: String,
    pub warning: String,
    pub tip: String,
    /// The JSON editor button's text; empty for a row without one.
    pub json: String,
}

/// One section as the Slint `ProfileFormSection` takes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SectionView {
    pub title: String,
    pub visible: bool,
    pub rows: Vec<RowView>,
}

pub fn view(form: &Form, values: &[String], checked: &Checked) -> Vec<SectionView> {
    let shown = states(form, values);
    let mut index = 0;
    form.sections
        .iter()
        .map(|s| {
            let rows: Vec<RowView> = s
                .rows
                .iter()
                .map(|r| {
                    let i = index;
                    index += 1;
                    let value = values.get(i).cloned().unwrap_or_default();
                    let opts = options(form, r, &value);
                    let current = opts
                        .iter()
                        .position(|o| *o == value)
                        .map_or(-1, |p| p as i32);
                    RowView {
                        index: i,
                        kind: r.kind.code(),
                        label: r.label.into(),
                        checked: value == "true",
                        text: value,
                        // A text row with suggestions (the bind rows) lists them too.
                        options: if r.kind == Kind::Choice
                            || (r.kind == Kind::Text && form.choices(r.key).is_some())
                        {
                            opts
                        } else {
                            Vec::new()
                        },
                        current,
                        visible: shown[i].visible,
                        enabled: shown[i].enabled,
                        error: checked.errors.get(i).cloned().unwrap_or_default(),
                        warning: checked.warnings.get(i).cloned().unwrap_or_default(),
                        tip: r.tip.into(),
                        json: r.json.map(|j| j.button().to_owned()).unwrap_or_default(),
                    }
                })
                .collect();
            SectionView {
                title: s.title.into(),
                visible: rows.iter().any(|r| r.visible),
                rows,
            }
        })
        .collect()
}

// ---- Shared codecs ---------------------------------------------------------------------------------------

/// `getHeadersString`: `Name="value"` pairs joined by spaces.
fn headers_text(o: Option<&Value>, skip_host: bool) -> String {
    let Some(Value::Object(h)) = o else {
        return String::new();
    };
    h.iter()
        .filter(|(k, _)| !(skip_host && k.as_str() == "Host"))
        .map(|(k, v)| {
            let v = match v {
                Value::Array(a) => a.first().and_then(Value::as_str).unwrap_or_default(),
                other => other.as_str().unwrap_or_default(),
            };
            format!("{k}=\"{v}\"")
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// `parseHeaderPairs`: `None` for an odd number of items.
fn parse_header_pairs(text: &str) -> Option<Vec<(String, String)>> {
    let (mut quoted, mut cur, mut items) = (false, String::new(), Vec::new());
    for ch in text.chars() {
        if quoted {
            if ch == '"' {
                quoted = false;
                items.push(std::mem::take(&mut cur));
            } else {
                cur.push(ch);
            }
            continue;
        }
        match ch {
            '"' => quoted = true,
            ' ' | '=' => {
                if !cur.is_empty() {
                    items.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        items.push(cur);
    }
    if !items.len().is_multiple_of(2) {
        return None;
    }
    Some(
        items
            .chunks(2)
            .map(|p| (p[0].clone(), p[1].clone()))
            .collect(),
    )
}

/// Writes header pairs into the object at `path`, keeping `keep` (the ws Host) when present.
fn put_headers(o: &mut Obj, path: &str, text: &str, keep: Option<&str>) {
    let Some(pairs) = parse_header_pairs(text) else {
        return;
    };
    let mut h = Obj::new();
    if let Some(k) = keep
        && let Some(v) = get(o, &format!("{path}.{k}"))
    {
        h.insert(k.into(), v.clone());
    }
    for (k, v) in pairs {
        h.insert(k, v.into());
    }
    put(o, path, (!h.is_empty()).then(|| h.into()));
}

fn tri_get(v: Option<bool>) -> String {
    match v {
        None => "Keep default",
        Some(true) => "On",
        Some(false) => "Off",
    }
    .into()
}

fn tri_value(v: &str) -> Option<Value> {
    match v {
        "On" => Some(true.into()),
        "Off" => Some(false.into()),
        _ => None,
    }
}

const TRI: &[&str] = &["Keep default", "On", "Off"];

// Name and address.

fn name_get(o: &Obj) -> String {
    if o.contains_key("tag") || !o.contains_key("name") {
        get_str(o, "tag")
    } else {
        get_str(o, "name")
    }
}

fn name_set(o: &mut Obj, v: &str, _: &Ctx) {
    if !o.contains_key("tag") && o.contains_key("name") {
        o.insert("name".into(), v.into());
    } else {
        put_str(o, "tag", v);
    }
}

// The Settings box.

fn security_get(o: &Obj) -> String {
    if get_bool(o, "tls.enabled") {
        "tls".into()
    } else {
        String::new()
    }
}

fn security_set(o: &mut Obj, v: &str, _: &Ctx) {
    if v == "tls" {
        put(o, "tls.enabled", Some(true.into()));
    } else {
        o.remove("tls");
    }
}

fn security_must_get(_: &Obj) -> String {
    "tls".into()
}

fn security_must_set(o: &mut Obj, _: &str, _: &Ctx) {
    put(o, "tls.enabled", Some(true.into()));
}

fn network_get(o: &Obj) -> String {
    match get_str(o, "transport.type") {
        t if t.is_empty() => "tcp".into(),
        t => t,
    }
}

fn network_set(o: &mut Obj, v: &str, _: &Ctx) {
    if v.is_empty() || v == "tcp" {
        o.remove("transport");
    } else {
        let mut t = Obj::new();
        t.insert("type".into(), v.into());
        o.insert("transport".into(), t.into());
    }
}

fn host_get(o: &Obj) -> String {
    if get_str(o, "transport.type") == "ws" {
        let h = get(o, "transport.headers.Host");
        if h.is_some() {
            return list_text(h, ",")
                .split(',')
                .next()
                .unwrap_or_default()
                .to_owned();
        }
    }
    list_text(get(o, "transport.host"), ",")
}

fn host_set(o: &mut Obj, v: &str, ctx: &Ctx) {
    if ctx.get("network") == "ws" {
        put(o, "transport.host", None);
        put_str(o, "transport.headers.Host", v);
    } else {
        put_str(o, "transport.host", v);
    }
}

fn headers_get(o: &Obj) -> String {
    headers_text(
        get(o, "transport.headers"),
        get_str(o, "transport.type") == "ws",
    )
}

fn headers_set(o: &mut Obj, v: &str, ctx: &Ctx) {
    let keep = (ctx.get("network") == "ws").then_some("Host");
    put_headers(o, "transport.headers", v, keep);
}

const MUX: &[&str] = &["Keep default", "On", "Off", "Custom"];

fn mux_own(o: &Obj) -> bool {
    !get_str(o, "multiplex.protocol").is_empty()
        || ["max_connections", "min_streams", "max_streams"]
            .iter()
            .any(|k| {
                get(o, &format!("multiplex.{k}"))
                    .and_then(Value::as_i64)
                    .unwrap_or(0)
                    > 0
            })
        || get_bool(o, "multiplex.padding")
        || get_bool(o, "multiplex.brutal.enabled")
}

/// `getMuxState`.
fn mux_get(o: &Obj) -> String {
    let state = match get(o, "multiplex.enabled").and_then(Value::as_bool) {
        None => 0,
        Some(false) => 2,
        Some(true) if mux_own(o) => 3,
        Some(true) => 1,
    };
    MUX[state].into()
}

/// `saveMuxState`: every state but Custom drops the own settings.
fn mux_set(o: &mut Obj, v: &str, _: &Ctx) {
    match v {
        "On" | "Custom" => {
            let mut m = Obj::new();
            m.insert("enabled".into(), true.into());
            o.insert("multiplex".into(), m.into());
        }
        "Off" => {
            let mut m = Obj::new();
            m.insert("enabled".into(), false.into());
            o.insert("multiplex".into(), m.into());
        }
        _ => {
            o.remove("multiplex");
        }
    }
}

const MUX_PROTOCOLS: &[&str] = &["smux", "yamux", "h2mux"];
const MUX_MODES: &[&str] = &["Max streams", "Max connections"];

fn mux_protocol_get(o: &Obj) -> String {
    match get_str(o, "multiplex.protocol") {
        p if p.is_empty() => "smux".into(),
        p => p,
    }
}

fn mux_protocol_set(o: &mut Obj, v: &str, _: &Ctx) {
    put_str(o, "multiplex.protocol", v);
}

fn mux_mode_get(o: &Obj) -> String {
    let by_connections = get(o, "multiplex.max_connections")
        .and_then(Value::as_i64)
        .unwrap_or(0)
        > 0;
    MUX_MODES[usize::from(by_connections)].into()
}

fn mux_mode_set(o: &mut Obj, v: &str, _: &Ctx) {
    if v == MUX_MODES[1] {
        put(o, "multiplex.max_streams", None);
    } else {
        put(o, "multiplex.max_connections", None);
        put(o, "multiplex.min_streams", None);
    }
}

fn brutal_get(o: &Obj) -> String {
    get_bool(o, "multiplex.brutal.enabled").to_string()
}

fn brutal_set(o: &mut Obj, v: &str, _: &Ctx) {
    if v == "true" {
        put(o, "multiplex.brutal.enabled", Some(true.into()));
    } else {
        put(o, "multiplex.brutal", None);
    }
}

// The TLS boxes.

const FRAGMENTS: &[&str] = &[
    "Keep default",
    "Handshake",
    "Off",
    "Records",
    "Handshake + Records",
];
const FRAGMENTS_LIMITED: &[&str] = &["Keep default", "Handshake", "Off"];

/// `fragmentIndex`.
fn fragment_get(o: &Obj) -> String {
    let record = get_bool(o, "tls.record_fragment");
    let i = match get(o, "tls.fragment").and_then(Value::as_bool) {
        Some(true) if record => 4,
        Some(true) => 1,
        _ if record => 3,
        None => 0,
        Some(false) => 2,
    };
    FRAGMENTS[i].into()
}

fn fragment_set(o: &mut Obj, v: &str, _: &Ctx) {
    let i = FRAGMENTS.iter().position(|f| *f == v).unwrap_or(0);
    let fragment = match i {
        0 => None,
        1 | 4 => Some(true.into()),
        _ => Some(false.into()),
    };
    put(o, "tls.fragment", fragment);
    put(
        o,
        "tls.record_fragment",
        matches!(i, 3 | 4).then_some(true.into()),
    );
}

const FINGERPRINTS: &[&str] = &[
    "",
    "chrome",
    "firefox",
    "edge",
    "safari",
    "360",
    "qq",
    "ios",
    "android",
    "random",
    "randomized",
    "unsafe",
];

fn utls_get(o: &Obj) -> String {
    if get_bool(o, "tls.utls.enabled") {
        get_str(o, "tls.utls.fingerprint")
    } else {
        String::new()
    }
}

fn utls_set(o: &mut Obj, v: &str, _: &Ctx) {
    if v.is_empty() {
        put(o, "tls.utls", None);
    } else {
        put(o, "tls.utls.enabled", Some(true.into()));
        put(o, "tls.utls.fingerprint", Some(v.into()));
    }
}

fn reality_get(o: &Obj) -> String {
    get_str(o, "tls.reality.public_key")
}

fn reality_set(o: &mut Obj, v: &str, _: &Ctx) {
    if v.is_empty() {
        put(o, "tls.reality", None);
    } else {
        put(o, "tls.reality.enabled", Some(true.into()));
        put(o, "tls.reality.public_key", Some(v.into()));
    }
}

fn short_id_get(o: &Obj) -> String {
    get_str(o, "tls.reality.short_id")
}

fn short_id_set(o: &mut Obj, v: &str, _: &Ctx) {
    if get(o, "tls.reality").is_some() {
        put_str(o, "tls.reality.short_id", v);
    }
}

fn ech_get(o: &Obj) -> String {
    get_bool(o, "tls.ech.enabled").to_string()
}

fn ech_set(o: &mut Obj, v: &str, _: &Ctx) {
    if v == "true" {
        put(o, "tls.ech.enabled", Some(true.into()));
    } else {
        put(o, "tls.ech", None);
    }
}

/// `ECH::QueryTarget`.
fn ech_target_get(o: &Obj) -> String {
    let (name, resolver) = (
        get_str(o, "tls.ech.query_server_name"),
        get_str(o, "tls.ech.resolver"),
    );
    match (name.is_empty(), resolver.is_empty()) {
        (false, false) => format!("{name}+{resolver}"),
        (false, true) => name,
        _ => resolver,
    }
}

/// `ECH::SetQueryTarget`.
fn ech_target_set(o: &mut Obj, v: &str, _: &Ctx) {
    let (name, resolver) = match v.find("://") {
        Some(scheme) => match v.find('+') {
            Some(plus) if plus > 0 && plus < scheme => (v[..plus].trim(), v[plus + 1..].trim()),
            _ => ("", v),
        },
        None => (v, ""),
    };
    if get(o, "tls.ech").is_none() && name.is_empty() && resolver.is_empty() {
        return;
    }
    put_str(o, "tls.ech.query_server_name", name);
    put_str(o, "tls.ech.resolver", resolver);
}

fn spoof_state_get(o: &Obj) -> String {
    tri_get(get(o, "tls.spoof_enabled").and_then(Value::as_bool))
}

fn spoof_state_set(o: &mut Obj, v: &str, _: &Ctx) {
    put(o, "tls.spoof_enabled", tri_value(v));
}

fn tricks_get(o: &Obj) -> String {
    match get(o, "tls.tls_tricks") {
        None => tri_get(None),
        Some(_) => tri_get(Some(get_bool(o, "tls.tls_tricks.mixedcase_sni"))),
    }
}

fn tricks_set(o: &mut Obj, v: &str, _: &Ctx) {
    put(
        o,
        "tls.tls_tricks",
        tri_value(v).map(|b| serde_json::json!({ "mixedcase_sni": b })),
    );
}

fn path_mtu_get(o: &Obj) -> String {
    tri_get(get(o, "disable_path_mtu_discovery").and_then(Value::as_bool))
}

fn path_mtu_set(o: &mut Obj, v: &str, _: &Ctx) {
    put(o, "disable_path_mtu_discovery", tri_value(v));
}

// ---- Shared sections --------------------------------------------------------------------------------------

const TLS_ON: Cond = Cond::Is("tls.enabled", &["tls"]);
const TLS_GROUP: &[&str] = &["tls"];

/// When a type dials over QUIC.
#[derive(Clone, Copy)]
enum QuicDial {
    Never,
    /// Behind this check box row.
    Check(&'static str),
}

/// What the shared boxes show for a type (`HasTLS`, `MustTLS`, `LimitedTLS`, `HasTransport`, `HasMux`,
/// `HasQUIC`, the uTLS support, and when QUIC dials).
#[derive(Clone, Copy)]
struct Traits {
    tls: bool,
    must_tls: bool,
    limited: bool,
    utls: bool,
    transport: bool,
    mux: bool,
    quic: bool,
    /// `usesQuic()`: only TrustTunnel's editor overrides it (behind its QUIC check box).
    quic_dial: QuicDial,
    reality: bool,
    server: bool,
}

const NONE: Traits = Traits {
    tls: false,
    must_tls: false,
    limited: false,
    utls: true,
    transport: false,
    mux: false,
    quic: false,
    quic_dial: QuicDial::Never,
    reality: true,
    server: true,
};

fn common(t: Traits, address: Bind, port: Bind) -> Section {
    let mut rows = vec![custom("name", "Name", Kind::Text, name_get, name_set)];
    if t.server {
        rows.push(Row::new("server", "Address", Kind::Text, address));
        rows.push(Row::new("server_port", "Port", Kind::Number, port));
    }
    Section {
        title: "Common",
        rows,
    }
}

const NETWORKS: &[&str] = &["tcp", "ws", "httpupgrade", "http", "grpc", "quic"];
const HTTP_LIKE: &[&str] = &["ws", "http", "httpupgrade"];
const MUX_CUSTOM: Cond = Cond::Is("multiplex", &["Custom"]);

/// The Settings box, the multiplex dialog and the Network Settings box.
fn stream(t: Traits, out: &mut Vec<Section>) {
    let mut settings = Vec::new();
    if t.transport {
        settings.push(
            custom("network", "Network", Kind::Choice, network_get, network_set)
                .tip("Transport method; must match the server.")
                .resets("transport")
                .fields(&["transport.type", "transport"]),
        );
        settings.last_mut().unwrap().options = NETWORKS;
    }
    if t.tls {
        let mut r = if t.must_tls {
            custom(
                "tls.enabled",
                "Security",
                Kind::Choice,
                security_must_get,
                security_must_set,
            )
            .enable(&Cond::Never)
        } else {
            custom(
                "tls.enabled",
                "Security",
                Kind::Choice,
                security_get,
                security_set,
            )
            .resets("tls")
        };
        r.options = &["", "tls"];
        settings.push(
            r.tip("Transport security; must match the server.")
                .fields(&["tls"]),
        );
    }
    if t.mux {
        let mut r = custom("multiplex", "Multiplex", Kind::Choice, mux_get, mux_set)
            .tip("Server support is required")
            .resets("mux")
            .enable(&Cond::Not("flow", &["xtls-rprx-vision"]));
        r.options = MUX;
        settings.push(r);
    }
    if !settings.is_empty() {
        out.push(Section {
            title: "Settings",
            rows: settings,
        });
    }
    if t.mux {
        const M: &[&str] = &["mux"];
        let by_streams = Cond::All(vec![
            MUX_CUSTOM,
            Cond::Is("multiplex.mode", &["Max streams"]),
        ]);
        let by_connections = Cond::All(vec![
            MUX_CUSTOM,
            Cond::Is("multiplex.mode", &["Max connections"]),
        ]);
        let brutal = Cond::All(vec![MUX_CUSTOM, Cond::Set("multiplex.brutal")]);
        let mut protocol = custom(
            "multiplex.protocol",
            "Protocol",
            Kind::Choice,
            mux_protocol_get,
            mux_protocol_set,
        );
        protocol.options = MUX_PROTOCOLS;
        let mut mode = custom(
            "multiplex.mode",
            "Mode",
            Kind::Choice,
            mux_mode_get,
            mux_mode_set,
        )
        .tip("Cap streams per connection, or the number of connections.");
        mode.options = MUX_MODES;
        out.push(Section {
            title: "Multiplex",
            rows: vec![
                protocol.show(&MUX_CUSTOM).groups(M),
                mode.show(&MUX_CUSTOM).groups(M),
                number("multiplex.max_streams", "Max Streams")
                    .show(&by_streams)
                    .groups(M),
                number("multiplex.max_connections", "Max Connections")
                    .show(&by_connections)
                    .groups(M),
                number("multiplex.min_streams", "Min Streams")
                    .show(&by_connections)
                    .groups(M),
                checkbox("multiplex.padding", "Padding")
                    .show(&MUX_CUSTOM)
                    .groups(M),
                custom(
                    "multiplex.brutal",
                    "TCP Brutal",
                    Kind::Check,
                    brutal_get,
                    brutal_set,
                )
                .tip("Use TCP Brutal at the speeds below; the server must support it.")
                .show(&MUX_CUSTOM)
                .groups(M),
                number("multiplex.brutal.up_mbps", "Upload (Mb/s)")
                    .show(&brutal)
                    .groups(M),
                number("multiplex.brutal.down_mbps", "Download (Mb/s)")
                    .show(&brutal)
                    .groups(M),
            ],
        });
    }
    if t.transport {
        const T: &[&str] = &["transport"];
        let http_like = Cond::Is("network", HTTP_LIKE);
        let ws = Cond::Is("network", &["ws"]);
        out.push(Section {
            title: "Network Settings",
            rows: vec![
                text("transport.path", "Path")
                    .tip("HTTP path for ws, http and httpUpgrade; serviceName for gRPC.")
                    .show(&http_like)
                    .groups(T),
                custom("transport.host", "Host", Kind::Text, host_get, host_set)
                    .tip("Host header for ws, http and httpUpgrade.")
                    .show(&http_like)
                    .groups(T),
                custom(
                    "transport.headers",
                    "Headers",
                    Kind::Text,
                    headers_get,
                    headers_set,
                )
                .tip("Space-separated key=value headers; quote keys or values with spaces.")
                .show(&http_like)
                .groups(T),
                text("transport.method", "Method")
                    .tip("HTTP request method.")
                    .show(&Cond::Is("network", &["http"]))
                    .groups(T),
                number("transport.max_early_data", "EarlyData Length")
                    .default("0")
                    .show(&ws)
                    .groups(T),
                text("transport.early_data_header_name", "EarlyData Name")
                    .show(&ws)
                    .groups(T),
                text("transport.service_name", "Service Name")
                    .show(&Cond::Is("network", &["grpc"]))
                    .groups(T),
            ],
        });
    }
}

/// The TLS Security Settings and TLS Camouflage Settings boxes.
fn tls_boxes(t: Traits, out: &mut Vec<Section>) {
    if !t.tls {
        return;
    }
    let full = if t.limited { Cond::Never } else { Cond::Always };
    out.push(Section {
        title: "TLS Security Settings",
        rows: vec![
            text("tls.server_name", "SNI")
                .tip("Server name indication, clear text.")
                .show(&TLS_ON)
                .groups(TLS_GROUP)
                .fields(&["tls.spoof"]),
            Row::new("tls.alpn", "ALPN", Kind::Text, Bind::List("tls.alpn", ","))
                .tip("Comma-separated ALPN values, e.g. h2,http/1.1.")
                .show(&TLS_ON)
                .enable(&full)
                .groups(TLS_GROUP),
            checkbox("tls.insecure", "Allow insecure")
                .tip("Skip TLS certificate checks, leaving TLS as unsafe as plaintext.")
                .show(&TLS_ON)
                .enable(&full)
                .groups(TLS_GROUP),
            lines("tls.certificate", "Certificate")
                .show(&TLS_ON)
                .groups(TLS_GROUP),
        ],
    });
    // QUIC dials through qtls, which cannot use a uTLS or Reality config.
    let quic_off = match t.quic_dial {
        QuicDial::Never => Cond::Always,
        QuicDial::Check(k) => Cond::Unset(k),
    };
    let utls = if t.limited || !t.utls {
        Cond::Never
    } else {
        quic_off.clone()
    };
    let reality = if t.limited || !t.reality {
        Cond::Never
    } else {
        quic_off.clone()
    };
    let suites = if t.limited { Cond::Never } else { quic_off };
    let mut fragment = custom("tls.fragment", "Fragment", Kind::Choice, fragment_get, fragment_set)
        .tip("Handshake splits the ClientHello into TCP segments, Records into TLS records. Keep default: Preset Settings.")
        .show(&TLS_ON)
        .groups(TLS_GROUP);
    fragment.options = if t.limited {
        FRAGMENTS_LIMITED
    } else {
        FRAGMENTS
    };
    let mut fingerprint = custom(
        "tls.utls.fingerprint",
        "Fingerprint",
        Kind::Choice,
        utls_get,
        utls_set,
    )
    .show(&TLS_ON)
    .enable(&utls)
    .groups(TLS_GROUP);
    fingerprint.options = FINGERPRINTS;
    let reality_set_cond = Cond::All(vec![TLS_ON, Cond::Set("tls.reality.public_key")]);
    out.push(Section {
        title: "TLS Camouflage Settings",
        rows: vec![
            fragment,
            fingerprint,
            Row::new(
                "tls.cipher_suites",
                "Cipher Suites",
                Kind::Text,
                Bind::List("tls.cipher_suites", ":,"),
            )
            .tip(
                "Colon-separated TLS 1.2 cipher suites; only the \"unsafe\" fingerprint uses them.",
            )
            .show(&TLS_ON)
            .enable(&suites)
            .groups(TLS_GROUP),
            custom(
                "tls.reality.public_key",
                "Reality Pbk",
                Kind::Text,
                reality_get,
                reality_set,
            )
            .tip("Reality public key. If not empty, turn TLS into REALITY.")
            .show(&TLS_ON)
            .enable(&reality)
            .groups(TLS_GROUP)
            .resets("reality")
            .fields(&["tls.reality"]),
            custom(
                "tls.reality.short_id",
                "Reality SID",
                Kind::Text,
                short_id_get,
                short_id_set,
            )
            .tip("REALITY short ID, a single value.")
            .show(&TLS_ON)
            .enable(&Cond::All(vec![reality.clone(), reality_set_cond]))
            .groups(&["tls", "reality"]),
        ],
    });
}

/// The Advanced Settings dialog's Dial Fields box.
fn dial_rows() -> Vec<Row> {
    vec![
        checkbox("reuse_addr", "Reuse address"),
        checkbox("tcp_fast_open", "TCP Fast Open"),
        checkbox("tcp_multi_path", "TCP multipath"),
        checkbox("udp_fragment", "UDP fragment"),
        checkbox("quic_opener", "QUIC opener")
            .tip("Sends a decoy packet before each UDP flow to get past QUIC blocking."),
        text("connect_timeout", "Connect Timeout"),
        text("bind_interface", "Bind Interface"),
        text("inet4_bind_address", "IPv4 Bind Address"),
        text("inet6_bind_address", "IPv6 Bind Address"),
    ]
}

/// The Advanced Settings dialog: Dial Fields, TLS and QUIC Parameters (the server address source is the
/// profile's, not the outbound's, and stays out).
fn advanced(t: Traits, out: &mut Vec<Section>) {
    if t.server {
        out.push(Section {
            title: "Advanced: Dial Fields",
            rows: dial_rows(),
        });
    }
    if t.tls {
        let full = if t.limited { Cond::Never } else { TLS_ON };
        let spoof_on = Cond::All(vec![TLS_ON, Cond::Not("tls.spoof_enabled", &["Off"])]);
        let spoof_method = Cond::All(vec![
            TLS_ON,
            Cond::Not("tls.spoof_enabled", &["Off"]),
            Cond::Set("tls.spoof"),
        ]);
        let mut spoof_state = custom(
            "tls.spoof_enabled",
            "TLS Spoof",
            Kind::Choice,
            spoof_state_get,
            spoof_state_set,
        )
        .tip("Inject a forged ClientHello. Keep default: Preset Settings.")
        .show(&TLS_ON)
        .groups(TLS_GROUP);
        spoof_state.options = TRI;
        let mut method = choice(
            "tls.spoof_method",
            "Method",
            &[
                "",
                "wrong-sequence",
                "wrong-checksum",
                "wrong-ack",
                "wrong-md5",
                "wrong-timestamp",
            ],
        )
        .show(&TLS_ON)
        .enable(&spoof_method)
        .groups(TLS_GROUP);
        method.default = "";
        let mut tricks = custom(
            "tls.tls_tricks",
            "TLS Tricks",
            Kind::Choice,
            tricks_get,
            tricks_set,
        )
        .tip("Randomizes the letter case of the SNI. Keep default: Preset Settings.")
        .show(&full)
        .groups(TLS_GROUP);
        tricks.options = TRI;
        const ECH: &[&str] = &["tls", "ech"];
        out.push(Section {
            title: "Advanced: TLS",
            rows: vec![
                checkbox("tls.disable_sni", "Disable SNI").show(&TLS_ON).groups(TLS_GROUP),
                custom("tls.ech.enabled", "Enable ECH", Kind::Check, ech_get, ech_set)
                    .show(&TLS_ON)
                    .groups(TLS_GROUP)
                    .resets("ech"),
                text("tls.min_version", "TLS Min Version").show(&full).groups(TLS_GROUP),
                text("tls.max_version", "TLS Max Version").show(&full).groups(TLS_GROUP),
                spoof_state,
                text("tls.spoof", "Spoof SNI")
                    .tip("SNI for a forged ClientHello sent first; needs admin. Empty: Preset Settings.")
                    .show(&TLS_ON)
                    .enable(&spoof_on)
                    .groups(TLS_GROUP),
                method,
                custom(
                    "tls.ech.query_server_name",
                    "ECH Query Name / Resolver",
                    Kind::Text,
                    ech_target_get,
                    ech_target_set,
                )
                .tip("Domain to look up the ECH config for. Empty: the TLS server name.")
                .show(&TLS_ON)
                .groups(ECH),
                tricks,
                text("tls.fragment_fallback_delay", "Fragment Fallback Delay")
                    .tip("Wait between handshake fragments when the round trip cannot be measured, e.g. on Windows without administrator rights.")
                    .show(&full)
                    .groups(TLS_GROUP),
                lines("tls.ech.config", "ECH Config").show(&TLS_ON).groups(ECH),
                lines("tls.certificate_sha256", "Certificate SHA256")
                    .tip("Base64 SHA-256 of the server certificate, one per line; replaces CA checks.")
                    .show(&full)
                    .groups(TLS_GROUP),
                lines("tls.certificate_public_key_sha256", "Public Key SHA256")
                    .tip("Base64 SHA-256 of the server's public key, one per line; replaces CA checks.")
                    .show(&full)
                    .groups(TLS_GROUP),
                lines("tls.client_certificate", "Client Certificate")
                    .show(&full)
                    .groups(TLS_GROUP),
                lines("tls.client_key", "Client Key").show(&full).groups(TLS_GROUP),
            ],
        });
    }
    if t.quic {
        let mut mtu = custom(
            "disable_path_mtu_discovery",
            "Disable Path MTU Discovery",
            Kind::Choice,
            path_mtu_get,
            path_mtu_set,
        );
        mtu.options = TRI;
        out.push(Section {
            title: "Advanced: QUIC Parameters",
            rows: vec![
                text("idle_timeout", "Idle Timeout")
                    .tip("Empty fields fall back to the global values in Preset Settings."),
                text("keep_alive_period", "Keep Alive Period"),
                text("stream_receive_window", "Stream Receive Window"),
                text("connection_receive_window", "Connection Receive Window"),
                number("max_concurrent_streams", "Max Concurrent Streams"),
                number("initial_packet_size", "Initial Packet Size"),
                mtu,
            ],
        });
    }
}

/// The whole dialog: Common, the type's own box, then the shared boxes.
fn assemble(profile_type: &str, title: &'static str, t: Traits, own: Vec<Row>) -> Form {
    assemble_with(
        profile_type,
        title,
        t,
        Bind::Str("server"),
        Bind::Pos("server_port"),
        vec![Section { title, rows: own }],
    )
}

fn assemble_with(
    profile_type: &str,
    title: &str,
    t: Traits,
    address: Bind,
    port: Bind,
    own: Vec<Section>,
) -> Form {
    let mut sections = vec![common(t, address, port)];
    sections.extend(own);
    stream(t, &mut sections);
    tls_boxes(t, &mut sections);
    advanced(t, &mut sections);
    sections.retain(|s| !s.rows.is_empty());
    Form {
        profile_type: profile_type.into(),
        title: title.into(),
        sections,
        finish: None,
        always: if t.mux { &["mux"] } else { &[] },
        choices: Vec::new(),
        rules: None,
    }
}

// ---- Per type ----------------------------------------------------------------------------------------------

/// The 1.4.5 editor for `profile_type`, or `None` for a type this module does not cover.
pub fn form_for(profile_type: &str) -> Option<Form> {
    Some(match profile_type {
        "socks" => socks(),
        "http" => http(),
        "shadowsocks" => shadowsocks(),
        "trojan" => trojan(),
        "vmess" => vmess(),
        "vless" => vless(),
        "anytls" => anytls(),
        "shadowtls" => shadowtls(),
        "tuic" => tuic(),
        "hysteria" => hysteria(),
        "wireguard" => wireguard(),
        "naive" => naive(),
        "ssh" => ssh(),
        "snell" => snell(),
        "mieru" => mieru(),
        "trusttunnel" => trusttunnel(),
        "masque" => masque(),
        "dnstt" => dnstt(),
        "masterdns" => masterdns(),
        "direct" => simple::direct(),
        "extracore" => simple::extracore(),
        "custom" => simple::custom_config(),
        "tailscale" => simple::tailscale(),
        t @ ("openvpn" | "openconnect") => return vpn::form(t),
        "xrayvless" => xray::form(),
        "autoselector" => autoselector::form(),
        _ => return None,
    })
}

// Socks: version 5, 4 and 4a.

fn socks_version_get(o: &Obj) -> String {
    match get_str(o, "version").as_str() {
        "4" => "4",
        "4a" => "4a",
        _ => "5",
    }
    .into()
}

fn socks_version_set(o: &mut Obj, v: &str, _: &Ctx) {
    put(o, "version", (v == "4" || v == "4a").then(|| v.into()));
}

fn socks() -> Form {
    let mut version = custom(
        "version",
        "Version",
        Kind::Choice,
        socks_version_get,
        socks_version_set,
    );
    version.options = &["5", "4", "4a"];
    assemble(
        "socks",
        "Socks",
        NONE,
        vec![
            version,
            text("username", "Username"),
            secret("password", "Password"),
            checkbox("uot", "UDP over TCP"),
        ],
    )
}

fn http() -> Form {
    assemble(
        "http",
        "HTTP",
        Traits { tls: true, ..NONE },
        vec![text("username", "Username"), secret("password", "Password")],
    )
}

fn shadowsocks() -> Form {
    let mut plugin = choice("plugin", "Plugin", &["", "obfs-local", "v2ray-plugin"]);
    plugin.bind = Bind::Custom(Codec {
        get: |o| {
            let p = get_str(o, "plugin");
            let name = p.split(';').next().unwrap_or_default().trim();
            match name {
                "simple-obfs" | "obfs" => "obfs-local".into(),
                n => n.into(),
            }
        },
        set: |o, v, _| put_str(o, "plugin", v),
    });
    assemble(
        "shadowsocks",
        "Shadowsocks",
        Traits { mux: true, ..NONE },
        vec![
            choice("method", "Encryption", throne_shadowsocks_methods()),
            secret("password", "Password"),
            plugin,
            custom(
                "plugin_opts",
                "Plugin Args",
                Kind::Text,
                |o| match get_str(o, "plugin").split_once(';') {
                    Some((_, rest)) => rest.into(),
                    None => get_str(o, "plugin_opts"),
                },
                |o, v, _| {
                    // Older entries keep the options after a ';' in the plugin.
                    if let Some(Value::String(p)) = o.get("plugin")
                        && let Some((name, _)) = p.split_once(';')
                    {
                        let name = name.to_owned();
                        o.insert("plugin".into(), name.into());
                    }
                    put_str(o, "plugin_opts", v);
                },
            ),
            checkbox("udp_over_tcp", "UDP over TCP"),
        ],
    )
}

fn throne_shadowsocks_methods() -> &'static [&'static str] {
    &[
        "2022-blake3-aes-128-gcm",
        "2022-blake3-aes-256-gcm",
        "2022-blake3-chacha20-poly1305",
        "none",
        "aes-128-gcm",
        "aes-192-gcm",
        "aes-256-gcm",
        "chacha20-ietf-poly1305",
        "xchacha20-ietf-poly1305",
        "aes-128-ctr",
        "aes-192-ctr",
        "aes-256-ctr",
        "aes-128-cfb",
        "aes-192-cfb",
        "aes-256-cfb",
        "rc4-md5",
        "chacha20-ietf",
        "xchacha20",
    ]
}

const V2: Traits = Traits {
    tls: true,
    transport: true,
    mux: true,
    ..NONE
};

fn trojan() -> Form {
    assemble("trojan", "Trojan", V2, vec![secret("password", "Password")])
}

const PACKET_ENCODINGS: &[&str] = &["", "packetaddr", "xudp"];

fn vmess() -> Form {
    let mut security = choice(
        "security",
        "Security",
        &["auto", "zero", "none", "chacha20-poly1305", "aes-128-gcm"],
    )
    .default("auto");
    security.bind = Bind::Custom(Codec {
        get: |o| match get_str(o, "security") {
            s if s.is_empty() => "auto".into(),
            s => s,
        },
        set: |o, v, _| {
            put(
                o,
                "security",
                (!v.is_empty() && v != "auto").then(|| v.into()),
            )
        },
    });
    let mut encoding = choice("packet_encoding", "Packet Encoding", PACKET_ENCODINGS);
    encoding.bind = Bind::Text("packet_encoding");
    let mut aid = number("alter_id", "Alter Id").default("0");
    aid.bind = Bind::Pos("alter_id");
    assemble(
        "vmess",
        "VMess",
        V2,
        vec![
            text("uuid", "UUID"),
            button("uuidgen", "Generate UUID", "pf_uuid:uuid"),
            aid,
            security,
            encoding,
        ],
    )
}

fn vless() -> Form {
    let mut encoding = choice("packet_encoding", "Packet Encoding", PACKET_ENCODINGS);
    encoding.bind = Bind::Text("packet_encoding");
    assemble(
        "vless",
        "VLESS",
        V2,
        vec![
            text("uuid", "UUID"),
            choice("flow", "Flow", &["", "xtls-rprx-vision"]),
            encoding,
        ],
    )
}

const MUST_TLS: Traits = Traits {
    tls: true,
    must_tls: true,
    ..NONE
};

fn anytls() -> Form {
    let mut min = number("min_idle_session", "Min Idle Session");
    min.bind = Bind::Int("min_idle_session");
    assemble(
        "anytls",
        "AnyTLS",
        MUST_TLS,
        vec![
            secret("password", "Password"),
            text("idle_session_check_interval", "Idle Session Check Interval"),
            text("idle_session_timeout", "Idle Session Timeout"),
            min,
        ],
    )
}

fn shadowtls() -> Form {
    let mut version = choice("version", "Version", &["1", "2", "3"]).default("1");
    version.bind = Bind::Int("version");
    assemble(
        "shadowtls",
        "ShadowTLS",
        MUST_TLS,
        vec![version, secret("password", "Password")],
    )
}

const QUIC_TLS: Traits = Traits {
    tls: true,
    must_tls: true,
    quic: true,
    utls: false,
    ..NONE
};

fn tuic() -> Form {
    let mut cc = choice(
        "congestion_control",
        "Congestion Control",
        &["Default", "bbr", "cubic", "new_reno"],
    );
    cc.bind = Bind::Custom(Codec {
        get: |o| match get_str(o, "congestion_control") {
            c if c.is_empty() => "Default".into(),
            c => c,
        },
        set: |o, v, _| put_str(o, "congestion_control", if v == "Default" { "" } else { v }),
    });
    let relay = choice("udp_relay_mode", "UDP Relay Mode", &["native", "quic"]).default("native");
    assemble(
        "tuic",
        "TUIC",
        QUIC_TLS,
        vec![
            text("uuid", "UUID"),
            secret("password", "Password"),
            cc,
            relay,
            checkbox("udp_over_stream", "UDP over stream"),
            checkbox("zero_rtt_handshake", "Zero RTT handshake"),
            text("heartbeat", "Heartbeat"),
        ],
    )
}

// Hysteria: one profile type, two outbound types.

fn hy_version_get(o: &Obj) -> String {
    if get_str(o, "type") == "hysteria" {
        "1"
    } else {
        "2"
    }
    .into()
}

fn hy_version_set(o: &mut Obj, v: &str, _: &Ctx) {
    if v == "1" {
        o.insert("type".into(), "hysteria".into());
        o.remove("realm");
        for k in [
            "password",
            "hop_interval_max",
            "bbr_profile",
            "disable_chrome_parrot",
        ] {
            o.remove(k);
        }
        if o.get("obfs").is_some_and(Value::is_object) {
            o.remove("obfs");
        }
    } else {
        o.insert("type".into(), "hysteria2".into());
        o.remove("auth");
        o.remove("auth_str");
        if o.get("obfs").is_some_and(Value::is_string) {
            o.remove("obfs");
        }
    }
}

fn hy_auth_type_get(o: &Obj) -> String {
    if o.contains_key("auth_str") {
        "STRING".into()
    } else if o.contains_key("auth") {
        "BASE64".into()
    } else {
        String::new()
    }
}

fn hy_auth_get(o: &Obj) -> String {
    if o.contains_key("auth_str") {
        get_str(o, "auth_str")
    } else {
        get_str(o, "auth")
    }
}

fn hy_auth_set(o: &mut Obj, v: &str, ctx: &Ctx) {
    o.remove("auth");
    o.remove("auth_str");
    match ctx.get("auth_type") {
        "BASE64" => put_str(o, "auth", v),
        "STRING" => put_str(o, "auth_str", v),
        _ => {}
    }
}

const HY_OBFS: &[&str] = &["None", "salamander", "gecko"];

/// Without a password no obfs reaches the core, so that opens as None too.
fn hy_obfs_type_get(o: &Obj) -> String {
    let t = get_str(o, "obfs.type").trim().to_lowercase();
    if get_str(o, "obfs.password").is_empty() || t.is_empty() {
        "None".into()
    } else {
        t
    }
}

fn hy_obfs_get(o: &Obj) -> String {
    match o.get("obfs") {
        Some(Value::String(s)) => s.clone(),
        _ => get_str(o, "obfs.password"),
    }
}

fn hy_obfs_set(o: &mut Obj, v: &str, ctx: &Ctx) {
    if ctx.get("version") == "1" {
        put_str(o, "obfs", v);
        return;
    }
    let kind = ctx.get("obfs.type");
    if v.is_empty() || kind == "None" || kind.is_empty() {
        o.remove("obfs");
        return;
    }
    let old = o
        .get("obfs")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let size = |k: &str| old.get(k).cloned().unwrap_or(0.into());
    o.insert(
        "obfs".into(),
        serde_json::json!({
            "type": kind,
            "password": v,
            "min_packet_size": size("min_packet_size"),
            "max_packet_size": size("max_packet_size"),
        }),
    );
}

fn hy_size_set(o: &mut Obj, key: &str, v: &str) {
    if o.get("obfs").is_some_and(Value::is_object) {
        let n = parse_int(v).unwrap_or(0);
        put(o, &format!("obfs.{key}"), Some(n.into()));
    }
}

fn hysteria() -> Form {
    const HY: &[&str] = &["hy"];
    const HY_OBFS_G: &[&str] = &["hy", "obfs"];
    let v1 = Cond::Is("version", &["1"]);
    let v2 = Cond::Is("version", &["2"]);
    let mut version = custom(
        "version",
        "Protocol Version",
        Kind::Choice,
        hy_version_get,
        hy_version_set,
    )
    .resets("hy");
    version.options = &["1", "2"];
    let mut auth_type = custom(
        "auth_type",
        "Authentication Type",
        Kind::Choice,
        hy_auth_type_get,
        |_, _, _| {},
    )
    .show(&v1)
    .resets("auth");
    auth_type.options = &["", "STRING", "BASE64"];
    let mut obfs_type = custom(
        "obfs.type",
        "Obfuscation",
        Kind::Choice,
        hy_obfs_type_get,
        |o, v, _| {
            if v == "None" {
                o.remove("obfs");
            } else if o.get("obfs").is_some_and(Value::is_object) {
                put(o, "obfs.type", Some(v.into()));
            }
        },
    )
    .show(&v2)
    .groups(HY)
    .resets("obfs");
    obfs_type.options = HY_OBFS;
    let mut bbr = choice(
        "bbr_profile",
        "BBR Profile",
        &["", "standard", "conservative", "aggressive"],
    )
    .tip("Congestion control aggressiveness. Leave empty to use the default (standard).")
    .show(&v2)
    .groups(HY);
    bbr.default = "";
    let gecko = Cond::All(vec![v2.clone(), Cond::Is("obfs.type", &["gecko"])]);
    let obfs_on = Cond::Any(vec![
        v1.clone(),
        Cond::All(vec![v2.clone(), Cond::Not("obfs.type", &["None"])]),
    ]);
    let own = vec![
        version,
        Row::new(
            "server_ports",
            "Server Ports",
            Kind::Text,
            Bind::List("server_ports", ","),
        ),
        number("up_mbps", "Up Mbps").default("0"),
        number("down_mbps", "Down Mbps").default("0"),
        auth_type,
        custom(
            "auth",
            "Authentication Payload",
            Kind::Password,
            hy_auth_get,
            hy_auth_set,
        )
        .show(&v1)
        .groups(&["hy", "auth"])
        .fields(&["auth_str"]),
        obfs_type,
        custom(
            "obfs",
            "Obfuscation Password",
            Kind::Password,
            hy_obfs_get,
            hy_obfs_set,
        )
        .show(&obfs_on)
        .groups(HY_OBFS_G),
        secret("password", "Password").show(&v2).groups(HY),
        checkbox("disable_chrome_parrot", "Disable Chrome parrot")
            .tip("Stop making the QUIC handshake look like Chrome's.")
            .show(&v2)
            .groups(HY),
        text("hop_interval", "Hop Interval"),
        text("hop_interval_max", "Hop Interval Max")
            .tip("Hop at a random interval up to this value. Empty: fixed Hop Interval.")
            .show(&v2)
            .groups(HY),
        bbr,
        custom(
            "obfs.min_packet_size",
            "Minimum Packet Size",
            Kind::Number,
            |o| get_str(o, "obfs.min_packet_size").or_zero(),
            |o, v, _| hy_size_set(o, "min_packet_size", v),
        )
        .show(&gecko)
        .groups(HY_OBFS_G),
        custom(
            "obfs.max_packet_size",
            "Maximum Packet Size",
            Kind::Number,
            |o| get_str(o, "obfs.max_packet_size").or_zero(),
            |o, v, _| hy_size_set(o, "max_packet_size", v),
        )
        .show(&gecko)
        .groups(HY_OBFS_G),
    ];
    let mut realm = checkbox_custom("realm", "Realm (NAT traversal)", realm_get, realm_set)
        .tip("Reach a Hysteria2 server behind NAT through a Hysteria Realm service.")
        .show(&v2)
        .groups(HY)
        .resets("realm");
    realm.fields = &["realm"];
    let mut own = own;
    own.push(realm);
    let mut form = assemble_with(
        "hysteria",
        "Hysteria",
        QUIC_TLS,
        Bind::Str("server"),
        Bind::Pos("server_port"),
        vec![
            Section {
                title: "Hysteria",
                rows: own,
            },
            realm_section(&v2),
        ],
    );
    // `locksServerAddress`: realm carries the endpoint, and port hopping needs a range it forbids.
    let realm_off = Cond::Any(vec![v1, Cond::Unset("realm")]);
    for s in &mut form.sections {
        for r in &mut s.rows {
            if matches!(
                r.key,
                "server" | "server_port" | "server_ports" | "hop_interval" | "hop_interval_max"
            ) {
                r.enable = realm_off.clone();
            }
        }
    }
    form
}

fn checkbox_custom(
    key: &'static str,
    label: &'static str,
    get: fn(&Obj) -> String,
    set: fn(&mut Obj, &str, &Ctx),
) -> Row {
    custom(key, label, Kind::Check, get, set)
}

// The Hysteria2 realm (`EditHysteriaRealm`): kept only while realm is on, as `ExportToJson` writes it.

fn realm_get(o: &Obj) -> String {
    o.get("realm").is_some_and(Value::is_object).to_string()
}

/// `applyRealmObject`: realm replaces the server address.
fn realm_set(o: &mut Obj, v: &str, ctx: &Ctx) {
    if v == "true" && ctx.get("version") == "2" {
        for key in ["server", "server_port", "server_ports"] {
            o.remove(key);
        }
        if !o.get("realm").is_some_and(Value::is_object) {
            o.insert(
                "realm".into(),
                serde_json::json!({"server_url": "", "realm_id": ""}),
            );
        }
    } else {
        o.remove("realm");
    }
}

fn realm_on(o: &Obj) -> bool {
    o.get("realm").is_some_and(Value::is_object)
}

fn realm_section(v2: &Cond) -> Section {
    const R: &[&str] = &["realm"];
    const MAP: &[&str] = &["realm", "realm_map"];
    let mapping_on = Cond::Not("realm.ip_version", &["6"]);
    let timing = Cond::All(vec![mapping_on.clone(), Cond::Set("realm.port_mapping")]);
    let mut version = custom(
        "realm.ip_version",
        "IP Version",
        Kind::Choice,
        |o| match get(o, "realm.ip_version").and_then(Value::as_i64) {
            Some(n) if n > 0 => n.to_string(),
            _ => String::new(),
        },
        |o, v, _| {
            if realm_on(o) {
                put(
                    o,
                    "realm.ip_version",
                    matches!(v, "4" | "6").then(|| v.parse::<i64>().unwrap_or(0).into()),
                );
            }
        },
    )
    .show(v2)
    .groups(R)
    .resets("realm_map");
    version.options = &["", "4", "6"];
    let row = |key: &'static str,
               label: &'static str,
               kind: Kind,
               get: fn(&Obj) -> String,
               set: fn(&mut Obj, &str, &Ctx)| {
        custom(key, label, kind, get, set).show(v2).groups(R)
    };
    let url = row(
        "realm.server_url",
        "Realm URL",
        Kind::Text,
        |o| get_str(o, "realm.server_url"),
        |o, v, _| {
            if realm_on(o) {
                put(o, "realm.server_url", Some(v.into()));
            }
        },
    )
    .tip("The realm is a rendezvous service: it hands out the server's current public addresses so the connection can be hole-punched directly. e.g. https://realm.example.com");
    let id = row(
        "realm.realm_id",
        "Realm ID",
        Kind::Text,
        |o| get_str(o, "realm.realm_id"),
        |o, v, _| {
            if realm_on(o) {
                put(o, "realm.realm_id", Some(v.into()));
            }
        },
    )
    .tip("The slot the target Hysteria2 server registered on the realm.");
    let token = row(
        "realm.token",
        "Realm Token",
        Kind::Password,
        |o| get_str(o, "realm.token"),
        |o, v, _| {
            if realm_on(o) {
                put_str(o, "realm.token", v);
            }
        },
    );
    let stun = row(
        "realm.stun_servers",
        "STUN Servers",
        Kind::Text,
        |o| list_text(get(o, "realm.stun_servers"), ","),
        |o, v, _| {
            if realm_on(o) {
                let items = split_list(v, ",");
                put(o, "realm.stun_servers", (!items.is_empty()).then(|| items.into()));
            }
        },
    )
    .tip("STUN servers (host or host:port, comma-separated) to find public addresses. e.g. stun.example.com:3478,...");
    let mapping = custom(
        "realm.port_mapping",
        "Port mapping",
        Kind::Check,
        |o| get_bool(o, "realm.port_mapping.enabled").to_string(),
        |o, v, ctx| {
            if !realm_on(o) {
                return;
            }
            if v == "true" && ctx.get("realm.ip_version") != "6" {
                put(o, "realm.port_mapping.enabled", Some(true.into()));
            } else {
                put(o, "realm.port_mapping", None);
            }
        },
    )
    .tip("Map a UDP port on the router via UPnP or NAT-PMP; IPv4 only.")
    .show(v2)
    .enable(&mapping_on)
    .groups(MAP)
    .resets("realm_map");
    let duration = |key: &'static str,
                    label: &'static str,
                    tip: &'static str,
                    get: fn(&Obj) -> String,
                    set: fn(&mut Obj, &str, &Ctx)| {
        custom(key, label, Kind::Text, get, set)
            .tip(tip)
            .show(v2)
            .enable(&timing)
            .groups(MAP)
    };
    Section {
        title: "Realm (NAT Traversal)",
        rows: vec![
            url,
            id,
            token,
            stun,
            version,
            mapping,
            duration(
                "realm.port_mapping.timeout",
                "Mapping Timeout",
                "e.g. 10s",
                |o| get_str(o, "realm.port_mapping.timeout"),
                |o, v, _| {
                    if get(o, "realm.port_mapping").is_some() {
                        put_str(o, "realm.port_mapping.timeout", v);
                    }
                },
            ),
            duration(
                "realm.port_mapping.lifetime",
                "Mapping Lifetime",
                "e.g. 10m",
                |o| get_str(o, "realm.port_mapping.lifetime"),
                |o, v, _| {
                    if get(o, "realm.port_mapping").is_some() {
                        put_str(o, "realm.port_mapping.lifetime", v);
                    }
                },
            ),
        ],
    }
}

trait OrZero {
    fn or_zero(self) -> String;
}

impl OrZero for String {
    fn or_zero(self) -> String {
        if self.is_empty() { "0".into() } else { self }
    }
}

// WireGuard: the endpoint is the first peer's.

fn reserved_set(o: &mut Obj, v: &str, _: &Ctx) {
    let items: Vec<&str> = v
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if items.is_empty() {
        put(o, "peers.0.reserved", None);
    } else if let Some(n) = items
        .iter()
        .map(|s| parse_int(s))
        .collect::<Option<Vec<i64>>>()
    {
        put(o, "peers.0.reserved", Some(n.into()));
    } else {
        put(o, "peers.0.reserved", Some(v.into()));
    }
}

/// `Peer::WriteKeepalive`: a positive number as a number, a range as text.
fn keepalive_set(o: &mut Obj, v: &str, _: &Ctx) {
    let path = "peers.0.persistent_keepalive_interval";
    match parse_int(v) {
        Some(n) if n > 0 => put(o, path, Some(n.into())),
        Some(_) => put(o, path, None),
        None => put_str(o, path, v),
    }
}

fn amnezia_get(o: &Obj) -> String {
    o.get("amnezia_wg")
        .and_then(Value::as_object)
        .is_some_and(|a| !a.is_empty())
        .to_string()
}

fn amnezia_set(o: &mut Obj, v: &str, _: &Ctx) {
    if v != "true" {
        o.remove("amnezia_wg");
    } else if !o.get("amnezia_wg").is_some_and(Value::is_object) {
        o.insert("amnezia_wg".into(), Obj::new().into());
    }
}

/// `EditWireguard::updateWarpFind`: a WARP peer key, or an address at cloudflareclient.com.
fn wireguard_is_warp(ctx: &Ctx) -> bool {
    throne_model::scanner::profiles::is_warp_peer_key(ctx.get("peers.0.public_key").trim())
        || ctx
            .get("server")
            .trim()
            .to_ascii_lowercase()
            .ends_with(".cloudflareclient.com")
}

fn wireguard() -> Form {
    const A: &[&str] = &["amnezia"];
    let on = Cond::Set("enable_amnezia");
    let n = |key: &'static str, label| number(key, label).show(&on).groups(A).default("0");
    let t = |key: &'static str, label| text(key, label).show(&on).groups(A);
    let own = vec![
        Section {
            title: "WireGuard",
            rows: vec![
                secret("private_key", "Private Key"),
                text("peers.0.public_key", "Public Key").fields(&["peer_public_key", "public_key"]),
                secret("peers.0.pre_shared_key", "Pre Shared Key")
                    .fields(&["pre_shared_key"]),
                custom(
                    "peers.0.reserved",
                    "Reserved",
                    Kind::Text,
                    |o| list_text(get(o, "peers.0.reserved"), ","),
                    reserved_set,
                )
                .fields(&["reserved"]),
                custom(
                    "peers.0.persistent_keepalive_interval",
                    "Persistent Keepalive",
                    Kind::Text,
                    |o| get_str(o, "peers.0.persistent_keepalive_interval"),
                    keepalive_set,
                )
                .tip("persistent_keepalive_interval in seconds, or an AmneziaWG range such as 22-30")
                .fields(&["persistent_keepalive_interval"]),
                Row::new("address", "Local Address", Kind::Text, Bind::List("address", ","))
                    .tip("Interface addresses with prefix, comma-separated."),
                number("mtu", "MTU"),
                number("worker_count", "Workers"),
                checkbox("system", "Use system interface"),
                custom(
                    "enable_amnezia",
                    "Enable Amnezia",
                    Kind::Check,
                    amnezia_get,
                    amnezia_set,
                )
                .resets("amnezia"),
                button("warp_autogen", "Generate WARP config", "pf_warp:wireguard")
                    .tip("Create a Cloudflare WARP account and fill in the fields above."),
                button("warp_find", "Find WARP endpoint", "pf_warp_find")
                    .tip("Search for a WARP endpoint that works on this network. Only for Cloudflare WARP profiles.")
                    .enable(&Cond::Test(wireguard_is_warp)),
            ],
        },
        Section {
            title: "Amnezia Options",
            rows: vec![
                n("amnezia_wg.jc", "Junk Packet Count (Jc)").fields(&["jc"]),
                n("amnezia_wg.jmin", "Junk Packet Min Size (Jmin)").fields(&["jmin"]),
                n("amnezia_wg.jmax", "Junk Packet Max Size (Jmax)").fields(&["jmax"]),
                n("amnezia_wg.s1", "Init Packet Junk Size (S1)").fields(&["s1"]),
                n("amnezia_wg.s2", "Response Packet Junk Size (S2)").fields(&["s2"]),
                n("amnezia_wg.s3", "Cookie Reply Packet Junk Size (S3)").fields(&["s3"]),
                n("amnezia_wg.s4", "Transport Packet Junk Size (S4)").fields(&["s4"]),
                t("amnezia_wg.h1", "Init Packet Magic Header (H1)").fields(&["h1"]),
                t("amnezia_wg.h2", "Response Packet Magic Header (H2)").fields(&["h2"]),
                t("amnezia_wg.h3", "Cookie Reply Packet Magic Header (H3)").fields(&["h3"]),
                t("amnezia_wg.h4", "Transport Packet Magic Header (H4)").fields(&["h4"]),
                t("amnezia_wg.i1", "Signature Packet (I1)").fields(&["i1"]),
                t("amnezia_wg.i2", "Signature Packet (I2)").fields(&["i2"]),
                t("amnezia_wg.i3", "Signature Packet (I3)").fields(&["i3"]),
                t("amnezia_wg.i4", "Signature Packet (I4)").fields(&["i4"]),
                t("amnezia_wg.i5", "Signature Packet (I5)").fields(&["i5"]),
                Row::new(
                    "quic_signature_domain",
                    "QUIC signature domain",
                    Kind::Text,
                    Bind::Action(""),
                )
                .tip("Domain to imitate.")
                .show(&on),
                button(
                    "generate_signature",
                    "Generate QUIC signature",
                    "pf_quic_signature",
                )
                .tip("Fill I1-I5 with Chrome's first QUIC packets to the given domain.")
                .show(&on),
                t("amnezia_wg.header_protection_key", "Header Protection Key")
                    .tip("AmneziaWG 3.0. Base64 key; needs S1-S4 of at least 12.")
                    .fields(&["header_protection_key"]),
                t("amnezia_wg.content_padding_addition", "Content Padding Addition")
                    .tip("AmneziaWG 3.0. Bytes of random trailing padding, as a value or range (e.g. 0-64).")
                    .fields(&["content_padding_addition"]),
                t("amnezia_wg.rekey_after_time", "Rekey After Time")
                    .tip("AmneziaWG 3.0. Seconds before a rekey is attempted, as a value or range.")
                    .fields(&["rekey_after_time"]),
                t("amnezia_wg.rekey_timeout", "Rekey Timeout")
                    .tip("AmneziaWG 3.0. Seconds before a handshake is retried, as a value or range.")
                    .fields(&["rekey_timeout"]),
                t("amnezia_wg.reject_after_time", "Reject After Time")
                    .tip("AmneziaWG 3.0. Seconds before keys are rejected, as a value or range.")
                    .fields(&["reject_after_time"]),
                t("amnezia_wg.keepalive_timeout", "Keepalive Timeout")
                    .tip("AmneziaWG 3.0. Idle seconds before a keepalive, as a value or range.")
                    .fields(&["keepalive_timeout"]),
                t("amnezia_wg.max_handshake_attempts", "Max Handshake Attempts")
                    .tip("AmneziaWG 3.0. Handshake retries before giving up, as a value or range.")
                    .fields(&["max_handshake_attempts"]),
                checkbox("amnezia_wg.random_trailers", "Random trailers")
                    .tip("AmneziaWG 3.1. Append a random trailer to every packet to hide its type.")
                    .show(&on)
                    .groups(A),
                checkbox("amnezia_wg.disable_cookies", "Disable cookies")
                    .tip("AmneziaWG 3.1. Never send fixed-size cookie replies under load.")
                    .show(&on)
                    .groups(A),
            ],
        },
    ];
    assemble_with(
        "wireguard",
        "WireGuard",
        NONE,
        Bind::Str("peers.0.address"),
        Bind::Pos("peers.0.port"),
        own,
    )
}

fn naive() -> Form {
    let mut cc = choice(
        "quic_congestion_control",
        "Congestion Control",
        &["Default", "bbr", "bbr2", "cubic", "reno"],
    );
    cc.bind = Bind::Custom(Codec {
        get: |o| match get_str(o, "quic_congestion_control") {
            c if c.is_empty() => "Default".into(),
            c => c,
        },
        set: |o, v, _| {
            put_str(
                o,
                "quic_congestion_control",
                if v == "Default" { "" } else { v },
            )
        },
    });
    assemble(
        "naive",
        "Naive",
        Traits {
            tls: true,
            must_tls: true,
            limited: true,
            utls: false,
            ..NONE
        },
        vec![
            text("username", "Username"),
            secret("password", "Password"),
            checkbox("quic", "QUIC"),
            custom(
                "extra_headers",
                "Extra Headers",
                Kind::Text,
                |o| headers_text(o.get("extra_headers"), false),
                |o, v, _| put_headers(o, "extra_headers", v, None),
            )
            .tip("Headers sent to the proxy server, e.g. X-Username=\"user\" X-Password=\"pass\""),
            number("insecure_concurrency", "Insecure Concurrency")
                .default("0")
                .tip("Parallel tunnel connections; more are easier to detect. 0: off."),
            checkbox("udp_over_tcp", "UDP over TCP"),
            cc,
        ],
    )
}

fn ssh() -> Form {
    let mut key = Row::new(
        "private_key",
        "Private Key",
        Kind::Lines,
        Bind::Str("private_key"),
    );
    key.kind = Kind::Lines;
    assemble(
        "ssh",
        "SSH",
        NONE,
        vec![
            text("user", "User").fields(&["username"]),
            secret("password", "Password"),
            key,
            text("private_key_path", "Private Key Path"),
            secret("private_key_passphrase", "Private Key Password"),
            Row::new(
                "host_key",
                "Host Key",
                Kind::Text,
                Bind::List("host_key", ","),
            )
            .fields(&["host_key"]),
            Row::new(
                "host_key_algorithms",
                "Host Key Algorithms",
                Kind::Text,
                Bind::List("host_key_algorithms", ","),
            ),
            text("client_version", "Client Version"),
        ],
    )
}

fn snell() -> Form {
    let v4 = Cond::Is("version", &["4"]);
    let v6 = Cond::Is("version", &["6"]);
    let mut version = choice("version", "Version", &["4", "6"]).default("4");
    version.bind = Bind::Int("version");
    let mut obfs = choice("obfs_mode", "Obfuscation", &["", "none", "http", "tls"]).show(&v4);
    obfs.default = "";
    assemble(
        "snell",
        "Snell",
        NONE,
        vec![
            version,
            secret("psk", "PSK"),
            secret("userkey", "User Key").tip(
                "Per-user key on a multi-user server. Leave empty when the server only has a PSK.",
            ),
            choice("network", "Network", &["", "tcp", "udp"]).tip(
                "Restrict this outbound to one network. Leave empty to carry both TCP and UDP.",
            ),
            obfs,
            text("obfs_host", "Obfuscation Host").show(&v4),
            choice("mode", "Mode", &["", "default", "unshaped", "unsafe-raw"])
                .tip("Snell v6 traffic shaping; unsafe-raw is faster but easier to fingerprint.")
                .show(&v6),
            checkbox("reuse", "Reuse connections")
                .tip("Keep idle connections to the server open and reuse them for later requests."),
        ],
    )
}

fn mieru() -> Form {
    let mut transport = choice("transport", "Transport", &["TCP", "UDP"]).default("TCP");
    transport.bind = Bind::Text("transport");
    let mut ports = Row::new(
        "server_ports",
        "Server Ports",
        Kind::Text,
        Bind::List("server_ports", ","),
    );
    ports.tip = "9000-9010,9020-9030";
    assemble(
        "mieru",
        "Mieru",
        NONE,
        vec![
            text("username", "Username"),
            secret("password", "Password"),
            transport,
            choice(
                "multiplexing",
                "Multiplexing",
                &[
                    "",
                    "MULTIPLEXING_OFF",
                    "MULTIPLEXING_LOW",
                    "MULTIPLEXING_MIDDLE",
                    "MULTIPLEXING_HIGH",
                ],
            ),
            text("traffic_pattern", "Traffic Pattern"),
            ports,
        ],
    )
}

fn trusttunnel() -> Form {
    let mut cc = choice(
        "quic_congestion_control",
        "Congestion Control",
        &["Default", "bbr", "cubic", "reno"],
    )
    .show(&Cond::Set("quic"));
    cc.bind = Bind::Custom(Codec {
        get: |o| match get_str(o, "quic_congestion_control") {
            c if c.is_empty() => "Default".into(),
            c => c,
        },
        set: |o, v, _| {
            put_str(
                o,
                "quic_congestion_control",
                if v == "Default" { "" } else { v },
            )
        },
    });
    assemble(
        "trusttunnel",
        "TrustTunnel",
        Traits {
            quic_dial: QuicDial::Check("quic"),
            ..MUST_TLS
        },
        vec![
            text("username", "Username"),
            secret("password", "Password"),
            text("custom_sni", "Custom SNI")
                .tip("SNI sent instead of the TLS server name; not with ECH or REALITY."),
            text("client_random", "Client Random")
                .tip("ClientHello random prefix the server requires; not with ECH or REALITY."),
            text("client_random_auth_key", "Client Random Key").tip(
                "Hex key of the server's client_random_auth_key rule; use instead of Client Random",
            ),
            checkbox("health_check", "Health check"),
            checkbox("quic", "QUIC").resets("quic"),
            cc.groups(&["quic"]),
        ],
    )
}

const MASQUE_HTTP: &[&str] = &["HTTP/3 (fallback to HTTP/2)", "HTTP/3 only", "HTTP/2"];

fn masque() -> Form {
    let mut http = custom(
        "http_version",
        "HTTP Version",
        Kind::Choice,
        |o| {
            let i = if get(o, "http_version").and_then(Value::as_i64) == Some(2) {
                2
            } else if get_bool(o, "disable_version_fallback") {
                1
            } else {
                0
            };
            MASQUE_HTTP[i].into()
        },
        |o, v, _| {
            let (version, no_fallback) = match MASQUE_HTTP.iter().position(|m| *m == v) {
                Some(1) => (Some(3), true),
                Some(2) => (Some(2), false),
                _ => (None, false),
            };
            put(o, "http_version", version.map(Value::from));
            put(
                o,
                "disable_version_fallback",
                no_fallback.then_some(true.into()),
            );
        },
    )
    .tip("HTTP/3 runs over UDP; HTTP/2 runs over TLS on TCP and works where UDP is blocked.");
    http.options = MASQUE_HTTP;
    assemble(
        "masque",
        "MASQUE",
        Traits {
            quic: true,
            reality: false,
            ..MUST_TLS
        },
        vec![
            secret("private_key", "Private Key").tip("Base64 DER of the enrolled ECDSA P-256 key."),
            text("peer_public_key", "Peer Public Key")
                .tip("Base64 DER of the server's public key; pins the server certificate."),
            Row::new(
                "address",
                "Local Address",
                Kind::Text,
                Bind::List("address", ","),
            )
            .tip("Tunnel addresses, comma-separated, e.g. 172.16.0.2/32,2606:4700::1/128."),
            number("mtu", "MTU"),
            http,
            button("warp_autogen", "Generate WARP identity", "pf_warp:masque")
                .tip("Register a Cloudflare WARP device for MASQUE and fill in its fields."),
            button("warp_find", "Find WARP endpoint", "pf_warp_find")
                .tip("Search for a WARP endpoint that works on this network."),
        ],
    )
}

// DNS tunnels: no server of their own (the resolvers carry the traffic).

const SERVERLESS: Traits = Traits {
    server: false,
    ..NONE
};

fn mapped(
    key: &'static str,
    label: &'static str,
    labels: &'static [&'static str],
    stored: &'static [&'static str],
) -> Row {
    let mut r = Row::new(key, label, Kind::Choice, Bind::Map(key, labels, stored));
    r.options = labels;
    r.default = labels[0];
    r
}

const DNSTT_MODES: &[&str] = &["DNSTT", "VayDNS", "VayDNS (dnstt-compatible)"];
const DNSTT_BACKENDS: &[&str] = &["None (chain only)", "SOCKS5", "Shadowsocks", "SSH"];
const DNSTT_BACKEND_KEYS: &[&str] = &["", "socks", "shadowsocks", "ssh"];

fn dnstt_mode_get(o: &Obj) -> String {
    let i = if get_str(o, "mode") != "vaydns" {
        0
    } else if get_bool(o, "dnstt_compat") {
        2
    } else {
        1
    };
    DNSTT_MODES[i].into()
}

fn dnstt_mode_set(o: &mut Obj, v: &str, _: &Ctx) {
    let i = DNSTT_MODES.iter().position(|m| *m == v).unwrap_or(0);
    o.insert(
        "mode".into(),
        if i == 0 { "dnstt" } else { "vaydns" }.into(),
    );
    put(o, "dnstt_compat", (i == 2).then_some(true.into()));
}

fn dnstt_backend_get(o: &Obj) -> String {
    let i = DNSTT_BACKEND_KEYS
        .iter()
        .skip(1)
        .position(|k| o.get(*k).is_some_and(Value::is_object))
        .map_or(0, |i| i + 1);
    DNSTT_BACKENDS[i].into()
}

/// Only the chosen backend's object is kept, even when it holds no field yet.
fn dnstt_backend_finish(o: &mut Obj, ctx: &Ctx) {
    let chosen = DNSTT_BACKENDS
        .iter()
        .position(|b| *b == ctx.get("backend"))
        .map_or("", |i| DNSTT_BACKEND_KEYS[i]);
    for key in &DNSTT_BACKEND_KEYS[1..] {
        if *key != chosen {
            o.remove(*key);
        }
    }
    if !chosen.is_empty() && !o.get(chosen).is_some_and(Value::is_object) {
        o.insert(chosen.into(), Obj::new().into());
    }
}

fn rps_set(o: &mut Obj, v: &str, _: &Ctx) {
    let t = v.strip_suffix('.').unwrap_or(v);
    match t.parse::<f64>() {
        Ok(r) if r.is_finite() && r > 0.0 => {
            let n = if r.fract() == 0.0 && r < 1e15 {
                Value::from(r as i64)
            } else {
                Value::from(r)
            };
            o.insert("rps".into(), n);
        }
        Ok(_) => {
            o.remove("rps");
        }
        Err(_) if t.is_empty() => {
            o.remove("rps");
        }
        Err(_) => {}
    }
}

fn dnstt() -> Form {
    let vay = Cond::Not("mode", &["DNSTT"]);
    let native = Cond::Is("mode", &["VayDNS"]);
    let socks = Cond::Is("backend", &["SOCKS5"]);
    let ss = Cond::Is("backend", &["Shadowsocks"]);
    let ssh = Cond::Is("backend", &["SSH"]);
    let mut mode = custom("mode", "Mode", Kind::Choice, dnstt_mode_get, dnstt_mode_set);
    mode.options = DNSTT_MODES;
    let mut backend = custom(
        "backend",
        "Type",
        Kind::Choice,
        dnstt_backend_get,
        |_, _, _| {},
    );
    backend.options = DNSTT_BACKENDS;
    let mut ss_method = choice(
        "shadowsocks.method",
        "Encryption",
        throne_shadowsocks_methods(),
    )
    .show(&ss)
    .fields(&["ss_method", "shadowsocks"]);
    ss_method.default = "";
    let ssh_key = Row::new(
        "ssh.private_key",
        "Private Key",
        Kind::Lines,
        Bind::Str("ssh.private_key"),
    )
    .show(&ssh)
    .fields(&["ssh_private_key"]);
    let mut form = assemble_with(
        "dnstt",
        "DNSTT / VayDNS",
        SERVERLESS,
        Bind::Str("server"),
        Bind::Pos("server_port"),
        vec![
            Section {
                title: "DNSTT / VayDNS",
                rows: vec![
                    mode,
                    text("domain", "Domain").tip("t.example.com"),
                    text("public_key", "Public Key"),
                    mapped(
                        "record_type",
                        "Record Type",
                        &[
                            "Default", "TXT", "NULL", "CNAME", "A", "AAAA", "MX", "NS", "SRV",
                            "CAA",
                        ],
                        &[
                            "", "txt", "null", "cname", "a", "aaaa", "mx", "ns", "srv", "caa",
                        ],
                    )
                    .show(&native),
                    number("client_id_size", "Client ID Size").show(&native),
                    number("max_qname_len", "Max QNAME Length").show(&vay),
                    // `updatePayload`, derived from the rows above (`extras::derive`).
                    Row::new("payload", "Payload per Query", Kind::Note, Bind::Action("")),
                ],
            },
            Section {
                title: "Resolvers",
                rows: vec![
                    lines("resolvers", "Resolvers")
                        .tip("One per line. Empty uses the system resolver."),
                    resolver_list(),
                    find_resolvers(),
                    mapped(
                        "resolver_strategy",
                        "Strategy",
                        &["Default", "round_robin", "failover", "fanout"],
                        &["", "round_robin", "failover", "fanout"],
                    ),
                    checkbox("tcp_fallback", "Retry truncated replies over TCP"),
                ],
            },
            Section {
                title: "Backend",
                rows: vec![
                    backend,
                    text("socks.username", "Username").show(&socks),
                    secret("socks.password", "Password").show(&socks),
                    checkbox("socks.udp_over_tcp", "UDP over TCP").show(&socks),
                    ss_method,
                    secret("shadowsocks.password", "Password")
                        .show(&ss)
                        .fields(&["ss_password"]),
                    checkbox("shadowsocks.udp_over_tcp", "UDP over TCP").show(&ss),
                    text("ssh.user", "User").show(&ssh).fields(&["ssh"]),
                    secret("ssh.password", "Password")
                        .show(&ssh)
                        .fields(&["ssh_auth"]),
                    ssh_key,
                    text("ssh.private_key_path", "Private Key Path").show(&ssh),
                    secret("ssh.private_key_passphrase", "Private Key Password").show(&ssh),
                    lines("ssh.host_key", "Host Keys")
                        .tip("One per line")
                        .show(&ssh)
                        .fields(&["ssh_host_key"]),
                    Row::new(
                        "ssh.host_key_algorithms",
                        "Host Key Algorithms",
                        Kind::Text,
                        Bind::List("ssh.host_key_algorithms", ","),
                    )
                    .show(&ssh),
                    text("ssh.client_version", "Client Version")
                        .show(&ssh)
                        .fields(&["ssh_client_version"]),
                ],
            },
            Section {
                title: "Advanced",
                rows: vec![
                    text("idle_timeout", "Idle Timeout"),
                    text("keepalive_interval", "Keepalive Interval"),
                    custom(
                        "rps",
                        "Queries per Second",
                        Kind::Text,
                        |o| get_str(o, "rps"),
                        rps_set,
                    ),
                ],
            },
        ],
    );
    form.finish = Some(dnstt_backend_finish);
    form
}

fn masterdns() -> Form {
    const COMPRESSION_LABELS: &[&str] = &["Default", "Off", "zstd", "lz4", "zlib"];
    const COMPRESSIONS: &[&str] = &["", "off", "zstd", "lz4", "zlib"];
    const STRATEGIES: &[&str] = &[
        "",
        "round_robin",
        "random",
        "least_loss",
        "lowest_latency",
        "hybrid",
        "loss_then_latency",
        "least_loss_top_random",
        "least_loss_top_round_robin",
    ];
    const STRATEGY_LABELS: &[&str] = &[
        "Default",
        "round_robin",
        "random",
        "least_loss",
        "lowest_latency",
        "hybrid",
        "loss_then_latency",
        "least_loss_top_random",
        "least_loss_top_round_robin",
    ];
    let mut method = choice(
        "encryption_method",
        "Encryption",
        &[
            "none",
            "xor",
            "chacha20",
            "aes-128-gcm",
            "aes-192-gcm",
            "aes-256-gcm",
        ],
    )
    .default("xor");
    method.bind = Bind::Custom(Codec {
        get: |o| match get_str(o, "encryption_method") {
            m if m.is_empty() => "xor".into(),
            m => m,
        },
        set: |o, v, _| put_str(o, "encryption_method", v),
    });
    let mtu = |key: &'static str, label: &'static str| number(key, label);
    assemble_with(
        "masterdns",
        "MasterDNS",
        SERVERLESS,
        Bind::Str("server"),
        Bind::Pos("server_port"),
        vec![
            Section {
                title: "MasterDNS",
                rows: vec![
                    lines("domain", "Domains").tip("One per line"),
                    mapped(
                        "mode",
                        "Mode",
                        &["SOCKS5", "TCP / custom chain"],
                        &["socks5", "tcp"],
                    ),
                    method,
                    secret("encryption_key", "Key"),
                ],
            },
            Section {
                title: "Resolvers",
                rows: vec![
                    lines("resolvers", "Resolvers")
                        .tip("One per line. Empty uses the system resolver."),
                    resolver_list(),
                    find_resolvers(),
                    mapped(
                        "balancing_strategy",
                        "Strategy",
                        STRATEGY_LABELS,
                        STRATEGIES,
                    ),
                ],
            },
            Section {
                title: "Transfer",
                rows: vec![
                    number("packet_duplication", "Duplication").tip("3"),
                    number("setup_packet_duplication", "Setup Duplication").tip("4"),
                    mapped(
                        "upload_compression",
                        "Upload Compression",
                        COMPRESSION_LABELS,
                        COMPRESSIONS,
                    ),
                    mapped(
                        "download_compression",
                        "Download Compression",
                        COMPRESSION_LABELS,
                        COMPRESSIONS,
                    ),
                    checkbox("base64_response", "Base64-encoded replies"),
                ],
            },
            Section {
                title: "MTU",
                rows: vec![
                    mtu("mtu.min_upload", "Min Upload").fields(&["mtu_min_upload"]),
                    mtu("mtu.max_upload", "Max Upload"),
                    mtu("mtu.min_download", "Min Download").fields(&["mtu_min_download"]),
                    mtu("mtu.max_download", "Max Download"),
                ],
            },
            Section {
                title: "Advanced",
                rows: vec![
                    mtu("mtu.test_retries", "MTU Test Retries").fields(&["mtu_test_retries"]),
                    text("mtu.test_timeout", "MTU Test Timeout").fields(&["mtu_test_timeout"]),
                    mtu("mtu.test_parallelism", "MTU Test Parallelism")
                        .fields(&["mtu_test_parallelism"]),
                    custom(
                        "mtu.auto_remove_low",
                        "Drop resolvers below the minimum MTU",
                        Kind::Check,
                        |o| {
                            get(o, "mtu.auto_remove_low")
                                .and_then(Value::as_bool)
                                .unwrap_or(true)
                                .to_string()
                        },
                        |o, v, _| {
                            put(
                                o,
                                "mtu.auto_remove_low",
                                (v != "true").then_some(false.into()),
                            )
                        },
                    ),
                ],
            },
        ],
    )
}

mod vpn;
mod xray;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use throne_model::diag::config::{ConfigInput, apply};
    use throne_model::{Outbound, Profile};

    const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
    const WG_KEY: &str = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
    const WG_PEER: &str = "HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=";
    const REALITY: &str = "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0";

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

    /// What `ApplyConfig` says about the edited outbound.
    fn applies(kind: &str, outbound: &Obj) -> Result<(), String> {
        let mut p = Profile::new(1, Outbound::from_json(outbound.clone()));
        p.id = 1;
        p.profile_type = kind.into();
        let none = |_: i64| None;
        apply(&p, &ConfigInput::Outbound(outbound.clone()), &none)
            .map(|_| ())
            .map_err(|e| format!("{e:?}"))
    }

    /// Load then store gives the sample back unchanged, the sample passes the form's checks, and
    /// `ApplyConfig` takes it.
    fn round_trip(kind: &str, sample: Value) -> (Form, Obj, Vec<String>) {
        let f = form_for(kind).unwrap();
        let o = obj(sample);
        let values = load(&f, &o);
        assert_eq!(values.len(), f.len());
        assert_eq!(store(&f, &values, &o), o, "{kind} round trip");
        let checked = check(&f, &values, &o);
        assert!(!checked.has_error, "{kind}: {checked:?}");
        applies(kind, &o).unwrap_or_else(|e| panic!("{kind}: {e}"));
        (f, o, values)
    }

    #[test]
    fn socks_round_trip_and_version() {
        let (f, o, mut v) = round_trip(
            "socks",
            json!({"type": "socks", "tag": "s", "server": "1.2.3.4", "server_port": 1080,
                   "version": "4a", "username": "u", "uot": true, "tcp_fast_open": true}),
        );
        assert_eq!(row(&f, &v, "version"), "4a");
        assert_eq!(row(&f, &v, "uot"), "true");
        assert_eq!(row(&f, &v, "tcp_fast_open"), "true");
        set(&f, &mut v, "version", "5");
        set(&f, &mut v, "password", "secret");
        let out = store(&f, &v, &o);
        assert!(!out.contains_key("version"));
        assert_eq!(out["password"], "secret");
        assert_eq!(out["username"], "u");
        applies("socks", &out).unwrap();
    }

    #[test]
    fn socks_warning_lands_on_the_password() {
        let f = form_for("socks").unwrap();
        let o = obj(json!({"type": "socks", "server": "1.2.3.4", "server_port": 1080}));
        let mut v = load(&f, &o);
        set(&f, &mut v, "password", "p");
        let c = check(&f, &v, &o);
        assert!(!c.has_error);
        assert_eq!(
            row(&f, &c.warnings, "password"),
            "Enter a user name too; without one the password is not sent."
        );
    }

    #[test]
    fn http_round_trip_with_tls() {
        let (f, o, mut v) = round_trip(
            "http",
            json!({"type": "http", "tag": "h", "server": "h.example.com", "server_port": 443,
                   "username": "u", "password": "p", "path": "/x",
                   "tls": {"enabled": true, "server_name": "h.example.com", "insecure": true,
                           "alpn": ["h2", "http/1.1"]}}),
        );
        assert_eq!(row(&f, &v, "tls.enabled"), "tls");
        assert_eq!(row(&f, &v, "tls.alpn"), "h2,http/1.1");
        let s = states(&f, &v);
        assert!(s[f.index("tls.server_name").unwrap()].visible);
        set(&f, &mut v, "tls.enabled", "");
        let s = states(&f, &v);
        assert!(!s[f.index("tls.server_name").unwrap()].visible);
        let out = store(&f, &v, &o);
        assert!(!out.contains_key("tls"));
        assert_eq!(out["path"], "/x", "fields the form does not show are kept");
    }

    #[test]
    fn turning_tls_on_writes_the_tls_rows() {
        let f = form_for("trojan").unwrap();
        let o = obj(
            json!({"type": "trojan", "server": "t.example.com", "server_port": 443, "password": "p"}),
        );
        let mut v = load(&f, &o);
        assert_eq!(row(&f, &v, "tls.enabled"), "");
        set(&f, &mut v, "tls.enabled", "tls");
        set(&f, &mut v, "tls.server_name", "sni.example.com");
        set(&f, &mut v, "tls.utls.fingerprint", "chrome");
        set(&f, &mut v, "tls.fragment", "Handshake + Records");
        let out = store(&f, &v, &o);
        assert_eq!(
            Value::Object(out["tls"].as_object().unwrap().clone()),
            json!({"enabled": true, "server_name": "sni.example.com",
                   "utls": {"enabled": true, "fingerprint": "chrome"},
                   "fragment": true, "record_fragment": true})
        );
        applies("trojan", &out).unwrap();
    }

    #[test]
    fn trojan_round_trip_with_ws() {
        let (f, o, mut v) = round_trip(
            "trojan",
            json!({"type": "trojan", "tag": "t", "server": "t.example.com", "server_port": 443,
                   "password": "p",
                   "tls": {"enabled": true, "server_name": "t.example.com", "fragment": false},
                   "transport": {"type": "ws", "path": "/ws", "max_early_data": 2048,
                                 "early_data_header_name": "Sec-WebSocket-Protocol",
                                 "headers": {"Host": "cdn.example.com", "X-A": "b c"}},
                   "multiplex": {"enabled": false}}),
        );
        assert_eq!(row(&f, &v, "network"), "ws");
        assert_eq!(row(&f, &v, "transport.host"), "cdn.example.com");
        assert_eq!(row(&f, &v, "transport.headers"), "X-A=\"b c\"");
        assert_eq!(row(&f, &v, "tls.fragment"), "Off");
        assert_eq!(row(&f, &v, "multiplex"), "Off");
        // Another transport starts from its own fields.
        set(&f, &mut v, "network", "httpupgrade");
        set(&f, &mut v, "transport.path", "/up");
        let out = store(&f, &v, &o);
        assert_eq!(
            out["transport"],
            json!({"type": "httpupgrade", "path": "/up", "host": "cdn.example.com",
                   "headers": {"X-A": "b c"}})
        );
        applies("trojan", &out).unwrap();
        // Back to tcp drops the transport.
        set(&f, &mut v, "network", "tcp");
        assert!(!store(&f, &v, &o).contains_key("transport"));
    }

    #[test]
    fn headers_must_pair() {
        let f = form_for("trojan").unwrap();
        let o = obj(
            json!({"type": "trojan", "server": "t.example.com", "server_port": 443, "password": "p",
                           "transport": {"type": "ws"}}),
        );
        let mut v = load(&f, &o);
        set(&f, &mut v, "transport.headers", "lonely");
        let c = check(&f, &v, &o);
        assert!(c.has_error);
        assert!(row(&f, &c.errors, "transport.headers").starts_with("Write Name=value pairs"));
    }

    #[test]
    fn vmess_round_trip_with_grpc() {
        let (f, _, v) = round_trip(
            "vmess",
            json!({"type": "vmess", "tag": "m", "server": "m.example.com", "server_port": 443,
                   "uuid": UUID, "security": "zero", "alter_id": 1, "packet_encoding": "",
                   "tls": {"enabled": true, "server_name": "m.example.com"},
                   "transport": {"type": "grpc", "service_name": "svc"}}),
        );
        assert_eq!(row(&f, &v, "security"), "zero");
        assert_eq!(row(&f, &v, "alter_id"), "1");
        assert_eq!(row(&f, &v, "transport.service_name"), "svc");
        let s = states(&f, &v);
        assert!(s[f.index("transport.service_name").unwrap()].visible);
        assert!(!s[f.index("transport.path").unwrap()].visible);
    }

    #[test]
    fn vless_round_trip_with_reality() {
        let (f, o, mut v) = round_trip(
            "vless",
            json!({"type": "vless", "tag": "v", "server": "v.example.com", "server_port": 443,
                   "uuid": UUID, "flow": "xtls-rprx-vision", "packet_encoding": "xudp",
                   "tls": {"enabled": true, "server_name": "www.microsoft.com",
                           "utls": {"enabled": true, "fingerprint": "chrome"},
                           "reality": {"enabled": true, "public_key": REALITY, "short_id": "0123abcd"}}}),
        );
        assert_eq!(row(&f, &v, "tls.reality.public_key"), REALITY);
        assert_eq!(row(&f, &v, "tls.reality.short_id"), "0123abcd");
        // Vision blocks the multiplex.
        let s = states(&f, &v);
        assert!(!s[f.index("multiplex").unwrap()].enabled);
        // A bad key and short id land on their rows.
        set(&f, &mut v, "tls.reality.public_key", "nope");
        set(&f, &mut v, "tls.reality.short_id", "xyz");
        let c = check(&f, &v, &o);
        assert!(c.has_error);
        assert!(
            !row(&f, &c.errors, "tls.reality.public_key").is_empty(),
            "{c:?}"
        );
        assert!(
            !row(&f, &c.errors, "tls.reality.short_id").is_empty(),
            "{c:?}"
        );
        // Clearing the key turns Reality off.
        set(&f, &mut v, "tls.reality.public_key", "");
        let out = store(&f, &v, &o);
        assert!(out["tls"].get("reality").is_none());
    }

    #[test]
    fn vless_uuid_and_flow_errors() {
        let f = form_for("vless").unwrap();
        let o = obj(
            json!({"type": "vless", "server": "v.example.com", "server_port": 443, "uuid": UUID,
                           "packet_encoding": "xudp"}),
        );
        let mut v = load(&f, &o);
        set(&f, &mut v, "uuid", "");
        set(&f, &mut v, "flow", "xtls-rprx-vision");
        let c = check(&f, &v, &o);
        assert!(c.has_error);
        assert_eq!(row(&f, &c.errors, "uuid"), "This field is required.");
        assert!(!row(&f, &c.errors, "flow").is_empty(), "{c:?}");
    }

    #[test]
    fn shadowsocks_round_trip_with_custom_mux() {
        let (f, o, mut v) = round_trip(
            "shadowsocks",
            json!({"type": "shadowsocks", "tag": "ss", "server": "s.example.com", "server_port": 8388,
                   "method": "aes-256-gcm", "password": "pw", "plugin": "obfs-local",
                   "plugin_opts": "obfs=http;obfs-host=www.example.com", "udp_over_tcp": true,
                   "multiplex": {"enabled": true, "protocol": "h2mux", "max_streams": 4, "padding": true}}),
        );
        assert_eq!(row(&f, &v, "multiplex"), "Custom");
        assert_eq!(row(&f, &v, "multiplex.protocol"), "h2mux");
        assert_eq!(row(&f, &v, "multiplex.mode"), "Max streams");
        assert_eq!(row(&f, &v, "multiplex.max_streams"), "4");
        set(&f, &mut v, "multiplex.mode", "Max connections");
        set(&f, &mut v, "multiplex.max_connections", "2");
        set(&f, &mut v, "multiplex.min_streams", "3");
        let out = store(&f, &v, &o);
        assert_eq!(
            out["multiplex"],
            json!({"enabled": true, "protocol": "h2mux", "max_connections": 2, "min_streams": 3, "padding": true})
        );
        set(&f, &mut v, "multiplex", "On");
        assert_eq!(store(&f, &v, &o)["multiplex"], json!({"enabled": true}));
        set(&f, &mut v, "multiplex", "Keep default");
        assert!(!store(&f, &v, &o).contains_key("multiplex"));
        set(&f, &mut v, "method", "bogus");
        let c = check(&f, &v, &o);
        assert!(!row(&f, &c.errors, "method").is_empty(), "{c:?}");
    }

    #[test]
    fn shadowsocks_old_plugin_with_options() {
        let f = form_for("shadowsocks").unwrap();
        let o = obj(
            json!({"type": "shadowsocks", "server": "s", "server_port": 1, "method": "none",
                           "plugin": "obfs;obfs=tls"}),
        );
        let mut v = load(&f, &o);
        assert_eq!(row(&f, &v, "plugin"), "obfs-local");
        assert_eq!(row(&f, &v, "plugin_opts"), "obfs=tls");
        set(&f, &mut v, "plugin_opts", "obfs=http");
        let out = store(&f, &v, &o);
        assert_eq!(out["plugin"], "obfs");
        assert_eq!(out["plugin_opts"], "obfs=http");
    }

    #[test]
    fn anytls_round_trip() {
        let (f, _, v) = round_trip(
            "anytls",
            json!({"type": "anytls", "tag": "a", "server": "a.example.com", "server_port": 443,
                   "password": "p", "idle_session_check_interval": "30s", "idle_session_timeout": "30s",
                   "min_idle_session": 0, "tls": {"enabled": true, "server_name": "a.example.com"}}),
        );
        assert_eq!(row(&f, &v, "min_idle_session"), "0");
        let s = states(&f, &v);
        assert!(
            !s[f.index("tls.enabled").unwrap()].enabled,
            "AnyTLS must use TLS"
        );
        assert_eq!(row(&f, &v, "tls.enabled"), "tls");
    }

    #[test]
    fn shadowtls_round_trip() {
        let (f, o, mut v) = round_trip(
            "shadowtls",
            json!({"type": "shadowtls", "tag": "st", "server": "s.example.com", "server_port": 443,
                   "version": 3, "password": "p", "tls": {"enabled": true, "server_name": "www.apple.com"}}),
        );
        assert_eq!(row(&f, &v, "version"), "3");
        set(&f, &mut v, "password", "");
        let c = check(&f, &v, &o);
        assert!(c.has_error);
        assert!(!row(&f, &c.errors, "password").is_empty(), "{c:?}");
    }

    #[test]
    fn tuic_round_trip() {
        let (f, o, mut v) = round_trip(
            "tuic",
            json!({"type": "tuic", "tag": "tu", "server": "t.example.com", "server_port": 443,
                   "uuid": UUID, "password": "p", "congestion_control": "bbr",
                   "udp_relay_mode": "quic", "heartbeat": "10s", "zero_rtt_handshake": true,
                   "idle_timeout": "30s",
                   "tls": {"enabled": true, "server_name": "t.example.com", "alpn": ["h3"]}}),
        );
        assert_eq!(row(&f, &v, "congestion_control"), "bbr");
        assert_eq!(row(&f, &v, "idle_timeout"), "30s");
        let s = states(&f, &v);
        assert!(!s[f.index("tls.utls.fingerprint").unwrap()].enabled);
        // usesQuic() is TrustTunnel's alone, so the dialog leaves Reality enabled here.
        assert!(s[f.index("tls.reality.public_key").unwrap()].enabled);
        set(&f, &mut v, "congestion_control", "Default");
        set(&f, &mut v, "heartbeat", "soon");
        let out = store(&f, &v, &o);
        assert!(!out.contains_key("congestion_control"));
        let c = check(&f, &v, &o);
        assert!(!row(&f, &c.errors, "heartbeat").is_empty(), "{c:?}");
    }

    #[test]
    fn hysteria2_round_trip_and_switch_to_v1() {
        let (f, o, mut v) = round_trip(
            "hysteria",
            json!({"type": "hysteria2", "tag": "hy", "server": "h.example.com", "server_port": 443,
                   "server_ports": ["2000:3000"], "hop_interval": "30s", "password": "p",
                   "obfs": {"type": "salamander", "password": "ob", "min_packet_size": 0, "max_packet_size": 0},
                   "tls": {"enabled": true, "server_name": "h.example.com"}}),
        );
        assert_eq!(row(&f, &v, "version"), "2");
        assert_eq!(row(&f, &v, "obfs.type"), "salamander");
        assert_eq!(row(&f, &v, "obfs"), "ob");
        assert_eq!(row(&f, &v, "server_ports"), "2000:3000");
        let s = states(&f, &v);
        assert!(!s[f.index("auth").unwrap()].visible);
        assert!(!s[f.index("obfs.min_packet_size").unwrap()].visible);
        set(&f, &mut v, "obfs.type", "gecko");
        set(&f, &mut v, "obfs.max_packet_size", "1200");
        let out = store(&f, &v, &o);
        assert_eq!(
            out["obfs"],
            json!({"type": "gecko", "password": "ob", "min_packet_size": 0, "max_packet_size": 1200})
        );
        set(&f, &mut v, "version", "1");
        set(&f, &mut v, "auth_type", "STRING");
        set(&f, &mut v, "auth", "token");
        let out = store(&f, &v, &o);
        assert_eq!(out["type"], "hysteria");
        assert_eq!(out["auth_str"], "token");
        assert_eq!(out["obfs"], "ob");
        assert!(!out.contains_key("password"));
        applies("hysteria", &out).unwrap();
    }

    #[test]
    fn hysteria1_round_trip() {
        let (f, _, v) = round_trip(
            "hysteria",
            json!({"type": "hysteria", "tag": "h1", "server": "h.example.com", "server_port": 443,
                   "up_mbps": 10, "down_mbps": 50, "obfs": "ob", "auth": "dG9rZW4=",
                   "tls": {"enabled": true, "server_name": "h.example.com"}}),
        );
        assert_eq!(row(&f, &v, "auth_type"), "BASE64");
        assert_eq!(row(&f, &v, "auth"), "dG9rZW4=");
        assert_eq!(row(&f, &v, "obfs"), "ob");
    }

    #[test]
    fn hysteria2_realm() {
        let (f, o, mut v) = round_trip(
            "hysteria",
            json!({"type": "hysteria2", "tag": "r", "password": "p",
                   "realm": {"server_url": "https://realm.example.com", "realm_id": "slot",
                             "stun_servers": ["stun.example.com:3478"], "ip_version": 4,
                             "port_mapping": {"enabled": true, "timeout": "10s"}},
                   "tls": {"enabled": true, "server_name": "h.example.com"}}),
        );
        assert_eq!(row(&f, &v, "realm"), "true");
        assert_eq!(row(&f, &v, "realm.stun_servers"), "stun.example.com:3478");
        assert_eq!(row(&f, &v, "realm.ip_version"), "4");
        assert_eq!(row(&f, &v, "realm.port_mapping"), "true");
        let s = states(&f, &v);
        assert!(
            !s[f.index("server").unwrap()].enabled,
            "realm locks the address"
        );
        assert!(s[f.index("realm.port_mapping.timeout").unwrap()].enabled);
        // IPv6 has no gateway mapping.
        set(&f, &mut v, "realm.ip_version", "6");
        assert!(!states(&f, &v)[f.index("realm.port_mapping").unwrap()].enabled);
        let out = store(&f, &v, &o);
        assert_eq!(
            out["realm"],
            json!({"server_url": "https://realm.example.com", "realm_id": "slot",
                   "stun_servers": ["stun.example.com:3478"], "ip_version": 6})
        );
        applies("hysteria", &out).unwrap();
        set(&f, &mut v, "realm.stun_servers", "");
        let c = check(&f, &v, &o);
        assert_eq!(
            row(&f, &c.errors, "realm"),
            "Realm needs a URL, an ID and at least one STUN server."
        );
        // Off drops the realm, which then needs a server again.
        set(&f, &mut v, "realm", "false");
        let out = store(&f, &v, &o);
        assert!(!out.contains_key("realm"));
        assert!(!row(&f, &check(&f, &v, &o).errors, "server").is_empty());
    }

    #[test]
    fn hysteria2_realm_switched_on() {
        let f = form_for("hysteria").unwrap();
        let o = obj(
            json!({"type": "hysteria2", "server": "h.example.com", "server_port": 443,
                           "server_ports": ["2000:3000"], "password": "p",
                           "tls": {"enabled": true, "server_name": "h.example.com"}}),
        );
        let mut v = load(&f, &o);
        assert_eq!(row(&f, &v, "realm"), "false");
        set(&f, &mut v, "realm", "true");
        set(
            &f,
            &mut v,
            "realm.server_url",
            " https://realm.example.com ",
        );
        set(&f, &mut v, "realm.realm_id", "slot");
        set(&f, &mut v, "realm.token", "t");
        set(
            &f,
            &mut v,
            "realm.stun_servers",
            "stun1.example.com, stun2.example.com:3478",
        );
        set(&f, &mut v, "realm.port_mapping", "true");
        set(&f, &mut v, "realm.port_mapping.lifetime", "nope");
        let c = check(&f, &v, &o);
        assert!(
            row(&f, &c.errors, "realm").starts_with("Mapping Lifetime: "),
            "{c:?}"
        );
        set(&f, &mut v, "realm.port_mapping.lifetime", "10m");
        let out = store(&f, &v, &o);
        assert!(!out.contains_key("server") && !out.contains_key("server_ports"));
        assert_eq!(
            out["realm"],
            json!({"server_url": "https://realm.example.com", "realm_id": "slot", "token": "t",
                   "stun_servers": ["stun1.example.com", "stun2.example.com:3478"],
                   "port_mapping": {"enabled": true, "lifetime": "10m"}})
        );
        applies("hysteria", &out).unwrap();
        // Hysteria v1 has no realm.
        set(&f, &mut v, "version", "1");
        assert!(!store(&f, &v, &o).contains_key("realm"));
    }

    fn wireguard_sample() -> Value {
        json!({"type": "wireguard", "tag": "wg", "private_key": WG_KEY,
               "address": ["172.16.0.2/32", "fd00::2/128"], "mtu": 1280,
               "peers": [{"address": "162.159.192.1", "port": 2408, "public_key": WG_PEER,
                          "reserved": [1, 2, 3], "persistent_keepalive_interval": 25}],
               "amnezia_wg": {"jc": 4, "jmin": 40, "jmax": 70, "h1": "1"}})
    }

    #[test]
    fn wireguard_round_trip_and_peer() {
        let (f, o, mut v) = round_trip("wireguard", wireguard_sample());
        assert_eq!(row(&f, &v, "server"), "162.159.192.1");
        assert_eq!(row(&f, &v, "server_port"), "2408");
        assert_eq!(row(&f, &v, "peers.0.reserved"), "1,2,3");
        assert_eq!(row(&f, &v, "address"), "172.16.0.2/32,fd00::2/128");
        assert_eq!(row(&f, &v, "enable_amnezia"), "true");
        assert_eq!(row(&f, &v, "amnezia_wg.jc"), "4");
        set(&f, &mut v, "server_port", "500");
        set(&f, &mut v, "peers.0.persistent_keepalive_interval", "22-30");
        set(&f, &mut v, "enable_amnezia", "false");
        let out = store(&f, &v, &o);
        assert_eq!(out["peers"][0]["port"], 500);
        assert_eq!(out["peers"][0]["persistent_keepalive_interval"], "22-30");
        assert!(!out.contains_key("amnezia_wg"));
        applies("wireguard", &out).unwrap();
        set(&f, &mut v, "private_key", "short");
        let c = check(&f, &v, &o);
        assert!(!row(&f, &c.errors, "private_key").is_empty(), "{c:?}");
    }

    #[test]
    fn naive_round_trip() {
        let (f, o, mut v) = round_trip(
            "naive",
            json!({"type": "naive", "tag": "n", "server": "n.example.com", "server_port": 443,
                   "username": "u", "password": "p", "insecure_concurrency": 2,
                   "extra_headers": {"X-A": "1"}, "quic": true, "quic_congestion_control": "bbr2",
                   "tls": {"enabled": true, "server_name": "n.example.com"}}),
        );
        assert_eq!(row(&f, &v, "extra_headers"), "X-A=\"1\"");
        assert_eq!(row(&f, &v, "quic_congestion_control"), "bbr2");
        let s = states(&f, &v);
        assert!(
            !s[f.index("tls.alpn").unwrap()].enabled,
            "naive's TLS is limited"
        );
        assert!(!s[f.index("tls.min_version").unwrap()].visible);
        set(&f, &mut v, "extra_headers", "X-B=\"2 3\" X-C=4");
        let out = store(&f, &v, &o);
        assert_eq!(out["extra_headers"], json!({"X-B": "2 3", "X-C": "4"}));
    }

    #[test]
    fn ssh_round_trip() {
        let (f, o, mut v) = round_trip(
            "ssh",
            json!({"type": "ssh", "tag": "ssh", "server": "s.example.com", "server_port": 22,
                   "user": "root", "password": "p", "host_key_algorithms": ["ssh-ed25519", "rsa-sha2-512"],
                   "client_version": "SSH-2.0-OpenSSH_9.6"}),
        );
        assert_eq!(
            row(&f, &v, "host_key_algorithms"),
            "ssh-ed25519,rsa-sha2-512"
        );
        set(&f, &mut v, "server_port", "abc");
        let c = check(&f, &v, &o);
        assert_eq!(row(&f, &c.errors, "server_port"), "Must be a whole number.");
    }

    #[test]
    fn snell_round_trip_and_versions() {
        let (f, _, mut v) = round_trip(
            "snell",
            json!({"type": "snell", "tag": "sn", "server": "s.example.com", "server_port": 443,
                   "version": 4, "psk": "k", "obfs_mode": "http", "obfs_host": "www.bing.com", "reuse": true}),
        );
        let s = states(&f, &v);
        assert!(s[f.index("obfs_mode").unwrap()].visible);
        assert!(!s[f.index("mode").unwrap()].visible);
        set(&f, &mut v, "version", "6");
        let s = states(&f, &v);
        assert!(!s[f.index("obfs_mode").unwrap()].visible);
        assert!(s[f.index("mode").unwrap()].visible);
    }

    #[test]
    fn mieru_round_trip() {
        round_trip(
            "mieru",
            json!({"type": "mieru", "tag": "mi", "server": "m.example.com", "server_port": 9000,
                   "transport": "TCP", "username": "u", "password": "p",
                   "multiplexing": "MULTIPLEXING_LOW", "server_ports": ["9000-9010"]}),
        );
    }

    #[test]
    fn trusttunnel_round_trip() {
        let (f, o, mut v) = round_trip(
            "trusttunnel",
            json!({"type": "trusttunnel", "tag": "tt", "server": "t.example.com", "server_port": 443,
                   "username": "u", "password": "p", "health_check": true,
                   "tls": {"enabled": true, "server_name": "t.example.com"}}),
        );
        let fp = f.index("tls.utls.fingerprint").unwrap();
        assert!(states(&f, &v)[fp].enabled);
        set(&f, &mut v, "quic", "true");
        assert!(!states(&f, &v)[fp].enabled, "QUIC cannot use uTLS");
        set(&f, &mut v, "quic_congestion_control", "bbr");
        let out = store(&f, &v, &o);
        assert_eq!(out["quic"], true);
        assert_eq!(out["quic_congestion_control"], "bbr");
    }

    #[test]
    fn masque_round_trip() {
        let (f, o, mut v) = round_trip(
            "masque",
            json!({"type": "masque", "tag": "mq", "server": "162.159.198.1", "server_port": 443,
                   "private_key": "MHcCAQEEIA==", "address": ["172.16.0.2/32"], "mtu": 1280, "http_version": 2,
                   "tls": {"enabled": true, "server_name": "consumer-masque.cloudflareclient.com"}}),
        );
        assert_eq!(row(&f, &v, "http_version"), "HTTP/2");
        set(&f, &mut v, "http_version", "HTTP/3 only");
        let out = store(&f, &v, &o);
        assert_eq!(out["http_version"], 3);
        assert_eq!(out["disable_version_fallback"], true);
    }

    #[test]
    fn advanced_tls_rows() {
        let (f, o, mut v) = round_trip(
            "trojan",
            json!({"type": "trojan", "server": "t.example.com", "server_port": 443, "password": "p",
                   "tls": {"enabled": true, "server_name": "t.example.com", "spoof_enabled": false,
                           "tls_tricks": {"mixedcase_sni": true},
                           "ech": {"enabled": true, "query_server_name": "x.example.com",
                                   "resolver": "https://1.1.1.1/dns-query"}}}),
        );
        assert_eq!(row(&f, &v, "tls.spoof_enabled"), "Off");
        assert_eq!(row(&f, &v, "tls.tls_tricks"), "On");
        assert_eq!(
            row(&f, &v, "tls.ech.query_server_name"),
            "x.example.com+https://1.1.1.1/dns-query"
        );
        assert!(!states(&f, &v)[f.index("tls.spoof").unwrap()].enabled);
        set(&f, &mut v, "tls.tls_tricks", "Keep default");
        set(&f, &mut v, "tls.ech.query_server_name", "y.example.com");
        set(&f, &mut v, "tls.min_version", "1.3");
        let out = store(&f, &v, &o);
        assert!(out["tls"].get("tls_tricks").is_none());
        assert_eq!(
            out["tls"]["ech"],
            json!({"enabled": true, "query_server_name": "y.example.com"})
        );
        assert_eq!(out["tls"]["min_version"], "1.3");
        set(&f, &mut v, "tls.min_version", "2");
        let c = check(&f, &v, &o);
        assert!(!row(&f, &c.errors, "tls.min_version").is_empty(), "{c:?}");
    }

    #[test]
    fn dnstt_round_trip_and_backend() {
        let (f, o, mut v) = round_trip(
            "dnstt",
            json!({"type": "dnstt", "tag": "d", "mode": "vaydns", "domain": "t.example.com",
                   "public_key": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                   "record_type": "txt", "resolvers": ["1.1.1.1"], "rps": 2.5,
                   "socks": {"username": "u"}}),
        );
        assert_eq!(row(&f, &v, "mode"), "VayDNS");
        assert_eq!(row(&f, &v, "record_type"), "TXT");
        assert_eq!(row(&f, &v, "backend"), "SOCKS5");
        assert_eq!(row(&f, &v, "rps"), "2.5");
        assert!(
            !f.sections
                .iter()
                .any(|s| s.rows.iter().any(|r| r.key == "server"))
        );
        // Clearing the only socks field keeps the backend.
        set(&f, &mut v, "socks.username", "");
        let out = store(&f, &v, &o);
        assert_eq!(out["socks"], json!({}));
        set(&f, &mut v, "backend", "SSH");
        set(&f, &mut v, "ssh.user", "root");
        set(&f, &mut v, "mode", "VayDNS (dnstt-compatible)");
        let out = store(&f, &v, &o);
        assert!(!out.contains_key("socks"));
        assert_eq!(out["ssh"], json!({"user": "root"}));
        assert_eq!(out["dnstt_compat"], true);
        let s = states(&f, &v);
        assert!(!s[f.index("record_type").unwrap()].visible);
        assert!(s[f.index("max_qname_len").unwrap()].visible);
    }

    #[test]
    fn resolver_ip_list() {
        let mut f = form_for("dnstt").unwrap();
        f.set_choices(
            "resolver_list",
            vec!["None".into(), MISSING_LIST.into(), "Lab".into()],
            vec![String::new(), "7".into(), "3".into()],
        );
        let o = obj(
            json!({"type": "dnstt", "tag": "d", "domain": "t.example.com",
                           "public_key": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                           "resolvers": ["1.1.1.1"], "resolver_list": 7}),
        );
        let mut v = load(&f, &o);
        assert_eq!(row(&f, &v, "resolver_list"), MISSING_LIST);
        assert_eq!(store(&f, &v, &o), o);
        let c = check(&f, &v, &o);
        assert_eq!(
            row(&f, &c.warnings, "resolver_list"),
            "This IP list no longer exists, so it adds no resolvers."
        );
        let i = f.index("resolver_list").unwrap();
        choose(&f, &mut v, i, 2);
        assert_eq!(store(&f, &v, &o)["resolver_list"], 3);
        choose(&f, &mut v, i, 0);
        assert!(!store(&f, &v, &o).contains_key("resolver_list"));
    }

    #[test]
    fn masterdns_round_trip() {
        let (f, o, mut v) = round_trip(
            "masterdns",
            json!({"type": "masterdns", "tag": "m", "domain": ["t.example.com"], "mode": "tcp",
                   "encryption_method": "chacha20", "encryption_key": "k", "resolvers": ["1.1.1.1"],
                   "upload_compression": "off", "mtu": {"min_upload": 40, "auto_remove_low": false}}),
        );
        assert_eq!(row(&f, &v, "mode"), "TCP / custom chain");
        assert_eq!(row(&f, &v, "upload_compression"), "Off");
        assert_eq!(row(&f, &v, "download_compression"), "Default");
        assert_eq!(row(&f, &v, "mtu.auto_remove_low"), "false");
        set(&f, &mut v, "mtu.auto_remove_low", "true");
        set(&f, &mut v, "upload_compression", "Default");
        let out = store(&f, &v, &o);
        assert_eq!(out["mtu"], json!({"min_upload": 40}));
        assert!(!out.contains_key("upload_compression"));
    }

    #[test]
    fn view_marks_sections_and_choices() {
        let f = form_for("vless").unwrap();
        let o = obj(
            json!({"type": "vless", "server": "v", "server_port": 1, "uuid": UUID,
                           "packet_encoding": "", "transport": {"type": "kcp"}}),
        );
        let v = load(&f, &o);
        let c = check(&f, &v, &o);
        let sections = view(&f, &v, &c);
        let network = sections
            .iter()
            .flat_map(|s| &s.rows)
            .find(|r| r.label == "Network")
            .unwrap();
        // An unknown transport is shown, and flagged.
        assert_eq!(network.options.last().unwrap(), "kcp");
        assert_eq!(network.current as usize, network.options.len() - 1);
        assert!(!network.error.is_empty(), "{c:?}");
        let tls = sections
            .iter()
            .find(|s| s.title == "TLS Security Settings")
            .unwrap();
        assert!(!tls.visible);
        assert!(
            sections
                .iter()
                .find(|s| s.title == "Common")
                .unwrap()
                .visible
        );
        let mut values = v.clone();
        let i = f.index("network").unwrap();
        choose(&f, &mut values, i, 1);
        assert_eq!(values[i], "ws");
        toggle(&mut values, f.index("tls.insecure").unwrap(), true);
        assert_eq!(row(&f, &values, "tls.insecure"), "true");
    }

    #[test]
    fn refusal_lines_find_their_rows() {
        let f = form_for("trojan").unwrap();
        let v = load(&f, &Obj::new());
        let placed = place_refusal(
            &f,
            &v,
            "The profile is not valid\npassword: This field is required.",
        );
        assert_eq!(
            row(&f, &placed.errors, "password"),
            "This field is required."
        );
        assert_eq!(placed.general, ["The profile is not valid"]);
    }

    #[test]
    fn uncovered_types() {
        // The chain has its own editor (`EditChain`).
        assert!(form_for("chain").is_none());
    }

    #[test]
    fn keys_are_unique() {
        for t in [
            "socks",
            "http",
            "shadowsocks",
            "trojan",
            "vmess",
            "vless",
            "anytls",
            "shadowtls",
            "tuic",
            "hysteria",
            "wireguard",
            "naive",
            "ssh",
            "snell",
            "mieru",
            "trusttunnel",
            "masque",
            "dnstt",
            "masterdns",
            "direct",
            "extracore",
            "custom",
            "tailscale",
            "openvpn",
            "openconnect",
            "xrayvless",
            "autoselector",
        ] {
            let f = form_for(t).unwrap();
            let mut keys: Vec<&str> = f.rows().map(|r| r.key).collect();
            let n = keys.len();
            keys.sort_unstable();
            keys.dedup();
            assert_eq!(keys.len(), n, "{t}");
            // Every new profile loads and stores to nothing new.
            let empty = Obj::new();
            let v = load(&f, &empty);
            assert_eq!(store(&f, &v, &empty), empty, "{t}");
        }
    }

    /// `slint_build` compiles only main.slint; this compiles the form's component on its own.
    mod slint_ui {
        slint::slint! {
            import { ProfileForm, ProfileFormSection, ProfileFormRow } from "ui/profile_form.slint";
            export { ProfileFormSection, ProfileFormRow }
            export component ProfileFormCheck inherits Window {
                in property <[ProfileFormSection]> sections;
                ProfileForm { sections: root.sections; }
            }
        }
    }

    #[test]
    fn slint_component_compiles() {
        let row = slint_ui::ProfileFormRow {
            index: 0,
            kind: 2,
            ..Default::default()
        };
        assert_eq!(row.kind, 2);
        assert!(std::any::type_name::<slint_ui::ProfileFormCheck>().ends_with("ProfileFormCheck"));
    }
}
