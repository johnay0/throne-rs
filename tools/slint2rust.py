#!/usr/bin/env python3
"""One-off: turns the Slint UI's public surface (MainWindow's properties and callbacks, the globals, every exported
struct) into plain Rust with the same API the controller already calls (`set_x`, `get_x`, `on_x`, `invoke_x`,
`global::<T>()`). Output: crates/throne-app/src/ui/generated.rs. Run from the repository root:

    python3 tools/slint2rust.py crates/throne-app/ui crates/throne-app/src/ui/generated.rs
"""
import glob
import re
import sys

UI_DIR, OUT = sys.argv[1], sys.argv[2]

PRIM = {
    "string": "SharedString",
    "bool": "bool",
    "int": "i32",
    "float": "f32",
    "length": "f32",
    "physical-length": "f32",
    "duration": "i64",
    "percent": "f32",
    "angle": "f32",
    "relative-font-size": "f32",
    "color": "Color",
    "brush": "Brush",
    "image": "Image",
    "StandardListViewItem": "StandardListViewItem",
    "TableColumn": "TableColumn",
    "ColorScheme": "ColorScheme",
}


def strip_comments(s):
    out, i, n = [], 0, len(s)
    while i < n:
        if s.startswith("//", i):
            j = s.find("\n", i)
            i = n if j < 0 else j
        elif s.startswith("/*", i):
            j = s.find("*/", i)
            i = n if j < 0 else j + 2
        elif s[i] == '"':
            j = i + 1
            while j < n and s[j] != '"':
                j += 2 if s[j] == "\\" else 1
            out.append(s[i : j + 1])
            i = j + 1
        else:
            out.append(s[i])
            i += 1
    return "".join(out)


RUST_KEYWORDS = {"type", "match", "move", "ref", "loop", "fn", "mod", "use", "impl", "self", "static", "where", "async", "await", "dyn", "box", "in", "as", "crate", "enum", "struct", "trait", "pub", "let", "if", "else", "for", "while", "return", "break", "continue", "const", "extern", "true", "false", "super", "unsafe", "mut", "override", "priv", "virtual", "yield", "macro", "final", "abstract", "become", "do", "try", "gen"}


def snake(name):
    s = name.replace("-", "_")
    return f"r#{s}" if s in RUST_KEYWORDS else s


def global_field(name):
    return re.sub(r"(?<!^)([A-Z])", r"_\1", name).lower()


def camel(name):
    return "".join(p[:1].upper() + p[1:] for p in re.split(r"[-_]", name))


def rust_type(t):
    t = t.strip()
    if t.startswith("[") and t.endswith("]"):
        return f"ModelRc<{rust_type(t[1:-1])}>"
    if t in PRIM:
        return PRIM[t]
    if t.startswith("{"):
        raise SystemExit(f"anonymous struct type not supported: {t}")
    return t


def top_statements(body):
    """Statements at depth 1 of a `{ ... }` body (the text after the opening brace)."""
    stmts, cur, depth, i, n = [], [], 1, 0, len(body)
    while i < n:
        ch = body[i]
        if ch == '"':
            j = i + 1
            while j < n and body[j] != '"':
                j += 2 if body[j] == "\\" else 1
            if depth == 1:
                cur.append(body[i : j + 1])
            i = j + 1
            continue
        if ch in "{[(":
            depth += 1
        elif ch in "}])":
            depth -= 1
            if depth == 0:
                break
        if depth == 1 and ch == ";":
            stmts.append("".join(cur).strip())
            cur = []
        elif depth >= 1:
            # Nested blocks (child elements) end a statement without `;`.
            if ch == "}" and depth == 1:
                cur = []
            else:
                cur.append(ch)
        i += 1
    return stmts


def block_after(s, header):
    i = s.index(header)
    j = s.index("{", i)
    return s[j + 1 :]


structs = {}
globals_ = {}
for path in sorted(glob.glob(f"{UI_DIR}/*.slint")):
    s = strip_comments(open(path).read())
    for m in re.finditer(r"(?:export\s+)?struct\s+(\w+)\s*\{", s):
        name = m.group(1)
        body = s[m.end() :]
        end = body.index("}")
        fields = []
        for f in body[:end].split(","):
            f = f.strip()
            if not f:
                continue
            fname, ftype = f.split(":", 1)
            fields.append((snake(fname.strip()), rust_type(ftype)))
        structs[name] = fields
    for m in re.finditer(r"export\s+global\s+(\w+)\s*\{", s):
        globals_[m.group(1)] = top_statements(s[m.end() :])

main = strip_comments(open(f"{UI_DIR}/main.slint").read())
main_stmts = top_statements(block_after(main, "export component MainWindow inherits Window"))

PROP_RE = re.compile(r"^(?:(in-out|in|out|private)\s+)?property\s*<(.+?)>\s*([\w-]+)\s*(?::\s*(.*))?$", re.S)
CB_RE = re.compile(r"^(?:pure\s+)?callback\s+([\w-]+)\s*(?:\((.*?)\))?\s*(?:->\s*(.+))?$", re.S)


def literal(rtype, value):
    """A Rust expression for a literal Slint default, or None."""
    if value is None:
        return None
    v = " ".join(value.split())
    m = re.fullmatch(r'@tr\("((?:[^"\\]|\\.)*)"\)', v)
    if m and rtype == "SharedString":
        return f'crate::i18n::tr("{m.group(1)}").into()'
    m = re.fullmatch(r'"((?:[^"\\]|\\.)*)"', v)
    if m and rtype == "SharedString":
        return f'"{m.group(1)}".into()'
    m = re.fullmatch(r"#([0-9a-fA-F]{6})", v)
    if m and rtype == "Color":
        return f"Color::hex(0x{m.group(1).lower()})"
    if m and rtype == "Brush":
        return f"Brush::SolidColor(Color::hex(0x{m.group(1).lower()}))"
    if v in ("true", "false") and rtype == "bool":
        return v
    m = re.fullmatch(r"(-?[\d.]+)(px|ms|s|%)?", v)
    if m and rtype in ("i32", "f32", "i64"):
        num = m.group(1)
        if m.group(2) == "s":
            num = str(int(float(num) * 1000))
        if rtype == "f32" and "." not in num:
            num += ".0"
        return num
    m = re.fullmatch(r"\[(.*)\]", v)
    if m and rtype.startswith("ModelRc<"):
        inner = rtype[len("ModelRc<") : -1]
        items = [x.strip() for x in m.group(1).split(",") if x.strip()]
        lits = [literal(inner, x) for x in items]
        if all(x is not None for x in lits):
            return f"ModelRc::from(vec![{', '.join(lits)}])"
    return None


def parse_members(stmts):
    props, cbs = [], []
    for st in stmts:
        m = PROP_RE.match(st)
        if m:
            vis, ptype, name, default = m.groups()
            rt = rust_type(ptype)
            props.append((snake(name), rt, vis or "private", default, literal(rt, default)))
            continue
        m = CB_RE.match(st)
        if m:
            name, args, ret = m.groups()
            arg_types = []
            for a in (args or "").split(","):
                a = a.strip()
                if not a:
                    continue
                if ":" in a:
                    a = a.split(":", 1)[1]
                arg_types.append(rust_type(a))
            cbs.append((snake(name), arg_types, rust_type(ret) if ret else None))
    return props, cbs


out = []
w = out.append
w("// Generated by tools/slint2rust.py from the former Slint UI's declarations, then maintained by hand.")
w("// The state the egui views draw from, with the API the controller calls.")
w("#![allow(dead_code, unused_imports, clippy::too_many_arguments, clippy::type_complexity, clippy::new_without_default, clippy::clone_on_copy, clippy::derivable_impls, clippy::unused_unit)]")
w("")
w("use super::core::*;")
w("")
for name, fields in sorted(structs.items()):
    w("#[derive(Clone, Debug, Default, PartialEq)]")
    w(f"pub struct {name} {{")
    for f, t in fields:
        w(f"    pub {f}: {t},")
    w("}")
    w("")

manual_defaults = []


def emit_holder(struct_name, props, cbs, doc):
    w(f"/// {doc}")
    w(f"pub struct {struct_name}Props {{")
    for name, rt, vis, default, lit in props:
        w(f"    pub {name}: {rt},")
    w("}")
    w("")
    w(f"impl Default for {struct_name}Props {{")
    w("    fn default() -> Self {")
    w("        Self {")
    for name, rt, vis, default, lit in props:
        if lit is not None:
            w(f"            {name}: {lit},")
        else:
            if default is not None:
                manual_defaults.append(f"{struct_name}.{name}: {' '.join(default.split())[:100]}")
                w(f"            // Slint default: {' '.join(default.split())[:100]}")
            w(f"            {name}: Default::default(),")
    w("        }")
    w("    }")
    w("}")
    w("")
    w(f"#[derive(Default)]")
    w(f"pub struct {struct_name}Callbacks {{")
    for name, args, ret in cbs:
        r = f" -> {ret}" if ret else ""
        w(f"    pub {name}: Option<Box<dyn Fn({', '.join(args)}){r}>>,")
    w("}")
    w("")


def emit_accessors(target, field_path, props, cbs):
    for name, rt, vis, default, lit in props:
        w(f"    pub fn set_{name}(&self, value: {rt}) {{")
        w(f"        self.{field_path}.props.borrow_mut().{name} = value;")
        w("        self.changed();")
        w("    }")
        w(f"    pub fn get_{name}(&self) -> {rt} {{")
        w(f"        self.{field_path}.props.borrow().{name}.clone()")
        w("    }")
    for name, args, ret in cbs:
        params = ", ".join(f"a{i}: {t}" for i, t in enumerate(args))
        call = ", ".join(f"a{i}" for i in range(len(args)))
        r = f" -> {ret}" if ret else ""
        w(f"    pub fn on_{name}(&self, f: impl Fn({', '.join(args)}){r} + 'static) {{")
        w(f"        self.{field_path}.callbacks.borrow_mut().{name} = Some(Box::new(f));")
        w("    }")
        w(f"    pub fn invoke_{name}(&self{', ' if params else ''}{params}){r} {{")
        w(f"        let cbs = self.{field_path}.callbacks.borrow();")
        w(f"        match cbs.{name}.as_ref() {{")
        w(f"            Some(f) => f({call}),")
        w(f"            None => Default::default(),")
        w("        }")
        w("    }")


main_props, main_cbs = parse_members(main_stmts)
emit_holder("MainWindow", main_props, main_cbs, "MainWindow's properties.")
glob_members = {}
for g, stmts in sorted(globals_.items()):
    p, c = parse_members(stmts)
    glob_members[g] = (p, c)
    emit_holder(g, p, c, f"The `{g}` global's properties.")

w("/// Properties and callbacks of one component or global.")
w("pub struct Holder<P, C> {")
w("    pub props: std::cell::RefCell<P>,")
w("    pub callbacks: std::cell::RefCell<C>,")
w("}")
w("")
w("impl<P: Default, C: Default> Default for Holder<P, C> {")
w("    fn default() -> Self {")
w("        Self { props: Default::default(), callbacks: Default::default() }")
w("    }")
w("}")
w("")
w("/// Every global, kept with the window.")
w("#[derive(Default)]")
w("pub struct Globals {")
for g in sorted(globals_):
    w(f"    pub {global_field(g)}: {g},")
w("}")
w("")
for g, (p, c) in sorted(glob_members.items()):
    field = global_field(g)
    w(f"/// The `{g}` global.")
    w("#[derive(Default)]")
    w(f"pub struct {g} {{")
    w(f"    pub(super) inner: Holder<{g}Props, {g}Callbacks>,")
    w("}")
    w("")
    w(f"impl {g} {{")
    w("    fn changed(&self) {")
    w("        super::core::request_repaint();")
    w("    }")
    emit_accessors(g, "inner", p, c)
    w("}")
    w("")
    w(f"impl GlobalAccess for {g} {{")
    w(f"    fn get(globals: &Globals) -> &Self {{")
    w(f"        &globals.{field}")
    w("    }")
    w("}")
    w("")

w("impl super::core::MainWindow {")
emit_accessors("MainWindow", "state", main_props, main_cbs)
w("}")
w("")
w("/// What a generated accessor needs from the window: its properties and callbacks.")
w("pub struct MainWindowState {")
w("    pub props: std::cell::RefCell<MainWindowProps>,")
w("    pub callbacks: std::cell::RefCell<MainWindowCallbacks>,")
w("}")
w("")
w("impl Default for MainWindowState {")
w("    fn default() -> Self {")
w("        Self { props: Default::default(), callbacks: Default::default() }")
w("    }")
w("}")

open(OUT, "w").write("\n".join(out) + "\n")
print(f"{len(structs)} structs, {len(main_props)} properties, {len(main_cbs)} callbacks, {len(globals_)} globals")
print("defaults to port by hand:")
for d in manual_defaults:
    print("  ", d)
