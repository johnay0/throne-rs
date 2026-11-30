//! System fonts for egui: the `font` setting's family (else the system's sans-serif), the monospace family, and
//! fallbacks for scripts egui's bundled fonts lack (CJK, Arabic, …), found with fontdb.

use std::sync::OnceLock;

fn database() -> &'static fontdb::Database {
    static DB: OnceLock<fontdb::Database> = OnceLock::new();
    DB.get_or_init(|| {
        let mut db = fontdb::Database::new();
        db.load_system_fonts();
        db
    })
}

/// The first family of `names` the system has, as egui font data.
fn load(names: &[fontdb::Family<'_>]) -> Option<egui::FontData> {
    load_weight(names, fontdb::Weight::NORMAL)
}

/// The same with a weight; fontdb picks the nearest face of the first family found.
fn load_weight(names: &[fontdb::Family<'_>], weight: fontdb::Weight) -> Option<egui::FontData> {
    let db = database();
    let id = db.query(&fontdb::Query {
        families: names,
        weight,
        stretch: fontdb::Stretch::Normal,
        style: fontdb::Style::Normal,
    })?;
    db.with_face_data(id, |data, index| {
        let mut font = egui::FontData::from_owned(data.to_vec());
        font.index = index;
        font
    })
}

/// Scripts the main family may lack, tried in this order after it.
const FALLBACKS: &[&str] = &[
    "Noto Sans CJK SC",
    "Noto Sans CJK JP",
    "Source Han Sans SC",
    "WenQuanYi Micro Hei",
    "Microsoft YaHei",
    "PingFang SC",
    "Noto Sans Arabic",
    "Vazirmatn",
    "Segoe UI",
    "Noto Sans",
    "DejaVu Sans",
    "Segoe UI Symbol",
    "Noto Sans Symbols 2",
];

/// The fonts for `family` ("" for the system's default).
pub fn definitions(family: &str) -> egui::FontDefinitions {
    let mut defs = egui::FontDefinitions::default();
    let mut proportional = Vec::new();
    let mut monospace = Vec::new();
    let mut add = |name: &str, data: egui::FontData, list: &mut Vec<String>| {
        defs.font_data
            .insert(name.to_owned(), std::sync::Arc::new(data));
        list.push(name.to_owned());
    };
    let system: &[fontdb::Family<'_>] = &[
        fontdb::Family::Name("Segoe UI"),
        fontdb::Family::Name(".AppleSystemUIFont"),
        fontdb::Family::Name("Helvetica Neue"),
        fontdb::Family::Name("Noto Sans"),
        fontdb::Family::Name("DejaVu Sans"),
        fontdb::Family::Name("Liberation Sans"),
        fontdb::Family::SansSerif,
    ];
    let chosen = [fontdb::Family::Name(family)];
    let families: &[fontdb::Family<'_>] = if family.is_empty() || load(&chosen).is_none() {
        system
    } else {
        &chosen
    };
    if let Some(main) = load(families) {
        add("system-ui", main, &mut proportional);
    }
    // egui has no font weights: bold text is a family of its own (`widgets::bold`).
    let mut bold = Vec::new();
    if let Some(b) = load_weight(families, fontdb::Weight::BOLD) {
        add("system-ui-bold", b, &mut bold);
    }
    if let Some(mono) = load(&[
        fontdb::Family::Name("Cascadia Mono"),
        fontdb::Family::Name("Consolas"),
        fontdb::Family::Name("Menlo"),
        fontdb::Family::Name("DejaVu Sans Mono"),
        fontdb::Family::Name("Noto Sans Mono"),
        fontdb::Family::Name("Liberation Mono"),
        fontdb::Family::Monospace,
    ]) {
        add("system-mono", mono, &mut monospace);
    }
    let mut fallbacks = Vec::new();
    for name in FALLBACKS {
        if let Some(data) = load(&[fontdb::Family::Name(name)]) {
            add(&format!("fallback-{name}"), data, &mut fallbacks);
        }
    }
    let p = defs
        .families
        .entry(egui::FontFamily::Proportional)
        .or_default();
    for (i, name) in proportional.iter().enumerate() {
        p.insert(i, name.clone());
    }
    p.extend(fallbacks.iter().cloned());
    let m = defs
        .families
        .entry(egui::FontFamily::Monospace)
        .or_default();
    for (i, name) in monospace.iter().enumerate() {
        m.insert(i, name.clone());
    }
    m.extend(fallbacks.iter().cloned());
    let regular = defs.families[&egui::FontFamily::Proportional].clone();
    bold.extend(regular);
    defs.families
        .insert(egui::FontFamily::Name(BOLD.into()), bold);
    defs
}

/// The bold family's name.
pub const BOLD: &str = "bold";

/// A family by name for the log pane (`log_font_family`), registered on first use; monospace when unknown.
pub fn named_family(ctx: &egui::Context, family: &str) -> egui::FontFamily {
    if family.is_empty() || family.eq_ignore_ascii_case("monospace") {
        return egui::FontFamily::Monospace;
    }
    let key = format!("named-{family}");
    let known = ctx.fonts(|f| {
        f.families()
            .iter()
            .any(|fam| matches!(fam, egui::FontFamily::Name(n) if **n == *key))
    });
    if known {
        return egui::FontFamily::Name(key.into());
    }
    let Some(data) = load(&[fontdb::Family::Name(family)]) else {
        return egui::FontFamily::Monospace;
    };
    let _ = data;
    // Registering a family means rebuilding the font atlas; done once per family through `register_named`.
    super::widgets::request_named_family(family);
    egui::FontFamily::Monospace
}

/// Adds `family` as `named-<family>` (with the fallbacks) to `defs`.
pub fn add_named(defs: &mut egui::FontDefinitions, family: &str) {
    let Some(data) = load(&[fontdb::Family::Name(family)]) else {
        return;
    };
    let key = format!("named-{family}");
    defs.font_data
        .insert(key.clone(), std::sync::Arc::new(data));
    let mut list = vec![key.clone()];
    if let Some(mono) = defs.families.get(&egui::FontFamily::Monospace) {
        list.extend(mono.iter().cloned());
    }
    defs.families
        .insert(egui::FontFamily::Name(key.into()), list);
}
