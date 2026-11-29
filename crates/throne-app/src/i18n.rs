//! Translations for texts the Rust side shows (settings labels, the tray, messages), from the same catalogs
//! the Slint UI bundles (`translations/<lang>/LC_MESSAGES/throne-app.po`, 1.4.5's zh_CN and ru_RU).

use std::collections::HashMap;
use std::sync::OnceLock;

static CATALOG: OnceLock<HashMap<String, String>> = OnceLock::new();

fn unescape(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some(other) => out.push(other),
            None => {}
        }
    }
    out
}

/// The `msgid`/`msgstr` pairs of a .po file with one line per value, as gen.py writes them.
fn parse(po: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let mut id: Option<String> = None;
    for line in po.lines() {
        if let Some(v) = line
            .strip_prefix("msgid \"")
            .and_then(|v| v.strip_suffix('"'))
        {
            id = Some(unescape(v));
        } else if let Some(v) = line
            .strip_prefix("msgstr \"")
            .and_then(|v| v.strip_suffix('"'))
            && let Some(k) = id.take()
            && !k.is_empty()
            && !v.is_empty()
        {
            map.insert(k, unescape(v));
        }
    }
    map
}

/// Chooses the catalog once, before anything is shown; English needs none.
pub fn set_language(lang: &str) {
    let po = match lang {
        "zh_CN" => include_str!("../translations/zh_CN/LC_MESSAGES/throne-app.po"),
        "ru_RU" => include_str!("../translations/ru_RU/LC_MESSAGES/throne-app.po"),
        _ => return,
    };
    let _ = CATALOG.set(parse(po));
}

/// The text in the chosen language, or as given when it has no translation.
pub fn tr(text: &str) -> String {
    CATALOG
        .get()
        .and_then(|c| c.get(text))
        .cloned()
        .unwrap_or_else(|| text.to_owned())
}

#[cfg(test)]
mod tests {
    #[test]
    fn catalogs_parse() {
        let zh = super::parse(include_str!(
            "../translations/zh_CN/LC_MESSAGES/throne-app.po"
        ));
        assert_eq!(zh.get("Settings").map(String::as_str), Some("设置"));
        assert!(zh.len() > 100);
        let ru = super::parse(include_str!(
            "../translations/ru_RU/LC_MESSAGES/throne-app.po"
        ));
        assert!(ru.len() > 100);
    }
}
