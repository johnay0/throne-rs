//! Texts the Rust side shows. 1.4.5's zh_CN, ru_RU and fa_IR translations are deferred: every text shows
//! in English, and `tr` marks the ones a translation would cover.

/// The text as shown; the translations are not part of throne-rs yet.
pub fn tr(text: &str) -> String {
    text.to_owned()
}
