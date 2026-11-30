//! Slint's key codes: special keys travel as these characters in key texts (`Key::Return` is `'\n'`), so the
//! shortcut and recorder code reads keys as it did. The views turn egui's keys into them (`key_text`).

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Key {
    Backspace,
    Tab,
    Return,
    Escape,
    Delete,
    Space,
    UpArrow,
    DownArrow,
    LeftArrow,
    RightArrow,
    Insert,
    Home,
    End,
    PageUp,
    PageDown,
    F1,
    F2,
    F3,
    F4,
    F5,
    F6,
    F7,
    F8,
    F9,
    F10,
    F11,
    F12,
}

impl From<Key> for char {
    fn from(k: Key) -> char {
        match k {
            Key::Backspace => '\u{8}',
            Key::Tab => '\t',
            Key::Return => '\n',
            Key::Escape => '\u{1b}',
            Key::Delete => '\u{7f}',
            Key::Space => ' ',
            Key::UpArrow => '\u{F700}',
            Key::DownArrow => '\u{F701}',
            Key::LeftArrow => '\u{F702}',
            Key::RightArrow => '\u{F703}',
            Key::F1 => '\u{F704}',
            Key::F2 => '\u{F705}',
            Key::F3 => '\u{F706}',
            Key::F4 => '\u{F707}',
            Key::F5 => '\u{F708}',
            Key::F6 => '\u{F709}',
            Key::F7 => '\u{F70A}',
            Key::F8 => '\u{F70B}',
            Key::F9 => '\u{F70C}',
            Key::F10 => '\u{F70D}',
            Key::F11 => '\u{F70E}',
            Key::F12 => '\u{F70F}',
            Key::Insert => '\u{F727}',
            Key::Home => '\u{F729}',
            Key::End => '\u{F72B}',
            Key::PageUp => '\u{F72C}',
            Key::PageDown => '\u{F72D}',
        }
    }
}

impl From<Key> for crate::ui::SharedString {
    fn from(k: Key) -> Self {
        char::from(k).to_string()
    }
}

/// The key text Slint would have given for an egui key, or None for keys it has no text for.
pub fn key_text(key: egui::Key) -> Option<String> {
    use egui::Key as E;
    let named = match key {
        E::Backspace => Key::Backspace,
        E::Tab => Key::Tab,
        E::Enter => Key::Return,
        E::Escape => Key::Escape,
        E::Delete => Key::Delete,
        E::Space => Key::Space,
        E::ArrowUp => Key::UpArrow,
        E::ArrowDown => Key::DownArrow,
        E::ArrowLeft => Key::LeftArrow,
        E::ArrowRight => Key::RightArrow,
        E::Insert => Key::Insert,
        E::Home => Key::Home,
        E::End => Key::End,
        E::PageUp => Key::PageUp,
        E::PageDown => Key::PageDown,
        E::F1 => Key::F1,
        E::F2 => Key::F2,
        E::F3 => Key::F3,
        E::F4 => Key::F4,
        E::F5 => Key::F5,
        E::F6 => Key::F6,
        E::F7 => Key::F7,
        E::F8 => Key::F8,
        E::F9 => Key::F9,
        E::F10 => Key::F10,
        E::F11 => Key::F11,
        E::F12 => Key::F12,
        other => {
            let name = other.symbol_or_name();
            let mut chars = name.chars();
            return match (chars.next(), chars.next()) {
                (Some(c), None) => Some(c.to_lowercase().collect()),
                _ => None,
            };
        }
    };
    Some(char::from(named).to_string())
}
