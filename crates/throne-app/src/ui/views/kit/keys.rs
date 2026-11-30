//! Keys: what a frame pressed as Slint's key texts (with the injected debug keys), and the clipboard shortcuts egui
//! turns into events of their own.

use egui::Ui;

use crate::ui::core::*;
use crate::ui::platform::Key;

/// The key a frame pressed, as Slint's key text with its modifiers (ctrl, alt, shift, meta), for shortcut and
/// recorder callbacks; the injected debug keys first.
pub fn pressed_keys(ctx: &egui::Context, w: &MainWindow) -> Vec<(String, bool, bool, bool, bool)> {
    let mut out: Vec<(String, bool, bool, bool, bool)> = w
        .window()
        .injected_keys
        .borrow_mut()
        .drain(..)
        .map(|t| (t, false, false, false, false))
        .collect();
    ctx.input(|i| {
        for e in &i.events {
            if let egui::Event::Key {
                key,
                pressed: true,
                modifiers,
                ..
            } = e
                && let Some(text) = crate::ui::platform::key_text(*key)
            {
                out.push((
                    text,
                    modifiers.ctrl || (modifiers.command && !cfg!(target_os = "macos")),
                    modifiers.alt,
                    modifiers.shift,
                    modifiers.mac_cmd,
                ));
            }
            // egui-winit turns the clipboard shortcuts into these events instead of keys.
            let clip = match e {
                egui::Event::Copy => "c",
                egui::Event::Cut => "x",
                egui::Event::Paste(_) => "v",
                _ => continue,
            };
            out.push((clip.to_owned(), true, false, i.modifiers.shift, false));
        }
    });
    out
}

/// The injected debug keys among `keys` (`completion_key:`), taken out of the window's queue.
pub fn take_injected(w: &MainWindow, keys: &[Key]) -> Vec<String> {
    let wanted: Vec<String> = keys.iter().map(|k| char::from(*k).to_string()).collect();
    let mut queue = w.window().injected_keys.borrow_mut();
    let mut taken = Vec::new();
    queue.retain(|k| {
        if wanted.contains(k) {
            taken.push(k.clone());
            false
        } else {
            true
        }
    });
    taken
}

/// The clipboard shortcuts egui turns into events of their own (Ctrl+C, Ctrl+X, Ctrl+V): 'c', 'x', 'v'.
pub fn clipboard_keys(ui: &Ui) -> Vec<char> {
    ui.input(|i| {
        i.events
            .iter()
            .filter_map(|e| match e {
                egui::Event::Copy => Some('c'),
                egui::Event::Cut => Some('x'),
                egui::Event::Paste(_) => Some('v'),
                _ => None,
            })
            .collect()
    })
}
