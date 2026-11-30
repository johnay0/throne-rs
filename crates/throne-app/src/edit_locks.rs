//! `Engine::EditLocks` (`src/engine/EditLocks.cpp`): what an open editor in the window saves back on OK, so the
//! Throne API served from the window refuses to change it meanwhile (409 `editing`, `routes_editing`).
//!
//! The window reports what it has open through a snapshot read on its own thread; headless has no window and
//! nothing is ever being edited there.

use std::cell::RefCell;
use std::sync::Arc;

/// `EditTarget`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    Settings,
    Routes,
    Group,
    Profile,
}

/// The open editors: (target, id), id -1 covering every id of the target.
pub type Snapshot = Vec<(Target, i64)>;

/// `IsBeingEdited` over a snapshot.
pub fn is_being_edited(snapshot: &[(Target, i64)], target: Target, id: i64) -> bool {
    if snapshot.contains(&(target, -1)) {
        return true;
    }
    if id >= 0 {
        return snapshot.contains(&(target, id));
    }
    snapshot.iter().any(|(t, _)| *t == target)
}

/// Asks what is open; cheap to clone. The default (headless) has nothing open.
#[derive(Clone, Default)]
pub struct Probe(Option<Arc<dyn Fn() -> Snapshot + Send + Sync>>);

impl Probe {
    pub fn snapshot(&self) -> Snapshot {
        self.0.as_ref().map(|f| f()).unwrap_or_default()
    }

    pub fn is_being_edited(&self, target: Target, id: i64) -> bool {
        is_being_edited(&self.snapshot(), target, id)
    }
}

thread_local! {
    /// The window's snapshot, installed on its thread.
    static WINDOW: RefCell<Option<Box<dyn Fn() -> Snapshot>>> = const { RefCell::new(None) };
}

/// The window installs what it has open, on its own thread.
pub fn install_window(snapshot: impl Fn() -> Snapshot + 'static) {
    WINDOW.with(|w| *w.borrow_mut() = Some(Box::new(snapshot)));
}

/// `IsBeingEdited` on the window's own thread.
pub fn window_is_being_edited(target: Target, id: i64) -> bool {
    WINDOW.with(|w| {
        w.borrow()
            .as_ref()
            .is_some_and(|f| is_being_edited(&f(), target, id))
    })
}

/// A probe that asks the window's thread (at most 5 s).
pub fn window_probe() -> Probe {
    Probe(Some(Arc::new(|| {
        let (tx, rx) = std::sync::mpsc::channel();
        let asked = crate::ui::invoke_from_event_loop(move || {
            let snapshot = WINDOW.with(|w| w.borrow().as_ref().map(|f| f()).unwrap_or_default());
            let _ = tx.send(snapshot);
        });
        if asked.is_err() {
            return Vec::new();
        }
        rx.recv_timeout(std::time::Duration::from_secs(5))
            .unwrap_or_default()
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locks() {
        let open = vec![(Target::Routes, 4), (Target::Settings, -1)];
        assert!(is_being_edited(&open, Target::Routes, 4));
        assert!(!is_being_edited(&open, Target::Routes, 5));
        assert!(is_being_edited(&open, Target::Routes, -1));
        assert!(is_being_edited(&open, Target::Settings, 9));
        assert!(!is_being_edited(&open, Target::Profile, -1));
        assert!(!Probe::default().is_being_edited(Target::Settings, -1));
    }
}
