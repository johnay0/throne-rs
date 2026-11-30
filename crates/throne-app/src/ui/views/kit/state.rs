//! View state kept between frames (Slint's private properties), and telling when an overlay shows again, when
//! Slint created its component anew and so reset that state.

use egui::Id;

/// The pass an overlay `key` was last drawn in and how many times it has been shown.
fn shown(ctx: &egui::Context, key: &str) -> (bool, u64) {
    let id = Id::unique(("kit-shown", key));
    let pass = ctx.cumulative_pass_nr();
    let (last, mut n): (Option<u64>, u64) = ctx.data(|d| d.get_temp(id)).unwrap_or((None, 0));
    let again = last.is_none_or(|l| l + 1 < pass);
    if again {
        n += 1;
    }
    if last != Some(pass) {
        ctx.data_mut(|d| d.insert_temp(id, (Some(pass), n)));
    }
    (again, n)
}

/// Whether the overlay `key` shows this frame for the first time since it was last hidden (to reset its state or
/// focus its field). Call it once a frame.
pub fn opened(ctx: &egui::Context, key: &str) -> bool {
    shown(ctx, key).0
}

/// Which showing of the overlay `key` this is: it grows each time the overlay appears again after a frame without
/// it, so the state its widgets keep (typed text, open lists) starts afresh as Slint's recreated elements did.
/// Safe to call more than once a frame.
pub fn session(ctx: &egui::Context, key: &str) -> u64 {
    shown(ctx, key).1
}

/// View state kept between frames under `id`, reset with `opened`.
pub fn state<T: Clone + Default + Send + Sync + 'static>(ctx: &egui::Context, id: &str) -> T {
    ctx.data(|d| d.get_temp::<T>(Id::unique(("kit-state", id))))
        .unwrap_or_default()
}

pub fn set_state<T: Clone + Send + Sync + 'static>(ctx: &egui::Context, id: &str, value: T) {
    ctx.data_mut(|d| d.insert_temp(Id::unique(("kit-state", id)), value));
}
