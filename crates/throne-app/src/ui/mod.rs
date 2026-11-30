//! The UI: egui views drawn from a plain-Rust state (`generated.rs`, once Slint's declarations) that the controller
//! sets through Slint-shaped accessors, and the loop that runs them (`run.rs`).

pub mod core;
pub mod extra;
pub mod generated;
#[allow(dead_code)]
pub mod platform;
pub mod run;
#[allow(dead_code)]
pub mod views;

pub use self::core::*;
