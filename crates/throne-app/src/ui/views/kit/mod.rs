//! The views' toolkit, what more than one view draws with: Slint's colours and colour functions, text and labels,
//! the overlay frame, buttons, menus, form fields, tables, state kept between frames and keys. Everything is
//! re-exported here, so views call `kit::title(…)` or import the names they use, except `a11y` (`kit::a11y::Item`),
//! the screen-reader semantics of painted lists and rows. The theme (`palette()`), fonts, `tr` and the
//! screen-reader `Name` are `widgets`'.

pub mod a11y;
mod buttons;
mod color;
mod fields;
mod keys;
mod menu;
mod overlay;
mod state;
mod table;
mod text;

pub use buttons::*;
pub use color::*;
pub use fields::*;
pub use keys::*;
pub use menu::*;
pub use overlay::*;
pub use state::*;
pub use table::*;
pub use text::*;
