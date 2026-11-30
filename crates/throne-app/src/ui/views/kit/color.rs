//! The colours the .slint files fixed, and Slint's colour functions (`transparentize`, `with-alpha`, `mix`,
//! `brighter`) over egui's colours. The theme's own colours are `widgets::palette()`.

use egui::Color32;

use crate::ui::views::widgets::palette;

/// `#d32f2f`: an error line (a field's or a form's problem, the settings' and the diagnostics' failures).
pub const ERROR: Color32 = rgb(0xd32f2f);
/// `#e08600`: a warning that does not stop OK (`ServiceTones.warning` too).
pub const WARNING: Color32 = rgb(0xe08600);
/// `#2e7d32`: settings_dialog.slint's and diagnostics_tab.slint's success lines (Material green, the light theme's
/// "success" role).
pub const SUCCESS: Color32 = rgb(0x2e7d32);
/// `#e5484d`: `ServiceTones.danger`, the scanner's, the WARP finder's and the group settings' problems.
pub const DANGER: Color32 = rgb(0xe5484d);
/// `#30a46c`: `ServiceTones.success`, the green the WARP finder, the JSON editor's status, the data view and the
/// service icons used; DANGER's pair. The settings' lines use the darker SUCCESS (`#2e7d32`), as their .slint did.
pub const SUCCESS_TONE: Color32 = rgb(0x30a46c);

/// A `#rrggbb` literal.
pub const fn rgb(v: u32) -> Color32 {
    Color32::from_rgb((v >> 16) as u8, (v >> 8) as u8, v as u8)
}

/// A `#rrggbbaa` literal.
pub const fn rgba(v: u32) -> Color32 {
    Color32::from_rgba_unmultiplied_const((v >> 24) as u8, (v >> 16) as u8, (v >> 8) as u8, v as u8)
}

/// Slint's `color.with-alpha(a)`.
pub fn alpha(c: Color32, a: f32) -> Color32 {
    let [r, g, b, _] = c.to_srgba_unmultiplied();
    Color32::from_rgba_unmultiplied(r, g, b, (a.clamp(0.0, 1.0) * 255.0).round() as u8)
}

/// Slint's `color.transparentize(t)`: the alpha times `1 - t`.
pub fn transparentize(c: Color32, t: f32) -> Color32 {
    let [r, g, b, a] = c.to_srgba_unmultiplied();
    let k = (1.0 - t).clamp(0.0, 1.0);
    Color32::from_rgba_unmultiplied(r, g, b, (a as f32 * k).round() as u8)
}

/// `Palette.foreground.transparentize(t)`.
pub fn faded(t: f32) -> Color32 {
    transparentize(palette().foreground, t)
}

/// Secondary text: the foreground at 60 % (`transparentize(0.4)`).
pub fn muted() -> Color32 {
    faded(0.4)
}

/// The foreground, or half of it when disabled.
pub fn enabled_color(enabled: bool) -> Color32 {
    if enabled {
        palette().foreground
    } else {
        faded(0.5)
    }
}

/// Slint's `a.mix(b, f)`: `f` of `a` and the rest of `b`.
pub fn mix(a: Color32, b: Color32, f: f32) -> Color32 {
    let f = f.clamp(0.0, 1.0);
    let a = a.to_srgba_unmultiplied();
    let b = b.to_srgba_unmultiplied();
    let l = |i: usize| (a[i] as f32 * f + b[i] as f32 * (1.0 - f)).round() as u8;
    Color32::from_rgba_unmultiplied(l(0), l(1), l(2), l(3))
}

/// Slint's `color.brighter(f)`.
pub fn brighter(c: Color32, f: f32) -> Color32 {
    let [r, g, b, a] = c.to_srgba_unmultiplied();
    let m = |x: u8| ((x as f32) * (1.0 + f)).min(255.0) as u8;
    Color32::from_rgba_unmultiplied(m(r), m(g), m(b), a)
}

/// ThemeManager's colour roles (`RoleText`) as chain_editor.slint has them: "danger", "success", "tag", "warning",
/// "muted" (the foreground mixed 0.38 into the background), or the foreground.
pub fn role_color(role: &str) -> Color32 {
    role_color_muted(role, 0.38)
}

/// The roles as route_editor.slint's `RoleText` has them: its "muted" is lighter (mixed 0.45), the rest the same.
pub fn route_role_color(role: &str) -> Color32 {
    role_color_muted(role, 0.45)
}

fn role_color_muted(role: &str, muted: f32) -> Color32 {
    let p = palette();
    let pick = |dark: u32, light: u32| rgb(if p.dark { dark } else { light });
    match role {
        "danger" => pick(0xef5350, 0xc62828),
        "success" => pick(0x66bb6a, 0x2e7d32),
        "tag" => pick(0xfb7299, 0xc2185b),
        "warning" => pick(0xffb74d, 0xb26a00),
        "muted" => mix(p.foreground, p.background, muted),
        _ => p.foreground,
    }
}
