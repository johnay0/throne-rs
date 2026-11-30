//! `ThemeManager`: the Appearance tab's theme. throne-rs draws one widget style, so the Qt styles 1.4.5
//! lists (Fusion, Windows, …) keep the system colours; QDarkStyle and the custom themes replace the palette
//! with 1.4.5's colours.

/// `ThemeColors`, as 1.4.5 defines its custom themes.
pub struct Colors {
    pub window: &'static str,
    pub window_text: &'static str,
    pub base: &'static str,
    pub alternate_base: &'static str,
    pub button: &'static str,
    pub highlight: &'static str,
    pub highlighted_text: &'static str,
    pub link: &'static str,
}

/// The combo box's entries: "System", this platform's Qt styles, QDarkStyle, then the custom themes.
pub fn choices() -> &'static [&'static str] {
    if cfg!(windows) {
        &[
            "System",
            "windows11",
            "windowsvista",
            "Windows",
            "Fusion",
            "QDarkStyle",
            "FlatGray",
            "LightBlue",
            "SoftPink",
            "BlackSoft",
        ]
    } else if cfg!(target_os = "macos") {
        &[
            "System",
            "macOS",
            "Windows",
            "Fusion",
            "QDarkStyle",
            "FlatGray",
            "LightBlue",
            "SoftPink",
            "BlackSoft",
        ]
    } else {
        &[
            "System",
            "Windows",
            "Fusion",
            "QDarkStyle",
            "FlatGray",
            "LightBlue",
            "SoftPink",
            "BlackSoft",
        ]
    }
}

/// `customThemes`; `None` for a theme that keeps the system colours.
pub fn colors(theme: &str) -> Option<Colors> {
    Some(match theme.to_lowercase().as_str() {
        "flatgray" => Colors {
            window: "#FFFFFF",
            window_text: "#57595B",
            base: "#FFFFFF",
            alternate_base: "#F6F6F6",
            button: "#F2F2F2",
            highlight: "#D6D6D6",
            highlighted_text: "#2D2F31",
            link: "#2A6CB0",
        },
        "lightblue" => Colors {
            window: "#EAF7FF",
            window_text: "#386487",
            base: "#FFFFFF",
            alternate_base: "#DAEFFF",
            button: "#DEF0FE",
            highlight: "#C0DCF2",
            highlighted_text: "#1B3B57",
            link: "#1D6FB8",
        },
        "softpink" => Colors {
            window: "#FFF0FB",
            window_text: "#883983",
            base: "#FFFFFF",
            alternate_base: "#FBDDF5",
            button: "#FCE1F6",
            highlight: "#F1C1E7",
            highlighted_text: "#5A2456",
            link: "#B92BA6",
        },
        "blacksoft" => Colors {
            window: "#444444",
            window_text: "#DCDCDC",
            base: "#444444",
            alternate_base: "#525252",
            button: "#484848",
            highlight: "#646464",
            highlighted_text: "#FFFFFF",
            link: "#5AB0FF",
        },
        "qdarkstyle" => Colors {
            window: "#19232D",
            window_text: "#DFE1E2",
            base: "#19232D",
            alternate_base: "#37414F",
            button: "#455364",
            highlight: "#346792",
            highlighted_text: "#DFE1E2",
            link: "#6FC0FF",
        },
        _ => return None,
    })
}

fn rgb(hex: &str) -> (u8, u8, u8) {
    let v = u32::from_str_radix(hex.trim_start_matches('#'), 16).unwrap_or(0);
    ((v >> 16) as u8, (v >> 8) as u8, v as u8)
}

fn color(hex: &str) -> crate::ui::Color {
    let (r, g, b) = rgb(hex);
    crate::ui::Color::from_rgb_u8(r, g, b)
}

/// The theme for the window: `custom` false keeps (or restores) the system palette.
pub fn slint_theme(theme: &str) -> crate::ThemeColors {
    let Some(c) = colors(theme) else {
        return crate::ThemeColors::default();
    };
    let lightness = |hex: &str| {
        let (r, g, b) = rgb(hex);
        u32::from(r.max(g).max(b)) + u32::from(r.min(g).min(b))
    };
    crate::ThemeColors {
        custom: true,
        // `requestColorScheme`: dark when the text is lighter than the window.
        dark: lightness(c.window_text) > lightness(c.window),
        background: color(c.window),
        foreground: color(c.window_text),
        alternate_background: color(c.alternate_base),
        control_background: color(c.button),
        control_foreground: color(c.window_text),
        accent_background: color(c.link),
        accent_foreground: color("#FFFFFF"),
        selection_background: color(c.highlight),
        selection_foreground: color(c.highlighted_text),
        border: {
            // `Mid`: the button colour 30% darker.
            let (r, g, b) = rgb(c.button);
            crate::ui::Color::from_rgb_u8(
                (f32::from(r) / 1.3) as u8,
                (f32::from(g) / 1.3) as u8,
                (f32::from(b) / 1.3) as u8,
            )
        },
        base: color(c.base),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn themes() {
        assert!(super::colors("System").is_none());
        assert!(super::colors("Fusion").is_none());
        let dark = super::slint_theme("QDarkStyle");
        assert!(dark.custom && dark.dark);
        let light = super::slint_theme("FlatGray");
        assert!(light.custom && !light.dark);
        assert!(super::choices().contains(&"BlackSoft"));
    }
}
