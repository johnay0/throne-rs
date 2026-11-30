//! `ProcessIcon::ForPath`: a program's icon for the Connections tab, looked up once per path.
//!
//! On Linux, where binaries carry no icon, the icon theme's entry named after the binary (as 1.4.5 asks
//! `QIcon::fromTheme`), else the theme's `application-x-executable`. Windows' and macOS' file icons
//! (`QFileIconProvider`) are not read yet: there the pane draws its plain program glyph.

use std::cell::RefCell;
use std::collections::HashMap;

thread_local! {
    static CACHE: RefCell<HashMap<String, Option<crate::ui::Image>>> = RefCell::default();
}

/// The icon for a program's path; `None` for the pane's generic glyph.
pub fn for_path(path: &str) -> Option<crate::ui::Image> {
    if let Some(hit) = CACHE.with_borrow(|c| c.get(path).cloned()) {
        return hit;
    }
    let icon = lookup(path)
        .or_else(generic)
        .and_then(|file| crate::ui::Image::load_from_path(&file).ok());
    CACHE.with_borrow_mut(|c| c.insert(path.to_owned(), icon.clone()));
    icon
}

#[cfg(target_os = "linux")]
mod theme {
    use std::path::PathBuf;

    /// `$XDG_DATA_HOME/icons`, each `$XDG_DATA_DIRS/icons`, then `/usr/share/pixmaps`.
    fn icon_roots() -> Vec<PathBuf> {
        let mut roots = Vec::new();
        match std::env::var_os("XDG_DATA_HOME") {
            Some(d) if !d.is_empty() => roots.push(PathBuf::from(d).join("icons")),
            _ => {
                if let Some(home) = std::env::var_os("HOME") {
                    roots.push(PathBuf::from(home).join(".local/share/icons"));
                }
            }
        }
        let dirs = std::env::var("XDG_DATA_DIRS")
            .ok()
            .filter(|d| !d.is_empty())
            .unwrap_or_else(|| "/usr/local/share:/usr/share".into());
        for d in dirs.split(':').filter(|d| !d.is_empty()) {
            roots.push(PathBuf::from(d).join("icons"));
        }
        roots
    }

    const THEMES: [&str; 7] = [
        "hicolor",
        "Adwaita",
        "breeze",
        "Papirus",
        "Yaru",
        "elementary",
        "gnome",
    ];
    const SIZES: [&str; 9] = [
        "32x32", "48x48", "24x24", "22x22", "16x16", "64x64", "128x128", "256x256", "scalable",
    ];

    /// The theme icon `name` of `category`, PNG before SVG.
    pub fn find(name: &str, category: &str) -> Option<PathBuf> {
        if name.is_empty() || name.contains('/') {
            return None;
        }
        let roots = icon_roots();
        for root in &roots {
            for theme in THEMES {
                for size in SIZES {
                    for ext in ["png", "svg"] {
                        let file = root
                            .join(theme)
                            .join(size)
                            .join(category)
                            .join(format!("{name}.{ext}"));
                        if file.is_file() {
                            return Some(file);
                        }
                    }
                }
            }
        }
        for ext in ["png", "svg"] {
            let file = PathBuf::from("/usr/share/pixmaps").join(format!("{name}.{ext}"));
            if file.is_file() {
                return Some(file);
            }
        }
        None
    }
}

/// `lookupProgramIcon`: icon themes usually name an app's icon after its binary.
#[cfg(target_os = "linux")]
fn lookup(path: &str) -> Option<std::path::PathBuf> {
    let name = std::path::Path::new(path).file_name()?.to_str()?;
    theme::find(name, "apps").or_else(|| theme::find(&name.to_lowercase(), "apps"))
}

#[cfg(not(target_os = "linux"))]
fn lookup(path: &str) -> Option<std::path::PathBuf> {
    let _ = path;
    None
}

/// `genericProgramIcon`.
#[cfg(target_os = "linux")]
fn generic() -> Option<std::path::PathBuf> {
    theme::find("application-x-executable", "mimetypes")
}

#[cfg(not(target_os = "linux"))]
fn generic() -> Option<std::path::PathBuf> {
    None
}
