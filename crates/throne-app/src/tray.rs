//! The tray icon and its menu (`MainWindow::setupTrayMenu`, `Icon::GetTrayIcon`). Linux: a
//! StatusNotifierItem over D-Bus; Windows and macOS: `tray-icon`. Menu items send 1.4.5's action names to the
//! window, as its own menus do.

// The pixmap helpers feed the Linux tray only.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::path::{Path, PathBuf};
use std::sync::Arc;

/// `Icon::TrayIconStatus`: which icon the tray shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum IconStatus {
    #[default]
    None,
    Connecting,
    Running,
    SystemProxy,
    Vpn,
}

impl IconStatus {
    /// `statusName`: the icon file without its extension.
    fn name(self) -> &'static str {
        match self {
            IconStatus::None => "Off",
            IconStatus::Connecting => "Connecting",
            IconStatus::Running => "Throne",
            IconStatus::SystemProxy => "Proxy",
            IconStatus::Vpn => "Tun",
        }
    }
}

/// What the tray shows; the controller replaces it whenever the window's labels change.
#[derive(Debug, Clone, Default)]
pub struct State {
    pub icon: IconStatus,
    /// "Connected · name" or "Not connected".
    pub status: String,
    pub running: bool,
    /// Connecting or disconnecting: Connect is disabled.
    pub busy: bool,
    /// The profile Connect starts (`Profile: name`, or "Select profile").
    pub profile: String,
    /// The groups to pick a profile from (`TrayProfileSelector`'s), and the one Connect starts.
    pub groups: Vec<crate::tray_picker::Group>,
    pub selected_profile: Option<i64>,
    /// The running profile: id, group and name ("Stop: name").
    pub running_profile: Option<(i64, i64, String)>,
    /// Routing profiles: (id, name), and the active one.
    pub routes: Vec<(i64, String)>,
    pub active_route: i64,
    pub system_proxy: bool,
    pub tun: bool,
    pub remember_last: bool,
    pub allow_lan: bool,
    /// `use_custom_icons`: `<config>/icons/<Name>.png` replace the bundled icons.
    pub custom_icons: bool,
    /// The tooltip (`refresh_tray_tooltip`).
    pub tooltip: String,
}

/// The bundled icons, overridden by `<config>/icons/<Name>.png` (the backup's icons part) when
/// custom icons are on (`loadNamedIcon`): a file that does not decode is skipped, and a custom set without
/// Connecting.png keeps its own Off icon rather than mixing in the bundled one.
pub fn icon_png(config_dir: Option<&Path>, status: IconStatus) -> Vec<u8> {
    if let Some(dir) = config_dir {
        let fallback = (status == IconStatus::Connecting).then_some(IconStatus::None);
        for candidate in std::iter::once(status).chain(fallback) {
            if let Ok(bytes) =
                std::fs::read(dir.join("icons").join(format!("{}.png", candidate.name())))
                && image::load_from_memory(&bytes).is_ok()
            {
                return bytes;
            }
        }
    }
    match status {
        IconStatus::None => include_bytes!("../icons/Off.png").to_vec(),
        IconStatus::Connecting => include_bytes!("../icons/Connecting.png").to_vec(),
        IconStatus::Running => include_bytes!("../icons/Throne.png").to_vec(),
        IconStatus::SystemProxy => include_bytes!("../icons/Proxy.png").to_vec(),
        IconStatus::Vpn => include_bytes!("../icons/Tun.png").to_vec(),
    }
}

/// `Icon::GetTaskbarIcon`: the window's icon. With custom icons on and the status not followed, the bundled
/// Throne icon (a custom PNG has no room for the padding macOS adds in the dock).
pub fn taskbar_png(
    config_dir: &Path,
    custom_icons: bool,
    follow_status: bool,
    status: IconStatus,
) -> Vec<u8> {
    if custom_icons && !follow_status {
        return include_bytes!("../icons/Throne.png").to_vec();
    }
    icon_png(custom_icons.then_some(config_dir), status)
}

/// A PNG as (width, height, ARGB32 in network byte order), what StatusNotifierItem pixmaps are.
pub fn argb32(png_bytes: &[u8]) -> Option<(i32, i32, Vec<u8>)> {
    let mut decoder = png::Decoder::new(std::io::Cursor::new(png_bytes));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder.read_info().ok()?;
    let mut buf = vec![0; reader.output_buffer_size()?];
    let info = reader.next_frame(&mut buf).ok()?;
    let pixels = &buf[..info.buffer_size()];
    let mut out = Vec::with_capacity((info.width * info.height * 4) as usize);
    let push = |out: &mut Vec<u8>, r: u8, g: u8, b: u8, a: u8| out.extend_from_slice(&[a, r, g, b]);
    match info.color_type {
        png::ColorType::Rgba => pixels
            .as_chunks::<4>()
            .0
            .iter()
            .for_each(|[r, g, b, a]| push(&mut out, *r, *g, *b, *a)),
        png::ColorType::Rgb => pixels
            .as_chunks::<3>()
            .0
            .iter()
            .for_each(|[r, g, b]| push(&mut out, *r, *g, *b, 255)),
        png::ColorType::GrayscaleAlpha => pixels
            .as_chunks::<2>()
            .0
            .iter()
            .for_each(|[g, a]| push(&mut out, *g, *g, *g, *a)),
        png::ColorType::Grayscale => pixels.iter().for_each(|&g| push(&mut out, g, g, g, 255)),
        png::ColorType::Indexed => return None,
    }
    Some((info.width as i32, info.height as i32, out))
}

/// Box-downscales ARGB32 by an integer factor, averaging premultiplied colour so edges keep no dark fringe.
fn shrink(w: i32, h: i32, data: &[u8], factor: i32) -> (i32, i32, Vec<u8>) {
    let (nw, nh) = (w / factor, h / factor);
    let mut out = Vec::with_capacity((nw * nh * 4) as usize);
    for y in 0..nh {
        for x in 0..nw {
            let mut sum = [0u64; 4];
            for dy in 0..factor {
                for dx in 0..factor {
                    let i = (((y * factor + dy) * w + x * factor + dx) * 4) as usize;
                    let a = u64::from(data[i]);
                    sum[0] += a;
                    for c in 1..4 {
                        sum[c] += u64::from(data[i + c]) * a;
                    }
                }
            }
            let n = (factor * factor) as u64;
            let a = sum[0] / n;
            out.push(a as u8);
            for c in sum.iter().skip(1) {
                out.push(c.checked_div(sum[0]).map_or(0, |v| v.min(255) as u8));
            }
        }
    }
    (nw, nh, out)
}

/// The tray pixmaps: 64 and 32 pixel versions of a large icon (hosts pick the closest size).
pub fn pixmaps(png_bytes: &[u8]) -> Vec<(i32, i32, Vec<u8>)> {
    let Some((w, h, data)) = argb32(png_bytes) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for size in [64, 32] {
        if w > size && w == h && w % size == 0 {
            out.push(shrink(w, h, &data, w / size));
        }
    }
    if out.is_empty() {
        out.push((w, h, data));
    }
    out
}

/// Sends an action name (1.4.5's, or a tray-only one) to the window.
pub type Dispatch = Arc<dyn Fn(String) + Send + Sync>;

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use ksni::menu::{CheckmarkItem, StandardItem, SubMenu};
    use ksni::{MenuItem, TrayMethods};

    struct Tray {
        state: State,
        config_dir: PathBuf,
        dispatch: Dispatch,
    }

    fn item(label: impl Into<String>, action: &str) -> MenuItem<Tray> {
        let action = action.to_owned();
        StandardItem {
            label: crate::i18n::tr(&label.into()),
            activate: Box::new(move |t: &mut Tray| (t.dispatch)(action.clone())),
            ..Default::default()
        }
        .into()
    }

    fn check(label: &str, checked: bool, action: &str) -> MenuItem<Tray> {
        let action = action.to_owned();
        CheckmarkItem {
            label: crate::i18n::tr(label),
            checked,
            activate: Box::new(move |t: &mut Tray| (t.dispatch)(action.clone())),
            ..Default::default()
        }
        .into()
    }

    /// Checkable rows, in pages of twelve when there are more.
    fn paged(rows: &[(i64, String)], checked: Option<i64>, prefix: &str) -> Vec<MenuItem<Tray>> {
        let pages = crate::tray_picker::tray_pages(rows);
        let items = |page: &[(i64, String)]| -> Vec<MenuItem<Tray>> {
            page.iter()
                .map(|(id, name)| raw_check(name, checked == Some(*id), &format!("{prefix}{id}")))
                .collect()
        };
        match pages.as_slice() {
            [(_, only)] => items(only),
            _ => pages
                .iter()
                .map(|(label, page)| {
                    SubMenu {
                        label: label.clone(),
                        submenu: items(page),
                        ..Default::default()
                    }
                    .into()
                })
                .collect(),
        }
    }

    /// `TrayProfileSelector` as submenus: Stop, the groups with their profiles, and the search.
    fn profile_menu(s: &State) -> Vec<MenuItem<Tray>> {
        let mut out = Vec::new();
        if let Some((_, _, name)) = &s.running_profile {
            out.push(item(
                crate::i18n::tr("Stop: %1").replace("%1", name),
                "tray_stop",
            ));
            out.push(MenuItem::Separator);
        }
        let running_gid = s.running_profile.as_ref().map(|r| r.1);
        for g in s.groups.iter().filter(|g| !g.profiles.is_empty()) {
            let mark = if Some(g.id) == running_gid {
                "✓ "
            } else {
                ""
            };
            out.push(
                SubMenu {
                    label: format!("{mark}{}", g.name),
                    submenu: paged(&g.profiles, s.selected_profile, "tray_profile:"),
                    ..Default::default()
                }
                .into(),
            );
        }
        out.push(MenuItem::Separator);
        out.push(item("Search…", "tray_picker:server"));
        out
    }

    fn route_menu(s: &State) -> Vec<MenuItem<Tray>> {
        let mut out = paged(&s.routes, Some(s.active_route), "tray_route:");
        out.push(MenuItem::Separator);
        out.push(item("Search…", "tray_picker:routing"));
        out
    }

    /// A check item whose label is data (a profile or route name), not translated.
    fn raw_check(label: &str, checked: bool, action: &str) -> MenuItem<Tray> {
        let action = action.to_owned();
        CheckmarkItem {
            label: label.to_owned(),
            checked,
            activate: Box::new(move |t: &mut Tray| (t.dispatch)(action.clone())),
            ..Default::default()
        }
        .into()
    }

    impl ksni::Tray for Tray {
        // A click opens the window (`trayClickEvent`); the menu is on the other button.
        const MENU_ON_ACTIVATE: bool = false;

        fn id(&self) -> String {
            "throne".into()
        }

        fn title(&self) -> String {
            "Throne".into()
        }

        fn activate(&mut self, _x: i32, _y: i32) {
            (self.dispatch)("tray_toggle_window".into());
        }

        fn icon_pixmap(&self) -> Vec<ksni::Icon> {
            let custom = self.state.custom_icons.then_some(self.config_dir.as_path());
            pixmaps(&icon_png(custom, self.state.icon))
                .into_iter()
                .map(|(width, height, data)| ksni::Icon {
                    width,
                    height,
                    data,
                })
                .collect()
        }

        fn tool_tip(&self) -> ksni::ToolTip {
            ksni::ToolTip {
                title: self.state.tooltip.clone(),
                ..Default::default()
            }
        }

        fn menu(&self) -> Vec<MenuItem<Self>> {
            let s = &self.state;
            let mut menu = vec![
                StandardItem {
                    label: s.status.clone(),
                    enabled: false,
                    ..Default::default()
                }
                .into(),
                StandardItem {
                    label: match (s.busy, s.running) {
                        (true, false) => "Connecting",
                        (true, true) => "Disconnecting",
                        (false, true) => "Disconnect",
                        (false, false) => "Connect",
                    }
                    .into(),
                    enabled: !s.busy && (s.running || s.selected_profile.is_some()),
                    activate: Box::new(|t: &mut Tray| (t.dispatch)("tray_connect".into())),
                    ..Default::default()
                }
                .into(),
                MenuItem::Separator,
            ];
            menu.push(
                SubMenu {
                    label: s.profile.clone(),
                    submenu: profile_menu(s),
                    ..Default::default()
                }
                .into(),
            );
            let active = s
                .routes
                .iter()
                .find(|(id, _)| *id == s.active_route)
                .map_or(String::new(), |(_, n)| n.clone());
            menu.push(
                SubMenu {
                    label: format!("{} {active}", crate::i18n::tr("Routing:")),
                    submenu: route_menu(s),
                    ..Default::default()
                }
                .into(),
            );
            menu.extend([
                MenuItem::Separator,
                check("System Proxy", s.system_proxy, "tray_system_proxy"),
                check("Tun Mode", s.tun, "tray_tun"),
                MenuItem::Separator,
                item("OTP codes", "tray_otp_codes"),
                item("Show window", "actionShow_window"),
                SubMenu {
                    label: "Program".into(),
                    submenu: vec![
                        item("Start with system", "actionStart_with_system"),
                        check(
                            "Remember last proxy",
                            s.remember_last,
                            "actionRemember_last_proxy",
                        ),
                        check(
                            "Allow other devices to connect",
                            s.allow_lan,
                            "actionAllow_LAN",
                        ),
                    ],
                    ..Default::default()
                }
                .into(),
                SubMenu {
                    label: "Restart".into(),
                    submenu: vec![
                        item("Restart core", "actionRestart_Proxy"),
                        item("Restart program", "actionRestart_Program"),
                    ],
                    ..Default::default()
                }
                .into(),
                item("Exit", "menu_exit"),
            ]);
            menu
        }
    }

    /// The running tray, and the runtime it runs on (updates come from the UI thread).
    pub struct Handle(ksni::Handle<Tray>, tokio::runtime::Handle);

    impl Handle {
        pub fn update(&self, state: State) {
            let handle = self.0.clone();
            self.1.spawn(async move {
                handle.update(move |t| t.state = state).await;
            });
        }

        /// `tray->setVisible(false)`: the item leaves the panel.
        pub fn shutdown(self) {
            drop(self.0.shutdown());
        }

        /// The icon files are read on each update, so there is nothing cached.
        pub fn reload_icon(&self) {}
    }

    /// Starts the tray on the current tokio runtime; `None` when no StatusNotifierWatcher answers.
    pub async fn spawn(config_dir: PathBuf, dispatch: Dispatch) -> Option<Handle> {
        let tray = Tray {
            state: State::default(),
            config_dir,
            dispatch,
        };
        match tray.spawn().await {
            Ok(h) => Some(Handle(h, tokio::runtime::Handle::current())),
            Err(e) => {
                tracing::info!("No tray: {e}");
                None
            }
        }
    }
}

/// Windows and macOS: `tray-icon`, made and updated on the window's thread, whose event loop it needs.
#[cfg(any(windows, target_os = "macos"))]
mod imp {
    use super::*;
    use tray_icon::menu::{
        CheckMenuItem, IsMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem, Submenu,
    };
    use tray_icon::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

    /// The running tray; it lives on the window's thread.
    pub struct Handle {
        tray: TrayIcon,
        config_dir: PathBuf,
        icon: std::cell::Cell<Option<(IconStatus, bool)>>,
    }

    fn icon(config_dir: &Path, state: &State) -> Option<tray_icon::Icon> {
        let custom = state.custom_icons.then_some(config_dir);
        let rgba = image::load_from_memory(&icon_png(custom, state.icon))
            .ok()?
            .to_rgba8();
        let (w, h) = rgba.dimensions();
        tray_icon::Icon::from_rgba(rgba.into_raw(), w, h).ok()
    }

    /// `&` would mark a mnemonic.
    fn text(label: &str) -> String {
        crate::i18n::tr(label).replace('&', "&&")
    }

    fn item(label: &str, action: &str, enabled: bool) -> MenuItem {
        MenuItem::with_id(action, text(label), enabled, None)
    }

    fn check(label: &str, checked: bool, action: &str) -> CheckMenuItem {
        CheckMenuItem::with_id(action, text(label), true, checked, None)
    }

    /// Checkable rows into `menu`, in pages of twelve when there are more.
    fn paged(menu: &Submenu, rows: &[(i64, String)], checked: Option<i64>, prefix: &str) {
        let pages = crate::tray_picker::tray_pages(rows);
        let fill = |into: &Submenu, page: &[(i64, String)]| {
            for (id, name) in page {
                let _ = into.append(&CheckMenuItem::with_id(
                    format!("{prefix}{id}"),
                    name.replace('&', "&&"),
                    true,
                    checked == Some(*id),
                    None,
                ));
            }
        };
        match pages.as_slice() {
            [(_, only)] => fill(menu, only),
            _ => {
                for (label, page) in &pages {
                    let sub = Submenu::new(label, true);
                    fill(&sub, page);
                    let _ = menu.append(&sub);
                }
            }
        }
    }

    /// `setupTrayMenu`, as the Linux tray builds it.
    fn menu(s: &State) -> Menu {
        let menu = Menu::new();
        let separator = PredefinedMenuItem::separator;
        let connect = match (s.busy, s.running) {
            (true, false) => "Connecting",
            (true, true) => "Disconnecting",
            (false, true) => "Disconnect",
            (false, false) => "Connect",
        };
        let profiles = Submenu::new(s.profile.replace('&', "&&"), true);
        if let Some((_, _, name)) = &s.running_profile {
            let _ = profiles.append(&MenuItem::with_id(
                "tray_stop",
                crate::i18n::tr("Stop: %1")
                    .replace("%1", name)
                    .replace('&', "&&"),
                true,
                None,
            ));
            let _ = profiles.append(&separator());
        }
        let running_gid = s.running_profile.as_ref().map(|r| r.1);
        for g in s.groups.iter().filter(|g| !g.profiles.is_empty()) {
            let mark = if Some(g.id) == running_gid {
                "✓ "
            } else {
                ""
            };
            let group = Submenu::new(format!("{mark}{}", g.name).replace('&', "&&"), true);
            paged(&group, &g.profiles, s.selected_profile, "tray_profile:");
            let _ = profiles.append(&group);
        }
        let _ = profiles.append(&separator());
        let _ = profiles.append(&item("Search…", "tray_picker:server", true));
        let active = s
            .routes
            .iter()
            .find(|(id, _)| *id == s.active_route)
            .map_or(String::new(), |(_, n)| n.clone());
        let routes = Submenu::new(
            format!("{} {active}", crate::i18n::tr("Routing:")).replace('&', "&&"),
            true,
        );
        paged(&routes, &s.routes, Some(s.active_route), "tray_route:");
        let _ = routes.append(&separator());
        let _ = routes.append(&item("Search…", "tray_picker:routing", true));
        let program = Submenu::new(text("Program"), true);
        let _ = program.append_items(&[
            &item("Start with system", "actionStart_with_system", true) as &dyn IsMenuItem,
            &check(
                "Remember last proxy",
                s.remember_last,
                "actionRemember_last_proxy",
            ),
            &check(
                "Allow other devices to connect",
                s.allow_lan,
                "actionAllow_LAN",
            ),
        ]);
        let restart = Submenu::new(text("Restart"), true);
        let _ = restart.append_items(&[
            &item("Restart core", "actionRestart_Proxy", true) as &dyn IsMenuItem,
            &item("Restart program", "actionRestart_Program", true),
        ]);
        let _ = menu.append_items(&[
            &MenuItem::with_id("tray_status", s.status.replace('&', "&&"), false, None)
                as &dyn IsMenuItem,
            &item(
                connect,
                "tray_connect",
                !s.busy && (s.running || s.selected_profile.is_some()),
            ),
            &separator(),
            &profiles,
            &routes,
            &separator(),
            &check("System Proxy", s.system_proxy, "tray_system_proxy"),
            &check("Tun Mode", s.tun, "tray_tun"),
            &separator(),
            &item("OTP codes", "tray_otp_codes", true),
            &item("Show window", "actionShow_window", true),
            &program,
            &restart,
            &item("Exit", "menu_exit", true),
        ]);
        menu
    }

    impl Handle {
        pub fn update(&self, state: State) {
            self.tray.set_menu(Some(Box::new(menu(&state))));
            let _ = self.tray.set_tooltip(Some(&state.tooltip));
            let shown = Some((state.icon, state.custom_icons));
            if self.icon.get() != shown {
                self.icon.set(shown);
                let _ = self.tray.set_icon(icon(&self.config_dir, &state));
            }
        }

        /// `InvalidateTrayIconCache`: the next update reads the icon files again.
        pub fn reload_icon(&self) {
            self.icon.set(None);
        }

        /// `tray->setVisible(false)`: dropping the icon removes it.
        pub fn shutdown(self) {}
    }

    /// Makes the tray on this thread (the window's, before its event loop runs); `None` when the system refuses.
    pub async fn spawn(config_dir: PathBuf, dispatch: Dispatch) -> Option<Handle> {
        let menu_dispatch = dispatch.clone();
        MenuEvent::set_event_handler(Some(move |e: MenuEvent| (menu_dispatch)(e.id().0.clone())));
        // A click opens the window (`trayClickEvent`); the menu is on the other button.
        TrayIconEvent::set_event_handler(Some(move |e: TrayIconEvent| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = e
            {
                (dispatch)("tray_toggle_window".into());
            }
        }));
        let state = State::default();
        let mut builder = TrayIconBuilder::new()
            .with_menu(Box::new(menu(&state)))
            .with_menu_on_left_click(false)
            .with_tooltip("Throne");
        if let Some(i) = icon(&config_dir, &state) {
            builder = builder.with_icon(i);
        }
        match builder.build() {
            Ok(tray) => Some(Handle {
                tray,
                config_dir,
                icon: std::cell::Cell::new(Some((state.icon, state.custom_icons))),
            }),
            Err(e) => {
                tracing::info!("No tray: {e}");
                None
            }
        }
    }
}

#[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
mod imp {
    use super::*;

    pub struct Handle;

    impl Handle {
        pub fn update(&self, _state: State) {}

        pub fn reload_icon(&self) {}

        pub fn shutdown(self) {}
    }

    /// throne-rs has no tray here yet.
    pub async fn spawn(_config_dir: PathBuf, _dispatch: Dispatch) -> Option<Handle> {
        None
    }
}

pub use imp::{Handle, spawn};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_icons_decode() {
        for status in [
            IconStatus::None,
            IconStatus::Connecting,
            IconStatus::Running,
            IconStatus::SystemProxy,
            IconStatus::Vpn,
        ] {
            let (w, h, data) = argb32(&icon_png(None, status)).unwrap();
            assert_eq!(data.len(), (w * h * 4) as usize);
            let sizes: Vec<_> = pixmaps(&icon_png(None, status))
                .iter()
                .map(|(w, h, d)| {
                    assert_eq!(d.len(), (w * h * 4) as usize);
                    *w
                })
                .collect();
            assert_eq!(sizes, [64, 32]);
        }
    }

    #[test]
    fn shrink_averages_premultiplied() {
        // An opaque red pixel beside a transparent black one: half-transparent red, not dark red.
        let data = [255, 255, 0, 0, 0, 0, 0, 0, 255, 255, 0, 0, 0, 0, 0, 0];
        assert_eq!(shrink(2, 2, &data, 2), (1, 1, vec![127, 255, 0, 0]));
    }
}
