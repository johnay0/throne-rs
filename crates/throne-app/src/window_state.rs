//! The main window's saved state as 1.4.5 keeps it (`saveWindowState`, `restoreGeometry`, `restoreState`):
//! `main_window_geometry` is `QWidget::saveGeometry()` and `splitter_state` `QSplitter::saveState()`, both in
//! base64, so a `throne.db` moves between 1.4.5 and throne-rs with the window where it was; `mw_size` is the
//! last normal size as "WxH"; `stats_tab` the bottom tab shown.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

/// `QWidget::saveGeometry`'s magic number.
const GEOMETRY_MAGIC: u32 = 0x01D9_D0CB;
/// `QSplitter`'s `SplitterMagic`.
const SPLITTER_MAGIC: i32 = 0xff;

/// A rectangle as (x, y, width, height) in Qt's device-independent pixels.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

/// What `saveGeometry` writes (version 3.0, as Qt 5.12 and later write it).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Geometry {
    /// The window with its frame.
    pub frame: Rect,
    /// The client area while not maximized.
    pub normal: Rect,
    pub screen: i32,
    pub maximized: bool,
    pub full_screen: bool,
    pub screen_width: i32,
    /// The client area (3.0 and later; the normal geometry before).
    pub client: Rect,
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let chunk = self.bytes.get(self.at..self.at + N)?;
        self.at += N;
        chunk.try_into().ok()
    }

    fn u8(&mut self) -> Option<u8> {
        self.take::<1>().map(|b| b[0])
    }

    fn u16(&mut self) -> Option<u16> {
        self.take().map(u16::from_be_bytes)
    }

    fn i32(&mut self) -> Option<i32> {
        self.take().map(i32::from_be_bytes)
    }

    /// `QDataStream << QRect`: left, top, right, bottom (right = left + width - 1).
    fn rect(&mut self) -> Option<Rect> {
        let (l, t, r, b) = (self.i32()?, self.i32()?, self.i32()?, self.i32()?);
        Some(Rect {
            x: l,
            y: t,
            width: r - l + 1,
            height: b - t + 1,
        })
    }
}

fn put_rect(out: &mut Vec<u8>, r: Rect) {
    for v in [r.x, r.y, r.x + r.width - 1, r.y + r.height - 1] {
        out.extend_from_slice(&v.to_be_bytes());
    }
}

impl Geometry {
    /// `restoreGeometry`'s read; `None` for anything it would refuse.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader { bytes, at: 0 };
        if u32::from_be_bytes(r.take()?) != GEOMETRY_MAGIC {
            return None;
        }
        let (major, minor) = (r.u16()?, r.u16()?);
        if major > 3 {
            return None;
        }
        let frame = r.rect()?;
        let normal = r.rect()?;
        let screen = r.i32()?;
        let maximized = r.u8()? != 0;
        let full_screen = r.u8()? != 0;
        let screen_width = if major > 1 || minor >= 1 { r.i32()? } else { 0 };
        let client = if major >= 3 { r.rect()? } else { normal };
        Some(Self {
            frame,
            normal,
            screen,
            maximized,
            full_screen,
            screen_width,
            client,
        })
    }

    /// `saveGeometry`'s bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(66);
        out.extend_from_slice(&GEOMETRY_MAGIC.to_be_bytes());
        out.extend_from_slice(&3u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        put_rect(&mut out, self.frame);
        put_rect(&mut out, self.normal);
        out.extend_from_slice(&self.screen.to_be_bytes());
        out.push(u8::from(self.maximized));
        out.push(u8::from(self.full_screen));
        out.extend_from_slice(&self.screen_width.to_be_bytes());
        put_rect(&mut out, self.client);
        out
    }

    /// The setting's base64 text, as `DecodeB64IfValid` reads it.
    pub fn from_setting(text: &str) -> Option<Self> {
        Self::decode(&STANDARD.decode(text.trim()).ok()?)
    }

    pub fn to_setting(self) -> String {
        STANDARD.encode(self.encode())
    }
}

/// `QSplitter::saveState`: the panes' sizes, then the handle width and the orientation (2: vertical).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Splitter {
    pub sizes: Vec<i32>,
    pub handle_width: i32,
}

impl Splitter {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader { bytes, at: 0 };
        if r.i32()? != SPLITTER_MAGIC || r.i32()? > 1 {
            return None;
        }
        let n = r.i32()?;
        if !(0..=64).contains(&n) {
            return None;
        }
        let sizes = (0..n).map(|_| r.i32()).collect::<Option<Vec<_>>>()?;
        let _collapsible = r.u8()?;
        let handle_width = r.i32()?;
        Some(Self {
            sizes,
            handle_width,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&SPLITTER_MAGIC.to_be_bytes());
        out.extend_from_slice(&1i32.to_be_bytes());
        out.extend_from_slice(&(self.sizes.len() as i32).to_be_bytes());
        for s in &self.sizes {
            out.extend_from_slice(&s.to_be_bytes());
        }
        out.push(1); // childrenCollapsible
        out.extend_from_slice(&self.handle_width.to_be_bytes());
        out.push(1); // opaqueResize
        out.extend_from_slice(&2i32.to_be_bytes()); // Qt::Vertical
        out.push(0); // opaqueResizeSet
        out
    }

    pub fn from_setting(text: &str) -> Option<Self> {
        Self::decode(&STANDARD.decode(text.trim()).ok()?)
    }

    pub fn to_setting(&self) -> String {
        STANDARD.encode(self.encode())
    }

    /// The bottom pane's share of the two, when both have a size.
    pub fn bottom_fraction(&self) -> Option<f32> {
        match self.sizes.as_slice() {
            [top, bottom] if *top >= 0 && *bottom >= 0 && top + bottom > 0 => {
                Some(*bottom as f32 / (top + bottom) as f32)
            }
            _ => None,
        }
    }
}

/// `mw_size`: "WxH" with both positive.
pub fn parse_size(text: &str) -> Option<(u32, u32)> {
    let (w, h) = text.trim().split_once('x')?;
    let (w, h) = (w.trim().parse::<u32>().ok()?, h.trim().parse::<u32>().ok()?);
    (w > 0 && h > 0).then_some((w, h))
}

/// `StartStopButton::State`, as the Slint button takes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ButtonState {
    Disabled = 0,
    Idle = 1,
    Connecting = 2,
    Running = 3,
    Disconnecting = 4,
}

/// `refresh_startstop_button`: a stop asked for during a start shows as stopping.
pub fn button_state(
    connecting: bool,
    stop_held: bool,
    disconnecting: bool,
    running: bool,
    can_start: bool,
) -> ButtonState {
    if connecting && !stop_held {
        ButtonState::Connecting
    } else if connecting || disconnecting {
        ButtonState::Disconnecting
    } else if running {
        ButtonState::Running
    } else if can_start {
        ButtonState::Idle
    } else {
        ButtonState::Disabled
    }
}

/// `StartStopButton::updateToolTip`'s first line.
pub fn button_tip(state: ButtonState) -> &'static str {
    match state {
        ButtonState::Disabled => "Select a profile to start",
        ButtonState::Idle => "Start",
        ButtonState::Connecting => "Connecting… click to stop",
        ButtonState::Running => "Stop",
        ButtonState::Disconnecting => "Stopping…",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn geometry_round_trips() {
        let g = Geometry {
            frame: Rect {
                x: 100,
                y: 50,
                width: 1102,
                height: 760,
            },
            normal: Rect {
                x: 101,
                y: 88,
                width: 1100,
                height: 720,
            },
            screen: 0,
            maximized: false,
            full_screen: false,
            screen_width: 1920,
            client: Rect {
                x: 101,
                y: 88,
                width: 1100,
                height: 720,
            },
        };
        let bytes = g.encode();
        assert_eq!(bytes.len(), 66);
        assert_eq!(&bytes[..8], &[0x01, 0xD9, 0xD0, 0xCB, 0, 3, 0, 0]);
        // QRect's right edge is inclusive.
        assert_eq!(&bytes[16..20], &(100 + 1102 - 1i32).to_be_bytes());
        assert_eq!(Geometry::decode(&bytes), Some(g));
        assert_eq!(Geometry::from_setting(&g.to_setting()), Some(g));
    }

    #[test]
    fn geometry_reads_older_versions_and_refuses_junk() {
        // Version 2.0: no client rectangle; the normal one stands in.
        let mut v2 = Vec::new();
        v2.extend_from_slice(&GEOMETRY_MAGIC.to_be_bytes());
        v2.extend_from_slice(&2u16.to_be_bytes());
        v2.extend_from_slice(&0u16.to_be_bytes());
        let r = Rect {
            x: 10,
            y: 20,
            width: 300,
            height: 200,
        };
        put_rect(&mut v2, r);
        put_rect(&mut v2, r);
        v2.extend_from_slice(&1i32.to_be_bytes());
        v2.extend_from_slice(&[1, 0]);
        v2.extend_from_slice(&1280i32.to_be_bytes());
        let g = Geometry::decode(&v2).unwrap();
        assert!(g.maximized);
        assert_eq!(g.client, r);
        assert_eq!(g.screen, 1);
        assert_eq!(Geometry::decode(&v2[..20]), None);
        assert_eq!(Geometry::decode(b"not a geometry at all, really"), None);
        assert_eq!(Geometry::from_setting("%%%"), None);
    }

    #[test]
    fn splitter_round_trips() {
        let s = Splitter {
            sizes: vec![420, 180],
            handle_width: 5,
        };
        let back = Splitter::decode(&s.encode()).unwrap();
        assert_eq!(back, s);
        assert_eq!(Splitter::from_setting(&s.to_setting()), Some(s.clone()));
        assert!((s.bottom_fraction().unwrap() - 0.3).abs() < 1e-6);
        // Qt's layout for sizes 300/100 and the style's default handle width (-1).
        let qt = "AAAA/wAAAAEAAAACAAABLAAAAGQB/////wEAAAACAA==";
        let q = Splitter::from_setting(qt).unwrap();
        assert_eq!(q.sizes, [300, 100]);
        assert_eq!(Splitter::from_setting(""), None);
        assert_eq!(
            Splitter {
                sizes: vec![0, 0],
                handle_width: 5
            }
            .bottom_fraction(),
            None
        );
    }

    #[test]
    fn sizes() {
        assert_eq!(parse_size("1100x720"), Some((1100, 720)));
        assert_eq!(parse_size(" 800 x 600 "), Some((800, 600)));
        assert_eq!(parse_size("0x720"), None);
        assert_eq!(parse_size("1100"), None);
        assert_eq!(parse_size(""), None);
    }

    #[test]
    fn start_stop_states() {
        use ButtonState::*;
        assert_eq!(button_state(true, false, false, false, true), Connecting);
        assert_eq!(button_state(true, true, false, false, true), Disconnecting);
        assert_eq!(button_state(false, false, true, true, true), Disconnecting);
        assert_eq!(button_state(false, false, false, true, false), Running);
        assert_eq!(button_state(false, false, false, false, true), Idle);
        assert_eq!(button_state(false, false, false, false, false), Disabled);
        assert_eq!(button_tip(Connecting), "Connecting… click to stop");
    }
}
