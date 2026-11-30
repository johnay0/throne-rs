//! The runtime pieces the controller used from Slint, in plain Rust for the egui UI: strings, colours, images, list
//! models, timers, the hand-off to the UI thread and the window handle. Names and signatures follow Slint's, so the
//! controller kept its calls when Slint went.

use std::any::Any;
use std::cell::{Cell, RefCell};
use std::marker::PhantomData;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

pub use super::generated::{Globals, MainWindowState};

/// Slint's `SharedString`: a plain `String` here.
pub type SharedString = String;

// ---------------------------------------------------------------------------------------------------------------
// Colours

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Color {
    pub red: u8,
    pub green: u8,
    pub blue: u8,
    pub alpha: u8,
}

impl Color {
    pub const fn from_rgb_u8(red: u8, green: u8, blue: u8) -> Self {
        Self {
            red,
            green,
            blue,
            alpha: 255,
        }
    }
    pub const fn from_argb_u8(alpha: u8, red: u8, green: u8, blue: u8) -> Self {
        Self {
            red,
            green,
            blue,
            alpha,
        }
    }
    /// `#rrggbb` as Slint writes colour literals.
    pub const fn hex(rgb: u32) -> Self {
        Self::from_rgb_u8((rgb >> 16) as u8, (rgb >> 8) as u8, rgb as u8)
    }
    pub fn red(&self) -> u8 {
        self.red
    }
    pub fn green(&self) -> u8 {
        self.green
    }
    pub fn blue(&self) -> u8 {
        self.blue
    }
    pub fn alpha(&self) -> u8 {
        self.alpha
    }
    pub fn to_argb_u8(&self) -> Argb {
        Argb {
            alpha: self.alpha,
            red: self.red,
            green: self.green,
            blue: self.blue,
        }
    }
    pub fn with_alpha(&self, alpha: f32) -> Self {
        Self {
            alpha: (alpha.clamp(0.0, 1.0) * 255.0).round() as u8,
            ..*self
        }
    }
    pub fn to_egui(self) -> egui::Color32 {
        egui::Color32::from_rgba_unmultiplied(self.red, self.green, self.blue, self.alpha)
    }
}

/// `Color::to_argb_u8`'s result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Argb {
    pub alpha: u8,
    pub red: u8,
    pub green: u8,
    pub blue: u8,
}

impl From<Color> for egui::Color32 {
    fn from(c: Color) -> Self {
        c.to_egui()
    }
}

/// Slint's `Brush`: only solid colours were used.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Brush {
    SolidColor(Color),
}

impl Default for Brush {
    fn default() -> Self {
        Brush::SolidColor(Color::default())
    }
}

impl Brush {
    pub fn color(&self) -> Color {
        match self {
            Brush::SolidColor(c) => *c,
        }
    }
}

impl From<Color> for Brush {
    fn from(c: Color) -> Self {
        Brush::SolidColor(c)
    }
}

/// `Palette.color-scheme`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ColorScheme {
    #[default]
    Unknown,
    Dark,
    Light,
}

// ---------------------------------------------------------------------------------------------------------------
// Images

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Rgb8Pixel {
    pub r: u8,
    pub g: u8,
    pub b: u8,
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Rgba8Pixel {
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub a: u8,
}

/// Slint's `SharedPixelBuffer`.
#[derive(Clone, Debug)]
pub struct SharedPixelBuffer<P> {
    width: u32,
    height: u32,
    data: Vec<P>,
}

impl<P: Clone + Default> SharedPixelBuffer<P> {
    pub fn new(width: u32, height: u32) -> Self {
        Self {
            width,
            height,
            data: vec![P::default(); (width * height) as usize],
        }
    }
    pub fn width(&self) -> u32 {
        self.width
    }
    pub fn height(&self) -> u32 {
        self.height
    }
    pub fn make_mut_slice(&mut self) -> &mut [P] {
        &mut self.data
    }
    pub fn as_slice(&self) -> &[P] {
        &self.data
    }
}

impl SharedPixelBuffer<Rgba8Pixel> {
    /// From RGBA bytes.
    pub fn clone_from_slice(bytes: &[u8], width: u32, height: u32) -> Self {
        let data = bytes
            .as_chunks::<4>()
            .0
            .iter()
            .map(|p| Rgba8Pixel {
                r: p[0],
                g: p[1],
                b: p[2],
                a: p[3],
            })
            .collect();
        Self {
            width,
            height,
            data,
        }
    }
}

struct ImageData {
    id: u64,
    size: [usize; 2],
    rgba: Vec<u8>,
}

/// Slint's `Image`: decoded RGBA pixels, turned into an egui texture when first drawn.
#[derive(Clone, Default)]
pub struct Image(Option<Rc<ImageData>>);

impl std::fmt::Debug for Image {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.0 {
            Some(d) => write!(f, "Image({}x{})", d.size[0], d.size[1]),
            None => write!(f, "Image(none)"),
        }
    }
}

impl PartialEq for Image {
    fn eq(&self, other: &Self) -> bool {
        match (&self.0, &other.0) {
            (Some(a), Some(b)) => Rc::ptr_eq(a, b),
            (None, None) => true,
            _ => false,
        }
    }
}

/// Image dimensions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Size {
    pub width: u32,
    pub height: u32,
}

#[derive(Debug)]
pub struct LoadImageError(pub String);

impl std::fmt::Display for LoadImageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for LoadImageError {}

static IMAGE_IDS: AtomicU64 = AtomicU64::new(1);

impl Image {
    pub fn from_rgba_bytes(width: u32, height: u32, rgba: Vec<u8>) -> Self {
        Self(Some(Rc::new(ImageData {
            id: IMAGE_IDS.fetch_add(1, Ordering::Relaxed),
            size: [width as usize, height as usize],
            rgba,
        })))
    }
    pub fn from_rgba8(buffer: SharedPixelBuffer<Rgba8Pixel>) -> Self {
        let rgba = buffer
            .data
            .iter()
            .flat_map(|p| [p.r, p.g, p.b, p.a])
            .collect();
        Self::from_rgba_bytes(buffer.width, buffer.height, rgba)
    }
    pub fn from_rgb8(buffer: SharedPixelBuffer<Rgb8Pixel>) -> Self {
        let rgba = buffer
            .data
            .iter()
            .flat_map(|p| [p.r, p.g, p.b, 255])
            .collect();
        Self::from_rgba_bytes(buffer.width, buffer.height, rgba)
    }
    pub fn load_from_path(path: &std::path::Path) -> Result<Self, LoadImageError> {
        let img = image::open(path)
            .map_err(|e| LoadImageError(e.to_string()))?
            .to_rgba8();
        let (w, h) = img.dimensions();
        Ok(Self::from_rgba_bytes(w, h, img.into_raw()))
    }
    pub fn load_from_memory(bytes: &[u8]) -> Result<Self, LoadImageError> {
        let img = image::load_from_memory(bytes)
            .map_err(|e| LoadImageError(e.to_string()))?
            .to_rgba8();
        let (w, h) = img.dimensions();
        Ok(Self::from_rgba_bytes(w, h, img.into_raw()))
    }
    pub fn size(&self) -> Size {
        self.0.as_ref().map_or(Size::default(), |d| Size {
            width: d.size[0] as u32,
            height: d.size[1] as u32,
        })
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_none()
    }
    /// The pixels as RGBA bytes with their size, for the window icon.
    pub fn rgba(&self) -> Option<(u32, u32, Vec<u8>)> {
        self.0
            .as_ref()
            .map(|d| (d.size[0] as u32, d.size[1] as u32, d.rgba.clone()))
    }
    /// The egui texture for this image, uploaded once per image.
    pub fn texture(&self, ctx: &egui::Context) -> Option<egui::TextureHandle> {
        let d = self.0.as_ref()?;
        thread_local! {
            static TEXTURES: RefCell<std::collections::HashMap<u64, egui::TextureHandle>> =
                RefCell::new(Default::default());
        }
        TEXTURES.with(|t| {
            let mut t = t.borrow_mut();
            if let Some(h) = t.get(&d.id) {
                return Some(h.clone());
            }
            let img = egui::ColorImage::from_rgba_unmultiplied(d.size, &d.rgba);
            let h = ctx.load_texture(format!("img-{}", d.id), img, egui::TextureOptions::LINEAR);
            // Textures of images no one holds any more go after a while.
            if t.len() > 512 {
                t.clear();
            }
            t.insert(d.id, h.clone());
            Some(h)
        })
    }
}

// ---------------------------------------------------------------------------------------------------------------
// List models

/// Slint's `Model` trait, for `VecModel` and `ModelRc`.
pub trait Model {
    type Data;
    fn row_count(&self) -> usize;
    fn row_data(&self, row: usize) -> Option<Self::Data>;
    fn set_row_data(&self, _row: usize, _data: Self::Data) {}
    fn as_any(&self) -> &dyn Any;
    fn iter(&self) -> ModelIter<'_, Self::Data>
    where
        Self: Sized,
    {
        ModelIter {
            model: self,
            row: 0,
        }
    }
}

pub struct ModelIter<'a, T> {
    model: &'a dyn Model<Data = T>,
    row: usize,
}

impl<T> Iterator for ModelIter<'_, T> {
    type Item = T;
    fn next(&mut self) -> Option<T> {
        let item = self.model.row_data(self.row)?;
        self.row += 1;
        Some(item)
    }
}

/// Slint's `VecModel`: a vector shared with the UI.
#[derive(Default)]
pub struct VecModel<T> {
    rows: RefCell<Vec<T>>,
}

impl<T> From<Vec<T>> for VecModel<T> {
    fn from(v: Vec<T>) -> Self {
        Self {
            rows: RefCell::new(v),
        }
    }
}

impl<T: Clone + 'static> VecModel<T> {
    pub fn push(&self, value: T) {
        self.rows.borrow_mut().push(value);
        request_repaint();
    }
    pub fn insert(&self, index: usize, value: T) {
        self.rows.borrow_mut().insert(index, value);
        request_repaint();
    }
    pub fn remove(&self, index: usize) -> T {
        let v = self.rows.borrow_mut().remove(index);
        request_repaint();
        v
    }
    pub fn set_vec(&self, v: impl Into<Vec<T>>) {
        *self.rows.borrow_mut() = v.into();
        request_repaint();
    }
    pub fn extend<I: IntoIterator<Item = T>>(&self, iter: I) {
        self.rows.borrow_mut().extend(iter);
        request_repaint();
    }
    pub fn clear(&self) {
        self.rows.borrow_mut().clear();
        request_repaint();
    }
    /// Runs `f` on the rows in place.
    pub fn with_rows<R>(&self, f: impl FnOnce(&[T]) -> R) -> R {
        f(&self.rows.borrow())
    }
}

impl<T: Clone + 'static> Model for VecModel<T> {
    type Data = T;
    fn row_count(&self) -> usize {
        self.rows.borrow().len()
    }
    fn row_data(&self, row: usize) -> Option<T> {
        self.rows.borrow().get(row).cloned()
    }
    fn set_row_data(&self, row: usize, data: T) {
        if let Some(slot) = self.rows.borrow_mut().get_mut(row) {
            *slot = data;
            request_repaint();
        }
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// Slint's `ModelRc`: a shared handle on a `VecModel`.
pub struct ModelRc<T>(Rc<VecModel<T>>);

impl<T> Clone for ModelRc<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<T> Default for ModelRc<T> {
    fn default() -> Self {
        Self(Rc::new(VecModel {
            rows: RefCell::new(Vec::new()),
        }))
    }
}

impl<T> PartialEq for ModelRc<T> {
    fn eq(&self, other: &Self) -> bool {
        Rc::ptr_eq(&self.0, &other.0)
    }
}

impl<T: std::fmt::Debug> std::fmt::Debug for ModelRc<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.0.rows.borrow().iter()).finish()
    }
}

impl<T> ModelRc<T> {
    pub fn new(model: VecModel<T>) -> Self {
        Self(Rc::new(model))
    }
    /// The rows, for drawing.
    pub fn rows(&self) -> std::cell::Ref<'_, Vec<T>> {
        self.0.rows.borrow()
    }
    pub fn rows_mut(&self) -> std::cell::RefMut<'_, Vec<T>> {
        self.0.rows.borrow_mut()
    }
    pub fn len(&self) -> usize {
        self.0.rows.borrow().len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.rows.borrow().is_empty()
    }
}

impl<T> From<Vec<T>> for ModelRc<T> {
    fn from(v: Vec<T>) -> Self {
        Self::new(VecModel::from(v))
    }
}

impl<T> From<Rc<VecModel<T>>> for ModelRc<T> {
    fn from(m: Rc<VecModel<T>>) -> Self {
        Self(m)
    }
}

impl<T: Clone> From<&[T]> for ModelRc<T> {
    fn from(v: &[T]) -> Self {
        Self::new(VecModel::from(v.to_vec()))
    }
}

impl<T: Clone + 'static> Model for ModelRc<T> {
    type Data = T;
    fn row_count(&self) -> usize {
        self.0.row_count()
    }
    fn row_data(&self, row: usize) -> Option<T> {
        self.0.row_data(row)
    }
    fn set_row_data(&self, row: usize, data: T) {
        self.0.set_row_data(row, data);
    }
    fn as_any(&self) -> &dyn Any {
        &*self.0
    }
}

impl<T: Clone + 'static> FromIterator<T> for ModelRc<T> {
    fn from_iter<I: IntoIterator<Item = T>>(iter: I) -> Self {
        Self::from(iter.into_iter().collect::<Vec<_>>())
    }
}

/// `StandardListViewItem`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct StandardListViewItem {
    pub text: SharedString,
}

impl From<&str> for StandardListViewItem {
    fn from(s: &str) -> Self {
        Self { text: s.into() }
    }
}

impl From<String> for StandardListViewItem {
    fn from(text: String) -> Self {
        Self { text }
    }
}

/// `TableColumn`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct TableColumn {
    pub title: SharedString,
    pub min_width: f32,
    pub horizontal_stretch: f32,
    pub width: f32,
    /// 0 none, 1 ascending, -1 descending.
    pub sort_order: i32,
}

// ---------------------------------------------------------------------------------------------------------------
// Timers

/// `TimerMode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimerMode {
    SingleShot,
    Repeated,
}

struct TimerInner {
    deadline: Cell<Option<Instant>>,
    interval: Cell<Duration>,
    mode: Cell<TimerMode>,
    callback: RefCell<Option<Box<dyn FnMut()>>>,
}

thread_local! {
    static TIMERS: RefCell<Vec<std::rc::Weak<TimerInner>>> = const { RefCell::new(Vec::new()) };
    // Single shots nobody holds.
    static DETACHED: RefCell<Vec<Rc<TimerInner>>> = const { RefCell::new(Vec::new()) };
}

/// Slint's `Timer`, run by the UI loop on the UI thread; dropping it stops it.
pub struct Timer(Rc<TimerInner>);

impl Default for Timer {
    fn default() -> Self {
        let inner = Rc::new(TimerInner {
            deadline: Cell::new(None),
            interval: Cell::new(Duration::ZERO),
            mode: Cell::new(TimerMode::SingleShot),
            callback: RefCell::new(None),
        });
        TIMERS.with(|t| t.borrow_mut().push(Rc::downgrade(&inner)));
        Self(inner)
    }
}

impl Timer {
    pub fn start(&self, mode: TimerMode, interval: Duration, callback: impl FnMut() + 'static) {
        self.0.mode.set(mode);
        self.0.interval.set(interval);
        *self.0.callback.borrow_mut() = Some(Box::new(callback));
        self.0.deadline.set(Some(Instant::now() + interval));
        request_repaint();
    }
    pub fn stop(&self) {
        self.0.deadline.set(None);
    }
    pub fn restart(&self) {
        self.0
            .deadline
            .set(Some(Instant::now() + self.0.interval.get()));
        request_repaint();
    }
    pub fn running(&self) -> bool {
        self.0.deadline.get().is_some()
    }
    pub fn interval(&self) -> Duration {
        self.0.interval.get()
    }
    pub fn set_interval(&self, interval: Duration) {
        self.0.interval.set(interval);
        if self.running() {
            self.restart();
        }
    }
    pub fn single_shot(duration: Duration, callback: impl FnOnce() + 'static) {
        let timer = Timer::default();
        let mut cb = Some(callback);
        timer.start(TimerMode::SingleShot, duration, move || {
            if let Some(cb) = cb.take() {
                cb();
            }
        });
        DETACHED.with(|d| d.borrow_mut().push(timer.0.clone()));
    }
}

impl Drop for Timer {
    fn drop(&mut self) {
        // A detached single shot keeps its own reference; anything else stops with its last handle.
        if Rc::strong_count(&self.0) == 1 {
            self.0.deadline.set(None);
        }
    }
}

/// Runs the timers that are due; the next deadline, if any.
pub fn poll_timers() -> Option<Instant> {
    let now = Instant::now();
    let due: Vec<Rc<TimerInner>> = TIMERS.with(|t| {
        let mut t = t.borrow_mut();
        t.retain(|w| w.strong_count() > 0);
        t.iter()
            .filter_map(|w| w.upgrade())
            .filter(|i| i.deadline.get().is_some_and(|d| d <= now))
            .collect()
    });
    for timer in due {
        match timer.mode.get() {
            TimerMode::SingleShot => timer.deadline.set(None),
            TimerMode::Repeated => timer.deadline.set(Some(
                now + timer.interval.get().max(Duration::from_millis(1)),
            )),
        }
        // Taken out while it runs, so the callback may restart or replace its own timer.
        let cb = timer.callback.borrow_mut().take();
        if let Some(mut cb) = cb {
            cb();
            let mut slot = timer.callback.borrow_mut();
            if slot.is_none() {
                *slot = Some(cb);
            }
        }
    }
    DETACHED.with(|d| d.borrow_mut().retain(|t| t.deadline.get().is_some()));
    TIMERS.with(|t| {
        t.borrow()
            .iter()
            .filter_map(|w| w.upgrade())
            .filter_map(|i| i.deadline.get())
            .min()
    })
}

// ---------------------------------------------------------------------------------------------------------------
// The UI thread

type Job = Box<dyn FnOnce() + Send>;

fn queue() -> &'static Mutex<Vec<Job>> {
    static QUEUE: OnceLock<Mutex<Vec<Job>>> = OnceLock::new();
    QUEUE.get_or_init(Default::default)
}

static EGUI: OnceLock<egui::Context> = OnceLock::new();
static QUIT: AtomicBool = AtomicBool::new(false);

/// The UI loop's context, once it runs.
pub fn set_context(ctx: egui::Context) {
    let _ = EGUI.set(ctx);
}

pub fn context() -> Option<&'static egui::Context> {
    EGUI.get()
}

/// Asks for a new frame (state changed).
pub fn request_repaint() {
    if let Some(ctx) = EGUI.get() {
        ctx.request_repaint();
    }
}

#[derive(Debug)]
pub struct EventLoopError;

impl std::fmt::Display for EventLoopError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the event loop is not running")
    }
}

impl std::error::Error for EventLoopError {}

/// Slint's `PlatformError`.
#[derive(Debug)]
pub struct PlatformError(pub String);

impl std::fmt::Display for PlatformError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PlatformError {}

/// Runs `f` on the UI thread at the next frame.
pub fn invoke_from_event_loop(f: impl FnOnce() + Send + 'static) -> Result<(), EventLoopError> {
    queue()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(Box::new(f));
    request_repaint();
    Ok(())
}

/// The jobs queued for the UI thread, run by the loop.
pub fn run_queued() {
    loop {
        let jobs = std::mem::take(&mut *queue().lock().unwrap_or_else(|e| e.into_inner()));
        if jobs.is_empty() {
            break;
        }
        for job in jobs {
            job();
        }
    }
}

/// Ends the UI loop.
pub fn quit_event_loop() -> Result<(), EventLoopError> {
    QUIT.store(true, Ordering::SeqCst);
    request_repaint();
    Ok(())
}

pub fn quit_requested() -> bool {
    QUIT.load(Ordering::SeqCst)
}

// ---------------------------------------------------------------------------------------------------------------
// The window handle

/// The window's geometry and visibility, applied to the egui viewport by the loop.
#[derive(Default)]
pub struct Window {
    pub(crate) visible: Cell<bool>,
    pub(crate) visibility_changed: Cell<bool>,
    pub(crate) size: Cell<Option<LogicalSize>>,
    pub(crate) position: Cell<Option<LogicalPosition>>,
    pub(crate) minimized: Cell<Option<bool>>,
    pub(crate) maximized: Cell<Option<bool>>,
    pub(crate) focus: Cell<bool>,
    pub(crate) current_size: Cell<LogicalSize>,
    pub(crate) current_position: Cell<LogicalPosition>,
    pub(crate) is_maximized: Cell<bool>,
    pub(crate) is_minimized: Cell<bool>,
    pub(crate) is_fullscreen: Cell<bool>,
    pub(crate) outer_size: Cell<LogicalSize>,
    pub(crate) close_requested: RefCell<Option<CloseHandler>>,
    pub(crate) events: RefCell<Option<EventHandler>>,
    /// Keys the debug actions press, read by the views as typed.
    pub(crate) injected_keys: RefCell<Vec<String>>,
}

type CloseHandler = Box<dyn Fn() -> CloseRequestResponse>;
type EventHandler = Rc<dyn Fn(&Window, &WindowEvent)>;

/// What the window reports to `on_window_event` (winit's events as the controller used them).
#[derive(Clone, Debug, PartialEq)]
pub enum WindowEvent {
    DroppedFile(std::path::PathBuf),
    /// A mouse button was let go: true for the right one.
    MouseReleased {
        right: bool,
    },
    /// The window moved or changed size.
    Moved,
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct LogicalSize {
    pub width: f32,
    pub height: f32,
}

impl LogicalSize {
    pub fn new(width: f32, height: f32) -> Self {
        Self { width, height }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct LogicalPosition {
    pub x: f32,
    pub y: f32,
}

impl LogicalPosition {
    pub fn new(x: f32, y: f32) -> Self {
        Self { x, y }
    }
}

/// `CloseRequestResponse`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CloseRequestResponse {
    #[default]
    HideWindow,
    KeepWindowShown,
}

impl Window {
    pub fn is_visible(&self) -> bool {
        self.visible.get()
    }
    pub fn set_size(&self, size: LogicalSize) {
        self.size.set(Some(size));
        request_repaint();
    }
    pub fn set_position(&self, position: LogicalPosition) {
        self.position.set(Some(position));
        request_repaint();
    }
    pub fn set_minimized(&self, minimized: bool) {
        self.minimized.set(Some(minimized));
        request_repaint();
    }
    pub fn set_maximized(&self, maximized: bool) {
        self.maximized.set(Some(maximized));
        request_repaint();
    }
    pub fn is_maximized(&self) -> bool {
        self.is_maximized.get()
    }
    pub fn is_minimized(&self) -> bool {
        self.is_minimized.get()
    }
    /// The inner size as last laid out.
    pub fn size(&self) -> LogicalSize {
        self.current_size.get()
    }
    /// The outer position as last reported.
    pub fn position(&self) -> LogicalPosition {
        self.current_position.get()
    }
    pub fn focus(&self) {
        self.focus.set(true);
        request_repaint();
    }
    pub fn is_fullscreen(&self) -> bool {
        self.is_fullscreen.get()
    }
    /// The outer size (with the frame) as last reported.
    pub fn outer_size(&self) -> LogicalSize {
        self.outer_size.get()
    }
    pub fn on_window_event(&self, f: impl Fn(&Window, &WindowEvent) + 'static) {
        *self.events.borrow_mut() = Some(Rc::new(f));
    }
    pub(crate) fn emit(&self, event: &WindowEvent) {
        let f = self.events.borrow().clone();
        if let Some(f) = f {
            f(self, event);
        }
    }
    /// A key pressed and let go in the window, as if typed (Slint's key text).
    pub fn inject_key(&self, text: SharedString) {
        self.injected_keys.borrow_mut().push(text);
        request_repaint();
    }
    pub fn on_close_requested(&self, f: impl Fn() -> CloseRequestResponse + 'static) {
        *self.close_requested.borrow_mut() = Some(Box::new(f));
    }
    pub(crate) fn set_shown(&self, shown: bool) {
        if self.visible.get() != shown {
            self.visible.set(shown);
            self.visibility_changed.set(true);
            request_repaint();
        }
    }
}

/// What `MainWindow` dereferences to: its state, globals and window.
#[derive(Default)]
pub struct MainWindowInner {
    pub state: MainWindowState,
    pub globals: Globals,
    pub window: Window,
    pub style: super::extra::Style,
}

impl MainWindowInner {
    pub(crate) fn changed(&self) {
        request_repaint();
    }
    pub fn global<T: GlobalAccess>(&self) -> &T {
        T::get(&self.globals)
    }
    pub fn window(&self) -> &Window {
        &self.window
    }
}

/// `global::<T>()`.
pub trait GlobalAccess {
    fn get(globals: &Globals) -> &Self;
}

/// The main window: a cheap handle, as Slint's component handles are.
#[derive(Clone)]
pub struct MainWindow(Rc<MainWindowInner>);

impl std::ops::Deref for MainWindow {
    type Target = MainWindowInner;
    fn deref(&self) -> &MainWindowInner {
        &self.0
    }
}

thread_local! {
    static CURRENT: RefCell<Option<std::rc::Weak<MainWindowInner>>> = const { RefCell::new(None) };
}

impl MainWindow {
    pub fn new() -> Result<Self, PlatformError> {
        let w = Self(Rc::new(MainWindowInner::default()));
        CURRENT.with(|c| *c.borrow_mut() = Some(Rc::downgrade(&w.0)));
        Ok(w)
    }
    /// The live window on this thread.
    pub fn current() -> Option<Self> {
        CURRENT.with(|c| c.borrow().as_ref().and_then(|w| w.upgrade()).map(Self))
    }
}

/// Slint's `ComponentHandle`.
pub trait ComponentHandle: Sized {
    fn as_weak(&self) -> Weak<Self>;
    fn clone_strong(&self) -> Self;
    fn show(&self) -> Result<(), PlatformError>;
    fn hide(&self) -> Result<(), PlatformError>;
    fn window(&self) -> &Window;
}

impl ComponentHandle for MainWindow {
    fn as_weak(&self) -> Weak<Self> {
        Weak(PhantomData)
    }
    fn clone_strong(&self) -> Self {
        self.clone()
    }
    fn show(&self) -> Result<(), PlatformError> {
        self.0.window.set_shown(true);
        Ok(())
    }
    fn hide(&self) -> Result<(), PlatformError> {
        self.0.window.set_shown(false);
        Ok(())
    }
    fn window(&self) -> &Window {
        &self.0.window
    }
}

/// Slint's `Weak<T>`: sendable to other threads; it upgrades only on the UI thread.
pub struct Weak<T>(PhantomData<fn() -> T>);

impl<T> Clone for Weak<T> {
    fn clone(&self) -> Self {
        Weak(PhantomData)
    }
}

impl<T> Default for Weak<T> {
    fn default() -> Self {
        Weak(PhantomData)
    }
}

impl Weak<MainWindow> {
    pub fn upgrade(&self) -> Option<MainWindow> {
        MainWindow::current()
    }
    pub fn upgrade_in_event_loop(
        &self,
        f: impl FnOnce(MainWindow) + Send + 'static,
    ) -> Result<(), EventLoopError> {
        invoke_from_event_loop(move || {
            if let Some(w) = MainWindow::current() {
                f(w);
            }
        })
    }
}
