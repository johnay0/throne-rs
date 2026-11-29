//! The log file (`Logging`, `src/global/Logger.cpp`): `<config>/logs/throne.log`, rotated at 4 MiB with three
//! older files kept (`throne.log.1` is the newest), lines at or above `log_file_level`, the user log as
//! `[ui]` lines, and `running.marker` while a session runs: a marker found at the next start means that
//! session never shut down cleanly, so its log is kept aside as `crashed-<stamp>.log` (five of them at most)
//! and the new log says so. `<config>/crashes/` is made here too, its `*.dmp` and `*.txt` pruned to five each.
//!
//! Lines logged before [`init`] wait in memory (2000 at most) and follow the session header.

use std::collections::VecDeque;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_ROTATED_FILES: usize = 3;
const MAX_CRASH_LOGS: usize = 5;
const MAX_CRASH_DUMPS: usize = 5;
/// `MAX_RECENT_LINES`: the last lines, for a crash report.
pub const MAX_RECENT_LINES: usize = 400;
const MAX_PREINIT_LINES: usize = 2000;
const FLUSH_INTERVAL: Duration = Duration::from_millis(250);

/// `Logging::Level`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Trace = 0,
    Debug = 1,
    Info = 2,
    Warn = 3,
    Error = 4,
    Fatal = 5,
    Off = 6,
}

impl Level {
    fn tag(self) -> &'static str {
        match self {
            Level::Trace => "TRC",
            Level::Debug => "DBG",
            Level::Info => "INF",
            Level::Warn => "WRN",
            Level::Error => "ERR",
            Level::Fatal => "FTL",
            Level::Off => "OFF",
        }
    }

    fn from_u8(v: u8) -> Self {
        match v {
            0 => Level::Trace,
            1 => Level::Debug,
            2 => Level::Info,
            3 => Level::Warn,
            4 => Level::Error,
            5 => Level::Fatal,
            _ => Level::Off,
        }
    }

    pub fn of(level: &tracing::Level) -> Self {
        match *level {
            tracing::Level::TRACE => Level::Trace,
            tracing::Level::DEBUG => Level::Debug,
            tracing::Level::INFO => Level::Info,
            tracing::Level::WARN => Level::Warn,
            tracing::Level::ERROR => Level::Error,
        }
    }

    /// `journalPriority`.
    pub fn journal_priority(self) -> u8 {
        match self {
            Level::Fatal | Level::Error => 3,
            Level::Warn => 4,
            Level::Info => 6,
            _ => 7,
        }
    }
}

/// `LevelFromString`: anything unknown is `debug`.
pub fn level_from_str(name: &str) -> Level {
    match name.trim().to_lowercase().as_str() {
        "trace" => Level::Trace,
        "debug" => Level::Debug,
        "info" => Level::Info,
        "warn" | "warning" => Level::Warn,
        "error" => Level::Error,
        "fatal" | "panic" => Level::Fatal,
        "off" | "none" => Level::Off,
        _ => Level::Debug,
    }
}

static LEVEL: AtomicU8 = AtomicU8::new(Level::Debug as u8);

/// `SetLevel`: the file takes lines at or above this (`log_file_level`, debug by default).
pub fn set_level(level: Level) {
    LEVEL.store(level as u8, Ordering::Relaxed);
}

/// `IsEnabled`.
pub fn takes(level: Level) -> bool {
    level != Level::Off && level >= Level::from_u8(LEVEL.load(Ordering::Relaxed))
}

/// `formatTimestamp`: local time.
pub fn timestamp() -> String {
    chrono::Local::now()
        .format("%Y-%m-%d %H:%M:%S%.3f")
        .to_string()
}

/// `QThread::currentThreadId()` in hex: the pthread handle where there is one.
fn thread_id() -> String {
    #[cfg(unix)]
    {
        #[allow(unsafe_code)]
        // SAFETY: pthread_self takes no arguments and cannot fail.
        let id = unsafe { libc::pthread_self() } as usize;
        format!("{id:x}")
    }
    #[cfg(not(unix))]
    {
        let id = format!("{:?}", std::thread::current().id());
        let n: u64 = id
            .chars()
            .filter(char::is_ascii_digit)
            .collect::<String>()
            .parse()
            .unwrap_or(0);
        format!("{n:x}")
    }
}

/// `shortFile`.
fn short_file(file: &str) -> &str {
    file.rsplit(['/', '\\']).next().unwrap_or(file)
}

/// `formatBody`: `[LVL] [thread] file:line | message`.
pub fn body(level: Level, message: &str, location: Option<(&str, u32)>) -> String {
    let mut out = format!("[{}] [{}]", level.tag(), thread_id());
    if let Some((file, line)) = location
        && line > 0
    {
        out += &format!(" {}:{line}", short_file(file));
    }
    out + " | " + message
}

fn line(level: Level, message: &str, location: Option<(&str, u32)>) -> String {
    format!("{} {}", timestamp(), body(level, message, location))
}

struct Log {
    file: Option<BufWriter<File>>,
    bytes: u64,
    since_flush: Option<Instant>,
    initialized: bool,
    init_done: bool,
    pre_init: Vec<String>,
    pre_init_overflowed: bool,
    ring: VecDeque<String>,
    log_dir: PathBuf,
    crash_dir: PathBuf,
    log_path: PathBuf,
    marker_path: Option<PathBuf>,
    previous_session_log: Option<PathBuf>,
    previous_crashed: bool,
    /// Rotated files beyond this count belong to earlier sessions.
    session_rotations: usize,
}

impl Log {
    fn new() -> Self {
        Self {
            file: None,
            bytes: 0,
            since_flush: None,
            initialized: false,
            init_done: false,
            pre_init: Vec::new(),
            pre_init_overflowed: false,
            ring: VecDeque::new(),
            log_dir: PathBuf::new(),
            crash_dir: PathBuf::new(),
            log_path: PathBuf::new(),
            marker_path: None,
            previous_session_log: None,
            previous_crashed: false,
            session_rotations: 0,
        }
    }

    fn push_ring(&mut self, line: &str) {
        if self.ring.len() >= MAX_RECENT_LINES {
            self.ring.pop_front();
        }
        self.ring.push_back(line.to_owned());
    }

    fn raw(&mut self, line: &str) {
        if let Some(f) = self.file.as_mut() {
            let _ = f.write_all(line.as_bytes());
            let _ = f.write_all(b"\n");
            self.bytes += line.len() as u64 + 1;
        }
    }

    /// `writeLocked`.
    fn write(&mut self, formatted: &str, flush_now: bool) {
        self.push_ring(formatted);
        if self.file.is_none() {
            // After init a closed file means disk logging failed for good; the ring still has it.
            if self.init_done {
                return;
            }
            if self.pre_init.len() < MAX_PREINIT_LINES {
                self.pre_init.push(formatted.to_owned());
            } else {
                self.pre_init_overflowed = true;
            }
            return;
        }
        self.raw(formatted);
        if flush_now
            || self
                .since_flush
                .is_none_or(|t| t.elapsed() >= FLUSH_INTERVAL)
        {
            if let Some(f) = self.file.as_mut() {
                let _ = f.flush();
            }
            self.since_flush = Some(Instant::now());
        }
        if self.bytes >= MAX_FILE_BYTES {
            self.rotate();
        }
    }

    fn rotated(&self, n: usize) -> PathBuf {
        let mut name = self.log_path.as_os_str().to_owned();
        name.push(format!(".{n}"));
        PathBuf::from(name)
    }

    /// `rotateLocked`: throne.log -> throne.log.1 -> ..., the oldest dropped.
    fn rotate(&mut self) {
        if let Some(mut f) = self.file.take() {
            let _ = f.flush();
        }
        let _ = std::fs::remove_file(self.rotated(MAX_ROTATED_FILES));
        for i in (1..MAX_ROTATED_FILES).rev() {
            let from = self.rotated(i);
            if from.exists() {
                let _ = std::fs::rename(&from, self.rotated(i + 1));
            }
        }
        let _ = std::fs::rename(&self.log_path, self.rotated(1));
        self.session_rotations = (self.session_rotations + 1).min(MAX_ROTATED_FILES);
        if let Some(f) = open_truncated(&self.log_path) {
            self.file = Some(BufWriter::new(f));
            self.bytes = 0;
        }
    }

    /// `Init`.
    fn init(&mut self, base_dir: &Path, header: &str) {
        if self.initialized {
            return;
        }
        self.initialized = true;
        self.init_done = true;
        self.log_dir = base_dir.join("logs");
        self.crash_dir = base_dir.join("crashes");
        let _ = std::fs::create_dir_all(&self.log_dir);
        let _ = std::fs::create_dir_all(&self.crash_dir);
        self.log_path = self.log_dir.join("throne.log");
        let marker = self.log_dir.join("running.marker");

        // A dir link the data dir's owner planted would aim root's log files and crash-file pruning elsewhere.
        let prune_crash_dir = !foreign_link(&self.crash_dir);
        if foreign_link(&self.log_dir) {
            eprintln!(
                "{} {}",
                timestamp(),
                body(
                    Level::Warn,
                    &format!(
                        "{} is a symbolic link of another user; no log files are written",
                        self.log_dir.display()
                    ),
                    None
                )
            );
            self.pre_init.clear();
            return;
        }
        self.marker_path = Some(marker.clone());

        // Set the crashed session's log aside before this one truncates it or rotation pushes it out.
        self.previous_crashed = marker.exists();
        if self.previous_crashed && self.log_path.exists() {
            let stamp = std::fs::metadata(&self.log_path)
                .and_then(|m| m.modified())
                .map(chrono::DateTime::<chrono::Local>::from)
                .unwrap_or_else(|_| chrono::Local::now())
                .format("%Y%m%d-%H%M%S");
            let preserved = self.log_dir.join(format!("crashed-{stamp}.log"));
            let _ = std::fs::remove_file(&preserved);
            if std::fs::rename(&self.log_path, &preserved).is_ok() {
                self.previous_session_log = Some(preserved);
            }
            prune_oldest(
                &self.log_dir,
                |n| n.starts_with("crashed-") && n.ends_with(".log"),
                MAX_CRASH_LOGS,
            );
        }

        let Some(file) = open_truncated(&self.log_path) else {
            self.pre_init.clear();
            return;
        };
        self.file = Some(BufWriter::new(file));
        self.bytes = 0;
        self.since_flush = Some(Instant::now());

        if let Some(mut f) = open_truncated(&marker) {
            let _ = writeln!(
                f,
                "pid={} version={} started={}",
                std::process::id(),
                env!("CARGO_PKG_VERSION"),
                chrono::Local::now().format("%Y-%m-%dT%H:%M:%S")
            );
        }

        for l in header.split('\n') {
            self.raw(l);
        }
        if self.previous_crashed {
            let text = match &self.previous_session_log {
                Some(p) => format!(
                    "previous session did not shut down cleanly; its log was kept at {}",
                    p.display()
                ),
                None => "previous session did not shut down cleanly".to_owned(),
            };
            self.write(&line(Level::Warn, &text, None), true);
        }
        if self.pre_init_overflowed {
            self.write(
                &line(
                    Level::Warn,
                    "pre-init log buffer overflowed, some early lines were dropped",
                    None,
                ),
                false,
            );
        }
        for l in std::mem::take(&mut self.pre_init) {
            self.raw(&l);
        }
        if let Some(f) = self.file.as_mut() {
            let _ = f.flush();
        }

        if prune_crash_dir {
            prune_oldest(&self.crash_dir, |n| n.ends_with(".dmp"), MAX_CRASH_DUMPS);
            prune_oldest(&self.crash_dir, |n| n.ends_with(".txt"), MAX_CRASH_DUMPS);
        }
    }

    /// `Shutdown`.
    fn shutdown(&mut self) {
        if !self.initialized {
            return;
        }
        if self.file.is_some() {
            self.write(
                &line(Level::Info, "===== Throne session end (clean) =====", None),
                true,
            );
            self.file = None;
        }
        if let Some(m) = &self.marker_path {
            let _ = std::fs::remove_file(m);
        }
        self.initialized = false;
    }

    /// `LogFiles`.
    fn files(&mut self) -> Vec<PathBuf> {
        let Some(f) = self.file.as_mut() else {
            return Vec::new();
        };
        let _ = f.flush();
        let mut files: Vec<PathBuf> = (1..=self.session_rotations)
            .rev()
            .map(|i| self.rotated(i))
            .filter(|p| p.exists())
            .collect();
        files.push(self.log_path.clone());
        files
    }
}

/// `openTruncated`. Unix: never through a link or onto a hard-linked file, which the data dir's owner could
/// aim at root's files.
fn open_truncated(path: &Path) -> Option<File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .mode(0o666)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path)
            .ok()?;
        let meta = file.metadata().ok()?;
        if !meta.is_file() || meta.nlink() != 1 || file.set_len(0).is_err() {
            return None;
        }
        Some(file)
    }
    #[cfg(not(unix))]
    {
        File::create(path).ok()
    }
}

/// `foreignLink`: a symbolic link owned by neither us nor root.
fn foreign_link(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::symlink_metadata(path).is_ok_and(|m| {
            m.file_type().is_symlink()
                && m.uid() != rustix::process::geteuid().as_raw()
                && m.uid() != 0
        })
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

/// `pruneOldest`: keeps the `keep` newest files whose names match.
fn prune_oldest(dir: &Path, matches: impl Fn(&str) -> bool, keep: usize) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut files: Vec<(std::time::SystemTime, PathBuf)> = entries
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .filter(|e| matches(&e.file_name().to_string_lossy()))
        .filter_map(|e| Some((e.metadata().ok()?.modified().ok()?, e.path())))
        .collect();
    files.sort_by_key(|f| std::cmp::Reverse(f.0));
    for (_, path) in files.into_iter().skip(keep) {
        let _ = std::fs::remove_file(path);
    }
}

static LOG: std::sync::LazyLock<Mutex<Log>> = std::sync::LazyLock::new(|| Mutex::new(Log::new()));

fn log() -> MutexGuard<'static, Log> {
    LOG.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// `Write`: one line at `level`, with the source location when there is one.
pub fn write(level: Level, message: &str, location: Option<(&str, u32)>) {
    if !takes(level) {
        return;
    }
    let formatted = line(level, message, location);
    log().write(&formatted, level >= Level::Warn);
}

/// `WriteUserLog`: every non-empty line of the user log (`MW_show_log`) as an Info `[ui]` line.
pub fn write_user(message: &str) {
    if !takes(Level::Info) {
        return;
    }
    for l in message.split('\n') {
        let trimmed = l.trim();
        if trimmed.is_empty() {
            continue;
        }
        let formatted = line(Level::Info, &format!("[ui] {trimmed}"), None);
        log().write(&formatted, false);
    }
}

/// `sessionHeader`.
fn session_header(log_dir: &Path) -> String {
    let args: Vec<String> = std::env::args().collect();
    let kernel = crate::preflight::kernel_version();
    let os = if kernel.is_empty() {
        crate::preflight::pretty_product_name()
    } else {
        format!(
            "{} (kernel {kernel})",
            crate::preflight::pretty_product_name()
        )
    };
    [
        "===== Throne session start =====".to_owned(),
        format!("  version   : throne-rs {}", env!("CARGO_PKG_VERSION")),
        format!("  os        : {os}"),
        format!("  arch      : {}", std::env::consts::ARCH),
        format!("  pid       : {}", std::process::id()),
        format!(
            "  args      : {}",
            if args.is_empty() {
                "(none)".to_owned()
            } else {
                args.join(" ")
            }
        ),
        format!("  log dir   : {}", log_dir.display()),
        "================================".to_owned(),
    ]
    .join("\n")
}

/// `Init`: opens `<config_dir>/logs/throne.log`. Only once the data dir lock is held: opening the log
/// truncates it and writes the marker, which would fake a crash of the instance that holds it.
pub fn init(config_dir: &Path) {
    let header = session_header(&config_dir.join("logs"));
    log().init(config_dir, &header);
}

/// `Shutdown`: the clean end line, and the marker removed; any exit that misses this counts as a crash.
pub fn shutdown() {
    log().shutdown();
}

pub fn previous_session_crashed() -> bool {
    log().previous_crashed
}

pub fn log_dir() -> PathBuf {
    log().log_dir.clone()
}

pub fn crash_dir() -> PathBuf {
    log().crash_dir.clone()
}

/// `LogFiles`: this session's log files, oldest first, the current one flushed; empty when there is none.
pub fn log_files() -> Vec<PathBuf> {
    log().files()
}

/// `RecentLines`: oldest first; `try` so a crash handler never waits on a lock its thread may hold.
pub fn recent_lines() -> Vec<String> {
    LOG.try_lock()
        .map(|l| l.ring.iter().cloned().collect())
        .unwrap_or_default()
}

/// `qtMessageHandler`'s fatal case for Rust: a panic is logged as a Fatal line and the file flushed, before
/// the default hook prints it.
pub fn install_panic_hook() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let what = info
            .payload()
            .downcast_ref::<&str>()
            .map(|s| (*s).to_owned())
            .or_else(|| info.payload().downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "Box<dyn Any>".to_owned());
        let thread = std::thread::current();
        let text = format!("panic in thread '{}': {what}", thread.name().unwrap_or("?"));
        let location = info.location().map(|l| (l.file(), l.line()));
        if let Ok(mut l) = LOG.try_lock() {
            l.write(&line(Level::Fatal, &text, location), true);
        }
        previous(info);
    }));
}

/// The tracing side: events of throne-rs's own crates at or above the file level, other crates' from Warn.
pub struct FileLayer;

fn ours(target: &str) -> bool {
    target
        .get(..6)
        .is_some_and(|p| p.eq_ignore_ascii_case("throne"))
}

fn wanted(meta: &tracing::Metadata<'_>) -> bool {
    let level = Level::of(meta.level());
    takes(level) && (level >= Level::Warn || ours(meta.target()))
}

impl<S: tracing::Subscriber> tracing_subscriber::layer::Filter<S> for FileLayer {
    fn enabled(
        &self,
        meta: &tracing::Metadata<'_>,
        _: &tracing_subscriber::layer::Context<'_, S>,
    ) -> bool {
        wanted(meta)
    }

    fn callsite_enabled(
        &self,
        meta: &'static tracing::Metadata<'static>,
    ) -> tracing::subscriber::Interest {
        if ours(meta.target()) || Level::of(meta.level()) >= Level::Warn {
            tracing::subscriber::Interest::sometimes()
        } else {
            tracing::subscriber::Interest::never()
        }
    }
}

/// An event's message, then its other fields as `name=value`.
#[derive(Default)]
pub struct Message(pub String);

impl tracing::field::Visit for Message {
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "message" {
            self.0.insert_str(0, value);
        } else {
            self.0 += &format!(" {}={value}", field.name());
        }
    }

    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.0.insert_str(0, &format!("{value:?}"));
        } else {
            self.0 += &format!(" {}={value:?}", field.name());
        }
    }
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for FileLayer {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        let meta = event.metadata();
        let mut message = Message::default();
        event.record(&mut message);
        let location = meta.file().zip(meta.line());
        write(Level::of(meta.level()), &message.0, location);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("throne-logfile-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn levels() {
        assert_eq!(level_from_str(" Warning "), Level::Warn);
        assert_eq!(level_from_str("panic"), Level::Fatal);
        assert_eq!(level_from_str("none"), Level::Off);
        assert_eq!(level_from_str("junk"), Level::Debug);
        assert_eq!(Level::Warn.journal_priority(), 4);
        assert!(ours("Throne::controller") && ours("throne_engine::x") && !ours("hyper"));
    }

    #[test]
    fn body_format() {
        let b = body(Level::Info, "hello", Some(("crates/x/src/main.rs", 12)));
        assert!(b.starts_with("[INF] ["), "{b}");
        assert!(b.ends_with("] main.rs:12 | hello"), "{b}");
        let b = body(Level::Warn, "x", None);
        assert!(b.starts_with("[WRN] [") && b.ends_with("] | x"), "{b}");
        assert_eq!(short_file("a\\b\\c.rs"), "c.rs");
    }

    #[test]
    fn session_crash_and_rotation() {
        let dir = temp("session");
        let mut log = Log::new();
        log.write("early line", false);
        log.init(&dir, "HEADER\n====");
        let logs = dir.join("logs");
        assert!(logs.join("running.marker").exists());
        assert!(dir.join("crashes").is_dir());
        log.write("one", true);
        assert_eq!(log.files(), [logs.join("throne.log")]);
        // No clean shutdown: the next session keeps this log aside.
        drop(log);
        let text = std::fs::read_to_string(logs.join("throne.log")).unwrap();
        assert_eq!(text, "HEADER\n====\nearly line\none\n");

        let mut log = Log::new();
        log.init(&dir, "H2");
        assert!(log.previous_crashed);
        let kept = log.previous_session_log.clone().unwrap();
        assert!(
            kept.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("crashed-")
        );
        assert_eq!(std::fs::read_to_string(&kept).unwrap(), text);
        let now = std::fs::read_to_string(logs.join("throne.log")).unwrap();
        assert!(now.starts_with("H2\n"));
        assert!(
            now.contains("[WRN]")
                && now.contains("previous session did not shut down cleanly; its log was kept at")
        );

        // Rotation at 4 MiB: the session's files, oldest first.
        let big = "x".repeat(1024 * 1024);
        for _ in 0..9 {
            log.write(&big, false);
        }
        let files = log.files();
        assert_eq!(
            files,
            [log.rotated(2), log.rotated(1), logs.join("throne.log")]
        );
        log.shutdown();
        assert!(!logs.join("running.marker").exists());
        let tail = std::fs::read_to_string(logs.join("throne.log")).unwrap();
        assert!(
            tail.trim_end()
                .ends_with("===== Throne session end (clean) =====")
        );
        // Clean: the next session reports nothing.
        let mut log = Log::new();
        log.init(&dir, "H3");
        assert!(!log.previous_crashed);
        log.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prunes_oldest() {
        let dir = temp("prune");
        for i in 0..8 {
            let p = dir.join(format!("crashed-{i}.log"));
            std::fs::write(&p, "x").unwrap();
            let t = std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000 + i);
            File::options()
                .write(true)
                .open(&p)
                .unwrap()
                .set_modified(t)
                .unwrap();
        }
        std::fs::write(dir.join("other.log"), "x").unwrap();
        prune_oldest(
            &dir,
            |n| n.starts_with("crashed-") && n.ends_with(".log"),
            5,
        );
        let mut left: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        left.sort();
        assert_eq!(
            left,
            [
                "crashed-3.log",
                "crashed-4.log",
                "crashed-5.log",
                "crashed-6.log",
                "crashed-7.log",
                "other.log"
            ]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn refuses_links() {
        let dir = temp("links");
        std::fs::write(dir.join("target"), "keep").unwrap();
        std::os::unix::fs::symlink(dir.join("target"), dir.join("link")).unwrap();
        assert!(open_truncated(&dir.join("link")).is_none());
        std::fs::hard_link(dir.join("target"), dir.join("hard")).unwrap();
        assert!(open_truncated(&dir.join("hard")).is_none());
        assert_eq!(std::fs::read_to_string(dir.join("target")).unwrap(), "keep");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
