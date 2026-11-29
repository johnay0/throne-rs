//! The stderr log sink (`Logging::EnableStdSink`, `Logging::StdFormat`, `src/global/Logger.cpp`): headless runs
//! log to stderr, with systemd's `<N>` priority prefixes when `--log-format journal` (or `THRONE_LOG_FORMAT`)
//! asks for them, or under `auto` when stderr is the journal stream itself.

use tracing_subscriber::fmt::format::{FormatEvent, FormatFields, Writer};
use tracing_subscriber::fmt::{FmtContext, format};
use tracing_subscriber::registry::LookupSpan;

/// `Logging::StdFormat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Format {
    /// journald `<N>` prefixes only when `JOURNAL_STREAM` matches stderr.
    #[default]
    Auto,
    Journal,
    Plain,
}

/// `headlessCliParseLogFormat`.
pub fn parse(text: &str) -> Option<Format> {
    match text.trim().to_lowercase().as_str() {
        "auto" => Some(Format::Auto),
        "journal" => Some(Format::Journal),
        "plain" => Some(Format::Plain),
        _ => None,
    }
}

/// `journalStream`: `JOURNAL_STREAM` is inherited past redirections, so it only counts when its "dev:ino" is
/// stderr's (systemd.exec(5)).
#[cfg(unix)]
fn journal_stream() -> bool {
    let Some(value) = std::env::var_os("JOURNAL_STREAM") else {
        return false;
    };
    let value = value.to_string_lossy();
    let Some((dev, ino)) = value.split_once(':') else {
        return false;
    };
    let (Ok(dev), Ok(ino)) = (dev.parse::<u64>(), ino.parse::<u64>()) else {
        return false;
    };
    let Ok(st) = rustix::fs::fstat(std::io::stderr()) else {
        return false;
    };
    #[allow(clippy::unnecessary_cast)]
    let same = st.st_dev as u64 == dev && st.st_ino as u64 == ino;
    same
}

#[cfg(not(unix))]
fn journal_stream() -> bool {
    false
}

/// Whether lines get the journal's priority prefixes.
pub fn journal(format: Format) -> bool {
    format == Format::Journal || (format == Format::Auto && journal_stream())
}

/// `journalPriority`.
fn priority(level: &tracing::Level) -> u8 {
    match *level {
        tracing::Level::ERROR => 3,
        tracing::Level::WARN => 4,
        tracing::Level::INFO => 6,
        _ => 7,
    }
}

/// journald takes the `<N>` priority prefix per line and stamps its own time.
struct Journal<F>(F);

impl<S, N, F> FormatEvent<S, N> for Journal<F>
where
    S: tracing::Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
    F: FormatEvent<S, N>,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &tracing::Event<'_>,
    ) -> std::fmt::Result {
        let mut body = String::new();
        self.0.format_event(ctx, Writer::new(&mut body), event)?;
        let prefix = priority(event.metadata().level());
        for line in body.trim_end_matches('\n').split('\n') {
            std::fmt::Write::write_fmt(&mut writer, format_args!("<{prefix}>{line}\n"))?;
        }
        Ok(())
    }
}

/// Installs the stderr sink: `default_filter` unless `RUST_LOG` says otherwise (client modes pass "warn":
/// their answer goes to stdout and stderr carries only problems).
pub fn init(style: Format, default_filter: &str) {
    let filter = || {
        tracing_subscriber::EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| default_filter.into())
    };
    if journal(style) {
        tracing_subscriber::fmt()
            .with_env_filter(filter())
            .with_writer(std::io::stderr)
            // A hung-up terminal fails every write; its report would panic on the same stderr.
            .log_internal_errors(false)
            .with_ansi(false)
            .event_format(Journal(format().without_time().with_ansi(false)))
            .init();
    } else {
        tracing_subscriber::fmt()
            .with_env_filter(filter())
            .with_writer(std::io::stderr)
            .log_internal_errors(false)
            .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
            .init();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats() {
        assert_eq!(parse(" Journal "), Some(Format::Journal));
        assert_eq!(parse("plain"), Some(Format::Plain));
        assert_eq!(parse("auto"), Some(Format::Auto));
        assert_eq!(parse("syslog"), None);
        assert!(journal(Format::Journal));
        assert!(!journal(Format::Plain));
        assert_eq!(priority(&tracing::Level::WARN), 4);
        assert_eq!(priority(&tracing::Level::TRACE), 7);
    }

    #[test]
    fn journal_prefixes_every_line() {
        use tracing_subscriber::layer::SubscriberExt;
        #[derive(Clone, Default)]
        struct Buf(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Buf {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let buf = Buf::default();
        let sink = buf.clone();
        let subscriber = tracing_subscriber::registry().with(
            tracing_subscriber::fmt::layer()
                .with_writer(move || sink.clone())
                .with_ansi(false)
                .event_format(Journal(format().without_time().with_ansi(false))),
        );
        tracing::subscriber::with_default(subscriber, || {
            tracing::warn!("one\ntwo");
            tracing::info!("three");
        });
        let text = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3, "{text}");
        assert!(lines[0].starts_with("<4>") && lines[0].ends_with("one"));
        assert_eq!(lines[1], "<4>two");
        assert!(lines[2].starts_with("<6>") && lines[2].ends_with("three"));
    }
}
