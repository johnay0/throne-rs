//! The stderr log sink (`Logging::EnableStdSink`, `Logging::StdFormat`, `src/global/Logger.cpp`): headless runs
//! log to stderr, with systemd's `<N>` priority prefixes when `--log-format journal` (or `THRONE_LOG_FORMAT`)
//! asks for them, or under `auto` when stderr is the journal stream itself.

use tracing_subscriber::Layer;
use tracing_subscriber::fmt::FmtContext;
use tracing_subscriber::fmt::format::{FormatEvent, FormatFields, Writer};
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

/// `writeStd`: `<time> [LVL] [thread] file:line | message`, as the log file has it; journald takes the
/// `<N>` priority prefix per line and stamps its own time.
struct StdFormat {
    journal: bool,
}

impl<S, N> FormatEvent<S, N> for StdFormat
where
    S: tracing::Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        _ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &tracing::Event<'_>,
    ) -> std::fmt::Result {
        let meta = event.metadata();
        let level = crate::logfile::Level::of(meta.level());
        let mut message = crate::logfile::Message::default();
        event.record(&mut message);
        let body = crate::logfile::body(level, &message.0, meta.file().zip(meta.line()));
        if self.journal {
            let prefix = format!("<{}>", level.journal_priority());
            for line in body.split('\n') {
                writeln!(writer, "{prefix}{line}")?;
            }
            Ok(())
        } else {
            writeln!(writer, "{} {body}", crate::logfile::timestamp())
        }
    }
}

/// Installs the stderr sink: `default_filter` unless `RUST_LOG` says otherwise (client modes pass "warn":
/// their answer goes to stdout and stderr carries only problems); and the log file's, which takes lines by
/// `log_file_level` (`crate::logfile`) and holds them until the file opens.
pub fn init(style: Format, default_filter: &str) {
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| default_filter.into());
    let stderr = tracing_subscriber::fmt::layer()
        .with_writer(std::io::stderr)
        // A hung-up terminal fails every write; its report would panic on the same stderr.
        .log_internal_errors(false)
        .with_ansi(false)
        .event_format(StdFormat {
            journal: journal(style),
        })
        .with_filter(filter);
    let file = crate::logfile::FileLayer.with_filter(crate::logfile::FileLayer);
    let _ = tracing_subscriber::registry()
        .with(stderr)
        .with(file)
        .try_init();
    crate::logfile::install_panic_hook();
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
        use crate::logfile::Level;
        assert_eq!(Level::of(&tracing::Level::WARN).journal_priority(), 4);
        assert_eq!(Level::of(&tracing::Level::TRACE).journal_priority(), 7);
    }

    fn render(journal: bool) -> String {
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
                .event_format(StdFormat { journal }),
        );
        tracing::subscriber::with_default(subscriber, || {
            tracing::warn!("one\ntwo");
            tracing::info!(port = 5, "three");
        });
        String::from_utf8(buf.0.lock().unwrap().clone()).unwrap()
    }

    #[test]
    fn journal_prefixes_every_line() {
        let text = render(true);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3, "{text}");
        assert!(
            lines[0].starts_with("<4>[WRN] [") && lines[0].ends_with(" | one"),
            "{text}"
        );
        assert_eq!(lines[1], "<4>two");
        assert!(
            lines[2].starts_with("<6>[INF] [") && lines[2].ends_with(" | three port=5"),
            "{text}"
        );
    }

    #[test]
    fn plain_lines_are_the_log_file_s() {
        let text = render(false);
        let first = text.lines().next().unwrap();
        // 2026-11-29 21:30:22.381 [WRN] [7983ef017f40] logging.rs:NN | one
        assert_eq!(&first[4..5], "-");
        assert_eq!(&first[23..30], " [WRN] ");
        assert!(
            first.contains(" logging.rs:") && first.ends_with(" | one"),
            "{first}"
        );
    }
}
