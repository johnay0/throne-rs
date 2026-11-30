//! The user log kept in memory for `GET /v1/logs` (`src/global/LogBuffer.cpp`): numbered lines, at most
//! 5000 of them and 4 MiB of text, each clipped to 8192 characters.

use std::collections::VecDeque;
use std::sync::{Mutex, OnceLock};

const MAX_LINES: usize = 5000;
/// UTF-16 bytes, as 1.4.5 counts them.
const MAX_BYTES: usize = 4 * 1024 * 1024;
const MAX_LINE_LENGTH: usize = 8192;

#[derive(Debug, Clone)]
pub struct Line {
    pub seq: u64,
    pub time: i64,
    pub text: String,
}

#[derive(Debug, Default)]
pub struct Slice {
    pub lines: Vec<Line>,
    /// 0 before the first line; `oldest_seq` is 0 while nothing is held.
    pub newest_seq: u64,
    pub oldest_seq: u64,
    /// Held lines follow the last one in `lines`.
    pub more: bool,
}

#[derive(Default)]
struct Ring {
    lines: VecDeque<Line>,
    bytes: usize,
    last_seq: u64,
}

fn ring() -> &'static Mutex<Ring> {
    static RING: OnceLock<Mutex<Ring>> = OnceLock::new();
    RING.get_or_init(Mutex::default)
}

fn text_bytes(text: &str) -> usize {
    text.encode_utf16().count() * 2
}

fn clipped(line: &str) -> String {
    let units: Vec<u16> = line.encode_utf16().collect();
    if units.len() <= MAX_LINE_LENGTH {
        return line.to_owned();
    }
    let mut keep = MAX_LINE_LENGTH - 1;
    if (0xD800..0xDC00).contains(&units[keep - 1]) {
        keep -= 1;
    }
    String::from_utf16_lossy(&units[..keep]) + "\u{2026}"
}

/// `BufferUserLog`: each non-empty line of `chunk` becomes one numbered line.
/// Where new lines go besides the buffer: the window's log view.
type Sink = Box<dyn Fn(&[String]) + Send + Sync>;

fn sink() -> &'static Mutex<Option<Sink>> {
    static SINK: OnceLock<Mutex<Option<Sink>>> = OnceLock::new();
    SINK.get_or_init(Mutex::default)
}

/// `MW_show_log`'s window side: `f` gets every line pushed from now on.
pub fn set_sink(f: impl Fn(&[String]) + Send + Sync + 'static) {
    *sink().lock().expect("log sink") = Some(Box::new(f));
}

pub fn push(chunk: &str) {
    // `WriteUserLog`: the log file takes it too.
    crate::logfile::write_user(chunk);
    let texts: Vec<String> = chunk
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .filter(|l| !l.is_empty())
        .map(clipped)
        .collect();
    if texts.is_empty() {
        return;
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    if let Some(f) = sink().lock().expect("log sink").as_ref() {
        f(&texts);
    }
    let mut ring = ring().lock().expect("log ring");
    for text in texts {
        ring.bytes += text_bytes(&text);
        ring.last_seq += 1;
        let seq = ring.last_seq;
        ring.lines.push_back(Line {
            seq,
            time: now,
            text,
        });
        while ring.lines.len() > MAX_LINES || ring.bytes > MAX_BYTES {
            if let Some(old) = ring.lines.pop_front() {
                ring.bytes -= text_bytes(&old.text);
            }
        }
    }
}

/// `MW_show_log` from code the window and a headless process share: the buffer (and the window's log view),
/// and without a window the process log too, as `supervise::show_log` writes it.
pub fn show(line: &str) {
    let windowless = sink().lock().expect("log sink").is_none();
    push(line);
    if windowless {
        tracing::info!("{line}");
    }
}

fn slice(ring: &Ring, first: usize, limit: usize) -> Slice {
    let end = ring.lines.len().min(first + limit);
    Slice {
        lines: ring.lines.range(first.min(end)..end).cloned().collect(),
        newest_seq: ring.last_seq,
        oldest_seq: ring.lines.front().map_or(0, |l| l.seq),
        more: end < ring.lines.len(),
    }
}

/// `BufferedLinesAfter`: oldest first, at most `limit` lines with a seq above `after`.
pub fn after(after: u64, limit: usize) -> Slice {
    let ring = ring().lock().expect("log ring");
    if ring.lines.is_empty() || after >= ring.last_seq {
        return slice(&ring, ring.lines.len(), limit);
    }
    let oldest = ring.lines[0].seq;
    let first = if after < oldest {
        0
    } else {
        (after - oldest + 1) as usize
    };
    slice(&ring, first, limit)
}

/// `BufferedTail`: the last `limit` lines.
pub fn tail(limit: usize) -> Slice {
    let ring = ring().lock().expect("log ring");
    let count = ring.lines.len().min(limit);
    slice(&ring, ring.lines.len() - count, limit)
}

pub fn newest_seq() -> u64 {
    ring().lock().expect("log ring").last_seq
}

/// New with every process, so a client sees that Throne restarted.
pub fn instance_id() -> &'static str {
    static ID: OnceLock<String> = OnceLock::new();
    ID.get_or_init(|| format!("{:016x}", rand_u64()))
}

fn rand_u64() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u128(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos()),
    );
    h.write_u32(std::process::id());
    h.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbered_slices() {
        let start = newest_seq();
        push("one\r\ntwo\n\nthree");
        let s = after(start, 2);
        assert_eq!(
            s.lines.iter().map(|l| l.text.as_str()).collect::<Vec<_>>(),
            ["one", "two"]
        );
        assert!(s.more);
        assert_eq!(s.lines[0].seq, start + 1);
        let t = tail(1);
        assert_eq!(t.lines[0].text, "three");
        assert!(!t.more);
        assert_eq!(instance_id().len(), 16);
        assert_eq!(clipped(&"x".repeat(9000)).chars().count(), 8192);
    }
}
