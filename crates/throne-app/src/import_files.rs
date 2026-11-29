//! `MainWindow::importFromFiles` without its dialogs: files read (50 MB at most), images decoded for QR codes,
//! text decoded by its byte-order mark or as UTF-8 when it does not look binary (`decodeImportedText`), and
//! each payload routed as 1.4.5 routes it: an http(s) URL to the URL question, a one-line `throne://` link to
//! the deep links, anything else into one batch named after its file.

use std::path::Path;

/// `kMaxImportFileSize`.
pub const MAX_FILE_SIZE: u64 = 50 * 1024 * 1024;

/// A document to import and the file it came from (`Subscription::ImportFile`); QR payloads go unnamed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportFile {
    pub text: String,
    pub name: String,
}

/// What the files hold, routed.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Read {
    /// http(s) URLs, each asked about on its own (`import_text`).
    pub urls: Vec<String>,
    /// One-line `throne://` links (`import_or_handle_deeplink`).
    pub deep_links: Vec<String>,
    /// The rest, imported together (`ImportFiles`).
    pub batch: Vec<ImportFile>,
    /// "name: why" for each file that gave nothing.
    pub problems: Vec<String>,
    /// "QR Code Result:\n…" lines for the log.
    pub logs: Vec<String>,
    /// Whether any payload was found at all.
    pub any: bool,
}

/// `QFileInfo::completeBaseName`: the name without its last suffix.
fn complete_base_name(path: &Path) -> String {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    match name.rfind('.') {
        Some(i) => name[..i].to_owned(),
        None => name,
    }
}

fn utf16(bytes: &[u8], big: bool) -> Option<String> {
    let units: Vec<u16> = bytes
        .chunks(2)
        .map(|c| match c {
            [a, b] if big => Some(u16::from_be_bytes([*a, *b])),
            [a, b] => Some(u16::from_le_bytes([*a, *b])),
            _ => None,
        })
        .collect::<Option<_>>()?;
    String::from_utf16(&units).ok()
}

fn utf32(bytes: &[u8], big: bool) -> Option<String> {
    bytes
        .chunks(4)
        .map(|c| {
            let v = <[u8; 4]>::try_from(c).ok()?;
            char::from_u32(if big {
                u32::from_be_bytes(v)
            } else {
                u32::from_le_bytes(v)
            })
        })
        .collect()
}

/// `decodeImportedText`: a byte-order mark picks the encoding (and is dropped); without one, text with a NUL
/// or more than one control character in twenty (of the first 8 KiB) is not text, the rest is UTF-8.
pub fn decode_text(bytes: &[u8]) -> Option<String> {
    let n = bytes.len();
    if n > 3 {
        if bytes.starts_with(&[0, 0, 0xFE, 0xFF]) {
            return utf32(&bytes[4..], true);
        }
        if bytes.starts_with(&[0xFF, 0xFE, 0, 0]) {
            return utf32(&bytes[4..], false);
        }
    }
    if n > 2 && bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return std::str::from_utf8(&bytes[3..]).ok().map(str::to_owned);
    }
    if n > 1 {
        if bytes.starts_with(&[0xFE, 0xFF]) {
            return utf16(&bytes[2..], true);
        }
        if bytes.starts_with(&[0xFF, 0xFE]) {
            return utf16(&bytes[2..], false);
        }
    }
    let sample = &bytes[..n.min(8192)];
    let mut control = 0;
    for &c in sample {
        if c == 0 {
            return None;
        }
        if c < 0x20 && !matches!(c, b'\t' | b'\n' | b'\r' | 0x0B | 0x0C | 0x1B) {
            control += 1;
        }
    }
    if control * 20 > sample.len() {
        return None;
    }
    Some(String::from_utf8_lossy(bytes).into_owned())
}

/// Reads `paths`; `qr` decodes an image's QR codes (`None` when the bytes are no image).
pub fn read(paths: &[std::path::PathBuf], qr: &dyn Fn(&[u8]) -> Option<Vec<String>>) -> Read {
    let tr = crate::i18n::tr;
    let mut out = Read::default();
    let mut payloads: Vec<ImportFile> = Vec::new();
    for path in paths {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.display().to_string());
        let size = match std::fs::metadata(path) {
            Ok(m) if m.is_file() => m.len(),
            _ => {
                out.problems
                    .push(tr("%1: cannot be opened").replace("%1", &name));
                continue;
            }
        };
        if size > MAX_FILE_SIZE {
            out.problems
                .push(tr("%1: larger than 50 MB, skipped").replace("%1", &name));
            continue;
        }
        let Ok(bytes) = std::fs::read(path) else {
            out.problems
                .push(tr("%1: cannot be opened").replace("%1", &name));
            continue;
        };
        if let Some(texts) = qr(&bytes) {
            if texts.is_empty() {
                out.problems
                    .push(tr("%1: no QR code found").replace("%1", &name));
            }
            // An image's file name is usually a camera or screenshot name, so QR payloads go unnamed.
            for text in texts {
                out.logs.push(format!("QR Code Result:\n{text}"));
                payloads.push(ImportFile {
                    text: text.trim().to_owned(),
                    name: String::new(),
                });
            }
            continue;
        }
        match decode_text(&bytes) {
            Some(text) if !text.trim().is_empty() => payloads.push(ImportFile {
                text: text.trim().to_owned(),
                name: complete_base_name(path),
            }),
            _ => out
                .problems
                .push(tr("%1: not a readable config file").replace("%1", &name)),
        }
    }
    out.any = !payloads.is_empty();
    for p in payloads {
        if p.text.starts_with("http://") || p.text.starts_with("https://") {
            out.urls.push(p.text);
        } else if p.text.starts_with("throne://") && !p.text.contains('\n') {
            out.deep_links.push(p.text);
        } else {
            out.batch.push(ImportFile {
                text: p.text,
                name: p.name.trim().to_owned(),
            });
        }
    }
    out
}

/// `handle_deeplink_impl`'s command: `throne://<cmd>/…`, lowercased as `QUrl` lowercases the host.
pub fn deep_link_command(url: &str) -> String {
    let rest = url.trim().get("throne://".len()..).unwrap_or_default();
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    rest[..end].to_ascii_lowercase()
}

/// `throne://addsub/<base64>`: the subscription URL (as `QUrl::toString(RemoveFragment)` leaves it) and the
/// name its fragment gives. `None` when 1.4.5 ignores the link (no path, nothing decodable, not a URL); an
/// empty URL when the data held only a fragment ("The link did not contain a subscription URL.").
pub fn addsub(url: &str) -> Option<(String, String)> {
    use base64::Engine as _;
    let rest = url.trim().get("throne://".len()..)?;
    let path = rest.find('/').map(|i| &rest[i + 1..])?;
    // `QUrl::path()` stops at the link's own query or fragment.
    let b64 = path.split(['?', '#']).next().unwrap_or_default();
    let engines = [
        &base64::engine::general_purpose::STANDARD,
        &base64::engine::general_purpose::STANDARD_NO_PAD,
    ];
    let data = engines
        .iter()
        .find_map(|e| e.decode(b64.trim()).ok())
        .and_then(|b| String::from_utf8(b).ok())?;
    let data = data.trim();
    if data.is_empty() {
        return None;
    }
    let (base, fragment) = data.split_once('#').unwrap_or((data, ""));
    if !base.is_empty() && url::Url::parse(base).is_err() {
        return None;
    }
    Some((base.to_owned(), percent_decode(fragment)))
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && let Some(v) = s
                .get(i + 1..i + 3)
                .and_then(|h| u8::from_str_radix(h, 16).ok())
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `FIRST_OR_SECOND(name, QUrl(url).host())`.
pub fn subscription_name(name: &str, url: &str) -> String {
    if !name.is_empty() {
        return name.to_owned();
    }
    url::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decoding() {
        assert_eq!(decode_text(b"\xEF\xBB\xBFvless://x").unwrap(), "vless://x");
        let utf16le: Vec<u8> = [0xFF, 0xFE]
            .into_iter()
            .chain("ss://é".encode_utf16().flat_map(u16::to_le_bytes))
            .collect();
        assert_eq!(decode_text(&utf16le).unwrap(), "ss://é");
        let utf16be: Vec<u8> = [0xFE, 0xFF]
            .into_iter()
            .chain("a\nb".encode_utf16().flat_map(u16::to_be_bytes))
            .collect();
        assert_eq!(decode_text(&utf16be).unwrap(), "a\nb");
        // A broken UTF-8 file with its BOM is refused; without one it is read lossily.
        assert_eq!(decode_text(b"\xEF\xBB\xBF\xFFx"), None);
        assert_eq!(decode_text(b"ok \xFF").unwrap(), "ok \u{FFFD}");
        assert_eq!(decode_text(b"PK\x03\x04\x00\x00"), None);
        assert_eq!(decode_text(b"\x01\x02\x03abc"), None);
        assert_eq!(
            decode_text(b"\x1B[0mhi\tthere\r\n").unwrap(),
            "\x1B[0mhi\tthere\r\n"
        );
    }

    #[test]
    fn reading_files() {
        let dir = std::env::temp_dir().join(format!("throne-import-files-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let write = |name: &str, bytes: &[u8]| {
            let p = dir.join(name);
            std::fs::write(&p, bytes).unwrap();
            p
        };
        let paths = vec![
            write("home.conf.txt", b"socks5://127.0.0.1:1080\n"),
            write("sub.txt", b"  https://example.com/sub  "),
            write("link.txt", b"throne://addsub/aHR0cHM6Ly9leGFtcGxlLmNvbQ"),
            write("blank.txt", b" \n "),
            write("binary.bin", b"\x00\x01\x02"),
            write("shot.png", b"PNGDATA"),
            write("empty.png", b"PNGNONE"),
            dir.join("missing.txt"),
        ];
        let qr = |b: &[u8]| match b {
            b"PNGDATA" => Some(vec![" vmess://abc ".to_owned()]),
            b"PNGNONE" => Some(Vec::new()),
            _ => None,
        };
        let r = read(&paths, &qr);
        assert!(r.any);
        assert_eq!(r.urls, ["https://example.com/sub"]);
        assert_eq!(r.deep_links, ["throne://addsub/aHR0cHM6Ly9leGFtcGxlLmNvbQ"]);
        assert_eq!(
            r.batch,
            [
                ImportFile {
                    text: "socks5://127.0.0.1:1080".into(),
                    name: "home.conf".into()
                },
                ImportFile {
                    text: "vmess://abc".into(),
                    name: String::new()
                },
            ]
        );
        assert_eq!(
            r.problems,
            [
                "blank.txt: not a readable config file",
                "binary.bin: not a readable config file",
                "empty.png: no QR code found",
                "missing.txt: cannot be opened",
            ]
        );
        assert_eq!(r.logs, ["QR Code Result:\n vmess://abc "]);
        let none = read(&[dir.join("missing.txt")], &qr);
        assert!(!none.any && none.problems.len() == 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn deep_links() {
        assert_eq!(deep_link_command("throne://AddSub/abc"), "addsub");
        assert_eq!(deep_link_command("throne://route#x"), "route");
        assert_eq!(deep_link_command("throne://foo"), "foo");
        // https://example.com/sub?token=1#My%20Sub
        let link = "throne://addsub/aHR0cHM6Ly9leGFtcGxlLmNvbS9zdWI/dG9rZW49MSNNeSUyMFN1Yg==";
        assert_eq!(
            addsub(link),
            Some(("https://example.com/sub?token=1".into(), "My Sub".into()))
        );
        assert_eq!(
            addsub("throne://addsub/aHR0cHM6Ly9leGFtcGxlLmNvbQ=="),
            Some(("https://example.com".into(), String::new()))
        );
        // "#only"
        assert_eq!(
            addsub("throne://addsub/I29ubHk="),
            Some((String::new(), "only".into()))
        );
        assert_eq!(addsub("throne://addsub/%%%"), None);
        assert_eq!(
            addsub("throne://addsub/aHR0cHM6Ly9leGFtcGxlLmNvbS9zdWI_dG9rZW49MQ"),
            None
        );
        assert_eq!(addsub("throne://addsub"), None);
        assert_eq!(
            subscription_name("", "https://example.com/sub"),
            "example.com"
        );
        assert_eq!(subscription_name("Mine", "https://example.com/sub"), "Mine");
    }
}
