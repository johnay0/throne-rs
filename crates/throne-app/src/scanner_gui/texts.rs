//! The texts and checks of 1.4.5's IP Lists, Edit IP List and Scan Instance dialogs that need no window:
//! `IpListItem`'s row texts, `DialogEditIpList`'s summary and validation, `IpEntriesModel`'s cells and sort
//! keys, and `DialogScanInstance`'s number fields.

use throne_model::scanner::{IpList, IpListEntry, ListRole, SourceKind, parse_ip_list_text};

use crate::i18n::tr;

/// `kEditIpListMinInterval` / `kEditIpListMaxInterval`.
pub const MIN_INTERVAL: i64 = 30;
pub const MAX_INTERVAL: i64 = 525_600;
/// `kEditIpListEditableEntries`: a longer list shows a read-only preview.
pub const EDITABLE_ENTRIES: i64 = 50_000;
/// `kEditIpListPreviewEntries`.
pub const PREVIEW_ENTRIES: usize = 1000;
/// `kEditIpListLiveParseLines`.
pub const LIVE_PARSE_LINES: usize = 20_000;
/// `kIpListsMaxImportFileSize`.
pub const MAX_IMPORT_FILE: u64 = 50 * 1024 * 1024;
/// `kIpListsMaxShownProblems`.
pub const MAX_SHOWN_PROBLEMS: usize = 20;
/// `kScanInstanceResultsPreview`.
pub const RESULTS_PREVIEW: usize = 50_000;

/// `QString::arg`: `%1`, `%2`… in the translated template.
pub fn arg(template: &str, args: &[&str]) -> String {
    let mut out = tr(template);
    for (i, v) in args.iter().enumerate() {
        out = out.replace(&format!("%{}", i + 1), v);
    }
    out
}

/// `tr(text, nullptr, n)`: `%Ln` is the count with group separators (`QLocale`), `%n` the plain count;
/// then `.arg(...)`.
pub fn count(template: &str, n: i64, args: &[&str]) -> String {
    let mut out = tr(template)
        .replace("%Ln", &grouped(n))
        .replace("%n", &n.to_string());
    for (i, v) in args.iter().enumerate() {
        out = out.replace(&format!("%{}", i + 1), v);
    }
    out
}

/// English `QLocale::toString(qlonglong)`: 1,234,567.
pub fn grouped(n: i64) -> String {
    let digits = n.unsigned_abs().to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    if n < 0 { format!("-{out}") } else { out }
}

/// `ipListIntervalText`.
pub fn interval_text(minutes: i64) -> String {
    if minutes % 1440 == 0 {
        arg("%1 d", &[&(minutes / 1440).to_string()])
    } else if minutes % 60 == 0 {
        arg("%1 h", &[&(minutes / 60).to_string()])
    } else {
        arg("%1 min", &[&minutes.to_string()])
    }
}

/// `ipListUpdatedText`: how long ago, from the age in seconds.
pub fn updated_text(age: i64) -> String {
    if age < 60 {
        tr("updated just now")
    } else if age < 3600 {
        arg("updated %1 min ago", &[&(age / 60).to_string()])
    } else if age < 86400 {
        arg("updated %1 h ago", &[&(age / 3600).to_string()])
    } else {
        arg("updated %1 d ago", &[&(age / 86400).to_string()])
    }
}

/// `QUrl::host()` of an http(s) URL; empty when it has none.
fn url_host(source: &str) -> String {
    url::Url::parse(source.trim())
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .unwrap_or_default()
}

/// `ipListSourceText`.
fn source_text(list: &IpList) -> String {
    match list.source_kind {
        SourceKind::Url => {
            let host = url_host(&list.source);
            arg(
                "URL %1",
                &[if host.is_empty() { &list.source } else { &host }],
            )
        }
        SourceKind::Manual => String::new(),
    }
}

/// `IpListItem::applyListTexts`'s subtitle: the count, then the owning scan or the source and its updates.
/// `owner` is the scan's name for a result list, empty when that scan was deleted.
pub fn list_subtitle(list: &IpList, owner: &str, now: i64) -> String {
    let mut parts = vec![count("%Ln entries", list.entry_count, &[])];
    if list.role == ListRole::ScanResult {
        parts.push(if owner.is_empty() {
            tr("Result of a deleted scan")
        } else {
            arg("Result of scan %1", &[owner])
        });
    } else if list.is_remote() {
        parts.push(source_text(list));
        if list.auto_update {
            parts.push(arg(
                "auto-update every %1",
                &[&interval_text(list.update_interval.max(30))],
            ));
        }
        parts.push(if list.last_update > 0 {
            updated_text(now - list.last_update)
        } else {
            tr("never updated")
        });
    }
    parts.join(" · ")
}

/// `IpListItem`'s error line.
pub fn list_error(list: &IpList) -> String {
    if list.last_error.is_empty() {
        String::new()
    } else {
        arg("Last update failed: %1", &[&list.last_error])
    }
}

/// `IpListItem`'s tooltip: the name, the source and the error.
pub fn list_tooltip(list: &IpList) -> String {
    let mut tip = list.name.clone();
    if list.is_remote() {
        tip += "\n";
        tip += &list.source;
    }
    let error = list_error(list);
    if !error.is_empty() {
        tip += "\n";
        tip += &error;
    }
    tip
}

/// `IpListItem::canRefresh`.
pub fn can_refresh(list: &IpList) -> bool {
    list.is_remote() && list.role == ListRole::User
}

/// `ipListsUniqueName`: `base`, or `base (2)`, `base (3)`…
pub fn unique_name(base: &str, taken: &[String]) -> String {
    if !taken.iter().any(|t| t == base) {
        return base.to_owned();
    }
    (2..)
        .map(|n| format!("{base} ({n})"))
        .find(|c| !taken.iter().any(|t| t == c))
        .unwrap_or_default()
}

/// The export file name: `\/:*?"<>|` become `_`; `fallback` when nothing is left.
pub fn safe_file_name(name: &str, fallback: &str) -> String {
    let out: String = name
        .chars()
        .map(|c| if r#"\/:*?"<>|"#.contains(c) { '_' } else { c })
        .collect();
    if out.trim().is_empty() {
        fallback.to_owned()
    } else {
        out
    }
}

/// `ipListsProblemsText`: the first 20, then "…and N more".
pub fn problems_text(problems: &[String]) -> String {
    if problems.len() <= MAX_SHOWN_PROBLEMS {
        return problems.join("\n");
    }
    format!(
        "{}\n{}",
        problems[..MAX_SHOWN_PROBLEMS].join("\n"),
        count(
            "…and %Ln more",
            (problems.len() - MAX_SHOWN_PROBLEMS) as i64,
            &[]
        )
    )
}

/// `editIpListIsHttpUrl`.
pub fn is_http_url(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.starts_with("http://") || lower.starts_with("https://")
}

/// `DialogEditIpList::sourceError` for a URL source.
pub fn url_error(source: &str) -> String {
    if !is_http_url(source) || url_host(source).is_empty() {
        tr("Enter an http(s) URL.")
    } else {
        String::new()
    }
}

/// `DialogEditIpList::defaultName`: the URL's file name without its extension, else its host; "IP list".
pub fn default_list_name(source: &str) -> String {
    let mut name = String::new();
    if !source.is_empty() {
        if is_http_url(source) {
            if let Ok(url) = url::Url::parse(source) {
                let file = url.path().rsplit('/').next().unwrap_or_default().to_owned();
                // `QFileInfo::completeBaseName`: up to the last dot.
                name = match file.rfind('.') {
                    Some(dot) => file[..dot].to_owned(),
                    None => file,
                };
                if name.is_empty() {
                    name = url.host_str().unwrap_or_default().to_owned();
                }
            }
        } else {
            name = source.to_owned();
        }
    }
    if name.is_empty() { tr("IP list") } else { name }
}

/// `editIpListInterval`: minutes, the default when empty, `None` outside 30..=525600.
pub fn parse_interval(text: &str) -> Option<i64> {
    let text = text.trim();
    if text.is_empty() {
        return Some(IpList::default().update_interval);
    }
    let minutes = parse_number(text)?;
    (MIN_INTERVAL..=MAX_INTERVAL)
        .contains(&minutes)
        .then_some(minutes)
}

/// The interval field's problem.
pub fn interval_error(text: &str) -> String {
    if parse_interval(text).is_some() {
        String::new()
    } else {
        arg(
            "Must be from %1 to %2 minutes.",
            &[&MIN_INTERVAL.to_string(), &MAX_INTERVAL.to_string()],
        )
    }
}

/// A whole number as `QLocale().toInt` reads it: digits with optional English group separators.
fn parse_number(text: &str) -> Option<i64> {
    let t = text.trim();
    let (neg, digits) = match t.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, t.strip_prefix('+').unwrap_or(t)),
    };
    if digits.is_empty() || !digits.chars().all(|c| c.is_ascii_digit() || c == ',') {
        return None;
    }
    if digits.starts_with(',') || digits.ends_with(',') {
        return None;
    }
    let v: i64 = digits.replace(',', "").parse().ok()?;
    Some(if neg { -v } else { v })
}

/// `editIpListRejectedText`.
pub fn rejected_text(rejected: usize, samples: &[String]) -> String {
    let mut text = count("%Ln unreadable", rejected as i64, &[]);
    if !samples.is_empty() {
        text += &format!(" ({})", samples.join(", "));
    }
    text
}

/// The live summary of a manual list's editor: "3 entries · 1 duplicates · 1 unreadable (x)", and
/// whether it is an error.
pub fn manual_summary(text: &str) -> (String, bool) {
    if text.is_empty() {
        return (tr("No entries yet."), false);
    }
    let lines = text.split('\n').count();
    if lines > LIVE_PARSE_LINES {
        return (count("%Ln lines", lines as i64, &[]), false);
    }
    let parsed = parse_ip_list_text(text.as_bytes(), 0);
    let mut parts = vec![count("%Ln entries", parsed.entries.len() as i64, &[])];
    if parsed.duplicates > 0 {
        parts.push(count("%Ln duplicates", parsed.duplicates as i64, &[]));
    }
    if parsed.rejected > 0 {
        parts.push(rejected_text(parsed.rejected, &parsed.samples));
    }
    (parts.join(" · "), parsed.rejected > 0)
}

/// `DialogEditIpList::accept`'s question before unreadable lines are dropped.
pub fn drop_question(rejected: usize, samples: &[String]) -> String {
    let mut text = count(
        "%Ln entries could not be read and will be dropped.",
        rejected as i64,
        &[],
    );
    if !samples.is_empty() {
        text += "\n";
        text += &arg("For example: %1", &[&samples.join(", ")]);
    }
    text += "\n\n";
    text += &tr("Save the list without them?");
    text
}

/// `IpEntriesModel::data`'s cells: address, port, loss, latency.
pub fn result_cells(entry: &IpListEntry) -> [String; 4] {
    [
        entry.cidr.clone(),
        if entry.port > 0 {
            entry.port.to_string()
        } else {
            String::new()
        },
        if entry.loss_pct >= 0 {
            arg("%1%", &[&entry.loss_pct.to_string()])
        } else {
            String::new()
        },
        if entry.latency_ms > 0 {
            arg("%1 ms", &[&entry.latency_ms.to_string()])
        } else {
            String::new()
        },
    ]
}

/// `scanInstanceAddressKey`: IPv4 before IPv6, each by address then prefix; anything else last.
pub fn address_key(cidr: &str) -> Vec<u8> {
    let (host, prefix) = match cidr.split_once('/') {
        Some((h, p)) => (h, p.parse::<u8>().ok()),
        None => (cidr, None),
    };
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(a)) => {
            let mut key = vec![b'4'];
            key.extend_from_slice(&a.octets());
            key.push(prefix.unwrap_or(32));
            key
        }
        Ok(std::net::IpAddr::V6(a)) => {
            let mut key = vec![b'6'];
            key.extend_from_slice(&a.octets());
            key.push(prefix.unwrap_or(128));
            key
        }
        Err(_) => {
            let mut key = vec![b'9'];
            key.extend_from_slice(cidr.as_bytes());
            key
        }
    }
}

/// The results table's columns.
pub const ADDRESS_COLUMN: i32 = 0;
pub const PORT_COLUMN: i32 = 1;
pub const LOSS_COLUMN: i32 = 2;
pub const LATENCY_COLUMN: i32 = 3;

/// `scanInstanceSortEntries`: the row order the view shows, a stable sort on the column's key; the list's
/// own (best first) order for no column.
pub fn sorted_order(entries: &[IpListEntry], column: i32, ascending: bool) -> Vec<usize> {
    let mut order: Vec<usize> = (0..entries.len()).collect();
    let by = |order: &mut Vec<usize>, key: &dyn Fn(&IpListEntry) -> i64| {
        order.sort_by(|&a, &b| {
            let (ka, kb) = (key(&entries[a]), key(&entries[b]));
            if ascending { ka.cmp(&kb) } else { kb.cmp(&ka) }
        });
    };
    match column {
        ADDRESS_COLUMN => {
            let keys: Vec<Vec<u8>> = entries.iter().map(|e| address_key(&e.cidr)).collect();
            order.sort_by(|&a, &b| {
                if ascending {
                    keys[a].cmp(&keys[b])
                } else {
                    keys[b].cmp(&keys[a])
                }
            });
        }
        PORT_COLUMN => by(&mut order, &|e| i64::from(e.port)),
        LOSS_COLUMN => by(&mut order, &|e| {
            if e.loss_pct >= 0 {
                i64::from(e.loss_pct)
            } else {
                i64::from(i32::MAX)
            }
        }),
        LATENCY_COLUMN => by(&mut order, &|e| {
            if e.latency_ms > 0 {
                i64::from(e.latency_ms)
            } else {
                i64::from(i32::MAX)
            }
        }),
        _ => {}
    }
    order
}

/// `DialogScanInstance::applyResults`'s summary.
pub fn results_summary(total: i64, shown: usize) -> String {
    if total == 0 {
        tr("No results yet.")
    } else if (shown as i64) < total {
        arg(
            "Showing the first %1 of %2 results",
            &[&shown.to_string(), &total.to_string()],
        )
    } else {
        count("%n result(s)", total, &[])
    }
}

/// The base list combo's row: `tr("%1 (%n entries)", nullptr, count).arg(name)`.
pub fn base_list_label(name: &str, entries: i64) -> String {
    count("%1 (%n entries)", entries, &[name])
}

/// `scanInstanceReadNumber` against a `QIntValidator(min, max)`.
pub fn read_number(text: &str, min: i64, max: i64) -> Option<i32> {
    let v = parse_number(text)?;
    if (min..=max).contains(&v) {
        i32::try_from(v).ok()
    } else {
        None
    }
}

/// `scanInstanceNumberError`.
pub fn number_error(text: &str, min: i64, max: i64) -> String {
    if read_number(text, min, max).is_some() {
        String::new()
    } else {
        arg(
            "Must be from %1 to %2.",
            &[&min.to_string(), &max.to_string()],
        )
    }
}

/// `scanInstanceSetupNumber`'s ranges.
pub const STOP_AFTER_RANGE: (i64, i64) = (0, 1_000_000);
pub const CONCURRENCY_RANGE: (i64, i64) = (1, 1000);

/// `DialogScanInstance::collect`: (stop after, concurrency), or the first problem.
pub fn collect_numbers(stop_after: &str, concurrency: &str) -> Result<(i32, i32), String> {
    let (smin, smax) = STOP_AFTER_RANGE;
    let stop = if stop_after.trim().is_empty() {
        0
    } else {
        read_number(stop_after, smin, smax).ok_or_else(|| {
            arg(
                "Stop after must be between %1 and %2 results; leave it empty for no limit.",
                &[&smin.to_string(), &smax.to_string()],
            )
        })?
    };
    let (cmin, cmax) = CONCURRENCY_RANGE;
    let conc = read_number(concurrency, cmin, cmax).ok_or_else(|| {
        arg(
            "Concurrency must be between %1 and %2.",
            &[&cmin.to_string(), &cmax.to_string()],
        )
    })?;
    Ok((stop, conc))
}

/// `QLocale::toString(dateTime, ShortFormat)` as `DisplayTime` does in throne-rs: UTC `yyyy-MM-dd HH:mm`.
pub fn display_time(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02} UTC",
        rem / 3600,
        rem % 3600 / 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(kind: SourceKind, source: &str) -> IpList {
        IpList {
            name: "Mine".into(),
            source_kind: kind,
            source: source.into(),
            entry_count: 1234,
            ..IpList::default()
        }
    }

    #[test]
    fn counts_and_intervals() {
        assert_eq!(grouped(0), "0");
        assert_eq!(grouped(999), "999");
        assert_eq!(grouped(1000), "1,000");
        assert_eq!(grouped(1_234_567), "1,234,567");
        assert_eq!(count("%Ln entries", 1, &[]), "1 entries");
        assert_eq!(count("%1 (%n entries)", 5000, &["x"]), "x (5000 entries)");
        assert_eq!(interval_text(1440 * 2), "2 d");
        assert_eq!(interval_text(120), "2 h");
        assert_eq!(interval_text(90), "90 min");
        assert_eq!(updated_text(5), "updated just now");
        assert_eq!(updated_text(600), "updated 10 min ago");
        assert_eq!(updated_text(7200), "updated 2 h ago");
        assert_eq!(updated_text(3 * 86400), "updated 3 d ago");
        assert_eq!(display_time(1_700_000_000), "2023-11-14 22:13 UTC");
    }

    #[test]
    fn row_texts() {
        let manual = list(SourceKind::Manual, "");
        assert_eq!(list_subtitle(&manual, "", 0), "1,234 entries");
        assert!(!can_refresh(&manual));

        let mut remote = list(SourceKind::Url, "https://example.com/lists/v4.txt");
        assert_eq!(
            list_subtitle(&remote, "", 1000),
            "1,234 entries · URL example.com · never updated"
        );
        remote.auto_update = true;
        remote.update_interval = 10;
        remote.last_update = 100_000 - 7200;
        assert_eq!(
            list_subtitle(&remote, "", 100_000),
            "1,234 entries · URL example.com · auto-update every 30 min · updated 2 h ago"
        );
        assert!(can_refresh(&remote));
        remote.last_error = "timeout".into();
        assert_eq!(list_error(&remote), "Last update failed: timeout");
        assert_eq!(
            list_tooltip(&remote),
            "Mine\nhttps://example.com/lists/v4.txt\nLast update failed: timeout"
        );

        let mut result = list(SourceKind::Manual, "");
        result.role = ListRole::ScanResult;
        assert_eq!(
            list_subtitle(&result, "Resolvers for x", 0),
            "1,234 entries · Result of scan Resolvers for x"
        );
        assert_eq!(
            list_subtitle(&result, "", 0),
            "1,234 entries · Result of a deleted scan"
        );
    }

    #[test]
    fn names_and_problems() {
        let taken = vec!["a".to_owned(), "a (2)".to_owned()];
        assert_eq!(unique_name("b", &taken), "b");
        assert_eq!(unique_name("a", &taken), "a (3)");
        assert_eq!(safe_file_name("a/b:c?", "ip-list"), "a_b_c_");
        assert_eq!(safe_file_name("  ", "ip-list"), "ip-list");
        let many: Vec<String> = (0..23).map(|i| i.to_string()).collect();
        let text = problems_text(&many);
        assert!(text.ends_with("19\n…and 3 more"));
        assert_eq!(problems_text(&many[..2]), "0\n1");
    }

    #[test]
    fn edit_checks() {
        assert_eq!(url_error("https://example.com/x.txt"), "");
        assert_eq!(url_error("ftp://example.com"), "Enter an http(s) URL.");
        assert_eq!(url_error("http://"), "Enter an http(s) URL.");
        assert_eq!(
            default_list_name("https://example.com/a/v4.list.txt"),
            "v4.list"
        );
        assert_eq!(default_list_name("https://example.com/"), "example.com");
        assert_eq!(default_list_name(""), "IP list");
        assert_eq!(parse_interval(""), Some(1440));
        assert_eq!(parse_interval("1,440"), Some(1440));
        assert_eq!(parse_interval("29"), None);
        assert_eq!(parse_interval("x"), None);
        assert_eq!(interval_error("29"), "Must be from 30 to 525600 minutes.");
        assert_eq!(interval_error("60"), "");
    }

    #[test]
    fn manual_summaries() {
        assert_eq!(manual_summary(""), ("No entries yet.".to_owned(), false));
        assert_eq!(
            manual_summary("10.0.0.1\n10.0.0.1\n10.0.0.0/24"),
            ("2 entries · 1 duplicates".to_owned(), false)
        );
        let (text, error) = manual_summary("10.0.0.1\nnot-an-ip");
        assert!(error);
        assert!(
            text.starts_with("1 entries · 1 unreadable (not-an-ip"),
            "{text}"
        );
        assert!(drop_question(2, &["x".into()]).contains("For example: x\n\nSave the list"));
    }

    #[test]
    fn results_table() {
        let mut a = IpListEntry::new("10.0.0.2", 53);
        a.latency_ms = 40;
        a.loss_pct = 0;
        let mut b = IpListEntry::new("10.0.0.10", 0);
        b.latency_ms = 0;
        b.loss_pct = -1;
        let mut c = IpListEntry::new("2606:4700::1", 5353);
        c.latency_ms = 20;
        c.loss_pct = 50;
        let entries = vec![a.clone(), b.clone(), c.clone()];
        assert_eq!(result_cells(&a), ["10.0.0.2", "53", "0%", "40 ms"]);
        assert_eq!(result_cells(&b), ["10.0.0.10", "", "", ""]);
        assert_eq!(sorted_order(&entries, -1, true), vec![0, 1, 2]);
        assert_eq!(sorted_order(&entries, ADDRESS_COLUMN, true), vec![0, 1, 2]);
        assert_eq!(sorted_order(&entries, ADDRESS_COLUMN, false), vec![2, 1, 0]);
        assert_eq!(sorted_order(&entries, LATENCY_COLUMN, true), vec![2, 0, 1]);
        assert_eq!(sorted_order(&entries, LOSS_COLUMN, true), vec![0, 2, 1]);
        assert_eq!(sorted_order(&entries, PORT_COLUMN, false), vec![2, 0, 1]);
        assert_eq!(results_summary(0, 0), "No results yet.");
        assert_eq!(results_summary(3, 3), "3 result(s)");
        assert_eq!(
            results_summary(60_000, 50_000),
            "Showing the first 50000 of 60000 results"
        );
        assert_eq!(base_list_label("Iran", 12), "Iran (12 entries)");
    }

    #[test]
    fn numbers() {
        assert_eq!(collect_numbers("", "64"), Ok((0, 64)));
        assert_eq!(collect_numbers("20", "1,000"), Ok((20, 1000)));
        assert_eq!(
            collect_numbers("-1", "64"),
            Err(
                "Stop after must be between 0 and 1000000 results; leave it empty for no limit."
                    .to_owned()
            )
        );
        assert_eq!(
            collect_numbers("5", "0"),
            Err("Concurrency must be between 1 and 1000.".to_owned())
        );
        assert_eq!(number_error("", 1, 1000), "Must be from 1 to 1000.");
        assert_eq!(number_error("8", 1, 1000), "");
    }
}
