//! The data view beside the top bar's switches (`DataViewHtmlGenerator`): of the panels that have something to
//! say, only the most urgent shows, in two lines; what does not fit goes to the tool tip.

use crate::i18n::tr;

/// `themeManager()->tokens`, as far as the data view uses them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Tone {
    #[default]
    Normal,
    Info,
    Muted,
    Danger,
    Success,
    Accent,
}

/// A run of text; with an `action`, a link that runs that window action.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct Span {
    pub text: String,
    pub tone: Tone,
    pub action: String,
}

#[derive(Clone, Debug, PartialEq, Default)]
pub struct Line {
    pub spans: Vec<Span>,
    /// `opacity:0.75`.
    pub dim: bool,
}

#[derive(Clone, Debug, PartialEq, Default)]
pub struct Content {
    pub lines: Vec<Line>,
    pub tool_tip: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TestKind {
    Url,
    Ip,
    Service,
    Speed,
}

/// The speed test's latest reading (`setSpeedtestProgress`).
#[derive(Clone, Debug, PartialEq, Default)]
pub struct SpeedReading {
    pub profile: String,
    pub dl: String,
    pub ul: String,
    pub server_country: String,
    pub server_name: String,
}

/// `LatencyTestPanelState` / `SpeedtestPanelState`.
#[derive(Clone, Debug, PartialEq)]
pub struct Test {
    pub kind: TestKind,
    pub total: usize,
    pub done: usize,
    /// `markTestsStopping`: the Stop link is gone until the next test.
    pub stopping: bool,
    pub speed: Option<SpeedReading>,
}

/// `ScannerPanelItem`.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct Scan {
    pub name: String,
    pub tested: u64,
    pub total: u64,
    pub found: i64,
}

/// `DownloadProgressReport`.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct Download {
    pub file: String,
    pub done: i64,
    pub total: i64,
}

/// The download in progress (`SetDownloadProgressSink`'s report), shown by the next data view refresh.
static DOWNLOAD: std::sync::Mutex<Option<Download>> = std::sync::Mutex::new(None);

/// `reportDownloadProgress`: `None` hides the panel again.
pub fn report_download(report: Option<Download>) {
    *DOWNLOAD.lock().unwrap_or_else(|e| e.into_inner()) = report;
}

/// The last download report, `None` while nothing downloads.
pub fn current_download() -> Option<Download> {
    DOWNLOAD.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// `DownloadAsset`'s GET (blocking): `throne_sub::http_get_via` reporting its progress into the download panel
/// as `file` while it runs.
pub fn download_reporting(
    file: &str,
    url: &str,
    max_bytes: u64,
    insecure: bool,
    route: Result<Option<throne_sub::MixedProxy>, String>,
) -> Result<throne_sub::HttpResponse, String> {
    let result = throne_sub::http_get_progress(
        url,
        &[],
        max_bytes,
        throne_sub::DEFAULT_USER_AGENT,
        insecure,
        route,
        &mut |done, total| {
            report_download(Some(Download {
                file: file.to_owned(),
                done: done as i64,
                // Qt reports an unknown total as -1.
                total: total.map_or(-1, |t| t as i64),
            }));
        },
    );
    report_download(None);
    result
}

/// Every panel's state; `None` or empty hides a panel.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct State {
    pub test: Option<Test>,
    pub restart_reasons: Vec<String>,
    pub scanner: Vec<Scan>,
    pub download: Option<Download>,
    /// Summary, detail, problem.
    pub vpn_endpoint: Option<(String, String, bool)>,
    /// Summary, detail.
    pub auto_selector: Option<(String, String)>,
    /// The start/stop button's kill switch lock (`StartStopButton::Lock`), which throne-rs shows here.
    pub kill_switch: Option<KillSwitchLine>,
}

/// The kill switch's line: the lock's tool tip text, and whether it is the fault.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct KillSwitchLine {
    pub text: String,
    pub tone: Tone,
    pub fault: bool,
}

/// `kScannerPanelLines`.
const SCANNER_LINES: usize = 2;

fn text(text: impl Into<String>, tone: Tone) -> Span {
    Span {
        text: text.into(),
        tone,
        action: String::new(),
    }
}

fn link(label: &str, tone: Tone, action: &str) -> Span {
    Span {
        text: tr(label),
        tone,
        action: action.into(),
    }
}

fn line(spans: Vec<Span>) -> Line {
    Line { spans, dim: false }
}

/// `%1`, `%2`, … replaced in order, as `QString::arg` does.
fn args(template: &str, values: &[&str]) -> String {
    let mut out = tr(template);
    for (i, v) in values.iter().enumerate() {
        out = out.replacen(&format!("%{}", i + 1), v, 1);
    }
    out
}

/// `getProgressBar`: ten cells of `#` and `-`.
fn progress_bar(current: i64, total: i64) -> String {
    let count = if total > 0 { 10 * current / total } else { 0 };
    (0..10).map(|i| if i < count { '#' } else { '-' }).collect()
}

/// `ReadableSize`: binary units, always two decimals ("0.00 B").
pub fn readable_size(bytes: i64) -> String {
    const UNITS: [&str; 9] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB", "ZiB", "YiB"];
    let mut v = bytes as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    format!("{v:.2} {}", UNITS[u])
}

/// `build`: the first panel with something to say, by urgency.
pub fn build(s: &State) -> Content {
    // Critical: tests; medium: pending restart, scanner, download, VPN endpoint, auto selector.
    if let Some(t) = &s.test {
        return if t.kind == TestKind::Speed {
            speed_section(t)
        } else {
            latency_section(t)
        };
    }
    if !s.restart_reasons.is_empty() {
        return restart_section(&s.restart_reasons);
    }
    if !s.scanner.is_empty() {
        return scanner_section(&s.scanner);
    }
    if let Some(d) = &s.download {
        let stat = format!("{}/{}", readable_size(d.done), readable_size(d.total));
        let bar = progress_bar(d.done, d.total);
        return Content {
            lines: vec![line(vec![text(
                args("Downloading %1: %2 %3", &[&d.file, &stat, &bar]),
                Tone::Normal,
            )])],
            tool_tip: String::new(),
        };
    }
    if let Some((summary, detail, problem)) = &s.vpn_endpoint {
        let tone = if *problem { Tone::Danger } else { Tone::Info };
        return two_lines(text(summary.clone(), tone), detail);
    }
    if let Some((summary, detail)) = &s.auto_selector {
        return two_lines(text(summary.clone(), Tone::Normal), detail);
    }
    if let Some(k) = &s.kill_switch {
        return kill_switch_section(k);
    }
    Content::default()
}

/// The lock's text with the start/stop button's menu ("Disable kill switch") and, when it is the fault, the
/// problem box.
fn kill_switch_section(k: &KillSwitchLine) -> Content {
    let mut spans = vec![text(tr(&k.text), k.tone)];
    if k.fault {
        spans.push(text("  ·  ", Tone::Normal));
        spans.push(link("Details", Tone::Accent, "kill_switch_problem"));
    }
    spans.push(text("  ·  ", Tone::Normal));
    spans.push(link(
        "Disable kill switch",
        Tone::Accent,
        "kill_switch_disable_confirm",
    ));
    Content {
        lines: vec![line(spans)],
        tool_tip: String::new(),
    }
}

fn two_lines(first: Span, detail: &str) -> Content {
    let mut lines = vec![line(vec![first])];
    if !detail.is_empty() {
        lines.push(Line {
            spans: vec![text(detail, Tone::Normal)],
            dim: true,
        });
    }
    Content {
        lines,
        tool_tip: String::new(),
    }
}

/// `stopTestsLinkHtml`: "  ·  Stop".
fn stop_link(t: &Test, spans: &mut Vec<Span>) {
    if !t.stopping {
        spans.push(text("  ·  ", Tone::Normal));
        spans.push(link("Stop", Tone::Accent, "menu_stop_testing"));
    }
}

fn latency_section(t: &Test) -> Content {
    let mut content = tr(match t.kind {
        TestKind::Ip => "Running exit IP test",
        TestKind::Service => "Running service check",
        _ => "Running URL test",
    });
    let mut lines = Vec::new();
    if t.total > 1 {
        let (done, total) = (t.done as i64, t.total as i64);
        lines.push(line(vec![text(
            format!("{} {}%", progress_bar(done, total), 100 * done / total),
            Tone::Normal,
        )]));
        content += &format!(" ({done} / {total})");
    }
    let mut spans = vec![text(content, Tone::Normal)];
    stop_link(t, &mut spans);
    lines.push(line(spans));
    Content {
        lines,
        tool_tip: String::new(),
    }
}

fn speed_section(t: &Test) -> Content {
    let reading = t.speed.clone().unwrap_or_default();
    let mut first = args("Running speed test: %1", &[&reading.profile]);
    if t.total > 1 {
        first += &format!(" ({} / {})", t.done, t.total);
    }
    let mut spans = vec![text(first, Tone::Normal)];
    stop_link(t, &mut spans);
    let mut lines = vec![line(spans)];
    if reading.server_name.is_empty() {
        return Content {
            lines,
            tool_tip: String::new(),
        };
    }
    lines.push(line(vec![
        text(format!("Dl↓ {}", reading.dl), Tone::Info),
        text("  ", Tone::Normal),
        text(format!("Ul↑ {}", reading.ul), Tone::Success),
    ]));
    let flag = throne_model::country::code_to_flag(throne_model::country::name_to_code(
        &reading.server_country,
    ));
    Content {
        lines,
        tool_tip: args(
            "Server: %1%2, %3",
            &[&flag, &reading.server_country, &reading.server_name],
        ),
    }
}

fn restart_section(reasons: &[String]) -> Content {
    Content {
        lines: vec![
            line(vec![text(
                tr("Settings changed, restart to apply"),
                Tone::Info,
            )]),
            line(vec![
                link("Restart", Tone::Accent, "restart_pending"),
                text("  ·  ", Tone::Normal),
                link("Ignore", Tone::Muted, "ignore_restart"),
            ]),
        ],
        tool_tip: args("Changed: %1", &[&reasons.join(", ")]),
    }
}

/// `dataViewScannerProgressLine`.
fn scan_line(s: &Scan) -> String {
    let percent = (s.tested * 100)
        .checked_div(s.total)
        .map_or(0, |p| p.min(100));
    let mut out = args(
        "%1 scan in progress %2/%3 (%4%)",
        &[
            &s.name,
            &s.tested.to_string(),
            &s.total.to_string(),
            &percent.to_string(),
        ],
    );
    if s.found > 0 {
        out += &args(" · %1 found", &[&s.found.to_string()]);
    }
    out
}

fn scanner_section(scans: &[Scan]) -> Content {
    let shown = if scans.len() > SCANNER_LINES {
        SCANNER_LINES - 1
    } else {
        scans.len()
    };
    let all: Vec<String> = scans.iter().map(scan_line).collect();
    let mut lines: Vec<Line> = all[..shown]
        .iter()
        .map(|l| line(vec![text(l.clone(), Tone::Info)]))
        .collect();
    let mut tool_tip = String::new();
    if shown < scans.len() {
        lines.push(line(vec![text(
            args("+%1 more", &[&(scans.len() - shown).to_string()]),
            Tone::Muted,
        )]));
        tool_tip = all.join("\n");
    }
    Content { lines, tool_tip }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plain(c: &Content) -> Vec<String> {
        c.lines
            .iter()
            .map(|l| l.spans.iter().map(|s| s.text.as_str()).collect())
            .collect()
    }

    #[test]
    fn urgency() {
        let mut s = State {
            auto_selector: Some(("Auto selector on a".into(), "3 profiles".into())),
            restart_reasons: vec!["Settings".into(), "Routing".into()],
            ..State::default()
        };
        let c = build(&s);
        assert_eq!(
            plain(&c),
            ["Settings changed, restart to apply", "Restart  ·  Ignore"]
        );
        assert_eq!(c.tool_tip, "Changed: Settings, Routing");
        assert_eq!(c.lines[1].spans[0].action, "restart_pending");
        s.restart_reasons.clear();
        let c = build(&s);
        assert_eq!(plain(&c), ["Auto selector on a", "3 profiles"]);
        assert!(c.lines[1].dim);
        s.test = Some(Test {
            kind: TestKind::Url,
            total: 4,
            done: 1,
            stopping: false,
            speed: None,
        });
        assert_eq!(
            plain(&build(&s)),
            ["##-------- 25%", "Running URL test (1 / 4)  ·  Stop"]
        );
        s.test.as_mut().unwrap().stopping = true;
        s.test.as_mut().unwrap().total = 1;
        assert_eq!(plain(&build(&s)), ["Running URL test"]);
        assert_eq!(build(&State::default()), Content::default());
    }

    #[test]
    fn speed_and_scanner() {
        let s = State {
            test: Some(Test {
                kind: TestKind::Speed,
                total: 2,
                done: 1,
                stopping: false,
                speed: Some(SpeedReading {
                    profile: "alpha".into(),
                    dl: "12.3 Mbps".into(),
                    ul: "4.5 Mbps".into(),
                    server_country: "Germany".into(),
                    server_name: "Frankfurt".into(),
                }),
            }),
            ..State::default()
        };
        let c = build(&s);
        assert_eq!(
            plain(&c),
            [
                "Running speed test: alpha (1 / 2)  ·  Stop",
                "Dl↓ 12.3 Mbps  Ul↑ 4.5 Mbps"
            ]
        );
        assert_eq!(c.tool_tip, "Server: \u{1F1E9}\u{1F1EA}Germany, Frankfurt");
        let scan = |n: &str| Scan {
            name: n.into(),
            tested: 50,
            total: 200,
            found: 3,
        };
        let s = State {
            scanner: vec![scan("WARP"), scan("IP")],
            ..State::default()
        };
        assert_eq!(
            plain(&build(&s)),
            [
                "WARP scan in progress 50/200 (25%) · 3 found",
                "IP scan in progress 50/200 (25%) · 3 found"
            ]
        );
        let s = State {
            scanner: vec![scan("WARP"), scan("IP"), scan("CDN")],
            ..State::default()
        };
        let c = build(&s);
        assert_eq!(
            plain(&c),
            ["WARP scan in progress 50/200 (25%) · 3 found", "+2 more"]
        );
        assert_eq!(c.tool_tip.lines().count(), 3);
    }
}
