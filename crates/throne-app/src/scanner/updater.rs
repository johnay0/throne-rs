//! `IpListUpdater` (`src/scanner/IpListUpdater.cpp`): IP lists with a URL source, refreshed one at a time on a
//! worker thread, on demand or when their auto-update interval is due.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use throne_db::Database;
use throne_model::scanner::{IpList, IpListEntry, ListRole, SourceKind, parse_ip_list_text};

use super::{now_secs, show_log, t, tn};

/// `kIpListUpdaterMaxBytes`.
pub const MAX_BYTES: u64 = 64 * 1024 * 1024;
/// `kIpListUpdaterMinMinutes`.
pub const MIN_MINUTES: i64 = 30;

/// `ImportOutcome`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImportOutcome {
    pub error: String,
    pub entries: Vec<IpListEntry>,
    pub rejected: usize,
    pub samples: Vec<String>,
}

/// A blocking HTTP GET (`NetworkRequestHelper::HttpGet`): the body, or the error text.
pub trait Fetcher: Send + Sync {
    fn get(&self, url: &str) -> Result<Vec<u8>, String>;
}

/// The real fetcher: the jsDelivr mirror, the global User-Agent and `net_insecure` from the settings.
pub struct HttpFetcher {
    pub db_path: PathBuf,
}

impl Fetcher for HttpFetcher {
    fn get(&self, url: &str) -> Result<Vec<u8>, String> {
        let db = Database::open(&self.db_path).map_err(|e| e.to_string())?;
        let settings = crate::assemble::settings(&db);
        let url = throne_config::jsdelivr_link(url, settings.ruleset_mirror);
        let user_agent = if settings.user_agent.is_empty() {
            throne_sub::DEFAULT_USER_AGENT.to_owned()
        } else {
            settings.user_agent.clone()
        };
        throne_sub::http_get(&url, &[], MAX_BYTES, &user_agent, settings.net_insecure)
            .map(|(_, _, body)| body)
            .map_err(|e| {
                if e.starts_with("Response larger than") {
                    t(
                        "Response larger than %1 MB",
                        &[&(MAX_BYTES / (1024 * 1024)).to_string()],
                    )
                } else {
                    e
                }
            })
    }
}

/// `ipListUpdaterHead`.
fn head(bytes: &[u8]) -> Vec<u8> {
    let mut head = &bytes[..bytes.len().min(4096)];
    if let Some(rest) = head.strip_prefix(b"\xEF\xBB\xBF") {
        head = rest;
    }
    head.trim_ascii().to_vec()
}

/// `ipListUpdaterIsWebPage`.
fn is_web_page(bytes: &[u8]) -> bool {
    let head = head(bytes).to_ascii_lowercase();
    head.starts_with(b"<!doctype html") || head.starts_with(b"<html")
}

/// `FetchEntries`: blocking network, worker thread only.
pub fn fetch_entries(kind: SourceKind, source: &str, fetcher: &dyn Fetcher) -> ImportOutcome {
    let url = source.trim();
    if kind == SourceKind::Manual || url.is_empty() {
        return ImportOutcome {
            error: t("The list has no source to fetch", &[]),
            ..ImportOutcome::default()
        };
    }
    let valid = url::Url::parse(url).is_ok_and(|u| {
        matches!(u.scheme(), "http" | "https") && u.host_str().is_some_and(|h| !h.is_empty())
    });
    if !valid {
        return ImportOutcome {
            error: t("The source must be an http(s) URL", &[]),
            ..ImportOutcome::default()
        };
    }
    match fetcher.get(url) {
        Ok(body) => parse_import_bytes(&body),
        Err(error) => ImportOutcome {
            error,
            ..ImportOutcome::default()
        },
    }
}

/// `ParseImportBytes`.
pub fn parse_import_bytes(bytes: &[u8]) -> ImportOutcome {
    if is_web_page(bytes) {
        return ImportOutcome {
            error: t("The address returned a web page instead of an IP list", &[]),
            ..ImportOutcome::default()
        };
    }
    let parsed = parse_ip_list_text(bytes, 0);
    let error = if parsed.entries.is_empty() {
        t("No addresses found", &[])
    } else {
        String::new()
    };
    ImportOutcome {
        error,
        entries: parsed.entries,
        rejected: parsed.rejected,
        samples: parsed.samples,
    }
}

/// `ipListUpdaterRefreshable`.
fn refreshable(list: &IpList) -> bool {
    list.is_remote() && list.role == ListRole::User
}

fn header(db: &Database, list_id: i64) -> Option<IpList> {
    db.ip_lists(true)
        .ok()?
        .into_iter()
        .find(|l| l.id == list_id)
}

/// `ipListUpdaterRefreshOne`.
fn refresh_one(db: &Database, fetcher: &dyn Fetcher, list_id: i64) -> String {
    let Some(list) = header(db, list_id) else {
        return t("The IP list no longer exists", &[]);
    };
    if !refreshable(&list) {
        return t("Only lists with a URL source can be updated", &[]);
    }
    show_log(&format!(
        ">>>>>>>> {}",
        t("Updating IP list %1", &[&list.name])
    ));
    let outcome = fetch_entries(list.source_kind, &list.source, fetcher);

    // Re-read: the list may have been edited or deleted while it downloaded.
    let Some(mut current) = header(db, list_id) else {
        return t("The IP list no longer exists", &[]);
    };
    if current.source_kind != list.source_kind || current.source != list.source {
        show_log(&format!(
            "<<<<<<<< {}",
            t(
                "Updating IP list %1 failed: %2",
                &[&list.name, &t("its source changed during the update", &[])]
            )
        ));
        return t("The source changed during the update", &[]);
    }
    let mut error = outcome.error.clone();
    if error.is_empty()
        && !db
            .replace_ip_list_entries(list_id, &outcome.entries)
            .unwrap_or(false)
    {
        error = t("The entries could not be saved", &[]);
    }
    if !error.is_empty() {
        current.last_error = error.clone();
        let _ = db.save_ip_list_header(&current);
        show_log(&format!(
            "<<<<<<<< {}",
            t("Updating IP list %1 failed: %2", &[&current.name, &error])
        ));
        return error;
    }
    current.last_update = now_secs();
    current.last_error.clear();
    let _ = db.save_ip_list_header(&current);
    show_log(&format!(
        "<<<<<<<< {}",
        tn(
            "IP list %1 updated (%n entries)",
            outcome.entries.len(),
            &[&current.name]
        )
    ));
    String::new()
}

type Finish = Box<dyn FnOnce(&str) + Send>;

#[derive(Default)]
struct Queue {
    queue: VecDeque<i64>,
    finishers: HashMap<i64, Vec<Finish>>,
    active: HashSet<i64>,
    running: bool,
    /// In memory, so a restart retries a failing list once.
    auto_attempts: HashMap<i64, i64>,
}

/// `listUpdated(listId, error)` and `listsChanged()`.
pub type UpdaterListener = Arc<dyn Fn(Option<(i64, String)>) + Send + Sync>;

/// `IpListUpdater`. Clones share one queue.
#[derive(Clone)]
pub struct IpListUpdater {
    db_path: PathBuf,
    fetcher: Arc<dyn Fetcher>,
    queue: Arc<Mutex<Queue>>,
    /// `Some((list, error))` for `listUpdated`, `None` for `listsChanged`.
    listener: UpdaterListener,
}

impl IpListUpdater {
    pub fn new(db_path: PathBuf, fetcher: Arc<dyn Fetcher>, listener: UpdaterListener) -> Self {
        Self {
            db_path,
            fetcher,
            queue: Arc::default(),
            listener,
        }
    }

    /// `Refresh`: queues the list (once); `finish` gets the error, empty on success, from the worker thread.
    pub fn refresh(&self, list_id: i64, finish: Option<Finish>) {
        let mut q = self.queue.lock().expect("updater queue");
        if let Some(finish) = finish {
            q.finishers.entry(list_id).or_default().push(finish);
        }
        if !q.active.insert(list_id) {
            return;
        }
        q.queue.push_back(list_id);
        if q.running {
            return;
        }
        q.running = true;
        let this = self.clone();
        std::thread::spawn(move || this.drain());
    }

    /// `RefreshAll`: every refreshable visible list, or only those with auto-update on.
    pub fn refresh_all(&self, only_auto: bool) {
        let Ok(db) = Database::open(&self.db_path) else {
            return;
        };
        for list in db.ip_lists(false).unwrap_or_default() {
            if !refreshable(&list) || (only_auto && !list.auto_update) {
                continue;
            }
            self.refresh(list.id, None);
        }
    }

    /// `CheckAutoUpdate`: lists whose interval (at least 30 minutes) passed since their last update or last
    /// attempt; 1.4.5 calls it from a timer.
    pub fn check_auto_update(&self) {
        let Ok(db) = Database::open(&self.db_path) else {
            return;
        };
        let now = now_secs();
        for list in db.ip_lists(false).unwrap_or_default() {
            if !list.auto_update || !refreshable(&list) {
                continue;
            }
            let interval = list.update_interval.max(MIN_MINUTES) * 60;
            let due = {
                let mut q = self.queue.lock().expect("updater queue");
                // A failed attempt waits the interval too.
                let last = list
                    .last_update
                    .max(q.auto_attempts.get(&list.id).copied().unwrap_or(0));
                if now - last < interval {
                    false
                } else {
                    q.auto_attempts.insert(list.id, now);
                    true
                }
            };
            if due {
                self.refresh(list.id, None);
            }
        }
    }

    /// `IsRefreshing`.
    pub fn is_refreshing(&self, list_id: i64) -> bool {
        self.queue
            .lock()
            .expect("updater queue")
            .active
            .contains(&list_id)
    }

    /// `NotifyListsChanged`.
    pub fn notify_lists_changed(&self) {
        (self.listener)(None);
    }

    fn drain(&self) {
        let db = Database::open(&self.db_path);
        loop {
            let list_id = {
                let mut q = self.queue.lock().expect("updater queue");
                match q.queue.pop_front() {
                    Some(id) => id,
                    None => {
                        q.running = false;
                        return;
                    }
                }
            };
            let error = match &db {
                Ok(db) => refresh_one(db, self.fetcher.as_ref(), list_id),
                Err(e) => {
                    let error = t("IP list update failed: %1", &[&e.to_string()]);
                    show_log(&error);
                    e.to_string()
                }
            };
            let done = {
                let mut q = self.queue.lock().expect("updater queue");
                q.active.remove(&list_id);
                q.finishers.remove(&list_id).unwrap_or_default()
            };
            (self.listener)(Some((list_id, error.clone())));
            for finish in done {
                finish(&error);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    struct Fake(Result<Vec<u8>, String>);

    impl Fetcher for Fake {
        fn get(&self, _url: &str) -> Result<Vec<u8>, String> {
            self.0.clone()
        }
    }

    #[test]
    fn parses_imports() {
        assert_eq!(
            parse_import_bytes(b"\xEF\xBB\xBF  <!DOCTYPE html><html>").error,
            "The address returned a web page instead of an IP list"
        );
        assert_eq!(parse_import_bytes(b"# nothing").error, "No addresses found");
        let ok = parse_import_bytes(b"1.1.1.1\nbad\n");
        assert!(ok.error.is_empty());
        assert_eq!(ok.entries, vec![IpListEntry::new("1.1.1.1", 0)]);
        assert_eq!((ok.rejected, ok.samples), (1, vec!["bad".to_owned()]));
        let fake = Fake(Ok(b"8.8.8.8".to_vec()));
        assert_eq!(
            fetch_entries(SourceKind::Manual, "https://x", &fake).error,
            "The list has no source to fetch"
        );
        assert_eq!(
            fetch_entries(SourceKind::Url, "ftp://x/list", &fake).error,
            "The source must be an http(s) URL"
        );
        assert_eq!(
            fetch_entries(SourceKind::Url, "https://example.com/l.txt", &fake).entries,
            vec![IpListEntry::new("8.8.8.8", 0)]
        );
        assert_eq!(
            fetch_entries(
                SourceKind::Url,
                "https://example.com/l.txt",
                &Fake(Err("boom".into()))
            )
            .error,
            "boom"
        );
    }

    fn temp_db(tag: &str) -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "throne-scan-updater-{tag}-{}-{}",
            std::process::id(),
            now_secs()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("throne.db");
        Database::open(&path).unwrap();
        (path, dir)
    }

    #[test]
    fn refreshes_url_lists() {
        let (path, dir) = temp_db("refresh");
        let db = Database::open(&path).unwrap();
        let mut list = IpList {
            name: "remote".into(),
            source_kind: SourceKind::Url,
            source: "https://example.com/list.txt".into(),
            auto_update: true,
            entries: vec![IpListEntry::new("1.1.1.1", 0)],
            ..IpList::default()
        };
        let id = db.add_ip_list(&mut list).unwrap();
        let (tx, rx) = mpsc::channel();
        let events = Arc::new(Mutex::new(Vec::new()));
        let seen = events.clone();
        let updater = IpListUpdater::new(
            path.clone(),
            Arc::new(Fake(Ok(b"9.9.9.9\n10.0.0.0/8 53".to_vec()))),
            Arc::new(move |e| seen.lock().unwrap().push(e)),
        );
        updater.refresh(
            id,
            Some(Box::new(move |e: &str| tx.send(e.to_owned()).unwrap())),
        );
        assert_eq!(rx.recv().unwrap(), "");
        assert_eq!(
            db.ip_list_entries(id, 0, None).unwrap(),
            vec![
                IpListEntry::new("9.9.9.9", 0),
                IpListEntry::new("10.0.0.0/8", 53)
            ]
        );
        let header = db.ip_list_header(id).unwrap().unwrap();
        assert!(header.last_update > 0);
        assert!(header.last_error.is_empty());
        assert_eq!(events.lock().unwrap()[0], Some((id, String::new())));
        assert!(!updater.is_refreshing(id));

        // A failed fetch keeps the entries and records the error.
        let failing = IpListUpdater::new(
            path.clone(),
            Arc::new(Fake(Ok(b"<html></html>".to_vec()))),
            Arc::new(|_| {}),
        );
        let (tx, rx) = mpsc::channel();
        failing.refresh(
            id,
            Some(Box::new(move |e: &str| tx.send(e.to_owned()).unwrap())),
        );
        assert_eq!(
            rx.recv().unwrap(),
            "The address returned a web page instead of an IP list"
        );
        assert_eq!(db.ip_list_entry_count(id).unwrap(), 2);
        assert_eq!(
            db.ip_list_header(id).unwrap().unwrap().last_error,
            "The address returned a web page instead of an IP list"
        );

        // Manual lists cannot be refreshed.
        let (tx, rx) = mpsc::channel();
        failing.refresh(
            1,
            Some(Box::new(move |e: &str| tx.send(e.to_owned()).unwrap())),
        );
        assert_eq!(
            rx.recv().unwrap(),
            "Only lists with a URL source can be updated"
        );
        let (tx, rx) = mpsc::channel();
        failing.refresh(
            999,
            Some(Box::new(move |e: &str| tx.send(e.to_owned()).unwrap())),
        );
        assert_eq!(rx.recv().unwrap(), "The IP list no longer exists");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn auto_update_waits_its_interval() {
        let (path, dir) = temp_db("auto");
        let db = Database::open(&path).unwrap();
        let mut list = IpList {
            name: "auto".into(),
            source_kind: SourceKind::Url,
            source: "https://example.com/list.txt".into(),
            auto_update: true,
            update_interval: 5,
            last_update: now_secs() - 29 * 60,
            ..IpList::default()
        };
        let id = db.add_ip_list(&mut list).unwrap();
        let (tx, rx) = mpsc::channel();
        let updater = IpListUpdater::new(
            path.clone(),
            Arc::new(Fake(Ok(b"1.2.3.4".to_vec()))),
            Arc::new(move |e| {
                let _ = tx.send(e);
            }),
        );
        // Five minutes count as thirty, and 29 have passed.
        updater.check_auto_update();
        assert!(rx.try_recv().is_err());
        list.last_update = now_secs() - 31 * 60;
        db.save_ip_list_header(&list).unwrap();
        updater.check_auto_update();
        assert_eq!(rx.recv().unwrap(), Some((id, String::new())));
        // The attempt itself counts as the last update for the next check.
        updater.check_auto_update();
        assert!(
            rx.recv_timeout(std::time::Duration::from_millis(200))
                .is_err()
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}
