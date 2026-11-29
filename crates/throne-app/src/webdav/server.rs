//! A small in-memory WebDAV server for the tests: MKCOL, PROPFIND (Depth 0 and 1), PUT, GET and DELETE,
//! with ETags, `If-Match` / `If-None-Match`, Basic auth and injected redirects and conflicts.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

#[derive(Default)]
pub struct State {
    /// Decoded path → (content, ETag number).
    pub files: BTreeMap<String, (Vec<u8>, u64)>,
    /// Decoded collection paths with their trailing slash; "/" always exists.
    pub dirs: BTreeSet<String>,
    /// The `Authorization` value required, if any.
    pub auth: Option<String>,
    pub weak_etags: bool,
    /// Decoded path → `Location` answered with a 302.
    pub redirects: HashMap<String, String>,
    /// The next this many conditional PUTs get a 412.
    pub conflicts: usize,
    /// MKCOL answers 403 instead of 405 on an existing collection.
    pub mkcol_forbidden: bool,
    /// One line per request: "METHOD /path" and the conditional or auth headers it carried.
    pub log: Vec<String>,
    etag_seq: u64,
}

pub struct Server {
    pub port: u16,
    pub state: Arc<Mutex<State>>,
}

impl Server {
    pub fn start() -> Self {
        Self::start_on(0)
    }

    pub fn start_on(port: u16) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", port)).expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let mut state = State::default();
        state.dirs.insert("/".into());
        let state = Arc::new(Mutex::new(state));
        let shared = state.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let state = shared.clone();
                std::thread::spawn(move || {
                    let _ = handle(stream, &state);
                });
            }
        });
        Self { port, state }
    }

    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    pub fn with<R>(&self, f: impl FnOnce(&mut State) -> R) -> R {
        f(&mut self.state.lock().expect("state"))
    }
}

impl State {
    pub fn put_file(&mut self, path: &str, data: &[u8]) {
        self.etag_seq += 1;
        self.files
            .insert(path.to_owned(), (data.to_vec(), self.etag_seq));
    }

    fn etag(&self, n: u64) -> String {
        if self.weak_etags {
            format!("W/\"{n}\"")
        } else {
            format!("\"{n}\"")
        }
    }
}

fn decode(s: &str) -> String {
    super::percent_decode(s)
}

fn encode_path(path: &str) -> String {
    path.split('/')
        .map(super::percent_encode)
        .collect::<Vec<_>>()
        .join("/")
}

fn parent(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    match trimmed.rfind('/') {
        Some(i) => trimmed[..=i].to_owned(),
        None => "/".into(),
    }
}

fn handle(stream: TcpStream, state: &Arc<Mutex<State>>) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_owned();
    let target = parts.next().unwrap_or_default().to_owned();
    let mut headers = HashMap::new();
    loop {
        let mut h = String::new();
        reader.read_line(&mut h)?;
        let h = h.trim_end();
        if h.is_empty() {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            headers.insert(k.trim().to_lowercase(), v.trim().to_owned());
        }
    }
    let mut body = Vec::new();
    if let Some(len) = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
    {
        body.resize(len, 0);
        reader.read_exact(&mut body)?;
    } else if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.eq_ignore_ascii_case("chunked"))
    {
        loop {
            let mut size = String::new();
            reader.read_line(&mut size)?;
            let n = usize::from_str_radix(size.trim(), 16).unwrap_or(0);
            let mut chunk = vec![0; n + 2];
            reader.read_exact(&mut chunk)?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..n]);
        }
    }
    let path = decode(target.split('?').next().unwrap_or("/"));
    let (status, extra, out) = respond(
        &mut state.lock().expect("state"),
        &method,
        &path,
        &headers,
        body,
    );
    let mut w = stream;
    let mut head = format!(
        "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n",
        out.len()
    );
    for (k, v) in extra {
        head += &format!("{k}: {v}\r\n");
    }
    head += "\r\n";
    w.write_all(head.as_bytes())?;
    w.write_all(&out)?;
    w.flush()
}

type Reply = (u16, Vec<(&'static str, String)>, Vec<u8>);

fn respond(
    s: &mut State,
    method: &str,
    path: &str,
    headers: &HashMap<String, String>,
    body: Vec<u8>,
) -> Reply {
    let mut line = format!("{method} {path}");
    for h in ["if-match", "if-none-match", "depth"] {
        if let Some(v) = headers.get(h) {
            line += &format!(" {h}={v}");
        }
    }
    if headers.contains_key("transfer-encoding") {
        line += " chunked";
    }
    if headers.contains_key("authorization") {
        line += " auth";
    }
    s.log.push(line);
    if let Some(auth) = &s.auth
        && headers.get("authorization") != Some(auth)
    {
        return (
            401,
            vec![("WWW-Authenticate", "Basic realm=\"t\"".into())],
            Vec::new(),
        );
    }
    if let Some(location) = s.redirects.get(path) {
        return (302, vec![("Location", location.clone())], Vec::new());
    }
    let as_dir = if path.ends_with('/') {
        path.to_owned()
    } else {
        format!("{path}/")
    };
    match method {
        "MKCOL" => {
            if s.dirs.contains(&as_dir) {
                return (if s.mkcol_forbidden { 403 } else { 405 }, vec![], vec![]);
            }
            if s.files.contains_key(path.trim_end_matches('/')) {
                return (405, vec![], vec![]);
            }
            if !s.dirs.contains(&parent(&as_dir)) {
                return (409, vec![], vec![]);
            }
            s.dirs.insert(as_dir);
            (201, vec![], vec![])
        }
        "PROPFIND" => {
            let depth = headers.get("depth").map_or("1", String::as_str);
            let mut out = String::from(
                r#"<?xml version="1.0" encoding="utf-8"?><D:multistatus xmlns:D="DAV:">"#,
            );
            let dir_entry = |p: &str| {
                format!(
                    "<D:response><D:href>{}</D:href><D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>",
                    encode_path(p)
                )
            };
            let file_entry = |p: &str, size: usize, etag: &str| {
                format!(
                    "<D:response><D:href>{}</D:href><D:propstat><D:prop><D:resourcetype/><D:getcontentlength>{size}</D:getcontentlength><D:getlastmodified>Sun, 29 Nov 2026 10:00:00 GMT</D:getlastmodified><D:getetag>{etag}</D:getetag></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>",
                    encode_path(p)
                )
            };
            if s.dirs.contains(&as_dir) {
                out += &dir_entry(&as_dir);
                if depth == "1" {
                    for d in s
                        .dirs
                        .iter()
                        .filter(|d| *d != &as_dir && parent(d) == as_dir)
                    {
                        out += &dir_entry(d);
                    }
                    for (f, (data, n)) in s.files.iter().filter(|(f, _)| parent(f) == as_dir) {
                        out += &file_entry(f, data.len(), &s.etag(*n));
                    }
                }
            } else if let Some((data, n)) = s.files.get(path) {
                out += &file_entry(path, data.len(), &s.etag(*n));
            } else {
                return (404, vec![], vec![]);
            }
            out += "</D:multistatus>";
            (
                207,
                vec![("Content-Type", "application/xml; charset=utf-8".into())],
                out.into_bytes(),
            )
        }
        "PUT" => {
            if !s.dirs.contains(&parent(path)) {
                return (409, vec![], vec![]);
            }
            let current = s.files.get(path).map(|(_, n)| s.etag(*n));
            let if_match = headers.get("if-match");
            let if_none = headers.get("if-none-match");
            if (if_match.is_some() || if_none.is_some()) && s.conflicts > 0 {
                s.conflicts -= 1;
                return (412, vec![], vec![]);
            }
            if let Some(m) = if_match
                && current.as_ref() != Some(m)
            {
                return (412, vec![], vec![]);
            }
            if if_none.is_some_and(|v| v == "*") && current.is_some() {
                return (412, vec![], vec![]);
            }
            let existed = current.is_some();
            s.put_file(path, &body);
            let etag = s.etag(s.etag_seq);
            (
                if existed { 204 } else { 201 },
                vec![("ETag", etag)],
                vec![],
            )
        }
        "GET" => match s.files.get(path) {
            Some((data, n)) => (200, vec![("ETag", s.etag(*n))], data.clone()),
            None => (404, vec![], vec![]),
        },
        "DELETE" => match s.files.remove(path) {
            Some(_) => (204, vec![], vec![]),
            None => (404, vec![], vec![]),
        },
        _ => (405, vec![], vec![]),
    }
}
