use super::server::Server;
use super::*;

fn config(server: &Server) -> Config {
    Config {
        server: format!("{}/dav/", server.url()),
        user: "me".into(),
        pass: "secret".into(),
        path: "Backups/Throne PC".into(),
        device_id: "dev-1".into(),
        device_name: "Box".into(),
        ..Config::default()
    }
}

fn auth_server() -> Server {
    let server = Server::start();
    server.with(|s| {
        use base64::Engine as _;
        s.auth = Some(format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("me:secret")
        ));
        s.dirs.insert("/dav/".into());
    });
    server
}

const FOLDER: &str = "/dav/Backups/Throne PC/";

fn index(server: &Server) -> Value {
    server.with(|s| {
        serde_json::from_slice(&s.files[&format!("{FOLDER}{INDEX_NAME}")].0).expect("index json")
    })
}

fn archive(dir: &Path, data: &[u8]) -> std::path::PathBuf {
    let path = dir.join("local.thrbackup");
    std::fs::write(&path, data).unwrap();
    path
}

fn temp_dir(name: &str) -> std::path::PathBuf {
    let dir =
        std::env::temp_dir().join(format!("throne-webdav-{name}-{}", crate::backup::uuid_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[tokio::test]
async fn upload_list_download_delete_round_trip() {
    let server = auth_server();
    let cfg = config(&server);
    let dir = temp_dir("round");
    test(&cfg).await.expect("test creates the folder");
    assert!(server.with(|s| s.dirs.contains("/dav/Backups/") && s.dirs.contains(FOLDER)));

    let data = b"THRN archive bytes".repeat(10_000);
    let parts = vec!["profiles".to_owned(), "settings".to_owned()];
    let up = upload(&cfg, &archive(&dir, &data), &parts)
        .await
        .expect("upload");
    assert!(up.index_warning.is_empty(), "{}", up.index_warning);
    assert!(up.file_name.starts_with("throne_backup_1.4.5_"));
    assert!(up.file_name.ends_with(".thrbackup"));
    assert!(name_stamp(&up.file_name).is_some());
    assert_eq!(
        server.with(|s| s.files[&format!("{FOLDER}{}", up.file_name)].0.clone()),
        data
    );
    // Sent with a Content-Length, as 1.4.5 sends it.
    assert!(server.with(|s| s.log.iter().all(|l| !l.contains("chunked"))));
    // The first index write may not overwrite one written meanwhile.
    assert!(server.with(|s| {
        s.log
            .iter()
            .any(|l| l.starts_with(&format!("PUT {FOLDER}{INDEX_NAME} if-none-match=*")))
    }));

    let idx = index(&server);
    assert_eq!(idx["format"], 1);
    let rec = &idx["backups"][0];
    assert_eq!(rec["file"], up.file_name.as_str());
    assert_eq!(rec["size"], data.len());
    assert_eq!(rec["sha256"], hex(&Sha256::digest(&data)).as_str());
    assert_eq!(rec["device_id"], "dev-1");
    assert_eq!(rec["device_name"], "Box");
    assert_eq!(rec["platform"], crate::backup::kernel_type());
    assert_eq!(rec["app_version"], "1.4.5");
    assert_eq!(rec["parts"], json!(["profiles", "settings"]));
    assert!(iso_date(rec.get("created_at")).is_some());
    assert!(rec["created_at"].as_str().unwrap().ends_with('Z'));

    // A second upload: the index is rewritten under If-Match.
    let up2 = upload(&cfg, &archive(&dir, b"second"), &parts)
        .await
        .expect("upload 2");
    assert!(up2.index_warning.is_empty());
    assert!(server.with(|s| {
        s.log
            .iter()
            .any(|l| l.starts_with(&format!("PUT {FOLDER}{INDEX_NAME} if-match=\"")))
    }));
    assert_eq!(index(&server)["backups"].as_array().unwrap().len(), 2);

    let listed = list(&cfg).await.expect("list");
    assert!(listed.index_warning.is_empty());
    assert_eq!(listed.entries.len(), 2);
    let entry = listed
        .entries
        .iter()
        .find(|e| e.file == up.file_name)
        .unwrap()
        .clone();
    assert!(entry.indexed);
    assert_eq!(entry.device_name, "Box");
    assert_eq!(entry.size, data.len() as i64);
    assert_eq!(entry.parts, parts);

    let out = dir.join("downloaded");
    download(&cfg, &entry, &out).await.expect("download");
    assert_eq!(std::fs::read(&out).unwrap(), data);

    let deleted = delete(&cfg, &entry).await.expect("delete");
    assert!(deleted.index_warning.is_empty());
    assert!(!server.with(|s| s.files.contains_key(&format!("{FOLDER}{}", up.file_name))));
    let idx = index(&server);
    assert_eq!(idx["backups"].as_array().unwrap().len(), 1);
    assert_eq!(idx["backups"][0]["file"], up2.file_name.as_str());
    let listed = list(&cfg).await.expect("list");
    assert_eq!(listed.entries.len(), 1);

    // Deleting what is already gone still drops its record.
    delete(&cfg, &entry).await.expect("404 is fine");
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn index_keeps_foreign_keys_and_drops_missing_files() {
    let server = auth_server();
    let cfg = config(&server);
    test(&cfg).await.unwrap();
    let kept = "throne_backup_android_20260101_101010_abcd.thrbackup";
    server.with(|s| {
        s.put_file(&format!("{FOLDER}{kept}"), b"android");
        let index = json!({
            "format": 1,
            "owner": "android",
            "backups": [
                {"file": "gone.thrbackup", "created_at": "2026-02-01T00:00:00Z"},
                {"file": kept, "created_at": "2026-01-01T10:10:10Z", "device_name": "Phone", "platform": "android", "size": 7},
                {"file": kept, "created_at": "2025-01-01T00:00:00Z", "device_name": "Duplicate"},
                "junk",
            ],
        });
        s.put_file(&format!("{FOLDER}{INDEX_NAME}"), index.to_string().as_bytes());
    });
    let dir = temp_dir("foreign");
    let up = upload(&cfg, &archive(&dir, b"pc"), &[]).await.unwrap();
    let idx = index(&server);
    assert_eq!(idx["owner"], "android");
    let files: Vec<&str> = idx["backups"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b["file"].as_str().unwrap())
        .collect();
    assert_eq!(files, [up.file_name.as_str(), kept]);
    assert_eq!(idx["backups"][1]["device_name"], "Phone");

    let listed = list(&cfg).await.unwrap();
    assert_eq!(listed.entries[1].device_name, "Phone");
    assert_eq!(listed.entries[1].platform, "android");
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn index_conflicts_retry_then_write_unconditionally() {
    let server = auth_server();
    let cfg = config(&server);
    test(&cfg).await.unwrap();
    let dir = temp_dir("conflict");
    upload(&cfg, &archive(&dir, b"one"), &[]).await.unwrap();

    server.with(|s| {
        s.conflicts = 3;
        s.log.clear();
    });
    let up = upload(&cfg, &archive(&dir, b"two"), &[]).await.unwrap();
    assert!(up.index_warning.is_empty(), "{}", up.index_warning);
    let index_puts: Vec<String> = server.with(|s| {
        s.log
            .iter()
            .filter(|l| l.starts_with(&format!("PUT {FOLDER}{INDEX_NAME}")))
            .cloned()
            .collect()
    });
    assert_eq!(index_puts.len(), 4, "{index_puts:?}");
    assert!(index_puts[..3].iter().all(|l| l.contains("if-match=")));
    assert!(!index_puts[3].contains("if-"));
    assert_eq!(index(&server)["backups"].as_array().unwrap().len(), 2);

    // Weak ETags are not used for If-Match.
    server.with(|s| {
        s.weak_etags = true;
        s.log.clear();
    });
    upload(&cfg, &archive(&dir, b"three"), &[]).await.unwrap();
    let put = server.with(|s| {
        s.log
            .iter()
            .find(|l| l.starts_with(&format!("PUT {FOLDER}{INDEX_NAME}")))
            .cloned()
            .unwrap()
    });
    assert!(!put.contains("if-"), "{put}");
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn newer_index_format_is_left_alone() {
    let server = auth_server();
    let cfg = config(&server);
    test(&cfg).await.unwrap();
    let newer = json!({"format": 2, "backups": []}).to_string();
    server.with(|s| s.put_file(&format!("{FOLDER}{INDEX_NAME}"), newer.as_bytes()));
    let dir = temp_dir("format");
    let up = upload(&cfg, &archive(&dir, b"x"), &[]).await.unwrap();
    assert!(up.index_warning.is_empty());
    assert_eq!(
        up.log,
        [
            "[Backup] The WebDAV backup list uses format 2, newer than this Throne writes; left it unchanged."
        ]
    );
    assert_eq!(
        index(&server),
        serde_json::from_str::<Value>(&newer).unwrap()
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn unindexed_files_and_unreadable_index() {
    let server = auth_server();
    let cfg = config(&server);
    test(&cfg).await.unwrap();
    server.with(|s| {
        s.put_file(
            &format!("{FOLDER}throne_backup_x_20250102_030405_0000.thrbackup"),
            b"a",
        );
        s.put_file(&format!("{FOLDER}manual copy.thrbackup"), b"bb");
        s.put_file(&format!("{FOLDER}notes.txt"), b"ignored");
        s.put_file(&format!("{FOLDER}{INDEX_NAME}"), b"{not json");
    });
    let listed = list(&cfg).await.unwrap();
    assert!(listed.index_warning.is_empty());
    assert_eq!(listed.entries.len(), 2);
    for e in &listed.entries {
        assert!(!e.indexed);
        assert_eq!(e.device_name, "Unknown device");
        // getlastmodified wins over the name's stamp.
        assert_eq!(iso_string(e.created_at.unwrap()), "2026-11-29T10:00:00Z");
    }
    assert!(
        listed
            .entries
            .iter()
            .any(|e| e.file == "manual copy.thrbackup" && e.size == 2)
    );

    // An index the server refuses is a warning, not a failure.
    server.with(|s| {
        s.redirects
            .insert(format!("{FOLDER}{INDEX_NAME}"), "ftp://elsewhere/x".into());
    });
    let listed = list(&cfg).await.unwrap();
    assert_eq!(listed.entries.len(), 2);
    assert_eq!(
        listed.index_warning,
        "The server redirected to ftp://elsewhere/x; check the server URL."
    );
}

#[tokio::test]
async fn empty_or_missing_folder_lists_nothing() {
    let server = auth_server();
    let cfg = config(&server);
    let listed = list(&cfg).await.unwrap();
    assert!(listed.entries.is_empty());
    test(&cfg).await.unwrap();
    assert!(list(&cfg).await.unwrap().entries.is_empty());
}

#[tokio::test]
async fn download_checks_size_and_hash() {
    let server = auth_server();
    let cfg = config(&server);
    test(&cfg).await.unwrap();
    let dir = temp_dir("check");
    let up = upload(&cfg, &archive(&dir, b"original"), &[])
        .await
        .unwrap();
    server.with(|s| s.put_file(&format!("{FOLDER}{}", up.file_name), b"replaced"));
    let entry = list(&cfg).await.unwrap().entries.remove(0);
    let out = dir.join("dl");
    assert_eq!(
        download(&cfg, &entry, &out).await.unwrap_err(),
        "The downloaded backup does not match the backup list; it may have been replaced or damaged."
    );
    assert!(!out.exists());

    // Without an index there is nothing to check against.
    let loose = Entry {
        file: up.file_name.clone(),
        ..Entry::default()
    };
    download(&cfg, &loose, &out).await.unwrap();
    assert_eq!(std::fs::read(&out).unwrap(), b"replaced");

    let missing = Entry {
        file: "nope.thrbackup".into(),
        ..Entry::default()
    };
    assert_eq!(
        download(&cfg, &missing, &out).await.unwrap_err(),
        "Not found."
    );
    assert!(!out.exists());
    let unsafe_entry = Entry {
        file: "../x.thrbackup".into(),
        ..Entry::default()
    };
    assert_eq!(
        download(&cfg, &unsafe_entry, &out).await.unwrap_err(),
        "The backup's file name is not safe to use."
    );
    assert_eq!(
        delete(&cfg, &unsafe_entry).await.unwrap_err(),
        "The backup's file name is not safe to use."
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn redirects_drop_credentials_across_origins() {
    let server = auth_server();
    let cfg = config(&server);
    test(&cfg).await.unwrap();
    let other = Server::start();
    other.with(|s| {
        s.dirs.insert("/elsewhere/".into());
        s.put_file("/elsewhere/index.json", br#"{"format":1,"backups":[]}"#);
    });
    server.with(|s| {
        s.put_file(&format!("{FOLDER}a.thrbackup"), b"a");
        s.redirects.insert(
            format!("{FOLDER}{INDEX_NAME}"),
            format!("{}/elsewhere/index.json", other.url()),
        );
    });
    let listed = list(&cfg).await.unwrap();
    assert!(listed.index_warning.is_empty(), "{}", listed.index_warning);
    assert!(other.with(|s| s.log.iter().all(|l| !l.contains("auth"))));

    // A same-origin redirect keeps them.
    server.with(|s| {
        s.redirects.insert(
            format!("{FOLDER}{INDEX_NAME}"),
            format!("{FOLDER}moved.json"),
        );
        s.put_file(&format!("{FOLDER}moved.json"), br#"{"backups":[]}"#);
        s.log.clear();
    });
    assert!(list(&cfg).await.unwrap().index_warning.is_empty());
    assert!(server.with(|s| {
        s.log
            .iter()
            .any(|l| l.starts_with(&format!("GET {FOLDER}moved.json")) && l.ends_with("auth"))
    }));

    // Endless redirects end after five hops with the redirect itself.
    server.with(|s| {
        s.redirects.insert(
            format!("{FOLDER}{INDEX_NAME}"),
            format!("{FOLDER}{INDEX_NAME}"),
        );
        s.log.clear();
    });
    let listed = list(&cfg).await.unwrap();
    assert!(
        listed
            .index_warning
            .starts_with("The server redirected to ")
    );
    assert_eq!(
        server.with(|s| s.log.iter().filter(|l| l.starts_with("GET")).count()),
        6
    );
}

#[tokio::test]
async fn failures_read_as_1_4_5_words_them() {
    let server = auth_server();
    let mut cfg = config(&server);
    cfg.pass = "wrong".into();
    assert_eq!(test(&cfg).await.unwrap_err(), "Wrong username or password.");

    cfg = config(&server);
    server.with(|s| {
        s.mkcol_forbidden = true;
        s.dirs.remove("/dav/");
    });
    assert_eq!(
        test(&cfg).await.unwrap_err(),
        "Could not create the folder on the server: HTTP 409"
    );
    server.with(|s| {
        s.dirs.insert("/dav/".into());
    });
    test(&cfg).await.unwrap();
    // A parent that exists but answers MKCOL with 403 is still fine.
    server.with(|s| {
        s.dirs.remove(FOLDER);
    });
    test(&cfg).await.unwrap();
    assert!(server.with(|s| s.dirs.contains(FOLDER)));

    let mut empty = cfg.clone();
    empty.server = "  ".into();
    assert_eq!(
        test(&empty).await.unwrap_err(),
        "Enter the WebDAV server URL in the WebDAV settings."
    );
    for bad in ["ftp://host/", "cloud.example.com/dav", "http://"] {
        empty.server = bad.into();
        assert_eq!(
            test(&empty).await.unwrap_err(),
            "The WebDAV server URL must start with http:// or https://.",
            "{bad}"
        );
    }
    let mut proxied = cfg.clone();
    proxied.proxy_error = "Request with proxy but no profile started.".into();
    assert_eq!(
        test(&proxied).await.unwrap_err(),
        "Request with proxy but no profile started."
    );

    // Nothing listens on a port just freed.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut refused = cfg.clone();
    refused.server = format!("http://127.0.0.1:{port}/");
    assert_eq!(test(&refused).await.unwrap_err(), "Connection refused");
}

#[tokio::test]
async fn proxy_requests_go_through_the_mixed_inbound() {
    // The "proxy" is the test server itself, which then sees absolute-form request targets.
    let server = Server::start();
    let proxy = Server::start();
    let mut cfg = Config {
        server: "http://webdav.invalid/".into(),
        ..Config::default()
    };
    cfg.proxy = Some(proxy.url());
    let _ = test(&cfg).await;
    assert!(proxy.with(|s| s.log.iter().any(|l| l.contains("webdav.invalid"))));
    assert!(server.with(|s| s.log.is_empty()));
}

#[test]
fn mixed_inbound_follows_request_uses_mixed_inbound() {
    let mut settings = throne_model::Settings::default();
    let inputs = |s: &throne_model::Settings, use_proxy, running, tun| {
        mixed_inbound(&ProxyInputs {
            settings: s,
            use_proxy,
            system_proxy: false,
            tun,
            running,
        })
    };
    assert_eq!(inputs(&settings, false, false, false), Ok(None));
    assert_eq!(
        inputs(&settings, true, false, false),
        Err("Request with proxy but no profile started.".into())
    );
    settings.inbound_address = "0.0.0.0".into();
    settings.inbound_socks_port = 2080;
    assert_eq!(
        inputs(&settings, true, true, false),
        Ok(Some("http://127.0.0.1:2080".into()))
    );
    settings.disable_mixed_inbound = true;
    assert_eq!(
        inputs(&settings, true, true, false),
        Err("Request with proxy but the mixed inbound is disabled and Tun mode is off.".into())
    );
    assert_eq!(inputs(&settings, true, true, true), Ok(None));
}

#[test]
fn listing_parse() {
    let folder = Url::parse("https://h/dav/My%20Folder/").unwrap();
    let xml = r#"<?xml version="1.0"?>
<multistatus xmlns="DAV:" xmlns:x="urn:x">
 <response><href>/dav/My%20Folder/</href><propstat><prop><resourcetype><collection/></resourcetype></prop></propstat></response>
 <response><href>/dav/My Folder</href><propstat><prop><resourcetype/></prop></propstat></response>
 <response><href>https://h/dav/My%20Folder/a%20b.THRBACKUP</href><propstat><prop><getcontentlength> 12 </getcontentlength><getlastmodified>Mon, 02 Mar 2026 04:05:06 GMT</getlastmodified></prop></propstat></response>
 <response><href>c.thrbackup</href><propstat><prop><getcontentlength>x</getcontentlength></prop></propstat></response>
 <response><href>/dav/My%20Folder/c.thrbackup</href></response>
 <response><href>/dav/My%20Folder/sub/</href></response>
 <response><href>/dav/My%20Folder/d.thrbackup</href><propstat><prop><resourcetype><collection/></resourcetype></prop></propstat></response>
 <response><href>/dav/My%20Folder/notes.txt</href></response>
 <response><href>/dav/My%20Folder/..%5Cevil.thrbackup</href></response>
 <x:response><x:href>/dav/My%20Folder/other-ns.thrbackup</x:href></x:response>
</multistatus>"#;
    let files = parse_listing(xml.as_bytes(), &folder).unwrap();
    let names: Vec<&str> = files.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names, ["a b.THRBACKUP", "c.thrbackup"]);
    assert_eq!(files[0].size, 12);
    assert_eq!(
        iso_string(files[0].modified.unwrap()),
        "2026-03-02T04:05:06Z"
    );
    assert_eq!(files[1].size, -1);
    assert!(files[1].modified.is_none());

    assert!(parse_listing(b"<html/>", &folder).is_none());
    assert!(parse_listing(b"<d:multistatus xmlns:d=\"DAV:\">", &folder).is_none());
    assert_eq!(
        parse_listing(b"<d:multistatus xmlns:d=\"DAV:\"/>", &folder),
        Some(vec![])
    );
}

#[test]
fn urls_names_and_dates() {
    let cfg = Config {
        server: " https://user:pw@cloud.example.com:8443/remote.php/dav/files/me?x=1#f ".into(),
        path: "/a b//c%/".into(),
        ..Config::default()
    };
    let s = Session::new(&cfg).unwrap();
    assert_eq!(
        s.folder.as_str(),
        "https://cloud.example.com:8443/remote.php/dav/files/me/a%20b/c%25/"
    );
    assert_eq!(
        s.collection(1).as_str(),
        "https://cloud.example.com:8443/remote.php/dav/files/me/a%20b/"
    );
    assert_eq!(
        s.file("x y.thrbackup").as_str(),
        "https://cloud.example.com:8443/remote.php/dav/files/me/a%20b/c%25/x%20y.thrbackup"
    );
    assert!(s.auth.is_none());
    let default = Session::new(&Config {
        server: "http://h".into(),
        user: "u".into(),
        ..Config::default()
    })
    .unwrap();
    assert_eq!(default.folder.as_str(), "http://h/Throne/");
    assert_eq!(default.auth.as_deref(), Some("Basic dTo="));

    assert!(safe_file_name("a.ThrBackup"));
    assert!(!safe_file_name(".thrbackup/"));
    assert!(!safe_file_name("a\\b.thrbackup"));
    assert!(!safe_file_name("a.zip"));

    let name = new_file_name(
        DateTime::parse_from_rfc3339("2026-11-29T01:02:03Z")
            .unwrap()
            .with_timezone(&Utc),
    );
    assert!(
        name.starts_with("throne_backup_1.4.5_20261129_010203_"),
        "{name}"
    );
    assert_eq!(
        name.len(),
        "throne_backup_1.4.5_20261129_010203_abcd.thrbackup".len()
    );
    assert_eq!(
        iso_string(name_stamp(&name).unwrap()),
        "2026-11-29T01:02:03Z"
    );
    assert!(name_stamp("x_20261399_010203.thrbackup").is_none());

    assert_eq!(
        iso_string(http_date("Sun, 06 Nov 1994 08:49:37 GMT").unwrap()),
        "1994-11-06T08:49:37Z"
    );
    assert_eq!(
        iso_string(http_date("Sun, 06 Nov 1994 10:49:37 +0200").unwrap()),
        "1994-11-06T08:49:37Z"
    );
    assert!(http_date("yesterday").is_none());
    assert_eq!(
        iso_string(iso_date(Some(&json!("2026-01-02T03:04:05.678+01:00"))).unwrap()),
        "2026-01-02T02:04:05Z"
    );
    assert!(iso_date(Some(&json!(5))).is_none());

    let mut order = [
        None,
        iso_date(Some(&json!("2026-01-01T00:00:00Z"))),
        iso_date(Some(&json!("2026-06-01T00:00:00Z"))),
    ];
    order.sort_by(|a, b| newer(*a, *b));
    assert_eq!(order[0].unwrap().format("%m").to_string(), "06");
    assert!(order[2].is_none());
}

#[test]
fn index_entries_and_failure_texts() {
    let entry = entry_from_json(
        json!({"file": "a.thrbackup", "size": 10.0, "sha256": "AB".repeat(32), "parts": ["otp", 1], "device_name": 3})
            .as_object()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(entry.size, 10);
    assert_eq!(entry.sha256, "ab".repeat(32));
    assert_eq!(entry.parts, ["otp"]);
    assert_eq!(entry.device_name, "");
    assert!(entry.indexed);
    let odd = entry_from_json(
        json!({"file": "a.thrbackup", "size": -1, "sha256": "xyz"})
            .as_object()
            .unwrap(),
    )
    .unwrap();
    assert_eq!((odd.size, odd.sha256.as_str()), (-1, ""));
    assert!(entry_from_json(json!({"file": "../a.thrbackup"}).as_object().unwrap()).is_none());

    let r = |status, location: &str| Response {
        status,
        location: location.into(),
        ..Response::default()
    };
    assert_eq!(failure(&r(401, "")), "Wrong username or password.");
    assert_eq!(failure(&r(403, "")), "Permission denied.");
    assert_eq!(failure(&r(404, "")), "Not found.");
    assert_eq!(failure(&r(507, "")), "Server error (HTTP 507).");
    assert_eq!(failure(&r(409, "")), "HTTP 409");
    assert_eq!(
        failure(&r(301, "")),
        "The server answered with a redirect (HTTP 301); check the server URL."
    );
    assert_eq!(
        failure(&r(302, " https://x/\n y ")),
        "The server redirected to https://x/ y; check the server URL."
    );
    assert_eq!(json_int(Some(&json!(2)), 1), 2);
    assert_eq!(json_int(Some(&json!("2")), 1), 1);
    assert_eq!(json_int(None, 1), 1);
}

#[tokio::test]
async fn oversized_index_is_refused() {
    let server = auth_server();
    let cfg = config(&server);
    test(&cfg).await.unwrap();
    server.with(|s| {
        s.put_file(&format!("{FOLDER}a.thrbackup"), b"a");
        s.put_file(
            &format!("{FOLDER}{INDEX_NAME}"),
            &vec![b' '; (INDEX_MAX_BYTES + 1) as usize],
        );
    });
    assert_eq!(
        list(&cfg).await.unwrap().index_warning,
        "The server sent more than 4 MB."
    );
}

/// A server for trying the window by hand or in screenshots: `WEBDAV_SERVE_PORT=8765 cargo test -p
/// throne-app webdav::tests::serve -- --ignored`; `WEBDAV_SERVE_AUTH=user:pass` requires those.
#[test]
#[ignore = "serves until killed"]
fn serve() {
    let port = std::env::var("WEBDAV_SERVE_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(8765);
    let server = Server::start_on(port);
    if let Ok(auth) = std::env::var("WEBDAV_SERVE_AUTH") {
        use base64::Engine as _;
        server.with(|s| {
            s.auth = Some(format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(auth)
            ));
        });
    }
    eprintln!("WebDAV test server on {}", server.url());
    loop {
        std::thread::park();
    }
}

#[tokio::test]
async fn a_silent_server_times_out() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let held: Vec<_> = listener.incoming().take(1).collect();
        std::thread::sleep(Duration::from_secs(5));
        drop(held);
    });
    let session = Session::new(&Config {
        server: format!("http://127.0.0.1:{port}/"),
        ..Config::default()
    })
    .unwrap();
    let mut request = Request::new(Method::GET, session.folder.clone());
    request.timeout = Duration::from_millis(300);
    let started = Instant::now();
    let response = session.send(&mut request).await;
    assert_eq!(response.error, "The server did not answer in time.");
    assert!(started.elapsed() < Duration::from_secs(3));
}
