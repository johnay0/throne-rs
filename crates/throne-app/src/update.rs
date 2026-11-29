//! `MainWindow::CheckUpdate`: the newest release with this platform's zip, newer than the running version,
//! with the changelog sections in between. throne-rs releases come from its own repository.

use serde_json::Value;

/// Where releases and the changelog are read.
pub const REPOSITORY: &str = "johnay0/throne-rs";

/// [major, minor, patch, stage, number]; alpha, beta and rc are stages 1–3, below the release itself.
type Version = [i64; 5];
const RELEASE_STAGE: i64 = 4;

/// `parseVersion`: "v1.2.3", "1.2.3-beta.2", "1.2.3-rc1".
pub fn parse_version(text: &str) -> Option<Version> {
    let t = text.trim();
    let t = t.strip_prefix('v').unwrap_or(t);
    let (core, pre) = match t.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (t, None),
    };
    let nums: Vec<i64> = core
        .split('.')
        .map(|n| {
            if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) {
                n.parse().ok()
            } else {
                None
            }
        })
        .collect::<Option<_>>()?;
    let [major, minor, patch] = nums[..] else {
        return None;
    };
    let (stage, number) = match pre {
        None => (RELEASE_STAGE, 0),
        Some(p) => {
            let (name, rest) = ["alpha", "beta", "rc"]
                .iter()
                .find_map(|s| p.strip_prefix(s).map(|r| (*s, r)))?;
            let rest = rest.strip_prefix('.').unwrap_or(rest);
            if !rest.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let rank = match name {
                "alpha" => 1,
                "beta" => 2,
                _ => 3,
            };
            (rank, rest.parse().unwrap_or(0))
        }
    };
    Some([major, minor, patch, stage, number])
}

/// `isNewer`.
pub fn is_newer(current: &str, offered: &str) -> bool {
    match (parse_version(current), parse_version(offered)) {
        (Some(c), Some(o)) => o > c,
        _ => {
            crate::logbuf::push(&format!(
                "Version strings seem to be invalid {current} and {offered}"
            ));
            false
        }
    }
}

/// `releaseNotes`: the sections after the running version up to the offered one; a stable release's own
/// section covers its pre-releases.
pub fn release_notes(changelog: &str, current: &str, target: &str) -> String {
    let (Some(current), Some(offered)) = (parse_version(current), parse_version(target)) else {
        return String::new();
    };
    let with_pre = offered[3] != RELEASE_STAGE;
    let mut sections = Vec::new();
    let mut heading = String::new();
    let mut body: Vec<&str> = Vec::new();
    let mut flush = |heading: &str, body: &[&str]| {
        let text = body.join("\n").trim().to_owned();
        let Some(v) = parse_version(heading) else {
            return;
        };
        if text.is_empty() || v <= current || v > offered || (v[3] != RELEASE_STAGE && !with_pre) {
            return;
        }
        sections.push(format!("#### {heading}\n\n{text}"));
    };
    for line in changelog.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if let Some(h) = line.strip_prefix("#### ") {
            flush(&heading, &body);
            heading = h.trim().to_owned();
            body.clear();
        } else {
            body.push(line);
        }
    }
    flush(&heading, &body);
    sections.join("\n\n")
}

/// This platform's asset name part; `None` where 1.4.5 says "Not official support platform".
pub fn platform_search() -> Option<&'static str> {
    if cfg!(windows) {
        if cfg!(target_arch = "aarch64") {
            Some("windows-arm64")
        } else if cfg!(target_pointer_width = "64") {
            Some("windows64")
        } else {
            Some("windows32")
        }
    } else if cfg!(target_os = "linux") {
        Some(if cfg!(target_arch = "x86_64") {
            "linux-amd64"
        } else {
            "linux-arm64"
        })
    } else if cfg!(target_os = "macos") {
        Some(if cfg!(target_arch = "x86_64") {
            "macos-amd64"
        } else {
            "macos-arm64"
        })
    } else {
        None
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Release {
    pub tag: String,
    pub html_url: String,
    pub download_url: String,
    pub prerelease: bool,
}

/// The first release (newest first) with a `.zip` asset naming `search`; pre-releases only with `allow_beta`.
pub fn pick_release(releases: &Value, search: &str, allow_beta: bool) -> Option<Release> {
    for r in releases.as_array()? {
        let pre = r["prerelease"].as_bool().unwrap_or(false);
        if pre && !allow_beta {
            continue;
        }
        for a in r["assets"].as_array().into_iter().flatten() {
            let name = a["name"].as_str().unwrap_or_default();
            if name.contains(search) && name.rsplit('.').next() == Some("zip") {
                return Some(Release {
                    tag: r["tag_name"].as_str().unwrap_or_default().to_owned(),
                    html_url: r["html_url"].as_str().unwrap_or_default().to_owned(),
                    download_url: a["browser_download_url"]
                        .as_str()
                        .unwrap_or_default()
                        .to_owned(),
                    prerelease: pre,
                });
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert_eq!(parse_version("v1.4.5"), Some([1, 4, 5, 4, 0]));
        assert_eq!(parse_version("1.5.0-beta.2"), Some([1, 5, 0, 2, 2]));
        assert_eq!(parse_version("1.5.0-rc1"), Some([1, 5, 0, 3, 1]));
        assert_eq!(parse_version("1.5"), None);
        assert!(is_newer("1.0.0", "1.0.1"));
        assert!(is_newer("1.0.0-rc.1", "1.0.0"));
        assert!(!is_newer("1.0.0", "1.0.0-rc.2"));
    }

    #[test]
    fn notes_and_releases() {
        let log = "# Changes\n#### 1.0.2\nfix b\n#### 1.0.2-beta.1\nbeta\n#### 1.0.1\nfix a\n#### 1.0.0\nfirst\n";
        assert_eq!(
            release_notes(log, "1.0.0", "1.0.2"),
            "#### 1.0.2\n\nfix b\n\n#### 1.0.1\n\nfix a"
        );
        assert!(release_notes(log, "1.0.0", "1.0.2-beta.1").contains("beta"));
        let releases = serde_json::json!([
            {"tag_name": "v1.1.0-beta.1", "prerelease": true, "html_url": "u0",
             "assets": [{"name": "Throne-1.1.0-beta.1-linux-amd64.zip", "browser_download_url": "d0"}]},
            {"tag_name": "v1.0.1", "prerelease": false, "html_url": "u1",
             "assets": [{"name": "Throne-1.0.1-linux-amd64.zip.sha256", "browser_download_url": "x"},
                        {"name": "Throne-1.0.1-linux-amd64.zip", "browser_download_url": "d1"}]}
        ]);
        let r = pick_release(&releases, "linux-amd64", false).unwrap();
        assert_eq!((r.tag.as_str(), r.download_url.as_str()), ("v1.0.1", "d1"));
        assert!(
            pick_release(&releases, "linux-amd64", true)
                .unwrap()
                .prerelease
        );
        assert!(pick_release(&releases, "macos-arm64", true).is_none());
    }
}
