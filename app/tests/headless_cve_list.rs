//! #2090: the CVE List from an archive on disk, and what `tech` and `scan`
//! then say of a server that names its version. The archive is made here, of
//! made-up records; nothing is downloaded.

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!("wp-cve-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Dir(dir)
    }

    fn run(&self, args: &[&str]) -> (i32, String, String) {
        let out = Command::new(env!("CARGO_BIN_EXE_webprobe-headless"))
            .env("WEBPROBE_DATA_DIR", self.0.join("data"))
            .env("WEBPROBE_CONFIG_DIR", self.0.join("config"))
            .env("HOME", &self.0)
            .args(args)
            .output()
            .unwrap();
        let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        (
            out.status.code().unwrap_or(-1),
            text(&out.stdout),
            text(&out.stderr),
        )
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A zip with one entry that is not compressed.
fn zip(name: &str, bytes: &[u8]) -> Vec<u8> {
    let mut crc = flate2::Crc::new();
    crc.update(bytes);
    let mut out = b"PK\x03\x04\x14\0\0\0\0\0\0\0\0\0".to_vec();
    for n in [crc.sum(), bytes.len() as u32, bytes.len() as u32] {
        out.extend(n.to_le_bytes());
    }
    out.extend((name.len() as u16).to_le_bytes());
    out.extend([0, 0]);
    out.extend(name.as_bytes());
    out.extend(bytes);
    out.extend(b"PK\x01\x02");
    out
}

fn archive(to: &Path) {
    let record = br#"{"cveMetadata":{"cveId":"CVE-2099-0007","state":"PUBLISHED"},"containers":{"cna":{"affected":[{"vendor":"F5","product":"NGINX Open Source","versions":[{"version":"1.0.0","lessThan":"1.25.4","status":"affected","versionType":"semver"}]}]}}}"#;
    let inner = zip("cves/2099/0xxx/CVE-2099-0007.json", record);
    std::fs::write(to, zip("cves.zip", &inner)).unwrap();
}

/// A server that names `server` on every page and links from one to the next.
fn site(server: &'static str) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::Builder::new()
        .spawn(move || {
            for mut conn in listener.incoming().flatten() {
                let mut head = BufReader::new(conn.try_clone().unwrap());
                let mut line = String::new();
                while head.read_line(&mut line).is_ok_and(|n| n > 2) {
                    line.clear();
                }
                let body = "<html><a href=/a>a</a><a href=/b>b</a></html>";
                let _ = write!(
                    conn,
                    "HTTP/1.1 200 OK\r\nServer: {server}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        })
        .unwrap();
    port
}

#[test]
fn a_list_from_disk_is_read_and_looked_up() {
    let dir = Dir::new("tech");
    let zip = dir.0.join("list.zip");
    archive(&zip);
    let zip = zip.to_str().unwrap();
    let url = format!("http://127.0.0.1:{}/", site("nginx/1.25.3"));

    // Without the list: said, and never "none known".
    let (code, out, _) = dir.run(&["cve-list", "status"]);
    let said = "The CVE List is not downloaded\nCISA's list of exploited CVEs is not downloaded";
    assert_eq!((code, out.trim()), (1, said));
    let (_, out, _) = dir.run(&["tech", &url]);
    assert!(out.contains("the CVE List is not downloaded"), "{out}");

    let (code, out, err) = dir.run(&["cve-list", "import", zip]);
    assert_eq!(code, 0, "{err}");
    assert!(out.starts_with("1 CVEs of "), "{out}");
    assert!(err.contains("The MITRE Corporation"), "{err}");
    let (code, out, _) = dir.run(&["cve-list", "status", "--json"]);
    let status: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!((code, &status["records"]), (0, &serde_json::json!(1)));

    let (_, out, _) = dir.run(&["tech", &url]);
    assert!(
        out.contains("Nginx 1.25.3") && out.contains("1 known CVE"),
        "{out}"
    );
    let (_, out, _) = dir.run(&["tech", "--json", &url]);
    let tech: serde_json::Value = serde_json::from_str(out.lines().next().unwrap()).unwrap();
    assert_eq!(
        tech["known_vulnerabilities"]["cves"],
        serde_json::json!(["CVE-2099-0007"])
    );

    let look = |product: &str, version: &str| {
        let (_, out, _) = dir.run(&["cve-list", "lookup", product, version, "--json"]);
        serde_json::from_str::<serde_json::Value>(&out).unwrap()
    };
    assert_eq!(look("nginx", "1.25.4")["cves"], serde_json::json!([]));
    assert_eq!(look("nginx", "1.25")["state"], "version_too_vague");
    assert_eq!(look("Microsoft IIS", "10.0")["state"], "not_looked_up");
    let (_, terms, _) = dir.run(&["cve-list", "licence"]);
    assert!(terms.contains("Copyright ©") && terms.contains("this license in any such copy"));

    // CISA's list, from a file too: the CVE on it is marked.
    assert_eq!(
        look("nginx", "1.25.3")["exploited"],
        serde_json::Value::Null
    );
    let kev = dir.0.join("kev.json");
    std::fs::write(&kev, br#"{"dateReleased":"2099-01-02T00:00:00Z","count":1,"vulnerabilities":[{"cveID":"CVE-2099-0007","dateAdded":"2099-01-01"}]}"#).unwrap();
    let (code, out, err) = dir.run(&["cve-list", "import", kev.to_str().unwrap()]);
    assert_eq!(code, 0, "{err}");
    assert!(out.starts_with("1 CVEs on CISA's list") && err.contains("CC0"));
    assert_eq!(
        look("nginx", "1.25.3")["exploited"],
        serde_json::json!({"CVE-2099-0007": "2099-01-01"})
    );
    let (_, out, _) = dir.run(&["cve-list", "lookup", "nginx", "1.25.3"]);
    assert_eq!(out.trim(), "CVE-2099-0007\texploited 2099-01-01");
    let (_, out, _) = dir.run(&["cve-list", "status", "--json"]);
    let status: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(
        (&status["records"], &status["exploited"]["cves"]),
        (&1.into(), &1.into())
    );

    // A damaged archive leaves the index as it was.
    let cut = dir.0.join("cut.zip");
    let bytes = std::fs::read(zip).unwrap();
    std::fs::write(&cut, &bytes[..bytes.len() - 60]).unwrap();
    let (code, _, err) = dir.run(&["cve-list", "import", cut.to_str().unwrap()]);
    assert!(
        code == 1 && err.contains("damaged or was cut off"),
        "{code} {err}"
    );
    assert_eq!(
        look("nginx", "1.25.3")["cves"],
        serde_json::json!(["CVE-2099-0007"])
    );
}

/// A scan has one issue for the server, however many pages it reads, and
/// only with WebProbe's extra checks.
#[test]
fn a_scan_reports_the_version_once_with_the_extra_checks() {
    let dir = Dir::new("scan");
    let zip = dir.0.join("list.zip");
    archive(&zip);
    let port = site("nginx/1.25.3 (Ubuntu)");
    let urls: Vec<String> = ["", "a", "b"]
        .iter()
        .map(|p| format!("http://127.0.0.1:{port}/{p}"))
        .collect();
    let scan = |extra: bool| {
        let mut args = vec!["scan", &urls[0], &urls[1], &urls[2], "--speed", "fast"];
        args.extend(extra.then_some("--extra-checks"));
        let (_, out, err) = dir.run(&args);
        let issues: Vec<serde_json::Value> = (out.lines())
            .filter_map(|l| serde_json::from_str(l).ok())
            .filter(|i: &serde_json::Value| {
                i["name"]
                    .as_str()
                    .is_some_and(|n| n.contains("known vulnerabilities"))
            })
            .collect();
        (issues, err)
    };
    let (none, err) = scan(true);
    assert!(
        none.is_empty() && err.contains("note: The CVE List is not downloaded"),
        "{err}"
    );

    assert_eq!(dir.run(&["cve-list", "import", zip.to_str().unwrap()]).0, 0);
    let (issues, err) = scan(true);
    assert_eq!(issues.len(), 1, "{issues:?} {err}");
    assert_eq!(issues[0]["confidence"], "Tentative");
    assert!(!err.contains("CVE List is not downloaded"), "{err}");
    let (none, err) = scan(false);
    assert!(none.is_empty() && !err.contains("CVE List"), "{err}");
}
