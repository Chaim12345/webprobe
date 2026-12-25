//! Sensitive data rules from the command line (#1752, Sensitive
//! Discoverer): `scan` and `proxy` with `--sensitive-rules FILE` read the
//! traffic of the run, record what the rules find as issues and hide it in
//! reports; `sensitive --project FILE` reads a saved history. The server is
//! one this test starts on 127.0.0.1.

use std::io::{Read, Write};
use std::process::{Command, Stdio};

/// What the page gives away. Not a real key: the pattern of one.
const KEY: &str = "AKIAIOSFODNN7EXAMPL1";
const CARD: &str = "4111-1111-1111-1111";

fn server() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            std::thread::spawn(move || {
                let mut request = Vec::new();
                let mut buf = [0u8; 4096];
                while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut buf) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => request.extend_from_slice(&buf[..n]),
                    }
                }
                let body = format!(
                    "<html><body><p>shop</p><!-- aws {KEY} --><p>card {CARD}</p></body></html>"
                );
                let _ = s.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                );
            });
        }
    });
    port
}

struct Dir(std::path::PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "wp-headless-sensitive-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Dir(dir)
    }

    fn path(&self, name: &str) -> String {
        self.0.join(name).display().to_string()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn headless(dir: &Dir, args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_webprobe-headless"))
        .args(args)
        .env("WEBPROBE_DATA_DIR", dir.path("data"))
        .env_remove("WEBPROBE_EXT_JAR")
        .env_remove("HTTP_PROXY")
        .env_remove("HTTPS_PROXY")
        .env_remove("http_proxy")
        .env_remove("https_proxy")
        .stdin(Stdio::null())
        .output()
        .expect("run webprobe-headless");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

const RULES: &str = "# name<TAB>pattern\nAWS key\t\\b(AKIA[0-9A-Z]{16})\\b\nCard number\t\\b\\d{4}-\\d{4}-\\d{4}-\\d{4}\\b\n";

#[test]
fn a_scan_records_finds_as_issues_and_hides_them_in_its_report() {
    let port = server();
    let dir = Dir::new("scan");
    let rules = dir.path("rules.txt");
    std::fs::write(&rules, RULES).unwrap();
    let (report, project) = (dir.path("report.html"), dir.path("scan.wpproj"));
    let url = format!("http://127.0.0.1:{port}/shop");
    let (code, out, err) = headless(
        &dir,
        &[
            "scan",
            &url,
            "--sensitive-rules",
            &rules,
            "--report",
            &report,
            "--project",
            &project,
        ],
    );
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("sensitive data: 2 rules from"), "{err}");
    // One issue a rule, though the audit asked for the page hundreds of times.
    let issues: Vec<serde_json::Value> = out
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .filter(|i: &serde_json::Value| {
            i["name"]
                .as_str()
                .is_some_and(|n| n.starts_with("Sensitive data: "))
        })
        .collect();
    let mut names: Vec<&str> = issues.iter().map(|i| i["name"].as_str().unwrap()).collect();
    names.sort();
    assert_eq!(
        names,
        ["Sensitive data: AWS key", "Sensitive data: Card number"],
        "{out}"
    );
    for issue in &issues {
        let line = issue.to_string();
        assert!(
            !line.contains(KEY) && !line.contains(CARD),
            "a find in an issue line: {line}"
        );
    }
    // Another check quotes the card number in its own text. That text is
    // hidden in the report too, because the rule finds it there.
    assert!(
        out.contains("Credit card numbers disclosed") && out.contains(CARD),
        "{out}"
    );
    // The report names the finds and shows neither, in the text or in the
    // response it prints.
    let html = std::fs::read_to_string(&report).unwrap();
    assert!(
        html.contains("Sensitive data: AWS key"),
        "the issue is in the report"
    );
    assert!(
        !html.contains(KEY) && !html.contains(CARD),
        "a find is in the report"
    );
    assert!(html.contains("********************"));
    assert!(
        err.contains("places hidden by the sensitive data rules"),
        "the run says the report was changed: {err}"
    );

    // The saved project, read again: the finds, their middle hidden.
    let (code, out, err) = headless(
        &dir,
        &["sensitive", "--project", &project, "--rules", &rules],
    );
    assert_eq!(code, 0, "{err}");
    assert!(
        out.contains(&format!(
            "AWS key\t{url}\tResponse body\tAKIA************MPL1"
        )),
        "{out}"
    );
    assert!(!out.contains(KEY) && !out.contains(CARD), "{out}");
    assert!(err.contains("new finds in"), "{err}");
    let (code, out, _) = headless(
        &dir,
        &[
            "sensitive",
            "--project",
            &project,
            "--rules",
            &rules,
            "--reveal",
            "--json",
        ],
    );
    assert_eq!(code, 0);
    let rows: Vec<serde_json::Value> = out
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(
        rows.iter()
            .any(|r| r["rule"] == "AWS key" && r["find"] == KEY),
        "{out}"
    );
    assert!(
        rows.iter()
            .any(|r| r["rule"] == "Card number" && r["find"] == CARD),
        "{out}"
    );
    // The rules were saved with the project: no rule file is needed again.
    let (code, out, _) = headless(&dir, &["sensitive", "--project", &project]);
    assert_eq!(code, 0);
    assert!(
        out.contains("AWS key\t") && out.contains("Card number\t"),
        "{out}"
    );
    let (code, out, _) = headless(&dir, &["sensitive", "--project", &project, "--list-rules"]);
    assert_eq!(code, 0);
    assert_eq!(out.lines().count(), 2, "{out}");
}

#[test]
fn a_proxy_reads_what_passes_through_it() {
    let port = server();
    let dir = Dir::new("proxy");
    let rules = dir.path("rules.txt");
    std::fs::write(&rules, RULES).unwrap();
    let proxy_port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let child = Command::new(env!("CARGO_BIN_EXE_webprobe-headless"))
        .args([
            "proxy",
            "--port",
            &proxy_port.to_string(),
            "--seconds",
            "6",
            "--sensitive-rules",
            &rules,
        ])
        .env("WEBPROBE_DATA_DIR", dir.path("data"))
        .env_remove("WEBPROBE_EXT_JAR")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // One request through the proxy, once it listens.
    let mut answered = false;
    for _ in 0..100 {
        std::thread::sleep(std::time::Duration::from_millis(50));
        let Ok(mut s) = std::net::TcpStream::connect(("127.0.0.1", proxy_port)) else {
            continue;
        };
        let request = format!(
            "GET http://127.0.0.1:{port}/shop HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
        );
        s.write_all(request.as_bytes()).unwrap();
        let mut response = String::new();
        let _ = s.read_to_string(&mut response);
        answered = response.contains(KEY);
        break;
    }
    let out = child.wait_with_output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(answered, "the page came through the proxy: {err}");
    assert!(err.contains("Sensitive data: AWS key"), "{err}");
    assert!(err.contains("Sensitive data: Card number"), "{err}");
}

#[test]
fn rule_files_are_checked_and_listed() {
    let dir = Dir::new("rules");
    let rules = dir.path("rules.txt");
    std::fs::write(&rules, RULES).unwrap();
    let (code, out, _) = headless(&dir, &["sensitive", "--rules", &rules, "--list-rules"]);
    assert_eq!(code, 0);
    assert_eq!(
        out,
        "AWS key\t\\b(AKIA[0-9A-Z]{16})\\b\nCard number\t\\b\\d{4}-\\d{4}-\\d{4}-\\d{4}\\b\n"
    );
    let (code, out, _) = headless(&dir, &["sensitive", "--list-rules"]);
    assert_eq!(code, 0);
    assert!(
        out.lines().count() >= 20 && out.contains("Private key\t"),
        "the built-in list"
    );

    let bad = dir.path("bad.txt");
    std::fs::write(&bad, "broken\t(unclosed\n").unwrap();
    let (code, _, err) = headless(&dir, &["sensitive", "--rules", &bad, "--list-rules"]);
    assert_eq!(code, 1);
    assert!(err.contains("rule \"broken\": unclosed group"), "{err}");
    let huge = dir.path("huge.txt");
    std::fs::write(&huge, "huge\t(?:a{1000}){1000}\n").unwrap();
    let (code, _, err) = headless(
        &dir,
        &["scan", "http://127.0.0.1:9/", "--sensitive-rules", &huge],
    );
    assert_eq!(code, 1, "{err}");
    assert!(
        err.contains("--sensitive-rules") && err.contains("too large once compiled"),
        "{err}"
    );
    let (code, _, err) = headless(&dir, &["sensitive"]);
    assert_eq!(code, 2);
    assert!(err.contains("sensitive needs --project FILE"));
    let (code, _, err) = headless(
        &dir,
        &["sensitive", "--project", "/nonexistent/wp-1752.wpproj"],
    );
    assert_eq!(code, 1);
    assert!(err.contains("does not exist"), "{err}");
}
