//! `webprobe-headless csrf-poc` (#2460): the page that makes a browser send
//! a request again, in the technique asked for, and what it cannot send. The
//! command sends nothing.

use std::process::{Command, Stdio};

fn headless(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_webprobe-headless"))
        .args(args)
        .env_remove("WEBPROBE_EXT_JAR")
        .stdin(Stdio::null())
        .output()
        .expect("run webprobe-headless");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// A folder of this test's own, removed when the test ends.
struct Scratch(std::path::PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("wp-csrf-poc-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    /// A saved request, with bare line ends as a file often has them.
    fn request(&self, name: &str, text: &str) -> String {
        let path = self.0.join(name);
        std::fs::write(&path, text).unwrap();
        path.to_str().unwrap().to_string()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn the_page_is_printed_in_the_technique_asked_for() {
    let dir = Scratch::new("technique");
    let file = dir.request(
        "form.txt",
        "POST /change HTTP/1.1\nHost: shop.test\nContent-Type: application/x-www-form-urlencoded\n\nemail=a%40b.c&x=1",
    );

    let (code, out, err) = headless(&["csrf-poc", "--request", &file]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("action=\"http://shop.test/change\""), "{out}");
    assert!(out.contains("name=\"email\" value=\"a@b.c\""), "{out}");
    assert!(
        out.contains("HTMLFormElement.prototype.submit.call"),
        "{out}"
    );
    assert!(err.is_empty(), "{err}");

    let (code, out, err) = headless(&["csrf-poc", "--request", &file, "--technique", "script"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("fetch(\"http://shop.test/change\""), "{out}");
    assert!(out.contains("mode: 'no-cors'"), "{out}");
    assert!(out.contains("credentials: 'include'"), "{out}");
    assert!(
        out.contains(&format!(
            "atob(\"{}\")",
            webprobe_core::util::b64_encode(b"email=a%40b.c&x=1")
        )),
        "the exact bytes of the body: {out}"
    );

    let (code, out, err) = headless(&["csrf-poc", "--request", &file, "--no-auto-submit"]);
    assert_eq!(code, 0, "{err}");
    assert!(
        !out.contains("HTMLFormElement.prototype.submit.call"),
        "{out}"
    );
}

#[test]
fn the_warnings_go_to_the_error_output_and_to_json() {
    let dir = Scratch::new("warnings");
    let file = dir.request(
        "json.txt",
        "PATCH /x HTTP/1.1\nHost: shop.test\nX-Token: s3cret\nContent-Type: application/json\n\n{\"a\":1}",
    );

    let (code, out, err) = headless(&["csrf-poc", "--request", &file, "--technique", "urlencoded"]);
    assert_eq!(code, 0, "{err}");
    assert!(
        err.contains("X-Token") && err.contains("pre-flight"),
        "{err}"
    );
    assert!(err.contains("application/json"), "{err}");
    assert!(err.contains("PATCH"), "{err}");
    assert!(
        out.contains(
            "<!-- The page sends application/x-www-form-urlencoded, not application/json. -->"
        ),
        "{out}"
    );

    let (code, out, err) = headless(&[
        "csrf-poc",
        "--request",
        &file,
        "--technique",
        "urlencoded",
        "--json",
    ]);
    assert_eq!(code, 0, "{err}");
    let json: serde_json::Value = serde_json::from_str(out.trim()).expect("one JSON line");
    assert_eq!(json["technique"], "urlencoded");
    assert_eq!(json["auto_submit"], true);
    assert_eq!(json["warnings"].as_array().map(Vec::len), Some(4));
    assert!(
        json["page"]
            .as_str()
            .unwrap_or_default()
            .contains("method=\"POST\"")
    );

    // Automatic takes the script here: the header, the pre-flight that PATCH
    // needs, and the cookies some browsers keep back.
    let (code, out, err) = headless(&["csrf-poc", "--request", &file, "--json"]);
    assert_eq!(code, 0, "{err}");
    let json: serde_json::Value = serde_json::from_str(out.trim()).expect("one JSON line");
    assert_eq!(json["technique"], "script");
    assert_eq!(json["warnings"].as_array().map(Vec::len), Some(3));
    assert!(json["page"].as_str().unwrap_or_default().contains("fetch("));
}

#[test]
fn a_technique_that_does_not_exist_and_a_missing_request_are_refused() {
    let dir = Scratch::new("refused");
    let file = dir.request("get.txt", "GET / HTTP/1.1\nHost: shop.test\n\n");

    let (code, out, err) = headless(&["csrf-poc", "--request", &file, "--technique", "nope"]);
    assert_eq!(code, 2);
    assert!(out.is_empty());
    assert!(err.contains("does not know 'nope'"), "{err}");
    assert!(
        err.contains("automatic, urlencoded, multipart, plaintext, script"),
        "{err}"
    );

    let (code, _, err) = headless(&["csrf-poc"]);
    assert_eq!(code, 2);
    assert!(err.contains("needs --request FILE"), "{err}");
}

#[test]
fn a_request_without_a_host_header_is_refused() {
    let dir = Scratch::new("nohost");
    let file = dir.request("nohost.txt", "GET / HTTP/1.1\n\n");
    let (code, out, err) = headless(&["csrf-poc", "--request", &file]);
    assert_eq!(code, 1);
    assert!(out.is_empty());
    assert!(err.contains("no Host header"), "{err}");
}
