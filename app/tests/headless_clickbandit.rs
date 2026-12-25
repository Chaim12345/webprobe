//! `webprobe-headless clickbandit` (#2148): the click recorder as a text for
//! the browser's console, and whether a saved response can be framed. The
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
        let dir =
            std::env::temp_dir().join(format!("wp-clickbandit-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn the_script_is_printed_with_the_options_asked_for() {
    let (code, out, err) = headless(&["clickbandit"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(
        out,
        webprobe_core::clickbandit::script(&Default::default()),
        "the command and the window give the same script"
    );
    assert!(out.contains(r#""block":true,"sandbox":false"#));

    let (code, out, err) = headless(&["clickbandit", "--allow-clicks", "--allow", "allow-forms"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains(r#"{"allow":["allow-forms"],"block":false,"sandbox":true}"#));
}

#[test]
fn a_permission_that_lets_the_page_out_of_the_frame_is_refused() {
    let (code, out, err) = headless(&["clickbandit", "--allow", "allow-top-navigation"]);
    assert_eq!(code, 1);
    assert!(out.is_empty());
    assert!(
        err.contains("does not know 'allow-top-navigation'"),
        "{err}"
    );
}

#[test]
fn the_script_is_written_to_a_file() {
    let dir = Scratch::new("out");
    let path = dir.path().join("recorder.js");
    let (code, out, err) = headless(&["clickbandit", "--sandbox", "--out", path.to_str().unwrap()]);
    assert_eq!(code, 0, "{err}");
    assert!(out.is_empty());
    let written = std::fs::read_to_string(&path).unwrap();
    assert!(written.contains(r#""sandbox":true"#));
}

#[test]
fn check_says_whether_a_saved_response_can_be_framed() {
    let dir = Scratch::new("check");
    let open = dir.path().join("open.txt");
    let shut = dir.path().join("shut.txt");
    std::fs::write(
        &open,
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<p>hi",
    )
    .unwrap();
    std::fs::write(
        &shut,
        "HTTP/1.1 200 OK\r\nContent-Security-Policy: frame-ancestors 'self'\r\n\r\n<p>hi",
    )
    .unwrap();
    let (code, out, _) = headless(&["clickbandit", "--check", open.to_str().unwrap()]);
    assert_eq!(code, 0);
    assert!(out.contains("let other sites frame this page"), "{out}");
    let (code, out, _) = headless(&["clickbandit", "--check", shut.to_str().unwrap()]);
    assert_eq!(code, 2);
    assert!(
        out.contains("Content-Security-Policy: frame-ancestors 'self'"),
        "{out}"
    );
    let (code, _, err) = headless(&["clickbandit", "--check", "/nonexistent/response"]);
    assert_eq!(code, 1);
    assert!(err.contains("/nonexistent/response"), "{err}");
}
