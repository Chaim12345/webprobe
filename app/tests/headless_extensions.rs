//! #964: the headless binary refuses to start a run whose requested
//! extensions did not load, and says so before any traffic is sent.

use std::process::{Command, Stdio};

fn headless(args: &[&str], data_dir: &std::path::Path) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_webprobe-headless"))
        .args(args)
        .env("WEBPROBE_DATA_DIR", data_dir)
        .env_remove("WEBPROBE_EXT_JAR")
        .stdin(Stdio::null())
        .output()
        .expect("run webprobe-headless")
}

fn scratch(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("wp-headless-ext-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn a_missing_extension_stops_the_run_with_the_reason() {
    let dir = scratch("missing");
    let out = headless(
        &[
            "scan",
            "--extension",
            "/no/such/ext.jar",
            "http://127.0.0.1:9/",
        ],
        &dir,
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(
        err.contains("Extension code can send requests of its own"),
        "{err}"
    );
    assert!(err.contains("/no/such/ext.jar"), "{err}");
    assert!(err.contains("extension failed to load"), "{err}");
    assert!(err.contains("not a file"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_bad_timeout_is_a_usage_error() {
    let dir = scratch("timeout");
    for bad in ["0", "abc", "999999"] {
        let out = headless(&["proxy", "--extension-timeout", bad], &dir);
        assert_eq!(out.status.code(), Some(2), "{bad}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("--extension-timeout"), "{bad}: {err}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_default_run_prints_no_extension_note() {
    let dir = scratch("default");
    // A valid scan of a closed port runs the whole start-up path and ends:
    // no extension was asked for, so no note is printed and nothing is loaded.
    let out = headless(&["scan", "http://127.0.0.1:9/"], &dir);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!err.contains("Loading extensions"), "{err}");
    assert!(!err.contains("extension failed to load"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_environment_opt_out_beats_a_requested_extension() {
    let dir = scratch("optout");
    let out = Command::new(env!("CARGO_BIN_EXE_webprobe-headless"))
        .args([
            "scan",
            "--extension",
            "/no/such/ext.jar",
            "http://127.0.0.1:9/",
        ])
        .env("WEBPROBE_DATA_DIR", &dir)
        .env("WEBPROBE_NO_EXTENSIONS", "1")
        .stdin(Stdio::null())
        .output()
        .expect("run webprobe-headless");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!err.contains("Loading extensions"), "{err}");
    assert!(!err.contains("extension failed to load"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}
