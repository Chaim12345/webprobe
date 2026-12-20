//! #953: `webprobe-headless proxy|scan --scope-urls FILE` and
//! `--scope-exclude-urls FILE` add the Scope tab's URL-list rules.

use std::process::{Command, Stdio};

/// A folder made for this test alone: never one that was already there.
fn fresh(name: &str) -> std::path::PathBuf {
    for n in 0.. {
        let dir = std::env::temp_dir().join(format!(
            "wp-headless-scope-{name}-{}-{n}",
            std::process::id()
        ));
        if std::fs::create_dir(&dir).is_ok() {
            return dir;
        }
    }
    unreachable!()
}

fn headless(args: &[&str], data_dir: &std::path::Path) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_webprobe-headless"))
        .args(args)
        .env("WEBPROBE_DATA_DIR", data_dir)
        .env_remove("WEBPROBE_EXT_JAR")
        .stdin(Stdio::null())
        .output()
        .expect("run webprobe-headless")
}

#[test]
fn scan_takes_include_and_exclude_url_lists() {
    let data = fresh("data");
    let inc = data.join("in.txt");
    let exc = data.join("out.txt");
    std::fs::write(
        &inc,
        "# scope\nhttp://127.0.0.1:9/\nhttps://app.test/api\nnot a url\n",
    )
    .unwrap();
    std::fs::write(&exc, "http://127.0.0.1:9/logout\n").unwrap();
    let out = headless(
        &[
            "scan",
            "--scope-urls",
            &inc.display().to_string(),
            "--scope-exclude-urls",
            &exc.display().to_string(),
            "http://127.0.0.1:9/",
        ],
        &data,
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("added 2 include rule(s), 0 already there, 1 line(s) not URLs"),
        "{err}"
    );
    assert!(err.contains("added 1 exclude rule(s)"), "{err}");
    assert!(err.contains("advanced scope control is on"), "{err}");
    let _ = std::fs::remove_dir_all(&data);
}

#[test]
fn a_missing_url_list_ends_the_run() {
    let data = fresh("data-missing");
    let missing = data.join("no-such.txt");
    let out = headless(
        &[
            "scan",
            "--scope-urls",
            &missing.display().to_string(),
            "http://127.0.0.1:9/",
        ],
        &data,
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(err.contains("--scope-urls"), "{err}");
    let _ = std::fs::remove_dir_all(&data);
}
