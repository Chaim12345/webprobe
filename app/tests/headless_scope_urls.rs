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
        err.contains("added 2 include rules, 0 already there, 1 line not URLs"),
        "{err}"
    );
    assert!(err.contains("added 1 exclude rule,"), "{err}");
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

/// A definition whose operations are all excluded is no failure of the
/// target: the other things to scan are scanned.
#[test]
fn a_definition_that_the_scope_excludes_does_not_end_the_scan() {
    let data = fresh("data-definition");
    let definition = data.join("api.json");
    let exc = data.join("out.txt");
    std::fs::write(
        &definition,
        r#"{"openapi": "3.0.0", "info": {"title": "t", "version": "1"},
            "servers": [{"url": "http://127.0.0.1:9/api"}],
            "paths": {"/reset": {"get": {"responses": {"200": {"description": "ok"}}}}}}"#,
    )
    .unwrap();
    std::fs::write(&exc, "http://127.0.0.1:9/api\n").unwrap();
    let (definition, exc) = (definition.display().to_string(), exc.display().to_string());
    let scan = [
        "scan",
        "--api-definition",
        &definition,
        "--scope-exclude-urls",
        &exc,
    ];
    let alone = headless(&scan, &data);
    let err = String::from_utf8_lossy(&alone.stderr);
    assert_eq!(alone.status.code(), Some(1), "{err}");
    assert!(err.contains("left out, the scope excludes it"), "{err}");
    assert!(err.contains("nothing is left to scan"), "{err}");

    let with_url = headless(&[&scan[..], &["http://127.0.0.1:9/"]].concat(), &data);
    let err = String::from_utf8_lossy(&with_url.stderr);
    assert!(
        err.contains("the scope excludes all of its operations"),
        "{err}"
    );
    assert!(
        err.contains("nothing was tested at http://127.0.0.1:9/"),
        "{err}"
    );
    let _ = std::fs::remove_dir_all(&data);
}
