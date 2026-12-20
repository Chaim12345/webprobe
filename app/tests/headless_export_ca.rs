//! #1038: `webprobe-headless proxy|scan --export-ca DIR` writes the CA
//! certificate into DIR, as Discover and Proxy settings do.

use std::process::{Command, Stdio};

/// A folder made for this test alone: never one that was already there.
fn fresh(name: &str) -> std::path::PathBuf {
    for n in 0.. {
        let dir =
            std::env::temp_dir().join(format!("wp-headless-ca-{name}-{}-{n}", std::process::id()));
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
fn scan_export_ca_writes_pem_and_der_into_the_folder() {
    let data = fresh("data");
    let out_dir = fresh("out");
    let out = headless(
        &[
            "scan",
            "--export-ca",
            &out_dir.display().to_string(),
            "http://127.0.0.1:9/",
        ],
        &data,
    );
    let err = String::from_utf8_lossy(&out.stderr);
    let pem = std::fs::read_to_string(out_dir.join("webprobe-ca.pem")).expect(&err);
    assert!(pem.contains("BEGIN CERTIFICATE"), "{pem}");
    let der = std::fs::read(out_dir.join("webprobe-ca.der")).expect(&err);
    assert_eq!(der.first(), Some(&0x30), "DER starts with a SEQUENCE");
    assert!(err.contains("CA certificate written to"), "{err}");
    for f in ["webprobe-ca.pem", "webprobe-ca.der"] {
        std::fs::remove_file(out_dir.join(f)).unwrap();
    }
    std::fs::remove_dir(&out_dir).unwrap();
    let _ = std::fs::remove_dir_all(&data);
}

#[test]
fn export_ca_to_a_missing_folder_ends_the_run() {
    let data = fresh("data-missing");
    let missing = data.join("no-such-folder");
    let out = headless(
        &[
            "scan",
            "--export-ca",
            &missing.display().to_string(),
            "http://127.0.0.1:9/",
        ],
        &data,
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(err.contains("--export-ca"), "{err}");
    assert!(!missing.exists());
    let _ = std::fs::remove_dir_all(&data);
}
