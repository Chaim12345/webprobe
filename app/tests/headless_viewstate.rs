//! `webprobe-headless viewstate` (#1752, the ViewState editor): read ASP.NET
//! ViewState as a tree, change a value and write it back with a new MAC.
//! The command sends nothing.

use std::process::{Command, Stdio};

const KEY: &str = "000102030405060708090A0B0C0D0E0F10111213";
const SIGNED: &str = "/wEPDwUKLTEyMzQ1Njc4OWRk6MET6Hb2Tpd8/YnbmoocPOHSYUA=";
/// The same state holding "role=admin", signed by Python's hmac.
const ADMIN: &str = "/wEPDwUKcm9sZT1hZG1pbmRkx5a2rteu9tsW6QMUkiyJBbcXF0Q=";

fn headless(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_webprobe-headless"))
        .args(args)
        .env("WP_TEST_VALIDATION_KEY", KEY)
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

#[test]
fn a_value_is_shown_as_a_tree_with_its_protection() {
    let (code, out, err) = headless(&[
        "viewstate",
        SIGNED,
        "--validation-key-env",
        "WP_TEST_VALIDATION_KEY",
        "--generator",
        "CA0B0334",
    ]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(
        out,
        "__VIEWSTATE (given)\n\
         ObjectStateFormatter (ASP.NET 2.0 and later)\n\
         Protected by a MAC of 20 bytes (SHA1). A changed value is refused unless it is signed with the validation key.\n\
         The MAC verifies with the key given.\n\
         \n\
         (root) Pair (2)\n\
         \x20 0 first: Pair (2)\n\
         \x20   0.0 first: String \"-123456789\"\n\
         \x20   0.1 second: Null null\n\
         \x20 1 second: Null null\n"
    );
    let (code, out, _) = headless(&["viewstate", SIGNED, "--json"]);
    assert_eq!(code, 0);
    let answer: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(answer["mac_bytes"], 20);
    assert_eq!(answer["values"][2]["value"], "-123456789");
}

#[test]
fn a_value_is_changed_and_signed_again() {
    let (code, out, err) = headless(&[
        "viewstate",
        SIGNED,
        "--set",
        "0.0=role=admin",
        "--validation-key-env",
        "WP_TEST_VALIDATION_KEY",
        "--generator",
        "CA0B0334",
    ]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(out.trim_end(), ADMIN);
    assert!(err.contains("MAC signed with the key given"), "{err}");
    assert!(!err.contains(KEY) && !out.contains(KEY));
    // A null becomes a value only with a kind; the old MAC stays without a key.
    let (code, out, err) = headless(&["viewstate", SIGNED, "--kind", "1=bool", "--set", "1=true"]);
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("MAC kept as it was"), "{err}");
    let (_, shown, _) = headless(&["viewstate", out.trim_end()]);
    assert!(shown.contains("  1 second: Boolean true\n"), "{shown}");
}

#[test]
fn a_message_file_is_read_and_written_back_whole() {
    let dir = std::env::temp_dir().join(format!("wp-headless-viewstate-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("post.txt");
    let body = "__VIEWSTATE=%2FwEPDwUKLTEyMzQ1Njc4OWRk6MET6Hb2Tpd8%2FYnbmoocPOHSYUA%3D&__VIEWSTATEGENERATOR=CA0B0334";
    std::fs::write(
        &file,
        format!(
            "POST /a.aspx HTTP/1.1\r\nHost: h\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ),
    )
    .unwrap();
    let path = file.display().to_string();
    let (code, out, err) = headless(&[
        "viewstate",
        "--message",
        &path,
        "--set",
        "0.0=role=admin",
        "--validation-key-env",
        "WP_TEST_VALIDATION_KEY",
    ]);
    assert_eq!(code, 0, "{err}");
    let new_body = "__VIEWSTATE=%2FwEPDwUKcm9sZT1hZG1pbmRkx5a2rteu9tsW6QMUkiyJBbcXF0Q%3D&__VIEWSTATEGENERATOR=CA0B0334";
    assert!(
        out.trim_end().ends_with(&format!(
            "Content-Length: {}\r\n\r\n{new_body}",
            new_body.len()
        )),
        "{out}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn what_cannot_be_read_ends_with_an_error() {
    for (args, want) in [
        (
            &["viewstate", "jBHwM5pAB10=", "--set", "0=x"][..],
            "Probably encrypted",
        ),
        (
            &["viewstate", SIGNED, "--set", "9=x"],
            "there is no value at path '9'",
        ),
        (
            &[
                "viewstate",
                SIGNED,
                "--validation-key-env",
                "WP_NO_SUCH_VARIABLE_1752",
            ],
            "is not set",
        ),
        (
            &["viewstate", "--message", "/nonexistent/wp-1752"],
            "cannot read",
        ),
    ] {
        let (code, _, err) = headless(args);
        assert_eq!(code, 1, "{args:?}: {err}");
        assert!(err.contains(want), "{args:?}: {err}");
    }
    let (code, _, err) = headless(&["viewstate"]);
    assert_eq!(code, 2);
    assert!(err.contains("viewstate takes one value, or --message FILE"));
    let (code, out, _) = headless(&["viewstate", "jBHwM5pAB10="]);
    assert_eq!(code, 0, "an opaque value is described");
    assert!(out.contains("Probably encrypted"), "{out}");
}
