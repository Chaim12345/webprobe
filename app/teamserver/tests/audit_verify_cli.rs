//! `webprobe-server audit verify` as an operator runs it: the real binary
//! against a data directory, read by its exit code and its output.

use std::path::{Path, PathBuf};
use std::process::Command;

use webprobe_engine::project::ProjectData;
use webprobe_teamserver::store;

fn data_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "webprobe-teamserver-cli-{tag}-{}-{}",
        std::process::id(),
        webprobe_support::ids::new_item_uuid()
    ));
    std::fs::create_dir_all(&dir).expect("data dir");
    dir
}

fn run(dir: &Path, args: &[&str]) -> (i32, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_webprobe-server"))
        .args(args)
        .arg("--data-dir")
        .arg(dir)
        .output()
        .expect("run webprobe-server");
    (
        output.status.code().expect("exit code"),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn head_of(stdout: &str) -> String {
    stdout
        .lines()
        .find_map(|line| line.strip_prefix("head: "))
        .unwrap_or_else(|| panic!("no head line in {stdout}"))
        .to_string()
}

#[test]
fn verify_passes_a_clean_log_and_fails_a_changed_one() {
    let dir = data_dir("verify");
    let (id, _) = store::create_project(&dir, "ana", ProjectData::new_project()).expect("project");
    // Records from the operator's own commands, through the same binary.
    assert_eq!(run(&dir, &["account", "add", "boaz"]).0, 0);
    for role in ["viewer", "annotator", "admin"] {
        let (code, _, stderr) = run(&dir, &["member", "set", &id, "boaz", role]);
        assert_eq!(code, 0, "{stderr}");
    }

    let (code, stdout, stderr) = run(&dir, &["audit", "verify", &id]);
    assert_eq!(code, 0, "{stdout}{stderr}");
    assert!(stdout.contains("records: 4 (seq 1 to 4)"), "{stdout}");
    assert!(stdout.contains("chain: ok"), "{stdout}");
    let head = head_of(&stdout);
    assert_eq!(head.len(), 64, "{head}");

    // The log grows; the head kept from before is still in it.
    assert_eq!(run(&dir, &["member", "remove", &id, "boaz"]).0, 0);
    let (code, stdout, _) = run(&dir, &["audit", "verify", &id, "--expect-head", &head]);
    assert_eq!(code, 0, "{stdout}");
    assert!(stdout.contains("expected head: found"), "{stdout}");
    assert_ne!(head_of(&stdout), head);
    let newest_head = head_of(&stdout);

    // Someone rewrites who was granted what in the second record.
    let log = store::projects_dir(&dir).join(&id).join("audit.log");
    let original = std::fs::read_to_string(&log).expect("log");
    assert!(original.contains("boaz=viewer"));
    std::fs::write(&log, original.replace("boaz=viewer", "boaz=admin!")).expect("tamper");
    let (code, stdout, _) = run(&dir, &["audit", "verify", &id]);
    assert_eq!(code, 1, "{stdout}");
    assert!(
        stdout.contains("BROKEN at audit.log line 3 (seq 3)"),
        "{stdout}"
    );
    assert!(
        !stdout.contains("head: "),
        "no head for a broken chain: {stdout}"
    );

    // The newest record cut off: every link still holds, and only the
    // head kept elsewhere shows the loss.
    let cut: String = original
        .lines()
        .take(4)
        .map(|line| format!("{line}\n"))
        .collect();
    std::fs::write(&log, cut).expect("cut");
    assert_eq!(run(&dir, &["audit", "verify", &id]).0, 0);
    let (code, stdout, _) = run(
        &dir,
        &["audit", "verify", &id, "--expect-head", &newest_head],
    );
    assert_eq!(code, 1, "{stdout}");
    assert!(
        stdout.contains("expected head is not in this log"),
        "{stdout}"
    );

    // Usage and unknown projects.
    assert_eq!(run(&dir, &["audit", "verify"]).0, 2);
    assert_eq!(run(&dir, &["audit", "verify", &"0".repeat(32)]).0, 1);
    assert_eq!(run(&dir, &["audit", "verify", "../.."]).0, 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn serve_refuses_a_bad_retention_cap() {
    let dir = data_dir("serve-args");
    for bad in ["0", "1", "many", "-5"] {
        let (code, _, stderr) = run(&dir, &["serve", "--audit-max-records", bad]);
        assert_eq!(code, 1, "{bad}: {stderr}");
        assert!(stderr.contains("--audit-max-records"), "{bad}: {stderr}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}
