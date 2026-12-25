//! #2100: a run has nobody to ask, so `--extension` refuses a `.bapp` that
//! PortSwigger did not sign and ends before it sends anything.

use std::process::Command;

#[test]
fn a_run_refuses_an_unsigned_bapp_and_says_how_to_load_it() {
    let dir = std::env::temp_dir().join(format!("wp-bapp-run-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let run = |bytes: &[u8]| {
        let file = dir.join("Mine.bapp");
        std::fs::write(&file, bytes).unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_webprobe-headless"))
            .env("WEBPROBE_DATA_DIR", dir.join("data"))
            .env("WEBPROBE_CONFIG_DIR", dir.join("config"))
            .env("HOME", &dir)
            .args(["proxy", "--port", "0", "--seconds", "1", "--extension"])
            .arg(&file)
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&out.stderr).into_owned();
        (out.status.code(), said)
    };
    // A zip without files: it has no signature.
    let empty = [b"PK\x05\x06".as_slice(), &[0; 18]].concat();
    let (code, said) = run(&empty);
    assert_eq!(code, Some(6), "{said}");
    assert!(said.contains("--allow-unsigned-bapps"), "{said}");
    let (code, said) = run(b"no zip");
    assert_eq!(code, Some(6), "{said}");
    assert!(said.contains("not a readable zip"), "{said}");
    assert!(!dir.join("data/bapp-files").exists());
    let _ = std::fs::remove_dir_all(&dir);
}
