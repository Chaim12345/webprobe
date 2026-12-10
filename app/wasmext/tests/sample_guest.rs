//! F-25 design 6.8 acceptance: the committed sample guest artifact runs in
//! the host. The artifact is built by `examples/server-header/build-guest.sh`
//! with the pinned CI toolchain; CI rebuilds it and asserts byte-equality
//! with the committed file, and `artifact_hash_is_the_reviewed_one` pins the
//! reviewed bytes by hash.

#![cfg(feature = "runtime")]

use std::path::PathBuf;

use sha2::Digest as _;
use webprobe_wasmext::{Host, MANIFEST_FILE, Outcome, load_verified};

/// sha256 of the committed `server-header.wasm` (build-guest.sh prints it).
const ARTIFACT_SHA256: &str =
    "102d41b7c581c466872d6ceeafff9daa6a5ce553c61b2a0ffc4ae449e659e5aa";
const CHECK_NAME: &str = "Wasm sample: Server header disclosure";
const DETAIL: &str = "the response discloses its Server header";

fn artifact_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("examples/server-header/server-header.wasm")
}

fn artifact_bytes() -> Vec<u8> {
    std::fs::read(artifact_path()).expect("committed sample guest artifact")
}

fn artifact_sha() -> String {
    sha2::Sha256::digest(artifact_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// An extension dir whose manifest points at the committed artifact.
fn sample_host() -> Host {
    let bytes = artifact_bytes();
    let dir = tempfile::tempdir().unwrap();
    let manifest = format!(
        "version = 1\nname = \"sample\"\nmodule = \"server-header.wasm\"\nsha256 = \"{}\"\ngrants = [\"log\"]\n",
        artifact_sha()
    );
    std::fs::write(dir.path().join(MANIFEST_FILE), manifest).unwrap();
    std::fs::write(dir.path().join("server-header.wasm"), &bytes).unwrap();
    let verified = load_verified(&dir.path().join(MANIFEST_FILE)).unwrap();
    Host::load(&verified).unwrap()
}

#[test]
fn artifact_hash_is_the_reviewed_one() {
    assert_eq!(artifact_sha(), ARTIFACT_SHA256);
}

#[test]
fn sample_registers_one_passive_check() {
    let host = sample_host();
    let checks = host.checks();
    assert_eq!(checks.len(), 1, "{checks:?}");
    assert_eq!(checks[0].name, CHECK_NAME);
    assert_eq!(checks[0].severity, "info");
    assert_eq!(checks[0].confidence, "Certain");
}

#[test]
fn server_header_yields_one_issue() {
    let host = sample_host();
    let outcome = host.invoke(
        0,
        b"GET / HTTP/1.1\r\nHost: example\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Length: 0\r\n\r\n",
    );
    let Outcome::Ran { issues, .. } = outcome else {
        panic!("expected Ran, got {outcome:?}");
    };
    assert_eq!(issues.len(), 1, "{issues:?}");
    assert_eq!(issues[0].name, CHECK_NAME);
    assert_eq!(issues[0].detail, DETAIL);
    assert_eq!(issues[0].severity, "info");
    assert_eq!(issues[0].confidence, "Certain");
}

#[test]
fn no_server_header_no_issue() {
    let host = sample_host();
    let outcome = host.invoke(
        0,
        b"GET / HTTP/1.1\r\nHost: example\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
    );
    let Outcome::Ran { issues, .. } = outcome else {
        panic!("expected Ran, got {outcome:?}");
    };
    assert!(issues.is_empty(), "{issues:?}");
}

#[test]
fn header_split_across_read_chunks_is_found() {
    // The guest scans in 4096-byte windows with NEEDLE.len()-1 overlap;
    // place the needle so it straddles the first window's end.
    let mut response = b"HTTP/1.1 200 OK\r\nX-Fill: ".to_vec();
    response.extend(std::iter::repeat_n(b'a', 4069));
    response.extend_from_slice(b"\r\nServer: nginx\r\n\r\n");
    assert_eq!(&response[4094..4096], b"\r\n", "needle straddles 4096");
    let host = sample_host();
    let outcome = host.invoke(0, b"GET / HTTP/1.1\r\n\r\n", &response);
    let Outcome::Ran { issues, .. } = outcome else {
        panic!("expected Ran, got {outcome:?}");
    };
    assert_eq!(issues.len(), 1, "{issues:?}");
    assert_eq!(issues[0].name, CHECK_NAME);
}
