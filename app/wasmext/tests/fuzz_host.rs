//! F-25 fuzz targets (design 8): untrusted bytes must never panic the
//! host. Three surfaces:
//!
//! - manifest bytes -> `load_verified` returns, never panics;
//! - module bytes with a matching manifest hash -> `Host::load` fails
//!   closed, never panics;
//! - host-call arguments: a driver guest reads the request and replays it
//!   as ptr/len arguments to `log` and `issue` (design 8's "host-call
//!   sequence fuzzing with arbitrary ptr/len arguments").
//!
//! bolero's default test driver bounds each run; the nightly campaign is
//! F-18's harness.

#![cfg(feature = "runtime")]

use sha2::Digest as _;
use webprobe_wasmext::{Host, MANIFEST_FILE, load_verified};

fn sha_hex(bytes: &[u8]) -> String {
    sha2::Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Write an extension dir from manifest text and module bytes.
fn extension_dir(manifest: &str, module: &[u8]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(MANIFEST_FILE), manifest).unwrap();
    std::fs::write(dir.path().join("m.wasm"), module).unwrap();
    dir
}

#[test]
fn fuzz_manifest_bytes_never_panic() {
    bolero::check!().for_each(|bytes: &[u8]| {
        let manifest = String::from_utf8_lossy(bytes).into_owned();
        let dir = extension_dir(&manifest, b"\0asm\x01\0\0\0");
        // Either outcome is fine; a panic is not.
        let _ = load_verified(&dir.path().join(MANIFEST_FILE));
    });
}

#[test]
fn fuzz_module_bytes_fail_closed() {
    bolero::check!().for_each(|bytes: &[u8]| {
        let manifest = format!(
            "version = 1\nname = \"fz\"\nmodule = \"m.wasm\"\nsha256 = \"{}\"\ngrants = [\"log\"]\n",
            sha_hex(bytes)
        );
        let dir = extension_dir(&manifest, bytes);
        let Ok(verified) = load_verified(&dir.path().join(MANIFEST_FILE)) else {
            return;
        };
        // Random bytes pass manifest verification (the hash matches); the
        // host must reject them at parse, never panic.
        let _ = Host::load(&verified);
    });
}

/// The driver guest: copies up to 4096 request bytes into linear memory,
/// then replays successive 8-byte words as (ptr, len) arguments to `log`
/// and `issue`. Traps are an outcome, never a host panic.
const DRIVER_WAT: &str = r#"
(module
  (import "webprobe.v1" "log" (func $log (param i32 i32 i32)))
  (import "webprobe.v1" "issue" (func $issue (param i32 i32 i32 i32 i32)))
  (import "webprobe.v1" "register_passive_check" (func $register (param i32 i32 i32 i32) (result i32)))
  (import "webprobe.v1" "exchange_len" (func $xlen (param i32) (result i32)))
  (import "webprobe.v1" "exchange_read" (func $xread (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 0) "fz")
  (func (export "register")
    (drop (call $register (i32.const 0) (i32.const 2) (i32.const 1) (i32.const 1))))
  (func (export "check") (param $id i32)
    (local $n i32) (local $i i32) (local $ptr i32) (local $len i32)
    (local.set $n (call $xlen (i32.const 0)))
    (if (i32.gt_s (local.get $n) (i32.const 4096))
      (then (local.set $n (i32.const 4096))))
    (drop (call $xread (i32.const 0) (i32.const 0) (i32.const 1024) (local.get $n)))
    (loop $l
      (local.set $ptr (i32.load (i32.add (i32.const 1024) (local.get $i))))
      (local.set $len (i32.load (i32.add (i32.const 1028) (local.get $i))))
      (call $log (i32.const 0) (local.get $ptr) (local.get $len))
      (call $issue
        (local.get $id)
        (local.get $ptr)
        (i32.and (local.get $len) (i32.const 0x3fff))
        (i32.and (local.get $len) (i32.const 3))
        (i32.and (local.get $ptr) (i32.const 3)))
      (local.set $i (i32.add (local.get $i) (i32.const 8)))
      (br_if $l (i32.lt_u (local.get $i) (i32.const 512))))))
"#;

fn driver_host() -> Host {
    let module = wat::parse_str(DRIVER_WAT).unwrap();
    let manifest = format!(
        "version = 1\nname = \"fz\"\nmodule = \"m.wasm\"\nsha256 = \"{}\"\ngrants = [\"log\"]\n",
        sha_hex(&module)
    );
    let dir = extension_dir(&manifest, &module);
    let verified = load_verified(&dir.path().join(MANIFEST_FILE)).unwrap();
    Host::load(&verified).unwrap()
}

std::thread_local! {
    static DRIVER: std::cell::OnceCell<Host> = const { std::cell::OnceCell::new() };
}

#[test]
fn fuzz_host_calls_with_arbitrary_args() {
    DRIVER.with(|cell| {
        cell.get_or_init(driver_host);
    });
    // The closure captures nothing: bolero drives it under catch_unwind
    // and wasmtime's internals are not RefUnwindSafe.
    bolero::check!().for_each(|request: &[u8]| {
        DRIVER.with(|cell| {
            let host = cell.get().unwrap();
            // Any Outcome is fine - Ran, Trapped or Skipped - as long as
            // the host itself never panics on the guest's arguments.
            let _ = host.invoke(0, request, b"HTTP/1.1 200 OK\r\n\r\n");
        });
    });
}
