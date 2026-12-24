//! The slice-c acceptance evidence (design §7): every test builds its
//! module from WAT, so no committed binary or guest toolchain is needed.
//! The CI-built sample guest with a hash assertion is slice d (§6.8).

use super::*;

/// A sample guest in the design's shape (§6.8): registers one passive
/// check ("Wasm sample: Server header disclosure"-class), reads the
/// response via exchange_len/exchange_read, and files one issue.
const SAMPLE: &str = r#"
(module
  (import "webprobe.v1" "log" (func $log (param i32 i32 i32)))
  (import "webprobe.v1" "register_passive_check" (func $register (param i32 i32 i32 i32) (result i32)))
  (import "webprobe.v1" "issue" (func $issue (param i32 i32 i32 i32 i32)))
  (import "webprobe.v1" "exchange_len" (func $xlen (param i32) (result i32)))
  (import "webprobe.v1" "exchange_read" (func $xread (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (global $check_id (mut i32) (i32.const -1))
  (data (i32.const 0)   "Wasm sample: Server header disclosure")
  (data (i32.const 64)  "saw Server header")
  (data (i32.const 96)  "len ok")
  (func (export "register")
    (global.set $check_id
      ;; severity 1 = low, confidence 2 = Certain
      (call $register (i32.const 0) (i32.const 37) (i32.const 1) (i32.const 2))))
  (func (export "check") (param i32)
    ;; prove the exchange is readable: response length is 5
    (if (i32.eq (call $xlen (i32.const 1)) (i32.const 5))
      (then (drop (call $xread (i32.const 1) (i32.const 0) (i32.const 512) (i32.const 5)))
            (call $log (i32.const 1) (i32.const 96) (i32.const 6))))
    (call $issue (local.get 0) (i32.const 64) (i32.const 17) (i32.const 1) (i32.const 2))
    (call $log (i32.const 1) (i32.const 64) (i32.const 17))))
"#;

fn write_extension(module: &[u8], grants: &str) -> (tempfile::TempDir, Verified) {
    let dir = tempfile::tempdir().unwrap();
    let sha = crate::manifest::sha256_hex(module);
    let manifest =
        format!("version = 1\nname = \"t\"\nmodule = \"m.wasm\"\nsha256 = \"{sha}\"\n{grants}");
    std::fs::write(dir.path().join(crate::MANIFEST_FILE), manifest).unwrap();
    std::fs::write(dir.path().join("m.wasm"), module).unwrap();
    let verified = crate::load_verified(&dir.path().join(crate::MANIFEST_FILE)).unwrap();
    (dir, verified)
}

fn host_with_grants(wat: &str, grants: &str) -> Host {
    let bytes = wat::parse_str(wat).unwrap();
    let (_dir, verified) = write_extension(&bytes, grants);
    Host::load(&verified).unwrap()
}

fn host(wat: &str) -> Host {
    host_with_grants(wat, "grants = [\"log\"]\n")
}

#[test]
fn registers_and_reports() {
    let host = host(SAMPLE);
    assert_eq!(
        host.checks(),
        &[PassiveCheck {
            id: 0,
            name: "Wasm sample: Server header disclosure".into(),
            severity: "low".into(),
            confidence: "Certain".into(),
        }]
    );
    let outcome = host.invoke(0, b"GET / HTTP/1.1\r\n\r\n", b"hello");
    let Outcome::Ran { issues, log } = outcome else {
        panic!("expected Ran, got {outcome:?}");
    };
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].name, "Wasm sample: Server header disclosure");
    assert_eq!(issues[0].severity, "low");
    assert_eq!(issues[0].confidence, "Certain");
    assert_eq!(issues[0].detail, "saw Server header");
    assert!(log.iter().any(|line| line.contains("len ok")));
}

#[test]
fn undeclared_wasi_import_fails_closed() {
    let wat = r#"
(module
  (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (func (export "register"))
  (func (export "check") (param i32)))
"#;
    let bytes = wat::parse_str(wat).unwrap();
    let (_dir, verified) = write_extension(&bytes, "");
    let Err(LoadError::Link(reason)) = Host::load(&verified) else {
        panic!("expected a link failure");
    };
    assert!(
        reason.contains("fd_write"),
        "error names the import: {reason}"
    );
}

#[test]
fn undeclared_grant_import_fails_closed() {
    // The module imports log but the manifest declares no grants: the
    // import is not linked, so the load fails closed (design §6.3).
    let bytes = wat::parse_str(SAMPLE).unwrap();
    let (_dir, verified) = write_extension(&bytes, "");
    let Err(LoadError::Link(reason)) = Host::load(&verified) else {
        panic!("expected a link failure");
    };
    assert!(reason.contains("log"), "error names the import: {reason}");
}

#[test]
fn wrong_signature_import_fails_at_link() {
    let wat = r#"
(module
  (import "webprobe.v1" "log" (func $log (param i64)))
  (memory (export "memory") 1)
  (func (export "register"))
  (func (export "check") (param i32)))
"#;
    let bytes = wat::parse_str(wat).unwrap();
    let (_dir, verified) = write_extension(&bytes, "grants = [\"log\"]\n");
    assert!(matches!(Host::load(&verified), Err(LoadError::Link(_))));
}

#[test]
fn duplicate_check_names_are_rejected() {
    let wat = r#"
(module
  (import "webprobe.v1" "register_passive_check" (func $register (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 0) "dup")
  (func (export "register")
    (drop (call $register (i32.const 0) (i32.const 3) (i32.const 1) (i32.const 2)))
    (drop (call $register (i32.const 0) (i32.const 3) (i32.const 1) (i32.const 2))))
  (func (export "check") (param i32)))
"#;
    let host = host(wat);
    assert_eq!(host.checks().len(), 1);
}

#[test]
fn infinite_loop_is_cut() {
    let wat = r#"
(module
  (import "webprobe.v1" "register_passive_check" (func $register (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 0) "spin")
  (func (export "register")
    (drop (call $register (i32.const 0) (i32.const 4) (i32.const 1) (i32.const 2))))
  (func (export "check") (param i32)
    (loop $l br $l)))
"#;
    let host = host(wat);
    let outcome = host.invoke(0, b"req", b"resp");
    let Outcome::Trapped { reason, .. } = outcome else {
        panic!("expected Trapped, got {outcome:?}");
    };
    // Fuel exhaustion lands long before the 15 s epoch deadline.
    assert!(
        reason.contains("fuel") || reason.contains("epoch"),
        "cut by fuel or epoch: {reason}"
    );
}

#[test]
fn out_of_bounds_write_traps() {
    let wat = r#"
(module
  (import "webprobe.v1" "register_passive_check" (func $register (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 0) "oob")
  (func (export "register")
    (drop (call $register (i32.const 0) (i32.const 3) (i32.const 1) (i32.const 2))))
  (func (export "check") (param i32)
    (i32.store (i32.const 65536) (i32.const 1))))
"#;
    let host = host(wat);
    let outcome = host.invoke(0, b"req", b"resp");
    let Outcome::Trapped { reason, .. } = outcome else {
        panic!("expected Trapped, got {outcome:?}");
    };
    assert!(reason.contains("out of bounds"), "bounds trap: {reason}");
}

#[test]
fn issue_flood_is_capped() {
    let wat = r#"
(module
  (import "webprobe.v1" "register_passive_check" (func $register (param i32 i32 i32 i32) (result i32)))
  (import "webprobe.v1" "issue" (func $issue (param i32 i32 i32 i32 i32)))
  (memory (export "memory") 1)
  (data (i32.const 0) "flood")
  (data (i32.const 64) "detail")
  (func (export "register")
    (drop (call $register (i32.const 0) (i32.const 5) (i32.const 1) (i32.const 2))))
  (func (export "check") (param i32)
    (local $i i32)
    (loop $l
      (call $issue (local.get 0) (i32.const 64) (i32.const 6) (i32.const 1) (i32.const 2))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $l (i32.lt_u (local.get $i) (i32.const 100))))))
"#;
    let host = host(wat);
    let outcome = host.invoke(0, b"req", b"resp");
    let Outcome::Ran { issues, log } = outcome else {
        panic!("expected Ran, got {outcome:?}");
    };
    assert_eq!(issues.len(), MAX_ISSUES_PER_CALL);
    assert!(log.iter().any(|line| line.contains("cap reached")));
}

#[test]
fn malformed_and_component_bytes_fail_closed() {
    let (_dir, verified) = write_extension(b"this is not a wasm module", "");
    assert!(matches!(
        Host::load(&verified),
        Err(LoadError::Malformed(_))
    ));
    // A component-model binary (magic, version 0x0d, layer 0x01).
    let (_dir, verified) = write_extension(b"\0asm\x0d\0\x01\0", "");
    assert!(matches!(
        Host::load(&verified),
        Err(LoadError::Malformed(_)) | Err(LoadError::Component)
    ));
}

#[test]
fn oversized_exchange_skips() {
    let host = host(SAMPLE);
    let big = vec![b'x'; MAX_EXCHANGE_BYTES + 1];
    let outcome = host.invoke(0, &big, b"resp");
    let Outcome::Skipped { reason } = outcome else {
        panic!("expected Skipped, got {outcome:?}");
    };
    assert!(reason.contains("cap"), "skip names the cap: {reason}");
}

#[test]
fn unknown_check_id_skips() {
    let host = host(SAMPLE);
    assert!(matches!(
        host.invoke(7, b"req", b"resp"),
        Outcome::Skipped { .. }
    ));
}

#[test]
fn guests_are_stateless_across_calls() {
    let wat = r#"
(module
  (import "webprobe.v1" "log" (func $log (param i32 i32 i32)))
  (import "webprobe.v1" "register_passive_check" (func $register (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (global $n (mut i32) (i32.const 0))
  (data (i32.const 0) "counter")
  (data (i32.const 96) "first")
  (data (i32.const 112) "again")
  (func (export "register")
    (drop (call $register (i32.const 0) (i32.const 7) (i32.const 1) (i32.const 2))))
  (func (export "check") (param i32)
    (if (i32.eqz (global.get $n))
      (then (call $log (i32.const 1) (i32.const 96) (i32.const 5)))
      (else (call $log (i32.const 1) (i32.const 112) (i32.const 5))))
    (global.set $n (i32.add (global.get $n) (i32.const 1)))))
"#;
    let host = host(wat);
    for round in 0..2 {
        let outcome = host.invoke(0, b"req", b"resp");
        let Outcome::Ran { log, .. } = outcome else {
            panic!("expected Ran, got {outcome:?}");
        };
        assert!(
            log.iter().any(|line| line.contains("first")),
            "round {round} sees a fresh store: {log:?}"
        );
        assert!(!log.iter().any(|line| line.contains("again")));
    }
}

#[test]
fn log_lines_are_capped() {
    let wat = r#"
(module
  (import "webprobe.v1" "log" (func $log (param i32 i32 i32)))
  (import "webprobe.v1" "register_passive_check" (func $register (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 0) "chatty")
  (data (i32.const 64) "line")
  (func (export "register")
    (drop (call $register (i32.const 0) (i32.const 6) (i32.const 1) (i32.const 2))))
  (func (export "check") (param i32)
    (local $i i32)
    (loop $l
      (call $log (i32.const 1) (i32.const 64) (i32.const 4))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $l (i32.lt_u (local.get $i) (i32.const 300))))))
"#;
    let host = host(wat);
    let outcome = host.invoke(0, b"req", b"resp");
    let Outcome::Ran { log, .. } = outcome else {
        panic!("expected Ran, got {outcome:?}");
    };
    assert_eq!(log.len(), MAX_LOG_LINES);
}

#[test]
fn log_read_is_capped_before_allocation() {
    // Review on #1380: an uncapped `len` made read_mem zero-allocate
    // ~2 GiB per call before the bounds check. The read is capped at
    // MAX_LOG_LINE + 1, so i32::MAX logs a truncated line, not an
    // allocation.
    let wat = r#"
(module
  (import "webprobe.v1" "log" (func $log (param i32 i32 i32)))
  (import "webprobe.v1" "register_passive_check" (func $register (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 0) "cap")
  (func (export "register")
    (drop (call $register (i32.const 0) (i32.const 3) (i32.const 1) (i32.const 2))))
  (func (export "check") (param i32)
    (local $i i32)
    (loop $fill
      (i32.store8 (local.get $i) (i32.const 65))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $fill (i32.lt_u (local.get $i) (i32.const 2048))))
    (call $log (i32.const 1) (i32.const 0) (i32.const 0x7fffffff))))
"#;
    let host = host(wat);
    let outcome = host.invoke(0, b"req", b"resp");
    let Outcome::Ran { log, .. } = outcome else {
        panic!("expected Ran, got {outcome:?}");
    };
    assert_eq!(log.len(), 1, "one truncated line: {log:?}");
    let line = &log[0];
    assert_eq!(line.len(), "l1: ".len() + MAX_LOG_LINE, "capped: {line:?}");
    assert!(line[4..].bytes().all(|b| b == b'A'));
}

#[test]
fn a_log_line_is_cut_at_a_character_boundary() {
    // 1023 `a` and a two-byte character: the cap lands inside it (#1800).
    let split = format!("{}\\c3\\a9", "a".repeat(MAX_LOG_LINE - 1));
    // Not UTF-8: every byte becomes a three-byte U+FFFD.
    let invalid = "\\ff".repeat(MAX_LOG_LINE);
    let logged = |data: &str| {
        let wat = format!(
            r#"
(module
  (import "webprobe.v1" "log" (func $log (param i32 i32 i32)))
  (import "webprobe.v1" "register_passive_check" (func $register (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 0) "cut")
  (data (i32.const 64) "{data}")
  (func (export "register")
    (drop (call $register (i32.const 0) (i32.const 3) (i32.const 1) (i32.const 2))))
  (func (export "check") (param i32)
    (call $log (i32.const 1) (i32.const 64) (i32.const 2000))))
"#
        );
        let outcome = host(&wat).invoke(0, b"req", b"resp");
        let Outcome::Ran { log, .. } = outcome else {
            panic!("expected Ran, got {outcome:?}");
        };
        assert_eq!(log.len(), 1, "{log:?}");
        log[0].clone()
    };
    assert_eq!(
        logged(&split),
        format!("l1: {}", "a".repeat(MAX_LOG_LINE - 1))
    );
    assert_eq!(
        logged(&invalid),
        format!("l1: {}", "\u{fffd}".repeat(MAX_LOG_LINE / 3))
    );
}

/// A guest whose table starts at `elements` and that logs what growing it by
/// one element returned.
fn table_guest(elements: usize) -> Result<Host, LoadError> {
    let wat = format!(
        r#"
(module
  (import "webprobe.v1" "log" (func $log (param i32 i32 i32)))
  (import "webprobe.v1" "register_passive_check" (func $register (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (table $t {elements} funcref)
  (data (i32.const 0) "table")
  (data (i32.const 64) "refused")
  (func (export "register")
    (drop (call $register (i32.const 0) (i32.const 5) (i32.const 1) (i32.const 2))))
  (func (export "check") (param i32)
    (if (i32.eq (table.grow $t (ref.null func) (i32.const 1)) (i32.const -1))
      (then (call $log (i32.const 1) (i32.const 64) (i32.const 7))))))
"#
    );
    let (_dir, verified) = write_extension(&wat::parse_str(&wat).unwrap(), "grants = [\"log\"]\n");
    Host::load(&verified)
}

#[test]
fn a_huge_table_fails_to_load() {
    // 100 million elements are 800 MB outside the linear memory cap (#1800).
    let Err(LoadError::Link(reason)) = table_guest(100_000_000) else {
        panic!("expected the load to fail");
    };
    assert!(reason.contains("table"), "names the table: {reason}");
}

#[test]
fn a_table_cannot_grow_past_the_limit() {
    let log = |elements| {
        let outcome = table_guest(elements).unwrap().invoke(0, b"req", b"resp");
        let Outcome::Ran { log, .. } = outcome else {
            panic!("expected Ran, got {outcome:?}");
        };
        log
    };
    assert_eq!(log(MAX_TABLE_ELEMENTS - 1), Vec::<String>::new());
    assert_eq!(log(MAX_TABLE_ELEMENTS), ["l1: refused"]);
}
