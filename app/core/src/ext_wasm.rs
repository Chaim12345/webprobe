//! F-25 slice c (issue #1316, design §6.1/§6.6): the Wasm extension
//! adapter. A `WasmExtension` wraps the wasmtime host (`webprobe-wasmext`)
//! and implements the same host-side traits the sidecar does, so
//! `ExtensionHost` and `passive_check_filtered` treat it as one more
//! `LoadedExtension` - no parallel registry (AR-10).
//!
//! Failure semantics mirror Path C: a trap in one call is logged and
//! counted; three strikes and the extension is marked dead and degrades to
//! pass-through. A reply-after-timeout cannot happen because calls are
//! synchronous on the store.

use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use webprobe_support::ext::{ExtUi, ProxyHooks, ScanMessage};
use webprobe_support::issues::ScanIssue;
use webprobe_wasmext::{Host, Outcome, Verified};

/// Strikes before a trapping extension is marked dead (the existing
/// MAX_FAILURES/MAX_TIMEOUTS discipline, design §6.5).
const MAX_STRIKES: usize = 3;
/// Retained output lines for the Extensions tab (the Path C 200-line
/// precedent).
const MAX_KEPT_LINES: usize = 200;

/// A verified Wasm extension running in the wasmtime host.
pub struct WasmExtension {
    name: String,
    host: Host,
    strikes: AtomicUsize,
    lines: Mutex<Vec<String>>,
}

impl WasmExtension {
    /// Compile the verified module, run the guest's registration and keep
    /// the checks it declares. A load failure is a start error on the
    /// Extensions tab, never a panic.
    pub fn load(verified: &Verified) -> Result<Self, webprobe_wasmext::LoadError> {
        let host = Host::load(verified)?;
        Ok(Self {
            name: verified.manifest.name.clone(),
            lines: Mutex::new(host.load_log().to_vec()),
            host,
            strikes: AtomicUsize::new(0),
        })
    }

    fn record(&self, line: String) {
        let mut lines = self.lines.lock().unwrap();
        if lines.len() >= MAX_KEPT_LINES {
            lines.remove(0);
        }
        lines.push(line);
    }

    fn run(&self, msg: &ScanMessage, enabled: &dyn Fn(&str) -> bool) -> Vec<ScanIssue> {
        if !self.healthy() {
            return Vec::new();
        }
        let response = msg.response.clone().unwrap_or_default();
        let mut out = Vec::new();
        for check in self.host.checks() {
            // A check switched off in the scan configuration is never
            // invoked: the guest's `check` export does not run and sees
            // nothing (design §7 acceptance 10).
            if !enabled(&check.name) {
                continue;
            }
            match self.host.invoke(check.id, &msg.request, &response) {
                Outcome::Ran { issues, log } => {
                    for line in log {
                        self.record(format!("{}: {line}", self.name));
                    }
                    out.extend(issues.into_iter().map(|issue| ScanIssue {
                        sev: issue.severity,
                        name: issue.name,
                        host: msg.service.host.clone(),
                        path: request_path(&msg.request),
                        // Attributed like a Montoya extension's issue, so the
                        // scan keeps it (Burp shows the same line).
                        detail: format!(
                            "{}<p>Reported by the extension {}.</p>",
                            issue.detail,
                            webprobe_support::util::html_encode(&self.name)
                        ),
                        confidence: issue.confidence,
                        ts: now_unix(),
                        // Evidence is the shared bounded exchange copy the
                        // engine attaches (design §6.6).
                        ..ScanIssue::default()
                    }));
                }
                Outcome::Trapped { reason, log } => {
                    for line in log {
                        self.record(format!("{}: {line}", self.name));
                    }
                    let strike = self.strikes.fetch_add(1, Ordering::Relaxed) + 1;
                    self.record(format!(
                        "{}: check '{}' trapped ({reason}); strike {strike}/{MAX_STRIKES}",
                        self.name, check.name
                    ));
                }
                Outcome::Skipped { reason } => {
                    self.record(format!(
                        "{}: check '{}' skipped: {reason}",
                        self.name, check.name
                    ));
                }
            }
        }
        out
    }
}

impl ProxyHooks for WasmExtension {
    fn extension_name(&self) -> &str {
        &self.name
    }

    fn hooks_registered(&self) -> &'static str {
        "scan-passive"
    }

    fn ui(&self) -> Option<ExtUi> {
        Some(ExtUi {
            passive_checks: self.host.checks().len(),
            ..ExtUi::default()
        })
    }

    fn healthy(&self) -> bool {
        self.strikes.load(Ordering::Relaxed) < MAX_STRIKES
    }

    fn errors(&self) -> Vec<String> {
        self.lines.lock().unwrap().clone()
    }

    fn scan_passive(&self, msg: &ScanMessage) -> Vec<ScanIssue> {
        self.run(msg, &|_| true)
    }

    fn scan_passive_filtered(
        &self,
        msg: &ScanMessage,
        enabled: &dyn Fn(&str) -> bool,
    ) -> Vec<ScanIssue> {
        self.run(msg, enabled)
    }
}

/// The path of the request's first line (`GET /path HTTP/1.1`), for the
/// issue's Burp-shaped location. Not a URL parse: the raw token, like the
/// history shows it.
fn request_path(request: &[u8]) -> String {
    let line = request
        .split(|b| *b == b'\n')
        .next()
        .unwrap_or_default()
        .split(|b| *b == b' ')
        .nth(1)
        .unwrap_or_default();
    String::from_utf8_lossy(line)
        .trim_end_matches('\r')
        .to_string()
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    //! Adapter-level acceptance evidence (design §7): 1 (the check
    //! registers and shows), 2 (an exchange yields a ScanIssue with the
    //! Burp vocabulary), 10 (a switched-off check is never invoked) and
    //! the strike-out discipline (§6.5). The engine-level
    //! `passive_check_filtered` run is covered in the slice PR's headless
    //! and scan tests.
    use super::*;
    use webprobe_support::ext::HttpService;

    /// A guest that registers one check and, per invocation, logs a line
    /// (the invocation side effect acceptance 10 watches for) and files
    /// one issue.
    const GUEST: &str = r#"
(module
  (import "webprobe.v1" "log" (func $log (param i32 i32 i32)))
  (import "webprobe.v1" "register_passive_check" (func $register (param i32 i32 i32 i32) (result i32)))
  (import "webprobe.v1" "issue" (func $issue (param i32 i32 i32 i32 i32)))
  (memory (export "memory") 1)
  (data (i32.const 0) "Wasm sample: test check")
  (data (i32.const 64) "proof detail")
  (data (i32.const 96) "ran")
  (func (export "register")
    (drop (call $register (i32.const 0) (i32.const 23) (i32.const 1) (i32.const 2))))
  (func (export "check") (param i32)
    (call $log (i32.const 1) (i32.const 96) (i32.const 3))
    (call $issue (local.get 0) (i32.const 64) (i32.const 12) (i32.const 1) (i32.const 2))))
"#;

    /// A guest whose check spins forever: every invocation traps on fuel.
    const SPINNER: &str = r#"
(module
  (import "webprobe.v1" "register_passive_check" (func $register (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 0) "spin")
  (func (export "register")
    (drop (call $register (i32.const 0) (i32.const 4) (i32.const 1) (i32.const 2))))
  (func (export "check") (param i32)
    (loop $l br $l)))
"#;

    fn extension(wat: &str) -> WasmExtension {
        use sha2::Digest as _;
        let module = wat::parse_str(wat).unwrap();
        let dir = std::env::temp_dir().join(format!(
            "webprobe-ext-wasm-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let sha = sha2::Sha256::digest(&module)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        std::fs::write(
            dir.join(webprobe_wasmext::MANIFEST_FILE),
            format!(
                "version = 1\nname = \"demo\"\nmodule = \"demo.wasm\"\nsha256 = \"{sha}\"\ngrants = [\"log\"]\n"
            ),
        )
        .unwrap();
        std::fs::write(dir.join("demo.wasm"), &module).unwrap();
        let verified =
            webprobe_wasmext::load_verified(&dir.join(webprobe_wasmext::MANIFEST_FILE)).unwrap();
        let extension = WasmExtension::load(&verified).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        extension
    }

    fn msg() -> ScanMessage {
        ScanMessage {
            request: b"GET /p HTTP/1.1\r\nHost: example.test\r\n\r\n".to_vec(),
            response: Some(b"HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n".to_vec()),
            service: HttpService::new("example.test", 443, true),
            points: Vec::new(),
            run: None,
        }
    }

    #[test]
    fn registers_one_check_and_shows_it() {
        let extension = extension(GUEST);
        assert_eq!(extension.extension_name(), "demo");
        let ui = extension.ui().expect("a Wasm extension reports a UI");
        assert_eq!(ui.passive_checks, 1);
        assert_eq!(ui.active_checks, 0);
        assert!(extension.healthy());
    }

    #[test]
    fn an_exchange_yields_a_scan_issue() {
        let extension = extension(GUEST);
        let issues = extension.scan_passive(&msg());
        assert_eq!(issues.len(), 1);
        let issue = &issues[0];
        assert_eq!(issue.name, "Wasm sample: test check");
        assert_eq!(issue.sev, "low");
        assert_eq!(issue.confidence, "Certain");
        assert!(
            issue
                .detail
                .starts_with("proof detail<p>Reported by the extension "),
            "{}",
            issue.detail
        );
        assert_eq!(issue.host, "example.test");
        assert_eq!(issue.path, "/p");
        assert!(issue.ts > 0);
        // The guest logged its invocation.
        assert!(
            extension.errors().iter().any(|line| line.contains("ran")),
            "log lines reach the Extensions tab: {:?}",
            extension.errors()
        );
    }

    #[test]
    fn a_switched_off_check_is_never_invoked() {
        let extension = extension(GUEST);
        let issues = extension.scan_passive_filtered(&msg(), &|_| false);
        assert!(issues.is_empty());
        // No log line: the guest's `check` export never ran (design §7.10).
        assert!(
            !extension.errors().iter().any(|line| line.contains("ran")),
            "a switched-off check leaves no side effects: {:?}",
            extension.errors()
        );
    }

    #[test]
    fn three_traps_mark_the_extension_dead() {
        let extension = extension(SPINNER);
        for round in 0..MAX_STRIKES {
            assert!(extension.healthy(), "round {round}");
            assert!(extension.scan_passive(&msg()).is_empty());
        }
        assert!(
            !extension.healthy(),
            "after {MAX_STRIKES} strikes the extension is dead"
        );
        // Dead means pass-through: no further invocations, no issues.
        assert!(extension.scan_passive(&msg()).is_empty());
        assert!(
            extension
                .errors()
                .iter()
                .any(|line| line.contains("strike 3/3")),
            "the strikes are on the Extensions tab: {:?}",
            extension.errors()
        );
    }
}
