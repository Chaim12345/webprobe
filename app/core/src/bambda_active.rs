//! S-03: a Bambda as an active scan check.
//!
//! A passive check sees one recorded exchange and is run by the one-shot
//! Bambda runner. An active check has to send requests during a scan, so
//! it runs where extensions' active checks already run: the script is
//! wrapped in a small Montoya extension that registers an
//! `ActiveScanCheck`, compiled, and loaded in the extension sidecar. The
//! scanner then calls it per insertion point (or once per request) with
//! `requestResponse`, `insertionPoint`, `http`, `api` and `utilities`,
//! and its requests go through the scan's own send path.
//!
//! What it raises is reported as Burp's type "Bambda generated issue"
//! (0x09008000), like a passive check's findings.

use crate::bambda_library::{Function, Script, Store};
use crate::ext_host::{JavaSidecar, LoadedExtension, SidecarOptions};
use crate::net::Shared;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// The extension name of a loaded active check: this prefix, then the
/// script's name. Issues from an extension so named are filed as Bambda
/// issues.
pub const EXTENSION_PREFIX: &str = webprobe_support::issues::BAMBDA_CHECK_EXTENSION_PREFIX;

/// Why an active check could not be built or loaded.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ActiveError {
    #[error("source exceeds 128 KiB")]
    TooLarge,
    /// No JDK or no Montoya API jar.
    #[error("{0}")]
    Tools(String),
    #[error("{0}")]
    Io(String),
    /// The Java compiler's messages.
    #[error("{0}")]
    Compile(String),
    /// The Java compiler ran past its time limit and was killed.
    #[error("the Java compiler did not finish within {} s and was stopped", .0.as_secs())]
    CompileTimeout(Duration),
    /// The compiled check did not start in the extension sidecar.
    #[error("{0}")]
    Start(crate::ext_host::SidecarError),
}

const CLASS: &str = "WebProbeActiveBambda";

/// The file that makes a directory a loadable extension, inside it.
const SERVICE: &str = "META-INF/services/burp.api.montoya.BurpExtension";

/// How long the Java compiler may take for one check, as for the other
/// Bambdas.
const COMPILE_DEADLINE: Duration = Duration::from_secs(60);

/// The script's own name for an issue reported by `extension`, when that
/// extension is a loaded active Bambda check.
pub fn is_check_extension(extension: &str) -> bool {
    extension.starts_with(EXTENSION_PREFIX)
}

/// A Java string literal for `text`.
fn java_string(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_ascii() && !c.is_ascii_control() => out.push(c),
            c => {
                let mut units = [0u16; 2];
                for unit in c.encode_utf16(&mut units) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
        }
    }
    out.push('"');
    out
}

/// The Montoya extension that runs `script` as an active scan check.
pub fn extension_source(script: &Script) -> String {
    let scope = if script.function == Function::ScanCheckActivePerRequest {
        "PER_REQUEST"
    } else {
        "PER_INSERTION_POINT"
    };
    let name = java_string(&format!("{EXTENSION_PREFIX}{}", script.name));
    let check = java_string(&script.name);
    let source = &script.source;
    format!(
        r#"import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.Http;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.StatusCodeClass;
import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.scanner.AuditResult;
import burp.api.montoya.scanner.audit.insertionpoint.AuditInsertionPoint;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import burp.api.montoya.scanner.scancheck.ActiveScanCheck;
import burp.api.montoya.scanner.scancheck.ScanCheckType;
import burp.api.montoya.utilities.Utilities;
import java.util.ArrayList;
import java.util.List;

public final class {CLASS} implements BurpExtension {{
    static AuditResult check(HttpRequestResponse requestResponse, AuditInsertionPoint insertionPoint, Http http, MontoyaApi api, Utilities utilities) throws Exception {{
{source}
    }}

    @Override
    public void initialize(MontoyaApi api) {{
        api.extension().setName({name});
        api.scanner().registerActiveScanCheck(new ActiveScanCheck() {{
            @Override
            public String checkName() {{ return {check}; }}

            @Override
            public AuditResult doCheck(HttpRequestResponse requestResponse, AuditInsertionPoint insertionPoint, Http http) {{
                try {{
                    AuditResult result = check(requestResponse, insertionPoint, http, api, api.utilities());
                    return result == null ? AuditResult.auditResult() : result;
                }} catch (Exception failure) {{
                    api.logging().logToError("Bambda scan check " + {check} + " failed: " + failure);
                    return AuditResult.auditResult();
                }}
            }}
        }}, ScanCheckType.{scope});
    }}
}}
"#
    )
}

/// Compile `script` into `out` as a loadable extension directory. Returns
/// javac's messages when it does not compile.
pub fn build(java: &Path, api: &Path, script: &Script, out: &Path) -> Result<(), ActiveError> {
    build_within(java, api, script, out, COMPILE_DEADLINE)
}

fn build_within(
    java: &Path,
    api: &Path,
    script: &Script,
    out: &Path,
    deadline: Duration,
) -> Result<(), ActiveError> {
    if script.source.len() > crate::bambda::MAX_SOURCE {
        return Err(ActiveError::TooLarge);
    }
    let io = |e: std::io::Error| ActiveError::Io(format!("{}: {e}", out.display()));
    std::fs::create_dir_all(out.join("META-INF/services")).map_err(io)?;
    let source = out.join(format!("{CLASS}.java"));
    std::fs::write(&source, extension_source(script)).map_err(io)?;
    let mut javac = std::process::Command::new(java);
    javac
        .args([
            "-Xmx256m",
            "-m",
            "jdk.compiler/com.sun.tools.javac.Main",
            "-proc:none",
            "-nowarn",
            "-encoding",
            "UTF-8",
            "-cp",
        ])
        .arg(api)
        .arg("-d")
        .arg(out)
        .arg(&source);
    let (status, _, stderr) =
        crate::bambda::run(javac, deadline, &Default::default()).map_err(|e| match e {
            crate::bambda::Error::Timeout => ActiveError::CompileTimeout(deadline),
            crate::bambda::Error::Io(e) => {
                ActiveError::Io(format!("could not run the Java compiler: {e}"))
            }
            e => ActiveError::Compile(e.to_string()),
        })?;
    if !status.success() {
        return Err(ActiveError::Compile(
            String::from_utf8_lossy(&stderr).trim().to_string(),
        ));
    }
    // Written last: a directory with this file is a complete build.
    std::fs::write(out.join(SERVICE), format!("{CLASS}\n")).map_err(io)
}

/// The directory name of the build of `script` against `api`. Everything
/// the build is made from is in it (the generated source holds the script's
/// name, function and source), so a change to any of them is a new build.
fn build_name(api: &Path, script: &Script) -> Result<String, ActiveError> {
    use sha2::Digest;
    let jar = std::fs::read(api).map_err(|e| ActiveError::Io(format!("{}: {e}", api.display())))?;
    let mut hash = sha2::Sha256::new();
    hash.update(sha2::Sha256::digest(jar));
    hash.update(extension_source(script));
    let hash = crate::util::hex_encode(&hash.finalize());
    Ok(format!("{}-{}", script.id, &hash[..16]))
}

fn is_complete(dir: &Path) -> bool {
    dir.join(SERVICE).is_file()
}

/// The build of `script` as written now under `root`, compiled when there
/// is none, so a check is compiled once and not at every start. It is made
/// in a directory of its own and moved into place whole: another process
/// building the same check, or a build cut short, never leaves a mixture.
fn cached_build(
    java: &Path,
    api: &Path,
    script: &Script,
    root: &Path,
) -> Result<PathBuf, ActiveError> {
    struct Staging(PathBuf);
    impl Drop for Staging {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let dir = root.join(build_name(api, script)?);
    if is_complete(&dir) {
        return Ok(dir);
    }
    let staging = Staging(root.join(format!(
        ".building-{}-{}",
        std::process::id(),
        crate::util::rnd_id(8)
    )));
    build(java, api, script, &staging.0)?;
    if webprobe_support::files::replace(&staging.0, &dir).is_err() && !is_complete(&dir) {
        // What is in the way is not a build that can be used.
        let _ = std::fs::remove_dir_all(&dir);
        if let Err(e) = webprobe_support::files::replace(&staging.0, &dir)
            && !is_complete(&dir)
        {
            return Err(ActiveError::Io(format!("{}: {e}", dir.display())));
        }
    }
    Ok(dir)
}

/// The loaded extension for `script`, compiling it when there is no build
/// of it yet.
pub fn start(shared: &Arc<Shared>, script: &Script) -> Result<LoadedExtension, ActiveError> {
    let java = crate::jdk::java_fetching().map_err(|e| ActiveError::Tools(e.to_string()))?;
    let api =
        crate::maven::montoya_jar_fetching().map_err(|e| ActiveError::Tools(e.to_string()))?;
    let root = crate::paths::Lookup::process()
        .data_dir()
        .join("bambda-active");
    let dir = cached_build(&java, &api, script, &root)?;
    let sidecar = JavaSidecar::spawn_opts(
        &dir.to_string_lossy(),
        Some(crate::ext_calls::host_link(shared)),
        SidecarOptions::for_this_session(),
    )
    .map_err(ActiveError::Start)?;
    Ok(LoadedExtension::new(sidecar))
}

/// The reloads of the active checks asked for, and the last one done.
#[derive(Default)]
struct Reloads {
    /// How many were asked for: a request's number is the count with it.
    asked: AtomicU64,
    /// Held for as long as a reload runs, so there is one at a time.
    last: crate::sync::Mutex<Reload>,
}

/// A finished reload.
#[derive(Clone, Copy, Default)]
struct Reload {
    /// The newest request made before it read the saved checks: it answers
    /// this one and every earlier one.
    answers: u64,
    loaded: usize,
}

crate::net::tool_slot!(ReloadSlot(Reloads));

/// Load every enabled saved active check into the extension host,
/// replacing the ones loaded before (so it can be called again after a
/// check is enabled, disabled or edited). Returns how many are loaded. A
/// check that does not compile or start is reported in the event log.
///
/// One reload runs at a time. A call made during one waits, and then one
/// more reload answers every call that waited, so the last saved state is
/// the one loaded.
pub fn load_enabled(shared: &Arc<Shared>) -> usize {
    reload(
        shared,
        || Store::default_store().enabled_active_checks(),
        start,
    )
}

/// [`load_enabled`] with the saved checks read by `saved` and each one
/// started by `start`.
fn reload(
    shared: &Arc<Shared>,
    saved: impl Fn() -> Vec<Script>,
    start: impl Fn(&Arc<Shared>, &Script) -> Result<LoadedExtension, ActiveError>,
) -> usize {
    let reloads: ReloadSlot = shared.tool_state.get_or_insert();
    let request = reloads.asked.fetch_add(1, Ordering::SeqCst) + 1;
    // A reload that panicked leaves `last` as it was, so the next call here
    // does the work.
    let mut last = reloads.last.lock();
    if last.answers >= request {
        return last.loaded;
    }
    let answers = reloads.asked.load(Ordering::SeqCst);
    let old: Vec<LoadedExtension> = crate::ext_host::with_host(shared, |host| {
        host.extensions
            .extract_if(.., |e| is_check_extension(e.hooks.extension_name()))
            .collect()
    });
    // Unloading a JVM takes up to seconds: not under the host lock, which
    // the window and the proxy take.
    drop(old);
    let mut loaded = 0;
    for script in saved() {
        match start(shared, &script) {
            Ok(extension) => {
                crate::ext_host::with_host(shared, |host| host.extensions.push(extension));
                loaded += 1;
            }
            Err(e) => shared.log(&format!(
                "Bambda active scan check \"{}\" was not loaded: {e}",
                script.name
            )),
        }
    }
    *last = Reload { answers, loaded };
    loaded
}

/// No active check is loaded and none is being loaded. While a reload runs
/// the answer is no: it may be starting a check that was just disabled.
fn none_loaded(shared: &Shared) -> bool {
    let reloads: ReloadSlot = shared.tool_state.get_or_insert();
    let idle = reloads.last.try_lock().is_some();
    idle && crate::ext_host::with_host(shared, |host| {
        !host
            .extensions
            .iter()
            .any(|e| is_check_extension(e.hooks.extension_name()))
    })
}

/// What a test run of an active check did.
pub struct TestRun {
    pub issues: Vec<webprobe_support::issues::ScanIssue>,
    /// Requests the check sent to the target.
    pub requests: usize,
    /// Insertion points the request has.
    pub points: usize,
}

/// Most requests one test run may send.
pub const MAX_TEST_REQUESTS: usize = 200;

/// Run `script` once against `entry`, outside any scan: the check is
/// compiled to a scratch directory, loaded in its own sidecar, given the
/// request's insertion points, and unloaded afterwards. Its requests are
/// really sent to `entry`'s host (at most [`MAX_TEST_REQUESTS`]). Nothing
/// is added to the issue list; the caller decides.
pub fn test_run(
    shared: &Arc<Shared>,
    script: &Script,
    entry: &crate::net::HistEntry,
) -> Result<TestRun, ActiveError> {
    use webprobe_support::ext::{ProxyHooks, ScanHelper};
    let java = crate::jdk::java_fetching().map_err(|e| ActiveError::Tools(e.to_string()))?;
    let api =
        crate::maven::montoya_jar_fetching().map_err(|e| ActiveError::Tools(e.to_string()))?;
    let dir = std::env::temp_dir().join(format!(
        "webprobe-bambda-test-{}-{}",
        std::process::id(),
        crate::util::rnd_id(8)
    ));
    let built = build(&java, &api, script, &dir);
    let run = built.and_then(|()| {
        let sidecar = JavaSidecar::spawn_opts(
            &dir.to_string_lossy(),
            Some(crate::ext_calls::host_link(shared)),
            SidecarOptions::for_this_session(),
        )
        .map_err(ActiveError::Start)?;
        let request = String::from_utf8_lossy(&entry.req_raw).into_owned();
        // The points a scan would audit, by the current scan configuration.
        let config = crate::scan_config::run_config(shared).lock().clone();
        let points = crate::scan::audit_points(&request, &config);

        struct Target<'a> {
            shared: &'a Shared,
            entry: &'a crate::net::HistEntry,
            request: &'a str,
            points: &'a [crate::scan::InsertionPoint],
            sent: std::sync::atomic::AtomicUsize,
        }
        impl ScanHelper for Target<'_> {
            fn send(&self, request: &[u8]) -> Option<Vec<u8>> {
                use std::sync::atomic::Ordering;
                if self.sent.fetch_add(1, Ordering::SeqCst) >= MAX_TEST_REQUESTS {
                    return None;
                }
                let e = self.entry;
                // Through the Scanner's resource pool, as a BCheck test
                // run's sends are.
                crate::resource_pool::pooled_exchange(
                    self.shared,
                    e.https,
                    &e.host,
                    e.port,
                    request,
                )
                .resp
            }
            fn build(&self, point: usize, payload: &[u8]) -> Option<Vec<u8>> {
                let ip = self.points.get(point)?;
                Some(crate::scan::inject_payload_bytes(self.request, ip, payload))
            }
            fn stopped(&self) -> bool {
                self.sent.load(std::sync::atomic::Ordering::SeqCst) >= MAX_TEST_REQUESTS
            }
        }
        let target = Target {
            shared,
            entry,
            request: &request,
            points: &points,
            sent: Default::default(),
        };
        let message = crate::ext_host::ScanMessage {
            request: entry.req_raw.to_vec(),
            response: entry.resp_raw.as_ref().map(|r| r.to_vec()),
            service: crate::ext_host::HttpService::new(&entry.host, entry.port, entry.https),
            points: points
                .iter()
                .map(|p| {
                    crate::ext_host::ScanPoint::new(
                        p.name.clone(),
                        p.decoded_value(),
                        p.kind.point_type().montoya_type(),
                    )
                })
                .collect(),
        };
        let issues = sidecar.scan_active(&message, &target);
        Ok(TestRun {
            issues,
            requests: target
                .sent
                .load(std::sync::atomic::Ordering::SeqCst)
                .min(MAX_TEST_REQUESTS),
            points: points.len(),
        })
    });
    let _ = std::fs::remove_dir_all(&dir);
    run
}

/// [`load_enabled`] off the calling thread (starting a JVM takes a while);
/// the outcome goes to the event log.
pub fn load_enabled_in_background(shared: &Arc<Shared>) {
    if Store::default_store().enabled_active_checks().is_empty() && none_loaded(shared) {
        return;
    }
    let shared = Arc::clone(shared);
    crate::util::spawn_contained("bambda-active", move || {
        let loaded = load_enabled(&shared);
        shared.log(&format!("{loaded} Bambda active scan check(s) loaded"));
        shared.wake();
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_wrapper_names_the_check_and_picks_its_scope() {
        let mut script = Script::new(
            "Quote \"probe\"\n".into(),
            Function::ScanCheckActive,
            "return null;".into(),
        );
        let per_point = extension_source(&script);
        assert!(per_point.contains("ScanCheckType.PER_INSERTION_POINT"));
        assert!(per_point.contains(r#"setName("Bambda scan check: Quote \"probe\"\n")"#));
        assert!(
            per_point.contains("AuditInsertionPoint insertionPoint, Http http, MontoyaApi api")
        );
        script.function = Function::ScanCheckActivePerRequest;
        assert!(extension_source(&script).contains("ScanCheckType.PER_REQUEST"));
    }

    #[test]
    fn java_strings_escape_what_would_end_the_literal() {
        assert_eq!(java_string("a\"b\\c"), r#""a\"b\\c""#);
        assert_eq!(java_string("é\u{1F600}"), "\"\\u00e9\\ud83d\\ude00\"");
        assert_eq!(java_string("x\u{7}"), "\"x\\u0007\"");
    }

    const PROBE: &str = r#"HttpRequest probe = insertionPoint.buildHttpRequestWithPayload(ByteArray.byteArray("wp<probe>"));
HttpRequestResponse got = http.sendRequest(probe);
if (got.response() == null || !got.response().bodyToString().contains("wp<probe>")) return null;
return AuditResult.auditResult(AuditIssue.auditIssue("Reflected probe",
    "The " + insertionPoint.name() + " parameter reflects input.", "Encode output.",
    requestResponse.request().url(), AuditIssueSeverity.MEDIUM, AuditIssueConfidence.FIRM,
    null, null, AuditIssueSeverity.MEDIUM, got));"#;

    /// A real JVM: the script is compiled into an extension, loaded in the
    /// sidecar, and run by the active-scan call with a scan helper. It
    /// sends its probe through the helper at each insertion point and
    /// raises a Bambda issue where the probe is reflected.
    #[test]
    fn an_active_check_probes_each_insertion_point_through_the_scan() {
        use crate::ext_host::{HttpService, ScanMessage};
        use webprobe_support::ext::{ProxyHooks, ScanHelper};
        let (Ok(java), Ok(api)) = (crate::paths::java(), crate::paths::montoya_jar()) else {
            assert!(
                std::env::var_os("WEBPROBE_REQUIRE_JAVA").is_none(),
                "required Bambda regression cannot run: no JDK or Montoya API jar"
            );
            eprintln!("skipping: no JDK or Montoya API jar");
            return;
        };
        let dir = std::env::temp_dir().join(format!(
            "wp-bambda-active-{}-{}",
            std::process::id(),
            crate::util::rnd_id(6)
        ));
        let script = Script::new("Reflection".into(), Function::ScanCheckActive, PROBE.into());
        build(&java, &api, &script, &dir).expect("the check compiles");

        // A script that does not compile is refused with javac's message.
        let broken = Script::new(
            "Broken".into(),
            Function::ScanCheckActive,
            "return 1;".into(),
        );
        let error = build(&java, &api, &broken, &dir.join("broken")).unwrap_err();
        assert!(
            matches!(&error, ActiveError::Compile(m) if m.contains("incompatible types")),
            "{error}"
        );
        assert!(
            !dir.join("broken/META-INF/services/burp.api.montoya.BurpExtension")
                .exists(),
            "a failed build is not loadable"
        );

        let shared = crate::net::Shared::new();
        let sidecar = JavaSidecar::spawn_opts(
            &dir.to_string_lossy(),
            Some(crate::ext_calls::host_link(&shared)),
            SidecarOptions::for_this_session(),
        )
        .expect("the check loads");
        // The host appends where the extension was loaded from.
        assert!(
            sidecar
                .extension_name()
                .starts_with("Bambda scan check: Reflection"),
            "{}",
            sidecar.extension_name()
        );
        assert!(is_check_extension(sidecar.extension_name()));

        /// Insertion point 0 (`q`) is reflected by the target, 1 (`id`) is not.
        struct Target(crate::sync::Mutex<Vec<String>>);
        impl ScanHelper for Target {
            fn build(&self, point: usize, payload: &[u8]) -> Option<Vec<u8>> {
                let payload = String::from_utf8_lossy(payload);
                let query = if point == 0 {
                    format!("q={payload}&id=7")
                } else {
                    format!("q=a&id={payload}")
                };
                Some(format!("GET /s?{query} HTTP/1.1\r\nHost: h\r\n\r\n").into_bytes())
            }
            fn send(&self, request: &[u8]) -> Option<Vec<u8>> {
                let text = String::from_utf8_lossy(request).into_owned();
                let reflected = text.contains("q=wp<probe>");
                self.0.lock().push(text);
                let body = if reflected {
                    "you said wp<probe>"
                } else {
                    "nothing"
                };
                Some(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    )
                    .into_bytes(),
                )
            }
            fn stopped(&self) -> bool {
                false
            }
        }
        let target = Target(Default::default());
        let message = ScanMessage {
            request: b"GET /s?q=a&id=7 HTTP/1.1\r\nHost: h\r\n\r\n".to_vec(),
            response: Some(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec()),
            service: HttpService::new("h", 80, false),
            points: vec![
                crate::ext_host::ScanPoint::new("q", "a", "PARAM_URL"),
                crate::ext_host::ScanPoint::new("id", "7", "PARAM_URL"),
            ],
        };
        let issues = sidecar.scan_active(&message, &target);
        let sent = target.0.lock().clone();
        assert_eq!(sent.len(), 2, "one probe per insertion point: {sent:#?}");
        assert_eq!(issues.len(), 1);
        let issue = &issues[0];
        assert_eq!(issue.name, crate::bambda_scan::ISSUE_NAME);
        assert_eq!(issue.type_id, 0x0900_8000);
        assert_eq!(issue.ident, "Reflected probe");
        assert_eq!(
            (issue.sev.as_str(), issue.confidence.as_str()),
            ("medium", "Firm")
        );
        assert!(
            issue
                .detail
                .starts_with("<p><b>Reflected probe</b></p>The q parameter reflects input."),
            "{}",
            issue.detail
        );
        assert_eq!(
            issue.evidence.len(),
            1,
            "the probe exchange is the evidence"
        );
        assert!(
            issue
                .detail
                .ends_with("<p>Reported by the Bambda scan check Reflection.</p>"),
            "{}",
            issue.detail
        );
        drop(sidecar);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A test run against a live local target: the check is compiled,
    /// loaded on its own, sends real requests at each insertion point of
    /// the recorded request, and is not left in the extension host.
    #[test]
    fn a_test_run_sends_real_probes_and_leaves_nothing_loaded() {
        use std::io::{Read, Write};
        if crate::paths::java().is_err() || crate::paths::montoya_jar().is_err() {
            assert!(
                std::env::var_os("WEBPROBE_REQUIRE_JAVA").is_none(),
                "required Bambda regression cannot run: no JDK or Montoya API jar"
            );
            eprintln!("skipping: no JDK or Montoya API jar");
            return;
        }
        // Reflects the `q` parameter only.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(crate::sync::Mutex::new(Vec::<String>::new()));
        let log = Arc::clone(&seen);
        std::thread::spawn(move || {
            for mut conn in listener.incoming().flatten() {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") && conn.read_exact(&mut byte).is_ok() {
                    head.push(byte[0]);
                }
                let text = String::from_utf8_lossy(&head).into_owned();
                let line = text.lines().next().unwrap_or_default().to_string();
                let body = if line.contains("q=wp%3Cprobe%3E") || line.contains("q=wp<probe>") {
                    "you said wp<probe>"
                } else {
                    "nothing"
                };
                log.lock().push(line);
                let _ = conn.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                );
            }
        });
        let shared = crate::net::Shared::new();
        let entry = crate::net::HistEntry {
            id: 1,
            method: "GET".into(),
            host: "127.0.0.1".into(),
            port,
            path: "/s?q=a&id=7".into(),
            req_raw: format!("GET /s?q=a&id=7 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
                .into_bytes()
                .into(),
            resp_raw: Some(
                b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
                    .to_vec()
                    .into(),
            ),
            ..Default::default()
        };
        // The probe is URL-encoded by the insertion point; the page decodes it.
        let script = Script::new(
            "Reflection".into(),
            Function::ScanCheckActive,
            PROBE.replace(
                r#"got.response().bodyToString().contains("wp<probe>")"#,
                r#"got.response().bodyToString().contains("you said")"#,
            ),
        );
        let run = test_run(&shared, &script, &entry).expect("the test run completes");
        let requests = seen.lock().clone();
        assert!(run.points >= 2, "q and id at least: {}", run.points);
        assert_eq!(run.requests, requests.len(), "{requests:#?}");
        assert!(run.requests >= 2 && run.requests <= MAX_TEST_REQUESTS);
        assert_eq!(run.issues.len(), 1, "only q is reflected: {requests:#?}");
        assert_eq!(run.issues[0].ident, "Reflected probe");
        assert!(
            run.issues[0]
                .detail
                .contains("The q parameter reflects input.")
        );
        crate::ext_host::with_host(&shared, |host| {
            assert!(
                host.extensions.is_empty(),
                "a test run loads nothing for scans"
            );
        });
        assert!(
            shared.issues.lock().is_empty(),
            "nor does it report by itself"
        );
    }

    /// Stands in for a loaded extension. When it is unloaded it records
    /// whether the extension host's lock was free.
    struct FakeExtension {
        name: String,
        shared: std::sync::Weak<Shared>,
        unloaded: Unloaded,
    }
    impl webprobe_support::ext::ProxyHooks for FakeExtension {
        fn extension_name(&self) -> &str {
            &self.name
        }
    }
    impl Drop for FakeExtension {
        fn drop(&mut self) {
            if let Some(shared) = self.shared.upgrade() {
                let free = shared.ext_hooks.try_lock().is_some();
                self.unloaded.lock().push((self.name.clone(), free));
            }
        }
    }

    type Unloaded = Arc<crate::sync::Mutex<Vec<(String, bool)>>>;

    fn fake(shared: &Arc<Shared>, name: &str, unloaded: &Unloaded) -> LoadedExtension {
        LoadedExtension::new(FakeExtension {
            name: name.into(),
            shared: Arc::downgrade(shared),
            unloaded: Arc::clone(unloaded),
        })
    }

    fn check(name: &str) -> Script {
        Script::new(
            name.into(),
            Function::ScanCheckActive,
            "return null;".into(),
        )
    }

    fn start_fake(shared: &Arc<Shared>, script: &Script) -> Result<LoadedExtension, ActiveError> {
        let name = format!("{EXTENSION_PREFIX}{}", script.name);
        Ok(fake(shared, &name, &Default::default()))
    }

    fn loaded_names(shared: &Shared) -> Vec<String> {
        crate::ext_host::with_host(shared, |host| {
            host.extensions
                .iter()
                .map(|e| e.hooks.extension_name().to_string())
                .collect()
        })
    }

    /// Wait until `n` reloads of `shared`'s checks were asked for.
    fn wait_for_requests(shared: &Shared, n: u64) {
        let reloads: ReloadSlot = shared.tool_state.get_or_insert();
        let started = std::time::Instant::now();
        while reloads.asked.load(Ordering::SeqCst) < n {
            assert!(started.elapsed() < Duration::from_secs(30), "no request");
            std::thread::yield_now();
        }
    }

    /// #1797: unloading a JVM takes seconds and the window waits for the
    /// host's lock, so the old checks are unloaded with it free.
    #[test]
    fn old_checks_are_unloaded_with_the_host_unlocked() {
        let shared = Shared::in_memory();
        let unloaded = Unloaded::default();
        crate::ext_host::with_host(&shared, |host| {
            for name in ["Logger++", "Bambda scan check: old", "Other"] {
                host.extensions.push(fake(&shared, name, &unloaded));
            }
        });
        assert_eq!(reload(&shared, || vec![check("new")], start_fake), 1);
        assert_eq!(
            *unloaded.lock(),
            [("Bambda scan check: old".to_string(), true)]
        );
        assert_eq!(
            loaded_names(&shared),
            ["Logger++", "Other", "Bambda scan check: new"]
        );
    }

    /// #1797: a second reload during a first one must not add the checks a
    /// second time (each would send its requests twice).
    #[test]
    fn overlapping_reloads_load_each_check_once() {
        let shared = Shared::in_memory();
        let (entered_tx, entered) = std::sync::mpsc::channel();
        let (go, wait) = std::sync::mpsc::channel::<()>();
        let wait = crate::sync::Mutex::new(wait);
        std::thread::scope(|threads| {
            let run = || {
                reload(
                    &shared,
                    || vec![check("probe")],
                    |shared, script| {
                        entered_tx.send(()).unwrap();
                        wait.lock().recv_timeout(Duration::from_secs(30)).unwrap();
                        start_fake(shared, script)
                    },
                )
            };
            let first = threads.spawn(run);
            entered.recv().unwrap();
            let second = threads.spawn(run);
            let overlapped = entered.recv_timeout(Duration::from_millis(300)).is_ok();
            go.send(()).unwrap();
            go.send(()).unwrap();
            assert_eq!((first.join().unwrap(), second.join().unwrap()), (1, 1));
            assert_eq!(loaded_names(&shared), ["Bambda scan check: probe"]);
            assert!(!overlapped, "two reloads ran at once");
        });
    }

    /// #1797: what was saved during a reload is what ends up loaded, and
    /// one more reload answers everyone who asked meanwhile.
    #[test]
    fn requests_during_a_reload_share_one_more_that_loads_the_last_saved_state() {
        let shared = Shared::in_memory();
        let saved = crate::sync::Mutex::new(vec![check("before")]);
        let reads = AtomicU64::new(0);
        let (entered_tx, entered) = std::sync::mpsc::channel();
        let (go, wait) = std::sync::mpsc::channel::<()>();
        let wait = crate::sync::Mutex::new(wait);
        std::thread::scope(|threads| {
            let run = || {
                reload(
                    &shared,
                    || {
                        reads.fetch_add(1, Ordering::SeqCst);
                        saved.lock().clone()
                    },
                    |shared, script| {
                        if script.name == "before" {
                            entered_tx.send(()).unwrap();
                            wait.lock().recv_timeout(Duration::from_secs(30)).unwrap();
                        }
                        start_fake(shared, script)
                    },
                )
            };
            let first = threads.spawn(run);
            entered.recv().unwrap();
            // The check being started is disabled: that needs a reload,
            // though none is loaded yet.
            assert!(!none_loaded(&shared));
            let mut later = vec![threads.spawn(run)];
            wait_for_requests(&shared, 2);
            *saved.lock() = vec![check("after"), check("another")];
            later.push(threads.spawn(run));
            wait_for_requests(&shared, 3);
            go.send(()).unwrap();
            assert_eq!(first.join().unwrap(), 1);
            for thread in later {
                assert_eq!(thread.join().unwrap(), 2);
            }
        });
        assert_eq!(
            loaded_names(&shared),
            ["Bambda scan check: after", "Bambda scan check: another"]
        );
        assert_eq!(reads.load(Ordering::SeqCst), 2, "the first and one more");

        assert_eq!(reload(&shared, Vec::new, start_fake), 0);
        assert!(none_loaded(&shared));
    }

    /// A reload that panics neither blocks nor answers the ones that wait.
    #[test]
    fn a_reload_that_panics_does_not_stop_the_next_one() {
        let shared = Shared::in_memory();
        let (entered_tx, entered) = std::sync::mpsc::channel();
        std::thread::scope(|threads| {
            let first = threads.spawn(|| {
                reload(
                    &shared,
                    || vec![check("probe")],
                    |shared, _| {
                        entered_tx.send(()).unwrap();
                        wait_for_requests(shared, 2);
                        panic!("fixture: the start fails badly")
                    },
                )
            });
            entered.recv().unwrap();
            let waiting = threads.spawn(|| reload(&shared, || vec![check("probe")], start_fake));
            assert!(first.join().is_err());
            assert_eq!(waiting.join().unwrap(), 1);
        });
        assert_eq!(reload(&shared, || vec![check("probe")], start_fake), 1);
        assert_eq!(loaded_names(&shared), ["Bambda scan check: probe"]);
    }

    struct TempDir(PathBuf);
    impl TempDir {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!(
                "wp-bambda-build-{}-{}",
                std::process::id(),
                crate::util::rnd_id(8)
            ));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// #1797: the name and the function are compiled into the build, so
    /// changing either must not run the old one.
    #[test]
    fn a_build_is_kept_for_its_name_function_source_and_api() {
        let tmp = TempDir::new();
        let (api, newer) = (tmp.0.join("api.jar"), tmp.0.join("newer.jar"));
        std::fs::write(&api, "api").unwrap();
        std::fs::write(&newer, "newer api").unwrap();
        let script = check("probe");
        let name = build_name(&api, &script).unwrap();
        assert_eq!(build_name(&api, &script.clone()).unwrap(), name);
        let mut changed = vec![build_name(&newer, &script).unwrap()];
        for change in [
            (|s| s.name = "renamed".into()) as fn(&mut Script),
            |s| s.function = Function::ScanCheckActivePerRequest,
            |s| s.source = "return AuditResult.auditResult();".into(),
        ] {
            let mut script = script.clone();
            change(&mut script);
            changed.push(build_name(&api, &script).unwrap());
        }
        changed.push(name);
        let all = changed.len();
        changed.sort();
        changed.dedup();
        assert_eq!(changed.len(), all, "{changed:#?}");
        assert!(changed.iter().all(|n| n.starts_with(&script.id)));
    }

    /// A shell script in place of `java`; `$out` is javac's `-d` directory.
    /// A shell writes the file: one this process had open for writing could
    /// be refused as busy while another test's child holds a copy.
    #[cfg(unix)]
    fn fake_java(dir: &Path, body: &str) -> PathBuf {
        let java = dir.join("java");
        let text = format!(
            "#!/bin/sh\nwhile [ $# -gt 0 ]; do [ \"$1\" = -d ] && out=$2; shift; done\n{body}\n"
        );
        let written = std::process::Command::new("/bin/sh")
            .args(["-c", r#"printf %s "$2" > "$1" && chmod 700 "$1""#, "sh"])
            .arg(&java)
            .arg(text)
            .status()
            .unwrap();
        assert!(written.success());
        java
    }

    /// #1797: a compiler that hangs is stopped, with what it started.
    #[cfg(unix)]
    #[test]
    fn a_compiler_that_hangs_is_killed_at_the_deadline() {
        let tmp = TempDir::new();
        let java = fake_java(
            &tmp.0,
            "sleep 20 & echo $! > \"$out/child\"; echo $$ > \"$out/java\"; wait",
        );
        let out = tmp.0.join("out");
        let deadline = Duration::from_secs(2);
        let started = std::time::Instant::now();
        let error = build_within(&java, &tmp.0, &check("slow"), &out, deadline).unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(15));
        assert_eq!(error, ActiveError::CompileTimeout(deadline));
        assert_eq!(
            error.to_string(),
            "the Java compiler did not finish within 2 s and was stopped"
        );
        assert!(!is_complete(&out));
        for process in ["java", "child"] {
            let pid = std::fs::read_to_string(out.join(process)).unwrap();
            // Killed: gone, or a zombie nobody has collected yet.
            let state = std::process::Command::new("ps")
                .args(["-o", "stat=", "-p", pid.trim()])
                .output()
                .unwrap();
            let state = String::from_utf8_lossy(&state.stdout).trim().to_string();
            assert!(
                state.is_empty() || state.starts_with('Z'),
                "{process}: {state}"
            );
        }
    }

    /// More than a pipe holds on both outputs: neither blocks the compiler.
    #[cfg(unix)]
    #[test]
    fn a_chatty_compiler_finishes_and_its_errors_are_kept() {
        let tmp = TempDir::new();
        let java = fake_java(
            &tmp.0,
            "head -c 300000 /dev/zero | tr '\\0' o\nhead -c 300000 /dev/zero | tr '\\0' e >&2\necho 'the last error' >&2\nexit 1",
        );
        let error = build(&java, &tmp.0, &check("chatty"), &tmp.0.join("out")).unwrap_err();
        assert!(
            matches!(&error, ActiveError::Compile(m) if m.len() > 300_000 && m.ends_with("the last error")),
            "{:?}",
            error.to_string().len()
        );
    }

    /// #1797: a build appears under its name whole or not at all, replaces
    /// an unfinished one, and is compiled once.
    #[cfg(unix)]
    #[test]
    fn a_cached_build_is_whole_and_made_once() {
        let tmp = TempDir::new();
        let api = tmp.0.join("api.jar");
        std::fs::write(&api, "api").unwrap();
        let root = tmp.0.join("cache");
        let script = check("probe");
        let dir = root.join(build_name(&api, &script).unwrap());
        let entries = || {
            std::fs::read_dir(&root)
                .map(|d| d.flatten().map(|e| e.path()).collect::<Vec<_>>())
                .unwrap_or_default()
        };

        let failing = fake_java(&tmp.0, "echo partial > \"$out/A.class\"; exit 1");
        assert!(cached_build(&failing, &api, &script, &root).is_err());
        assert_eq!(entries(), Vec::<PathBuf>::new(), "nothing is left behind");

        // Left by a build that was cut short.
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("Stale.class"), "old").unwrap();
        let log = tmp.0.join("runs");
        let working = fake_java(
            &tmp.0,
            &format!(
                "echo run >> '{}'; echo class > \"$out/A.class\"",
                log.display()
            ),
        );
        for _ in 0..2 {
            assert_eq!(cached_build(&working, &api, &script, &root).unwrap(), dir);
        }
        assert!(is_complete(&dir) && dir.join("A.class").is_file());
        assert!(!dir.join("Stale.class").exists(), "not a mixture");
        assert_eq!(entries(), [dir]);
        assert_eq!(std::fs::read_to_string(log).unwrap(), "run\n");
    }

    /// Two builds of one check at once (two WebProbes): both get the same
    /// whole build.
    #[cfg(unix)]
    #[test]
    fn two_builds_at_once_share_one_whole_build() {
        let tmp = TempDir::new();
        let api = tmp.0.join("api.jar");
        std::fs::write(&api, "api").unwrap();
        let root = tmp.0.join("cache");
        let script = check("probe");
        // Each compiler waits for the other, then writes its id twice.
        let java = fake_java(
            &tmp.0,
            &format!(
                "echo x >> '{0}'\nwhile [ $(wc -l < '{0}') -lt 2 ]; do sleep 0.05; done\necho $$ > \"$out/A.class\"; sleep 0.1; echo $$ > \"$out/B.class\"",
                tmp.0.join("runs").display()
            ),
        );
        let build = || cached_build(&java, &api, &script, &root).unwrap();
        let (a, b) = std::thread::scope(|threads| {
            let other = threads.spawn(build);
            (build(), other.join().unwrap())
        });
        assert_eq!(a, b);
        assert!(is_complete(&a));
        let class = |name| std::fs::read_to_string(a.join(name)).unwrap();
        assert_eq!(class("A.class"), class("B.class"));
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 1);
    }

    #[test]
    fn only_extensions_with_the_prefix_are_checks() {
        assert!(is_check_extension("Bambda scan check: x"));
        assert!(!is_check_extension("Logger++"));
    }
}
