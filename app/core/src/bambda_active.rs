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

use crate::bambda_library::{Function, Script, Store, fingerprint};
use crate::ext_host::{JavaSidecar, LoadedExtension, SidecarOptions};
use crate::net::Shared;
use std::path::{Path, PathBuf};
use std::sync::Arc;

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
    /// The compiled check did not start in the extension sidecar.
    #[error("{0}")]
    Start(crate::ext_host::SidecarError),
}

const CLASS: &str = "WebProbeActiveBambda";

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
    if script.source.len() > crate::bambda::MAX_SOURCE {
        return Err(ActiveError::TooLarge);
    }
    let io = |e: std::io::Error| ActiveError::Io(format!("{}: {e}", out.display()));
    std::fs::create_dir_all(out.join("META-INF/services")).map_err(io)?;
    let source = out.join(format!("{CLASS}.java"));
    std::fs::write(&source, extension_source(script)).map_err(io)?;
    let done = std::process::Command::new(java)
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
        .arg(&source)
        .output()
        .map_err(|e| ActiveError::Io(format!("could not start the Java compiler: {e}")))?;
    if !done.status.success() {
        return Err(ActiveError::Compile(
            String::from_utf8_lossy(&done.stderr).trim().to_string(),
        ));
    }
    // Written last: a directory with this file is a complete build.
    std::fs::write(
        out.join("META-INF/services/burp.api.montoya.BurpExtension"),
        format!("{CLASS}\n"),
    )
    .map_err(io)
}

/// Where the build of `script` as written now is kept, so it is compiled
/// once and not at every start.
fn build_dir(script: &Script) -> PathBuf {
    let fp = fingerprint(&script.source);
    crate::paths::Lookup::process()
        .data_dir()
        .join("bambda-active")
        .join(format!("{}-{}", script.id, &fp[..fp.len().min(16)]))
}

/// The loaded extension for `script`, compiling it when there is no build
/// of this source yet.
pub fn start(shared: &Arc<Shared>, script: &Script) -> Result<LoadedExtension, ActiveError> {
    let java = crate::paths::java().map_err(|e| ActiveError::Tools(e.to_string()))?;
    let api = crate::paths::montoya_jar().map_err(|e| ActiveError::Tools(e.to_string()))?;
    let dir = build_dir(script);
    if !dir
        .join("META-INF/services/burp.api.montoya.BurpExtension")
        .is_file()
    {
        build(&java, &api, script, &dir)?;
    }
    let sidecar = JavaSidecar::spawn_opts(
        &dir.to_string_lossy(),
        Some(crate::ext_calls::host_link(shared)),
        SidecarOptions::for_this_session(),
    )
    .map_err(ActiveError::Start)?;
    Ok(LoadedExtension::new(sidecar))
}

/// Load every enabled saved active check into the extension host,
/// replacing the ones loaded before (so it can be called again after a
/// check is enabled, disabled or edited). Returns how many are loaded. A
/// check that does not compile or start is reported in the event log.
pub fn load_enabled(shared: &Arc<Shared>) -> usize {
    crate::ext_host::with_host(shared, |host| {
        host.extensions
            .retain(|e| !is_check_extension(e.hooks.extension_name()));
    });
    let mut loaded = 0;
    for script in Store::default_store().enabled_active_checks() {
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
    loaded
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
    let java = crate::paths::java().map_err(|e| ActiveError::Tools(e.to_string()))?;
    let api = crate::paths::montoya_jar().map_err(|e| ActiveError::Tools(e.to_string()))?;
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
        let config = crate::scan_config::shared_config(shared).lock().clone();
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
                let up = if e.https {
                    crate::net::send_tls_raw(self.shared, &e.host, e.port, request)
                } else {
                    crate::net::send_raw(self.shared, &e.host, e.port, request)
                };
                up.resp
            }
            fn build(&self, point: usize, payload: &[u8]) -> Option<Vec<u8>> {
                let ip = self.points.get(point)?;
                Some(
                    crate::scan::inject_payload(
                        self.request,
                        ip,
                        &String::from_utf8_lossy(payload),
                    )
                    .into_bytes(),
                )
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
    if Store::default_store().enabled_active_checks().is_empty()
        && !crate::ext_host::with_host(shared, |host| {
            host.extensions
                .iter()
                .any(|e| is_check_extension(e.hooks.extension_name()))
        })
    {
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

    #[test]
    fn only_extensions_with_the_prefix_are_checks() {
        assert!(is_check_extension("Bambda scan check: x"));
        assert!(!is_check_extension("Logger++"));
    }
}
