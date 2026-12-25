//! #964: the headless binary refuses to start a run whose requested
//! extensions did not load, and says so before any traffic is sent.

use std::process::{Command, Stdio};

fn headless(args: &[&str], data_dir: &std::path::Path) -> std::process::Output {
    headless_with(args, data_dir, None)
}

/// [`headless`] with `WEBPROBE_BURP_JAR` pointing at `api` when given.
fn headless_with(
    args: &[&str],
    data_dir: &std::path::Path,
    api: Option<&std::path::Path>,
) -> std::process::Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_webprobe-headless"));
    if let Some(api) = api {
        cmd.env("WEBPROBE_BURP_JAR", api);
    }
    cmd.args(args)
        .env("WEBPROBE_DATA_DIR", data_dir)
        .env_remove("WEBPROBE_EXT_JAR")
        .stdin(Stdio::null())
        .output()
        .expect("run webprobe-headless")
}

fn scratch(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("wp-headless-ext-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn a_missing_extension_stops_the_run_with_the_reason() {
    let dir = scratch("missing");
    let out = headless(
        &[
            "scan",
            "--extension",
            "/no/such/ext.jar",
            "http://127.0.0.1:9/",
        ],
        &dir,
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(6), "{err}");
    assert!(
        err.contains("Extension code can send requests of its own"),
        "{err}"
    );
    assert!(err.contains("/no/such/ext.jar"), "{err}");
    assert!(err.contains("extension failed to load"), "{err}");
    assert!(err.contains("not a file"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_bad_timeout_is_a_usage_error() {
    let dir = scratch("timeout");
    for bad in ["0", "abc", "999999"] {
        let out = headless(&["proxy", "--extension-timeout", bad], &dir);
        assert_eq!(out.status.code(), Some(2), "{bad}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("--extension-timeout"), "{bad}: {err}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_default_run_prints_no_extension_note() {
    let dir = scratch("default");
    // A valid scan of a closed port runs the whole start-up path and ends:
    // no extension was asked for, so no note is printed and nothing is loaded.
    let out = headless(&["scan", "http://127.0.0.1:9/"], &dir);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!err.contains("Loading extensions"), "{err}");
    assert!(!err.contains("extension failed to load"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_environment_opt_out_beats_a_requested_extension() {
    let dir = scratch("optout");
    let out = Command::new(env!("CARGO_BIN_EXE_webprobe-headless"))
        .args([
            "scan",
            "--extension",
            "/no/such/ext.jar",
            "http://127.0.0.1:9/",
        ])
        .env("WEBPROBE_DATA_DIR", &dir)
        .env("WEBPROBE_NO_EXTENSIONS", "1")
        .stdin(Stdio::null())
        .output()
        .expect("run webprobe-headless");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!err.contains("Loading extensions"), "{err}");
    assert!(!err.contains("extension failed to load"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The JDK's compiler and jar tools, and the Montoya API jar, or `None`
/// (the test is skipped unless `WEBPROBE_REQUIRE_JAVA` is set).
fn java_tools() -> Option<(std::path::PathBuf, std::path::PathBuf)> {
    let found = webprobe_core::paths::java()
        .ok()
        .zip(webprobe_core::paths::montoya_jar().ok());
    if found.is_none() && std::env::var_os("WEBPROBE_REQUIRE_JAVA").is_some() {
        panic!("WEBPROBE_REQUIRE_JAVA is set but no JDK or Montoya API jar was found");
    }
    found
}

/// Compile `source` (class `class`) against `classpath` into a jar whose
/// service file names `service` -> `class`.
fn stage_jar(
    java: &std::path::Path,
    classpath: &std::path::Path,
    dir: &std::path::Path,
    class: &str,
    source: &str,
    service: Option<&str>,
) -> std::path::PathBuf {
    let src = dir.join(format!("{class}.java"));
    let classes = dir.join("classes");
    std::fs::create_dir_all(&classes).unwrap();
    std::fs::write(&src, source).unwrap();
    let javac = Command::new(java)
        .args([
            "-m",
            "jdk.compiler/com.sun.tools.javac.Main",
            "-proc:none",
            "-nowarn",
            "-cp",
        ])
        .arg(classpath)
        .arg("-d")
        .arg(&classes)
        .arg(&src)
        .output()
        .unwrap();
    assert!(
        javac.status.success(),
        "{}",
        String::from_utf8_lossy(&javac.stderr)
    );
    if let Some(service) = service {
        let services = classes.join("META-INF/services");
        std::fs::create_dir_all(&services).unwrap();
        std::fs::write(services.join(service), format!("{class}\n")).unwrap();
    }
    let jar = dir.join(format!("{class}.jar"));
    let packed = Command::new(java)
        .args(["-m", "jdk.jartool/sun.tools.jar.Main", "cf"])
        .arg(&jar)
        .arg("-C")
        .arg(&classes)
        .arg(".")
        .output()
        .unwrap();
    assert!(
        packed.status.success(),
        "{}",
        String::from_utf8_lossy(&packed.stderr)
    );
    jar
}

/// A local origin answering every request with a small HTML page.
fn origin() -> u16 {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let mut buf = [0u8; 8192];
            let _ = s.read(&mut buf);
            let body = "<html><body>staged</body></html>";
            let _ = write!(
                s,
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    port
}

/// #964: a staged Montoya scan-check jar loaded with `--extension` runs in
/// a headless scan, and what it reports reaches the scan's report; the
/// egress note names the jar on stderr.
#[test]
fn a_staged_montoya_scan_check_runs_in_a_headless_scan() {
    let Some((java, api)) = java_tools() else {
        eprintln!("skipping: no JDK or Montoya API jar");
        return;
    };
    let dir = scratch("staged-montoya");
    let jar = stage_jar(
        &java,
        &api,
        &dir,
        "StagedHeadlessCheck",
        r#"import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.scanner.AuditResult;
import burp.api.montoya.scanner.ConsolidationAction;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import burp.api.montoya.scanner.scancheck.PassiveScanCheck;
import burp.api.montoya.scanner.scancheck.ScanCheckType;
import java.util.List;

public final class StagedHeadlessCheck implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("Staged headless check");
        api.scanner().registerPassiveScanCheck(new PassiveScanCheck() {
            @Override
            public String checkName() { return "Staged headless check"; }

            @Override
            public AuditResult doCheck(HttpRequestResponse rr) {
                if (rr.response() == null || !rr.response().bodyToString().contains("staged")) {
                    return AuditResult.auditResult();
                }
                return AuditResult.auditResult(List.of(AuditIssue.auditIssue(
                    "Staged headless check finding",
                    "The staged jar saw the page.",
                    null,
                    rr.request().url(),
                    AuditIssueSeverity.INFORMATION,
                    AuditIssueConfidence.CERTAIN,
                    null,
                    null,
                    AuditIssueSeverity.INFORMATION,
                    rr)));
            }

            @Override
            public ConsolidationAction consolidateIssues(AuditIssue a, AuditIssue b) {
                return ConsolidationAction.KEEP_EXISTING;
            }
        }, ScanCheckType.PER_REQUEST);
    }
}
"#,
        Some("burp.api.montoya.BurpExtension"),
    );
    let port = origin();
    let report = dir.join("report.xml");
    // With the jar found above: the run has a data directory of its own, and
    // would download the API again.
    let out = headless_with(
        &[
            "scan",
            "--extension",
            jar.to_str().unwrap(),
            "--report",
            report.to_str().unwrap(),
            &format!("http://127.0.0.1:{port}/"),
        ],
        &dir,
        Some(&api),
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{err}");
    assert!(
        err.contains("Extension code can send requests of its own"),
        "{err}"
    );
    assert!(err.contains("StagedHeadlessCheck.jar"), "{err}");
    let xml = std::fs::read_to_string(&report).unwrap_or_default();
    assert!(
        xml.contains("Staged headless check finding"),
        "the staged check's issue is in the report: {err}\n{xml}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// #964: a staged legacy `IScannerCheck` jar (the `burp.*` API, built
/// against the jar `WEBPROBE_BURP_LEGACY_JAR` names) runs in a headless scan
/// through the legacy shim, and its issue reaches the report.
#[test]
fn a_staged_legacy_scanner_check_runs_in_a_headless_scan() {
    let Some((java, montoya)) = java_tools() else {
        eprintln!("skipping: no JDK or Montoya API jar");
        return;
    };
    let Some(legacy_api) =
        std::env::var_os("WEBPROBE_BURP_LEGACY_JAR").map(std::path::PathBuf::from)
    else {
        eprintln!("skipping: WEBPROBE_BURP_LEGACY_JAR is not set");
        return;
    };
    let dir = scratch("staged-legacy");
    let jar = stage_jar(
        &java,
        &legacy_api,
        &dir,
        "BurpExtender",
        r#"package burp;

import java.net.URL;
import java.util.List;

public class BurpExtender implements IBurpExtender {
    @Override
    public void registerExtenderCallbacks(IBurpExtenderCallbacks callbacks) {
        callbacks.setExtensionName("Staged legacy check");
        IExtensionHelpers helpers = callbacks.getHelpers();
        callbacks.registerScannerCheck(new IScannerCheck() {
            @Override
            public List<IScanIssue> doPassiveScan(IHttpRequestResponse rr) {
                byte[] response = rr.getResponse();
                if (response == null || !new String(response).contains("staged")) {
                    return null;
                }
                URL url = helpers.analyzeRequest(rr).getUrl();
                IHttpService service = rr.getHttpService();
                return List.of(new IScanIssue() {
                    public URL getUrl() { return url; }
                    public String getIssueName() { return "Staged legacy check finding"; }
                    public int getIssueType() { return 0x08000000; }
                    public String getSeverity() { return "Information"; }
                    public String getConfidence() { return "Certain"; }
                    public String getIssueBackground() { return null; }
                    public String getRemediationBackground() { return null; }
                    public String getIssueDetail() { return "The staged legacy jar saw the page."; }
                    public String getRemediationDetail() { return null; }
                    public IHttpRequestResponse[] getHttpMessages() { return new IHttpRequestResponse[] { rr }; }
                    public IHttpService getHttpService() { return service; }
                });
            }

            @Override
            public List<IScanIssue> doActiveScan(IHttpRequestResponse rr, IScannerInsertionPoint point) {
                return null;
            }

            @Override
            public int consolidateDuplicateIssues(IScanIssue a, IScanIssue b) {
                return -1;
            }
        });
    }
}
"#,
        None,
    );
    // A Burp install's jar carries both APIs; CI has the two published API
    // jars instead, so the run gets one jar holding both.
    let api = combined_api_jar(&java, &dir, &[&montoya, &legacy_api]);
    let port = origin();
    let report = dir.join("report.xml");
    let out = headless_with(
        &[
            "scan",
            "--extension",
            jar.to_str().unwrap(),
            "--report",
            report.to_str().unwrap(),
            &format!("http://127.0.0.1:{port}/"),
        ],
        &dir,
        Some(&api),
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{err}");
    assert!(err.contains("BurpExtender.jar"), "{err}");
    let xml = std::fs::read_to_string(&report).unwrap_or_default();
    assert!(
        xml.contains("Staged legacy check finding"),
        "the legacy check's issue is in the report: {err}\n{xml}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// One jar holding the classes of every jar in `jars` (later jars win).
fn combined_api_jar(
    java: &std::path::Path,
    dir: &std::path::Path,
    jars: &[&std::path::Path],
) -> std::path::PathBuf {
    let tree = dir.join("api-classes");
    std::fs::create_dir_all(&tree).unwrap();
    for jar in jars {
        let out = Command::new(java)
            .args(["-m", "jdk.jartool/sun.tools.jar.Main", "xf"])
            .arg(jar)
            .current_dir(&tree)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let _ = std::fs::remove_dir_all(tree.join("META-INF"));
    let combined = dir.join("burp-apis.jar");
    let out = Command::new(java)
        .args(["-m", "jdk.jartool/sun.tools.jar.Main", "cf"])
        .arg(&combined)
        .arg("-C")
        .arg(&tree)
        .arg(".")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    combined
}

/// F-25 slice d (design 7 row 3): the committed sample Wasm guest runs
/// headless. Installed via the data dir's extensions.json (the path a
/// desktop install takes, #1339's tolerant load), then `scan
/// --installed-extensions` reports the guest's Server-header issue.
#[test]
fn an_installed_wasm_extension_reports_headless() {
    use sha2::Digest as _;
    let data = scratch("wasm");
    let ext = data.join("sample-ext");
    std::fs::create_dir_all(&ext).unwrap();
    let artifact = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("wasmext/examples/server-header/server-header.wasm");
    let module = std::fs::read(&artifact).expect("committed sample guest artifact");
    std::fs::write(ext.join("server-header.wasm"), &module).unwrap();
    std::fs::write(
        ext.join("extension.toml"),
        format!(
            "version = 1\nname = \"sample\"\nmodule = \"server-header.wasm\"\nsha256 = \"{sha}\"\ngrants = [\"log\"]\n",
            sha = sha2::Sha256::digest(&module)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        ),
    )
    .unwrap();
    std::fs::write(
        data.join("extensions.json"),
        serde_json::json!([{
            "kind": "wasm",
            "source": ext.join("extension.toml").display().to_string(),
            "enabled": true
        }])
        .to_string(),
    )
    .unwrap();

    // An origin that discloses its Server header.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut s in listener.incoming().flatten() {
            let mut buf = [0u8; 8192];
            let _ = std::io::Read::read(&mut s, &mut buf);
            let body = b"ok";
            let _ = std::io::Write::write_all(
                &mut s,
                format!(
                    "HTTP/1.1 200 OK\r\nServer: fixture\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    String::from_utf8_lossy(body)
                )
                .as_bytes(),
            );
        }
    });
    let req = data.join("req.txt");
    std::fs::write(
        &req,
        format!("GET /x HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"),
    )
    .unwrap();

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_webprobe-headless"));
    let out = cmd
        .args([
            "scan",
            "--request",
            &req.display().to_string(),
            "--installed-extensions",
        ])
        .env("WEBPROBE_DATA_DIR", &data)
        .env("WEBPROBE_CONFIG_DIR", &data)
        .env_remove("WEBPROBE_EXT_JAR")
        .stdin(Stdio::null())
        .output()
        .expect("run webprobe-headless");
    let err = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("Wasm sample: Server header disclosure"),
        "the guest's issue reaches the headless output: {stdout}\n{err}"
    );
    let _ = std::fs::remove_dir_all(&data);
}

/// A proxy run with `jar`, its port, and the lines it writes to standard
/// error.
fn proxy_with(
    jar: &std::path::Path,
    dir: &std::path::Path,
    api: &std::path::Path,
) -> (std::process::Child, u16, std::sync::mpsc::Receiver<String>) {
    use std::io::BufRead as _;
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .unwrap()
        .port();
    let mut child = Command::new(env!("CARGO_BIN_EXE_webprobe-headless"))
        .args(["proxy", "--port", &port.to_string(), "--extension"])
        .arg(jar)
        .env("WEBPROBE_DATA_DIR", dir)
        .env("WEBPROBE_BURP_JAR", api)
        .env_remove("WEBPROBE_EXT_JAR")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let err = std::io::BufReader::new(child.stderr.take().unwrap());
    let (tx, lines) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in err.lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });
    (child, port, lines)
}

/// The next line with `text` in it.
fn wait_for(lines: &std::sync::mpsc::Receiver<String>, text: &str) -> String {
    let until = std::time::Instant::now() + std::time::Duration::from_secs(180);
    let mut seen = Vec::new();
    loop {
        let left = until.saturating_duration_since(std::time::Instant::now());
        match lines.recv_timeout(left) {
            Ok(line) if line.contains(text) => return line,
            Ok(line) => seen.push(line),
            Err(e) => panic!("no \"{text}\" ({e}): {seen:#?}"),
        }
    }
}

/// #1847: an extension that stops is started again once, with its data, and
/// the run keeps its code. When it stops again the run ends without it, which
/// its exit code says.
#[test]
fn a_run_that_ends_without_its_extension_has_its_own_exit_code() {
    use std::io::{Read as _, Write as _};
    let Some((java, api)) = java_tools() else {
        eprintln!("skipping: no JDK or Montoya API jar");
        return;
    };
    let dir = scratch("stops");
    let jar = stage_jar(
        &java,
        &api,
        &dir,
        "StopsOnRequest",
        r#"import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.handler.*;

public final class StopsOnRequest implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        String before = api.persistence().extensionData().getString("before");
        api.extension().setName(before == null ? "first start" : "second start");
        api.http().registerHttpHandler(new HttpHandler() {
            @Override
            public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent req) {
                if (req.path().equals("/stop")) {
                    api.persistence().extensionData().setString("before", "yes");
                    Runtime.getRuntime().halt(3);
                }
                return RequestToBeSentAction.continueWith(req);
            }

            @Override
            public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived res) {
                return ResponseReceivedAction.continueWith(res);
            }
        });
    }
}
"#,
        Some("burp.api.montoya.BurpExtension"),
    );
    let site = origin();
    for (stops, code) in [(1, 0), (2, 6)] {
        let (mut child, port, lines) = proxy_with(&jar, &dir, &api);
        wait_for(&lines, "proxy listening on");
        for stop in 1..=stops {
            let mut conn = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
            write!(
                conn,
                "GET http://127.0.0.1:{site}/stop HTTP/1.1\r\nHost: 127.0.0.1:{site}\r\nConnection: close\r\n\r\n"
            )
            .unwrap();
            let mut response = String::new();
            conn.read_to_string(&mut response).unwrap();
            assert!(response.contains("staged"), "it passes: {response}");
            wait_for(&lines, "failed and has stopped");
            if stop == 1 {
                let again = wait_for(&lines, "was started again");
                assert!(again.contains("second start"), "its data is kept: {again}");
            }
        }
        // The end of its standard input ends the run.
        drop(child.stdin.take());
        let status = child.wait().unwrap();
        let rest: Vec<String> = lines.iter().collect();
        assert_eq!(status.code(), Some(code), "{rest:#?}");
        let said = |text: &str| rest.iter().filter(|l| l.contains(text)).count();
        assert_eq!(said("during the run: "), stops + 1, "{rest:#?}");
        assert_eq!(said("ended without the extension"), stops - 1, "{rest:#?}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}
