// Tests of `ext_host::tests` that run real checks, and the helpers they use.

use super::*;
use std::io::Write as _;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

const NO_LEGACY_JAR: &str =
    "no user-supplied Burp jar with the legacy burp.* interfaces (set WEBPROBE_BURP_LEGACY_JAR)";

/// The line a test prints when it leaves early for want of `what`. With
/// Java required (CI-4: the CI jobs that own these tests set
/// `WEBPROBE_REQUIRE_JAVA`) it fails instead, so no job passes by skipping.
fn skip_line(required: bool, what: &str) -> String {
    assert!(
        !required,
        "WEBPROBE_REQUIRE_JAVA is set, but this test cannot run: {what}"
    );
    format!("skipping: {what}")
}

fn skip(what: &str) {
    let required = std::env::var_os("WEBPROBE_REQUIRE_JAVA").is_some();
    eprintln!("{}", skip_line(required, what));
}

/// [`skip`] for a test that needs a JDK and the Montoya API jar, naming
/// whichever the lookups did not find.
fn skip_without_java() {
    let missing: Vec<String> = [
        webprobe_support::paths::java().err(),
        webprobe_support::paths::montoya_jar().err(),
    ]
    .into_iter()
    .flatten()
    .map(|m| m.to_string())
    .collect();
    if missing.is_empty() {
        skip("no javac next to java (a JDK is needed, not a JRE)");
    } else {
        skip(&missing.join("; "));
    }
}

/// Compile one of `sidecar/stage-tests` into a fresh class directory
/// with its BurpExtension service entry; None (test skipped) without a
/// JDK or a Montoya API jar.
fn stage_extension(name: &str) -> Option<std::path::PathBuf> {
    stage_extension_with(name, webprobe_support::paths::montoya_jar().ok()?)
}

/// The user-supplied jar that carries Burp's legacy `burp.IBurpExtender`
/// interfaces: WEBPROBE_BURP_LEGACY_JAR first (needed when the Burp
/// install is older than the pinned Montoya API), then the jar the
/// Montoya resolver finds (a Burp install, ~/.m2, WEBPROBE_BURP_JAR) if
/// it has them. None when only a bare montoya-api.jar exists. Nothing of
/// Burp is committed or cached by this repo.
fn legacy_burp_jar() -> Option<std::path::PathBuf> {
    std::env::var_os("WEBPROBE_BURP_LEGACY_JAR")
        .map(std::path::PathBuf::from)
        .into_iter()
        .chain(Some(
            webprobe_support::maven::LEGACY_EXTENDER_API.cached_path(),
        ))
        .chain(webprobe_support::paths::montoya_jar().ok())
        .find(|p| {
            jar_listing(p)
                .iter()
                .any(|e| e == "burp/IBurpExtender.class")
        })
}

/// Entry names of a jar, from the JDK's own `jar tf` (the JDK is a
/// prerequisite of these tests anyway). Empty when it cannot be listed.
fn jar_listing(jar: &std::path::Path) -> Vec<String> {
    let Some(tool) = jdk_tool("jar") else {
        return Vec::new();
    };
    Command::new(tool)
        .arg("tf")
        .arg(jar)
        .output()
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn jdk_tool(name: &str) -> Option<std::path::PathBuf> {
    let java = webprobe_support::paths::java().ok()?;
    [
        java.with_file_name(name),
        std::fs::canonicalize(&java).ok()?.with_file_name(name),
    ]
    .into_iter()
    .find(|p| p.is_file())
}

/// Removes a temporary extension directory (and the legacy interface
/// classes bundled into it) when dropped, so a panic cannot leave vendor
/// classes behind.
struct TempDir(std::path::PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Compile `name` against the Montoya API jar and the legacy jar, then
/// bundle only the legacy `burp/I*.class` interfaces into the temporary
/// extension directory, the way a BApp bundles its own copy. The
/// directory is removed by the test.
fn legacy_stage_extension(name: &str, legacy: &std::path::Path) -> Option<TempDir> {
    let api = webprobe_support::paths::montoya_jar().ok()?;
    let cp = std::env::join_paths([api.as_path(), legacy]).ok()?;
    let dir = TempDir(stage_extension_with(name, cp.into())?);
    let wanted: Vec<String> = jar_listing(legacy)
        .into_iter()
        .filter(|e| e.starts_with("burp/I") && e.ends_with(".class") && !e[5..].contains('/'))
        .collect();
    let ok = Command::new(jdk_tool("jar")?)
        .current_dir(&dir.0)
        .arg("xf")
        .arg(legacy)
        .args(&wanted)
        .status()
        .ok()?
        .success();
    assert!(
        ok && !wanted.is_empty(),
        "could not bundle the legacy interfaces from {legacy:?}"
    );
    Some(dir)
}

fn stage_extension_with(name: &str, api: std::path::PathBuf) -> Option<std::path::PathBuf> {
    let java = webprobe_support::paths::java().ok()?;
    let javac = [
        java.with_file_name("javac"),
        std::fs::canonicalize(&java).ok()?.with_file_name("javac"),
    ]
    .into_iter()
    .find(|p| p.is_file())?;
    static N: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "wp-stage-{name}-{}-{}-{}",
        std::process::id(),
        webprobe_support::util::now_secs(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(dir.join("META-INF/services")).ok()?;
    std::fs::write(
        dir.join("META-INF/services/burp.api.montoya.BurpExtension"),
        format!("{name}\n"),
    )
    .ok()?;
    let src = concat!(env!("CARGO_MANIFEST_DIR"), "/../sidecar/stage-tests/").to_string()
        + name
        + ".java";
    let ok = Command::new(javac)
        .arg("-nowarn")
        .arg("-cp")
        .arg(&api)
        .arg("-d")
        .arg(&dir)
        .arg(src)
        .status()
        .ok()?
        .success();
    assert!(ok, "javac failed on {name}");
    Some(dir)
}

/// Legacy IScannerCheck in WebProbe's real passive and active scans,
/// through the shim's adapter and insertion points. Jar-dependent.
#[test]
fn legacy_scan_check_runs_in_real_passive_and_active_scans() {
    crate::test_checks();
    let Some(legacy) = legacy_burp_jar() else {
        skip(NO_LEGACY_JAR);
        return;
    };
    let dir = legacy_stage_extension("LegacyScanCheckExtension", &legacy)
        .expect("legacy scan extension compiles");
    let shared = crate::net::Shared::in_memory();
    let port = echo_responder();
    let opts = SidecarOptions {
        headless: true,
        startup: true,
        data: None,
        prefs_dir: Some(std::env::temp_dir().join("wp-prefs-legacy-scan")),
        tap: None,
        library_jars: Vec::new(),
        python: Default::default(),
        jruby_jar: None,
    };
    let sc = Arc::new(
        JavaSidecar::spawn_opts(
            dir.0.to_str().unwrap(),
            Some(crate::ext_calls::host_link(&shared)),
            opts,
        )
        .expect("legacy scan extension loads"),
    );
    let u = eventually(|| {
        sc.ui()
            .filter(|u| u.active_checks == 1 && u.passive_checks == 1)
    });
    assert_eq!((u.active_checks, u.passive_checks), (1, 1));
    crate::ext_host::with_host(&shared, |h| {
        h.extensions.push(LoadedExtension {
            enabled: true,
            hooks: sc.clone(),
            source: None,
            launch: Default::default(),
        });
    });
    let entry = crate::net::HistEntry {
        id: 1,
        method: "GET".into(),
        host: "127.0.0.1".into(),
        port,
        path: "/s?q=abc&r=def".into(),
        status: "200".into(),
        req_raw: format!("GET /s?q=abc&r=def HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
            .into_bytes()
            .into(),
        ..Default::default()
    };
    crate::scan::start_active_scan(shared.clone(), entry, &[], &[]);
    let issue = eventually_for(240, || {
        shared
            .issues
            .lock()
            .iter()
            .find(|i| i.name == "Legacy active r")
            .cloned()
    });
    assert!(
        issue.detail.contains("base=def found=lgcy7"),
        "payload offsets point at the payload in the built request: {}",
        issue.detail
    );
    // #968: every point the scan gave the check (URL parameters, path,
    // headers, ...) has offsets that bound exactly the payload.
    let actives: Vec<String> = shared
        .issues
        .lock()
        .iter()
        .filter(|i| i.name.starts_with("Legacy active "))
        .map(|i| format!("{}: {}", i.name, i.detail))
        .collect();
    assert!(
        actives.iter().all(|d| d.contains(" exact=true ")),
        "a point's offsets do not bound exactly the payload: {actives:#?}"
    );
    // The header point (Referer, added when absent) is among them, typed
    // INS_HEADER (32), and so is the URL path filename (37), named by
    // its segment's position as Burp names it ("1" for /s).
    assert!(
        actives
            .iter()
            .any(|d| d.starts_with("Legacy active Referer:") && d.contains(" type=32 ")),
        "{actives:#?}"
    );
    assert!(
        actives
            .iter()
            .any(|d| d.starts_with("Legacy active 1:") && d.contains(" type=37 ")),
        "{actives:#?}"
    );
    // #968: WebProbe's own points carry their type, here a URL
    // parameter (INS_PARAM_URL = 0), not INS_EXTENSION_PROVIDED (65).
    assert!(
        issue.detail.contains(" type=0 "),
        "a URL parameter point reports INS_PARAM_URL: {}",
        issue.detail
    );
    assert!(
        issue.detail.contains("dupright=true"),
        "offsets are of the point's own span, not the first equal text: {}",
        issue.detail
    );
    assert!(
        !issue.detail.contains("enc=no-offsets") && issue.detail.contains("enc="),
        "an encoded payload still gets its span: {}",
        issue.detail
    );
    assert_eq!(issue.sev, "medium");
    assert_eq!(issue.confidence, "Firm");
    // The same check in the passive scan.
    let passive = crate::scan::passive_check_for(
        &shared,
        &crate::net::HistEntry {
            id: 2,
            method: "GET".into(),
            host: "127.0.0.1".into(),
            port,
            path: "/p".into(),
            status: "200".into(),
            req_raw: format!("GET /p HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
                .into_bytes()
                .into(),
            resp_raw: Some(b"HTTP/1.1 200 OK\r\n\r\nx".to_vec().into()),
            ..Default::default()
        },
    );
    assert!(
        passive
            .iter()
            .any(|i| i.name == "Legacy passive" && i.detail.contains("passive /p")),
        "no Legacy passive issue among {} issues",
        passive.len()
    );
    // Review findings. The check throws on point q; point r still ran.
    let active = shared
        .issues
        .lock()
        .iter()
        .filter(|i| i.name.starts_with("Legacy active "))
        .count();
    assert!(active >= 1, "later points ran after one failed");
    // consolidateDuplicateIssues says -1 for same-named issues: one is kept.
    assert_eq!(
        shared
            .issues
            .lock()
            .iter()
            .filter(|i| i.name == "Legacy dup")
            .count(),
        1,
        "the legacy consolidation answer is applied"
    );
    // Consolidation is per URL (#961, #962): the same-named issue at
    // another URL is a different finding and is kept.
    let other_path = "/other?q=abc&r=def";
    crate::scan::start_active_scan(
        shared.clone(),
        crate::net::HistEntry {
            id: 3,
            method: "GET".into(),
            host: "127.0.0.1".into(),
            port,
            path: other_path.into(),
            status: "200".into(),
            req_raw: format!("GET {other_path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
                .into_bytes()
                .into(),
            ..Default::default()
        },
        &[],
        &[],
    );
    let kept = eventually_for(240, || {
        let n = shared
            .issues
            .lock()
            .iter()
            .filter(|i| i.name == "Legacy dup")
            .count();
        (n >= 2).then_some(n)
    });
    assert_eq!(
        kept, 2,
        "one same-named issue per URL, not per registration"
    );
    // "False positive" is not "Information".
    assert!(
        passive
            .iter()
            .any(|i| i.name == "Legacy fp" && i.false_positive),
        "false positive severity is kept apart from info"
    );
    let log = sc.errors();
    assert!(
        log.iter()
            .any(|l| l.contains("legacy scan check failed on insertion point")),
        "the failure is logged: {log:#?}"
    );
    let log: Vec<_> = log
        .into_iter()
        .filter(|l| !l.contains("legacy scan check failed on insertion point"))
        .collect();
    assert!(
        !log.iter()
            .any(|l| l.contains("not supported") || l.contains("failed")),
        "{log:#?}"
    );
}

/// #968: payload offsets of a body insertion point cover the payload
/// only: the request built with the payload differs from the one built
/// with an empty payload in Content-Length too, and that difference must
/// not stretch the span back into the headers.
#[test]
fn legacy_payload_offsets_of_a_body_point_cover_only_the_payload() {
    crate::test_checks();
    let Some(legacy) = legacy_burp_jar() else {
        skip(NO_LEGACY_JAR);
        return;
    };
    let dir = legacy_stage_extension("LegacyScanCheckExtension", &legacy)
        .expect("legacy scan extension compiles");
    let shared = crate::net::Shared::in_memory();
    let port = echo_responder();
    let opts = SidecarOptions {
        headless: true,
        startup: true,
        data: None,
        prefs_dir: Some(std::env::temp_dir().join("wp-prefs-legacy-scan-body")),
        tap: None,
        library_jars: Vec::new(),
        python: Default::default(),
        jruby_jar: None,
    };
    let sc = Arc::new(
        JavaSidecar::spawn_opts(
            dir.0.to_str().unwrap(),
            Some(crate::ext_calls::host_link(&shared)),
            opts,
        )
        .expect("legacy scan extension loads"),
    );
    eventually(|| {
        sc.ui()
            .filter(|u| u.active_checks == 1 && u.passive_checks == 1)
    });
    crate::ext_host::with_host(&shared, |h| {
        h.extensions.push(LoadedExtension {
            enabled: true,
            hooks: sc.clone(),
            source: None,
            launch: Default::default(),
        });
    });
    let entry = crate::net::HistEntry {
        id: 1,
        method: "POST".into(),
        host: "127.0.0.1".into(),
        port,
        path: "/s".into(),
        status: "200".into(),
        req_raw: format!(
            "POST /s HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 7\r\n\r\na=1&b=2"
        )
        .into_bytes()
        .into(),
        ..Default::default()
    };
    crate::scan::start_active_scan(shared.clone(), entry, &[], &[]);
    let issue = eventually_for(240, || {
        shared
            .issues
            .lock()
            .iter()
            .find(|i| i.name == "Legacy active b")
            .cloned()
    });
    assert!(
        issue.detail.contains("found=lgcy7 "),
        "the span is the payload, not the Content-Length change before it: {}",
        issue.detail
    );
    assert!(
        issue.detail.contains(" type=1 "),
        "a body parameter point reports INS_PARAM_BODY: {}",
        issue.detail
    );
    sc.unload();
}

/// Wait for an asynchronous bridge report (ui state, persisted data).
fn eventually<T>(mut f: impl FnMut() -> Option<T>) -> T {
    for _ in 0..100 {
        if let Some(v) = f() {
            return v;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    panic!("the bridge never reported it");
}

/// A loopback responder that echoes each request's first line (URL
/// decoded) in its body: a reflection target for scan checks.
fn echo_responder() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut s in listener.incoming().flatten() {
            let mut buf = [0u8; 8192];
            let n = std::io::Read::read(&mut s, &mut buf).unwrap_or(0);
            let first = String::from_utf8_lossy(&buf[..n])
                .lines()
                .next()
                .unwrap_or("")
                .to_string();
            let body = webprobe_support::util::url_decode(&first);
            let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes());
        }
    });
    port
}

/// R-20: Scanner.startAudit queues an active audit of the exact request
/// an extension adds, as a task, and reports when it has finished.
/// The scanner corpus's web server (qa/.../montoya-scanner/srv.py) on
/// 127.0.0.1:18779: every method answers 200 with a small HTML page that
/// shows the `a` query parameter (escaped) and a form.
fn scanner_corpus_server() {
    use std::io::{BufRead, BufReader, Read, Write};
    static STARTED: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    STARTED.get_or_init(|| {
        let l = std::net::TcpListener::bind("127.0.0.1:18779").expect("port 18779 free");
        std::thread::spawn(move || {
            for conn in l.incoming() {
                let Ok(conn) = conn else { return };
                std::thread::spawn(move || {
                    let Ok(mut w) = conn.try_clone() else { return };
                    let mut r = BufReader::new(conn);
                    loop {
                        let mut line = String::new();
                        if r.read_line(&mut line).unwrap_or(0) == 0 {
                            return;
                        }
                        let target = line.split_whitespace().nth(1).unwrap_or_default().to_string();
                        let mut len = 0usize;
                        loop {
                            let mut h = String::new();
                            if r.read_line(&mut h).unwrap_or(0) == 0 {
                                return;
                            }
                            let h = h.trim_end();
                            if h.is_empty() {
                                break;
                            }
                            if let Some((k, v)) = h.split_once(':')
                                && k.eq_ignore_ascii_case("content-length")
                            {
                                len = v.trim().parse().unwrap_or(0);
                            }
                        }
                        let mut body = vec![0; len];
                        if r.read_exact(&mut body).is_err() {
                            return;
                        }
                        let query = target.split_once('?').map(|(_, q)| q).unwrap_or("");
                        let a = query
                            .split('&')
                            .find_map(|kv| kv.strip_prefix("a="))
                            .map(webprobe_support::util::url_decode)
                            .unwrap_or_default();
                        let page = format!(
                            "<html><body><p>value {}</p><form method=POST action=/scan><input name=x></form></body></html>",
                            a.replace('<', "&lt;")
                        );
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\r\n",
                            page.len()
                        );
                        if w.write_all(head.as_bytes()).is_err() || w.write_all(page.as_bytes()).is_err() {
                            return;
                        }
                    }
                });
            }
        });
    });
}

/// #635: the Montoya scanner against Burp 2026.7.1 (golden
/// qa/burp-captures-2026-12-09/montoya-scanner/): registration checks,
/// which extension checks an extension's audits call and with what,
/// the insertion points of an active audit, payloads, highlights,
/// consolidation, issue handlers and site map issues.
#[test]
fn montoya_scanner_matches_burp() {
    crate::test_checks();
    let Some(dir) = stage_extension("ScanCorpusExtension") else {
        skip_without_java();
        return;
    };
    crate::scan::register_scan_hooks();
    crate::scan::register_task_ops();
    crate::scan::register_type_checks();
    scanner_corpus_server();
    let shared = crate::net::Shared::in_memory();
    let sc = Arc::new(
        JavaSidecar::spawn_with(
            dir.to_str().unwrap(),
            Some(crate::ext_calls::host_link(&shared)),
        )
        .expect("loads"),
    );
    with_host(&shared, |h| {
        h.extensions.push(LoadedExtension {
            enabled: true,
            hooks: sc.clone(),
            source: None,
            launch: Default::default(),
        })
    });
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(420);
    while !sc.errors().iter().any(|l| l.contains("scancorpus end")) {
        assert!(
            std::time::Instant::now() < deadline,
            "the scanner corpus did not finish: {:#?}",
            sc.errors()
        );
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    let got: Vec<String> = sc
        .errors()
        .iter()
        .filter_map(|l| l.find("scancorpus ").map(|i| l[i + 11..].to_string()))
        .filter(|l| l != "end")
        .flat_map(|l| l.split('\u{1e}').map(str::to_string).collect::<Vec<_>>())
        .collect();
    let errors: Vec<String> = sc
        .errors()
        .into_iter()
        .filter(|l| !l.contains("scancorpus"))
        .collect();
    sc.unload();
    let _ = std::fs::remove_dir_all(dir);
    let golden = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../qa/burp-captures-2026-12-09/montoya-scanner/burp-2026.7.1-scanner.txt"
    ));
    let want: Vec<&str> = golden.lines().collect();
    // PER_HOST after the counting audits: Burp's line names "GET /", and
    // any audited request will do here, as long as it is one, seen once.
    // The audits run side by side, each a task of its own (#1428), in
    // Burp too, so which is the host's first is a race, and a single
    // recording does not prove an order. Keeping one in WebProbe could
    // cost a host its check, when the audit chosen for it is stopped.
    let counted = |check: &str| {
        let head = format!("scan.after.counts.passive.{check} = [");
        got.iter()
            .find_map(|l| l.strip_prefix(&head)?.strip_suffix(']'))
            .unwrap_or_default()
    };
    let audited: Vec<&str> = counted("PER_REQUEST")
        .split(", ")
        .filter_map(|l| Some(l.rsplit_once(" x")?.0))
        .collect();
    let one_of_them = counted("PER_HOST")
        .strip_suffix(" x1")
        .is_some_and(|first| audited.contains(&first));
    let same = |w: &str, g: &str| {
        let per_host = "scan.after.counts.passive.PER_HOST = ";
        w == g || (one_of_them && w.starts_with(per_host) && g.starts_with(per_host))
    };
    let diffs: Vec<String> = want
        .iter()
        .zip(
            got.iter()
                .map(String::as_str)
                .chain(std::iter::repeat("<missing>")),
        )
        .filter(|&(w, g)| !same(w, g))
        .map(|(w, g)| format!("burp: {w}\n  wp: {g}"))
        .collect();
    assert!(
        diffs.is_empty() && got.len() == want.len(),
        "{} of {} lines differ ({} lines from WebProbe):\n{}\nextension log: {errors:#?}",
        diffs.len(),
        want.len(),
        got.len(),
        diffs.join("\n")
    );
}

#[test]
fn montoya_start_audit() {
    crate::test_checks();
    let Some(dir) = stage_extension("StartAuditExtension") else {
        skip_without_java();
        return;
    };
    // Register into THIS (test) copy of the engine: webprobe-core is a
    // dev-dependency, so its register_runtime() would store the ops in
    // the separate non-test engine copy linked through core, and the
    // runner driven by this test's Shared would never see them.
    crate::scan::register_scan_hooks();
    crate::scan::register_task_ops();
    crate::scan::register_type_checks();
    let shared = crate::net::Shared::in_memory();
    let port = echo_responder();
    shared.history.push(crate::net::HistEntry {
        id: 1,
        method: "GET".into(),
        host: "127.0.0.1".into(),
        port,
        path: "/audit?q=1".into(),
        status: "200".into(),
        req_raw: format!("GET /audit?q=1 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
            .into_bytes()
            .into(),
        resp_raw: Some(b"HTTP/1.1 200 OK\r\n\r\nx".to_vec().into()),
        ..Default::default()
    });
    let sc = JavaSidecar::spawn_with(
        dir.to_str().unwrap(),
        Some(crate::ext_calls::host_link(&shared)),
    )
    .expect("start audit extension loads");
    let sc = listed(&shared, sc);
    let seen = |needle: &str| sc.errors().iter().any(|l| l.contains(needle));
    eventually_for(60, || seen("audit after delete:").then_some(()));
    let log = sc.errors();
    // Burp 2026.7.1 (burp.Zbp8): statusMessage() joins the items'
    // states, empty with none; requestCount() is the requests sent.
    assert!(seen("audit before:  requests=0"), "{log:#?}");
    assert!(
        log.iter()
            .any(|l| l.contains("audit status: finished sent=true issues=")),
        "{log:#?}"
    );
    assert!(
        log.iter().any(|l| l.ends_with("audit after delete: ")),
        "{log:#?}"
    );
    assert!(shared.tasks.lock().is_empty(), "delete removes the task");
    sc.unload();
    let _ = std::fs::remove_dir_all(dir);
}

/// M4 rows 9-10 (#612): a passive audit configuration is passive, ranges
/// restrict the points attacked, and insertionPointCount reports them.
#[test]
fn montoya_audit_configuration_and_ranges() {
    crate::test_checks();
    let Some(dir) = stage_extension("AuditConfigExtension") else {
        skip_without_java();
        return;
    };
    crate::scan::register_scan_hooks();
    crate::scan::register_task_ops();
    crate::scan::register_type_checks();
    let shared = crate::net::Shared::in_memory();
    let port = echo_responder();
    shared.history.push(crate::net::HistEntry {
        id: 1,
        method: "GET".into(),
        host: "127.0.0.1".into(),
        port,
        path: "/audit?q=1".into(),
        status: "200".into(),
        req_raw: format!("GET /audit?q=1 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
            .into_bytes()
            .into(),
        resp_raw: Some(b"HTTP/1.1 200 OK\r\n\r\nx".to_vec().into()),
        ..Default::default()
    });
    let sc = JavaSidecar::spawn_with(
        dir.to_str().unwrap(),
        Some(crate::ext_calls::host_link(&shared)),
    )
    .expect("audit configuration extension loads");
    let sc = listed(&shared, sc);
    let seen = |needle: &str| sc.errors().iter().any(|l| l.contains(needle));
    eventually_for(120, || {
        (seen("audit config regression done") || seen("regression failed")).then_some(())
    });
    let log = sc.errors();
    assert!(seen("passive: finished requests=0"), "{log:#?}");
    assert!(seen("unmatched: finished requests=0"), "{log:#?}");
    assert!(seen("ranged: finished sent=true"), "{log:#?}");
    // Points attacked per audit: none for the passive one and the
    // unmatched ranges, only q's value for the ranged one.
    let mut points: Vec<usize> = shared
        .tasks
        .lock()
        .iter()
        .map(|t| crate::audit_plan::totals(&shared, &[t.id]).0)
        .collect();
    points.sort_unstable();
    assert_eq!(points, [0, 0, 1], "{log:#?}");
    sc.unload();
    let _ = std::fs::remove_dir_all(dir);
}

/// R-03 stages 4-5 in one JVM: the extension's active check runs inside
/// a WebProbe active scan (payload placed by WebProbe, request through
/// the scan) and raises an issue; a stopped scan refuses its requests;
/// its passive check runs in the passive scan; a menu action tours
/// proxy(), scope(), siteMap(), repeater(), organizer(), intruder(),
/// comparer(), decoder(), cookieJar() and collaborator() against the
/// engine; a session rule invokes its session handling action; its
/// proxy WebSocket handlers edit and drop frames; and its Intruder
/// generator and processor feed a real attack.
#[test]
fn stage4_scan_checks_and_engine_calls() {
    crate::test_checks();
    // #1351: the extension logs ai().isEnabled(), expected false.
    let _ai = crate::ext_ai::test_default_config();
    let Some(dir) = stage_extension("Stage4Extension") else {
        skip_without_java();
        return;
    };
    let shared = crate::net::Shared::in_memory();
    let port = echo_responder();
    let entry = |path: &str, resp: Option<&[u8]>| crate::net::HistEntry {
        id: 1,
        method: "GET".into(),
        host: "127.0.0.1".into(),
        port,
        path: path.into(),
        status: "200".into(),
        req_raw: format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
            .into_bytes()
            .into(),
        resp_raw: resp.map(|r| r.to_vec().into()),
        ..Default::default()
    };
    shared
        .history
        .push(entry("/hist", Some(b"HTTP/1.1 200 OK\r\n\r\nx")));
    let opts = SidecarOptions {
        headless: true,
        startup: true,
        data: None,
        prefs_dir: Some(std::env::temp_dir().join("wp-prefs-stage4")),
        tap: None,
        library_jars: Vec::new(),
        python: Default::default(),
        jruby_jar: None,
    };
    let sc = Arc::new(
        JavaSidecar::spawn_opts(
            dir.to_str().unwrap(),
            Some(crate::ext_calls::host_link(&shared)),
            opts,
        )
        .expect("stage 4 loads"),
    );
    let u = eventually(|| {
        sc.ui()
            .filter(|u| u.active_checks == 1 && u.passive_checks == 1 && u.menu_providers == 1)
    });
    assert_eq!((u.active_checks, u.passive_checks), (1, 1));
    crate::ext_host::with_host(&shared, |h| {
        h.extensions.push(LoadedExtension {
            enabled: true,
            hooks: sc.clone(),
            source: None,
            launch: Default::default(),
        });
    });
    // A stopped scan: the check's request is refused, nothing is sent.
    struct Stopped(std::sync::atomic::AtomicUsize);
    impl ScanHelper for Stopped {
        fn send(&self, _: &[u8]) -> Option<Vec<u8>> {
            self.0.fetch_add(1, Ordering::SeqCst);
            None
        }
        fn build(&self, _: usize, _: &[u8]) -> Option<Vec<u8>> {
            Some(b"GET / HTTP/1.1\r\n\r\n".to_vec())
        }
        fn stopped(&self) -> bool {
            true
        }
    }
    let stopped = Stopped(Default::default());
    let msg = ScanMessage {
        request: b"GET /s?q=a HTTP/1.1\r\nHost: h\r\n\r\n".to_vec(),
        response: None,
        service: HttpService::new("h", 80, false),
        points: vec![ScanPoint::new("q", "a", "PARAM_URL")],
    };
    assert!(sc.scan_active(&msg, &stopped).is_empty());
    assert_eq!(
        stopped.0.load(Ordering::SeqCst),
        0,
        "a stopped scan sends nothing for the extension"
    );
    // A real active scan of a reflecting page.
    crate::scan::start_active_scan(shared.clone(), entry("/s?q=abc", None), &[], &[]);
    let issue = eventually_for(240, || {
        shared
            .issues
            .lock()
            .iter()
            .find(|i| i.name == "Stage4 reflection")
            .cloned()
    });
    assert_eq!(
        (
            issue.sev.as_str(),
            issue.confidence.as_str(),
            issue.path.as_str()
        ),
        ("high", "Certain", "/s")
    );
    assert!(
        issue
            .detail
            .contains("Reported by the extension Stage Four")
            && !issue.evidence.is_empty(),
        "{}",
        issue.detail
    );
    assert!(
        sc.errors().iter().any(
            |l| l.starts_with("[out] active sent /s?q=st4%3cprobe%3e got 200")
                || l.starts_with("[out] active sent /s?q=st4<probe> got 200")
        ),
        "{:#?}",
        sc.errors()
    );
    // The passive check in the passive scan.
    let v = crate::scan::passive_check_for(
        &shared,
        &entry(
            "/p",
            Some(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nthe secret"),
        ),
    );
    assert!(
        v.iter()
            .any(|i| i.name == "Stage4 passive" && i.sev == "info")
    );
    // Engine calls.
    let ctx = MenuContext {
        tool: "Proxy".into(),
        invocation: "PROXY_HISTORY".into(),
        messages: vec![MenuMessage {
            request: b"GET / HTTP/1.1\r\n\r\n".to_vec(),
            response: None,
            service: HttpService::new("h", 80, false),
            ..Default::default()
        }],
        editor: None,
        ..Default::default()
    };
    shared.oob.stock([
        ("st4one".to_string(), "st4one.oast.test".to_string()),
        ("st4two".to_string(), "st4two.oast.test".to_string()),
        ("st4three".to_string(), "st4three.oast.test".to_string()),
    ]);
    let items = sc.menu_items(&ctx);
    assert!(sc.invoke_menu_item(&items[0].id).ok, "{:#?}", sc.errors());
    // Extension output arrives on the JVM's stderr, read by its own
    // thread: the reply can overtake it under load. Wait for the
    // action's last line before reading the log.
    let log = eventually(|| {
        let log = sc.errors();
        log.iter()
            .any(|l| l.starts_with("[out] organizer="))
            .then_some(log)
    });
    assert!(
        log.iter().any(|l| l.starts_with("[out] sitemap=2 issues=")),
        "{log:#?}"
    );
    for want in [
        "[out] history=1 first=/hist filtered=1",
        "[out] intercept=true",
        "[out] scope=true,false",
        "[out] cookies=sid",
        "[out] organizer=1 /added NEW",
        "[out] menu registered true ai=false",
    ] {
        assert!(
            log.iter().any(|l| l == want),
            "missing {want:?} in {log:#?}"
        );
    }
    assert!(!shared.intercept.on.load(Ordering::SeqCst));
    // Collaborator: payloads from WebProbe's pool, interactions it saw.
    let pay = log
        .iter()
        .find(|l| l.starts_with("[out] payload="))
        .expect("payload line")
        .clone();
    assert!(
        pay.contains(".oast.test bare=") && pay.ends_with("server=oast.test"),
        "{pay}"
    );
    let token = pay
        .trim_start_matches("[out] payload=")
        .split('.')
        .next()
        .unwrap()
        .to_string();
    shared
        .oob
        .observe(&[webprobe_collab::collaborator::Interaction {
            id: 1,
            at: 0,
            source: "10.0.0.9".into(),
            token: Some(token.clone()),
            detail: webprobe_collab::collaborator::InteractionDetail::Dns(
                webprobe_collab::collaborator::DnsInteraction {
                    qname: format!("{token}.oast.test"),
                    qtype: 1,
                    raw_query: Vec::new(),
                },
            ),
        }]);
    let items = sc.menu_items(&ctx);
    assert!(sc.invoke_menu_item(&items[1].id).ok);
    let interactions = eventually(|| {
        sc.errors()
            .into_iter()
            .find(|l| l.starts_with("[out] interactions="))
    });
    assert_eq!(
        interactions,
        format!("[out] interactions=1 type=DNS client=10.0.0.9 id={token}"),
        "{:#?}",
        sc.errors()
    );
    assert!(
        shared
            .repeaters
            .lock()
            .iter()
            .any(|t| t.name == "From Stage4" && t.request.starts_with("GET /added HTTP/1.1"))
    );
    assert!(
        shared
            .issues
            .lock()
            .iter()
            .any(|i| i.name == "Stage4 sitemap issue" && i.sev == "low")
    );
    use webprobe_support::ext::ToolSend;
    assert_eq!(
        shared.ui_events.tool_sends(),
        vec![
            ToolSend::Intruder {
                request: "GET /?a=\u{a7}1\u{a7} HTTP/1.1\r\n\r\n".into(),
                target: "https://site.test:8443".into(),
                https: true,
                tab_name: String::new(),
            },
            ToolSend::Comparer(b"left".to_vec()),
            ToolSend::Comparer(b"right".to_vec()),
            ToolSend::Decoder(b"to decode".to_vec()),
        ]
    );
    // Intruder: the generator's payloads, through the processor (which
    // changes one and skips another), drive an attack.
    let u = sc.ui().unwrap();
    assert_eq!(
        (u.generators, u.processors),
        (
            vec!["Stage4 generator".to_string()],
            vec!["Stage4 processor".to_string()]
        )
    );
    assert_eq!(
        crate::ext_calls::payload_generators(&shared),
        ["Stage4 generator"]
    );
    let request = format!("GET /i?q=\u{a7}base\u{a7} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    let mut sources = vec![webprobe_intruder::intruder::PayloadSource::Extension {
        provider: "Stage4 generator".into(),
        payloads: Vec::new(),
    }];
    crate::ext_calls::fill_extension_payloads(&shared, &request, &mut sources).unwrap();
    let template = webprobe_intruder::intruder::Template::parse(&request).unwrap();
    let mut specs = webprobe_intruder::intruder::resolve_specs(
        &template,
        webprobe_intruder::intruder::AttackType::Sniper,
        &sources,
    )
    .unwrap();
    crate::ext_calls::apply_extension_processors(
        &shared,
        &template,
        &mut specs,
        &["Stage4 processor".to_string()],
    )
    .unwrap();
    let run = crate::intruder_run::start(
        shared.clone(),
        &request,
        webprobe_intruder::intruder::AttackType::Sniper,
        specs,
        ("127.0.0.1".into(), port, false),
        Default::default(),
    )
    .unwrap();
    eventually(|| (!run.is_running()).then_some(()));
    let mut got: Vec<String> = run
        .snapshot_rows()
        .iter()
        .map(|r| {
            String::from_utf8_lossy(r.response.as_deref().unwrap_or_default())
                .rsplit("\r\n\r\n")
                .next()
                .unwrap_or("")
                .to_string()
        })
        .collect();
    got.sort();
    assert_eq!(
        got,
        [
            "GET /i?q=base HTTP/1.1",
            "GET /i?q=base-1-1-pbase HTTP/1.1",
            "GET /i?q=base-3-1-pbase HTTP/1.1"
        ],
        "processor appends, and skips the second"
    );
    // M4 row 17: the generator is asked with each position's base value.
    {
        use webprobe_intruder::intruder::{AttackType, PayloadSource, SetSpec, Template};
        let two = format!(
            "GET /i?q=\u{a7}one\u{a7}&r=\u{a7}two\u{a7} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
        );
        let template = Template::parse(&two).unwrap();
        let mut sources = vec![PayloadSource::Extension {
            provider: "Stage4 generator".into(),
            payloads: Vec::new(),
        }];
        crate::ext_calls::fill_extension_payloads(&shared, &two, &mut sources).unwrap();
        let specs_for = |kind: AttackType, sources: &[PayloadSource]| {
            let mut specs =
                webprobe_intruder::intruder::resolve_specs(&template, kind, sources).unwrap();
            crate::ext_calls::apply_extension_generators(
                &shared, &two, &template, kind, sources, &mut specs,
            )
            .unwrap();
            specs
        };
        assert_eq!(
            specs_for(AttackType::Sniper, &sources),
            vec![SetSpec::PerPosition(vec![
                vec!["one-1-2".to_string(), "one-2-2".into(), "one-3-2".into()],
                vec!["two-1-2".to_string(), "two-2-2".into(), "two-3-2".into()],
            ])],
            "each sniper position gets payloads from its own base value"
        );
        assert_eq!(
            specs_for(AttackType::BatteringRam, &sources),
            vec![SetSpec::List(vec![
                "one-1-2".to_string(),
                "one-2-2".into(),
                "one-3-2".into()
            ])],
            "battering ram uses the first position's base"
        );
        let two_sets = [sources[0].clone(), sources[0].clone()];
        let mut filled = two_sets.to_vec();
        crate::ext_calls::fill_extension_payloads(&shared, &two, &mut filled).unwrap();
        let specs = specs_for(AttackType::Pitchfork, &filled);
        assert_eq!(
            specs,
            vec![
                SetSpec::List(vec![
                    "one-1-2".to_string(),
                    "one-2-2".into(),
                    "one-3-2".into()
                ]),
                SetSpec::List(vec![
                    "two-1-2".to_string(),
                    "two-2-2".into(),
                    "two-3-2".into()
                ]),
            ],
            "set i is asked with position i's base"
        );
    }
    // A payload processor on a Copy other payload set runs on the copied
    // value only: the source keeps its own (here unprocessed) value.
    let copy_request = format!(
        "GET /i?q=\u{a7}a\u{a7}&r=\u{a7}b\u{a7} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
    );
    let copy_template = webprobe_intruder::intruder::Template::parse(&copy_request).unwrap();
    let copy_sources = |items: &[&str]| {
        vec![
            webprobe_intruder::intruder::PayloadSource::SimpleList {
                items: items.iter().map(|s| s.to_string()).collect(),
            },
            webprobe_intruder::intruder::PayloadSource::CopyOtherPayload { from_position: 1 },
        ]
    };
    let mut specs = webprobe_intruder::intruder::resolve_specs(
        &copy_template,
        webprobe_intruder::intruder::AttackType::Pitchfork,
        &copy_sources(&["x", "y"]),
    )
    .unwrap();
    crate::ext_calls::apply_extension_processors(
        &shared,
        &copy_template,
        &mut specs,
        &[String::new(), "Stage4 processor".to_string()],
    )
    .unwrap();
    let run = crate::intruder_run::start(
        shared.clone(),
        &copy_request,
        webprobe_intruder::intruder::AttackType::Pitchfork,
        specs,
        ("127.0.0.1".into(), port, false),
        Default::default(),
    )
    .unwrap();
    eventually(|| (!run.is_running()).then_some(()));
    let mut got: Vec<String> = run
        .snapshot_rows()
        .iter()
        .map(|r| {
            String::from_utf8_lossy(r.response.as_deref().unwrap_or_default())
                .rsplit("\r\n\r\n")
                .next()
                .unwrap_or("")
                .to_string()
        })
        .collect();
    got.sort();
    assert_eq!(
        got,
        [
            "GET /i?q=a&r=b HTTP/1.1",
            "GET /i?q=x&r=x-pb HTTP/1.1",
            "GET /i?q=y&r=y-pb HTTP/1.1"
        ],
        "the baseline request first, then the copy position processed (base of position 2) and the source not"
    );
    // A processor that skips a copied value is refused before any request.
    let mut specs = webprobe_intruder::intruder::resolve_specs(
        &copy_template,
        webprobe_intruder::intruder::AttackType::Pitchfork,
        &copy_sources(&["x", "x-2-"]),
    )
    .unwrap();
    let err = crate::ext_calls::apply_extension_processors(
        &shared,
        &copy_template,
        &mut specs,
        &[String::new(), "Stage4 processor".to_string()],
    )
    .unwrap_err();
    assert!(
        matches!(
            err,
            crate::ext_calls::PayloadError::CopyProcessorCount {
                position: 2,
                expected: 2,
                got: 1,
                ..
            }
        ),
        "{err}"
    );
    assert!(
        matches!(
            specs[1],
            webprobe_intruder::intruder::SetSpec::Copy {
                processed: None,
                ..
            }
        ),
        "a refused copy stays unprocessed and no attack is built"
    );
    let err = crate::ext_calls::apply_extension_processors(
        &shared,
        &copy_template,
        &mut specs,
        &[String::new(), "No such processor".to_string()],
    )
    .unwrap_err();
    assert_eq!(
        err,
        crate::ext_calls::PayloadError::NoProcessor("No such processor".into())
    );
    // A session rule invokes the extension's session handling action.
    let mut rule = crate::net::SessionRule::new();
    (rule.action, rule.value, rule.tools) = (
        "invoke extension".into(),
        "Stage4 session".into(),
        vec!["Proxy".into()],
    );
    *shared.session.rules.lock() = vec![rule];
    let out = crate::net::apply_session_rules(
        &shared,
        b"GET /sess HTTP/1.1\r\nHost: s.test\r\n\r\n",
        80,
        false,
    )
    .unwrap();
    assert!(
        String::from_utf8_lossy(&out).contains("X-Stage4: token-0\r\n"),
        "{}",
        String::from_utf8_lossy(&out)
    );
    // After a macro the action has its exchanges (#1862). Nothing
    // answers this one: its step has a request and no response.
    shared.session.macros.lock().push(crate::net::Macro {
        name: "before".into(),
        request: "GET /token HTTP/1.1\nHost: 127.0.0.1:1\n\n".into(),
    });
    let mut before = crate::net::SessionRule::new();
    (before.action, before.value) = ("run macro".into(), "before".into());
    before.tools = vec!["Proxy".into()];
    shared.session.rules.lock().insert(0, before);
    let request = b"GET /sess HTTP/1.1\r\nHost: s.test\r\n\r\n";
    let out = crate::net::apply_session_rules(&shared, request, 80, false).unwrap();
    let out = String::from_utf8_lossy(&out);
    assert!(out.contains("X-Stage4: token-1\r\n"), "{out}");
    shared.session.rules.lock().clear();
    // Proxy WebSocket handlers edit and drop messages; close is heard.
    let watch = crate::net::WsWatch::open(
        &shared,
        shared
            .ws
            .next_socket
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst),
        "ws.test",
        80,
        false,
        b"GET /chat HTTP/1.1\r\nHost: ws.test\r\nUpgrade: websocket\r\n\r\n",
    );
    let mut st = crate::net::WsStream::watched(&watch);
    drop(watch);
    let out = crate::net::intercept_ws_stream(
        &shared,
        "ws.test",
        &crate::net::build_ws_frame(0x81, b"hello", true),
        &mut st,
        true,
    );
    assert_eq!(crate::net::parse_ws_frame(&out).unwrap().2, b"hello+ext>");
    assert!(
        crate::net::intercept_ws_stream(
            &shared,
            "ws.test",
            &crate::net::build_ws_frame(0x81, b"please drop", false),
            &mut st,
            false
        )
        .is_empty()
    );
    let out = crate::net::intercept_ws_stream(
        &shared,
        "ws.test",
        &crate::net::build_ws_frame(0x82, &[1, 2], false),
        &mut st,
        false,
    );
    assert_eq!(crate::net::parse_ws_frame(&out).unwrap().2, [1, 2]);
    // Held for the user: "received" handlers run before (the user sees
    // "hi+ext"), "to be sent" handlers after the user's edit.
    shared.intercept.on.store(true, Ordering::SeqCst);
    shared.ws.intercept_client.store(true, Ordering::SeqCst);
    let held = std::thread::scope(|s| {
        let relay = s.spawn(|| {
            crate::net::intercept_ws_stream(
                &shared,
                "ws.test",
                &crate::net::build_ws_frame(0x81, b"hi", true),
                &mut st,
                true,
            )
        });
        let item = eventually(|| shared.intercept.queue.lock().pop());
        assert_eq!(item.edited, "hi+ext");
        item.tx.send(Some("user edit".into())).unwrap();
        relay.join().unwrap()
    });
    assert_eq!(crate::net::parse_ws_frame(&held).unwrap().2, b"user edit>");
    shared.intercept.on.store(false, Ordering::SeqCst);
    drop(st);
    eventually(|| {
        sc.errors()
            .iter()
            .any(|l| l == "[out] ws closed")
            .then_some(())
    });
    assert!(sc.errors().iter().any(|l| l == "[out] ws open /chat"));
    let mut missing = vec![webprobe_intruder::intruder::PayloadSource::Extension {
        provider: "Gone".into(),
        payloads: Vec::new(),
    }];
    assert!(
        crate::ext_calls::fill_extension_payloads(
            &shared,
            std::str::from_utf8(request).unwrap(),
            &mut missing
        )
        .unwrap_err()
        .to_string()
        .contains("Gone")
    );
    crate::ext_host::with_host(&shared, |h| h.extensions.clear());
    let _ = std::fs::remove_dir_all(dir);
}

fn eventually_for<T>(secs: u64, mut f: impl FnMut() -> Option<T>) -> T {
    for _ in 0..secs * 10 {
        if let Some(v) = f() {
            return v;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    panic!("not reached within {secs} s");
}

/// `sc` in the list of extensions, where WebProbe puts one that has started.
fn listed(shared: &crate::net::Shared, sc: JavaSidecar) -> Arc<JavaSidecar> {
    let sc = Arc::new(sc);
    with_host(shared, |h| {
        h.extensions.push(LoadedExtension {
            enabled: true,
            hooks: sc.clone(),
            source: None,
            launch: Default::default(),
        })
    });
    sc
}

/// #1991: an extension is listed once its `initialize` has returned. An audit
/// it starts before that waits for it, and runs its checks.
#[test]
fn an_audit_from_initialize_runs_the_extensions_own_checks() {
    crate::test_checks();
    let Some(dir) = stage_extension("InitAuditExtension") else {
        skip_without_java();
        return;
    };
    crate::scan::register_scan_hooks();
    crate::scan::register_task_ops();
    crate::scan::register_type_checks();
    let shared = crate::net::Shared::in_memory();
    let link = crate::ext_calls::host_link(&shared);
    let sc = JavaSidecar::spawn_with(dir.to_str().unwrap(), Some(link)).expect("loads");
    let state = || shared.tasks.lock().first().map(|t| t.state);
    assert!(state().is_some(), "{:#?}", sc.errors());
    // As when the thread that starts extensions gets no time to go on.
    std::thread::sleep(std::time::Duration::from_secs(1));
    assert!(state().is_some_and(|s| s.is_open()), "it did not wait");
    let sc = listed(&shared, sc);
    eventually_for(60, || {
        let checked = sc.errors().iter().any(|l| l.contains("own check ran"));
        checked.then_some(())
    });
    eventually_for(60, || {
        (state() == Some(crate::tasks::TaskState::Finished)).then_some(())
    });
    sc.unload();
    let _ = std::fs::remove_dir_all(dir);
}
