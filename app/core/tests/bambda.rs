//! Public Bambda compilation/evaluation contract, with a real JVM.
use std::{path::PathBuf, time::Duration};
use webprobe_core::bambda::{Cell, Exchange, Kind, MAX_ROW_BYTES, Program, Verdict};

fn runtime() -> (PathBuf, PathBuf) {
    let java = std::env::var_os("WEBPROBE_BAMBDA_TEST_JAVA")
        .expect("set WEBPROBE_BAMBDA_TEST_JAVA to a JDK 17+ java launcher");
    let api = std::env::var_os("WEBPROBE_BAMBDA_TEST_API")
        .expect("set WEBPROBE_BAMBDA_TEST_API to montoya-api.jar");
    (java.into(), api.into())
}
fn rows() -> Vec<Exchange> {
    vec![Exchange {
        id: 7, host: "example.test".into(), port: 443, secure: true,
        item: None,
        request: b"GET /private HTTP/1.1\r\nHost: example.test\r\n\r\n".to_vec(),
        response: Some(b"HTTP/1.1 302 Found\r\nServer: fixture\r\nSet-Cookie: session=test\r\nContent-Length: 0\r\n\r\n".to_vec()),
    }, Exchange {
        id: 8, host: "example.test".into(), port: 443, secure: true,
        item: None,
        request: b"GET /pending HTTP/1.1\r\nHost: example.test\r\n\r\n".to_vec(), response: None,
    }]
}
/// The limit for the compiles and runs that are expected to succeed. It is
/// generous on purpose: each call starts a JVM, the tests run two at a time
/// on a small CI runner, and 15 s was exceeded there twice on 2026-12-07
/// (`Err(Timeout)` in tests that have nothing to do with time). The test
/// of the limit itself passes its own short one.
const LIMIT: Duration = Duration::from_secs(60);
#[test]
#[ignore = "requires JDK 17+ and a Montoya API jar; see docs/specs/R-16-bambda-backend.md"]
fn java_filter_returns_booleans_for_complete_and_pending_exchanges() {
    let (java, api) = runtime();
    let script = r#"if (!requestResponse.hasResponse()) return false;
        var response = requestResponse.response();
        return response.isStatusCodeClass(StatusCodeClass.CLASS_3XX_REDIRECTION)
            && response.hasCookie("session");"#;
    let p = Program::compile(&java, &api, Kind::Filter, script, LIMIT).unwrap();
    let out = p.evaluate(&rows(), LIMIT).unwrap();
    assert_eq!(out[0].value, Some(serde_json::json!(true)), "{out:?}");
    assert_eq!(out[1].value, Some(serde_json::json!(false)));
    assert!(out.iter().all(|r| r.error.is_none()));
}

#[test]
#[ignore = "requires JDK 17+ and a Montoya API jar; see docs/specs/R-16-bambda-backend.md"]
fn java_column_guards_missing_responses_and_reads_headers() {
    let (java, api) = runtime();
    let script = r#"if (!requestResponse.hasResponse()) return "";
        var response = requestResponse.response();
        return response.hasHeader("Server") ? response.headerValue("Server") : "";"#;
    let p = Program::compile(&java, &api, Kind::Column, script, LIMIT).unwrap();
    let out = p.evaluate(&rows(), LIMIT).unwrap();
    assert_eq!(out[0].value, Some(serde_json::json!("fixture")));
    assert_eq!(out[1].value, Some(serde_json::json!("")));
}

#[test]
#[ignore = "requires JDK 17+ and a Montoya API jar; see docs/specs/R-16-bambda-backend.md"]
fn invalid_java_and_wrong_filter_return_type_produce_compile_diagnostics() {
    let (java, api) = runtime();
    for source in ["return missing_symbol;", "return 123;"] {
        let result = Program::compile(&java, &api, Kind::Filter, source, LIMIT);
        assert!(
            matches!(result, Err(webprobe_core::bambda::Error::Compile(message)) if message.contains("error"))
        );
    }
}

#[test]
#[ignore = "requires JDK 17+ and a Montoya API jar; see docs/specs/R-16-bambda-backend.md"]
fn row_exception_does_not_hide_later_results_or_corrupt_output() {
    let (java, api) = runtime();
    let p = Program::compile(
        &java,
        &api,
        Kind::Column,
        r#"System.out.println("not protocol");
        if (requestResponse.id() == 7) throw new IllegalStateException("fixture failure");
        return utilities.base64Utils().encodeToString("ok");"#,
        LIMIT,
    )
    .unwrap();
    let out = p.evaluate(&rows(), LIMIT).unwrap();
    assert!(out[0].error.as_ref().unwrap().contains("fixture failure"));
    assert_eq!(out[1].value, Some(serde_json::json!("b2s=")));
    assert!(out[1].error.is_none());
}

#[test]
#[ignore = "requires JDK 17+ and a Montoya API jar; see docs/specs/R-16-bambda-backend.md"]
fn looping_java_is_stopped_and_program_can_be_reused() {
    let (java, api) = runtime();
    let p = Program::compile(
        &java,
        &api,
        Kind::Column,
        "if (requestResponse.hasResponse()) { while (true) {} } return 42;",
        LIMIT,
    )
    .unwrap();
    let start = std::time::Instant::now();
    let out = p.evaluate(&rows(), Duration::from_millis(500));
    assert!(matches!(out, Err(webprobe_core::bambda::Error::Timeout)));
    assert!(start.elapsed() < Duration::from_secs(5));
    let out = p.evaluate(&rows()[1..], LIMIT).unwrap();
    assert_eq!(out[0].value, Some(serde_json::json!(42)));
}

#[test]
#[ignore = "requires JDK 17+ and a Montoya API jar; see docs/specs/R-16-bambda-backend.md"]
fn row_identity_is_exact_even_above_javascript_integer_precision() {
    let (java, api) = runtime();
    let p = Program::compile(
        &java,
        &api,
        Kind::Column,
        "return requestResponse.request().path();",
        LIMIT,
    )
    .unwrap();
    let mut input = rows();
    input[0].id = u64::MAX;
    let out = p.evaluate(&input, LIMIT).unwrap();
    assert_eq!(out[0].id, u64::MAX);
    assert_eq!(out[0].value, Some(serde_json::json!("/private")));
}

#[test]
#[ignore = "requires JDK 17+ and a Montoya API jar; see docs/specs/R-16-bambda-backend.md"]
fn byte_bodies_and_cookie_overloads_keep_the_recorded_values() {
    let (java, api) = runtime();
    let p = Program::compile(&java, &api, Kind::Filter, r#"
        if (!requestResponse.hasResponse()) return false;
        record Wanted(String name, String value, String domain, String path)
            implements burp.api.montoya.http.message.Cookie {
            public java.util.Optional<java.time.ZonedDateTime> expiration() { return java.util.Optional.empty(); }
        }
        var response = requestResponse.response();
        return requestResponse.request().body().getByte(0) == (byte) 255
            && response.hasCookie("session") && !response.hasCookie("Session")
            && response.hasCookie(new Wanted("session", "test", null, null))
            && !response.hasCookie(new Wanted("session", "wrong", null, null));
    "#, LIMIT).unwrap();
    let mut input = rows();
    input[0].request =
        b"POST / HTTP/1.1\r\nHost: example.test\r\nContent-Length: 2\r\n\r\n".to_vec();
    input[0].request.extend_from_slice(&[255, 0]);
    let out = p.evaluate(&input, LIMIT).unwrap();
    assert_eq!(out[0].value, Some(serde_json::json!(true)), "{out:?}");
}

#[test]
#[ignore = "requires JDK 17+ and a Montoya API jar; see docs/specs/R-16-bambda-backend.md"]
fn runaway_protocol_output_is_bounded() {
    let (java, api) = runtime();
    let p = Program::compile(
        &java,
        &api,
        Kind::Column,
        r#"
        var output = new java.io.FileOutputStream(java.io.FileDescriptor.out);
        byte[] buffer = new byte[1024 * 1024];
        while (true) output.write(buffer);
    "#,
        LIMIT,
    )
    .unwrap();
    let start = std::time::Instant::now();
    let out = p.evaluate(&rows(), Duration::from_secs(5));
    assert!(
        matches!(out, Err(webprobe_core::bambda::Error::Limit(_))),
        "{out:?}"
    );
    assert!(start.elapsed() < Duration::from_secs(5));
}

#[test]
#[ignore = "requires JDK 17+ and a Montoya API jar; see docs/specs/R-16-bambda-backend.md"]
fn successful_null_column_is_distinct_from_a_missing_error_value() {
    let (java, api) = runtime();
    let p = Program::compile(
        &java,
        &api,
        Kind::Column,
        "if (requestResponse.hasResponse()) return null; throw new IllegalArgumentException();",
        LIMIT,
    )
    .unwrap();
    let out = p.evaluate(&rows(), LIMIT).unwrap();
    assert_eq!(out[0].value, Some(serde_json::Value::Null));
    assert!(out[0].error.is_none());
    assert!(out[1].value.is_none());
    assert!(out[1].error.is_some());
}

#[test]
#[ignore = "requires JDK 17+ and a Montoya API jar; see docs/specs/R-16-bambda-backend.md"]
fn the_largest_row_fits_the_256_mib_heap() {
    let (java, api) = runtime();
    let p = Program::compile(
        &java,
        &api,
        Kind::Column,
        "return requestResponse.request().body().length();",
        LIMIT,
    )
    .unwrap();
    let mut input = rows();
    input.truncate(1);
    input[0].response = None;
    input[0].request = b"POST / HTTP/1.1\r\nHost: example.test\r\n\r\n".to_vec();
    input[0].request.extend(vec![255; MAX_ROW_BYTES]);
    assert!(matches!(
        p.evaluate(&input, LIMIT),
        Err(webprobe_core::bambda::Error::Limit(_))
    ));
    input[0].request = b"POST / HTTP/1.1\r\nHost: example.test\r\n\r\n".to_vec();
    input[0].request.extend(vec![255; MAX_ROW_BYTES - 1024]);
    let out = p.evaluate(&input, LIMIT).unwrap();
    assert_eq!(out[0].value, Some(serde_json::json!(MAX_ROW_BYTES - 1024)));
}

/// #1799: a run of any length has one JVM, which a script can tell by what it
/// left there, and rows too large or not there are left out.
#[test]
#[ignore = "requires JDK 17+ and a Montoya API jar; see docs/specs/R-16-bambda-backend.md"]
fn a_long_run_is_one_jvm() {
    let (java, api) = runtime();
    let script = r#"int n = Integer.getInteger("seen", 0) + 1;
        System.setProperty("seen", "" + n);
        return n;"#;
    let p = Program::compile(&java, &api, Kind::Column, script, LIMIT).unwrap();
    let rows = (1..=1_000u64).map(|id| match id {
        500 => Err(id),
        600 => Ok(Exchange {
            id,
            request: vec![b'a'; MAX_ROW_BYTES + 1],
            ..rows().remove(1)
        }),
        _ => Ok(Exchange {
            id,
            ..rows().remove(0)
        }),
    });
    let outcome = p.apply(Kind::Column, rows, LIMIT).unwrap();
    assert_eq!(outcome.skipped, [500, 600]);
    assert_eq!(outcome.cells.len(), 998);
    assert_eq!(outcome.cells[0], (1, Cell::Text("1".into())));
    assert_eq!(outcome.cells[997], (1_000, Cell::Text("998".into())));
}

/// #1799: a row that hangs or ends the JVM is that row's error, and the rows
/// after it are evaluated; a script that keeps doing it fails the run.
#[test]
#[ignore = "requires JDK 17+ and a Montoya API jar; see docs/specs/R-16-bambda-backend.md"]
fn a_row_that_ends_the_jvm_does_not_end_the_run() {
    let (java, api) = runtime();
    let script = r#"if (requestResponse.id() == 2) while (true) {}
        if (requestResponse.id() == 4) Runtime.getRuntime().halt(3);
        return true;"#;
    let p = Program::compile(&java, &api, Kind::Filter, script, LIMIT).unwrap();
    let rows = |ids: Vec<u64>| {
        ids.into_iter().map(|id| {
            Ok(Exchange {
                id,
                ..rows().remove(0)
            })
        })
    };
    let limit = Duration::from_secs(3);
    let outcome = p
        .apply(Kind::Filter, rows((1..=5).collect()), limit)
        .unwrap();
    let verdicts: Vec<Verdict> = outcome.verdicts.iter().map(|(_, v)| *v).collect();
    use Verdict::{Failed, Pass};
    assert_eq!(verdicts, [Pass, Failed, Pass, Failed, Pass]);
    assert_eq!(outcome.row_errors, 2);
    let always = p.apply(Kind::Filter, rows(vec![4; 9]), limit);
    assert!(
        matches!(&always, Err(webprobe_core::bambda::Error::Execution(e)) if e.contains("ended")),
        "{always:?}"
    );
}

#[test]
#[ignore = "requires JDK 17+ and a Montoya API jar; see docs/specs/R-16-bambda-backend.md"]
fn preview_cancellation_stops_a_looping_jvm_before_its_deadline() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    let (java, api) = runtime();
    let cancel = Arc::new(AtomicBool::new(false));
    let p = Program::compile_cancellable(
        &java,
        &api,
        Kind::Column,
        "while (true) {}",
        LIMIT,
        cancel.clone(),
    )
    .unwrap();
    let trigger = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(250));
        cancel.store(true, Ordering::Relaxed);
    });
    let start = std::time::Instant::now();
    let result = p.evaluate(&rows(), LIMIT);
    trigger.join().unwrap();
    assert!(matches!(
        result,
        Err(webprobe_core::bambda::Error::Cancelled)
    ));
    assert!(start.elapsed() < Duration::from_secs(3));
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires JDK 17+ and a Montoya API jar; see docs/specs/R-16-bambda-backend.md"]
fn parent_loss_watchdog_stops_an_orphaned_looping_jvm() {
    use std::process::{Command, Stdio};
    const MARKER: &str = "WEBPROBE_BAMBDA_ORPHAN_TEST_MARKER";
    if std::env::var_os(MARKER).is_some() {
        let (java, api) = runtime();
        let p = Program::compile(&java, &api, Kind::Column,
            "java.nio.file.Files.writeString(java.nio.file.Path.of(System.getenv(\"WEBPROBE_BAMBDA_ORPHAN_TEST_MARKER\")), Long.toString(ProcessHandle.current().pid())); while (true) {}", LIMIT).unwrap();
        let _ = p.evaluate(&rows(), Duration::from_secs(60));
        panic!("surrogate parent should be killed while evaluating");
    }
    let dir = std::env::temp_dir().join(format!(
        "wp-orphan-test-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir(&dir).unwrap();
    let marker = dir.join("java-pid");
    struct Cleanup {
        child: std::process::Child,
        dir: PathBuf,
        java_pid: Option<u32>,
    }
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
            if let Some(pid) = self.java_pid {
                let _ = Command::new("kill")
                    .args(["-KILL", &pid.to_string()])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
    let child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "parent_loss_watchdog_stops_an_orphaned_looping_jvm",
            "--ignored",
            "--nocapture",
        ])
        .env(MARKER, &marker)
        .env("TMPDIR", &dir)
        .spawn()
        .unwrap();
    let mut cleanup = Cleanup {
        child,
        dir,
        java_pid: None,
    };
    let start = std::time::Instant::now();
    let pid = loop {
        if let Ok(text) = std::fs::read_to_string(&marker)
            && let Ok(pid) = text.trim().parse::<u32>()
        {
            break pid;
        }
        assert!(
            cleanup.child.try_wait().unwrap().is_none(),
            "surrogate parent exited before running Java"
        );
        assert!(
            // The surrogate compiles under LIMIT first, then starts the JVM.
            start.elapsed() < LIMIT + Duration::from_secs(25),
            "JVM marker was not written"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    cleanup.java_pid = Some(pid);
    cleanup.child.kill().unwrap();
    cleanup.child.wait().unwrap();
    let start = std::time::Instant::now();
    loop {
        match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Ok(stat)
                if stat
                    .rsplit_once(") ")
                    .is_some_and(|(_, rest)| rest.starts_with('Z') || rest.starts_with('X')) =>
            {
                break;
            }
            _ => {}
        }
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "orphaned JVM remained running after parent loss"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    cleanup.java_pid = None;
}

fn history_entry(id: u64, path: &str, response: Option<&[u8]>) -> webprobe_core::net::HistEntry {
    let request = format!("GET {path} HTTP/1.1\r\nHost: example.test\r\n\r\n");
    webprobe_core::net::HistEntry {
        id,
        ts: 1_700_000_000_000 + id,
        method: "GET".into(),
        host: "example.test".into(),
        port: 443,
        https: true,
        path: path.into(),
        status: if response.is_some() {
            "200".into()
        } else {
            String::new()
        },
        resp_len: response.map_or(0, <[u8]>::len),
        req_raw: request.as_bytes().to_vec().into(),
        resp_raw: response.map(|b| b.to_vec().into()),
        ..Default::default()
    }
}

/// R-16: the History table's chain is `ProxyHistory` -> `history_snapshot` ->
/// `Program::apply`, so this covers the table wiring against a real JVM rather
/// than the per-row `evaluate` contract the other tests use.
#[test]
#[ignore = "requires JDK 17+ and a Montoya API jar; see docs/specs/R-16-bambda-backend.md"]
fn apply_folds_a_history_snapshot_into_one_verdict_per_row() {
    let (java, api) = runtime();
    let history = webprobe_core::history::ProxyHistory::default();
    history.push(history_entry(
        11,
        "/private/one",
        Some(b"HTTP/1.1 200 OK\r\n\r\n"),
    ));
    history.push(history_entry(
        12,
        "/public/two",
        Some(b"HTTP/1.1 200 OK\r\n\r\n"),
    ));
    // Pending exchange: the script must see it and say what to do with it.
    history.push(history_entry(13, "/private/pending", None));
    let snapshot = webprobe_core::bambda_rows::history_snapshot(
        &history,
        webprobe_core::bambda::MAX_TABLE_ROWS,
    );
    assert_eq!(snapshot.rows().filter(Result::is_ok).count(), 3);

    let script = r#"return requestResponse.request().url().contains("/private");"#;
    let program = Program::compile(&java, &api, Kind::Filter, script, LIMIT).unwrap();
    let outcome = program.apply(Kind::Filter, snapshot.rows(), LIMIT).unwrap();

    let verdict = |id: u64| {
        outcome
            .verdicts
            .iter()
            .find(|(row, _)| *row == id)
            .map(|(_, v)| *v)
            .unwrap_or_else(|| panic!("no verdict for row {id}: {:?}", outcome.verdicts))
    };
    assert_eq!(verdict(11), Verdict::Pass);
    assert_eq!(verdict(12), Verdict::Hide);
    assert_eq!(verdict(13), Verdict::Pass);
    assert_eq!(outcome.row_errors, 0, "{outcome:?}");
}

/// R-16: a custom column gives one cell per row, and a row whose script throws
/// is an error cell, not a failed run: the table keeps the other rows.
#[test]
#[ignore = "requires JDK 17+ and a Montoya API jar; see docs/specs/R-16-bambda-backend.md"]
fn apply_gives_a_cell_per_row_and_an_error_cell_for_a_throwing_row() {
    let (java, api) = runtime();
    let rows = vec![
        Exchange {
            id: 21,
            host: "example.test".into(),
            port: 443,
            secure: true,
            item: None,
            request: b"GET /a HTTP/1.1\r\nHost: example.test\r\n\r\n".to_vec(),
            response: Some(
                b"HTTP/1.1 200 OK\r\nServer: fixture\r\nContent-Length: 0\r\n\r\n".to_vec(),
            ),
        },
        Exchange {
            id: 22,
            host: "example.test".into(),
            port: 443,
            secure: true,
            item: None,
            request: b"GET /b HTTP/1.1\r\nHost: example.test\r\n\r\n".to_vec(),
            response: Some(b"HTTP/1.1 500 Server Error\r\nContent-Length: 0\r\n\r\n".to_vec()),
        },
    ];
    let script = r#"if (requestResponse.response().statusCode() == 500) throw new RuntimeException("no server header");
        return requestResponse.response().headerValue("Server");"#;
    let program = Program::compile(&java, &api, Kind::Column, script, LIMIT).unwrap();
    let outcome = program
        .apply(Kind::Column, rows.into_iter().map(Ok), LIMIT)
        .unwrap();
    assert_eq!(outcome.cells.len(), 2);
    assert!(
        matches!(&outcome.cells[0], (21, Cell::Text(text)) if text == "fixture"),
        "{outcome:?}"
    );
    assert!(
        matches!(&outcome.cells[1], (22, Cell::Failed(_))),
        "{outcome:?}"
    );
    assert_eq!(outcome.row_errors, 1);
}

/// S-03: a passive scan check returns an AuditResult; each issue in it is
/// reported as "Bambda generated issue" on the exchange it was raised for.
#[test]
#[ignore = "requires JDK 17+ and a Montoya API jar; see docs/specs/R-16-bambda-backend.md"]
fn passive_check_raises_bambda_generated_issues_for_matching_exchanges() {
    let (java, api) = runtime();
    let script = r#"if (!requestResponse.hasResponse()) return null;
        if (!requestResponse.response().hasHeader("X-Debug")) return AuditResult.auditResult();
        return AuditResult.auditResult(AuditIssue.auditIssue("Debug header", "Header <b>X-Debug</b> seen.",
            null, requestResponse.request().url(), AuditIssueSeverity.MEDIUM, AuditIssueConfidence.CERTAIN,
            null, null, AuditIssueSeverity.MEDIUM));"#;
    let p = Program::compile(&java, &api, Kind::PassiveCheck, script, LIMIT).unwrap();
    let entries = [
        history_entry(
            31,
            "/debug",
            Some(b"HTTP/1.1 200 OK\r\nX-Debug: 1\r\nContent-Length: 0\r\n\r\n"),
        ),
        history_entry(
            32,
            "/plain",
            Some(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
        ),
        history_entry(33, "/pending", None),
    ];
    let report = webprobe_core::bambda_scan::run_passive(&p, &entries, LIMIT).unwrap();
    assert_eq!(report.row_errors, 0);
    assert_eq!(report.issues.len(), 1);
    let issue = &report.issues[0];
    assert_eq!(issue.name, "Bambda generated issue");
    assert_eq!(issue.path, "/debug");
    assert_eq!(issue.sev, "medium");
    assert_eq!(issue.confidence, "Certain");
    assert!(issue.detail.contains("Debug header"), "{}", issue.detail);
    assert_eq!(issue.evidence.len(), 1);
    // `api` is there, as in Burp: utilities and logging work, and a call
    // that needs the running engine fails that row only.
    let script = r#"api.logging().logToOutput("checking " + requestResponse.request().path());
        if (requestResponse.request().path().equals("/plain")) { api.http(); }
        return AuditResult.auditResult(AuditIssue.auditIssue("Uses api",
            api.utilities().urlUtils().encode("a b"), null, requestResponse.request().url(),
            AuditIssueSeverity.INFORMATION, AuditIssueConfidence.FIRM, null, null, AuditIssueSeverity.INFORMATION));"#;
    let p = Program::compile(&java, &api, Kind::PassiveCheck, script, LIMIT).unwrap();
    let report = webprobe_core::bambda_scan::run_passive(&p, &entries, LIMIT).unwrap();
    assert_eq!(
        report.row_errors, 1,
        "api.http() is not available to a check"
    );
    assert_eq!(report.issues.len(), 2);
    assert!(
        report.issues[0].detail.contains("a+b") || report.issues[0].detail.contains("a%20b"),
        "{}",
        report.issues[0].detail
    );
    // A check that returns the wrong type does not compile.
    assert!(Program::compile(&java, &api, Kind::PassiveCheck, "return true;", LIMIT).is_err());
}

/// #635: a Bambda row is the whole Proxy history item, as in Burp
/// (burp.Ziv6): its annotations, edited flag, listener port, the response
/// before the proxy changed it, and its timing, not only the two messages.
#[test]
#[ignore = "requires JDK 17+ and a Montoya API jar; see docs/specs/R-16-bambda-backend.md"]
fn history_rows_carry_annotations_timing_and_the_original_response() {
    let (java, api) = runtime();
    let mut timed = history_entry(
        21,
        "/timed",
        Some(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<p>edited</p>"),
    );
    timed.note = Some("check me".into());
    timed.highlight = Some(0);
    timed.edited = true;
    timed.listener_port = 8085;
    timed.orig_resp = Some(
        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<p>sent</p>"
            .to_vec()
            .into(),
    );
    timed.timing = Some(webprobe_support::hist::Timing {
        sent_ms: 1_796_000_000_123,
        start_nanos: Some(61_400_000),
        end_nanos: Some(212_900_000),
        connection: 0,
    });
    let rows = vec![
        webprobe_core::bambda_rows::history_row(&timed).unwrap(),
        webprobe_core::bambda_rows::history_row(&history_entry(22, "/untimed", None)).unwrap(),
    ];
    let script = r#"var t = requestResponse.timingData();
        return requestResponse.annotations().notes() + "|" + requestResponse.annotations().highlightColor()
            + "|" + requestResponse.edited() + "|" + requestResponse.listenerPort()
            + "|" + (requestResponse.originalResponse() == null ? "-" : requestResponse.originalResponse().bodyToString())
            + "|" + requestResponse.mimeType()
            + "|" + (t == null ? "no timing" : t.timeBetweenRequestSentAndStartOfResponse().toMillis() + "," + t.timeBetweenRequestSentAndEndOfResponse().toMillis() + "," + t.timeRequestSent().toInstant().toEpochMilli());"#;
    let p = Program::compile(&java, &api, Kind::Column, script, LIMIT).unwrap();
    let out = p.evaluate(&rows, LIMIT).unwrap();
    assert!(out.iter().all(|r| r.error.is_none()), "{out:?}");
    assert_eq!(
        out[0].value,
        Some(serde_json::json!(
            "check me|RED|true|8085|<p>sent</p>|HTML|61,212,1796000000123"
        ))
    );
    assert_eq!(
        out[1].value,
        Some(serde_json::json!("|NONE|false|0|-|NONE|no timing"))
    );
}

/// A site map filter: the script gets `node` (`SiteMapNode`), as in Burp.
#[test]
#[ignore = "requires JDK 17+ and a Montoya API jar; see docs/specs/R-16-bambda-backend.md"]
fn java_site_map_filter_reads_the_node() {
    let (java, api) = runtime();
    let script = r#"if (!node.url().contains("/")) return false;
        var rr = node.requestResponse();
        return rr.hasResponse() && rr.response().statusCode() >= 300 && node.issues().isEmpty();"#;
    let source = webprobe_core::bambda::site_map_filter_source(script);
    let p = Program::compile(&java, &api, Kind::Filter, &source, LIMIT).unwrap();
    let out = p.evaluate(&rows(), LIMIT).unwrap();
    assert_eq!(out[0].value, Some(serde_json::json!(true)), "{out:?}");
    assert_eq!(out[1].value, Some(serde_json::json!(false)), "{out:?}");
    assert!(out.iter().all(|r| r.error.is_none()), "{out:?}");
}

/// `node.issues()` holds the issues packed into the row.
#[test]
#[ignore = "requires JDK 17+ and a Montoya API jar; see docs/specs/R-16-bambda-backend.md"]
fn java_site_map_filter_reads_the_nodes_issues() {
    let (java, api) = runtime();
    let script = r#"var issues = node.issues();
        return issues.size() == 2
            && issues.get(0).name().equals("SQL injection")
            && issues.get(0).severity() == burp.api.montoya.scanner.audit.issues.AuditIssueSeverity.HIGH
            && issues.get(0).confidence() == burp.api.montoya.scanner.audit.issues.AuditIssueConfidence.CERTAIN
            && issues.get(0).baseUrl().equals("https://example.test/private")
            && issues.get(0).detail().equals("in id")
            && issues.get(1).severity() == burp.api.montoya.scanner.audit.issues.AuditIssueSeverity.INFORMATION;"#;
    let source = webprobe_core::bambda::site_map_filter_source(script);
    let p = Program::compile(&java, &api, Kind::Filter, &source, LIMIT).unwrap();
    let mut rows = rows();
    let url = "https://example.test/private";
    let packed = webprobe_core::bambda::pack_site_map_issues([
        ["SQL injection", "HIGH", "CERTAIN", url, "in id"],
        ["Cookie without flag", "INFORMATION", "FIRM", url, ""],
    ]);
    rows[0].item = Some(serde_json::json!({
        "id": 7, "host": "example.test", "port": 443, "secure": true, "notes": packed,
    }));
    // A row with notes that are not packed issues has none.
    rows[1].item = Some(serde_json::json!({
        "id": 8, "host": "example.test", "port": 443, "secure": true, "notes": "mine",
    }));
    let out = p.evaluate(&rows, LIMIT).unwrap();
    assert!(out.iter().all(|r| r.error.is_none()), "{out:?}");
    assert_eq!(out[0].value, Some(serde_json::json!(true)), "{out:?}");
    assert_eq!(out[1].value, Some(serde_json::json!(false)), "{out:?}");
}
