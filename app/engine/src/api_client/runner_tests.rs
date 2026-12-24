use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

use super::*;
use crate::net::Shared;

/// A loopback server: `answer` gives the status line and body for a request,
/// and every request is kept.
pub(crate) fn serve(
    answer: impl Fn(&str) -> (&'static str, String) + Send + 'static,
) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let kept = seen.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let mut got = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let text = String::from_utf8_lossy(&got);
                if let Some((head, body)) = text.split_once("\r\n\r\n") {
                    let length = head
                        .lines()
                        .find_map(|l| l.strip_prefix("Content-Length: "))
                        .and_then(|v| v.parse::<usize>().ok())
                        .unwrap_or(0);
                    if body.len() >= length {
                        break;
                    }
                }
                match s.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => got.extend_from_slice(&buf[..n]),
                }
            }
            let request = String::from_utf8_lossy(&got).into_owned();
            let (status, body) = answer(&request);
            kept.lock().unwrap().push(request);
            let _ = s.write_all(
                format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            );
        }
    });
    (origin, seen)
}

/// A Postman item: a request with a test script.
pub(crate) fn item(name: &str, method: &str, url: &str, test: &[&str]) -> Value {
    json!({
        "name": name,
        "request": {"method": method, "url": url},
        "event": [{"listen": "test", "script": {"exec": test}}],
    })
}

pub(crate) fn collection(items: Vec<Value>) -> Collection {
    let doc = json!({
        "info": {"name": "c", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
        "item": items,
    });
    let mut section = ProjectApiClient::default();
    add_collection(&mut section, import_postman(&doc.to_string()).unwrap());
    section.collections.remove(0)
}

fn env(pairs: &[(&str, &str)]) -> Environment {
    Environment {
        name: "e".into(),
        variables: pairs
            .iter()
            .map(|(name, value)| EnvVariable {
                enabled: true,
                name: (*name).to_string(),
                value: (*value).to_string(),
                secret: false,
            })
            .collect(),
        ..Environment::default()
    }
}

const IS_OK: &str =
    r#"pm.test("status is 200", function () { pm.response.to.have.status(200); });"#;

fn run(shared: &Shared, job: &Job) -> Arc<RunReport> {
    run_collection(shared, job, &|p| scope_refusal(shared, p), &|| false).unwrap()
}

fn lines(seen: &Arc<Mutex<Vec<String>>>) -> Vec<String> {
    seen.lock()
        .unwrap()
        .iter()
        .map(|r| r.lines().next().unwrap_or("").to_string())
        .collect()
}

#[test]
fn requests_run_in_order_once_for_each_data_row() {
    let (origin, seen) = serve(|_| ("200 OK", "{}".into()));
    let c = collection(vec![
        item("a", "GET", "{{base}}/a?u={{user}}", &[]),
        json!({"name": "f", "item": [item("b", "GET", "{{base}}/b", &[])]}),
    ]);
    let shared = Shared::in_memory();
    update(&shared, |s| {
        s.collections.push(c.clone());
        Ok::<_, ()>(())
    })
    .unwrap();
    let job = Job {
        collection: c.clone(),
        environment: Some(env(&[("base", &origin)])),
        options: RunOptions {
            data: parse_data("user\nalice\nbob\n").unwrap(),
            ..RunOptions::default()
        },
        ..Job::default()
    };
    let report = run(&shared, &job);
    assert_eq!(
        lines(&seen),
        [
            "GET /a?u=alice HTTP/1.1",
            "GET /b HTTP/1.1",
            "GET /a?u=bob HTTP/1.1",
            "GET /b HTTP/1.1"
        ]
    );
    let order: Vec<(usize, &str)> = report
        .rows
        .iter()
        .map(|r| (r.iteration, r.name.as_str()))
        .collect();
    assert_eq!(order, [(1, "a"), (1, "f / b"), (2, "a"), (2, "f / b")]);
    assert!(!report.failed());
    let coverage = current(&shared).coverage.clone();
    assert_eq!(coverage.len(), 2, "{coverage:?}");
    assert!(coverage.values().all(|c| c.sent && !c.scanned && !c.matrix));
}

#[test]
fn a_failing_test_fails_the_run_and_shows_in_junit() {
    let (origin, seen) = serve(|r| {
        if r.starts_with("GET /bad") {
            ("500 Internal Server Error", "{}".into())
        } else {
            ("200 OK", "{}".into())
        }
    });
    let c = collection(vec![
        item("good", "GET", &format!("{origin}/good"), &[IS_OK]),
        item("bad", "GET", &format!("{origin}/bad"), &[IS_OK]),
        item("after", "GET", &format!("{origin}/after"), &[IS_OK]),
    ]);
    let shared = Shared::in_memory();
    let mut job = Job {
        collection: c,
        ..Job::default()
    };
    let report = run(&shared, &job);
    assert!(report.failed());
    let t = report.totals();
    assert_eq!((t.requests, t.passed, t.failed), (3, 2, 1));
    let xml = report.to_junit();
    assert!(
        xml.contains("<testsuites name=\"c\" tests=\"3\" failures=\"1\" errors=\"0\""),
        "{xml}"
    );
    assert_eq!(xml.matches("<testsuite ").count(), 3, "{xml}");
    assert!(xml.contains("<failure message="), "{xml}");
    assert!(xml.ends_with("</testsuites>\n"), "{xml}");
    let json = report.to_json();
    assert_eq!(json["totals"]["tests_failed"], 1, "{json}");
    assert_eq!(
        json["results"][1]["tests"][0]["outcome"], "failed",
        "{json}"
    );

    seen.lock().unwrap().clear();
    job.options.bail = true;
    let report = run(&shared, &job);
    assert_eq!(report.rows.len(), 2, "stopped at the failure");
    assert!(report.stopped.is_some());
    assert_eq!(report.ended_early(), None, "it did what was asked");
    let xml = report.to_junit();
    assert!(
        xml.contains("<skipped message=\"stopped at the first failure\"/>"),
        "{xml}"
    );
    assert_eq!(seen.lock().unwrap().len(), 2);
}

#[test]
fn what_a_script_sets_reaches_the_next_request() {
    let (origin, seen) = serve(|r| {
        if r.starts_with("GET /login") {
            ("200 OK", r#"{"token":"fixture-token"}"#.into())
        } else {
            ("200 OK", "{}".into())
        }
    });
    let mut c = collection(vec![
        item(
            "login",
            "GET",
            &format!("{origin}/login"),
            &[r#"pm.environment.set("token", pm.response.json().token);"#],
        ),
        item("me", "GET", &format!("{origin}/me"), &[]),
    ]);
    c.auth = Auth::Bearer {
        token: "{{token}}".into(),
    };
    let shared = Shared::in_memory();
    run(
        &shared,
        &Job {
            collection: c,
            ..Job::default()
        },
    );
    let me = seen.lock().unwrap()[1].clone();
    assert!(
        me.contains("Authorization: Bearer fixture-token\r\n"),
        "{me}"
    );
}

/// No report of `report` may show one of `secrets`.
fn assert_hidden(report: &RunReport, secrets: &[&str]) {
    let rows: Vec<String> = report
        .rows
        .iter()
        .map(|r| report.masked(&format!("{} {:?}", r.url, r.console)))
        .collect();
    for text in [
        report.to_junit(),
        report.to_json().to_string(),
        rows.join("\n"),
    ] {
        for secret in secrets {
            assert!(!text.contains(secret), "{secret} in {text}");
        }
        assert!(text.contains("********"), "{text}");
    }
}

#[test]
fn a_secret_that_a_script_renews_is_hidden_in_every_report() {
    const OLD: &str = "fixture-value-old";
    const NEW: &str = "fixture-value-new";
    const LAST: &str = "fixture-value-new-and-longer";
    let (origin, seen) = serve(|_| ("200 OK", "{}".into()));
    let set = |value: &str| format!("pm.environment.set('grant', '{value}');");
    let mut c = collection(vec![
        item("before", "GET", &format!("{origin}/a?g={{{{grant}}}}"), &[]),
        item(
            "renews",
            "GET",
            &format!("{origin}/b?g={{{{grant}}}}"),
            &[&set(LAST), "console.log(pm.environment.get('grant'));"],
        ),
        item("after", "GET", &format!("{origin}/c?g={{{{grant}}}}"), &[]),
    ]);
    // Used by one request only, and gone when the run ends.
    if let Item::Request(r) = &mut c.items[1] {
        r.pre_request_script = set(NEW);
    }
    let mut environment = env(&[("grant", OLD)]);
    environment.variables[0].secret = true;
    let report = run(
        &Shared::in_memory(),
        &Job {
            collection: c,
            environment: Some(environment),
            ..Job::default()
        },
    );
    assert_eq!(
        lines(&seen),
        [OLD, NEW, LAST]
            .iter()
            .zip(["a", "b", "c"])
            .map(|(value, path)| format!("GET /{path}?g={value} HTTP/1.1"))
            .collect::<Vec<_>>()
    );
    assert_hidden(&report, &[OLD, NEW, "-and-longer"]);
}

#[test]
fn a_token_a_script_takes_from_a_response_is_hidden_without_being_marked() {
    const GIVEN: &str = "fixture-value-given";
    let (origin, _) = serve(|_| ("200 OK", format!(r#"{{"access_token":"{GIVEN}"}}"#)));
    let c = collection(vec![
        item(
            "login",
            "GET",
            &format!("{origin}/login"),
            &["pm.variables.set('t', pm.response.json().access_token);"],
        ),
        item("me", "GET", &format!("{origin}/me?t={{{{t}}}}"), &[]),
    ]);
    let report = run(
        &Shared::in_memory(),
        &Job {
            collection: c,
            ..Job::default()
        },
    );
    assert!(report.rows[1].url.ends_with(GIVEN), "the script set it");
    assert_hidden(&report, &[GIVEN]);
}

#[test]
fn a_request_outside_the_project_scope_is_not_sent() {
    let (origin, seen) = serve(|_| ("200 OK", "{}".into()));
    let shared = Shared::in_memory();
    assert!(shared.scope.lock().add_url("https://api.test/", true));
    let report = run(
        &shared,
        &Job {
            collection: collection(vec![item("a", "GET", &format!("{origin}/a"), &[])]),
            ..Job::default()
        },
    );
    assert_eq!(report.rows[0].skipped.as_deref(), Some("out of scope"));
    assert!(report.nothing_sent());
    assert!(seen.lock().unwrap().is_empty());
}

#[test]
fn a_data_file_is_csv_or_a_json_array() {
    let csv = parse_data("\u{feff}name,note\r\n\"a, b\",\"say \"\"hi\"\"\"\r\n\r\nc,\n").unwrap();
    let pair = |a: &str, b: &str| {
        vec![
            ("name".to_string(), a.to_string()),
            ("note".to_string(), b.to_string()),
        ]
    };
    assert_eq!(csv, [pair("a, b", "say \"hi\""), pair("c", "")]);
    let json = parse_data(r#"[{"id": 7, "name": "x"}]"#).unwrap();
    assert!(json[0].contains(&("id".to_string(), "7".to_string())));
    for bad in ["", "name\n", "[1]", "[]"] {
        assert!(parse_data(bad).is_err(), "{bad:?}");
    }
}

/// A run whose requests are all held back, so that a long one is quick.
fn run_unsent(job: &Job) -> Result<Arc<RunReport>, RunError> {
    let held = |_: &Prepared| Some("held back".to_string());
    run_collection(&Shared::in_memory(), job, &held, &|| false)
}

#[test]
fn every_data_row_is_run_and_too_many_iterations_are_refused() {
    let mut csv = String::from("user\n");
    for n in 1..=1500 {
        csv.push_str(&format!("u{n}\n"));
    }
    let mut job = Job {
        collection: collection(vec![item("a", "GET", "http://127.0.0.1/a?u={{user}}", &[])]),
        options: RunOptions {
            data: parse_data(&csv).unwrap(),
            ..RunOptions::default()
        },
        ..Job::default()
    };
    let report = run_unsent(&job).unwrap();
    assert_eq!(report.rows.len(), 1500);
    let last = &report.rows[1499].url;
    assert!(last.ends_with("/a?u=u1500"), "{last}");
    assert_eq!(report.stopped, None);

    job.options.iterations = 10_001;
    let why = run_unsent(&job).unwrap_err().to_string();
    assert!(why.contains("10000") && why.contains("10001"), "{why}");

    let too_long = format!("user\n{}", "u\n".repeat(10_001));
    let why = parse_data(&too_long).unwrap_err().to_string();
    assert!(why.contains("10000") && why.contains("10001"), "{why}");
}

#[test]
fn a_run_that_reaches_its_limit_says_so_in_junit() {
    let job = Job {
        collection: collection(vec![
            item("a", "GET", "http://127.0.0.1/a", &[]),
            item("b", "GET", "http://127.0.0.1/b", &[]),
        ]),
        options: RunOptions {
            iterations: 5_001,
            ..RunOptions::default()
        },
        ..Job::default()
    };
    let report = run_unsent(&job).unwrap();
    assert_eq!(report.rows.len(), 10_000);
    let why = report.ended_early().unwrap();
    assert!(why.contains("10000 requests"), "{why}");
    let xml = report.to_junit();
    assert!(
        xml.contains("tests=\"10001\" failures=\"0\" errors=\"1\" skipped=\"10000\""),
        "{}",
        &xml[..200]
    );
    assert!(xml.contains(&format!("<error message=\"{why}\"/>")));
}

#[test]
fn a_folder_is_chosen_by_path_or_name() {
    let c = collection(vec![json!({"name": "users", "item": [
        {"name": "admin", "item": [item("x", "GET", "https://api.test/x", &[])]},
        item("y", "GET", "https://api.test/y", &[]),
    ]})]);
    let names = |folder: &str| -> Vec<String> {
        select(&c, Some(folder))
            .unwrap()
            .iter()
            .map(|s| s.request.name.clone())
            .collect()
    };
    assert_eq!(names("users"), ["x", "y"]);
    assert_eq!(names("users/admin"), ["x"]);
    assert_eq!(names("admin"), ["x"]);
    assert!(select(&c, Some("none")).is_err());
}

/// One bad script must not cost the rest of the run.
#[test]
fn an_endless_script_fails_its_request_and_the_run_goes_on() {
    let (origin, seen) = serve(|_| ("200 OK", "{}".into()));
    let c = collection(vec![
        item(
            "loops",
            "GET",
            &format!("{origin}/loops"),
            &["console.log('before');", "for (;;) {}"],
        ),
        item("after", "GET", &format!("{origin}/after"), &[IS_OK]),
    ]);
    let shared = Shared::in_memory();
    let report = run(
        &shared,
        &Job {
            collection: c,
            options: RunOptions {
                script_time: Some(std::time::Duration::from_millis(200)),
                ..RunOptions::default()
            },
            ..Job::default()
        },
    );
    assert_eq!(lines(&seen), ["GET /loops HTTP/1.1", "GET /after HTTP/1.1"]);
    let looped = &report.rows[0];
    assert_eq!(looped.console, ["before"]);
    assert_eq!(looped.tests.len(), 1);
    assert_eq!(looped.tests[0].name, "post-response script");
    assert!(
        matches!(&looped.tests[0].outcome, crate::api_workbench::TestOutcome::Failed(why) if why.starts_with("stopped")),
        "{:?}",
        looped.tests
    );
    assert_eq!(report.rows[1].passed(), 1);
    assert_eq!(report.to_json()["results"][0]["console"][0], "before");
}

/// A signing script that throws sends an unsigned request, as in Postman.
#[test]
fn a_pre_request_script_that_fails_fails_the_run() {
    let (origin, seen) = serve(|_| ("200 OK", "{}".into()));
    let mut c = collection(vec![item("a", "GET", &format!("{origin}/a"), &[IS_OK])]);
    c.pre_request_script = "missing.sign();".into();
    let report = run(
        &Shared::in_memory(),
        &Job {
            collection: c,
            ..Job::default()
        },
    );
    assert_eq!(seen.lock().unwrap().len(), 1, "it is still sent");
    assert!(report.failed());
    let t = report.totals();
    assert_eq!((t.passed, t.failed), (1, 1));
    let row = &report.rows[0];
    assert_eq!(row.tests[0].name, "pre-request script");
    assert!(row.notes.is_empty(), "said once: {:?}", row.notes);
    let xml = report.to_junit();
    assert!(
        xml.contains("name=\"pre-request script\"") && xml.contains("<failure message="),
        "{xml}"
    );
}

/// A collection can come from anyone, and its scripts can read the tokens.
#[test]
fn a_script_sends_to_the_collections_hosts_and_to_others_only_when_allowed() {
    let (origin, seen) = serve(|_| ("200 OK", r#"{"token":"fixture-token"}"#.into()));
    // The same address under another name.
    let elsewhere = origin.replace("127.0.0.1", "localhost");
    let script = |target: &str| {
        format!(
            "pm.sendRequest('{target}/token', (e, r) => pm.variables.set('t', e ? 'none' : r.json().token));"
        )
    };
    let run_with = |target: &str, script_hosts: Vec<String>, scope: Option<&str>| {
        seen.lock().unwrap().clear();
        let mut c = collection(vec![item(
            "a",
            "GET",
            &format!("{origin}/a?t={{{{t}}}}"),
            &[],
        )]);
        c.pre_request_script = script(target);
        let shared = Shared::in_memory();
        if let Some(url) = scope {
            assert!(shared.scope.lock().add_url(url, true));
        }
        let options = RunOptions {
            script_hosts,
            ..RunOptions::default()
        };
        let report = run(
            &shared,
            &Job {
                collection: c,
                options,
                ..Job::default()
            },
        );
        (lines(&seen), report.rows[0].notes.clone())
    };

    let (sent, notes) = run_with(&origin, vec![], None);
    assert_eq!(
        sent,
        ["GET /token HTTP/1.1", "GET /a?t=fixture-token HTTP/1.1"]
    );
    assert!(notes.is_empty(), "{notes:?}");

    let (sent, notes) = run_with(&elsewhere, vec![], None);
    assert_eq!(sent, ["GET /a?t=none HTTP/1.1"]);
    assert!(notes[0].contains("localhost is not a host"), "{notes:?}");

    let (sent, _) = run_with(&elsewhere, vec!["localhost".into()], None);
    assert_eq!(sent.len(), 2, "{sent:?}");

    // With a scope, the scope decides, whatever the run allows.
    let scope = format!("{origin}/");
    let (sent, notes) = run_with(&elsewhere, vec!["localhost".into()], Some(&scope));
    assert_eq!(sent, ["GET /a?t=none HTTP/1.1"]);
    assert!(notes[0].ends_with("out of scope"), "{notes:?}");
}

#[test]
fn a_script_can_choose_the_next_request_or_skip_its_own() {
    let (origin, seen) = serve(|_| ("200 OK", "{}".into()));
    let url = |path: &str| format!("{origin}/{path}?n={{{{n}}}}");
    let mut c = collection(vec![
        item(
            "first",
            "GET",
            &url("first"),
            &[
                "const n = Number(pm.variables.get('n') || 0) + 1;",
                "pm.variables.set('n', n);",
                "pm.test(pm.info.requestName + ' ' + pm.info.eventName, () => {});",
                "pm.execution.setNextRequest(n < 3 ? 'first' : 'third');",
            ],
        ),
        item("second", "GET", &url("second"), &[]),
        item("third", "GET", &url("third"), &[]),
        item(
            "fourth",
            "GET",
            &url("fourth"),
            &["postman.setNextRequest(null);"],
        ),
        item("fifth", "GET", &url("fifth"), &[]),
    ]);
    if let Item::Request(third) = &mut c.items[2] {
        third.pre_request_script =
            "pm.execution.skipRequest();\npm.variables.set('n', 'not reached');".into();
    }
    let shared = Shared::in_memory();
    let report = run(
        &shared,
        &Job {
            collection: c,
            ..Job::default()
        },
    );
    assert_eq!(
        lines(&seen)[1..],
        [
            "GET /first?n=1 HTTP/1.1",
            "GET /first?n=2 HTTP/1.1",
            "GET /fourth?n=3 HTTP/1.1"
        ]
    );
    let names: Vec<&str> = report.rows.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(names, ["first", "first", "first", "third", "fourth"]);
    assert_eq!(report.rows[0].tests[0].name, "first test");
    assert_eq!(
        report.rows[3].skipped.as_deref(),
        Some("skipped by its script")
    );
    assert!(report.rows.iter().all(|r| r.notes.len() <= 1), "{names:?}");
}

#[test]
fn an_unknown_next_request_is_noted_and_the_run_goes_on_in_order() {
    let (origin, seen) = serve(|_| ("200 OK", "{}".into()));
    let c = collection(vec![
        item(
            "a",
            "GET",
            &format!("{origin}/a"),
            &["pm.execution.setNextRequest('nowhere');"],
        ),
        item("b", "GET", &format!("{origin}/b"), &[]),
    ]);
    let report = run(
        &Shared::in_memory(),
        &Job {
            collection: c,
            ..Job::default()
        },
    );
    assert_eq!(seen.lock().unwrap().len(), 2);
    assert_eq!(
        report.rows[0].notes,
        ["setNextRequest: the run has no request nowhere"]
    );
}
