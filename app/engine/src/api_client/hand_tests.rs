use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use webprobe_support::cancel::CancelToken;

use super::runner_tests::serve;
use super::*;
use crate::api_workbench::TestOutcome;
use crate::net::Shared;

fn request(id: &str, url: &str, pre: &str, post: &str) -> SavedRequest {
    SavedRequest {
        id: id.into(),
        name: id.into(),
        method: "GET".into(),
        url: url.into(),
        pre_request_script: pre.into(),
        post_response_script: post.into(),
        ..SavedRequest::default()
    }
}

fn variable(name: &str, value: &str) -> Param {
    Param {
        name: name.into(),
        value: value.into(),
        enabled: true,
        description: String::new(),
        no_value: false,
    }
}

/// A project whose one collection, "c", holds `requests`.
fn project(requests: &[&SavedRequest], variables: Vec<Param>) -> std::sync::Arc<Shared> {
    let shared = Shared::in_memory();
    let collection = Collection {
        id: "c".into(),
        name: "Shop".into(),
        variables,
        items: requests
            .iter()
            .map(|r| Item::Request(Box::new((*r).clone())))
            .collect(),
        ..Collection::default()
    };
    let _ = update(&shared, |section| {
        section.collections.push(collection);
        Ok::<_, ()>(())
    });
    shared
}

fn job(request: &SavedRequest) -> HandSend {
    HandSend {
        collection: "c".into(),
        request: request.clone(),
        allowed_files: BTreeSet::new(),
        script_hosts: Vec::new(),
        script_time: None,
        stop: Arc::new(CancelToken::new()),
    }
}

fn send(shared: &Shared, request: &SavedRequest) -> HandReport {
    send_by_hand(shared, &job(request), &mut |_, _| {})
}

fn environment(shared: &Shared) {
    let _ = update(shared, |section| {
        section.environments.push(Environment {
            id: "e".into(),
            name: "Lab".into(),
            ..Environment::default()
        });
        section.active_environment_id = Some("e".into());
        Ok::<_, ()>(())
    });
}

#[test]
fn a_token_set_without_an_environment_reaches_the_next_send() {
    let (origin, seen) = serve(|_| ("200 OK", r#"{"access_token":"fixture-value-1"}"#.into()));
    let login = request(
        "login",
        &format!("{origin}/login"),
        "",
        "pm.environment.set('grant', pm.response.json().access_token); console.log(pm.response.json().access_token);",
    );
    let mut me = request("me", &format!("{origin}/me"), "", "");
    me.headers = vec![variable("X-Grant", "{{grant}}")];
    me.pre_request_script = "pm.variables.set('seen', '1')".into();
    let shared = project(&[&login, &me], Vec::new());

    let report = send(&shared, &login);
    assert_eq!(report.kept, Kept::Session);
    assert!(report.variables[0].secret, "the response named it a token");
    assert_eq!(report.variables[0].value.as_deref(), Some("********"));
    assert_eq!(report.console, ["********"]);

    send(&shared, &me);
    let got = seen.lock().unwrap().last().cloned().unwrap();
    assert!(got.contains("X-Grant: fixture-value-1\r\n"), "{got}");
    let section = current(&shared);
    assert!(section.environments.is_empty());
    assert!(section.collections[0].variables.is_empty());
}

#[test]
fn what_a_script_sets_is_written_to_the_active_environment() {
    let (origin, _) = serve(|_| ("200 OK", "{}".into()));
    let r = request(
        "a",
        &format!("{origin}/a"),
        "pm.environment.set('api_key', 'fixture-value-2'); pm.environment.set('page', '3')",
        "pm.test('ok', () => pm.response.to.have.status(200));
         pm.test('gone', () => pm.response.to.have.status(410));",
    );
    let shared = project(&[&r], Vec::new());
    environment(&shared);

    let report = send(&shared, &r);
    assert_eq!(report.kept, Kept::Environment("Lab".into()));
    assert_eq!(report.tests[0].outcome, TestOutcome::Passed);
    assert!(matches!(report.tests[1].outcome, TestOutcome::Failed(_)));
    let section = current(&shared);
    let kept: Vec<(&str, &str, bool)> = section.environments[0]
        .variables
        .iter()
        .map(|v| (v.name.as_str(), v.value.as_str(), v.secret))
        .collect();
    assert_eq!(
        kept,
        [("api_key", "fixture-value-2", true), ("page", "3", false)]
    );
}

#[test]
fn a_script_cannot_point_the_request_at_another_port() {
    let (origin, seen) = serve(|_| ("200 OK", "{}".into()));
    let (other, others) = serve(|_| ("200 OK", "{}".into()));
    let pre = format!("pm.environment.set('base', '{other}')");
    let r = request("a", "{{base}}/a", &pre, "");
    let shared = project(&[&r], vec![variable("base", &origin)]);
    environment(&shared);

    // Twice: a refused send must not leave the variable for the next.
    for _ in 0..2 {
        let report = send(&shared, &r);
        let why = report.not_sent.unwrap();
        assert!(
            why.contains(&other) && why.contains("Script hosts"),
            "{why}"
        );
        assert!(report.variables.is_empty());
    }
    assert!(others.lock().unwrap().is_empty());
    assert!(seen.lock().unwrap().is_empty());

    let mut allowed = job(&r);
    allowed.script_hosts = vec!["127.0.0.1".into()];
    let report = send_by_hand(&shared, &allowed, &mut |_, _| {});
    assert_eq!(report.not_sent, None);
    assert_eq!(others.lock().unwrap().len(), 1);
}

#[test]
fn a_looping_script_is_stopped_and_the_request_is_still_sent() {
    let (origin, seen) = serve(|_| ("200 OK", "{}".into()));
    let r = request("a", &format!("{origin}/a"), "for (;;) {}", "");
    let shared = project(&[&r], Vec::new());
    let mut looping = job(&r);
    looping.script_time = Some(Duration::from_millis(200));
    let report = send_by_hand(&shared, &looping, &mut |_, _| {});
    assert!(
        report.stopped[0].starts_with("pre-request script: stopped"),
        "{:?}",
        report.stopped
    );
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[test]
fn a_stopped_send_does_not_go_out() {
    let (origin, seen) = serve(|_| ("200 OK", "{}".into()));
    let r = request(
        "a",
        &format!("{origin}/a"),
        "pm.environment.set('a', '1')",
        "",
    );
    let shared = project(&[&r], Vec::new());
    let stopped = job(&r);
    stopped.stop.cancel();
    let report = send_by_hand(&shared, &stopped, &mut |_, _| {});
    assert_eq!(
        report.not_sent.as_deref(),
        Some("stopped before it was sent")
    );
    assert_eq!(report.kept, Kept::NotApplied);
    assert!(seen.lock().unwrap().is_empty());
}
