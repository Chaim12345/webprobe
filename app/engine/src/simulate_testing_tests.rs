use super::*;
use webprobe_support::sync::Mutex;

fn get(host: &str, path: &str) -> Recorded {
    Recorded {
        https: true,
        host: host.into(),
        port: 443,
        request: format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nCookie: sid=1\r\n\r\n")
            .into_bytes(),
    }
}

fn form(host: &str, method: &str, path: &str, body: &str) -> Recorded {
    Recorded {
        https: true,
        host: host.into(),
        port: 443,
        request: format!(
            "{method} {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes(),
    }
}

/// A run without waits, picking the same each time. What was sent comes
/// back, with the outcome.
fn run_now(
    plan: &Plan,
    cfg: &Config,
    in_scope: &dyn Fn(&Recorded) -> bool,
    control: &Control,
) -> (Vec<(Recorded, Vec<u8>)>, Outcome) {
    let sent = Mutex::new(Vec::new());
    let send = |item: &Recorded, request: &[u8]| {
        sent.lock().push((item.clone(), request.to_vec()));
        Ok(b"HTTP/1.1 200 OK\r\n\r\n".to_vec())
    };
    let outcome = run_with_floor(plan, cfg, &send, in_scope, control, Duration::ZERO);
    (sent.into_inner(), outcome)
}

fn quick(max_requests: usize) -> Config {
    Config {
        max_requests,
        min_gap: Duration::ZERO,
        max_gap: Duration::ZERO,
        seed: Some(7),
        ..Config::default()
    }
}

fn everything(_: &Recorded) -> bool {
    true
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

// ---- Limit 1: scope ------------------------------------------------------

#[test]
fn only_items_in_scope_are_planned_and_sent() {
    let items = [get("in.test", "/a?x=1"), get("out.test", "/b?y=2")];
    let in_scope = |item: &Recorded| item.host == "in.test";
    let plan = plan(&items, &quick(40), &in_scope);
    assert_eq!(plan.left_out.out_of_scope, 1);
    assert_eq!(
        plan.hosts().into_iter().collect::<Vec<_>>(),
        vec![("https://in.test".to_string(), 1)]
    );
    let (sent, outcome) = run_now(&plan, &quick(40), &in_scope, &Control::new());
    assert_eq!(outcome.sent, 40);
    assert!(sent.iter().all(|(item, _)| item.host == "in.test"));
}

#[test]
fn nothing_is_planned_while_the_scope_is_empty() {
    // The Target scope itself: no rule, so no item is in it.
    let shared = crate::net::Shared::in_memory();
    let in_scope = target_scope(shared.clone());
    let items = [get("a.test", "/a?x=1")];
    let nothing = plan(&items, &quick(5), &in_scope);
    assert!(nothing.candidates.is_empty());
    assert_eq!(nothing.left_out.out_of_scope, 1);
    let (sent, outcome) = run_now(&nothing, &quick(5), &in_scope, &Control::new());
    assert!(sent.is_empty());
    assert_eq!(outcome.ended, Ended::NothingToSend);

    shared.scope.lock().add_origin(true, "a.test", 443);
    assert_eq!(plan(&items, &quick(5), &in_scope).candidates.len(), 1);
    // Another port of the same host is another matter.
    let mut other_port = get("a.test", "/a?x=1");
    other_port.port = 8443;
    assert!(
        plan(&[other_port], &quick(5), &in_scope)
            .candidates
            .is_empty()
    );
}

#[test]
fn the_scope_is_asked_again_before_each_request() {
    let items = [get("a.test", "/a?x=1")];
    let planned = plan(&items, &quick(10), &everything);
    assert_eq!(planned.candidates.len(), 1);
    // The user takes the host out of the scope after three requests.
    let asked = AtomicUsize::new(0);
    let in_scope = |_: &Recorded| asked.fetch_add(1, Ordering::SeqCst) < 3;
    let (sent, outcome) = run_now(&planned, &quick(10), &in_scope, &Control::new());
    assert_eq!(sent.len(), 3);
    assert_eq!((outcome.sent, outcome.skipped), (3, 7));
    assert!(summary(&outcome).contains("7 not sent because the scope"));
}

// ---- Limit 2: recorded requests only -------------------------------------

#[test]
fn a_sent_request_is_a_recorded_one_with_one_value_replaced() {
    let items = [
        get("a.test", "/search?q=shoes&page=2"),
        get("a.test", "/item?id=17"),
        form(
            "a.test",
            "POST",
            "/login?next=/home",
            "user=bob&pass=secret",
        ),
    ];
    let cfg = Config {
        other_methods: true,
        ..quick(200)
    };
    let planned = plan(&items, &cfg, &everything);
    let (sent, _) = run_now(&planned, &cfg, &everything, &Control::new());
    assert_eq!(sent.len(), 200);
    let mut params_used = HashSet::new();
    for (item, request) in &sent {
        // It goes where the recorded one went.
        let candidate = (planned.candidates.iter())
            .find(|c| &c.item == item)
            .expect("the request is one of the plan");
        // Exactly one parameter has another value: putting the recorded
        // value back gives the recorded request, byte for byte.
        let restored: Vec<&Param> = (candidate.params.iter())
            .filter(|param| {
                let start = param.value.start;
                PAYLOADS.iter().any(|payload| {
                    let put = encoded(payload);
                    request[start..].starts_with(&put) && {
                        let mut back = request[..start].to_vec();
                        back.extend_from_slice(&item.request[param.value.clone()]);
                        back.extend_from_slice(&request[start + put.len()..]);
                        if param.in_body {
                            back = webprobe_support::util::update_content_length(&back);
                        }
                        back == item.request
                    }
                })
            })
            .collect();
        assert!(!restored.is_empty(), "{}", text(request));
        params_used.insert(restored[0].name.clone());
        // The request line keeps its method and its path.
        let line = text(request);
        let line = line.lines().next().unwrap();
        assert!(line.starts_with(&format!("{} ", item.method())), "{line}");
        let path = item.path().split('?').next().unwrap();
        assert!(line.contains(&format!(" {path}?")), "{line}");
        assert!(text(request).contains("\r\nHost: a.test\r\n"));
    }
    // Every parameter gets its turn, those of the body too.
    for name in ["q", "page", "id", "next", "user", "pass"] {
        assert!(params_used.contains(name), "{name}");
    }
}

#[test]
fn a_changed_body_keeps_its_form_and_gets_its_length() {
    let item = form("a.test", "POST", "/login", "user=bob&pass=secret");
    let cfg = Config {
        other_methods: true,
        ..quick(1)
    };
    let planned = plan(&[item], &cfg, &everything);
    let candidate = &planned.candidates[0];
    let user = &candidate.params[0];
    assert_eq!((user.name.as_str(), user.in_body), ("user", true));
    let request = text(&request_with(candidate, user, "<i>wptest</i>"));
    let body = "user=%3Ci%3Ewptest%3C%2Fi%3E&pass=secret";
    assert!(request.ends_with(&format!("\r\n\r\n{body}")), "{request}");
    assert!(request.contains(&format!("Content-Length: {}\r\n", body.len())));
}

#[test]
fn a_payload_cannot_break_out_of_its_parameter() {
    for payload in PAYLOADS {
        let put = text(&encoded(payload));
        assert!(
            put.chars()
                .all(|c| c.is_ascii_alphanumeric() || "-._~%".contains(c)),
            "{put}"
        );
    }
    let item = get("a.test", "/a?x=1&y=2");
    let planned = plan(&[item], &quick(1), &everything);
    let candidate = &planned.candidates[0];
    let request = text(&request_with(candidate, &candidate.params[0], "<%= 7*7 %>"));
    assert!(request.starts_with("GET /a?x=%3C%25%3D%207%2A7%20%25%3E&y=2 HTTP/1.1\r\n"));
}

#[test]
fn an_item_without_a_parameter_is_left_out() {
    let items = [
        get("a.test", "/"),
        get("a.test", "/page"),
        get("a.test", "/flag?debug"),
        // A JSON body is not written into.
        Recorded {
            request: b"POST /api HTTP/1.1\r\nHost: a.test\r\nContent-Type: application/json\r\n\r\n{\"a\":1}".to_vec(),
            ..get("a.test", "/")
        },
        // Nor a packed form body.
        Recorded {
            request: b"POST /z HTTP/1.1\r\nHost: a.test\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Encoding: gzip\r\n\r\na=1".to_vec(),
            ..get("a.test", "/")
        },
    ];
    let cfg = Config {
        other_methods: true,
        ..quick(5)
    };
    let planned = plan(&items, &cfg, &everything);
    assert!(planned.candidates.is_empty());
    assert_eq!(planned.left_out.no_parameter, 5);
    let (sent, outcome) = run_now(&planned, &cfg, &everything, &Control::new());
    assert!(sent.is_empty());
    assert_eq!(outcome.ended, Ended::NothingToSend);
    assert!(summary(&outcome).starts_with("Nothing was sent"));
}

#[test]
fn what_cannot_be_replayed_as_recorded_is_left_out() {
    let odd = |request: &str| Recorded {
        request: request.as_bytes().to_vec(),
        ..get("a.test", "/")
    };
    let items = [
        odd("CONNECT a.test:443 HTTP/1.1\r\n\r\n"),
        odd("GET http://a.test/a?x=1 HTTP/1.1\r\n\r\n"),
        odd("not a request"),
        odd("GET /a?x=1\r\n\r\n"),
        get("a.test", "/a?x=1"),
        // The same request twice is one request to pick.
        get("a.test", "/a?x=1"),
    ];
    let cfg = Config {
        other_methods: true,
        ..quick(5)
    };
    let planned = plan(&items, &cfg, &everything);
    assert_eq!(planned.candidates.len(), 1);
    assert_eq!(planned.left_out.unreadable, 4);
    assert_eq!(planned.left_out.repeated, 1);
}

// ---- Limit 3: safe methods ------------------------------------------------

#[test]
fn other_methods_are_left_out_unless_ticked() {
    let items = [
        get("a.test", "/a?x=1"),
        Recorded {
            request: b"HEAD /h?x=1 HTTP/1.1\r\nHost: a.test\r\n\r\n".to_vec(),
            ..get("a.test", "/")
        },
        Recorded {
            request: b"OPTIONS /o?x=1 HTTP/1.1\r\nHost: a.test\r\n\r\n".to_vec(),
            ..get("a.test", "/")
        },
        form("a.test", "POST", "/buy?item=3", "count=1"),
        form("a.test", "DELETE", "/item?id=3", "sure=1"),
        form("a.test", "PUT", "/item?id=3", "name=x"),
        form("a.test", "PATCH", "/item?id=3", "name=x"),
        // A method's name in another case is another method.
        form("a.test", "get", "/item?id=3", "name=x"),
    ];
    assert!(!Config::default().other_methods, "off unless chosen");
    let planned = plan(&items, &quick(100), &everything);
    assert_eq!(planned.left_out.other_method, 5);
    assert_eq!(
        planned.methods().into_keys().collect::<Vec<_>>(),
        ["GET", "HEAD", "OPTIONS"]
    );
    let (sent, _) = run_now(&planned, &quick(100), &everything, &Control::new());
    assert_eq!(sent.len(), 100);
    for (item, request) in &sent {
        assert!(SAFE_METHODS.contains(&item.method()));
        let line = text(request);
        let method = line.split(' ').next().unwrap();
        assert!(SAFE_METHODS.contains(&method), "{line}");
    }

    let ticked = Config {
        other_methods: true,
        ..quick(100)
    };
    let planned = plan(&items, &ticked, &everything);
    assert_eq!(planned.left_out.other_method, 0);
    assert!(planned.methods().contains_key("POST"));
}

#[test]
fn the_method_is_checked_again_when_the_request_goes() {
    // A plan made with the tick is run without it: nothing but the safe
    // methods goes out.
    let items = [
        form("a.test", "POST", "/buy?item=3", "count=1"),
        form("a.test", "DELETE", "/item?id=3", "sure=1"),
    ];
    let ticked = Config {
        other_methods: true,
        ..quick(20)
    };
    let planned = plan(&items, &ticked, &everything);
    assert_eq!(planned.candidates.len(), 2);
    let (sent, outcome) = run_now(&planned, &quick(20), &everything, &Control::new());
    assert!(sent.is_empty());
    assert_eq!((outcome.sent, outcome.skipped), (0, 20));
    for never in ["CONNECT", ""] {
        assert!(!method_allowed(never, true), "{never}");
    }
}

// ---- Limit 4: harmless payloads --------------------------------------------

#[test]
fn no_payload_deletes_changes_or_slows_down_anything() {
    // Words and signs of payloads that run a command or a script, change
    // or read a database beyond a syntax error, wait, or call another
    // server.
    let never = [
        "sleep",
        "waitfor",
        "benchmark",
        "delay",
        "drop",
        "delete",
        "update",
        "insert",
        "alter",
        "truncate",
        "shutdown",
        "exec",
        "select",
        "union",
        " or ",
        " and ",
        "--",
        "#",
        "/*",
        "script",
        "onerror",
        "onload",
        "onclick",
        "javascript",
        "http",
        "//",
        "\\\\",
        ";",
        "|",
        "&",
        "`",
        "$(",
        "\n",
        "\r",
        "\0",
        "%00",
        "rm ",
        "etc/",
        "passwd",
        "win.ini",
        "xmlns",
        "<!",
        "<?",
    ];
    for payload in PAYLOADS {
        let low = payload.to_lowercase();
        for word in never {
            assert!(!low.contains(word), "{payload} has {word:?}");
        }
        assert!(payload.len() <= 16, "{payload} is long");
        assert!(payload.is_ascii());
    }
    // A tag that is opened is a tag without attributes.
    for payload in PAYLOADS
        .iter()
        .filter(|p| p.starts_with('<') && !p.starts_with("<%"))
    {
        assert!(
            !payload.contains(' ') && !payload.contains('='),
            "{payload}"
        );
    }
}

#[test]
fn only_the_listed_payloads_are_sent() {
    let items = [get("a.test", "/a?x=RECORDED")];
    let planned = plan(&items, &quick(300), &everything);
    let (sent, _) = run_now(&planned, &quick(300), &everything, &Control::new());
    let mut used = HashSet::new();
    for (_, request) in &sent {
        let line = text(request);
        let value = line
            .strip_prefix("GET /a?x=")
            .and_then(|rest| rest.split(' ').next())
            .unwrap()
            .to_string();
        let payload = (PAYLOADS.iter()).find(|p| text(&encoded(p)) == value);
        used.insert(*payload.unwrap_or_else(|| panic!("{value} is not a payload")));
    }
    assert_eq!(used.len(), PAYLOADS.len(), "each payload gets its turn");
}

// ---- Limit 5: stop -----------------------------------------------------------

#[test]
fn stop_ends_the_run_before_the_next_request() {
    let items = [get("a.test", "/a?x=1")];
    let planned = plan(&items, &quick(100), &everything);
    let control = Control::new();
    let sent = AtomicUsize::new(0);
    // Stop is pressed while the third request is on its way.
    let send = |_: &Recorded, _: &[u8]| {
        if sent.fetch_add(1, Ordering::SeqCst) == 2 {
            control.stop();
        }
        Ok(Vec::new())
    };
    let outcome = run_with_floor(
        &planned,
        &quick(100),
        &send,
        &everything,
        &control,
        Duration::ZERO,
    );
    assert_eq!(sent.load(Ordering::SeqCst), 3);
    assert_eq!(outcome.ended, Ended::Stopped);
    assert!(summary(&outcome).ends_with("Stopped."));

    // A run that is stopped before it starts sends nothing.
    let (sent, outcome) = run_now(&planned, &quick(100), &everything, &control);
    assert!(sent.is_empty());
    assert_eq!(outcome.ended, Ended::Stopped);
}

#[test]
fn stop_ends_a_wait_at_once() {
    let items = [get("a.test", "/a?x=1")];
    // An hour between two requests.
    let slow = Config {
        min_gap: Duration::from_secs(3600),
        max_gap: Duration::from_secs(3600),
        ..quick(10)
    };
    let planned = plan(&items, &slow, &everything);
    for outside in [false, true] {
        let flag = Arc::new(AtomicBool::new(false));
        let control = if outside {
            Control::with_stop(flag.clone())
        } else {
            Control::new()
        };
        let sent = AtomicUsize::new(0);
        let send = |_: &Recorded, _: &[u8]| {
            sent.fetch_add(1, Ordering::SeqCst);
            Ok(Vec::new())
        };
        let started = Instant::now();
        let outcome = std::thread::scope(|scope| {
            let run = scope.spawn(|| run(&planned, &slow, &send, &everything, &control));
            while sent.load(Ordering::SeqCst) == 0 {
                std::thread::sleep(Duration::from_millis(5));
            }
            std::thread::sleep(Duration::from_millis(50));
            if outside {
                flag.store(true, Ordering::SeqCst);
            } else {
                control.stop();
            }
            run.join().unwrap()
        });
        assert_eq!(outcome.ended, Ended::Stopped);
        assert_eq!(sent.load(Ordering::SeqCst), 1, "nothing after the stop");
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "the wait ended"
        );
    }
}

// ---- The cap and the pace ------------------------------------------------------

#[test]
fn a_run_sends_no_more_than_asked_and_never_more_than_the_cap() {
    let items = [get("a.test", "/a?x=1")];
    let planned = plan(&items, &quick(3), &everything);
    let (sent, outcome) = run_now(&planned, &quick(3), &everything, &Control::new());
    assert_eq!((sent.len(), outcome.ended), (3, Ended::Done));
    let greedy = quick(1_000_000);
    let (sent, _) = run_now(&planned, &greedy, &everything, &Control::new());
    assert_eq!(sent.len(), MAX_REQUESTS);
    let (sent, _) = run_now(&planned, &quick(0), &everything, &Control::new());
    assert!(sent.is_empty());
}

#[test]
fn requests_go_one_at_a_time_with_a_wait_between_two() {
    let items = [get("a.test", "/a?x=1")];
    let cfg = Config {
        min_gap: Duration::from_millis(30),
        max_gap: Duration::from_millis(60),
        ..quick(4)
    };
    let planned = plan(&items, &cfg, &everything);
    let times = Mutex::new(Vec::new());
    let busy = AtomicBool::new(false);
    let send = |_: &Recorded, _: &[u8]| {
        assert!(!busy.swap(true, Ordering::SeqCst), "one at a time");
        times.lock().push(Instant::now());
        busy.store(false, Ordering::SeqCst);
        Ok(Vec::new())
    };
    run_with_floor(
        &planned,
        &cfg,
        &send,
        &everything,
        &Control::new(),
        Duration::ZERO,
    );
    let times = times.into_inner();
    assert_eq!(times.len(), 4);
    for pair in times.windows(2) {
        assert!(pair[1] - pair[0] >= Duration::from_millis(30));
    }
    // The shortest wait holds whatever is asked for.
    let hasty = quick(2);
    let started = Instant::now();
    let sent = AtomicUsize::new(0);
    let count = |_: &Recorded, _: &[u8]| {
        sent.fetch_add(1, Ordering::SeqCst);
        Ok(Vec::new())
    };
    run(&planned, &hasty, &count, &everything, &Control::new());
    assert_eq!(sent.load(Ordering::SeqCst), 2);
    assert!(started.elapsed() >= SHORTEST_GAP);
}

#[test]
fn a_target_that_does_not_answer_ends_the_run() {
    let items = [get("a.test", "/a?x=1")];
    let planned = plan(&items, &quick(100), &everything);
    let sent = AtomicUsize::new(0);
    let send = |_: &Recorded, _: &[u8]| {
        sent.fetch_add(1, Ordering::SeqCst);
        Err(NoAnswer("connection refused".into()))
    };
    let outcome = run_with_floor(
        &planned,
        &quick(100),
        &send,
        &everything,
        &Control::new(),
        Duration::ZERO,
    );
    assert_eq!(sent.load(Ordering::SeqCst), UNANSWERED_IN_A_ROW);
    assert_eq!(
        outcome.ended,
        Ended::Unanswered("connection refused".into())
    );
    assert!(summary(&outcome).contains("connection refused"));
}

#[test]
fn the_plan_names_the_hosts_and_counts() {
    let mut plain = get("b.test", "/c?z=1");
    plain.https = false;
    plain.port = 8080;
    let items = [get("a.test", "/a?x=1"), get("a.test", "/b?y=1"), plain];
    let planned = plan(&items, &quick(1), &everything);
    assert_eq!(
        planned.hosts().into_iter().collect::<Vec<_>>(),
        vec![
            ("http://b.test:8080".to_string(), 1),
            ("https://a.test".to_string(), 2)
        ]
    );
    assert_eq!(planned.candidates[2].item.url(), "http://b.test:8080/c?z=1");
}

/// #2166's review: requests past the plan's size were counted as "the same
/// as another", which they are not.
#[test]
fn requests_beyond_the_plans_size_have_their_own_count() {
    let items: Vec<Recorded> = (0..MAX_CANDIDATES + 3)
        .map(|n| get("a.test", &format!("/p{n}?x=1")))
        .chain([get("a.test", "/p0?x=1")])
        .collect();
    let planned = plan(&items, &quick(1), &everything);
    assert_eq!(planned.candidates.len(), MAX_CANDIDATES);
    assert_eq!(planned.left_out.over_limit, 3);
    assert_eq!(
        planned.left_out.repeated, 1,
        "only the one that is a repeat"
    );
}
