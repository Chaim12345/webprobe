use std::io::Write as _;

use webprobe_support::hist::HistEntry;

use super::*;

const AWS: &str = "AKIAIOSFODNN7EXAMPL1";

fn compiled(rules: &[Rule]) -> Arc<Compiled> {
    Arc::new(Compiled::of(rules))
}

fn response(body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nX-Powered-By: PHP/8.1\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn entry(id: u64, host: &str, path: &str, req_body: &str, resp_body: &str) -> HistEntry {
    HistEntry {
        id,
        method: "POST".into(),
        host: host.into(),
        port: 443,
        https: true,
        path: path.into(),
        status: "200".into(),
        req_raw: format!(
            "POST {path} HTTP/1.1\r\nHost: {host}\r\nCookie: sid=abc\r\n\r\n{req_body}"
        )
        .into_bytes()
        .into(),
        resp_raw: Some(response(resp_body).into()),
        ..Default::default()
    }
}

#[test]
fn the_default_list_is_the_recon_s_patterns_and_all_of_it_compiles() {
    let rules = default_rules();
    assert!(rules.len() >= 20);
    assert_eq!(check(&rules), Ok(()));
    let all = Compiled::of(&rules);
    assert_eq!(all.len(), rules.len());
    assert!(all.problems.is_empty());
    assert!(
        rules
            .iter()
            .all(|r| r.enabled && r.mask_in_reports && r.severity == "info")
    );
    // A project that never edited the list has it; one that emptied it has none.
    let section = ProjectSensitive::default();
    assert!(section.is_empty());
    assert_eq!(section.rules().len(), rules.len());
    let emptied = ProjectSensitive {
        rules: Some(Vec::new()),
        ..Default::default()
    };
    assert!(!emptied.is_empty() && emptied.rules().is_empty());
    // An older project file has no section: it reads as the default.
    let old: ProjectSensitive = serde_json::from_str("{}").unwrap();
    assert_eq!(old, section);
    let kept: ProjectSensitive =
        serde_json::from_str(r#"{"rules":[{"name":"n","pattern":"x"}],"live":true}"#).unwrap();
    assert!(kept.live && kept.rules.unwrap()[0].sections == Sections::default());
}

#[test]
fn a_find_is_the_first_group_or_the_whole_match_and_knows_where_it_is() {
    let body = format!(
        "<script>var key = \"{AWS}\"; var again = \"{AWS}\";</script> card 4111-1111-1111-1111"
    );
    let resp = response(&body);
    let rules = [
        Rule::new("AWS key", r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"),
        Rule::new("Card", r"\b\d{4}-\d{4}-\d{4}-\d{4}\b"),
        Rule::new("Server software", r"(?i)x-powered-by: *(\S+)"),
        Rule::new("Nothing", r"Z*"),
    ];
    let mut scanner = Scanner::new(compiled(&rules));
    let hits = scanner.scan(b"GET / HTTP/1.1\r\nHost: h\r\n\r\n", Some(&resp));
    let found: Vec<(&str, &str, Part)> = hits
        .iter()
        .map(|h| (h.rule.as_str(), h.value.as_str(), h.part))
        .collect();
    assert_eq!(
        found,
        [
            ("AWS key", AWS, Part::ResponseBody),
            ("Card", "4111-1111-1111-1111", Part::ResponseBody),
            ("Server software", "PHP/8.1", Part::ResponseHeaders),
        ],
        "the same value twice is one find, and an empty match is none"
    );
    for hit in &hits {
        let (from, to) = hit.range.unwrap();
        assert_eq!(&resp[from..to], hit.value.as_bytes(), "{}", hit.rule);
    }
    assert!(scanner.left_out().is_empty());
}

#[test]
fn a_rule_reads_only_the_parts_it_names() {
    let request = b"POST /login?token=tok-in-url HTTP/1.1\r\nHost: h\r\nAuthorization: Bearer tok-in-header\r\n\r\nfield=tok-in-body";
    let resp = b"HTTP/1.1 200 OK\r\nSet-Cookie: s=tok-in-resp-header\r\n\r\nhello tok-in-resp-body"
        .to_vec();
    for (part, want) in [
        (Part::RequestLine, "tok-in-url"),
        (Part::RequestHeaders, "tok-in-header"),
        (Part::RequestBody, "tok-in-body"),
        (Part::ResponseHeaders, "tok-in-resp-header"),
        (Part::ResponseBody, "tok-in-resp-body"),
    ] {
        let mut rule = Rule::new("tok", r"tok-in-[a-z-]+");
        rule.sections = Sections {
            request_line: false,
            request_headers: false,
            request_body: false,
            response_headers: false,
            response_body: false,
        };
        *rule.sections.flag(part) = true;
        let mut scanner = Scanner::new(compiled(&[rule]));
        let hits = scanner.scan(request, Some(&resp));
        assert_eq!(hits.len(), 1, "{part:?}");
        assert_eq!((hits[0].value.as_str(), hits[0].part), (want, part));
        let (from, to) = hits[0].range.unwrap();
        let message: &[u8] = if matches!(part, Part::ResponseHeaders | Part::ResponseBody) {
            &resp
        } else {
            request
        };
        assert_eq!(&message[from..to], want.as_bytes());
    }
    let mut everywhere = Rule::new("tok", r"tok-in-[a-z-]+");
    everywhere.sections = Sections::EVERYTHING;
    let mut off = everywhere.clone();
    off.enabled = false;
    off.name = "off".into();
    let mut scanner = Scanner::new(compiled(&[everywhere, off]));
    assert_eq!(scanner.scan(request, Some(&resp)).len(), 5);
    assert_eq!(scanner.scan(request, None).len(), 3, "no response yet");
}

#[test]
fn a_compressed_body_is_read_decoded() {
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(format!("key: {AWS}").as_bytes()).unwrap();
    let packed = gz.finish().unwrap();
    let mut resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
        packed.len()
    )
    .into_bytes();
    resp.extend(packed);
    let rules = [Rule::new("AWS key", r"AKIA[0-9A-Z]{16}")];
    let mut scanner = Scanner::new(compiled(&rules));
    let hits = scanner.scan(b"GET / HTTP/1.1\r\n\r\n", Some(&resp));
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].value, AWS);
    assert_eq!(hits[0].range, None, "the place is in the decoded copy only");
    // A report gets the body decoded and the find hidden.
    let masker = Masker::of_rules(&rules).unwrap();
    let masked = String::from_utf8(masker.mask_message(&resp).unwrap()).unwrap();
    assert_eq!(
        masked,
        "HTTP/1.1 200 OK\r\nContent-Length: 25\r\n\r\nkey: ********************"
    );
}

#[test]
fn finds_in_one_message_and_their_length_are_capped() {
    let body: String = (0..100).map(|i| format!("id-{i:04} ")).collect();
    let long = "z".repeat(5_000);
    let resp = response(&format!("{body}{long}"));
    let rules = [Rule::new("ids", r"id-\d{4}"), Rule::new("long", r"z+")];
    let mut scanner = Scanner::new(compiled(&rules));
    let hits = scanner.scan(b"GET / HTTP/1.1\r\n\r\n", Some(&resp));
    assert_eq!(
        hits.iter().filter(|h| h.rule == "ids").count(),
        PER_MESSAGE_MAX
    );
    let long = hits.iter().find(|h| h.rule == "long").unwrap();
    assert_eq!(long.value.len(), VALUE_MAX);
    assert_eq!(long.range.map(|(a, b)| b - a), Some(5_000));
    // Only the first 2 MiB of a part are read.
    let mut big = vec![b'a'; SCAN_MAX_BYTES + 100];
    big.extend_from_slice(b" id-9999");
    let mut resp = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
    resp.extend(&big);
    assert!(
        scanner
            .scan(b"GET / HTTP/1.1\r\n\r\n", Some(&resp))
            .iter()
            .all(|h| h.value != "id-9999")
    );
}

#[test]
fn patterns_that_are_too_large_or_wrong_are_refused_with_a_reason() {
    for (pattern, want) in [
        ("", "the pattern is empty"),
        ("   ", "the pattern is empty"),
        ("(unclosed", "unclosed group"),
        (r"\p{NoSuchClass}", "Unicode property not found"),
        ("(?:a{1000}){1000}", "too large once compiled"),
        (r"(\w{50,500}){200}", "too large once compiled"),
    ] {
        let begun = Instant::now();
        let err = compile_pattern(pattern).unwrap_err().0;
        assert!(err.contains(want), "{pattern:?}: {err}");
        assert!(!err.contains('\n'), "one line: {err:?}");
        assert!(
            begun.elapsed() < Duration::from_secs(5),
            "{pattern:?} took {:?}",
            begun.elapsed()
        );
    }
    let long = "a".repeat(MAX_PATTERN_BYTES + 1);
    assert!(
        compile_pattern(&long)
            .unwrap_err()
            .0
            .contains("longer than 4096")
    );
    assert!(compile_pattern(&"a".repeat(MAX_PATTERN_BYTES)).is_ok());

    let named = |name: &str, pattern: &str| Rule::new(name, pattern);
    assert_eq!(check(&[named("", "x")]), Err(RuleError::NoName));
    assert_eq!(
        check(&[named("a", "x"), named("A ", "y")]),
        Err(RuleError::Duplicate("A".into()))
    );
    assert_eq!(
        check(&[named("a", "(")]).unwrap_err().to_string(),
        "rule \"a\": unclosed group"
    );
    let mut loud = named("a", "x");
    loud.severity = "critical".into();
    assert_eq!(check(&[loud]), Err(RuleError::Severity("critical".into())));
    let many: Vec<Rule> = (0..=MAX_RULES)
        .map(|i| named(&format!("r{i}"), "x"))
        .collect();
    assert_eq!(check(&many), Err(RuleError::TooMany));
    // A list with a bad rule still runs its good ones, and says which is bad.
    let mixed = Compiled::of(&[named("good", "x"), named("bad", "(")]);
    assert_eq!(mixed.len(), 1);
    assert_eq!(
        mixed.problems,
        [("bad".to_string(), "unclosed group".to_string())]
    );
}

#[test]
fn a_pattern_that_would_hang_a_backtracking_engine_ends_in_time() {
    // Nested repeats over text that almost matches: exponential where an
    // engine backtracks, linear here.
    let rules = [
        Rule::new("nested", r"(a+)+$"),
        Rule::new("nested stars", r"(a*)*b"),
        Rule::new("alternation", r"(a|aa)+c"),
    ];
    let all = compiled(&rules);
    assert_eq!(all.len(), 3);
    let mut resp = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
    resp.extend(vec![b'a'; 1 << 20]);
    resp.push(b'!');
    let mut scanner = Scanner::new(all);
    let begun = Instant::now();
    let hits = scanner.scan(b"GET / HTTP/1.1\r\n\r\n", Some(&resp));
    assert!(hits.is_empty());
    assert!(
        begun.elapsed() < Duration::from_secs(20),
        "{:?}",
        begun.elapsed()
    );
}

#[test]
fn a_rule_that_is_slow_on_one_message_is_left_out_of_the_rest() {
    let rules = [Rule::new("ids", r"id-\d{4}")];
    let mut scanner = Scanner::new(compiled(&rules));
    // Any search at all is "too slow" for this scanner.
    scanner.slow = Duration::ZERO;
    let resp = response("id-0001 id-0002");
    assert_eq!(
        scanner.scan(b"GET / HTTP/1.1\r\n\r\n", Some(&resp)).len(),
        2
    );
    let left_out = scanner.left_out();
    assert_eq!(left_out.len(), 1);
    assert_eq!(left_out[0].0, "ids");
    assert!(
        left_out[0].1.starts_with("left out: it took "),
        "{}",
        left_out[0].1
    );
    assert!(
        scanner
            .scan(b"GET / HTTP/1.1\r\n\r\n", Some(&resp))
            .is_empty()
    );
}

#[test]
fn finds_are_hidden_in_what_a_report_gets() {
    let mut keep = Rule::new("Server software", r"PHP/[\d.]+");
    keep.mask_in_reports = false;
    let rules = [
        Rule::new("AWS key", r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"),
        Rule::new("Password", r"password=([^&\s]+)"),
        keep,
    ];
    let shared = Shared::in_memory();
    // A project that never used the tool gets its reports as they were;
    // once it ran the rules, the built-in list hides what it finds.
    assert!(Masker::of(&shared).is_none());
    run_history(&shared, &RunControl::default());
    assert!(current(&shared).used && Masker::of(&shared).is_some());
    // A list where no rule asks for it hides nothing.
    set_rules(&shared, vec![rules[2].clone()]).unwrap();
    assert!(Masker::of(&shared).is_none());
    set_rules(&shared, rules.to_vec()).unwrap();
    let masker = Masker::of(&shared).unwrap();
    let message = format!(
        "POST /a?password=hunter22 HTTP/1.1\r\nX: PHP/8.1\r\n\r\nkey={AWS}&password=hunter22"
    );
    let masked = String::from_utf8(masker.mask_message(message.as_bytes()).unwrap()).unwrap();
    assert_eq!(
        masked,
        "POST /a?password=******** HTTP/1.1\r\nX: PHP/8.1\r\n\r\nkey=********************&password=********"
    );
    assert_eq!(masked.len(), message.len(), "lengths and offsets stay true");
    assert_eq!(masker.mask(b"nothing here"), None);
    assert_eq!(
        masker
            .mask_text(&format!("found {AWS} twice: {AWS}"))
            .unwrap(),
        "found ******************** twice: ********************"
    );
}

#[test]
fn a_run_over_the_history_lists_finds_once_and_records_issues() {
    let shared = Shared::in_memory();
    shared
        .history
        .push(entry(1, "a.test", "/one", "x=1", &format!("key {AWS}")));
    shared
        .history
        .push(entry(2, "a.test", "/two?q=1", "x=2", "nothing"));
    shared.history.push(entry(
        3,
        "b.test",
        "/three",
        "card=4111-1111-1111-1111",
        &format!("{AWS} and {AWS}"),
    ));
    let mut card = Rule::new("Card", r"\b\d{4}-\d{4}-\d{4}-\d{4}\b");
    card.sections = Sections::EVERYTHING;
    card.severity = "high".into();
    set_rules(
        &shared,
        vec![
            Rule::new("AWS key", r"AKIA[0-9A-Z]{16}"),
            card,
            Rule::new("bad", "x"),
        ],
    )
    .unwrap();
    // A rule that stops compiling (a project from a newer version) is told.
    store(&shared).update(|s| s.rules.as_mut().unwrap()[2].pattern = "(".into());
    let control = RunControl::default();
    let summary = run_history(&shared, &control);
    assert_eq!(
        (summary.exchanges, summary.new_matches, summary.rules),
        (3, 3, 2)
    );
    assert_eq!(
        summary.problems,
        [("bad".to_string(), "unclosed group".to_string())]
    );
    assert!(!summary.stopped);
    assert_eq!(
        summary.sentence(),
        "3 new finds in 3 exchanges with 2 rules. Rule \"bad\": unclosed group."
    );
    assert_eq!(control.done.load(Ordering::SeqCst), 3);
    assert_eq!(control.total.load(Ordering::SeqCst), 3);
    let (found, total) = matches(&shared);
    assert_eq!(total, 3);
    let rows: Vec<(u64, &str, &str, &str, Part)> = found
        .iter()
        .map(|m| {
            (
                m.id,
                m.rule.as_str(),
                m.url.as_str(),
                m.value.as_str(),
                m.part,
            )
        })
        .collect();
    assert_eq!(
        rows,
        [
            (1, "AWS key", "https://a.test/one", AWS, Part::ResponseBody),
            (
                3,
                "AWS key",
                "https://b.test/three",
                AWS,
                Part::ResponseBody
            ),
            (
                3,
                "Card",
                "https://b.test/three",
                "4111-1111-1111-1111",
                Part::RequestBody
            ),
        ]
    );
    // The issues: named after the rule, the find marked in the evidence and
    // not spelled out in the text.
    let issues = shared.issues.lock().clone();
    let names: Vec<(&str, &str, &str, &str)> = issues
        .iter()
        .map(|i| {
            (
                i.name.as_str(),
                i.sev.as_str(),
                i.host.as_str(),
                i.path.as_str(),
            )
        })
        .collect();
    assert_eq!(
        names,
        [
            ("Sensitive data: AWS key", "info", "a.test", "/one"),
            ("Sensitive data: AWS key", "info", "b.test", "/three"),
            ("Sensitive data: Card", "high", "b.test", "/three"),
        ]
    );
    for issue in &issues {
        assert!(
            !issue.detail.contains(AWS) && !issue.detail.contains("4111-1111-1111-1111"),
            "{}",
            issue.detail
        );
        assert!(!issue.ident.contains(AWS));
    }
    assert!(
        issues[0]
            .detail
            .contains("<b>AKIA************MPL1</b> (20 characters"),
        "{}",
        issues[0].detail
    );
    let ev = &issues[0].evidence[0];
    let (from, to) = ev.response_marks[0];
    assert_eq!(&ev.response.as_ref().unwrap()[from..to], AWS.as_bytes());
    let ev = &issues[2].evidence[0];
    let (from, to) = ev.request_marks[0];
    assert_eq!(&ev.request[from..to], b"4111-1111-1111-1111");

    // A second run finds nothing new, and adds no issue.
    let again = run_history(&shared, &RunControl::default());
    assert_eq!((again.exchanges, again.new_matches), (3, 0));
    assert_eq!(matches(&shared).1, 3);
    assert_eq!(shared.issues.lock().len(), 3);
    // One site only, and finds without issues.
    clear(&shared);
    shared.issues.lock().clear();
    store(&shared).update(|s| s.no_issues = true);
    let one = run_history_with(
        &shared,
        &|_, host, _, _| host == "a.test",
        &RunControl::default(),
    );
    assert_eq!((one.exchanges, one.new_matches), (2, 1));
    assert!(shared.issues.lock().is_empty());
    // A stop before the start reads nothing.
    let stopped = RunControl::default();
    stopped.stop.store(true, Ordering::SeqCst);
    let none = run_history(&shared, &stopped);
    assert!(none.stopped && none.exchanges == 0);
}

#[test]
fn only_what_the_scope_holds_is_read_when_the_section_says_so() {
    let shared = Shared::in_memory();
    shared.history.push(entry(1, "in.test", "/a", "", AWS));
    shared.history.push(entry(2, "out.test", "/a", "", AWS));
    shared.scope.lock().add_url("https://in.test/", true);
    store(&shared).update(|s| s.in_scope_only = true);
    let summary = run_history(&shared, &RunControl::default());
    assert_eq!((summary.exchanges, summary.new_matches), (1, 1));
    assert_eq!(matches(&shared).0[0].url, "https://in.test/a");
}

fn wait_for(what: &str, done: impl Fn() -> bool) {
    let begun = Instant::now();
    while !done() {
        assert!(
            begun.elapsed() < Duration::from_secs(20),
            "waited too long for {what}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn new_traffic_is_read_as_it_comes_and_old_traffic_is_not() {
    let shared = Shared::in_memory();
    shared.history.push(entry(1, "a.test", "/old", "", AWS));
    set_rules(&shared, vec![Rule::new("AWS key", r"AKIA[0-9A-Z]{16}")]).unwrap();
    store(&shared).update(|s| s.live = true);
    follow_new_traffic(&shared);
    follow_new_traffic(&shared);
    // A request whose response comes later.
    let mut pending = entry(2, "a.test", "/new", "", "");
    pending.resp_raw = None;
    shared.history.push(pending);
    shared
        .history
        .push(entry(3, "a.test", "/other", "", "nothing"));
    std::thread::sleep(Duration::from_millis(600));
    assert_eq!(
        matches(&shared).1,
        0,
        "what was there before is not new, and /new has no response yet"
    );
    shared.history.update(2, |e| {
        e.resp_raw = Some(response(&format!("late {AWS}")).into())
    });
    wait_for("the late response", || matches(&shared).1 == 1);
    assert_eq!(matches(&shared).0[0].url, "https://a.test/new");
    // The issue is added after the match is listed (#2110).
    wait_for("its issue", || !shared.issues.lock().is_empty());
    assert_eq!(shared.issues.lock().len(), 1);
    // A changed list counts for the next exchange.
    set_rules(&shared, vec![Rule::new("Card", r"\d{4}-\d{4}-\d{4}-\d{4}")]).unwrap();
    follow_new_traffic(&shared);
    shared.history.push(entry(
        4,
        "a.test",
        "/pay",
        "",
        &format!("4111-1111-1111-1111 {AWS}"),
    ));
    wait_for("the new rule", || matches(&shared).1 == 2);
    assert_eq!(matches(&shared).0[1].rule, "Card");
    // A run that is about to end waits for what was recorded last.
    shared
        .history
        .push(entry(40, "a.test", "/last", "", "4000-0000-0000-0000"));
    assert!(settle(&shared, Duration::from_secs(10)));
    assert_eq!(matches(&shared).1, 3, "read by the time settle returns");
    // Switched off, nothing more is read; switched on again, it is.
    store(&shared).update(|s| s.live = false);
    follow_new_traffic(&shared);
    std::thread::sleep(Duration::from_millis(100));
    shared
        .history
        .push(entry(5, "a.test", "/off", "", "4222-2222-2222-2222"));
    std::thread::sleep(Duration::from_millis(900));
    assert_eq!(matches(&shared).1, 3);
    assert!(
        settle(&shared, Duration::from_secs(1)),
        "nothing follows: nothing to wait for"
    );
    store(&shared).update(|s| s.live = true);
    follow_new_traffic(&shared);
    shared
        .history
        .push(entry(6, "a.test", "/on", "", "4333-3333-3333-3333"));
    wait_for("live again", || matches(&shared).1 == 4);
    assert_eq!(matches(&shared).0[3].url, "https://a.test/on");
}

#[test]
fn rule_files_are_read_in_three_forms() {
    let ours = r#"[{"name": "Card", "pattern": "\\d{16}", "severity": "high", "sections": {"request_body": true}}]"#;
    let rules = parse_rules(ours).unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(
        (rules[0].name.as_str(), rules[0].severity.as_str()),
        ("Card", "high")
    );
    assert!(rules[0].sections.request_body && rules[0].sections.response_body && rules[0].enabled);
    // The BApp's list form.
    let theirs = r#"[{"active": true, "regex": "AKIA[0-9A-Z]{16}", "description": "AWS key", "sections": ["req_body"]}, {"regex": "x", "description": "second"}]"#;
    assert!(
        parse_rules(theirs).is_err(),
        "their sections are not ours: said, not guessed"
    );
    let theirs = r#"[{"active": true, "regex": "AKIA[0-9A-Z]{16}", "description": "AWS key"}, {"regex": "x", "description": "second"}]"#;
    let rules = parse_rules(theirs).unwrap();
    assert_eq!(rules[0], Rule::new("AWS key", "AKIA[0-9A-Z]{16}"));
    assert_eq!(rules[1].name, "second");
    // Lines.
    let lines = "# my rules\nCard\t\\d{16}\n\nHost\tinternal\\.example\n";
    let rules = parse_rules(lines).unwrap();
    assert_eq!(rules[1], Rule::new("Host", r"internal\.example"));
    for (bad, want) in [
        ("[1]", "not a rule"),
        ("[{\"name\": \"a\"}]", "the pattern is empty"),
        ("no tab here", "not name<TAB>pattern"),
        ("a\t(", "unclosed group"),
        ("[", "not a rule list"),
    ] {
        let err = parse_rules(bad).unwrap_err().to_string();
        assert!(err.contains(want), "{bad:?}: {err}");
    }
    // A file put in force from a command line.
    let shared = Shared::in_memory();
    assert_eq!(apply_file(&shared, lines, false, true), Ok(2));
    let section = current(&shared);
    assert!(section.in_scope_only && !section.live && section.rules().len() == 2);
    assert!(revision(&shared) > 0);
}

#[test]
fn audit_probes_are_not_read_and_a_value_on_many_pages_is_one_issue() {
    let shared = Shared::in_memory();
    let body = format!("footer key {AWS}");
    // The same page asked for with three queries, and two other pages.
    for (id, path) in [
        (1, "/shop?a=1"),
        (2, "/shop?a=2"),
        (3, "/shop"),
        (4, "/cart"),
        (5, "/about"),
    ] {
        shared.history.push(entry(id, "a.test", path, "", &body));
    }
    // An audit's probes of the page: hundreds in a real scan.
    for id in 10..40 {
        let mut probe = entry(id, "a.test", &format!("/shop?a=payload{id}"), "", &body);
        probe.source = webprobe_support::hist::HistSource::Scanner;
        shared.history.push(probe);
    }
    // What a crawl fetched and only the site map has.
    let mut crawled = entry(50, "a.test", "/crawled", "", &body);
    crawled.source = webprobe_support::hist::HistSource::Crawler;
    shared.crawl.items.push(crawled);
    shared
        .crawl
        .items
        .push(entry(51, "b.test", "/other-site", "", &body));
    set_rules(&shared, vec![Rule::new("AWS key", r"AKIA[0-9A-Z]{16}")]).unwrap();
    let control = RunControl::default();
    let summary = run_history(&shared, &control);
    assert_eq!(control.total.load(Ordering::SeqCst), 37);
    assert_eq!(summary.exchanges, 7, "the thirty probes are not read");
    let (found, total) = matches(&shared);
    let places: Vec<(&str, bool)> = found
        .iter()
        .map(|m| (m.url.as_str(), m.site_map_only))
        .collect();
    assert_eq!(
        places,
        [
            ("https://a.test/shop?a=1", false),
            ("https://a.test/cart", false),
            ("https://a.test/about", false),
            ("https://a.test/crawled", true),
            ("https://b.test/other-site", true),
        ],
        "one row a page, whatever its query"
    );
    assert_eq!(total, 5);
    let issues = shared.issues.lock().clone();
    let hosts: Vec<(&str, &str)> = issues
        .iter()
        .map(|i| (i.host.as_str(), i.path.as_str()))
        .collect();
    assert_eq!(
        hosts,
        [("a.test", "/shop"), ("b.test", "/other-site")],
        "one issue a host"
    );
}

#[test]
fn the_list_and_the_switches_are_saved_with_the_project() {
    use crate::project::{ProjectData, apply_engine_content, capture_engine_over};
    let first = Shared::in_memory();
    let mut card = Rule::new("Card", r"\d{4}-\d{4}-\d{4}-\d{4}");
    card.sections = Sections::EVERYTHING;
    card.severity = "high".into();
    card.mask_in_reports = false;
    set_rules(
        &first,
        vec![card, Rule::new("AWS key", r"AKIA[0-9A-Z]{16}")],
    )
    .unwrap();
    store(&first).update(|s| {
        s.live = true;
        s.in_scope_only = true;
    });
    let data = capture_engine_over(&first, ProjectData::default());
    assert_eq!(data.sensitive, *current(&first));
    let text = serde_json::to_string(&data).unwrap();
    assert!(text.contains("\"sensitive\""));
    let read: ProjectData = serde_json::from_str(&text).unwrap();
    // Opened in another session, with finds of its own from before.
    let second = Shared::in_memory();
    second.history.push(entry(1, "a.test", "/x", "", AWS));
    run_history(&second, &RunControl::default());
    assert_eq!(matches(&second).1, 1);
    apply_engine_content(&second, &read);
    assert_eq!(*current(&second), *current(&first));
    assert_eq!(
        matches(&second).1,
        0,
        "the finds of the project before are gone"
    );
    // A project that never touched the tool writes nothing, and an older
    // file without the section reads as the defaults.
    let plain = serde_json::to_string(&capture_engine_over(
        &Shared::in_memory(),
        ProjectData::default(),
    ))
    .unwrap();
    assert!(!plain.contains("\"sensitive\""));
    let old: ProjectData = serde_json::from_str(&plain).unwrap();
    assert!(old.sensitive.is_empty());
}

fn gzip(text: &[u8]) -> Vec<u8> {
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(text).unwrap();
    gz.finish().unwrap()
}

fn chunked(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for piece in text.chunks(7) {
        out.extend(format!("{:x}\r\n", piece.len()).bytes());
        out.extend(piece);
        out.extend(b"\r\n");
    }
    out.extend(b"0\r\n\r\n");
    out
}

/// Whatever the scanner finds in an exchange is not in what a report gets
/// of it: for plain, compressed and chunked responses, with the find in
/// the head only, in the body only, and in both. (Review of #2036.)
#[test]
fn nothing_the_scanner_finds_is_left_in_a_masked_message() {
    let mut token = Rule::new("Session token", r"tok_[0-9a-f]{24}");
    token.sections = Sections::EVERYTHING;
    // Anchored to a part: it matches a body that is nothing but the line.
    let mut anchored = Rule::new("Whole body", r"^secret=(\w+)$");
    anchored.sections = Sections::EVERYTHING;
    let rules = [token, anchored];
    let masker = Masker::of_rules(&rules).unwrap();
    let in_head = "tok_0123456789abcdef01234567";
    let in_body = "tok_89abcdef0123456789abcdef";
    type Coder = fn(&[u8]) -> Vec<u8>;
    let codings: [(&str, &str, Coder); 3] = [
        ("plain", "", |b| b.to_vec()),
        ("gzip", "Content-Encoding: gzip\r\n", gzip),
        ("chunked", "Transfer-Encoding: chunked\r\n", chunked),
    ];
    for (coding, header, encode) in codings {
        for (head_find, body) in [
            (true, "nothing here".to_string()),
            (false, format!("id {in_body}")),
            (true, format!("id {in_body}")),
            (false, "secret=hunter2hunter2".to_string()),
        ] {
            let cookie = if head_find {
                format!("Set-Cookie: sid={in_head}\r\nLocation: /next?t={in_head}\r\n")
            } else {
                String::new()
            };
            let mut response =
                format!("HTTP/1.1 302 Found\r\n{header}{cookie}Content-Type: text/plain\r\n\r\n")
                    .into_bytes();
            response.extend(encode(body.as_bytes()));
            let request = format!(
                "POST /login?next={in_head} HTTP/1.1\r\nHost: h\r\nCookie: sid={in_body}\r\n\r\nsecret=hunter2hunter2"
            );
            let mut scanner = Scanner::new(compiled(&rules));
            let hits = scanner.scan(request.as_bytes(), Some(&response));
            let what = format!("{coding}, head {head_find}, body {body:?}");
            assert!(hits.len() >= 3, "{what}: {hits:?}");
            let masked_request = masker.mask_message(request.as_bytes()).expect(&what);
            let masked_response = masker.mask_message(&response).expect(&what);
            // The response as a reader of the report would decode it.
            let mut readable = masked_response.clone();
            readable.extend(crate::api_client::decoded_body(&masked_response));
            for hit in &hits {
                for (name, text) in [("request", &masked_request), ("response", &readable)] {
                    assert!(
                        webprobe_support::util::find_sub(text, hit.value.as_bytes()).is_none(),
                        "{what}: {:?} of rule {} is in the masked {name}",
                        hit.value,
                        hit.rule
                    );
                }
            }
            assert_eq!(masked_request.len(), request.len(), "{what}");
        }
    }
}

#[test]
fn a_private_key_is_hidden_whole_and_text_past_the_read_limit_too() {
    let masker = Masker::of_rules(&default_rules()).unwrap();
    let body = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAxyzKEYBODYLINEONE\nSECONDLINEOFTHEKEY==\n-----END RSA PRIVATE KEY-----\n";
    let page = format!("HTTP/1.1 200 OK\r\n\r\nbefore\n{body}after");
    let masked = String::from_utf8(masker.mask_message(page.as_bytes()).unwrap()).unwrap();
    assert!(
        !masked.contains("MIIEowIBAAKCAQEAxyzKEYBODYLINEONE"),
        "{masked}"
    );
    assert!(
        !masked.contains("SECONDLINEOFTHEKEY") && !masked.contains("PRIVATE KEY"),
        "{masked}"
    );
    assert!(
        masked.starts_with("HTTP/1.1 200 OK\r\n\r\nbefore\n***") && masked.ends_with("***\nafter"),
        "{masked}"
    );
    assert_eq!(masked.len(), page.len());
    // A key that is cut off is hidden to the end of the text.
    let cut = "x -----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0";
    let masked = masker.mask_text(cut).unwrap();
    assert_eq!(masked, format!("x {}", "*".repeat(cut.len() - 2)));
    // The scanner reads the first 2 MiB of a part; the masker all of it.
    let mut big = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
    big.extend(vec![b'a'; SCAN_MAX_BYTES + 1000]);
    big.extend(format!(" key {AWS} end").bytes());
    let mut scanner = Scanner::new(compiled(&default_rules()));
    assert!(
        scanner
            .scan(b"GET / HTTP/1.1\r\n\r\n", Some(&big))
            .is_empty(),
        "past what is read"
    );
    let masked = masker.mask_message(&big).unwrap();
    assert!(webprobe_support::util::find_sub(&masked, AWS.as_bytes()).is_none());
    assert!(masked.ends_with(b" key ******************** end"));
    for size in [SCAN_MAX_BYTES + 1000, 100] {
        let mut gz = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n".to_vec();
        let mut plain = vec![b'a'; size];
        plain.extend(format!(" key {AWS} end").bytes());
        gz.extend(gzip(&plain));
        let masked = masker.mask_message(&gz).unwrap();
        assert!(masked.ends_with(b" key ******************** end"), "{size}");
    }
}

#[test]
fn issues_are_told_apart_by_a_fixed_digest_and_not_recorded_twice_after_a_reopen() {
    let shared = Shared::in_memory();
    shared
        .history
        .push(entry(1, "a.test", "/one", "", &format!("key {AWS}")));
    set_rules(&shared, vec![Rule::new("AWS key", r"AKIA[0-9A-Z]{16}")]).unwrap();
    run_history(&shared, &RunControl::default());
    let issues = shared.issues.lock().clone();
    assert_eq!(issues.len(), 1);
    // SHA-256 of the value, its first eight bytes: the same on every build.
    assert_eq!(
        issues[0].ident, "AWS key:522a8d3436729c1c",
        "a digest that must not change"
    );
    // The project is saved and opened again: the finds of the session are
    // gone, the issue is still there, and a new run adds no second one.
    clear(&shared);
    assert_eq!(matches(&shared).1, 0);
    let again = run_history(&shared, &RunControl::default());
    assert_eq!(again.new_matches, 1, "listed again");
    assert_eq!(shared.issues.lock().len(), 1, "not recorded again");
}
