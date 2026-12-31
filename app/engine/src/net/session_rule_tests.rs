// Split from net.rs (L5, issue #35): one of the file's cfg(test) suites.
// Every item in this file is test-only code gated by #[cfg(test)] in mod.rs.
use super::*;
use std::io::{Read, Write};
use std::sync::atomic::AtomicUsize;

/// A local application: `/login` sets the session cookie, `/protected`
/// greets a logged-in client and asks everyone else to log in, anything
/// else echoes the request head. Counts logins.
fn app() -> (u16, Arc<AtomicUsize>) {
    let (port, logins, _) = counting_app();
    (port, logins)
}

/// [`app`], counting the requests for `/protected` too.
fn counting_app() -> (u16, Arc<AtomicUsize>, Arc<AtomicUsize>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let logins = Arc::new(AtomicUsize::new(0));
    let counter = logins.clone();
    let looks = Arc::new(AtomicUsize::new(0));
    let seen = looks.clone();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
            let (extra, body) = if path == "/login" {
                counter.fetch_add(1, Ordering::SeqCst);
                ("Set-Cookie: sid=ok; Path=/\r\n", "logged in".to_string())
            } else if path == "/protected" {
                seen.fetch_add(1, Ordering::SeqCst);
                (
                    "",
                    if req.contains("sid=ok") {
                        "welcome".to_string()
                    } else {
                        "Please log in".to_string()
                    },
                )
            } else {
                ("", req.clone())
            };
            let _ = stream.write_all(format!("HTTP/1.1 200 OK\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes());
        }
    });
    (port, logins, looks)
}

fn body(up: &Upstream) -> String {
    let resp = up.resp.clone().unwrap_or_default();
    let head = util::parse_http(&resp).head_len;
    String::from_utf8_lossy(&resp[head.min(resp.len())..]).into_owned()
}

fn rule(action: &str, value: &str, tools: &[&str]) -> SessionRule {
    SessionRule {
        action: action.into(),
        value: value.into(),
        tools: tools.iter().map(|t| t.to_string()).collect(),
        ..SessionRule::new()
    }
}

/// A request that finds the session invalid waits for the in-browser
/// login, then carries the cookie the login put in the jar.
#[test]
fn browser_recovery_waits_for_the_login_and_uses_the_new_cookie() {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut s in listener.incoming().flatten() {
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf);
            let _ = s.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\nPlease login",
            );
        }
    });
    let shared = Shared::new();
    let mut r = rule("check session", BROWSER_RECOVERY, &["Scanner"]);
    r.check = "please login".into();
    r.check_invalid_on_match = true;
    shared.session.rules.lock().push(r);
    shared.session.cookie_jar.lock().apply_to = vec!["Scanner".into()];
    let req = format!("GET /account HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").into_bytes();
    let sh = shared.clone();
    let worker = std::thread::spawn(move || {
        apply_session_rules_for(&sh, &SendContext::capture(), "Scanner", &req, port, false)
    });
    // The prompt appears; the user logs in (the proxy feeds the jar) and confirms.
    let t0 = std::time::Instant::now();
    let p = loop {
        if let Some(p) = shared.session.browser_recovery.pending() {
            break p;
        }
        assert!(t0.elapsed() < Duration::from_secs(20), "no prompt");
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(p.host, "127.0.0.1");
    let login = "HTTP/1.1 302 Found\r\nSet-Cookie: session=fresh; Path=/\r\n\r\n"
        .to_string()
        .into_bytes();
    shared.session.cookie_jar.lock().update_from_response(
        "127.0.0.1",
        "/login",
        &login,
        webprobe_support::util::now_secs(),
    );
    shared.session.browser_recovery.answer(true);
    let out = String::from_utf8(worker.join().unwrap().unwrap()).unwrap();
    assert!(out.contains("session=fresh"), "{out}");
    assert!(shared.session.browser_recovery.pending().is_none());
}

/// Where Burp's "Check session is valid" looks, and how.
#[test]
fn a_session_check_looks_only_where_it_is_told_to() {
    let page = b"HTTP/1.1 200 OK\r\nX-Note: Login first\r\n\r\n<a href=/login>sign in</a>";
    let redirect = b"HTTP/1.1 302 Found\r\nLocation: /Login?next=1\r\n\r\nmoved";
    let only = |headers, body, redirect| SessionCheck {
        in_headers: headers,
        in_body: body,
        in_redirect: redirect,
        ..SessionCheck::default()
    };
    // A page with a link to the login is not a redirect to it.
    let to_login = only(false, false, true);
    assert!(!to_login.finds("login", page).unwrap());
    assert!(to_login.finds("login", redirect).unwrap());
    assert!(only(false, true, false).finds("login", page).unwrap());
    assert!(!only(false, true, false).finds("login", redirect).unwrap());
    assert!(only(true, false, false).finds("login", page).unwrap());

    let mut how = to_login;
    how.case_sensitive = true;
    assert!(!how.finds("login", redirect).unwrap());
    assert!(!how.finds("/Login.next", redirect).unwrap());
    how.regex = true;
    assert!(how.finds("/Login.next", redirect).unwrap());
    assert!(how.finds("(", redirect).is_err());
    // What is looked for can begin in one line and end in another.
    let form = b"HTTP/1.1 200 OK\r\n\r\n<form>\n<input name=password>";
    let mut across = only(false, true, false);
    across.regex = true;
    assert!(across.finds("<form.*password", form).unwrap());
    assert!(!how.finds("", redirect).unwrap());
}

/// The macros "login" and "look": one signs in, one asks for a page that
/// needs it.
fn sign_in_and_look(shared: &Shared, port: u16) {
    let step = |path: &str| format!("GET {path} HTTP/1.1\nHost: 127.0.0.1:{port}");
    let (sign_in, look) = (step("/login"), step("/protected"));
    let mut macros = shared.session.macros.lock();
    for (name, request) in [("login", sign_in), ("look", look)] {
        let name = name.into();
        macros.push(Macro { name, request });
    }
}

/// A check with a macro does not send the request; a valid session ends the
/// rules when the rule says so.
#[test]
fn a_session_is_checked_by_macro_and_a_valid_one_ends_the_rules() {
    let shared = Shared::in_memory();
    let (port, logins) = app();
    sign_in_and_look(&shared, port);
    let mut check = rule("check session", "login", &["Scanner"]);
    check.check = "^wel".into();
    check.check_invalid_on_match = false;
    check.check_how = SessionCheck {
        in_headers: false,
        regex: true,
        by_macro: "look".into(),
        stop_if_valid: true,
        ..SessionCheck::default()
    };
    let later = rule("set header", "X-Later: 1", &["Scanner"]);
    shared.session.rules.lock().extend([check, later]);
    let apply = || {
        let req = format!("GET /echo HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        let ctx = SendContext::capture();
        let out = apply_session_rules_for(&shared, &ctx, "Scanner", req.as_bytes(), port, false);
        String::from_utf8(out.unwrap()).unwrap()
    };
    // Not signed in: the login runs, and the rules go on.
    let out = apply();
    assert!(
        out.contains("sid=ok") && out.contains("X-Later: 1"),
        "{out}"
    );
    assert_eq!(logins.load(Ordering::SeqCst), 1);
    // Signed in: nothing is changed any more.
    let out = apply();
    assert!(!out.contains("X-Later"), "{out}");
    assert_eq!(logins.load(Ordering::SeqCst), 1);
    // What cannot be checked is neither valid nor invalid.
    shared.session.rules.lock()[0].check = "(".into();
    assert!(apply().contains("X-Later: 1"));
    assert_eq!(logins.load(Ordering::SeqCst), 1);
}

/// A check every few requests: only a session seen valid is trusted, and
/// only for the requests after it.
#[test]
fn a_session_check_every_few_requests_trusts_only_a_valid_answer() {
    let shared = Shared::in_memory();
    let (port, logins, looks) = counting_app();
    sign_in_and_look(&shared, port);
    let mut check = rule("check session", "login", &["Scanner"]);
    check.check = "welcome".into();
    check.check_invalid_on_match = false;
    check.check_how = SessionCheck {
        by_macro: "look".into(),
        stop_if_valid: true,
        every: 3,
        ..SessionCheck::default()
    };
    let later = rule("set header", "X-Later: 1", &["Scanner"]);
    shared.session.rules.lock().extend([check, later]);
    // Whether the later rule ran, and the checks and logins so far.
    let apply = || {
        let req = format!("GET /echo HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        let ctx = SendContext::capture();
        let out = apply_session_rules_for(&shared, &ctx, "Scanner", req.as_bytes(), port, false);
        let later = String::from_utf8(out.unwrap()).unwrap().contains("X-Later");
        let count = |n: &Arc<AtomicUsize>| n.load(Ordering::SeqCst);
        (later, count(&looks), count(&logins))
    };
    // Signed out: checked, and the login runs.
    assert_eq!(apply(), (true, 1, 1));
    // The login is confirmed before anything is skipped.
    assert_eq!(apply(), (false, 2, 1));
    // Two requests are taken as valid: no macro, and no later rule.
    assert_eq!(apply(), (false, 2, 1));
    assert_eq!(apply(), (false, 2, 1));
    assert_eq!(apply(), (false, 3, 1));
    // The session is lost inside a window: the next check finds it.
    *shared.session.cookie_jar.lock() = Default::default();
    assert_eq!(apply(), (false, 3, 1));
    assert_eq!(apply(), (false, 3, 1));
    assert_eq!(apply(), (true, 4, 2));
    assert_eq!(apply(), (false, 5, 2));
    // An edited check starts again, and so does a new set of rules.
    shared.session.rules.lock()[0].check = "welcom".into();
    assert_eq!(apply(), (false, 6, 2));
    shared.session.forget_checks();
    assert_eq!(apply(), (false, 7, 2));
}

/// The check's own macro is no login: a later `{name}` still stands for what
/// the login answered.
#[test]
fn a_check_by_macro_leaves_the_last_answer_alone() {
    let shared = Shared::in_memory();
    let (port, _) = app();
    sign_in_and_look(&shared, port);
    assert!(run_macro(&shared, "login").is_some());
    let mut check = rule("check session", "login", &["Scanner"]);
    check.check = "welcome".into();
    check.check_invalid_on_match = false;
    check.check_how.by_macro = "look".into();
    let token = rule("set header", "Authorization: Bearer {sid}", &["Scanner"]);
    shared.session.rules.lock().extend([check, token]);
    let req = format!("GET /echo HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    let ctx = SendContext::capture();
    let out = apply_session_rules_for(&shared, &ctx, "Scanner", req.as_bytes(), port, false);
    let out = String::from_utf8(out.unwrap()).unwrap();
    assert!(out.contains("Authorization: Bearer ok\r\n"), "{out}");
}

/// Burp's "parameters and headers": a custom parameter also updates the
/// header of its name, where the request has it and the rule names it.
#[test]
fn a_custom_parameter_updates_the_header_of_its_name() {
    let shared = Shared::in_memory();
    let (port, _) = app();
    shared.session.macros.lock().push(Macro {
        name: "token".into(),
        request: format!(
            "### cut=x-token:=t%3D:=%20,x-other:=t%3D:=%20,x-lines:=t%3D:=:body\n\
             GET /echo?t=tok-9 HTTP/1.1\nHost: 127.0.0.1:{port}\n"
        ),
    });
    let mut run = rule("run macro", "token", &["Scanner"]);
    run.params.names = vec!["x-other".into()];
    shared.session.rules.lock().push(run);
    let apply = |ctx: &SendContext| {
        let req = format!(
            "GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Token: old\r\nX-Other: old\r\n\
             X-Lines: old\r\n\r\n"
        );
        let out = apply_session_rules_for(&shared, ctx, "Scanner", req.as_bytes(), port, false);
        String::from_utf8(out.unwrap()).unwrap()
    };
    let out = apply(&SendContext::capture());
    assert!(out.contains("\r\nX-Token: tok-9\r\n"), "{out}");
    // Named as an exception, and a value no header can hold.
    assert!(
        out.contains("\r\nX-Other: old\r\nX-Lines: old\r\n"),
        "{out}"
    );
    // An audit's payload in that header stays.
    let _audit = audit_of(b"GET / HTTP/1.1\r\nHost: h\r\nX-Token: seen\r\n\r\n");
    let out = apply(&SendContext::capture());
    assert!(out.contains("\r\nX-Token: old\r\n"), "{out}");
}

#[test]
fn check_session_logs_in_once_and_only_for_tools_in_scope() {
    let shared = Shared::new();
    let (port, logins) = app();
    shared.session.macros.lock().push(Macro {
        name: "login".into(),
        request: format!("GET /login HTTP/1.1\nHost: 127.0.0.1:{port}"),
    });
    let mut check = rule("check session", "login", &["Scanner"]);
    check.check = "please LOG in".into(); // case-insensitive
    check.check_invalid_on_match = true;
    shared.session.rules.lock().push(check);
    let req =
        format!("GET /protected HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");

    // Repeater is outside the rule's tool scope: no validation, no login.
    {
        let _t = tool_scope("Repeater");
        assert_eq!(
            body(&send_raw(&shared, "127.0.0.1", port, req.as_bytes())),
            "Please log in"
        );
    }
    assert_eq!(logins.load(Ordering::SeqCst), 0);

    // Scanner: the validation request shows the session is invalid, the
    // login macro runs, its cookie reaches the real request.
    {
        let _t = tool_scope("Scanner");
        assert_eq!(
            body(&send_raw(&shared, "127.0.0.1", port, req.as_bytes())),
            "welcome"
        );
        assert_eq!(logins.load(Ordering::SeqCst), 1);
        // Second request: the jar already holds the cookie, the session
        // validates, and the macro is not run again.
        assert_eq!(
            body(&send_raw(&shared, "127.0.0.1", port, req.as_bytes())),
            "welcome"
        );
    }
    assert_eq!(logins.load(Ordering::SeqCst), 1);
    assert!(
        shared
            .session
            .cookie_jar
            .lock()
            .cookies
            .iter()
            .any(|c| c.name == "sid" && c.value == "ok")
    );
}

/// #1855: a browser's recorded step accepts gzip. The macro's token and a
/// "check session" expression are read from such an answer as from a plain
/// one, and a token the answer does not have is named in the log.
#[test]
fn a_compressed_answer_gives_its_token_and_its_session_state() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let page = "Signed in <input name=csrf value=\"TOK&#x2B;A&amp;B\">";
            let mut packed = flate2::write::GzEncoder::new(Vec::new(), Default::default());
            packed.write_all(page.as_bytes()).unwrap();
            let packed = packed.finish().unwrap();
            let _ = stream.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    packed.len()
                )
                .as_bytes(),
            );
            let _ = stream.write_all(&packed);
        }
    });
    let shared = Shared::in_memory();
    let host = format!("127.0.0.1:{port}");
    shared.session.macros.lock().push(Macro {
        name: "form".into(),
        request: format!("GET /form HTTP/1.1\nHost: {host}\nAccept-Encoding: gzip"),
    });
    let applied = |rule: SessionRule| {
        *shared.session.rules.lock() = vec![rule];
        let req = format!("GET /do?csrf=OLD&id=7 HTTP/1.1\r\nHost: {host}\r\n\r\n");
        let ctx = SendContext::capture();
        let out = apply_session_rules_for(&shared, &ctx, "Scanner", req.as_bytes(), port, false);
        let out = String::from_utf8(out.unwrap()).unwrap();
        out.lines().next().unwrap().to_string()
    };
    let updated = "GET /do?csrf=TOK%2bA%26B&id=7 HTTP/1.1";
    assert_eq!(applied(rule("run macro", "form", &["Scanner"])), updated);

    let mut named = rule("run macro", "form", &["Scanner"]);
    named.params = NameFilter {
        only: true,
        names: vec!["csrf".into(), "id".into()],
    };
    assert_eq!(applied(named), updated);
    let said = "could not find a value for id in the response";
    let events = shared.events.lock().clone();
    assert!(events.iter().any(|e| e.contains(said)), "{events:?}");

    // The session is fine, so no macro runs.
    let mut check = rule("check session", "form", &["Scanner"]);
    check.check = "signed in".into();
    check.check_invalid_on_match = false;
    assert_eq!(applied(check), "GET /do?csrf=OLD&id=7 HTTP/1.1");
}

#[test]
fn header_cookie_and_post_request_actions_apply_in_order() {
    let shared = Shared::new();
    let (port, logins) = app();
    shared.session.macros.lock().push(Macro {
        name: "ping".into(),
        request: format!("GET /login HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
    });
    {
        let mut rules = shared.session.rules.lock();
        rules.push(rule("set header", "X-Session: abc", &["Intruder"]));
        rules.push(rule("set cookie", "role=admin", &["Intruder"]));
        rules.push(rule("post-request macro", "ping", &["Intruder"]));
        // A disabled rule and a rule for another host change nothing.
        rules.push(SessionRule {
            enabled: false,
            ..rule("set header", "X-Off: 1", &["Intruder"])
        });
        rules.push(SessionRule {
            host_match: "other.test".into(),
            ..rule("set header", "X-Other: 1", &["Intruder"])
        });
    }
    let req = format!(
        "GET /echo HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: role=user; lang=en\r\nConnection: close\r\n\r\n"
    );
    let echoed = {
        let _t = tool_scope("Intruder");
        body(&send_raw(&shared, "127.0.0.1", port, req.as_bytes()))
    };
    assert!(echoed.contains("X-Session: abc"), "{echoed}");
    assert!(echoed.contains("Cookie: role=admin; lang=en"), "{echoed}");
    assert!(
        !echoed.contains("X-Off") && !echoed.contains("X-Other"),
        "{echoed}"
    );
    // The post-request macro ran once, after the request.
    assert_eq!(logins.load(Ordering::SeqCst), 1);
}

/// A step goes to the server it names, with the Host header it has. One made
/// from a history item names it when that header does not.
#[test]
fn a_macro_step_goes_to_its_own_server() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf).unwrap_or(0);
        let _ = stream.write_all(
            b"HTTP/1.1 200 OK\r\nSet-Cookie: sid=1\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        );
        String::from_utf8_lossy(&buf[..n]).into_owned()
    });
    let mut item = HistEntry {
        host: "127.0.0.1".into(),
        port,
        ..Default::default()
    };
    let request = b"GET /a HTTP/1.1\r\nHost: other.invalid\r\n\r\n";
    let text = recorded_step(&item, request, Vec::new());
    assert!(
        text.starts_with(&format!("### to=127.0.0.1:{port}\n")),
        "{text}"
    );
    let shared = Shared::in_memory();
    let results = run_macro_text(&shared, &text);
    assert_eq!(results.len(), 1);
    assert!(results[0].response.is_some());
    assert_eq!(results[0].service.host, "127.0.0.1");
    assert!(server.join().unwrap().contains("Host: other.invalid\r\n"));
    let jar = shared.session.cookie_jar.lock();
    assert_eq!(jar.cookies[0].domain, "127.0.0.1");
    drop(jar);

    let own = format!("GET /a HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    let text = recorded_step(&item, own.as_bytes(), Vec::new());
    assert!(text.starts_with("###\nGET "), "{text}");
    item.host = "::1".into();
    let step = crate::macros::parse(&recorded_step(&item, request, Vec::new())).remove(0);
    assert_eq!(step.to, Some(("[::1]".to_string(), port)));
}

#[test]
fn multi_step_macro_derives_a_token_and_carries_cookies() {
    // /form hands out a token and a cookie; /submit accepts only that pair.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            let (extra, body) = if req.starts_with("GET /form") {
                (
                    "Set-Cookie: flow=f1; Path=/\r\n",
                    "<form><input type=\"hidden\" name=\"csrf\" value=\"t0k3n\"></form>"
                        .to_string(),
                )
            } else if req.contains("flow=f1") && req.ends_with("user=a&csrf=t0k3n") {
                ("Set-Cookie: sid=in; Path=/\r\n", "accepted".to_string())
            } else {
                ("", format!("rejected: {req}"))
            };
            let _ = stream.write_all(format!("HTTP/1.1 200 OK\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes());
        }
    });
    let shared = Shared::new();
    let text = format!(
        "###\nGET /form HTTP/1.1\nHost: 127.0.0.1:{port}\n\n### derive=csrf\nPOST /submit HTTP/1.1\nHost: 127.0.0.1:{port}\nContent-Type: application/x-www-form-urlencoded\nContent-Length: 17\n\nuser=a&csrf=stale\n"
    );
    let results = run_macro_text(&shared, &text);
    assert_eq!(results.len(), 2);
    assert!(results[0].derived.is_empty());
    assert_eq!(
        results[1].derived,
        [("csrf".to_string(), "t0k3n".to_string())]
    );
    assert!(
        body(&Upstream {
            resp: results[1].response.clone(),
            error: None,
            ..Upstream::default()
        })
        .contains("accepted"),
        "{}",
        String::from_utf8_lossy(results[1].response.as_deref().unwrap_or_default())
    );
    // The request really sent shows the derived value and the jar's cookie.
    let sent = String::from_utf8_lossy(&results[1].request).into_owned();
    assert!(
        sent.contains("Cookie: flow=f1") && sent.ends_with("user=a&csrf=t0k3n"),
        "{sent}"
    );
    // Both steps' cookies are now in the jar for later tool requests.
    let jar = shared.session.cookie_jar.lock();
    let mut names: Vec<&str> = jar.cookies.iter().map(|c| c.name.as_str()).collect();
    names.sort();
    assert_eq!(names, ["flow", "sid"]);
    drop(jar);
    // By name, the stored macro returns its last response.
    shared.session.macros.lock().push(Macro {
        name: "flow".into(),
        request: text,
    });
    assert!(run_macro(&shared, "flow").is_some());
    assert!(run_macro(&shared, "unknown").is_none());
}

/// #1827: each request sends the token that its own macro run was given, also
/// when another thread's run of the macro ends in between. Here an extension's
/// session action stands for that thread.
#[test]
fn a_placeholder_is_filled_from_the_requests_own_macro_run() {
    struct OtherThread(std::sync::Weak<Shared>);
    impl webprobe_support::ext::ProxyHooks for OtherThread {
        fn extension_name(&self) -> &str {
            "other thread"
        }
        fn ui(&self) -> Option<webprobe_support::ext::ExtUi> {
            Some(webprobe_support::ext::ExtUi {
                session_actions: vec!["other run".into()],
                ..Default::default()
            })
        }
        fn session_action(
            &self,
            _: &str,
            _: &str,
            _: &webprobe_support::ext::HttpService,
            request: &[u8],
            ran: &[webprobe_support::ext::MenuMessage],
        ) -> Result<Vec<u8>, String> {
            // #1862: the action sees what this request's macro got.
            let [step] = ran else {
                panic!("one step ran: {ran:?}");
            };
            assert!(step.request.starts_with(b"GET /token "));
            assert_eq!(step.service.host, "127.0.0.1");
            let got = step.response.as_deref().unwrap();
            assert!(got.ends_with(b"{\"token\":\"run-0\"}"));
            let shared = self.0.upgrade().ok_or("gone")?;
            assert!(run_macro(&shared, "token").is_some());
            Ok(request.to_vec())
        }
    }
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for (n, mut stream) in listener.incoming().flatten().enumerate() {
            let _ = stream.read(&mut [0u8; 4096]);
            let body = format!("{{\"token\":\"run-{n}\"}}");
            let _ = stream.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            );
        }
    });
    let shared = Shared::in_memory();
    shared.session.macros.lock().push(Macro {
        name: "token".into(),
        request: format!("GET /token HTTP/1.1\nHost: 127.0.0.1:{port}\n\n"),
    });
    crate::ext_host::with_host(&shared, |h| {
        h.extensions
            .push(crate::ext_host::LoadedExtension::new(OtherThread(
                Arc::downgrade(&shared),
            )))
    });
    *shared.session.rules.lock() = vec![
        rule("run macro", "token", &["Intruder"]),
        rule("invoke extension", "other run", &["Intruder"]),
        rule("set header", "X-Token: {token}", &["Intruder"]),
    ];
    let send = |request: &[u8]| {
        let ctx = SendContext::capture();
        let out = apply_session_rules_for(&shared, &ctx, "Intruder", request, 80, false).unwrap();
        String::from_utf8(out).unwrap()
    };
    let request = b"GET /a HTTP/1.1\r\nHost: h.test\r\n\r\n";
    assert!(send(request).contains("X-Token: run-0\r\n"));
    // Without a macro of its own a request gets the last value there is.
    shared.session.rules.lock().drain(..2);
    assert!(send(request).contains("X-Token: run-1\r\n"));
}

#[test]
fn recorded_login_supplies_a_bearer_token_to_later_requests() {
    // /login returns a JSON token; /api answers only that bearer token.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let logins = Arc::new(AtomicUsize::new(0));
    let counter = logins.clone();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            let body = if req.starts_with("POST /login") {
                counter.fetch_add(1, Ordering::SeqCst);
                "{\"authentication\":{\"token\":\"jwt-123\",\"bid\":7}}".to_string()
            } else if req.contains("Authorization: Bearer jwt-123") {
                "api data".to_string()
            } else {
                "401 unauthorised".to_string()
            };
            let _ = stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes());
        }
    });
    let shared = Shared::new();
    shared.session.macros.lock().push(Macro {
            name: "login".into(),
            request: format!("POST /login HTTP/1.1\nHost: 127.0.0.1:{port}\nContent-Type: application/json\nContent-Length: 2\n\n{{}}"),
        });
    {
        let mut rules = shared.session.rules.lock();
        let mut check = rule("check session", "login", &["Repeater"]);
        check.check = "401 unauthorised".into();
        rules.push(check);
        rules.push(rule(
            "set header",
            "Authorization: Bearer {token}",
            &["Repeater"],
        ));
    }
    // Before any macro has run the placeholder stays as written.
    assert_eq!(
        expand_placeholders(&shared, "Authorization: Bearer {token}"),
        "Authorization: Bearer {token}"
    );
    let req = format!("GET /api HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    let _t = tool_scope("Repeater");
    assert_eq!(
        body(&send_raw(&shared, "127.0.0.1", port, req.as_bytes())),
        "api data"
    );
    assert_eq!(logins.load(Ordering::SeqCst), 1);
    assert_eq!(
        expand_placeholders(&shared, "x={token};{bid};{nope}"),
        "x=jwt-123;7;{nope}"
    );
}

#[test]
fn proxy_rules_need_proxy_in_their_tool_scope() {
    let shared = Shared::new();
    {
        let mut rules = shared.session.rules.lock();
        rules.push(rule("set header", "X-Tools: 1", &["Scanner", "Repeater"]));
        rules.push(rule("set header", "X-Proxy: 1", &["Proxy"]));
    }
    let out = String::from_utf8(
        apply_session_rules(
            &shared,
            b"GET / HTTP/1.1\r\nHost: h.test\r\n\r\n",
            80,
            false,
        )
        .unwrap(),
    )
    .unwrap();
    assert!(
        out.contains("X-Proxy: 1") && !out.contains("X-Tools"),
        "{out}"
    );
    assert_eq!(
        set_request_cookie(b"GET / HTTP/1.1\r\nHost: h\r\n\r\n", "a", "1"),
        b"GET / HTTP/1.1\r\nHost: h\r\nCookie: a=1\r\n\r\n".to_vec()
    );
}

/// #1752: a header made from the body needs the body: the proxy must not
/// apply such a rule to a request of which it has only the head.
#[test]
fn a_header_made_from_the_body_makes_the_proxy_read_the_body() {
    let shared = Shared::in_memory();
    let head = b"POST / HTTP/1.1\r\nHost: h.test\r\nContent-Length: 3\r\n\r\n";
    let needs = |value: &str| {
        *shared.session.rules.lock() = vec![rule("set header", value, &["Proxy"])];
        super::session::rules_need_body(&shared, head, ("h.test", 80, false))
    };
    assert!(!needs("X-Sig: <@md5>{request:path}</@md5>"));
    assert!(needs("X-Sig: <@md5>{request:body}</@md5>"));
    assert!(needs("X-Sig: <@md5>{request:param:a}</@md5>"));
}

/// #2358: a tool sends to its target, whatever the Host header of its request
/// says. The rules go by the target too: one for the target applies, one for
/// the named host does not.
#[test]
fn a_tools_rules_go_by_its_target_and_not_by_the_host_header() {
    let shared = Shared::in_memory();
    let scoped = |header: &str, host: &str| {
        let mut rule = rule("set header", header, &["Repeater"]);
        rule.host_match = host.into();
        rule
    };
    *shared.session.rules.lock() = vec![
        scoped("X-Target: yes", "target.test"),
        scoped("X-Named: yes", "evil.test"),
    ];
    let _tool = tool_scope("Repeater");
    let ctx = SendContext::capture();
    let raw = b"GET / HTTP/1.1\r\nHost: evil.test\r\n\r\n";
    let at = ("target.test", 443, true);
    let out = session_request(&shared, &ctx, raw, at, raw[..].into()).unwrap();
    let out = String::from_utf8(out.into_owned()).unwrap();
    assert!(
        out.contains("X-Target: yes") && !out.contains("X-Named"),
        "{out}"
    );
}

/// Post-request macros send on the same thread as the outer request. Their
/// exchanges must not change the outer "reusable" outcome the proxy engine
/// reads (outer non-reusable stays false; outer reusable survives a failing
/// or successful macro).
#[test]
fn post_request_macros_do_not_change_the_outer_reusable_outcome() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            let resp = if req.starts_with("POST /login") || req.starts_with("GET /ka") {
                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_string()
            } else {
                // read-until-close: never reusable
                "HTTP/1.1 200 OK\r\n\r\nbody".to_string()
            };
            let _ = stream.write_all(resp.as_bytes());
        }
    });
    let dead = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    for (macro_port, outer_path, expect) in [
        (port, "/close", false), // inner succeeds (reusable), outer is not
        (dead, "/ka", true),     // inner fails, outer is reusable
        (port, "/ka", true),
    ] {
        let shared = Shared::new();
        shared.session.macros.lock().push(Macro {
            name: "login".into(),
            request: format!(
                "POST /login HTTP/1.1\nHost: 127.0.0.1:{macro_port}\nContent-Length: 2\n\n{{}}"
            ),
        });
        shared
            .session
            .rules
            .lock()
            .push(rule("post-request macro", "login", &["Repeater"]));
        let _t = tool_scope("Repeater");
        let req = format!("GET {outer_path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        let up = send_raw(&shared, "127.0.0.1", port, req.as_bytes());
        assert!(up.resp.is_some());
        // The outer exchange's own outcome, whatever the macro's was.
        assert_eq!(
            up.reusable, expect,
            "outer {outer_path} macro port {macro_port}"
        );
    }
}

/// #1806: during an audit no rule and no jar changes what a check put in,
/// or puts back the cookie a check left out.
#[test]
fn an_audits_payload_stays_and_the_rest_is_refreshed() {
    let shared = Shared::in_memory();
    for cookie in ["sid=new", "track=jar"] {
        let mut jar = shared.session.cookie_jar.lock();
        jar.set_cookie("h", "/", cookie, 0);
    }
    let request = |cookies: &str, token: &str| {
        format!("GET /?token={token}&id=1 HTTP/1.1\r\nHost: h\r\nCookie: {cookies}\r\n\r\n")
            .into_bytes()
    };
    *shared.session.rules.lock() = vec![
        rule("set parameter", "token=rule", &["Scanner"]),
        rule("use cookie jar", "", &["Scanner"]),
    ];
    let sent = |raw: &[u8]| {
        let ctx = std::thread::scope(|s| {
            let ctx = SendContext::capture();
            s.spawn(move || {
                let _carried = ctx.install();
                SendContext::capture()
            })
            .join()
            .unwrap()
        });
        let built = raw;
        let raw = jar_request(&shared, &ctx, "h", false, built);
        let raw = session_request(&shared, &ctx, built, ("h", 80, false), raw).unwrap();
        String::from_utf8(raw.into_owned()).unwrap()
    };
    let _tool = tool_scope("Scanner");
    let base = request("sid=old; track=seen", "old");
    let expect = |cookies: &str, token: &str| String::from_utf8(request(cookies, token)).unwrap();
    {
        let _audit = audit_of(&base);
        for (given, want) in [
            // Nothing changed: all of it is brought up to date.
            (
                ("sid=old; track=seen", "old"),
                ("sid=new; track=jar", "rule"),
            ),
            // A payload, also one that reads as another cookie.
            (("sid=old; track='", "old"), ("sid=new; track='", "rule")),
            (
                ("sid=old; track=a;b;c=d", "old"),
                ("sid=new; track=a;b;c=d", "rule"),
            ),
            (("sid=old; track=seen", "'"), ("sid=new; track=jar", "'")),
            // Left out on purpose.
            (("track=seen", "old"), ("track=jar", "rule")),
        ] {
            assert_eq!(sent(&request(given.0, given.1)), expect(want.0, want.1));
        }
    }
    // Outside an audit (a crawl) the jar and the rules decide.
    assert_eq!(
        sent(&request("track='", "'")),
        expect("track=jar; sid=new", "rule")
    );
}

/// The tracer keeps, while it is on, what each rule did and why one did not
/// act; a closed one keeps nothing.
#[test]
fn the_tracer_tells_what_each_rule_did() {
    let shared = Shared::in_memory();
    let mut off = rule("set header", "X-Off: 1", &["Scanner"]);
    off.enabled = false;
    let other = rule("set header", "X-Other: 1", &["Intruder"]);
    let set = rule("set header", "X-Set: 1", &["Scanner"]);
    let absent = rule("set parameter", "nothing=1", &["Scanner"]);
    (shared.session.rules.lock()).extend([off, other, set, absent]);
    let req = b"GET /a HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    let apply = || {
        apply_session_rules_for(&shared, &SendContext::capture(), "Scanner", req, 80, false)
            .unwrap()
    };
    let tracer = &shared.session.tracer;
    let untraced = apply();
    assert!(tracer.traces().is_empty());

    tracer.set_on(true);
    let out = apply();
    assert_eq!(out, untraced, "the tracer changes nothing");
    let traces = tracer.traces();
    let [trace] = &traces[..] else {
        panic!("{traces:?}")
    };
    assert_eq!(
        (trace.tool.as_str(), &trace.request[..]),
        ("Scanner", &req[..])
    );
    let skipped: Vec<_> = trace.steps.iter().map(|s| s.skipped).collect();
    let (is_off, not_here) = ("the rule is off", "the rule is not for this tool");
    assert_eq!(skipped, [Some(is_off), Some(not_here), None, None]);
    let set = &trace.steps[2];
    assert_eq!(set.request.as_deref(), Some(&out[..]));
    assert!(set.notes[0].contains("set X-Set header"), "{set:?}");
    assert_eq!(trace.steps[3].request, None);

    for _ in 0..session_trace::MAX_TRACES + 5 {
        apply();
    }
    assert_eq!(tracer.traces().len(), session_trace::MAX_TRACES);
}
