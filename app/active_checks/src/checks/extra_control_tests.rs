//! #1834: the extra checks for in-band SSRF, NoSQL injection and
//! cross-site WebSocket hijacking against harmless servers that used to be
//! reported, each beside vulnerable ones that must still be.

use super::*;
use std::io::{Read, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// A loopback server that answers each connection's one request (its whole
/// text) with what `answer` returns, then waits for the client to close.
fn serve(answer: impl Fn(&str) -> Vec<u8> + Send + Sync + 'static) -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let answer = Arc::new(answer);
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            let answer = answer.clone();
            std::thread::spawn(move || {
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    let n = s.read(&mut buf).unwrap_or(0);
                    raw.extend_from_slice(&buf[..n]);
                    let text = String::from_utf8_lossy(&raw);
                    let whole = text.split_once("\r\n\r\n").is_some_and(|(head, body)| {
                        let length = head
                            .lines()
                            .find_map(|l| l.strip_prefix("Content-Length: "))
                            .and_then(|v| v.parse().ok())
                            .unwrap_or(0);
                        body.len() >= length
                    });
                    if n == 0 || whole {
                        break;
                    }
                }
                let _ = s.write_all(&answer(&String::from_utf8_lossy(&raw)));
                let _ = s.read(&mut buf);
            });
        }
    });
    port
}

fn page(status: &str, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// The scan context for `req`, with its original response and extra checks on.
fn context(port: u16, req: &str) -> ScanCtx {
    let shared = Arc::new(crate::net::Shared::in_memory());
    shared.scan_cfg.extra_checks.store(true, Ordering::SeqCst);
    let mut cx = timing_gate_tests::ctx(&shared, port);
    cx.req = req.replace("HOST", &cx.host_hdr);
    cx.parts = util::parse_http(cx.req.as_bytes());
    cx.entry.path = req.split(' ').nth(1).unwrap().to_string();
    cx
}

/// The names of the insertion points `check` reports on `req`.
fn points_reported(check: &dyn PointCheck, port: u16, req: &str) -> Vec<String> {
    let mut cx = context(port, req);
    cx.baseline = Arc::new(Baseline {
        resp: cx.send(cx.req.as_bytes()),
        raw: Vec::new(),
        body: String::new(),
        elapsed_ms: 0,
    });
    let points = audit_points(&cx.req, &Default::default());
    let mut found = Vec::new();
    for (idx, ip) in points.iter().enumerate() {
        if check.applies_to(ip) {
            let mut run = PointRun {
                idx,
                ip,
                sqli_reported: false,
                cmd_reported: false,
                xpath_reported: false,
                in_script_or_attribute: false,
            };
            let before = cx.shared.issues.lock().len();
            check.run(&cx, &mut ScanState::default(), &mut run);
            if cx.shared.issues.lock().len() > before {
                found.push(ip.name.clone());
            }
        }
    }
    found
}

const ABOUT: &str = "GET /?page=about HTTP/1.1\r\nHost: HOST\r\n\r\n";
const HOME: &str = "<h1>Home</h1>\n<p>Welcome to the example shop, open all day.</p>";
const ROBOTS: &str = "User-agent: *\nDisallow: /private-area\n";

/// `/?page=X`: `about` is a page of its own, a URL is what `on_url` gives
/// for it, and any other request gets the home page, or `/robots.txt` when
/// the site has one.
fn site(robots: bool, on_url: fn(&str) -> Vec<u8>) -> u16 {
    serve(move |req| {
        let path = req.split(' ').nth(1).unwrap_or("/");
        let value = util::url_decode(path.split_once("page=").map_or("", |(_, v)| v));
        if value == "about" {
            page("200 OK", "<h1>About us</h1>")
        } else if value.starts_with("http") {
            on_url(&value)
        } else if path != "/robots.txt" {
            page("200 OK", HOME)
        } else if robots {
            page("200 OK", ROBOTS)
        } else {
            page("404 Not Found", "none")
        }
    })
}

#[test]
fn a_page_shown_for_any_unknown_value_is_not_ssrf() {
    let port = site(false, |_| page("200 OK", HOME));
    assert!(points_reported(&SsrfInBand, port, ABOUT).is_empty());
}

#[test]
fn a_page_the_server_fetched_is_ssrf() {
    let port = site(false, |url| {
        if url.contains("127.0.0.1") {
            page("200 OK", HOME)
        } else {
            page("502 Bad Gateway", "could not fetch")
        }
    });
    assert_eq!(points_reported(&SsrfInBand, port, ABOUT), ["page"]);
    // A fetcher that shows the home page when a fetch fails.
    let port = site(true, |url| {
        if url.contains("127.0.0.1") {
            page("200 OK", ROBOTS)
        } else {
            page("200 OK", HOME)
        }
    });
    assert_eq!(points_reported(&SsrfInBand, port, ABOUT), ["page"]);
}

const LOGIN: &str = "POST /login HTTP/1.1\r\nHost: HOST\r\nContent-Type: application/json\r\nContent-Length: 34\r\n\r\n{\"username\":\"alice\",\"password\":\"x\"}";

fn json_points(answer: impl Fn(&str) -> Vec<u8> + Send + Sync + 'static) -> Vec<String> {
    let req = LOGIN.replace(
        "Content-Length: 34",
        &format!(
            "Content-Length: {}",
            LOGIN.split("\r\n\r\n").nth(1).unwrap().len()
        ),
    );
    points_reported(&NoSqlInjection, serve(answer), &req)
}

#[test]
fn json_answers_that_change_by_themselves_are_not_nosql_injection() {
    let found = json_points(|_| {
        let id = util::rnd_id(12);
        page(
            "401 Unauthorized",
            &format!(r#"{{"error":"invalid credentials","requestId":"{id}"}}"#),
        )
    });
    assert!(found.is_empty(), "random id: {found:?}");
    // Two servers behind a balancer that takes them in turn.
    let turn = AtomicUsize::new(0);
    let found = json_points(move |_| {
        let server = turn.fetch_add(1, Ordering::SeqCst) % 2;
        page(
            "401 Unauthorized",
            &format!(r#"{{"error":"invalid credentials","server":{server}}}"#),
        )
    });
    assert!(found.is_empty(), "balancer: {found:?}");
}

#[test]
fn a_json_operator_that_reaches_the_query_is_nosql_injection() {
    // A login it bypasses, and a search that lists everything.
    let found = json_points(|req| {
        if req.contains(r#""password":{"$ne""#) {
            page("200 OK", r#"{"profile":"alice"}"#)
        } else {
            page("401 Unauthorized", r#"{"error":"invalid credentials"}"#)
        }
    });
    assert_eq!(found, ["password"]);
    // The same with an id of its own in every answer.
    let found = json_points(|req| {
        let id = util::rnd_id(12);
        let rows = if req.contains(r#""username":{"$ne""#) {
            r#""count":2,"rows":["bob","carol"]"#
        } else {
            r#""count":0,"rows":[]"#
        };
        page("200 OK", &format!(r#"{{{rows},"requestId":"{id}"}}"#))
    });
    assert_eq!(found, ["username"]);
}

fn form_points(
    path: &str,
    body: &str,
    answer: impl Fn(&str) -> Vec<u8> + Send + Sync + 'static,
) -> Vec<String> {
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: HOST\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    points_reported(&NoSqlInjection, serve(answer), &req)
}

/// A login that looks the user up with what it is given and compares the
/// password itself, and takes a JSON body as well as a form.
fn lookup_login(req: &str) -> Vec<u8> {
    if req.contains(r#""userName":{"$ne""#) {
        page("200 OK", "<p>Invalid password</p>")
    } else {
        page("200 OK", "<p>Invalid username</p>")
    }
}

#[test]
fn a_form_login_that_takes_a_json_operator_is_nosql_injection() {
    let form = "userName=ann&password=a+b%26c&_csrf=";
    assert_eq!(form_points("/login", form, lookup_login), ["userName"]);
}

#[test]
fn a_form_is_sent_as_json_only_when_it_is_a_login() {
    // A server that reads forms alone answers every JSON body alike.
    let form = "userName=ann&password=x";
    let found = form_points("/login", form, |_| {
        page("200 OK", "<p>Invalid username</p>")
    });
    assert!(found.is_empty(), "forms only: {found:?}");
    // A sign-up and a change of password could store what they are sent, and
    // a form with no password is no login.
    let sent = Arc::new(AtomicUsize::new(0));
    for (path, body) in [
        ("/signup", "userName=ann&password=x"),
        ("/account", "userName=ann&password=x&passwordRepeat=x"),
        ("/search", "userName=ann"),
    ] {
        let seen = sent.clone();
        form_points(path, body, move |req| {
            if req.contains("Content-Type: application/json") {
                seen.fetch_add(1, Ordering::SeqCst);
            }
            lookup_login(req)
        });
    }
    assert_eq!(sent.load(Ordering::SeqCst), 0);
}

const ABOUT_ME: &str = "GET /me HTTP/1.1\r\nHost: HOST\r\nCookie: session=alice\r\n\r\n";

/// The severity JSONP is reported with by a server whose `/me` wraps
/// `data(signed_in)` in the callback it is given, if `wraps`.
fn jsonp_severity(wraps: bool, data: fn(bool) -> &'static str) -> Option<String> {
    let port = serve(move |req| {
        let body = data(req.contains("Cookie: session=alice"));
        let callback = req
            .split_once("callback=")
            .and_then(|(_, rest)| rest.split([' ', '&']).next());
        let (kind, body) = match callback {
            Some(name) if wraps => ("text/javascript", format!("/**/ {name}({body});")),
            _ => ("application/json", body.to_string()),
        };
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    });
    let mut cx = context(port, ABOUT_ME);
    cx.baseline = Arc::new(Baseline {
        resp: cx.send(cx.req.as_bytes()),
        raw: Vec::new(),
        body: String::new(),
        elapsed_ms: 0,
    });
    JsonpCallback.run(&cx);
    let issues = cx.shared.issues.lock();
    issues.iter().next().map(|i| i.sev.to_string())
}

#[test]
fn an_endpoint_that_wraps_the_users_data_in_a_callback_is_reported() {
    let own = |signed_in: bool| {
        if signed_in {
            r#"{"mail":"alice@a.test"}"#
        } else {
            "{}"
        }
    };
    assert_eq!(jsonp_severity(true, own).as_deref(), Some("medium"));
    // Data anybody gets is only noted, and JSON alone is nothing.
    let open = |_: bool| r#"{"version":1}"#;
    assert_eq!(jsonp_severity(true, open).as_deref(), Some("info"));
    assert_eq!(jsonp_severity(false, own), None);
}

const SOCKET: &str = "GET /ws HTTP/1.1\r\nHost: HOST\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: abc\r\nSec-WebSocket-Version: 13\r\nCookie: session=alice\r\n\r\n";

/// Whether a socket whose first message is `greeting(signed_in)` is
/// reported; None refuses the handshake.
fn socket_reported(greeting: impl Fn(bool) -> Option<String> + Send + Sync + 'static) -> bool {
    let port = serve(
        move |req| match greeting(req.contains("Cookie: session=alice")) {
            None => page("403 Forbidden", "sign in first"),
            Some(text) => {
                let mut out = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n".to_vec();
                out.extend_from_slice(&crate::net::ws_frame(0x81, text.as_bytes(), false));
                out
            }
        },
    );
    let cx = context(port, SOCKET);
    CrossSiteWebSocketHijacking.run(&cx);
    !cx.shared.issues.lock().is_empty()
}

#[test]
fn a_public_socket_whose_greeting_changes_by_itself_is_not_hijackable() {
    // Socket.IO's open packet.
    assert!(!socket_reported(|_| {
        let id = util::rnd_id(20);
        Some(format!(r#"0{{"sid":"{id}","pingInterval":25000}}"#))
    }));
    // A clock that moves on between the second and the third connection.
    let opened = AtomicUsize::new(0);
    assert!(!socket_reported(move |_| {
        let time = opened.fetch_add(1, Ordering::SeqCst) / 2;
        Some(format!(r#"{{"serverTime":{time}}}"#))
    }));
}

#[test]
fn a_socket_that_depends_on_the_cookies_is_hijackable() {
    assert!(socket_reported(|signed_in| {
        Some(if signed_in { "hello alice" } else { "sign in" }.to_string())
    }));
    // The user's own data beside an id that is new each time.
    assert!(socket_reported(|signed_in| {
        let user = if signed_in { r#""alice""# } else { "null" };
        let id = util::rnd_id(20);
        Some(format!(r#"{{"user":{user},"nonce":"{id}"}}"#))
    }));
    // Nothing to compare, but refused without the cookies.
    assert!(socket_reported(|signed_in| {
        signed_in.then(|| util::rnd_id(20))
    }));
}

/// Whether usernames are reported on a login that crawled as "alice", whom
/// the application does not have, by a server that answers with `answer`.
fn usernames_told_apart(answer: impl Fn(&str) -> Vec<u8> + Send + Sync + 'static) -> bool {
    let body = LOGIN.split("\r\n\r\n").nth(1).unwrap();
    let req = LOGIN.replace(
        "Content-Length: 34",
        &format!("Content-Length: {}", body.len()),
    );
    let cx = context(serve(answer), &req);
    UsernameEnumeration.run(&cx);
    let issues = cx.shared.issues.lock();
    issues.iter().any(|i| i.name == UsernameEnumeration.issue())
}

#[test]
fn a_login_that_knows_admin_tells_which_accounts_exist() {
    assert!(usernames_told_apart(|req| {
        let known = req.contains("\"admin\"");
        page(
            "200 OK",
            if known {
                "Invalid password"
            } else {
                "Invalid username"
            },
        )
    }));
}

#[test]
fn a_login_that_treats_every_name_alike_is_not_reported() {
    assert!(!usernames_told_apart(|_| page("200 OK", "Invalid login")));
    // "user", which is tried too, is a part of the message.
    assert!(!usernames_told_apart(|_| {
        page("200 OK", "Invalid username or password")
    }));
    // Shows the name, and a number of its own for each request.
    assert!(!usernames_told_apart(|req| {
        let name = req.split("\"username\":\"").nth(1).unwrap_or_default();
        let name = name.split('"').next().unwrap_or_default();
        let text = format!(
            "Wrong password for user {name} ({:016x})",
            rand::random::<u64>()
        );
        page("200 OK", &text)
    }));
    // Has had enough tries with one of the names.
    assert!(!usernames_told_apart(|req| {
        let text = if req.contains("\"admin\"") {
            "Too many attempts, try again later"
        } else {
            "Invalid login"
        };
        page("200 OK", text)
    }));
    // Locks everybody out after five tries.
    let tries = AtomicUsize::new(0);
    assert!(!usernames_told_apart(move |_| {
        if tries.fetch_add(1, Ordering::SeqCst) < 5 {
            page("200 OK", "Invalid login")
        } else {
            page("200 OK", "Too many attempts")
        }
    }));
    // Wants names of six letters or more.
    assert!(!usernames_told_apart(|req| {
        let name = req.split("\"username\":\"").nth(1).unwrap_or_default();
        let letters = name.split('"').next().unwrap_or_default().len();
        page(
            "200 OK",
            if letters < 6 {
                "Name too short"
            } else {
                "Invalid login"
            },
        )
    }));
}

#[test]
fn an_error_page_in_the_answer_to_a_probe_is_reported_once_per_page() {
    const TRACE: &str = "java.lang.NullPointerException\n\tat com.shop.Cart.add(Cart.java:12)";
    let port = serve(|req| {
        let failed = req.contains("page=%27");
        let body = if failed { TRACE } else { HOME };
        let mut answer = page("200 OK", body);
        let head = b"HTTP/1.1 200 OK\r\n".len();
        answer.splice(head..head, *b"Content-Type: text/html\r\n");
        answer
    });
    let mut cx = context(port, ABOUT);
    let usual = cx.send(cx.req.as_bytes()).unwrap();
    cx.baseline = Arc::new(Baseline {
        resp: Some(usual.clone()),
        raw: usual,
        body: String::new(),
        elapsed_ms: 0,
    });
    for value in ["%27", "%27%27"] {
        cx.send(
            cx.req
                .replace("page=about", &format!("page={value}"))
                .as_bytes(),
        );
    }
    let issues = cx.shared.issues.lock();
    let names: Vec<&str> = issues.iter().map(|i| i.name.as_str()).collect();
    assert_eq!(names, ["Java stack trace disclosed in response"]);
}

/// `/track/X`: the orders for which `this.id == 'X'` holds, evaluated as
/// JavaScript, or those that hold a word of X.
fn orders(evaluates: bool) -> u16 {
    serve(move |req| {
        let path = req.split(' ').nth(1).unwrap_or("/");
        let value = util::url_decode(path.rsplit('/').next().unwrap_or(""));
        let own = value.split('\'').next().unwrap_or("");
        let found = match &value[own.len()..] {
            _ if !evaluates => value.matches(char::is_numeric).count(),
            "" | "'||[0]=='" | "'||[1]=='2" => 1,
            "'||[]=='" | "'||[1]=='1" => 3,
            _ => return page("400 Bad Request", "Wrong Param"),
        };
        page("200 OK", &format!("{found} orders for {value}"))
    })
}

const TRACK: &str = "GET /track/7 HTTP/1.1\r\nHost: HOST\r\n\r\n";

#[test]
fn an_expression_the_server_evaluates_is_reported_without_a_wait() {
    let check = time_checks::ServerSideJsInjection;
    assert_eq!(points_reported(&check, orders(true), TRACK).len(), 1);
    assert!(points_reported(&check, orders(false), TRACK).is_empty());
}

/// The same condition in the argument of a GraphQL call: tried in a query, and
/// not in a mutation, where "or true" would write to every record.
#[test]
fn an_or_true_condition_is_not_put_into_a_mutation() {
    for (kind, tried) in [("query", true), ("mutation", false)] {
        let seen = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let log = seen.clone();
        let port = serve(move |req| {
            log.lock().unwrap().push(req.to_string());
            let sent = req.split_once("\r\n\r\n").map_or("", |(_, body)| body);
            let value = sent.split_once("id:\\\"").map_or("", |(_, v)| v);
            let value = value.split("\\\"").next().unwrap_or("");
            let found = match value {
                "7" | "7'||[0]=='" | "7'||[1]=='2" => 1,
                "7'||[]=='" | "7'||[1]=='1" => 3,
                _ => return page("400 Bad Request", "Wrong Param"),
            };
            page("200 OK", &format!("{found} orders"))
        });
        let body = format!(r#"{{"query":"{kind}{{order(id:\"7\"){{total}}}}"}}"#);
        let req = format!(
            "POST /graphql HTTP/1.1\r\nHost: HOST\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let found = points_reported(&time_checks::ServerSideJsInjection, port, &req);
        assert_eq!(!found.is_empty(), tried, "{kind}: {found:?}");
        let seen = seen.lock().unwrap();
        assert_eq!(seen.iter().any(|r| r.contains("||[]==")), tried, "{kind}");
    }
}
