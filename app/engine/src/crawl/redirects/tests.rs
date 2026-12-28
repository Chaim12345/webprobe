use super::*;
use crate::crawl_confine::Forwarded;

fn sent(method: &str, path: &str, body: &str) -> Forwarded {
    Forwarded {
        method: method.into(),
        url: format!("http://t:81{path}"),
        headers: vec![("X-Sent".into(), path.into())],
        body: body.into(),
        answer: None,
    }
}

fn redirect(status: &str, location: &str, request: Forwarded) -> Redirect {
    let resp = format!("HTTP/1.1 {status} x\r\nLocation: {location}\r\n\r\n");
    Redirect::of(request, resp.as_bytes()).unwrap()
}

fn told(method: &str, path: &str, body: Option<&str>) -> SeenRequest {
    SeenRequest::for_test(
        method,
        &format!("http://t:81{path}"),
        body.map(str::to_string),
    )
}

fn lines(seen: &[SeenRequest]) -> Vec<String> {
    seen.iter()
        .map(|r| {
            let body = r.body.as_deref().unwrap_or("-");
            format!(
                "{} {} {body}",
                r.method,
                r.url.trim_start_matches("http://t:81")
            )
        })
        .collect()
}

#[test]
fn the_answer_tells_where_a_redirect_leads() {
    let to = |status, location, method| {
        let got = redirect(status, location, sent(method, "/a/form?x=1", "k=v"));
        (got.method, got.to)
    };
    let at = |path: &str| crate::crawled_pages::row_address(false, "t", 81, path);
    assert_eq!(to("302", "/note", "POST"), ("GET".into(), at("/note")));
    assert_eq!(to("303", "done", "PUT"), ("GET".into(), at("/a/done")));
    assert_eq!(to("307", "/note#x", "POST"), ("POST".into(), at("/note")));
    assert_eq!(to("302", "/note", "PUT"), ("PUT".into(), at("/note")));
    let none = |resp: &str| Redirect::of(sent("GET", "/", ""), resp.as_bytes());
    assert_eq!(none("HTTP/1.1 200 OK\r\nLocation: /x\r\n\r\n"), None);
    assert_eq!(none("HTTP/1.1 302 Found\r\n\r\n"), None);
}

#[test]
fn a_form_that_led_elsewhere_is_put_back_at_its_own_address() {
    let mut seen = vec![
        told("GET", "/address", None),
        told("POST", "/note", Some("street=a")),
        told("GET", "/style.css", None),
    ];
    let left = put_back(
        &mut seen,
        1,
        vec![redirect(
            "302",
            "/note",
            sent("POST", "/address", "street=a"),
        )],
    );
    assert!(left.is_empty(), "{left:?}");
    assert_eq!(
        lines(&seen),
        [
            "GET /address -",
            "POST /address street=a",
            "GET /note -",
            "GET /style.css -"
        ]
    );
    assert_eq!(seen[1].headers, [("X-Sent".into(), "/address".into())]);
}

#[test]
fn every_redirect_on_the_way_is_put_back() {
    let mut seen = vec![told("POST", "/c", Some("k=v")), told("GET", "/z", None)];
    let left = put_back(
        &mut seen,
        0,
        vec![
            redirect("307", "/b", sent("POST", "/a", "k=v")),
            redirect("302", "/z", sent("GET", "/y", "")),
            redirect("302", "/c", sent("POST", "/b", "k=v")),
        ],
    );
    assert!(left.is_empty(), "{left:?}");
    assert_eq!(
        lines(&seen),
        [
            "POST /a k=v",
            "POST /b k=v",
            "GET /c -",
            "GET /y -",
            "GET /z -"
        ]
    );
}

#[test]
fn a_script_is_told_with_the_last_method_and_the_first_body() {
    let mut seen = vec![
        told("GET", "/result", None),
        told("GET", "/result", Some("k=v")),
    ];
    let to_result = redirect("303", "/result", sent("POST", "/api", "k=v"));
    assert!(put_back(&mut seen, 0, vec![to_result]).is_empty());
    assert_eq!(
        lines(&seen),
        ["GET /result -", "POST /api k=v", "GET /result -"]
    );
}

#[test]
fn a_way_back_to_the_first_address_is_put_back() {
    let mut seen = vec![told("POST", "/note", Some("k=v"))];
    let to_itself = redirect("302", "/note", sent("POST", "/note", "k=v"));
    assert!(put_back(&mut seen, 0, vec![to_itself]).is_empty());
    assert_eq!(lines(&seen), ["POST /note k=v", "GET /note -"]);
    let mut seen = vec![told("GET", "/page", None)];
    let there_and_back = vec![
        redirect("302", "/auth", sent("GET", "/page", "")),
        redirect("302", "/page", sent("GET", "/auth", "")),
    ];
    assert!(put_back(&mut seen, 0, there_and_back).is_empty());
    assert_eq!(lines(&seen), ["GET /page -", "GET /auth -", "GET /page -"]);
}

#[test]
fn what_the_browser_told_itself_is_not_put_back_again() {
    let whole = [
        told("POST", "/address", Some("street=a")),
        told("GET", "/note", None),
    ];
    let mut seen = whole.to_vec();
    let to_note = redirect("302", "/note", sent("POST", "/address", "street=a"));
    assert!(put_back(&mut seen, 0, vec![to_note.clone()]).is_empty());
    assert_eq!(lines(&seen), lines(&whole));
    // The same form sent before, with other values, is another request.
    let mut seen = vec![
        told("POST", "/address", Some("street=")),
        told("POST", "/note", Some("street=a")),
    ];
    assert!(put_back(&mut seen, 0, vec![to_note]).is_empty());
    assert_eq!(
        lines(&seen),
        [
            "POST /address street=",
            "POST /address street=a",
            "GET /note -"
        ]
    );
}

#[test]
fn a_redirect_waits_for_the_report_of_its_end() {
    let to_note = redirect("302", "/note", sent("POST", "/address", "street=a"));
    let mut seen = vec![told("GET", "/address", None)];
    let left = put_back(&mut seen, 0, vec![to_note.clone()]);
    assert_eq!(left, [to_note]);
    seen.push(told("POST", "/note", Some("street=a")));
    assert!(put_back(&mut seen, 1, left).is_empty());
    assert_eq!(
        lines(&seen),
        ["GET /address -", "POST /address street=a", "GET /note -"]
    );
}
