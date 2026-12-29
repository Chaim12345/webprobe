//! The retrieval sweep when asking the pages after every single point is
//! over its budget: single-value stores keep the token of every field.

use super::super::tests::lab_serve;
use super::*;
use webprobe_support::sync::Mutex;

type Values = Vec<(String, String)>;

/// Two fields that each keep only the last value sent to them (POST
/// /prefs), each shown on its own page (GET /name, GET /note). A request
/// without the right `csrf` value is refused, and so is one with a foreign
/// Referer when `strict_referer`. Returns the port and the count of page
/// requests.
fn two_slots(strict_referer: bool) -> (u16, Arc<Mutex<usize>>) {
    let reads = Arc::new(Mutex::new(0));
    let counted = reads.clone();
    let slots: Mutex<Values> = Mutex::new(Vec::new());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(listener, move |method, path, raw| {
        let shown = |slot: &str| {
            *counted.lock() += 1;
            let slots = slots.lock();
            let value = slots.iter().find(|(name, _)| name == slot);
            value.map(|(_, v)| v.clone()).unwrap_or_default()
        };
        let body = match (method, path) {
            ("POST", _) => {
                let (head, form) = raw.split_once("\r\n\r\n").unwrap_or((raw, ""));
                let foreign = strict_referer && head.contains("Referer: zwq7");
                let values: Values = form
                    .split('&')
                    .filter_map(|kv| kv.split_once('='))
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect();
                if path == "/prefs" && !foreign && form.contains(CSRF) {
                    *slots.lock() = values;
                }
                String::from("saved")
            }
            ("GET", "/name") => shown("name"),
            ("GET", "/note") => shown("note"),
            _ => String::from("nothing here"),
        };
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    (port, reads)
}

const CSRF: &str = "csrf_token=8f14e45fceea167a5a36dedd4bea2543";

fn item(port: u16, method: &str, path: &str, body: &str) -> webprobe_stored::stored::Item {
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/x-www-form-urlencoded\r\nReferer: http://127.0.0.1:{port}/\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    webprobe_stored::stored::Item {
        entry: HistEntry {
            id: 1,
            method: method.into(),
            host: "127.0.0.1".into(),
            port,
            path: path.into(),
            req_raw: req.clone().into_bytes().into(),
            ..Default::default()
        },
        req,
        host: "127.0.0.1".into(),
        port,
        https: false,
    }
}

/// Sweeps with `budget` and gives the (point, page) pairs found, sorted,
/// and the number of page requests.
fn sweep(budget: usize, strict_referer: bool) -> (Vec<(String, String)>, usize) {
    crate::test_checks();
    let (port, reads) = two_slots(strict_referer);
    let shared = Shared::in_memory();
    let run = shared.scan.run();
    run.stored.open_batch();
    let form = format!("name=ann&note=hi&{CSRF}");
    let owner = item(port, "POST", "/prefs", &form);
    let index = run.stored.add_item(owner.clone());
    for path in ["/name", "/note"] {
        run.stored.add_item(item(port, "GET", path, ""));
    }
    let referer = format!("http://127.0.0.1:{port}/");
    for point in [
        InsertionPoint::new(IpKind::Body, "name", "ann"),
        InsertionPoint::new(IpKind::Body, "note", "hi"),
        InsertionPoint::new(IpKind::Body, "csrf_token", &CSRF["csrf_token=".len()..]),
        InsertionPoint::new(IpKind::Header, "Referer", referer),
        InsertionPoint::new(IpKind::PathFilename(1), "URL path filename", "prefs"),
    ] {
        let token = run.stored.token(index, &point);
        let sent = inject_payload(&owner.req, &point, &token);
        run.stored.note_injection(&token, sent.as_bytes(), None);
    }
    sweep_retrievals_within(&shared, 0, budget);
    let mut found: Vec<_> = run
        .stored
        .pairs()
        .iter()
        .map(|p| (p.point.name.clone(), p.retrieval.entry.path.to_string()))
        .collect();
    found.sort();
    let reads = *reads.lock();
    (found, reads)
}

fn both() -> Vec<(String, String)> {
    vec![
        ("name".into(), "/name".into()),
        ("note".into(), "/note".into()),
    ]
}

/// Five points and two pages: ten page requests for a round per point, two
/// for a round per storing item.
#[test]
fn stored_sweep_per_item_keeps_every_single_slot_token() {
    for strict_referer in [false, true] {
        assert_eq!(sweep(2, strict_referer), (both(), 2));
    }
}

/// Past the budget for a round per item too: the pages are asked once.
#[test]
fn stored_sweep_in_one_round_keeps_every_single_slot_token() {
    for strict_referer in [false, true] {
        assert_eq!(sweep(1, strict_referer), (both(), 2));
    }
}

/// Offsets into an XML body stay right although the tokens differ in length
/// from the values they replace.
#[test]
fn stored_joint_request_places_xml_tokens_by_offset() {
    let body = "<a x=\"1\"><b>two</b><c/></a>";
    let at = |text: &str| body.find(text).unwrap();
    let req = format!(
        "POST /x HTTP/1.1\r\nHost: h\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let attr = IpKind::XmlAttr {
        start: at("1"),
        end: at("1") + 1,
    };
    let text = IpKind::XmlParam {
        start: at("two"),
        end: at("two") + 3,
    };
    let tag = IpKind::XmlTag {
        close: at("/>"),
        end: at("/>") + 2,
    };
    let points = [
        (InsertionPoint::new(attr, "x", "1"), "TOKENONE".to_string()),
        (InsertionPoint::new(text, "b", "two"), "TOKENTWO".into()),
        (InsertionPoint::new(tag, "c", ""), "TOKENTHREE".into()),
    ];
    let joint = joint_request(&req, &points, false);
    let expected = "<a x=\"TOKENONE\"><b>TOKENTWO</b><c>TOKENTHREE</c></a>";
    assert!(joint.ends_with(expected), "{joint}");
    assert!(joint.contains(&format!("Content-Length: {}\r\n", expected.len())));
}
