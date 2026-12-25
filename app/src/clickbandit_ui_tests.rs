use super::*;
use crate::App;

fn response(headers: &str) -> crate::net::HistEntry {
    crate::net::HistEntry {
        id: 1,
        host: "app.local".into(),
        port: 8080,
        path: "/account?tab=1".into(),
        method: "GET".into(),
        status: "200".into(),
        resp_raw: Some(
            format!("HTTP/1.1 200 OK\r\n{headers}\r\n<p>hi</p>")
                .into_bytes()
                .into(),
        ),
        ..Default::default()
    }
}

/// What the window paints, after a few frames.
fn painted(app: &mut App) -> String {
    let ctx = egui::Context::default();
    let mut texts = String::new();
    for _ in 0..3 {
        let raw = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1200.0, 900.0),
            )),
            ..Default::default()
        };
        let out = ctx.run_ui(raw, |ui| window(app, ui.ctx()));
        texts.clear();
        for cs in &out.shapes {
            if let egui::epaint::Shape::Text(t) = &cs.shape {
                texts.push_str(t.galley.text());
                texts.push('\n');
            }
        }
        out.drop_without_applying_deltas();
    }
    texts
}

#[test]
fn nothing_is_drawn_until_the_menu_opens_it() {
    let mut app = App::new(crate::net::Shared::in_memory());
    assert!(!app.eng.clickbandit.is_open());
    assert_eq!(painted(&mut app), "");
    app.eng.clickbandit.open();
    let texts = painted(&mut app);
    for said in [
        "WebProbe Clickbandit",
        "Stop clicks from acting on the page while recording",
        "Sandbox the frame",
        "Copy script",
        "Save script",
        "Can the target be framed?",
        "Nothing is sent.",
    ] {
        assert!(texts.contains(said), "{said} in {texts}");
    }
    // The sandbox permissions show only with the sandbox on.
    assert!(!texts.contains("allow-forms"));
    app.eng.clickbandit.dialog.as_mut().unwrap().options.sandbox = true;
    assert!(painted(&mut app).contains("allow-same-origin"));
}

#[test]
fn opening_again_keeps_what_was_chosen() {
    let mut state = State::default();
    state.open();
    state.dialog.as_mut().unwrap().options.block_clicks = false;
    state.open();
    assert!(!state.dialog.as_ref().unwrap().options.block_clicks);
}

#[test]
fn typed_addresses_are_matched_as_the_history_lists_them() {
    let got = |url| origin_and_path(url);
    let pair = |o: &str, p: &str| Some((o.to_string(), p.to_string()));
    assert_eq!(got("https://a.example"), pair("https://a.example", "/"));
    assert_eq!(
        got(" HTTPS://a.example:443/x?y=1#top "),
        pair("https://a.example", "/x?y=1")
    );
    assert_eq!(
        got("http://a.example:80?q"),
        pair("http://a.example", "/?q")
    );
    assert_eq!(
        got("http://a.example:8080/"),
        pair("http://a.example:8080", "/")
    );
    assert_eq!(got("a.example/x"), None);
    assert_eq!(got("ftp://a.example/"), None);
    assert_eq!(got("http:///x"), None);
}

#[test]
fn the_check_reads_the_newest_response_in_the_history() {
    let shared = crate::net::Shared::in_memory();
    let url = "http://app.local:8080/account?tab=1";
    let (text, refused) = check(&shared, url);
    assert!(text.contains("no response for this address"), "{text}");
    assert!(!refused);

    shared.history.push(response("Content-Type: text/html\r\n"));
    let (text, refused) = check(&shared, url);
    assert!(text.contains("let other sites frame this page"), "{text}");
    assert!(!refused);

    // The page starts to send the header: the newer response counts.
    let mut newer = response("X-Frame-Options: DENY\r\n");
    newer.id = 2;
    shared.history.push(newer);
    let (text, refused) = check(&shared, url);
    assert!(text.contains("X-Frame-Options: DENY"), "{text}");
    assert!(refused);

    // Another page of the site is another matter.
    let (text, _) = check(&shared, "http://app.local:8080/other");
    assert!(text.contains("no response for this address"), "{text}");
    let (text, _) = check(&shared, "app.local");
    assert!(text.contains("starting with http://"), "{text}");
}

#[test]
fn a_clickjacking_issue_opens_the_window_for_its_page() {
    assert!(offered_for("Frameable response (potential Clickjacking)"));
    assert!(offered_for("Content security policy: allows clickjacking"));
    assert!(!offered_for("Cross-site scripting (reflected)"));

    let shared = crate::net::Shared::in_memory();
    shared.history.push(response("Content-Type: text/html\r\n"));
    let mut state = State::default();
    // An issue keeps the host and the path without the query.
    state.open_for_issue(&shared, "app.local", "/account");
    let d = state.dialog.as_ref().unwrap();
    assert_eq!(d.url, "http://app.local:8080/account?tab=1");
    let (text, refused) = d.checked.as_ref().unwrap();
    assert!(text.contains("let other sites frame this page"), "{text}");
    assert!(!refused);

    // Nothing in the history: the address is a guess, and the window says
    // that it has no response to read.
    state.open_for_issue(&shared, "gone.local", "/x");
    let d = state.dialog.as_ref().unwrap();
    assert_eq!(d.url, "https://gone.local/x");
    assert!(d.checked.as_ref().unwrap().0.contains("no response"));
}

/// The names this module offers the tool for are names the scanner gives.
#[test]
fn the_offered_issues_are_issues_the_scanner_reports() {
    for name in ISSUES {
        assert!(
            webprobe_core::scan::is_burp_issue(name),
            "{name} is not an issue name"
        );
    }
}
