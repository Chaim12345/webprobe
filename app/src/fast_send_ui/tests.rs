//! The window, drawn and clicked, with a loopback site.

use std::io::{Read, Write};
use std::time::{Duration, Instant};

use eframe::egui;
use webprobe_core::fast_send;

use super::{OPEN_LABEL, START_LABEL, sort_order};
use crate::{App, net};

/// `/found` exists, nothing else does.
fn site() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut s in listener.incoming().flatten() {
            let mut buf = [0u8; 4096];
            let n = s.read(&mut buf).unwrap_or(0);
            let status = if buf[..n].starts_with(b"GET /found ") {
                "200 OK"
            } else {
                "404 Not Found"
            };
            let _ = s.write_all(
                format!("HTTP/1.1 {status}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                    .as_bytes(),
            );
        }
    });
    port
}

type Painted = Vec<(String, egui::Pos2)>;

fn frame(ctx: &egui::Context, app: &mut App, events: Vec<egui::Event>) -> Painted {
    let raw = egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(
            egui::Pos2::ZERO,
            egui::vec2(1800.0, 1000.0),
        )),
        events,
        ..Default::default()
    };
    let out = ctx.run_ui(raw, |ui| crate::ui::intruder(app, ui));
    let texts = out
        .shapes
        .iter()
        .filter_map(|cs| match &cs.shape {
            egui::epaint::Shape::Text(t) => Some((
                t.galley.text().to_string(),
                t.visual_bounding_rect().center(),
            )),
            _ => None,
        })
        .collect();
    out.drop_without_applying_deltas();
    texts
}

fn click(ctx: &egui::Context, app: &mut App, label: &str) {
    let texts = frame(ctx, app, Vec::new());
    let at = texts
        .iter()
        .find(|(t, _)| t == label)
        .unwrap_or_else(|| panic!("{label:?} is not painted: {texts:?}"))
        .1;
    frame(ctx, app, vec![egui::Event::PointerMoved(at)]);
    for pressed in [true, false] {
        let press = egui::Event::PointerButton {
            pos: at,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: Default::default(),
        };
        frame(ctx, app, vec![press]);
    }
    // A window sizes itself in its first frames.
    for _ in 0..3 {
        frame(ctx, app, Vec::new());
    }
}

fn app_for(port: u16) -> App {
    let mut app = App::new(net::Shared::in_memory());
    app.proj.load_failed = true;
    app.tab = crate::ui::Tab::Intruder;
    app.intr.target = format!("http://127.0.0.1:{port}");
    app.intr.req = "GET /§x§ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".into();
    app.intr.sets = vec!["one\nfound\ntwo".into()];
    app
}

#[test]
fn the_tabs_payloads_are_sent_and_the_answer_that_differs_is_marked() {
    let port = site();
    let mut app = app_for(port);
    let url = format!("http://127.0.0.1:{port}/");
    assert!(app.shared.scope.lock().add_url(&url, true));
    let ctx = egui::Context::default();
    frame(&ctx, &mut app, Vec::new());
    click(&ctx, &mut app, OPEN_LABEL);
    assert!(app.intr.x.fast.open);
    click(&ctx, &mut app, START_LABEL);
    let until = Instant::now() + Duration::from_secs(20);
    let run = loop {
        assert!(
            Instant::now() < until,
            "it did not start: {}",
            app.intr.x.fast.error
        );
        frame(&ctx, &mut app, Vec::new());
        if let Some(run) = fast_send::current(&app.shared) {
            break run;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    assert!(run.wait(Duration::from_secs(20)));
    frame(&ctx, &mut app, Vec::new());
    let texts = frame(&ctx, &mut app, Vec::new());
    let has = |want: &str| texts.iter().any(|(t, _)| t == want);
    assert!(has("found") && has("Yes"), "{texts:?}");
    assert!(
        texts
            .iter()
            .any(|(t, _)| t.starts_with("Finished: 6 requests sent")),
        "{texts:?}"
    );
    assert_eq!(app.intr.x.fast.results.order.len(), 6);
}

#[test]
fn a_run_without_a_scope_says_what_to_do() {
    let mut app = app_for(9);
    let ctx = egui::Context::default();
    frame(&ctx, &mut app, Vec::new());
    click(&ctx, &mut app, OPEN_LABEL);
    click(&ctx, &mut app, START_LABEL);
    let until = Instant::now() + Duration::from_secs(20);
    while app.intr.x.fast.error.is_empty() {
        assert!(Instant::now() < until, "no error was shown");
        frame(&ctx, &mut app, Vec::new());
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        app.intr
            .x
            .fast
            .error
            .contains("add the target to the scope")
    );
    assert!(fast_send::current(&app.shared).is_none());
}

#[test]
fn rows_sort_by_a_column_and_stay_in_number_order_within_it() {
    let row = |number, status| {
        std::sync::Arc::new(fast_send::Row {
            number,
            payload: String::new(),
            status,
            length: 0,
            ms: 0,
            different: false,
            gate: 0,
            connection: 1,
            note: String::new(),
            request: Default::default(),
            response: Default::default(),
        })
    };
    let rows = [row(3, 404), row(1, 200), row(2, 404)];
    let mut order = vec![0, 1, 2];
    sort_order(&mut order, &rows, (usize::MAX, false));
    assert_eq!(order, [1, 2, 0]);
    sort_order(&mut order, &rows, (2, true));
    assert_eq!(order, [1, 2, 0]);
    sort_order(&mut order, &rows, (2, false));
    assert_eq!(order, [0, 2, 1]);
}
