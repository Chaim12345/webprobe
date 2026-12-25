//! #1709: the TLS column of the Proxy's HTTP history shows the protocol
//! agreed with a row's server, and the cipher suite in a tooltip.

use crate::{App, net, theme};
use eframe::egui;

/// Each painted text with the middle of where it is.
type Painted = Vec<(String, egui::Pos2)>;

fn frame(ctx: &egui::Context, app: &mut App, events: Vec<egui::Event>) -> Painted {
    fn walk(shape: &egui::Shape, out: &mut Painted) {
        match shape {
            egui::Shape::Text(t) => out.push((
                t.galley.text().to_string(),
                t.visual_bounding_rect().center(),
            )),
            egui::Shape::Vec(shapes) => shapes.iter().for_each(|s| walk(s, out)),
            _ => {}
        }
    }
    let raw = egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(
            egui::Pos2::ZERO,
            egui::vec2(1800.0, 1000.0),
        )),
        events,
        ..Default::default()
    };
    let out = ctx.run_ui(raw, |ui| {
        egui::CentralPanel::default().show(ui, |ui| super::history::proxy_history(app, ui));
    });
    let mut texts = Painted::new();
    out.shapes.iter().for_each(|cs| walk(&cs.shape, &mut texts));
    out.drop_without_applying_deltas();
    texts
}

fn row(id: u64, host: &str, port: u16, https: bool) -> net::HistEntry {
    net::HistEntry {
        id,
        method: "GET".into(),
        host: host.into(),
        port,
        https,
        path: format!("/{id}"),
        status: "200".into(),
        req_raw: format!("GET /{id} HTTP/1.1\r\nHost: {host}\r\n\r\n")
            .into_bytes()
            .into(),
        resp_raw: Some(b"HTTP/1.1 200 OK\r\n\r\nok".to_vec().into()),
        ..Default::default()
    }
}

#[test]
fn the_tls_column_shows_the_protocol_and_its_tooltip_the_suite() {
    let mut app = App::new(net::Shared::in_memory());
    // A server a connection of this session reached over an old suite, one
    // nothing is known of (a project opened again), and a plain one.
    app.shared.history.push(row(1, "old.test", 443, true));
    app.shared.history.push(row(2, "unseen.test", 443, true));
    app.shared.history.push(row(3, "plain.test", 80, false));
    net::tls_seen::note(&app.shared, "old.test", 443, "TLS 1.0, RC4-SHA".into());

    let ctx = egui::Context::default();
    ctx.all_styles_mut(|s| {
        s.interaction.tooltip_delay = 0.0;
        s.interaction.show_tooltips_only_when_still = false;
    });
    let mut texts = Painted::new();
    for _ in 0..4 {
        texts = frame(&ctx, &mut app, Vec::new());
    }
    let count = |texts: &Painted, text: &str| texts.iter().filter(|(t, _)| t == text).count();
    assert_eq!(count(&texts, "TLS 1.0"), 1, "{texts:?}");
    // The server nothing is known of keeps the tick; the plain row has none.
    assert_eq!(count(&texts, theme::icon::CHECK), 1, "{texts:?}");
    assert!(
        !texts.iter().any(|(t, _)| t.contains("RC4-SHA")),
        "the suite is not in the cell: {texts:?}"
    );

    // The pointer over the cell: the suite, and what it is.
    let cell = texts.iter().find(|(t, _)| t == "TLS 1.0").unwrap().1;
    frame(&ctx, &mut app, vec![egui::Event::PointerMoved(cell)]);
    for _ in 0..30 {
        texts = frame(&ctx, &mut app, Vec::new());
    }
    assert_eq!(count(&texts, "TLS 1.0, RC4-SHA"), 1, "{texts:?}");
    assert!(
        texts
            .iter()
            .any(|(t, _)| t.contains("last connection to this")),
        "{texts:?}"
    );

    // Over another cell of the same row there is no such tooltip.
    let method = texts
        .iter()
        .find(|(t, at)| t == "GET" && (at.y - cell.y).abs() < 4.0)
        .expect("the row's method")
        .1;
    frame(&ctx, &mut app, vec![egui::Event::PointerMoved(method)]);
    for _ in 0..30 {
        texts = frame(&ctx, &mut app, Vec::new());
    }
    assert_eq!(count(&texts, "TLS 1.0, RC4-SHA"), 0, "{texts:?}");
}
