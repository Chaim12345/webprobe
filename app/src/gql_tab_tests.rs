//! UI tests of the GraphQL tab.

use super::*;
use crate::msgpane::{PaneState, editable_pane, message_pane, pretty_body};

fn request(body: &str) -> String {
    format!(
        "POST /graphql HTTP/1.1\r\nHost: h.test\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

/// One frame; the texts painted.
fn frame(ctx: &egui::Context, mut draw: impl FnMut(&mut Ui)) -> Vec<String> {
    let raw = egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(
            egui::Pos2::ZERO,
            egui::vec2(900.0, 700.0),
        )),
        ..Default::default()
    };
    let out = ctx.run_ui(raw, |ui| {
        egui::CentralPanel::default().show(ui, |ui| draw(ui));
    });
    let texts = out
        .shapes
        .iter()
        .filter_map(|cs| match &cs.shape {
            egui::epaint::Shape::Text(t) => Some(t.galley.text().to_string()),
            _ => None,
        })
        .collect();
    out.drop_without_applying_deltas();
    texts
}

#[test]
fn the_tab_shows_the_query_laid_out_and_leaves_an_unedited_message_alone() {
    let ctx = egui::Context::default();
    let original = request(r#"{"query":"query A{a{b}}","variables":{"n":1}}"#);
    let mut text = original.clone();
    let mut st = PaneState {
        view: 3,
        ..Default::default()
    };
    let mut painted = Vec::new();
    for _ in 0..3 {
        painted = frame(&ctx, |ui| {
            assert!(!editable_pane(
                ui, "gql", "Request", &mut text, &mut st, 650.0
            ));
        });
    }
    assert_eq!(st.view, 3);
    assert!(painted.iter().any(|t| t == "GraphQL"), "{painted:?}");
    assert!(
        painted
            .iter()
            .any(|t| t == "query A {\n  a {\n    b\n  }\n}"),
        "{painted:?}"
    );
    assert_eq!(text, original);
}

#[test]
fn a_request_without_graphql_has_no_tab() {
    let ctx = egui::Context::default();
    let message = request(r#"{"query":"shoes"}"#);
    let mut st = PaneState {
        view: 3,
        ..Default::default()
    };
    let painted = frame(&ctx, |ui| {
        message_pane(
            ui,
            "gql_ro",
            "Request",
            Some(message.as_bytes()),
            &mut st,
            false,
            650.0,
        );
    });
    assert_eq!(st.view, 0);
    assert!(!painted.iter().any(|t| t == "GraphQL"), "{painted:?}");
}

#[test]
fn an_edit_is_written_to_the_carrier_and_undoing_it_restores_the_bytes() {
    let original = request(r#"{"query":"query A{a}", "variables":{"n":1}}"#);
    let mut text = original.clone();
    let mut editor = Editor::new(&original, pretty_body).unwrap();
    editor.now.variables = "{\n  \"n\": 2\n}".into();
    assert!(editor.write_back(&mut text));
    assert_eq!(
        text,
        request(r#"{"query":"query A{a}", "variables":{"n":2}}"#)
    );
    editor.now.variables = "{".into();
    assert!(!editor.write_back(&mut text));
    assert!(editor.error.is_some());
    editor.now = editor.view.shown.clone();
    assert!(editor.write_back(&mut text));
    assert_eq!(text, original);
}

#[test]
fn a_message_is_looked_at_once() {
    let message = request(r#"{"query":"{ a }"}"#);
    let mut slot = None;
    assert!(Slot::update(&mut slot, &message, pretty_body));
    slot.as_mut().unwrap().editor.as_mut().unwrap().now.query = "typed".into();
    assert!(Slot::update(&mut slot, &message, pretty_body));
    assert_eq!(
        slot.as_ref().unwrap().editor.as_ref().unwrap().now.query,
        "typed"
    );
    assert!(!Slot::update(&mut slot, &request("{}"), pretty_body));
}
