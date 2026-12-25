use std::time::{Duration, Instant};

use eframe::egui;

use super::*;

const KEY: &str = "AKIAIOSFODNN7EXAMPL1";

fn push(shared: &Shared, id: u64, host: &str, path: &str, body: &str) {
    shared.history.push(crate::net::HistEntry {
        id,
        method: "GET".into(),
        host: host.into(),
        port: 443,
        https: true,
        path: path.into(),
        status: "200".into(),
        req_raw: format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n")
            .into_bytes()
            .into(),
        resp_raw: Some(format!("HTTP/1.1 200 OK\r\n\r\n{body}").into_bytes().into()),
        ..Default::default()
    });
}

/// Draw the window until `done` says so (at least three frames: a window
/// is painted from its second); the texts of the last frame.
fn frames(
    app: &mut crate::App,
    ctx: &egui::Context,
    done: impl Fn(&crate::App) -> bool,
) -> Vec<String> {
    let begun = Instant::now();
    let mut drawn = 0;
    loop {
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(1200.0, 900.0));
        let raw = egui::RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        };
        let out = ctx.run_ui(raw, |ui| window(app, ui.ctx()));
        let texts: Vec<String> = out
            .shapes
            .iter()
            .filter_map(|cs| match &cs.shape {
                egui::epaint::Shape::Text(t) => Some(t.galley.text().to_string()),
                _ => None,
            })
            .collect();
        out.drop_without_applying_deltas();
        drawn += 1;
        if drawn >= 3 && (done(app) || begun.elapsed() > Duration::from_secs(15)) {
            return texts;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn has(texts: &[String], part: &str) -> bool {
    texts.iter().any(|t| t.contains(part))
}

#[test]
fn a_run_from_the_window_lists_finds_hidden_until_asked() {
    let mut app = crate::App::new(Shared::in_memory());
    let ctx = egui::Context::default();
    push(
        &app.shared,
        1,
        "a.test",
        "/app/config.js",
        &format!("key = '{KEY}'"),
    );
    push(
        &app.shared,
        2,
        "a.test",
        "/other",
        &format!("key = '{KEY}'"),
    );
    push(
        &app.shared,
        3,
        "b.test",
        "/app/x",
        &format!("key = '{KEY}'"),
    );
    assert!(
        crate::engagement::ENGAGEMENT_TOOLS
            .iter()
            .any(|(label, ..)| *label == "Find sensitive data")
    );
    assert!(
        frames(&mut app, &ctx, |_| true).is_empty(),
        "closed until opened"
    );
    app.eng.sensitive.open_for("https://a.test", "/app/");
    let texts = frames(&mut app, &ctx, |_| true);
    assert!(has(&texts, "Run over https://a.test/app/"), "{texts:?}");
    assert!(
        has(&texts, "0 finds") && has(&texts, "Run on new traffic"),
        "{texts:?}"
    );

    // The branch only.
    let shared = app.shared.clone();
    app.eng.sensitive.start_run(&shared);
    let texts = frames(&mut app, &ctx, |app| app.eng.sensitive.last.is_some());
    let summary = app.eng.sensitive.last.clone().unwrap();
    assert_eq!((summary.exchanges, summary.new_matches), (1, 1));
    assert!(has(&texts, "1 new find in 1 exchange with"), "{texts:?}");
    assert!(
        has(&texts, "AKIA************MPL1") && !has(&texts, KEY),
        "{texts:?}"
    );
    assert!(has(&texts, "https://a.test/app/config.js"), "{texts:?}");
    assert_eq!(app.shared.issues.lock().len(), 1);

    // Everything, shown in full.
    app.eng.sensitive.branch = None;
    app.eng.sensitive.reveal = true;
    app.eng.sensitive.start_run(&shared);
    let texts = frames(&mut app, &ctx, |app| app.eng.sensitive.last.is_some());
    assert!(
        has(&texts, "Run over the history") && has(&texts, "3 finds"),
        "{texts:?}"
    );
    assert!(has(&texts, KEY), "{texts:?}");
    let (list, _) = sensitive::matches(&app.shared);
    assert_eq!(
        list_text(&list[..1], false),
        "AWS access key id\thttps://a.test/app/config.js\tResponse body\tAKIA************MPL1"
    );
}

#[test]
fn a_changed_list_is_checked_in_the_background_and_a_bad_pattern_is_not_kept() {
    let mut app = crate::App::new(Shared::in_memory());
    let ctx = egui::Context::default();
    app.eng.sensitive.open_for("", "");
    app.eng.sensitive.tab = 1;
    let texts = frames(&mut app, &ctx, |_| true);
    assert!(has(&texts, "The built-in list."), "{texts:?}");
    assert!(
        has(&texts, "Add as a new rule") && has(&texts, "AWS access key id"),
        "{texts:?}"
    );

    let shared = app.shared.clone();
    let before = sensitive::revision(&shared);
    // A pattern too large to compile: refused, and the window goes on being drawn meanwhile.
    let mut list = sensitive::current(&shared).rules().into_owned();
    list.push(Rule::new("huge", "(?:a{1000}){1000}"));
    app.eng.sensitive.save(&shared, list);
    let texts = frames(&mut app, &ctx, |app| !app.eng.sensitive.saving.is_running());
    assert!(
        has(
            &texts,
            "Not saved: rule \"huge\": the pattern is too large once compiled"
        ),
        "{texts:?}"
    );
    assert_eq!(sensitive::revision(&shared), before, "nothing was changed");
    assert!(sensitive::current(&shared).rules.is_none());

    // A good one is kept, and the list is the project's own from then on.
    let mut list = sensitive::current(&shared).rules().into_owned();
    let count = list.len();
    list.push(Rule::new("Internal host", r"\b[a-z0-9-]+\.corp\.example\b"));
    app.eng.sensitive.save(&shared, list);
    let texts = frames(&mut app, &ctx, |app| !app.eng.sensitive.saving.is_running());
    assert!(has(&texts, "Saved."), "{texts:?}");
    assert!(has(&texts, &format!("{} rules", count + 1)), "{texts:?}");
    assert!(!has(&texts, "The built-in list."), "{texts:?}");
    assert_eq!(
        sensitive::current(&shared).rules.as_ref().unwrap().len(),
        count + 1
    );
}

#[test]
fn the_switches_are_the_project_s_and_new_traffic_is_read_once_switched_on() {
    let mut app = crate::App::new(Shared::in_memory());
    let ctx = egui::Context::default();
    app.eng.sensitive.open_for("", "");
    let shared = app.shared.clone();
    sensitive::store(&shared).update(|s| s.live = true);
    sensitive::follow_new_traffic(&shared);
    push(&shared, 1, "a.test", "/late", &format!("key = '{KEY}'"));
    let texts = frames(&mut app, &ctx, |app| sensitive::matches(&app.shared).1 == 1);
    assert!(has(&texts, "1 find"), "{texts:?}");
    assert!(has(&texts, "AKIA************MPL1"), "{texts:?}");
    // What a saved project gets.
    let section = sensitive::current(&shared);
    assert!(section.live && !section.in_scope_only && !section.no_issues);
    assert!(
        section.rules.is_none(),
        "the built-in list is not written into every project"
    );
}
