//! The Authorization view, drawn and clicked, with a loopback site.

use std::io::{Read, Write};
use std::time::{Duration, Instant};

use eframe::egui;
use webprobe_core::authz::{self, follow};

use crate::authz_view::{FOLLOW_LABEL, SUB_TAB, parse_ids};
use crate::{App, net};

/// Answers the admin session only.
fn site() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut s in listener.incoming().flatten() {
            let mut buf = [0u8; 4096];
            let n = s.read(&mut buf).unwrap_or(0);
            let status = if String::from_utf8_lossy(&buf[..n]).contains("sid=admin-session") {
                "200 OK"
            } else {
                "401 Unauthorized"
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
    crate::authz_view::settle(&mut app.target.authz, &app.shared, ctx);
    let out = ctx.run_ui(raw, |ui| super::authz_tab(app, ui));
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

fn click(ctx: &egui::Context, app: &mut App, label: &str) -> Painted {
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
    frame(ctx, app, Vec::new())
}

#[test]
fn switching_on_lists_proxied_requests_with_verdicts_and_a_cell_opens_its_messages() {
    let port = site();
    let mut app = App::new(net::Shared::in_memory());
    app.proj.load_failed = true;
    app.tab = crate::ui::Tab::Target;
    app.target.sub = SUB_TAB;
    assert!(
        app.shared
            .scope
            .lock()
            .add_url(&format!("http://127.0.0.1:{port}/"), true)
    );
    let (wake, woken) = std::sync::mpsc::channel();
    app.shared.set_waker(std::sync::Arc::new(move || {
        let _ = wake.send(());
    }));
    let ctx = egui::Context::default();
    frame(&ctx, &mut app, Vec::new());
    assert!(!follow::status(&app.shared).enabled, "off by default");
    click(&ctx, &mut app, FOLLOW_LABEL);
    assert!(follow::status(&app.shared).enabled);

    let request = format!(
        "GET /admin HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: sid=admin-session\r\n\r\n"
    );
    app.shared.push_history(net::HistEntry {
        id: 1,
        method: "GET".into(),
        host: "127.0.0.1".into(),
        port,
        path: "/admin".into(),
        req_raw: request.into_bytes().into(),
        resp_raw: Some(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
                .to_vec()
                .into(),
        ),
        ..Default::default()
    });
    let deadline = Instant::now() + Duration::from_secs(20);
    while authz::current(&app.shared).rows.is_empty() {
        assert!(Instant::now() < deadline, "the request was not replayed");
        // The engine wakes the front end when a row is kept.
        let _ = woken.recv_timeout(Duration::from_millis(50));
    }
    let texts = frame(&ctx, &mut app, Vec::new());
    let texts = if texts.iter().any(|(t, _)| t == "401 Refused") {
        texts
    } else {
        frame(&ctx, &mut app, Vec::new())
    };
    assert!(texts.iter().any(|(t, _)| t == "401 Refused"), "{texts:?}");
    assert!(texts.iter().any(|(t, _)| t == "No credential"), "{texts:?}");

    {
        use crate::authz_view::{EXPORT_LABEL, EXPORTS};
        let _queue = crate::save_as::TEST_ASKED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        click(&ctx, &mut app, EXPORT_LABEL);
        click(&ctx, &mut app, EXPORTS[0].0);
        let files = crate::save_as::take_asked();
        assert_eq!(files.len(), 1);
        let text = String::from_utf8_lossy(&files[0].1);
        assert!(text.contains(",Refused,401,"), "{text}");
        frame(&ctx, &mut app, Vec::new());
    }

    click(&ctx, &mut app, "401 Refused");
    let none = authz::current(&app.shared).rows[0].cells[0]
        .exchange
        .as_ref()
        .map(|e| e.id);
    assert_eq!(app.target.authz.sel, none);
    let texts = frame(&ctx, &mut app, Vec::new());
    for want in ["Request", "Response", "Send to Repeater"] {
        assert!(texts.iter().any(|(t, _)| t == want), "{want}: {texts:?}");
    }
    // Repeater starts with a tab of its own.
    let tabs = app.shared.repeaters.lock().len();
    click(&ctx, &mut app, "Send to Repeater");
    let reps = app.shared.repeaters.lock();
    assert_eq!(reps.len(), tabs + 1);
    let sent = &reps[tabs].request;
    assert!(sent.starts_with("GET /admin "), "{sent}");
    assert!(!sent.contains("Cookie"), "{sent}");
    drop(reps);

    follow::set_enabled(&app.shared, false).unwrap();
}

#[test]
fn the_identity_editor_opens_the_login_and_adds_a_rule() {
    use crate::authz_session_ui::{ADD_RULE, BUTTON, KEEP_LABEL};
    let mut app = App::new(net::Shared::in_memory());
    app.proj.load_failed = true;
    app.tab = crate::ui::Tab::Target;
    app.target.sub = SUB_TAB;
    let ctx = egui::Context::default();
    frame(&ctx, &mut app, Vec::new());
    click(&ctx, &mut app, "Add identity");
    click(&ctx, &mut app, BUTTON);
    // A new window is measured in one frame and painted in the next.
    frame(&ctx, &mut app, Vec::new());
    click(&ctx, &mut app, KEEP_LABEL);
    click(&ctx, &mut app, ADD_RULE);
    let held = authz::current(&app.shared).identities.clone();
    assert!(held[0].keep_login);
    assert_eq!(held[0].rules.len(), 1);

    click(&ctx, &mut app, crate::authz_session_ui::REMOVE_HINT);
    frame(
        &ctx,
        &mut app,
        vec![egui::Event::Text("role, debug".into())],
    );
    let key = |pressed| egui::Event::Key {
        key: egui::Key::Enter,
        physical_key: None,
        pressed,
        repeat: false,
        modifiers: Default::default(),
    };
    frame(&ctx, &mut app, vec![key(true), key(false)]);
    frame(&ctx, &mut app, Vec::new());
    let held = authz::current(&app.shared).identities.clone();
    assert_eq!(held[0].remove_params, ["role", "debug"]);
}

/// #1873: half a name or cookie is not used for traffic.
#[test]
fn a_typed_identity_counts_when_its_field_is_left() {
    let mut app = App::new(net::Shared::in_memory());
    app.proj.load_failed = true;
    app.tab = crate::ui::Tab::Target;
    app.target.sub = SUB_TAB;
    let ctx = egui::Context::default();
    frame(&ctx, &mut app, Vec::new());
    click(&ctx, &mut app, "Add identity");
    let name = |app: &App| authz::current(&app.shared).identities[0].name.clone();
    assert_eq!(name(&app), "user 1");
    click(&ctx, &mut app, "user 1");
    for typed in ["X", "Y"] {
        frame(&ctx, &mut app, vec![egui::Event::Text(typed.into())]);
        frame(&ctx, &mut app, Vec::new());
        assert_eq!(name(&app), "user 1", "still typing");
    }
    let enter = |pressed| egui::Event::Key {
        key: egui::Key::Enter,
        physical_key: None,
        pressed,
        repeat: false,
        modifiers: Default::default(),
    };
    frame(&ctx, &mut app, vec![enter(true), enter(false)]);
    frame(&ctx, &mut app, Vec::new());
    assert!(name(&app).contains("XY"), "{}", name(&app));
}

/// What a refusal looks like counts when its field is left; one that cannot
/// be read is explained and the last good one stays.
#[test]
fn a_typed_refusal_rule_counts_on_enter_and_a_wrong_one_is_explained() {
    use crate::authz_view::REFUSAL_HINT;
    let mut app = App::new(net::Shared::in_memory());
    app.proj.load_failed = true;
    app.tab = crate::ui::Tab::Target;
    app.target.sub = SUB_TAB;
    let ctx = egui::Context::default();
    frame(&ctx, &mut app, Vec::new());
    let rule = |app: &App| authz::current(&app.shared).refused_if.clone();
    let enter = |ctx: &egui::Context, app: &mut App| {
        let key = |pressed| egui::Event::Key {
            key: egui::Key::Enter,
            physical_key: None,
            pressed,
            repeat: false,
            modifiers: Default::default(),
        };
        frame(ctx, app, vec![key(true), key(false)]);
        frame(ctx, app, Vec::new())
    };
    click(&ctx, &mut app, REFUSAL_HINT);
    frame(
        &ctx,
        &mut app,
        vec![egui::Event::Text("status == 200".into())],
    );
    frame(&ctx, &mut app, Vec::new());
    assert_eq!(rule(&app), "", "still typing");
    enter(&ctx, &mut app);
    assert_eq!(rule(&app), "status == 200");

    click(&ctx, &mut app, "status == 200");
    let end = egui::Event::Key {
        key: egui::Key::End,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers: Default::default(),
    };
    frame(&ctx, &mut app, vec![end]);
    frame(&ctx, &mut app, vec![egui::Event::Text(" AND".into())]);
    let texts = enter(&ctx, &mut app);
    assert_eq!(rule(&app), "status == 200", "the last good one");
    assert!(
        texts.iter().any(|(t, _)| t.starts_with("Not applied")),
        "{texts:?}"
    );
    assert!(texts.iter().any(|(t, _)| t == "status == 200 AND"));

    // Set elsewhere (an agent) meanwhile: that wins over what is typed.
    authz::set_refused_if(&app.shared, "length < 300").unwrap();
    frame(&ctx, &mut app, Vec::new());
    let texts = frame(&ctx, &mut app, Vec::new());
    assert!(texts.iter().any(|(t, _)| t == "length < 300"), "{texts:?}");
    assert!(!texts.iter().any(|(t, _)| t.starts_with("Not applied")));
    assert_eq!(rule(&app), "length < 300");
}

/// The live replay filter counts on Enter too, and is not the refusal rule.
#[test]
fn a_typed_live_filter_counts_on_enter() {
    let mut app = App::new(net::Shared::in_memory());
    app.proj.load_failed = true;
    app.tab = crate::ui::Tab::Target;
    app.target.sub = SUB_TAB;
    let ctx = egui::Context::default();
    frame(&ctx, &mut app, Vec::new());
    click(&ctx, &mut app, crate::authz_view::LIVE_HINT);
    let rule = "method == \"GET\"";
    let typed = egui::Event::Text(rule.into());
    frame(&ctx, &mut app, vec![typed]);
    frame(&ctx, &mut app, Vec::new());
    assert_eq!(authz::current(&app.shared).follow_if, "", "still typing");
    let enter = |pressed| egui::Event::Key {
        key: egui::Key::Enter,
        physical_key: None,
        pressed,
        repeat: false,
        modifiers: Default::default(),
    };
    frame(&ctx, &mut app, vec![enter(true), enter(false)]);
    frame(&ctx, &mut app, Vec::new());
    let now = authz::current(&app.shared);
    assert_eq!((&*now.follow_if, &*now.refused_if), (rule, ""));
}

#[test]
fn history_item_numbers_and_ranges_are_read() {
    assert_eq!(parse_ids("3, 5-7"), Some(vec![3, 5, 6, 7]));
    assert_eq!(parse_ids("7-5"), None);
    assert_eq!(parse_ids("a"), None);
    assert_eq!(parse_ids(" "), None);
}

/// The box is what live replay goes by, whoever set it, and the runs when it
/// was the user.
#[test]
fn the_state_changing_box_shows_what_is_in_force() {
    use crate::authz_view::STATE_LABEL;
    let mut app = App::new(net::Shared::in_memory());
    app.proj.load_failed = true;
    app.tab = crate::ui::Tab::Target;
    app.target.sub = SUB_TAB;
    let ctx = egui::Context::default();
    frame(&ctx, &mut app, Vec::new());
    let on = |app: &App| follow::status(&app.shared).include_state_changing;
    click(&ctx, &mut app, STATE_LABEL);
    assert!(on(&app));
    click(&ctx, &mut app, STATE_LABEL);
    assert!(!on(&app));
    // Switched on elsewhere (an agent), a click on the box takes it off.
    follow::set_include_state_changing(&app.shared, true);
    click(&ctx, &mut app, STATE_LABEL);
    assert!(!on(&app));
    // What an agent's call allows for its own origins is shown, is not taken
    // for the user's runs, and ends with that replay.
    let runs = |app: &App| crate::authz_view::options(&app.shared).include_state_changing;
    follow::enable_within(&app.shared, std::sync::Arc::new(|_: &str| false), true).unwrap();
    let note = crate::authz_view::AGENT_STATE_NOTE;
    let texts = frame(&ctx, &mut app, Vec::new());
    assert!(texts.iter().any(|(t, _)| t == note), "{texts:?}");
    assert!(on(&app) && !runs(&app));
    click(&ctx, &mut app, STATE_LABEL);
    assert!(!on(&app));
    click(&ctx, &mut app, STATE_LABEL);
    assert!(on(&app) && runs(&app), "the user's own tick");
    click(&ctx, &mut app, crate::authz_view::FOLLOW_LABEL);
    assert!(!follow::status(&app.shared).enabled);
    assert!(!on(&app) && !runs(&app));
    // It is not carried over to another project.
    follow::set_include_state_changing(&app.shared, true);
    authz::replace(&app.shared, Default::default());
    assert!(!on(&app));
}
