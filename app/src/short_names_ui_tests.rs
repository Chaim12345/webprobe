use std::io::{Read, Write};
use std::sync::atomic::{AtomicUsize, Ordering};

use eframe::egui;

use super::*;

/// A server on 127.0.0.1 that gives away the short names of three files in
/// `/files/`, as IIS does: 404 when a wildcard pattern matches one, 400
/// when it matches none. It counts what it is asked.
fn server() -> (u16, Arc<AtomicUsize>) {
    const SHORT: [&str; 3] = ["WEBCON~1.BAK", "ADMINI~1", "SECRET~1.TXT"];
    fn wild(p: &[u8], n: &[u8]) -> bool {
        match p.split_first() {
            None => n.is_empty(),
            Some((b'*', rest)) => (0..=n.len()).any(|i| wild(rest, &n[i..])),
            Some((b'?', rest)) => !n.is_empty() && wild(rest, &n[1..]),
            Some((c, rest)) => n.first() == Some(c) && wild(rest, &n[1..]),
        }
    }
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let asked = Arc::new(AtomicUsize::new(0));
    let count = asked.clone();
    webprobe_core::util::spawn_contained("short-names-ui-server", move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let count = count.clone();
            webprobe_core::util::spawn_contained("short-names-ui-conn", move || {
                let mut request = Vec::new();
                let mut buf = [0u8; 4096];
                while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut buf) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => request.extend_from_slice(&buf[..n]),
                    }
                }
                count.fetch_add(1, Ordering::SeqCst);
                let text = String::from_utf8_lossy(&request).into_owned();
                let target = text.split_whitespace().nth(1).unwrap_or("");
                let path = webprobe_core::util::url_decode(target).to_ascii_uppercase();
                let pattern = path
                    .strip_prefix("/FILES/")
                    .and_then(|rest| rest.split('/').next())
                    .unwrap_or("");
                let asks =
                    pattern.contains('~') && (pattern.contains('*') || pattern.contains('?'));
                let status =
                    if asks && !SHORT.iter().any(|n| wild(pattern.as_bytes(), n.as_bytes())) {
                        "400 Bad Request"
                    } else {
                        "404 Not Found"
                    };
                let _ = s.write_all(
                    format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .as_bytes(),
                );
            });
        }
    });
    (port, asked)
}

/// Draw the app's engagement windows until `done` says so or ten seconds
/// pass; the texts of the last frame.
fn frames(
    app: &mut crate::App,
    ctx: &egui::Context,
    done: impl Fn(&crate::App) -> bool,
) -> Vec<String> {
    let begun = std::time::Instant::now();
    // A window is laid out on its first frame and painted from the second.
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
        if drawn >= 3 && (done(app) || begun.elapsed() > Duration::from_secs(10)) {
            return texts;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn the_window_opens_on_the_folder_of_the_branch() {
    let mut state = State::default();
    for (branch, want) in [
        ("", "https://h.test/"),
        ("/", "https://h.test/"),
        ("/app/admin/", "https://h.test/app/admin/"),
        ("/app/page.aspx?id=1", "https://h.test/app/"),
    ] {
        state.open_for("https://h.test", branch);
        assert_eq!(state.dialog.as_ref().unwrap().url, want, "{branch:?}");
    }
    let d = state.dialog.as_ref().unwrap();
    assert_eq!((d.max_requests, d.threads, d.delay_ms), (10_000, 8, 0));
    assert!(
        crate::engagement::ENGAGEMENT_TOOLS
            .iter()
            .any(|(label, ..)| *label == "List IIS short names")
    );
}

#[test]
fn a_run_from_the_window_lists_names_and_keeps_to_the_target_scope() {
    let (port, asked) = server();
    let mut app = crate::App::new(Shared::in_memory());
    let ctx = egui::Context::default();
    let origin = format!("http://127.0.0.1:{port}");
    app.eng.short_names.open_for(&origin, "/files/page.aspx");
    let texts = frames(&mut app, &ctx, |_| true);
    assert!(texts.iter().any(|t| t == "Start"), "{texts:?}");
    assert!(
        texts
            .iter()
            .any(|t| t.contains("checked against the Target scope")),
        "{texts:?}"
    );

    // Start, as the button does; paused at once, so the window shows it.
    let d = app.eng.short_names.dialog.as_mut().unwrap();
    start(app.shared.clone(), d);
    let control = d.job.as_ref().unwrap().control.clone();
    control.pause();
    let texts = frames(&mut app, &ctx, |_| true);
    assert!(
        texts.iter().any(|t| t == "Paused") && texts.iter().any(|t| t == "Resume"),
        "{texts:?}"
    );
    control.resume();
    let texts = frames(&mut app, &ctx, |app| {
        app.eng
            .short_names
            .dialog
            .as_ref()
            .is_some_and(|d| d.result.is_some())
    });
    let d = app.eng.short_names.dialog.as_ref().unwrap();
    let done = d.result.as_ref().unwrap().as_ref().unwrap();
    let found: Vec<&str> = done.names.iter().map(|n| n.name.as_str()).collect();
    assert_eq!(found, ["ADMINI~1", "SECRET~1.TXT", "WEBCON~1.BAK"]);
    // A busy machine can lose a request on its way; the run counts it.
    let arrived = asked.load(Ordering::SeqCst);
    assert!(
        (done.sent - done.failed..=done.sent).contains(&arrived),
        "{arrived} of {} arrived, {} failed",
        done.sent,
        done.failed
    );
    assert!(
        texts
            .iter()
            .any(|t| t.starts_with("IIS short names are given away")),
        "{texts:?}"
    );
    assert!(
        texts.iter().any(|t| t == "/files/WEBCON~1.BAK"),
        "{texts:?}"
    );
    assert!(texts.iter().any(|t| t == "Copy names"), "{texts:?}");

    // With the folder excluded from the Target scope nothing is sent.
    let before = asked.load(Ordering::SeqCst);
    app.shared
        .scope
        .lock()
        .add_url(&format!("{origin}/files/"), false);
    let out = list(
        app.shared.clone(),
        &format!("{origin}/files/"),
        &ShortNameConfig::default(),
        &Control::new(),
    );
    assert!(matches!(out, Err(ShortNameError::OutOfScope(_))), "{out:?}");
    assert_eq!(asked.load(Ordering::SeqCst), before);
}

#[test]
fn closing_the_window_stops_its_run() {
    let (port, _) = server();
    let mut app = crate::App::new(Shared::in_memory());
    app.eng
        .short_names
        .open_for(&format!("http://127.0.0.1:{port}"), "/files/");
    let d = app.eng.short_names.dialog.as_mut().unwrap();
    d.delay_ms = 50;
    start(app.shared.clone(), d);
    let job = d.job.as_ref().unwrap();
    let (control, out) = (job.control.clone(), job.out.clone());
    app.eng.short_names.dialog = None;
    assert!(control.stopped());
    let begun = std::time::Instant::now();
    while out.lock().is_none() && begun.elapsed() < Duration::from_secs(10) {
        std::thread::sleep(Duration::from_millis(10));
    }
    let done = out.lock().take().expect("the run ended").unwrap();
    assert_eq!(done.stopped.as_deref(), Some("Stopped"));
    assert!(
        done.sent < 20,
        "{} requests after the window closed",
        done.sent
    );
}
