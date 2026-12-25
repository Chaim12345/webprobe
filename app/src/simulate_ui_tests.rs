use super::*;
use crate::App;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

/// A server on the loopback address that answers every request and keeps
/// what it was asked.
struct Target {
    port: u16,
    asked: Arc<crate::sync::Mutex<Vec<String>>>,
    hits: Arc<AtomicUsize>,
}

impl Target {
    fn start() -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let asked = Arc::new(crate::sync::Mutex::new(Vec::new()));
        let hits = Arc::new(AtomicUsize::new(0));
        let (a, h) = (asked.clone(), hits.clone());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                a.lock().push(head.lines().next().unwrap_or("").to_string());
                h.fetch_add(1, Ordering::SeqCst);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            }
        });
        Self { port, asked, hits }
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

fn recorded_get(id: u64, port: u16, path: &str) -> crate::net::HistEntry {
    crate::net::HistEntry {
        id,
        host: "127.0.0.1".into(),
        port,
        path: path.into(),
        method: "GET".into(),
        status: "200".into(),
        req_raw: format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
            .into_bytes()
            .into(),
        resp_raw: Some(b"HTTP/1.1 200 OK\r\n\r\nok".to_vec().into()),
        ..Default::default()
    }
}

/// Draw the window until `done`, and give what it painted last.
fn frames(app: &mut App, ctx: &egui::Context, done: impl Fn(&App) -> bool) -> String {
    let begun = Instant::now();
    let mut drawn = 0;
    loop {
        let raw = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1200.0, 900.0),
            )),
            ..Default::default()
        };
        let out = ctx.run_ui(raw, |ui| window(app, ui.ctx()));
        let mut texts = String::new();
        for cs in &out.shapes {
            if let egui::epaint::Shape::Text(t) = &cs.shape {
                texts.push_str(t.galley.text());
                texts.push('\n');
            }
        }
        out.drop_without_applying_deltas();
        drawn += 1;
        if drawn >= 3 && (done(app) || begun.elapsed() > Duration::from_secs(20)) {
            return texts;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn planned(app: &App) -> bool {
    (app.eng.simulate.dialog.as_ref()).is_some_and(|d| d.plan.is_some())
}

fn wait_until(what: &str, done: impl Fn() -> bool) {
    let end = Instant::now() + Duration::from_secs(20);
    while !done() {
        assert!(Instant::now() < end, "{what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn it_is_an_engagement_tool_and_opens_its_window() {
    let listed = (crate::engagement::ENGAGEMENT_TOOLS.iter()).any(|(label, tool, _)| {
        *label == LABEL && *tool == crate::engagement::Tool::SimulateTesting
    });
    assert!(listed);
    let mut app = App::new(Shared::in_memory());
    let ctx = egui::Context::default();
    assert_eq!(
        frames(&mut app, &ctx, |_| true),
        "",
        "nothing until it is opened"
    );
    crate::engagement::run_engagement_tool(
        &mut app,
        crate::engagement::Tool::SimulateTesting,
        "http://127.0.0.1:9",
        "/shop",
    );
    let texts = frames(&mut app, &ctx, planned);
    assert!(texts.contains(LABEL), "{texts}");
    assert!(texts.contains("Branch: http://127.0.0.1:9/shop"), "{texts}");
    assert!(!app.eng.simulate.is_running(), "opening sends nothing");
}

#[test]
fn the_window_says_what_it_sends_and_to_which_hosts_before_it_starts() {
    let target = Target::start();
    let mut app = App::new(Shared::in_memory());
    let port = target.port;
    app.shared
        .history
        .push(recorded_get(1, port, "/shop?item=1"));
    app.shared
        .history
        .push(recorded_get(2, port, "/shop/cart?id=2&n=1"));
    app.shared
        .history
        .push(recorded_get(3, port, "/shop/about"));
    let mut post = recorded_get(4, port, "/shop/buy?item=1");
    post.method = "POST".into();
    post.req_raw = format!("POST /shop/buy?item=1 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
        .into_bytes()
        .into();
    app.shared.history.push(post);
    // Another branch of the site is not this one's business.
    app.shared.history.push(recorded_get(5, port, "/admin?x=1"));
    let origin = format!("http://127.0.0.1:{port}");
    let ctx = egui::Context::default();

    // Nothing is in scope yet: nothing to send, and the window says why.
    app.eng.simulate.open_for(&app.shared, &origin, "/shop");
    let texts = frames(&mut app, &ctx, planned);
    assert!(texts.contains("not in the Target scope"), "{texts}");
    assert!(!texts.contains("It sends to:"), "{texts}");
    let d = app.eng.simulate.dialog.as_ref().unwrap();
    assert!(d.plan.as_ref().unwrap().candidates.is_empty());

    app.shared.scope.lock().add_origin(false, "127.0.0.1", port);
    app.eng.simulate.open_for(&app.shared, &origin, "/shop");
    let texts = frames(&mut app, &ctx, planned);
    for said in [
        "It sends to:",
        &format!("{origin}   (2 recorded requests to pick from)"),
        "By method: GET 2",
        "1 another method than GET, HEAD and OPTIONS",
        "1 without a parameter",
        "<i>wptest</i>",
        "Start",
        "The scope is asked again before each request.",
        "\"Simulated testing\"",
    ] {
        assert!(texts.contains(said), "{said} in {texts}");
    }
    let d = app.eng.simulate.dialog.as_ref().unwrap();
    assert!(!d.other_methods, "the tick is off in a new window");
    assert_eq!(target.hits(), 0, "nothing is sent before Start");

    // With the tick, the POST is in, and the window warns.
    let d = app.eng.simulate.dialog.as_mut().unwrap();
    d.other_methods = true;
    d.replan(&app.shared);
    let texts = frames(&mut app, &ctx, planned);
    assert!(texts.contains("POST 1"), "{texts}");
    assert!(texts.contains("It can change or delete"), "{texts}");
    // The tick does not carry over to the next window.
    app.eng.simulate.open_for(&app.shared, &origin, "/shop");
    assert!(!app.eng.simulate.dialog.as_ref().unwrap().other_methods);
    assert_eq!(target.hits(), 0);
}

#[test]
fn a_run_sends_recorded_requests_logs_them_and_stops_with_its_window() {
    let target = Target::start();
    let mut app = App::new(Shared::in_memory());
    let port = target.port;
    app.shared
        .history
        .push(recorded_get(1, port, "/shop?item=1"));
    app.shared.scope.lock().add_origin(false, "127.0.0.1", port);
    let origin = format!("http://127.0.0.1:{port}");
    let ctx = egui::Context::default();
    app.eng.simulate.open_for(&app.shared, &origin, "/");
    frames(&mut app, &ctx, planned);
    let d = app.eng.simulate.dialog.as_mut().unwrap();
    // The shortest wait there is: one second.
    d.gap = (1, 1);
    d.max_requests = 100;
    d.start(&app.shared);
    assert!(app.eng.simulate.is_running());
    wait_until("the first request arrives", || target.hits() >= 1);
    let texts = frames(&mut app, &ctx, |_| true);
    assert!(
        texts.contains("Running:") && texts.contains("Stop"),
        "{texts}"
    );

    // It is the recorded request with another value for its parameter.
    let first = target.asked.lock()[0].clone();
    assert!(first.starts_with("GET /shop?item="), "{first}");
    assert!(
        first.ends_with(" HTTP/1.1") && !first.contains("item=1 "),
        "{first}"
    );

    // The Logger has it, under the tool's own name.
    wait_until("the Logger lists it", || {
        (crate::net::logger_rows(&app.shared).iter()).any(|row| row.tool == sim::TOOL)
    });
    let rows = crate::net::logger_rows(&app.shared);
    let row = rows.iter().find(|row| row.tool == sim::TOOL).unwrap();
    assert!(row.path.starts_with("/shop?item="), "{}", row.path);

    // Closing the window stops the run: no request after the one or two
    // that were on their way.
    let control = app
        .eng
        .simulate
        .dialog
        .as_ref()
        .unwrap()
        .run
        .as_ref()
        .unwrap()
        .control
        .clone();
    app.eng.simulate.dialog = None;
    assert!(control.is_stopped());
    std::thread::sleep(Duration::from_millis(300));
    let after_stop = target.hits();
    std::thread::sleep(Duration::from_millis(2500));
    assert_eq!(target.hits(), after_stop, "nothing is sent after the stop");
    assert!(after_stop <= 3, "{after_stop} requests in about a second");
}

#[test]
fn stop_and_a_project_change_end_the_run() {
    let target = Target::start();
    let mut app = App::new(Shared::in_memory());
    let port = target.port;
    app.shared.history.push(recorded_get(1, port, "/a?x=1"));
    app.shared.scope.lock().add_origin(false, "127.0.0.1", port);
    let origin = format!("http://127.0.0.1:{port}");
    let ctx = egui::Context::default();
    let start = |app: &mut App| {
        app.eng.simulate.open_for(&app.shared, &origin, "/");
        frames(app, &ctx, planned);
        let d = app.eng.simulate.dialog.as_mut().unwrap();
        d.gap = (600, 600);
        d.start(&app.shared);
        let run = d.run.as_ref().unwrap();
        run.control.clone()
    };

    // The Stop button's action: the run ends in the middle of a ten minute
    // wait, and the window says how it ended.
    let hits = target.hits();
    let control = start(&mut app);
    wait_until("a request arrives", || target.hits() > hits);
    control.stop();
    let texts = frames(&mut app, &ctx, |app| !app.eng.simulate.is_running());
    assert!(!app.eng.simulate.is_running());
    assert!(texts.contains("1 request sent. Stopped."), "{texts}");

    // A project change drops the window and with it the run.
    let hits = target.hits();
    let control = start(&mut app);
    wait_until("a request arrives", || target.hits() > hits);
    assert!(!control.is_stopped());
    crate::project_io::clear_session_tools(&mut app);
    assert!(control.is_stopped());
    assert!(app.eng.simulate.dialog.is_none());
    let hits = target.hits();
    std::thread::sleep(Duration::from_millis(1500));
    assert_eq!(target.hits(), hits);
}
