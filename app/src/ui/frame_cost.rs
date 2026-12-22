//! What a frame of each tab costs with a full project. A report to run by
//! hand, not a check:
//! `cargo test -p webprobe --release --bin webprobe frame_cost -- --ignored --nocapture`.

use super::*;

const HISTORY: u64 = 20_000;

fn full_app() -> App {
    let shared = net::Shared::in_memory();
    shared.history.extend((1..=HISTORY).map(|id| {
        let host = format!("host{}.example.com", id % 25);
        let path = format!("/api/v{}/folder{}/item{id}", id % 3, id % 40);
        let body = format!("{{\"id\":{id},\"text\":\"{}\"}}", "word ".repeat(400));
        net::HistEntry {
            id,
            ts: id,
            method: "GET".into(),
            port: 443,
            https: true,
            status: "200".into(),
            resp_len: body.len(),
            req_raw: format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nCookie: a=b\r\n\r\n")
                .into_bytes()
                .into(),
            resp_raw: Some(
                format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{body}")
                    .into_bytes()
                    .into(),
            ),
            host,
            path,
            ..Default::default()
        }
    }));
    let issues = (1..=2_000u64).map(|id| crate::scan::ScanIssue {
        id,
        sev: ["high", "medium", "low", "info"][id as usize % 4].into(),
        name: format!("Issue type {}", id % 30),
        host: format!("host{}.example.com", id % 25),
        path: format!("/api/v{}/folder{}/item{id}", id % 3, id % 40),
        confidence: "Firm".into(),
        detail: "Some detail. ".repeat(40),
        ..Default::default()
    });
    shared.issues.lock().extend(issues);
    let large = "x".repeat(100_000);
    for id in 0..300 {
        shared.organizer().lock().add_with_service(
            &format!("GET /{id}"),
            "a note",
            "GET / HTTP/1.1\r\nHost: a.test\r\n\r\n",
            &format!("HTTP/1.1 200 OK\r\n\r\n{large}"),
            id,
            "a.test",
            443,
            true,
        );
    }
    let mut app = App::new(shared);
    for _ in 0..40 {
        app.comparer.push_bytes(large.as_bytes());
    }
    app.hist.sel = Some(HISTORY);
    app.target.node = Some(("https://host1.example.com".into(), "/".into()));
    app
}

#[test]
#[ignore = "prints timings; not an assertion"]
fn frame_cost() {
    let mut app = full_app();
    let ctx = egui::Context::default();
    let frame = |app: &mut App| {
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1440.0, 900.0));
        let raw = egui::RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        };
        let t = std::time::Instant::now();
        net::sync_logger(&app.shared);
        let mut out = ctx.run_ui(raw, |ui| show(app, ui));
        let build = t.elapsed();
        let shapes = std::mem::take(&mut out.shapes);
        let (n, scale) = (shapes.len(), out.pixels_per_point);
        let t = std::time::Instant::now();
        std::hint::black_box(ctx.tessellate(shapes, scale));
        let mesh = t.elapsed();
        out.drop_without_applying_deltas();
        (build.as_secs_f64() * 1e3, mesh.as_secs_f64() * 1e3, n)
    };
    println!("tab                  first ms  build ms  worst ms   mesh ms  shapes");
    let tabs = [
        ("Dashboard", Tab::Dashboard, 0),
        ("Target", Tab::Target, 0),
        ("Proxy intercept", Tab::Proxy, 0),
        ("Proxy history", Tab::Proxy, 1),
        ("Proxy websockets", Tab::Proxy, 2),
        ("Scanner", Tab::Scanner, 0),
        ("Intruder", Tab::Intruder, 0),
        ("Repeater", Tab::Repeater, 0),
        ("Sequencer", Tab::Sequencer, 0),
        ("Comparer", Tab::Comparer, 0),
        ("Logger", Tab::Logger, 0),
        ("Organizer", Tab::Organizer, 0),
        ("Sessions", Tab::Sessions, 0),
        ("Decoder", Tab::Decoder, 0),
        ("Search", Tab::Search, 0),
        ("Collaborator", Tab::Collaborator, 0),
        ("Extensions", Tab::Extensions, 0),
        ("AI", Tab::BurpAi, 0),
        ("Discover", Tab::Discover, 0),
    ];
    for (name, tab, sub) in tabs {
        app.tab = tab;
        app.hist.proxy_sub = sub;
        let first = frame(&mut app).0;
        for _ in 0..5 {
            frame(&mut app);
        }
        let mut runs: Vec<_> = (0..40).map(|_| frame(&mut app)).collect();
        let shapes = runs[0].2;
        runs.sort_by(|a, b| a.0.total_cmp(&b.0));
        let (build, worst) = (runs[20].0, runs[39].0);
        runs.sort_by(|a, b| a.1.total_cmp(&b.1));
        let mesh = runs[20].1;
        println!("{name:20} {first:8.2}  {build:8.2}  {worst:8.2}  {mesh:8.2}  {shapes:6}");
    }
}
