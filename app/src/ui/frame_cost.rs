//! What a frame of each tab costs with a full project, and the goal for it:
//! 60 frames a second, so none may take longer than 16.7 ms, the one that
//! opens a tab included. Timings mean nothing in a debug build or on a busy
//! machine, so that check is run by hand:
//! `cargo test -p webprobe --release --bin webprobe frame_cost -- --ignored --nocapture`
//! (`WEBPROBE_FRAME_ROWS=100000` for a longer history).

use super::*;
use std::sync::mpsc::RecvTimeoutError;

/// 60 frames a second.
const BUDGET_MS: f64 = 1000.0 / 60.0;

fn full_app(history: u64) -> App {
    let shared = net::Shared::in_memory();
    shared.history.extend((1..=history).map(|id| {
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
    for id in 1..=history {
        shared.ws.history.push(net::WsEntry {
            id,
            ts: id,
            host: format!("host{}.example.com", id % 25),
            direction: "server -> client".into(),
            opcode: "text".into(),
            payload: format!("{{\"tick\":{id}}}").into_bytes().into(),
            socket: id % 10,
        });
    }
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
    add_requests(&shared, 2_000);
    let mut app = App::new(shared);
    for _ in 0..40 {
        app.comparer.push_bytes(large.as_bytes());
    }
    app.hist.sel = Some(history);
    app.target.node = Some(("https://host1.example.com".into(), "/".into()));
    app
}

/// A collection of `n` requests in folders of 50, as the API tab lists it.
pub(super) fn add_requests(shared: &net::Shared, n: usize) {
    use webprobe_core::api_client::{self, Collection, Folder, Item, SavedRequest};
    let items = (0..n.div_ceil(50))
        .map(|f| {
            Item::Folder(Folder {
                name: format!("folder {f}"),
                items: (f * 50..n.min((f + 1) * 50))
                    .map(|i| {
                        Item::Request(Box::new(SavedRequest {
                            name: format!("request {i}"),
                            method: "GET".into(),
                            url: format!("https://api.test/items/{i}"),
                            ..SavedRequest::default()
                        }))
                    })
                    .collect(),
                ..Folder::default()
            })
        })
        .collect();
    let added = api_client::update(shared, |section| {
        api_client::add_collection(
            section,
            Collection {
                name: "Large".into(),
                items,
                ..Collection::default()
            },
        );
        Ok::<_, std::convert::Infallible>(())
    });
    assert!(added.is_ok());
}

/// The API tab's goal (docs/specs/API-CLIENT-plan.md): a collection of 2,000
/// requests draws in under 2 ms.
#[test]
#[ignore = "timings: for a release build on a quiet machine"]
fn a_tree_of_2000_requests_draws_in_under_2_ms() {
    let shared = net::Shared::in_memory();
    add_requests(&shared, 2_000);
    let mut app = App::new(shared);
    app.tab = Tab::Api;
    let ctx = egui::Context::default();
    settle(&mut app, &ctx);
    let mut runs: Vec<f64> = (0..40).map(|_| frame(&mut app, &ctx).0).collect();
    runs.sort_by(f64::total_cmp);
    assert!(runs[20] < 2.0, "the usual frame took {:.2} ms", runs[20]);
}

/// The same goal, counted rather than timed, so it runs everywhere: a frame
/// of a tree of 2,000 requests builds no rows and draws as many as a frame of
/// one of 200.
#[test]
fn a_frame_of_2000_requests_draws_only_the_rows_in_view() {
    let drawn = |requests| {
        let shared = net::Shared::in_memory();
        add_requests(&shared, requests);
        let mut app = App::new(shared);
        app.tab = Tab::Api;
        let ctx = egui::Context::default();
        settle(&mut app, &ctx);
        let built = app.rops.api.tree.builds;
        for _ in 0..20 {
            frame(&mut app, &ctx);
        }
        assert_eq!(app.rops.api.tree.builds, built, "rows built again");
        app.rops.api.tree.drawn
    };
    let (few, many) = (drawn(200), drawn(2_000));
    assert!(few > 0 && few < 100, "{few} rows drawn");
    assert_eq!(many, few);
}

/// A frame, its build and its tessellation in ms, and how many shapes it has.
fn frame(app: &mut App, ctx: &egui::Context) -> (f64, f64, usize) {
    frame_with(app, ctx, Vec::new())
}

fn frame_with(app: &mut App, ctx: &egui::Context, events: Vec<egui::Event>) -> (f64, f64, usize) {
    let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1440.0, 900.0));
    let raw = egui::RawInput {
        screen_rect: Some(screen),
        events,
        ..Default::default()
    };
    let t = std::time::Instant::now();
    net::sync_logger_for_a_frame(&app.shared);
    let mut out = ctx.run_ui(raw, |ui| show(app, ui));
    let build = t.elapsed();
    let shapes = std::mem::take(&mut out.shapes);
    let (n, scale) = (shapes.len(), out.pixels_per_point);
    let t = std::time::Instant::now();
    std::hint::black_box(ctx.tessellate(shapes, scale));
    let mesh = t.elapsed();
    out.drop_without_applying_deltas();
    (build.as_secs_f64() * 1e3, mesh.as_secs_f64() * 1e3, n)
}

/// Draw until no view is being built. The first frame, the longest one and
/// the whole wait, in ms.
fn settle(app: &mut App, ctx: &egui::Context) -> (f64, f64, f64) {
    let t = std::time::Instant::now();
    let cost = |(build, mesh, _)| build + mesh;
    let first = cost(frame(app, ctx));
    let mut worst = first;
    let busy = |app: &App| {
        app.hist.build.is_running()
            || app.hist.fresh_build.is_running()
            || app.target.site_build.is_running()
            || app.target.site_rows_build.is_running()
            || app.rops.ws_rows.is_building()
    };
    while busy(app) {
        assert!(t.elapsed().as_secs() < 60, "a view is never ready");
        std::thread::yield_now();
        worst = worst.max(cost(frame(app, ctx)));
    }
    // One more: what follows from the new view, such as its sorted rows.
    worst = worst.max(cost(frame(app, ctx)));
    (first, worst, t.elapsed().as_secs_f64() * 1e3)
}

/// #1877: the search looks inside the messages, those of new rows too, and
/// long ones are not looked through in a frame.
#[test]
fn the_history_search_finds_what_is_inside_new_messages() {
    let mut app = full_app(50);
    let ctx = egui::Context::default();
    app.tab = Tab::Proxy;
    app.hist.proxy_sub = 1;
    app.hist.filter.text = "\"ID\":7,".into();
    settle(&mut app, &ctx);
    assert_eq!(app.hist.cache.to_vec(), [7]);

    let row = |app: &App, id: u64, body: &str| {
        let mut row = app.shared.history.get(1).unwrap();
        row.id = id;
        row.resp_raw = Some(format!("HTTP/1.1 200 OK\r\n\r\n{body}").into_bytes().into());
        app.shared.history.push(row);
    };
    row(&app, 51, "nothing");
    row(&app, 52, "{\"id\":7,}");
    frame(&mut app, &ctx);
    assert_eq!(app.hist.cache.to_vec(), [52, 7]);

    row(&app, 53, &format!("{}\"id\":7,", "word ".repeat(1 << 20)));
    frame(&mut app, &ctx);
    assert!(app.hist.fresh_build.is_running(), "searched in a frame");
    settle(&mut app, &ctx);
    assert_eq!(app.hist.cache.to_vec(), [53, 52, 7]);

    app.hist.filter.negative = true;
    settle(&mut app, &ctx);
    let others = (1..=51).rev().filter(|id| *id != 7);
    assert_eq!(app.hist.cache.to_vec(), others.collect::<Vec<u64>>());
}

/// Opening a tab on a long history does not go through it in that frame,
/// and the view is there soon after.
#[test]
fn a_long_history_is_not_gone_through_in_a_frame() {
    const ROWS: u64 = 3 * crate::background_view::FRAME_ROWS as u64;
    let mut app = full_app(ROWS);
    let ctx = egui::Context::default();
    app.tab = Tab::Proxy;
    app.hist.proxy_sub = 1;
    frame(&mut app, &ctx);
    assert!(app.hist.build.is_running());
    assert_eq!(app.hist.sel, Some(ROWS), "the selection waits for the view");
    settle(&mut app, &ctx);
    let ids = |app: &App| app.hist.cache.to_vec();
    assert_eq!(ids(&app), (1..=ROWS).rev().collect::<Vec<_>>());

    // While another order is being made the old one stays, a row that comes
    // in meanwhile is there afterwards, and so is a note given meanwhile.
    app.hist.table.sort_col = 0;
    app.hist.table.sort_asc = true;
    frame(&mut app, &ctx);
    assert_eq!(app.hist.cache[0], ROWS);
    let mut row = app.shared.history.get(5).unwrap();
    row.id = ROWS + 1;
    app.shared.history.push(row);
    let noted = |h: &mut net::HistEntry| h.note = Some("n".into());
    app.shared.history.update(7, noted);
    settle(&mut app, &ctx);
    assert_eq!(ids(&app), (1..=ROWS + 1).collect::<Vec<_>>());
    let seventh = app.shared.history.entry(app.hist.cache[6]).unwrap();
    assert_eq!((seventh.id, seventh.note.as_deref()), (7, Some("n")));

    // Rows deleted while a view is being made do not come back with it.
    app.hist.table.sort_asc = false;
    frame(&mut app, &ctx);
    super::history::delete_history_rows(&mut app, &[3, ROWS + 1]);
    settle(&mut app, &ctx);
    let left = (1..=ROWS).rev().filter(|id| *id != 3);
    assert_eq!(ids(&app), left.collect::<Vec<_>>());

    app.tab = Tab::Target;
    frame(&mut app, &ctx);
    assert!(app.target.site_build.is_running());
    settle(&mut app, &ctx);
    assert_eq!(app.target.site_cache.len() as u64, ROWS - 1);
    assert_eq!(
        app.target.site_rows.keys.len(),
        app.target.site_rows.rows.len()
    );
    let at_host = |id: &u64| id % 25 == 1 && *id != 3;
    let listed = (1..=ROWS).filter(at_host).collect::<Vec<_>>();
    assert_eq!(app.target.site_rows.keys, listed);
    // A resolved address is not shown there: the site map is left alone.
    let version = app.target.site_cache.version;
    app.shared.history.fill_ip("host1.example.com", "127.0.0.1");
    frame(&mut app, &ctx);
    assert!(!app.target.site_build.is_running());
    assert_eq!(app.target.site_cache.version, version);
}

/// The table lists each row once, whatever comes and goes between two frames
/// without the table being told (#913, #1063): a row numbered before one that
/// is already there, and as many new rows as were removed.
#[test]
fn the_history_table_follows_rows_that_come_and_go() {
    let mut app = full_app(20);
    let ctx = egui::Context::default();
    app.tab = Tab::Proxy;
    app.hist.proxy_sub = 1;
    let row = |id: u64| net::HistEntry {
        id,
        ..Default::default()
    };
    let listed = |app: &mut App| {
        settle(app, &ctx);
        app.hist.cache.to_vec()
    };
    let down = |without: &'static [u64], from: u64| -> Vec<u64> {
        (1..=from)
            .rev()
            .filter(|id| !without.contains(id))
            .collect()
    };
    assert_eq!(listed(&mut app), down(&[], 20));
    // 21 ends after 22 does.
    app.shared.history.push(row(22));
    assert_eq!(listed(&mut app), down(&[21], 22));
    app.shared.history.push(row(21));
    assert_eq!(listed(&mut app), down(&[], 22));
    // An agent tool removes a row and the proxy records one: as many as before.
    let removed = app.shared.history.remove_where(|e| e.id == 4);
    app.shared.history.push(row(23));
    assert_eq!(listed(&mut app), down(&[4], 23));
    // Put back in its old place, before rows the table has read.
    app.shared.history.restore(removed);
    assert_eq!(listed(&mut app), down(&[], 23));
    // The newest one goes, which is where the table had read to.
    app.shared.history.retain(|e| e.id != 23);
    app.shared.history.push(row(24));
    assert_eq!(listed(&mut app), down(&[23], 24));
    app.shared.history.clear();
    assert!(listed(&mut app).is_empty());
}

/// Down, Up and End move the selection of whichever table has the keyboard,
/// the same way in each (#1683).
#[test]
fn navigation_keys_move_the_selection_in_every_table() {
    fn press(app: &mut App, ctx: &egui::Context, key: egui::Key) {
        let event = egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        };
        frame_with(app, ctx, vec![event]);
    }
    type Selection = fn(&App) -> Option<u64>;
    type Focus = fn(&mut App);
    let mut app = full_app(200);
    app.shared
        .history
        .update_where(|_| true, |e| e.audited = true);
    for n in 0..30 {
        app.shared.log(&format!("scan event {n}"));
    }
    let ctx = egui::Context::default();
    let tables: [(&str, Tab, u8, Focus, Selection); 5] = [
        (
            "Proxy history",
            Tab::Proxy,
            0,
            |a| a.hist.table.has_keys = true,
            |a| a.hist.sel,
        ),
        (
            "Site map contents",
            Tab::Target,
            0,
            |a| a.target.table.has_keys = true,
            |a| a.target.entry.map(|e| e.1),
        ),
        (
            "Audit items",
            Tab::Dashboard,
            1,
            |a| a.dash.items_table.has_keys = true,
            |a| a.dash.items_sel,
        ),
        (
            "Event log",
            Tab::Dashboard,
            3,
            |a| a.dash.events.table.has_keys = true,
            |a| a.dash.events.sel,
        ),
        (
            "Organizer",
            Tab::Organizer,
            0,
            |a| a.org.table.has_keys = true,
            |a| a.org.sel,
        ),
    ];
    for (name, tab, sub, focus, selection) in tables {
        app.tab = tab;
        app.hist.proxy_sub = 1;
        app.dash.sub = if tab == Tab::Dashboard { sub as _ } else { 0 };
        settle(&mut app, &ctx);
        app.hist.sel = None;
        let before = selection(&app);
        press(&mut app, &ctx, egui::Key::ArrowDown);
        assert_eq!(selection(&app), before, "{name}: without the keyboard");
        focus(&mut app);
        press(&mut app, &ctx, egui::Key::Home);
        press(&mut app, &ctx, egui::Key::ArrowUp);
        let first = selection(&app);
        assert!(first.is_some(), "{name}: Home selects the first row");
        press(&mut app, &ctx, egui::Key::ArrowDown);
        let second = selection(&app);
        assert!(second.is_some() && second != first, "{name}: Down");
        press(&mut app, &ctx, egui::Key::ArrowUp);
        assert_eq!(selection(&app), first, "{name}: Up");
        press(&mut app, &ctx, egui::Key::End);
        let last = selection(&app);
        assert!(last != first && last != second, "{name}: End");
        press(&mut app, &ctx, egui::Key::ArrowDown);
        assert_eq!(selection(&app), last, "{name}: End is the last row");
    }
}

/// The rows of the guard's lists.
#[cfg(debug_assertions)]
const GUARD_ROWS: u64 = 10_000;

/// Set in the process the guard runs in.
#[cfg(debug_assertions)]
const GUARD_CHILD: &str = "WEBPROBE_FRAME_GUARD_CHILD";

/// How often a frame may take the history's lock, whatever the history holds.
#[cfg(debug_assertions)]
const HISTORY_LOCKS_PER_FRAME: u64 = 32;

/// How often each row cache a screen draws from has been built.
#[cfg(debug_assertions)]
fn rebuilds(app: &App) -> [(&'static str, u64); 10] {
    [
        ("HTTP history", app.hist.cache.rebuilds()),
        ("history window", app.hist.window_rows.rebuilds()),
        ("site map", app.target.site_cache.rebuilds()),
        ("Logger", app.log.rows_cache.rebuilds()),
        ("Audit items", app.dash.items_rows.rebuilds()),
        ("Issues", app.dash.scan_rows.rebuilds()),
        ("Audit log", app.dash.audit_rows.rebuilds()),
        ("Organizer", app.org.rows.rebuilds()),
        ("history Inspector", app.detail.insp.rebuilds()),
        ("site map Inspector", app.target.site_insp.rebuilds()),
    ]
}

/// A screen left alone does no work that grows with its data: no rows built
/// again, no message parsed, the history's lock taken a fixed number of times.
/// Counted, not timed, so a busy machine cannot fail it. The parser's counter
/// is one for the whole process, so the check runs in a process of its own,
/// where no other test is parsing.
#[cfg(debug_assertions)]
#[test]
fn a_screen_left_alone_does_no_work_that_grows_with_its_data() {
    if std::env::var_os(GUARD_CHILD).is_some() {
        guard_screens();
        return;
    }
    let name = concat!(
        module_path!(),
        "::a_screen_left_alone_does_no_work_that_grows_with_its_data"
    );
    // Test names leave the crate's name out.
    let name = name.split_once("::").map_or(name, |(_, rest)| rest);
    let exe = std::env::current_exe().expect("the test binary");
    let out = webprobe_core::program::command(exe)
        .args([name, "--exact", "--nocapture", "--test-threads=1"])
        .env(GUARD_CHILD, "1")
        .output()
        .expect("the guard's process starts");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains("1 passed"),
        "{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The messages of an opened project are in its file (DL-6). The panes show
/// them, and the thread that draws does not read the file for it.
#[cfg(debug_assertions)]
#[test]
fn the_messages_of_an_opened_project_are_read_by_a_worker() {
    use webprobe_core::project;
    let dir = std::env::temp_dir().join(format!("wp-frame-filed-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("p.wpdb");
    let mut app = full_app(50);
    project::save(&path, &project::capture_engine(&app.shared)).unwrap();
    let recorded = app.shared.history.get(7).unwrap();
    let data = project::open(&path).unwrap();
    app.shared
        .history
        .replace_with(project::prepare_history(&data));
    let in_file = app.shared.history.get(7).unwrap();
    assert!(in_file.req_raw.filed_as().is_some(), "it is in the file");

    let ctx = egui::Context::default();
    let reads = project::db::reads_here();
    app.tab = Tab::Proxy;
    app.hist.proxy_sub = 1;
    app.hist.start_over();
    settle(&mut app, &ctx);
    app.hist.sel = Some(7);
    let start = std::time::Instant::now();
    while app.detail.shown.is_none() && start.elapsed().as_secs() < 20 {
        frame(&mut app, &ctx);
    }
    let shown = app.detail.shown.as_ref().expect("the item is shown");
    assert_eq!(shown.entry.resp_raw, recorded.resp_raw);
    assert_eq!(shown.entry.req_raw, recorded.req_raw);
    for _ in 0..20 {
        frame(&mut app, &ctx);
    }
    assert_eq!(project::db::reads_here(), reads, "read while drawing");

    // The Logger's rules look at the messages of every row.
    app.log.store.lock().rules = std::sync::Arc::new(webprobe_core::log_expr::LoggerRules {
        expression: "response.body contains \":7,\"".into(),
        ..Default::default()
    });
    app.tab = Tab::Logger;
    let start = std::time::Instant::now();
    frame(&mut app, &ctx);
    while (app.log.rows_cache.is_empty() || app.log.rules_ui.is_waiting())
        && start.elapsed().as_secs() < 20
    {
        frame(&mut app, &ctx);
    }
    let hist_id = |id: &u64| net::logger_row(&app.shared, *id).unwrap().hist_id;
    let kept: Vec<_> = app.log.rows_cache.iter().map(hist_id).collect();
    assert_eq!(kept, [Some(7)]);
    assert_eq!(
        project::db::reads_here(),
        reads,
        "read for the Logger's rules"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(debug_assertions)]
fn guard_screens() {
    let file_reads = webprobe_core::project::db::reads_here;
    let parses = || crate::util::PARSE_HTTP_CALLS.load(std::sync::atomic::Ordering::SeqCst);
    let mut app = full_app(GUARD_ROWS);
    app.shared
        .history
        .update_where(|_| true, |e| e.audited = true);
    let issue = app.shared.issues.lock()[0].clone();
    app.shared
        .issues
        .lock()
        .extend((2_001..=GUARD_ROWS).map(|id| crate::scan::ScanIssue {
            id,
            ..issue.clone()
        }));
    {
        let organizer_slot = app.shared.organizer();
        let mut org = organizer_slot.lock();
        for id in org.len() as u64..GUARD_ROWS {
            let request = "GET / HTTP/1.1\r\nHost: a.test\r\n\r\n";
            org.add(&format!("GET /{id}"), "", request, "", id);
        }
    }
    while net::sync_logger_for_a_frame(&app.shared) {}
    let ctx = egui::Context::default();

    // (screen, tab, Proxy or Dashboard sub-tab, the cache it draws from;
    // the summary draws from the running traffic counts, which have none)
    let screens = [
        ("Proxy history", Tab::Proxy, 1, Some("HTTP history")),
        ("Site map", Tab::Target, 0, Some("site map")),
        ("Logger", Tab::Logger, 0, Some("Logger")),
        ("Dashboard summary", Tab::Dashboard, 0, None),
        (
            "Dashboard audit items",
            Tab::Dashboard,
            1,
            Some("Audit items"),
        ),
        ("Dashboard issues", Tab::Dashboard, 2, Some("Issues")),
        ("Dashboard audit log", Tab::Dashboard, 5, Some("Audit log")),
        ("Organizer", Tab::Organizer, 0, Some("Organizer")),
    ];
    let mut failed = Vec::new();
    for (screen, tab, sub, cache) in screens {
        app.tab = tab;
        app.hist.proxy_sub = 1;
        app.dash.sub = if tab == Tab::Dashboard { sub } else { 0 };
        settle(&mut app, &ctx);
        frame(&mut app, &ctx);
        let built = rebuilds(&app);
        assert!(
            cache.is_none_or(|cache| built.iter().any(|(name, n)| *name == cache && *n > 0)),
            "{screen} did not draw from its row cache: {built:?}"
        );
        for n in 1..=20 {
            let parsed = parses();
            let read = file_reads();
            let locked = app.shared.history.lock_count();
            frame(&mut app, &ctx);
            if file_reads() != read {
                failed.push(format!("{screen}, frame {n}: the project file was read"));
            }
            let parsed = parses() - parsed;
            let locked = app.shared.history.lock_count() - locked;
            if parsed != 0 {
                failed.push(format!("{screen}, frame {n}: {parsed} parse_http calls"));
            }
            if locked > HISTORY_LOCKS_PER_FRAME {
                failed.push(format!("{screen}, frame {n}: {locked} history locks"));
            }
        }
        let after = rebuilds(&app);
        if after != built {
            failed.push(format!(
                "{screen}: rows built again, {built:?} -> {after:?}"
            ));
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
    // The counts above are of full lists and of an Inspector that was drawn.
    assert!(!app.hist.cache.is_empty());
    assert!(!app.log.rows_cache.is_empty());
    assert!(!app.dash.scan_rows.is_empty());
    assert_eq!(app.org.rows.len() as u64, GUARD_ROWS);
    assert!(app.detail.insp.rebuilds() > 0);
    guard_render_view(&mut app, &ctx);
    guard_api_scripts();
}

/// #1876: so are the views that are not a tab's list. Each is made once, and
/// again only when what it shows changed.
#[test]
fn the_smaller_views_are_made_once_and_after_a_change() {
    type Do = fn(&mut App);
    type Made = fn(&App) -> u64;
    let views: [(&str, Do, Made, Do); 4] = [
        (
            "grouped issues",
            |a| {
                a.tab = Tab::Dashboard;
                a.dash.sub = 2;
                a.detail.issue_filter.grouping = crate::issue_view::Grouping::IssueType;
            },
            |a| a.dash.scan_groups.rebuilds(),
            |a| a.shared.issues.lock()[0].name = "Renamed".into(),
        ),
        (
            "issue definitions",
            |a| {
                a.tab = Tab::Target;
                a.target.sub = 2;
            },
            |a| a.target.defs_rows.rebuilds(),
            |a| a.target.defs_filter = "injection".into(),
        ),
        (
            "token locations",
            |a| {
                a.tab = Tab::Sequencer;
                a.sequencer.requests = vec![with_cookie("first")];
                a.sequencer.req_sel = Some(0);
            },
            |a| a.sequencer.names.rebuilds(),
            |a| a.sequencer.requests[0] = with_cookie("second"),
        ),
        (
            "shared collection",
            |a| {
                a.tab = Tab::Organizer;
                let id = a.shared.organizer().lock().add_collection("to share");
                a.org.share_modal = Some(id);
            },
            |a| a.org.shared.rebuilds(),
            |a| {
                a.shared.organizer().lock().add_collection("another");
            },
        ),
    ];
    let mut app = full_app(50);
    let ctx = egui::Context::default();
    for (view, open, made, change) in views {
        open(&mut app);
        settle(&mut app, &ctx);
        let first = made(&app);
        assert!(first > 0, "{view}: not drawn");
        for _ in 0..5 {
            frame(&mut app, &ctx);
        }
        assert_eq!(made(&app), first, "{view}: made again");
        change(&mut app);
        frame(&mut app, &ctx);
        frame(&mut app, &ctx);
        assert_eq!(made(&app), first + 1, "{view}: after a change");
    }
    assert_eq!(app.sequencer.names.0, ["second"]);
}

fn with_cookie(name: &str) -> net::HistEntry {
    let response = format!("HTTP/1.1 200 OK\r\nSet-Cookie: {name}=1\r\n\r\n");
    net::HistEntry {
        method: "GET".into(),
        host: "a.test".into(),
        path: "/".into(),
        status: "200".into(),
        req_raw: "GET / HTTP/1.1\r\nHost: a.test\r\n\r\n".into(),
        resp_raw: Some(response.into()),
        ..Default::default()
    }
}

/// #1876: a Repeater tab left alone reads its request once a frame, to see
/// that it did not change, and its response not at all.
#[test]
fn a_repeater_tab_left_alone_does_not_go_through_its_messages() {
    let mut app = full_app(1);
    let request = format!(
        "POST / HTTP/1.1\r\nHost: a.test\r\n\r\n{}",
        "a=b&".repeat(500)
    );
    let mut tab = crate::repeater_ops::new_tab(77, "a.test", 80, false, request.clone());
    let response = format!("HTTP/1.1 200 OK\r\n\r\n{}", "word ".repeat(5_000));
    tab.response = Some(response.into_bytes().into());
    {
        let mut tabs = app.shared.repeaters.lock();
        tabs.push(tab);
        app.repeater.sel = tabs.len() - 1;
    }
    app.tab = Tab::Repeater;
    app.repeater.req_pane.view = 1;
    app.repeater.resp_pane.view = 1;
    let ctx = egui::Context::default();
    settle(&mut app, &ctx);
    frame(&mut app, &ctx);
    let work = |app: &App| {
        let (req, resp) = (&app.repeater.req_pane.work, &app.repeater.resp_pane.work);
        (req.hashed, req.per_message(), resp.per_message())
    };
    let read = request.len();
    assert_eq!(work(&app), (read, read, 0));
    // What a streamed response gets is shown in the next frame.
    let more = b"the end";
    let shown = |app: &App| {
        let tabs = app.shared.repeaters.lock();
        tabs[app.repeater.sel].response.clone().expect("a response")
    };
    let before = shown(&app);
    {
        let mut tabs = app.shared.repeaters.lock();
        let tab = &mut tabs[app.repeater.sel];
        tab.response.as_mut().expect("a response").append(more);
    }
    frame(&mut app, &ctx);
    assert!(app.repeater.resp_pane.work.built > 0, "drawn anew");
    assert_eq!(shown(&app).len(), before.len() + more.len());
    frame(&mut app, &ctx);
    assert_eq!(work(&app), (read, read, 0));
}

/// The same for the API tab with the scripts and their results showing
/// (AC-7): 2,000 requests and test lines cost a frame no parse, no rebuild
/// of the tree, no write and no more shapes than a few dozen do.
#[cfg(debug_assertions)]
fn guard_api_scripts() {
    use webprobe_core::api_client::{self as engine, HandReport, TestLine};
    use webprobe_core::api_workbench::TestOutcome;
    let parses = || crate::util::PARSE_HTTP_CALLS.load(std::sync::atomic::Ordering::SeqCst);
    let shared = net::Shared::in_memory();
    add_requests(&shared, 2_000);
    let script = "pm.test('ok', () => {});\n".repeat(200);
    let written = engine::update(&shared, |section| {
        let c = &mut section.collections[0];
        c.pre_request_script.clone_from(&script);
        c.post_response_script.clone_from(&script);
        Ok::<_, std::convert::Infallible>(())
    });
    assert!(written.is_ok());
    let mut app = App::new(shared);
    app.tab = Tab::Api;
    let (collection, id) = {
        let section = engine::current(&app.shared);
        let c = &section.collections[0];
        let first = engine::all_requests(c)[0].request.id.clone();
        (c.id.clone(), first)
    };
    app.rops.api.open(&app.shared, &collection, &id);
    app.rops.api.tabs[0].sub = 5;
    let report = |n: usize| HandReport {
        tests: (0..n)
            .map(|i| TestLine {
                name: format!("test {i}"),
                outcome: TestOutcome::Passed,
            })
            .collect(),
        ..HandReport::default()
    };
    let ctx = egui::Context::default();
    let still = |app: &mut App, what: &str| {
        settle(app, &ctx);
        let built = app.rops.api.tree.builds;
        let revision = engine::revision(&app.shared);
        let mut shapes = 0;
        for n in 1..=20 {
            let parsed = parses();
            shapes = frame(app, &ctx).2;
            assert_eq!(parses() - parsed, 0, "{what}, frame {n}: parse_http calls");
        }
        assert_eq!(
            app.rops.api.tree.builds, built,
            "{what}: the tree was built"
        );
        assert_eq!(engine::revision(&app.shared), revision, "{what}: written");
        assert!(app.rops.api.tree.drawn < 100, "{what}");
        shapes
    };
    app.rops.api.tabs[0].send.show_report(report(100));
    let few = still(&mut app, "Scripts and Tests");
    app.rops.api.tabs[0].send.show_report(report(2_000));
    let many = still(&mut app, "Scripts and 2,000 tests");
    assert!(many <= few + 4, "{few} shapes became {many}");

    app.rops.api.tree.selected = Some(crate::api_client::tree::NodeKey {
        collection,
        path: Vec::new(),
    });
    app.rops.api.levels.open = true;
    still(&mut app, "a collection's scripts");
    assert!(app.rops.api.levels.open);
}

/// The same for the Render view (#1707): once a response is shown, a frame
/// parses nothing and has no page drawn, whether it is no page, an image, a
/// page's text or its picture.
#[cfg(debug_assertions)]
fn guard_render_view(app: &mut App, ctx: &egui::Context) {
    let parses = || crate::util::PARSE_HTTP_CALLS.load(std::sync::atomic::Ordering::SeqCst);
    crate::render_tab::publish(ctx, &app.shared, |_| None);
    let pages = webprobe_core::render_page::worker::Pages::of(&app.shared);
    let mut row = app.shared.history.get(GUARD_ROWS).expect("a row");
    let mut add = |kind: &str, body: &[u8]| {
        row.id += 1;
        let head = format!("HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\n\r\n");
        row.resp_raw = Some([head.as_bytes(), body].concat().into());
        app.shared.history.push(row.clone());
        row.id
    };
    let page = add("text/html", b"<h1>Hello</h1>");
    let image = add("image/png", b"\x89PNG\r\n\x1a\n");
    app.tab = Tab::Proxy;
    app.hist.proxy_sub = 1;
    app.detail.resp_pane.view = 3;
    // The default filter hides images, and a hidden row is not selected.
    app.hist.filter.show_images = true;
    settle(app, ctx);
    let mut failed = Vec::new();
    for (what, id, picture) in [
        ("a JSON response", GUARD_ROWS, false),
        ("an image", image, false),
        ("a page's text", page, false),
        ("a page's picture", page, true),
    ] {
        // As text first: the picture is put in place below, so that no
        // browser is started for it.
        app.detail.resp_pane.render_as_text = true;
        app.hist.sel = Some(id);
        settle(app, ctx);
        assert_eq!(app.hist.sel, Some(id), "{what} is selected");
        assert_eq!(app.detail.resp_pane.view, 3, "{what} is in Render");
        if picture {
            app.detail.resp_pane.set_page_drawn(ctx);
            app.detail.resp_pane.render_as_text = false;
        }
        frame(app, ctx);
        for n in 1..=20 {
            let before = parses();
            frame(app, ctx);
            let parsed = parses() - before;
            if parsed != 0 {
                failed.push(format!(
                    "Render, {what}, frame {n}: {parsed} parse_http calls"
                ));
            }
        }
        assert_eq!(app.detail.resp_pane.page_is_drawn(), picture, "{what}");
        assert_eq!(pages.asked(), 0, "{what}: a page was asked for");
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
    guard_render_screens(app, ctx, page);
}

/// And for the other screens that give the Render view a page's address:
/// with history row `page` shown, Render parses no more in a frame than
/// Pretty does there, whatever the rest of the screen costs.
#[cfg(debug_assertions)]
fn guard_render_screens(app: &mut App, ctx: &egui::Context, page: u64) {
    type Pick = fn(&mut App, &net::HistEntry);
    type Pane = fn(&mut App) -> &mut crate::msgpane::PaneState;
    /// The most parse_http calls of a frame, of twenty.
    fn parsed(app: &mut App, ctx: &egui::Context) -> u64 {
        let parses = || crate::util::PARSE_HTTP_CALLS.load(std::sync::atomic::Ordering::SeqCst);
        frame(app, ctx);
        let calls = (0..20).map(|_| {
            let before = parses();
            frame(app, ctx);
            parses() - before
        });
        calls.max().unwrap_or(0)
    }
    let screens: [(&str, Tab, Pick, Pane); 4] = [
        (
            "Site map",
            Tab::Target,
            |a, e| {
                a.target.node = Some((net::history_host(e), "/".into()));
                a.target.entry = Some((false, e.id));
            },
            |a| &mut a.target.site_resp_pane,
        ),
        (
            "Logger",
            Tab::Logger,
            |a, e| {
                let shared = a.shared.clone();
                let mirrors =
                    |id: &&u64| net::logger_row(&shared, **id).unwrap().hist_id == Some(e.id);
                let row = a.log.rows_cache.iter().find(mirrors).copied();
                a.log.sel = Some(row.expect("the Logger mirrors the row"));
            },
            |a| &mut a.log.resp_pane,
        ),
        (
            "Repeater",
            Tab::Repeater,
            |a, e| {
                let request = String::from_utf8_lossy(&e.req_raw).into_owned();
                let response = e.resp_raw.as_ref().map(|r| r.to_vec());
                let mut reps = a.shared.repeaters.lock();
                reps.push(net::RepTab {
                    id: 1,
                    name: "1".into(),
                    host: e.host.clone(),
                    port: e.port,
                    https: e.https,
                    request: request.clone(),
                    response: response.clone().map(Into::into),
                    result_line: String::new(),
                    history: vec![std::sync::Arc::new(net::RepHistoryEntry {
                        request,
                        response: net::RepHistoryEntry::kept(response.as_deref()),
                        status: String::new(),
                        request_body: None,
                    })],
                    response_sources: Vec::new(),
                    hist_pos: 0,
                    ws: None,
                });
                a.repeater.sel = reps.len() - 1;
            },
            |a| &mut a.repeater.resp_pane,
        ),
        (
            "Search",
            Tab::Search,
            |a, e| a.search.sel_entry = Some(e.clone()),
            |a| &mut a.search.resp_pane,
        ),
    ];
    let pages = webprobe_core::render_page::worker::Pages::of(&app.shared);
    let entry = app.shared.history.get(page).expect("the page's row");
    let mut failed = Vec::new();
    for (screen, tab, pick, pane) in screens {
        app.tab = tab;
        settle(app, ctx);
        pick(app, &entry);
        pane(app).view = 0;
        settle(app, ctx);
        let pretty = parsed(app, ctx);
        // As text before the view changes, so that no browser is started.
        pane(app).render_as_text = true;
        pane(app).view = 3;
        settle(app, ctx);
        let text = parsed(app, ctx);
        assert!(!pane(app).page_is_drawn(), "{screen}: the text is shown");
        pane(app).set_page_drawn(ctx);
        pane(app).render_as_text = false;
        let picture = parsed(app, ctx);
        assert!(pane(app).page_is_drawn(), "{screen}: the picture is shown");
        for (what, calls) in [("text", text), ("picture", picture)] {
            if calls > pretty {
                failed.push(format!(
                    "{screen}, Render ({what}): {calls} parse_http calls a frame, Pretty: {pretty}"
                ));
            }
        }
        assert_eq!(pages.asked(), 0, "{screen}: a page was asked for");
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

#[test]
#[ignore = "timings: for a release build on a quiet machine"]
fn frame_cost() {
    let rows = std::env::var("WEBPROBE_FRAME_ROWS").ok();
    let rows = rows.and_then(|n| n.parse().ok()).unwrap_or(20_000);
    let mut app = full_app(rows);
    let ctx = egui::Context::default();
    let mut slow = Vec::new();
    let mut check = |what: String, ms: f64| {
        if ms > BUDGET_MS {
            slow.push(format!("{what}: {ms:.1} ms"));
        }
    };
    // The start of the program, when the fonts are loaded.
    app.tab = Tab::Decoder;
    println!(
        "{rows} rows; the first frame: {:.1} ms",
        frame(&mut app, &ctx).0
    );
    while net::sync_logger_for_a_frame(&app.shared) {}
    println!("tab                  first ms  worst ms  ready ms  usual ms   mesh ms  shapes");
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
        ("API", Tab::Api, 0),
    ];
    for (name, tab, sub) in &tabs {
        app.tab = *tab;
        app.hist.proxy_sub = *sub;
        let (first, mut worst, ready) = settle(&mut app, &ctx);
        let mut runs: Vec<_> = (0..40).map(|_| frame(&mut app, &ctx)).collect();
        let shapes = runs[0].2;
        worst = runs.iter().fold(worst, |w, r| w.max(r.0 + r.1));
        runs.sort_by(|a, b| a.0.total_cmp(&b.0));
        let build = runs[20].0;
        runs.sort_by(|a, b| a.1.total_cmp(&b.1));
        let mesh = runs[20].1;
        println!(
            "{name:20} {first:8.2}  {worst:8.2}  {ready:8.1}  {build:8.2}  {mesh:8.2}  {shapes:6}"
        );
        check(format!("opening {name}"), worst);
    }
    // Traffic coming in while a view is open: 1,000 items a second for three
    // seconds, drawn at 60 frames a second (#1690 measured at 760).
    println!("live traffic         usual ms    p95 ms  worst ms  frames");
    for (name, tab, sub) in [tabs[0], tabs[1], tabs[3], tabs[10]] {
        app.tab = tab;
        app.hist.proxy_sub = sub;
        settle(&mut app, &ctx);
        let (stop, stopped) = std::sync::mpsc::channel::<()>();
        let shared = std::sync::Arc::clone(&app.shared);
        let mut runs: Vec<f64> = std::thread::scope(|scope| {
            scope.spawn(move || {
                let like = shared.history.get(5).unwrap();
                let pause = std::time::Duration::from_millis(10);
                while stopped.recv_timeout(pause) == Err(RecvTimeoutError::Timeout) {
                    for _ in 0..10 {
                        let mut row = like.clone();
                        row.id = shared.history.max_id() + 1;
                        row.path = format!("/live/{}", row.id);
                        shared.history.push(row);
                    }
                }
            });
            let start = std::time::Instant::now();
            let mut runs = Vec::new();
            while start.elapsed().as_secs() < 3 {
                let (build, mesh, _) = frame(&mut app, &ctx);
                runs.push(build + mesh);
                let left = (BUDGET_MS - build - mesh).max(0.0);
                std::thread::park_timeout(std::time::Duration::from_secs_f64(left / 1e3));
            }
            drop(stop);
            runs
        });
        runs.sort_by(f64::total_cmp);
        let at = |part: f64| runs[((runs.len() - 1) as f64 * part) as usize];
        let (usual, p95, worst) = (at(0.5), at(0.95), at(1.0));
        println!(
            "{name:20} {usual:8.2}  {p95:8.2}  {worst:8.2}  {:6}",
            runs.len()
        );
        check(format!("{name} with live traffic"), worst);
    }
    // What the autosave takes from a frame.
    let t = std::time::Instant::now();
    let parts = crate::project_io::project_parts(&mut app);
    let ms = t.elapsed().as_secs_f64() * 1e3;
    drop(parts);
    println!("autosave: {ms:.2} ms");
    check("the autosave".into(), ms);
    println!("\nworst frame after    note ms  new row ms   sort ms  filter ms");
    for (name, tab, sub) in &tabs[..4] {
        app.tab = *tab;
        app.hist.proxy_sub = *sub;
        settle(&mut app, &ctx);
        app.shared
            .history
            .update(77, |e| e.note = Some(format!("seen in {name}")));
        let note = settle(&mut app, &ctx).1;
        let mut row = app.shared.history.get(5).unwrap();
        row.id = app.shared.history.max_id() + 1;
        app.shared.history.push(row);
        let row = settle(&mut app, &ctx).1;
        app.hist.table.sort_col = 3;
        app.target.table.sort_col = 2;
        let sort = settle(&mut app, &ctx).1;
        app.hist.filter.text = "item1".into();
        app.target.site_filter.text = "item1".into();
        let filter = settle(&mut app, &ctx).1;
        println!("{name:20} {note:8.2}  {row:10.2}  {sort:8.2}  {filter:9.2}");
        for (what, ms) in [
            ("note", note),
            ("row", row),
            ("sort", sort),
            ("filter", filter),
        ] {
            check(format!("{name} after a new {what}"), ms);
        }
        app.hist.table.sort_col = usize::MAX;
        app.target.table.sort_col = usize::MAX;
        app.hist.filter.text.clear();
        app.target.site_filter.text.clear();
    }
    assert!(
        slow.is_empty(),
        "over {BUDGET_MS:.1} ms:\n{}",
        slow.join("\n")
    );
}
