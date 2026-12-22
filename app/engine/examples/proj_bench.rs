//! Save and load times and file sizes of a project as JSON, as a format 2
//! database (whole messages in each history row) and as a format 3 one (the
//! body table), and what it costs to write history to an open format 3
//! database as it is recorded. The tables in docs/PROJECT-DATABASE.md come
//! from this:
//!
//! `cargo run --release -p webprobe-engine --example proj_bench -- N DIR [RATE]`
//!
//! "recorded live" pushes N items into a history that has a writer, as fast
//! as they come or RATE a second, then saves after 100 more. `longest_wait`
//! is the longest time from an item being recorded to the end of the commit
//! that holds it: what a killed process would lose. It means that only with
//! a RATE; without one the queue is as long as the disk is slow.
//!
//! The traffic is made up but shaped like a session: HTML and JSON
//! responses of a few KB built from repeated words, 20% of responses exact
//! repeats and 10% incompressible. This build no longer writes format 2, so
//! its rows are written here; its times leave out the little that a real
//! save did besides writing rows.

use std::path::Path;
use std::time::{Duration, Instant};
use webprobe_engine::project::db::writer::HistoryWriter;
use webprobe_engine::project::{self, ProjectData, ProjectHistory};
use webprobe_session::history::ProxyHistory;
use webprobe_support::body::{Body, spill};
use webprobe_support::hist::HistEntry;

const WORDS: &[&str] = &[
    "account", "active", "address", "amount", "button", "cart", "class", "content", "count",
    "created", "data", "date", "default", "detail", "div", "email", "enabled", "error", "false",
    "field", "filter", "form", "group", "header", "href", "image", "index", "input", "item",
    "label", "language", "link", "list", "menu", "message", "name", "null", "order", "page",
    "price", "product", "profile", "result", "role", "search", "section", "session", "status",
    "style", "table", "title", "total", "true", "type", "update", "user", "value", "version",
    "view", "width",
];

/// A small seeded generator (xorshift), so every run makes the same traffic.
struct Noise(u64);

impl Noise {
    fn new(seed: u64) -> Self {
        Noise(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }

    fn roll(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn word(&mut self) -> &'static str {
        WORDS[(self.roll() % WORDS.len() as u64) as usize]
    }
}

fn message(content_type: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

/// A response of 2 to 6 KB: HTML for an even seed, JSON for an odd one.
fn text_response(seed: u64) -> Vec<u8> {
    let mut noise = Noise::new(seed);
    let size = 2000 + (noise.roll() % 4000) as usize;
    let html = seed.is_multiple_of(2);
    let mut body = String::from(if html {
        "<!doctype html><body>"
    } else {
        "{\"items\":["
    });
    while body.len() < size {
        let (a, b, c) = (noise.word(), noise.word(), noise.word());
        let id = noise.roll() % 100_000;
        body.push_str(&if html {
            format!("<div class=\"{a}\" id=\"{id}\"><a href=\"/{b}\">{c}</a></div>\n")
        } else {
            format!("{{\"id\":{id},\"{a}\":\"{b}\",\"{c}\":true}},")
        });
    }
    body.push_str(if html { "</body>" } else { "{}]}" });
    let content_type = if html {
        "text/html"
    } else {
        "application/json"
    };
    message(content_type, body.as_bytes())
}

/// Item `i`: of every ten, one has a binary response, two repeat one of 16
/// responses (static files, error pages) and seven are pages of their own.
fn item(i: u64) -> ProjectHistory {
    let response = match i % 10 {
        0 => {
            let mut noise = Noise::new(i + 1);
            let bytes: Vec<u8> = (0..4096).map(|_| (noise.roll() >> 24) as u8).collect();
            message("image/png", &bytes)
        }
        1 | 2 => text_response((i / 10) % 16),
        _ => text_response(i + 16),
    };
    let request: Body = format!(
        "GET /p/{i}?q=1 HTTP/1.1\r\nHost: h.test\r\nAccept: text/html\r\nUser-Agent: bench\r\n\r\n"
    )
    .into_bytes()
    .into();
    ProjectHistory {
        id: i + 1,
        timestamp: 1,
        method: "GET".into(),
        host: "h.test".into(),
        port: 80,
        https: false,
        path: format!("/p/{i}?q=1"),
        status: "200".into(),
        request: spill(&request),
        response: Some(spill(&response.into())),
        note: None,
        highlight: None,
        item_uuid: None,
        edited: false,
        ip: String::new(),
        listener_port: 8080,
        original_request: None,
        original_response: None,
        timing: None,
        source: Default::default(),
    }
}

/// Write the history of a format 2 database: the rows at `changed` and the
/// order, as that format's incremental save did.
fn save_format_2(path: &Path, history: &[ProjectHistory], changed: &[usize]) {
    let mut conn = rusqlite::Connection::open(path).unwrap();
    let tx = conn.transaction().unwrap();
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value BLOB NOT NULL);
         CREATE TABLE IF NOT EXISTS history(key INTEGER PRIMARY KEY, row BLOB NOT NULL);
         CREATE TABLE IF NOT EXISTS history_order(seq INTEGER PRIMARY KEY, key INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS section_rows(section TEXT NOT NULL, hash BLOB NOT NULL,
             row BLOB NOT NULL, PRIMARY KEY(section, hash)) WITHOUT ROWID;
         CREATE TABLE IF NOT EXISTS section_order(section TEXT NOT NULL, seq INTEGER NOT NULL,
             hash BLOB NOT NULL, PRIMARY KEY(section, seq)) WITHOUT ROWID;
         DELETE FROM history_order;",
    )
    .unwrap();
    {
        let mut put = tx
            .prepare("INSERT OR REPLACE INTO history(key, row) VALUES (?1, ?2)")
            .unwrap();
        for &at in changed {
            let row = serde_json::to_vec(&history[at]).unwrap();
            put.execute(rusqlite::params![history[at].id.cast_signed(), row])
                .unwrap();
        }
        let mut order = tx
            .prepare("INSERT INTO history_order(seq, key) VALUES (?1, ?2)")
            .unwrap();
        for (seq, entry) in history.iter().enumerate() {
            order
                .execute(rusqlite::params![seq as i64, entry.id.cast_signed()])
                .unwrap();
        }
        let mut document = format!(
            "{} {}\n",
            project::PROJECT_MAGIC,
            project::PROJECT_VERSION_PLAIN
        )
        .into_bytes();
        serde_json::to_writer(&mut document, &ProjectData::default()).unwrap();
        let mut meta = tx
            .prepare("INSERT OR REPLACE INTO meta(key, value) VALUES (?1, ?2)")
            .unwrap();
        meta.execute(rusqlite::params![
            "format",
            b"webprobe-project-db 2".as_slice()
        ])
        .unwrap();
        meta.execute(rusqlite::params!["document", document])
            .unwrap();
    }
    tx.commit().unwrap();
}

/// Push `items`, `rate` a second when it is given. The time spent in the
/// pushes, and the longest one: what recording costs a proxy thread.
fn push_all(
    history: &ProxyHistory,
    items: Vec<HistEntry>,
    rate: Option<u32>,
) -> (Duration, Duration) {
    let start = Instant::now();
    let (mut spent, mut longest) = (Duration::ZERO, Duration::ZERO);
    for (at, item) in items.into_iter().enumerate() {
        if let Some(rate) = rate {
            let due = Duration::from_secs_f64(at as f64 / f64::from(rate));
            std::thread::sleep(due.saturating_sub(start.elapsed()));
        }
        let pushed = Instant::now();
        history.push(item);
        let took = pushed.elapsed();
        spent += took;
        longest = longest.max(took);
    }
    (spent, longest)
}

/// The "recorded live" mode; see the top of this file.
fn recorded_live(n: u64, dir: &str, rate: Option<u32>) {
    let entries =
        |from: u64, to: u64| -> Vec<HistEntry> { (from..to).map(|i| item(i).to_entry()).collect() };
    // The same pushes with nobody listening.
    let alone = push_all(&ProxyHistory::default(), entries(0, n), rate);

    let path = Path::new(dir).join("bench-live.wpdb");
    let _ = std::fs::remove_file(&path);
    let rest = ProjectData::default();
    let history = ProxyHistory::default();
    let writer = HistoryWriter::start(&history, &path, None, || rest.clone()).unwrap();
    let items = entries(0, n);
    let start = Instant::now();
    let pushes = push_all(&history, items, rate);
    writer.flush().unwrap();
    let written = start.elapsed();
    let stats = writer.stats();

    push_all(&history, entries(n, n + 100), None);
    history.update(6, |e| e.note = Some("x".into()));
    let start = Instant::now();
    writer.save(&rest).unwrap();
    let save = start.elapsed();
    let start = Instant::now();
    writer.save(&rest).unwrap();
    let save_again = start.elapsed();
    history.detach();
    let start = Instant::now();
    writer.close().unwrap();
    let close = start.elapsed();

    let start = Instant::now();
    let loaded = project::load(&path).unwrap().history.len();
    let load = start.elapsed();
    let per_push = |(spent, longest): (Duration, Duration)| {
        format!(
            "{:.1}us (longest {longest:?})",
            spent.as_secs_f64() * 1e6 / n.max(1) as f64
        )
    };
    println!(
        "n={n} recorded live: push={} push_without_writer={} written_in={written:?} ({:.0} items/s) commits={} longest_wait={:?} most_waiting={} late={}",
        per_push(pushes),
        per_push(alone),
        n as f64 / written.as_secs_f64(),
        stats.commits,
        stats.longest_wait,
        stats.most_waiting,
        stats.late,
    );
    println!(
        "n={n} recorded live: save_after_100_new={save:?} save_again={save_again:?} close={close:?} load={load:?} loaded={loaded} file={:.1}MB",
        std::fs::metadata(&path).unwrap().len() as f64 / 1e6
    );
}

fn main() {
    let n: u64 = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(20000);
    let dir = std::env::args().nth(2).unwrap();
    let rate: Option<u32> = std::env::args().nth(3).and_then(|s| s.parse().ok());
    let data = ProjectData {
        history: (0..n).map(item).collect(),
        ..Default::default()
    };
    // The same project 100 items later, with one note added.
    let mut later = data.clone();
    later.history.extend((n..n + 100).map(item));
    if let Some(entry) = later.history.get_mut(5) {
        entry.note = Some("x".into());
    }
    let all: Vec<usize> = (0..data.history.len()).collect();
    let mut changed: Vec<usize> = (data.history.len()..later.history.len()).collect();
    changed.push(5);

    for (form, file) in [
        ("json", "bench.wp"),
        ("format 2", "bench-2.wpdb"),
        ("format 3", "bench-3.wpdb"),
    ] {
        let path = Path::new(&dir).join(file);
        let _ = std::fs::remove_file(&path);
        let save = |data: &ProjectData, rows: &[usize]| {
            let start = Instant::now();
            if form == "format 2" {
                save_format_2(&path, &data.history, rows);
            } else {
                project::save(&path, data).unwrap();
            }
            start.elapsed()
        };
        let first = save(&data, &all);
        let again = save(&later, &changed);
        let start = Instant::now();
        let back = project::load(&path).unwrap();
        let load = start.elapsed();
        println!(
            "n={n} {form}: first_save={first:?} save_after_100_new={again:?} load={load:?} loaded={} file={:.1}MB",
            back.history.len(),
            std::fs::metadata(&path).unwrap().len() as f64 / 1e6
        );
    }
    recorded_live(n, &dir, rate.filter(|rate| *rate > 0));
}
