//! Save and load times and file sizes of a project as JSON, as a format 2
//! database (whole messages in each history row) and as a format 3 one (the
//! body table). The table in docs/PROJECT-DATABASE.md comes from this:
//!
//! `cargo run --release -p webprobe-engine --example proj_bench -- N DIR`
//!
//! With `walk` in place of DIR it measures reading a history of N rows in
//! memory instead (the rows have no messages, so a million fit): a visit of
//! every row over a copy of the list, and over [`ProxyHistory::walk`], each
//! with the longest time a row recorded meanwhile had to wait.
//!
//! The traffic is made up but shaped like a session: HTML and JSON
//! responses of a few KB built from repeated words, 20% of responses exact
//! repeats and 10% incompressible. This build no longer writes format 2, so
//! its rows are written here; its times leave out the little that a real
//! save did besides writing rows.

use std::path::Path;
use std::time::Instant;
use webprobe_engine::project::{self, ProjectData, ProjectHistory};
use webprobe_session::history::{ProxyHistory, Row, Which};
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

fn small_row(id: u64) -> HistEntry {
    HistEntry {
        id,
        method: "GET".into(),
        host: "h.test".into(),
        port: 80,
        path: format!("/p/{id}?q=1"),
        status: "200".into(),
        ..Default::default()
    }
}

/// Run `read` ten times while another thread records a row every 100
/// microseconds, and print the median time and the longest a row waited.
fn time_reads(what: &str, history: &ProxyHistory, read: impl Fn() -> usize) {
    use std::sync::atomic::{AtomicBool, Ordering};
    let done = AtomicBool::new(false);
    std::thread::scope(|threads| {
        let recorder = threads.spawn(|| {
            let mut longest = std::time::Duration::ZERO;
            while !done.load(Ordering::Relaxed) {
                let row = small_row(history.max_id() + 1);
                let start = Instant::now();
                history.push(row);
                longest = longest.max(start.elapsed());
                std::thread::sleep(std::time::Duration::from_micros(100));
            }
            longest
        });
        let mut times: Vec<_> = (0..10)
            .map(|_| {
                let start = Instant::now();
                std::hint::black_box(read());
                start.elapsed()
            })
            .collect();
        done.store(true, Ordering::Relaxed);
        let longest = recorder.join().unwrap();
        times.sort();
        println!("{what}: median={:?} longest_push={longest:?}", times[5]);
    });
}

/// The `walk` line: see the top of the file.
fn walk_bench(n: u64) {
    let history = ProxyHistory::default();
    history.extend((1..=n).map(small_row));
    let kept = |e: &HistEntry| e.path.ends_with("7?q=1");
    time_reads(&format!("walk n={n} no reader"), &history, || {
        std::thread::sleep(std::time::Duration::from_millis(50));
        0
    });
    time_reads(&format!("walk n={n} copy of the list"), &history, || {
        let rows: Vec<Row> = history.every_row();
        rows.iter().filter(|e| kept(e)).count()
    });
    time_reads(&format!("walk n={n} walk"), &history, || {
        history.count(Which::All, kept)
    });
    time_reads(&format!("walk n={n} newest 200"), &history, || {
        history.newest(Which::All, 200, kept).len()
    });
}

fn main() {
    let n: u64 = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(20000);
    let dir = std::env::args().nth(2).unwrap();
    if dir == "walk" {
        return walk_bench(n);
    }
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
}
