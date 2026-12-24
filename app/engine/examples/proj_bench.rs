//! Save and load times and file sizes of a project as JSON, as a format 2
//! database (whole messages in each history row) and as a format 3 one (the
//! body table). The table in docs/PROJECT-DATABASE.md comes from this:
//!
//! `cargo run --release -p webprobe-engine --example proj_bench -- N DIR`
//!
//! With `walk` in place of DIR it measures reading a history of N rows in
//! memory instead (the rows have no messages, so a million fit): a visit of
//! every row over all items read whole, and over [`ProxyHistory::walk`], each
//! with the longest time a row recorded meanwhile had to wait.
//!
//! A JSON project may not pass 1 GB, which this traffic reaches at about
//! 170,000 items. For more, and for memory (DL-6), there are two modes that
//! use the database form only:
//!
//! - `-- N DIR build` writes the project, 50,000 items a save, in the newest
//!   format. `-- N DIR build 3` (or 4) writes it in that format, which its saves
//!   keep, so that `open` measures the same steps in each.
//! - `-- N DIR from FILE` writes the project FILE there instead, and `from FILE 4`
//!   in that format. It checks that each item reads the same.
//! - `-- N DIR open` opens it as the app does, searches the response bodies
//!   and saves it again, with the time and the resident memory of each step.
//!   Run it in a process of its own, with the cache dropped before it for a
//!   cold start: nothing of the file is read before. It says when the table can
//!   be used, and when the titles and notes behind it are in too. The file is
//!   as it was at the end.
//! - `-- N DIR open settle` lets the disk catch up (`sync`) before the saves.
//! - `-- N DIR open now` saves right after opening, without the reads and the
//!   searches between them, in which the disk catches up too.
//! - `-- N DIR open whole` opens the way a file without an index is opened,
//!   which copies every message. With `now` it shows what a save waits for
//!   when those copies are not on the disk yet.
//!
//! `written` is what the kernel counts for the process, and that can be a
//! hundred times too much: when a file was read from end to end, its pages are
//! in memory in large pieces, and changing 4 KB of one counts all of it.
//! `to_disk` is what the disk was given meanwhile, by every program.
//!
//! - `-- N DIR open heap` counts the heap too: what is held after a step and
//!   the most that was held during it. Counting costs time, so take the
//!   times from a run without it.
//!
//! The traffic is made up but shaped like a session: HTML and JSON
//! responses of a few KB built from repeated words, 20% of responses exact
//! repeats and 10% incompressible. This build no longer writes format 2, so
//! its rows are written here; its times leave out the little that a real
//! save did besides writing rows.

use std::alloc::{GlobalAlloc, Layout, System};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::time::Instant;
use webprobe_engine::net::Shared;
use webprobe_engine::project::{self, HistoryItems, ProjectData, ProjectHistory};
use webprobe_engine::search::{SearchOptions, SearchSource, SearchTools, search_all};
use webprobe_session::history::{ProxyHistory, Row, Which};
use webprobe_support::body::{Body, spill};
use webprobe_support::hist::HistEntry;

/// The system allocator, with a count of the bytes held while `COUNTING`.
struct Counting;

static COUNTING: AtomicBool = AtomicBool::new(false);
/// Signed: what was allocated before the count began may be freed during it.
static LIVE: AtomicIsize = AtomicIsize::new(0);
static PEAK: AtomicIsize = AtomicIsize::new(0);

fn count(change: isize) {
    if COUNTING.load(Ordering::Relaxed) {
        let live = LIVE.fetch_add(change, Ordering::Relaxed) + change;
        if change > 0 {
            PEAK.fetch_max(live, Ordering::Relaxed);
        }
    }
}

// SAFETY: every call goes straight to the system allocator with the same
// arguments; only a byte count is kept beside it.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count(layout.size() as isize);
        // SAFETY: the caller's contract, passed on unchanged.
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        count(layout.size() as isize);
        // SAFETY: the caller's contract, passed on unchanged.
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        count(-(layout.size() as isize));
        // SAFETY: the caller's contract, passed on unchanged.
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        count(new_size as isize - layout.size() as isize);
        // SAFETY: the caller's contract, passed on unchanged.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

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
        derived: None,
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
    let kept = |e: &Row| e.path().ends_with("7?q=1");
    time_reads(&format!("walk n={n} no reader"), &history, || {
        std::thread::sleep(std::time::Duration::from_millis(50));
        0
    });
    time_reads(&format!("walk n={n} shot"), &history, || {
        let rows = history.shot();
        rows.rows().filter(|e| kept(e)).count()
    });
    time_reads(&format!("walk n={n} walk"), &history, || {
        history.count(Which::All, kept)
    });
    time_reads(&format!("walk n={n} newest 200"), &history, || {
        history.newest(Which::All, 200, kept).len()
    });
}

/// The process's resident memory: its own (heap, stacks) and mapped files.
/// Empty where there is no `/proc`.
fn resident() -> String {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let kb = |name: &str| -> Option<f64> {
        let line = status.lines().find_map(|l| l.strip_prefix(name))?;
        line.split_whitespace().next()?.parse().ok()
    };
    match (kb("RssAnon:"), kb("RssFile:")) {
        (Some(own), Some(files)) => format!(
            " resident={:.0}MB mapped_files={:.0}MB",
            own / 1e3,
            files / 1e3
        ),
        _ => String::new(),
    }
}

/// What the process has waited for the disk so far: the page faults that had to
/// read, and the bytes read and written. It tells a step that does much from
/// one whose pages were no longer in memory. `None` where there is no `/proc`.
fn disk() -> Option<[u64; 3]> {
    let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
    // After the name, which may hold spaces: the 12th field is majflt.
    let faults = stat.rsplit_once(')')?.1.split_whitespace().nth(9)?;
    let io = std::fs::read_to_string("/proc/self/io").ok()?;
    let bytes = |name: &str| -> Option<u64> {
        let line = io.lines().find_map(|l| l.strip_prefix(name))?;
        line.trim().parse().ok()
    };
    Some([
        faults.parse().ok()?,
        bytes("read_bytes:")?,
        bytes("write_bytes:")?,
    ])
}

/// The bytes the disk that holds `dir` was given so far, by the whole machine.
/// `None` where that is not known.
#[cfg(target_os = "linux")]
fn given_to_disk(dir: &Path) -> Option<u64> {
    use std::os::linux::fs::MetadataExt as _;
    let dev = std::fs::metadata(dir).ok()?.st_dev();
    // As glibc's major() and minor() take it apart.
    let major = ((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff);
    let minor = (dev & 0xff) | ((dev >> 12) & !0xff);
    let stats = std::fs::read_to_string("/proc/diskstats").ok()?;
    stats.lines().find_map(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let here = [major.to_string(), minor.to_string()];
        let same = fields.get(..2)? == [here[0].as_str(), here[1].as_str()];
        same.then(|| fields.get(9)?.parse::<u64>().ok())
            .flatten()
            .map(|sectors| sectors * 512)
    })
}

#[cfg(not(target_os = "linux"))]
fn given_to_disk(_dir: &Path) -> Option<u64> {
    None
}

/// What the whole machine has yet to write to its disks. A save that waits for
/// the disk may have to wait for this too, whoever wrote it.
fn waiting() -> String {
    let info = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let mb = |name: &str| -> Option<f64> {
        let line = info.lines().find_map(|l| l.strip_prefix(name))?;
        Some(line.split_whitespace().next()?.parse::<f64>().ok()? / 1e3)
    };
    match (mb("Dirty:"), mb("Writeback:")) {
        (Some(dirty), Some(writing)) => {
            format!(" unwritten_before={dirty:.0}MB being_written_before={writing:.0}MB")
        }
        _ => String::new(),
    }
}

/// Run one step and print what it took and what is held after it.
fn step<T>(what: &str, run: impl FnOnce() -> T) -> T {
    PEAK.store(LIVE.load(Ordering::Relaxed), Ordering::Relaxed);
    let before = disk();
    let waiting = waiting();
    let start = Instant::now();
    let out = run();
    let took = start.elapsed();
    let heap = if COUNTING.load(Ordering::Relaxed) {
        let mb = |bytes: &AtomicIsize| bytes.load(Ordering::Relaxed) as f64 / 1e6;
        format!(" heap={:.0}MB peak={:.0}MB", mb(&LIVE), mb(&PEAK))
    } else {
        String::new()
    };
    let used = disk().zip(before);
    let used = used.map_or_else(String::new, |(now, before)| {
        let [faults, read, written] = [0, 1, 2].map(|n| now[n].saturating_sub(before[n]));
        format!(
            " disk_faults={faults} read={:.0}MB written={:.0}MB",
            read as f64 / 1e6,
            written as f64 / 1e6
        )
    });
    println!("  {what}: {took:?}{heap}{}{used}{waiting}", resident());
    out
}

/// Begin the file `path`: an empty one of an older format stays one, and the
/// newest is what a save makes.
fn begin(path: &Path, format: Option<u32>) {
    let _ = std::fs::remove_file(path);
    let body = match format {
        Some(3) => {
            "CREATE TABLE body(hash BLOB PRIMARY KEY, codec INTEGER NOT NULL,
                 raw_len INTEGER NOT NULL, data BLOB NOT NULL) WITHOUT ROWID;"
        }
        Some(4) => {
            "CREATE TABLE body(id INTEGER PRIMARY KEY, hash BLOB NOT NULL UNIQUE,
                 codec INTEGER NOT NULL, raw_len INTEGER NOT NULL, data BLOB NOT NULL);"
        }
        _ => return,
    };
    let format = format!("webprobe-project-db {}", format.unwrap_or_default());
    let conn = rusqlite::Connection::open(path).unwrap();
    conn.execute_batch(body).unwrap();
    conn.execute_batch("CREATE TABLE meta(key TEXT PRIMARY KEY, value BLOB NOT NULL)")
        .unwrap();
    let format = rusqlite::params![format.as_bytes()];
    conn.execute("INSERT INTO meta VALUES ('format', ?1)", format)
        .unwrap();
}

/// The older format that is asked for.
fn older(words: &[String]) -> Option<u32> {
    words.iter().filter_map(|w| w.parse().ok()).next()
}

/// The `from` mode: see the top of the file.
fn from_bench(path: &Path, words: &[String]) {
    let from = Path::new(words.get(1).expect("the project to write again"));
    begin(path, older(&words[2..]));
    let data = project::load(from).unwrap();
    let start = Instant::now();
    project::save(path, &data).unwrap();
    let took = start.elapsed();
    let start = Instant::now();
    let back = project::load(path).unwrap();
    let loaded = start.elapsed();
    assert_eq!(data.history.len(), back.history.len());
    for (a, b) in data.history.iter().zip(back.history.iter()) {
        let [a, b] = [a, b].map(|item| serde_json::to_vec(item).unwrap());
        assert!(a == b, "an item does not read the same");
    }
    let size = |path: &Path| std::fs::metadata(path).unwrap().len() as f64 / 1e6;
    println!(
        "format {}: {} items, first_save={took:?} load={loaded:?} file={:.1}MB, from {:.1}MB, all the same",
        older(&words[2..]).map_or("newest".into(), |f| f.to_string()),
        back.history.len(),
        size(path),
        size(from)
    );
}

/// The `build` mode: see the top of the file.
fn build_bench(n: u64, path: &Path, format: Option<u32>) {
    begin(path, format);
    let start = Instant::now();
    let mut data = ProjectData::default();
    let mut at = 0;
    while at < n {
        let next = (at + 50_000).min(n);
        data.history.extend((at..next).map(item));
        project::save(path, &data).unwrap();
        at = next;
    }
    println!(
        "n={n} format {} built in {:?}, file={:.1}MB{}",
        format.map_or("newest".into(), |f| f.to_string()),
        start.elapsed(),
        std::fs::metadata(path).unwrap().len() as f64 / 1e6,
        // Its own memory, and what it has mapped of the temporary files.
        resident()
    );
}

/// The `open` mode: see the top of the file.
fn open_bench(n: u64, path: &Path, words: &[String]) {
    let asked = |word: &str| words.iter().any(|w| w == word);
    let (settle, now, whole) = (asked("settle"), asked("now"), asked("whole"));
    println!("n={n} {}", words.join(" "));
    let opening = Instant::now();
    let data = step("open: the rows", || {
        let read = if whole { project::load } else { project::open };
        read(path).unwrap()
    });
    assert_eq!(
        data.history.len() as u64,
        n,
        "the project was built with another N"
    );
    let shared = Shared::in_memory();
    // Quick when the project opened from its index, and a copy of every
    // message when it did not.
    let ready = step("make the rows ready", || project::prepare_history(&data));
    step("replace_with", || shared.history.replace_with(ready));
    step("drop what was read", || drop(data));
    // The ids in the table's order, as the first view of it is built.
    let listed = step("list the rows", || {
        shared.history.ids(Which::All, |row| !row.path().is_empty())
    });
    assert_eq!(listed.len() as u64, n);
    drop(listed);
    println!("  the table can be used after {:?}", opening.elapsed());
    let rest = step("the rest of the index", project::db::load_rest);
    rest.unwrap();
    println!(
        "  everything of the index is in after {:?}",
        opening.elapsed()
    );
    let sizes = rusqlite::Connection::open(path).unwrap().query_row(
        "SELECT (SELECT sum(length(data)) FROM history_index),
                (SELECT sum(length(data)) FROM history_texts)",
        [],
        |r| Ok((r.get::<_, Option<i64>>(0)?, r.get::<_, Option<i64>>(1)?)),
    );
    if let (Some(rows), Some(rest)) = sizes.unwrap_or_default() {
        let mb = |bytes: i64| bytes as f64 / 1e6;
        println!(
            "  the index has {:.1}MB of rows and {:.1}MB of the rest",
            mb(rows),
            mb(rest)
        );
    }
    let from_index =
        (shared.history.row(n / 2)).is_some_and(|row| row.request().filed_as().is_some());
    println!("  opened from its index: {from_index}");
    let read_some = || {
        for id in (0..1000).map(|i| i * n / 1000) {
            let entry = shared.history.entry(id);
            std::hint::black_box(entry.map(|e| e.req_raw.len() + e.resp_len));
            let response = shared.history.row(id).and_then(|row| row.response());
            std::hint::black_box(response.map(|r| r.len()));
        }
    };

    // A term that is nowhere, so every response body is searched to its end.
    let absent = SearchOptions {
        in_request_headers: false,
        in_request_body: false,
        in_response_headers: false,
        tools: SearchTools::only(SearchSource::Proxy),
        ..SearchOptions::text("not-in-any-body")
    };
    if !now {
        step("read the messages of 1,000 items", read_some);
    }
    let searches: &[&str] = if now {
        &[]
    } else {
        &["body search", "body search again"]
    };
    for what in searches {
        let (hits, summary) = step(what, || search_all(&shared, &absent).unwrap());
        assert_eq!((hits.len(), summary.searched as u64), (0, n));
    }

    // As the app does it: from the session's rows, not from what was read.
    let dir = path.parent().unwrap();
    let save = |what: &str| {
        let before = given_to_disk(dir);
        step(what, || {
            let data = ProjectData {
                history: HistoryItems::of_session(shared.history.shot()),
                ..Default::default()
            };
            project::save(path, &data).unwrap();
        });
        if let Some((now, before)) = given_to_disk(dir).zip(before) {
            println!(
                "    to_disk={:.1}MB",
                now.saturating_sub(before) as f64 / 1e6
            );
        }
        let index = rusqlite::Connection::open(path).unwrap().query_row(
            "SELECT count(*), max(key) FROM history_index",
            [],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
        );
        // A block that is written gets the next number.
        let (blocks, newest) = index.unwrap();
        println!("    index: {blocks} blocks, the newest is number {newest}");
        if let Some(t) = project::db::last_save() {
            println!(
                "    rows={:?} bodies={:?} index={:?} unused={:?} rest={:?} commit={:?} journal={:.1}MB",
                t.rows,
                t.bodies,
                t.index,
                t.unused,
                t.rest,
                t.commit,
                t.journal_bytes as f64 / 1e6
            );
        }
    };
    if settle {
        // The disk is given what is waiting for it first. When the saves are
        // quick after this and slow without it, they waited behind what
        // opening the project wrote.
        step("sync", || {
            std::process::Command::new("sync").status().unwrap();
        });
    }
    save("first save, nothing changed");
    save("second save, nothing changed");
    let new = (n..n + 100).map(|i| item(i).to_entry());
    shared.history.extend(new);
    save("save after 100 new");
    shared.history.retain(|e| e.id <= n);
    save("save after deleting those 100");
    // What a backup, a Save as and a session's first save do.
    let copy = path.with_file_name("bench-copy.wpdb");
    let _ = std::fs::remove_file(&copy);
    step("save everything to a new file", || {
        let data = ProjectData {
            history: HistoryItems::of_session(shared.history.shot()),
            ..Default::default()
        };
        project::save(&copy, &data).unwrap();
    });
    // What an automatic backup does.
    step("back the project up", || {
        let data = ProjectData {
            history: HistoryItems::of_session(shared.history.shot()),
            ..Default::default()
        };
        let part = path.with_file_name("bench-part.wpdb");
        let make = Box::new(move || data);
        let done = Box::new(|result: Result<(), _>| result.expect("backup"));
        project::backup_in_background(Some(path.to_path_buf()), part, make, done);
        project::wait_for_saves();
    });
    println!("    {:?}", project::db::last_save());
    let _ = std::fs::remove_file(&copy);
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
    let words: Vec<String> = std::env::args().skip(3).collect();
    if let Some(mode) = words.first() {
        COUNTING.store(words.iter().any(|w| w == "heap"), Ordering::Relaxed);
        let path = Path::new(&dir).join("bench-large.wpdb");
        return match mode.as_str() {
            "build" => build_bench(n, &path, older(&words)),
            "from" => from_bench(&path, &words),
            "open" => open_bench(n, &path, &words),
            _ => panic!("the modes are build, from and open, not {mode}"),
        };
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
