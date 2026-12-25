use std::io::{Read, Write};
use std::sync::Arc;

use super::*;
use crate::steady::SendFailed;

/// The short names Windows would give `long` names in one folder: none for
/// a name that already fits eight characters and three, else six
/// characters, a tilde and the first free number, and three characters of
/// the last extension. From the fifth name that shortens alike, two
/// characters and four hex digits of a checksum take the place of six.
fn short_names(long: &[&str]) -> Vec<String> {
    let clean = |s: &str| -> String {
        s.chars()
            .filter(|c| !" .".contains(*c))
            .map(|c| {
                if "+,;=[]".contains(c) {
                    '_'
                } else {
                    c.to_ascii_uppercase()
                }
            })
            .collect()
    };
    let mut taken: Vec<String> = Vec::new();
    for name in long {
        let (stem, ext) = match name.rfind('.') {
            Some(i) if i > 0 => (&name[..i], &name[i + 1..]),
            _ => (*name, ""),
        };
        let plain = |s: &str| {
            s.chars()
                .all(|c| c.is_ascii_alphanumeric() || "_-".contains(c))
        };
        if stem.len() <= 8 && ext.len() <= 3 && plain(stem) && plain(ext) {
            taken.push(name.to_ascii_uppercase());
            continue;
        }
        let (stem, ext) = (clean(stem), clean(ext));
        let ext: String = ext.chars().take(3).collect();
        let dot = if ext.is_empty() { "" } else { "." };
        let mut short = None;
        for n in 1..=4 {
            let base: String = stem.chars().take(6).collect();
            let candidate = format!("{base}~{n}{dot}{ext}");
            if !taken.contains(&candidate) {
                short = Some(candidate);
                break;
            }
        }
        let short = short.unwrap_or_else(|| {
            let sum = name
                .bytes()
                .fold(0u16, |a, b| a.wrapping_mul(31).wrapping_add(b.into()));
            let base: String = stem.chars().take(2).collect();
            format!("{base}{sum:04X}~1{dot}{ext}")
        });
        taken.push(short);
    }
    taken
}

/// DOS wildcard match: `*` any run of characters, `?` exactly one.
fn wild(pattern: &[u8], name: &[u8]) -> bool {
    match pattern.split_first() {
        None => name.is_empty(),
        Some((b'*', rest)) => (0..=name.len()).any(|i| wild(rest, &name[i..])),
        Some((b'?', rest)) => !name.is_empty() && wild(rest, &name[1..]),
        Some((c, rest)) => name.first() == Some(c) && wild(rest, &name[1..]),
    }
}

/// How the stand-in server behaves.
#[derive(Clone)]
struct Iis {
    /// The folder and the long names in it.
    dir: &'static str,
    files: Vec<&'static str>,
    /// The methods and URL endings that show the difference.
    methods: Vec<&'static str>,
    endings: Vec<&'static str>,
    /// Status and body when a short name matches, and when none does.
    hit: (u16, &'static str),
    miss: (u16, &'static str),
    /// `?` works as a wildcard for one character.
    question: bool,
    /// The error page repeats the path asked for.
    reflect: bool,
    /// Every body carries a number that changes.
    noise: bool,
}

impl Iis {
    /// IIS as the classic write-ups have it: any method, 404 for a match
    /// and 400 for none.
    fn classic(files: &[&'static str]) -> Self {
        Iis {
            dir: "/",
            files: files.to_vec(),
            methods: vec!["GET", "OPTIONS", "HEAD", "TRACE"],
            endings: vec![],
            hit: (404, "Not Found"),
            miss: (400, "Bad Request"),
            question: true,
            reflect: false,
            noise: false,
        }
    }

    fn answer(&self, request: &[u8], count: usize) -> Vec<u8> {
        let text = String::from_utf8_lossy(request);
        let mut words = text.split_whitespace();
        let (method, target) = (words.next().unwrap_or(""), words.next().unwrap_or(""));
        let path =
            String::from_utf8_lossy(&webprobe_support::util::url_decode_bytes(target.as_bytes()))
                .into_owned();
        let mut answer = (404, "The resource cannot be found");
        if let Some(rest) = path.strip_prefix(self.dir) {
            let (pattern, ending) = match rest.find('/') {
                Some(i) => (&rest[..i], &rest[i..]),
                None => (rest, ""),
            };
            let wildcard = pattern.contains('*') || (self.question && pattern.contains('?'));
            let shows = self.methods.contains(&method)
                && (self.endings.is_empty() || self.endings.contains(&ending));
            if pattern.contains('~') && wildcard && shows {
                // Where `?` is no wildcard it is a character no name holds.
                let pattern = pattern.to_ascii_uppercase();
                let pattern = if self.question {
                    pattern
                } else {
                    pattern.replace('?', "\u{1}")
                };
                let matched = short_names(&self.files)
                    .iter()
                    .any(|name| wild(pattern.as_bytes(), name.as_bytes()));
                answer = if matched { self.hit } else { self.miss };
            }
        }
        let mut body = answer.1.to_string();
        if self.reflect {
            body.push_str(&format!(" <p>Requested URL: {target}</p>"));
        }
        if self.noise {
            body.push_str(&format!(" <!-- request {count} -->"));
        }
        format!(
            "HTTP/1.1 {} X\r\nServer: Microsoft-IIS/8.5\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            answer.0,
            body.len()
        )
        .into_bytes()
    }
}

/// A sender that answers as `iis` does, and the targets it was asked for.
fn sender(iis: Iis) -> (Sender, Arc<Mutex<Vec<String>>>) {
    let asked = Arc::new(Mutex::new(Vec::new()));
    let log = asked.clone();
    let send: Sender = Arc::new(move |req: &[u8]| {
        let line = String::from_utf8_lossy(req)
            .lines()
            .next()
            .unwrap_or_default()
            .to_string();
        let count = {
            let mut log = log.lock();
            log.push(line);
            log.len()
        };
        Ok(iis.answer(req, count))
    });
    (send, asked)
}

const ORIGIN: &str = "http://iis.test";

fn go(iis: Iis, cfg: &ShortNameConfig) -> (ShortNameRun, Vec<String>) {
    let (send, asked) = sender(iis.clone());
    let control = Control::new();
    let run = run(ORIGIN, "iis.test", iis.dir, cfg, &send, &|_| true, &control).unwrap();
    let asked = asked.lock().clone();
    (run, asked)
}

fn names(run: &ShortNameRun) -> Vec<&str> {
    run.names.iter().map(|n| n.name.as_str()).collect()
}

const FILES: [&str; 11] = [
    "web.config.bak",
    "administration",
    "global.asax.old",
    "default.aspx",
    "backup_2019.zip",
    "backup_2020.zip",
    "index.htm",
    "a b.js",
    "scripts-old.js",
    "scripts-all.json",
    "site.js",
];

const SHORT: [&str; 9] = [
    "AB~1.JS",
    "ADMINI~1",
    "BACKUP~1.ZIP",
    "BACKUP~2.ZIP",
    "DEFAUL~1.ASP",
    "GLOBAL~1.OLD",
    "SCRIPT~1.JS",
    "SCRIPT~1.JSO",
    "WEBCON~1.BAK",
];

#[test]
fn the_stand_in_shortens_names_as_windows_does() {
    let mut short = short_names(&FILES);
    short.sort();
    let with_tilde: Vec<&str> = short
        .iter()
        .map(String::as_str)
        .filter(|n| n.contains('~'))
        .collect();
    assert_eq!(with_tilde, SHORT);
    assert!(short.contains(&"INDEX.HTM".to_string()) && short.contains(&"SITE.JS".to_string()));
    // The fifth name that shortens alike gets a checksum.
    let many = short_names(&[
        "reports-1.txt",
        "reports-2.txt",
        "reports-3.txt",
        "reports-4.txt",
        "reports-5.txt",
    ]);
    assert_eq!(
        &many[..4],
        [
            "REPORT~1.TXT",
            "REPORT~2.TXT",
            "REPORT~3.TXT",
            "REPORT~4.TXT"
        ]
    );
    assert!(many[4].starts_with("RE") && many[4].ends_with("~1.TXT") && many[4].len() == 12);
    assert!(wild(b"WEB*~1*", b"WEBCON~1.BAK") && !wild(b"WEB?~1*", b"WEBCON~1.BAK"));
    assert!(wild(b"*ADMINI~1", b"ADMINI~1") && !wild(b"*BACKUP~1", b"BACKUP~1.ZIP"));
}

#[test]
fn the_names_of_a_folder_are_listed() {
    let (run, asked) = go(Iis::classic(&FILES), &ShortNameConfig::default());
    assert_eq!(names(&run), SHORT);
    assert_eq!(
        run.detection,
        Some(Detection {
            method: "GET".into(),
            ending: "/a.aspx".into(),
            match_status: 404,
            no_match_status: 400,
            by_body: false,
        })
    );
    assert_eq!(run.stopped, None);
    assert_eq!(run.sent, asked.len());
    assert_eq!(run.failed, 0);
    assert!(run.sent < 2_500, "{} requests", run.sent);
    let admin = run.names.iter().find(|n| n.name == "ADMINI~1").unwrap();
    assert!(!admin.has_extension);
    assert_eq!(admin.path, "/ADMINI~1");
    assert!(run.names.iter().filter(|n| n.has_extension).count() == 8);
    // Every request is a GET of a pattern with a wildcard and a tilde.
    for line in &asked {
        assert!(
            line.starts_with("GET /") && line.ends_with("/a.aspx HTTP/1.1"),
            "{line}"
        );
        assert!(line.contains('~') && line.contains('*'), "{line}");
    }
    assert_eq!(
        summary(&run),
        format!(
            "IIS short names are given away (GET /a.aspx answers 404 for a match and 400 for none). 9 names listed with {} requests.",
            run.sent
        )
    );
}

#[test]
fn a_sixth_collision_and_rare_characters_are_listed_when_asked_for() {
    let files = [
        "reports-1.txt",
        "reports-2.txt",
        "reports-3.txt",
        "reports-4.txt",
        "reports-5.txt",
        "$recycle bin",
    ];
    let (run, _) = go(Iis::classic(&files), &ShortNameConfig::default());
    let found = names(&run);
    assert_eq!(found.len(), 5, "{found:?}");
    assert!(found.contains(&"REPORT~4.TXT"));
    assert!(
        found
            .iter()
            .any(|n| n.starts_with("RE") && n.ends_with("~1.TXT") && !n.starts_with("REPORT"))
    );
    let rare = ShortNameConfig {
        rare_chars: true,
        ..Default::default()
    };
    let (run, asked) = go(Iis::classic(&files), &rare);
    assert!(names(&run).contains(&"$RECYC~1"), "{:?}", names(&run));
    assert!(
        asked.iter().any(|l| l.contains("%25")),
        "a percent sign is encoded"
    );
}

#[test]
fn without_a_one_character_wildcard_the_same_names_cost_more_requests() {
    let (with, _) = go(Iis::classic(&FILES), &ShortNameConfig::default());
    let iis = Iis {
        question: false,
        ..Iis::classic(&FILES)
    };
    let (without, _) = go(iis, &ShortNameConfig::default());
    assert_eq!(names(&without), SHORT);
    assert!(
        without.sent > with.sent,
        "{} and {}",
        without.sent,
        with.sent
    );
}

#[test]
fn the_method_and_ending_that_tell_are_found() {
    // Newer IIS: only OPTIONS and TRACE show it, and only under a folder.
    let iis = Iis {
        dir: "/app/",
        methods: vec!["OPTIONS", "TRACE"],
        endings: vec!["/a.asp", "/a.ashx"],
        hit: (404, "Not Found"),
        miss: (200, ""),
        ..Iis::classic(&FILES)
    };
    let (run, asked) = go(iis, &ShortNameConfig::default());
    let d = run.detection.clone().unwrap();
    assert_eq!(
        (d.method.as_str(), d.ending.as_str()),
        ("OPTIONS", "/a.asp")
    );
    assert_eq!(
        (d.match_status, d.no_match_status, d.by_body),
        (404, 200, false)
    );
    assert_eq!(names(&run), SHORT);
    assert!(run.names.iter().all(|n| n.path.starts_with("/app/")));
    assert!(
        asked
            .iter()
            .all(|l| l.split(' ').nth(1).is_some_and(|t| t.starts_with("/app/")))
    );
}

#[test]
fn pages_that_differ_only_in_their_text_still_tell() {
    // The same status both ways; the page repeats the URL asked for, which
    // must not be taken for a difference, nor hide one.
    let iis = Iis {
        hit: (404, "File or directory not found"),
        miss: (404, "Bad request"),
        reflect: true,
        ..Iis::classic(&FILES)
    };
    let (run, _) = go(iis, &ShortNameConfig::default());
    assert!(run.detection.as_ref().is_some_and(|d| d.by_body));
    assert_eq!(names(&run), SHORT);
    assert!(summary(&run).contains("GET /a.aspx answers with another page"));
    // Statuses that differ decide even when every body is different.
    let noisy = Iis {
        noise: true,
        ..Iis::classic(&FILES)
    };
    let (run, _) = go(noisy, &ShortNameConfig::default());
    assert_eq!(names(&run), SHORT);
}

#[test]
fn a_server_without_the_behaviour_is_not_reported() {
    // Every path gets the same page, with the path in it.
    let plain = Iis {
        methods: vec![],
        reflect: true,
        ..Iis::classic(&FILES)
    };
    let (run, asked) = go(plain, &ShortNameConfig::default());
    assert_eq!(run.detection, None);
    assert!(run.names.is_empty());
    assert_eq!(run.sent, ENDINGS.len() * METHODS.len() * 2);
    assert_eq!(asked.len(), run.sent);
    assert_eq!(
        summary(&run),
        "No sign of IIS short names: a pattern that matches every short name is answered like one that matches none (64 requests)."
    );
    // A body that changes with every answer is not a difference either.
    let noisy = Iis {
        methods: vec![],
        noise: true,
        ..Iis::classic(&FILES)
    };
    let (run, _) = go(noisy, &ShortNameConfig::default());
    assert_eq!(run.detection, None);
    // And a folder with no name that needs a short form shows nothing.
    let (run, _) = go(
        Iis::classic(&["index.htm", "site.js"]),
        &ShortNameConfig::default(),
    );
    assert_eq!(run.detection, None);
}

#[test]
fn the_scope_is_asked_before_every_request() {
    let (send, asked) = sender(Iis::classic(&FILES));
    // Out of scope from the start: nothing is sent.
    let err = run(
        ORIGIN,
        "iis.test",
        "/",
        &ShortNameConfig::default(),
        &send,
        &|_| false,
        &Control::new(),
    );
    assert_eq!(
        err.unwrap_err(),
        ShortNameError::OutOfScope("http://iis.test/".into())
    );
    assert!(asked.lock().is_empty());

    // The scope changes while the run goes on: the 40th question is the
    // last one answered yes.
    let questions = Mutex::new(Vec::new());
    let gate = |url: &str| {
        let mut q = questions.lock();
        q.push(url.to_string());
        q.len() <= 40
    };
    let cfg = ShortNameConfig {
        threads: 1,
        ..Default::default()
    };
    let control = Control::new();
    let out = run(ORIGIN, "iis.test", "/", &cfg, &send, &gate, &control).unwrap();
    // One question for the folder itself, then one for each request.
    assert_eq!(out.sent, 39);
    assert_eq!(asked.lock().len(), 39);
    let questions = questions.lock().clone();
    assert_eq!(questions[0], "http://iis.test/");
    assert_eq!(questions[1], "http://iis.test/*~1*/a.aspx");
    assert_eq!(questions.len(), 41, "nothing is asked or sent after a no");
    let why = out.stopped.unwrap();
    assert!(
        why.starts_with("http://iis.test/") && why.ends_with("is out of scope"),
        "{why}"
    );
    assert!(questions.iter().all(|u| u.starts_with("http://iis.test/")));
}

#[test]
fn the_request_cap_is_kept_exactly() {
    for threads in [1, 8] {
        let cfg = ShortNameConfig {
            max_requests: 50,
            threads,
            ..Default::default()
        };
        let (run, asked) = go(Iis::classic(&FILES), &cfg);
        assert_eq!(run.sent, 50, "{threads} threads");
        assert_eq!(asked.len(), 50, "{threads} threads");
        assert_eq!(run.stopped.as_deref(), Some("Request cap of 50 reached"));
        assert!(summary(&run).ends_with("Ended early: Request cap of 50 reached."));
    }
    // The limit on names ends a run too.
    let cfg = ShortNameConfig {
        max_names: 2,
        ..Default::default()
    };
    let (run, _) = go(Iis::classic(&FILES), &cfg);
    assert_eq!(run.names.len(), 2);
    assert_eq!(run.stopped.as_deref(), Some("2 names listed, the limit"));
}

#[test]
fn a_paused_run_sends_nothing_until_it_is_resumed_and_a_stop_ends_it() {
    let (send, asked) = sender(Iis::classic(&FILES));
    let control = Arc::new(Control::new());
    control.pause();
    assert!(control.is_paused());
    let (c, s) = (control.clone(), send.clone());
    let worker = std::thread::spawn(move || {
        run(
            ORIGIN,
            "iis.test",
            "/",
            &ShortNameConfig::default(),
            &s,
            &|_| true,
            &c,
        )
        .unwrap()
    });
    std::thread::sleep(Duration::from_millis(250));
    assert_eq!(asked.lock().len(), 0, "paused before the first request");
    assert_eq!(control.sent(), 0);
    control.resume();
    let out = worker.join().unwrap();
    assert_eq!(names(&out), SHORT);
    assert_eq!(
        control.found().len(),
        SHORT.len(),
        "the window reads the same names"
    );

    // Paused in the middle, then stopped while paused.
    let (send, asked) = sender(Iis::classic(&FILES));
    let control = Arc::new(Control::new());
    let (c, log) = (control.clone(), asked.clone());
    let pausing: Sender = Arc::new(move |req: &[u8]| {
        // Four threads send: two may pass 99 between them unseen.
        if log.lock().len() >= 99 {
            c.pause();
        }
        send(req)
    });
    let c = control.clone();
    let cfg = ShortNameConfig {
        threads: 4,
        ..Default::default()
    };
    let worker = std::thread::spawn(move || {
        run(ORIGIN, "iis.test", "/", &cfg, &pausing, &|_| true, &c).unwrap()
    });
    let begun = Instant::now();
    while !control.is_paused() && begun.elapsed() < Duration::from_secs(20) {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(control.is_paused());
    std::thread::sleep(Duration::from_millis(250));
    let at_pause = asked.lock().len();
    // The requests already on their way end; no new one starts.
    assert!((100..=104).contains(&at_pause), "{at_pause}");
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(asked.lock().len(), at_pause, "nothing more while paused");
    control.stop();
    let out = worker.join().unwrap();
    assert_eq!(out.stopped.as_deref(), Some("Stopped"));
    assert_eq!(out.sent, at_pause);

    // A stop flag someone else holds ends a run as well.
    let flag = Arc::new(AtomicBool::new(true));
    let (send, asked) = sender(Iis::classic(&FILES));
    let control = Control::with_stop(flag);
    let out = run(
        ORIGIN,
        "iis.test",
        "/",
        &ShortNameConfig::default(),
        &send,
        &|_| true,
        &control,
    )
    .unwrap();
    assert_eq!((out.sent, asked.lock().len()), (0, 0));
    assert_eq!(out.stopped.as_deref(), Some("Stopped"));
}

#[test]
fn the_delay_spaces_the_requests_whatever_the_threads() {
    let cfg = ShortNameConfig {
        delay: Duration::from_millis(15),
        threads: 8,
        max_requests: 20,
        ..Default::default()
    };
    let begun = Instant::now();
    let (run, _) = go(Iis::classic(&FILES), &cfg);
    assert_eq!(run.sent, 20);
    // Nineteen gaps of 15 ms between twenty starts.
    assert!(
        begun.elapsed() >= Duration::from_millis(19 * 15),
        "{:?}",
        begun.elapsed()
    );
}

#[test]
fn a_server_that_stops_answering_readably_ends_the_run() {
    // After 200 requests everything is 503.
    let iis = Iis::classic(&FILES);
    let count = Arc::new(AtomicUsize::new(0));
    let c = count.clone();
    let send: Sender = Arc::new(move |req: &[u8]| {
        let n = c.fetch_add(1, Ordering::SeqCst);
        if n >= 200 {
            return Ok(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n".to_vec());
        }
        Ok(iis.answer(req, n))
    });
    let cfg = ShortNameConfig {
        threads: 1,
        ..Default::default()
    };
    let out = run(
        ORIGIN,
        "iis.test",
        "/",
        &cfg,
        &send,
        &|_| true,
        &Control::new(),
    )
    .unwrap();
    assert!(out.detection.is_some());
    // Each odd answer is asked for twice.
    assert_eq!(out.sent, 200 + ODD_MAX * 2);
    assert!(out.stopped.unwrap().contains("neither of the two"));

    // No answer at all: an error after ten tries, not a verdict.
    let tries = Arc::new(AtomicUsize::new(0));
    let t = tries.clone();
    let dead: Sender = Arc::new(move |_: &[u8]| {
        t.fetch_add(1, Ordering::SeqCst);
        Err(SendFailed("connection refused".into()))
    });
    let err = run(
        ORIGIN,
        "iis.test",
        "/",
        &cfg,
        &dead,
        &|_| true,
        &Control::new(),
    )
    .unwrap_err();
    assert_eq!(
        err,
        ShortNameError::NoAnswer("no answer from the server: connection refused".into())
    );
    assert_eq!(tries.load(Ordering::SeqCst), FAILED_IN_A_ROW_MAX);
}

#[test]
fn folders_and_patterns_are_written_as_the_url_needs_them() {
    for (path, want) in [
        ("", "/"),
        ("/", "/"),
        ("/app", "/"),
        ("/app/", "/app/"),
        ("/app/x.aspx?id=1", "/app/"),
        ("/a/b/c#frag", "/a/b/"),
        ("app/", "/"),
    ] {
        assert_eq!(folder_of(path), want, "{path:?}");
    }
    assert_eq!(in_url("web*~1.b?*"), "web*~1.b%3F*");
    assert_eq!(in_url("a&b#c%d e{f}`^"), "a%26b%23c%25d%20e%7Bf%7D%60%5E");
    assert_eq!(in_url("$(x)!'@_-"), "$(x)!'@_-");
}

/// The stand-in behind a real socket on 127.0.0.1.
fn listen(iis: Iis) -> (u16, Arc<AtomicUsize>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let served = Arc::new(AtomicUsize::new(0));
    let count = served.clone();
    webprobe_support::util::spawn_named("iis-stand-in", move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let (iis, count) = (iis.clone(), count.clone());
            webprobe_support::util::spawn_named("iis-stand-in-conn", move || {
                let mut request = Vec::new();
                let mut buf = [0u8; 4096];
                while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut buf) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => request.extend_from_slice(&buf[..n]),
                    }
                }
                let n = count.fetch_add(1, Ordering::SeqCst);
                let _ = s.write_all(&iis.answer(&request, n));
            });
        }
    });
    (port, served)
}

#[test]
fn a_loopback_server_is_listed_through_the_engine_s_own_sender_and_scope() {
    let iis = Iis {
        dir: "/app/",
        ..Iis::classic(&["web.config.bak", "administration", "secret-notes.txt"])
    };
    let (port, served) = listen(iis);
    let shared = crate::net::Shared::in_memory();
    let url = format!("http://127.0.0.1:{port}/app/default.aspx");
    // The Target scope holds only /app/ of this server.
    shared
        .scope
        .lock()
        .add_url(&format!("http://127.0.0.1:{port}/app/"), true);
    let scope = shared.clone();
    let gate = move |u: &str| scope.scope.lock().admits_found(u);
    let cfg = ShortNameConfig::default();
    let out = run_on(shared.clone(), &url, &cfg, &gate, &Control::new()).unwrap();
    assert_eq!(names(&out), ["ADMINI~1", "SECRET~1.TXT", "WEBCON~1.BAK"]);
    assert_eq!(out.names[2].path, "/app/WEBCON~1.BAK");
    assert_eq!(out.sent, served.load(Ordering::SeqCst));
    assert_eq!(out.failed, 0);

    // Another folder of the same server is not in that scope.
    let before = served.load(Ordering::SeqCst);
    let other = format!("http://127.0.0.1:{port}/other/");
    let err = run_on(shared.clone(), &other, &cfg, &gate, &Control::new()).unwrap_err();
    assert_eq!(err, ShortNameError::OutOfScope(other));
    // An exclude rule for the folder ends it the same way.
    shared
        .scope
        .lock()
        .add_url(&format!("http://127.0.0.1:{port}/app/"), false);
    assert!(matches!(
        run_on(shared.clone(), &url, &cfg, &gate, &Control::new()),
        Err(ShortNameError::OutOfScope(_))
    ));
    assert_eq!(
        served.load(Ordering::SeqCst),
        before,
        "nothing was sent out of scope"
    );
    assert_eq!(
        run_on(shared, "not a url", &cfg, &gate, &Control::new()).unwrap_err(),
        ShortNameError::NotUrl("not a url".into())
    );
}

/// A run that ends by itself (the cap, the name limit, the scope) must not
/// set a stop flag it was only given to read: for the agent tool that flag
/// is the whole task's cancel.
#[test]
fn a_run_that_ends_by_itself_leaves_the_caller_s_stop_flag_alone() {
    for (cfg, gate_limit, want) in [
        (
            ShortNameConfig {
                max_requests: 30,
                ..Default::default()
            },
            usize::MAX,
            "Request cap of 30 reached",
        ),
        (
            ShortNameConfig {
                max_names: 1,
                ..Default::default()
            },
            usize::MAX,
            "1 names listed, the limit",
        ),
        (ShortNameConfig::default(), 25, "is out of scope"),
    ] {
        let flag = Arc::new(AtomicBool::new(false));
        let (send, _) = sender(Iis::classic(&FILES));
        let control = Control::with_stop(flag.clone());
        let asked = AtomicUsize::new(0);
        let gate = |_: &str| asked.fetch_add(1, Ordering::SeqCst) < gate_limit;
        let out = run(ORIGIN, "iis.test", "/", &cfg, &send, &gate, &control).unwrap();
        assert!(
            out.stopped
                .as_deref()
                .is_some_and(|why| why.ends_with(want)),
            "{:?}",
            out.stopped
        );
        assert!(control.stopped(), "this run is over");
        assert!(
            !flag.load(Ordering::SeqCst),
            "{want}: the caller's flag was set"
        );
    }
    // The window's Stop ends its run and nothing else either.
    let flag = Arc::new(AtomicBool::new(false));
    let control = Control::with_stop(flag.clone());
    control.stop();
    assert!(control.stopped() && !flag.load(Ordering::SeqCst));
}
