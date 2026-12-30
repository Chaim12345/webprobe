//! The shared browser of the crawls, against a live Chromium.

use crate::crawl::{SeenRequest, browser_crawl, contexts_are_apart};
use crate::crawl_browser::*;
use crate::net::Shared;
use std::io::{Read, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use webprobe_support::sync::Mutex;

/// Each request's first line and body, in the order they came.
type Log = Arc<Mutex<Vec<String>>>;

/// A site on a loopback port. `page` gives the body for a first line.
fn site(page: impl Fn(&str) -> String + Send + Sync + 'static) -> (String, Log) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let (log, page) = (Log::default(), Arc::new(page));
    let seen = log.clone();
    std::thread::spawn(move || {
        for mut client in listener.incoming().flatten() {
            let (page, log) = (page.clone(), log.clone());
            std::thread::spawn(move || {
                let mut buf = [0; 8192];
                let n = client.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    return;
                }
                let request = String::from_utf8_lossy(&buf[..n]).into_owned();
                let first = request.lines().next().unwrap_or("").to_string();
                log.lock().push(first.clone());
                let body = page(&first);
                let _ = client.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                );
            });
        }
    });
    (origin, seen)
}

fn shared_with_chromium() -> Option<Arc<Shared>> {
    webprobe_support::paths::chromium().ok()?;
    let shared = Shared::in_memory();
    // Not the automatic choice, which may be Obscura.
    crate::scan_config::shared_config(&shared)
        .lock()
        .crawl
        .engine = "Chromium".into();
    Some(shared)
}

fn pid(shared: &Shared) -> Option<u32> {
    hold(shared).pids().first().copied()
}

fn kill_shared(shared: &Shared) {
    for pid in hold(shared).pids() {
        webprobe_support::util::kill_process_tree(pid, None, Duration::from_secs(1));
    }
}

fn started(shared: &Shared) -> usize {
    let events = shared.events.lock();
    (events.iter())
        .filter(|e| e.contains("crawl.browser.started"))
        .count()
}

fn paths(seen: &[SeenRequest]) -> Vec<String> {
    let path = |r: &SeenRequest| r.url.splitn(4, '/').nth(3).unwrap_or("").to_string();
    let mut paths: Vec<String> = seen.iter().map(path).collect();
    paths.sort();
    paths.dedup();
    paths
}

/// What Obscura is asked before it is shared; the browser WebProbe trusts
/// without asking has to pass it as well.
#[test]
fn chromium_keeps_contexts_apart_against_live_browser() {
    let Some(shared) = shared_with_chromium() else {
        return;
    };
    let bin = webprobe_support::paths::chromium().unwrap();
    let running = Running::start(&shared, &bin, &Engine::Chromium).unwrap();
    assert_eq!(contexts_are_apart(&shared, &running), Some(true));
}

/// A browser whose port was taken by another program never answers, and the
/// next one does.
#[cfg(unix)]
#[test]
fn a_browser_that_does_not_answer_is_started_again_against_live_browser() {
    use std::os::unix::fs::PermissionsExt as _;
    let Some(shared) = shared_with_chromium() else {
        return;
    };
    let real = webprobe_support::paths::chromium().unwrap();
    let dir = std::env::temp_dir().join(format!("webprobe-second-start-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (bin, mark) = (dir.join("browser"), dir.join("started"));
    // Only a crawl's browser is given this proxy, not a trial of the sandbox.
    let script = format!(
        "#!/bin/sh\ncase \"$*\" in *crawl.invalid*)\n  [ -e '{mark}' ] || {{ : > '{mark}'; exit 1; }};;\nesac\nexec '{real}' \"$@\"\n",
        mark = mark.display(),
        real = real.display(),
    );
    std::fs::write(&bin, script).unwrap();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    let running = Running::start(&shared, &bin, &Engine::Chromium);
    let first_failed = mark.exists();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(running.unwrap().is_running());
    assert!(first_failed);
    assert_eq!(started(&shared), 1);
}

/// Two start URLs of one site, one after the other and at the same time:
/// neither has what the other left in the browser, and one browser did
/// all of it.
#[test]
fn start_urls_share_the_browser_and_not_the_session_against_live_browser() {
    let Some(shared) = shared_with_chromium() else {
        return;
    };
    let (origin, log) = site(|first| {
        if first.contains("/told") {
            return String::new();
        }
        "<script>const had = document.cookie + '-' + localStorage.getItem('mark');\
         document.cookie = 'mark=1; path=/'; localStorage.setItem('mark', '1');\
         fetch('/told?had=' + encodeURIComponent(had));</script>"
            .into()
    });
    let held = hold(&shared);
    browser_crawl(&shared, &format!("{origin}/one")).unwrap();
    let first = pid(&shared).unwrap();
    browser_crawl(&shared, &format!("{origin}/two")).unwrap();
    std::thread::scope(|scope| {
        for n in 0..3 {
            let url = format!("{origin}/beside{n}");
            let shared = &shared;
            scope.spawn(move || browser_crawl(shared, &url).unwrap());
        }
    });
    assert_eq!((pid(&shared), started(&shared)), (Some(first), 1));
    let told: Vec<String> = (log.lock().iter())
        .filter(|l| l.contains("/told"))
        .cloned()
        .collect();
    assert_eq!(told.len(), 5, "{told:?}");
    for line in &told {
        assert!(line.contains("had=-null"), "{line}");
    }
    drop(held);
    // Elsewhere it cannot be told.
    #[cfg(unix)]
    assert!(!webprobe_support::util::process_exists(first));
}

/// An application that shows one page for every path, with a relative link:
/// the paths below a copy are not crawled, and a view that renders something
/// else is still followed.
#[test]
fn a_page_shown_for_every_path_does_not_trap_the_crawl_against_live_browser() {
    let Some(shared) = shared_with_chromium() else {
        return;
    };
    let (origin, log) = site(|_| {
        "<div id=view></div><script>document.getElementById('view').innerHTML = \
         location.pathname === '/b' ? '<a href=/only-b>b</a>' \
         : '<a href=/a>a</a><a href=/b>b</a><a href=x/>x</a>';</script>"
            .into()
    });
    browser_crawl(&shared, &format!("{origin}/")).unwrap();
    let log = log.lock();
    let asked = |path: &str| log.iter().any(|l| l.starts_with(&format!("GET {path} ")));
    for path in ["/a", "/b", "/x/", "/only-b"] {
        assert!(asked(path), "{path}: {log:?}");
    }
    assert!(!asked("/x/x/"), "{log:?}");
}

/// The browser is killed while a page loads: the start URL is crawled again,
/// all of it.
#[test]
fn a_browser_that_dies_is_replaced_against_live_browser() {
    let Some(shared) = shared_with_chromium() else {
        return;
    };
    let killed = AtomicBool::new(false);
    let scan = shared.clone();
    let (origin, _) = site(move |first| {
        if first.contains("/next") && !killed.swap(true, Ordering::SeqCst) {
            kill_shared(&scan);
        }
        "<a href=/next>next</a>".into()
    });
    let began = Instant::now();
    let crawled = browser_crawl(&shared, &format!("{origin}/")).unwrap();
    assert_eq!(started(&shared), 2);
    // A browser that is gone is not waited for: a command waits 30 s for its
    // answer.
    let took = began.elapsed();
    assert!(took < Duration::from_secs(30), "{took:?}");
    assert!(paths(&crawled).contains(&"next".to_string()));
}

/// A page that ends the browser each time it is loaded does not cost the
/// start URLs beside it anything they would have found.
#[test]
fn a_page_that_kills_the_browser_spoils_no_other_crawl_against_live_browser() {
    let Some(shared) = shared_with_chromium() else {
        return;
    };
    let scan = shared.clone();
    let (origin, _) = site(move |first| {
        let path = first.split(' ').nth(1).unwrap_or("");
        if path.starts_with("/bad") {
            // The others are under way by then.
            std::thread::sleep(Duration::from_millis(1200));
            kill_shared(&scan);
        }
        // Enough pages to be under way still when /bad is loaded again.
        match path.len() {
            3 => (1..=8)
                .map(|n| format!("<a href={path}-{n}>{n}</a>"))
                .collect(),
            _ => String::new(),
        }
    });
    let _held = hold(&shared);
    std::thread::scope(|scope| {
        let crawl = |start: &str| {
            let (shared, url) = (shared.clone(), format!("{origin}/{start}"));
            scope.spawn(move || browser_crawl(&shared, &url))
        };
        let bad = crawl("bad");
        let good: Vec<_> = ["a0", "a1", "a2"].map(|start| (start, crawl(start))).into();
        for (start, crawled) in good {
            let found = paths(&crawled.join().unwrap().unwrap());
            for n in 1..=8 {
                assert!(found.contains(&format!("{start}-{n}")), "{found:?}");
            }
        }
        let _ = bad.join().unwrap();
    });
}

/// An Obscura that cannot be shared is used as before, one for each crawl;
/// that is found out once.
#[cfg(unix)]
#[test]
fn an_engine_that_does_not_come_up_is_not_shared() {
    let shared = Shared::in_memory();
    let engine = Engine::Obscura {
        any_certificate: true,
    };
    let bin = std::path::Path::new("/bin/false");
    let held = hold(&shared);
    for _ in 0..2 {
        let got = held.browser(&shared, bin, &engine, |_| panic!("nothing to ask"));
        assert!(matches!(got, Err(Unavailable::NotShared)));
    }
    // Chromium that does not start is an error to report.
    let shared = Shared::in_memory();
    let got = hold(&shared).browser(&shared, bin, &Engine::Chromium, |_| None);
    assert!(matches!(got, Err(Unavailable::Failed(_))));
}

#[test]
fn a_stop_ends_the_crawl_and_the_browser_against_live_browser() {
    let Some(shared) = shared_with_chromium() else {
        return;
    };
    let scan = shared.clone();
    let running = Arc::new(Mutex::new(None));
    let noted = running.clone();
    let (origin, log) = site(move |first| {
        if first.contains("/2") {
            *noted.lock() = pid(&scan);
            scan.scan.run().stop.store(true, Ordering::SeqCst);
        }
        "<a href=/2>2</a><a href=/3>3</a><a href=/4>4</a>".into()
    });
    let held = hold(&shared);
    let began = Instant::now();
    let crawled = browser_crawl(&shared, &format!("{origin}/")).map(|items| items.len());
    assert!(began.elapsed() < Duration::from_secs(20));
    assert!(!log.lock().iter().any(|l| l.contains("/4")), "{log:?}");
    drop(held);
    let pid_then = *running.lock();
    assert!(
        pid_then.is_some(),
        "the browser did not ask for the page: {crawled:?}, {log:?}"
    );
    // Elsewhere it cannot be told.
    #[cfg(unix)]
    assert!(!webprobe_support::util::process_exists(pid_then.unwrap()));
    assert_eq!(pid(&shared), None);
}

/// A site whose pages are its paths' own. Its start page links to all but
/// those under `/in/`. With what each engine asked for, and how long it
/// usually was from one page to the next: a browser that starts slowly, or one
/// page that took long, does not count.
fn crawled_by_each_engine(
    pages: &'static [(&'static str, &'static str)],
) -> Vec<(&'static str, Duration, Vec<String>)> {
    let engines = [
        ("Chromium", webprobe_support::paths::chromium().is_ok()),
        ("obscura", webprobe_support::paths::obscura().is_ok()),
    ];
    let page = move |first: &str| {
        let path = first.split(' ').nth(1).unwrap_or("");
        let links = || {
            let linked = pages.iter().filter(|(p, _)| !p.starts_with("/in/"));
            linked.map(|(p, _)| format!("<a href='{p}'>{p}</a>"))
        };
        match pages.iter().find(|(p, _)| *p == path) {
            Some((_, body)) => format!("<p>{path}</p>{body}"),
            None if path == "/" => links().collect(),
            None => String::new(),
        }
    };
    let mut out = Vec::new();
    for (engine, _) in engines.into_iter().filter(|(_, there)| *there) {
        let shared = Shared::in_memory();
        crate::scan_config::shared_config(&shared)
            .lock()
            .crawl
            .engine = engine.into();
        let times = std::sync::Arc::new(webprobe_support::sync::Mutex::new(Vec::new()));
        let asked = times.clone();
        let (origin, log) = site(move |first: &str| {
            let path = first.split(' ').nth(1).unwrap_or("");
            if pages.iter().any(|(p, _)| *p == path) {
                asked.lock().push(Instant::now());
            }
            page(first)
        });
        let _browser = hold(&shared);
        browser_crawl(&shared, &format!("{origin}/")).unwrap();
        let times = times.lock().clone();
        let mut between: Vec<Duration> = times.windows(2).map(|two| two[1] - two[0]).collect();
        between.sort_unstable();
        let usual = between.get(between.len() / 2).copied().unwrap_or_default();
        out.push((engine, usual, log.lock().clone()));
    }
    out
}

/// What a page asks for some time after it has loaded is not missed.
#[test]
fn a_page_that_runs_something_is_waited_for() {
    let pages = &[
        (
            "/script",
            "<script>setTimeout(() => fetch('/late-script'), 300)</script>",
        ),
        (
            "/handler",
            "<body onload=\"setTimeout(() => fetch('/late-handler'), 300)\">",
        ),
        (
            "/removed",
            "<script>document.body.innerHTML = 'Text'; \
             setTimeout(() => fetch('/late-removed'), 300)</script>",
        ),
        ("/frame", "<iframe src='/in/framed'></iframe>"),
        (
            "/in/framed",
            "<script>setTimeout(() => fetch('/late-framed'), 300)</script>",
        ),
        ("/plain", "<b>Nothing runs here.</b>"),
    ];
    for (engine, _, log) in crawled_by_each_engine(pages) {
        for late in [
            "/late-script",
            "/late-handler",
            "/late-removed",
            "/late-framed",
        ] {
            let asked = log.iter().any(|line| line.contains(late));
            assert!(asked, "{engine}, {late}: {log:?}");
        }
    }
}

/// Each page used to take 600 ms at least. Compared with pages that have a
/// script, so that a busy machine slows both.
#[test]
fn a_page_that_runs_nothing_is_not_waited_for() {
    const STILL: &[(&str, &str)] = &[
        ("/a", ""),
        ("/b", ""),
        ("/c", ""),
        ("/d", ""),
        ("/e", ""),
        ("/f", ""),
        ("/g", ""),
        ("/h", ""),
        ("/i", ""),
        ("/j", ""),
        ("/k", ""),
        ("/l", ""),
    ];
    const S: &str = "<script></script>";
    const SCRIPTED: &[(&str, &str)] = &[
        ("/a", S),
        ("/b", S),
        ("/c", S),
        ("/d", S),
        ("/e", S),
        ("/f", S),
        ("/g", S),
        ("/h", S),
        ("/i", S),
        ("/j", S),
        ("/k", S),
        ("/l", S),
    ];
    let scripted = crawled_by_each_engine(SCRIPTED);
    for ((engine, took, log), (_, before, _)) in crawled_by_each_engine(STILL).iter().zip(&scripted)
    {
        for (path, _) in STILL {
            let asked = log
                .iter()
                .any(|line| line.starts_with(&format!("GET {path} ")));
            assert!(asked, "{engine}, {path}: {log:?}");
        }
        assert!(
            *took + Duration::from_millis(200) < *before,
            "{engine}: {took:?} a page without scripts, {before:?} with"
        );
    }
}
