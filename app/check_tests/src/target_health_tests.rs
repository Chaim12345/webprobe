//! A target that stops answering is noticed, waited for and then left alone.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use crate::wsdl_tests::lab_serve;

const ITEMS: usize = 24;

/// What the lab server does with a request whose query holds a payload.
#[derive(Clone, Copy, PartialEq)]
enum OnPayload {
    /// Stops answering anything, for good.
    Dies,
    /// Stops answering anything for this many seconds.
    Restarts(u64),
    /// Drops that request and nothing else.
    Drops,
}

struct Seen {
    events: Vec<String>,
    /// Item pages asked for while the server answered nothing.
    unanswered: HashSet<String>,
    /// Payload requests answered after the outage.
    after: usize,
    passive: bool,
}

fn scan(on_payload: OnPayload) -> Seen {
    crate::test_checks();
    webprobe_core::register_runtime();
    let shared = crate::net::Shared::in_memory();
    let died: Arc<Mutex<Option<Instant>>> = Arc::default();
    let unanswered: Arc<Mutex<HashSet<String>>> = Arc::default();
    let after: Arc<Mutex<usize>> = Arc::default();
    let (died_in, unanswered_in, after_in) = (died.clone(), unanswered.clone(), after.clone());
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, move |_, target, _| {
        let payload = ["%27", "%22", "%3C", "'", "<"]
            .iter()
            .any(|p| target.contains(p));
        let mut died = died_in.lock().unwrap();
        if payload && on_payload == OnPayload::Drops {
            return String::new();
        }
        if payload && died.is_none() {
            *died = Some(Instant::now());
        }
        if let Some(at) = *died {
            let out = match on_payload {
                OnPayload::Restarts(seconds) => at.elapsed().as_secs() < seconds,
                _ => true,
            };
            if out {
                let page = target.split('?').next().unwrap_or_default();
                if page
                    .strip_prefix("/p")
                    .is_some_and(|n| n.parse::<usize>().is_ok())
                {
                    unanswered_in.lock().unwrap().insert(page.to_string());
                }
                return String::new();
            }
            if payload {
                *after_in.lock().unwrap() += 1;
            }
        }
        let mut text =
            "<form action=/in method=post><input type=password name=p></form>".to_string();
        if target == "/" {
            for i in 0..ITEMS {
                text.push_str(&format!("<a href=/p{i}?q=1>p</a>"));
            }
        }
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
            text.len()
        )
    });
    let mut cfg = crate::scan_config::ScanConfig::default();
    cfg.crawl.strategy = "faster".into();
    *crate::scan_config::shared_config(&shared).lock() = cfg;
    crate::scan::crawl_and_audit(&shared, &[format!("http://127.0.0.1:{port}/")], false);
    let passive = shared
        .issues
        .lock()
        .iter()
        .any(|i| i.name.contains("password"));
    let events = shared.events.lock().iter().map(|l| l.to_string()).collect();
    let unanswered = unanswered.lock().unwrap().clone();
    let after = *after.lock().unwrap();
    Seen {
        events,
        unanswered,
        after,
        passive,
    }
}

fn said(seen: &Seen, code: &str) -> bool {
    seen.events.iter().any(|l| l.contains(code))
}

#[test]
fn a_dead_target_is_left_alone() {
    let seen = scan(OnPayload::Dies);
    assert!(said(&seen, "scan.target.down"), "{:?}", seen.events);
    assert!(seen.passive, "passive checks still report");
    assert!(
        seen.unanswered.len() < ITEMS / 2,
        "{} items were audited against a dead server",
        seen.unanswered.len()
    );
}

#[test]
fn a_target_that_restarts_is_audited_on() {
    let seen = scan(OnPayload::Restarts(3));
    assert!(said(&seen, "scan.target.back"), "{:?}", seen.events);
    assert!(!said(&seen, "scan.target.down"));
    assert!(seen.after > 0);
}

#[test]
fn dropped_payloads_do_not_stop_the_audit() {
    let seen = scan(OnPayload::Drops);
    assert!(!said(&seen, "scan.target.down"), "{:?}", seen.events);
    assert!(!said(&seen, "scan.target.back"));
}

/// A server that answers at once and works afterwards: each attack request
/// adds `each` to what a page of its database waits for.
fn scan_a_server_that_works_afterwards(each: std::time::Duration, delay: bool) -> Vec<String> {
    scan_a_busy_server(each, delay, true)
}

/// A server that does one thing at a time, `each` long, before it answers or
/// `afterwards`.
fn scan_a_busy_server(each: std::time::Duration, delay: bool, afterwards: bool) -> Vec<String> {
    crate::test_checks();
    webprobe_core::register_runtime();
    let shared = crate::net::Shared::in_memory();
    // When the server is done with what it has, and what it was sent since
    // the first attack.
    let busy = Arc::new(Mutex::new((Instant::now(), 0)));
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, move |_, target, _| {
        let now = Instant::now();
        let wait = {
            let mut busy = busy.lock().unwrap();
            let attack = target.starts_with("/item?id=") && target != "/item?id=1";
            if attack || busy.1 > 0 {
                busy.1 += 1;
            }
            // Quick until it is attacked, so that the scan learns how quick,
            // and half a minute of work then is enough to see what it does.
            let works = afterwards || (1..200).contains(&busy.1);
            let work = if works { each } else { each / 100 };
            busy.0 = busy.0.max(now) + work;
            busy.0 - now
        };
        if !afterwards || target == "/item?id=1" {
            std::thread::sleep(wait.max(std::time::Duration::from_millis(2)));
        }
        let links = (1..=12).map(|n| format!("<a href=/page{n}>page</a>"));
        let text = format!("<a href=/item?id=1>item</a>{}", links.collect::<String>());
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
            text.len()
        )
    });
    let mut cfg = crate::scan_config::ScanConfig::default();
    cfg.crawl.strategy = "faster".into();
    *crate::scan_config::shared_config(&shared).lock() = cfg;
    webprobe_core::resource_pool::pool_state(&shared).set_options(
        webprobe_core::resource_pool::PoolOptions {
            throttle_interval_enabled: delay,
            throttle_interval_millis: 1,
            ..Default::default()
        },
    );
    crate::scan::crawl_and_audit(&shared, &[format!("http://127.0.0.1:{port}/")], false);
    shared.events.lock().iter().map(|l| l.to_string()).collect()
}

#[test]
fn a_target_that_falls_behind_is_waited_for() {
    let waited = |events: &[String]| events.iter().any(|l| l.contains("scan.target.behind"));
    let slow = scan_a_server_that_works_afterwards(std::time::Duration::from_millis(8), false);
    assert!(waited(&slow), "{slow:?}");
    let quick = scan_a_server_that_works_afterwards(std::time::Duration::from_micros(20), false);
    assert!(!waited(&quick), "{quick:?}");
    // With a delay between requests the tester sets the pace.
    let paced = scan_a_server_that_works_afterwards(std::time::Duration::from_millis(8), true);
    assert!(!waited(&paced), "{paced:?}");
}

/// A server that works before it answers never has more to do than the
/// requests in flight: the scan learns that and holds them back no more.
#[test]
fn a_target_that_is_only_slow_is_not_waited_for_again() {
    let events = scan_a_busy_server(std::time::Duration::from_millis(150), false, false);
    let waits = events.iter().filter(|l| l.contains("scan.target.behind"));
    let waits = waits.count();
    assert!((1..=2).contains(&waits), "{waits} {events:?}");
}

/// A server that never answered is most likely a wrong address: the scan
/// says so in seconds instead of waiting for a restart.
#[test]
fn a_target_that_never_answered_is_not_waited_for() {
    crate::test_checks();
    webprobe_core::register_runtime();
    let shared = crate::net::Shared::in_memory();
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", taken.local_addr().unwrap());
    drop(taken);
    let began = Instant::now();
    crate::scan::crawl_and_audit(&shared, &[url], false);
    let events: Vec<String> = shared.events.lock().iter().map(|l| l.to_string()).collect();
    assert!(began.elapsed().as_secs() < 30, "{events:?}");
    assert!(!events.iter().any(|l| l.contains("stopped answering")));
}
