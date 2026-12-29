//! #2162: on a slow page a point's independent checks run beside the others. On a
//! fast one, or with a limit of one, the order stays; in a full pool they run
//! last, on the point's own thread.

use super::*;
use std::sync::Mutex;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

type Body = Box<dyn Fn(&ScanCtx, &mut PointRun) + Send + Sync>;

/// A check that does what the test gives it.
struct Fake(&'static str, Body);

impl PointCheck for Fake {
    fn id(&self) -> &'static str {
        self.0
    }
    fn issue(&self) -> &'static str {
        "test"
    }
    fn applies_to(&self, _: &InsertionPoint) -> bool {
        true
    }
    fn server_side(&self) -> bool {
        false
    }
    fn run(&self, cx: &ScanCtx, _st: &mut ScanState, pt: &mut PointRun) {
        self.1(cx, pt)
    }
}

const FREE: &str = "active.open-redirection";
const FREE_TOO: &str = "active.ldap-injection";

fn fake(id: &'static str, body: impl Fn(&ScanCtx, &mut PointRun) + Send + Sync + 'static) -> Fake {
    Fake(id, Box::new(body))
}

fn wait_until(what: impl Fn() -> bool) -> bool {
    let until = Instant::now() + Duration::from_secs(20);
    while Instant::now() < until {
        if what() {
            return true;
        }
        std::thread::yield_now();
    }
    false
}

/// As a check on a slow page: the point has run for a while when it is done.
fn slowly() {
    let from = Instant::now();
    wait_until(|| from.elapsed() > SLOW_POINT);
}

/// Audit one point with `checks`; the flags they left and whether it failed.
fn audit(shared: &Arc<Shared>, port: u16, checks: Vec<Fake>, skip_after: u64) -> (bool, bool) {
    let cx = timing_gate_tests::ctx(shared, port);
    let checks: Vec<&'static dyn PointCheck> = (checks.into_iter())
        .map(|c| Box::leak(Box::new(c)) as &'static dyn PointCheck)
        .collect();
    let points = audit_points(
        "GET /?id=1 HTTP/1.1\r\nHost: h\r\n\r\n",
        &Default::default(),
    );
    let mut pt = PointRun {
        idx: 0,
        ip: &points[0],
        sqli_reported: false,
        cmd_reported: false,
        xpath_reported: false,
        in_script_or_attribute: false,
    };
    let run = PointChecks::new(&cx, &checks, skip_after);
    run.audit(&mut ScanState::default(), &mut pt, &AtomicBool::new(false));
    (pt.sqli_reported, run.failed())
}

type Log = Arc<Mutex<Vec<(&'static str, std::thread::ThreadId)>>>;

fn noting(id: &'static str, log: &Log) -> Fake {
    let log = log.clone();
    fake(id, move |_, _| {
        log.lock().unwrap().push((id, std::thread::current().id()))
    })
}

fn names(log: &Log) -> Vec<&'static str> {
    log.lock().unwrap().iter().map(|(id, _)| *id).collect()
}

#[test]
fn on_a_slow_page_an_independent_check_runs_beside_the_others() {
    let shared = Arc::new(Shared::in_memory());
    let (free_runs, next_runs) = (
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
    );
    let both = Arc::new(AtomicBool::new(false));
    let (free, next) = (free_runs.clone(), next_runs.clone());
    let (free_seen, next_too, met) = (free_runs, next_runs, both.clone());
    let checks = vec![
        fake("first", |_, pt| {
            slowly();
            pt.sqli_reported = true;
        }),
        fake(FREE, move |_, pt| {
            assert!(!pt.sqli_reported, "a helper has no flags of the others");
            free.store(true, Ordering::SeqCst);
            assert!(wait_until(|| next.load(Ordering::SeqCst)));
        }),
        // Ends only once the check before it runs as well.
        fake("next", move |_, pt| {
            assert!(pt.sqli_reported, "the checks in order see the flags");
            next_too.store(true, Ordering::SeqCst);
            met.store(
                wait_until(|| free_seen.load(Ordering::SeqCst)),
                Ordering::SeqCst,
            );
        }),
    ];
    let (flag, failed) = audit(&shared, 9, checks, 0);
    assert!(
        both.load(Ordering::SeqCst),
        "the two never ran side by side"
    );
    assert!(flag && !failed);
}

#[test]
fn a_fast_page_and_a_limit_of_one_keep_the_order_on_one_thread() {
    for (limit, slow) in [(10, false), (1, true)] {
        let shared = Arc::new(Shared::in_memory());
        shared.scan_cfg.concurrency.store(limit, Ordering::SeqCst);
        let log = Log::default();
        let checks = vec![
            fake("first", move |_, _| {
                if slow {
                    slowly()
                }
            }),
            noting(FREE, &log),
            noting("next", &log),
            noting(FREE_TOO, &log),
        ];
        audit(&shared, 9, checks, 0);
        assert_eq!(names(&log), [FREE, "next", FREE_TOO], "limit {limit}");
        let me = std::thread::current().id();
        assert!(log.lock().unwrap().iter().all(|(_, t)| *t == me));
    }
}

#[test]
fn in_a_full_pool_every_check_still_runs_once_and_on_the_points_own_thread() {
    let shared = Arc::new(Shared::in_memory());
    shared.scan_cfg.concurrency.store(2, Ordering::SeqCst);
    let pool = crate::resource_pool::scan_permits(&shared);
    let _taken = (pool.acquire(&shared), pool.acquire(&shared));
    let log = Log::default();
    let checks = vec![
        fake("first", |_, _| slowly()),
        noting(FREE, &log),
        // Longer than the pool must have had room for.
        fake("next", |_, _| slowly()),
        noting(FREE_TOO, &log),
        noting("last", &log),
    ];
    audit(&shared, 9, checks, 0);
    let mut ran = names(&log);
    ran.sort_unstable();
    assert_eq!(ran, [FREE_TOO, FREE, "last"]);
    let me = std::thread::current().id();
    assert!(log.lock().unwrap().iter().all(|(_, t)| *t == me));
}

/// `scanner.error_handling`: failures count whoever ran the check, and a point
/// that has failed gets no further check from either.
#[test]
fn a_point_that_fails_beside_its_helper_is_skipped() {
    let port = {
        let gone = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        gone.local_addr().unwrap().port()
    };
    let shared = Arc::new(Shared::in_memory());
    let _tool = crate::net::tool_scope("Scanner");
    let log = Log::default();
    let lost = |cx: &ScanCtx| {
        assert!(cx.send(b"GET / HTTP/1.1\r\nHost: h\r\n\r\n").is_none());
    };
    let helper_done = Arc::new(AtomicBool::new(false));
    let (done, seen) = (helper_done.clone(), helper_done);
    let checks = vec![
        fake("first", move |cx, _| {
            slowly();
            lost(cx);
        }),
        fake(FREE, move |cx, _| {
            lost(cx);
            done.store(true, Ordering::SeqCst);
        }),
        // Sends nothing itself: the second failure is the helper's.
        fake("next", move |_, _| {
            assert!(wait_until(|| seen.load(Ordering::SeqCst)));
            let from = Instant::now();
            wait_until(|| from.elapsed() > Duration::from_millis(200));
        }),
        noting(FREE_TOO, &log),
        noting("last", &log),
    ];
    let (_, failed) = audit(&shared, port, checks, 2);
    assert!(failed);
    assert_eq!(names(&log), Vec::<&str>::new());
}

/// A check that ends well at the moment the point fails does not undo that.
#[test]
fn a_point_that_has_failed_stays_so() {
    let shared = Arc::new(Shared::in_memory());
    let cx = timing_gate_tests::ctx(&shared, 9);
    const ROUNDS: usize = 20_000;
    let points: Vec<_> = (0..ROUNDS).map(|_| PointChecks::new(&cx, &[], 1)).collect();
    let round = std::sync::atomic::AtomicUsize::new(0);
    // The two sides of a round start together.
    let meet = |at: usize| {
        round.fetch_add(1, Ordering::SeqCst);
        while round.load(Ordering::SeqCst) < 2 * (at + 1) {
            std::hint::spin_loop();
        }
    };
    let counts = |check_failed: bool| {
        for (at, point) in points.iter().enumerate() {
            meet(at);
            point.count(check_failed);
        }
    };
    std::thread::scope(|s| {
        s.spawn(|| counts(false));
        counts(true);
    });
    let undone = points.iter().filter(|p| !p.failed()).count();
    assert_eq!(undone, 0, "of {ROUNDS}");
}

/// Each name in the list is a check, so a renamed one is not left out unseen.
#[test]
fn the_checks_on_their_own_are_checks() {
    for id in CHECKS_ON_THEIR_OWN {
        assert!(POINT_CHECKS.iter().any(|c| c.id() == *id), "{id}");
    }
}
