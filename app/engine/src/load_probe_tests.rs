use super::*;
use crate::steady::SendFailed;

const OK: &[u8] = b"HTTP/1.1 200 OK\r\n\r\n";
const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n";
const URL: &str = "http://a.test/";

/// Short steps, so that a test takes a second or two.
fn quick() -> LoadConfig {
    LoadConfig {
        start_rate: 20,
        step_rate: 40,
        max_rate: 100,
        step: Duration::from_millis(400),
        ..LoadConfig::default()
    }
}

/// A server that answers its nth request, counted from 0, with `answer(n)`.
fn server(
    answer: impl Fn(usize) -> Result<Vec<u8>, SendFailed> + Send + Sync + 'static,
) -> (Sender, Arc<AtomicUsize>) {
    let asked = Arc::new(AtomicUsize::new(0));
    let count = asked.clone();
    let send = move |_: &[u8]| answer(count.fetch_add(1, Ordering::SeqCst));
    (Arc::new(send), asked)
}

fn go(cfg: &LoadConfig, send: &Sender) -> LoadReport {
    probe(URL, GET, cfg, send, &|_| true, &Control::default()).unwrap()
}

#[test]
fn a_server_that_keeps_up_is_steady_to_the_highest_rate() {
    let (send, asked) = server(|_| Ok(OK.to_vec()));
    let report = go(&quick(), &send);
    assert_eq!(report.strain, None);
    assert_eq!(report.steady_rate, Some(100));
    let sent: Vec<usize> = report.steps.iter().map(|s| s.sent).collect();
    assert_eq!(sent, [8, 24, 40], "the rate times the length of the step");
    assert_eq!(report.sent, asked.load(Ordering::SeqCst));
    assert_eq!(report.normal_after_secs, Some(0));
}

#[test]
fn slower_answers_end_the_run() {
    let (send, asked) = server(|n| {
        if (13..60).contains(&n) {
            std::thread::sleep(Duration::from_millis(320));
        }
        Ok(OK.to_vec())
    });
    let cfg = LoadConfig {
        max_in_flight: 32,
        ..quick()
    };
    let report = go(&cfg, &send);
    let strain = report.strain.unwrap();
    assert!(strain.contains("slowed down at 60"), "{strain}");
    assert_eq!(report.steady_rate, Some(20));
    assert!(asked.load(Ordering::SeqCst) < 60, "no later step");
}

#[test]
fn errors_end_the_run_at_once() {
    let (send, asked) = server(|n| match n {
        0..10 => Ok(OK.to_vec()),
        10..13 => Err(SendFailed("connection reset".into())),
        _ => Ok(OK.to_vec()),
    });
    let report = go(&quick(), &send);
    assert!(
        report
            .strain
            .unwrap()
            .contains("3 requests in a row failed")
    );
    assert!(asked.load(Ordering::SeqCst) < 20);
}

#[test]
fn a_rate_limit_is_respected() {
    let (send, asked) = server(|n| {
        Ok(match n {
            0..15 => OK.to_vec(),
            _ => b"HTTP/1.1 429 Too Many Requests\r\n\r\n".to_vec(),
        })
    });
    let report = go(&quick(), &send);
    assert!(report.strain.unwrap().contains("status 429"));
    assert_eq!(report.normal_after_secs, None);
    assert!(asked.load(Ordering::SeqCst) <= 15 + 3 + RECOVERY);
}

/// What the server has not answered is not followed by a backlog.
#[test]
fn requests_that_pile_up_are_held_back() {
    let now = Arc::new(AtomicUsize::new(0));
    let most = Arc::new(AtomicUsize::new(0));
    let (at, peak) = (now.clone(), most.clone());
    let (send, _) = server(move |n| {
        peak.fetch_max(at.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
        if n >= BASELINE {
            std::thread::sleep(Duration::from_millis(600));
        }
        at.fetch_sub(1, Ordering::SeqCst);
        Ok(OK.to_vec())
    });
    let cfg = LoadConfig {
        max_in_flight: 2,
        ..quick()
    };
    let report = go(&cfg, &send);
    assert!(report.strain.unwrap().starts_with("2 requests waited"));
    assert_eq!(most.load(Ordering::SeqCst), 2);
}

#[test]
fn the_limit_on_requests_and_a_stop_hold() {
    let (send, asked) = server(|_| Ok(OK.to_vec()));
    let cfg = LoadConfig {
        max_requests: 12,
        ..quick()
    };
    let report = go(&cfg, &send);
    assert_eq!(report.steady_rate, None, "the first step was cut short");
    assert!(summary(&report).starts_with("No step was finished; the limit of 12"));
    assert_eq!(
        asked.load(Ordering::SeqCst),
        12 + 1,
        "and one look afterwards"
    );

    let (send, asked) = server(|_| Ok(OK.to_vec()));
    let control = Control::default();
    control.stop();
    probe(URL, GET, &quick(), &send, &|_| true, &control).unwrap();
    assert_eq!(asked.load(Ordering::SeqCst), 0);
}

#[test]
fn nothing_is_sent_out_of_scope_or_to_change_something() {
    let (send, asked) = server(|_| Ok(OK.to_vec()));
    let control = Control::default();
    let refused = |request: &[u8], in_scope: bool| {
        run(
            URL,
            request,
            &LoadConfig::default(),
            &send,
            &|_| in_scope,
            &control,
        )
        .unwrap_err()
    };
    assert_eq!(refused(GET, false), LoadError::OutOfScope(URL.into()));
    let post = b"POST / HTTP/1.1\r\nHost: a.test\r\n\r\n";
    assert_eq!(refused(post, true), LoadError::StateChanging("POST".into()));
    assert_eq!(asked.load(Ordering::SeqCst), 0);

    // An empty scope includes nothing.
    let shared = crate::net::Shared::in_memory();
    let on = |shared| {
        run_on(
            shared,
            "http://a.test",
            GET,
            &LoadConfig::default(),
            &control,
        )
    };
    assert_eq!(on(&shared).unwrap_err(), LoadError::OutOfScope(URL.into()));
    // A refused run gives its place back; one that goes on keeps it.
    assert_eq!(on(&shared).unwrap_err(), LoadError::OutOfScope(URL.into()));
    let slot: LoadSlot = shared.tool_state.get_or_insert();
    slot.store(true, Ordering::SeqCst);
    assert_eq!(on(&shared).unwrap_err(), LoadError::Busy);
}

#[test]
fn a_target_that_is_not_well_gets_no_load() {
    let (send, asked) = server(|_| Ok(b"HTTP/1.1 503 Service Unavailable\r\n\r\n".to_vec()));
    let error = probe(URL, GET, &quick(), &send, &|_| true, &Control::default()).unwrap_err();
    assert_eq!(error, LoadError::NotWell("status 503".into()));
    assert_eq!(asked.load(Ordering::SeqCst), 1);
}

/// Every limit is the caller's, but the rate goes up gradually and no stop
/// rule can be set to never act.
#[test]
fn the_limits_are_the_callers_and_the_stop_rules_stay() {
    let with = |change: fn(&mut LoadConfig)| {
        let mut cfg = LoadConfig::default();
        change(&mut cfg);
        cfg.check()
    };
    let fine: [fn(&mut LoadConfig); 4] = [
        |_| {},
        |c| (c.max_rate, c.max_in_flight) = (2_000, 200),
        |c| (c.max_requests, c.max_time) = (500_000, Duration::from_secs(3_600)),
        |c| (c.slower, c.failed_percent, c.failed_in_a_row) = (10, 50, 20),
    ];
    for change in fine {
        assert_eq!(with(change), Ok(()));
    }
    let refused: [fn(&mut LoadConfig); 7] = [
        |c| c.start_rate = c.max_rate + 1,
        |c| (c.max_rate, c.start_rate) = (2_000, MAX_RAMP + 1),
        |c| c.step_rate = MAX_RAMP + 1,
        |c| c.slower = 1_000,
        |c| c.failed_percent = 100,
        |c| c.failed_in_a_row = 1_000,
        |c| c.answer_limit = Duration::from_secs(3_600),
    ];
    for change in refused {
        assert!(matches!(with(change), Err(LoadError::Limit(..))));
    }
}

#[test]
fn the_caller_sets_when_failures_end_the_run() {
    let run = |failed_percent, failed_in_a_row| {
        // Every fifth request fails.
        let (send, _) = server(|n| match n {
            5.. if n % 5 == 0 => Err(SendFailed("reset".into())),
            _ => Ok(OK.to_vec()),
        });
        let cfg = LoadConfig {
            failed_percent,
            failed_in_a_row,
            ..quick()
        };
        go(&cfg, &send).strain
    };
    assert!(run(5, 3).unwrap().contains("requests failed at 20"));
    assert_eq!(run(50, 3), None);
}
