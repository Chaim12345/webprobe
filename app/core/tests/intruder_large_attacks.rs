//! #1808: attacks larger than a list in memory allows start, and null
//! payloads repeat a request, against a local listener.
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::time::{Duration, Instant};
use webprobe_core::intruder::{self, AttackType, PayloadSource};
use webprobe_core::intruder_run as run;

mod test_support;
use test_support::shared;

/// Answer every connection until the test ends.
fn origin() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let mut buf = [0; 4096];
            let _ = stream.read(&mut buf);
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        }
    });
    port
}

fn start(value: &str, source: PayloadSource) -> Arc<run::RunState> {
    let port = origin();
    let text = format!("POST /{value} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    let template = intruder::Template::parse(&text).unwrap();
    let specs = intruder::resolve_specs(&template, AttackType::Sniper, &[source]).unwrap();
    let mut settings = run::AttackSettings::default();
    settings.pool.max_concurrent = 2;
    let target = ("127.0.0.1".to_string(), port, false);
    run::start(shared(), &text, AttackType::Sniper, specs, target, settings).unwrap()
}

fn wait(state: &run::RunState, done: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !done() {
        assert!(Instant::now() < deadline, "{}", state.status_text());
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Let it send `n` requests, then stop it.
fn stop_after(state: &run::RunState, n: usize) -> Vec<String> {
    wait(state, || state.progress().0 >= n);
    assert!(state.is_running());
    state.stop.store(true, std::sync::atomic::Ordering::SeqCst);
    wait(state, || !state.is_running());
    let mut rows = state.snapshot_rows();
    rows.sort_by_key(|r| r.number);
    rows.iter().map(|r| r.payload_text()).collect()
}

#[test]
fn the_default_brute_forcer_starts() {
    let source = PayloadSource::defaults()
        .into_iter()
        .find(|s| s.label() == "Brute forcer")
        .unwrap();
    let state = start("§x§", source);
    assert_eq!(state.progress().1, Some(1_679_616));
    let sent = stop_after(&state, 5);
    assert_eq!(sent[..3], ["aaaa", "baaa", "caaa"]);
}

#[test]
fn null_payloads_continue_until_the_attack_is_stopped() {
    let state = start(
        "§x§",
        PayloadSource::NullPayloads {
            count: 1,
            indefinite: true,
        },
    );
    assert_eq!(state.progress().1, None);
    assert!(stop_after(&state, 20).len() >= 20);
}

#[test]
fn null_payloads_repeat_a_request_without_a_marker() {
    let state = start(
        "same",
        PayloadSource::NullPayloads {
            count: 4,
            indefinite: false,
        },
    );
    wait(&state, || !state.is_running());
    let rows = state.snapshot_rows();
    assert_eq!(rows.len(), 4);
    assert!(rows.iter().all(|r| r.request == rows[0].request));
    assert!(rows[0].request.starts_with(b"POST /same HTTP/1.1\r\n"));
}
