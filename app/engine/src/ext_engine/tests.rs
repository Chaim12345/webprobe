use super::*;
use crate::ext_send_pool::Limits;
use crate::net::Shared;
use crate::resource_pool::{
    NewPool, PoolOptions, assign_task, create_pool, named_pool, scan_permits,
};
use std::sync::{Condvar, mpsc};
use std::time::Instant;

const WAIT: Duration = Duration::from_secs(20);

/// WebProbe for a test: requests are their own names, and an answer comes
/// when the test releases it (at once for "now", never a byte for "none").
struct Fake {
    shared: Arc<Shared>,
    /// (requests sent, requests released)
    seen: Mutex<(Vec<String>, Vec<String>)>,
    changed: Condvar,
}

impl Host for Fake {
    fn pool(&self, name: &str) -> Option<NamedPool> {
        named_pool(&self.shared, name)
    }

    fn send(&self, _: &HttpService, raw: &[u8], _: Duration) -> Answer {
        let name = String::from_utf8(raw.to_vec()).unwrap();
        let mut seen = self.seen.lock();
        seen.0.push(name.clone());
        self.changed.notify_all();
        while !name.starts_with("now") && !name.starts_with("none") && !seen.1.contains(&name) {
            seen = self.changed.wait(seen).unwrap();
        }
        if name.starts_with("none") {
            return Answer::failed("no answer");
        }
        Answer {
            reply: json!({"raw": "eA=="}),
            head: b"x".to_vec(),
        }
    }
}

struct Rig {
    engines: Engines,
    host: Arc<Fake>,
    lines: mpsc::Receiver<String>,
}

impl Rig {
    fn new() -> Self {
        Self::with(Shared::in_memory())
    }

    fn with(shared: Arc<Shared>) -> Self {
        let host = Arc::new(Fake {
            shared,
            seen: Mutex::default(),
            changed: Condvar::new(),
        });
        let (tx, lines) = BridgeLink::to_channel();
        let sends = SendPool::new(Limits::default(), |_: &str| {});
        Rig {
            engines: Engines::new(Some(host.clone()), sends, tx),
            host,
            lines,
        }
    }

    fn line(&self) -> Value {
        serde_json::from_str(&self.lines.recv_timeout(WAIT).expect("a line")).unwrap()
    }

    /// The next line, which must be of this kind.
    fn expect(&self, kind: &str) -> Value {
        let line = self.line();
        assert_eq!(line["type"], kind, "{line}");
        line
    }

    /// Make a call and take its answer; lines before it are kept in `before`.
    fn call(&self, op: &str, args: Value, before: &mut Vec<Value>) -> Value {
        self.engines
            .call(&json!({"sid": 9, "op": op, "args": args}));
        loop {
            let line = self.line();
            if line["type"] == "sent" {
                assert_eq!(line["sid"], 9);
                return line["result"].clone();
            }
            before.push(line);
        }
    }

    fn control(&self, run: u64, what: &str) -> Vec<Value> {
        let mut before = Vec::new();
        let args = json!({"run": run, "do": what});
        self.call("engine.control", args, &mut before);
        before
    }

    /// The numbers without the time.
    fn stats(&self, run: u64) -> [u64; 5] {
        numbers(&self.call("engine.stats", json!({"run": run}), &mut Vec::new()))
    }

    /// Start a run of these requests, numbered from 0, with `more` settings.
    fn start(&self, run: u64, names: &[&str], more: Value) {
        let mut msg = json!({"run": run, "pool": 0});
        for (key, value) in more.as_object().unwrap() {
            msg[key] = value.clone();
        }
        self.engines.frame("engine.run", &msg);
        self.engines
            .frame("engine.add", &json!({"run": run, "items": items(0, names)}));
        self.engines.frame("engine.start", &json!({"run": run}));
    }

    fn release(&self, names: &[&str]) {
        let mut seen = self.host.seen.lock();
        seen.1.extend(names.iter().map(ToString::to_string));
        self.host.changed.notify_all();
    }

    fn sent(&self) -> Vec<String> {
        self.host.seen.lock().0.clone()
    }

    /// Wait until this many requests went out, then a little for one too many.
    fn sent_exactly(&self, n: usize) -> Vec<String> {
        let until = Instant::now() + WAIT;
        let mut seen = self.host.seen.lock();
        while seen.0.len() < n {
            assert!(Instant::now() < until, "sent {:?}", seen.0);
            seen = self
                .host
                .changed
                .wait_timeout(seen, Duration::from_millis(50))
                .unwrap()
                .0;
        }
        drop(seen);
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(self.sent().len(), n, "{:?}", self.sent());
        self.sent()
    }
}

fn items(from: usize, names: &[&str]) -> Vec<Value> {
    let item = |(i, name): (usize, &&str)| {
        json!({"i": from + i, "raw": webprobe_support::util::b64_encode(name.as_bytes()),
            "host": "127.0.0.1", "port": 1, "secure": false})
    };
    names.iter().enumerate().map(item).collect()
}

/// [requested, completed, failed, inFlight, pending]
fn numbers(v: &Value) -> [u64; 5] {
    ["requested", "completed", "failed", "inFlight", "pending"]
        .map(|key| v[key].as_u64().unwrap_or_else(|| panic!("{key} in {v}")))
}

fn project_with(name: &str, limit: usize) -> Arc<Shared> {
    let shared = Shared::in_memory();
    let options = PoolOptions {
        concurrent_request_limit_enabled: true,
        ..PoolOptions::default()
    };
    let name = name.to_string();
    create_pool(
        &shared,
        NewPool {
            name,
            limit,
            options,
        },
    );
    shared
}

#[test]
fn four_go_out_at_a_time_in_order_and_the_end_has_the_numbers() {
    let rig = Rig::new();
    rig.start(1, &["a", "b", "c", "d", "e", "f"], json!({}));
    let mut first = rig.sent_exactly(4);
    first.sort();
    assert_eq!(first, ["a", "b", "c", "d"]);
    assert_eq!(rig.stats(1), [6, 0, 0, 4, 2]);
    rig.release(&["c"]);
    assert_eq!(rig.expect("engine.result")["i"], 2);
    assert_eq!(rig.sent_exactly(5)[4], "e");
    rig.release(&["a", "b", "d", "e", "f"]);
    for _ in 0..5 {
        rig.expect("engine.result");
    }
    let done = rig.expect("engine.done");
    assert_eq!(numbers(&done["stats"]), [6, 6, 0, 0, 0]);
    assert_eq!(done["cancelled"], false);
    // It is forgotten: the bridge has its end.
    let stats = rig.call("engine.stats", json!({"run": 1}), &mut Vec::new());
    assert!(stats.is_null());
    let late = json!({"run": 1, "items": items(6, &["g"])});
    assert_eq!(rig.call("engine.queue", late, &mut Vec::new()), false);
}

#[test]
fn a_paused_run_starts_nothing_and_a_cancelled_one_drops_the_rest() {
    let rig = Rig::new();
    rig.engines
        .frame("engine.pool", &json!({"pool": 1, "limit": 2}));
    rig.start(1, &["a", "b", "c", "d", "e"], json!({"pool": 1}));
    rig.sent_exactly(2);
    rig.control(1, "pause");
    rig.release(&["a", "b"]);
    rig.expect("engine.result");
    rig.expect("engine.result");
    rig.sent_exactly(2);
    assert_eq!(rig.stats(1), [5, 2, 0, 0, 3]);
    rig.control(1, "resume");
    rig.sent_exactly(4);
    let before = rig.control(1, "cancel");
    assert_eq!(before[0]["type"], "engine.unsent");
    assert_eq!(before[0]["status"], "DROPPED");
    assert_eq!(before[0]["items"], json!([4]));
    assert_eq!(rig.stats(1), [5, 2, 1, 2, 0]);
    // One more is taken and dropped at once.
    let args = json!({"run": 1, "items": items(5, &["f"])});
    let mut before = Vec::new();
    assert_eq!(rig.call("engine.queue", args, &mut before), true);
    assert_eq!(before[0]["items"], json!([5]));
    rig.release(&["c", "d"]);
    rig.expect("engine.result");
    rig.expect("engine.result");
    let done = rig.expect("engine.done");
    assert_eq!(done["cancelled"], true);
    assert_eq!(numbers(&done["stats"]), [6, 4, 2, 0, 0]);
    rig.sent_exactly(4);
}

#[test]
fn the_deadline_ends_what_has_not_started_while_every_worker_waits() {
    let rig = Rig::new();
    let names = ["a", "b", "c", "d", "e", "f"];
    rig.start(1, &names, json!({"deadlineNanos": 1_000_000_000u64}));
    rig.sent_exactly(4);
    let unsent = rig.expect("engine.unsent");
    assert_eq!(unsent["status"], "TIMED_OUT");
    assert_eq!(unsent["items"], json!([4, 5]));
    rig.release(&names);
    for _ in 0..4 {
        rig.expect("engine.result");
    }
    let done = rig.expect("engine.done");
    assert_eq!(numbers(&done["stats"]), [6, 4, 2, 0, 0]);
    assert_eq!(done["cancelled"], false);
}

#[test]
fn a_response_handler_holds_its_worker_but_not_the_pool() {
    let rig = Rig::new();
    rig.engines
        .frame("engine.pool", &json!({"pool": 1, "limit": 1}));
    let with_handler = json!({"pool": 1, "handler": true});
    rig.start(1, &["now 1", "now 2"], with_handler);
    assert_eq!(rig.expect("engine.result")["i"], 0);
    rig.sent_exactly(1);
    assert_eq!(rig.stats(1), [2, 0, 0, 1, 1]);
    // Another engine on the pool may send meanwhile.
    rig.start(2, &["now other"], json!({"pool": 1}));
    assert_eq!(rig.expect("engine.result")["run"], 2);
    assert_eq!(rig.expect("engine.done")["run"], 2);
    rig.engines.frame("engine.ack", &json!({"run": 1, "i": 0}));
    assert_eq!(rig.expect("engine.result")["i"], 1);
    rig.engines.frame("engine.ack", &json!({"run": 1, "i": 1}));
    let done = rig.expect("engine.done");
    assert_eq!(numbers(&done["stats"]), [2, 2, 0, 0, 0]);
}

/// The bridge takes nothing in: sending stops at the window (two for each
/// worker, and what the workers had started) and goes on as it catches up.
#[test]
fn a_bridge_that_falls_behind_stops_the_sending() {
    let rig = Rig::new();
    let names: Vec<String> = (0..40).map(|i| format!("now {i}")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    rig.start(1, &names, json!({}));
    let mut taken = Vec::new();
    while let Ok(line) = rig.lines.recv_timeout(Duration::from_millis(500)) {
        taken.push(serde_json::from_str::<Value>(&line).unwrap());
    }
    assert!((8..=12).contains(&taken.len()), "{}", taken.len());
    let mut results = 0;
    while results < 40 {
        let line = taken.pop().unwrap_or_else(|| rig.expect("engine.result"));
        let ack = json!({"run": 1, "i": line["i"]});
        rig.engines.frame("engine.ack", &ack);
        results += 1;
    }
    rig.expect("engine.done");
}

#[test]
fn a_request_without_an_answer_is_tried_again_and_told_once() {
    let rig = Rig::new();
    rig.start(1, &["none"], json!({"retries": 2}));
    let result = rig.expect("engine.result");
    assert_eq!(result["error"], "no answer");
    let done = rig.expect("engine.done");
    assert_eq!(numbers(&done["stats"]), [1, 0, 1, 0, 0]);
    assert_eq!(rig.sent().len(), 3);
    // One that names no service fails without being sent.
    rig.engines.frame("engine.run", &json!({"run": 2}));
    let nowhere = json!({"run": 2, "items": [{"i": 0, "raw": "eA=="}]});
    rig.engines.frame("engine.add", &nowhere);
    rig.engines.frame("engine.start", &json!({"run": 2}));
    assert!(rig.expect("engine.result")["error"].is_string());
    rig.expect("engine.done");
    assert_eq!(rig.sent().len(), 3);
}

#[test]
fn a_source_is_asked_for_one_request_when_a_worker_is_free() {
    let rig = Rig::new();
    rig.engines
        .frame("engine.pool", &json!({"pool": 1, "limit": 1}));
    let more = json!({"pool": 1, "source": true});
    rig.start(1, &["queued"], more);
    rig.sent_exactly(1);
    assert!(rig.lines.try_recv().is_err(), "the queue goes first");
    rig.release(&["queued"]);
    rig.expect("engine.result");
    rig.expect("engine.next");
    // Held on the bridge's side: it is asked again.
    let later = json!({"run": 1, "later": true});
    rig.engines.frame("engine.item", &later);
    rig.expect("engine.next");
    let item = json!({"run": 1, "items": items(1, &["sourced"])});
    rig.engines.frame("engine.item", &item);
    rig.sent_exactly(2);
    rig.control(1, "pause");
    rig.release(&["sourced"]);
    rig.expect("engine.result");
    // Taken in, as the bridge says of each: two that are not would be this
    // run's window, and it would ask for nothing more.
    for i in 0..2 {
        rig.engines.frame("engine.ack", &json!({"run": 1, "i": i}));
    }
    assert!(
        rig.lines.recv_timeout(Duration::from_millis(300)).is_err(),
        "a paused run asks for nothing"
    );
    // The run may ask before the call has its answer.
    let told = rig.control(1, "resume");
    if !told.iter().any(|line| line["type"] == "engine.next") {
        rig.expect("engine.next");
    }
    let nothing = json!({"run": 1, "items": []});
    rig.engines.frame("engine.item", &nothing);
    let done = rig.expect("engine.done");
    assert_eq!(numbers(&done["stats"]), [2, 2, 0, 0, 0]);
}

#[test]
fn a_cancel_ends_the_wait_for_a_turn() {
    let rig = Rig::new();
    let slow = json!({"pool": 1, "limit": 2, "throttleNanos": 3_600_000_000_000u64});
    rig.engines.frame("engine.pool", &slow);
    rig.start(1, &["now 1", "now 2", "now 3"], json!({"pool": 1}));
    rig.expect("engine.result");
    let before = Instant::now();
    let told = rig.control(1, "cancel");
    if !told.iter().any(|line| line["type"] == "engine.done") {
        while rig.line()["type"] != "engine.done" {}
    }
    assert!(before.elapsed() < WAIT, "not the hour");
    assert_eq!(rig.sent().len(), 1);
}

/// Turns go by ticket, whoever asks first, and one that gives up lets the
/// next one through.
#[test]
fn turns_are_taken_in_the_order_of_the_tickets() {
    let mut pools = pool::Pools::default();
    pools.add(&json!({"pool": 1, "throttleNanos": 1_000_000}));
    let pool = pools.get(1);
    let tickets: Vec<_> = (0..6).map(|_| pool.line_up()).collect();
    let (tx, rx) = mpsc::channel();
    // The last in line asks first.
    for (i, ticket) in tickets.into_iter().enumerate().rev() {
        let (pool, tx) = (pool.clone(), tx.clone());
        std::thread::spawn(move || {
            let granted = pool.turn(None, ticket, || i == 2).is_ok();
            tx.send((i, granted)).unwrap();
        });
        std::thread::sleep(Duration::from_millis(20));
    }
    let mut order: Vec<(usize, bool)> = (0..6).map(|_| rx.recv_timeout(WAIT).unwrap()).collect();
    order.retain(|(i, granted)| {
        assert_eq!(*granted, *i != 2);
        *granted
    });
    let order: Vec<usize> = order.into_iter().map(|(i, _)| i).collect();
    assert_eq!(order, [0, 1, 3, 4, 5]);
}

/// A pool of the project whose starts are `millis` apart.
fn project_with_delay(name: &str, millis: u64) -> Arc<Shared> {
    let shared = project_with(name, 4);
    set_delay(&shared, name, millis);
    shared
}

fn set_delay(shared: &Shared, name: &str, millis: u64) {
    let mut pool = crate::resource_pool::find_pool(shared, name).unwrap();
    pool.options.throttle_interval_enabled = true;
    pool.options.throttle_interval_millis = millis;
    crate::resource_pool::save_pool(shared, &pool);
}

#[test]
fn a_throttled_run_sends_in_the_order_of_its_queue() {
    let names: Vec<String> = (0..6).map(|i| format!("now {i}")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    // The extension's own throttle, then the delay of a project's pool.
    let throttled = json!({"pool": 1, "limit": 4, "throttleNanos": 100_000_000});
    let named = json!({"pool": 1, "name": "Slow"});
    for pool in [throttled, named] {
        let rig = Rig::with(project_with_delay("Slow", 100));
        rig.engines.frame("engine.pool", &pool);
        rig.start(1, &names, json!({"pool": 1}));
        while rig.line()["type"] != "engine.done" {}
        assert_eq!(rig.sent(), names);
    }
}

/// The user changes a pool while a run waits for its turn in it: the run
/// still answers and can be cancelled.
#[test]
fn a_pool_changed_during_the_wait_for_a_turn_does_not_block_the_run() {
    let shared = project_with_delay("Slow", 3_000_000);
    let rig = Rig::with(shared.clone());
    rig.engines
        .frame("engine.pool", &json!({"pool": 1, "name": "Slow"}));
    let names: Vec<String> = (0..8).map(|i| format!("now {i}")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    rig.start(1, &names, json!({"pool": 1}));
    rig.sent_exactly(1);
    set_delay(&shared, "Slow", 1);
    let mut told = Vec::new();
    for _ in 0..20 {
        rig.call("engine.stats", json!({"run": 1}), &mut told);
    }
    told.extend(rig.control(1, "cancel"));
    while !told.iter().any(|line| line["type"] == "engine.done") {
        told.push(rig.line());
    }
}

#[test]
fn a_run_that_starts_while_unloading_sends_nothing() {
    let rig = Rig::new();
    rig.start(1, &["a"], json!({}));
    rig.sent_exactly(1);
    rig.call("engine.stop-all", json!({}), &mut Vec::new());
    rig.start(2, &["b"], json!({}));
    assert_eq!(rig.expect("engine.unsent")["run"], 2);
    let done = rig.expect("engine.done");
    assert_eq!(
        (&done["run"], &done["cancelled"]),
        (&json!(2), &json!(true))
    );
    rig.release(&["a"]);
    assert_eq!(rig.expect("engine.result")["run"], 1);
    assert_eq!(rig.expect("engine.done")["cancelled"], true);
    rig.sent_exactly(1);
}

/// The project's pool is one pool for the Scanner and for extensions. A
/// sidecar that dies stops its runs, and the place its request held is the
/// Scanner's once that request is answered.
#[test]
fn a_dead_sidecar_gives_the_scanner_its_places_back() {
    let shared = project_with("Slow", 1);
    let rig = Rig::with(shared.clone());
    rig.engines
        .frame("engine.pool", &json!({"pool": 1, "name": "Slow"}));
    let more = json!({"pool": 1, "handler": true});
    rig.start(1, &["held", "never"], more);
    rig.sent_exactly(1);
    let places = || named_pool(&shared, "Slow").unwrap().permits.in_flight();
    assert_eq!(places(), 1);
    assign_task(&shared, shared.scan.run().id, Some("Slow"));
    let (tx, rx) = mpsc::channel();
    let scanner = {
        let shared = shared.clone();
        std::thread::spawn(move || {
            let _permit = scan_permits(&shared).acquire(&shared);
            tx.send(()).unwrap();
        })
    };
    assert!(rx.recv_timeout(Duration::from_millis(300)).is_err());
    rig.engines.close();
    rig.release(&["held"]);
    rx.recv_timeout(WAIT).expect("the Scanner may send again");
    scanner.join().unwrap();
    assert_eq!(places(), 0);
    assert_eq!(rig.sent_exactly(1), ["held"]);
    // The run ended without an ack for its answer, and no new one opens.
    assert!(rig.engines.state.lock().runs.is_empty());
    rig.start(2, &["now"], json!({}));
    rig.sent_exactly(1);
}

#[test]
fn a_limit_above_four_is_kept_to_up_to_the_extensions_own() {
    let names: Vec<String> = (0..40).map(|i| format!("r{i}")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    // A pool of the extension's, then one of the project's.
    let rig = Rig::with(project_with("Six", 6));
    rig.engines
        .frame("engine.pool", &json!({"pool": 1, "limit": 10}));
    rig.start(1, &names, json!({"pool": 1}));
    rig.sent_exactly(10);
    assert_eq!(rig.stats(1), [40, 0, 0, 10, 30]);
    let rig = Rig::with(project_with("Six", 6));
    rig.engines
        .frame("engine.pool", &json!({"pool": 1, "name": "Six"}));
    rig.start(1, &names, json!({"pool": 1}));
    rig.sent_exactly(6);
    // More than one extension may send at once is cut to that.
    let rig = Rig::new();
    rig.engines
        .frame("engine.pool", &json!({"pool": 1, "limit": 999}));
    rig.start(1, &names, json!({"pool": 1}));
    rig.sent_exactly(crate::ext_send_pool::EXT_SEND_LIMIT);
}

/// Requests at once in `runs` of three on these pools.
fn at_once(rig: &Rig, pools: &[u64]) {
    for (run, pool) in pools.iter().enumerate() {
        let names: Vec<String> = (0..3).map(|i| format!("{run} {i}")).collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        rig.start(run as u64, &names, json!({"pool": pool}));
    }
}

#[test]
fn pools_made_from_one_limit_share_its_places() {
    let rig = Rig::new();
    let pool = |pool: u64, throttle: u64| json!({"pool": pool, "places": 7, "limit": 2, "throttleNanos": throttle});
    rig.engines.frame("engine.pool", &pool(1, 0));
    rig.engines.frame("engine.pool", &pool(2, 1));
    at_once(&rig, &[1, 2]);
    rig.sent_exactly(2);
    // The default pool has four of its own for all who name none.
    let rig = Rig::new();
    at_once(&rig, &[0, 0]);
    rig.sent_exactly(4);
}

/// The limit is the project's to change: a run that is going on follows it.
#[test]
fn a_run_follows_a_project_pool_whose_limit_is_raised() {
    let shared = project_with("Grows", 1);
    let rig = Rig::with(shared.clone());
    rig.engines
        .frame("engine.pool", &json!({"pool": 1, "name": "Grows"}));
    let names = ["a", "b", "c", "d", "e", "f"];
    rig.start(1, &names, json!({"pool": 1}));
    rig.sent_exactly(1);
    let mut pool = crate::resource_pool::find_pool(&shared, "Grows").unwrap();
    pool.limit = 3;
    crate::resource_pool::save_pool(&shared, &pool);
    rig.release(&["a"]);
    rig.sent_exactly(4);
    assert_eq!(rig.stats(1), [6, 1, 0, 3, 2]);
}

/// A request queued on a run whose workers are all waiting for answers gets
/// a worker of its own while the pool has room.
#[test]
fn a_request_queued_on_a_run_does_not_wait_for_a_busy_worker() {
    let rig = Rig::new();
    rig.start(1, &["a"], json!({}));
    rig.sent_exactly(1);
    let args = json!({"run": 1, "items": items(1, &["b"])});
    assert_eq!(rig.call("engine.queue", args, &mut Vec::new()), true);
    assert_eq!(rig.sent_exactly(2), ["a", "b"]);
}

#[test]
fn a_named_pool_that_is_deleted_limits_nothing() {
    let shared = project_with("Gone", 1);
    let rig = Rig::with(shared.clone());
    rig.engines
        .frame("engine.pool", &json!({"pool": 1, "name": "Gone"}));
    at_once(&rig, &[1]);
    rig.sent_exactly(1);
    crate::resource_pool::remove_pool(&shared, "Gone");
    rig.release(&["0 0"]);
    rig.sent_exactly(3);
}
