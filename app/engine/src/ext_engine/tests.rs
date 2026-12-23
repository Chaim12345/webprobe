use super::*;
use crate::net::Shared;
use crate::resource_pool::{
    NewPool, PoolOptions, assign_task, create_pool, named_pool, scan_permits,
};

const WAIT: Duration = Duration::from_secs(20);

struct Project(Arc<Shared>);

impl Host for Project {
    fn pool(&self, name: &str) -> Option<NamedPool> {
        named_pool(&self.0, name)
    }
}

fn ask(engines: &Engines, op: &str, pool: u64, lease: u64, wait_ms: u64) -> bool {
    let (tx, rx) = mpsc::channel();
    let args = json!({"pool": pool, "lease": lease, "waitMs": wait_ms});
    engines.call(&json!({"sid": 9, "op": op, "args": args}), tx);
    let reply: Value = serde_json::from_str(&rx.recv_timeout(WAIT).unwrap()).unwrap();
    assert_eq!(reply["sid"], 9);
    reply["result"].as_bool().unwrap()
}

fn acquire(engines: &Engines, pool: u64, lease: u64) -> bool {
    ask(engines, "engine.acquire", pool, lease, 50)
}

fn release(engines: &Engines, lease: u64) {
    engines.frame("engine.release", &json!({"lease": lease}));
}

#[test]
fn the_default_pool_gives_four_places() {
    let engines = Engines::new(None);
    for lease in 1..=4 {
        assert!(acquire(&engines, 0, lease));
    }
    assert!(!acquire(&engines, 0, 5));
    release(&engines, 2);
    assert!(acquire(&engines, 0, 5));
}

#[test]
fn pools_made_from_one_limit_share_its_places_and_not_its_clock() {
    let engines = Engines::new(None);
    engines.frame("engine.pool", &json!({"pool": 1, "places": 7, "limit": 1}));
    let hour = 3_600_000_000_000u64;
    let slow = json!({"pool": 2, "places": 7, "limit": 1, "throttleNanos": hour});
    engines.frame("engine.pool", &slow);
    assert!(acquire(&engines, 1, 1));
    assert!(!acquire(&engines, 2, 2), "the one place is taken");
    assert!(
        ask(&engines, "engine.turn", 2, 0, 50),
        "the first turn is free"
    );
    assert!(
        !ask(&engines, "engine.turn", 2, 0, 50),
        "the next is an hour away"
    );
    assert!(
        ask(&engines, "engine.turn", 1, 0, 0),
        "no throttle, no wait"
    );
    // Without a limit there is always a place.
    engines.frame("engine.pool", &json!({"pool": 3}));
    for lease in 10..30 {
        assert!(acquire(&engines, 3, lease));
    }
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

/// The project's pool is one pool for the Scanner and for extensions, and a
/// sidecar that dies with a place in it gives the place back.
#[test]
fn a_dead_sidecar_gives_the_scanner_its_places_back() {
    let shared = project_with("Slow", 1);
    let engines = Engines::new(Some(Arc::new(Project(shared.clone()))));
    engines.frame("engine.pool", &json!({"pool": 1, "name": "Slow"}));
    assert!(acquire(&engines, 1, 1));
    let places = || named_pool(&shared, "Slow").unwrap().permits.in_flight();
    assert_eq!(places(), 1);
    // The Scanner's task in that pool waits for the extension's request.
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
    engines.close();
    rx.recv_timeout(WAIT).expect("the Scanner may send again");
    scanner.join().unwrap();
    assert_eq!(places(), 0);
    // An answer to an ask that was still under way keeps nothing.
    assert!(!acquire(&engines, 1, 2));
    assert_eq!(places(), 0);
}

#[test]
fn a_named_pool_that_is_deleted_limits_nothing() {
    let shared = project_with("Gone", 1);
    let engines = Engines::new(Some(Arc::new(Project(shared.clone()))));
    engines.frame("engine.pool", &json!({"pool": 1, "name": "Gone"}));
    assert!(acquire(&engines, 1, 1));
    assert!(!acquire(&engines, 1, 2));
    crate::resource_pool::remove_pool(&shared, "Gone");
    assert!(acquire(&engines, 1, 2));
}
