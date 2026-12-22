//! Desktop Collaborator pump (issue #525).
//!
//! Refill of `Shared::oob` and matching of new interactions used to run inside
//! `App::ui`. A minimized or occluded window does not repaint, `pooled_oob`
//! then waited out its 1.5 s budget, and the scan skipped Collaborator probes.
//! This thread does that work whether or not a frame is drawn.
//!
//! The UI and the worker share one `CollaboratorState` through
//! [`webprobe_core::sync::Mutex`]: the poison-tolerant lock this crate uses in
//! place of `parking_lot` (its guards stay `std` guards, and the pool's wait
//! is a `std` condvar). The worker holds that lock only while copying a short
//! batch of payloads out or while reading the interaction log. Remote
//! interactsh polling stays on the session's own task; this thread never
//! calls it, so the lock is never held across that network I/O.
//!
//! The thread is started with [`webprobe_core::util::spawn_named`] and stops
//! when this value is dropped: the stop flag is set, the pool condvar is
//! signalled, and the worker is joined.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use webprobe_core::collaborator::CollaboratorState;
use webprobe_core::net::Shared;
use webprobe_core::sync::Mutex;

/// How often interactions are matched when nothing else wakes the worker.
/// Short enough that a scan's 1.5 s pool wait still sees a refill after the
/// pool is drained without a signal.
const TICK: Duration = Duration::from_millis(100);

/// Same low/high water the frame loop used to pass to `OobState::refill`.
const POOL_LOW: usize = 200;
const POOL_HIGH: usize = 500;

/// Payloads minted under one hold of the Collaborator lock. The UI can take
/// the lock between batches, so a frame is not stuck behind a full refill.
const MINT_BATCH: usize = 32;

/// Shared Collaborator state plus the worker that keeps the pool stocked.
pub struct SharedCollaborator {
    state: Arc<Mutex<CollaboratorState>>,
    stop: Arc<AtomicBool>,
    shared: Arc<Shared>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl SharedCollaborator {
    /// Start the pump on `shared` with a fresh Collaborator.
    pub fn start(shared: Arc<Shared>) -> Self {
        // A scan waits for payloads only while a supplier is registered.
        // Set it before the thread runs so an early `take` waits for the
        // first refill instead of returning empty.
        shared.oob.set_supplier(true);
        let state = Arc::new(Mutex::new(CollaboratorState::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let worker_state = Arc::clone(&state);
        let worker_stop = Arc::clone(&stop);
        let engine = Arc::clone(&shared);
        let worker = webprobe_core::util::spawn_named("collaborator-pump", move || {
            run(engine, worker_state, worker_stop);
        });
        Self {
            state,
            stop,
            shared,
            worker: Some(worker),
        }
    }

    /// The Collaborator the UI reads and edits. Hold it only for the work
    /// in hand: the pump needs the same lock to mint and to match.
    pub fn lock(&self) -> webprobe_core::sync::MutexGuard<'_, CollaboratorState> {
        self.state.lock()
    }
}

impl Drop for SharedCollaborator {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Wakes `take` (no supplier) and the worker (condvar), so neither
        // sits out a timeout during shutdown.
        self.shared.oob.set_supplier(false);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn run(shared: Arc<Shared>, state: Arc<Mutex<CollaboratorState>>, stop: Arc<AtomicBool>) {
    // Match once immediately, then on each tick, so an interaction that
    // arrived before the thread started is not stuck behind the first wait.
    let mut next_match = Instant::now();
    let mut was_off = false;
    loop {
        if stop.load(Ordering::SeqCst) {
            break;
        }
        // "Don't use Burp Collaborator": no payloads for scans, and any
        // server session is ended.
        let off = webprobe_core::tool_settings::get(&shared).collaborator_off;
        if off != was_off {
            was_off = off;
            shared.oob.set_supplier(!off);
            if off {
                state.lock().stop_remote();
            }
        }
        if !off && shared.oob.is_wanted() {
            {
                // Mail reaches a payload through a Collaborator server or
                // the local SMTP listener (F-05, #1299).
                let collab = state.lock();
                shared
                    .oob
                    .set_mail(collab.remote_server().is_some() || collab.smtp.is_running());
            }
            refill(&shared, &state, &stop);
        }
        if Instant::now() >= next_match {
            // Read the log under the lock, then raise issues after releasing
            // it: `add_issues` takes the issue list, and the UI locks that
            // list on its own.
            // Each finding is its registering scan's own (#1483), not
            // whichever scan runs when the interaction arrives.
            let found = {
                let collab = state.lock();
                shared.oob.match_new_owned(&collab)
            };
            webprobe_core::scan::add_owned_issues(&shared, found);
            next_match = Instant::now() + TICK;
        }
        if stop.load(Ordering::SeqCst) {
            break;
        }
        // Floor keeps a zero remaining interval from spinning. A `want` or
        // `stock` still wakes this immediately through the pool condvar.
        let left = next_match.saturating_duration_since(Instant::now());
        shared
            .oob
            .wait_for_wake(left.max(Duration::from_millis(20)), &stop);
    }
}

fn refill(shared: &Shared, state: &Mutex<CollaboratorState>, stop: &AtomicBool) {
    let mut left = shared.oob.refill_count(POOL_LOW, POOL_HIGH);
    while left > 0 {
        if stop.load(Ordering::SeqCst) {
            return;
        }
        let n = left.min(MINT_BATCH);
        let mut batch = Vec::with_capacity(n);
        {
            let mut collab = state.lock();
            for _ in 0..n {
                let payload = collab.generate_payload();
                batch.push((payload.token, payload.dns_name));
            }
        }
        shared.oob.stock(batch);
        left -= n;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    /// With "Don't use Burp Collaborator" a scan is given no payloads and
    /// does not wait for any.
    #[test]
    fn a_collaborator_that_is_not_used_stocks_no_payloads() {
        let shared = Shared::in_memory();
        webprobe_core::tool_settings::set(
            &shared,
            webprobe_core::tool_settings::ToolSettings {
                collaborator_off: true,
                ..Default::default()
            },
        );
        let _pump = SharedCollaborator::start(Arc::clone(&shared));
        shared.oob.want(true);
        assert!(shared.oob.take(1, Duration::from_millis(500)).is_empty());
    }

    /// The pump, not `App::ui`, stocks the pool and raises interaction issues.
    /// This never draws a frame.
    #[test]
    fn collaborator_worker_refills_and_matches_without_a_ui_frame() {
        let shared = Shared::in_memory();
        let app = crate::App::new(Arc::clone(&shared));

        shared.oob.want(true);
        let started = Instant::now();
        let got = shared.oob.take(1, Duration::from_secs(2));
        assert_eq!(got.len(), 1, "the pump refilled the pool with no UI frame");
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "refill waited on a frame instead of the pump"
        );
        let token = got[0].0.clone();

        let port = {
            let mut collab = app.collab_state.lock();
            collab
                .start_http_on(0)
                .expect("loopback collaborator http listener")
        };
        shared.oob.register(
            token.clone(),
            None,
            webprobe_core::scan::ScanIssue {
                name: "pending".into(),
                ..Default::default()
            },
        );
        let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let request =
            format!("GET /{token} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
        stream.write_all(request.as_bytes()).unwrap();
        let _ = stream.flush();
        let mut response = Vec::new();
        let _ = stream.read_to_end(&mut response);

        let idle = AtomicBool::new(false);
        let deadline = Instant::now() + Duration::from_secs(2);
        while shared.issues.lock().is_empty() && Instant::now() < deadline {
            shared.oob.wait_for_wake(Duration::from_millis(50), &idle);
        }
        let names: Vec<String> = shared
            .issues
            .lock()
            .iter()
            .map(|issue| issue.name.clone())
            .collect();
        assert!(
            names
                .iter()
                .any(|name| name == "External service interaction (HTTP)"),
            "interaction was not matched without App::ui; issues: {names:?}"
        );
        shared.oob.want(false);
    }
}
