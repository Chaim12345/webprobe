//! Exclusive time-based probes, per target host.
//!
//! While a time-based probe waits for its answer, Burp sends nothing else to
//! that host: in a black-box run against Burp 2026.7.3 (build 52685), not one
//! of the audit's other requests went out while any of 42 delayed probes was
//! in flight, and the probes of different insertion points ran one after
//! another (`qa/burp-captures-2026-12-11/timing-spot-check/`). A concurrent
//! request would load the target and skew the measurement.
//!
//! [`TimingGate`] is a per-host reader/writer gate. An ordinary scanner
//! request holds it shared, so ordinary requests still run side by side. A
//! timed probe holds it alone. A timed probe that is waiting goes ahead of
//! ordinary requests that arrive after it, so a steady stream of ordinary
//! requests cannot hold it off. The gate is held for one exchange at a time,
//! never across exchanges, so no caller waits for a gate it already holds.

use std::collections::HashMap;
use std::sync::{Condvar, Mutex};

#[derive(Default)]
struct Host {
    /// Ordinary requests in flight.
    shared: usize,
    /// A timed probe is in flight.
    exclusive: bool,
    /// Timed probes waiting for the gate.
    waiting: usize,
}

impl Host {
    fn idle(&self) -> bool {
        self.shared == 0 && !self.exclusive && self.waiting == 0
    }
}

/// See the module documentation.
#[derive(Default)]
pub struct TimingGate {
    hosts: Mutex<HashMap<String, Host>>,
    changed: Condvar,
}

/// Holds the gate of one host until dropped.
pub struct GateGuard<'a> {
    gate: &'a TimingGate,
    key: String,
    exclusive: bool,
}

impl TimingGate {
    /// An ordinary request to `key` (`host:port`): waits while a timed probe
    /// is in flight or waiting there.
    pub fn shared(&self, key: &str) -> GateGuard<'_> {
        let mut hosts = self.hosts.lock().unwrap_or_else(|p| p.into_inner());
        loop {
            let h = hosts.entry(key.to_string()).or_default();
            if !h.exclusive && h.waiting == 0 {
                h.shared += 1;
                break;
            }
            hosts = self.changed.wait(hosts).unwrap_or_else(|p| p.into_inner());
        }
        GateGuard {
            gate: self,
            key: key.to_string(),
            exclusive: false,
        }
    }

    /// A timed probe to `key`: waits until nothing else is in flight there.
    pub fn exclusive(&self, key: &str) -> GateGuard<'_> {
        let mut hosts = self.hosts.lock().unwrap_or_else(|p| p.into_inner());
        hosts.entry(key.to_string()).or_default().waiting += 1;
        loop {
            let h = hosts.entry(key.to_string()).or_default();
            if !h.exclusive && h.shared == 0 {
                h.waiting -= 1;
                h.exclusive = true;
                break;
            }
            hosts = self.changed.wait(hosts).unwrap_or_else(|p| p.into_inner());
        }
        GateGuard {
            gate: self,
            key: key.to_string(),
            exclusive: true,
        }
    }

    /// Hosts with requests in flight or waiting (for tests and diagnostics).
    pub fn busy_hosts(&self) -> usize {
        self.hosts.lock().unwrap_or_else(|p| p.into_inner()).len()
    }
}

impl Drop for GateGuard<'_> {
    fn drop(&mut self) {
        let mut hosts = self.gate.hosts.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(h) = hosts.get_mut(&self.key) {
            if self.exclusive {
                h.exclusive = false;
            } else {
                h.shared = h.shared.saturating_sub(1);
            }
            if h.idle() {
                hosts.remove(&self.key);
            }
        }
        self.gate.changed.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    #[test]
    fn ordinary_requests_share_and_a_timed_probe_runs_alone() {
        let gate = Arc::new(TimingGate::default());
        let in_flight = Arc::new(AtomicUsize::new(0));
        let overlap_seen = Arc::new(AtomicUsize::new(0));
        let max_shared = Arc::new(AtomicUsize::new(0));
        let mut threads = Vec::new();
        for i in 0..12 {
            let (gate, in_flight, overlap_seen, max_shared) = (
                gate.clone(),
                in_flight.clone(),
                overlap_seen.clone(),
                max_shared.clone(),
            );
            threads.push(std::thread::spawn(move || {
                for _ in 0..20 {
                    if i % 4 == 0 {
                        let _g = gate.exclusive("h:80");
                        if in_flight.fetch_add(1, Ordering::SeqCst) != 0 {
                            overlap_seen.fetch_add(1, Ordering::SeqCst);
                        }
                        std::thread::sleep(Duration::from_millis(1));
                        in_flight.fetch_sub(1, Ordering::SeqCst);
                    } else {
                        let _g = gate.shared("h:80");
                        let now = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                        max_shared.fetch_max(now, Ordering::SeqCst);
                        std::thread::sleep(Duration::from_millis(1));
                        in_flight.fetch_sub(1, Ordering::SeqCst);
                    }
                }
            }));
        }
        for t in threads {
            t.join().unwrap();
        }
        assert_eq!(
            overlap_seen.load(Ordering::SeqCst),
            0,
            "a timed probe shared the host"
        );
        assert!(
            max_shared.load(Ordering::SeqCst) > 1,
            "ordinary requests never overlapped"
        );
        assert_eq!(gate.busy_hosts(), 0, "entries are dropped when idle");
    }

    #[test]
    fn a_waiting_timed_probe_goes_before_later_ordinary_requests() {
        let gate = Arc::new(TimingGate::default());
        let first = gate.shared("h:80");
        let order = Arc::new(Mutex::new(Vec::new()));
        let (g2, o2) = (gate.clone(), order.clone());
        let timed = std::thread::spawn(move || {
            let _g = g2.exclusive("h:80");
            o2.lock().unwrap().push("timed");
        });
        // Let the timed probe start waiting, then queue an ordinary request.
        while gate
            .hosts
            .lock()
            .unwrap()
            .get("h:80")
            .is_none_or(|h| h.waiting == 0)
        {
            std::thread::yield_now();
        }
        let (g3, o3) = (gate.clone(), order.clone());
        let later = std::thread::spawn(move || {
            let _g = g3.shared("h:80");
            o3.lock().unwrap().push("ordinary");
        });
        std::thread::sleep(Duration::from_millis(20));
        assert!(
            order.lock().unwrap().is_empty(),
            "both wait for the first request"
        );
        drop(first);
        timed.join().unwrap();
        later.join().unwrap();
        assert_eq!(*order.lock().unwrap(), vec!["timed", "ordinary"]);
    }

    #[test]
    fn other_hosts_are_not_held() {
        let gate = TimingGate::default();
        let _timed = gate.exclusive("a:80");
        let _other = gate.shared("b:80");
        let _other_timed = gate.exclusive("c:443");
        assert_eq!(gate.busy_hosts(), 3);
    }
}
