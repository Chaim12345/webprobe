//! What an extension costs the proxy, exchange by exchange (MX-5).
//!
//! `m0_dispatch_latency` times one request stage in a tight loop. A proxied
//! exchange has four stages (proxy and HTTP handlers on the request, HTTP and
//! proxy handlers on the response), a browser has several under way at once,
//! and there are pauses between them in which every thread goes to sleep. These
//! are measured here, through the same four functions the proxy calls. Not a
//! pass/fail check; run it on a quiet machine:
//! `cargo test -p webprobe-engine-base --release -- --ignored m0_dispatch --nocapture`

use super::*;
use std::fmt::Write as _;
use std::time::{Duration, Instant};

/// One measurement at a time, however the test runner is started: two JVMs
/// under load would measure each other.
pub(super) fn alone() -> std::sync::MutexGuard<'static, ()> {
    static ONE: Mutex<()> = Mutex::new(());
    ONE.lock()
}

/// The monotonic clock as nanoseconds: on Linux Instant reads
/// CLOCK_MONOTONIC, as the JVM's System.nanoTime() does, and its Debug form
/// shows the raw timespec.
pub(super) fn mono_ns(t: Instant) -> Option<i128> {
    let d = format!("{t:?}");
    let num = |key: &str| -> Option<i128> {
        let rest = &d[d.find(key)? + key.len()..];
        rest.trim_start()
            .split(|c: char| !c.is_ascii_digit())
            .next()?
            .parse()
            .ok()
    };
    Some(num("tv_sec:")? * 1_000_000_000 + num("tv_nsec:")?)
}

/// The messages of one exchange.
struct Traffic {
    svc: HttpService,
    request: Vec<u8>,
    response: Vec<u8>,
}

impl Traffic {
    /// A GET with `extra` header lines, answered with `size` bytes.
    fn new(extra: &str, size: usize) -> Self {
        let head = "GET /page?id=1 HTTP/1.1\r\nHost: qa.test\r\nAccept: */*\r\n";
        let mut response =
            format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {size}\r\n\r\n")
                .into_bytes();
        response.resize(response.len() + size, b'x');
        Traffic {
            svc: HttpService::new("qa.test", 80, false),
            request: format!("{head}{extra}\r\n").into_bytes(),
            response,
        }
    }

    /// The four stages, as the proxy runs them on one exchange.
    fn exchange(&self, exts: &[Arc<dyn ProxyHooks>]) {
        let (mut req, mut resp) = (self.request.clone(), self.response.clone());
        let mut ann = Annotations {
            split_stages: true,
            ..Annotations::default()
        };
        let passed =
            run_request_hooks_annotated(exts, &self.svc, "GET", "/page?id=1", &mut req, &mut ann)
                && run_http_request_hooks(exts, "Proxy", &self.svc, &mut req, &mut ann)
                && run_http_response_hooks(exts, "Proxy", &self.svc, &req, &mut resp, &mut ann)
                && run_response_hooks_annotated(
                    exts,
                    &self.svc,
                    "GET",
                    "/page?id=1",
                    &req,
                    &mut resp,
                    &mut ann,
                );
        assert!(passed && req == self.request && resp == self.response);
    }

    /// `warm` exchanges unmeasured, then the time of each of `n`, with a
    /// pause before each.
    fn times(
        &self,
        exts: &[Arc<dyn ProxyHooks>],
        warm: usize,
        n: usize,
        pause: Duration,
    ) -> Vec<Duration> {
        let mut times = Vec::with_capacity(n);
        for i in 0..warm + n {
            if !pause.is_zero() {
                std::thread::sleep(pause);
            }
            let t = Instant::now();
            self.exchange(exts);
            if i >= warm {
                times.push(t.elapsed());
            }
        }
        times
    }
}

fn row(table: &mut String, case: &str, mut times: Vec<Duration>) {
    times.sort();
    let at = |q: usize| times[(times.len() * q / 100).min(times.len() - 1)].as_secs_f64() * 1e6;
    let _ = writeln!(
        table,
        "| {case} | {} | {:.1} µs | {:.1} µs | {:.1} µs |",
        times.len(),
        at(50),
        at(99),
        at(100)
    );
}

fn load(dir: &std::path::Path, shared: &Arc<crate::net::Shared>) -> Arc<JavaSidecar> {
    let link = crate::ext_calls::host_link(shared);
    let sc = JavaSidecar::spawn_with(dir.to_str().unwrap(), Some(link));
    Arc::new(sc.expect("the bench extension loads"))
}

/// `callers` threads, each with exchanges of its own, all starting at once.
fn side_by_side(
    exts: &[Arc<dyn ProxyHooks>],
    traffic: &Traffic,
    callers: usize,
    each: usize,
) -> (Vec<Duration>, Duration) {
    let start = std::sync::Barrier::new(callers + 1);
    std::thread::scope(|s| {
        let threads: Vec<_> = (0..callers)
            .map(|_| {
                s.spawn(|| {
                    start.wait();
                    traffic.times(exts, 0, each, Duration::ZERO)
                })
            })
            .collect();
        start.wait();
        let t = Instant::now();
        let times = threads.into_iter().flat_map(|h| h.join().unwrap());
        (times.collect(), t.elapsed())
    })
}

#[test]
#[ignore = "measurement run for MX-5; see the module comment"]
fn m0_dispatch_in_traffic() {
    let _alone = alone();
    let shared = crate::net::Shared::in_memory();
    let head = "| case | exchanges | p50 | p99 | max |\n|---|---|---|---|---|\n";
    let mut table = String::from(head);
    let mut crowd = String::from(
        "| eight callers | exchanges | p50 | p99 | max | exchanges per second |\n|---|---|---|---|---|---|\n",
    );
    let page = Traffic::new("", 4096);
    let big = Traffic::new("", 102_400);
    for (name, what) in [
        ("TrafficBenchExtension", "handlers at all four stages"),
        ("DispatchBenchExtension", "an HTTP handler only"),
        ("IdleBenchExtension", "no handler"),
    ] {
        let Some(dir) = stage_extension(name) else {
            skip_without_java();
            return;
        };
        let sc = load(&dir, &shared);
        let exts: Vec<Arc<dyn ProxyHooks>> = vec![sc.clone()];
        let no_pause = Duration::ZERO;
        row(
            &mut table,
            &format!("{what}, 4 KB response"),
            page.times(&exts, 1000, 2000, no_pause),
        );
        row(
            &mut table,
            &format!("{what}, 100 KB response"),
            big.times(&exts, 300, 1000, no_pause),
        );
        row(
            &mut table,
            &format!("{what}, 4 KB response, 20 ms apart"),
            page.times(&exts, 20, 500, Duration::from_millis(20)),
        );
        if name == "TrafficBenchExtension" {
            let slow = Traffic::new("X-Sleep: 5\r\n", 4096);
            row(
                &mut table,
                "one handler takes 5 ms, 4 KB response",
                slow.times(&exts, 20, 200, no_pause),
            );
            for (case, traffic, each) in [
                ("fast handlers", &page, 500),
                ("one handler takes 5 ms", &slow, 100),
            ] {
                let (times, whole) = side_by_side(&exts, traffic, 8, each);
                let rate = times.len() as f64 / whole.as_secs_f64();
                row(&mut crowd, case, times);
                // The rate goes on the end of the row just written.
                crowd.truncate(crowd.trim_end().len());
                let _ = writeln!(crowd, " {rate:.0} |");
            }
        }
        assert!(sc.healthy(), "{name} stopped: {:#?}", sc.errors());
        sc.unload();
        let _ = std::fs::remove_dir_all(dir);
    }
    let legs = legs(&shared);
    eprintln!("\n{table}\n{crowd}\n{legs}");
}

/// Where one round trip goes, by the bridge's own time stamps: a request with
/// `size` bytes of body to the HTTP handler of the bench extension. An
/// unchanged message is answered in a few bytes; only the edited one makes the
/// reply as long as the message.
fn legs(shared: &Arc<crate::net::Shared>) -> String {
    let mut table = String::from(
        "| round trip p50 | host to line read | parse | to the lane | handler and reply | reply to host |\n|---|---|---|---|---|---|\n",
    );
    let Some(plain) = stage_extension("DispatchBenchExtension") else {
        return table;
    };
    let dir = std::env::temp_dir().join(format!("{TRACED_EXTENSION}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::rename(plain, &dir).expect("name the traced extension");
    let sc = load(&dir, shared);
    let p50 = |v: &mut Vec<f64>| {
        v.sort_by(f64::total_cmp);
        v.get(v.len() / 2).copied().unwrap_or(f64::NAN)
    };
    for (case, size, extra) in [
        ("empty body", 0usize, ""),
        ("4 KB", 4096, ""),
        ("100 KB", 102_400, ""),
        ("100 KB, edited by the handler", 102_400, "X-Edit: 1\r\n"),
    ] {
        let raw = format!(
            "POST /m0 HTTP/1.1\r\nHost: qa.test\r\n{extra}Content-Length: {size}\r\n\r\n{}",
            "x".repeat(size)
        );
        let mut parts: [Vec<f64>; 5] = Default::default();
        for i in 0..4000u64 {
            let sent = Instant::now();
            let line = serde_json::json!({
                "type": "request", "id": 1_000_000 + i, "stage": "http",
                "raw": webprobe_support::util::b64_encode(raw.as_bytes()),
                "host": "qa.test", "port": 80, "secure": false, "tool": "Proxy",
                "notes": "", "highlight": null, "message": i + 1,
            });
            let reply = sc.exchange(line, HOOK_TIMEOUT).expect("the bridge answers");
            let back = Instant::now();
            assert_eq!(reply["raw"].is_string(), !extra.is_empty(), "{case}");
            if i < 1000 {
                continue;
            }
            let stamps: Vec<i128> = reply["stamps"]
                .as_str()
                .expect("a traced reply has stamps")
                .split(',')
                .filter_map(|n| n.parse().ok())
                .collect();
            let (Some(from), Some(to)) = (mono_ns(sent), mono_ns(back)) else {
                return "no monotonic clock to compare with: no legs\n".into();
            };
            let points = [&[from][..], &stamps, &[to]].concat();
            assert_eq!(points.len(), 6, "{reply}");
            for (part, pair) in parts.iter_mut().zip(points.windows(2)) {
                part.push((pair[1] - pair[0]) as f64 / 1e3);
            }
        }
        let _ = write!(table, "| {case}");
        for part in &mut parts {
            let _ = write!(table, " | {:.1} µs", p50(part));
        }
        table.push_str(" |\n");
    }
    sc.unload();
    let _ = std::fs::remove_dir_all(dir);
    table
}
