//! Measures the recovery log of #1771 against servers of its own on
//! 127.0.0.1: what a killed proxy loses, and what the log costs a request.
//! Drives `proxy_bench`, which must lie beside this program.
//!
//! `recovery_bench kill TRIALS` and `recovery_bench latency RUNS` print one
//! line of JSON for each trial or run, for four loads or the ones named after
//! the number as `CLIENTSxBYTES`. How the figures in
//! `qa/recovery-log-2026-12-25` were taken is written there.
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Concurrent clients and the size of each response body: the loads given
/// as `16x100000`, or these.
fn loads() -> Vec<(usize, usize)> {
    let given = std::env::args().filter_map(|arg| {
        let (clients, size) = arg.split_once('x')?;
        Some((clients.parse().ok()?, size.parse().ok()?))
    });
    let given: Vec<(usize, usize)> = given.collect();
    if given.is_empty() {
        vec![(1, 1_000), (16, 1_000), (16, 100_000), (4, 1_000_000)]
    } else {
        given
    }
}

/// A site that answers `GET /n` with a body of `size` bytes that starts
/// with `page /n `, on connections that stay open.
fn site(size: usize) -> u16 {
    let site = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = site.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for conn in site.incoming().flatten() {
            std::thread::spawn(move || {
                let mut head = BufReader::new(conn.try_clone().unwrap());
                let mut conn = conn;
                loop {
                    let mut line = String::new();
                    if head.read_line(&mut line).unwrap_or(0) == 0 {
                        return;
                    }
                    let mut rest = String::new();
                    while head.read_line(&mut rest).is_ok_and(|n| n > 2) {
                        rest.clear();
                    }
                    let mut body = format!("page {} ", line.split(' ').nth(1).unwrap_or(""));
                    body.extend(std::iter::repeat_n('x', size.saturating_sub(body.len())));
                    let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
                    if conn.write_all((head + &body).as_bytes()).is_err() {
                        return;
                    }
                }
            });
        }
    });
    port
}

struct Proxy {
    child: Child,
    port: u16,
    out: BufReader<std::process::ChildStdout>,
}

fn proxy(project: Option<&Path>) -> Proxy {
    let exe = std::env::current_exe()
        .unwrap()
        .with_file_name("proxy_bench");
    // `RECOVERY_BENCH_PROXY_CPUS=0,1` keeps the proxy on processors of its
    // own (Linux `taskset`), so that the clients and the site, which a real
    // proxy does not share its machine with, do not take its time.
    let mut command = match std::env::var("RECOVERY_BENCH_PROXY_CPUS") {
        Ok(cpus) => {
            let mut command = Command::new("taskset");
            command.arg("-c").arg(cpus).arg(exe);
            command
        }
        Err(_) => Command::new(exe),
    };
    if let Some(project) = project {
        command.arg("--project").arg(project);
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("proxy_bench beside this program");
    let mut out = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    out.read_line(&mut line).unwrap();
    let port = line.trim().parse().expect("the proxy's port");
    Proxy { child, port, out }
}

/// One exchange on `conn`; false when the proxy is gone.
fn exchange(conn: &mut BufReader<TcpStream>, target: u16, n: usize) -> bool {
    let request =
        format!("GET http://127.0.0.1:{target}/{n} HTTP/1.1\r\nHost: 127.0.0.1:{target}\r\n\r\n");
    if conn.get_mut().write_all(request.as_bytes()).is_err() {
        return false;
    }
    let mut len = None;
    loop {
        let mut line = String::new();
        if conn.read_line(&mut line).unwrap_or(0) == 0 {
            return false;
        }
        let lower = line.to_ascii_lowercase();
        if let Some(value) = lower.strip_prefix("content-length:") {
            len = value.trim().parse::<usize>().ok();
        }
        if line == "\r\n" {
            break;
        }
    }
    let mut body = vec![0; len.expect("a length")];
    if conn.read_exact(&mut body).is_err() {
        return false;
    }
    assert!(body.starts_with(format!("page /{n} ").as_bytes()));
    true
}

/// What the clients did: for each exchange its number, how long it took and
/// when its answer was complete.
type Done = Vec<(usize, Duration, Instant)>;

/// `clients` send through the proxy until `stop` or `limit` exchanges.
fn browse(proxy: u16, target: u16, clients: usize, limit: usize, stop: &Arc<AtomicBool>) -> Done {
    let next = Arc::new(AtomicUsize::new(0));
    let done = Arc::new(Mutex::new(Vec::new()));
    let threads: Vec<_> = (0..clients)
        .map(|_| {
            let (next, done, stop) = (next.clone(), done.clone(), stop.clone());
            std::thread::spawn(move || {
                let Ok(conn) = TcpStream::connect(("127.0.0.1", proxy)) else {
                    return;
                };
                let _ = conn.set_nodelay(true);
                let mut conn = BufReader::new(conn);
                let mut own = Vec::new();
                while !stop.load(Ordering::Relaxed) {
                    let n = next.fetch_add(1, Ordering::Relaxed);
                    if n >= limit {
                        break;
                    }
                    let sent = Instant::now();
                    if !exchange(&mut conn, target, n) {
                        break;
                    }
                    let now = Instant::now();
                    own.push((n, now - sent, now));
                }
                done.lock().unwrap().extend(own);
            })
        })
        .collect();
    threads.into_iter().for_each(|t| t.join().unwrap());
    std::mem::take(&mut *done.lock().unwrap())
}

fn dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("wp-recovery-bench-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn ms(d: Duration) -> f64 {
    (d.as_secs_f64() * 100_000.0).round() / 100.0
}

/// Kill the proxy under each load `trials` times and say what was lost.
fn kill(trials: usize) {
    for (clients, size) in loads() {
        let target = site(size);
        for trial in 0..trials {
            let dir = dir("kill");
            let project = dir.join("p.wpdb");
            let mut proxy = proxy(Some(&project));
            let stop = Arc::new(AtomicBool::new(false));
            let port = proxy.port;
            let load = {
                let stop = stop.clone();
                std::thread::spawn(move || browse(port, target, clients, usize::MAX, &stop))
            };
            // Not in step with anything the proxy does.
            let wait = 300 + (trial as u64 * 137 + std::process::id() as u64) % 400;
            std::thread::sleep(Duration::from_millis(wait));
            let killed = Instant::now();
            proxy.child.kill().unwrap();
            proxy.child.wait().unwrap();
            stop.store(true, Ordering::Relaxed);
            let done = load.join().unwrap();
            let data = webprobe_core::project::load(&project).expect("the project");
            let kept: std::collections::HashSet<usize> = data
                .history
                .iter()
                .filter(|h| h.response.as_ref().is_some_and(|r| r.len() >= size))
                .filter_map(|h| h.path.trim_start_matches('/').parse().ok())
                .collect();
            let answered = done.iter().filter(|(_, _, at)| *at <= killed);
            let lost: Vec<Duration> = answered
                .clone()
                .filter(|(n, _, _)| !kept.contains(n))
                .map(|(_, _, at)| killed - *at)
                .collect();
            println!(
                "{{\"clients\":{clients},\"body\":{size},\"trial\":{trial},\"answered\":{},\"lost\":{},\"oldest_lost_ms\":{}}}",
                answered.count(),
                lost.len(),
                ms(lost.iter().max().copied().unwrap_or_default())
            );
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}

/// The time of an exchange through the proxy with the log off and on.
fn latency(runs: usize) {
    for (clients, size) in loads() {
        let target = site(size);
        let count = (40_000_000 / size).clamp(200, 4_000) * clients.min(4);
        for run in 0..runs * 2 {
            // Off and on in turn, so that neither has the warmer machine.
            let on = run % 2 == 1;
            let dir = dir("latency");
            let project = dir.join("p.wpdb");
            let mut proxy = proxy(on.then_some(&*project));
            let stop = Arc::new(AtomicBool::new(false));
            browse(proxy.port, target, clients, 4 * clients, &stop);
            let start = Instant::now();
            let done = browse(proxy.port, target, clients, count, &stop);
            let took = start.elapsed();
            assert_eq!(done.len(), count);
            let mut times: Vec<Duration> = done.iter().map(|d| d.1).collect();
            times.sort();
            let at = |p: usize| ms(times[(times.len() * p / 100).min(times.len() - 1)]);
            // The proxy ends when its input does, and then says what its log did,
            // once the last of it is written.
            std::thread::sleep(Duration::from_millis(200));
            drop(proxy.child.stdin.take());
            let mut said = String::new();
            let _ = proxy.out.read_to_string(&mut said);
            proxy.child.wait().unwrap();
            let said = said.trim();
            println!(
                "{{\"clients\":{clients},\"body\":{size},\"run\":{},\"log\":{on},\"exchanges\":{count},\"per_second\":{:.0},\"p50_ms\":{},\"p95_ms\":{},\"p99_ms\":{},\"log_stats\":{}}}",
                run / 2,
                count as f64 / took.as_secs_f64(),
                at(50),
                at(95),
                at(99),
                if said.is_empty() { "null" } else { said }
            );
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let times = args.get(2).and_then(|n| n.parse().ok()).unwrap_or(5);
    match args.get(1).map(String::as_str) {
        Some("kill") => kill(times),
        Some("latency") => latency(times),
        _ => eprintln!(
            "usage: recovery_bench kill TRIALS [CLIENTSxBYTES ...] | latency RUNS [CLIENTSxBYTES ...]"
        ),
    }
}
