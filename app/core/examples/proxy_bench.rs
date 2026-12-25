//! Local benchmark process. No public targets, extensions, OAST or scanner.
use std::{
    io::{self, Write},
    sync::atomic::Ordering,
};
use webprobe_core::net;
fn main() {
    let shared = net::Shared::new();
    shared.intercept.on.store(false, Ordering::SeqCst);
    // `--project FILE`: keep the recovery log of #1771 beside FILE, as the
    // desktop app and `webprobe-headless proxy --project` do.
    let args: Vec<String> = std::env::args().collect();
    let project = args.iter().position(|arg| arg == "--project");
    let project = project.and_then(|at| args.get(at + 1));
    if let Some(file) = project {
        use webprobe_core::project::recovery_log;
        recovery_log::start(&shared, file.as_ref(), recovery_log::Known::default())
            .expect("recovery log");
    }
    let port = if std::env::args().any(|arg| arg == "--main") {
        let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = reservation.local_addr().unwrap().port();
        drop(reservation);
        shared.listen.proxy_port.store(port, Ordering::SeqCst);
        net::start_proxy(shared.clone());
        let start = std::time::Instant::now();
        while !shared.listen.running.load(Ordering::SeqCst) {
            assert!(start.elapsed().as_secs() < 5, "proxy start timed out");
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        port
    } else {
        net::browser_listener(&shared).expect("local listener")
    };
    println!("{port}");
    io::stdout().flush().unwrap();
    let mut line = String::new();
    let _ = io::stdin().read_line(&mut line);
    if project.is_some() {
        use webprobe_core::project::recovery_log;
        // What the log did, for whoever started this.
        let stats = recovery_log::stats(&shared);
        recovery_log::stop(&shared);
        if let Some(s) = stats {
            println!(
                "{{\"writes\":{},\"bytes\":{},\"longest_wait_ms\":{:.2},\"late\":{}}}",
                s.writes,
                s.bytes,
                s.longest_wait.as_secs_f64() * 1000.0,
                s.late
            );
        }
    }
}
