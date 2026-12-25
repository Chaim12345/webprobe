//! A TLS server for tests, this crate's and the check crates' (`test-support`).

/// What a TLS lab connection saw: its index, the ClientHello server name
/// and each request's head.
pub type SniLog =
    std::sync::Arc<webprobe_support::sync::Mutex<Vec<(usize, Option<String>, String)>>>;

/// A loopback HTTPS lab for tests: every connection (served on its own
/// thread, keep-alive) records the SNI it received and each request head,
/// and answers `200 ok`.
pub fn tls_sni_lab(shared: &super::Shared) -> (u16, SniLog) {
    use std::io::Write;
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::time::Duration;
    use webprobe_support::sync::Mutex;

    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let config = shared.mitm.server_config("localhost").unwrap();
    let log: SniLog = Arc::new(Mutex::new(Vec::new()));
    let seen = log.clone();
    std::thread::spawn(move || {
        for (idx, s) in l.incoming().flatten().enumerate() {
            let (config, seen) = (config.clone(), seen.clone());
            std::thread::spawn(move || {
                s.set_read_timeout(Some(Duration::from_secs(10))).ok();
                let mut tls =
                    rustls::StreamOwned::new(rustls::ServerConnection::new(config).unwrap(), s);
                loop {
                    let Ok(head) = super::read_request(&mut tls) else {
                        return;
                    };
                    if head.is_empty() {
                        return;
                    }
                    let head = String::from_utf8_lossy(&head).into_owned();
                    let sni = tls.conn.server_name().map(str::to_string);
                    let close = head.to_ascii_lowercase().contains("connection: close");
                    seen.lock().push((idx, sni, head));
                    let _ = tls.write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n{}\r\nok",
                            if close { "Connection: close\r\n" } else { "" }
                        )
                        .as_bytes(),
                    );
                    let _ = tls.flush();
                    if close {
                        tls.conn.send_close_notify();
                        let _ = tls.flush();
                        return;
                    }
                }
            });
        }
    });
    (port, log)
}
