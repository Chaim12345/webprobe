// WebProbe's checks attack the insertion points an extension provides (#633).

use std::io::{Read, Write};
use std::sync::Arc;
use webprobe_support::ext::{ExtUi, ProxyHooks, ScanMessage, ScanPoint};
use webprobe_support::sync::Mutex;

/// Knows that `h` holds text in hexadecimal.
struct Hex {
    port: u16,
}

impl ProxyHooks for Hex {
    fn extension_name(&self) -> &str {
        "Hex"
    }
    fn ui(&self) -> Option<ExtUi> {
        Some(ExtUi {
            point_providers: 1,
            ..Default::default()
        })
    }
    fn provide_points(
        &self,
        _: &ScanMessage,
        _: &dyn Fn() -> bool,
    ) -> Option<(u64, Vec<ScanPoint>)> {
        Some((1, vec![ScanPoint::new("hidden", "name", "")]))
    }
    fn build_point(
        &self,
        _: u64,
        _: usize,
        payload: &[u8],
        _: &dyn Fn() -> bool,
    ) -> Option<Vec<u8>> {
        let hex: String = payload.iter().map(|b| format!("{b:02x}")).collect();
        Some(request(&hex, self.port).into_bytes())
    }
}

fn request(hex: &str, port: u16) -> String {
    format!("GET /hello?h={hex} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
}

/// Greets the name in `h`, as it decodes it, and keeps it; anything that is
/// not hexadecimal is an empty name.
fn greeter() -> (u16, Arc<Mutex<Vec<String>>>) {
    let names = Arc::new(Mutex::new(Vec::new()));
    let heard = names.clone();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let mut buf = vec![0u8; 16384];
            let n = s.read(&mut buf).unwrap_or(0);
            let head = String::from_utf8_lossy(&buf[..n]).into_owned();
            let hex = head
                .split_once("?h=")
                .and_then(|(_, v)| v.split([' ', '&']).next())
                .unwrap_or("");
            let name: Vec<u8> = (hex.as_bytes().chunks(2))
                .map(|p| u8::from_str_radix(std::str::from_utf8(p).ok()?, 16).ok())
                .collect::<Option<_>>()
                .unwrap_or_default();
            heard
                .lock()
                .push(String::from_utf8_lossy(&name).into_owned());
            let body = [b"<html><body>Hello ", name.as_slice(), b"</body></html>"].concat();
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = s.write_all(&[head.as_bytes(), &body].concat());
        }
    });
    (port, names)
}

/// The details of the reflected XSS issues of a scan, with or without the
/// extension, and the names its requests carried.
fn scan(with_extension: bool) -> (Vec<String>, Vec<String>) {
    crate::test_checks();
    let (port, names) = greeter();
    let shared = crate::net::Shared::in_memory();
    let payload = |i: usize| (format!("tok{i}"), format!("tok{i}.oast.test"));
    shared.oob.stock((0..200).map(payload));
    if with_extension {
        crate::ext_host::with_host(&shared, |h| {
            h.extensions
                .push(crate::ext_host::LoadedExtension::new(Hex { port }));
        });
    }
    let entry = crate::net::HistEntry {
        id: 1,
        method: "GET".into(),
        host: "127.0.0.1".into(),
        port,
        path: "/hello?h=6e616d65".into(),
        req_raw: request("6e616d65", port).into_bytes().into(),
        ..Default::default()
    };
    crate::scan::start_active_scan(shared.clone(), entry, &[], &[]);
    let t0 = std::time::Instant::now();
    while shared.scan.is_busy() && t0.elapsed() < std::time::Duration::from_secs(90) {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(!shared.scan.is_busy(), "the scan did not finish");
    let issues = shared.issues.lock();
    let details = (issues.iter())
        .filter(|i| i.name.starts_with("Cross-site scripting (reflected)"))
        .map(|i| i.detail.clone())
        .collect();
    (details, names.lock().clone())
}

#[test]
fn a_scan_attacks_the_point_an_extension_provides() {
    let ((without, _), (with, names)) = (scan(false), scan(true));
    assert!(without.is_empty(), "{without:?}");
    assert_eq!(with.len(), 1, "{with:?}");
    assert!(with[0].contains("hidden"), "{with:?}");
    // The point has Collaborator payloads of its own.
    assert!(names.iter().any(|n| n.contains(".oast.test")), "{names:?}");
}

/// Its user presses Stop while it looks for its points.
struct Stopped(std::sync::Weak<crate::net::Shared>);

impl ProxyHooks for Stopped {
    fn extension_name(&self) -> &str {
        "Stopped"
    }
    fn ui(&self) -> Option<ExtUi> {
        Some(ExtUi {
            point_providers: 1,
            ..Default::default()
        })
    }
    fn provide_points(
        &self,
        _: &ScanMessage,
        stopped: &dyn Fn() -> bool,
    ) -> Option<(u64, Vec<ScanPoint>)> {
        let shared = self.0.upgrade()?;
        assert!(!stopped(), "an earlier scan's stop is cleared first");
        shared
            .scan
            .run()
            .stop
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(stopped());
        None
    }
}

#[test]
fn a_stop_while_an_extension_names_its_points_ends_the_scan() {
    crate::test_checks();
    let (port, names) = greeter();
    let shared = crate::net::Shared::in_memory();
    crate::ext_host::with_host(&shared, |h| {
        let extension = Stopped(Arc::downgrade(&shared));
        h.extensions
            .push(crate::ext_host::LoadedExtension::new(extension));
    });
    // Left over from a scan before this one.
    let stop = shared.scan.run().stop.clone();
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    let entry = crate::net::HistEntry {
        id: 1,
        method: "GET".into(),
        host: "127.0.0.1".into(),
        port,
        path: "/hello?h=6e616d65".into(),
        req_raw: request("6e616d65", port).into_bytes().into(),
        ..Default::default()
    };
    crate::scan::start_active_scan(shared.clone(), entry, &[], &[]);
    let t0 = std::time::Instant::now();
    while shared.scan.is_busy() && t0.elapsed() < std::time::Duration::from_secs(90) {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(!shared.scan.is_busy(), "the scan did not finish");
    assert_eq!(*names.lock(), [String::new(); 0], "nothing was sent");
}
