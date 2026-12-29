// WebProbe's checks attack the insertion points an extension provides (#633).

use std::io::{Read, Write};
use std::sync::Arc;
use webprobe_support::ext::{ExtUi, ProxyHooks, ScanMessage, ScanPoint};
use webprobe_support::sync::Mutex;

/// Knows that `h` holds text in hexadecimal.
struct Hex {
    port: u16,
    /// Builds a request for the point's own value and for nothing else.
    fails: bool,
}

/// What the server got: the names, and each request's first line.
#[derive(Clone, Default)]
struct Heard {
    names: Arc<Mutex<Vec<String>>>,
    lines: Arc<Mutex<Vec<String>>>,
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
    fn provide_points(&self, _: &ScanMessage) -> Option<(u64, Vec<ScanPoint>)> {
        Some((1, vec![ScanPoint::new("hidden", "name", "")]))
    }
    fn build_point(&self, _: u64, _: usize, payload: &[u8]) -> Option<Vec<u8>> {
        if self.fails && payload != b"name" {
            return None;
        }
        let hex: String = payload.iter().map(|b| format!("{b:02x}")).collect();
        Some(request(&hex, self.port).into_bytes())
    }
}

fn request(hex: &str, port: u16) -> String {
    format!("GET /hello?h={hex} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
}

/// Knows where the name is in a binary body: two magic bytes that are not
/// text, its length and the name.
struct Serialized {
    port: u16,
}

impl ProxyHooks for Serialized {
    fn extension_name(&self) -> &str {
        "Serialized"
    }
    fn ui(&self) -> Option<ExtUi> {
        Some(ExtUi {
            point_providers: 1,
            ..Default::default()
        })
    }
    fn provide_points(&self, msg: &ScanMessage) -> Option<(u64, Vec<ScanPoint>)> {
        assert!(msg.request.ends_with(b"\xac\xed\x00\x04name"));
        Some((1, vec![ScanPoint::new("object", "name", "")]))
    }
    fn build_point(&self, _: u64, _: usize, payload: &[u8]) -> Option<Vec<u8>> {
        Some(serialized(payload, self.port))
    }
}

fn serialized(name: &[u8], port: u16) -> Vec<u8> {
    let len = u16::try_from(name.len()).unwrap().to_be_bytes();
    let head = format!(
        "POST /object HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/x-java-serialized-object\r\nContent-Length: {}\r\n\r\n",
        name.len() + 4
    );
    [head.as_bytes(), b"\xac\xed", &len, name].concat()
}

/// The name in a request's binary body, when all of it is as it should be.
fn deserialized(request: &[u8]) -> Option<Vec<u8>> {
    let at = request.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
    let name = request[at..].strip_prefix(b"\xac\xed")?;
    let (len, name) = name.split_first_chunk::<2>()?;
    (usize::from(u16::from_be_bytes(*len)) == name.len()).then(|| name.to_vec())
}

/// Greets the name in `h`, as it decodes it, and keeps it; anything that is
/// not hexadecimal is an empty name.
fn greeter() -> (u16, Heard) {
    let heard = Heard::default();
    let got = heard.clone();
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
                .filter(|_| !head.starts_with("POST"))
                .or_else(|| deserialized(&buf[..n]))
                .unwrap_or_default();
            let line = head.split("\r\n").next().unwrap_or("").to_string();
            got.lines.lock().push(line);
            got.names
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
    (port, heard)
}

/// Runs in every insertion point.
const CHECK: &str = r#"metadata:
 language: v2-beta
 name: "Point"
 description: "d"
 author: "a"

given any insertion point then
 send payload:
 appending: "zz"

 if "nothing" in {latest.response} then
 report issue:
 severity: high
 confidence: tentative
 detail: "d"
 remediation: "r"
 end if
"#;

/// The details of the reflected XSS issues of a scan, with or without the
/// extension, and what the server heard. `fails`: see [`Hex`].
fn scan(with_extension: bool, fails: bool) -> (Vec<String>, Heard) {
    let (port, heard) = greeter();
    let hex = || crate::ext_host::LoadedExtension::new(Hex { port, fails });
    let request = request("6e616d65", port).into_bytes();
    let issues = scan_of(request, port, with_extension.then(hex));
    let details = issues.iter().map(|i| i.detail.clone()).collect();
    (details, heard)
}

fn scan_of(
    request: Vec<u8>,
    port: u16,
    extension: Option<crate::ext_host::LoadedExtension>,
) -> Vec<webprobe_support::issues::ScanIssue> {
    crate::test_checks();
    let shared = crate::net::Shared::in_memory();
    let config = crate::scan_config::run_config(&shared);
    config.lock().bchecks = vec![CHECK.to_string()];
    let payload = |i: usize| (format!("tok{i}"), format!("tok{i}.oast.test"));
    shared.oob.stock((0..200).map(payload));
    if let Some(extension) = extension {
        crate::ext_host::with_host(&shared, |h| h.extensions.push(extension));
    }
    let parts = webprobe_support::util::parse_http(&request);
    let entry = crate::net::HistEntry {
        id: 1,
        method: parts.method,
        host: "127.0.0.1".into(),
        port,
        path: parts.path,
        req_raw: request.into(),
        ..Default::default()
    };
    crate::scan::start_active_scan(shared.clone(), entry, &[], &[]);
    let t0 = std::time::Instant::now();
    while shared.scan.is_busy() && t0.elapsed() < std::time::Duration::from_secs(90) {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(!shared.scan.is_busy(), "the scan did not finish");
    let issues = shared.issues.lock();
    (issues.iter())
        .filter(|i| i.name.starts_with("Cross-site scripting (reflected)"))
        .cloned()
        .collect()
}

/// A request that is not text goes out byte for byte, and its issue has
/// those bytes.
#[test]
fn a_scan_attacks_a_value_in_a_binary_body() {
    let port = greeter().0;
    let extension = crate::ext_host::LoadedExtension::new(Serialized { port });
    let issues = scan_of(serialized(b"name", port), port, Some(extension));
    let details: Vec<_> = issues.iter().map(|i| &i.detail).collect();
    assert_eq!(details.len(), 1, "{details:?}");
    assert!(details[0].contains("object"), "{details:?}");
    let shown = (issues[0].evidence.iter()).filter_map(|e| deserialized(&e.request));
    assert!(shown.count() > 0, "{details:?}");
}

/// The baseline of a request with a binary body, and the payloads outside
/// that body, go out with its bytes.
#[test]
fn a_binary_body_is_not_damaged_by_payloads_elsewhere() {
    let (port, heard) = greeter();
    scan_of(serialized(b"name", port), port, None);
    let names = heard.names.lock();
    assert_eq!(names[0], "name");
    // The BCheck too, which writes a length of its own.
    let urls = heard.lines.lock();
    let bcheck = urls.iter().position(|l| l.contains("objectzz"));
    assert_eq!(names[bcheck.expect("the BCheck in the path")], "name");
    let whole = names.iter().filter(|n| *n == "name").count();
    assert!(whole > 20, "{whole} of {}: {names:?}", names.len());
}

#[test]
fn a_scan_attacks_the_point_an_extension_provides() {
    let ((without, _), (with, heard)) = (scan(false, false), scan(true, false));
    assert!(without.is_empty(), "{without:?}");
    assert_eq!(with.len(), 1, "{with:?}");
    assert!(with[0].contains("hidden"), "{with:?}");
    // The point has Collaborator payloads of its own.
    let names = heard.names.lock();
    assert!(names.iter().any(|n| n.contains(".oast.test")), "{names:?}");
    // The BCheck ran there too.
    assert!(names.iter().any(|n| n == "namezz"), "{names:?}");
}

/// A payload the extension builds no request for sends none: not the original
/// request, and not a piece of one.
#[test]
fn no_request_goes_out_for_a_payload_the_extension_cannot_build() {
    let (found, heard) = scan(true, true);
    assert!(found.is_empty(), "{found:?}");
    let whole =
        |line: &String| line.starts_with(|c: char| c.is_ascii_uppercase()) && line.contains(" /");
    let odd: Vec<_> = heard
        .lines
        .lock()
        .iter()
        .filter(|l| !whole(l))
        .cloned()
        .collect();
    assert!(odd.is_empty(), "{odd:?}");
    // The stage that attacks stored input sends this way.
    let (port, heard) = greeter();
    let shared = crate::net::Shared::in_memory();
    assert_eq!(
        crate::scan::send_one(&shared, false, "127.0.0.1", port, b""),
        None
    );
    assert!(heard.lines.lock().is_empty());
}
