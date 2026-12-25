//! NTLM to a destination server, against a loopback server that keeps the
//! login with the connection as a real one does.

use std::io::{Read, Write};
use std::sync::Arc;

use webprobe_support::sync::Mutex;
use webprobe_upstream::ntlm::testing;

use super::super::platform_auth::{self, Credential, PlatformAuth};
use super::*;

const USER: &str = "CORP\\alice";
const PASSWORD: &str = "s3cret";

/// What the server saw: the connection's number, the request line, the kind
/// of `Authorization` and the length of the body.
type Seen = Arc<Mutex<Vec<(usize, String, &'static str, usize)>>>;

struct Site {
    port: u16,
    seen: Seen,
}

fn read_request(io: &mut impl Read) -> Option<(Vec<u8>, usize)> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if io.read(&mut byte).ok()? == 0 {
            return None;
        }
        head.push(byte[0]);
    }
    let headers = util::parse_http(&head).headers;
    let length = util::get_header(&headers, "Content-Length")
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0);
    let mut body = vec![0u8; length];
    io.read_exact(&mut body).ok()?;
    Some((head, length))
}

/// Serve one connection. `forgets_after` requests with a login the server
/// ends it, and asks again.
fn serve(io: &mut (impl Read + Write), n: usize, seen: &Seen, v1: bool, forgets_after: usize) {
    let mut left = 0usize;
    while let Some((head, body)) = read_request(io) {
        let parts = util::parse_http(&head);
        let line = String::from_utf8_lossy(&head);
        let line = line.lines().next().unwrap_or_default().to_string();
        let auth = util::get_header(&parts.headers, "Authorization").unwrap_or_default();
        let (kind, reply) = if auth.is_empty() {
            if left > 0 {
                left -= 1;
                ("none", "200")
            } else {
                ("none", "401")
            }
        } else if !auth.starts_with("NTLM ") {
            ("other", "401")
        } else if auth.starts_with("NTLM TlRMTVNTUAAB") {
            ("negotiate", "challenge")
        } else {
            let ok = if v1 {
                testing::accepts_v1(&auth, USER, PASSWORD)
            } else {
                testing::accepts(&auth, USER, PASSWORD)
            };
            left = if ok { forgets_after } else { 0 };
            ("answer", if ok { "200" } else { "401" })
        };
        seen.lock().push((n, line, kind, body));
        let head = match reply {
            "200" => "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_string(),
            "challenge" => format!(
                "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: {}\r\nContent-Length: 3\r\n\r\nno!",
                testing::challenge_header()
            ),
            _ => "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Negotiate\r\nWWW-Authenticate: NTLM\r\nContent-Length: 3\r\n\r\nno!".to_string(),
        };
        if io.write_all(head.as_bytes()).is_err() {
            return;
        }
        let _ = io.flush();
    }
}

fn site_with(v1: bool, forgets_after: usize, tls: Option<Arc<rustls::ServerConfig>>) -> Site {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Seen::default();
    let log = seen.clone();
    std::thread::spawn(move || {
        for (n, stream) in listener.incoming().flatten().enumerate() {
            let (log, tls) = (log.clone(), tls.clone());
            std::thread::spawn(move || match tls {
                None => serve(&mut { stream }, n, &log, v1, forgets_after),
                Some(config) => {
                    let conn = rustls::ServerConnection::new(config).unwrap();
                    let mut io = rustls::StreamOwned::new(conn, stream);
                    serve(&mut io, n, &log, v1, forgets_after);
                }
            });
        }
    });
    Site { port, seen }
}

fn site() -> Site {
    site_with(false, usize::MAX, None)
}

fn log_in(shared: &Shared, host: &str, kind: &str, password: &str) {
    platform_auth::set(
        shared,
        PlatformAuth {
            do_platform_authentication: true,
            prompt_on_authentication_failure: false,
            credentials: vec![Credential {
                destination_host: host.into(),
                auth_type: kind.into(),
                username: "alice".into(),
                password: password.into(),
                domain: "CORP".into(),
                ..Default::default()
            }],
        },
    );
}

fn status(up: &Upstream) -> String {
    util::parse_http(up.resp.as_deref().unwrap_or_default()).status
}

fn get(shared: &Shared, port: u16, path: &str) -> Upstream {
    let request = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    send_raw(shared, "127.0.0.1", port, request.as_bytes())
}

#[test]
fn a_request_is_logged_in_on_one_connection_that_later_requests_share() {
    let site = site();
    let shared = Shared::in_memory();
    log_in(&shared, "127.0.0.1", "NTLM_V2", PASSWORD);
    assert_eq!(status(&get(&shared, site.port, "/a")), "200");
    assert_eq!(status(&get(&shared, site.port, "/b")), "200");
    let seen = site.seen.lock().clone();
    let kinds: Vec<_> = seen.iter().map(|s| (s.0, s.2)).collect();
    // The 401 that made the login known, the login on a connection of its
    // own, and the next request on that same connection with nothing added.
    assert_eq!(
        kinds,
        [(0, "none"), (1, "negotiate"), (1, "answer"), (1, "none")]
    );
}

#[test]
fn a_body_travels_once_with_the_answer() {
    let site = site();
    let shared = Shared::in_memory();
    log_in(&shared, "127.0.0.1", "NTLM_V2", PASSWORD);
    assert_eq!(status(&get(&shared, site.port, "/")), "200");
    // The kept connection is gone, so the next request logs in from the
    // start: its body must not go with the first message.
    *platform_auth::slot(&shared).logged_in.lock() = Default::default();
    site.seen.lock().clear();
    let post = b"POST /form HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\na=b&c";
    assert_eq!(
        status(&send_raw(&shared, "127.0.0.1", site.port, post)),
        "200"
    );
    let seen: Vec<_> = site.seen.lock().iter().map(|s| (s.2, s.3)).collect();
    assert_eq!(seen, [("negotiate", 0), ("answer", 5)]);
}

#[test]
fn a_wrong_password_ends_in_one_401() {
    let site = site();
    let shared = Shared::in_memory();
    log_in(&shared, "127.0.0.1", "NTLM_V2", "wrong");
    let up = get(&shared, site.port, "/");
    assert_eq!(status(&up), "401");
    assert!(up.error.is_none(), "{:?}", up.error);
    let kinds: Vec<_> = site.seen.lock().iter().map(|s| s.2).collect();
    assert_eq!(kinds, ["none", "negotiate", "answer"]);
    // And nothing stays logged in.
    assert!(platform_auth::slot(&shared).logged_in.lock().is_empty());
}

#[test]
fn a_login_the_server_ended_is_made_again() {
    let site = site_with(false, 1, None);
    let shared = Shared::in_memory();
    log_in(&shared, "127.0.0.1", "NTLM_V2", PASSWORD);
    for path in ["/1", "/2", "/3"] {
        assert_eq!(status(&get(&shared, site.port, path)), "200", "{path}");
    }
    let kinds: Vec<_> = site.seen.lock().iter().map(|s| s.2).collect();
    assert_eq!(
        kinds,
        [
            "none",
            "negotiate",
            "answer",
            "none",
            "none",
            "negotiate",
            "answer"
        ]
    );
}

#[test]
fn a_request_with_its_own_authorization_is_left_alone() {
    let site = site();
    let shared = Shared::in_memory();
    log_in(&shared, "127.0.0.1", "NTLM_V2", PASSWORD);
    assert_eq!(status(&get(&shared, site.port, "/")), "200");
    site.seen.lock().clear();
    let own = b"GET / HTTP/1.1\r\nHost: h\r\nAuthorization: Bearer x\r\n\r\n";
    // It gets the server's 401, not a login it did not ask for.
    assert_eq!(
        status(&send_raw(&shared, "127.0.0.1", site.port, own)),
        "401"
    );
    let seen = site.seen.lock().clone();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].2, "other");
    assert_ne!(seen[0].0, 1, "sent on the connection that is logged in");
}

#[test]
fn no_ntlm_row_means_the_401_is_shown() {
    let site = site();
    let shared = Shared::in_memory();
    log_in(&shared, "127.0.0.1", "basic", PASSWORD);
    assert_eq!(status(&get(&shared, site.port, "/")), "401");
    log_in(&shared, "other.example", "NTLM_V2", PASSWORD);
    assert_eq!(status(&get(&shared, site.port, "/")), "401");
    assert_eq!(site.seen.lock().len(), 2);
}

#[test]
fn a_v1_row_logs_in_with_v1() {
    let site = site_with(true, usize::MAX, None);
    let shared = Shared::in_memory();
    log_in(&shared, "127.0.0.1", "NTLM_V1", PASSWORD);
    assert_eq!(status(&get(&shared, site.port, "/")), "200");
    log_in(&shared, "127.0.0.1", "NTLM_V2", PASSWORD);
    assert_eq!(status(&get(&shared, site.port, "/")), "401");
}

#[test]
fn an_https_server_is_logged_in_to_as_well() {
    let mut shared = Shared::in_memory();
    let ca = shared.mitm.ca_der();
    let config = (shared.mitm)
        .server_config_with_alpn("localhost", vec![b"h2".to_vec(), b"http/1.1".to_vec()])
        .unwrap();
    let mut http1 = (*config).clone();
    http1.alpn_protocols = vec![b"http/1.1".to_vec()];
    let site = site_with(false, usize::MAX, Some(Arc::new(http1)));
    Arc::get_mut(&mut shared).unwrap().egress.tls_upstream = crate::net::tests::client_config(ca);
    log_in(&shared, "localhost", "NTLM_V2", PASSWORD);
    let request = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
    for _ in 0..2 {
        let up = send_tls_raw(&shared, "localhost", site.port, request);
        assert_eq!(status(&up), "200", "{:?}", up.error);
    }
    let kinds: Vec<_> = site.seen.lock().iter().map(|s| (s.0, s.2)).collect();
    assert_eq!(
        kinds,
        [(0, "none"), (1, "negotiate"), (1, "answer"), (1, "none")]
    );
}

#[test]
fn the_first_message_has_no_body() {
    let (hello, body) = without_body(
        b"POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\nExpect: 100-continue\r\n\r\n0\r\n\r\n",
    );
    assert!(body);
    assert_eq!(
        String::from_utf8_lossy(&hello),
        "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 0\r\n\r\n"
    );
    let get = b"GET / HTTP/1.1\r\nHost: h\r\n\r\n";
    assert_eq!(without_body(get), (get.to_vec(), false));
}
