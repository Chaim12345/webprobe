//! The login at an HTTP upstream proxy, against proxies that ask for one.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;

use webprobe_support::digest_auth::{Challenge, verifies};
use webprobe_support::sync::Mutex;
use webprobe_support::util;

use crate::config::{ProxyLogin, UpstreamConfig, UpstreamKind};
use crate::proxy_login::{answer, value};
use crate::upstream::{absolute_form_request, connect_tls_target};

const WORD: &str = "s3cret";
const NONCE: &str = "Digest realm=\"r\", qop=\"auth\", nonce=\"n1\"";

/// The first line and the login of each request.
type Seen = Arc<Mutex<Vec<(String, String)>>>;

/// A proxy that offers `offers` and lets in who `accepts` says.
fn proxy(offers: &'static [&'static str], accepts: fn(&str, &str) -> bool) -> (String, Seen) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let seen = Seen::default();
    let log = seen.clone();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let (mut head, mut byte) = (Vec::new(), [0u8; 1]);
            while !head.ends_with(b"\r\n\r\n") && stream.read(&mut byte).unwrap_or(0) == 1 {
                head.push(byte[0]);
            }
            let parts = util::parse_http(&head);
            let login = util::get_header(&parts.headers, "Proxy-Authorization");
            let login = login.unwrap_or_default();
            log.lock().push((parts.first.clone(), login.clone()));
            let mut answer = String::from("HTTP/1.1 200 OK\r\n");
            if !accepts(&parts.method, &login) {
                answer = "HTTP/1.1 407 Login\r\nContent-Length: 0\r\n".into();
                for offer in offers {
                    answer.push_str(&format!("Proxy-Authenticate: {offer}\r\n"));
                }
            }
            let _ = stream.write_all((answer + "\r\n").as_bytes());
        }
    });
    (port, seen)
}

fn config(port: &str, login: ProxyLogin) -> UpstreamConfig {
    UpstreamConfig {
        kind: UpstreamKind::Http,
        host: "127.0.0.1".into(),
        port: port.into(),
        username: "alice".into(),
        password: WORD.into(),
        login,
        ..Default::default()
    }
}

fn basic(_: &str, login: &str) -> bool {
    login == format!("Basic {}", util::b64_encode(b"alice:s3cret"))
}

fn digest(method: &str, login: &str) -> bool {
    let challenge = Challenge::parse(NONCE).unwrap();
    verifies(login, &challenge, "alice", WORD, method)
}

fn schemes(seen: &Seen) -> Vec<String> {
    let first = |login: &String| login.split(' ').next().unwrap_or_default().to_string();
    seen.lock().iter().map(|(_, login)| first(login)).collect()
}

const GET: &[u8] = b"GET /a HTTP/1.1\r\nHost: a.test\r\n\r\n";

#[test]
fn the_password_is_not_sent_before_the_proxy_asks_for_it() {
    let (port, seen) = proxy(&["Basic realm=\"r\""], basic);
    let config = config(&port, ProxyLogin::Ask);
    connect_tls_target(&config, "a.test", 443).expect("the tunnel");
    assert_eq!(schemes(&seen), ["", "Basic"]);
    // From now on it is known.
    connect_tls_target(&config, "b.test", 443).expect("the tunnel");
    assert_eq!(schemes(&seen), ["", "Basic", "Basic"]);
}

#[test]
fn a_plain_request_gets_the_login_the_proxy_wants_and_no_target_is_asked() {
    let (port, seen) = proxy(&["Basic realm=\"r\"", NONCE], digest);
    let config = config(&port, ProxyLogin::Ask);
    for path in ["/a", "/b"] {
        let request = format!("GET {path} HTTP/1.1\r\nHost: a.test\r\n\r\n");
        let sent = absolute_form_request(&config, request.as_bytes(), "a.test", 80);
        let login = util::get_header(&util::parse_http(&sent).headers, "Proxy-Authorization");
        let login = login.expect("a login");
        assert!(login.contains(&format!("uri=\"http://a.test:80{path}\"")));
        assert!(digest("GET", &login), "{login}");
    }
    let own = format!("GET http://127.0.0.1:{port}/ HTTP/1.1");
    assert_eq!(*seen.lock(), [(own, String::new())], "asked once");
}

#[test]
fn a_chosen_login_is_kept_to() {
    // The proxy would take the password as it is, and gets nothing.
    for login in [ProxyLogin::Digest, ProxyLogin::Ntlm, ProxyLogin::NtlmV1] {
        let (port, seen) = proxy(&["Basic realm=\"r\""], basic);
        let config = config(&port, login);
        assert!(connect_tls_target(&config, "a.test", 443).is_err());
        let sent = absolute_form_request(&config, GET, "a.test", 80);
        assert!(!String::from_utf8_lossy(&sent).contains("Basic"));
        assert!(!schemes(&seen).contains(&"Basic".to_string()), "{login:?}");
    }
    let (port, seen) = proxy(&["NTLM"], basic);
    let config = config(&port, ProxyLogin::Basic);
    connect_tls_target(&config, "a.test", 443).expect("the tunnel");
    assert_eq!(schemes(&seen), ["Basic"]);
}

#[test]
fn a_refused_login_is_not_sent_again_and_again() {
    for (offer, login) in [("Basic realm=\"r\"", "Basic"), (NONCE, "Digest")] {
        let offers: &'static [&'static str] = Box::leak(Box::new([offer]));
        let (port, seen) = proxy(offers, |_, _| false);
        let config = config(&port, ProxyLogin::Ask);
        let error = connect_tls_target(&config, "a.test", 443).unwrap_err();
        assert!(error.to_string().contains("407"), "{error}");
        assert_eq!(schemes(&seen), ["", login]);
    }
    // A server that calls every nonce stale does not keep us busy either.
    let config = config("1", ProxyLogin::Digest);
    let stale = [format!("{NONCE}, stale=true")];
    assert!(answer(&config, &stale, None));
    let first = value(&config, "GET", "/").unwrap();
    assert!(!answer(&config, &stale, Some(&first)));
    let second = value(&config, "GET", "/").unwrap();
    assert!(answer(&config, &stale, Some(&second)), "it has served");
}
