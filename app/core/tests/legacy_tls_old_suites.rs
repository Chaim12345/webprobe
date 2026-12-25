//! #1709: servers that offer only RC4 or 3DES cipher suites, end to end:
//! a browser through the proxy, and Repeater's send.
//!
//! The servers are made with the same vendored OpenSSL as the legacy
//! connector and listen on 127.0.0.1 only.
#![cfg(feature = "legacy-tls")]

use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::Arc,
    time::Duration,
};
use webprobe_core::net::{self, Shared, handle_conn, read_response_head};

mod test_support;
use test_support::shared;

/// The two suites of the issue, and what the TLS column shows for each.
const SUITES: [&str; 2] = ["RC4-SHA", "DES-CBC3-SHA"];

fn list_localhost(shared: &Shared) {
    net::set_tls_negotiation(
        shared,
        webprobe_core::tls::TlsNegotiation {
            legacy_tls_hosts: vec!["localhost".into()],
            ..Default::default()
        },
    )
    .unwrap();
}

/// One request from a browser through the proxy to `localhost:port`; the
/// response as the browser reads it.
fn browse(shared: &Arc<Shared>, port: u16) -> Vec<u8> {
    use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
    let mut roots = RootCertStore::empty();
    roots.add(shared.mitm.ca_der()).unwrap();
    let browser = Arc::new(
        ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = listener.local_addr().unwrap().port();
    let proxy = shared.clone();
    let worker = std::thread::spawn(move || {
        let (client, _) = listener.accept().unwrap();
        handle_conn(proxy, client)
    });
    let mut tcp = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    tcp.write_all(
        format!("CONNECT localhost:{port} HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n").as_bytes(),
    )
    .unwrap();
    assert!(
        read_response_head(&mut tcp)
            .unwrap()
            .starts_with(b"HTTP/1.1 200")
    );
    let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let mut tls = StreamOwned::new(ClientConnection::new(browser, name).unwrap(), tcp);
    tls.write_all(
        format!("GET /old HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .unwrap();
    let mut response = Vec::new();
    let _ = tls.read_to_end(&mut response);
    drop(tls);
    worker.join().unwrap();
    response
}

#[test]
fn a_browser_reaches_an_old_suite_server_through_the_proxy_once_it_is_listed() {
    for suite in SUITES {
        let (port, agreed_by_server) = net::legacy_tls::suite_only_server(2, suite);
        let shared = shared();

        // Not listed: the browser gets the proxy's error page, which names
        // the setting, and the old suite is never offered.
        let response = String::from_utf8_lossy(&browse(&shared, port)).into_owned();
        assert!(!response.ends_with("ok"), "{suite}: {response}");
        assert!(response.contains("Legacy TLS hosts"), "{suite}: {response}");
        assert!(agreed_by_server.lock().is_empty(), "{suite}");
        assert_eq!(
            net::tls_seen::column(&shared, true, "localhost", port),
            None
        );

        // Listed: the page arrives, over that suite, and the history's TLS
        // column has the protocol and the suite for the new row.
        list_localhost(&shared);
        let response = browse(&shared, port);
        assert!(
            response.ends_with(b"ok"),
            "{suite}: {}",
            String::from_utf8_lossy(&response)
        );
        let by_server = agreed_by_server.lock().clone();
        assert_eq!(by_server.len(), 1, "{suite}: {by_server:?}");
        assert!(
            by_server[0].ends_with(&format!(" {suite}")),
            "{by_server:?}"
        );
        let rows = shared.history.snapshot();
        let row = rows.last().expect("a history row");
        assert_eq!(
            (row.host.as_str(), row.port, row.https),
            ("localhost", port, true)
        );
        assert!(row.status.starts_with("200"), "{suite}: {}", row.status);
        let (cell, tooltip) =
            net::tls_seen::column(&shared, row.https, &row.host, row.port).expect("a TLS cell");
        assert!(cell.starts_with("TLS 1."), "{cell}");
        assert_eq!(tooltip, format!("{cell}, {suite}"));
    }
}

#[test]
fn repeater_reaches_an_old_suite_server_once_it_is_listed() {
    for suite in SUITES {
        let (port, agreed_by_server) = net::legacy_tls::suite_only_server(2, suite);
        let shared = shared();
        // Repeater's send: the tab's target, its request, its own context.
        let send = || {
            net::send_tls_raw_with(
                &shared,
                &net::SendContext::capture(),
                "localhost",
                port,
                b"GET /old HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                None,
            )
        };
        let up = send();
        assert!(up.resp.is_none(), "{suite}: not reachable by default");
        let error = up.error.unwrap_or_default();
        assert!(error.contains("Legacy TLS hosts"), "{suite}: {error}");
        assert!(agreed_by_server.lock().is_empty(), "{suite}");

        list_localhost(&shared);
        let up = send();
        let response = up
            .resp
            .unwrap_or_else(|| panic!("{suite}: no response: {:?}", up.error));
        assert!(response.ends_with(b"ok"), "{suite}");
        assert_eq!(up.protocol, "HTTP/1.1");
        let by_server = agreed_by_server.lock().clone();
        assert!(
            by_server.len() == 1 && by_server[0].ends_with(&format!(" {suite}")),
            "{suite}: {by_server:?}"
        );
        // What Repeater's Inspector shows for the tab's server.
        let agreed = net::tls_seen::last(&shared, "localhost", port).unwrap_or_default();
        assert!(
            agreed.starts_with("TLS 1.") && agreed.ends_with(&format!(", {suite}")),
            "{agreed}"
        );
    }
}
