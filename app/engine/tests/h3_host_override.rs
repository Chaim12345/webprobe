//! #1804: a hostname override also decides where HTTP/3 sends go. In a test
//! binary of its own: the overrides are process-wide, and the unit tests
//! that open projects replace them.

use std::sync::atomic::Ordering;

use webprobe_engine_base::net::{Http2Choice, SendContext, Shared, Upstream, send_tls_raw_with};
use webprobe_support::dns::{HostnameOverride, set_hostname_overrides};

/// Has no address of its own (RFC 2606).
const HOST: &str = "h3.test";
const GET: &[u8] = b"GET /mapped HTTP/1.1\r\nHost: h3.test\r\n\r\n";

fn assert_answered(route: &str, up: Upstream) {
    assert_eq!(up.protocol, "HTTP/3", "{route}: {:?}", up.error);
    let resp = String::from_utf8(up.resp.expect("a response")).unwrap();
    assert!(resp.contains("x-echo-path: /mapped\r\n"), "{route}: {resp}");
}

#[test]
fn forced_and_advertised_http3_reach_the_overridden_address() {
    set_hostname_overrides(vec![HostnameOverride {
        enabled: true,
        hostname: HOST.into(),
        ip_address: "127.0.0.1".into(),
    }]);
    let (h3_port, _) = webprobe_h3::test_origin::origin();

    // Repeater's HTTP/3 choice, with no Alt-Svc known.
    let forced = SendContext::capture().with_http2(Some(Http2Choice {
        want_h2: None,
        strip_connection: true,
        force_h2: false,
        force_h3: true,
        reuse: Default::default(),
    }));
    let shared = Shared::in_memory();
    let up = send_tls_raw_with(&shared, &forced, HOST, h3_port, GET, None);
    assert_answered("forced", up);

    // The project's switch, to an endpoint on the origin's own host. TCP
    // has nothing listening on port 1, so an answer came over HTTP/3.
    let shared = Shared::in_memory();
    shared.conn.http3.store(true, Ordering::SeqCst);
    shared.egress.alt_svc.record(
        &format!("https://{HOST}:1"),
        &format!(r#"h3=":{h3_port}"; ma=60"#),
        std::time::Instant::now(),
    );
    let up = send_tls_raw_with(&shared, &SendContext::capture(), HOST, 1, GET, None);
    assert_answered("advertised", up);
}
