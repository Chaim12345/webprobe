//! Project connection timeouts and a task's own overrides
//! (`*_project_option_overrides`) reach the transport's sockets.

use std::io::Read;
use std::time::Duration;

/// The normal timeout in force on the connecting thread (a task's
/// override here) bounds each wait for a silent server's data.
#[test]
fn a_connection_waits_only_the_normal_timeout_in_force() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let _server = std::thread::spawn(move || {
        let (_conn, _) = listener.accept().unwrap();
        std::thread::sleep(Duration::from_secs(5));
    });
    let _task = crate::net::TaskTimeouts::enter(None, Some(300));
    let mut stream = webprobe_upstream::upstream::connect_target_for(
        &webprobe_upstream::upstream::UpstreamConfig::default(),
        "127.0.0.1",
        port,
        crate::net::SendContext::capture().task_timeouts,
    )
    .unwrap();
    let started = std::time::Instant::now();
    let mut buf = [0u8; 16];
    let err = stream.read(&mut buf).unwrap_err();
    assert!(
        matches!(
            err.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ),
        "{err:?}"
    );
    let waited = started.elapsed();
    assert!(
        waited >= Duration::from_millis(250) && waited < Duration::from_secs(3),
        "{waited:?}"
    );
}

/// Zero is Burp's "never": no socket timeout at all.
#[test]
fn a_zero_normal_timeout_sets_no_socket_timeout() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let _task = crate::net::TaskTimeouts::enter(None, Some(0));
    let stream = webprobe_upstream::upstream::connect_target_for(
        &webprobe_upstream::upstream::UpstreamConfig::default(),
        "127.0.0.1",
        port,
        crate::net::SendContext::capture().task_timeouts,
    )
    .unwrap();
    assert_eq!(stream.read_timeout().unwrap(), None);
    drop(listener);
}

/// A task's overrides travel with the send context to the threads it
/// hands work to, and end with the guard.
#[test]
fn a_task_override_follows_the_send_context_and_ends_with_its_guard() {
    use webprobe_support::dns::{connect_timeout_ms_for, read_timeout_ms_for};
    let task = || crate::net::SendContext::capture().task_timeouts;
    let base = (
        webprobe_support::dns::connect_timeout_ms(),
        webprobe_support::dns::read_timeout_ms(),
    );
    {
        let _task = crate::net::TaskTimeouts::enter(Some(10_000), None);
        assert_eq!(connect_timeout_ms_for(task()), 10_000);
        assert_eq!(read_timeout_ms_for(task()), base.1);
        let ctx = crate::net::SendContext::capture();
        let carried = std::thread::spawn(move || {
            let plain = connect_timeout_ms_for(task());
            let _in = ctx.install();
            (plain, connect_timeout_ms_for(task()))
        })
        .join()
        .unwrap();
        assert_eq!(carried, (base.0, 10_000));
    }
    assert_eq!(connect_timeout_ms_for(task()), base.0);
}
