//! A loopback HTTP/3 origin for tests (feature `test-origin`), here and in
//! the engine's egress tests.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::{Buf, Bytes};

/// A loopback HTTP/3 origin: answers every request with 200, an
/// `x-echo-path` header naming the path, and a body that echoes the
/// method and the request body. Returns its port and the trusted roots.
pub fn origin() -> (u16, rustls::RootCertStore) {
    let (port, roots, _, _) = start(Reply::Echo);
    (port, roots)
}

/// Lets [`event_origin`] go on: each call is one more event.
pub type Release = Arc<dyn Fn() + Send + Sync>;

/// A loopback HTTP/3 origin that answers with an event stream: "event 1" at
/// once, "event 2" after a [`Release`], and the end of the stream after
/// another. Returns its port, the trusted roots and the release.
pub fn event_origin() -> (u16, rustls::RootCertStore, Release) {
    let (go, wait) = tokio::sync::mpsc::unbounded_channel::<()>();
    let (port, roots, _, _) = start(Reply::Events(Arc::new(tokio::sync::Mutex::new(wait))));
    (
        port,
        roots,
        Arc::new(move || {
            let _ = go.send(());
        }),
    )
}

/// A loopback HTTP/3 origin whose every answer has a body of `mib` MiB of
/// `x`. Returns its port and the trusted roots.
pub fn large_origin(mib: usize) -> (u16, rustls::RootCertStore) {
    let (port, roots, _, _) = start(Reply::Large(mib));
    (port, roots)
}

/// [`origin`], with the count of QUIC connections it has accepted.
pub fn counting_origin() -> (u16, rustls::RootCertStore, Arc<AtomicUsize>) {
    let (port, roots, _, connections) = start(Reply::Echo);
    (port, roots, connections)
}

/// A loopback HTTP/3 origin that reads each request in full, counts it, and
/// then closes the connection without answering: the client's request has
/// arrived but its response is lost. Returns its port, the trusted roots
/// and the count of requests received.
pub fn dropping_origin() -> (u16, rustls::RootCertStore, Arc<AtomicUsize>) {
    let (port, roots, received, _) = start(Reply::Drop);
    (port, roots, received)
}

type Started = (
    u16,
    rustls::RootCertStore,
    Arc<AtomicUsize>,
    Arc<AtomicUsize>,
);

/// What the origin does with a request it has read.
#[derive(Clone)]
enum Reply {
    Echo,
    Drop,
    /// A body of this many MiB.
    Large(usize),
    Events(Arc<tokio::sync::Mutex<tokio::sync::mpsc::UnboundedReceiver<()>>>),
}

fn start(reply: Reply) -> Started {
    let received = Arc::new(AtomicUsize::new(0));
    let count = received.clone();
    let connections = Arc::new(AtomicUsize::new(0));
    let accepted = connections.clone();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let der = cert.cert.der().clone();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(cert.key_pair.serialize_der().into());
    let mut server_tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![der.clone()], key)
    .unwrap();
    server_tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic = quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(server_tls)).unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    // A runtime of its own with one worker, kept for the life of the test
    // process (forgotten below), so the origin serves while the test runs.
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    rt.spawn(async move {
        {
            let endpoint = quinn::Endpoint::server(
                quinn::ServerConfig::with_crypto(Arc::new(quic)),
                "127.0.0.1:0".parse().unwrap(),
            )
            .unwrap();
            tx.send(endpoint.local_addr().unwrap().port()).unwrap();
            while let Some(incoming) = endpoint.accept().await {
                let Ok(conn) = incoming.await else { continue };
                accepted.fetch_add(1, Ordering::SeqCst);
                let (count, reply) = (count.clone(), reply.clone());
                // Each connection served on its own task, so a client that
                // keeps one open (a pool) does not hold up the next.
                tokio::spawn(async move {
                    let quic_conn = conn.clone();
                    let mut h3c: h3::server::Connection<_, Bytes> =
                        h3::server::Connection::new(h3_quinn::Connection::new(conn))
                            .await
                            .unwrap();
                    while let Ok(Some(resolver)) = h3c.accept().await {
                        let Ok((req, mut stream)) = resolver.resolve_request().await else {
                            continue;
                        };
                        let mut body = Vec::new();
                        while let Ok(Some(mut chunk)) = stream.recv_data().await {
                            while chunk.has_remaining() {
                                let part = chunk.chunk().to_vec();
                                chunk.advance(part.len());
                                body.extend_from_slice(&part);
                            }
                        }
                        count.fetch_add(1, Ordering::SeqCst);
                        match &reply {
                            Reply::Echo => {}
                            Reply::Drop => {
                                quic_conn.close(0u32.into(), b"gone");
                                break;
                            }
                            Reply::Large(mib) => {
                                let resp = http::Response::new(());
                                stream.send_response(resp).await.unwrap();
                                let part = Bytes::from(vec![b'x'; 1 << 20]);
                                for _ in 0..*mib {
                                    // The client may have left.
                                    let _ = stream.send_data(part.clone()).await;
                                }
                                let _ = stream.finish().await;
                                continue;
                            }
                            Reply::Events(wait) => {
                                let resp = http::Response::builder()
                                    .header("content-type", "text/event-stream")
                                    .body(())
                                    .unwrap();
                                stream.send_response(resp).await.unwrap();
                                for n in 1..=2 {
                                    let event = format!("data: event {n}\n\n");
                                    // A client that has left is no concern
                                    // of the origin's.
                                    let _ = stream.send_data(Bytes::from(event)).await;
                                    wait.lock().await.recv().await;
                                }
                                let _ = stream.finish().await;
                                continue;
                            }
                        }
                        let resp = http::Response::builder()
                            .status(200)
                            .header("x-echo-path", req.uri().path())
                            .header(
                                "x-echo-authority",
                                req.uri().authority().map(|a| a.as_str()).unwrap_or(""),
                            )
                            .body(())
                            .unwrap();
                        stream.send_response(resp).await.unwrap();
                        let echo = format!("{} {}", req.method(), String::from_utf8_lossy(&body));
                        stream.send_data(Bytes::from(echo)).await.unwrap();
                        stream.finish().await.unwrap();
                    }
                });
            }
        }
    });
    std::mem::forget(rt);
    let port = rx.recv().unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(der).unwrap();
    (port, roots, received, connections)
}
