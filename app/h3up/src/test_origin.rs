//! A loopback HTTP/3 origin for tests (feature `test-origin`), here and in
//! the engine's egress tests.

use std::sync::Arc;

use bytes::{Buf, Bytes};

/// A loopback HTTP/3 origin: answers every request with 200, an
/// `x-echo-path` header naming the path, and a body that echoes the
/// method and the request body. Returns its port and the trusted roots.
pub fn origin() -> (u16, rustls::RootCertStore) {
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
            }
        }
    });
    std::mem::forget(rt);
    let port = rx.recv().unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(der).unwrap();
    (port, roots)
}
