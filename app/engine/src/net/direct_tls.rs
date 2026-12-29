//! Invisible proxying of HTTPS (#2157): a client that knows of no proxy and
//! starts TLS with the listener at once. Which host it wants is in the server
//! name of its first message; every request then names its own host, as in a
//! CONNECT tunnel.

use std::io::Read;

use super::engine::{Opened, serve_tunnel};
use super::*;

/// The longest first message read for its server name.
const HELLO_MAX: usize = 64 << 10;

pub(super) fn serve(shared: Arc<Shared>, mut stream: TcpStream) {
    let mut read = Vec::new();
    let Ok(name) = server_name(&mut stream, &mut read) else {
        return;
    };
    let Ok(local) = stream.local_addr() else {
        return;
    };
    // Without a name (an address was asked for): where the listener sends
    // everything, else the address the client reached.
    let host = name.unwrap_or_else(|| {
        let redirects = shared.listen.redirects.lock();
        let to = redirects.get(&local.port()).and_then(|to| to.host.clone());
        to.unwrap_or_else(|| local.ip().to_canonical().to_string())
    });
    serve_tunnel(shared, stream, host, 443, read, Opened::Directly);
}

/// The server name in the first message of a TLS client. What was read of it
/// goes to `read`. None when it names none, or is no message of a TLS client:
/// the handshake then says what is wrong.
fn server_name(client: &mut impl Read, read: &mut Vec<u8>) -> std::io::Result<Option<String>> {
    let mut acceptor = rustls::server::Acceptor::default();
    let mut chunk = [0u8; 4096];
    while read.len() < HELLO_MAX {
        let n = client.read(&mut chunk)?;
        if n == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        read.extend_from_slice(&chunk[..n]);
        let mut rest = &chunk[..n];
        while !rest.is_empty() {
            if acceptor.read_tls(&mut rest)? == 0 {
                break;
            }
            match acceptor.accept() {
                Ok(Some(hello)) => {
                    return Ok(hello.client_hello().server_name().map(str::to_string));
                }
                Ok(None) => {}
                Err(_) => return Ok(None),
            }
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The first message of a client that asks for `host`.
    fn hello(host: &'static str) -> Vec<u8> {
        let config = rustls::ClientConfig::builder()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        let name = rustls::pki_types::ServerName::try_from(host).unwrap();
        let mut conn = rustls::ClientConnection::new(Arc::new(config), name).unwrap();
        let mut out = Vec::new();
        conn.write_tls(&mut out).unwrap();
        out
    }

    /// Gives one byte at a time.
    struct Slow<'a>(&'a [u8]);

    impl Read for Slow<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = self.0.len().min(1);
            buf[..n].copy_from_slice(&self.0[..n]);
            self.0 = &self.0[n..];
            Ok(n)
        }
    }

    #[test]
    fn the_server_name_is_read_however_it_arrives() {
        let sent = hello("app.test");
        for slow in [false, true] {
            let mut read = Vec::new();
            let name = if slow {
                server_name(&mut Slow(&sent), &mut read)
            } else {
                server_name(&mut sent.as_slice(), &mut read)
            };
            assert_eq!(name.unwrap().as_deref(), Some("app.test"));
            assert_eq!(read, sent, "nothing of it is lost");
        }
        // An address is no server name.
        let sent = hello("127.0.0.1");
        assert_eq!(
            server_name(&mut sent.as_slice(), &mut Vec::new()).unwrap(),
            None
        );
        // Cut short, and no TLS at all.
        assert!(server_name(&mut &sent[..40], &mut Vec::new()).is_err());
        let mut noise = [0x16u8; 100].as_slice();
        assert_eq!(server_name(&mut noise, &mut Vec::new()).unwrap(), None);
    }
}
