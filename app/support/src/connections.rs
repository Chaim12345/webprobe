//! A number for each connection to a server, to say of two requests whether
//! they went over the same one. A socket cannot carry a number, so it is known
//! by its two addresses, from when it is made until another one has them.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::LazyLock;

use crate::sync::Mutex;

/// The addresses of this many connections are kept for [`peer`].
const PEERS: usize = 1 << 18;
/// This many sockets are told apart at once; the oldest go first.
const SOCKETS: usize = 1 << 16;

#[derive(Default)]
struct Connections {
    /// The number of the last one; the first is 1.
    last: u32,
    sockets: HashMap<(SocketAddr, SocketAddr), u32>,
    /// The peers of the last connections, the newest at the end.
    peers: VecDeque<IpAddr>,
}

static CONNECTIONS: LazyLock<Mutex<Connections>> = LazyLock::new(Default::default);

fn ends(socket: &TcpStream) -> Option<(SocketAddr, SocketAddr)> {
    Some((socket.local_addr().ok()?, socket.peer_addr().ok()?))
}

/// Give a connection that was just made its number.
pub fn opened(socket: &TcpStream) {
    let Some(ends) = ends(socket) else { return };
    let mut all = CONNECTIONS.lock();
    let number = all.last.wrapping_add(1).max(1);
    all.last = number;
    if all.sockets.len() >= SOCKETS {
        all.sockets
            .retain(|_, n| number.wrapping_sub(*n) < SOCKETS as u32 / 2);
    }
    all.sockets.insert(ends, number);
    if all.peers.len() == PEERS {
        all.peers.pop_front();
    }
    all.peers.push_back(ends.1.ip());
}

/// The number of a connection; 0 for one that was not [`opened`].
pub fn number_of(socket: &TcpStream) -> u32 {
    let known = |ends| CONNECTIONS.lock().sockets.get(&ends).copied();
    ends(socket).and_then(known).unwrap_or(0)
}

/// The address that connection `number` was made to: the server's, or that of
/// the proxy on the way to it.
pub fn peer(number: u32) -> Option<IpAddr> {
    let all = CONNECTIONS.lock();
    let back = all.last.checked_sub(number).filter(|_| number != 0)? as usize;
    let at = all.peers.len().checked_sub(back + 1)?;
    all.peers.get(at).copied()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_connection_has_a_number_and_an_address() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let connect = || TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (first, second, unknown) = (connect(), connect(), connect());
        opened(&first);
        opened(&second);
        let numbers = [&first, &second].map(number_of);
        assert!(numbers[0] != 0 && numbers[1] > numbers[0], "{numbers:?}");
        assert_eq!(number_of(&first.try_clone().unwrap()), numbers[0]);
        assert_eq!(number_of(&unknown), 0);
        assert_eq!(peer(numbers[0]), Some([127, 0, 0, 1].into()));
        assert_eq!(peer(0), None);
        assert_eq!(peer(u32::MAX), None);
    }
}
