//! The interim responses (100 Continue, 103 Early Hints) that came before a
//! final one. What is stored, shown and passed on as the response is the
//! final one, always; these heads are kept beside it, for the few exchanges
//! that had any, so a history row has no field for them.

use std::collections::HashMap;

use webprobe_support::body::{Body, spill};

use super::*;

#[derive(Default)]
struct Kept {
    /// "Keep interim responses" is switched off.
    off: bool,
    /// By history id.
    history: HashMap<u64, Body>,
    /// `ProxyHistory::loads` when `history` was filled: after a clear or a
    /// project load the ids stand for other rows.
    loads: u64,
    /// By Repeater tab and place in its sent requests. For the session only:
    /// a tab gets a new id when its project is opened.
    sent: HashMap<(u64, usize), Body>,
}

super::tool_slot!(
    /// [`Kept`] as a tool-state slot of `Shared`.
    KeptSlot(Mutex<Kept>)
);

fn slot(shared: &Shared) -> KeptSlot {
    shared.tool_state.get_or_insert()
}

/// Put "Keep interim responses" in force (`tool_settings::set` does). What
/// is kept already stays.
pub fn set_keeping(shared: &Shared, on: bool) {
    slot(shared).lock().off = !on;
}

/// Whether the Proxy passes them on to its client.
pub(super) fn passes(shared: &Shared) -> bool {
    !slot(shared).lock().off
}

fn wanted(shared: &Shared, heads: &[u8]) -> bool {
    !heads.is_empty() && !slot(shared).lock().off
}

/// Run `f` on the heads of this history's rows.
fn with_history<T>(shared: &Shared, f: impl FnOnce(&mut HashMap<u64, Body>) -> T) -> T {
    let slot = slot(shared);
    let mut kept = slot.lock();
    let loads = shared.history.loads();
    if kept.loads != loads {
        kept.loads = loads;
        kept.history.clear();
    }
    f(&mut kept.history)
}

/// Keep the interim heads of the exchange recorded as history item `id`
/// (0 when it was not recorded).
pub fn keep(shared: &Shared, id: u64, heads: &[u8]) {
    if id != 0 && wanted(shared, heads) {
        let heads = spill(&heads.to_vec().into());
        with_history(shared, |kept| kept.insert(id, heads));
    }
}

/// The interim heads of history item `id`.
pub fn of_history(shared: &Shared, id: u64) -> Option<Body> {
    with_history(shared, |kept| kept.get(&id).cloned())
}

/// Every history item's interim heads, by id. A deleted item's stay until
/// the session ends, since a delete can be undone.
pub fn all(shared: &Shared) -> Vec<(u64, Body)> {
    let mut all: Vec<_> = with_history(shared, |kept| {
        kept.iter()
            .map(|(id, heads)| (*id, heads.clone()))
            .collect()
    });
    all.sort_by_key(|(id, _)| *id);
    all
}

/// Put an opened project's heads in place of the session's. Call it after
/// its history is in.
pub fn replace(shared: &Shared, heads: impl IntoIterator<Item = (u64, Vec<u8>)>) {
    let heads = heads.into_iter();
    let new = heads.map(|(id, h)| (id, spill(&h.into()))).collect();
    with_history(shared, |kept| *kept = new);
}

/// Keep the interim heads of a Repeater tab's request number `at`.
pub fn keep_sent(shared: &Shared, tab: u64, at: usize, heads: &[u8]) {
    if wanted(shared, heads) {
        slot(shared)
            .lock()
            .sent
            .insert((tab, at), heads.to_vec().into());
    }
}

/// The interim heads of a Repeater tab's request number `at`.
pub fn of_sent(shared: &Shared, tab: u64, at: usize) -> Option<Body> {
    slot(shared).lock().sent.get(&(tab, at)).cloned()
}

/// How long the interim heads in front of a whole response are: 0 for nearly
/// every message, told by its first bytes. 101 is final, and a head with no
/// other head behind it is the response itself.
pub fn leading(message: &[u8]) -> usize {
    let mut at = 0;
    loop {
        let rest = &message[at..];
        let code = rest
            .strip_prefix(b"HTTP/1.")
            .and_then(|rest| rest.get(1..5));
        if !code.is_some_and(|code| code.starts_with(b" 1") && code != b" 101") {
            return at;
        }
        match util::find_head_end(rest) {
            Some(end) if rest[end..].starts_with(b"HTTP/") => at += end,
            _ => return at,
        }
    }
}

/// Most responses [`summary`] names.
const NAMED: usize = 4;

/// What the heads are, in one line: "100 Continue, 103 Early Hints".
pub fn summary(heads: &[u8]) -> String {
    let mut names: Vec<String> = Vec::new();
    let mut rest = heads;
    while let Some(end) = util::find_head_end(rest) {
        let first = util::parse_http(&rest[..end]).first;
        let name = first.split_once(' ').map_or("", |(_, name)| name.trim());
        names.push(name.to_string());
        rest = &rest[end..];
    }
    let more = names.len().saturating_sub(NAMED);
    names.truncate(NAMED);
    let mut line = names.join(", ");
    if more > 0 {
        line.push_str(&format!(" and {more} more"));
    }
    line
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADS: &[u8] =
        b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n";

    #[test]
    fn a_summary_names_each_interim_response_and_counts_a_flood() {
        assert_eq!(summary(HEADS), "100 Continue, 103 Early Hints");
        assert_eq!(summary(b"HTTP/1.1 100\r\n\r\n"), "100");
        let flood = b"HTTP/1.1 102 Processing\r\n\r\n".repeat(9);
        assert!(summary(&flood).ends_with("102 Processing and 5 more"));
    }

    #[test]
    fn only_interim_heads_with_a_response_behind_them_lead_it() {
        let page = b"HTTP/1.1 200 OK\r\n\r\nok";
        assert_eq!(leading(&[HEADS, page].concat()), HEADS.len());
        let upgrade = b"HTTP/1.1 101 Switching Protocols\r\n\r\n";
        for whole in [
            &page[..],
            b"",
            b"HTTP/1.1 1",
            b"HTTP/1.1 100 Continue\r\n\r\n",
        ] {
            assert_eq!(leading(whole), 0);
        }
        assert_eq!(leading(&[&upgrade[..], page].concat()), 0);
    }

    /// #2158: the Proxy passes them on when they come, not with the final
    /// response, unless it is told to remove them or the client is an old
    /// one. A client the proxy itself told to go on is told once.
    #[test]
    fn the_proxy_passes_interim_responses_to_its_client() {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};
        use std::sync::mpsc;
        const GO_ON: &str = "HTTP/1.1 100 Continue\r\n\r\n";
        const HINT: &str = "HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\n";
        let shared = Shared::in_memory();
        let port = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy = port.local_addr().unwrap().port();
        drop(port);
        shared.listen.proxy_port.store(proxy, Ordering::SeqCst);
        start_proxy(shared.clone());
        while !shared.listen.running.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(10));
        }
        // What the client gets before the server sends its final response.
        let before_final = |version: &str, expect: &str, passed: &str| {
            let server = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = server.local_addr().unwrap().port();
            let (go, wait) = mpsc::channel::<()>();
            let serving = std::thread::spawn(move || {
                let (mut s, _) = server.accept().unwrap();
                let mut got = Vec::new();
                let mut buf = [0u8; 4096];
                while !got.ends_with(b"x=1") {
                    let n = s.read(&mut buf).unwrap();
                    assert!(n > 0, "{}", String::from_utf8_lossy(&got));
                    got.extend_from_slice(&buf[..n]);
                }
                s.write_all(format!("{GO_ON}{HINT}").as_bytes()).unwrap();
                wait.recv_timeout(Duration::from_secs(20)).unwrap();
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                    .unwrap();
            });
            let mut client = TcpStream::connect(("127.0.0.1", proxy)).unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(20)))
                .unwrap();
            let head = format!(
                "POST http://127.0.0.1:{port}/ {version}\r\nHost: 127.0.0.1:{port}\r\n{expect}Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 3\r\nConnection: close\r\n\r\n"
            );
            client.write_all(head.as_bytes()).unwrap();
            if expect.is_empty() {
                client.write_all(b"x=1").unwrap();
            }
            let mut early = vec![0u8; passed.len()];
            if !expect.is_empty() {
                let (told, rest) = early.split_at_mut(GO_ON.len());
                client.read_exact(told).unwrap();
                client.write_all(b"x=1").unwrap();
                client.read_exact(rest).unwrap();
            } else {
                client.read_exact(&mut early).unwrap();
            }
            assert_eq!(String::from_utf8_lossy(&early), passed);
            go.send(()).unwrap();
            let mut last = String::new();
            client.read_to_string(&mut last).unwrap();
            assert!(last.starts_with("HTTP/1.1 200 OK\r\n"), "{last}");
            assert!(last.ends_with("\r\n\r\nok"), "{last}");
            serving.join().unwrap();
        };
        let both = format!("{GO_ON}{HINT}");
        before_final("HTTP/1.1", "", &both);
        before_final("HTTP/1.1", "Expect: 100-continue\r\n", &both);
        before_final("HTTP/1.0", "", "");
        set_keeping(&shared, false);
        before_final("HTTP/1.1", "", "");
    }

    /// Ids start again after a clear: the old rows' heads are not the new
    /// rows'.
    #[test]
    fn a_cleared_history_forgets_its_interim_heads() {
        let shared = Shared::in_memory();
        keep(&shared, 1, HEADS);
        keep(&shared, 0, HEADS);
        keep(&shared, 2, b"");
        assert_eq!(all(&shared).len(), 1);
        assert_eq!(of_history(&shared, 1).as_deref(), Some(HEADS));
        shared.history.clear();
        assert!(of_history(&shared, 1).is_none());
    }

    #[test]
    fn nothing_is_kept_while_the_setting_is_off() {
        let shared = Shared::in_memory();
        set_keeping(&shared, false);
        keep(&shared, 1, HEADS);
        keep_sent(&shared, 1, 0, HEADS);
        assert!(all(&shared).is_empty() && of_sent(&shared, 1, 0).is_none());
    }
}
