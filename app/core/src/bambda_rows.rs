//! Table rows as Bambda inputs (R-16).
//!
//! The evaluator speaks Burp's HTTP shape (`ProxyHttpRequestResponse`). Proxy
//! history and Logger rows already are HTTP exchanges, so they pass through
//! unchanged. A WebSocket message is presented as a synthetic
//! `POST /websocket` request whose body is the message payload and whose
//! `X-Webprobe-*` headers carry the direction and opcode, because the backend
//! has no `WebSocketMessage` program kind.
//!
//! Every snapshot is capped: it records the newest rows and says how many it
//! left out, so a table can show what the script did and did not see.

use std::collections::HashMap;
use std::sync::Arc;

use webprobe_support::issues::ScanIssue;

use crate::bambda::{Exchange, MAX_ROW_BYTES, Made};
use crate::history::{ProxyHistory, Shot};
use crate::logger::LogEntry;
use crate::net::{HistEntry, HistRow, Shared, log_store};
use crate::ws_history::{WsEntry, WsHistory};

/// Which rows a snapshot came from. Only used to tell a view whether the run
/// still matches the table ("12 newer exchanges since this run").
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stamp {
    pub rows: usize,
    pub last_id: u64,
}

/// A table as it was when it was taken. Cheap to take, for the UI thread: a row
/// is read and copied when a run on a worker comes to it.
#[derive(Clone)]
pub struct Snapshot {
    make: Arc<dyn Fn() -> Rows + Send + Sync>,
    /// The table at the moment of the snapshot.
    pub stamp: Stamp,
}

/// Newest first, at most the requested cap.
pub type Rows = Box<dyn Iterator<Item = Made>>;

impl Snapshot {
    fn new<Each: Iterator<Item = Made> + 'static>(
        stamp: Stamp,
        make: impl Fn() -> Each + Send + Sync + 'static,
    ) -> Self {
        Snapshot {
            make: Arc::new(move || Box::new(make())),
            stamp,
        }
    }

    /// The rows for one run.
    pub fn rows(&self) -> Rows {
        (self.make)()
    }
}

/// One history entry as a Bambda row, unless it is larger than a script is
/// given.
pub fn history_row(entry: &HistEntry) -> Made {
    let len = |body: &Option<crate::body::Body>| body.as_ref().map_or(0, |b| b.len());
    let originals = len(&entry.orig_req) + len(&entry.orig_resp);
    if entry.req_raw.len() + len(&entry.resp_raw) + originals + entry.host.len() > MAX_ROW_BYTES {
        return Err(entry.id);
    }
    Ok(Exchange {
        id: entry.id,
        host: entry.host.clone(),
        port: entry.port,
        secure: entry.https,
        item: Some(webprobe_engine::ext_calls::history_item_meta(entry)),
        request: entry.req_raw.to_vec(),
        response: entry.resp_raw.as_ref().map(|b| b.to_vec()),
    })
}

/// The entries of a history newest first, each read when it is asked for.
pub fn newest_entries(rows: Shot) -> impl Iterator<Item = HistRow> {
    (0..rows.len())
        .rev()
        .filter_map(move |at| rows.at(at))
        .map(|row| row.entry())
}

/// Newest `cap` proxy-history rows.
pub fn history_snapshot(history: &ProxyHistory, cap: usize) -> Snapshot {
    // The stamp first: a row recorded in between then makes the run stale,
    // where the other order would hide it.
    let (rows, last_id) = history.stamp();
    let shot = history.shot();
    Snapshot::new(Stamp { rows, last_id }, move || {
        newest_entries(shot.clone())
            .take(cap)
            .map(|entry| history_row(&entry))
    })
}

fn log_row(entry: &LogEntry, history: &ProxyHistory) -> Option<Exchange> {
    // Proxy rows keep their messages in the history; tool rows carry their own.
    let mirrored = entry.hist_id.and_then(|id| history.entry(id));
    let request = match (&entry.request, mirrored.as_ref().map(|h| &h.req_raw)) {
        (Some(bytes), _) => bytes.to_vec(),
        (None, Some(bytes)) => bytes.to_vec(),
        (None, None) => return None,
    };
    let response = match (
        &entry.response,
        mirrored.as_ref().and_then(|h| h.resp_raw.as_ref()),
    ) {
        (Some(bytes), _) => Some(bytes.to_vec()),
        (None, Some(bytes)) => Some(bytes.to_vec()),
        (None, None) => None,
    };
    // The item as the bridge reads it: a mirrored row starts from its history
    // item (edited flag, listener port, original response); the Logger's own
    // id, time, annotations and timing win.
    let mut item = mirrored.as_deref().map_or_else(
        || serde_json::json!({ "host": entry.host, "port": entry.port, "secure": entry.https }),
        webprobe_engine::ext_calls::history_item_meta,
    );
    item["id"] = entry.id.into();
    item["time"] = entry.ts.into();
    item["notes"] = entry.note.clone().into();
    item["highlight"] = entry
        .highlight
        .and_then(|i| {
            webprobe_support::ext::HIGHLIGHT_COLOURS
                .get(i as usize)
                .copied()
        })
        .into();
    if let Some(t) = entry.timing.or(mirrored.as_ref().and_then(|h| h.timing)) {
        item["timing"] = webprobe_engine::ext_calls::timing_json(t);
    }
    Some(Exchange {
        id: entry.id,
        host: entry.host.clone(),
        port: entry.port,
        secure: entry.https,
        item: Some(item),
        request,
        response,
    })
}

/// Newest `cap` Logger rows. Rows whose messages were dropped (older tool
/// traffic, cleared history) are skipped rather than invented.
pub fn log_snapshot(shared: &Arc<Shared>, cap: usize) -> Snapshot {
    /// Rows taken under one lock of the Logger, which every send waits for.
    const BATCH: usize = 256;
    let stamp = {
        let store = log_store(shared);
        let store = store.lock();
        Stamp {
            rows: store.logger.len(),
            last_id: store.logger.next_id.saturating_sub(1),
        }
    };
    let shared = shared.clone();
    Snapshot::new(stamp, move || {
        let shared = shared.clone();
        // The rows with an id below this are still to be given.
        let mut below = stamp.last_id.saturating_add(1);
        let mut batch = Vec::new().into_iter();
        std::iter::from_fn(move || {
            let entry: LogEntry = batch.next().or_else(|| {
                let store = log_store(&shared);
                let store = store.lock();
                let entries = &store.logger.entries;
                let end = entries.partition_point(|e| e.id < below);
                let next: Vec<LogEntry> =
                    (entries.range(..end).rev()).take(BATCH).cloned().collect();
                batch = next.into_iter();
                batch.next()
            })?;
            below = entry.id;
            Some(log_row(&entry, &shared.history).ok_or(entry.id))
        })
        .take(cap)
    })
}

/// Header values and the host come from recorded traffic: a CR or LF would
/// inject headers into the synthetic request.
fn header_safe(text: &str) -> String {
    text.replace(['\r', '\n'], " ")
}

/// The synthetic request a WebSocket message is shown to a script as.
pub fn websocket_request(entry: &WsEntry) -> Vec<u8> {
    let payload = entry.payload.as_ref();
    let head = format!(
        "POST /websocket HTTP/1.1\r\nHost: {}\r\nX-Webprobe-Direction: {}\r\nX-Webprobe-Opcode: {}\r\nContent-Length: {}\r\n\r\n",
        header_safe(&entry.host),
        header_safe(&entry.direction),
        header_safe(&entry.opcode),
        payload.len()
    );
    let mut out = Vec::with_capacity(head.len() + payload.len());
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(payload);
    out
}

fn websocket_row(entry: &WsEntry, service: Option<(bool, u16)>) -> Exchange {
    // A message has no origin of its own; its connection did. One that is no
    // longer known (an old project) leaves the host as written.
    let (host, port) = crate::net::split_h_p(&entry.host, 443);
    let (secure, port) = service.unwrap_or((port != 80, port));
    Exchange {
        id: entry.id,
        host,
        port,
        secure,
        item: None,
        request: websocket_request(entry),
        response: None,
    }
}

/// Newest `cap` WebSocket messages. `services` has the TLS flag and port of the
/// connections by their number (`WsState::known_services`).
pub fn websocket_snapshot(
    history: &WsHistory,
    cap: usize,
    services: HashMap<u64, (bool, u16)>,
) -> Snapshot {
    // The stamp first, as for the proxy history: a message recorded in between
    // then makes the run stale. It is the one the view compares with.
    let stamp = Stamp {
        rows: history.len(),
        last_id: history.stamp(),
    };
    let taken = Arc::new((history.newest(cap, |_| true), services));
    Snapshot::new(stamp, move || {
        let taken = taken.clone();
        (0..taken.0.len()).map(move |at| {
            let entry = &taken.0[at];
            Ok(websocket_row(entry, taken.1.get(&entry.socket).copied()))
        })
    })
}

/// Added to a crawl item's id in a site map snapshot: crawl items and
/// proxy history number their rows separately.
pub const SITE_MAP_CRAWL_ID: u64 = 1 << 62;

/// The site map's contents as Bambda rows: the newest `cap` of the crawler's
/// rows and the browsed ones of the proxy history, a crawl row under its id
/// plus [`SITE_MAP_CRAWL_ID`].
///
/// Each row carries the `issues` raised at its host and path, for the
/// script's `node.issues()`; they replace the row's notes, which a site
/// map script has no way to read.
pub fn site_map_snapshot(
    history: &ProxyHistory,
    crawl: &ProxyHistory,
    issues: Arc<Vec<ScanIssue>>,
    cap: usize,
) -> Snapshot {
    let stamp = Stamp {
        rows: history.len() + crawl.len() + issues.len(),
        last_id: history.max_id(),
    };
    let (history, crawl) = (history.shot(), crawl.shot());
    Snapshot::new(stamp, move || {
        let issues = issues.clone();
        let mut places: HashMap<(String, String), Vec<usize>> = HashMap::new();
        for (at, issue) in issues.iter().enumerate() {
            let place = place(&issue.host, &issue.path);
            places.entry(place).or_default().push(at);
        }
        let crawled = newest_entries(crawl.clone()).map(|e| (e.id | SITE_MAP_CRAWL_ID, e));
        let browsed = newest_entries(history.clone())
            .filter(|e| e.source.is_proxy())
            .map(|e| (e.id, e));
        crawled.chain(browsed).take(cap).map(move |(id, entry)| {
            let mut row = history_row(&entry).map_err(|_| id)?;
            row.id = id;
            if let Some(item) = row.item.as_mut() {
                let here = places.get(&place(&entry.host, &entry.path));
                let here = here.into_iter().flatten().map(|at| &issues[*at]);
                item["notes"] = site_map_issues(&entry, here).into();
            }
            Ok(row)
        })
    })
}

/// Where an issue or an item is: host and path, without the query.
fn place(host: &str, path: &str) -> (String, String) {
    let path = path.split(['?', '#']).next().unwrap_or_default();
    (host.to_ascii_lowercase(), path.to_string())
}

/// The issues at `entry`, packed for the site map wrapper.
fn site_map_issues<'a>(entry: &HistEntry, issues: impl Iterator<Item = &'a ScanIssue>) -> String {
    let (_, at) = place(&entry.host, &entry.path);
    let scheme = if entry.https { "https" } else { "http" };
    let rows: Vec<[String; 5]> = issues
        .map(|i| {
            let severity = match i.sev.to_ascii_lowercase().as_str() {
                "high" => "HIGH",
                "medium" => "MEDIUM",
                "low" => "LOW",
                _ => "INFORMATION",
            };
            let confidence = match i.confidence.to_ascii_lowercase().as_str() {
                "certain" => "CERTAIN",
                "tentative" => "TENTATIVE",
                _ => "FIRM",
            };
            let base = i
                .base_url
                .clone()
                .filter(|u| u.contains("://"))
                .unwrap_or_else(|| format!("{scheme}://{}{}", entry.host, at));
            [
                i.name.clone(),
                severity.to_string(),
                confidence.to_string(),
                base,
                i.detail.clone(),
            ]
        })
        .collect();
    crate::bambda::pack_site_map_issues(rows.iter().map(|r| r.each_ref().map(String::as_str)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::body::Body;

    fn history_entry(id: u64, request: &[u8], response: Option<&[u8]>) -> HistEntry {
        HistEntry {
            id,
            host: "example.test".into(),
            port: 8443,
            https: true,
            req_raw: Body::from(request.to_vec()),
            resp_raw: response.map(|b| Body::from(b.to_vec())),
            ..HistEntry::default()
        }
    }

    fn ws_entry(id: u64, direction: &str, opcode: &str, payload: &[u8]) -> WsEntry {
        WsEntry {
            id,
            ts: 0,
            host: "ws.test".into(),
            direction: direction.into(),
            opcode: opcode.into(),
            payload: Body::from(payload.to_vec()),
            socket: 1,
        }
    }

    /// The rows of one run, and the ids left out of it.
    fn made(snap: &Snapshot) -> (Vec<Exchange>, Vec<u64>) {
        let (mut rows, mut skipped) = (Vec::new(), Vec::new());
        for row in snap.rows() {
            match row {
                Ok(row) => rows.push(row),
                Err(id) => skipped.push(id),
            }
        }
        (rows, skipped)
    }

    #[test]
    fn history_snapshot_is_newest_first_and_capped() {
        let history = ProxyHistory::default();
        for id in 1..=5 {
            history.push(history_entry(
                id,
                b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n",
                Some(b"HTTP/1.1 200 OK\r\n\r\n"),
            ));
        }
        let snap = history_snapshot(&history, 3);
        assert_eq!(snap.stamp.rows, 5);
        assert_eq!(snap.stamp.last_id, 5);
        // A row recorded, or deleted, after the snapshot changes no run of it.
        history.push(history_entry(6, b"GET / HTTP/1.1\r\n\r\n", None));
        history.retain(|row| row.id != 4);
        let (rows, skipped) = made(&snap);
        let ids: Vec<u64> = rows.iter().map(|r| r.id).collect();
        assert_eq!(ids, vec![5, 4, 3]);
        assert_eq!(rows[0].host, "example.test");
        assert_eq!(rows[0].port, 8443);
        assert!(rows[0].secure);
        // Bytes are kept verbatim, not through UTF-8.
        assert!(rows[0].request.ends_with(b"\r\n\r\n"));
        assert!(skipped.is_empty());
        assert_eq!(made(&snap.clone()).0.len(), 3, "a second run of it");
    }

    #[test]
    fn an_oversized_history_row_is_skipped_not_failed() {
        let history = ProxyHistory::default();
        history.push(history_entry(1, b"GET / HTTP/1.1\r\n\r\n", None));
        history.push(history_entry(2, &vec![b'a'; MAX_ROW_BYTES + 1], None));
        let (rows, skipped) = made(&history_snapshot(&history, 10));
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].id, 1);
        assert_eq!(skipped, vec![2]);
    }

    #[test]
    fn log_rows_read_mirrored_messages_from_history_and_own_bytes_otherwise() {
        let shared = Shared::in_memory();
        shared.history.push(history_entry(
            9,
            b"GET /mirrored HTTP/1.1\r\n\r\n",
            Some(b"HTTP/1.1 200 OK\r\n\r\n"),
        ));
        let store = log_store(&shared);
        let mut state = store.lock();
        let log = &mut state.logger;
        let mirrored = log.push(LogEntry {
            hist_id: Some(9),
            host: "example.test".into(),
            ..LogEntry::default()
        });
        let own: std::sync::Arc<[u8]> = std::sync::Arc::from(&b"GET /tool HTTP/1.1\r\n\r\n"[..]);
        let tool = log.push(LogEntry {
            tool: "Repeater".into(),
            host: "tool.test".into(),
            request: Some(own.clone()),
            response: Some(own),
            ..LogEntry::default()
        });
        // An old tool row whose bytes were dropped is skipped, not invented.
        let dropped = log.push(LogEntry {
            tool: "Scanner".into(),
            ..LogEntry::default()
        });
        let last = log.next_id - 1;
        drop(state);
        let snap = log_snapshot(&shared, 10);
        assert_eq!(snap.stamp.rows, 3);
        assert_eq!(snap.stamp.last_id, last);
        let (rows, skipped) = made(&snap);
        let ids: Vec<u64> = rows.iter().map(|r| r.id).collect();
        assert_eq!(ids, vec![tool, mirrored]);
        assert_eq!(skipped, vec![dropped]);
        assert_eq!(rows[0].request, b"GET /tool HTTP/1.1\r\n\r\n");
        assert_eq!(rows[1].request, b"GET /mirrored HTTP/1.1\r\n\r\n");
        assert!(rows[1].response.is_some());
        // More rows than one lock of the Logger gives, each once.
        for _ in 0..600 {
            store.lock().logger.push(LogEntry::default());
        }
        let ids: Vec<u64> = made(&log_snapshot(&shared, 602)).1;
        assert_eq!(ids.len(), 601, "all but the tool row's have no message");
        assert!(ids.windows(2).all(|two| two[0] > two[1]));
    }

    #[test]
    fn a_websocket_message_is_a_synthetic_post_with_the_payload_as_body() {
        let ws = WsHistory::new();
        ws.push(ws_entry(
            1,
            "client -> server",
            "binary",
            &[0xff, 0x00, b'x'],
        ));
        ws.push(ws_entry(2, "server -> client", "text", b"hello"));
        let snap = websocket_snapshot(&ws, 10, HashMap::from([(1, (false, 8080))]));
        assert_eq!(snap.stamp.rows, 2);
        let (rows, _) = made(&snap);
        assert_eq!((rows[0].secure, rows[0].port), (false, 8080));
        let unknown = made(&websocket_snapshot(&ws, 10, HashMap::new())).0;
        assert_eq!((unknown[0].secure, unknown[0].port), (true, 443));
        assert_eq!(rows[0].id, 2);
        assert_eq!(
            rows[0].request,
            websocket_request(&ws_entry(2, "server -> client", "text", b"hello"))
        );

        let parsed = crate::util::parse_http(&rows[0].request);
        assert_eq!(parsed.first, "POST /websocket HTTP/1.1");
        let header = |name: &str| {
            parsed
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.clone())
        };
        assert_eq!(header("Host").as_deref(), Some("ws.test"));
        assert_eq!(
            header("X-Webprobe-Direction").as_deref(),
            Some("server -> client")
        );
        assert_eq!(header("X-Webprobe-Opcode").as_deref(), Some("text"));
        assert_eq!(header("Content-Length").as_deref(), Some("5"));
        assert_eq!(&rows[0].request[parsed.head_len..], b"hello");
        // Binary bytes survive unchanged (row 1 has its own head length).
        let binary = crate::util::parse_http(&rows[1].request);
        assert_eq!(&rows[1].request[binary.head_len..], &[0xff, 0x00, b'x']);
    }

    #[test]
    fn a_recorded_crlf_cannot_inject_a_header_into_the_synthetic_request() {
        let mut entry = ws_entry(1, "client -> server", "text", b"x");
        entry.host = "evil.test\r\nX-Injected: 1".into();
        let parsed = crate::util::parse_http(&websocket_request(&entry));
        assert!(
            !parsed
                .headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("X-Injected"))
        );
        assert_eq!(
            parsed
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("host"))
                .map(|(_, v)| v.as_str()),
            Some("evil.test  X-Injected: 1")
        );
    }

    /// Crawl items and proxy items number their rows separately: a site
    /// map snapshot keeps them apart.
    #[test]
    fn a_site_map_snapshot_holds_proxy_and_crawl_rows_apart() {
        let (proxy, crawl) = (ProxyHistory::default(), ProxyHistory::default());
        let browsed = history_entry(1, b"GET /a HTTP/1.1\r\n\r\n", None);
        proxy.push(browsed.clone());
        proxy.push(HistEntry {
            source: webprobe_support::hist::HistSource::Scanner,
            ..history_entry(2, b"GET /sent HTTP/1.1\r\n\r\n", None)
        });
        crawl.push(history_entry(1, b"GET /b HTTP/1.1\r\n\r\n", None));
        let none = || Arc::new(Vec::new());
        let snap = site_map_snapshot(&proxy, &crawl, none(), 10);
        let ids: Vec<u64> = made(&snap).0.iter().map(|r| r.id).collect();
        assert_eq!(ids, vec![1 | SITE_MAP_CRAWL_ID, 1], "not what a tool sent");
        assert_eq!(snap.stamp.rows, 3);
        let one = site_map_snapshot(&proxy, &crawl, none(), 1);
        assert_eq!(made(&one).0.len(), 1);

        // A row carries the issues at its host and path, and only those.
        let issue = |host: &str, path: &str| webprobe_support::issues::ScanIssue {
            name: "SQL injection".into(),
            sev: "high".into(),
            confidence: "Certain".into(),
            host: host.into(),
            path: path.into(),
            detail: "d".into(),
            ..Default::default()
        };
        let issues = vec![
            issue(&browsed.host, &browsed.path),
            issue("other.test", "/"),
        ];
        let snap = site_map_snapshot(&proxy, &ProxyHistory::default(), Arc::new(issues), 10);
        let (rows, _) = made(&snap);
        let notes = rows[0].item.as_ref().unwrap()["notes"].as_str().unwrap();
        assert_eq!(notes.matches("SQL injection").count(), 1, "{notes:?}");
        assert!(notes.contains("\u{1f}HIGH\u{1f}CERTAIN\u{1f}"), "{notes:?}");
    }
}
