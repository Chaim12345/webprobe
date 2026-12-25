//! Continuous export of the Logger (NX-15): while on, each new row is
//! appended to a CSV or JSON Lines file by a worker thread.
//!
//! The queue between the traffic and the file is the Logger's own bounded
//! list: the worker remembers the last id it wrote and takes what came after.
//! Nothing that records traffic ever waits for the disk. Rows that leave the
//! list before they are written are counted and reported once. A write
//! failure is reported once in the Event log and the export stops.
//!
//! The switch is not kept in the project: opening a project file must not
//! start writing traffic to a path that file chose.

use std::io::{BufWriter, Write};
use std::path::Path;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Weak};
use std::time::Duration;

use base64::Engine as _;
use serde_json::json;
use webprobe_support::logger::{LogEntry, csv_field};
use webprobe_support::sync::Mutex;

use crate::log_expr::{Exchange, rfc3339};
use crate::net::{Shared, log_store, sync_logger, sync_logger_for_a_frame};

/// How often the worker looks for new rows.
const TICK: Duration = Duration::from_millis(250);
/// Rows copied from the Logger per time its lock is taken.
const BATCH: usize = 500;

/// The columns of both formats; the last two only with bodies.
const COLUMNS: [&str; 15] = [
    "id",
    "time",
    "tool",
    "method",
    "host",
    "port",
    "path",
    "url",
    "status",
    "request_length",
    "response_length",
    "mime",
    "note",
    "request",
    "response",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportFormat {
    Csv,
    JsonLines,
}

impl ExportFormat {
    /// By the file's extension: .csv, .jsonl or .ndjson.
    pub fn from_path(path: &str) -> Result<ExportFormat, ExportError> {
        let extension = Path::new(path)
            .extension()
            .map(|e| e.to_string_lossy().to_ascii_lowercase());
        match extension.as_deref() {
            Some("csv") => Ok(ExportFormat::Csv),
            Some("jsonl" | "ndjson") => Ok(ExportFormat::JsonLines),
            _ => Err(ExportError::Extension {
                path: path.to_string(),
            }),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ExportError {
    #[error("{path}: the file name must end in .csv, .jsonl or .ndjson")]
    Extension { path: String },
    #[error("could not open {path}: {source}")]
    Open {
        path: String,
        source: std::io::Error,
    },
}

/// What the export is doing, or last did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExportStatus {
    pub on: bool,
    pub path: String,
    pub bodies: bool,
    /// Rows written since it was switched on.
    pub written: u64,
    /// Rows that left the Logger before they could be written.
    pub missed: u64,
    /// Why it stopped, when a failure stopped it.
    pub error: Option<String>,
}

#[derive(Default)]
struct Control {
    status: Arc<Mutex<ExportStatus>>,
    /// The running worker and the way to stop it.
    worker: Option<(mpsc::Sender<()>, std::thread::JoinHandle<()>)>,
}

crate::net::tool_slot!(
    /// The one Logger export of a `Shared`.
    ExportSlot(Mutex<Control>)
);

fn slot(shared: &Shared) -> ExportSlot {
    shared.tool_state.get_or_insert::<ExportSlot>()
}

pub fn status(shared: &Shared) -> ExportStatus {
    let slot = slot(shared);
    let status = slot.lock().status.clone();
    status.lock().clone()
}

/// Stop the export: the rows logged until now are written and the file is
/// flushed and closed before this returns.
pub fn stop(shared: &Shared) {
    let slot = slot(shared);
    let (worker, status) = {
        let mut control = slot.lock();
        (control.worker.take(), control.status.clone())
    };
    if let Some((stop, thread)) = worker {
        // A worker that already stopped on a failure has dropped its end.
        let _ = stop.send(());
        let _ = thread.join();
    }
    status.lock().on = false;
}

/// Append every row logged from now on to `path`, in the format its
/// extension names. An export already running is stopped first.
pub fn start(shared: &Arc<Shared>, path: &str, bodies: bool) -> Result<(), ExportError> {
    let format = ExportFormat::from_path(path)?;
    start_as(shared, path, format, bodies)
}

fn start_as(
    shared: &Arc<Shared>,
    path: &str,
    format: ExportFormat,
    bodies: bool,
) -> Result<(), ExportError> {
    stop(shared);
    let mut options = std::fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Captured traffic carries credentials: a new file is private.
        options.mode(0o600);
    }
    let status = Arc::new(Mutex::new(ExportStatus {
        on: true,
        path: path.to_string(),
        bodies,
        ..Default::default()
    }));
    let slot = slot(shared);
    let file = match options.open(path) {
        Ok(file) => file,
        Err(source) => {
            let e = ExportError::Open {
                path: path.to_string(),
                source,
            };
            report(shared, &status, e.to_string());
            slot.lock().status = status;
            return Err(e);
        }
    };
    let empty = !file.metadata().is_ok_and(|m| m.len() > 0);
    // What is in the Logger already is not new.
    sync_logger(shared);
    let (cursor, loaded) = {
        let store = log_store(shared);
        let state = store.lock();
        (state.logger.next_id.saturating_sub(1), state.loaded)
    };
    let mut sink = Sink {
        file: BufWriter::new(file),
        format,
        bodies,
        cursor,
        loaded,
        status: status.clone(),
    };
    if format == ExportFormat::Csv && empty {
        let columns = &COLUMNS[..COLUMNS.len() - if bodies { 0 } else { 2 }];
        // A failure stays in the buffered writer and is met at the flush.
        let _ = write!(sink.file, "{}\r\n", columns.join(","));
    }
    let (stop_tx, stop_rx) = mpsc::channel();
    let weak = Arc::downgrade(shared);
    let thread = webprobe_support::util::spawn_contained("logger-export", move || {
        sink.run(weak, stop_rx);
    });
    let mut control = slot.lock();
    control.status = status;
    control.worker = Some((stop_tx, thread));
    Ok(())
}

/// Switch the export off and say why, once, in the Event log.
fn report(shared: &Shared, status: &Mutex<ExportStatus>, why: String) {
    shared.log(&format!("Logger export failed and is now off: {why}"));
    let mut status = status.lock();
    status.on = false;
    status.error = Some(why);
}

struct Sink {
    file: BufWriter<std::fs::File>,
    format: ExportFormat,
    bodies: bool,
    /// The last row id written.
    cursor: u64,
    /// `LoggerState::loaded` of the rows followed.
    loaded: u64,
    status: Arc<Mutex<ExportStatus>>,
}

impl Sink {
    fn run(&mut self, shared: Weak<Shared>, stop: mpsc::Receiver<()>) {
        loop {
            let last = !matches!(stop.recv_timeout(TICK), Err(RecvTimeoutError::Timeout));
            let Some(shared) = shared.upgrade() else {
                let _ = self.file.flush();
                return;
            };
            if let Err(e) = self.drain(&shared, last) {
                let path = self.status.lock().path.clone();
                report(
                    &shared,
                    &self.status,
                    format!("could not write {path}: {e}"),
                );
                return;
            }
            if last {
                return;
            }
        }
    }

    /// Write the rows that are new and flush.
    fn drain(&mut self, shared: &Shared, last: bool) -> std::io::Result<()> {
        // With no window nothing else follows the proxy history.
        if last {
            sync_logger(shared);
        } else {
            sync_logger_for_a_frame(shared);
        }
        let store = log_store(shared);
        // Rows that arrive while these are written wait for the next call,
        // so a stop is heard under constant traffic.
        let target = store.lock().logger.next_id.saturating_sub(1);
        loop {
            let (rows, missed) = {
                let mut state = store.lock();
                if state.loaded != self.loaded {
                    // Another project's saved rows are not new traffic.
                    self.loaded = state.loaded;
                    self.cursor = state.logger.next_id.saturating_sub(1);
                    break;
                }
                let items = state.items(&shared.history);
                let new = (self.cursor.saturating_add(1), target);
                let rows = state.logger.rows(new.0..=new.1, &items).take(BATCH);
                let rows: Vec<LogEntry> = rows.collect();
                let missed = rows.first().map_or(0, |e| e.id - self.cursor - 1);
                (rows, missed)
            };
            if missed > 0 {
                let first = {
                    let mut status = self.status.lock();
                    status.missed += missed;
                    status.missed == missed
                };
                if first {
                    shared.log(
                        "Logger export is incomplete: rows left the Logger before they were written",
                    );
                }
            }
            let Some(newest) = rows.last().map(|e| e.id) else {
                break;
            };
            for row in &rows {
                let line = self.line(shared, row);
                self.file.write_all(line.as_bytes())?;
            }
            self.cursor = newest;
            self.file.flush()?;
            self.status.lock().written += rows.len() as u64;
        }
        self.file.flush()
    }

    /// One row in the file's format, with its line ending.
    fn line(&self, shared: &Shared, row: &LogEntry) -> String {
        // A proxied row's messages and scheme are its history item's.
        let item = row.hist_id.and_then(|id| shared.history.get(id));
        let https = item.as_ref().map_or(row.https, |i| i.https);
        let request_length = match &item {
            Some(item) if row.req_len == 0 => item.req_raw.len(),
            _ => row.req_len,
        };
        let url = Exchange::new(row, https, None, None).url();
        let message = |own: Option<&[u8]>, history: Option<&[u8]>| {
            history
                .or(own)
                .map(|m| base64::engine::general_purpose::STANDARD.encode(m))
        };
        let (request, response) = if self.bodies {
            (
                message(row.request.as_deref(), item.as_ref().map(|i| &*i.req_raw)),
                message(
                    row.response.as_deref(),
                    item.as_ref().and_then(|i| i.resp_raw.as_deref()),
                ),
            )
        } else {
            (None, None)
        };
        match self.format {
            ExportFormat::JsonLines => {
                let mut value = json!({
                    "id": row.id,
                    "time": rfc3339(row.ts),
                    "tool": row.tool,
                    "method": row.method,
                    "host": row.host,
                    "port": row.port,
                    "path": row.path,
                    "url": url,
                    "status": row.status,
                    "request_length": request_length,
                    "response_length": row.resp_len,
                    "mime": row.mime,
                    "note": row.note,
                });
                if self.bodies {
                    value["request"] = request.into();
                    value["response"] = response.into();
                }
                format!("{value}\n")
            }
            ExportFormat::Csv => {
                let mut fields = vec![
                    row.id.to_string(),
                    rfc3339(row.ts),
                    row.tool.clone(),
                    row.method.clone(),
                    row.host.clone(),
                    row.port.to_string(),
                    row.path.clone(),
                    url,
                    row.status.clone(),
                    request_length.to_string(),
                    row.resp_len.to_string(),
                    row.mime.clone(),
                    row.note.clone(),
                ];
                if self.bodies {
                    fields.push(request.unwrap_or_default());
                    fields.push(response.unwrap_or_default());
                }
                let cells: Vec<String> = fields.iter().map(|f| csv_field(f)).collect();
                format!("{}\r\n", cells.join(","))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::event_log_rows;

    fn scratch(name: &str) -> String {
        let path =
            std::env::temp_dir().join(format!("wp-logger-export-{}-{name}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        path.to_string_lossy().into_owned()
    }

    fn push(shared: &Shared, path: &str) {
        let row = LogEntry {
            ts: 1_797_933_600,
            tool: "Repeater".into(),
            method: "GET".into(),
            host: "h.test".into(),
            port: 80,
            path: path.into(),
            status: "200".into(),
            request: Some(b"GET / HTTP/1.1\r\n\r\n"[..].into()),
            ..Default::default()
        };
        log_store(shared).lock().logger.push(row);
    }

    fn failures(shared: &Shared) -> usize {
        event_log_rows(shared)
            .iter()
            .filter(|e| e.message.starts_with("Logger export failed"))
            .count()
    }

    #[test]
    fn a_csv_export_holds_the_new_rows_escaped_and_without_bodies() {
        let shared = Shared::in_memory();
        let path = scratch("rows.csv");
        push(&shared, "/before");
        start(&shared, &path, false).unwrap();
        push(&shared, "/a,\"b\"");
        stop(&shared);
        push(&shared, "/after");
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "id,time,tool,method,host,port,path,url,status,request_length,response_length,mime,note\r\n\
             2,2026-12-22T10:00:00Z,Repeater,GET,h.test,80,\"/a,\"\"b\"\"\",\"http://h.test/a,\"\"b\"\"\",200,0,0,,\r\n"
        );
        assert_eq!((status(&shared).on, status(&shared).written), (false, 1));
        // Switched on again, the file is appended to under the same header.
        start(&shared, &path, false).unwrap();
        push(&shared, "/again");
        stop(&shared);
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 3, "{text}");
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn a_json_lines_export_carries_bodies_in_base64_only_when_asked() {
        let shared = Shared::in_memory();
        for (name, bodies) in [("plain.jsonl", false), ("full.ndjson", true)] {
            let path = scratch(name);
            start(&shared, &path, bodies).unwrap();
            push(&shared, "/x");
            stop(&shared);
            let text = std::fs::read_to_string(&path).unwrap();
            let row: serde_json::Value = serde_json::from_str(text.trim_end()).unwrap();
            assert_eq!(row["url"], "http://h.test/x");
            assert_eq!(row["status"], "200");
            if bodies {
                assert_eq!(row["request"], "R0VUIC8gSFRUUC8xLjENCg0K");
                assert!(row["response"].is_null());
            } else {
                assert!(row.get("request").is_none(), "{row}");
            }
            let _ = std::fs::remove_file(path);
        }
    }

    /// #2044: a proxied row whose history item is gone by the time the row
    /// is written still has its messages.
    #[test]
    fn a_row_whose_history_item_left_is_exported_with_its_messages() {
        let shared = Shared::in_memory();
        let path = scratch("left.jsonl");
        start(&shared, &path, true).unwrap();
        shared.push_history(crate::net::HistEntry {
            id: 1,
            method: "GET".into(),
            host: "h.test".into(),
            port: 80,
            path: "/gone".into(),
            status: "200".into(),
            req_raw: b"GET / HTTP/1.1\r\n\r\n".to_vec().into(),
            resp_raw: Some(b"HTTP/1.1 200 OK\r\n\r\nhi".to_vec().into()),
            ..Default::default()
        });
        sync_logger(&shared);
        shared.history.clear();
        stop(&shared);
        let text = std::fs::read_to_string(&path).unwrap();
        let row: serde_json::Value = serde_json::from_str(text.trim_end()).unwrap();
        assert_eq!(row["url"], "http://h.test/gone");
        assert_eq!(row["request"], "R0VUIC8gSFRUUC8xLjENCg0K");
        assert_eq!(row["response"], "SFRUUC8xLjEgMjAwIE9LDQoNCmhp");
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn a_path_that_cannot_be_opened_is_reported_once() {
        let shared = Shared::in_memory();
        let path = scratch("no-such-dir") + "/rows.csv";
        assert!(matches!(
            start(&shared, &path, false),
            Err(ExportError::Open { .. })
        ));
        stop(&shared);
        assert_eq!(failures(&shared), 1);
        assert!(!status(&shared).on && status(&shared).error.is_some());
        assert!(matches!(
            start(&shared, "rows.txt", false),
            Err(ExportError::Extension { .. })
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_failing_write_is_reported_once_and_stops_the_export() {
        let shared = Shared::in_memory();
        start_as(&shared, "/dev/full", ExportFormat::JsonLines, false).unwrap();
        push(&shared, "/x");
        push(&shared, "/y");
        stop(&shared);
        push(&shared, "/z");
        stop(&shared);
        assert_eq!(failures(&shared), 1);
        assert!(!status(&shared).on && status(&shared).error.is_some());
    }
}
