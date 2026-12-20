//! Logging of HTTP traffic to files (Burp's Settings > Project > Logging,
//! `misc.logging` in a project options file): for each tool, or for all of
//! them, a file that every request and a file that every response is
//! appended to. The same file may take both.
//!
//! A logged message is written as Burp writes it: a rule, a line with the
//! time, the URL of the service and its address, a rule, the message, a
//! rule. The time is UTC with its date, where Burp prints local clock
//! time. The exact bytes of Burp's file were not compared.

use std::io::Write;
use std::path::Path;

use serde::{Deserialize, Serialize};

use super::Shared;
use webprobe_support::sync::Mutex;

const RULE: &str = "======================================================";

/// One file per tool, in Burp's key names; empty is no file.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolFiles {
    #[serde(default)]
    pub all_tools: String,
    #[serde(default)]
    pub proxy: String,
    #[serde(default)]
    pub repeater: String,
    #[serde(default)]
    pub intruder: String,
    #[serde(default)]
    pub scanner: String,
    #[serde(default)]
    pub sequencer: String,
    #[serde(default)]
    pub extender: String,
    #[serde(default)]
    pub burp_ai: String,
}

impl ToolFiles {
    /// The file of a tool by the name its traffic is sent under.
    fn of_tool(&self, tool: &str) -> &str {
        match tool.to_ascii_lowercase().as_str() {
            "proxy" => &self.proxy,
            "repeater" => &self.repeater,
            "intruder" => &self.intruder,
            "scanner" => &self.scanner,
            "sequencer" => &self.sequencer,
            "extensions" | "extender" => &self.extender,
            _ => "",
        }
    }

    /// The files a message of `tool` goes to: all tools', then its own
    /// when that is a different file.
    fn targets(&self, tool: &str) -> Vec<&str> {
        let mut out = Vec::new();
        for file in [self.all_tools.trim(), self.of_tool(tool).trim()] {
            if !file.is_empty() && !out.contains(&file) {
                out.push(file);
            }
        }
        out
    }

    fn is_empty(&self) -> bool {
        *self == ToolFiles::default()
    }
}

/// `misc.logging`: where requests and where responses are logged.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficLogging {
    #[serde(default)]
    pub requests: ToolFiles,
    #[serde(default)]
    pub responses: ToolFiles,
}

impl TrafficLogging {
    /// True when nothing is logged.
    pub fn is_empty(&self) -> bool {
        self.requests.is_empty() && self.responses.is_empty()
    }
}

#[derive(Default)]
pub struct TrafficLogState {
    settings: Mutex<TrafficLogging>,
    /// Held while a block is appended, so two threads' blocks never mix;
    /// also the files that already failed, each reported once.
    failed: Mutex<Vec<String>>,
}

super::tool_slot!(
    /// [`TrafficLogState`] as a tool-state slot of `Shared`.
    pub TrafficLogSlot(TrafficLogState)
);

fn slot(shared: &Shared) -> TrafficLogSlot {
    shared.tool_state.get_or_insert()
}

/// The logging settings in force.
pub fn settings(shared: &Shared) -> TrafficLogging {
    slot(shared).settings.lock().clone()
}

/// Put logging settings in force (project load, options import, the
/// settings page). A file that failed before is tried again.
pub fn set(shared: &Shared, logging: TrafficLogging) {
    let slot = slot(shared);
    *slot.settings.lock() = logging;
    slot.failed.lock().clear();
}

/// One exchange as the log needs it.
pub struct Exchange<'a> {
    pub tool: &'a str,
    pub https: bool,
    pub host: &'a str,
    pub port: u16,
    /// The address the request went to; empty when not known.
    pub ip: &'a str,
    pub request: &'a [u8],
    pub response: Option<&'a [u8]>,
}

/// Append an exchange to the files its tool's traffic is logged to. Does
/// nothing (and opens nothing) when no file is set.
pub fn record(shared: &Shared, x: &Exchange) {
    let slot = slot(shared);
    let logging = {
        let s = slot.settings.lock();
        if s.is_empty() {
            return;
        }
        s.clone()
    };
    let request_files = logging.requests.targets(x.tool);
    let response_files = match x.response {
        Some(_) => logging.responses.targets(x.tool),
        None => Vec::new(),
    };
    let mut files = request_files.clone();
    for f in &response_files {
        if !files.contains(f) {
            files.push(f);
        }
    }
    if files.is_empty() {
        return;
    }
    let head = header(x);
    let mut failed = slot.failed.lock();
    for file in files {
        let mut block = head.clone().into_bytes();
        if request_files.contains(&file) {
            message(&mut block, x.request);
        }
        if let Some(response) = x.response
            && response_files.contains(&file)
        {
            message(&mut block, response);
        }
        block.extend_from_slice(b"\r\n\r\n");
        if let Err(e) = append(Path::new(file), &block)
            && !failed.iter().any(|f| f == file)
        {
            failed.push(file.to_string());
            shared.log(&format!("traffic logging: cannot write {file}: {e}"));
        }
    }
}

fn header(x: &Exchange) -> String {
    let now = time::OffsetDateTime::now_utc();
    let ip = if x.ip.is_empty() {
        String::new()
    } else {
        format!("  [{}]", x.ip)
    };
    format!(
        "{RULE}\r\n{:04}-{:02}-{:02} {:02}:{:02}:{:02}Z  {}://{}:{}{ip}\r\n{RULE}\r\n",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second(),
        if x.https { "https" } else { "http" },
        x.host,
        x.port,
    )
}

fn message(block: &mut Vec<u8>, bytes: &[u8]) {
    block.extend_from_slice(bytes);
    if !bytes.ends_with(b"\n") {
        block.extend_from_slice(b"\r\n");
    }
    block.extend_from_slice(RULE.as_bytes());
    block.extend_from_slice(b"\r\n");
}

/// Append to `path`, creating it readable by its owner only: the log
/// holds whatever credentials the traffic carried. A symbolic link is not
/// followed, and only a regular file is written to (a FIFO or device
/// could block every send).
fn append(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    // Checked before the open, which would block on a FIFO with no reader.
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && !meta.file_type().is_file()
    {
        return Err(std::io::Error::other(
            "not a regular file (a link, pipe or device is not written to)",
        ));
    }
    let mut options = std::fs::OpenOptions::new();
    options.append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)?.write_all(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("wp-traffic-log-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn exchange<'a>(tool: &'a str, response: Option<&'a [u8]>) -> Exchange<'a> {
        Exchange {
            tool,
            https: true,
            host: "a.example",
            port: 443,
            ip: "192.0.2.4",
            request: b"GET /one HTTP/1.1\r\nHost: a.example\r\n\r\n",
            response,
        }
    }

    #[test]
    fn exchanges_go_to_the_files_their_tool_is_logged_to() {
        let d = dir("tools");
        let path = |n: &str| d.join(n).display().to_string();
        let shared = Shared::in_memory();
        // Nothing set: nothing written.
        record(&shared, &exchange("Proxy", None));
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 0);
        set(
            &shared,
            TrafficLogging {
                requests: ToolFiles {
                    all_tools: path("all.log"),
                    proxy: path("proxy-requests.log"),
                    ..Default::default()
                },
                responses: ToolFiles {
                    all_tools: path("all.log"),
                    repeater: path("repeater-responses.log"),
                    ..Default::default()
                },
            },
        );
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi".as_slice();
        record(&shared, &exchange("Proxy", Some(response)));
        record(&shared, &exchange("Repeater", Some(response)));
        record(&shared, &exchange("Scanner", None));
        let read = |n: &str| std::fs::read_to_string(d.join(n)).unwrap();
        let all = read("all.log");
        assert_eq!(all.matches("GET /one HTTP/1.1").count(), 3);
        assert_eq!(all.matches("HTTP/1.1 200 OK").count(), 2);
        assert!(
            all.contains("  https://a.example:443  [192.0.2.4]\r\n"),
            "{all}"
        );
        assert!(all.starts_with(RULE));
        let proxy = read("proxy-requests.log");
        assert_eq!(proxy.matches("GET /one").count(), 1);
        assert!(!proxy.contains("200 OK"), "requests only");
        let repeater = read("repeater-responses.log");
        assert_eq!(repeater.matches("200 OK").count(), 1);
        assert!(!repeater.contains("GET /one"), "responses only");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(d.join("all.log"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_file_that_cannot_be_written_is_reported_once() {
        let d = dir("failed");
        let shared = Shared::in_memory();
        set(
            &shared,
            TrafficLogging {
                requests: ToolFiles {
                    all_tools: d.join("no-such-dir").join("x.log").display().to_string(),
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        record(&shared, &exchange("Proxy", None));
        record(&shared, &exchange("Proxy", None));
        assert_eq!(slot(&shared).failed.lock().len(), 1);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn burps_section_reads_and_an_empty_one_logs_nothing() {
        let read: TrafficLogging = serde_json::from_value(serde_json::json!({
            "requests": {"all_tools": "", "proxy": "/tmp/p.log", "burp_ai": ""},
            "responses": {"all_tools": ""}
        }))
        .unwrap();
        assert_eq!(read.requests.proxy, "/tmp/p.log");
        assert!(!read.is_empty());
        assert!(TrafficLogging::default().is_empty());
    }
}
