//! Compiled Java Bambda batches, isolated from the UI and proxy threads.
//!
//! Scripts are trusted local Java code, not sandboxed. The JVM has the user's
//! file/network access. A timeout and output/heap caps protect responsiveness,
//! not confidentiality. Call from a worker, never from an egui frame.
use serde::{Deserialize, Serialize};
use std::{
    io::Read,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

const MAX_OUTPUT: usize = 8 * 1024 * 1024;
const MAX_INPUT: usize = 16 * 1024 * 1024;
const MAX_SOURCE: usize = 128 * 1024;
/// Maximum aggregate raw bytes passed to one JVM batch.
pub const MAX_RAW_BATCH_BYTES: usize = 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    Filter,
    Column,
}

impl Kind {
    /// The script's return type, shown beside the method reference
    /// (`burp.Zxhs`: "boolean" for VIEW_FILTER, "Object" for CUSTOM_COLUMN).
    pub fn return_type(self) -> &'static str {
        match self {
            Self::Filter => "boolean",
            Self::Column => "Object",
        }
    }

    /// The source a new script starts with (`burp.Zxhs`: `return true;`
    /// for a view filter, `return "";` for a custom column).
    pub fn default_source(self) -> &'static str {
        match self {
            Self::Filter => "return true;",
            Self::Column => "return \"\";",
        }
    }

    fn method(self) -> &'static str {
        match self {
            Self::Filter => "matches",
            Self::Column => "cellValue",
        }
    }
}

/// Where a Bambda runs: the table whose rows it reads (`burp.Zenr`
/// PROXY_HTTP_HISTORY, PROXY_WEBSOCKET, LOGGER; the library's `location`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Location {
    #[serde(rename = "PROXY_HTTP_HISTORY")]
    ProxyHttpHistory,
    #[serde(rename = "PROXY_WEBSOCKET")]
    ProxyWebSocket,
    #[serde(rename = "LOGGER")]
    Logger,
}

impl Location {
    /// `burp.Zenr.toString`: "HTTP history", "WebSockets history", "Logger".
    pub fn label(self) -> &'static str {
        match self {
            Self::ProxyHttpHistory => "HTTP history",
            Self::ProxyWebSocket => "WebSockets history",
            Self::Logger => "Logger",
        }
    }

    fn parameter(self) -> (&'static str, &'static str) {
        match self {
            Self::ProxyHttpHistory => ("ProxyHttpRequestResponse", "requestResponse"),
            Self::ProxyWebSocket => ("ProxyWebSocketMessage", "message"),
            Self::Logger => ("LoggerHttpRequestResponse", "requestResponse"),
        }
    }

    /// The Montoya packages Burp's template imports for this location and
    /// function (`burp.Zxhs.Ze` / `ZI` / `Zi`, in Burp's order).
    fn montoya_imports(self, kind: Kind) -> &'static [&'static str] {
        const HTTP: [&str; 7] = [
            "core.*",
            "http.*",
            "http.message.*",
            "http.message.params.*",
            "http.message.requests.*",
            "http.message.responses.*",
            "http.message.responses.analysis.*",
        ];
        const PROXY_HTTP: [&str; 13] = [
            HTTP[0], HTTP[1], HTTP[2], HTTP[3], HTTP[4], HTTP[5], HTTP[6],
            "proxy.*",
            "proxy.http.*",
            "utilities.*",
            "utilities.json.*",
            "utilities.RandomUtils.*",
            "logging.*",
        ];
        const PROXY_WS_COLUMN: [&str; 14] = [
            HTTP[0], HTTP[1], HTTP[2], HTTP[3], HTTP[4], HTTP[5], HTTP[6],
            "proxy.*",
            "proxy.http.*",
            "utilities.*",
            "utilities.json.*",
            "utilities.RandomUtils.*",
            "logging.*",
            "websocket.*",
        ];
        const PROXY_WS_FILTER: [&str; 8] = [
            "core.*",
            "websocket.*",
            "proxy.*",
            "proxy.websocket.*",
            "utilities.*",
            "utilities.json.*",
            "utilities.RandomUtils.*",
            "logging.*",
        ];
        const LOGGER: [&str; 12] = [
            HTTP[0], HTTP[1], HTTP[2], HTTP[3], HTTP[4], HTTP[5], HTTP[6],
            "logger.*",
            "utilities.*",
            "utilities.json.*",
            "utilities.RandomUtils.*",
            "logging.*",
        ];
        match (self, kind) {
            (Self::ProxyHttpHistory, _) => &PROXY_HTTP,
            (Self::ProxyWebSocket, Kind::Filter) => &PROXY_WS_FILTER,
            (Self::ProxyWebSocket, Kind::Column) => &PROXY_WS_COLUMN,
            (Self::Logger, _) => &LOGGER,
        }
    }
}

/// The method reference Burp's script pane shows above the editor
/// (`burp.Zxhs`, the third `Zw4i` argument), e.g.
/// `matches(ProxyHttpRequestResponse requestResponse, Utilities utilities)`.
pub fn method_reference(location: Location, kind: Kind) -> String {
    let (ty, name) = location.parameter();
    format!("{}({ty} {name}, Utilities utilities)", kind.method())
}

/// The Java compilation unit for a script body: Burp's `burp.Script`
/// template for the location and function (`burp.Zxhs`, the body replaces
/// the `§` marker). Returns the source and the 1-based line the body
/// starts on, so diagnostics can be given in the editor's lines.
pub fn script_source(location: Location, kind: Kind, body: &str) -> (String, usize) {
    let (ty, name) = location.parameter();
    let mut code = String::from("package burp;\n\n");
    for package in [
        "java.math.*",
        "java.io.*",
        "java.time.*",
        "java.time.chrono.*",
        "java.time.format.*",
        "java.time.temporal.*",
        "java.time.zone.*",
        "java.util.*",
        "java.util.random.*",
        "java.util.regex.*",
        "java.util.stream.*",
        "java.util.function.*",
    ] {
        code.push_str(&format!("import {package};\n"));
    }
    code.push('\n');
    for package in location.montoya_imports(kind) {
        code.push_str(&format!("import burp.api.montoya.{package};\n"));
    }
    code.push_str(&format!(
        "\n/**\n* This script.\n*/\npublic class Script\n{{\n    private final Utilities utilities;\n    private final Logging logging;\n\n    public Script(Utilities utilities, Logging logging)\n    {{\n       this.utilities = utilities;\n       this.logging = logging;\n    }}\n\n    public {} {}({ty} {name}) throws Exception\n    {{\n",
        kind.return_type(),
        kind.method()
    ));
    let first_line = code.matches('\n').count() + 1;
    code.push_str(body);
    code.push_str("\n    }\n\n    public Utilities utilities()\n    {\n        return utilities;\n    }\n\n    public Logging logging()\n    {\n        return logging;\n    }\n}\n");
    (code, first_line)
}

/// One compiler problem, as Burp lists it under "Compilation errors (%d)".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Diagnostic {
    /// Line within the script body (1 = the editor's first line).
    pub line: i64,
    pub column: i64,
    pub message: String,
}

/// `burp.Zpvs.formatCompilationErrors`: each problem is `line:column`, a
/// newline and its description (`<No error description available>` when
/// blank), joined by a blank line.
pub fn format_diagnostics(diagnostics: &[Diagnostic]) -> String {
    diagnostics
        .iter()
        .map(|d| {
            let message = if d.message.trim().is_empty() {
                "<No error description available>"
            } else {
                d.message.as_str()
            };
            format!("{}:{}\n{message}", d.line, d.column)
        })
        .collect::<Vec<_>>()
        .join("\n\n")
}

/// javac's report for Script.java as diagnostics in the body's lines. A
/// problem javac reports as `Script.java:N: error: text`, then the source
/// line and a caret line, then indented detail lines (`symbol: ...`).
fn parse_javac(stderr: &str, first_line: usize) -> Vec<Diagnostic> {
    let mut out: Vec<Diagnostic> = Vec::new();
    let mut lines = stderr.lines().peekable();
    while let Some(line) = lines.next() {
        let Some(at) = line.find("Script.java:") else {
            continue;
        };
        let rest = &line[at + "Script.java:".len()..];
        let Some((number, text)) = rest.split_once(": error: ") else {
            continue;
        };
        let Ok(number) = number.trim().parse::<i64>() else {
            continue;
        };
        let mut message = text.to_string();
        let mut column = 0;
        // The quoted source line, then the caret under the column.
        if lines.peek().is_some_and(|l| !l.contains("Script.java:")) {
            lines.next();
            if let Some(caret) = lines.peek().filter(|l| l.trim() == "^") {
                column = caret.find('^').map_or(0, |i| i as i64 + 1);
                lines.next();
            }
        }
        while let Some(detail) = lines.peek() {
            if detail.starts_with(' ') && !detail.contains("Script.java:") {
                message.push('\n');
                message.push_str(detail);
                lines.next();
            } else {
                break;
            }
        }
        out.push(Diagnostic {
            line: number - first_line as i64 + 1,
            column,
            message,
        });
    }
    out
}

/// One table row as the script sees it. For Proxy HTTP history and Logger
/// rows `request` / `response` are the messages; for a WebSockets history
/// row they are the upgrade request (empty when unknown) and `web_socket`
/// holds the message.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Exchange {
    #[serde(serialize_with = "serialize_id")]
    pub id: u64,
    pub host: String,
    pub port: u16,
    pub secure: bool,
    pub request: Vec<u8>,
    pub response: Option<Vec<u8>>,
    /// `annotations().notes()`.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub notes: String,
    /// `annotations().highlightColor()`: a `HighlightColor` constant name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub highlight: Option<String>,
    /// `edited()`.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub edited: bool,
    /// `time()`, Unix seconds.
    pub time: u64,
    /// `listenerPort()`.
    pub listener_port: u16,
    /// `request().isInScope()` (or `upgradeRequest().isInScope()`),
    /// decided by WebProbe's scope before the batch is sent.
    pub in_scope: bool,
    /// `mimeType()`: a `MimeType` constant name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mime: Option<String>,
    /// Logger `pageTitle()`.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub title: String,
    /// Logger `toolSource().toolType()`: a `ToolType` constant name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    /// The message of a WebSockets history row.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub web_socket: Option<WebSocketFields>,
}

/// `ProxyWebSocketMessage` fields of a WebSockets history row.
#[derive(Clone, Debug, Default, Serialize)]
pub struct WebSocketFields {
    /// `webSocketId()`.
    pub socket: u64,
    /// `direction()`: "CLIENT_TO_SERVER" or "SERVER_TO_CLIENT".
    pub direction: String,
    /// `payload()`.
    pub payload: Vec<u8>,
}

impl Exchange {
    /// The raw bytes this row puts into a batch (the 1 MiB batch cap).
    pub fn raw_size(&self) -> usize {
        self.request
            .len()
            .saturating_add(self.response.as_ref().map_or(0, Vec::len))
            .saturating_add(self.host.len())
            .saturating_add(self.notes.len())
            .saturating_add(self.title.len())
            .saturating_add(self.web_socket.as_ref().map_or(0, |w| w.payload.len()))
    }
}

fn serialize_id<S: serde::Serializer>(id: &u64, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&id.to_string())
}

#[derive(Debug, Deserialize)]
pub struct RowResult {
    pub id: u64,
    #[serde(default, deserialize_with = "present_value")]
    pub value: Option<serde_json::Value>,
    pub error: Option<String>,
}

fn present_value<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<serde_json::Value>, D::Error> {
    serde_json::Value::deserialize(deserializer).map(Some)
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("Bambda I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("Bambda compilation failed:\n{}", format_diagnostics(.0))]
    Compile(Vec<Diagnostic>),
    #[error("Java runtime unavailable: {0}")]
    Unavailable(String),
    #[error("Bambda execution failed: {0}")]
    Execution(String),
    #[error("Bambda deadline exceeded")]
    Timeout,
    #[error("Bambda job cancelled")]
    Cancelled,
    #[error("Bambda limit exceeded: {0}")]
    Limit(&'static str),
}

#[derive(Debug)]
pub struct ChunkedResults {
    pub rows: Vec<RowResult>,
    pub skipped_ids: Vec<u64>,
}

#[derive(Debug)]
struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Result<Self, std::io::Error> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        for _ in 0..100 {
            let path = std::env::temp_dir().join(format!(
                "webprobe-bambda-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            let mut builder = std::fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            match builder.create(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "cannot allocate Bambda directory",
        ))
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Debug)]
pub struct Program {
    java: PathBuf,
    classpath: std::ffi::OsString,
    _classes: Scratch,
    cancelled: Arc<AtomicBool>,
}

impl Program {
    /// Compile once per source change. Compilation errors include javac's
    /// diagnostics. No script is run by this operation.
    pub fn compile(
        java: &Path,
        api: &Path,
        kind: Kind,
        source: &str,
        deadline: Duration,
    ) -> Result<Self, Error> {
        Self::compile_cancellable(
            java,
            api,
            kind,
            source,
            deadline,
            Arc::new(AtomicBool::new(false)),
        )
    }

    /// Like compile, with a shared cancellation flag checked during compilation
    /// and every evaluation. Set it when a preview is cancelled or its UI closes.
    pub fn compile_cancellable(
        java: &Path,
        api: &Path,
        kind: Kind,
        source: &str,
        deadline: Duration,
        cancelled: Arc<AtomicBool>,
    ) -> Result<Self, Error> {
        Self::compile_at(
            java,
            api,
            Location::ProxyHttpHistory,
            kind,
            source,
            deadline,
            cancelled,
        )
    }

    /// Compile a script body for a table: Burp's `burp.Script` template for
    /// the location and function (`burp.Zxhs`), compiled as Script.java
    /// (`burp.Zx2a.ZBG`). javac's errors come back as [`Error::Compile`]
    /// in the body's own lines.
    pub fn compile_at(
        java: &Path,
        api: &Path,
        location: Location,
        kind: Kind,
        source: &str,
        deadline: Duration,
        cancelled: Arc<AtomicBool>,
    ) -> Result<Self, Error> {
        if cancelled.load(Ordering::Relaxed) {
            return Err(Error::Cancelled);
        }
        if source.len() > MAX_SOURCE {
            return Err(Error::Limit("source exceeds 128 KiB"));
        }
        let java = std::fs::canonicalize(java)?;
        let api = std::fs::canonicalize(api)?;
        let classes = Scratch::new()?;
        let classpath = std::env::join_paths([api.as_path(), classes.0.as_path()])
            .map_err(|e| Error::Compile(e.to_string()))?;
        let (code, first_line) = script_source(location, kind, source);
        let source_path = classes.0.join("Script.java");
        std::fs::write(&source_path, code)?;
        let mut sources = Vec::new();
        for (name, source) in crate::paths::MONTOYA_BRIDGE_SOURCES {
            let path = classes.0.join(name);
            std::fs::write(&path, source)?;
            sources.push(path);
        }
        let runner = classes.0.join("BambdaRunner.java");
        std::fs::write(&runner, include_str!("../../sidecar/BambdaRunner.java"))?;
        sources.push(runner);
        let mut cmd = Command::new(&java);
        cmd.args([
            "-Xmx256m",
            "-m",
            "jdk.compiler/com.sun.tools.javac.Main",
            "-proc:none",
            "-encoding",
            "UTF-8",
            "-cp",
        ])
        .arg(&classpath)
        .arg("-d")
        .arg(&classes.0)
        .arg(source_path)
        .args(sources);
        let (status, _, stderr) = run(cmd, deadline, &cancelled)?;
        if !status.success() {
            let text = String::from_utf8_lossy(&stderr);
            let mut diagnostics = parse_javac(&text, first_line);
            if diagnostics.is_empty() {
                diagnostics.push(Diagnostic {
                    line: 0,
                    column: 0,
                    message: text.trim().to_string(),
                });
            }
            return Err(Error::Compile(diagnostics));
        }
        Ok(Self {
            java,
            classpath,
            _classes: classes,
            cancelled,
        })
    }

    /// Evaluate at most five rows / 1 MiB per JVM batch. The deadline is per
    /// batch; any failed batch returns an error, never a partial success.
    /// Individually oversized rows are reported explicitly in skipped_ids.
    pub fn evaluate_chunked(
        &self,
        rows: &[Exchange],
        deadline: Duration,
    ) -> Result<ChunkedResults, Error> {
        if rows.len() > 10_000 {
            return Err(Error::Limit("more than 10000 rows"));
        }
        let mut result = ChunkedResults {
            rows: Vec::new(),
            skipped_ids: Vec::new(),
        };
        let mut batch = Vec::new();
        let mut raw_bytes = 0;
        for row in rows {
            let size = row.raw_size();
            if size > MAX_RAW_BATCH_BYTES {
                result.skipped_ids.push(row.id);
                continue;
            }
            if !batch.is_empty() && (batch.len() == 5 || raw_bytes + size > MAX_RAW_BATCH_BYTES) {
                result.rows.extend(self.evaluate(&batch, deadline)?);
                batch.clear();
                raw_bytes = 0;
            }
            raw_bytes += size;
            batch.push(row.clone());
        }
        if !batch.is_empty() {
            result.rows.extend(self.evaluate(&batch, deadline)?);
        }
        Ok(result)
    }

    /// Evaluate a snapshot in a separate JVM, returning one result per row.
    /// The program may be reused across batches. Concurrent calls use separate
    /// input directories and JVMs, so user static state is not shared.
    /// The deadline covers the entire JVM batch, not each individual row.
    pub fn evaluate(&self, rows: &[Exchange], deadline: Duration) -> Result<Vec<RowResult>, Error> {
        if rows.len() > 10_000 {
            return Err(Error::Limit("more than 10000 rows"));
        }
        // Check the raw size before serde can allocate an oversized JSON buffer.
        let raw: usize = rows
            .iter()
            .map(Exchange::raw_size)
            .try_fold(0usize, |a, b| a.checked_add(b))
            .ok_or(Error::Limit("input size overflow"))?;
        if raw > MAX_RAW_BATCH_BYTES {
            return Err(Error::Limit("batch too large"));
        }
        let input = serde_json::to_vec(rows).map_err(|e| Error::Execution(e.to_string()))?;
        if input.len() > MAX_INPUT {
            return Err(Error::Limit("input exceeds 16 MiB"));
        }
        let scratch = Scratch::new()?;
        let path = scratch.0.join("input.json");
        std::fs::write(&path, input)?;
        let mut cmd = Command::new(&self.java);
        cmd.args(["-Xmx256m", "-Djava.awt.headless=true", "-cp"])
            .arg(&self.classpath)
            .arg("BambdaRunner")
            .arg(path)
            .arg(std::process::id().to_string());
        let (status, out, stderr) = run(cmd, deadline, &self.cancelled)?;
        if !status.success() {
            return Err(Error::Execution(format!(
                "JVM exited with {status}: {}",
                String::from_utf8_lossy(&stderr)
            )));
        }
        let results: Vec<RowResult> = out
            .split(|b| *b == b'\n')
            .filter(|l| !l.is_empty())
            .map(|line| serde_json::from_slice(line).map_err(|e| Error::Execution(e.to_string())))
            .collect::<Result<_, _>>()?;
        if results.len() != rows.len() || results.iter().zip(rows).any(|(a, b)| a.id != b.id) {
            return Err(Error::Execution(
                "JVM returned an incomplete or reordered batch".into(),
            ));
        }
        Ok(results)
    }
}

fn run(
    mut cmd: Command,
    deadline: Duration,
    cancelled: &AtomicBool,
) -> Result<(std::process::ExitStatus, Vec<u8>, Vec<u8>), Error> {
    if cancelled.load(Ordering::Relaxed) {
        return Err(Error::Cancelled);
    }
    crate::util::own_process_group(&mut cmd);
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let stdout = child.stdout.take().expect("piped stdout");
    let stderr = child.stderr.take().expect("piped stderr");
    let (tx, rx) = std::sync::mpsc::channel();
    for (is_error, pipe) in [
        (false, Box::new(stdout) as Box<dyn Read + Send>),
        (true, Box::new(stderr) as Box<dyn Read + Send>),
    ] {
        let tx = tx.clone();
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            let result = pipe
                .take(MAX_OUTPUT as u64 + 1)
                .read_to_end(&mut bytes)
                .map(|_| bytes);
            let _ = tx.send((is_error, result));
        });
    }
    drop(tx);
    let start = Instant::now();
    let mut out = None;
    let mut err = None;
    let mut too_large = false;
    let result = loop {
        while let Ok((is_error, bytes)) = rx.try_recv() {
            match bytes {
                Ok(bytes) if bytes.len() <= MAX_OUTPUT => {
                    if is_error {
                        err = Some(bytes);
                    } else {
                        out = Some(bytes);
                    }
                }
                Ok(_) => {
                    too_large = true;
                    break;
                }
                Err(e) => {
                    crate::util::kill_process_tree(child.id(), None, Duration::from_millis(100));
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(e.into());
                }
            }
        }
        if cancelled.load(Ordering::Relaxed) {
            break Err(Error::Cancelled);
        }
        if too_large {
            break Err(Error::Limit("JVM output exceeds 8 MiB"));
        }
        if start.elapsed() >= deadline {
            break Err(Error::Timeout);
        }
        match child.try_wait() {
            Ok(Some(status)) if out.is_some() && err.is_some() => {
                break Ok((status, out.take().unwrap(), err.take().unwrap()));
            }
            Ok(_) => {}
            Err(e) => break Err(e.into()),
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    crate::util::kill_process_tree(child.id(), None, Duration::from_millis(100));
    let _ = child.kill();
    let _ = child.wait();
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn template_follows_burps_script_class_per_location() {
        let (code, first) = script_source(Location::ProxyWebSocket, Kind::Filter, "return true;");
        assert!(code.starts_with("package burp;\n"));
        assert!(code.contains("import burp.api.montoya.proxy.websocket.*;"));
        assert!(!code.contains("import burp.api.montoya.http.*;"));
        assert!(code.contains("public boolean matches(ProxyWebSocketMessage message) throws Exception"));
        assert_eq!(code.lines().nth(first - 1), Some("return true;"));
        let (code, first) = script_source(Location::Logger, Kind::Column, "return 1;\nreturn 2;");
        assert!(code.contains("public Object cellValue(LoggerHttpRequestResponse requestResponse)"));
        assert!(code.contains("import burp.api.montoya.logger.*;"));
        assert_eq!(code.lines().nth(first), Some("return 2;"));
        assert_eq!(
            method_reference(Location::ProxyHttpHistory, Kind::Filter),
            "matches(ProxyHttpRequestResponse requestResponse, Utilities utilities)"
        );
        assert_eq!(Kind::Column.default_source(), "return \"\";");
    }

    #[test]
    fn javac_errors_are_given_in_the_editor_lines_with_columns_and_details() {
        let stderr = "/tmp/x/Script.java:41: error: cannot find symbol\nreturn missing_symbol;\n       ^\n  symbol:   variable missing_symbol\n  location: class Script\n/tmp/x/Script.java:42: error: incompatible types: int cannot be converted to boolean\nreturn 1;\n       ^\n2 errors\n";
        let d = parse_javac(stderr, 40);
        assert_eq!(d.len(), 2);
        assert_eq!((d[0].line, d[0].column), (2, 8));
        assert_eq!(
            d[0].message,
            "cannot find symbol\n  symbol:   variable missing_symbol\n  location: class Script"
        );
        assert_eq!((d[1].line, d[1].column), (3, 8));
        assert_eq!(
            format_diagnostics(&d[1..]),
            "3:8\nincompatible types: int cannot be converted to boolean"
        );
        let blank = [Diagnostic { line: 1, column: 1, message: " ".into() }];
        assert_eq!(format_diagnostics(&blank), "1:1\n<No error description available>");
    }
}
