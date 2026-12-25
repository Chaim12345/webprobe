//! Compiled Java Bambda batches, isolated from the UI and proxy threads.
//!
//! Scripts are trusted local Java code, not sandboxed. The JVM has the user's
//! file/network access. A timeout and output/heap caps protect responsiveness,
//! not confidentiality. Call from a worker, never from an egui frame.
use serde::{Deserialize, Serialize};
use std::{
    borrow::Borrow,
    io::{BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{Receiver, RecvTimeoutError, sync_channel},
    },
    time::{Duration, Instant},
};

const MAX_OUTPUT: usize = 8 * 1024 * 1024;
pub const MAX_SOURCE: usize = 128 * 1024;
/// Most bytes of one row (request, response and host) a script is given: the
/// JVM has a heap of 256 MB and holds a row several times over.
pub const MAX_ROW_BYTES: usize = 8 * 1024 * 1024;

/// Rows one table application covers, newest first: about a minute for
/// responses of 20 KB (10,000 of them took 6 s, #1799). The tables say which
/// rows the script saw.
pub const MAX_TABLE_ROWS: usize = 100_000;

/// How long a JVM may take to start and load the script.
const START: Duration = Duration::from_secs(60);
/// How often a wait for the JVM looks whether it was cancelled.
const TICK: Duration = Duration::from_millis(20);
/// Rows of one run that may end their JVM (a loop, an exit) before the run
/// fails: each costs a whole deadline and a new JVM.
const MAX_LOST: usize = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Filter,
    Column,
    /// S-03: a passive scan check. The script returns an `AuditResult`;
    /// each exchange yields the issues it holds.
    PassiveCheck,
    /// #1205: a Repeater custom action. It gets `api`; what it logs through
    /// `api.logging()` is captured, and is the action's output.
    CustomAction,
}

/// One issue a passive-check Bambda raised, as the script described it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct CheckIssue {
    pub name: String,
    pub detail: String,
    pub remediation: String,
    /// Montoya's `AuditIssueSeverity` name: HIGH, MEDIUM, LOW, INFORMATION.
    pub severity: String,
    /// Montoya's `AuditIssueConfidence` name: CERTAIN, FIRM, TENTATIVE.
    pub confidence: String,
}

/// One filter's verdict for one row. `Failed` covers a row exception and a
/// value that is not a boolean: the row stays visible and the run reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Pass,
    Hide,
    Failed,
}

/// One custom-column result for one row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Cell {
    Text(String),
    Failed(String),
}

/// A table application: one verdict or one cell per evaluated row.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    /// Filters: newest-first row verdicts. Columns leave this empty.
    pub verdicts: Vec<(u64, Verdict)>,
    /// Columns: newest-first cell values. Filters leave this empty.
    pub cells: Vec<(u64, Cell)>,
    /// Passive checks: the issues raised per exchange. Others leave this empty.
    pub issues: Vec<(u64, Vec<CheckIssue>)>,
    /// Rows never handed to the script (too large for one batch).
    pub skipped: Vec<u64>,
    /// Rows whose script threw, or whose value had the wrong type.
    pub row_errors: usize,
}

/// Text shown in a custom column. Booleans, numbers and nested values keep
/// their JSON form; null is an empty cell. A long string is cut for display.
fn cell_text(value: &serde_json::Value) -> String {
    let text = match value {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Null => String::new(),
        other => other.to_string(),
    };
    text.chars().take(4_096).collect()
}

impl Outcome {
    /// Fold raw row results into a table outcome. Interpreting here, not in the
    /// worker, keeps the rules testable without a JVM.
    pub fn interpret(kind: Kind, results: Vec<RowResult>, skipped: Vec<u64>) -> Self {
        let mut out = Self {
            skipped,
            ..Self::default()
        };
        for row in results {
            out.add(kind, row);
        }
        out
    }

    /// Add the result of one more row.
    pub fn add(&mut self, kind: Kind, row: RowResult) {
        match kind {
            Kind::Filter => {
                let verdict = if row.error.is_some() {
                    Verdict::Failed
                } else {
                    match row.value {
                        Some(serde_json::Value::Bool(true)) => Verdict::Pass,
                        Some(serde_json::Value::Bool(false)) => Verdict::Hide,
                        // A filter must return a boolean; anything else is a
                        // script defect, reported per row.
                        _ => Verdict::Failed,
                    }
                };
                if verdict == Verdict::Failed {
                    self.row_errors += 1;
                }
                self.verdicts.push((row.id, verdict));
            }
            Kind::PassiveCheck => {
                // null (no AuditResult) is "nothing found"; any other
                // shape is a script defect, reported per row.
                let found = match (row.error, row.value) {
                    (Some(_), _) => None,
                    (None, None | Some(serde_json::Value::Null)) => Some(Vec::new()),
                    (None, Some(mut value)) => value
                        .get_mut("issues")
                        .map(serde_json::Value::take)
                        .and_then(|v| serde_json::from_value::<Vec<CheckIssue>>(v).ok()),
                };
                match found {
                    Some(found) if found.is_empty() => {}
                    Some(found) => self.issues.push((row.id, found)),
                    None => self.row_errors += 1,
                }
            }
            Kind::CustomAction => {
                let cell = match action_output(&row) {
                    Ok(text) => Cell::Text(text),
                    Err(_) => {
                        self.row_errors += 1;
                        Cell::Failed(row.error.clone().unwrap_or_default())
                    }
                };
                self.cells.push((row.id, cell));
            }
            Kind::Column => {
                let cell = match (row.error, row.value) {
                    (Some(error), _) => {
                        self.row_errors += 1;
                        Cell::Failed(error)
                    }
                    (None, Some(value)) => Cell::Text(cell_text(&value)),
                    (None, None) => {
                        self.row_errors += 1;
                        Cell::Failed("the script returned no value".into())
                    }
                };
                self.cells.push((row.id, cell));
            }
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Exchange {
    #[serde(serialize_with = "serialize_id")]
    pub id: u64,
    pub host: String,
    pub port: u16,
    pub secure: bool,
    #[serde(serialize_with = "serialize_bytes")]
    pub request: Vec<u8>,
    #[serde(serialize_with = "serialize_response")]
    pub response: Option<Vec<u8>>,
    /// The rest of the item Burp's `ProxyHttpRequestResponse` exposes (notes,
    /// highlight, edited flag, time, listener port, the response before the
    /// proxy changed it, timing), in the shape the Montoya bridge's
    /// `Engine.historyItem` reads. `None` gives a bare item.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub item: Option<serde_json::Value>,
}

impl Exchange {
    /// Its bytes as [`MAX_ROW_BYTES`] counts them.
    fn size(&self) -> usize {
        self.request.len() + self.response.as_ref().map_or(0, Vec::len) + self.host.len()
    }
}

/// A row for a script, made when its turn comes, or the id of one that is not
/// given to it: larger than [`MAX_ROW_BYTES`], or without its messages.
pub type Made<Row = Exchange> = Result<Row, u64>;

/// Opens a site map row's packed issues (see [`pack_site_map_issues`]).
const SITE_MAP_ISSUES_MARK: &str = "\u{1d}issues\u{1e}";

/// A site map row's issues for [`site_map_filter_source`]'s `node.issues()`:
/// one `(name, severity, confidence, base URL, detail)` each, with
/// severity and confidence as the Montoya enum names. The text travels in
/// the row's notes, which a site map script cannot reach any other way.
pub fn pack_site_map_issues<'a>(issues: impl IntoIterator<Item = [&'a str; 5]>) -> String {
    let clean = |field: &str| field.replace(['\u{1d}', '\u{1e}', '\u{1f}'], " ");
    let records: Vec<String> = issues
        .into_iter()
        .map(|fields| fields.map(clean).join("\u{1f}"))
        .collect();
    format!("{SITE_MAP_ISSUES_MARK}{}", records.join("\u{1e}"))
}

/// A site map filter as a [`Kind::Filter`] program. Burp gives a site map
/// Bambda `node` (`SiteMapNode`) and `utilities`; the rows here are HTTP
/// exchanges, so the script is wrapped: `node.url()` is the request's URL,
/// `node.requestResponse()` its exchange and `node.issues()` the issues
/// packed into the row by [`pack_site_map_issues`] (none for a row that
/// carries no such notes).
pub fn site_map_filter_source(source: &str) -> String {
    const ISSUES: &str = r#"public java.util.List<burp.api.montoya.scanner.audit.issues.AuditIssue> issues() {
java.util.List<burp.api.montoya.scanner.audit.issues.AuditIssue> found = new java.util.ArrayList<>();
String packed;
try { packed = webprobeRow.annotations().notes(); } catch (RuntimeException e) { return found; }
if (packed == null || !packed.startsWith("\u001dissues\u001e")) return found;
for (String record : packed.substring(8).split("\u001e")) {
String[] f = record.split("\u001f", -1);
if (f.length < 5) continue;
burp.api.montoya.scanner.audit.issues.AuditIssueSeverity severity = burp.api.montoya.scanner.audit.issues.AuditIssueSeverity.valueOf(f[1]);
found.add(burp.api.montoya.scanner.audit.issues.AuditIssue.auditIssue(f[0], f[4], null, f[3], severity, burp.api.montoya.scanner.audit.issues.AuditIssueConfidence.valueOf(f[2]), null, null, severity, java.util.List.<burp.api.montoya.http.message.HttpRequestResponse>of()));
}
return found;
}"#;
    format!(
        "final ProxyHttpRequestResponse webprobeRow = requestResponse;\nfinal burp.api.montoya.sitemap.SiteMapNode webprobeNode = new burp.api.montoya.sitemap.SiteMapNode() {{\npublic String url() {{ return webprobeRow.request().url(); }}\npublic burp.api.montoya.http.message.HttpRequestResponse requestResponse() {{ return burp.api.montoya.http.message.HttpRequestResponse.httpRequestResponse(webprobeRow.request(), webprobeRow.response()); }}\n{ISSUES}\n}};\nreturn new Object() {{\nboolean matches(burp.api.montoya.sitemap.SiteMapNode node, Utilities utilities) throws Exception {{\n{source}\n}}\n}}.matches(webprobeNode, utilities);"
    )
}

fn serialize_id<S: serde::Serializer>(id: &u64, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&id.to_string())
}

fn serialize_bytes<S: serde::Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&webprobe_support::util::b64_encode(bytes))
}

fn serialize_response<S: serde::Serializer>(
    bytes: &Option<Vec<u8>>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match bytes {
        Some(bytes) => serialize_bytes(bytes, serializer),
        None => serializer.serialize_none(),
    }
}

/// #1205: a custom action's output: what it logged, then what it returned
/// when that was not null. Err holds the exception it threw.
pub fn action_output(row: &RowResult) -> Result<String, Error> {
    if let Some(error) = &row.error {
        return Err(Error::Execution(error.clone()));
    }
    let value = row.value.as_ref();
    let mut text = value
        .and_then(|v| v.get("output"))
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    match value.and_then(|v| v.get("value")) {
        None | Some(serde_json::Value::Null) => {}
        Some(returned) => {
            if !text.is_empty() && !text.ends_with('\n') {
                text.push('\n');
            }
            text.push_str(&format!("Returned: {}", cell_text(returned)));
        }
    }
    Ok(text)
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
    #[error("Bambda compilation failed: {0}")]
    Compile(String),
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
            #[cfg(unix)]
            let builder = {
                use std::os::unix::fs::DirBuilderExt;
                let mut b = std::fs::DirBuilder::new();
                b.mode(0o700);
                b
            };
            #[cfg(not(unix))]
            let builder = std::fs::DirBuilder::new();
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
    kind: Kind,
    _classes: Scratch,
    cancelled: Arc<AtomicBool>,
}

impl Program {
    /// What this program was compiled for: a filter or a custom column.
    pub fn kind(&self) -> Kind {
        self.kind
    }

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
        let ty = match kind {
            Kind::Filter => "boolean",
            Kind::Column | Kind::CustomAction => "Object",
            Kind::PassiveCheck => "burp.api.montoya.scanner.AuditResult",
        };
        // Names a scan check needs to build its result. Only this kind gets
        // them, so existing filters and columns compile exactly as before.
        let extra = match kind {
            Kind::PassiveCheck => {
                "import burp.api.montoya.scanner.AuditResult;\nimport burp.api.montoya.scanner.audit.issues.AuditIssue;\nimport burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;\nimport burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;\nimport java.util.List;\nimport java.util.ArrayList;\n"
            }
            Kind::Filter | Kind::Column | Kind::CustomAction => "",
        };
        // A scan check also receives `api` (see BambdaRunner).
        let params = match kind {
            Kind::PassiveCheck | Kind::CustomAction => {
                "ProxyHttpRequestResponse requestResponse, Utilities utilities, burp.api.montoya.MontoyaApi api"
            }
            Kind::Filter | Kind::Column => {
                "ProxyHttpRequestResponse requestResponse, Utilities utilities"
            }
        };
        let code = format!(
            "{extra}import burp.api.montoya.proxy.ProxyHttpRequestResponse;\nimport burp.api.montoya.utilities.Utilities;\nimport burp.api.montoya.http.message.StatusCodeClass;\nimport burp.api.montoya.http.message.params.HttpParameterType;\npublic final class WebProbeUserBambda {{\npublic static {ty} evaluate({params}) throws Exception {{\n{source}\n}}\n}}\n"
        );
        let source_path = classes.0.join("WebProbeUserBambda.java");
        std::fs::write(&source_path, code)?;
        let mut sources = Vec::new();
        for (name, source) in webprobe_support::paths::MONTOYA_BRIDGE_SOURCES {
            let path = classes.0.join(name);
            std::fs::write(&path, source)?;
            sources.push(path);
        }
        let runner = classes.0.join("BambdaRunner.java");
        std::fs::write(&runner, include_str!("../../sidecar/BambdaRunner.java"))?;
        sources.push(runner);
        let mut cmd = webprobe_support::program::command(&java);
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
            return Err(Error::Compile(
                String::from_utf8_lossy(&stderr).into_owned(),
            ));
        }
        Ok(Self {
            java,
            classpath,
            kind,
            _classes: classes,
            cancelled,
        })
    }

    /// Run the program on `rows` and fold the results by `kind`. A run that
    /// fails gives nothing: a table never shows a half-evaluated filter.
    pub fn apply(
        &self,
        kind: Kind,
        rows: impl IntoIterator<Item = Made>,
        deadline: Duration,
    ) -> Result<Outcome, Error> {
        let mut outcome = Outcome::default();
        let skipped = self.each(rows, deadline, |row| outcome.add(kind, row))?;
        outcome.skipped = skipped;
        Ok(outcome)
    }

    /// Run the program on each of `rows` in one JVM and give `done` its
    /// result before the next row is made, so a run of any length holds one
    /// row. `deadline` is for a row. One that passes it, or ends the JVM, is a
    /// row error and a new JVM goes on after it, [`MAX_LOST`] times. Returns
    /// the ids of the rows left out.
    pub fn each(
        &self,
        rows: impl IntoIterator<Item = Made>,
        deadline: Duration,
        done: impl FnMut(RowResult),
    ) -> Result<Vec<u64>, Error> {
        self.run_rows(rows, deadline, MAX_LOST, done)
    }

    /// The result of every one of `rows`, of which none may be too large, pass
    /// `deadline` or end the JVM. Concurrent calls have a JVM each.
    pub fn evaluate(&self, rows: &[Exchange], deadline: Duration) -> Result<Vec<RowResult>, Error> {
        if rows.iter().any(|row| row.size() > MAX_ROW_BYTES) {
            return Err(Error::Limit("the message is larger than 8 MB"));
        }
        let mut results = Vec::with_capacity(rows.len());
        self.run_rows(rows.iter().map(Ok), deadline, 0, |row| results.push(row))?;
        Ok(results)
    }

    fn run_rows<Row: Borrow<Exchange>>(
        &self,
        rows: impl IntoIterator<Item = Made<Row>>,
        deadline: Duration,
        may_lose: usize,
        mut done: impl FnMut(RowResult),
    ) -> Result<Vec<u64>, Error> {
        let mut skipped = Vec::new();
        let mut jvm: Option<Jvm> = None;
        let mut lost = 0;
        for row in rows {
            if self.cancelled.load(Ordering::Relaxed) {
                return Err(Error::Cancelled);
            }
            let row = match row {
                Ok(row) => row,
                Err(id) => {
                    skipped.push(id);
                    continue;
                }
            };
            let row: &Exchange = row.borrow();
            if row.size() > MAX_ROW_BYTES {
                skipped.push(row.id);
                continue;
            }
            let running = match &mut jvm {
                Some(running) => running,
                None => jvm.insert(Jvm::start(self)?),
            };
            let result = match running.ask(row, deadline, &self.cancelled) {
                Ok(result) => result,
                Err(e @ (Error::Cancelled | Error::Limit(_))) => return Err(e),
                Err(e) if lost == may_lose => return Err(e),
                Err(e) => {
                    lost += 1;
                    jvm = None;
                    RowResult {
                        id: row.id,
                        value: None,
                        error: Some(e.to_string()),
                    }
                }
            };
            done(result);
        }
        Ok(skipped)
    }
}

/// A JVM with a program loaded, which takes one row at a time.
struct Jvm {
    child: Child,
    rows: ChildStdin,
    /// What it answers, a line for a row.
    lines: Receiver<Result<Vec<u8>, Error>>,
    /// The JVM's own messages, once it has ended.
    messages: Receiver<Vec<u8>>,
}

impl Jvm {
    fn start(program: &Program) -> Result<Self, Error> {
        let mut cmd = webprobe_support::program::command(&program.java);
        // The serial collector: a fifth faster here, and a third less memory.
        cmd.args(["-Xmx256m", "-XX:+UseSerialGC", "-Djava.awt.headless=true"]);
        if program.kind == Kind::CustomAction {
            // The runner keeps what the action logs as its output.
            cmd.arg("-Dwebprobe.bambda.capture=true");
        }
        cmd.arg("-cp")
            .arg(&program.classpath)
            .arg("BambdaRunner")
            .arg(std::process::id().to_string());
        webprobe_support::util::own_process_group(&mut cmd);
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let rows = child.stdin.take().expect("piped stdin");
        let stdout = child.stdout.take().expect("piped stdout");
        let stderr = child.stderr.take().expect("piped stderr");
        // Few at a time: a script that writes to the pipe itself waits.
        let (line, lines) = sync_channel(4);
        webprobe_support::util::spawn_named("bambda-output", move || {
            let mut stdout = BufReader::new(stdout);
            loop {
                let mut text = Vec::new();
                let read = (&mut stdout)
                    .take(MAX_OUTPUT as u64 + 1)
                    .read_until(b'\n', &mut text);
                let (given, last) = match read {
                    Ok(0) => return,
                    Ok(_) if text.len() > MAX_OUTPUT => {
                        (Err(Error::Limit("JVM output exceeds 8 MiB")), true)
                    }
                    Ok(_) => (Ok(text), false),
                    Err(e) => (Err(e.into()), true),
                };
                if line.send(given).is_err() || last {
                    return;
                }
            }
        });
        let (message, messages) = sync_channel(1);
        webprobe_support::util::spawn_named("bambda-output", move || {
            let mut stderr = stderr;
            let mut kept = Vec::new();
            let _ = (&mut stderr).take(64 * 1024).read_to_end(&mut kept);
            let _ = std::io::copy(&mut stderr, &mut std::io::sink());
            let _ = message.send(kept);
        });
        let mut jvm = Jvm {
            child,
            rows,
            lines,
            messages,
        };
        match jvm.line(START, &program.cancelled)?.trim_ascii() {
            b"ready" => Ok(jvm),
            _ => Err(Error::Execution("the JVM did not start the runner".into())),
        }
    }

    fn ask(
        &mut self,
        row: &Exchange,
        deadline: Duration,
        cancelled: &AtomicBool,
    ) -> Result<RowResult, Error> {
        let bad = |e: serde_json::Error| Error::Execution(e.to_string());
        let mut line = serde_json::to_vec(row).map_err(bad)?;
        line.push(b'\n');
        if self.rows.write_all(&line).is_err() {
            return Err(self.ended());
        }
        drop(line);
        let answer = self.line(deadline, cancelled)?;
        let result: RowResult = serde_json::from_slice(&answer).map_err(bad)?;
        if result.id != row.id {
            return Err(Error::Execution("the JVM answered for another row".into()));
        }
        Ok(result)
    }

    fn line(&mut self, within: Duration, cancelled: &AtomicBool) -> Result<Vec<u8>, Error> {
        let started = Instant::now();
        loop {
            if cancelled.load(Ordering::Relaxed) {
                return Err(Error::Cancelled);
            }
            let left = within.saturating_sub(started.elapsed());
            if left.is_zero() {
                return Err(Error::Timeout);
            }
            match self.lines.recv_timeout(left.min(TICK)) {
                Ok(line) => return line,
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return Err(self.ended()),
            }
        }
    }

    /// Why there is no answer any more.
    fn ended(&mut self) -> Error {
        let messages = self.messages.recv_timeout(Duration::from_secs(1));
        let status = match self.child.try_wait() {
            Ok(Some(status)) => Ok(status),
            _ => self.child.kill().and_then(|()| self.child.wait()),
        };
        let status = status.map_or_else(|e| e.to_string(), |status| status.to_string());
        let messages = messages.unwrap_or_default();
        Error::Execution(format!(
            "the JVM ended with {status} {}",
            String::from_utf8_lossy(&messages).trim()
        ))
    }
}

impl Drop for Jvm {
    fn drop(&mut self) {
        webprobe_support::util::kill_process_tree(
            self.child.id(),
            None,
            Duration::from_millis(100),
        );
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Run `cmd` to its end with no input and return its status, stdout and
/// stderr. Both outputs are read while it runs, so a chatty child never
/// blocks on a full pipe. Past `deadline`, when cancelled, or past 8 MiB of
/// output the child and everything it started are killed.
pub fn run(
    mut cmd: Command,
    deadline: Duration,
    cancelled: &AtomicBool,
) -> Result<(std::process::ExitStatus, Vec<u8>, Vec<u8>), Error> {
    if cancelled.load(Ordering::Relaxed) {
        return Err(Error::Cancelled);
    }
    webprobe_support::util::own_process_group(&mut cmd);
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
        webprobe_support::util::spawn_named("bambda-output", move || {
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
                    webprobe_support::util::kill_process_tree(
                        child.id(),
                        None,
                        Duration::from_millis(100),
                    );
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
    webprobe_support::util::kill_process_tree(child.id(), None, Duration::from_millis(100));
    let _ = child.kill();
    let _ = child.wait();
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(id: u64, value: serde_json::Value) -> RowResult {
        RowResult {
            id,
            value: Some(value),
            error: None,
        }
    }

    /// #1205: an action's output is what it logged, then what it returned.
    #[test]
    fn a_custom_action_shows_its_log_then_its_return_value() {
        let logged = row(
            1,
            serde_json::json!({"output": "GET /a\nStatus: 200\n", "value": null}),
        );
        assert_eq!(action_output(&logged).unwrap(), "GET /a\nStatus: 200\n");
        let both = row(2, serde_json::json!({"output": "one", "value": 7}));
        assert_eq!(action_output(&both).unwrap(), "one\nReturned: 7");
        let thrown = RowResult {
            id: 3,
            value: None,
            error: Some("NullPointerException".into()),
        };
        assert!(matches!(
            action_output(&thrown),
            Err(Error::Execution(e)) if e == "NullPointerException"
        ));
        let outcome = Outcome::interpret(Kind::CustomAction, vec![both, thrown], Vec::new());
        assert_eq!(outcome.cells[0], (2, Cell::Text("one\nReturned: 7".into())));
        assert_eq!(outcome.row_errors, 1);
    }

    /// #1205, with a JVM: an action compiles, gets `api`, and what it logs
    /// through `api.logging()` comes back as its output.
    #[test]
    fn a_custom_action_runs_and_its_logging_is_captured() {
        let (Ok(java), Ok(api)) = (
            webprobe_support::paths::java(),
            webprobe_support::paths::montoya_jar(),
        ) else {
            eprintln!("skipping: no JDK or Montoya API jar");
            return;
        };
        let source = "api.logging().logToOutput(requestResponse.request().method() + \" \" + requestResponse.request().path());\nif (requestResponse.hasResponse()) api.logging().logToOutput(\"Status: \" + requestResponse.response().statusCode());\nreturn requestResponse.request().parameters().size();";
        let program = Program::compile(
            &java,
            &api,
            Kind::CustomAction,
            source,
            Duration::from_secs(120),
        )
        .expect("compiles");
        let rows = program
            .evaluate(
                &[Exchange {
                    id: 1,
                    host: "127.0.0.1".into(),
                    port: 9,
                    secure: false,
                    item: None,
                    request: b"GET /a?x=1&y=2 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_vec(),
                    response: Some(b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n".to_vec()),
                }],
                Duration::from_secs(60),
            )
            .expect("runs");
        assert_eq!(
            action_output(&rows[0]).unwrap(),
            "GET /a?x=1&y=2\nStatus: 201\nReturned: 2"
        );
    }

    #[test]
    fn a_filter_verdict_is_true_false_or_a_reported_row_error() {
        let outcome = Outcome::interpret(
            Kind::Filter,
            vec![
                row(3, serde_json::json!(true)),
                row(2, serde_json::json!(false)),
                RowResult {
                    id: 1,
                    value: None,
                    error: Some("fixture failure".into()),
                },
                // A filter that returns a number is a script defect, not a no.
                row(0, serde_json::json!(1)),
            ],
            vec![9],
        );
        assert_eq!(
            outcome.verdicts,
            vec![
                (3, Verdict::Pass),
                (2, Verdict::Hide),
                (1, Verdict::Failed),
                (0, Verdict::Failed),
            ]
        );
        assert_eq!(outcome.row_errors, 2);
        assert_eq!(outcome.skipped, vec![9]);
        assert!(outcome.cells.is_empty());
    }

    #[test]
    fn a_column_keeps_typed_text_and_reports_each_row_error() {
        let outcome = Outcome::interpret(
            Kind::Column,
            vec![
                row(4, serde_json::json!("fixture")),
                row(3, serde_json::json!(7)),
                row(2, serde_json::json!(null)),
                row(1, serde_json::json!(true)),
                RowResult {
                    id: 0,
                    value: None,
                    error: Some("boom".into()),
                },
            ],
            Vec::new(),
        );
        assert_eq!(
            outcome.cells,
            vec![
                (4, Cell::Text("fixture".into())),
                (3, Cell::Text("7".into())),
                // Null is an empty cell, not an error.
                (2, Cell::Text(String::new())),
                (1, Cell::Text("true".into())),
                (0, Cell::Failed("boom".into())),
            ]
        );
        assert_eq!(outcome.row_errors, 1);
        assert!(outcome.verdicts.is_empty());
    }

    #[test]
    fn a_missing_column_value_is_a_row_error() {
        let outcome = Outcome::interpret(
            Kind::Column,
            vec![RowResult {
                id: 1,
                value: None,
                error: None,
            }],
            Vec::new(),
        );
        assert!(matches!(
            &outcome.cells[0].1,
            Cell::Failed(message) if message.contains("no value")
        ));
        assert_eq!(outcome.row_errors, 1);
    }

    #[test]
    fn a_long_column_value_is_cut_for_display() {
        let outcome = Outcome::interpret(
            Kind::Column,
            vec![row(1, serde_json::json!("x".repeat(5_000)))],
            Vec::new(),
        );
        match &outcome.cells[0].1 {
            Cell::Text(text) => assert_eq!(text.chars().count(), 4_096),
            other => panic!("{other:?}"),
        }
    }
}
