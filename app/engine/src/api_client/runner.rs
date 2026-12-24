//! The collection runner (docs/specs/API-CLIENT-plan.md, phase 4): the
//! requests of a collection or folder in order, with iterations, a data
//! file, a delay, the collection's scripts and their tests, and the results
//! as JUnit XML and JSON. The desktop, the command line and the agent tools
//! all run through here.
//!
//! The scripts are the workbench's (`api_workbench::scripts`), run in
//! Postman's order: collection, then folders from the outside in, then the
//! request. What they set stays for the rest of the run.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use serde_json::{Value, json};
use webprobe_support::cancel::CancelToken;
use webprobe_support::sync::Mutex;
use webprobe_support::util;

use super::hand::{MIN_SECRET, came_as_secret, secret_name, secrets_of_response};
use super::live::{current, mark};
use super::{
    Auth, Collection, Environment, Folder, Item, Prepared, ProjectApiClient, Reached, ReadFile,
    SavedRequest, apply_raw_edit, decoded_body, find_environment, inherited_auth, prepare,
    raw_template, send_with, variables,
};
use crate::api_workbench::scripts::{
    About, Answer, DEFAULT_TIME, Effect, GuardedPort, Next, Outgoing, ScriptErr, ScriptHosts,
    ScriptPort, ScriptRules, run_script,
};
use crate::api_workbench::{TestOutcome, Vars};
use crate::net::{Shared, tool_slot};

/// Data rows read from a data file at most.
pub const MAX_DATA_ROWS: usize = 10_000;
/// Iterations of one run at most, so that every row of a data file that is
/// read is run. A run that asks for more is refused.
pub const MAX_ITERATIONS: usize = MAX_DATA_ROWS;
/// Result rows of one run at most: the run stops there and says so.
pub const MAX_ROWS: usize = 10_000;
/// Bytes of one response kept with its row.
const MAX_KEPT_RESPONSE: usize = 256 * 1024;
/// Why a run ended where its options say to end it.
const BAILED: &str = "stopped at the first failure";
/// What stands in for a secret value in an export.
const MASK: &str = "********";

/// Why a run could not start.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RunError {
    #[error("there is no collection {0}")]
    NoCollection(String),
    #[error("the collection has no folder {0}")]
    NoFolder(String),
    #[error("there is no environment {0}")]
    NoEnvironment(String),
    #[error("there is no request to run")]
    Empty,
    #[error("the data file cannot be read: {0}")]
    Data(String),
    #[error("a run has at most {max} iterations, and this one asks for {0}", max = MAX_ITERATIONS)]
    TooManyIterations(usize),
    #[error("a collection run is already going")]
    Busy,
}

/// The collection with this id, or else this name.
pub fn find_collection<'a>(
    section: &'a ProjectApiClient,
    wanted: &str,
) -> Result<&'a Collection, RunError> {
    section
        .collections
        .iter()
        .find(|c| c.id == wanted)
        .or_else(|| section.collections.iter().find(|c| c.name == wanted))
        .ok_or_else(|| RunError::NoCollection(wanted.to_string()))
}

/// The environment asked for; the active one when none is named.
pub fn pick_environment(
    section: &ProjectApiClient,
    wanted: Option<&str>,
) -> Result<Option<Environment>, RunError> {
    match wanted {
        Some(name) => find_environment(section, name)
            .map(|e| Some(e.clone()))
            .ok_or_else(|| RunError::NoEnvironment(name.to_string())),
        None => Ok(super::active_environment(section).cloned()),
    }
}

/// One request a run takes, with the folders above it.
#[derive(Clone, Debug)]
pub struct Selected<'a> {
    pub request: &'a SavedRequest,
    /// Outermost first.
    pub folders: Vec<&'a Folder>,
    /// "Folder / folder / request", made unique within the collection.
    pub name: String,
}

impl Selected<'_> {
    /// The auth this request is sent with: its own, else what is above it.
    pub fn auth(&self, c: &Collection) -> Auth {
        match &self.request.auth {
            Auth::Inherit => inherited_auth(c, &self.folders).clone(),
            own => own.clone(),
        }
    }

    fn folder_path(&self) -> String {
        let names: Vec<&str> = self.folders.iter().map(|f| f.name.as_str()).collect();
        names.join("/")
    }
}

fn walk<'a>(
    items: &'a [Item],
    above: &mut Vec<&'a Folder>,
    seen: &mut BTreeSet<String>,
    out: &mut Vec<Selected<'a>>,
) {
    for item in items {
        match item {
            Item::Folder(f) => {
                above.push(f);
                walk(&f.items, above, seen, out);
                above.pop();
            }
            Item::Request(r) => {
                let mut parts: Vec<&str> = above.iter().map(|f| f.name.as_str()).collect();
                parts.push(&r.name);
                let base = parts.join(" / ");
                let mut name = base.clone();
                let mut n = 2;
                while !seen.insert(name.clone()) {
                    name = format!("{base} ({n})");
                    n += 1;
                }
                out.push(Selected {
                    request: r,
                    folders: above.clone(),
                    name,
                });
            }
        }
    }
}

/// Every request of the collection, in order.
pub fn all_requests(c: &Collection) -> Vec<Selected<'_>> {
    let mut out = Vec::new();
    walk(&c.items, &mut Vec::new(), &mut BTreeSet::new(), &mut out);
    out
}

/// The requests of the collection, or of one folder of it (its path from
/// the collection, `Users/Admin`, or its name alone) and what is under it.
pub fn select<'a>(c: &'a Collection, folder: Option<&str>) -> Result<Vec<Selected<'a>>, RunError> {
    let all = all_requests(c);
    let Some(wanted) = folder
        .map(|f| f.trim_matches('/'))
        .filter(|f| !f.is_empty())
    else {
        return Ok(all);
    };
    let under = |s: &Selected<'_>, path: &str| {
        let own = s.folder_path();
        own == path || own.strip_prefix(path).is_some_and(|r| r.starts_with('/'))
    };
    let by_path: Vec<Selected<'a>> = all.iter().filter(|s| under(s, wanted)).cloned().collect();
    if !by_path.is_empty() {
        return Ok(by_path);
    }
    // A folder's name alone: the first folder so named.
    let found = all.iter().find_map(|s| {
        let at = s.folders.iter().position(|f| f.name == wanted)?;
        let names: Vec<&str> = s.folders[..=at].iter().map(|f| f.name.as_str()).collect();
        Some(names.join("/"))
    });
    match found {
        Some(path) => Ok(all.into_iter().filter(|s| under(s, &path)).collect()),
        None => Err(RunError::NoFolder(wanted.to_string())),
    }
}

/// One row of a data file: the variables it sets.
pub type DataRow = Vec<(String, String)>;

/// Comma-separated records, quoted fields included (a quote inside one is
/// written twice).
fn csv_records(text: &str) -> Vec<Vec<String>> {
    let mut records = Vec::new();
    let mut record = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if quoted {
            if c != '"' {
                field.push(c);
            } else if chars.peek() == Some(&'"') {
                chars.next();
                field.push('"');
            } else {
                quoted = false;
            }
            continue;
        }
        match c {
            '"' if field.is_empty() => quoted = true,
            ',' => record.push(std::mem::take(&mut field)),
            '\r' if chars.peek() == Some(&'\n') => {}
            '\n' => {
                record.push(std::mem::take(&mut field));
                records.push(std::mem::take(&mut record));
            }
            _ => field.push(c),
        }
    }
    if !field.is_empty() || !record.is_empty() {
        record.push(field);
        records.push(record);
    }
    // A blank line is not a row.
    records.retain(|r| r.len() > 1 || r.first().is_some_and(|f| !f.trim().is_empty()));
    records
}

/// A data file: a JSON array of objects, or CSV whose first line names the
/// variables.
pub fn parse_data(text: &str) -> Result<Vec<DataRow>, RunError> {
    let text = text.trim_start_matches('\u{feff}');
    let bad = |why: &str| RunError::Data(why.to_string());
    let rows: Vec<DataRow> = if text.trim_start().starts_with('[') {
        let list: Vec<Value> =
            serde_json::from_str(text).map_err(|e| RunError::Data(e.to_string()))?;
        list.iter()
            .map(|row| {
                let object = row
                    .as_object()
                    .ok_or_else(|| bad("every entry of the array must be an object"))?;
                Ok(object
                    .iter()
                    .map(|(k, v)| {
                        let v = v.as_str().map_or_else(|| v.to_string(), str::to_string);
                        (k.clone(), v)
                    })
                    .collect())
            })
            .collect::<Result<_, RunError>>()?
    } else {
        let mut records = csv_records(text).into_iter();
        let names = records.next().ok_or_else(|| bad("it is empty"))?;
        records
            .map(|r| {
                names
                    .iter()
                    .map(|n| n.trim().to_string())
                    .zip(r.into_iter().chain(std::iter::repeat(String::new())))
                    .filter(|(n, _)| !n.is_empty())
                    .collect()
            })
            .collect()
    };
    if rows.is_empty() {
        return Err(bad("it has no rows"));
    }
    if rows.len() > MAX_DATA_ROWS {
        return Err(RunError::Data(format!(
            "it has {} rows, and a run takes at most {MAX_DATA_ROWS}",
            rows.len()
        )));
    }
    Ok(rows)
}

/// What came back for one request.
#[derive(Clone, Debug, Default)]
pub struct Reply {
    pub response: Option<Vec<u8>>,
    pub error: Option<String>,
    pub time_ms: u64,
}

/// The ordinary send of a saved request (see `api_client::send`). `allow`
/// says why a further request its auth needs is not sent.
pub fn network_reply(
    shared: &Shared,
    p: &Prepared,
    allow: &dyn Fn(&Prepared) -> Option<String>,
) -> Reply {
    let (up, time_ms) = send_with(shared, p, allow);
    let response = up.resp.filter(|r| !r.is_empty()).map(|r| r.to_vec());
    let error = response
        .is_none()
        .then(|| up.error.unwrap_or_else(|| "no response".into()));
    Reply {
        response,
        error,
        time_ms,
    }
}

/// The project's scope: the reason a request is not sent, if it is not. A
/// project without a scope refuses nothing, as with the other sends a person
/// starts.
pub fn scope_refusal(shared: &Shared, p: &Prepared) -> Option<String> {
    let url = crate::net::request_url(&p.host, p.port, p.https, &p.raw);
    (!shared.scope.lock().in_scope_or_unscoped(&url)).then(|| "out of scope".to_string())
}

/// One test of one request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TestLine {
    pub name: String,
    pub outcome: TestOutcome,
}

/// One request of one iteration, as it went.
#[derive(Clone, Debug, Default)]
pub struct RunRow {
    /// From 1.
    pub iteration: usize,
    pub request_id: String,
    pub name: String,
    pub method: String,
    pub url: String,
    pub https: bool,
    pub host: String,
    pub port: u16,
    pub status: u16,
    pub time_ms: u64,
    pub tests: Vec<TestLine>,
    /// Why there is no response.
    pub error: Option<String>,
    /// Why it was not sent at all.
    pub skipped: Option<String>,
    /// What the scripts skipped, variables without a value.
    pub notes: Vec<String>,
    /// Scripts that ended before their last statement (an error, the time
    /// limit, a stop), and why.
    pub stopped: Vec<String>,
    /// What the scripts printed, a line each.
    pub console: Vec<String>,
    /// Where a script wants the run to go on.
    pub next: Option<Next>,
    /// The bytes sent; empty when nothing was.
    pub request: Vec<u8>,
    pub response: Vec<u8>,
    /// Every value its scripts gave a variable, by name. The run takes them
    /// out before it publishes the row.
    pub(super) set: Vec<(String, String)>,
}

impl RunRow {
    pub fn passed(&self) -> usize {
        self.tests
            .iter()
            .filter(|t| t.outcome == TestOutcome::Passed)
            .count()
    }

    pub fn failed_tests(&self) -> usize {
        self.tests
            .iter()
            .filter(|t| matches!(t.outcome, TestOutcome::Failed(_)))
            .count()
    }

    /// Count each pre-request script that ended early as a failed test, as a
    /// post-response one is: the request went out without what the script was
    /// to do, such as signing it, and that must not pass by silence.
    fn fail_broken_scripts(&mut self) {
        let mut tests: Vec<TestLine> = self
            .stopped
            .iter()
            .filter_map(|line| line.strip_prefix("pre-request script: "))
            .map(|why| TestLine {
                name: "pre-request script".into(),
                outcome: TestOutcome::Failed(why.to_string()),
            })
            .collect();
        tests.append(&mut self.tests);
        self.tests = tests;
        // The test says it now.
        let stopped = &self.stopped;
        self.notes.retain(|note| !stopped.contains(note));
    }

    /// A test failed, or there was no response to test.
    pub fn failed(&self) -> bool {
        self.error.is_some() || self.failed_tests() > 0
    }
}

/// The scripts in force for a request, outermost first.
pub fn scripts<'a>(c: &'a Collection, s: &Selected<'a>, pre: bool) -> Vec<&'a str> {
    let mut out = vec![if pre {
        c.pre_request_script.as_str()
    } else {
        c.post_response_script.as_str()
    }];
    out.extend(s.folders.iter().map(|f| {
        if pre {
            f.pre_request_script.as_str()
        } else {
            f.post_response_script.as_str()
        }
    }));
    out.push(if pre {
        s.request.pre_request_script.as_str()
    } else {
        s.request.post_response_script.as_str()
    });
    out.retain(|s| !s.trim().is_empty());
    out
}

/// The response as a script reads it: chunks joined and the content
/// encoding undone.
fn for_scripts(response: &[u8]) -> Vec<u8> {
    let parts = util::parse_http(response);
    let mut out = format!("{}\r\n", parts.first).into_bytes();
    for (k, v) in &parts.headers {
        if !k.eq_ignore_ascii_case("transfer-encoding")
            && !k.eq_ignore_ascii_case("content-encoding")
        {
            out.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
        }
    }
    out.extend_from_slice(b"\r\n");
    out.extend(decoded_body(response));
    out
}

fn status_of(response: &[u8]) -> u16 {
    util::parse_http(response)
        .first
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

/// Run the scripts of one phase. False when one of them skips the request:
/// those after it do not run.
fn run_scripts(
    list: &[&str],
    vars: &mut Vars,
    request: &mut Vec<u8>,
    response: Option<&Answer>,
    rules: &ScriptRules,
    port: &mut dyn ScriptPort,
    row: &mut RunRow,
) -> bool {
    for script in list {
        let mut out = run_script(script, vars, request, response, rules, port);
        row.set
            .extend(out.effects.iter().filter_map(|effect| match effect {
                Effect::SetVar { name, value } => Some((name.clone(), value.clone())),
                _ => None,
            }));
        let phase = if response.is_none() {
            "pre-request"
        } else {
            "post-response"
        };
        row.stopped
            .extend(out.ended.iter().map(|why| format!("{phase} script: {why}")));
        if response.is_none() {
            let why = out.ended.take();
            row.notes
                .extend(why.map(|why| format!("pre-request script: {why}")));
        }
        row.tests.extend(
            out.take_results()
                .into_iter()
                .map(|(name, outcome)| TestLine { name, outcome }),
        );
        row.notes.extend(out.notes);
        row.console.extend(out.console);
        if out.next.is_some() {
            row.next = out.next;
        }
        if out.skip {
            return false;
        }
    }
    true
}

/// What the scripts of a request are held to, and how what they send goes
/// out: past `refuse` like any request, but not as a result of the run.
pub struct Scripting<'a> {
    /// `about` is filled in for each request, but for the iteration.
    pub rules: ScriptRules,
    pub hosts: ScriptHosts,
    pub send: &'a dyn Fn(&Prepared) -> Reply,
    /// Why a request a script asks for is not sent. The run's own requests
    /// are checked by its `gate`.
    pub refuse: &'a dyn Fn(&Prepared) -> Option<String>,
}

/// The hosts a collection's requests go to under `vars`.
fn request_hosts(c: &Collection, vars: &Vars) -> BTreeSet<String> {
    all_requests(c)
        .into_iter()
        .filter_map(|s| s.request.destination(vars).ok())
        .map(|(_, host, _)| host)
        .collect()
}

/// Where the scripts of a collection may send: anywhere in the project's
/// scope if it has one, else to the hosts the collection's requests use
/// under `vars` and to `allowed`.
pub fn script_hosts(
    shared: &Shared,
    c: &Collection,
    vars: &Vars,
    allowed: &[String],
) -> ScriptHosts {
    let by_scope = shared.scope.lock().has_includes();
    let own = request_hosts(c, vars).into_iter();
    ScriptHosts::new(by_scope, own.chain(allowed.iter().cloned()))
}

/// One request: pre-request scripts, the bytes, `gate`, `sender`, then the
/// post-response scripts, run as `scripting` says. `vars` keeps what the scripts set.
pub fn run_request(
    c: &Collection,
    s: &Selected<'_>,
    vars: &mut Vars,
    read_file: ReadFile<'_>,
    gate: &dyn Fn(&Prepared) -> Option<String>,
    sender: &mut dyn FnMut(&Prepared) -> Reply,
    scripting: &Scripting<'_>,
) -> RunRow {
    let prepared = |o: &Outgoing| Prepared {
        https: o.https,
        host: o.host.clone(),
        port: o.port,
        raw: o.raw.clone(),
        ..Prepared::default()
    };
    let refuse = |o: &Outgoing| (scripting.refuse)(&prepared(o));
    let wire = |o: &Outgoing| {
        let reply = (scripting.send)(&prepared(o));
        match reply.response {
            Some(raw) => Ok(Answer {
                raw: for_scripts(&raw).into(),
                time_ms: Some(reply.time_ms),
            }),
            None => Err(ScriptErr(
                reply.error.unwrap_or_else(|| "no response".into()),
            )),
        }
    };
    let mut port = GuardedPort::new(&scripting.hosts, &refuse, &wire);
    let rules = &ScriptRules {
        about: About {
            request_name: s.request.name.clone(),
            request_id: s.request.id.clone(),
            ..scripting.rules.about
        },
        ..scripting.rules.clone()
    };
    let mut row = RunRow {
        iteration: 1,
        request_id: s.request.id.clone(),
        name: s.name.clone(),
        method: s.request.method.clone(),
        url: super::full_url(s.request),
        ..RunRow::default()
    };
    let inherited = inherited_auth(c, &s.folders).clone();
    let mut draft = s.request.clone();
    let pre = scripts(c, s, true);
    if !pre.is_empty() {
        // The scripts see the request with its variables as written; what
        // they change in it is taken over the way a Raw view edit is.
        let before = vars.clone();
        let template = raw_template(&draft, &before, read_file).unwrap_or_default();
        let mut edited = template.clone();
        if !run_scripts(&pre, vars, &mut edited, None, rules, &mut port, &mut row) {
            row.skipped = Some("skipped by its script".to_string());
            return row;
        }
        if edited != template && !template.is_empty() {
            draft = apply_raw_edit(
                &draft,
                &before,
                read_file,
                &String::from_utf8_lossy(&edited),
            );
        }
    }
    let p = match prepare(&draft, &inherited, vars, read_file) {
        Ok(p) => p,
        Err(e) => {
            row.error = Some(e.to_string());
            return row;
        }
    };
    row.url = crate::net::request_url(&p.host, p.port, p.https, &p.raw);
    row.method = util::parse_http(&p.raw).method;
    row.https = p.https;
    row.host.clone_from(&p.host);
    row.port = p.port;
    if !p.missing.is_empty() {
        row.notes
            .push(format!("no value for {}", p.missing.join(", ")));
    }
    if let Some(why) = gate(&p) {
        row.skipped = Some(why);
        return row;
    }
    let reply = sender(&p);
    row.time_ms = reply.time_ms;
    row.request.clone_from(&p.raw);
    match reply.response {
        Some(mut response) => {
            row.status = status_of(&response);
            let seen = Answer {
                raw: for_scripts(&response).into(),
                time_ms: Some(reply.time_ms),
            };
            let mut request = p.raw.clone();
            let post = scripts(c, s, false);
            run_scripts(
                &post,
                vars,
                &mut request,
                Some(&seen),
                rules,
                &mut port,
                &mut row,
            );
            response.truncate(MAX_KEPT_RESPONSE);
            row.response = response;
        }
        None => row.error = Some(reply.error.unwrap_or_else(|| "no response".into())),
    }
    row
}

/// How a run goes.
#[derive(Clone, Debug, Default)]
pub struct RunOptions {
    /// 0: one for each data row, or one.
    pub iterations: usize,
    /// Between requests.
    pub delay: Duration,
    /// Stop at the first failed test or request without a response.
    pub bail: bool,
    pub data: Vec<DataRow>,
    /// How long each script may run; None: [`DEFAULT_TIME`].
    pub script_time: Option<Duration>,
    /// Hosts the user lets the scripts send to, beside the collection's own.
    pub script_hosts: Vec<String>,
}

impl RunOptions {
    pub fn iteration_count(&self) -> usize {
        match self.iterations {
            0 => self.data.len().max(1),
            n => n,
        }
    }
}

/// What to run.
#[derive(Clone, Debug, Default)]
pub struct Job {
    pub collection: Collection,
    pub environment: Option<Environment>,
    pub folder: Option<String>,
    pub options: RunOptions,
    /// Files the user allowed a body to read.
    pub allowed_files: BTreeSet<String>,
}

/// A run and its results, while it goes and after.
#[derive(Clone, Debug, Default)]
pub struct RunReport {
    pub collection: String,
    pub environment: String,
    pub iterations: usize,
    pub rows: Vec<Arc<RunRow>>,
    /// Why it ended before its last request.
    pub stopped: Option<String>,
    /// Secret values, for the exports to hide: the longest first, so that
    /// one inside another leaves no part.
    secrets: Vec<String>,
}

/// The counts of a report.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Totals {
    pub requests: usize,
    pub errors: usize,
    pub skipped: usize,
    pub passed: usize,
    pub failed: usize,
    pub not_run: usize,
}

impl RunReport {
    pub fn totals(&self) -> Totals {
        let mut t = Totals::default();
        for r in &self.rows {
            t.requests += 1;
            t.errors += usize::from(r.error.is_some());
            t.skipped += usize::from(r.skipped.is_some());
            t.passed += r.passed();
            t.failed += r.failed_tests();
            t.not_run += r.tests.len() - r.passed() - r.failed_tests();
        }
        t
    }

    /// A test failed or a request got no response.
    pub fn failed(&self) -> bool {
        self.rows.iter().any(|r| r.failed())
    }

    /// Why the run ended before its time, unless it was asked to end at the
    /// first failure: its result is then incomplete.
    pub fn ended_early(&self) -> Option<&str> {
        self.stopped.as_deref().filter(|why| *why != BAILED)
    }

    /// Nothing at all went out.
    pub fn nothing_sent(&self) -> bool {
        self.rows.iter().all(|r| r.request.is_empty())
    }

    /// `text` with the secret values hidden.
    pub fn masked(&self, text: &str) -> String {
        let mut out = text.to_string();
        // A run may have renewed a token thousands of times.
        for secret in &self.secrets {
            if out.contains(secret.as_str()) {
                out = out.replace(secret.as_str(), MASK);
            }
        }
        out
    }

    /// Hide `value` in every export from now on.
    fn hide(&mut self, value: String) {
        if value.is_empty() || self.secrets.contains(&value) {
            return;
        }
        let at = self.secrets.partition_point(|s| s.len() >= value.len());
        self.secrets.insert(at, value);
    }

    /// The results without the messages, secrets hidden.
    pub fn to_json(&self) -> Value {
        let results: Vec<Value> = self.rows.iter().map(|r| self.row_json(r)).collect();
        let t = self.totals();
        json!({
            "collection": self.collection,
            "environment": self.environment,
            "iterations": self.iterations,
            "stopped": self.stopped,
            "totals": {
                "requests": t.requests,
                "errors": t.errors,
                "skipped": t.skipped,
                "tests_passed": t.passed,
                "tests_failed": t.failed,
                "tests_not_run": t.not_run,
            },
            "results": results,
        })
    }

    pub fn row_json(&self, r: &RunRow) -> Value {
        let tests: Vec<Value> = r
            .tests
            .iter()
            .map(|t| {
                let (outcome, message) = match &t.outcome {
                    TestOutcome::Passed => ("passed", ""),
                    TestOutcome::Failed(why) => ("failed", why.as_str()),
                    TestOutcome::NotRun(why) => ("not_run", why.as_str()),
                };
                json!({
                    "name": self.masked(&t.name),
                    "outcome": outcome,
                    "message": self.masked(message),
                })
            })
            .collect();
        json!({
            "iteration": r.iteration,
            "request_id": r.request_id,
            "name": r.name,
            "method": r.method,
            "url": self.masked(&r.url),
            "status": r.status,
            "time_ms": r.time_ms,
            "error": r.error.as_deref().map(|e| self.masked(e)),
            "skipped": r.skipped,
            "tests": tests,
            "notes": r.notes.iter().map(|n| self.masked(n)).collect::<Vec<_>>(),
            "console": r.console.iter().map(|n| self.masked(n)).collect::<Vec<_>>(),
        })
    }

    /// JUnit XML: a suite for each request of each iteration, a case for
    /// each of its tests, or one for the request itself when it has none or
    /// got no response. A run that ended before its last request has a suite
    /// more that says why: an error, or skipped when it was asked to stop at
    /// the first failure.
    pub fn to_junit(&self) -> String {
        let attr = |s: &str| xml_attribute(&self.masked(s));
        let seconds = |ms: u64| format!("{}.{:03}", ms / 1000, ms % 1000);
        let mut suites = String::new();
        let (mut tests, mut failures, mut errors, mut skipped, mut time) = (0, 0, 0, 0, 0);
        for r in &self.rows {
            let suite = attr(&format!("[{}] {}", r.iteration, r.name));
            let mut cases = String::new();
            let (mut n, mut f, mut e, mut s) = (0, 0, 0, 0);
            let mut case = |name: &str, inner: &str| {
                n += 1;
                let name = attr(name);
                let at = seconds(r.time_ms);
                let close = if inner.is_empty() {
                    "/>".to_string()
                } else {
                    format!(">{inner}</testcase>")
                };
                cases.push_str(&format!(
                    "    <testcase classname=\"{suite}\" name=\"{name}\" time=\"{at}\"{close}\n"
                ));
            };
            let request = format!("{} {}", r.method, r.url);
            if let Some(why) = &r.error {
                e += 1;
                case(&request, &format!("<error message=\"{}\"/>", attr(why)));
            } else if let Some(why) = &r.skipped {
                s += 1;
                case(&request, &format!("<skipped message=\"{}\"/>", attr(why)));
            } else if r.tests.is_empty() {
                case(&request, "");
            }
            for t in &r.tests {
                match &t.outcome {
                    TestOutcome::Passed => case(&t.name, ""),
                    TestOutcome::Failed(why) => {
                        f += 1;
                        case(&t.name, &format!("<failure message=\"{}\"/>", attr(why)));
                    }
                    TestOutcome::NotRun(why) => {
                        s += 1;
                        case(&t.name, &format!("<skipped message=\"{}\"/>", attr(why)));
                    }
                }
            }
            suites.push_str(&format!(
                "  <testsuite name=\"{suite}\" tests=\"{n}\" failures=\"{f}\" errors=\"{e}\" \
                 skipped=\"{s}\" time=\"{}\">\n{cases}  </testsuite>\n",
                seconds(r.time_ms)
            ));
            tests += n;
            failures += f;
            errors += e;
            skipped += s;
            time += r.time_ms;
        }
        if let Some(why) = &self.stopped {
            let (tag, e, s) = match self.ended_early() {
                Some(_) => ("error", 1, 0),
                None => ("skipped", 0, 1),
            };
            suites.push_str(&format!(
                "  <testsuite name=\"collection run\" tests=\"1\" failures=\"0\" errors=\"{e}\" \
                 skipped=\"{s}\" time=\"0.000\">\n    <testcase classname=\"collection run\" \
                 name=\"every request was run\" time=\"0.000\"><{tag} message=\"{}\"/></testcase>\n  \
                 </testsuite>\n",
                attr(why)
            ));
            tests += 1;
            errors += e;
            skipped += s;
        }
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<testsuites name=\"{}\" tests=\"{tests}\" \
             failures=\"{failures}\" errors=\"{errors}\" skipped=\"{skipped}\" time=\"{}\">\n\
             {suites}</testsuites>\n",
            attr(&self.collection),
            seconds(time)
        )
    }
}

/// `s` as an attribute value. XML 1.0 has no place for most control
/// characters, so they become spaces.
fn xml_attribute(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            '\t' => out.push_str("&#x09;"),
            '\n' => out.push_str("&#x0a;"),
            '\r' => out.push_str("&#x0d;"),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

#[derive(Default)]
struct RunnerState {
    report: Mutex<Arc<RunReport>>,
    revision: AtomicU64,
    running: AtomicBool,
    stop: CancelToken,
}

tool_slot!(
    /// The collection runner's last run, as a tool-state slot of `Shared`.
    RunnerSlot(RunnerState)
);

/// Holds the runner for one run; dropped however the run ends.
struct Claim(RunnerSlot);

impl Drop for Claim {
    fn drop(&mut self) {
        self.0.running.store(false, Ordering::SeqCst);
    }
}

fn slot(shared: &Shared) -> RunnerSlot {
    shared.tool_state.get_or_insert()
}

/// The last run's results, as far as they are.
pub fn last_run(shared: &Shared) -> Arc<RunReport> {
    slot(shared).report.lock().clone()
}

/// A number that grows with every change of [`last_run`].
pub fn run_revision(shared: &Shared) -> u64 {
    slot(shared).revision.load(Ordering::SeqCst)
}

pub fn run_is_going(shared: &Shared) -> bool {
    slot(shared).running.load(Ordering::SeqCst)
}

/// End the run that is going, before its next request.
pub fn stop_run(shared: &Shared) {
    slot(shared).stop.cancel();
}

fn publish(shared: &Shared, change: impl FnOnce(&mut RunReport)) {
    let slot = slot(shared);
    change(Arc::make_mut(&mut slot.report.lock()));
    slot.revision.fetch_add(1, Ordering::SeqCst);
    shared.wake();
}

/// The request a script names: by id, else by name, else by its path of
/// folders.
fn position(selected: &[Selected<'_>], wanted: &str) -> Option<usize> {
    let by = |is: &dyn Fn(&Selected<'_>) -> bool| selected.iter().position(is);
    by(&|s| s.request.id == wanted)
        .or_else(|| by(&|s| s.request.name == wanted))
        .or_else(|| by(&|s| s.name == wanted))
}

/// Run `job` here and now, publishing each row as it comes. `gate` says why
/// a request is not sent; `interrupted` is the caller's own reason to end.
pub fn run_collection(
    shared: &Shared,
    job: &Job,
    gate: &dyn Fn(&Prepared) -> Option<String>,
    interrupted: &dyn Fn() -> bool,
) -> Result<Arc<RunReport>, RunError> {
    let c = &job.collection;
    let selected = select(c, job.folder.as_deref())?;
    if selected.is_empty() {
        return Err(RunError::Empty);
    }
    let iterations = job.options.iteration_count();
    if iterations > MAX_ITERATIONS {
        return Err(RunError::TooManyIterations(iterations));
    }
    let state = slot(shared);
    if state.running.swap(true, Ordering::SeqCst) {
        return Err(RunError::Busy);
    }
    let claim = Claim(slot(shared));
    state.stop.reset();
    {
        let mut report = state.report.lock();
        let env = job.environment.as_ref();
        let mut fresh = RunReport {
            collection: c.name.clone(),
            environment: env.map(|e| e.name.clone()).unwrap_or_default(),
            iterations,
            ..RunReport::default()
        };
        for v in env.into_iter().flat_map(|e| &e.variables) {
            if v.secret {
                fresh.hide(v.value.clone());
            }
        }
        *report = Arc::new(fresh);
        state.revision.fetch_add(1, Ordering::SeqCst);
    }
    let read = |path: &str| {
        if job.allowed_files.contains(path) {
            std::fs::read(path)
        } else {
            Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
        }
    };
    let mut vars = variables(c, job.environment.as_ref());
    // The variables marked secret: whatever a script or a data row gives one
    // is a secret too.
    let marked: BTreeSet<&str> = job
        .environment
        .iter()
        .flat_map(|e| &e.variables)
        .filter(|v| v.secret)
        .map(|v| v.name.as_str())
        .collect();
    let scripted = selected
        .iter()
        .any(|s| !scripts(c, s, true).is_empty() || !scripts(c, s, false).is_empty());
    // The secrets in the responses to one request and to what its scripts
    // send, which a script may keep under any name.
    let seen = RefCell::new(Vec::new());
    let learn = |reply: &Reply| {
        if scripted && let Some(response) = &reply.response {
            secrets_of_response(response, &mut seen.borrow_mut());
        }
    };
    let send = |p: &Prepared| {
        let reply = network_reply(shared, p, gate);
        learn(&reply);
        reply
    };
    let mut scripting = Scripting {
        rules: ScriptRules {
            about: About {
                iterations,
                ..About::default()
            },
            time: job.options.script_time.unwrap_or(DEFAULT_TIME),
            stop: Some(state.stop.flag()),
        },
        hosts: script_hosts(shared, c, &vars, &job.options.script_hosts),
        send: &send,
        refuse: gate,
    };
    let mut sent: BTreeSet<String> = BTreeSet::new();
    let mut stopped = None;
    let mut count = 0;
    'run: for iteration in 0..iterations {
        // A data row's values last for its iteration only.
        let row_data = job
            .options
            .data
            .get(iteration)
            .or_else(|| job.options.data.last());
        let mut before = Vec::new();
        let mut row_secrets = Vec::new();
        for (name, value) in row_data.into_iter().flatten() {
            before.push((name.clone(), vars.get(name).map(str::to_string)));
            vars.set(name, value);
            if marked.contains(name.as_str()) {
                row_secrets.push(value.clone());
            }
        }
        scripting.rules.about.iteration = iteration;
        let mut at = 0;
        while let Some(s) = selected.get(at) {
            let delay = if count == 0 {
                Duration::ZERO
            } else {
                job.options.delay
            };
            if state.stop.sleep(delay) || interrupted() {
                stopped = Some("stopped".to_string());
                break 'run;
            }
            if count >= MAX_ROWS {
                stopped = Some(format!(
                    "the run ended at its limit of {MAX_ROWS} requests; the rest were not sent"
                ));
                break 'run;
            }
            count += 1;
            let mut hidden = row_secrets.clone();
            let mut sender = |p: &Prepared| {
                hidden.extend(p.hidden.iter().cloned());
                let p = p.clone().in_environment(job.environment.as_ref());
                let reply = network_reply(shared, &p, gate);
                learn(&reply);
                reply
            };
            let mut row = run_request(c, s, &mut vars, &read, gate, &mut sender, &scripting);
            row.iteration = iteration + 1;
            row.fail_broken_scripts();
            let came = seen.take();
            for (name, value) in std::mem::take(&mut row.set) {
                // A guess needs a value long enough not to blot out the rest.
                let guessed = value.len() >= MIN_SECRET
                    && (secret_name(&name) || came_as_secret(&value, &came));
                if guessed || marked.contains(name.as_str()) {
                    hidden.push(value);
                }
            }
            if !row.request.is_empty() {
                sent.insert(row.request_id.clone());
            }
            at = match row.next.take() {
                None => at + 1,
                Some(Next::End) => selected.len(),
                Some(Next::Request(name)) => match position(&selected, &name) {
                    Some(next) => next,
                    None => {
                        row.notes
                            .push(format!("setNextRequest: the run has no request {name}"));
                        at + 1
                    }
                },
            };
            let failed = row.failed();
            publish(shared, |report| {
                for secret in hidden {
                    report.hide(secret);
                }
                report.rows.push(Arc::new(row));
            });
            if failed && job.options.bail {
                stopped = Some(BAILED.to_string());
                break 'run;
            }
        }
        for (name, value) in before {
            match value {
                Some(value) => vars.set(&name, &value),
                None => vars.unset(&name),
            }
        }
    }
    let sent: Vec<String> = sent.into_iter().collect();
    mark(shared, &c.id, &sent, Reached::Sent);
    publish(shared, |report| report.stopped = stopped);
    drop(claim);
    shared.wake();
    Ok(last_run(shared))
}

/// A job for a collection of the project, named or by id.
pub fn job_for(
    shared: &Shared,
    collection: &str,
    folder: Option<&str>,
    environment: Option<&str>,
    options: RunOptions,
) -> Result<Job, RunError> {
    let section = current(shared);
    Ok(Job {
        collection: find_collection(&section, collection)?.clone(),
        environment: pick_environment(&section, environment)?,
        folder: folder.map(str::to_string),
        options,
        allowed_files: BTreeSet::new(),
    })
}
