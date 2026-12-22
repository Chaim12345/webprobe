//! The authorization matrix (ledger NX-5): each request is sent again as
//! every named identity and with no credential at all, and every answer is
//! compared with the original. The point is the lowest identity that still
//! gets the protected answer, so the no-credential column is on every row.
//!
//! Requests go out through the resource pool and the ordinary sender, as
//! written: the cookie jar, session handling rules, extensions and platform
//! authentication add nothing to them. Only in-scope requests are sent, and
//! only GET, HEAD and OPTIONS unless the caller asks for the rest.
//!
//! [`follow`] does the same for proxied traffic as it arrives (NX-6).

use std::collections::{BTreeSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use serde::{Deserialize, Serialize, Serializer};
use serde_json::Value;
use webprobe_support::sync::Mutex;
use webprobe_support::util;

use crate::net::{HistEntry, SendContext, Shared, history_host, tool_slot};

pub mod follow;
pub mod message;

pub use message::{REDACTED, redacted};

/// The column of the request sent with no credential.
pub const NONE_LABEL: &str = "No credential";
/// The methods sent without opting in: the ones that change nothing.
pub const SAFE_METHODS: [&str; 3] = ["GET", "HEAD", "OPTIONS"];
/// Identities at most; each one is another request per row.
pub const MAX_IDENTITIES: usize = 8;
/// Result rows kept; the oldest go first.
pub const MAX_ROWS: usize = 2000;
/// Bytes of requests and responses kept over all rows.
const EVIDENCE_BUDGET: usize = 64 << 20;
/// Bytes of one response kept.
const MAX_KEPT_RESPONSE: usize = 256 * 1024;

/// Why identities could not be set or a run could not start.
#[derive(Debug, thiserror::Error)]
pub enum AuthzError {
    #[error("{0}")]
    Identity(String),
    #[error("history item {0} does not exist")]
    NoItem(u64),
    #[error("not a URL: {0} (give scheme://host/path)")]
    NotAUrl(String),
    #[error("there is nothing to test: no request matches")]
    NothingToRun,
    #[error("an authorization run is already going")]
    Busy,
    #[error("could not start the authorization thread: {0}")]
    Thread(#[from] std::io::Error),
}

/// One header an identity sends.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeaderField {
    pub name: String,
    #[serde(default)]
    pub value: String,
}

/// Who a request is sent as. The order of the identities is highest
/// privilege first.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identity {
    pub name: String,
    /// The whole Cookie header value.
    #[serde(default)]
    pub cookies: String,
    #[serde(default)]
    pub headers: Vec<HeaderField>,
    /// Further session headers to take off the request.
    #[serde(default)]
    pub remove: Vec<String>,
}

impl Identity {
    /// Whether every credential it names has a value. A project file keeps
    /// the names only.
    fn complete(&self) -> bool {
        (!self.cookies.trim().is_empty() || !self.headers.is_empty())
            && self.headers.iter().all(|h| !h.value.trim().is_empty())
    }
}

/// What one answer says.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// The same answer as the original: access is not enforced.
    Same,
    /// Another answer: read it before deciding.
    Different,
    /// Refused: access is enforced.
    Refused,
    /// Not sent.
    #[default]
    Skipped,
    /// Sent, and no verdict could be had.
    Failed,
}

impl Verdict {
    pub const ALL: [Verdict; 5] = [
        Verdict::Same,
        Verdict::Different,
        Verdict::Refused,
        Verdict::Skipped,
        Verdict::Failed,
    ];

    /// The name in tool arguments, results and headless output.
    pub fn key(self) -> &'static str {
        match self {
            Verdict::Same => "bypassed",
            Verdict::Different => "unclear",
            Verdict::Refused => "enforced",
            Verdict::Skipped => "not_sent",
            Verdict::Failed => "error",
        }
    }

    /// The word a table cell shows.
    pub fn label(self) -> &'static str {
        match self {
            Verdict::Same => "Same",
            Verdict::Different => "Different",
            Verdict::Refused => "Refused",
            Verdict::Skipped => "Not sent",
            Verdict::Failed => "Error",
        }
    }
}

mod bytes_b64 {
    use std::sync::Arc;

    use serde::{Deserialize, Deserializer, Serializer, de::Error};
    use webprobe_support::util;

    pub fn serialize<S: Serializer>(bytes: &Arc<[u8]>, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&util::b64_encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Arc<[u8]>, D::Error> {
        let text = String::deserialize(d)?;
        util::b64_decode(&text)
            .map(Into::into)
            .map_err(D::Error::custom)
    }
}

/// One request and its answer, kept as a row's evidence. An empty response
/// means none arrived.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Exchange {
    /// The evidence id a tool asks for it by.
    pub id: u64,
    #[serde(with = "bytes_b64")]
    pub request: Arc<[u8]>,
    #[serde(with = "bytes_b64")]
    pub response: Arc<[u8]>,
}

impl Exchange {
    fn new(request: Vec<u8>, mut response: Vec<u8>) -> Self {
        response.truncate(MAX_KEPT_RESPONSE);
        Exchange {
            id: 0,
            request: request.into(),
            response: response.into(),
        }
    }

    fn size(&self) -> usize {
        self.request.len() + self.response.len()
    }
}

/// One identity's (or nobody's) answer to one request.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cell {
    pub identity: String,
    /// The request sent with no credential.
    #[serde(default)]
    pub anonymous: bool,
    pub verdict: Verdict,
    #[serde(default)]
    pub status: u16,
    #[serde(default)]
    pub length: usize,
    #[serde(default)]
    pub similarity: u8,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub exchange: Option<Exchange>,
}

/// One tested request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Row {
    pub id: u64,
    pub history_id: u64,
    pub method: String,
    pub host: String,
    pub port: u16,
    pub https: bool,
    pub url: String,
    pub original: Exchange,
    pub original_status: u16,
    pub original_length: usize,
    /// The identities in order, then the no-credential cell.
    pub cells: Vec<Cell>,
    #[serde(default)]
    pub note: String,
    /// The header names the identities of this test set or removed, so
    /// that they stay hidden after the identities change.
    #[serde(default)]
    pub named: BTreeSet<String>,
}

impl Row {
    /// The lowest identity that still gets the original answer: the
    /// no-credential one if it does, else the last identity in the list
    /// that does.
    pub fn lowest(&self) -> Option<&str> {
        self.cells
            .iter()
            .rev()
            .find(|c| c.verdict == Verdict::Same)
            .map(|c| c.identity.as_str())
    }

    /// A message of this row with its credentials hidden, for anything
    /// that leaves the session.
    pub fn redacted(&self, message: &[u8]) -> Vec<u8> {
        redacted(message, &self.named)
    }

    /// The evidence with this id.
    pub fn exchange(&self, id: u64) -> Option<&Exchange> {
        std::iter::once(&self.original)
            .chain(self.cells.iter().filter_map(|c| c.exchange.as_ref()))
            .find(|e| e.id == id)
    }

    fn size(&self) -> usize {
        self.original.size()
            + self
                .cells
                .iter()
                .filter_map(|c| c.exchange.as_ref())
                .map(Exchange::size)
                .sum::<usize>()
    }
}

/// The project's authorization section: who to test as, and what was found.
/// Credentials are dropped where it is serialized, so that no save path can
/// forget to.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
pub struct ProjectAuthz {
    #[serde(default)]
    pub identities: Vec<Identity>,
    #[serde(default, deserialize_with = "shared_rows")]
    pub rows: Vec<Arc<Row>>,
}

fn shared_rows<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<Arc<Row>>, D::Error> {
    Ok(Vec::<Row>::deserialize(d)?
        .into_iter()
        .map(Arc::new)
        .collect())
}

impl Serialize for ProjectAuthz {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Saved {
            identities: Vec<Identity>,
            rows: Vec<Row>,
        }
        let hide = |e: &mut Exchange, named: &BTreeSet<String>| {
            e.request = redacted(&e.request, named).into();
            if !e.response.is_empty() {
                e.response = redacted(&e.response, named).into();
            }
        };
        let mut identities = self.identities.clone();
        for i in &mut identities {
            i.cookies.clear();
            i.headers.iter_mut().for_each(|h| h.value.clear());
        }
        let rows = self
            .rows
            .iter()
            .map(|row| {
                let mut row = Row::clone(row);
                hide(&mut row.original, &row.named);
                for e in row.cells.iter_mut().filter_map(|c| c.exchange.as_mut()) {
                    hide(e, &row.named);
                }
                row
            })
            .collect();
        Saved { identities, rows }.serialize(s)
    }
}

impl ProjectAuthz {
    pub fn is_empty(&self) -> bool {
        self.identities.is_empty() && self.rows.is_empty()
    }
}

#[derive(Default)]
struct State {
    section: Mutex<Arc<ProjectAuthz>>,
    revision: AtomicU64,
    identities_revision: AtomicU64,
    /// Bumped when the section is replaced or cleared: what a run started
    /// before then still finds is dropped.
    epoch: AtomicU64,
    ids: AtomicU64,
    running: AtomicBool,
    stop: AtomicBool,
    done: AtomicUsize,
    total: AtomicUsize,
    follow: Mutex<Follow>,
}

/// What [`follow`] keeps.
#[derive(Default)]
struct Follow {
    enabled: bool,
    paused: bool,
    include_state_changing: bool,
    /// Which worker thread is the current one.
    generation: u64,
    queue: VecDeque<HistEntry>,
    dropped: usize,
    cursor: webprobe_session::history::Cursor,
    /// History loads seen: a loaded project is not replayed.
    seen_id: u64,
}

tool_slot!(
    /// The authorization matrix's live state, as a tool-state slot of `Shared`.
    AuthzSlot(State)
);

fn slot(shared: &Shared) -> AuthzSlot {
    shared.tool_state.get_or_insert()
}

/// The section as it is now. Cheap: the copy is shared until a change.
pub fn current(shared: &Shared) -> Arc<ProjectAuthz> {
    slot(shared).section.lock().clone()
}

/// A number that grows with every change, for a UI to cache by.
pub fn revision(shared: &Shared) -> u64 {
    slot(shared).revision.load(Ordering::SeqCst)
}

/// Grows when the identities change, for an editor to reload by.
pub fn identities_revision(shared: &Shared) -> u64 {
    slot(shared).identities_revision.load(Ordering::SeqCst)
}

/// Put `section` in force (a project being opened). Following traffic stops:
/// it is never carried over to another project.
pub fn replace(shared: &Shared, section: ProjectAuthz) {
    let slot = slot(shared);
    {
        let mut follow = slot.follow.lock();
        follow.enabled = false;
        follow.paused = false;
        follow.generation += 1;
        follow.queue.clear();
    }
    let mut held = slot.section.lock();
    if **held == section {
        return;
    }
    let ids = section.rows.iter().flat_map(|r| {
        r.cells
            .iter()
            .filter_map(|c| c.exchange.as_ref().map(|e| e.id))
            .chain([r.id, r.original.id])
    });
    slot.ids.fetch_max(ids.max().unwrap_or(0), Ordering::SeqCst);
    *held = Arc::new(section);
    slot.epoch.fetch_add(1, Ordering::SeqCst);
    slot.revision.fetch_add(1, Ordering::SeqCst);
    slot.identities_revision.fetch_add(1, Ordering::SeqCst);
}

/// Drop the results; the identities stay.
pub fn clear_results(shared: &Shared) {
    let slot = slot(shared);
    let mut held = slot.section.lock();
    Arc::make_mut(&mut held).rows.clear();
    slot.epoch.fetch_add(1, Ordering::SeqCst);
    slot.revision.fetch_add(1, Ordering::SeqCst);
}

fn header_name_is_valid(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn check(identities: &[Identity]) -> Result<(), AuthzError> {
    let fail = |why: String| Err(AuthzError::Identity(why));
    if identities.len() > MAX_IDENTITIES {
        return fail(format!("{MAX_IDENTITIES} identities at most"));
    }
    let mut seen = BTreeSet::new();
    for i in identities {
        let name = i.name.trim();
        if name.is_empty() {
            return fail("an identity needs a name".into());
        }
        if name.eq_ignore_ascii_case(NONE_LABEL) || !seen.insert(name.to_ascii_lowercase()) {
            return fail(format!("the name {name} is taken"));
        }
        if i.cookies.contains(['\r', '\n']) {
            return fail(format!("{name}: the cookies hold a line break"));
        }
        let headers = i.headers.iter().map(|h| h.name.as_str());
        for header in headers.chain(i.remove.iter().map(String::as_str)) {
            if !header_name_is_valid(header.trim()) {
                return fail(format!("{name}: {header:?} is not a header name"));
            }
        }
        if i.headers.iter().any(|h| h.value.contains(['\r', '\n'])) {
            return fail(format!("{name}: a header value holds a line break"));
        }
    }
    Ok(())
}

/// Replace the identities, highest privilege first.
pub fn set_identities(shared: &Shared, mut identities: Vec<Identity>) -> Result<(), AuthzError> {
    for i in &mut identities {
        i.name = i.name.trim().to_string();
    }
    check(&identities)?;
    let slot = slot(shared);
    let mut held = slot.section.lock();
    if held.identities != identities {
        Arc::make_mut(&mut held).identities = identities;
        slot.revision.fetch_add(1, Ordering::SeqCst);
        slot.identities_revision.fetch_add(1, Ordering::SeqCst);
    }
    Ok(())
}

/// Identities from JSON (tool arguments, a headless file): an array of
/// `{name, cookies, headers, remove}`, a header being `{name, value}` or
/// `"Name: value"`.
pub fn parse_identities(value: &Value) -> Result<Vec<Identity>, AuthzError> {
    let bad = |why: &str| AuthzError::Identity(why.to_string());
    let rows = value
        .as_array()
        .ok_or_else(|| bad("identities is a list of {name, cookies, headers, remove}"))?;
    let mut out = Vec::new();
    for row in rows {
        let text = |key: &str| row.get(key).and_then(Value::as_str).unwrap_or("");
        let mut identity = Identity {
            name: text("name").to_string(),
            cookies: text("cookies").to_string(),
            ..Identity::default()
        };
        for h in row
            .get("headers")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let field = match h.as_str() {
                Some(line) => line.split_once(':').map(|(name, value)| HeaderField {
                    name: name.trim().to_string(),
                    value: value.trim().to_string(),
                }),
                None => serde_json::from_value(h.clone()).ok(),
            };
            identity
                .headers
                .push(field.ok_or_else(|| bad("a header is {name, value} or \"Name: value\""))?);
        }
        for name in row
            .get("remove")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let name = name
                .as_str()
                .ok_or_else(|| bad("remove lists header names"))?;
            identity.remove.push(name.trim().to_string());
        }
        out.push(identity);
    }
    check(&out)?;
    Ok(out)
}

/// The proxy history rows with these ids.
pub fn history_items(shared: &Shared, ids: &[u64]) -> Result<Vec<HistEntry>, AuthzError> {
    ids.iter()
        .map(|&id| shared.history.get(id).ok_or(AuthzError::NoItem(id)))
        .collect()
}

/// The path of a request line, without scheme and authority.
fn request_target(raw: &[u8]) -> (String, String) {
    let line = raw.split(|b| *b == b'\n').next().unwrap_or_default();
    let line = String::from_utf8_lossy(line);
    let mut words = line.split_whitespace();
    let method = words.next().unwrap_or_default().to_ascii_uppercase();
    (method, words.next().unwrap_or("/").to_string())
}

fn url_of(e: &HistEntry) -> String {
    let raw = util::origin_form(&e.req_raw);
    history_host(e) + &request_target(&raw).1
}

/// A site map branch: every proxied or crawled request at or under `url`,
/// one for each method and URL (the latest).
pub fn branch_items(shared: &Shared, url: &str) -> Result<Vec<HistEntry>, AuthzError> {
    let not_a_url = || AuthzError::NotAUrl(url.to_string());
    let (scheme, rest) = url.trim().split_once("://").ok_or_else(not_a_url)?;
    let scheme = scheme.to_ascii_lowercase();
    if rest.is_empty() || !matches!(scheme.as_str(), "http" | "https") {
        return Err(not_a_url());
    }
    let (authority, path) = match rest.find('/') {
        Some(i) => rest.split_at(i),
        None => (rest, "/"),
    };
    let default = if scheme == "https" { ":443" } else { ":80" };
    let authority = authority.strip_suffix(default).unwrap_or(authority);
    let origin = format!("{scheme}://{authority}");
    let mut latest = std::collections::BTreeMap::new();
    let crawled = shared.crawl.items.snapshot();
    for e in crawled.into_iter().chain(shared.history.proxied_snapshot()) {
        if !history_host(&e).eq_ignore_ascii_case(&origin) {
            continue;
        }
        let raw = util::origin_form(&e.req_raw);
        let (method, target) = request_target(&raw);
        if util::path_in_branch(&target, path) {
            latest.insert((target, method), e);
        }
    }
    Ok(latest.into_values().collect())
}

/// How a run sends.
#[derive(Clone, Copy, Debug, Default)]
pub struct RunOptions {
    /// Send POST, PUT, PATCH, DELETE and the rest too.
    pub include_state_changing: bool,
    /// Requests at most; 0 for no limit.
    pub max_requests: usize,
}

/// What a run did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Summary {
    /// The rows it added, by id.
    pub rows: Vec<u64>,
    pub sent: usize,
    /// Rows whose requests were not sent.
    pub not_sent: usize,
    /// It ended before all items were tested.
    pub stopped: bool,
}

/// The caller adds no scope of its own.
fn everything(_: &str) -> bool {
    true
}

/// One run or one followed item: what every replay shares.
struct Job<'a> {
    shared: &'a Arc<Shared>,
    identities: Vec<Identity>,
    named: BTreeSet<String>,
    options: RunOptions,
    /// A narrower scope than the project's (an agent call's origins).
    allowed: &'a dyn Fn(&str) -> bool,
    stop: &'a dyn Fn() -> bool,
    sent: usize,
}

impl<'a> Job<'a> {
    fn new(
        shared: &'a Arc<Shared>,
        options: RunOptions,
        allowed: &'a dyn Fn(&str) -> bool,
        stop: &'a dyn Fn() -> bool,
    ) -> Result<Self, AuthzError> {
        let identities = current(shared).identities.clone();
        if let Some(i) = identities.iter().find(|i| !i.complete()) {
            return Err(AuthzError::Identity(format!(
                "{}: enter its cookie or header values (a project file keeps the names only)",
                i.name
            )));
        }
        Ok(Job {
            shared,
            named: message::named_headers(&identities),
            identities,
            options,
            allowed,
            stop,
            sent: 0,
        })
    }

    fn spent(&self) -> bool {
        (self.stop)() || (self.options.max_requests != 0 && self.sent >= self.options.max_requests)
    }

    /// One request, as written, through the resource pool.
    fn send(&mut self, e: &HistEntry, raw: &[u8]) -> crate::net::Upstream {
        let shared = self.shared;
        let _permit = crate::resource_pool::scan_permits(shared).acquire(shared);
        let ctx = SendContext::capture().as_written();
        let up = if e.https {
            crate::net::send_tls_raw_with(shared, &ctx, &e.host, e.port, raw, None)
        } else {
            crate::net::send_raw_with(shared, &ctx, &e.host, e.port, raw, None)
        };
        self.sent += 1;
        if let Some(resp) = &up.resp {
            crate::resource_pool::run_pool_state(shared).observe(resp);
        }
        // Listed in the Logger; never in HTTP history, so never replayed.
        let mut listed = ctx;
        listed.tool = Some("Authorization");
        crate::net::log_tool_exchange(shared, &listed, &e.host, e.port, e.https, raw, &up);
        up
    }

    /// Why nothing of this request is sent, if so.
    fn refusal(&self, e: &HistEntry, method: &str, url: &str, raw: &[u8]) -> Option<String> {
        if !self.shared.scope.lock().in_scope(url) {
            return Some("out of scope".into());
        }
        if !(self.allowed)(url) {
            return Some("outside the call's scope (pass it in origins)".into());
        }
        let parts = util::parse_http(raw);
        if method == "CONNECT" || util::get_header(&parts.headers, "Upgrade").is_some() {
            return Some("tunnels and protocol upgrades are not replayed".into());
        }
        if !self.options.include_state_changing && !SAFE_METHODS.contains(&method) {
            return Some(format!(
                "{method} may change data and is sent only when state-changing methods are included"
            ));
        }
        if e.host.is_empty() {
            return Some("the item has no host".into());
        }
        None
    }

    fn test(&mut self, e: &HistEntry) -> Row {
        let raw = util::origin_form(&e.req_raw).into_owned();
        let (method, target) = request_target(&raw);
        let url = history_host(e) + &target;
        let refusal = self.refusal(e, &method, &url, &raw);
        let mut notes = Vec::new();
        let mut original = e
            .resp_raw
            .as_deref()
            .map(<[u8]>::to_vec)
            .unwrap_or_default();
        let mut original_request = raw.clone();
        let recorded = message::status(&original);
        if refusal.is_none() && (recorded < 200 || recorded == 304) && !self.spent() {
            original_request = message::request_as_recorded(&raw);
            original = self.send(e, &original_request).resp.unwrap_or_default();
            notes.push("the original was sent again: no usable answer was recorded");
        }
        if message::url_carries_credential(&target) {
            notes.push("the URL seems to carry a credential, which every replay sends");
        }
        if e.https && crate::net::client_cert_rule_for(self.shared, &e.host).is_some() {
            notes.push("a client certificate is set for this host and every replay presents it");
        }
        let who: Vec<Option<Identity>> = self
            .identities
            .iter()
            .cloned()
            .map(Some)
            .chain([None])
            .collect();
        let mut cells = Vec::with_capacity(who.len());
        for identity in who {
            let mut cell = Cell {
                identity: identity
                    .as_ref()
                    .map_or_else(|| NONE_LABEL.to_string(), |i| i.name.clone()),
                anonymous: identity.is_none(),
                ..Cell::default()
            };
            if let Some(why) = &refusal {
                cell.note = why.clone();
            } else if message::status(&original) == 0 {
                cell.verdict = Verdict::Failed;
                cell.note = "the original has no answer to compare with".into();
            } else if self.spent() {
                cell.note = "the run ended first".into();
            } else {
                let request = message::request_as(&raw, identity.as_ref(), &self.named);
                let up = self.send(e, &request);
                let response = up.resp.unwrap_or_default();
                if response.is_empty() {
                    cell.verdict = Verdict::Failed;
                    cell.note = up.error.unwrap_or_else(|| "no response".into());
                } else {
                    let (verdict, alike, why) = message::verdict(&original, &response);
                    cell.verdict = verdict;
                    cell.similarity = alike;
                    cell.note = why.to_string();
                    cell.status = message::status(&response);
                    cell.length = message::body_length(&response);
                }
                cell.exchange = Some(Exchange::new(request, response));
            }
            cells.push(cell);
        }
        Row {
            id: 0,
            history_id: e.id,
            method,
            host: e.host.clone(),
            port: e.port,
            https: e.https,
            url,
            original_status: message::status(&original),
            original_length: message::body_length(&original),
            original: Exchange::new(original_request, original),
            cells,
            note: refusal.unwrap_or_else(|| notes.join("; ")),
            named: self.named.clone(),
        }
    }
}

/// Number the row and its evidence and keep it, unless the section was
/// replaced or cleared since `epoch`.
fn keep(shared: &Shared, epoch: u64, mut row: Row) -> Option<u64> {
    let slot = slot(shared);
    let next = || slot.ids.fetch_add(1, Ordering::SeqCst) + 1;
    row.id = next();
    row.original.id = next();
    row.cells
        .iter_mut()
        .filter_map(|c| c.exchange.as_mut())
        .for_each(|e| e.id = next());
    let id = row.id;
    {
        let mut held = slot.section.lock();
        if slot.epoch.load(Ordering::SeqCst) != epoch {
            return None;
        }
        let rows = &mut Arc::make_mut(&mut held).rows;
        rows.push(Arc::new(row));
        let mut bytes: usize = rows.iter().map(|r| r.size()).sum();
        let mut gone = 0;
        while gone + 1 < rows.len() && (rows.len() - gone > MAX_ROWS || bytes > EVIDENCE_BUDGET) {
            bytes -= rows[gone].size();
            gone += 1;
        }
        rows.drain(..gone);
        slot.revision.fetch_add(1, Ordering::SeqCst);
    }
    shared.wake();
    Some(id)
}

/// Test `items` here and now. `allowed` narrows the project scope; `stop` is
/// asked before every request.
pub fn run(
    shared: &Arc<Shared>,
    items: &[HistEntry],
    options: RunOptions,
    allowed: &dyn Fn(&str) -> bool,
    stop: &dyn Fn() -> bool,
) -> Result<Summary, AuthzError> {
    if items.is_empty() {
        return Err(AuthzError::NothingToRun);
    }
    let mut job = Job::new(shared, options, allowed, stop)?;
    let state = slot(shared);
    let epoch = state.epoch.load(Ordering::SeqCst);
    let mut summary = Summary::default();
    for e in items {
        if job.spent() {
            summary.stopped = true;
            break;
        }
        let row = job.test(e);
        let untouched = row.cells.iter().all(|c| c.verdict == Verdict::Skipped);
        summary.not_sent += usize::from(untouched);
        summary.rows.extend(keep(shared, epoch, row));
        state.done.fetch_add(1, Ordering::SeqCst);
    }
    summary.sent = job.sent;
    Ok(summary)
}

/// A background run's progress.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Progress {
    pub running: bool,
    pub done: usize,
    pub total: usize,
}

pub fn progress(shared: &Shared) -> Progress {
    let state = slot(shared);
    Progress {
        running: state.running.load(Ordering::SeqCst),
        done: state.done.load(Ordering::SeqCst),
        total: state.total.load(Ordering::SeqCst),
    }
}

/// End the background run before its next request.
pub fn cancel(shared: &Shared) {
    slot(shared).stop.store(true, Ordering::SeqCst);
}

/// Test `items` on a worker thread (the desktop). Problems with the
/// identities are reported at once.
pub fn start(
    shared: &Arc<Shared>,
    items: Vec<HistEntry>,
    options: RunOptions,
) -> Result<(), AuthzError> {
    if items.is_empty() {
        return Err(AuthzError::NothingToRun);
    }
    Job::new(shared, options, &everything, &|| false)?;
    let state = slot(shared);
    if state.running.swap(true, Ordering::SeqCst) {
        return Err(AuthzError::Busy);
    }
    state.stop.store(false, Ordering::SeqCst);
    state.done.store(0, Ordering::SeqCst);
    state.total.store(items.len(), Ordering::SeqCst);
    let worker = shared.clone();
    let spawned = util::try_spawn_named("authz-run", move || {
        let state = slot(&worker);
        let stop = || state.stop.load(Ordering::SeqCst);
        if let Err(e) = run(&worker, &items, options, &everything, &stop) {
            webprobe_support::notice::toast(webprobe_support::notice::Level::Warn, e.to_string());
        }
        state.running.store(false, Ordering::SeqCst);
        worker.wake();
    });
    match spawned {
        Ok(_) => Ok(()),
        Err(e) => {
            state.running.store(false, Ordering::SeqCst);
            Err(e.into())
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
