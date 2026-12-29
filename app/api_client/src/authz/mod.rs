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
//!
//! What a refusal looks like can be said with an expression ([`set_refused_if`]),
//! for an application that refuses with a page of its own and status 200.
//!
//! An identity can also sign itself in and take values from the answers
//! (NX-7, [`values`]): those requests are its own, sent the same way.

use std::collections::{BTreeSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use serde::{Deserialize, Serialize, Serializer};
use serde_json::Value;
use webprobe_session::cookie_jar::CookieJar;
use webprobe_session::history::Which;
use webprobe_support::sync::Mutex;
use webprobe_support::util;

use crate::net::{HistEntry, SendContext, Shared, Upstream, history_host, tool_slot};

mod export;
pub mod follow;
mod live_filter;
pub mod message;
mod params;
mod refusal;
mod replace;
mod values;

pub use export::{Format, export};
pub use live_filter::set_follow_if;
pub use message::{REDACTED, redacted};
use refusal::RefusalRule;
pub use refusal::set_refused_if;
use replace::Replacements;
pub use replace::{MAX_REPLACEMENTS, Part, Replacement};
pub use values::{MAX_RULES, Place, Source, ValueRule};
use values::{Session, Sessions};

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
    #[error("the refusal rule: {0}")]
    RefusalRule(#[from] crate::log_expr::ExprError),
    #[error("the live replay filter: {0}")]
    LiveFilter(crate::log_expr::ExprError),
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
    /// The login, in macro text (`macros.rs`): sent as this identity before
    /// its first replay, and again when its session is judged expired.
    #[serde(default)]
    pub login: String,
    /// Keep the login's credentials in the project file. Off unless asked.
    #[serde(default)]
    pub keep_login: bool,
    /// An environment variable holding the login, for a project that does
    /// not keep it.
    #[serde(default)]
    pub login_env: String,
    /// Text in a response that means the session is over; empty means a
    /// status of 401.
    #[serde(default)]
    pub expired_if: String,
    /// What to take from the answers, or to set, and put into the replays.
    #[serde(default)]
    pub rules: Vec<ValueRule>,
    /// Parameters to take out of its replays: query, form and JSON. They are
    /// taken out of the no-credential request as well.
    #[serde(default)]
    pub remove_params: Vec<String>,
    /// Match and replace in its replays, after the parameters and before the
    /// values taken from answers are put in.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub replace: Vec<Replacement>,
    /// What a refusal looks like for this identity, beside the matrix's own
    /// rule ([`ProjectAuthz::refused_if`]).
    #[serde(default)]
    pub refused_if: String,
}

impl Identity {
    /// Whether every credential it names has a value. A project file keeps
    /// the names only.
    fn complete(&self) -> bool {
        // A changed parameter alone is none: a saved identity whose cookie is
        // gone would then be sent with no session, and look refused.
        let secret = self.rules.iter().any(ValueRule::is_secret);
        (!self.cookies.trim().is_empty() || !self.headers.is_empty() || self.signs_in() || secret)
            && self.headers.iter().all(|h| !h.value.trim().is_empty())
            && !(self.rules.iter()).any(|r| r.is_secret() && r.expr.is_empty())
            && !self.replace.iter().any(Replacement::is_blanked)
    }

    /// Whether its fixed parameters are all it has to show who it is.
    fn only_parameters(&self) -> bool {
        self.cookies.trim().is_empty()
            && self.headers.is_empty()
            && !self.dynamic()
            && self.replace.iter().all(|r| r.secrets().is_empty())
    }

    /// Whether it has a login to run.
    fn signs_in(&self) -> bool {
        !self.login.trim().is_empty() || !self.login_env.trim().is_empty()
    }

    /// Whether it takes anything from the application during a run.
    fn dynamic(&self) -> bool {
        self.signs_in() || self.rules.iter().any(ValueRule::reads)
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
#[serde(from = "LoadedAuthz")]
pub struct ProjectAuthz {
    pub identities: Vec<Identity>,
    /// An expression (`log_expr`) true of an answer that refuses access;
    /// empty for none.
    pub refused_if: String,
    /// An expression true of the proxied requests live replay takes; empty
    /// for all but the parts of a page (`live_filter`).
    pub follow_if: String,
    pub rows: Vec<Arc<Row>>,
}

/// A rule with a fixed value as a project file has it: beside the identities
/// and not among their rules. A WebProbe that does not know this kind of rule
/// could not open the project otherwise.
#[derive(Serialize, Deserialize)]
struct FixedValue {
    identity: String,
    rule: ValueRule,
}

/// The section as a project file has it.
#[derive(Deserialize)]
#[serde(default)]
#[derive(Default)]
struct LoadedAuthz {
    identities: Vec<Identity>,
    fixed_values: Vec<FixedValue>,
    refused_if: String,
    follow_if: String,
    rows: Vec<Row>,
}

impl From<LoadedAuthz> for ProjectAuthz {
    fn from(mut loaded: LoadedAuthz) -> Self {
        for fixed in loaded.fixed_values {
            let mut owner = loaded.identities.iter_mut();
            if let Some(owner) = owner.find(|i| i.name == fixed.identity) {
                owner.rules.push(fixed.rule);
            }
        }
        ProjectAuthz {
            identities: loaded.identities,
            refused_if: loaded.refused_if,
            follow_if: loaded.follow_if,
            rows: loaded.rows.into_iter().map(Arc::new).collect(),
        }
    }
}

impl Serialize for ProjectAuthz {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Saved<'a> {
            identities: Vec<Identity>,
            #[serde(skip_serializing_if = "Vec::is_empty")]
            fixed_values: Vec<FixedValue>,
            refused_if: &'a str,
            #[serde(skip_serializing_if = "str::is_empty")]
            follow_if: &'a str,
            rows: Vec<Row>,
        }
        let hide = |e: &mut Exchange, named: &BTreeSet<String>| {
            e.request = redacted(&e.request, named).into();
            if !e.response.is_empty() {
                e.response = redacted(&e.response, named).into();
            }
        };
        let mut identities = self.identities.clone();
        let mut fixed_values = Vec::new();
        for i in &mut identities {
            i.cookies.clear();
            i.headers.iter_mut().for_each(|h| h.value.clear());
            if !i.keep_login && !i.login.trim().is_empty() {
                i.login = values::redacted_login(&i.login);
            }
            for rule in i.rules.iter_mut().filter(|r| r.is_secret()) {
                rule.expr.clear();
            }
            for rule in i.replace.iter_mut().filter(|r| !r.secrets().is_empty()) {
                rule.with = REDACTED.to_string();
            }
            for rule in i.rules.extract_if(.., |r| !r.reads()) {
                let identity = i.name.clone();
                fixed_values.push(FixedValue { identity, rule });
            }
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
        Saved {
            identities,
            fixed_values,
            refused_if: &self.refused_if,
            follow_if: &self.follow_if,
            rows,
        }
        .serialize(s)
    }
}

impl ProjectAuthz {
    pub fn is_empty(&self) -> bool {
        self.identities.is_empty()
            && self.refused_if.is_empty()
            && self.follow_if.is_empty()
            && self.rows.is_empty()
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
    /// What an agent's call switched it on with: a narrower scope than the
    /// project's, and its own word on state-changing methods.
    grant: Option<follow::Grant>,
    /// The generation whose worker is testing an item now.
    busy: Option<u64>,
    /// Which worker thread is the current one.
    generation: u64,
    queue: VecDeque<HistEntry>,
    dropped: usize,
    /// Requests the filter left out.
    filtered: usize,
    cursor: webprobe_session::history::Cursor,
    /// History loads seen: a loaded project is not replayed.
    seen_id: u64,
    /// The identities' sessions, so that each followed request does not sign
    /// in again.
    sessions: Sessions,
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
        follow.include_state_changing = false;
        follow.grant = None;
        follow.generation += 1;
        follow.queue.clear();
        follow.sessions = Sessions::default();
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
        if i.rules.len() > MAX_RULES {
            return fail(format!("{name}: {MAX_RULES} rules at most"));
        }
        let mut rules = BTreeSet::new();
        for rule in &i.rules {
            if let Some(why) = rule.problem() {
                return fail(format!("{name}: {why}"));
            }
            if !rules.insert(rule.name.trim()) {
                return fail(format!("{name}: two rules are called {}", rule.name));
            }
        }
        if i.remove_params.iter().any(|p| p.trim().is_empty()) {
            return fail(format!("{name}: a parameter to remove has no name"));
        }
        if let Err(why) = Replacements::parse(&i.replace) {
            return fail(format!("{name}: {why}"));
        }
        RefusalRule::of_identity(i)?;
        let var = i.login_env.trim();
        if !var.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return fail(format!(
                "{name}: {var:?} is not an environment variable name"
            ));
        }
        if !i.login.trim().is_empty() && crate::macros::parse(&i.login).is_empty() {
            return fail(format!("{name}: the login holds no request"));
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

/// Whether a replay could start now: every identity has its values and the
/// rules can be read.
pub fn check_ready(shared: &Arc<Shared>) -> Result<(), AuthzError> {
    Job::new(shared, RunOptions::default(), &everything, &|| false).map(drop)
}

/// The request of history item `id` as a login step.
pub fn login_step_from_history(shared: &Shared, id: u64) -> Result<String, AuthzError> {
    let e = shared.history.get(id).ok_or(AuthzError::NoItem(id))?;
    let raw = util::origin_form(&e.req_raw);
    Ok(crate::macros::step_text(&raw, e.https, &[]))
}

/// [`parse_identities`] where an identity may also name its login as
/// `login_item`, a history id.
pub fn parse_identities_for(shared: &Shared, value: &Value) -> Result<Vec<Identity>, AuthzError> {
    let mut value = value.clone();
    for row in value.as_array_mut().into_iter().flatten() {
        if let Some(id) = row.get("login_item").and_then(Value::as_u64) {
            let step = login_step_from_history(shared, id)?;
            row["login"] = Value::from(step);
        }
    }
    parse_identities(&value)
}

/// Identities from JSON (tool arguments, a headless file): an array of
/// `{name, cookies, headers, remove, login, keep_login, login_env,
/// expired_if, rules, remove_params, replace, refused_if}`, a header being `{name, value}` or
/// `"Name: value"` and a rule `{name, from, expr, into, field, format}`.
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
            login: text("login").to_string(),
            keep_login: row.get("keep_login").and_then(Value::as_bool) == Some(true),
            login_env: text("login_env").trim().to_string(),
            expired_if: text("expired_if").to_string(),
            refused_if: text("refused_if").trim().to_string(),
            ..Identity::default()
        };
        for rule in row
            .get("rules")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let rule = serde_json::from_value(rule.clone()).map_err(|_| {
                bad("a rule is {name, from: header|cookie|regex|json|field|fixed, expr, into: cookie|header|parameter|placeholder, field, format}")
            })?;
            identity.rules.push(rule);
        }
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
        for rule in (row.get("replace").and_then(Value::as_array))
            .into_iter()
            .flatten()
        {
            let rule = serde_json::from_value(rule.clone())
                .map_err(|_| bad("a replacement is {part: url|header|body, find, with}"))?;
            identity.replace.push(rule);
        }
        for (key, into, why) in [
            ("remove", &mut identity.remove, "remove lists header names"),
            (
                "remove_params",
                &mut identity.remove_params,
                "remove_params lists parameter names",
            ),
        ] {
            let names = row.get(key).and_then(Value::as_array);
            for name in names.into_iter().flatten() {
                let name = name.as_str().ok_or_else(|| bad(why))?;
                into.push(name.trim().to_string());
            }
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
    let on_origin =
        |e: &webprobe_session::history::Row| history_host(e).eq_ignore_ascii_case(&origin);
    let crawled = shared.crawl.items.select(Which::All, on_origin);
    let proxied = shared.history.select(Which::Proxied, on_origin);
    for e in crawled.into_iter().chain(proxied) {
        let raw = util::origin_form(&e.req_raw);
        let (method, target) = request_target(&raw);
        if util::path_in_branch(&target, path) {
            latest.insert((target, method), e);
        }
    }
    Ok(latest.into_values().map(Arc::unwrap_or_clone).collect())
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

/// What one replay sent and got back.
struct Sent {
    request: Vec<u8>,
    response: Vec<u8>,
    error: Option<String>,
    /// A rule that had no value to put in.
    missing: Option<String>,
    /// Why a refusal of it proves nothing.
    unproven: Option<String>,
    /// Parameters were taken out of the request nobody is signed in with.
    cut: bool,
}

/// Why a replay was not sent.
enum NotSent {
    Ended,
    NoSession(String),
    /// Its replacements made a request that may not be sent.
    Unfit(String),
}

/// One run or one followed item: what every replay shares.
struct Job<'a> {
    shared: &'a Arc<Shared>,
    identities: Vec<Identity>,
    /// The login of each identity, in the same order.
    logins: Vec<Option<String>>,
    sessions: Sessions,
    named: BTreeSet<String>,
    refusal: Option<Arc<RefusalRule>>,
    /// The refusal rule of each identity, in the same order.
    own_refusal: Arc<[Option<RefusalRule>]>,
    /// The replacements of each identity, in the same order.
    replacements: Vec<Replacements>,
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
        let section = current(shared);
        let refusal = RefusalRule::parse(&section.refused_if)?.map(Arc::new);
        let identities = section.identities.clone();
        if let Some(i) = identities.iter().find(|i| !i.complete()) {
            return Err(AuthzError::Identity(format!(
                "{}: enter its cookie, header, secret parameter and secret replacement values (a project file keeps the names only)",
                i.name
            )));
        }
        let own = identities.iter().map(RefusalRule::of_identity);
        let own_refusal = own.collect::<Result<Arc<[_]>, _>>()?;
        let replacements = identities.iter().map(|i| Replacements::parse(&i.replace));
        let replacements = replacements
            .collect::<Result<Vec<_>, _>>()
            .map_err(|why| AuthzError::Identity(why.to_string()))?;
        let env = |name: &str| std::env::var(name).ok();
        let logins = identities
            .iter()
            .map(|i| values::login_script(i, &env))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Job {
            shared,
            logins,
            sessions: Sessions {
                revision: identities_revision(shared),
                ..Sessions::default()
            },
            named: message::named_headers(&identities),
            identities,
            refusal,
            own_refusal,
            replacements,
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
    fn exchange(&mut self, host: &str, port: u16, https: bool, raw: &[u8]) -> Upstream {
        let shared = self.shared;
        let _permit = crate::resource_pool::scan_permits(shared).acquire(shared);
        let ctx = SendContext::capture().as_written();
        let up = if https {
            crate::net::send_tls_raw_with(shared, &ctx, host, port, raw, None)
        } else {
            crate::net::send_raw_with(shared, &ctx, host, port, raw, None)
        };
        self.sent += 1;
        if let Some(resp) = &up.resp {
            crate::resource_pool::run_pool_state(shared).observe(resp);
        }
        up
    }

    /// Listed in the Logger; never in HTTP history, so never replayed.
    /// `request` and `up` are what may be shown, not what was sent.
    fn list(&self, host: &str, port: u16, https: bool, request: &[u8], up: &Upstream) {
        let mut listed = SendContext::capture().as_written();
        listed.tool = Some("Authorization");
        crate::net::log_tool_exchange(self.shared, &listed, host, port, https, request, up);
    }

    /// [`Self::list`] with every session value taken out.
    fn list_scrubbed(&self, e: &HistEntry, request: &[u8], mut up: Upstream) -> Upstream {
        let answer = up.resp.take();
        up.resp = answer.as_deref().map(|r| self.sessions.scrub(r));
        let request = self.sessions.scrub(request);
        self.list(&e.host, e.port, e.https, &request, &up);
        up.resp = answer;
        up
    }

    fn session(&mut self, name: &str) -> &mut Session {
        self.sessions.by_name.entry(name.to_string()).or_default()
    }

    /// Run the identity's login in a jar of its own and take the rules'
    /// values from its answers. A login that failed is not tried again.
    fn log_in(&mut self, identity: &Identity, script: &str) -> Result<(), NotSent> {
        if let Some(why) = &self.session(&identity.name).failed {
            return Err(NotSent::NoSession(why.clone()));
        }
        if self.spent() {
            return Err(NotSent::Ended);
        }
        self.session(&identity.name).reset();
        let steps = values::login_steps(identity, script);
        let jar = Mutex::new(CookieJar::default());
        let mut why = None;
        let mut ended = false;
        let (results, _) =
            crate::net::run_macro_steps(&steps, &jar, &mut |host, port, https, request| {
                let origin = history_host(&HistEntry {
                    host: host.to_string(),
                    port,
                    https,
                    ..HistEntry::default()
                });
                let url = origin + &request_target(request).1;
                if !self.shared.scope.lock().in_scope(&url) || !(self.allowed)(&url) {
                    why = Some("a login request is out of scope".to_string());
                    return None;
                }
                if self.spent() {
                    ended = true;
                    return None;
                }
                let mut up = self.exchange(host, port, https, request);
                let answer = up.resp.take();
                why = up.error.clone();
                up.resp = answer.as_deref().map(values::redacted_answer);
                let shown = values::redacted_login_request(request);
                self.list(host, port, https, &shown, &up);
                answer
            });
        if ended {
            return Err(NotSent::Ended);
        }
        let status = results
            .last()
            .and_then(|r| r.response.as_deref())
            .map_or(0, message::status);
        let complete = !steps.is_empty() && results.len() == steps.len();
        let session = self.session(&identity.name);
        session.jar = jar.lock().clone();
        session.note_cookies();
        if !complete || status == 0 || status >= 400 {
            let why = if status >= 400 {
                format!("the login was answered {status}")
            } else {
                why.unwrap_or_else(|| "the login got no answer".into())
            };
            session.failed = Some(why.clone());
            return Err(NotSent::NoSession(why));
        }
        for response in results.iter().filter_map(|r| r.response.as_deref()) {
            session.learn(&identity.rules, response);
        }
        session.logged_in = true;
        Ok(())
    }

    /// Send one replay of a signed-in identity and learn from the answer.
    fn send_in_session(
        &mut self,
        identity: &Identity,
        e: &HistEntry,
        base: &[u8],
    ) -> (Vec<u8>, Upstream) {
        let request = self
            .session(&identity.name)
            .apply(&identity.rules, base, &e.host, e.https);
        let up = self.exchange(&e.host, e.port, e.https, &request);
        if let Some(response) = &up.resp
            && !values::expired(identity, response)
        {
            let path = util::parse_http(&request).path;
            let session = self.session(&identity.name);
            session
                .jar
                .update_from_response(&e.host, &path, response, util::now_secs());
            session.note_cookies();
            session.learn(&identity.rules, response);
        }
        let up = self.list_scrubbed(e, &request, up);
        (request, up)
    }

    /// The URL of a replay made from `raw` must be in scope as well when a
    /// rule changed it: the check before saw the original one.
    fn check_url(&self, e: &HistEntry, raw: &[u8], request: &[u8]) -> Result<(), NotSent> {
        let after = request_target(request).1;
        if after != request_target(raw).1 {
            let url = history_host(e) + &after;
            if !self.shared.scope.lock().in_scope(&url) || !(self.allowed)(&url) {
                return Err(NotSent::Unfit("the changed URL is out of scope".into()));
            }
        }
        Ok(())
    }

    /// The request of identity `who` (nobody with `None`), signing in first
    /// and once more when the answer says the session is over.
    fn replay(&mut self, who: Option<usize>, e: &HistEntry, raw: &[u8]) -> Result<Sent, NotSent> {
        let identity = who.map(|i| self.identities[i].clone());
        let base = message::request_as(raw, identity.as_ref(), &self.named);
        let mut unproven = None;
        let mut cut = false;
        let base = match &identity {
            Some(identity) => {
                self.session(&identity.name).note_secrets(identity);
                let (base, unplaced) = values::shaped(identity, base);
                let secrets = identity.rules.iter().filter(|r| r.is_secret()).count();
                if secrets > 0 && unplaced.len() == secrets && identity.only_parameters() {
                    unproven = Some(format!(
                        "the request has no place for {}, so it went without a credential and the refusal proves nothing",
                        unplaced.join(", ")
                    ));
                }
                base
            }
            None => {
                let names = self.identities.iter().flat_map(|i| &i.remove_params);
                let nobody = Identity {
                    remove_params: names.cloned().collect(),
                    ..Identity::default()
                };
                let (shaped, _) = values::shaped(&nobody, base.clone());
                cut = shaped != base;
                shaped
            }
        };
        let base = match who {
            Some(i) => {
                (self.replacements[i].apply(base)).map_err(|why| NotSent::Unfit(why.to_string()))?
            }
            None => base,
        };
        self.check_url(e, raw, &base)?;
        let Some(identity) = identity.filter(Identity::dynamic) else {
            let up = self.exchange(&e.host, e.port, e.https, &base);
            let up = self.list_scrubbed(e, &base, up);
            return Ok(Sent {
                request: base,
                response: up.resp.unwrap_or_default(),
                error: up.error,
                missing: None,
                unproven,
                cut,
            });
        };
        let script = who.and_then(|i| self.logins[i].clone());
        if let Some(script) = &script
            && !self.session(&identity.name).logged_in
        {
            self.log_in(&identity, script)?;
        }
        let (mut request, mut up) = self.send_in_session(&identity, e, &base);
        if let Some(script) = &script
            && let Some(response) = &up.resp
        {
            if !values::expired(&identity, response) {
                self.session(&identity.name).vain = false;
            } else if !self.session(&identity.name).vain && !self.spent() {
                self.log_in(&identity, script)?;
                (request, up) = self.send_in_session(&identity, e, &base);
                let still = up
                    .resp
                    .as_deref()
                    .is_some_and(|r| values::expired(&identity, r));
                self.session(&identity.name).vain = still;
            }
        }
        let missing = self
            .session(&identity.name)
            .missing(&identity.rules)
            .map(str::to_string);
        Ok(Sent {
            request,
            response: up.resp.unwrap_or_default(),
            error: up.error,
            missing,
            unproven,
            cut,
        })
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
            let up = self.exchange(&e.host, e.port, e.https, &original_request);
            let up = self.list_scrubbed(e, &original_request, up);
            original = up.resp.unwrap_or_default();
            notes.push("the original was sent again: no usable answer was recorded");
        }
        if message::url_carries_credential(&target) {
            notes.push("the URL seems to carry a credential, which every replay sends");
        }
        if e.https && crate::net::client_cert_rule_for(self.shared, &e.host).is_some() {
            notes.push("a client certificate is set for this host and every replay presents it");
        }
        let who: Vec<Option<usize>> = (0..self.identities.len()).map(Some).chain([None]).collect();
        let expected = values::masked(&original, &self.identities);
        let rule = self.refusal.clone();
        let rule = rule
            .as_ref()
            .map(|r| r.beside(e, &original_request, &original));
        let own_rules = self.own_refusal.clone();
        let shapes =
            |i: &Identity| !i.remove_params.is_empty() || i.rules.iter().any(|r| !r.reads());
        if params::is_multipart(&raw) && self.identities.iter().any(shapes) {
            notes.push("the body is multipart: parameters are set and removed in the URL only");
        }
        let mut cells = Vec::with_capacity(who.len());
        // Kept whole until every value of the row is known and taken out.
        let mut evidence = Vec::with_capacity(who.len());
        for who in who {
            let identity = who.map(|i| &self.identities[i]);
            let mut cell = Cell {
                identity: identity.map_or_else(|| NONE_LABEL.to_string(), |i| i.name.clone()),
                anonymous: identity.is_none(),
                ..Cell::default()
            };
            // The CSRF token this identity would need and has nothing for.
            let token = identity
                .filter(|_| !SAFE_METHODS.contains(&method.as_str()))
                .and_then(|i| message::unsupplied_token(&raw, i));
            let mut kept = None;
            if let Some(why) = &refusal {
                cell.note = why.clone();
            } else if message::status(&original) == 0 {
                cell.verdict = Verdict::Failed;
                cell.note = "the original has no answer to compare with".into();
            } else if self.spent() {
                cell.note = "the run ended first".into();
            } else {
                match self.replay(who, e, &raw) {
                    Err(NotSent::Ended) => cell.note = "the run ended first".into(),
                    Err(NotSent::Unfit(why)) => cell.note = format!("not sent: {why}"),
                    Err(NotSent::NoSession(why)) => {
                        cell.verdict = Verdict::Failed;
                        cell.note = format!("not sent, no session: {why}");
                    }
                    Ok(sent) => {
                        if sent.response.is_empty() {
                            cell.verdict = Verdict::Failed;
                            cell.note = sent.error.unwrap_or_else(|| "no response".into());
                        } else {
                            let answer = values::masked(&sent.response, &self.identities);
                            let (verdict, alike, why) = message::verdict(&expected, &answer);
                            let (verdict, by_rule) = match &rule {
                                Some(rule) => rule.judge(verdict, &sent.request, &sent.response),
                                None => (verdict, ""),
                            };
                            let own = who.and_then(|i| own_rules[i].as_ref());
                            let (verdict, by_own) = match own {
                                Some(own) => own.beside(e, &original_request, &original).judge(
                                    verdict,
                                    &sent.request,
                                    &sent.response,
                                ),
                                None => (verdict, ""),
                            };
                            cell.verdict = verdict;
                            cell.similarity = alike;
                            cell.status = message::status(&sent.response);
                            cell.length = message::body_length(&sent.response);
                            let mut said = Vec::new();
                            let reasons =
                                [why, by_rule, by_own].into_iter().filter(|r| !r.is_empty());
                            said.extend(reasons.map(str::to_string));
                            if verdict == Verdict::Refused {
                                if let Some(rule) = &sent.missing {
                                    cell.verdict = Verdict::Different;
                                    said.push(format!(
                                        "the rule {rule} found no value, so the refusal proves nothing"
                                    ));
                                }
                                if let Some(why) = sent.unproven {
                                    cell.verdict = Verdict::Different;
                                    said.push(why);
                                }
                                if sent.cut {
                                    said.push("sent without the parameters the identities take out, which can be the reason".into());
                                }
                                if let Some(field) = &token {
                                    said.push(format!(
                                        "the request carries the CSRF token {field} and this identity has no rule for it"
                                    ));
                                }
                            }
                            cell.note = said.join("; ");
                        }
                        kept = Some((sent.request, sent.response));
                    }
                }
            }
            cells.push(cell);
            evidence.push(kept);
        }
        for (cell, kept) in cells.iter_mut().zip(evidence) {
            cell.exchange = kept.map(|(request, response)| {
                Exchange::new(
                    self.sessions.scrub(&request),
                    self.sessions.scrub(&response),
                )
            });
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
            original: Exchange::new(
                self.sessions.scrub(&original_request),
                self.sessions.scrub(&original),
            ),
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

/// Holds the background run's place; dropped however the run ends, a panic
/// included.
struct Claim(Arc<Shared>);

impl Drop for Claim {
    fn drop(&mut self) {
        slot(&self.0).running.store(false, Ordering::SeqCst);
        self.0.wake();
    }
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
    check_ready(shared)?;
    let state = slot(shared);
    if state.running.swap(true, Ordering::SeqCst) {
        return Err(AuthzError::Busy);
    }
    let claim = Claim(shared.clone());
    state.stop.store(false, Ordering::SeqCst);
    state.done.store(0, Ordering::SeqCst);
    state.total.store(items.len(), Ordering::SeqCst);
    let worker = shared.clone();
    // Without a thread the closure is dropped, and the claim with it.
    util::try_spawn_named("authz-run", move || {
        let _claim = claim;
        let state = slot(&worker);
        let stop = || state.stop.load(Ordering::SeqCst);
        if let Err(e) = run(&worker, &items, options, &everything, &stop) {
            webprobe_support::notice::toast(webprobe_support::notice::Level::Warn, e.to_string());
        }
    })?;
    Ok(())
}

#[cfg(any(test, feature = "test-support"))]
pub mod login_site_tests;
#[cfg(test)]
mod session_tests;
#[cfg(any(test, feature = "test-support"))]
pub mod site_tests;
#[cfg(test)]
mod tests;
