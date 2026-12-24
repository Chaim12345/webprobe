//! Security testing from a saved collection (docs/specs/API-CLIENT-plan.md,
//! phase 5): its requests handed to the scanner with their auth kept fresh,
//! to the authorization matrix with an identity per environment or auth
//! preset, and one variable of a request marked for Intruder.
//!
//! Nothing here sends by a path of its own: requests are built by the
//! runner, the audit keeps its credential with the API scan's session
//! (`api_workbench::session`), the matrix is `authz`'s and the fuzzing is
//! Intruder's.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Instant;

use serde::Deserialize;
use webprobe_support::util;

use crate::api_client::{
    self, Auth, Collection, Environment, Prepared, ProjectApiClient, Reached, Reply, RunError,
    RunRow, Scripting, Selected, all_requests, find_collection, network_reply, pick_environment,
    run_request, script_hosts, scripts, select,
};
use crate::api_workbench::scripts::{ScriptHosts, ScriptRules};
use crate::api_workbench::{
    ApiAuth, ApiRun, ApiVar, ApiWorkspace, Operation, Vars, apply_auth, resolve, session,
};
use crate::authz::{self, HeaderField, Identity};
use crate::net::{HistEntry, Shared};

/// Why requests of a collection could not be handed on.
#[derive(Debug, thiserror::Error)]
pub enum SecurityError {
    #[error(transparent)]
    Collection(#[from] RunError),
    #[error("no request of the selection could be sent: {0}")]
    NothingSent(String),
    #[error("{name}: {why}")]
    Identity { name: String, why: String },
    #[error(
        "the collection sends its API key in the query string, which the matrix cannot take off for the no-credential column"
    )]
    QueryKey,
    #[error(
        "the collection authenticates with the header {0}; give at least one identity so that it is taken off the no-credential request"
    )]
    UnnamedKeyHeader(String),
    #[error(transparent)]
    Authz(#[from] authz::AuthzError),
    #[error("{0}")]
    Request(String),
    #[error("the variable {0} does not appear as text in the request, so it cannot be fuzzed")]
    VariableUnused(String),
}

/// What part of a collection, under which variables.
#[derive(Clone, Debug, Default)]
pub struct Source {
    pub collection: Collection,
    pub environment: Option<Environment>,
    pub folder: Option<String>,
    /// Hosts the user lets the scripts send to, beside the collection's own.
    pub script_hosts: Vec<String>,
}

impl Source {
    /// A collection of the project, by id or name.
    pub fn of(
        section: &ProjectApiClient,
        collection: &str,
        folder: Option<&str>,
        environment: Option<&str>,
    ) -> Result<Source, RunError> {
        Ok(Source {
            collection: find_collection(section, collection)?.clone(),
            environment: pick_environment(section, environment)?,
            folder: folder.map(str::to_string),
            script_hosts: Vec::new(),
        })
    }
}

/// The rules every send of a hand-off keeps.
struct Gate<'a> {
    shared: &'a Shared,
    /// A narrower scope than the project's (an agent call's origins).
    allowed: &'a dyn Fn(&str) -> bool,
    /// The environment's id, which OAuth 2.0 tokens are kept by.
    environment: String,
    /// Hosts the user lets the scripts send to.
    script_hosts: &'a [String],
}

fn environment_id(source: &Source) -> String {
    source
        .environment
        .as_ref()
        .map(|e| e.id.clone())
        .unwrap_or_default()
}

impl Gate<'_> {
    fn refusal(&self, p: &Prepared) -> Option<String> {
        if let Some(why) = api_client::scope_refusal(self.shared, p) {
            return Some(why);
        }
        let url = crate::net::request_url(&p.host, p.port, p.https, &p.raw);
        if !(self.allowed)(&url) {
            return Some("out of scope".into());
        }
        // The exchange is recorded, and audited, against its Host header.
        let parts = util::parse_http(&p.raw);
        let named = util::get_header(&parts.headers, "host").unwrap_or_default();
        let (host, port) = crate::net::split_h_p(&named, if p.https { 443 } else { 80 });
        let bare = |h: &str| h.trim_matches(['[', ']']).to_ascii_lowercase();
        (bare(&host) != bare(&p.host) || port != p.port)
            .then(|| "the Host header names another server than the URL".to_string())
    }
}

fn no_files(_: &str) -> std::io::Result<Vec<u8>> {
    Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
}

/// Run one request through the recorded fetch, giving the exchange back.
fn fetch(
    shared: &Arc<Shared>,
    c: &Collection,
    s: &Selected<'_>,
    vars: &mut Vars,
    gate: &Gate<'_>,
    hosts: &ScriptHosts,
) -> (RunRow, Option<HistEntry>) {
    let mut entry = None;
    let mut sender = |p: &Prepared| {
        let started = Instant::now();
        // An OAuth 2.0 token is written in, so that the recorded exchange
        // (which the scanner and the matrix work from) carries it.
        let mut p = p.clone();
        p.environment.clone_from(&gate.environment);
        let p = match api_client::authorize(shared, &p, &|next| gate.refusal(next)) {
            Ok(p) => p,
            Err(why) => {
                return Reply {
                    error: Some(why.to_string()),
                    ..Reply::default()
                };
            }
        };
        match crate::crawl::fetch_request(shared, p.https, &p.raw) {
            Ok(e) => {
                let response = e
                    .resp_raw
                    .as_deref()
                    .map(<[u8]>::to_vec)
                    .filter(|r| !r.is_empty());
                let error = response.is_none().then(|| "no response".to_string());
                entry = Some(e);
                Reply {
                    response,
                    error,
                    time_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                }
            }
            Err(why) => Reply {
                error: Some(why.to_string()),
                ..Reply::default()
            },
        }
    };
    // What a script sends is not the request's own exchange.
    let send = |p: &Prepared| network_reply(shared, p, &|next| gate.refusal(next));
    let scripting = Scripting {
        rules: ScriptRules::default(),
        hosts: hosts.clone(),
        send: &send,
        refuse: &|p| gate.refusal(p),
    };
    let mut row = run_request(
        c,
        s,
        vars,
        &no_files,
        &|p| gate.refusal(p),
        &mut sender,
        &scripting,
    );
    if row.next.take().is_some() {
        row.notes
            .push("each request is sent in order here: setNextRequest has no effect".into());
    }
    (row, entry)
}

/// The names of the requests that sign in: those whose own post-response
/// script sets a variable the auth of one of `used` refers to.
fn login_names(c: &Collection, used: &[Selected<'_>]) -> BTreeSet<String> {
    let own: Vec<Operation> = all_requests(c)
        .iter()
        .map(|s| Operation {
            name: s.name.clone(),
            post_response_scripts: vec![s.request.post_response_script.clone()],
            ..Operation::default()
        })
        .collect();
    let mut auths: Vec<ApiAuth> = Vec::new();
    for auth in used.iter().filter_map(|s| s.auth(c).to_api_auth()) {
        if !auths.contains(&auth) {
            auths.push(auth);
        }
    }
    auths
        .into_iter()
        .flat_map(|auth| {
            let ws = ApiWorkspace {
                auth,
                ..ApiWorkspace::default()
            };
            session::login_operations(&own, &ws)
        })
        .map(|o| o.name)
        .collect()
}

/// Whether a variable the auth refers to has no value yet.
fn lacks_credential(auth: &Auth, vars: &Vars) -> bool {
    let text = serde_json::to_string(auth).unwrap_or_default();
    api_client::variable_names(&text)
        .iter()
        .any(|n| !n.starts_with('$') && vars.get(n).is_none_or(str::is_empty))
}

/// Send the sign-in requests when an auth that will be used has no value
/// yet, so that their scripts set it.
fn sign_in(
    shared: &Arc<Shared>,
    c: &Collection,
    used: &[Selected<'_>],
    auths: &[Auth],
    vars: &mut Vars,
    gate: &Gate<'_>,
    log: &mut Vec<String>,
) {
    if !auths.iter().any(|a| lacks_credential(a, vars)) {
        return;
    }
    let names = login_names(c, used);
    let hosts = script_hosts(shared, c, vars, gate.script_hosts);
    for s in all_requests(c).iter().filter(|s| names.contains(&s.name)) {
        let (row, _) = fetch(shared, c, s, vars, gate, &hosts);
        match row.error.or(row.skipped) {
            Some(why) => log.push(format!("sign-in {}: {why}", s.name)),
            None => log.push(format!("signed in with {}: {}", s.name, row.status)),
        }
    }
}

/// The requests of a collection, sent once and ready to audit.
#[derive(Default)]
pub struct ScanSet {
    pub entries: Vec<HistEntry>,
    pub rows: Vec<RunRow>,
    pub log: Vec<String>,
}

/// Send each request of the source for its baseline and set up the
/// credential refresh for the audit of them.
pub fn prepare_scan(
    shared: &Arc<Shared>,
    source: &Source,
    allowed: &dyn Fn(&str) -> bool,
    stop: &dyn Fn() -> bool,
) -> Result<ScanSet, SecurityError> {
    let c = &source.collection;
    let selected = select(c, source.folder.as_deref())?;
    if selected.is_empty() {
        return Err(RunError::Empty.into());
    }
    let gate = Gate {
        shared,
        allowed,
        environment: environment_id(source),
        script_hosts: &source.script_hosts,
    };
    let mut vars = api_client::variables(c, source.environment.as_ref());
    let hosts = script_hosts(shared, c, &vars, &source.script_hosts);
    let mut out = ScanSet::default();
    let auths: Vec<Auth> = selected.iter().map(|s| s.auth(c)).collect();
    sign_in(shared, c, &selected, &auths, &mut vars, &gate, &mut out.log);
    // Entries by the auth they were sent with: one session refreshes one.
    let mut groups: Vec<(ApiAuth, Vec<HistEntry>)> = Vec::new();
    let mut scanned = Vec::new();
    for (s, auth) in selected.iter().zip(&auths) {
        if stop() {
            out.log.push("stopped before every request was sent".into());
            break;
        }
        let (row, entry) = fetch(shared, c, s, &mut vars, &gate, &hosts);
        if let Some(why) = row.error.as_ref().or(row.skipped.as_ref()) {
            out.log.push(format!("{}: {why}", s.name));
        }
        out.log
            .extend(row.notes.iter().map(|n| format!("{}: {n}", s.name)));
        if let Some(entry) = entry {
            scanned.push(s.request.id.clone());
            if let Some(auth) = auth.to_api_auth().filter(|a| *a != ApiAuth::None) {
                match groups.iter_mut().find(|(a, _)| *a == auth) {
                    Some((_, list)) => list.push(entry.clone()),
                    None => groups.push((auth, vec![entry.clone()])),
                }
            }
            out.entries.push(entry);
        }
        out.rows.push(row);
    }
    if out.entries.is_empty() {
        return Err(SecurityError::NothingSent(out.log.join("; ")));
    }
    keep_signed_in(shared, c, &selected, groups, &vars, &gate, &mut out.log);
    api_client::mark(shared, &c.id, &scanned, Reached::Scanned);
    Ok(out)
}

/// Install the API scan's session for each auth in use, with the sign-in
/// requests it runs again when the credential has expired.
fn keep_signed_in(
    shared: &Arc<Shared>,
    c: &Collection,
    selected: &[Selected<'_>],
    groups: Vec<(ApiAuth, Vec<HistEntry>)>,
    vars: &Vars,
    gate: &Gate<'_>,
    log: &mut Vec<String>,
) {
    if groups.is_empty() {
        return;
    }
    let owned = |list: Vec<&str>| list.into_iter().map(str::to_string).collect();
    let names = login_names(c, selected);
    let mut login = Vec::new();
    for s in all_requests(c).iter().filter(|s| names.contains(&s.name)) {
        let inherited = api_client::inherited_auth(c, &s.folders);
        let Ok(p) = api_client::prepare(s.request, inherited, vars, &no_files) else {
            continue;
        };
        if let Some(why) = gate.refusal(&p) {
            log.push(format!("sign-in {}: {why}", s.name));
            continue;
        }
        login.push(Operation {
            name: s.name.clone(),
            https: p.https,
            raw: p.raw,
            pre_request_scripts: owned(scripts(c, s, true)),
            post_response_scripts: owned(scripts(c, s, false)),
            auth: s.auth(c).to_api_auth(),
            notes: Vec::new(),
        });
    }
    // The refresh outlives this call, and with it the call's own scope: its
    // scripts keep to the hosts that scope lets through. Without such a scope
    // (it would let a made-up host through) the project's rule holds.
    let own_scope = !(gate.allowed)("https://made-up.invalid/");
    let hosts: BTreeSet<String> = all_requests(c)
        .iter()
        .filter_map(|s| s.request.destination(vars).ok())
        .filter(|(https, host, port)| {
            let scheme = if *https { "https" } else { "http" };
            (gate.allowed)(&format!("{scheme}://{host}:{port}/"))
        })
        .map(|(_, host, _)| host)
        .chain(gate.script_hosts.iter().filter(|_| !own_scope).cloned())
        .collect();
    for (auth, entries) in groups {
        let ws = ApiWorkspace {
            script_hosts: hosts.iter().cloned().collect(),
            only_script_hosts: own_scope,
            auth,
            variables: vars
                .0
                .iter()
                .map(|(name, value)| ApiVar {
                    name: name.clone(),
                    value: value.clone(),
                    enabled: true,
                })
                .collect(),
            ..ApiWorkspace::default()
        };
        let run = ApiRun {
            entries,
            vars: vars.clone(),
            ..ApiRun::default()
        };
        session::install(shared, &login, &ws, &run, &mut |line| log.push(line));
    }
}

/// Where an identity's credential comes from.
#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub enum IdentityFrom {
    /// The collection's auth under an environment, by id or name.
    Environment { environment: String },
    /// A named auth, resolved with the source's environment.
    Preset { auth: Auth },
}

/// One identity of a matrix made from a collection.
#[derive(Clone, Debug, Deserialize)]
pub struct IdentitySpec {
    /// Defaults to the environment's name.
    #[serde(default)]
    pub name: String,
    #[serde(flatten)]
    pub from: IdentityFrom,
}

/// The requests of a collection as the matrix takes them.
#[derive(Default)]
pub struct MatrixInput {
    pub items: Vec<HistEntry>,
    /// The saved requests the matrix will replay.
    pub replayed: Vec<String>,
    pub log: Vec<String>,
}

/// The auth most of the selected requests are sent with: what an
/// environment's identity is made from.
fn main_auth(c: &Collection, selected: &[Selected<'_>]) -> Option<Auth> {
    let mut counts: Vec<(Auth, usize)> = Vec::new();
    for auth in selected.iter().map(|s| s.auth(c)) {
        if auth.to_api_auth().is_none_or(|a| a == ApiAuth::None) {
            continue;
        }
        match counts.iter_mut().find(|(a, _)| *a == auth) {
            Some((_, n)) => *n += 1,
            None => counts.push((auth, 1)),
        }
    }
    // The first of those most used.
    let most = counts.iter().map(|(_, n)| *n).max()?;
    counts.into_iter().find(|(_, n)| *n == most).map(|(a, _)| a)
}

/// The headers or cookies `auth` gives under `vars`.
fn credential(name: &str, auth: &Auth, vars: &Vars) -> Result<Identity, SecurityError> {
    let fail = |why: &str| SecurityError::Identity {
        name: name.to_string(),
        why: why.to_string(),
    };
    let api = auth
        .to_api_auth()
        .filter(|a| *a != ApiAuth::None)
        .ok_or_else(|| fail("there is no auth to take a credential from"))?;
    let raw = apply_auth(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n", &api, vars);
    let parts = util::parse_http(&raw);
    let mut identity = Identity {
        name: name.to_string(),
        ..Identity::default()
    };
    let header = match &api {
        ApiAuth::Cookie { .. } => {
            identity.cookies = util::get_header(&parts.headers, "cookie").unwrap_or_default();
            None
        }
        ApiAuth::ApiKey { in_query: true, .. } => return Err(SecurityError::QueryKey),
        ApiAuth::ApiKey { name, .. } => Some(resolve(name, vars)),
        _ => Some("Authorization".to_string()),
    };
    if let Some(header) = header
        && let Some(value) = util::get_header(&parts.headers, &header)
    {
        identity.headers.push(HeaderField {
            name: header,
            value,
        });
    }
    let values: Vec<&str> = identity
        .headers
        .iter()
        .map(|h| h.value.as_str())
        .chain([identity.cookies.as_str()])
        .collect();
    if values.iter().all(|v| v.trim().is_empty()) {
        return Err(fail("its auth gives no credential"));
    }
    if values.iter().any(|v| v.contains("{{")) {
        return Err(fail("a variable of its auth has no value"));
    }
    // An unset token leaves only the scheme.
    if values.iter().any(|v| v.trim() == "Bearer") {
        return Err(fail("its token is empty"));
    }
    Ok(identity)
}

/// The custom key headers the selection authenticates with, which the matrix
/// would not know for a credential by their names.
fn key_headers(
    c: &Collection,
    selected: &[Selected<'_>],
    vars: &Vars,
) -> Result<BTreeSet<String>, SecurityError> {
    let mut out = BTreeSet::new();
    for s in selected {
        match s.auth(c).to_api_auth() {
            Some(ApiAuth::ApiKey { in_query: true, .. }) => return Err(SecurityError::QueryKey),
            Some(ApiAuth::ApiKey { name, .. }) => {
                let name = resolve(&name, vars);
                if !authz::message::is_credential_header(&name, &BTreeSet::new()) {
                    out.insert(name);
                }
            }
            _ => {}
        }
    }
    Ok(out)
}

/// Make the matrix's identities and items from a collection. Given identities
/// replace the project's; with none, the project's stay as they are. The
/// first identity is the highest privilege: the original answers are its.
pub fn prepare_matrix(
    shared: &Arc<Shared>,
    source: &Source,
    identities: &[IdentitySpec],
    include_state_changing: bool,
    allowed: &dyn Fn(&str) -> bool,
    stop: &dyn Fn() -> bool,
) -> Result<MatrixInput, SecurityError> {
    let c = &source.collection;
    let selected = select(c, source.folder.as_deref())?;
    if selected.is_empty() {
        return Err(RunError::Empty.into());
    }
    let gate = Gate {
        shared,
        allowed,
        environment: environment_id(source),
        script_hosts: &source.script_hosts,
    };
    let section = api_client::current(shared);
    let mut out = MatrixInput::default();
    let mut made = Vec::new();
    // The variables and auth the originals are sent with.
    let mut original: Option<(Vars, Option<Auth>)> = None;
    for spec in identities {
        let (name, environment, preset) = match &spec.from {
            IdentityFrom::Environment { environment } => {
                let env = pick_environment(&section, Some(environment))?;
                let name = match (&spec.name, &env) {
                    (n, Some(e)) if n.is_empty() => e.name.clone(),
                    (n, _) => n.clone(),
                };
                (name, env, None)
            }
            IdentityFrom::Preset { auth } => (
                spec.name.clone(),
                source.environment.clone(),
                Some(auth.clone()),
            ),
        };
        let auth = match preset.clone().or_else(|| main_auth(c, &selected)) {
            Some(auth) => auth,
            None => {
                return Err(SecurityError::Identity {
                    name,
                    why: "the selected requests have no auth; give a preset".into(),
                });
            }
        };
        let mut vars = api_client::variables(c, environment.as_ref());
        sign_in(
            shared,
            c,
            &selected,
            std::slice::from_ref(&auth),
            &mut vars,
            &gate,
            &mut out.log,
        );
        made.push(credential(&name, &auth, &vars)?);
        if original.is_none() {
            original = Some((vars, preset));
        }
    }
    let (mut vars, preset) = match original {
        Some(o) => o,
        None => {
            let mut vars = api_client::variables(c, source.environment.as_ref());
            let auths: Vec<Auth> = selected.iter().map(|s| s.auth(c)).collect();
            sign_in(shared, c, &selected, &auths, &mut vars, &gate, &mut out.log);
            (vars, None)
        }
    };
    let hosts = script_hosts(shared, c, &vars, &source.script_hosts);
    let keys = key_headers(c, &selected, &vars)?;
    let mut identities_now = if made.is_empty() {
        authz::current(shared).identities.clone()
    } else {
        made
    };
    if let Some(first) = keys.iter().next()
        && identities_now.is_empty()
    {
        return Err(SecurityError::UnnamedKeyHeader(first.clone()));
    }
    for identity in &mut identities_now {
        for key in &keys {
            if !identity.remove.iter().any(|r| r.eq_ignore_ascii_case(key)) {
                identity.remove.push(key.clone());
            }
        }
    }
    authz::set_identities(shared, identities_now)?;
    for s in &selected {
        if stop() {
            out.log
                .push("stopped before every request was taken".into());
            break;
        }
        let mut request = s.request.clone();
        if let Some(auth) = &preset {
            request.auth = auth.clone();
        }
        let s = Selected {
            request: &request,
            folders: s.folders.clone(),
            name: s.name.clone(),
        };
        let method = request.method.to_ascii_uppercase();
        let safe = authz::SAFE_METHODS.contains(&method.as_str());
        let entry = if safe || include_state_changing {
            let (row, entry) = fetch(shared, c, &s, &mut vars, &gate, &hosts);
            if let Some(why) = row.error.as_ref().or(row.skipped.as_ref()) {
                out.log.push(format!("{}: {why}", s.name));
            }
            entry
        } else {
            // Not sent; the matrix lists it and says why.
            unsent(shared, c, &s, &vars, &gate, &mut out.log)
        };
        if let Some(entry) = entry {
            let url = crate::net::request_url(&entry.host, entry.port, entry.https, &entry.req_raw);
            if (safe || include_state_changing) && shared.scope.lock().in_scope(&url) {
                out.replayed.push(request.id.clone());
            }
            out.items.push(entry);
        }
    }
    if out.items.is_empty() {
        return Err(SecurityError::NothingSent(out.log.join("; ")));
    }
    if !shared.scope.lock().has_includes() {
        out.log.push(
            "the project has no target scope, and the matrix sends only in-scope requests".into(),
        );
    }
    Ok(out)
}

/// A request as a history item that was never sent.
fn unsent(
    shared: &Shared,
    c: &Collection,
    s: &Selected<'_>,
    vars: &Vars,
    gate: &Gate<'_>,
    log: &mut Vec<String>,
) -> Option<HistEntry> {
    let inherited = api_client::inherited_auth(c, &s.folders);
    let p = match api_client::prepare(s.request, inherited, vars, &no_files) {
        Ok(p) => p,
        Err(e) => {
            log.push(format!("{}: {e}", s.name));
            return None;
        }
    };
    if let Some(why) = gate.refusal(&p) {
        log.push(format!("{}: {why}", s.name));
        return None;
    }
    let parts = util::parse_http(&p.raw);
    Some(HistEntry {
        id: shared
            .ids
            .next_crawl
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst),
        method: parts.method.clone(),
        path: parts.path.clone(),
        host: p.host,
        port: p.port,
        https: p.https,
        req_raw: p.raw.into(),
        ..HistEntry::default()
    })
}

/// A saved request with one of its variables made Intruder's position.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FuzzTarget {
    /// The request with `§` around the variable's value.
    pub template: String,
    pub host: String,
    pub port: u16,
    pub https: bool,
}

/// Stands for the variable while the request is built: letters and digits,
/// so that no encoding changes it.
const FUZZ_MARK: &str = "wpFuzzPosition7Kq2";

/// The request `id` of the source with `variable` marked for Intruder.
pub fn fuzz_template(
    shared: &Arc<Shared>,
    source: &Source,
    id: &str,
    variable: &str,
    allowed: &dyn Fn(&str) -> bool,
) -> Result<FuzzTarget, SecurityError> {
    let c = &source.collection;
    let all = all_requests(c);
    let s = all
        .iter()
        .find(|s| s.request.id == id)
        .ok_or_else(|| SecurityError::Request(format!("the collection has no request {id}")))?;
    let gate = Gate {
        shared,
        allowed,
        environment: environment_id(source),
        script_hosts: &source.script_hosts,
    };
    let mut vars = api_client::variables(c, source.environment.as_ref());
    let auth = s.auth(c);
    let mut log = Vec::new();
    sign_in(
        shared,
        c,
        std::slice::from_ref(s),
        std::slice::from_ref(&auth),
        &mut vars,
        &gate,
        &mut log,
    );
    let base: String = vars
        .get(variable)
        .unwrap_or_default()
        .chars()
        .filter(|c| *c != '\u{a7}')
        .collect();
    vars.set(variable, FUZZ_MARK);
    let inherited = api_client::inherited_auth(c, &s.folders);
    let p = api_client::prepare(s.request, inherited, &vars, &no_files)
        .map_err(|e| SecurityError::Request(e.to_string()))?;
    if p.host.contains(&FUZZ_MARK.to_ascii_lowercase()) || p.host.contains(FUZZ_MARK) {
        return Err(SecurityError::Request(format!(
            "the variable {variable} names the server; fuzz one that is part of the request"
        )));
    }
    if let Some(why) = gate.refusal(&p) {
        return Err(SecurityError::Request(why));
    }
    let mut p = p;
    p.environment.clone_from(&gate.environment);
    let p = api_client::authorize(shared, &p, &|next| gate.refusal(next))
        .map_err(|e| SecurityError::Request(e.to_string()))?;
    let text = String::from_utf8(p.raw)
        .map_err(|_| SecurityError::Request("the request is not text".into()))?;
    if text.contains('\u{a7}') {
        return Err(SecurityError::Request(
            "the request already holds the position mark".into(),
        ));
    }
    if !text.contains(FUZZ_MARK) {
        return Err(SecurityError::VariableUnused(variable.to_string()));
    }
    Ok(FuzzTarget {
        template: text.replace(FUZZ_MARK, &format!("\u{a7}{base}\u{a7}")),
        host: p.host,
        port: p.port,
        https: p.https,
    })
}

/// How far each request of each collection has got, for a tool's answer.
pub fn coverage_counts(
    section: &ProjectApiClient,
    c: &Collection,
) -> BTreeMap<&'static str, usize> {
    let reached: Vec<_> = all_requests(c)
        .iter()
        .map(|s| {
            section
                .coverage
                .get(&api_client::coverage_key(&c.id, &s.request.id))
                .copied()
                .unwrap_or_default()
        })
        .collect();
    BTreeMap::from([
        ("requests", reached.len()),
        ("sent", reached.iter().filter(|r| r.sent).count()),
        ("scanned", reached.iter().filter(|r| r.scanned).count()),
        ("matrix_tested", reached.iter().filter(|r| r.matrix).count()),
    ])
}

#[cfg(test)]
mod tests;
