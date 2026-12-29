//! Keeping an API scan's credential fresh while the audit runs.
//!
//! The audit starts from the requests the workbench sent, each carrying
//! the credential the workspace's auth gave at the time (a token a login
//! script handed on, say). An [`ApiSession`] is installed for the audit
//! (`net::set_api_session`):
//!
//! - a scanner request that carries a credential this session issued gets
//!   the current one before it is sent; one that carries no credential, or
//!   a credential the session never issued (a check that removed or forged
//!   it), is left alone;
//! - a response with one of the refresh statuses (401 unless the workspace
//!   says otherwise) to a request that carried the current credential runs
//!   the login operations again, and the request is sent once more with
//!   the new credential. An endpoint that still refuses the new credential
//!   refuses for another reason: it is not refreshed for again, so it costs
//!   one login. A login that gives the same credential back, or a refusal
//!   less than [`MIN_GAP`] after a refresh, does not log in again;
//! - with `every_secs`, the session also logs in again (or re-signs a JWT)
//!   that often.
//!
//! Only the workspace's auth is managed: a header (`Authorization`, an API
//! key header) or the cookies of a cookie auth. An API key in the query
//! string is not refreshed.

use super::scripts::{Answer, REFRESH_TIME, ScriptHosts, ScriptRules, TestOutcome};
use super::sending::{script_hosts, with_port};
use super::{
    ApiAuth, ApiWorkspace, Operation, Vars, after_within, apply_auth, enabled, prepare_within,
    resolve,
};
use std::collections::HashSet;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};
use webprobe_support::sync::Mutex;
use webprobe_support::util;

/// A refused request this soon after a refresh does not log in again.
pub const MIN_GAP: Duration = Duration::from_secs(1);

/// At most this many logins in one audit.
pub const MAX_REFRESHES: u32 = 200;

/// The variable names `{{name}}` an auth's values use.
fn auth_vars(auth: &ApiAuth) -> Vec<String> {
    let fields: Vec<&str> = match auth {
        ApiAuth::None => vec![],
        ApiAuth::Bearer { token } => vec![token],
        ApiAuth::Basic { username, password } => vec![username, password],
        ApiAuth::ApiKey { name, value, .. } => vec![name, value],
        ApiAuth::Jwt {
            secret, payload, ..
        } => vec![secret, payload],
        ApiAuth::Cookie { cookies } => vec![cookies],
    };
    let mut out = Vec::new();
    for f in fields {
        let mut rest = f;
        while let Some(i) = rest.find("{{") {
            rest = &rest[i + 2..];
            let Some(j) = rest.find("}}") else { break };
            let name = rest[..j].trim();
            if !name.is_empty() && !name.starts_with('$') && !out.iter().any(|o| o == name) {
                out.push(name.to_string());
            }
            rest = &rest[j + 2..];
        }
    }
    out
}

/// Whether a script sets the variable `name` (`pm.environment.set("name"`,
/// `pm.variables.set('name'`, `pm.collectionVariables.set(`...).
fn script_sets(script: &str, name: &str) -> bool {
    ["\"", "'", "`"].iter().any(|q| {
        let needle = format!("{q}{name}{q}");
        script
            .match_indices(".set(")
            .any(|(i, _)| script[i + 5..].trim_start().starts_with(needle.as_str()))
    })
}

/// The operations that log in again: those the workspace names, else
/// those whose own post-response script sets a variable the auth uses.
pub fn login_operations(ops: &[Operation], ws: &ApiWorkspace) -> Vec<Operation> {
    let usable: Vec<&Operation> = enabled(ops, ws).collect();
    if !ws.session.operations.is_empty() {
        return usable
            .into_iter()
            .filter(|o| ws.session.operations.contains(&o.name))
            .cloned()
            .collect();
    }
    let names = auth_vars(&ws.auth);
    usable
        .into_iter()
        .filter(|o| {
            names
                .iter()
                .any(|n| o.post_response_scripts.iter().any(|s| script_sets(s, n)))
        })
        .cloned()
        .collect()
}

/// The credential the auth gives now: header name (lowercase) to value,
/// and for a cookie auth `cookie:<name>` to the cookie's value.
fn credential(auth: &ApiAuth, vars: &Vars) -> Vec<(String, String)> {
    let base = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n";
    let raw = apply_auth(base, auth, vars);
    let p = util::parse_http(&raw);
    match auth {
        ApiAuth::Cookie { cookies } => resolve(cookies, vars)
            .split(';')
            .filter_map(|c| {
                let (k, v) = c.split_once('=')?;
                Some((format!("cookie:{}", k.trim()), v.trim().to_string()))
            })
            .collect(),
        ApiAuth::ApiKey {
            name,
            in_query: false,
            ..
        } => {
            let name = resolve(name, vars);
            util::get_header(&p.headers, &name)
                .map(|v| vec![(name.to_ascii_lowercase(), v)])
                .unwrap_or_default()
        }
        ApiAuth::Bearer { .. } | ApiAuth::Basic { .. } | ApiAuth::Jwt { .. } => {
            util::get_header(&p.headers, "authorization")
                .map(|v| vec![("authorization".to_string(), v)])
                .unwrap_or_default()
        }
        _ => Vec::new(),
    }
}

fn request_cookie(raw: &[u8], name: &str) -> Option<String> {
    let p = util::parse_http(raw);
    util::get_header(&p.headers, "cookie")?
        .split(';')
        .find_map(|c| {
            let (k, v) = c.split_once('=')?;
            (k.trim() == name).then(|| v.trim().to_string())
        })
}

/// The value the request carries for one credential key.
fn carried(raw: &[u8], key: &str) -> Option<String> {
    match key.strip_prefix("cookie:") {
        Some(name) => request_cookie(raw, name),
        None => util::get_header(&util::parse_http(raw).headers, key),
    }
}

fn with_value(raw: &[u8], key: &str, value: &str) -> Vec<u8> {
    match key.strip_prefix("cookie:") {
        Some(name) => crate::net::set_request_cookie(raw, name, value),
        None => {
            // Keep the request's own spelling of the header name.
            let p = util::parse_http(raw);
            let name = p
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(key))
                .map_or(key, |(k, _)| k.as_str());
            util::replace_or_add_header(raw, name, value)
        }
    }
}

struct State {
    vars: Vars,
    current: Vec<(String, String)>,
    issued: HashSet<(String, String)>,
    last_refresh: Instant,
    refreshes: u32,
    /// Endpoints (method and path) that refused a fresh credential.
    refused: HashSet<String>,
}

/// A request's method and path, without the query.
fn endpoint(raw: &[u8]) -> String {
    let p = util::parse_http(raw);
    let mut first = p.first.split_whitespace();
    let method = first.next().unwrap_or("");
    let target = first.next().unwrap_or("");
    format!("{method} {}", target.split('?').next().unwrap_or(""))
}

/// One API scan's session: see the module documentation.
pub struct ApiSession {
    shared: Weak<crate::net::Shared>,
    ws: ApiWorkspace,
    login: Vec<Operation>,
    hosts: Vec<String>,
    /// Where the login scripts may send.
    script_hosts: ScriptHosts,
    statuses: Vec<u16>,
    state: Mutex<State>,
    /// Held while logging in, so one refused request logs in and the
    /// others wait for its credential.
    refreshing: Mutex<()>,
}

impl ApiSession {
    /// The session for an audit of `ops`, starting from the variables the
    /// workbench run ended with and the requests it sent (whose credentials
    /// count as issued). None when the workspace has no header or cookie
    /// auth, or turned the refresh off.
    pub fn new(
        shared: &Arc<crate::net::Shared>,
        ops: &[Operation],
        ws: &ApiWorkspace,
        vars: Vars,
        sent: &[crate::net::HistEntry],
    ) -> Option<ApiSession> {
        if ws.session.off {
            return None;
        }
        let current = credential(&ws.auth, &vars);
        if current.is_empty() {
            return None;
        }
        let mut issued: HashSet<(String, String)> = current.iter().cloned().collect();
        for e in sent {
            for (k, _) in &current {
                if let Some(v) = carried(&e.req_raw, k) {
                    issued.insert((k.clone(), v));
                }
            }
        }
        let mut hosts: Vec<String> = sent.iter().map(|e| e.host.to_ascii_lowercase()).collect();
        hosts.sort();
        hosts.dedup();
        let statuses = if ws.session.on_status.is_empty() {
            vec![401]
        } else {
            ws.session.on_status.clone()
        };
        Some(ApiSession {
            shared: Arc::downgrade(shared),
            login: login_operations(ops, ws),
            ws: ws.clone(),
            hosts,
            script_hosts: script_hosts(shared, ops, ws, &Vars::from_workspace(ws)),
            statuses,
            state: Mutex::new(State {
                vars,
                current,
                issued,
                // A token that expires at once may be refreshed at once.
                last_refresh: Instant::now()
                    .checked_sub(MIN_GAP)
                    .unwrap_or_else(Instant::now),
                refreshes: 0,
                refused: HashSet::new(),
            }),
            refreshing: Mutex::new(()),
        })
    }

    /// The login operations, by name, for the log.
    pub fn login_names(&self) -> Vec<String> {
        self.login.iter().map(|o| o.name.clone()).collect()
    }

    /// Whether the request carries the current credential (false when it
    /// carries an older issued one, or none this session knows).
    fn carries_current(&self, raw: &[u8]) -> bool {
        let st = self.state.lock();
        st.current
            .iter()
            .any(|(k, v)| carried(raw, k).as_deref() == Some(v.as_str()))
    }

    /// Log in again. True when the credential changed.
    fn refresh(&self) -> bool {
        let Some(shared) = self.shared.upgrade() else {
            return false;
        };
        let mut vars = self.state.lock().vars.clone();
        // Logged as session handling, and not refreshed itself.
        let _session = crate::net::tool_scope("Session");
        for op in &self.login {
            let rules = ScriptRules::within(REFRESH_TIME).named(&op.name);
            let mut notes = Vec::new();
            let raw = with_port(&shared, &self.script_hosts, "Session", |port| {
                prepare_within(op, &self.ws, &mut vars, &rules, port, &mut notes)
            });
            if super::excluded(&shared, op.https, &raw) {
                // As when the scan began: a login that the scope excludes is
                // not sent during the audit either.
                notes.push(super::left_out(op));
            } else if let Ok(entry) = crate::crawl::fetch_request(&shared, op.https, &raw)
                && let Some(resp) = entry.resp_raw.as_deref()
            {
                let sent = entry.req_raw.to_vec();
                let answer = Answer::from(resp);
                let results = with_port(&shared, &self.script_hosts, "Session", |port| {
                    let exchange = (sent.as_slice(), &answer);
                    after_within(op, &self.ws, &mut vars, exchange, &rules, port, &mut notes)
                });
                notes.extend(
                    results
                        .iter()
                        .filter(|r| r.outcome != TestOutcome::Passed)
                        .map(super::TestResult::line),
                );
            }
            // A login that goes wrong here would otherwise only show as
            // requests that stay refused.
            for note in notes {
                shared.log(&format!("API session: signing in again: {note}"));
            }
        }
        let fresh = credential(&self.ws.auth, &vars);
        let mut st = self.state.lock();
        st.refreshes += 1;
        st.last_refresh = Instant::now();
        st.vars = vars;
        if fresh.is_empty() || fresh == st.current {
            return false;
        }
        for kv in &fresh {
            st.issued.insert(kv.clone());
        }
        st.current = fresh;
        true
    }

    fn due(&self) -> bool {
        let every = self.ws.session.every_secs;
        every > 0 && {
            let st = self.state.lock();
            st.refreshes < MAX_REFRESHES && st.last_refresh.elapsed() >= Duration::from_secs(every)
        }
    }

    fn apply_current(&self, raw: &[u8]) -> Option<Vec<u8>> {
        let st = self.state.lock();
        let mut out: Option<Vec<u8>> = None;
        for (k, v) in &st.current {
            let src = out.as_deref().unwrap_or(raw);
            if let Some(had) = carried(src, k)
                && had != *v
                && st.issued.contains(&(k.clone(), had))
            {
                out = Some(with_value(src, k, v));
            }
        }
        out
    }
}

impl crate::net::AuthRefresher for ApiSession {
    fn covers(&self, host: &str) -> bool {
        self.hosts.iter().any(|h| h.eq_ignore_ascii_case(host))
    }

    fn current(&self, request: &[u8]) -> Option<Vec<u8>> {
        if self.due() {
            let _busy = self.refreshing.lock();
            if self.due() {
                self.refresh();
            }
        }
        self.apply_current(request)
    }

    fn refreshed(&self, request: &[u8], status: u16) -> Option<Vec<u8>> {
        if !self.statuses.contains(&status) {
            return None;
        }
        if !self.carries_current(request) {
            // An older credential: another request has refreshed since.
            return self.apply_current(request);
        }
        let _busy = self.refreshing.lock();
        if !self.carries_current(request) {
            return self.apply_current(request);
        }
        {
            let st = self.state.lock();
            if st.refreshes >= MAX_REFRESHES
                || st.last_refresh.elapsed() < MIN_GAP
                || st.refused.contains(&endpoint(request))
            {
                return None;
            }
        }
        if !self.refresh() {
            return None;
        }
        self.apply_current(request)
    }

    fn resent(&self, request: &[u8], status: u16) {
        if self.statuses.contains(&status) {
            self.state.lock().refused.insert(endpoint(request));
        }
    }
}

/// Install the session for an audit of `run`'s requests, when the
/// workspace's auth can be refreshed, and say so through `log`.
pub fn install(
    shared: &Arc<crate::net::Shared>,
    ops: &[Operation],
    ws: &ApiWorkspace,
    run: &super::ApiRun,
    log: &mut dyn FnMut(String),
) {
    let Some(session) = ApiSession::new(shared, ops, ws, run.vars.clone(), &run.entries) else {
        return;
    };
    let names = session.login_names();
    log(if names.is_empty() {
        "the credential is refreshed by re-applying the auth (no login operation found)".into()
    } else {
        format!(
            "an expired credential is refreshed by running {} again",
            names.join(", ")
        )
    });
    crate::net::add_api_session(shared, Arc::new(session));
}
