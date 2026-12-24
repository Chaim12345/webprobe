//! A request sent by hand with its scripts: the runner's own step for one
//! request, what the scripts set kept, and a report with secrets masked.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use webprobe_support::cancel::CancelToken;
use webprobe_support::util;

use super::live::{SessionVar, keep_for_session};
use super::{
    Auth, Collection, EnvVariable, Prepared, ProjectApiClient, Reached, Reply, SavedRequest,
    Scripting, Selected, TestLine, active_environment, all_requests, current, decoded_body,
    find_request, inherited_auth, mark, network_reply, overlay_session, run_request, scope_refusal,
    script_hosts, secrets, session_variables, update, variable_names, variables,
};
use crate::api_workbench::scripts::{About, DEFAULT_TIME, ScriptRules};
use crate::api_workbench::{TestOutcome, Vars, resolve};
use crate::net::Shared;

const MASK: &str = "********";
/// The largest response body searched for values that are secrets.
const SEARCHED: usize = 1 << 20;
/// A shorter value is not taken for the secret a response carried.
pub(super) const MIN_SECRET: usize = 6;
/// Words in a name that say its value is a secret.
const SECRET_WORDS: [&str; 11] = [
    "token",
    "secret",
    "passw",
    "pwd",
    "key",
    "session",
    "auth",
    "cookie",
    "jwt",
    "bearer",
    "credential",
];

/// What to send.
#[derive(Clone, Debug)]
pub struct HandSend {
    pub collection: String,
    /// As the sender has it, unsaved changes and scripts included.
    pub request: SavedRequest,
    /// Files the user allowed a body to read.
    pub allowed_files: BTreeSet<String>,
    /// Hosts the user lets the scripts send to, beside the collection's own.
    pub script_hosts: Vec<String>,
    /// How long each script may run; None: [`DEFAULT_TIME`].
    pub script_time: Option<Duration>,
    /// Cancelled when the user stops the send or its scripts.
    pub stop: Arc<CancelToken>,
}

/// Where the variables the scripts changed were put.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Kept {
    /// Nowhere: the send was stopped before there was a response.
    #[default]
    NotApplied,
    /// In the environment of this name.
    Environment(String),
    /// In memory, for this collection, until WebProbe is closed.
    Session,
}

/// One variable a script set or unset.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VarChange {
    pub name: String,
    /// Masked when it is a secret; None: it was unset.
    pub value: Option<String>,
    pub secret: bool,
}

/// What the scripts of a send did. Every text has its secrets masked.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HandReport {
    pub tests: Vec<TestLine>,
    /// Scripts that ended early: an error, the time limit, a stop.
    pub stopped: Vec<String>,
    pub notes: Vec<String>,
    pub console: Vec<String>,
    pub variables: Vec<VarChange>,
    pub kept: Kept,
    /// Why nothing went out.
    pub not_sent: Option<String>,
}

fn not_sent(why: &str) -> HandReport {
    HandReport {
        not_sent: Some(why.to_string()),
        ..HandReport::default()
    }
}

pub(super) fn secret_name(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    SECRET_WORDS.iter().any(|w| name.contains(w))
}

/// The strings under a field whose name says it is a secret.
fn secret_fields(v: &Value, under_one: bool, out: &mut Vec<String>) {
    match v {
        Value::String(s) if under_one => out.push(s.clone()),
        Value::Array(list) => list.iter().for_each(|v| secret_fields(v, under_one, out)),
        Value::Object(map) => map
            .iter()
            .for_each(|(k, v)| secret_fields(v, under_one || secret_name(k), out)),
        _ => {}
    }
}

/// What a response carries that must stay a secret if a script keeps it:
/// its `Authorization` and `Set-Cookie` headers and the secret fields of a
/// JSON body.
pub(super) fn secrets_of_response(response: &[u8], out: &mut Vec<String>) {
    let parts = util::parse_http(response);
    out.extend(
        parts
            .headers
            .iter()
            .filter(|(k, _)| {
                k.eq_ignore_ascii_case("authorization") || k.eq_ignore_ascii_case("set-cookie")
            })
            .map(|(_, v)| v.clone()),
    );
    let body = decoded_body(response);
    if body.len() <= SEARCHED
        && let Ok(doc) = serde_json::from_slice::<Value>(&body)
    {
        secret_fields(&doc, false, out);
    }
}

pub(super) fn came_as_secret(value: &str, seen: &[String]) -> bool {
    value.len() >= MIN_SECRET && seen.iter().any(|s| s.contains(value))
}

/// The variables that differ; None: unset.
fn changed(before: &Vars, after: &Vars) -> BTreeMap<String, Option<String>> {
    let set = after
        .0
        .iter()
        .filter(|(name, value)| before.0.get(*name) != Some(*value))
        .map(|(name, value)| (name.clone(), Some(value.clone())));
    let unset = before
        .0
        .keys()
        .filter(|name| !after.0.contains_key(*name))
        .map(|name| (name.clone(), None));
    set.chain(unset).collect()
}

/// Write the changes into the environment `id`. False: it is gone.
fn keep_in_environment(
    shared: &Shared,
    id: &str,
    changes: &[(String, Option<String>, bool)],
) -> bool {
    update(shared, |section| {
        let env = section
            .environments
            .iter_mut()
            .find(|e| e.id == id)
            .ok_or(())?;
        for (name, value, secret) in changes {
            let Some(value) = value else {
                env.variables.retain(|v| !(v.enabled && v.name == *name));
                continue;
            };
            match env
                .variables
                .iter_mut()
                .find(|v| v.enabled && v.name == *name)
            {
                Some(v) => v.value.clone_from(value),
                None => env.variables.push(EnvVariable {
                    enabled: true,
                    name: name.clone(),
                    value: value.clone(),
                    secret: *secret,
                }),
            }
        }
        Ok::<_, ()>(())
    })
    .is_ok()
}

fn origin(https: bool, host: &str, port: u16) -> (bool, String, u16) {
    (https, host.to_ascii_lowercase(), port)
}

/// The token endpoint of the auth in force, as written, if it is OAuth 2.0.
fn token_url_template(r: Option<&&SavedRequest>, inherited: &Auth) -> Option<String> {
    let auth = match &r?.auth {
        Auth::Inherit => inherited,
        own => own,
    };
    match auth.structured().as_ref() {
        Auth::OAuth2(c) => Some(c.token_url.clone()),
        _ => None,
    }
}

/// Where the request would go had no script run, and where else a script may
/// point it. A script may come from a stranger, and whoever picks the
/// destination gets the request's credentials.
struct Destinations {
    unscripted: Option<(bool, String, u16)>,
    token_url: Option<String>,
    /// Those of the collection's requests under the same variables.
    own: BTreeSet<(bool, String, u16)>,
    /// The hosts the user named.
    named: BTreeSet<String>,
}

impl Destinations {
    fn of(c: &Collection, job: &HandSend, inherited: &Auth, vars: &Vars) -> Destinations {
        let at = |r: &SavedRequest| {
            r.destination(vars)
                .ok()
                .map(|(https, host, port)| origin(https, &host, port))
        };
        Destinations {
            unscripted: at(&job.request),
            token_url: token_url_template(Some(&&job.request), inherited)
                .map(|t| resolve(&t, vars)),
            own: all_requests(c)
                .iter()
                .filter_map(|s| at(s.request))
                .chain(at(&job.request))
                .collect(),
            named: job
                .script_hosts
                .iter()
                .map(|h| h.trim().trim_matches(['[', ']']).to_ascii_lowercase())
                .collect(),
        }
    }

    /// Why `p` is not sent: the scripts moved it, or its token endpoint,
    /// somewhere a script may not send.
    fn refusal(&self, shared: &Shared, p: &Prepared) -> Option<String> {
        let moved = |p: &Prepared| {
            let why = self.why_not(shared, p)?;
            Some(format!(
                "not sent: a script changed where this goes, to {}, and {why}",
                shown(p)
            ))
        };
        if self.unscripted.as_ref() != Some(&origin(p.https, &p.host, p.port))
            && let Some(why) = moved(p)
        {
            return Some(why);
        }
        let Some(super::SendAuth::OAuth2(oauth)) = &p.signing else {
            return None;
        };
        if self.token_url.as_deref() == Some(oauth.token_url.as_str()) {
            return None;
        }
        match at_url(&oauth.token_url) {
            Some(next) => moved(&next),
            None => Some("not sent: a script changed the token URL to one that is none".into()),
        }
    }

    /// Why a script may not point a request where `p` goes.
    fn why_not(&self, shared: &Shared, p: &Prepared) -> Option<&'static str> {
        if shared.scope.lock().has_includes() {
            return scope_refusal(shared, p)
                .map(|_| "it is out of the project's scope. Add it to the scope to allow it");
        }
        let to = origin(p.https, &p.host, p.port);
        let bare = to.1.trim_matches(['[', ']']);
        (!self.own.contains(&to) && !self.named.contains(bare)).then_some(
            "no request of this collection goes there. To allow it, add the host to Script \
             hosts in the Scripts tab",
        )
    }

    /// The variables the scripts changed that would move a later request of
    /// the collection somewhere a script may not send, with what to say of
    /// each. Kept, they would do on the next send what was refused on this.
    fn moving(
        &self,
        shared: &Shared,
        requests: &[&SavedRequest],
        inherited: &Auth,
        before: &Vars,
        after: &Vars,
    ) -> BTreeMap<String, String> {
        let differ = changed(before, after);
        let mut out = BTreeMap::new();
        let mut hold = |template: &str, p: Prepared| {
            let Some(why) = self.why_not(shared, &p) else {
                return;
            };
            for name in variable_names(template) {
                if differ.contains_key(&name) {
                    let note = format!(
                        "{name} was not kept: it would send a request to {}, and {why}",
                        shown(&p)
                    );
                    out.insert(name, note);
                }
            }
        };
        for r in requests {
            let at = |vars: &Vars| r.destination(vars).ok();
            if let Some((https, host, port)) = at(after)
                && at(before) != Some((https, host.clone(), port))
            {
                let to = Prepared {
                    https,
                    host,
                    port,
                    raw: r.to_raw(after).unwrap_or_default(),
                    ..Prepared::default()
                };
                hold(&r.url, to);
            }
        }
        if let Some(template) = token_url_template(requests.first(), inherited)
            && resolve(&template, before) != resolve(&template, after)
            && let Some(to) = at_url(&resolve(&template, after))
        {
            hold(&template, to);
        }
        out
    }
}

/// A request to `url`, as far as deciding whether it may be sent needs one.
fn at_url(url: &str) -> Option<Prepared> {
    let asked = SavedRequest {
        url: url.to_string(),
        ..SavedRequest::default()
    };
    let (https, host, port) = asked.destination(&Vars::default()).ok()?;
    Some(Prepared {
        https,
        host,
        port,
        raw: b"POST / HTTP/1.1\r\n\r\n".to_vec(),
        ..Prepared::default()
    })
}

fn shown(p: &Prepared) -> String {
    let scheme = if p.https { "https" } else { "http" };
    format!("{scheme}://{}:{}", p.host, p.port)
}

struct Masks(Vec<String>);

impl Masks {
    fn new(mut secrets: Vec<String>) -> Masks {
        secrets.retain(|s| !s.is_empty());
        // The longest first, so that one inside another leaves no part.
        secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));
        Masks(secrets)
    }

    fn hide(&self, text: &str) -> String {
        let out = self
            .0
            .iter()
            .fold(text.to_string(), |out, s| out.replace(s.as_str(), MASK));
        out.replace("stopped with the run", "stopped by Stop")
    }
}

fn masked_tests(masks: &Masks, tests: Vec<TestLine>) -> Vec<TestLine> {
    tests
        .into_iter()
        .map(|t| TestLine {
            name: masks.hide(&t.name),
            outcome: match t.outcome {
                TestOutcome::Passed => TestOutcome::Passed,
                TestOutcome::Failed(why) => TestOutcome::Failed(masks.hide(&why)),
                TestOutcome::NotRun(why) => TestOutcome::NotRun(masks.hide(&why)),
            },
        })
        .collect()
}

/// The collection's variables, under the active environment or, with none,
/// what scripts have set in this session.
fn variables_in_force(shared: &Shared, section: &ProjectApiClient, c: &Collection) -> Vars {
    let env = active_environment(section);
    let mut vars = variables(c, env);
    if env.is_none() {
        overlay_session(&mut vars, &session_variables(shared, &c.id));
    }
    vars
}

/// Send `job` as the runner sends one request of a run. `answered` gets the
/// exchange as soon as there is one, before the post-response scripts run.
/// Blocks: not for a UI thread.
pub fn send_by_hand(
    shared: &Shared,
    job: &HandSend,
    answered: &mut dyn FnMut(&Prepared, &Reply),
) -> HandReport {
    let section = current(shared);
    let Some(c) = section.collections.iter().find(|c| c.id == job.collection) else {
        return not_sent("the collection is gone");
    };
    let mut folders = Vec::new();
    find_request(&c.items, &job.request.id, &mut folders);
    let mut names: Vec<&str> = folders.iter().map(|f| f.name.as_str()).collect();
    names.push(&job.request.name);
    let selected = Selected {
        request: &job.request,
        name: names.join(" / "),
        folders,
    };
    let env = active_environment(&section);
    let before = variables_in_force(shared, &section, c);
    let inherited = inherited_auth(c, &selected.folders).clone();
    let destinations = Destinations::of(c, job, &inherited, &before);
    let mut allowed = job.script_hosts.clone();
    allowed.extend(
        destinations
            .unscripted
            .iter()
            .map(|(_, host, _)| host.clone()),
    );

    let read = |path: &str| {
        if job.allowed_files.contains(path) {
            std::fs::read(path)
        } else {
            Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
        }
    };
    let seen = RefCell::new(Vec::new());
    let mut hidden = Vec::new();
    // Set when the request went out and was not stopped while it was out.
    let mut went = false;
    let mut cancelled = false;
    let gate = |p: &Prepared| {
        if job.stop.is_cancelled() {
            return Some("stopped before it was sent".to_string());
        }
        destinations.refusal(shared, p)
    };
    let mut sender = |p: &Prepared| {
        hidden.extend(p.hidden.iter().cloned());
        let p = p.clone().in_environment(env);
        mark(
            shared,
            &c.id,
            std::slice::from_ref(&job.request.id),
            Reached::Sent,
        );
        let reply = network_reply(shared, &p, &|next| scope_refusal(shared, next));
        cancelled = job.stop.is_cancelled();
        went = !cancelled;
        if let Some(response) = &reply.response {
            secrets_of_response(response, &mut seen.borrow_mut());
        }
        answered(&p, &reply);
        reply
    };
    let send = |p: &Prepared| {
        let reply = network_reply(shared, p, &|next| scope_refusal(shared, next));
        if let Some(response) = &reply.response {
            secrets_of_response(response, &mut seen.borrow_mut());
        }
        reply
    };
    let refuse = |p: &Prepared| scope_refusal(shared, p);
    let scripting = Scripting {
        rules: ScriptRules {
            about: About {
                iterations: 1,
                ..About::default()
            },
            time: job.script_time.unwrap_or(DEFAULT_TIME),
            stop: Some(job.stop.flag()),
        },
        hosts: script_hosts(shared, c, &before, &allowed),
        send: &send,
        refuse: &refuse,
    };
    let mut vars = before.clone();
    let mut row = run_request(
        c,
        &selected,
        &mut vars,
        &read,
        &gate,
        &mut sender,
        &scripting,
    );
    if row.next.take().is_some() {
        row.notes
            .push("one request is sent here: setNextRequest has no effect".into());
    }

    let seen = seen.into_inner();
    let not_sent = row.skipped.take().or_else(|| {
        // An error after the send is the exchange's own.
        row.request.is_empty().then(|| row.error.take()).flatten()
    });
    // A stop while the request was out, or before it went.
    let stopped_early = cancelled || (!went && job.stop.is_cancelled());
    // The sent request first: its token endpoint is the one that is checked.
    let requests: Vec<&SavedRequest> = std::iter::once(&job.request)
        .chain(all_requests(c).iter().map(|s| s.request))
        .collect();
    let moving = destinations.moving(shared, &requests, &inherited, &before, &vars);
    for name in moving.keys() {
        match before.get(name) {
            Some(value) => vars.set(name, value),
            None => vars.unset(name),
        }
    }
    row.notes.extend(moving.into_values());
    let held = session_variables(shared, &c.id);
    let changes: Vec<(String, Option<String>, bool)> = changed(&before, &vars)
        .into_iter()
        .map(|(name, value)| {
            let kept = match env {
                Some(e) => e
                    .variables
                    .iter()
                    .find(|v| v.enabled && v.name == name)
                    .map(|v| v.secret),
                None => held.get(&name).and_then(Option::as_ref).map(|v| v.secret),
            };
            let secret = kept.unwrap_or_else(|| {
                secret_name(&name) || value.as_deref().is_some_and(|v| came_as_secret(v, &seen))
            });
            (name, value, secret)
        })
        .collect();

    let mut to_hide: Vec<String> = secrets(&section)
        .into_iter()
        .map(|(_, value)| value.to_string())
        .collect();
    to_hide.extend(
        held.values()
            .flatten()
            .filter(|v| v.secret)
            .map(|v| v.value.clone()),
    );
    to_hide.extend(
        changes
            .iter()
            .filter(|(_, _, secret)| *secret)
            .filter_map(|(_, value, _)| value.clone()),
    );
    to_hide.extend(hidden);
    let masks = Masks::new(to_hide);

    let kept = if stopped_early {
        Kept::NotApplied
    } else {
        match env {
            Some(e) if changes.is_empty() || keep_in_environment(shared, &e.id, &changes) => {
                Kept::Environment(e.name.clone())
            }
            _ => {
                let session = changes
                    .iter()
                    .map(|(name, value, secret)| {
                        let var = value.clone().map(|value| SessionVar {
                            value,
                            secret: *secret,
                        });
                        (name.clone(), var)
                    })
                    .collect();
                keep_for_session(shared, &c.id, session);
                Kept::Session
            }
        }
    };
    let hide_all = |list: Vec<String>| list.iter().map(|s| masks.hide(s)).collect::<Vec<_>>();
    let stopped = hide_all(row.stopped);
    let mut notes = hide_all(row.notes);
    notes.retain(|n| !stopped.contains(n));
    HandReport {
        tests: masked_tests(&masks, row.tests),
        stopped,
        notes,
        console: hide_all(row.console),
        variables: changes
            .into_iter()
            .map(|(name, value, secret)| VarChange {
                name,
                value: value.map(|v| {
                    if secret {
                        MASK.to_string()
                    } else {
                        masks.hide(&v)
                    }
                }),
                secret,
            })
            .collect(),
        kept,
        not_sent: not_sent.map(|why| masks.hide(&why)),
    }
}
