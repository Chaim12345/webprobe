//! Server-side prototype pollution (WebProbe's own check; Burp raises this
//! issue only from extensions).
//!
//! A Node application that copies request data into an object without
//! dropping `__proto__` or `constructor.prototype` lets a request set
//! properties of `Object.prototype` for the whole server process. The check
//! sets one harmless property, looks for its known effect on a later answer,
//! and sets it back in the same run, because the change stays in the process
//! and every user of it sees it.
//!
//! Where the property is put (a [`Vector`]): the `__proto__` member of a JSON
//! object body, its `constructor.prototype` member, or parameters of the
//! query string or of a form body named
//! `__proto__[k]`, `__proto__.k`, `constructor[prototype][k]` and
//! `constructor.prototype.k`.
//!
//! What is set (a [`Technique`]):
//!
//! 1. `json spaces`: older Express indents every JSON answer by it.
//! 2. `exposedHeaders`: the `cors` package names it in
//!    `Access-Control-Expose-Headers`.
//! 3. `head`: Express leaves HEAD out of the `Allow` header of an OPTIONS
//!    answer.
//!
//! The first two carry a value chosen for the run, so that the effect
//! cannot be a coincidence. Only plain values are set, never an object: a
//! copy loop that walks inherited members would meet a polluted object in
//! itself and recurse until the request fails.
//!
//! "Set back" means the property gets the value its reader takes for "not
//! set" (null, false or an empty text). A request can set a property of the
//! prototype but cannot delete it, so the name stays there with that value
//! until the process restarts. The issue says so.
//!
//! Not sent, because they cannot be undone or change what other users'
//! requests mean while they are set:
//!
//! - `status`: whatever value is left behind, `new Response()` of the same
//!   process reads it and throws (tried on Node 22 with 0, null, false and
//!   an empty text).
//! - `content-type` (charset): the server reads every body in another
//!   character set.
//! - `parameterLimit` and `allowDots`: they change how every query string
//!   is read.
//!
//! One run at a time for a host, and none after a property that could not
//! be put back there ([`Hosts`]).

use super::*;
use std::collections::HashMap;
use webprobe_support::sync::Mutex;

/// The indentation of a JSON answer's first member, if it is indented.
fn indent_of(body: &[u8]) -> Option<usize> {
    let text = std::str::from_utf8(body).ok()?.trim_start();
    let rest = text.strip_prefix('{')?.strip_prefix('\n')?;
    let n = rest.chars().take_while(|&c| c == ' ').count();
    (n > 0 && rest[n..].starts_with('"')).then_some(n)
}

/// `req` with another body; Content-Length follows it.
fn with_body(req: &str, body: &str) -> Option<String> {
    let (head, _) = req.split_once("\r\n\r\n")?;
    let mut seen = false;
    let mut lines: Vec<String> = head
        .split("\r\n")
        .map(|l| {
            if l.to_ascii_lowercase().starts_with("content-length:") {
                seen = true;
                format!("Content-Length: {}", body.len())
            } else {
                l.to_string()
            }
        })
        .collect();
    if !seen {
        lines.push(format!("Content-Length: {}", body.len()));
    }
    Some(format!("{}\r\n\r\n{body}", lines.join("\r\n")))
}

/// An OPTIONS request for the target of `req`, without its body.
fn options(req: &str) -> Option<String> {
    let (head, _) = req.split_once("\r\n\r\n")?;
    let mut lines = head.split("\r\n");
    let (_, rest) = lines.next()?.split_once(' ')?;
    let mut out = vec![format!("OPTIONS {rest}")];
    out.extend(
        lines
            .filter(|l| {
                let l = l.to_ascii_lowercase();
                !["content-length:", "content-type:", "transfer-encoding:"]
                    .iter()
                    .any(|h| l.starts_with(h))
            })
            .map(str::to_string),
    );
    Some(format!("{}\r\n\r\n", out.join("\r\n")))
}

/// The parameters that set the prototype's `key` to `value`, one for each
/// spelling a parser may follow.
fn parameters(key: &str, value: &str) -> String {
    let key = util::encode_url_param(key);
    let value = util::encode_url_param(value);
    [
        format!("__proto__[{key}]={value}"),
        format!("__proto__.{key}={value}"),
        format!("constructor[prototype][{key}]={value}"),
        format!("constructor.prototype.{key}={value}"),
    ]
    .join("&")
}

/// Where the property is put in the request.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Vector {
    /// The `__proto__` member of the JSON object body.
    JsonProto,
    /// The `constructor.prototype` member of the JSON object body.
    JsonConstructor,
    /// Query parameters, in the four spellings a parser may follow.
    Query,
    /// Parameters of a form body (`application/x-www-form-urlencoded`), in
    /// the same spellings.
    Form,
}

impl Vector {
    /// A query string and a form carry text only.
    fn text(self) -> bool {
        matches!(self, Vector::Query | Vector::Form)
    }

    /// `req` setting the prototype's `key` to `value`.
    fn carry(self, req: &str, key: &str, value: &serde_json::Value) -> Option<String> {
        match self {
            Vector::JsonProto | Vector::JsonConstructor => {
                let (_, body) = req.split_once("\r\n\r\n")?;
                let serde_json::Value::Object(mut doc) = serde_json::from_str(body).ok()? else {
                    return None;
                };
                let set = serde_json::json!({ key: value });
                if self == Vector::JsonProto {
                    doc.insert("__proto__".into(), set);
                } else {
                    doc.insert(
                        "constructor".into(),
                        serde_json::json!({ "prototype": set }),
                    );
                }
                with_body(req, &serde_json::to_string(&doc).ok()?)
            }
            Vector::Query => {
                let (line, rest) = req.split_once("\r\n")?;
                let mut parts = line.splitn(3, ' ');
                let (method, target, version) = (parts.next()?, parts.next()?, parts.next()?);
                let (target, fragment) = target.split_once('#').unwrap_or((target, ""));
                let added = parameters(key, value.as_str()?);
                let join = match target {
                    t if !t.contains('?') => "?",
                    t if t.ends_with('?') || t.ends_with('&') => "",
                    _ => "&",
                };
                let fragment = if fragment.is_empty() {
                    String::new()
                } else {
                    format!("#{fragment}")
                };
                Some(format!(
                    "{method} {target}{join}{added}{fragment} {version}\r\n{rest}"
                ))
            }
            Vector::Form => {
                let (_, body) = req.split_once("\r\n\r\n")?;
                let added = parameters(key, value.as_str()?);
                let join = if body.is_empty() || body.ends_with('&') {
                    ""
                } else {
                    "&"
                };
                with_body(req, &format!("{body}{join}{added}"))
            }
        }
    }

    fn place(self) -> &'static str {
        match self {
            Vector::JsonProto => "the <b>__proto__</b> member of the JSON body",
            Vector::JsonConstructor => "the <b>constructor.prototype</b> member of the JSON body",
            Vector::Form => {
                "parameters of the form body named for the prototype (<code>__proto__[…]</code>, <code>__proto__.…</code>, <code>constructor[prototype][…]</code> and <code>constructor.prototype.…</code>, sent together)"
            }
            Vector::Query => {
                "query parameters named for the prototype (<code>__proto__[…]</code>, <code>__proto__.…</code>, <code>constructor[prototype][…]</code> and <code>constructor.prototype.…</code>, sent together)"
            }
        }
    }
}

/// The property that is set and the effect that shows it.
#[derive(Clone, PartialEq, Debug)]
pub enum Technique {
    /// `json spaces`: this many spaces of indentation (3 to 9; Express
    /// stops at 10 whatever is asked for).
    Spaces(usize),
    /// `exposedHeaders`: a name in `Access-Control-Expose-Headers`.
    ExposedHeader(String),
    /// `head`: HEAD missing from `Allow`.
    HeadMethod,
}

impl Technique {
    fn key(&self) -> &'static str {
        match self {
            Technique::Spaces(_) => "json spaces",
            Technique::ExposedHeader(_) => "exposedHeaders",
            Technique::HeadMethod => "head",
        }
    }

    /// The value that shows. Only numbers, texts and booleans.
    fn set(&self, text: bool) -> serde_json::Value {
        match (self, text) {
            (Technique::Spaces(n), true) => " ".repeat(*n).into(),
            (Technique::Spaces(n), false) => (*n).into(),
            (Technique::ExposedHeader(name), _) => name.clone().into(),
            (Technique::HeadMethod, true) => "1".into(),
            (Technique::HeadMethod, false) => true.into(),
        }
    }

    /// The value the property's reader takes for "not set".
    fn unset(&self, text: bool) -> serde_json::Value {
        match (self, text) {
            (_, true) => "".into(),
            (Technique::Spaces(_) | Technique::ExposedHeader(_), false) => serde_json::Value::Null,
            (Technique::HeadMethod, false) => false.into(),
        }
    }

    /// The request whose answer shows the effect.
    fn trigger(&self, req: &str) -> Option<String> {
        match self {
            Technique::Spaces(_) | Technique::ExposedHeader(_) => Some(req.to_string()),
            Technique::HeadMethod => options(req),
        }
    }

    /// The effect is in `resp`.
    fn seen(&self, resp: &[u8]) -> bool {
        let header = |name: &str| util::get_header(&util::parse_http(resp).headers, name);
        match self {
            Technique::Spaces(n) => indent_of(status_body(resp).1) == Some(*n),
            Technique::ExposedHeader(name) => header("Access-Control-Expose-Headers")
                .is_some_and(|v| v.split(',').any(|h| h.trim() == name)),
            Technique::HeadMethod => header("Allow").is_some_and(|allow| !lists_head(&allow)),
        }
    }

    /// The trigger's answer before anything was set makes the technique
    /// worth trying: the effect is absent and could appear.
    fn ready(&self, before: &[u8]) -> bool {
        let body = status_body(before).1;
        let parts = util::parse_http(before);
        match self {
            Technique::Spaces(_) => {
                indent_of(body).is_none()
                    && serde_json::from_slice::<serde_json::Value>(body)
                        .is_ok_and(|v| v.is_object())
            }
            Technique::ExposedHeader(_) => {
                !self.seen(before)
                    && parts
                        .headers
                        .iter()
                        .any(|(k, _)| k.to_ascii_lowercase().starts_with("access-control-"))
            }
            Technique::HeadMethod => {
                util::get_header(&parts.headers, "Allow").is_some_and(|allow| lists_head(&allow))
            }
        }
    }

    /// After the property was set back, the trigger is answered as before.
    fn gone(&self, before: &[u8], restored: &[u8]) -> bool {
        !self.seen(restored)
            && status_body(before).0 == status_body(restored).0
            && (*self != Technique::HeadMethod || self.ready(restored))
    }

    /// What was seen, for the issue's text.
    fn effect(&self) -> String {
        match self {
            Technique::Spaces(n) => format!(
                "the next JSON answer was indented by {n} spaces (Express reads its \"json spaces\" setting through the prototype)"
            ),
            Technique::ExposedHeader(name) => format!(
                "the next answer named <b>{name}</b> in its Access-Control-Expose-Headers header (the cors package reads its options through the prototype)"
            ),
            Technique::HeadMethod => {
                "the answer to an OPTIONS request no longer listed HEAD in its Allow header (Express reads a route's methods through the prototype)".into()
            }
        }
    }
}

/// An `Allow` header that names HEAD.
fn lists_head(allow: &str) -> bool {
    allow
        .split(',')
        .any(|m| m.trim().eq_ignore_ascii_case("HEAD"))
}

/// Whether the property was put back.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Undone {
    /// The trigger is answered as before.
    Yes,
    /// The effect is still there.
    No,
    /// The answer that would tell did not come.
    Unknown,
}

/// What one run of the probe found.
#[derive(Debug)]
pub struct PollutionHit {
    pub vector: Vector,
    pub technique: Technique,
    pub undone: Undone,
    /// The exchanges that show it: setting, effect, setting back, and the
    /// answer after that when there is one.
    pub exchanges: Vec<(String, Vec<u8>)>,
}

/// Why a request has no answer.
#[derive(Clone, Copy, PartialEq, Debug)]
enum NoAnswer {
    /// The scan was stopped before it was sent.
    NotSent,
    /// It may have reached the target.
    Lost,
}

/// What a request of the probe is for.
#[derive(Clone, Copy, PartialEq)]
enum For {
    Probe,
    /// Putting the property back, which a stopped scan still does.
    Restore,
}

/// Sends a request; the whole answer, head and body.
type ProbeSend<'a> = dyn FnMut(&str, For) -> Result<Vec<u8>, NoAnswer> + 'a;

/// What the probes of one request found and left.
#[derive(Default)]
struct Outcome {
    hit: Option<PollutionHit>,
    /// A property that is, or may be, still set: how to see it.
    left: Option<(Technique, String)>,
}

/// One technique through one vector. `before` is the trigger's answer with
/// nothing set. Whatever happens after the property may have been set, it
/// is set back.
fn probe(
    req: &str,
    vector: Vector,
    technique: &Technique,
    before: &[u8],
    send: &mut ProbeSend,
) -> Option<Outcome> {
    let text = vector.text();
    let trigger = technique.trigger(req)?;
    let pollute = vector.carry(req, technique.key(), &technique.set(text))?;
    let clean = vector.carry(req, technique.key(), &technique.unset(text))?;
    let own = send(&pollute, For::Probe);
    if own == Err(NoAnswer::NotSent) {
        return None;
    }
    let after = own
        .is_ok()
        .then(|| send(&trigger, For::Probe).ok())
        .flatten();
    // Always set it back, whatever was seen.
    let cleaned = send(&clean, For::Restore).ok();
    let left = Some((technique.clone(), trigger.clone()));
    let Some(after) = after.filter(|a| technique.seen(a)) else {
        return Some(Outcome {
            hit: None,
            left: left.filter(|_| cleaned.is_none()),
        });
    };
    let restored = send(&trigger, For::Probe).ok();
    let undone = match (&cleaned, &restored) {
        (Some(_), Some(r)) if technique.gone(before, r) => Undone::Yes,
        (_, Some(r)) if technique.seen(r) => Undone::No,
        _ => Undone::Unknown,
    };
    let mut exchanges = vec![(pollute, own.unwrap_or_default()), (trigger.clone(), after)];
    if let Some(c) = cleaned {
        exchanges.push((clean, c));
    }
    if let Some(r) = restored {
        exchanges.push((trigger, r));
    }
    Some(Outcome {
        hit: Some(PollutionHit {
            vector,
            technique: technique.clone(),
            undone,
            exchanges,
        }),
        left: left.filter(|_| undone != Undone::Yes),
    })
}

/// Every technique through every vector the request has, until one shows
/// or a property could not be set back.
fn probe_all(
    req: &str,
    vectors: &[Vector],
    techniques: &[Technique],
    send: &mut ProbeSend,
) -> Outcome {
    // Each different trigger's answer before anything is set, asked once.
    let mut answers: Vec<(String, Option<Vec<u8>>)> = Vec::new();
    let mut usable: Vec<(&Technique, Vec<u8>)> = Vec::new();
    for t in techniques {
        let Some(trigger) = t.trigger(req) else {
            continue;
        };
        if !answers.iter().any(|(asked, _)| *asked == trigger) {
            let answer = match send(&trigger, For::Probe) {
                Ok(before) => Some(before),
                Err(NoAnswer::NotSent) => return Outcome::default(),
                Err(NoAnswer::Lost) => None,
            };
            answers.push((trigger.clone(), answer));
        }
        let before = answers.iter().find(|(asked, _)| *asked == trigger);
        if let Some((_, Some(before))) = before
            && t.ready(before)
        {
            usable.push((t, before.clone()));
        }
    }
    for &vector in vectors {
        for (t, before) in &usable {
            if let Some(o) = probe(req, vector, t, before, send)
                && (o.hit.is_some() || o.left.is_some())
            {
                return o;
            }
        }
    }
    Outcome::default()
}

/// A property that could not be put back on a host.
struct Left {
    technique: Technique,
    trigger: String,
    /// The scan that left it.
    scope: std::sync::Weak<crate::host_probe_state::AttemptScope>,
}

#[derive(Default)]
struct Host {
    busy: bool,
    left: Option<Left>,
}

/// What this check knows of each host ("name:port"). The prototype is one
/// for the whole server process, so two runs at once would see each
/// other's changes, and a server that keeps what it was given must not be
/// given more by the next request.
#[derive(Clone, Default)]
struct Hosts(std::sync::Arc<(Mutex<HashMap<String, Host>>, std::sync::Condvar)>);

/// The one run on a host; the next may start when it is dropped.
struct Turn {
    hosts: Hosts,
    key: String,
}

impl Hosts {
    /// Waits for the host; `None` when `stopped` says so first.
    fn turn(&self, key: &str, stopped: impl Fn() -> bool) -> Option<Turn> {
        let (hosts, free) = &*self.0;
        let mut map = hosts.lock();
        loop {
            if stopped() {
                return None;
            }
            let host = map.entry(key.to_string()).or_default();
            if !host.busy {
                host.busy = true;
                return Some(Turn {
                    hosts: self.clone(),
                    key: key.to_string(),
                });
            }
            let wait = std::time::Duration::from_millis(100);
            map = match free.wait_timeout(map, wait) {
                Ok((map, _)) => map,
                Err(poisoned) => poisoned.into_inner().0,
            };
        }
    }
}

impl Turn {
    fn left(&self) -> Option<Left> {
        let mut map = self.hosts.0.0.lock();
        map.get_mut(&self.key).and_then(|h| h.left.take())
    }

    fn leave(&self, left: Left) {
        let mut map = self.hosts.0.0.lock();
        map.entry(self.key.clone()).or_default().left = Some(left);
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        if let Some(h) = self.hosts.0.0.lock().get_mut(&self.key) {
            h.busy = false;
        }
        self.hosts.0.1.notify_all();
    }
}

/// A number that differs from run to run, below `n`.
fn pick(n: usize) -> usize {
    util::rnd_id(4).bytes().map(usize::from).sum::<usize>() % n
}

/// The techniques with this run's values.
fn techniques() -> Vec<Technique> {
    vec![
        // Not 2, 4 or 8, which an application may use itself.
        Technique::Spaces([3, 5, 6, 7, 9][pick(5)]),
        Technique::ExposedHeader(format!("wp{}", util::rnd_id(6).to_ascii_lowercase())),
        Technique::HeadMethod,
    ]
}

/// Server-side prototype pollution (extra checks): JSON object bodies of
/// POST, PUT and PATCH requests, their form bodies, and the query string of
/// any request.
pub struct ServerSidePrototypePollution;

impl RequestCheck for ServerSidePrototypePollution {
    fn id(&self) -> &'static str {
        "active.server-side-prototype-pollution"
    }
    fn issue(&self) -> &'static str {
        "Server-side prototype pollution"
    }
    fn scope(&self) -> Scope {
        Scope::Request
    }
    fn run(&self, cx: &ScanCtx) {
        if cx.stopped()
            || !cx.runs(self.issue())
            || !crate::scan_config::run_extra_checks(&cx.shared)
        {
            return;
        }
        let takes_body = matches!(
            cx.entry.method.to_ascii_uppercase().as_str(),
            "POST" | "PUT" | "PATCH"
        );
        let content_type = util::get_header(&cx.parts.headers, "Content-Type")
            .unwrap_or_default()
            .to_ascii_lowercase();
        let mut vectors = Vec::new();
        if takes_body
            && content_type.contains("json")
            && Vector::JsonProto
                .carry(&cx.req, "x", &serde_json::Value::Null)
                .is_some()
        {
            vectors.extend([Vector::JsonProto, Vector::JsonConstructor]);
        }
        if takes_body && content_type.starts_with("application/x-www-form-urlencoded") {
            vectors.push(Vector::Form);
        }
        vectors.push(Vector::Query);
        let mut send = |raw: &str, why: For| -> Result<Vec<u8>, NoAnswer> {
            let (resp, error) = if why == For::Restore {
                (cx.restore(raw.as_bytes()), None)
            } else if cx.stopped() {
                return Err(NoAnswer::NotSent);
            } else {
                let up = cx.exchange(raw.as_bytes());
                (up.resp, up.error)
            };
            match resp {
                Some(resp) => Ok(resp),
                None if error.is_some() => Err(NoAnswer::Lost),
                None => Err(NoAnswer::NotSent),
            }
        };
        let hosts: Hosts = cx.shared.tool_state.get_or_insert();
        let key = format!("{}:{}", cx.host, cx.port);
        let Some(turn) = hosts.turn(&key, || cx.stopped()) else {
            return;
        };
        if let Some(left) = turn.left() {
            // A later scan looks again: the server may have been restarted.
            let same_scan = left
                .scope
                .ptr_eq(&std::sync::Arc::downgrade(&cx.host_scope));
            let gone = !same_scan
                && send(&left.trigger, For::Probe).is_ok_and(|r| !left.technique.seen(&r));
            if !gone {
                turn.leave(left);
                return;
            }
        }
        let outcome = probe_all(&cx.req, &vectors, &techniques(), &mut send);
        if let Some((technique, trigger)) = outcome.left {
            cx.shared.log(&format!(
                "Server-side prototype pollution check: {key} may still have \"{}\" set on Object.prototype. The check sets nothing more there until a later scan finds the effect gone.",
                technique.key()
            ));
            turn.leave(Left {
                technique,
                trigger,
                scope: std::sync::Arc::downgrade(&cx.host_scope),
            });
        }
        drop(turn);
        let Some(hit) = outcome.hit else {
            return;
        };
        let text = hit.vector.text();
        let shown = |v: serde_json::Value| util::html_encode(&v.to_string());
        let (set, unset) = (
            shown(hit.technique.set(text)),
            shown(hit.technique.unset(text)),
        );
        let key = hit.technique.key();
        let after = match hit.undone {
            Undone::Yes => format!(
                "WebProbe then set the property to {unset}, which its reader takes for \"not set\", and the effect was gone. A request can set a property of the prototype but cannot delete it, so the name <b>{key}</b> stays on Object.prototype with that value until the server process is restarted."
            ),
            Undone::No => format!(
                "<b>WebProbe could not put it back.</b> It set the property to {unset}, but the effect is still there: every user of this server process sees it until the process is restarted."
            ),
            Undone::Unknown => format!(
                "WebProbe sent a request that sets the property to {unset}, but got no answer that shows whether the effect is gone. <b>Check the server:</b> if it is not, every user of this server process sees the effect until the process is restarted."
            ),
        };
        let detail = format!(
            "The application copies request data into an object without dropping the members that lead to the prototype, so a request can change properties of Object.prototype for the whole server process, for every user.<br><br>A request that set <b>{key}</b> to {set} through {place} changed a later answer: {effect}.<br><br>{after}",
            place = hit.vector.place(),
            effect = hit.technique.effect(),
        );
        let ev: Vec<_> = hit
            .exchanges
            .iter()
            .map(|(req, resp)| {
                ScanEvidence::new(
                    req.as_bytes(),
                    (!resp.is_empty()).then_some(resp.as_slice()),
                )
            })
            .collect();
        let mut i = mk("high", self.issue(), &cx.entry, detail).with_evidence(ev);
        // Firm where the effect carries a value of this run's choosing. HEAD
        // missing from Allow could have another cause.
        let exact = hit.technique != Technique::HeadMethod;
        i.confidence = if exact { "Firm" } else { "Tentative" }.into();
        cx.report(vec![i]);
    }
}

#[cfg(test)]
#[path = "proto_pollution_checks/tests.rs"]
mod tests;
