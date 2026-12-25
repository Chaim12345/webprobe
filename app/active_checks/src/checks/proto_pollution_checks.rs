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
//! object body, its `constructor.prototype` member, or query parameters named
//! `__proto__[k]`, `__proto__.k`, `constructor[prototype][k]` and
//! `constructor.prototype.k`.
//!
//! What is set (a [`Technique`]). The first three carry a value chosen for
//! the run, so that the effect cannot be a coincidence (a status sent as
//! text excepted, which shows only as 500):
//!
//! 1. `json spaces`: older Express indents every JSON answer by it.
//! 2. `status`: a request whose JSON body does not parse is answered with
//!    this status in place of 400.
//! 3. `exposedHeaders`: the `cors` package names it in
//!    `Access-Control-Expose-Headers`.
//! 4. `head`: Express leaves HEAD out of the `Allow` header of an OPTIONS
//!    answer.
//!
//! Only plain values are set, never an object: a copy loop that walks
//! inherited members would meet a polluted object in itself and recurse
//! until the request fails.
//!
//! Not sent, because they change what other users' requests mean while they
//! are set and cannot be put back safely: `content-type` (charset), which
//! makes the server read every body in another character set, and
//! `parameterLimit` and `allowDots`, which change how every query string is
//! read.
//!
//! "Set back" means the property gets the value its reader takes for "not
//! set" (null, 0, false or an empty text). A request can set a property of
//! the prototype but cannot delete it, so the name stays there with that
//! value until the process restarts. The issue says so.

use super::*;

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

/// `req` under `method`, with `body` as JSON or with no body at all.
fn as_method(req: &str, method: &str, body: Option<&str>) -> Option<String> {
    let (head, _) = req.split_once("\r\n\r\n")?;
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.splitn(2, ' ');
    let (_, rest) = (first.next()?, first.next()?);
    let mut out = vec![format!("{method} {rest}")];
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
    if let Some(body) = body {
        out.push("Content-Type: application/json".into());
        out.push(format!("Content-Length: {}", body.len()));
    }
    Some(format!(
        "{}\r\n\r\n{}",
        out.join("\r\n"),
        body.unwrap_or("")
    ))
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
}

impl Vector {
    /// A query string carries text only.
    fn text(self) -> bool {
        self == Vector::Query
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
                let key = util::encode_url_param(key);
                let value = util::encode_url_param(value.as_str()?);
                let added = [
                    format!("__proto__[{key}]={value}"),
                    format!("__proto__.{key}={value}"),
                    format!("constructor[prototype][{key}]={value}"),
                    format!("constructor.prototype.{key}={value}"),
                ]
                .join("&");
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
        }
    }

    fn place(self) -> &'static str {
        match self {
            Vector::JsonProto => "the <b>__proto__</b> member of the JSON body",
            Vector::JsonConstructor => "the <b>constructor.prototype</b> member of the JSON body",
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
    /// `status`: the status of an answer to a body that does not parse.
    Status(u16),
    /// `exposedHeaders`: a name in `Access-Control-Expose-Headers`.
    ExposedHeader(String),
    /// `head`: HEAD missing from `Allow`.
    HeadMethod,
}

/// The status Express gives a parse error whose `status` is not a number.
const STATUS_AS_TEXT: u16 = 500;

impl Technique {
    fn key(&self) -> &'static str {
        match self {
            Technique::Spaces(_) => "json spaces",
            Technique::Status(_) => "status",
            Technique::ExposedHeader(_) => "exposedHeaders",
            Technique::HeadMethod => "head",
        }
    }

    /// The value that shows. Only numbers, texts and booleans.
    fn set(&self, text: bool) -> serde_json::Value {
        match (self, text) {
            (Technique::Spaces(n), true) => " ".repeat(*n).into(),
            (Technique::Spaces(n), false) => (*n).into(),
            (Technique::Status(code), true) => code.to_string().into(),
            (Technique::Status(code), false) => (*code).into(),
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
            (Technique::Status(_), false) => 0.into(),
            (Technique::HeadMethod, false) => false.into(),
        }
    }

    /// The request whose answer shows the effect.
    fn trigger(&self, req: &str) -> Option<String> {
        match self {
            Technique::Spaces(_) | Technique::ExposedHeader(_) => Some(req.to_string()),
            // A body that is no JSON: the parser refuses it before the
            // application's own code sees the request.
            Technique::Status(_) => {
                let method = req.split(' ').next()?;
                let method = if matches!(method, "POST" | "PUT" | "PATCH") {
                    method
                } else {
                    "POST"
                };
                as_method(req, method, Some("{"))
            }
            Technique::HeadMethod => as_method(req, "OPTIONS", None),
        }
    }

    /// The effect is in `resp`.
    fn seen(&self, text: bool, resp: &[u8]) -> bool {
        let (status, body) = status_body(resp);
        let header = |name: &str| util::get_header(&util::parse_http(resp).headers, name);
        match self {
            Technique::Spaces(n) => indent_of(body) == Some(*n),
            Technique::Status(_) if text => status == STATUS_AS_TEXT,
            Technique::Status(code) => status == *code,
            Technique::ExposedHeader(name) => header("Access-Control-Expose-Headers")
                .is_some_and(|v| v.split(',').any(|h| h.trim() == name)),
            Technique::HeadMethod => header("Allow").is_some_and(|allow| !lists_head(&allow)),
        }
    }

    /// The trigger's answer before anything was set makes the technique
    /// worth trying: the effect is absent and could appear.
    fn ready(&self, text: bool, before: &[u8]) -> bool {
        let (status, body) = status_body(before);
        let parts = util::parse_http(before);
        match self {
            Technique::Spaces(_) => {
                indent_of(body).is_none()
                    && serde_json::from_slice::<serde_json::Value>(body)
                        .is_ok_and(|v| v.is_object())
            }
            Technique::Status(_) => status == 400,
            Technique::ExposedHeader(_) => {
                !self.seen(text, before)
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
    fn gone(&self, text: bool, before: &[u8], restored: &[u8]) -> bool {
        !self.seen(text, restored)
            && status_body(before).0 == status_body(restored).0
            && match self {
                Technique::HeadMethod => self.ready(text, restored),
                _ => true,
            }
    }

    /// What was seen, for the issue's text.
    fn effect(&self, text: bool) -> String {
        match self {
            Technique::Spaces(n) => format!(
                "the next JSON answer was indented by {n} spaces (Express reads its \"json spaces\" setting through the prototype)"
            ),
            Technique::Status(_) if text => format!(
                "a request whose JSON body does not parse was answered with status {STATUS_AS_TEXT} where it had been 400 (the error takes its status from the prototype, and a status that is text becomes {STATUS_AS_TEXT})"
            ),
            Technique::Status(code) => format!(
                "a request whose JSON body does not parse was answered with status {code} where it had been 400 (the error takes its status from the prototype)"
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

/// One technique through one vector. `before` is the trigger's answer with
/// nothing set. Whatever happens after the property may have been set, it
/// is set back.
fn probe(
    req: &str,
    vector: Vector,
    technique: &Technique,
    before: &[u8],
    send: &mut ProbeSend,
) -> Option<PollutionHit> {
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
    let after = after.filter(|a| technique.seen(text, a))?;
    let restored = send(&trigger, For::Probe).ok();
    let undone = match (&cleaned, &restored) {
        (Some(_), Some(r)) if technique.gone(text, before, r) => Undone::Yes,
        (_, Some(r)) if technique.seen(text, r) => Undone::No,
        _ => Undone::Unknown,
    };
    let mut exchanges = vec![(pollute, own.unwrap_or_default()), (trigger.clone(), after)];
    if let Some(c) = cleaned {
        exchanges.push((clean, c));
    }
    if let Some(r) = restored {
        exchanges.push((trigger, r));
    }
    Some(PollutionHit {
        vector,
        technique: technique.clone(),
        undone,
        exchanges,
    })
}

/// Every technique through every vector the request has, until one shows.
/// Stops at once when a property could not be set back: nothing more is
/// changed on a server that keeps what it was given.
fn probe_all(
    req: &str,
    vectors: &[Vector],
    techniques: &[Technique],
    send: &mut ProbeSend,
) -> Option<PollutionHit> {
    // Each trigger's answer before anything is set, asked once.
    let mut usable: Vec<(&Technique, Vec<u8>)> = Vec::new();
    for t in techniques {
        let Some(trigger) = t.trigger(req) else {
            continue;
        };
        match send(&trigger, For::Probe) {
            Ok(before) => usable.push((t, before)),
            Err(NoAnswer::NotSent) => return None,
            Err(NoAnswer::Lost) => {}
        }
    }
    for &vector in vectors {
        for (t, before) in &usable {
            if !t.ready(vector.text(), before) {
                continue;
            }
            if let Some(hit) = probe(req, vector, t, before, send) {
                return Some(hit);
            }
        }
    }
    None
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
        // Before the status, which as a text shows only as a general 500.
        Technique::ExposedHeader(format!("wp{}", util::rnd_id(6).to_ascii_lowercase())),
        // Statuses no application answers a broken body with.
        Technique::Status([506, 507, 508, 510][pick(4)]),
        Technique::HeadMethod,
    ]
}

/// Server-side prototype pollution (extra checks): JSON object bodies of
/// POST, PUT and PATCH requests, and the query string of any request.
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
        let json_body = matches!(
            cx.entry.method.to_ascii_uppercase().as_str(),
            "POST" | "PUT" | "PATCH"
        ) && util::get_header(&cx.parts.headers, "Content-Type")
            .unwrap_or_default()
            .to_ascii_lowercase()
            .contains("json")
            && Vector::JsonProto
                .carry(&cx.req, "x", &serde_json::Value::Null)
                .is_some();
        let mut vectors = Vec::new();
        if json_body {
            vectors.extend([Vector::JsonProto, Vector::JsonConstructor]);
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
        let Some(hit) = probe_all(&cx.req, &vectors, &techniques(), &mut send) else {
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
            effect = hit.technique.effect(text),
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
        // Firm where the effect carries a value of this run's choosing. A
        // status that only turns into the general 500, and HEAD missing
        // from Allow, could have another cause.
        let exact = match hit.technique {
            Technique::Spaces(_) | Technique::ExposedHeader(_) => true,
            Technique::Status(_) => !text,
            Technique::HeadMethod => false,
        };
        i.confidence = if exact { "Firm" } else { "Tentative" }.into();
        cx.report(vec![i]);
    }
}

#[cfg(test)]
#[path = "proto_pollution_checks/tests.rs"]
mod tests;
