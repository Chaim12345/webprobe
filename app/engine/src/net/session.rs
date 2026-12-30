// Split from net.rs (L5, issue #35). Bodies unchanged; visibility promoted
// to pub where siblings across the split need access.

use webprobe_support::ext::MenuMessage;

use super::rule_edits::{MATCH_REPLACE, SET_VALUES, UPDATE_HEADER};
use super::*;

tool_slot!(
    /// The final response of the macro that ran most recently: session rules
    /// fill `{name}` placeholders in their values from it (a bearer token out
    /// of a JSON login response, for instance).
    pub MacroLastResponse(Mutex<crate::macros::Answer>)
);

/// Session rule actions, as offered in the rule editor (Burp's list: set a
/// header, set a cookie value, use the cookie jar, run a macro, check the
/// session is valid, run a post-request macro). "use cookie" is WebProbe's
/// older "reuse the newest Set-Cookie value from history".
pub const SESSION_ACTIONS: [&str; 17] = [
    "set header",
    UPDATE_HEADER,
    "set cookie",
    "set parameter",
    SET_VALUES[0].0,
    SET_VALUES[1].0,
    SET_VALUES[2].0,
    SET_VALUES[3].0,
    MATCH_REPLACE,
    "use cookie",
    "use cookie jar",
    "run macro",
    "check session",
    "post-request macro",
    "invoke extension",
    AUTH_ACTION,
    SIGN_ACTION,
];

/// #2025: the action that signs the request with the rule's
/// [`SessionRule::sign`] scheme. Whatever its place in the list, it is
/// done after every other rule (and, for the Proxy, after match and
/// replace), over the request as it is then: see [`sign_proxied`].
pub const SIGN_ACTION: &str = "sign request";

/// "check session" recovery choice, offered next to the macros: instead of
/// running a login macro, ask the user to log in again in the browser
/// (Burp's "Prompt for in-browser session recovery"). The proxied login
/// feeds the cookie jar, and the waiting request picks the cookies up.
pub const BROWSER_RECOVERY: &str = "<in-browser session recovery>";

/// How long a request waits for the user to finish an in-browser login.
pub const BROWSER_RECOVERY_WAIT: Duration = Duration::from_secs(300);

/// A pending in-browser session recovery, shown to the user as a prompt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryRequest {
    pub id: u64,
    pub host: String,
    pub rule: String,
}

#[derive(Default)]
pub struct RecoveryState {
    pending: Option<RecoveryRequest>,
    answered: Option<(u64, bool)>,
    next_id: u64,
}

/// The prompt shared by every request that finds the session invalid: one
/// prompt at a time; requests that find it already open wait for the same
/// answer.
#[derive(Default)]
pub struct BrowserRecovery {
    state: webprobe_support::sync::Mutex<RecoveryState>,
    cv: std::sync::Condvar,
}

impl BrowserRecovery {
    /// The prompt the UI should show, if any.
    pub fn pending(&self) -> Option<RecoveryRequest> {
        self.state.lock().pending.clone()
    }

    /// The user's answer: `true` once they have logged in again.
    pub fn answer(&self, ok: bool) {
        let mut st = self.state.lock();
        if let Some(p) = st.pending.take() {
            st.answered = Some((p.id, ok));
            self.cv.notify_all();
        }
    }

    /// Block until the user answers (or `wait` passes, which counts as no).
    fn ask(&self, host: &str, rule: &str, wait: Duration, wake: impl Fn()) -> bool {
        let mut st = self.state.lock();
        let id = match &st.pending {
            Some(p) => p.id,
            None => {
                st.next_id += 1;
                let id = st.next_id;
                st.pending = Some(RecoveryRequest {
                    id,
                    host: host.to_string(),
                    rule: rule.to_string(),
                });
                id
            }
        };
        wake();
        let deadline = std::time::Instant::now() + wait;
        loop {
            if let Some((aid, ok)) = st.answered
                && aid == id
            {
                return ok;
            }
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                if st.pending.as_ref().is_some_and(|p| p.id == id) {
                    st.pending = None;
                }
                return false;
            }
            st = self
                .cv
                .wait_timeout(st, left)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }
}

/// Set one cookie of a request to `value`, replacing it if present.
pub fn set_request_cookie(raw: &[u8], name: &str, value: &str) -> Vec<u8> {
    let p = util::parse_http(raw);
    let existing = util::get_header(&p.headers, "Cookie").unwrap_or_default();
    let mut pairs: Vec<(String, String)> = existing
        .split(';')
        .filter_map(|c| {
            c.split_once('=')
                .map(|(n, v)| (n.trim().to_string(), v.trim().to_string()))
        })
        .filter(|(n, _)| !n.is_empty())
        .collect();
    match pairs.iter_mut().find(|(n, _)| n == name) {
        Some(pair) => pair.1 = value.to_string(),
        None => pairs.push((name.to_string(), value.to_string())),
    }
    webprobe_support::util::replace_or_add_header(
        raw,
        "Cookie",
        &pairs
            .iter()
            .map(|(n, v)| format!("{n}={v}"))
            .collect::<Vec<_>>()
            .join("; "),
    )
}

/// What one macro step did.
#[derive(Clone, Debug, PartialEq)]
pub struct MacroStepResult {
    /// Where the request went.
    pub service: webprobe_support::ext::HttpService,
    pub request: Vec<u8>,
    pub response: Option<Vec<u8>>,
    /// Parameters filled from a prior response or a preset value.
    pub derived: Vec<(String, String)>,
    /// The step's custom parameters found in its response.
    pub captured: Vec<(String, String)>,
}

/// #1855: say which parameters go out with their old value, because the
/// response they are read from has none for them.
fn warn_unfilled<'a>(shared: &Shared, who: &str, names: impl Iterator<Item = &'a str>) {
    let names: Vec<&str> = names.collect();
    if !names.is_empty() {
        shared.log(&format!(
            "{who} could not find a value for {} in the response: the old one was sent",
            names.join(", ")
        ));
    }
}

/// Run the steps of a macro text in order (see `macros.rs` for the format).
/// Each request goes to its [`step_target`], has its derived parameters filled from a prior response and
/// its preset ones set, and by default (Burp's) carries the cookie jar's
/// cookies and feeds the cookies it gets back to the jar; `nocookies` and
/// `noaccept` turn those off per step. Stops at the first step with no
/// response.
pub fn run_macro_text(shared: &Shared, text: &str) -> Vec<MacroStepResult> {
    let (results, last) = send_macro(shared, text);
    keep_answer(shared, last.as_ref());
    results
}

/// What [`expand_placeholders`] reads from now on.
fn keep_answer(shared: &Shared, last: Option<&crate::macros::Answer>) {
    if let Some(last) = last {
        let slot = shared.tool_state.get_or_insert::<MacroLastResponse>();
        slot.lock().clone_from(last);
    }
}

/// [`run_macro_text`] without keeping its answer; the last step's comes with
/// the results.
fn send_macro(
    shared: &Shared,
    text: &str,
) -> (Vec<MacroStepResult>, Option<crate::macros::Answer>) {
    run_macro_steps(
        &crate::macros::parse(text),
        &shared.session.cookie_jar,
        &mut |host, port, https, request| {
            // Explicit context: the guard no longer travels through a
            // thread-local (AR-04), so nested sends cannot lose it.
            let ctx = SendContext::capture().for_session();
            send_to(
                shared,
                &ctx,
                SendTarget::new(host, port, https),
                request,
                None,
            )
            .resp
        },
    )
}

/// Where a macro step's `request` goes: host, port, and whether over TLS. A
/// step without a server of its own goes where the Host header says, and over
/// TLS also for port 443.
pub fn step_target(step: &crate::macros::Step, request: &[u8]) -> (String, u16, bool) {
    if let Some((host, port)) = &step.to {
        return (host.clone(), *port, step.https);
    }
    let default_port = if step.https { 443 } else { 80 };
    let (host, port) = host_of(&util::parse_http(request), default_port);
    (host, port, step.https || port == 443)
}

/// Have `step` sent to this server. The step names it only when its Host
/// header does not.
pub fn aim_step(step: &mut crate::macros::Step, (host, port, https): (&str, u16, bool)) {
    // The step line has a port behind the address.
    let host = match host.contains(':') && !host.starts_with('[') {
        true => format!("[{host}]"),
        false => host.to_string(),
    };
    (step.https, step.to) = (https, None);
    let named = step_target(step, &step.request);
    let same = named.0.eq_ignore_ascii_case(&host) && (named.1, named.2) == (port, https);
    if !same && !host.is_empty() && port != 0 {
        step.to = Some((host, port));
    }
}

/// History item `e` as a macro step that sends `request`, its request, and
/// derives these parameters: its text block, ready to append to a macro.
pub fn recorded_step(
    e: &HistEntry,
    request: &[u8],
    derive: Vec<(String, Option<usize>)>,
) -> String {
    let mut step = crate::macros::plain_step(request);
    step.derive = derive;
    aim_step(&mut step, (&e.host, e.port, e.https));
    crate::macros::step_block(&step)
}

/// How a macro step is sent: host, port, whether to use TLS and the request;
/// the response, or `None` to end the run.
pub type MacroSend<'a> = dyn FnMut(&str, u16, bool, &[u8]) -> Option<Vec<u8>> + 'a;

/// The steps of a macro against any cookie jar and any way of sending: the
/// suite's macros use the shared jar, an authorization identity its own.
/// `send` gets host, port, whether to use TLS and the request, and returns
/// the response; `None` ends the run. Returns each step's result and the last
/// step's answer.
pub fn run_macro_steps(
    steps: &[crate::macros::Step],
    jar: &Mutex<webprobe_session::cookie_jar::CookieJar>,
    send: &mut MacroSend<'_>,
) -> (Vec<MacroStepResult>, Option<crate::macros::Answer>) {
    let mut results: Vec<MacroStepResult> = Vec::new();
    let mut answers: Vec<Option<crate::macros::Answer>> = Vec::new();
    for step in steps {
        let prior: Vec<_> = answers.iter().map(Option::as_ref).collect();
        let (request, derived) = crate::macros::prepare_with(step, &prior);
        let p = util::parse_http(&request);
        let (host, port, https) = step_target(step, &request);
        let request = if step.use_cookies {
            jar.lock().apply(&request, &host, https, util::now_secs())
        } else {
            request
        };
        let response = send(&host, port, https, &request);
        if let Some(resp) = response.as_ref().filter(|_| step.accept_cookies) {
            jar.lock()
                .update_from_response(&host, &p.path, resp, util::now_secs());
        }
        let failed = response.is_none();
        let answer = response
            .clone()
            .map(|resp| crate::macros::Answer::of(step, resp));
        let captured = answer.as_ref().map(|a| a.captured.clone());
        answers.push(answer);
        results.push(MacroStepResult {
            service: webprobe_support::ext::HttpService::new(&host, port, https),
            request,
            response,
            derived,
            captured: captured.unwrap_or_default(),
        });
        if failed {
            break;
        }
    }
    // The last step's answer: what a rule's placeholders are filled from.
    (results, answers.pop().flatten())
}

/// A rule value with each `{name}` replaced by that value from the most
/// recent macro response (custom parameter, form field, JSON member or
/// cookie). A placeholder
/// with no such value is left as written.
pub fn expand_placeholders(shared: &Shared, value: &str) -> String {
    if !value.contains('{') {
        return value.to_string();
    }
    let last = shared
        .tool_state
        .get_or_insert::<MacroLastResponse>()
        .lock()
        .clone();
    expand_from(&last, value)
}

/// [`expand_placeholders`] from one macro response.
fn expand_from(last: &crate::macros::Answer, value: &str) -> String {
    fill_placeholders(value, &|name| last.value(name))
}

/// `value` with each `{name}` replaced by what `named` gives for it; a
/// placeholder it has nothing for is left as written.
pub fn fill_placeholders(value: &str, named: &Named<'_>) -> String {
    let mut out = String::new();
    let mut rest = value;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        match rest[open..].find('}') {
            Some(close) => {
                let name = &rest[open + 1..open + close];
                match (!name.is_empty()).then(|| named(name)).flatten() {
                    Some(v) => out.push_str(&v),
                    None => out.push_str(&rest[open..=open + close]),
                }
                rest = &rest[open + close + 1..];
            }
            None => {
                out.push_str(&rest[open..]);
                rest = "";
            }
        }
    }
    out.push_str(rest);
    out
}

/// Run a stored macro by name. Returns the last step's response, or `None`
/// when the macro is unknown, empty, or a step got no response.
pub fn run_macro(shared: &Shared, name: &str) -> Option<crate::macros::Answer> {
    let (last, _) = send_stored_macro(shared, name);
    keep_answer(shared, last.as_ref());
    last
}

/// [`run_macro`] without keeping its answer, and with what each step sent
/// and got.
fn send_stored_macro(
    shared: &Shared,
    name: &str,
) -> (Option<crate::macros::Answer>, Vec<MenuMessage>) {
    let text = (shared.session.macros.lock().iter())
        .find(|m| m.name == name)
        .map(|m| m.request.clone());
    let Some(text) = text else {
        return Default::default();
    };
    let (results, answer) = send_macro(shared, &text);
    for (at, (step, result)) in crate::macros::parse(&text).iter().zip(&results).enumerate() {
        let missing = (step.derive.iter().map(|(name, _)| name.as_str()))
            .filter(|name| !result.derived.iter().any(|(n, _)| n == name));
        warn_unfilled(shared, &format!("Macro {name}, step {}", at + 1), missing);
    }
    let sent = results.into_iter().map(|step| MenuMessage {
        request: step.request,
        response: step.response,
        service: step.service,
        ..Default::default()
    });
    (answer, sent.collect())
}

/// Apply the proxy's session rules to a request before it is sent upstream.
pub fn apply_session_rules(
    shared: &Shared,
    req: &[u8],
    default_port: u16,
    https: bool,
) -> Result<Vec<u8>, String> {
    let (host, port) = host_of(&util::parse_http(req), default_port);
    apply_session_rules_at(shared, req, (&host, port, https)).map_err(|e| e.0)
}

/// [`apply_session_rules`] for a request to this host and port, whatever its
/// Host header says (#2358).
pub(super) fn apply_session_rules_at(
    shared: &Shared,
    req: &[u8],
    at: (&str, u16, bool),
) -> Result<Vec<u8>, Refused> {
    let ctx = SendContext::capture();
    let with_cookies = super::tool_log::jar_cookies(shared, &ctx, "Proxy", (at.0, at.2), req);
    // The Proxy signs later, after match and replace (`sign_proxied`).
    apply_rules(shared, &ctx, "Proxy", (req, &with_cookies), at, false)
}

/// #2025: the "sign request" rules that take this request of `tool`, each
/// with a time and a nonce of this request's own. `fill` fills a `{name}`
/// of the settings from a macro's answer, `say` reports.
fn sign_pass(
    shared: &Shared,
    trace: &super::session_trace::Recording<'_>,
    tool: &str,
    at: (&str, u16, bool),
    mut out: Vec<u8>,
    rules: &[SessionRule],
    fill: &dyn Fn(&str) -> String,
) -> Result<Vec<u8>, crate::signing::SignError> {
    let (host, port, https) = at;
    for rule in rules.iter().filter(|r| r.action == SIGN_ACTION) {
        let skipped = rule_skipped(shared, rule, tool, at, &out);
        trace.rule(rule, skipped, &out);
        if skipped.is_some() {
            continue;
        }
        // Never the settings themselves: they hold the secrets.
        let say = |text: String| {
            shared.log_seldom(&text);
            trace.note(&text);
        };
        let Some(signing) = &rule.sign else {
            say(format!(
                "Session rule '{}' has no signing scheme: the request is not signed",
                rule.name
            ));
            continue;
        };
        let to = crate::signing::Target { host, port, https };
        let fresh = crate::signing::Fresh::new();
        match signing.resolved(fill).sign(&out, to, &fresh) {
            Ok(signed) => {
                out = signed;
                say(format!(
                    "Session rule '{}' signed the request with {}",
                    rule.name,
                    signing.label()
                ));
            }
            Err(why) => {
                let why = crate::signing::SignError(format!(
                    "Session rule '{}' could not sign the request: {why}",
                    rule.name
                ));
                trace.failed(&why.0);
                return Err(why);
            }
        }
    }
    Ok(out)
}

/// #2025: the Proxy's "sign request" rules, for a request that the other
/// session rules and match and replace are through with. The tools sign
/// at the end of their session rules; the Proxy's match and replace comes
/// after its session rules, so its signature is made here. The tracer
/// shows it as an entry of its own.
pub fn sign_proxied(
    shared: &Shared,
    req: &[u8],
    default_port: u16,
    https: bool,
) -> Result<Option<Vec<u8>>, crate::signing::SignError> {
    let (host, port) = host_of(&util::parse_http(req), default_port);
    sign_proxied_at(shared, req, (&host, port, https))
}

/// [`sign_proxied`] for a request to this host and port (#2358).
pub fn sign_proxied_at(
    shared: &Shared,
    req: &[u8],
    at: (&str, u16, bool),
) -> Result<Option<Vec<u8>>, crate::signing::SignError> {
    let rules: Vec<SessionRule> = (shared.session.rules.lock().iter())
        .filter(|r| r.action == SIGN_ACTION && r.enabled)
        .cloned()
        .collect();
    if rules.is_empty() {
        return Ok(None);
    }
    if !(rules.iter()).any(|rule| rule_applies(shared, rule, "Proxy", at, req)) {
        return Ok(None);
    }
    let trace = shared.session.tracer.follow("Proxy", at.0, req);
    let fill = |value: &str| expand_placeholders(shared, value);
    let out = sign_pass(shared, &trace, "Proxy", at, req.to_vec(), &rules, &fill)?;
    trace.done(&out);
    Ok(Some(out))
}

/// Whether `rule` is for this request of `tool`.
fn rule_applies(
    shared: &Shared,
    rule: &SessionRule,
    tool: &str,
    at: (&str, u16, bool),
    req: &[u8],
) -> bool {
    rule_skipped(shared, rule, tool, at, req).is_none()
}

/// Why `rule` is not for this request of `tool`; None when it is.
/// Whether any session rule of `tool` takes this request, so that the request
/// gets its session from the rule.
pub fn session_rule_takes(shared: &Shared, tool: &str, at: (&str, u16, bool), req: &[u8]) -> bool {
    let rules = shared.session.rules.lock().clone();
    rules
        .iter()
        .any(|rule| rule_skipped(shared, rule, tool, at, req).is_none())
}

fn rule_skipped(
    shared: &Shared,
    rule: &SessionRule,
    tool: &str,
    (host, port, https): (&str, u16, bool),
    req: &[u8],
) -> Option<&'static str> {
    if !rule.enabled {
        return Some("the rule is off");
    }
    if !rule.tools.iter().any(|t| t == tool) {
        return Some("the rule is not for this tool");
    }
    if !pattern_matches(&rule.host_match, false, host) {
        return Some("the host does not match");
    }
    let url = || {
        let origin = history_host(&HistEntry {
            host: host.to_string(),
            port,
            https,
            ..Default::default()
        });
        origin + &path_of(&util::parse_http(req))
    };
    let in_urls = match &rule.urls {
        UrlScope::All => true,
        UrlScope::Target => in_scope(shared, &url()),
        UrlScope::Own(scope) => scope.in_scope(&url()),
    };
    if !in_urls {
        return Some("the URL is not in the rule's scope");
    }
    // Burp's documentation: that action works on the entire request and does
    // not take the parameter scope into account.
    let named = rule.named_params.is_empty()
        || rule.action == MATCH_REPLACE
        || (rule.named_params.iter())
            .any(|name| crate::macros::param_location(req, name).is_some());
    (!named).then_some("the request has none of the rule's parameters")
}

/// Whether a session rule for this proxied request, of which only the head
/// is there, would look at its body, change it or send the request itself.
pub(super) fn rules_need_body(shared: &Shared, head: &[u8], at: (&str, u16, bool)) -> bool {
    let rules = shared.session.rules.lock().clone();
    rules.into_iter().any(|mut rule| {
        let head_only = matches!(
            rule.action.as_str(),
            "set header" | UPDATE_HEADER | "set cookie" | "use cookie" | "use cookie jar"
        ) && rule.named_params.is_empty()
            // A value made from the body (`conversion_tags::session_value`).
            && !["{request:body}", "{request:param:"]
                .iter()
                .any(|blank| rule.value.contains(blank));
        // The parameters may be in the body: only the rest of the scope says.
        rule.named_params.clear();
        !head_only && rule_applies(shared, &rule, "Proxy", at, head)
    })
}

/// Apply the enabled session rules whose tool, URL and parameter scope take
/// the request, in order, to a request about to be sent.
///
/// * set header: `Name: value`
/// * set cookie: `name=value`, replacing that cookie in the request
/// * set parameter: `name=value`, where the request has that parameter
/// * update header, update parameter or cookie: only what the request has;
///   "update or add ..." adds it where the request has none
/// * match and replace: every match in the request line, headers and body
/// * use cookie: reuse the newest Set-Cookie value of that name from history
/// * use cookie jar: put the jar's cookies for this URL on the request
/// * run macro: run the named macro first, then update the request's
///   cookies from the jar (which the macro's response has just fed), its
///   parameters from the macro's last response and its headers from that
///   response's custom parameters
/// * invoke extension: the extension's action changes the request; it sees
///   what the macro of an earlier rule sent and got
/// * check session: send the request as it stands, or run the check's own
///   macro, and look for the rule's expression in the response; when that
///   shows the session is invalid, run the named macro (a login) and update
///   the request's cookies. When it is valid, `stop_if_valid` ends the rules
/// * apply authentication: write the rule's credential into the request
///   (`rule_auth`); a request whose credential cannot be made is not sent
/// * sign request: after all the rules above, whatever its place among
///   them, and also when a valid session ended them: the rule's scheme
///   signs the request as it then is ([`SIGN_ACTION`])
///
/// A `{name}` in a value is filled from the macro that ran for this request,
/// if one did: requests of other threads run the same macros meanwhile, and
/// each must send the token it was given. Otherwise from the last macro run
/// for any request.
pub fn apply_session_rules_for(
    shared: &Shared,
    ctx: &SendContext,
    tool: &str,
    req: &[u8],
    default_port: u16,
    https: bool,
) -> Result<Vec<u8>, String> {
    let (host, port) = host_of(&util::parse_http(req), default_port);
    apply_rules_to(shared, ctx, tool, (req, req), (&host, port, https)).map_err(|e| e.0)
}

/// `e` with the `Authorization` header the Scanner's session rules give it,
/// when that carries a JWT: the checks for a token whose signature is not
/// looked at start from one that is in the request. The rules go on renewing
/// it in each request of the audit that has it unchanged.
pub(crate) fn show_rule_token(shared: &Shared, e: &mut HistEntry) {
    let request = e.req_raw.to_vec();
    let token = |raw: &[u8]| util::get_header(&util::parse_http(raw).headers, "Authorization");
    if token(&request).is_some() {
        return;
    }
    let at = (e.host.as_str(), e.port, e.https);
    let gives = |rule: &SessionRule| {
        rule.action == AUTH_ACTION
            || (rule.value.trim_start().to_ascii_lowercase()).starts_with("authorization")
    };
    let rules = shared.session.rules.lock().clone();
    if !rules
        .iter()
        .any(|rule| gives(rule) && rule_applies(shared, rule, "Scanner", at, &request))
    {
        return;
    }
    let ctx = SendContext::capture();
    let Ok(sent) = apply_session_rules_for(shared, &ctx, "Scanner", &request, e.port, e.https)
    else {
        return;
    };
    let Some(value) = token(&sent) else { return };
    let jwt = value.trim();
    let jwt = jwt.strip_prefix("Bearer ").unwrap_or(jwt);
    if webprobe_support::jwt::Jwt::parse(jwt).is_none() {
        return;
    }
    if let Some(line_end) = request.windows(2).position(|w| w == b"\r\n") {
        let mut with = request;
        let header = format!("Authorization: {value}\r\n");
        with.splice(line_end + 2..line_end + 2, header.into_bytes());
        e.req_raw = with.into();
    }
}

/// [`apply_session_rules_for`] for a request the cookie jar has been through:
/// `built` is the request as the tool made it. What an audit put in is found
/// by that one, so that a cookie the jar refreshed is not taken for a payload.
pub(super) fn apply_rules_to(
    shared: &Shared,
    ctx: &SendContext,
    tool: &str,
    (built, req): (&[u8], &[u8]),
    at: (&str, u16, bool),
) -> Result<Vec<u8>, Refused> {
    apply_rules(shared, ctx, tool, (built, req), at, true)
}

/// Why the rules stopped a request: what the caller reports in its place.
pub(super) struct Refused(pub(super) String);

/// [`apply_session_rules_for`]; `sign` is whether the "sign request" rules
/// are done at the end, or left to the caller (the Proxy, which has match
/// and replace to do first).
fn apply_rules(
    shared: &Shared,
    ctx: &SendContext,
    tool: &str,
    (built, req): (&[u8], &[u8]),
    (host, port, https): (&str, u16, bool),
    sign: bool,
) -> Result<Vec<u8>, Refused> {
    if ctx.in_session {
        return Ok(req.to_vec());
    }
    let rules = shared.session.rules.lock().clone();
    if rules.is_empty() {
        return Ok(req.to_vec());
    }
    let host = host.to_string();
    let mut out = req.to_vec();
    let trace = shared.session.tracer.follow(tool, &host, req);
    // To the event log, and to the tracer while it is open.
    let say = |text: String| {
        shared.log_seldom(&text);
        trace.note(&text);
    };
    let from_jar = |rule: &SessionRule, out: &[u8]| {
        let jar = shared.session.cookie_jar.lock();
        jar.apply_some(out, &host, https, util::now_secs(), |name| {
            rule.cookies.admits(name) && ctx.sets_cookie(built, name)
        })
    };
    // What the last macro run for this request answered.
    let own = std::cell::RefCell::new(None::<crate::macros::Answer>);
    // What it sent and got, for an extension action that comes after it.
    let sent = std::cell::RefCell::new(Vec::<MenuMessage>::new());
    // A `{name}` in the settings of a signing or authentication rule.
    // Conversion tags are not read there: the settings hold keys, which
    // must stay as they are.
    let fill_signing = |value: &str| match own.borrow().as_ref() {
        Some(answer) => expand_from(answer, value),
        None => expand_placeholders(shared, value),
    };
    // The value a rule sets. With conversion tags on for session rules it
    // is made by them, and a value that cannot be made sets nothing.
    let fill = |rule: &SessionRule, out: &[u8]| {
        let value = rule.value.as_str();
        let named = |name: &str| match own.borrow().as_ref() {
            Some(answer) => answer.value(name),
            None => {
                let last = shared.tool_state.get_or_insert::<MacroLastResponse>();
                let last = last.lock();
                last.value(name)
            }
        };
        let made = rule_text().and_then(|tags| tags.session_value(shared, value, out, &named));
        match made {
            Some(Ok(text)) => Some(text),
            Some(Err(why)) => {
                say(format!(
                    "Session rule '{}' changed nothing: {why}",
                    rule.name
                ));
                None
            }
            None => Some(match own.borrow().as_ref() {
                Some(answer) => expand_from(answer, value),
                None => expand_placeholders(shared, value),
            }),
        }
    };
    // Run the rule's macro and update the request from what it left.
    let after_macro = |rule: &SessionRule, out: &[u8]| {
        let mut last = None;
        if !rule.value.is_empty() {
            (last, *sent.borrow_mut()) = send_stored_macro(shared, &rule.value);
            keep_answer(shared, last.as_ref());
        }
        let mut out = from_jar(rule, out);
        if let Some(last) = &last {
            let mut unfilled = Vec::new();
            for name in crate::macros::param_names(&out) {
                if !rule.params.admits(&name) || !ctx.sets_param(built, &name) {
                    continue;
                }
                match last.value(&name) {
                    Some(value) => {
                        out = crate::macros::substitute_param(&out, &name, &value);
                    }
                    None => unfilled.push(name),
                }
            }
            // Burp's "parameters and headers": a header the request has takes
            // the custom parameter of its name.
            for (name, value) in &last.captured {
                let headers = util::parse_http(&out).headers;
                let Some((header, _)) = headers.iter().find(|(h, _)| h.eq_ignore_ascii_case(name))
                else {
                    continue;
                };
                // A line break would start another header.
                if rule.params.admits(name)
                    && ctx.sets_header(built, header)
                    && !value.contains(['\r', '\n'])
                {
                    out = util::replace_or_add_header(&out, header, value);
                }
            }
            // A rule for every parameter there may be is not about each one.
            if rule.params.only {
                let who = format!("Session rule '{}'", rule.name);
                warn_unfilled(shared, &who, unfilled.iter().map(String::as_str));
            }
        }
        let ran = last.is_some();
        if ran {
            *own.borrow_mut() = last;
        }
        (out, ran)
    };
    // What "check session" does about an invalid session.
    let recover = |rule: &SessionRule, out: &[u8]| {
        if rule.value == BROWSER_RECOVERY {
            say(format!(
                "Session rule '{}': session invalid, waiting for an in-browser login to {host}",
                rule.name
            ));
            let ok = shared.session.browser_recovery.ask(
                &host,
                &rule.name,
                BROWSER_RECOVERY_WAIT,
                || shared.wake(),
            );
            say(format!(
                "Session rule '{}': in-browser recovery {}",
                rule.name,
                if ok { "done" } else { "cancelled" }
            ));
            return from_jar(rule, out);
        }
        let (out, ok) = after_macro(rule, out);
        say(format!(
            "Session rule '{}': session invalid, macro {} {}",
            rule.name,
            rule.value,
            if ok { "ran" } else { "did not run" }
        ));
        out
    };
    for rule in rules.iter().cloned() {
        // Signing is the last thing done to the request.
        if rule.action == SIGN_ACTION {
            continue;
        }
        let skipped = rule_skipped(shared, &rule, tool, (&host, port, https), &out);
        trace.rule(&rule, skipped, &out);
        if skipped.is_some() {
            continue;
        }
        match rule.action.as_str() {
            action @ ("set header" | UPDATE_HEADER) => {
                let Some(filled) = fill(&rule, &out) else {
                    continue;
                };
                if let Some((name, value)) = filled.split_once(':') {
                    if !ctx.sets_header(built, name.trim()) {
                        trace.note("The scan's payload is in that header: it was left as it is");
                        continue;
                    }
                    if action == UPDATE_HEADER && !super::rule_edits::has_header(&out, name.trim())
                    {
                        trace.note("The request does not have that header");
                        continue;
                    }
                    out = webprobe_support::util::replace_or_add_header(
                        &out,
                        name.trim(),
                        value.trim(),
                    );
                    say(format!(
                        "Session rule '{}' set {} header",
                        rule.name,
                        name.trim()
                    ));
                }
            }
            "set cookie" => {
                let Some(filled) = fill(&rule, &out) else {
                    continue;
                };
                if let Some((name, value)) = filled.split_once('=')
                    && ctx.sets_cookie(built, name.trim())
                {
                    out = set_request_cookie(&out, name.trim(), value.trim());
                    say(format!(
                        "Session rule '{}' set cookie {}",
                        rule.name,
                        name.trim()
                    ));
                }
            }
            "set parameter" => {
                let Some(filled) = fill(&rule, &out) else {
                    continue;
                };
                if let Some((name, value)) = filled.split_once('=')
                    && ctx.sets_param(built, name.trim())
                {
                    out = crate::macros::substitute_param(&out, name.trim(), value.trim());
                    say(format!(
                        "Session rule '{}' set parameter {}",
                        rule.name,
                        name.trim()
                    ));
                }
            }
            MATCH_REPLACE => {
                let pattern = (rule.check.as_str(), rule.check_how.regex);
                match super::rule_edits::match_and_replace(ctx, built, &out, pattern, &rule.value) {
                    Ok(Some(replaced)) => {
                        out = replaced;
                        say(format!(
                            "Session rule '{}' replaced what it matched",
                            rule.name
                        ));
                    }
                    Ok(None) => trace.note("Nothing in the request matches"),
                    Err(why) => say(format!(
                        "Session rule '{}' changed nothing: {why}",
                        rule.name
                    )),
                }
            }
            "use cookie" => {
                if ctx.sets_cookie(built, rule.value.trim())
                    && let Some(value) = latest_cookie(shared, rule.value.trim())
                {
                    out = append_cookie(&out, rule.value.trim(), &value);
                    say(format!(
                        "Session rule '{}' reused cookie {}",
                        rule.name, rule.value
                    ));
                }
            }
            "use cookie jar" => out = from_jar(&rule, &out),
            AUTH_ACTION => {
                let Some(credential) = &rule.auth else {
                    say(format!(
                        "Session rule '{}' has no authentication method: the request is sent without",
                        rule.name
                    ));
                    continue;
                };
                let filled = credential.method.resolved(&fill_signing);
                match super::rule_auth::apply(shared, ctx, &filled, &out) {
                    // Never the settings themselves: they hold the secrets.
                    Ok(super::rule_auth::Applied::Put(request)) => {
                        out = request;
                        say(format!(
                            "Session rule '{}' applied authentication: {}",
                            rule.name,
                            credential.method.label()
                        ));
                    }
                    Ok(super::rule_auth::Applied::Payload) => trace.note(
                        "The scan's payload is where the credential goes: it was left as it is",
                    ),
                    Ok(super::rule_auth::Applied::NoPlace) => {
                        trace.note("The request is not a SOAP message: it was left as it is");
                    }
                    Err(why) => {
                        let why = format!(
                            "Session rule '{}' could not apply authentication: {why}",
                            rule.name
                        );
                        trace.failed(&why);
                        return Err(Refused(why));
                    }
                }
            }
            "invoke extension" => {
                let exts = shared.ext_hooks.lock().active_hooks();
                let svc = webprobe_support::ext::HttpService::new(&host, port, https);
                match exts.iter().find(|e| {
                    e.ui()
                        .is_some_and(|u| u.session_actions.contains(&rule.value))
                }) {
                    Some(e) => {
                        match e.session_action(tool, &rule.value, &svc, &out, &sent.borrow()) {
                            Ok(r) => {
                                out = r;
                                say(format!(
                                    "Session rule '{}' invoked the extension action {}",
                                    rule.name, rule.value
                                ));
                            }
                            Err(why) => say(format!(
                                "Session rule '{}': the extension action {} failed: {why}",
                                rule.name, rule.value
                            )),
                        }
                    }
                    None => say(format!(
                        "Session rule '{}': no loaded extension provides the action {}",
                        rule.name, rule.value
                    )),
                }
            }
            "run macro" => {
                let ok;
                (out, ok) = after_macro(&rule, &out);
                say(format!(
                    "Session rule '{}' ran macro {}: {}",
                    rule.name,
                    rule.value,
                    if ok { "ok" } else { "failed" }
                ));
            }
            "check session" if !rule.check_how.by_macro.is_empty() => {
                let valid = if shared.session.vouched_for(&rule) {
                    trace.note("The session was valid shortly before: not checked");
                    true
                } else {
                    let by_macro = &rule.check_how.by_macro;
                    // Not kept: a `{name}` stands for what a login answered.
                    let (answer, _) = send_stored_macro(shared, by_macro);
                    let found = answer.and_then(|a| session_invalid(shared, &rule, a.response()));
                    shared.session.checked(&rule, found == Some(false));
                    let Some(invalid) = found else {
                        say(format!(
                            "Session rule '{}': the session was not checked with macro {by_macro}",
                            rule.name
                        ));
                        continue;
                    };
                    if invalid {
                        out = recover(&rule, &out);
                    }
                    !invalid
                };
                if valid && rule.check_how.stop_if_valid {
                    trace.note(STOPPED);
                    break;
                }
            }
            "check session" => {
                let probe_ctx = SendContext::capture().for_session();
                let probe = send_to(
                    shared,
                    &probe_ctx,
                    SendTarget::new(&host, port, https),
                    &out,
                    None,
                );
                let Some(resp) = probe.resp else {
                    say(format!(
                        "Session rule '{}': validation request failed",
                        rule.name
                    ));
                    let why = format!(
                        "session validation failed with an unknown origin outcome: {}",
                        probe.error.as_deref().unwrap_or("missing response")
                    );
                    trace.failed(&why);
                    return Err(Refused(why));
                };
                if util::find_head_end(&resp).is_none()
                    || !util::parse_http(&resp)
                        .status
                        .parse::<u16>()
                        .is_ok_and(|s| s >= 200)
                {
                    let why =
                        "session validation returned no final response; unknown origin outcome";
                    trace.failed(why);
                    return Err(Refused(why.into()));
                }
                match session_invalid(shared, &rule, &crate::macros::plain(&resp)) {
                    Some(true) => out = recover(&rule, &out),
                    Some(false) if rule.check_how.stop_if_valid => {
                        trace.note(STOPPED);
                        break;
                    }
                    Some(false) => trace.note("The session is valid"),
                    None => {}
                }
            }
            action => {
                let Some(add) = super::rule_edits::set_value_action(action) else {
                    continue;
                };
                let Some(filled) = fill(&rule, &out) else {
                    continue;
                };
                let Some((name, value)) = filled.split_once('=') else {
                    continue;
                };
                let (name, value) = (name.trim(), value.trim());
                match super::rule_edits::set_value(ctx, built, &out, (name, value), add) {
                    Ok(set) => {
                        out = set;
                        say(format!("Session rule '{}' set {name}", rule.name));
                    }
                    Err(why) => trace.note(&format!("{name} was not set: {why}")),
                }
            }
        }
    }
    if sign {
        let at = (host.as_str(), port, https);
        out = sign_pass(shared, &trace, tool, at, out, &rules, &fill_signing)
            .map_err(|e| Refused(e.0))?;
    }
    trace.done(&out);
    Ok(out)
}

/// Told to the tracer when a check ends the rules.
const STOPPED: &str = "The session is valid: the rules after this one are not used";

/// Whether `response` (its body decoded) shows an invalid session. None, and
/// a line in the log, when the rule's expression is not a valid one: then
/// nothing is known about the session.
fn session_invalid(shared: &Shared, rule: &SessionRule, response: &[u8]) -> Option<bool> {
    match rule.check_how.finds(&rule.check, response) {
        Ok(found) => Some(found == rule.check_invalid_on_match),
        Err(why) => {
            shared.log(&format!(
                "Session rule '{}': the expression to look for is not valid: {why}",
                rule.name
            ));
            None
        }
    }
}

/// Run the "post-request macro" rules for a request that was just sent.
pub fn run_post_request_rules(
    shared: &Shared,
    ctx: &SendContext,
    tool: &str,
    at: (&str, u16, bool),
    request: &[u8],
) {
    if ctx.in_session {
        return;
    }
    let rules = shared.session.rules.lock().clone();
    for rule in rules {
        if rule.action == "post-request macro" && rule_applies(shared, &rule, tool, at, request) {
            let ok = run_macro(shared, &rule.value).is_some();
            shared.log(&format!(
                "Session rule '{}' ran post-request macro {}: {}",
                rule.name,
                rule.value,
                if ok { "ok" } else { "failed" }
            ));
        }
    }
}

pub fn push_ws(shared: &Shared, host: &str, direction: &str, opcode: &str, payload: &[u8]) -> u64 {
    push_ws_in(shared, 0, host, direction, opcode, payload)
}

/// Record one WebSocket message of connection `socket` (bytes kept exactly).
pub fn push_ws_in(
    shared: &Shared,
    socket: u64,
    host: &str,
    direction: &str,
    opcode: &str,
    payload: &[u8],
) -> u64 {
    let id = shared.ws.next_id.fetch_add(1, Ordering::SeqCst);
    push_ws_row(shared, id, socket, host, direction, opcode, payload);
    id
}

/// A handshake row kept so the history can still name the URL after the live
/// connection is gone. It is not a message, so it takes no history number.
pub fn push_ws_handshake(shared: &Shared, socket: u64, host: &str, opcode: &str, payload: &[u8]) {
    push_ws_row(shared, 0, socket, host, "handshake", opcode, payload);
}

fn push_ws_row(
    shared: &Shared,
    id: u64,
    socket: u64,
    host: &str,
    direction: &str,
    opcode: &str,
    payload: &[u8],
) {
    shared.ws.history.push(WsEntry {
        id,
        ts: util::now_secs(),
        host: host.to_string(),
        direction: direction.to_string(),
        opcode: opcode.to_string(),
        payload: payload.into(),
        socket,
    });
    shared.wake();
}
