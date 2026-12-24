// Split from net.rs (L5, issue #35). Bodies unchanged; visibility promoted
// to pub where siblings across the split need access.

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
pub const SESSION_ACTIONS: [&str; 9] = [
    "set header",
    "set cookie",
    "set parameter",
    "use cookie",
    "use cookie jar",
    "run macro",
    "check session",
    "post-request macro",
    "invoke extension",
];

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
    webprobe_session::cookie_jar::set_cookies(raw, [(name, value)])
}

/// A request that a check or an attack made from another one. What it
/// changed is the test: the cookie jar and the session handling rules leave
/// that alone, or the payload would never be sent (#1806), and keep the rest
/// of the request up to date.
#[derive(Clone, Debug, PartialEq)]
pub struct Variant {
    base: Vec<u8>,
    sent: Vec<u8>,
}

impl Variant {
    /// `sent`, made from `base`, for a send under `ctx`. None when neither
    /// the jar nor a rule would change it, so nothing needs to be kept.
    pub fn of(
        shared: &Shared,
        ctx: &SendContext,
        base: impl FnOnce() -> Vec<u8>,
        sent: &[u8],
    ) -> Option<Arc<Self>> {
        let tool = ctx.tool?;
        let from_jar = {
            let jar = shared.session.cookie_jar.lock();
            jar.applies_to(tool) && !jar.cookies.is_empty()
        };
        (from_jar || !shared.session.rules.lock().is_empty()).then(|| {
            Arc::new(Self {
                base: base(),
                sent: sent.to_vec(),
            })
        })
    }

    /// The test is about cookie `name`: it has another value, was added or
    /// was left out, or the request goes without any cookie on purpose.
    pub fn changes_cookie(&self, name: &str) -> bool {
        fn header(request: &[u8]) -> Option<String> {
            util::get_header(&util::parse_http(request).headers, "Cookie")
        }
        let values = |held: &Option<String>| -> Vec<String> {
            held.iter()
                .flat_map(|h| h.split(';'))
                .filter_map(|p| p.split_once('='))
                .filter(|(n, _)| n.trim() == name)
                .map(|(_, v)| v.trim().to_string())
                .collect()
        };
        let (base, sent) = (header(&self.base), header(&self.sent));
        (base.is_some() && sent.is_none()) || values(&base) != values(&sent)
    }

    /// The test is about parameter `name`.
    pub fn changes_param(&self, name: &str) -> bool {
        crate::macros::param_values(&self.base, name)
            != crate::macros::param_values(&self.sent, name)
    }

    /// The test is about header `name`.
    pub fn changes_header(&self, name: &str) -> bool {
        let values = |request: &[u8]| -> Vec<String> {
            util::parse_http(request)
                .headers
                .into_iter()
                .filter(|(n, _)| n.eq_ignore_ascii_case(name))
                .map(|(_, v)| v)
                .collect()
        };
        values(&self.base) != values(&self.sent)
    }
}

/// What one macro step did.
#[derive(Clone, Debug, PartialEq)]
pub struct MacroStepResult {
    pub request: Vec<u8>,
    pub response: Option<Vec<u8>>,
    /// Parameters filled from a prior response or a preset value.
    pub derived: Vec<(String, String)>,
    /// The step's custom parameters found in its response.
    pub captured: Vec<(String, String)>,
    /// Parameters to derive that no prior response had a value for: the
    /// request kept the ones it was recorded with.
    pub missing: Vec<String>,
}

/// Run the steps of a macro text in order (see `macros.rs` for the format).
/// Each request goes to the host in its Host header (TLS for an `https` step
/// or port 443), has its derived parameters filled from a prior response and
/// its preset ones set, and by default (Burp's) carries the cookie jar's
/// cookies and feeds the cookies it gets back to the jar; `nocookies` and
/// `noaccept` turn those off per step. Stops at the first step with no
/// response.
pub fn run_macro_text(shared: &Shared, text: &str) -> Vec<MacroStepResult> {
    macro_answers(shared, text).0
}

/// [`run_macro_text`], with the last step's answer.
fn macro_answers(
    shared: &Shared,
    text: &str,
) -> (Vec<MacroStepResult>, Option<crate::macros::Answer>) {
    let (results, last) = run_macro_steps(
        &crate::macros::parse(text),
        &shared.session.cookie_jar,
        &mut |host, port, https, request| {
            // Explicit context: the guard no longer travels through a
            // thread-local (AR-04), so nested sends cannot lose it.
            let ctx = SendContext::capture().for_session();
            if https {
                send_tls_raw_with(shared, &ctx, host, port, request, None).resp
            } else {
                send_raw_with(shared, &ctx, host, port, request, None).resp
            }
        },
    );
    for (i, step) in results.iter().enumerate() {
        if !step.missing.is_empty() {
            shared.log(&format!(
                "Macro step {}: no value found for {}; the recorded one was sent",
                i + 1,
                step.missing.join(", ")
            ));
        }
    }
    if let Some(answer) = &last {
        *shared
            .tool_state
            .get_or_insert::<MacroLastResponse>()
            .lock() = answer.clone();
    }
    (results, last)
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
        let missing = step
            .derive
            .iter()
            .map(|(name, _)| name)
            .filter(|name| !derived.iter().any(|(filled, _)| filled == *name))
            .cloned()
            .collect();
        let p = util::parse_http(&request);
        let (host, port) = host_of(&p, if step.https { 443 } else { 80 });
        let https = step.https || port == 443;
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
            .as_deref()
            .map(|resp| crate::macros::Answer::of(step, resp));
        let captured = answer.as_ref().map(|a| a.captured.clone());
        answers.push(answer);
        results.push(MacroStepResult {
            request,
            response,
            derived,
            captured: captured.unwrap_or_default(),
            missing,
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
    let mut out = String::new();
    let mut rest = value;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        match rest[open..].find('}') {
            Some(close) => {
                let name = &rest[open + 1..open + close];
                match (!name.is_empty() && !last.response.is_empty())
                    .then(|| last.value(name))
                    .flatten()
                {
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

/// Run a stored macro by name. Returns the last step's answer, or `None`
/// when the macro is unknown, empty, or a step got no response.
pub fn run_macro(shared: &Shared, name: &str) -> Option<crate::macros::Answer> {
    let text = shared
        .session
        .macros
        .lock()
        .iter()
        .find(|m| m.name == name)
        .map(|m| m.request.clone())?;
    macro_answers(shared, &text).1
}

/// Apply the proxy's session rules to a request before it is sent upstream.
pub fn apply_session_rules(
    shared: &Shared,
    req: &[u8],
    default_port: u16,
) -> Result<Vec<u8>, String> {
    apply_session_rules_for(
        shared,
        &SendContext::capture(),
        "Proxy",
        req,
        default_port,
        default_port == 443,
    )
}

/// Whether `rule` is for this request of `tool`.
fn rule_applies(
    shared: &Shared,
    rule: &SessionRule,
    tool: &str,
    (host, port, https): (&str, u16, bool),
    req: &[u8],
) -> bool {
    if !rule.enabled
        || !rule.tools.iter().any(|t| t == tool)
        || !pattern_matches(&rule.host_match, false, host)
    {
        return false;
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
    in_urls
        && (rule.named_params.is_empty()
            || (rule.named_params.iter())
                .any(|name| crate::macros::param_location(req, name).is_some()))
}

/// Apply the enabled session rules whose tool, URL and parameter scope take
/// the request, in order, to a request about to be sent.
///
/// * set header: `Name: value`
/// * set cookie: `name=value`, replacing that cookie in the request
/// * set parameter: `name=value`, where the request has that parameter
/// * use cookie: reuse the newest Set-Cookie value of that name from history
/// * use cookie jar: put the jar's cookies for this URL on the request
/// * run macro: run the named macro first, then update the request's
///   cookies from the jar (which the macro's response has just fed) and its
///   parameters from the macro's last response
/// * check session: send the request as it stands and look for the rule's
///   expression in the response; when that shows the session is invalid,
///   run the named macro (a login) and update the request's cookies
pub fn apply_session_rules_for(
    shared: &Shared,
    ctx: &SendContext,
    tool: &str,
    req: &[u8],
    default_port: u16,
    https: bool,
) -> Result<Vec<u8>, String> {
    if ctx.in_session {
        return Ok(req.to_vec());
    }
    let rules = shared.session.rules.lock().clone();
    if rules.is_empty() {
        return Ok(req.to_vec());
    }
    let parts = util::parse_http(req);
    let (host, port) = host_of(&parts, default_port);
    let mut out = req.to_vec();
    // What the request is there to test is not a rule's to set.
    let variant = ctx.variant.as_deref();
    let own_cookie = |name: &str| variant.is_some_and(|v| v.changes_cookie(name));
    let own_param = |name: &str| variant.is_some_and(|v| v.changes_param(name));
    let own_header = |name: &str| variant.is_some_and(|v| v.changes_header(name));
    let from_jar = |rule: &SessionRule, out: &[u8]| {
        let jar = shared.session.cookie_jar.lock();
        jar.apply_some(out, &host, https, util::now_secs(), |name| {
            rule.cookies.admits(name) && !own_cookie(name)
        })
    };
    // Run the rule's macro and update the request from what it left.
    let after_macro = |rule: &SessionRule, out: &[u8]| {
        let last = (!rule.value.is_empty())
            .then(|| run_macro(shared, &rule.value))
            .flatten();
        let mut out = from_jar(rule, out);
        let mut missing = Vec::new();
        if let Some(last) = &last {
            for name in crate::macros::param_names(&out) {
                if !rule.params.admits(&name) || own_param(&name) {
                    continue;
                }
                match last.value(&name) {
                    Some(value) => out = crate::macros::substitute_param(&out, &name, &value),
                    // Most parameters have no value there when the rule
                    // takes them all: only one it names is worth a word.
                    None if rule.params.only => missing.push(name),
                    None => {}
                }
            }
        }
        if !missing.is_empty() {
            shared.log(&format!(
                "Session rule '{}': macro {} gave no value for {}; the request keeps its own",
                rule.name,
                rule.value,
                missing.join(", ")
            ));
        }
        (out, last.is_some())
    };
    for rule in rules {
        if !rule_applies(shared, &rule, tool, (&host, port, https), &out) {
            continue;
        }
        match rule.action.as_str() {
            "set header" => {
                let filled = expand_placeholders(shared, &rule.value);
                if let Some((name, value)) = filled.split_once(':')
                    && !own_header(name.trim())
                {
                    out = webprobe_support::util::replace_or_add_header(
                        &out,
                        name.trim(),
                        value.trim(),
                    );
                    shared.log(&format!(
                        "Session rule '{}' set {} header",
                        rule.name,
                        name.trim()
                    ));
                }
            }
            "set cookie" => {
                let filled = expand_placeholders(shared, &rule.value);
                if let Some((name, value)) = filled.split_once('=')
                    && !own_cookie(name.trim())
                {
                    out = set_request_cookie(&out, name.trim(), value.trim());
                    shared.log(&format!(
                        "Session rule '{}' set cookie {}",
                        rule.name,
                        name.trim()
                    ));
                }
            }
            "set parameter" => {
                let filled = expand_placeholders(shared, &rule.value);
                if let Some((name, value)) = filled.split_once('=')
                    && !own_param(name.trim())
                {
                    out = crate::macros::substitute_param(&out, name.trim(), value.trim());
                    shared.log(&format!(
                        "Session rule '{}' set parameter {}",
                        rule.name,
                        name.trim()
                    ));
                }
            }
            "use cookie" => {
                if !own_cookie(rule.value.trim())
                    && let Some(value) = latest_cookie(shared, rule.value.trim())
                {
                    out = append_cookie(&out, rule.value.trim(), &value);
                    shared.log(&format!(
                        "Session rule '{}' reused cookie {}",
                        rule.name, rule.value
                    ));
                }
            }
            "use cookie jar" => out = from_jar(&rule, &out),
            "invoke extension" => {
                let exts = shared.ext_hooks.lock().active_hooks();
                let svc = webprobe_support::ext::HttpService::new(&host, port, https);
                match exts.iter().find(|e| {
                    e.ui()
                        .is_some_and(|u| u.session_actions.contains(&rule.value))
                }) {
                    Some(e) => match e.session_action(&rule.value, &svc, &out) {
                        Ok(r) => {
                            out = r;
                            shared.log(&format!(
                                "Session rule '{}' invoked the extension action {}",
                                rule.name, rule.value
                            ));
                        }
                        Err(why) => shared.log(&format!(
                            "Session rule '{}': the extension action {} failed: {why}",
                            rule.name, rule.value
                        )),
                    },
                    None => shared.log(&format!(
                        "Session rule '{}': no loaded extension provides the action {}",
                        rule.name, rule.value
                    )),
                }
            }
            "run macro" => {
                let ok;
                (out, ok) = after_macro(&rule, &out);
                shared.log(&format!(
                    "Session rule '{}' ran macro {}: {}",
                    rule.name,
                    rule.value,
                    if ok { "ok" } else { "failed" }
                ));
            }
            "check session" => {
                let probe_ctx = SendContext::capture().for_session();
                let probe = if https {
                    send_tls_raw_with(shared, &probe_ctx, &host, port, &out, None)
                } else {
                    send_raw_with(shared, &probe_ctx, &host, port, &out, None)
                };
                let Some(resp) = probe.resp else {
                    shared.log(&format!(
                        "Session rule '{}': validation request failed",
                        rule.name
                    ));
                    return Err(format!(
                        "session validation failed with an unknown origin outcome: {}",
                        probe.error.as_deref().unwrap_or("missing response")
                    ));
                };
                if util::find_head_end(&resp).is_none()
                    || !util::parse_http(&resp)
                        .status
                        .parse::<u16>()
                        .is_ok_and(|s| s >= 200)
                {
                    return Err(
                        "session validation returned no final response; unknown origin outcome"
                            .into(),
                    );
                }
                let found = !rule.check.is_empty()
                    && String::from_utf8_lossy(&crate::plain::plain(&resp))
                        .to_ascii_lowercase()
                        .contains(&rule.check.to_ascii_lowercase());
                let invalid = found == rule.check_invalid_on_match;
                if invalid && rule.value == BROWSER_RECOVERY {
                    shared.log(&format!("Session rule '{}': session invalid, waiting for an in-browser login to {host}", rule.name));
                    let ok = shared.session.browser_recovery.ask(
                        &host,
                        &rule.name,
                        BROWSER_RECOVERY_WAIT,
                        || shared.wake(),
                    );
                    out = from_jar(&rule, &out);
                    shared.log(&format!(
                        "Session rule '{}': in-browser recovery {}",
                        rule.name,
                        if ok { "done" } else { "cancelled" }
                    ));
                } else if invalid {
                    let ok;
                    (out, ok) = after_macro(&rule, &out);
                    shared.log(&format!(
                        "Session rule '{}': session invalid, macro {} {}",
                        rule.name,
                        rule.value,
                        if ok { "ran" } else { "did not run" }
                    ));
                }
            }
            _ => {}
        }
    }
    Ok(out)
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
