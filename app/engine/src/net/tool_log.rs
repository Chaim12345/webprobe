// Split from net.rs (L5, issue #35). Bodies unchanged; visibility promoted
// to pub where siblings across the split need access.

use super::*;

/// Burp's "other tools ignore streaming responses and close the
/// connection": the sink of a tool (Scanner, Intruder, crawler, ...) other
/// than the Proxy and Repeater, which bring their own.
pub struct ToolSink<'a> {
    shared: &'a Shared,
    /// The tool this sink was created for (from its send context, not
    /// the thread's scope at head() time).
    tool: &'static str,
    url: String,
    settings: webprobe_support::streaming::StreamSettings,
}

impl webprobe_support::streaming::ResponseSink for ToolSink<'_> {
    fn head(&mut self, head: &[u8]) -> webprobe_support::streaming::BodyMode {
        if webprobe_support::streaming::decide(&self.url, head, &self.settings)
            == webprobe_support::streaming::Decision::Buffered
        {
            return webprobe_support::streaming::BodyMode::Buffer;
        }
        let tool = self.tool;
        self.shared.log(&format!(
            "{tool} ignored the streaming response from {} and closed the connection",
            self.url
        ));
        webprobe_support::streaming::BodyMode::HeadOnly
    }
    fn wire(&mut self, _: &[u8]) -> std::io::Result<()> {
        Ok(())
    }
    fn payload(&mut self, _: &[u8]) {}
    fn end(&mut self, _: bool) {}
}

pub fn tool_sink<'a>(
    shared: &'a Shared,
    ctx: &SendContext,
    host: &str,
    port: u16,
    https: bool,
    request: &[u8],
) -> Option<ToolSink<'a>> {
    let tool = ctx.tool?;
    if tool == "Proxy" || tool == "Repeater" {
        return None;
    }
    Some(ToolSink {
        shared,
        tool,
        url: request_url(host, port, https, request),
        settings: shared.streaming().lock().clone(),
    })
}

/// How a sender wants HTTP/2 used on its thread (Repeater's protocol
/// control): `want_h2` Some(true) = HTTP/2 only, Some(false) = HTTP/1
/// only, None = negotiate by ALPN (the Proxy, and Repeater with "Allow
/// HTTP/2 ALPN override"). `strip_connection`: Repeater's "Strip
/// Connection header over HTTP/2" (default on).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Http2Choice {
    pub want_h2: Option<bool>,
    pub strip_connection: bool,
    /// Burp's Zwk0.FORCE_HTTP2_NON_POOLED (the scanner's hidden HTTP/2
    /// probe), used with `want_h2` Some(true) so ALPN offers only `h2`
    /// (burp.Zb0u.Zi): the request goes out over HTTP/2 whatever ALPN
    /// selected (Zb0u.Ze, burp.Zpf9.Zq), on a fresh TLS connection that is
    /// neither taken from nor returned to a pool (Zb0u.ZN false).
    pub force_h2: bool,
    /// WebProbe's HTTP/3 entry in Repeater's protocol control (#1318): the
    /// request goes over HTTP/3, to the origin's Alt-Svc endpoint when one
    /// is known and else to the same host and port over UDP, whatever the
    /// project's HTTP/3 switch says, and never falls back to TCP: a failure
    /// is the send's error.
    pub force_h3: bool,
    /// The sender's own connection reuse choice (Repeater's "Enable HTTP/1
    /// connection reuse" and "Enable HTTP/2 connection reuse"); unset means
    /// the project's HTTP/1 keep-alive setting decides.
    pub reuse: ConnReuse,
}

/// Whether a sender reuses connections, per protocol. `None`: as the
/// project's keep-alive setting says.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConnReuse {
    pub h1: Option<bool>,
    pub h2: Option<bool>,
}

/// [`last_protocol`] after a send with [`Http2Choice::force_h2`] that
/// spoke HTTP/2 although the TLS handshake's ALPN did not select `h2`.
pub const HTTP2_WITHOUT_ALPN: &str = "HTTP/2 (not selected by ALPN)";

/// The thread's HTTP/2 choice for the send being made. A forced choice
/// belongs to its one request (Burp attaches FORCE_HTTP2_NON_POOLED to
/// the request as a burp.Zil7 modifier): session-handling sends made on
/// its behalf (macros, validation requests) ignore it.
/// The HTTP/2 choice a captured context carries, with the same
/// forced-choice session filter as [`sender_choice`].
pub(crate) fn ctx_choice(ctx: &SendContext) -> Option<Http2Choice> {
    ctx.http2.filter(|c| !(c.force_h2 && ctx.in_session))
}

pub fn sender_choice() -> Option<Http2Choice> {
    H2_CHOICE
        .with(|c| c.get())
        .filter(|c| !(c.force_h2 && IN_SESSION.with(|s| s.get())))
}

/// Restores the thread's previous HTTP/2 choice when dropped.
pub struct Http2Scope(Option<Http2Choice>);

impl Drop for Http2Scope {
    fn drop(&mut self) {
        H2_CHOICE.with(|c| c.set(self.0));
    }
}

/// Use `choice` for sends on this thread until the scope ends.
pub fn http2_scope(choice: Http2Choice) -> Http2Scope {
    Http2Scope(H2_CHOICE.with(|c| c.replace(Some(choice))))
}

/// An HTTP/1.1 request line for a request shown as `HTTP/2` (the
/// listener's h2 requests, Repeater tabs) that goes out over HTTP/1.
pub fn as_http1(req: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    let line_end = req.iter().position(|&b| b == b'\n').unwrap_or(req.len());
    let line = &req[..line_end];
    let trimmed = line.strip_suffix(b"\r").unwrap_or(line);
    for v in [b"HTTP/2".as_slice(), b"HTTP/2.0".as_slice()] {
        if trimmed.ends_with(v)
            && trimmed.len() > v.len()
            && trimmed[trimmed.len() - v.len() - 1] == b' '
        {
            let mut out = trimmed[..trimmed.len() - v.len()].to_vec();
            out.extend_from_slice(b"HTTP/1.1");
            out.extend_from_slice(&req[trimmed.len()..]);
            return out.into();
        }
    }
    req.into()
}

/// The request a tool is about to send, with the cookie jar's cookies when
/// the jar's rule covers the tool working on this thread; otherwise as given.
pub fn jar_request<'a>(
    shared: &Shared,
    ctx: &SendContext,
    host: &str,
    https: bool,
    request: &'a [u8],
) -> std::borrow::Cow<'a, [u8]> {
    let Some(tool) = ctx.tool else {
        return request.into();
    };
    let jar = shared.session.cookie_jar.lock();
    if !jar.applies_to(tool) || jar.cookies.is_empty() {
        return request.into();
    }
    jar.apply(request, host, https, util::now_secs()).into()
}

/// The session rules scoped to the tool working on this thread, applied to
/// the request it is about to send.
pub fn session_request<'a>(
    shared: &Shared,
    ctx: &SendContext,
    port: u16,
    https: bool,
    request: std::borrow::Cow<'a, [u8]>,
) -> Result<std::borrow::Cow<'a, [u8]>, String> {
    let Some(tool) = ctx.tool else {
        return Ok(request);
    };
    if shared.session.rules.lock().is_empty() {
        return Ok(request);
    }
    apply_session_rules_for(shared, ctx, tool, &request, port, https).map(Into::into)
}

/// Post-request macros for the tool working on this thread.
pub fn session_after(shared: &Shared, ctx: &SendContext, host: &str) {
    if let Some(tool) = ctx.tool
        && !shared.session.rules.lock().is_empty()
    {
        // Macros send requests on this thread; each exchange rewrites the
        // "last exchange was reusable" flag the proxy engine reads for the
        // OUTER response. Keep the outer result across them.
        let outer = LAST_EXCHANGE_REUSABLE.with(|c| c.get());
        run_post_request_rules(shared, ctx, tool, host);
        LAST_EXCHANGE_REUSABLE.with(|c| c.set(outer));
    }
}

/// Feed a tool's response to the cookie jar when the jar monitors that tool.
pub fn jar_response(shared: &Shared, ctx: &SendContext, host: &str, request: &[u8], up: &Upstream) {
    let (Some(tool), Some(resp)) = (ctx.tool, up.resp.as_deref()) else {
        return;
    };
    let mut jar = shared.session.cookie_jar.lock();
    if jar.updates_from(tool) {
        let path = util::parse_http(request).path;
        jar.update_from_response(host, &path, resp, util::now_secs());
    }
}

/// One request a tool sent, summarised for the Logger (Burp's Logger lists
/// every tool's traffic, not only the proxy's).
#[derive(Clone, Debug, PartialEq)]
pub struct ToolExchange {
    pub ts: u64,
    pub tool: &'static str,
    pub host: String,
    pub port: u16,
    pub https: bool,
    pub method: String,
    pub path: String,
    /// Status code text, empty when no response arrived.
    pub status: String,
    pub req_len: usize,
    pub resp_len: usize,
    /// Response Content-Type without parameters.
    pub mime: String,
    /// The messages, each cut at [`TOOL_LOG_MESSAGE_MAX`] bytes.
    pub request: Arc<[u8]>,
    pub response: Option<Arc<[u8]>>,
    /// When the request went out and how long the response took (Burp's
    /// `timingData()` on a Logger item); `None` where not measured.
    pub timing: Option<webprobe_support::hist::Timing>,
    /// The scan task a Scanner send belongs to, 0 for none (other tools,
    /// or a scan outside the task queue).
    pub task: u64,
}

/// Bytes of each message kept for the Logger's detail pane.
pub const TOOL_LOG_MESSAGE_MAX: usize = 256 * 1024;

/// Unlogged tool exchanges kept while nothing collects them (a headless run).
pub const TOOL_LOG_MAX: usize = 5000;

/// Marks the current thread as working for `tool` until the guard is dropped:
/// every request it sends through `send_raw`/`send_tls_raw` is then recorded
/// in `Shared::tool_log` under that name.
pub fn tool_scope(tool: &'static str) -> ToolScope {
    ToolScope(TOOL.with(|t| t.replace(Some(tool))))
}

pub struct ToolScope(Option<&'static str>);

impl Drop for ToolScope {
    fn drop(&mut self) {
        TOOL.with(|t| t.set(self.0));
    }
}

/// What a sending thread carries in thread-locals: the tool its requests
/// are logged and session-handled under, the HTTP/2 choice, an SNI
/// override, whether session handling is suspended, and the port of the
/// listener its connection arrived on. A worker thread
/// starts with none of it, so work handed to one sends as "no tool" unless
/// the context is captured where the work is handed over and installed
/// where it runs (AR-04: the first, explicit form of the send context).
#[derive(Clone, Debug, PartialEq)]
pub struct SendContext {
    pub(crate) tool: Option<&'static str>,
    pub(crate) http2: Option<Http2Choice>,
    pub(crate) sni: Option<String>,
    pub(crate) in_session: bool,
    pub(crate) listener_port: Option<u16>,
    /// A longest wait for response data on an HTTP/1 connection for this one
    /// send, in milliseconds (an extension's `withResponseTimeout`). It is
    /// set on an explicit context only: it is not a thread-local and
    /// [`SendContext::capture`] never carries one. HTTP/2 sends ignore it.
    pub(crate) response_timeout_ms: Option<u64>,
    /// An extension's own send (`Http.sendRequest`): no tool scope for
    /// session handling, the cookie jar or the Logger, but the extensions'
    /// HTTP handlers see it as the Extensions tool, as in Burp.
    pub(crate) extension_send: bool,
    /// The scan task run the work belongs to (#1428).
    pub(crate) task_run: Option<super::TaskRunRef>,
    /// A scan or crawl task's own connect and normal timeouts, in ms
    /// (`*_project_option_overrides`); None keeps the project's.
    pub(crate) task_timeouts: (Option<u64>, Option<u64>),
}

impl SendContext {
    /// The calling thread's context.
    pub fn capture() -> Self {
        SendContext {
            tool: TOOL.with(|t| t.get()),
            http2: H2_CHOICE.with(|c| c.get()),
            sni: super::sni::sni_override(),
            in_session: IN_SESSION.with(|s| s.get()),
            listener_port: LISTENER_PORT.with(|p| p.get()),
            response_timeout_ms: None,
            extension_send: false,
            task_run: super::TASK_RUN.with(|r| r.borrow().clone()),
            task_timeouts: super::task_timeouts(),
        }
    }

    /// Make this the calling thread's context until the guard is dropped,
    /// which puts back what the thread had.
    pub fn install(&self) -> SendContextGuard {
        SendContextGuard {
            _tool: ToolScope(TOOL.with(|t| t.replace(self.tool))),
            _http2: Http2Scope(H2_CHOICE.with(|c| c.replace(self.http2))),
            _sni: super::sni::sni_scope_opt(self.sni.clone()),
            in_session: IN_SESSION.with(|s| s.replace(self.in_session)),
            _listener_port: ListenerPortScope(
                LISTENER_PORT.with(|p| p.replace(self.listener_port)),
            ),
            _task_run: super::TaskRunScope(
                super::TASK_RUN.with(|r| r.replace(self.task_run.clone())),
            ),
            _timeouts: super::TaskTimeouts::enter(self.task_timeouts.0, self.task_timeouts.1),
        }
    }
}

/// Restores the thread's own send context when dropped.
pub struct SendContextGuard {
    _tool: ToolScope,
    _http2: Http2Scope,
    _sni: super::sni::SniScope,
    in_session: bool,
    _listener_port: ListenerPortScope,
    _task_run: super::TaskRunScope,
    _timeouts: super::TaskTimeouts,
}

/// Restores the thread's previous listener port when dropped.
struct ListenerPortScope(Option<u16>);

impl Drop for ListenerPortScope {
    fn drop(&mut self) {
        LISTENER_PORT.with(|p| p.set(self.0));
    }
}

impl Drop for SendContextGuard {
    fn drop(&mut self) {
        IN_SESSION.with(|s| s.set(self.in_session));
    }
}

pub fn log_tool_exchange(
    shared: &Shared,
    ctx: &SendContext,
    host: &str,
    port: u16,
    https: bool,
    request: &[u8],
    up: &Upstream,
) {
    // #1482: a replaced project's task leaves no rows in the opened one.
    if ctx
        .task_run
        .as_ref()
        .is_some_and(|run| run.0.fenced.load(Ordering::SeqCst))
    {
        return;
    }
    let Some(tool) = ctx.tool else {
        // An extension's own send has no tool of the suite; it is still
        // traffic the log files are asked for.
        if ctx.extension_send {
            crate::traffic_log::record(
                shared,
                &crate::traffic_log::Exchange {
                    tool: "Extensions",
                    https,
                    host,
                    port,
                    ip: "",
                    request,
                    response: up.resp.as_deref(),
                },
            );
        }
        return;
    };
    // #1028: live tasks the user added for Repeater or Intruder traffic.
    if matches!(tool, "Repeater" | "Intruder")
        && let Some(resp) = &up.resp
    {
        observe_exchange(shared, ctx, tool, host, port, https, request, resp);
    }
    if tool == "Scanner" {
        shared.scan.count_send();
        // A dropped connection reads as an empty response on plain HTTP;
        // either way no response came back.
        super::count_scanner_send(up.resp.as_ref().is_none_or(|r| r.is_empty()));
        if up.resp.is_none() && up.error.is_some() {
            shared.scan.probe_errors.fetch_add(1, Ordering::SeqCst);
            shared.scan.run().errors.fetch_add(1, Ordering::SeqCst);
        }
    }
    crate::traffic_log::record(
        shared,
        &crate::traffic_log::Exchange {
            tool,
            https,
            host,
            port,
            ip: "",
            request,
            response: up.resp.as_deref(),
        },
    );
    let first = request.split(|b| *b == b'\n').next().unwrap_or_default();
    let first = String::from_utf8_lossy(first);
    let mut words = first.split_whitespace();
    let method = words.next().unwrap_or_default().to_string();
    let path = words.next().unwrap_or_default().to_string();
    let (status, resp_len, mime) = match &up.resp {
        Some(resp) => {
            let parts = webprobe_support::util::parse_http(resp);
            let status =
                String::from_utf8_lossy(resp.split(|b| *b == b'\n').next().unwrap_or_default())
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or_default()
                    .to_string();
            let ct = webprobe_support::util::get_header(&parts.headers, "Content-Type")
                .unwrap_or_default();
            (
                status,
                resp.len(),
                ct.split(';')
                    .next()
                    .unwrap_or_default()
                    .trim()
                    .to_ascii_lowercase(),
            )
        }
        None => (String::new(), 0, String::new()),
    };
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let keep = |b: &[u8]| -> Arc<[u8]> { Arc::from(&b[..b.len().min(TOOL_LOG_MESSAGE_MAX)]) };
    shared
        .ui_events
        .push(EngineEvent::ToolExchange(ToolExchange {
            ts,
            tool,
            host: host.to_string(),
            port,
            https,
            method,
            path,
            status,
            req_len: request.len(),
            resp_len,
            mime,
            request: keep(request),
            response: up.resp.as_deref().map(keep),
            timing: up.timing,
            task: if tool == "Scanner" {
                shared.scan.current_task()
            } else {
                0
            },
        }));
}
