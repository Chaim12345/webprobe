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
    if tool == "Proxy" || tool == "Repeater" || ctx.read_streams {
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
    /// An HTTP/1 send keeps the `Connection` header the request carries
    /// instead of setting one from `h1` (the Proxy with
    /// `set_connection_header_on_requests` off, and Repeater).
    pub client_header: bool,
}

/// [`last_protocol`] after a send with [`Http2Choice::force_h2`] that
/// spoke HTTP/2 although the TLS handshake's ALPN did not select `h2`.
pub const HTTP2_WITHOUT_ALPN: &str = "HTTP/2 (not selected by ALPN)";

/// The HTTP/2 choice a send context carries for the send being made. A
/// forced choice belongs to its one request (Burp attaches
/// FORCE_HTTP2_NON_POOLED to the request as a burp.Zil7 modifier):
/// session-handling sends made on its behalf (macros, validation
/// requests) ignore it. The choice travels only in the context, never
/// in a thread-local (ADR 0002 phase 3, chunk 0 of the tokio estimate).
pub(crate) fn ctx_choice(ctx: &SendContext) -> Option<Http2Choice> {
    ctx.http2.filter(|c| !(c.force_h2 && ctx.in_session))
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

/// An HTTP/1.1 status line for a response recorded as `HTTP/2` (#2077) or `HTTP/3`
/// that goes to a client over HTTP/1: the version alone changes. A stream
/// of an HTTP/2 client takes either form.
pub fn response_as_http1(resp: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    for v in [b"HTTP/2 ".as_slice(), b"HTTP/2.0 ", b"HTTP/3 "] {
        if let Some(rest) = resp.strip_prefix(v) {
            let mut out = Vec::with_capacity(resp.len() + 2);
            out.extend_from_slice(b"HTTP/1.1 ");
            out.extend_from_slice(rest);
            return out.into();
        }
    }
    resp.into()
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
    match session_tool(ctx) {
        Some(tool) => jar_cookies(shared, ctx, tool, (host, https), request),
        None => request.into(),
    }
}

/// The tool whose cookie jar and session rules a send comes under: the one
/// the thread works for, or Extensions for an extension's own send. The
/// Logger and the history do not list those under a tool.
fn session_tool(ctx: &SendContext) -> Option<&'static str> {
    let own = ctx.extension_send && !ctx.in_session;
    ctx.tool.or(own.then_some("Extensions"))
}

/// `request` of `tool` with the jar's cookies, when the jar serves the tool.
pub(super) fn jar_cookies<'a>(
    shared: &Shared,
    ctx: &SendContext,
    tool: &str,
    (host, https): (&str, bool),
    request: &'a [u8],
) -> std::borrow::Cow<'a, [u8]> {
    let jar = shared.session.cookie_jar.lock();
    if !jar.applies_to(tool) || jar.is_empty() {
        return request.into();
    }
    jar.apply_some(request, host, https, util::now_secs(), |name| {
        ctx.sets_cookie(request, name)
    })
    .into()
}

/// The session rules scoped to the tool working on this thread, applied to
/// the request it is about to send to the host, port and scheme in `at`: the
/// request's own Host header may say another (#2358). `built` is the request
/// before the cookie jar's cookies ([`jar_request`]).
pub fn session_request<'a>(
    shared: &Shared,
    ctx: &SendContext,
    built: &[u8],
    at: (&str, u16, bool),
    request: std::borrow::Cow<'a, [u8]>,
) -> Result<std::borrow::Cow<'a, [u8]>, String> {
    let Some(tool) = session_tool(ctx) else {
        return Ok(request);
    };
    if shared.session.rules.lock().is_empty() {
        return Ok(request);
    }
    super::session::apply_rules_to(shared, ctx, tool, (built, &request), at)
        .map(Into::into)
        .map_err(|e| e.0)
}

/// Post-request macros for the tool working on this thread, which sent
/// `request` to the host, port and scheme in `at`.
pub fn session_after(shared: &Shared, ctx: &SendContext, at: (&str, u16, bool), request: &[u8]) {
    if let Some(tool) = session_tool(ctx)
        && !shared.session.rules.lock().is_empty()
    {
        run_post_request_rules(shared, ctx, tool, at, request);
    }
}

/// Feed a tool's response to the cookie jar when the jar monitors that tool.
pub fn jar_response(shared: &Shared, ctx: &SendContext, host: &str, request: &[u8], up: &Upstream) {
    let (Some(tool), Some(resp)) = (session_tool(ctx), up.resp.as_deref()) else {
        return;
    };
    let mut jar = shared.session.cookie_jar.lock();
    if jar.updates_from(tool) {
        let path = util::parse_http(request).path;
        jar.update_from_response(host, &path, resp, util::now_secs());
    }
}

/// What a Logger row, a history entry or a status line says of a request
/// whose conversion tags were expanded (`conversion_tags::MARK`).
pub const TAGS_EXPANDED_NOTE: &str = "Conversion tags expanded";

/// Marks the current thread as working for `tool` until the guard is dropped:
/// every request it sends through `send_raw`/`send_tls_raw` is then recorded
/// in the Logger under that name.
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
    pub tool: Option<&'static str>,
    pub http2: Option<Http2Choice>,
    pub sni: Option<String>,
    pub(crate) in_session: bool,
    /// A longest wait for response data for this one send, in milliseconds
    /// (an extension's `withResponseTimeout`); on a shared HTTP/2 connection
    /// it is the request's own stream that ends. It is set on an explicit
    /// context only: it is not a thread-local and [`SendContext::capture`]
    /// never carries one.
    pub response_timeout_ms: Option<u64>,
    /// Check the server's certificate on this send whatever the project's
    /// setting says (an extension's `withUpstreamTLSVerification`). It turns
    /// the check on, never off. Set on an explicit context only.
    pub(crate) verify_upstream: bool,
    /// An extension's own send (`Http.sendRequest`): no tool scope for
    /// session handling, the cookie jar or the Logger, but the extensions'
    /// HTTP handlers see it as the Extensions tool, as in Burp.
    pub(crate) extension_send: bool,
    /// The scan task run the work belongs to (#1428).
    pub(crate) task_run: Option<super::TaskRunRef>,
    /// A scan or crawl task's own connect and normal timeouts, in ms
    /// (`*_project_option_overrides`); None keeps the project's.
    pub task_timeouts: (Option<u64>, Option<u64>),
    /// The request puts back what the scan changed on its target, so it goes
    /// out also when the scan has been stopped (#1837). Set on an explicit
    /// context only; see [`SendContext::restoring`].
    pub(crate) restores: bool,
    /// Buffer a streaming response (server-sent events) instead of
    /// keeping its head only. Burp's other tools ignore streaming
    /// responses; a check that must read what a stream says (LLM prompt
    /// injection on a streamed chat API) asks for it on its own sends.
    pub(crate) read_streams: bool,
    /// The HTTP history source of this context's sends when it is not the
    /// tool's own (#1666): the Scanner's crawl sends as the Scanner and is
    /// listed as the Crawler. Set on an explicit context only.
    pub(crate) history_source: Option<webprobe_support::hist::HistSource>,
    /// Send the request as written: no credential of WebProbe's own is
    /// added to it. The authorization matrix compares who is let in, so
    /// what goes out must be exactly who it says.
    pub(crate) as_written: bool,
    /// Whether a scan's request may use a kept connection. Set where it gets
    /// its place in the resource pool.
    pub(crate) scan_conn: super::scan_reuse::ScanConn,
    /// The request had its conversion tags expanded: the Logger row says
    /// so. Set on an explicit context only.
    pub(crate) expanded_tags: bool,
    /// The request the Scanner audits with these sends (see
    /// [`super::audit_of`]).
    pub(crate) audited: Option<super::Audited>,
}

impl SendContext {
    /// The calling thread's context.
    pub fn capture() -> Self {
        SendContext {
            tool: TOOL.with(|t| t.get()),
            http2: None,
            sni: None,
            // Set only on the explicit context of a session-handling send
            // (a macro, a validation request); never carried by a thread.
            in_session: false,
            response_timeout_ms: None,
            verify_upstream: false,
            extension_send: false,
            task_run: super::TASK_RUN.with(|r| r.borrow().clone()),
            task_timeouts: super::task_timeouts(),
            restores: false,
            read_streams: false,
            history_source: None,
            as_written: false,
            scan_conn: Default::default(),
            expanded_tags: false,
            audited: super::AUDITED.with(|a| a.borrow().clone()),
        }
    }

    /// Whether session handling may set cookie `name` of `request`: not
    /// where an audit's payload is.
    pub(crate) fn sets_cookie(&self, request: &[u8], name: &str) -> bool {
        (self.audited.as_ref()).is_none_or(|a| a.left_cookie(request, name))
    }

    /// [`sets_cookie`](Self::sets_cookie) for a parameter.
    pub(crate) fn sets_param(&self, request: &[u8], name: &str) -> bool {
        (self.audited.as_ref()).is_none_or(|a| a.left_param(request, name))
    }

    /// [`sets_cookie`](Self::sets_cookie) for a header.
    pub(crate) fn sets_header(&self, request: &[u8], name: &str) -> bool {
        (self.audited.as_ref()).is_none_or(|a| a.left_header(request, name))
    }

    /// This context for a request that puts the target back as it was: a
    /// stop does not hold it back, so its connect and its waits for data are
    /// each held to `at_most`.
    pub fn restoring(mut self, at_most: std::time::Duration) -> Self {
        let at_most = at_most.as_millis() as u64;
        // Zero is "wait for ever" in a task's own timeouts.
        let within = |ms: Option<u64>, project: u64| match ms.unwrap_or(project) {
            0 => Some(at_most),
            ms => Some(ms.min(at_most)),
        };
        self.task_timeouts = (
            within(
                self.task_timeouts.0,
                webprobe_support::dns::connect_timeout_ms(),
            ),
            within(
                self.task_timeouts.1,
                webprobe_support::dns::read_timeout_ms(),
            ),
        );
        // Also for a body that ends with the connection, whose own timeout
        // may be none.
        self.response_timeout_ms = self.task_timeouts.1;
        self.restores = true;
        self
    }

    /// This send's connect and read timeouts: its own response timeout when
    /// it has one, else its task's.
    pub(crate) fn waits(&self) -> webprobe_support::dns::TaskOverrides {
        let (connect, read) = self.task_timeouts;
        (
            connect,
            self.response_timeout_ms.filter(|ms| *ms > 0).or(read),
        )
    }

    /// This context with its waits for an answer cut to `at_most`.
    pub(crate) fn waiting_at_most(mut self, at_most: std::time::Duration) -> Self {
        let at_most = at_most.as_millis() as u64;
        let normal = (self.waits().1).unwrap_or_else(webprobe_support::dns::read_timeout_ms);
        // Zero is "wait for ever".
        self.response_timeout_ms = Some(if normal == 0 {
            at_most
        } else {
            normal.min(at_most)
        });
        self
    }

    /// This context sending each request as written: under no tool, so that
    /// the cookie jar, session handling rules and extensions leave it alone,
    /// and without platform authentication.
    pub fn as_written(mut self) -> Self {
        self.tool = None;
        self.extension_send = false;
        self.as_written = true;
        self
    }

    /// This context for what a browser of ours requests: under no tool, so
    /// that the cookie jar, session handling rules and extensions leave it
    /// alone. A wait for an answer ends after `at_most`, or a page that holds
    /// one open would hold up whoever waits for the browser.
    pub(crate) fn for_browser(mut self, at_most: std::time::Duration) -> Self {
        let at_most = at_most.as_millis() as u64;
        let normal = (self.task_timeouts.1).unwrap_or_else(webprobe_support::dns::read_timeout_ms);
        // Zero is "wait for ever".
        let wait = if normal == 0 {
            at_most
        } else {
            normal.min(at_most)
        };
        self.task_timeouts.1 = Some(wait);
        self.response_timeout_ms = Some(wait);
        self.tool = None;
        self.extension_send = false;
        self
    }

    /// This context with its sends listed in HTTP history as `source`'s
    /// (see [`SendContext::history_source`]).
    pub fn listed_as(mut self, source: webprobe_support::hist::HistSource) -> Self {
        self.history_source = Some(source);
        self
    }

    /// This context reading streaming responses to their end (see
    /// [`SendContext::read_streams`]).
    pub fn reading_streams(mut self) -> Self {
        self.read_streams = true;
        self
    }

    /// This context saying whether its request's conversion tags were
    /// expanded (see [`SendContext::expanded_tags`]).
    pub fn with_expanded_tags(mut self, expanded: bool) -> Self {
        self.expanded_tags = expanded;
        self
    }

    /// This context with `choice` as the HTTP/2 choice of its sends (a
    /// Repeater tab's protocol, a check that forces HTTP/2).
    pub fn with_http2(mut self, choice: Option<Http2Choice>) -> Self {
        self.http2 = choice;
        self
    }

    /// This context with `sni` as the TLS server name of its sends instead
    /// of the connect host (a Repeater tab's Override SNI, an extension's
    /// send option, the Collaborator-everywhere SNI probe).
    pub fn with_sni(mut self, sni: Option<String>) -> Self {
        self.sni = sni;
        self
    }

    /// This context as a session-handling send's (a macro, a validation
    /// request): session rules do not run again for it, and a forced
    /// HTTP/2 choice does not apply to it.
    pub fn for_session(mut self) -> Self {
        self.in_session = true;
        self.audited = None;
        self
    }

    /// The HTTP/2 choice this context's sends make, with the session
    /// filter applied.
    pub fn http2_choice(&self) -> Option<Http2Choice> {
        ctx_choice(self)
    }

    /// Make this the calling thread's context until the guard is dropped,
    /// which puts back what the thread had.
    pub fn install(&self) -> SendContextGuard {
        SendContextGuard {
            _tool: ToolScope(TOOL.with(|t| t.replace(self.tool))),
            _task_run: super::TaskRunScope(
                super::TASK_RUN.with(|r| r.replace(self.task_run.clone())),
            ),
            _timeouts: super::TaskTimeouts::enter(self.task_timeouts.0, self.task_timeouts.1),
            _audited: super::enter_audit(self.audited.clone()),
        }
    }
}

/// Restores the thread's own send context when dropped.
pub struct SendContextGuard {
    _tool: ToolScope,
    _task_run: super::TaskRunScope,
    _timeouts: super::TaskTimeouts,
    _audited: super::AuditScope,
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
        crate::net::check_stats::count_request(shared);
        // A dropped connection reads as an empty response on plain HTTP;
        // either way no response came back.
        super::count_scanner_send(up.resp.as_ref().is_none_or(|r| r.is_empty()));
        if up.resp.is_none() && up.error.is_some() {
            shared.scan.probe_errors.fetch_add(1, Ordering::SeqCst);
            shared.scan.run().errors.fetch_add(1, Ordering::SeqCst);
        }
        // #2259: what only an attacked page links to goes back to the crawl.
        if let Some(resp) = &up.resp {
            super::late_links::read(shared, ctx, (https, host, port), request, resp);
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
    add_to_history(
        shared, ctx, tool, host, port, https, request, up, &method, &path, &status, ts,
    );
    super::log_store::log_send(
        shared,
        webprobe_support::logger::LogEntry {
            ts,
            tool: tool.to_string(),
            source: tool.to_ascii_lowercase(),
            host: host.to_string(),
            port,
            https,
            method,
            path,
            status,
            req_len: request.len(),
            resp_len,
            mime,
            timing: up.timing,
            note: if ctx.expanded_tags {
                TAGS_EXPANDED_NOTE.to_string()
            } else {
                String::new()
            },
            task: if tool == "Scanner" {
                shared.scan.current_task()
            } else {
                0
            },
            ..Default::default()
        },
        request,
        up.resp.as_deref(),
    );
}

/// The HTTP history source of a send by `tool`: the context's own when it
/// names one, else the tool's. `None` for a tool whose sends are not
/// listed in history (Repeater, Intruder and the rest keep their own
/// tabs; the Proxy records its own rows).
pub fn history_source_of(
    ctx: &SendContext,
    tool: &str,
) -> Option<webprobe_support::hist::HistSource> {
    (tool == "Scanner").then(|| {
        ctx.history_source
            .unwrap_or(webprobe_support::hist::HistSource::Scanner)
    })
}

/// #1666: a Scanner or crawl send also becomes an HTTP history row, with
/// its source, while "Add scanner and crawler requests to HTTP history" is
/// on. The row is only stored: nothing that works on proxied traffic runs
/// for it (no live crawl, live audit, passive check or live task, no
/// cookie jar or Alt-Svc update, no diff count, no DNS lookup), and
/// readers that mean proxy traffic skip it by its source. The response is
/// kept as the tool received it, as the Logger shows it.
#[expect(
    clippy::too_many_arguments,
    reason = "one send's inputs, passed straight on from log_tool_exchange"
)]
fn add_to_history(
    shared: &Shared,
    ctx: &SendContext,
    tool: &str,
    host: &str,
    port: u16,
    https: bool,
    request: &[u8],
    up: &Upstream,
    method: &str,
    path: &str,
    status: &str,
    ts: u64,
) {
    let Some(source) = history_source_of(ctx, tool) else {
        return;
    };
    if !incoming_request_edits(shared).tool_requests_in_history {
        return;
    }
    // A dropped connection reads as an empty response on plain HTTP: the
    // row then has no response, as a proxied exchange would.
    let resp = up.resp.as_deref().filter(|r| !r.is_empty());
    let mut e = HistEntry {
        id: shared.ids.next_id.fetch_add(1, Ordering::SeqCst),
        ts,
        method: if method.is_empty() {
            "?".into()
        } else {
            method.to_string()
        },
        host: host.to_string(),
        port,
        https,
        path: path.to_string(),
        status: status.to_string(),
        resp_len: resp.map_or(0, <[u8]>::len),
        req_raw: request.to_vec().into(),
        resp_raw: resp.map(|r| r.to_vec().into()),
        timing: up.timing,
        source,
        // F-26 (#1317): a history item has its identity from capture.
        #[cfg(feature = "f26")]
        item_uuid: Some(webprobe_support::ids::new_item_uuid()),
        ..Default::default()
    };
    let derived = derive_history_fields(&e);
    e.params = derived.0;
    e.extension = derived.1;
    e.title = derived.2;
    e.cookies = derived.3;
    shared.history.push(e);
    // As `push_history`: a front end that shows no traffic is not redrawn
    // for every exchange (#1692).
    if !shared.wakeup.traffic_unseen.load(Ordering::Relaxed) {
        shared.wake();
    }
}
