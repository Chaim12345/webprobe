//! One proxied request from interception to the client's answer and its row
//! in Proxy history: [`deliver`] and its steps.
use super::engine::{
    Origin, ProxySink, Received, Streamed, held_back, is_own_listener, proxy_send_context,
    redirect_forces_tls, stream_head_reusable,
};
use super::error_page::{NO_RESPONSE, REQUEST_DROPPED, RESPONSE_DROPPED};
use super::large_body::Upload;
use super::open_rows::OpenRow;
use super::*;
use webprobe_support::body::Body;
use webprobe_support::ext::{Annotations, HttpService};
use webprobe_support::hist::Timing;
use webprobe_support::streaming::ResponseSink;

/// Send a request that passed interception on its way and give the client the
/// answer. `received`: what the "received" handlers made of it. With an
/// `upload`, `req` is the head alone and the body is still on its way from the
/// client (#1826). True when the client's connection is to be closed.
pub(super) fn deliver<S: ProxyIo>(
    shared: &Shared,
    stream: &mut S,
    req: Vec<u8>,
    origin: (u16, bool),
    state: ReqState,
    received: Option<Received>,
    mut upload: Option<&mut Upload>,
) -> bool {
    let parts = util::parse_http(&req);
    let received = received.unwrap_or_else(|| Received::to(request_target(&parts, origin.0)));
    let (host, port) = received.own;
    // Not recorded: Burp keeps http://burpsuite out of Proxy history and the
    // scanner (live 52685: history stays empty, live audit 0 issues).
    if let Some(own) = own_page(shared, stream, &host, port, &parts) {
        return own.give(shared, stream);
    }
    // "Request in browser": the stored request goes out in place of the
    // browser's, or the browser's with the stored cookies.
    let repeated = apply_repeat_session(shared, &req, &host, port, origin.1);
    let parts = repeated.as_deref().map_or(parts, util::parse_http);
    let mut exchange = Exchange::new(
        shared,
        stream,
        (host, port),
        origin,
        &parts,
        received.before.as_deref().unwrap_or(&req),
        received.ann,
    );
    exchange.state = state;
    exchange.open = received.open.or_else(|| exchange.opened(&req));

    let asked = repeated.as_deref().unwrap_or(&req);
    // Match and replace ran before interception (`receive_request`, #2360),
    // except for a stored request that has just taken the browser's place and
    // one whose body is still on its way.
    let ruled = received.ruled && repeated.is_none();
    let prepared = if received.dropped {
        // No rule sees a request that an extension dropped on arrival.
        Ok((asked.to_vec(), false))
    } else {
        exchange.prepare(asked, ruled)
    };
    let (mut request, response_rules) = match prepared {
        Ok(prepared) => prepared,
        Err(Stopped { request, why }) => {
            return exchange.refuse(stream, &request, Refused::stopped(why));
        }
    };
    let route = match exchange.route(stream, &mut request, received.dropped) {
        Ok(route) => route,
        Err(refused) => return exchange.refuse(stream, &request, refused),
    };
    // The extension HTTP handlers run after the proxy handlers, on the
    // request as it goes out: Proxy history keeps it as the proxy stage left
    // it (golden montoya-http-handlers: history shows neither the handlers'
    // request edits nor an edited flag for them).
    let kept = request.clone();
    if let Err(refused) = exchange.http_handlers(&route.service, &mut request) {
        return exchange.refuse(stream, &kept, refused);
    }

    let mut context = proxy_send_context(shared);
    if let Some(upload) = upload.as_deref_mut() {
        if !upload.fits(&request) {
            let needs = "a rule that changes the length header";
            let origin = Origin {
                host: Some(&exchange.host),
                port,
                https: origin.1,
            };
            super::large_body::refuse_request(shared, stream, &req, origin, needs);
            return true;
        }
        upload.keep_under(&kept, body_limit(shared));
        // HTTP/2 and HTTP/3 sends take a body whole.
        if let Some(choice) = context.http2.as_mut() {
            choice.want_h2 = Some(false);
        }
    }
    // A streaming response (Burp's rule, `streaming::decide`) goes to the
    // client as it arrives, straight from the response reader.
    if let Some(open) = &exchange.open {
        open.sent(&kept, (exchange.host.as_str(), exchange.port));
    }
    let mut sink = ProxySink::new(shared, stream, &req, &exchange.url, upload.as_deref_mut());
    let up = exchange.send(&route, context, &request, &mut sink);
    let streamed = sink.finish();
    // History has the first part of an upload, in both forms when nothing
    // changed the request.
    let stored = upload.map(|upload| {
        let (request, note) = upload.stored();
        exchange.ann.notes = note;
        request
    });
    let kept: &[u8] = match stored.as_deref() {
        Some(stored) => {
            if exchange.arrived == kept {
                exchange.arrived = stored;
            }
            stored
        }
        None => &kept,
    };
    let sent = Sent {
        kept,
        request: &request,
        service: &route.service,
        response_rules,
        client_keeps: request_keeps_alive(&req),
        clean: up.reusable,
        timing: up.timing,
        interim: up.interim,
    };
    if let Some(done) = streamed {
        return exchange.give_streamed(done, &sent);
    }
    match up.resp {
        // A server that closes without a byte gave no response: over plain
        // HTTP that reads as an empty one. The client is told, as for any
        // other failure, and history has no response (#1455).
        Some(response) if response.is_empty() => {
            let why = if sent.interim.is_empty() {
                "the server closed the connection without a response"
            } else {
                "the server closed the connection after an interim response, without a final one"
            };
            let error = up.error.unwrap_or_else(|| why.into());
            exchange.give_failure(stream, Some(error), &sent)
        }
        Some(response) => exchange.give(stream, response, &sent),
        None => exchange.give_failure(stream, up.error, &sent),
    }
}

/// A proxied request on its way: what does not change until its row.
pub(super) struct Exchange<'a> {
    shared: &'a Shared,
    /// Where the client sent it, whatever its Host header says.
    host: String,
    port: u16,
    https: bool,
    /// The port that a Host header without one means.
    default_port: u16,
    /// The port of the listener it came in on.
    listener: u16,
    method: String,
    path: String,
    url: String,
    /// What the user did with it in interception.
    state: ReqState,
    /// The request as it came, for history's original.
    arrived: &'a [u8],
    ann: Annotations,
    /// It in Proxy history until it has its row.
    pub(super) open: Option<OpenRow>,
}

/// Where a request goes after the proxy handlers.
struct Route {
    /// The server, or what the listener redirects to.
    host: String,
    port: u16,
    secure: bool,
    /// What the HTTP handlers are told.
    service: HttpService,
    /// A proxy handler gave it another server than its own (#1863).
    moved: bool,
}

/// A rule failed: the request as it was then, and why.
struct Stopped {
    request: Vec<u8>,
    why: String,
}

/// An exchange with the server that is over.
struct Sent<'a> {
    /// The request as history has it.
    kept: &'a [u8],
    /// The request as it went out.
    request: &'a [u8],
    service: &'a HttpService,
    /// Match and replace applies to the response.
    response_rules: bool,
    /// The client asked for its connection to stay open.
    client_keeps: bool,
    /// The exchange's own word that its response was complete: hooks,
    /// interception and nested sends cannot change it.
    clean: bool,
    timing: Option<Timing>,
    interim: Vec<u8>,
}

/// A response on its way to the client.
struct Answer {
    /// #942: as the server sent it, for history when rules, hooks or
    /// interception change what the client gets. None while `response` is
    /// just that: a second copy of every response is what the proxy would
    /// spend most memory on.
    upstream: Option<Vec<u8>>,
    /// What the client gets.
    response: Vec<u8>,
    /// Of an incomplete one: the bytes as received, which are the evidence,
    /// and what is missing.
    incomplete: Option<(Vec<u8>, String)>,
}

impl Answer {
    /// The client gets `changed` instead.
    fn change(&mut self, changed: Vec<u8>) {
        let before = std::mem::replace(&mut self.response, changed);
        self.upstream.get_or_insert(before);
    }

    /// Keep the server's response apart: `response` is about to be changed in
    /// place.
    fn set_apart(&mut self) {
        if self.upstream.is_none() {
            self.upstream = Some(self.response.clone());
        }
    }

    fn into_upstream(self) -> Vec<u8> {
        self.upstream.unwrap_or(self.response)
    }
}

/// What a row has besides its request.
#[derive(Default)]
pub(super) struct Ended {
    pub(super) response: Option<Vec<u8>>,
    pub(super) note: Option<String>,
    /// The response as the server sent it, when the client got another.
    pub(super) original: Option<Body>,
    pub(super) timing: Option<Timing>,
}

impl<'a> Exchange<'a> {
    /// The request `parts` for the host and port `to`, in a connection that
    /// `origin` describes: the port a Host header without one means, and
    /// whether it is HTTPS. `ann`: what the "received" handlers left.
    pub(super) fn new<S: ProxyIo>(
        shared: &'a Shared,
        stream: &S,
        to: (String, u16),
        origin: (u16, bool),
        parts: &util::HttpParts,
        arrived: &'a [u8],
        ann: Option<Annotations>,
    ) -> Self {
        let listener = listener_port(stream, shared);
        let mut ann = ann.unwrap_or_else(|| {
            let (up_host, _) = upstream_target(shared, listener, &to.0, to.1);
            super::engine::proxy_annotations(shared, stream, &up_host)
        });
        ann.origin = Some(to.clone());
        let path = path_of(parts);
        let url = history_host(&HistEntry {
            host: to.0.clone(),
            port: to.1,
            https: origin.1,
            ..Default::default()
        }) + &path;
        Exchange {
            shared,
            host: to.0,
            port: to.1,
            https: origin.1,
            default_port: origin.0,
            listener,
            method: parts.method.clone(),
            path,
            url,
            state: ReqState::default(),
            arrived,
            ann,
            open: None,
        }
    }

    /// `request` in Proxy history from now on.
    fn opened(&self, request: &[u8]) -> Option<OpenRow> {
        let to = (self.host.clone(), self.port);
        OpenRow::new(self.shared, request, &to, self.https, self.listener)
    }

    /// Have the row written, in the place of the open one.
    fn finish(&self, write: impl FnOnce() -> u64) -> u64 {
        match &self.open {
            Some(open) => open.finish(self.shared, write),
            None => write(),
        }
    }

    /// Write the row, with `request` as it went out. Its id.
    pub(super) fn keep(&self, request: &[u8], ended: Ended) -> u64 {
        let write = || {
            record(
                self.shared,
                request,
                ended.response,
                ended.note,
                self.default_port,
                self.https,
                self.listener,
                self.state.edited,
                &self.ann,
                Originals {
                    req: self.original(request),
                    resp: ended.original,
                    timing: ended.timing,
                },
            )
        };
        self.finish(write)
    }

    /// [`Exchange::keep`] for a response that is stored as it is: one that
    /// went to the client as it came, or whose bytes are the evidence that it
    /// is incomplete. `scan`: run the passive checks.
    fn keep_as_it_is(
        &self,
        request: &[u8],
        response: Body,
        note: Option<String>,
        scan: bool,
        timing: Option<Timing>,
    ) -> u64 {
        let write = || {
            record_entry(
                self.shared,
                request,
                Some(response),
                note,
                self.default_port,
                self.https,
                self.listener,
                self.state.edited,
                &self.ann,
                scan,
                Originals {
                    req: self.original(request),
                    resp: None,
                    timing,
                },
            )
        };
        self.finish(write)
    }

    /// The request's own steps: cookie jar and session rules, match and
    /// replace unless it has `ruled`, and signing. With the request, whether
    /// match and replace applies to the response.
    fn prepare(&self, request: &[u8], ruled: bool) -> Result<(Vec<u8>, bool), Stopped> {
        let shared = self.shared;
        let (host, port, https) = (self.host.as_str(), self.port, self.https);
        let request =
            apply_session_rules_at(shared, request, (host, port, https)).map_err(|error| {
                Stopped {
                    request: request.to_vec(),
                    why: error.0,
                }
            })?;
        // #939: with "Only apply to in-scope items", out-of-scope traffic
        // passes both rule lists untouched.
        let response_rules = mr_applies(shared, host, port, https, &request);
        let request = if ruled {
            request
        } else {
            request_rules_applied(shared, host, port, https, &request)
        };
        // #2025: a "sign request" rule for the Proxy signs what the session
        // rules and match and replace have left. Not sent unsigned.
        match sign_proxied_at(shared, &request, (host, port, https)) {
            Ok(Some(signed)) => Ok((signed, response_rules)),
            Ok(None) => Ok((request, response_rules)),
            Err(error) => Err(Stopped {
                request,
                why: error.0,
            }),
        }
    }

    /// The server a handler gave it, else its own.
    fn service(&self) -> HttpService {
        (self.ann.service.clone())
            .unwrap_or_else(|| HttpService::new(&self.host, self.port, self.https))
    }

    /// The "to be sent" proxy handlers, which run after the rules as the
    /// "received" ones ran before interception, and where the request goes
    /// after them. `dropped`: a "received" handler has dropped it.
    fn route<S: ProxyIo>(
        &mut self,
        stream: &S,
        request: &mut Vec<u8>,
        dropped: bool,
    ) -> Result<Route, Refused> {
        let shared = self.shared;
        let own = HttpService::new(&self.host, self.port, self.https);
        let service = self.service();
        if service != own {
            self.ann.destination_host = destination_host(shared, &service.host);
        }
        let proxied = !dropped
            && shared.ext_handle_request(
                &service,
                &self.method,
                &self.path,
                request,
                &mut self.ann,
            );
        // Where a proxy handler sent it (#1863), else its own server or what
        // the listener redirects to. As with a redirect, history shows the
        // request's own host.
        let service = self.service();
        let moved = service != own;
        let (host, port) = if moved {
            (service.host.clone(), service.port)
        } else {
            upstream_target(shared, self.listener, &self.host, self.port)
        };
        if moved && is_own_listener(shared, stream, &host, port) {
            let why = format!(
                "An extension sent {}:{} to this proxy's own address: the request was not sent",
                self.host, self.port
            );
            return Err(self.page(NO_RESPONSE, why));
        }
        // #831, #1383: "Drop all out-of-scope requests", as Burp 2026.7.1 does
        // it (qa/burp-captures-2026-12-09/scope-drop/): the proxy handlers see
        // the request, then it is dropped. No HTTP handler runs, nothing goes
        // upstream, the client gets the "No response received from remote
        // server." page and Proxy history keeps the request without a
        // response. A proxy handler's own answer does not reach the client.
        if let Some(why) = super::out_of_scope::proxied_drop(
            shared,
            self.listener,
            service.secure,
            &service.host,
            service.port,
            request,
        ) {
            return Err(self.page(NO_RESPONSE, why));
        }
        if !proxied {
            return Err(match self.ann.spoofed_response.take() {
                // An HTTP handler's spoof: the browser gets the handler's
                // response, nothing goes upstream, and no response rule, hook
                // or interception runs on it (Burp 2026.7,
                // qa/burp-captures-2026-12-09/spoof/).
                Some(spoofed) => Refused::answered(
                    spoofed,
                    format!(
                        "Answered {} with a response an extension supplied",
                        self.name()
                    ),
                ),
                // Burp's error page, and the request stays in Proxy history
                // without a response (golden montoya-proxy).
                None => self.page(
                    REQUEST_DROPPED,
                    "Request dropped by an extension hook".into(),
                ),
            });
        }
        let secure = service.secure || (!moved && redirect_forces_tls(shared, self.listener));
        Ok(Route {
            host,
            port,
            secure,
            service,
            moved,
        })
    }

    /// The extensions' HTTP handlers for the request.
    fn http_handlers(
        &mut self,
        service: &HttpService,
        request: &mut Vec<u8>,
    ) -> Result<(), Refused> {
        if (self.shared).ext_handle_http_request("Proxy", service, request, &mut self.ann) {
            return Ok(());
        }
        let say = "Request answered by an extension's HTTP handler".to_string();
        let mut refused = self.page(REQUEST_DROPPED, say);
        if let Some(spoofed) = self.ann.spoofed_response.take() {
            // Its own answer, which history does not show as the server's.
            refused.answer = Some(spoofed);
        }
        Err(refused)
    }

    fn send(
        &self,
        route: &Route,
        mut context: SendContext,
        request: &[u8],
        sink: &mut dyn ResponseSink,
    ) -> Upstream {
        // Proxy > Miscellaneous: HTTP/1.0 in requests to the server. Only the
        // bytes on the wire change; history and the hooks keep the request.
        let wire = if super::incoming_request_edits(self.shared).http10_to_server {
            std::borrow::Cow::Owned(super::request_as_http10(request))
        } else {
            std::borrow::Cow::Borrowed(request)
        };
        if route.moved {
            // The name the client asked for is not this server's.
            context.sni = None;
            let to = route.service.origin();
            (self.shared).log(&format!(
                "An extension sent {}:{} to {to}",
                self.host, self.port
            ));
        }
        let to = SendTarget::new(&route.host, route.port, route.secure);
        send_to(self.shared, &context, to, &wire, Some(sink))
    }

    /// The request a response answers, for the interception rules.
    fn asked<'s>(&'s self, request: &'s [u8]) -> Asked<'s> {
        Asked {
            host: &self.host,
            port: self.port,
            https: self.https,
            listener_port: self.listener,
            method: &self.method,
            url: &self.url,
            request,
            state: self.state,
        }
    }

    /// A response that went to the client as it came.
    fn give_streamed(&self, done: Streamed, sent: &Sent<'_>) -> bool {
        // Whether the client's connection stays: by the head it was given.
        let given = super::tool_log::response_as_http1(&done.head);
        let reusable = sent.client_keeps
            && done.clean
            && sent.clean
            && super::conn_reuse::response_headers_allow_reuse(&given)
            && stream_head_reusable(&given, &self.method);
        report_stream_skips(self.shared, &self.asked(sent.kept), &done.head, done.large);
        let status = status_code(&done.head);
        let id = self.keep_as_it_is(
            sent.kept,
            done.message,
            Some(done.note),
            done.stored,
            sent.timing,
        );
        super::interim::keep(self.shared, id, &sent.interim);
        (self.shared).log_traffic(&format!("Streamed {} -> {status}", self.name()));
        !reusable
    }

    /// The response's own steps, up to the proxy handlers.
    fn edit(&mut self, response: Vec<u8>, sent: &Sent<'_>) -> Answer {
        let shared = self.shared;
        // The exchange did not end cleanly: say why in the history note, and
        // keep the wire bytes (original framing declaration) instead of the
        // normalized display copy.
        let missing = if sent.clean {
            None
        } else {
            webprobe_codec::codec::response_incompleteness(&response, &self.method)
        };
        let incomplete = missing.map(|note| (response.clone(), note));
        super::rule_auth::proxied(shared, sent.request, &response);
        let edits = super::incoming_request_edits(shared);
        // Proxy > Miscellaneous "Unpack gzip / deflate in responses": a
        // complete response is unpacked before anything reads it.
        let mut upstream = if incomplete.is_none()
            && edits.unpack_responses
            && let Some(unpacked) = super::unpacked_response(&response)
        {
            unpacked
        } else {
            response
        };
        let rules = shared.mr.response.lock().clone();
        // The extension HTTP handlers see the response first; what they make
        // of it is the server's response for the proxy stage and for history's
        // original (golden montoya-http-handlers).
        shared.ext_handle_http_response(
            "Proxy",
            sent.service,
            sent.request,
            &mut upstream,
            &mut self.ann,
        );
        let mut answer = Answer {
            upstream: None,
            response: upstream,
            incomplete,
        };
        if sent.response_rules && rules.rules().iter().any(|rule| rule.enabled) {
            answer.change(rules.apply_in(
                &answer.response,
                &webprobe_analysis::rules::MessageContext {
                    host: &self.host,
                    port: self.port,
                    secure: self.https,
                    request: Some(sent.request),
                },
            ));
        }
        // Proxy > Response modification rules, after match and replace (Burp's
        // order between the two was not measured).
        let modification = super::response_modification(shared);
        if modification.any() {
            answer.change(modification.apply(&answer.response));
        }
        // Read again: a handler may have taken its time.
        let edits = super::incoming_request_edits(shared);
        if edits.connection_close_on_responses {
            answer.change(super::conn_reuse::set_connection(&answer.response, "close"));
        }
        if edits.http10_to_client {
            answer.change(super::response_as_http10(&answer.response));
        }
        answer
    }

    /// Give the client the server's response: rules, handlers and interception
    /// first, history and the event log last.
    fn give<S: ProxyIo>(&mut self, stream: &mut S, response: Vec<u8>, sent: &Sent<'_>) -> bool {
        let shared = self.shared;
        if let Some(open) = &self.open {
            open.answered();
        }
        let mut answer = self.edit(response, sent);
        // What was decided about the request is not about its response.
        self.ann.intercept = None;
        if !shared.ext_hooks.lock().active_hooks().is_empty() {
            answer.set_apart();
        }
        if !shared.ext_handle_response(
            sent.service,
            &self.method,
            &self.path,
            sent.request,
            &mut answer.response,
            &mut self.ann,
        ) {
            // Burp's error page goes to the client; history keeps the response
            // as the server sent it (golden montoya-proxy).
            give(stream, &self.error_page(RESPONSE_DROPPED));
            self.keep_undelivered(answer.into_upstream(), None, sent);
            shared.log("Response dropped by an extension hook");
            return true;
        }
        let asked = self.asked(sent.kept);
        let decided = self.ann.intercept;
        let alive = || !client_gone(&*stream);
        // Asked once: a response that may be held is kept apart first, for
        // when the user changes or drops it.
        let intercepted = if shared.intercept.on.load(Ordering::SeqCst) {
            answer.set_apart();
            intercept_response(shared, answer.response, &asked, decided, &alive)
        } else {
            Some(answer.response)
        };
        let Some(response) = intercepted else {
            // The server has answered: history keeps what it sent, as for a
            // response an extension dropped.
            let note = held_back("Response", &*stream);
            let (upstream, note) = match answer.incomplete {
                Some((received, missing)) => (received, format!("{missing}; {note}")),
                None => (answer.upstream.unwrap_or_default(), note),
            };
            self.keep_undelivered(upstream, Some(note), sent);
            return true;
        };
        let status = status_code(&response);
        // What is kept says HTTP/2 for a server that spoke it (#2077); the
        // client gets HTTP/1.1, which a stream of an HTTP/2 client takes as
        // well.
        let wire = super::tool_log::response_as_http1(&response);
        let wrote = stream.write_all(&wire).is_ok() && stream.flush().is_ok();
        // The client connection stays open only when the upstream read proved
        // a complete self-delimited response (authoritative outcome), the
        // headers allow it, and the bytes actually sent are self-consistent
        // too (rules or extensions may have edited them): a truncated,
        // interim-only or read-until-close response closes the client.
        let reusable = wrote
            && sent.client_keeps
            && sent.clean
            && super::conn_reuse::response_headers_allow_reuse(&wire)
            && stream_head_reusable(&wire, &self.method)
            && webprobe_codec::codec::body_complete(&wire, &self.method);
        drop(wire);
        let id = match answer.incomplete {
            // An incomplete exchange keeps the wire bytes as received,
            // whatever rules, hooks or interception changed on the way to the
            // client (pipeline_matrix:
            // response_edits_do_not_rewrite_incomplete_response_evidence).
            // They are the server's message, so there is no separate original.
            Some((received, missing)) => {
                self.keep_as_it_is(sent.kept, received.into(), Some(missing), true, sent.timing)
            }
            None => {
                let changed = answer.upstream.filter(|upstream| response != *upstream);
                let original = changed.map(|upstream| {
                    Body::from(webprobe_codec::codec::normalize_response(&upstream))
                });
                let ended = Ended {
                    response: Some(response),
                    note: None,
                    original,
                    timing: sent.timing,
                };
                self.keep(sent.kept, ended)
            }
        };
        super::interim::keep(shared, id, &sent.interim);
        let via = if self.https {
            " via HTTPS interception"
        } else {
            ""
        };
        shared.log_traffic(&format!("Proxied {} -> {status}{via}", self.name()));
        !reusable
    }

    /// The row of a response that the server sent and the client did not get.
    fn keep_undelivered(&self, response: Vec<u8>, note: Option<String>, sent: &Sent<'_>) {
        let ended = Ended {
            response: Some(response),
            note,
            original: None,
            timing: sent.timing,
        };
        let id = self.keep(sent.kept, ended);
        super::interim::keep(self.shared, id, &sent.interim);
    }

    /// There is no response.
    fn give_failure<S: ProxyIo>(
        &self,
        stream: &mut S,
        error: Option<String>,
        sent: &Sent<'_>,
    ) -> bool {
        let shared = self.shared;
        let err = error.clone().unwrap_or_default();
        // proxy.miscellaneous.suppress_burp_error_messages_in_browser: the
        // connection just closes.
        if !super::incoming_request_edits(shared).suppress_error_messages {
            let msg = format!(
                "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nWebProbe: upstream failed: {err}"
            );
            let _ = stream.write_all(msg.as_bytes());
        }
        let ended = Ended {
            note: Some(error.unwrap_or_else(|| "failed".into())),
            ..Default::default()
        };
        let id = self.keep(sent.kept, ended);
        super::interim::keep(shared, id, &sent.interim);
        shared.log(&format!(
            "Proxy error for {}:{}: {err}",
            self.host, self.port
        ));
        true
    }

    /// The request as the event log names it.
    fn name(&self) -> String {
        format!("{} {}:{}{}", self.method, self.host, self.port, self.path)
    }

    /// One of Burp's error pages. A HEAD request gets the headers only.
    fn error_page(&self, page: &str) -> Vec<u8> {
        super::error_page::error_response(page, !self.method.eq_ignore_ascii_case("HEAD"))
    }

    /// Refuse the request with one of Burp's error pages.
    fn page(&self, page: &str, say: String) -> Refused {
        Refused {
            answer: Some(self.error_page(page)),
            response: None,
            note: None,
            say,
        }
    }

    /// Answer the client, write the row and the event log. True: the client's
    /// connection is closed.
    fn refuse<S: ProxyIo>(&self, stream: &mut S, request: &[u8], refused: Refused) -> bool {
        let answer = refused.answer.as_deref();
        if let Some(answer) = answer.or(refused.response.as_deref()) {
            give(stream, answer);
        }
        let ended = Ended {
            response: refused.response,
            note: refused.note,
            ..Default::default()
        };
        self.keep(request, ended);
        self.shared.log(&refused.say);
        true
    }

    /// #942: the request as it entered the proxy's rule chain, in history's
    /// form, when what went on differs from it.
    fn original(&self, sent: &[u8]) -> Option<Body> {
        (self.arrived != sent)
            .then(|| webprobe_codec::codec::normalize_request(self.arrived).into())
    }
}

/// The status code of a response, as it is written.
fn status_code(response: &[u8]) -> String {
    (util::parse_http(response).first.split_whitespace())
        .nth(1)
        .unwrap_or("")
        .to_string()
}

/// Why a request does not go to its server, and what the client gets.
struct Refused {
    /// None: the response of its row, and without one nothing.
    answer: Option<Vec<u8>>,
    /// Of its row.
    response: Option<Vec<u8>>,
    /// Of its row.
    note: Option<String>,
    /// For the event log.
    say: String,
}

impl Refused {
    /// A rule failed. The connection closes without an answer: it may be out
    /// of step with what follows.
    fn stopped(why: String) -> Self {
        Refused {
            answer: None,
            response: None,
            note: Some(why.clone()),
            say: why,
        }
    }

    /// An extension answered in the server's place, and history shows it.
    fn answered(response: Vec<u8>, say: String) -> Self {
        Refused {
            answer: None,
            response: Some(response),
            note: None,
            say,
        }
    }
}

/// Write a response to the client. One taken from an HTTP/2 exchange says so
/// in its status line, which an HTTP/1.1 client does not take.
fn give<S: ProxyIo>(stream: &mut S, response: &[u8]) {
    let _ = stream.write_all(&super::tool_log::response_as_http1(response));
    let _ = stream.flush();
}

/// An answer of the proxy itself, which is not part of the test: no row.
struct OwnPage {
    answer: Vec<u8>,
    say: String,
}

impl OwnPage {
    /// True: the client's connection is closed.
    fn give<S: ProxyIo>(self, shared: &Shared, stream: &mut S) -> bool {
        give(stream, &self.answer);
        shared.log(&self.say);
        true
    }
}

/// The proxy's own answer to a request for `host` and `port`, if it has one.
fn own_page<S: ProxyIo>(
    shared: &Shared,
    stream: &S,
    host: &str,
    port: u16,
    parts: &util::HttpParts,
) -> Option<OwnPage> {
    let web_interface = !incoming_request_edits(shared).disable_web_interface;
    let own_name = |name: &str| host.eq_ignore_ascii_case(name);
    if !web_interface && (own_name("webprobe") || own_name("burpsuite")) {
        // Said once a run: a browser asks for the page, its icon and more.
        static SAID: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        if !SAID.swap(true, Ordering::SeqCst) {
            shared.log(&format!(
                "The web interface is disabled (Proxy settings): {host} is not answered here"
            ));
        }
    }
    let path = path_of(parts);
    // Burp's "Show response in browser" / "Request in browser" URLs, under
    // http://webprobe and with a random name.
    if web_interface
        && own_name("webprobe")
        && let Some(answer) = browser_link_response(shared, &path)
    {
        let say = "Served a stored message for the browser".into();
        return Some(OwnPage { answer, say });
    }
    // The proxy's own address is answered as its name is.
    let own_address = super::engine::leads_here(shared, stream, host, port);
    if !web_interface {
        return own_address.then(|| OwnPage {
            answer: super::error_page::error_response(
                super::error_page::NO_RESPONSE,
                !parts.method.eq_ignore_ascii_case("HEAD"),
            ),
            say: format!("{host}:{port} is this proxy's own address: the request was not sent"),
        });
    }
    // Burp answers `http://burpsuite` itself: the browser must already be
    // proxying through the listener, and the page it returns is where the CA
    // certificate is downloaded. WebProbe does the same at http://webprobe.
    let answer = webprobe_setup_page::setup_page::local_response(
        if own_address { "webprobe" } else { host },
        &path,
        shared.listen.proxy_port.load(Ordering::SeqCst),
        shared.mitm.ca_pem(),
        &shared.mitm.ca_der(),
    )?;
    let status = (String::from_utf8_lossy(&answer).lines().next())
        .unwrap_or("")
        .trim()
        .to_string();
    let say = format!("Served the local setup page for {host} -> {status}");
    Some(OwnPage { answer, say })
}
