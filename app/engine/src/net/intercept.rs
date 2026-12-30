// Split from net.rs (L5, issue #35). Bodies unchanged; visibility promoted
// to pub where siblings across the split need access.

use super::*;

/// The client behind a blocking proxy stream is gone: EOF or a hard error,
/// seen with a non-blocking peek that consumes nothing. A client that only
/// half-closes (FIN after its request) is indistinguishable from one that
/// left and counts as gone, as on the WebSocket path.
pub fn client_gone<S: ProxyIo>(stream: &S) -> bool {
    if stream.set_nonblocking_io(true).is_err() {
        return false;
    }
    let gone = stream.peer_closed();
    let _ = stream.set_nonblocking_io(false);
    gone
}

/// A client's request without the address a proxy gets
/// ([`without_proxy_address`]) and with Burp's proxy.miscellaneous edits of
/// incoming requests, which come first: the extensions, interception, history
/// and the server all see the edited request.
pub fn incoming_request(shared: &Shared, req: Vec<u8>) -> Vec<u8> {
    let edits = incoming_request_edits(shared);
    let req = edits.apply(without_proxy_address(req));
    let unpacked = edits.unpack_requests.then(|| unpacked_request(&req));
    unpacked.flatten().unwrap_or(req)
}

/// Whether the interception rules select this request for `service`, which
/// came in on the port `listener`. `body_follows`: it has a body that is not
/// in `req`.
pub(super) fn rules_select(
    shared: &Shared,
    req: &[u8],
    service: &webprobe_support::ext::HttpService,
    listener: u16,
    body_follows: bool,
) -> bool {
    use webprobe_support::intercept_rules::Kind;
    if !incoming_request_edits(shared).intercept_requests {
        return false;
    }
    let parts = util::parse_http(req);
    let head = parts.head_len.min(req.len());
    let url = request_origin(service) + &path_of(&parts);
    // Not held while a name is looked up.
    let rules = shared.intercept.rules.lock().clone();
    let wanted = |kind| rules.looks_at(kind);
    let facts = webprobe_support::intercept_rules::Facts {
        in_scope: in_scope(shared, &url),
        domain: service.host.clone(),
        method: parts.method.clone(),
        extension: webprobe_support::intercept_rules::extension_of(&parts.path),
        headers: String::from_utf8_lossy(&req[..head]).into_owned(),
        body: String::from_utf8_lossy(&req[head..]).into_owned(),
        has_parameters: parts.path.contains('?') || body_follows || req.len() > head,
        url,
        ip: (wanted(Kind::IpAddress))
            .then(|| types::target_address(shared, listener, &service.host, service.port))
            .flatten(),
        https: service.secure,
        listener_port: listener,
        cookies: types::cookies_sent(&parts.headers),
        parameters: if wanted(Kind::ParamName) || wanted(Kind::ParamValue) {
            webprobe_support::parameters::named_values(req)
        } else {
            Vec::new()
        },
        ..Default::default()
    };
    rules.should_intercept(&facts)
}

/// Whether the interception rules may select a request of which only the
/// head is there (#1826): a rule that looks at the body cannot tell.
pub(super) fn holds_large_request(
    shared: &Shared,
    head: &[u8],
    service: &webprobe_support::ext::HttpService,
    listener: u16,
) -> bool {
    use webprobe_support::intercept_rules::Kind;
    if !shared.intercept.on.load(Ordering::SeqCst)
        || !incoming_request_edits(shared).intercept_requests
    {
        return false;
    }
    let reads_body = {
        let rules = shared.intercept.rules.lock();
        [Kind::Body, Kind::ParamName, Kind::ParamValue].map(|kind| rules.looks_at(kind))
    };
    reads_body.contains(&true) || rules_select(shared, head, service, listener, true)
}

/// A request that goes on, or as the error one that was dropped.
pub type HeldRequest = Result<Vec<u8>, Vec<u8>>;

/// Hold a request for `service`, which came in on the port `listener`, until
/// the user forwards or drops it, when an
/// extension `decided` so or, without its word, the interception rules select
/// it. With interception off nothing is held. `alive` is the client
/// connection's liveness: when it turns false the held item leaves the queue
/// and the request is dropped (nothing is sent upstream for a client that is
/// no longer there). A dropped request comes back as the error, for its row
/// in history. The last of what it returns is the target the user gave the
/// request instead of `service`, if any.
pub fn hold_request(
    shared: &Shared,
    req: Vec<u8>,
    service: &webprobe_support::ext::HttpService,
    listener: u16,
    decided: Option<bool>,
    alive: &dyn Fn() -> bool,
) -> (HeldRequest, ReqState, Option<(String, u16)>) {
    if !shared.intercept.on.load(Ordering::SeqCst)
        || !decided.unwrap_or_else(|| rules_select(shared, &req, service, listener, false))
    {
        return (Ok(req), ReqState::default(), None);
    }
    let (host, port, https) = (&service.host, service.port, service.secure);
    let (tx, rx) = mpsc::channel::<Option<Vec<u8>>>();
    let id = shared.next_queue_item_id();
    let item = InterceptItem::new(
        id,
        host,
        port,
        req.clone(),
        tx,
        InterceptKind::Request { https },
    );
    let hold_response = Arc::clone(&item.hold_response);
    let target = Arc::clone(&item.target);
    shared.intercept.queue.lock().push(item);
    shared.wake();
    match intercept_wait(shared, id, &rx, alive) {
        Some(bytes) => {
            let changed = bytes != req;
            // Read again: the switches may have changed while it was held.
            let bytes = if changed {
                incoming_request_edits(shared).edited_request(bytes)
            } else {
                bytes
            };
            (
                Ok(bytes),
                ReqState {
                    edited: changed,
                    held: true,
                    hold_response: hold_response.load(Ordering::SeqCst),
                },
                target.lock().take(),
            )
        }
        None => {
            shared.log("Intercepted request dropped");
            (
                Err(req),
                ReqState {
                    held: true,
                    ..Default::default()
                },
                None,
            )
        }
    }
}

/// Hold a response that the user asked for as its request was held, that an
/// extension `decided` to hold or, without its word, that the response
/// interception rules select: the user forwards (possibly edited)
/// or drops it. `alive` is the client connection's liveness, as for
/// [`hold_request`].
pub fn intercept_response(
    shared: &Shared,
    resp: Vec<u8>,
    asked: &Asked<'_>,
    decided: Option<bool>,
    alive: &dyn Fn() -> bool,
) -> Option<Vec<u8>> {
    if !shared.intercept.on.load(Ordering::SeqCst) {
        return Some(resp);
    }
    let Asked {
        host,
        port,
        https,
        method,
        url,
        ..
    } = *asked;
    let selected = || {
        let rules = shared.intercept.response_rules.lock().clone();
        rules.hold(shared, &resp, asked)
    };
    if !asked.state.hold_response && !decided.unwrap_or_else(selected) {
        return Some(resp);
    }
    let (tx, rx) = mpsc::channel::<Option<Vec<u8>>>();
    let id = shared.next_queue_item_id();
    shared.intercept.queue.lock().push(
        InterceptItem::new(
            id,
            host,
            port,
            resp.clone(),
            tx,
            InterceptKind::Response { https },
        )
        .for_request(method, url),
    );
    shared.wake();
    match intercept_wait(shared, id, &rx, alive) {
        Some(bytes) => {
            let changed = bytes != resp;
            // A response that carries no body by rule (to HEAD, 1xx, 204,
            // 304) keeps the length it names.
            let code = util::parse_http(&bytes)
                .first
                .split_whitespace()
                .nth(1)
                .and_then(|c| c.parse::<u16>().ok())
                .unwrap_or(0);
            let bodiless =
                method.eq_ignore_ascii_case("HEAD") || matches!(code, 100..=199 | 204 | 304);
            Some(if changed && !bodiless {
                incoming_request_edits(shared).edited_response(bytes)
            } else {
                bytes
            })
        }
        None => {
            shared.log("Intercepted response dropped");
            None
        }
    }
}

/// "Do intercept > Response to this request" for the held request `id`.
/// False when no such request is held.
pub fn hold_response_to(shared: &Shared, id: u64, on: bool) -> bool {
    let queue = shared.intercept.queue.lock();
    let held =
        (queue.iter()).find(|i| i.id == id && matches!(i.kind, InterceptKind::Request { .. }));
    let Some(item) = held else {
        return false;
    };
    item.hold_response.store(on, Ordering::SeqCst);
    true
}

/// What "Don't intercept requests" of a held request, or "Don't intercept
/// responses" of a held response, leaves out from now on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeaveOut {
    Host,
    IpAddress(std::net::IpAddr),
    /// The next two are for requests.
    FileExtension,
    Directory,
    /// And these for responses.
    StatusCode,
    ContentType,
}

/// The interception rule that leaves out the messages which are like `raw`,
/// sent to or received from `service`, in the way `like` says. None for what
/// the message does not have, such as a file extension.
pub fn leave_out_rule(
    service: &webprobe_support::ext::HttpService,
    raw: &[u8],
    like: LeaveOut,
) -> Option<webprobe_support::intercept_rules::InterceptRule> {
    use webprobe_support::intercept_rules::{InterceptRule, Kind, Operator, extension_of};
    let parts = util::parse_http(raw);
    let path = path_of(&parts);
    let (kind, condition) = match like {
        LeaveOut::IpAddress(ip) => (Kind::IpAddress, ip.to_string()),
        LeaveOut::StatusCode => {
            let status = parts.status.split_whitespace().next()?;
            (Kind::StatusCode, format!("^{}$", regex::escape(status)))
        }
        LeaveOut::ContentType => {
            let header = util::get_header(&parts.headers, "Content-Type")?;
            let essence = header.split(';').next().unwrap_or_default().trim();
            if essence.is_empty() {
                return None;
            }
            let escaped = regex::escape(essence);
            (Kind::ContentType, format!("^{escaped}\\s*(;|$)"))
        }
        LeaveOut::Host => (
            Kind::DomainName,
            format!("^{}$", regex::escape(&service.host)),
        ),
        LeaveOut::FileExtension => {
            let extension = extension_of(&path);
            if extension.is_empty() {
                return None;
            }
            (
                Kind::FileExtension,
                format!("^{}$", regex::escape(&extension)),
            )
        }
        LeaveOut::Directory => {
            let path = path.split(['?', '#']).next().unwrap_or_default();
            let directory = &path[..path.rfind('/').map_or(0, |at| at + 1)];
            let url = request_origin(service) + directory;
            (Kind::Url, format!("^{}", regex::escape(&url)))
        }
    };
    Some(InterceptRule {
        enabled: true,
        operator: Operator::And,
        kind,
        negate: true,
        condition,
    })
}

/// The scheme, host and port of a request as the interception rules see them.
fn request_origin(service: &webprobe_support::ext::HttpService) -> String {
    history_host(&HistEntry {
        host: service.host.clone(),
        port: service.port,
        https: service.secure,
        ..Default::default()
    })
}

/// Turn interception on or off. Off releases every held message unchanged
/// (forwarded with its current content), as Burp does when the toggle goes
/// off. The one place the toggle changes (UI, extensions).
pub fn set_intercept(shared: &Shared, on: bool) -> usize {
    shared.intercept.on.store(on, Ordering::SeqCst);
    if on {
        return 0;
    }
    let n = intercept_release_all(shared, false);
    if n > 0 {
        shared.log(&format!(
            "Interception turned off: forwarded {n} held message(s)"
        ));
    }
    n
}

/// Wait for the user's verdict on held message `id`. Returns early (None,
/// and the item leaves the queue) when `alive` says the connection is gone;
/// the toggle going off and shutdown answer through the queue
/// ([`set_intercept`], [`intercept_release_all`]).
pub fn intercept_wait(
    shared: &Shared,
    id: u64,
    rx: &mpsc::Receiver<Option<Vec<u8>>>,
    alive: &dyn Fn() -> bool,
) -> Option<Vec<u8>> {
    loop {
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(v) => return v,
            Err(mpsc::RecvTimeoutError::Disconnected) => return None,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if !alive() {
                    shared.intercept.queue.lock().retain(|i| i.id != id);
                    shared.wake();
                    return None;
                }
            }
        }
    }
}

/// Burp's "Forward all" / "Drop all" (burp.Zub8 / Zubj): release every held
/// message at once, each with its current (possibly edited) content.
pub fn intercept_release_all(shared: &Shared, drop: bool) -> usize {
    let items: Vec<_> = shared.intercept.queue.lock().drain(..).collect();
    let n = items.len();
    for item in items {
        let _ = item.tx.send((!drop).then_some(item.bytes));
    }
    n
}

/// Forward (drop=false) or drop (drop=true) the first held intercepted request.
pub fn intercept_forward(shared: &Arc<Shared>, drop: bool) {
    let mut q = shared.intercept.queue.lock();
    if q.is_empty() {
        return;
    }
    let item = q.remove(0);
    let _ = item.tx.send((!drop).then_some(item.bytes));
}

/// Release one held message by id (the row selected in the intercept table):
/// forwarded with its text changed to `edited` when given (else its stored
/// content), or dropped.
/// False when the message is no longer held.
pub fn intercept_release(shared: &Shared, id: u64, drop: bool, edited: Option<String>) -> bool {
    let mut item = {
        let mut q = shared.intercept.queue.lock();
        match q.iter().position(|i| i.id == id) {
            Some(pos) => q.remove(pos),
            None => return false,
        }
    };
    if let Some(text) = edited {
        item.set_text(text);
    }
    let _ = item.tx.send((!drop).then_some(item.bytes));
    true
}
