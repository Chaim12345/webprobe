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

/// Whether the interception rules select this request for `service`.
/// `body_follows`: it has a body that is not in `req`.
fn rules_select(
    shared: &Shared,
    req: &[u8],
    service: &webprobe_support::ext::HttpService,
    body_follows: bool,
) -> bool {
    if !incoming_request_edits(shared).intercept_requests {
        return false;
    }
    let parts = util::parse_http(req);
    let head = parts.head_len.min(req.len());
    let url = history_host(&HistEntry {
        host: service.host.clone(),
        port: service.port,
        https: service.secure,
        ..Default::default()
    }) + &path_of(&parts);
    let facts = webprobe_support::intercept_rules::Facts {
        in_scope: in_scope(shared, &url),
        domain: service.host.clone(),
        method: parts.method.clone(),
        extension: webprobe_support::intercept_rules::extension_of(&parts.path),
        headers: String::from_utf8_lossy(&req[..head]).into_owned(),
        body: String::from_utf8_lossy(&req[head..]).into_owned(),
        has_parameters: parts.path.contains('?') || body_follows || req.len() > head,
        url,
        ..Default::default()
    };
    shared.intercept.rules.lock().should_intercept(&facts)
}

/// Whether the interception rules may select a request of which only the
/// head is there (#1826): a rule that looks at the body cannot tell.
pub(super) fn holds_large_request(
    shared: &Shared,
    head: &[u8],
    service: &webprobe_support::ext::HttpService,
) -> bool {
    use webprobe_support::intercept_rules::Kind;
    if !shared.intercept.on.load(Ordering::SeqCst)
        || !incoming_request_edits(shared).intercept_requests
    {
        return false;
    }
    let reads_body = shared.intercept.rules.lock().looks_at(Kind::Body);
    reads_body || rules_select(shared, head, service, true)
}

/// Hold a request for `service` until the user forwards or drops it, when an
/// extension `decided` so or, without its word, the interception rules select
/// it. With interception off nothing is held. `alive` is the client
/// connection's liveness: when it turns false the held item leaves the queue
/// and the request is dropped (nothing is sent upstream for a client that is
/// no longer there).
pub fn hold_request(
    shared: &Shared,
    req: Vec<u8>,
    service: &webprobe_support::ext::HttpService,
    decided: Option<bool>,
    alive: &dyn Fn() -> bool,
) -> (Option<Vec<u8>>, ReqState) {
    if !shared.intercept.on.load(Ordering::SeqCst)
        || !decided.unwrap_or_else(|| rules_select(shared, &req, service, false))
    {
        return (Some(req), ReqState::default());
    }
    let (host, port, https) = (&service.host, service.port, service.secure);
    let (tx, rx) = mpsc::channel::<Option<String>>();
    let id = shared.next_queue_item_id();
    let shown = String::from_utf8_lossy(&req).into_owned();
    shared.intercept.queue.lock().push(InterceptItem::new(
        id,
        host,
        port,
        shown.clone(),
        tx,
        InterceptKind::Request { https },
    ));
    shared.wake();
    match intercept_wait(shared, id, &rx, alive) {
        Some(edited) => {
            let (bytes, changed) = forwarded(req, &shown, edited);
            // Read again: the switches may have changed while it was held.
            let bytes = if changed {
                incoming_request_edits(shared).edited_request(bytes)
            } else {
                bytes
            };
            (
                Some(bytes),
                ReqState {
                    edited: changed,
                    held: true,
                },
            )
        }
        None => {
            shared.log("Intercepted request dropped");
            (
                None,
                ReqState {
                    edited: false,
                    held: true,
                },
            )
        }
    }
}

/// Hold a response that an extension `decided` to hold or, without its word,
/// the response interception rules select: the user forwards (possibly edited)
/// or drops it. `alive` is the client connection's liveness, as for
/// [`hold_request`].
#[expect(
    clippy::too_many_arguments,
    reason = "one call site; the arguments are the exchange's identity"
)]
pub fn intercept_response(
    shared: &Shared,
    resp: Vec<u8>,
    host: &str,
    port: u16,
    https: bool,
    method: &str,
    url: &str,
    st: ReqState,
    decided: Option<bool>,
    alive: &dyn Fn() -> bool,
) -> Option<Vec<u8>> {
    if !shared.intercept.on.load(Ordering::SeqCst) {
        return Some(resp);
    }
    let selected = || {
        let rules = shared.intercept.response_rules.lock().clone();
        rules.hold(shared, &resp, host, method, url, st)
    };
    if !decided.unwrap_or_else(selected) {
        return Some(resp);
    }
    let (tx, rx) = mpsc::channel::<Option<String>>();
    let id = shared.next_queue_item_id();
    let shown = String::from_utf8_lossy(&resp).into_owned();
    shared.intercept.queue.lock().push(
        InterceptItem::new(
            id,
            host,
            port,
            shown.clone(),
            tx,
            InterceptKind::Response { https },
        )
        .for_request(method, url),
    );
    shared.wake();
    match intercept_wait(shared, id, &rx, alive) {
        Some(edited) => {
            let (bytes, changed) = forwarded(resp, &shown, edited);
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
    rx: &mpsc::Receiver<Option<String>>,
    alive: &dyn Fn() -> bool,
) -> Option<String> {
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
        let payload = if drop {
            None
        } else {
            Some(item.edited.clone())
        };
        let _ = item.tx.send(payload);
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
    let payload = if drop {
        None
    } else {
        Some(item.edited.clone())
    };
    let _ = item.tx.send(payload);
}

/// Release one held message by id (the row selected in the intercept table):
/// forwarded with `edited` when given (else its stored content), or dropped.
/// False when the message is no longer held.
pub fn intercept_release(shared: &Shared, id: u64, drop: bool, edited: Option<String>) -> bool {
    let item = {
        let mut q = shared.intercept.queue.lock();
        match q.iter().position(|i| i.id == id) {
            Some(pos) => q.remove(pos),
            None => return false,
        }
    };
    let payload = if drop {
        None
    } else {
        Some(edited.unwrap_or(item.edited))
    };
    let _ = item.tx.send(payload);
    true
}
