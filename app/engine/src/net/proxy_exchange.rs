//! One proxied request from interception to its row in Proxy history.
use super::*;
use webprobe_support::body::Body;
use webprobe_support::ext::Annotations;
use webprobe_support::hist::Timing;

/// A proxied request on its way: what does not change until its row.
pub(super) struct Exchange<'a> {
    pub(super) shared: &'a Shared,
    /// Where the client sent it, whatever its Host header says.
    pub(super) host: String,
    pub(super) https: bool,
    /// The port that a Host header without one means.
    pub(super) default_port: u16,
    /// The port of the listener it came in on.
    pub(super) listener: u16,
    pub(super) method: String,
    pub(super) path: String,
    /// The user changed it in interception.
    pub(super) edited: bool,
    /// The request as it came, for history's original.
    pub(super) arrived: &'a [u8],
    pub(super) ann: Annotations,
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
        Exchange {
            shared,
            host: to.0,
            https: origin.1,
            default_port: origin.0,
            listener,
            method: parts.method.clone(),
            path: path_of(parts),
            edited: false,
            arrived,
            ann,
        }
    }

    /// Write the row, with `request` as it went out. Its id.
    pub(super) fn keep(&self, request: &[u8], ended: Ended) -> u64 {
        record(
            self.shared,
            request,
            ended.response,
            ended.note,
            self.default_port,
            self.https,
            self.listener,
            self.edited,
            &self.ann,
            Originals {
                req: self.original(request),
                resp: ended.original,
                timing: ended.timing,
            },
        )
    }

    /// [`Exchange::keep`] for a response that is stored as it is: one that
    /// went to the client as it came, or whose bytes are the evidence that it
    /// is incomplete. `scan`: run the passive checks.
    pub(super) fn keep_as_it_is(
        &self,
        request: &[u8],
        response: Body,
        note: Option<String>,
        scan: bool,
        timing: Option<Timing>,
    ) -> u64 {
        record_entry(
            self.shared,
            request,
            Some(response),
            note,
            self.default_port,
            self.https,
            self.listener,
            self.edited,
            &self.ann,
            scan,
            Originals {
                req: self.original(request),
                resp: None,
                timing,
            },
        )
    }

    /// Refuse the request with one of Burp's error pages. A HEAD request gets
    /// the headers only.
    pub(super) fn page(&self, page: &str, say: String) -> Refused {
        let with_body = !self.method.eq_ignore_ascii_case("HEAD");
        Refused {
            answer: Some(super::error_page::error_response(page, with_body)),
            ended: Ended::default(),
            say,
        }
    }

    /// Answer the client, write the row and the event log. True: the client's
    /// connection is closed.
    pub(super) fn refuse<S: ProxyIo>(
        &self,
        stream: &mut S,
        request: &[u8],
        refused: Refused,
    ) -> bool {
        let answer = refused.answer.as_deref();
        if let Some(answer) = answer.or(refused.ended.response.as_deref()) {
            give(stream, answer);
        }
        self.keep(request, refused.ended);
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

/// Why a request does not go to its server, and what the client gets.
pub(super) struct Refused {
    /// None: the response of its row, and without one nothing.
    pub(super) answer: Option<Vec<u8>>,
    ended: Ended,
    /// For the event log.
    say: String,
}

impl Refused {
    /// A rule failed. The connection closes without an answer: it may be out
    /// of step with what follows.
    pub(super) fn stopped(why: String) -> Self {
        Refused {
            answer: None,
            ended: Ended {
                note: Some(why.clone()),
                ..Default::default()
            },
            say: why,
        }
    }

    /// An extension answered in the server's place, and history shows it.
    pub(super) fn answered(response: Vec<u8>, say: String) -> Self {
        Refused {
            answer: None,
            ended: Ended {
                response: Some(response),
                ..Default::default()
            },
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
pub(super) struct OwnPage {
    answer: Vec<u8>,
    say: String,
}

impl OwnPage {
    /// True: the client's connection is closed.
    pub(super) fn give<S: ProxyIo>(self, shared: &Shared, stream: &mut S) -> bool {
        give(stream, &self.answer);
        shared.log(&self.say);
        true
    }
}

/// The proxy's own answer to a request for `host` and `port`, if it has one.
pub(super) fn own_page<S: ProxyIo>(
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
