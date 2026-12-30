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

    /// A rule stopped the request: it never went upstream, and history says
    /// so. True: the client's connection is closed, since it may be out of
    /// step with what follows.
    pub(super) fn stopped(&self, request: &[u8], why: String) -> bool {
        self.shared.log(&why);
        self.keep(
            request,
            Ended {
                note: Some(why),
                ..Default::default()
            },
        );
        true
    }

    /// #942: the request as it entered the proxy's rule chain, in history's
    /// form, when what went on differs from it.
    fn original(&self, sent: &[u8]) -> Option<Body> {
        (self.arrived != sent)
            .then(|| webprobe_codec::codec::normalize_request(self.arrived).into())
    }
}
