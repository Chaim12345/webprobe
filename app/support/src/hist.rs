//! History entry: the shared request/response record. Lives in
//! webprobe-support since L8 (#38) so history-adjacent modules do not
//! depend on net; `webprobe_core::net::HistEntry` re-exports it.

/// When a request went out and how long its response took, as Burp keeps
/// them for an exchange (Montoya `TimingData`, burp.Zgcw over the record
/// burp.Zs_j): the send time in epoch milliseconds, and the nanoseconds
/// from the request being sent to the first and to the last byte of the
/// response. A duration nobody measured is `None` (Burp's -2^31 marker,
/// which Montoya reports as a null `Duration`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Timing {
    pub sent_ms: u64,
    pub start_nanos: Option<u64>,
    pub end_nanos: Option<u64>,
}

/// One request/response pair in Proxy history.
#[derive(Clone, Default)]
pub struct HistEntry {
    pub id: u64,
    pub ts: u64,
    pub method: String,
    pub host: String,
    pub port: u16,
    pub https: bool,
    pub path: String,
    pub status: String,
    pub resp_len: usize,
    /// Request and response bytes: cheap to clone; Proxy history keeps them
    /// in the on-disk store (`body::spill`).
    pub req_raw: crate::body::Body,
    pub resp_raw: Option<crate::body::Body>,
    pub note: Option<String>,
    /// Burp's row highlight (ui.highlight.0..8 in LightTheme.json).
    pub highlight: Option<u8>,
    /// The live passive audit looked at this item (Dashboard > Audit items).
    pub audited: bool,
    /// Derived once at insert (P-05), so a table frame never recomputes them.
    /// Whether the request carries a query string, body parameters or cookies.
    pub params: bool,
    /// Whether the user edited the message (intercept, match/replace).
    pub edited: bool,
    /// #942: the request and the response as they were before
    /// match-and-replace rules, session rules or extensions changed them
    /// (Burp's "Original" view beside "Auto-modified"); None when nothing
    /// changed that side.
    pub orig_req: Option<crate::body::Body>,
    pub orig_resp: Option<crate::body::Body>,
    /// URL file extension (lower case, no dot); empty when there is none.
    pub extension: String,
    /// HTML <title> text, empty for non-HTML responses.
    pub title: String,
    /// Cookies set by the response, "name=value" pairs joined by "; ".
    pub cookies: String,
    /// Listener port the request arrived on.
    pub listener_port: u16,
    /// Upstream IP the host resolved to (history "IP" column, live 52685:
    /// e.g. 104.20.23.154 for example.com); empty when unresolvable.
    pub ip: String,
    /// How many response attributes changed vs. the previous exchange of the
    /// same request location ("Diff count" column, burp.Zxwu.java:56).
    pub diffs: usize,
    /// F-26 (#1317): stable identity for the team-server design (decision
    /// D1). Assigned once at capture when the `f26` feature is built in;
    /// items from before the feature or made outside the capture path
    /// carry `None` until the team server assigns one at import. Persisted
    /// in the project file. One exchange has one identity: a Logger row
    /// mirrored from history carries this same value. Never an ordering
    /// signal.
    pub item_uuid: Option<String>,
    /// When the request was sent and how long the response took (Burp's
    /// `timingData()` on a history item); `None` for items from before
    /// it was recorded and for responses that never came from a server.
    pub timing: Option<Timing>,
}

impl HistEntry {
    /// This entry with its bodies in the on-disk store, as Proxy history
    /// keeps every entry (N-06).
    pub fn spilled(mut self) -> Self {
        self.req_raw = crate::body::spill(&self.req_raw);
        self.resp_raw = self.resp_raw.as_ref().map(crate::body::spill);
        self
    }
}
