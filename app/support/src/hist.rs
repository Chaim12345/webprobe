//! History entry: the shared request/response record. Lives in
//! webprobe-support since L8 (#38) so history-adjacent modules do not
//! depend on net; `webprobe_core::net::HistEntry` re-exports it.

use crate::body::Body;

/// When a request went out and how long its response took, as Burp keeps
/// them for an exchange (Montoya `TimingData`, burp.Zgcw over the record
/// burp.Zs_j): the send time in epoch milliseconds, and the nanoseconds
/// from the request being sent to the first and to the last byte of the
/// response. A duration nobody measured is `None` (Burp's -2^31 marker,
/// which Montoya reports as a null `Duration`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Timing {
    pub sent_ms: u64,
    pub start_nanos: Option<u64>,
    pub end_nanos: Option<u64>,
    /// The connection the exchange went over ([`crate::connections`]); 0 when
    /// it is not known. Holds for this session: it is not saved.
    pub connection: u32,
}

impl Timing {
    /// Of an exchange that was not timed, over the connection `connection`.
    pub fn not_measured(connection: u32) -> Self {
        Timing {
            sent_ms: crate::util::now_millis(),
            connection,
            ..Timing::default()
        }
    }

    /// Milliseconds until the response began ("Start response timer").
    pub fn start_ms(&self) -> Option<u64> {
        Some(self.start_nanos? / 1_000_000)
    }

    /// Milliseconds until the response was complete ("End response timer").
    pub fn end_ms(&self) -> Option<u64> {
        Some(self.end_nanos? / 1_000_000)
    }
}

/// Which tool an HTTP history row came from. One byte on the row: a scan
/// adds far more rows than browsing does, so the source is never a string.
///
/// `Proxy` is the default and what every row recorded before sources
/// existed is. To add a tool: add a variant, and its entry in
/// [`HistSource::ALL`], [`HistSource::label`] and [`HistSource::key`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum HistSource {
    /// Recorded by the proxy listener (and rows imported or added as
    /// proxy traffic).
    #[default]
    Proxy = 0,
    /// A request the Scanner sent while auditing.
    Scanner = 1,
    /// A request the Scanner's crawl sent.
    Crawler = 2,
    /// A source this build does not know (a project saved by a newer
    /// one). Never treated as proxy traffic.
    Other = 255,
}

impl HistSource {
    /// Every source a row of this build can have, in display order.
    pub const ALL: [HistSource; 3] = [HistSource::Proxy, HistSource::Scanner, HistSource::Crawler];

    /// The name shown in the Source column.
    pub fn label(self) -> &'static str {
        match self {
            HistSource::Proxy => "Proxy",
            HistSource::Scanner => "Scanner",
            HistSource::Crawler => "Crawler",
            HistSource::Other => "Other",
        }
    }

    /// The name in project files and in API arguments and results.
    pub fn key(self) -> &'static str {
        match self {
            HistSource::Proxy => "proxy",
            HistSource::Scanner => "scanner",
            HistSource::Crawler => "crawler",
            HistSource::Other => "other",
        }
    }

    /// The source `name` names (its key or label, any case); `None` for a
    /// name that is not a source.
    pub fn parse(name: &str) -> Option<HistSource> {
        let name = name.trim();
        [
            HistSource::Proxy,
            HistSource::Scanner,
            HistSource::Crawler,
            HistSource::Other,
        ]
        .into_iter()
        .find(|s| name.eq_ignore_ascii_case(s.key()))
    }

    /// The source a saved row names: an absent name is the proxy, a name
    /// this build does not know is [`HistSource::Other`].
    pub fn from_saved(name: Option<&str>) -> HistSource {
        match name {
            None => HistSource::Proxy,
            Some(name) => HistSource::parse(name).unwrap_or(HistSource::Other),
        }
    }

    /// The source stored as `source as u8`; one this build does not know is
    /// [`HistSource::Other`].
    pub fn from_byte(byte: u8) -> HistSource {
        let known = HistSource::ALL.into_iter().find(|s| *s as u8 == byte);
        known.unwrap_or(HistSource::Other)
    }

    /// Whether the row is proxy traffic. What reads history as "what the
    /// browser did" (the live crawl and audit, the Logger mirror, the site
    /// map, reports) takes only these rows.
    pub fn is_proxy(self) -> bool {
        self == HistSource::Proxy
    }
}

/// The MIME type worked out for one response, kept beside the row so the
/// history filter and the MIME column do not parse the response again
/// each time the table is rebuilt (#1694: that was nearly all of the wait
/// for the first frame of a large history).
///
/// The answer is stored with a signature of the response it was worked out
/// from (its length, its first kilobyte, which holds the headers that state
/// the type, and its last bytes), so a row whose response is replaced is
/// worked out again without anyone having to clear this, and a response
/// that only moves to the on-disk store keeps its answer.
#[derive(Default)]
pub struct MimeMemo(std::sync::atomic::AtomicU64);

impl Clone for MimeMemo {
    fn clone(&self) -> Self {
        MimeMemo(std::sync::atomic::AtomicU64::new(
            self.0.load(std::sync::atomic::Ordering::Relaxed),
        ))
    }
}

impl MimeMemo {
    /// The memo of `resp` whose code is known already.
    pub fn known(resp: &Body, code: u16) -> Self {
        let kept = (Self::signature_of(resp) << 16) | u64::from(code);
        MimeMemo(std::sync::atomic::AtomicU64::new(kept))
    }

    /// The signature of `resp`; of one in a project file its hash, so that
    /// it is not read.
    fn signature_of(resp: &Body) -> u64 {
        match resp
            .filed_as()
            .and_then(|(named, _)| named.hash.first_chunk())
        {
            Some(start) => (u64::from_le_bytes(*start) & 0xFFFF_FFFF_FFFE) | 1,
            None => Self::signature(resp),
        }
    }

    /// The 48-bit signature of `resp`, never zero.
    fn signature(resp: &[u8]) -> u64 {
        // Asked for every row of a table being built, so eight bytes at a
        // time rather than the standard hasher.
        let mut h = resp.len() as u64;
        let ends = [
            &resp[..resp.len().min(1024)],
            &resp[resp.len().saturating_sub(16)..],
        ];
        for part in ends {
            for word in part.chunks(8) {
                let mut bytes = [0; 8];
                bytes[..word.len()].copy_from_slice(word);
                h = (h ^ u64::from_le_bytes(bytes)).wrapping_mul(0x9E37_79B9_7F4A_7C15);
                h ^= h >> 32;
            }
        }
        (h & 0xFFFF_FFFF_FFFE) | 1
    }

    /// The code kept for `resp`, or what `work_out` gives, which is then
    /// kept.
    pub fn code_for(&self, resp: &Body, work_out: impl FnOnce() -> u16) -> u16 {
        use std::sync::atomic::Ordering::Relaxed;
        let signature = Self::signature_of(resp);
        let kept = self.0.load(Relaxed);
        if kept >> 16 == signature {
            return kept as u16;
        }
        let code = work_out();
        self.0.store((signature << 16) | u64::from(code), Relaxed);
        code
    }
}

/// One request/response pair in HTTP history.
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
    /// same request location ("Diff count" column, burp.Zxwu.java:56). `None`,
    /// an empty cell, when there is nothing to compare with: the item is not
    /// proxy traffic of this session, or its location may be one of those
    /// the count no longer remembers.
    pub diffs: Option<u32>,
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
    /// The tool the row came from; the proxy unless a tool's send was
    /// added to history (#1666).
    pub source: HistSource,
    /// The response's MIME type once worked out (`net::burp_mime_of`).
    pub mime_memo: MimeMemo,
}

/// What a table shows, sorts and filters an item by. An entry has it, and so
/// has a row of the history's index, for which no message is read.
pub trait Listed {
    fn id(&self) -> u64;
    fn ts(&self) -> u64;
    fn method(&self) -> &str;
    fn host(&self) -> &str;
    fn port(&self) -> u16;
    fn https(&self) -> bool;
    fn path(&self) -> &str;
    fn status(&self) -> &str;
    fn extension(&self) -> &str;
    fn ip(&self) -> &str;
    fn resp_len(&self) -> usize;
    fn has_response(&self) -> bool;
    /// The response's MIME type, as a code of [`crate::mime`].
    fn mime_code(&self) -> u16;
    /// See [`HistEntry::content_type`].
    fn content_type(&self) -> String;
    fn params(&self) -> bool;
    fn edited(&self) -> bool;
    fn audited(&self) -> bool;
    fn listener_port(&self) -> u16;
    fn diffs(&self) -> Option<u32>;
    fn highlight(&self) -> Option<u8>;
    fn source(&self) -> HistSource;
    /// The index only knows whether there is a title, a cookie or a note:
    /// the texts are read from the store.
    fn title(&self) -> String;
    fn cookies(&self) -> String;
    fn note(&self) -> Option<String>;
    fn timing(&self) -> Option<Timing>;
}

/// A reference to an item, or a shared one, is listed as the item is.
macro_rules! listed_through {
    ($pointer:ty) => {
        impl<T: Listed + ?Sized> Listed for $pointer {
            fn id(&self) -> u64 {
                T::id(self)
            }
            fn ts(&self) -> u64 {
                T::ts(self)
            }
            fn method(&self) -> &str {
                T::method(self)
            }
            fn host(&self) -> &str {
                T::host(self)
            }
            fn port(&self) -> u16 {
                T::port(self)
            }
            fn https(&self) -> bool {
                T::https(self)
            }
            fn path(&self) -> &str {
                T::path(self)
            }
            fn status(&self) -> &str {
                T::status(self)
            }
            fn extension(&self) -> &str {
                T::extension(self)
            }
            fn ip(&self) -> &str {
                T::ip(self)
            }
            fn resp_len(&self) -> usize {
                T::resp_len(self)
            }
            fn has_response(&self) -> bool {
                T::has_response(self)
            }
            fn mime_code(&self) -> u16 {
                T::mime_code(self)
            }
            fn content_type(&self) -> String {
                T::content_type(self)
            }
            fn params(&self) -> bool {
                T::params(self)
            }
            fn edited(&self) -> bool {
                T::edited(self)
            }
            fn audited(&self) -> bool {
                T::audited(self)
            }
            fn listener_port(&self) -> u16 {
                T::listener_port(self)
            }
            fn diffs(&self) -> Option<u32> {
                T::diffs(self)
            }
            fn highlight(&self) -> Option<u8> {
                T::highlight(self)
            }
            fn source(&self) -> HistSource {
                T::source(self)
            }
            fn title(&self) -> String {
                T::title(self)
            }
            fn cookies(&self) -> String {
                T::cookies(self)
            }
            fn note(&self) -> Option<String> {
                T::note(self)
            }
            fn timing(&self) -> Option<Timing> {
                T::timing(self)
            }
        }
    };
}
listed_through!(&T);
listed_through!(std::sync::Arc<T>);

impl Listed for HistEntry {
    fn id(&self) -> u64 {
        self.id
    }
    fn ts(&self) -> u64 {
        self.ts
    }
    fn method(&self) -> &str {
        &self.method
    }
    fn host(&self) -> &str {
        &self.host
    }
    fn port(&self) -> u16 {
        self.port
    }
    fn https(&self) -> bool {
        self.https
    }
    fn path(&self) -> &str {
        &self.path
    }
    fn status(&self) -> &str {
        &self.status
    }
    fn extension(&self) -> &str {
        &self.extension
    }
    fn ip(&self) -> &str {
        &self.ip
    }
    fn resp_len(&self) -> usize {
        self.resp_len
    }
    fn has_response(&self) -> bool {
        self.resp_raw.is_some()
    }
    fn mime_code(&self) -> u16 {
        HistEntry::mime_code(self)
    }
    fn content_type(&self) -> String {
        HistEntry::content_type(self)
    }
    fn params(&self) -> bool {
        self.params
    }
    fn edited(&self) -> bool {
        self.edited
    }
    fn audited(&self) -> bool {
        self.audited
    }
    fn listener_port(&self) -> u16 {
        self.listener_port
    }
    fn diffs(&self) -> Option<u32> {
        self.diffs
    }
    fn highlight(&self) -> Option<u8> {
        self.highlight
    }
    fn source(&self) -> HistSource {
        self.source
    }
    fn title(&self) -> String {
        self.title.clone()
    }
    fn cookies(&self) -> String {
        self.cookies.clone()
    }
    fn note(&self) -> Option<String> {
        self.note.clone()
    }
    fn timing(&self) -> Option<Timing> {
        self.timing
    }
}

impl HistEntry {
    /// The response's MIME type, as a code of [`crate::mime`]; 0 without
    /// a response.
    pub fn mime_code(&self) -> u16 {
        let Some(resp) = &self.resp_raw else {
            return 0;
        };
        self.mime_memo.code_for(resp, || {
            let parts = crate::util::parse_http(resp);
            let types = parts
                .headers
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case("Content-Type"))
                .map(|(_, v)| v.as_str());
            crate::mime::burp_mime_code_all(types, &resp[parts.head_len.min(resp.len())..])
        })
    }

    /// The Content-Type of the response reduced to `type/subtype` in lower
    /// case (so "json" matches `application/json; charset=utf-8`); empty
    /// without one.
    pub fn content_type(&self) -> String {
        let Some(resp) = &self.resp_raw else {
            return String::new();
        };
        let parts = crate::util::parse_http(resp);
        let value = crate::util::get_header(&parts.headers, "Content-Type").unwrap_or_default();
        value.split(';').next().unwrap_or("").trim().to_lowercase()
    }

    /// This entry with its bodies in the on-disk store, as Proxy history
    /// keeps every entry (N-06), and its MIME type worked out, so that the
    /// first table to list it does not have to.
    pub fn spilled(mut self) -> Self {
        self.mime_code();
        self.req_raw = crate::body::spill(&self.req_raw);
        self.resp_raw = self.resp_raw.as_ref().map(crate::body::spill);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_row_is_proxy_traffic_unless_it_says_otherwise() {
        assert_eq!(HistEntry::default().source, HistSource::Proxy);
        assert!(HistSource::default().is_proxy());
        assert!(!HistSource::Scanner.is_proxy());
        assert!(!HistSource::Crawler.is_proxy());
        assert!(!HistSource::Other.is_proxy());
    }

    #[test]
    fn the_source_is_one_byte() {
        assert_eq!(std::mem::size_of::<HistSource>(), 1);
    }

    #[test]
    fn source_names_round_trip_and_unknown_ones_are_not_proxy() {
        for s in HistSource::ALL {
            assert_eq!(HistSource::parse(s.key()), Some(s));
            assert_eq!(HistSource::parse(s.label()), Some(s));
            assert_eq!(HistSource::from_saved(Some(s.key())), s);
            assert_eq!(HistSource::from_byte(s as u8), s);
        }
        assert_eq!(HistSource::parse(" SCANNER "), Some(HistSource::Scanner));
        assert_eq!(HistSource::parse("intruder"), None);
        assert_eq!(HistSource::from_saved(None), HistSource::Proxy);
        assert_eq!(HistSource::from_saved(Some("intruder")), HistSource::Other);
    }
}
