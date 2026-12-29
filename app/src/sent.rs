//! A request and where it was sent, as an item that a tool hands to another
//! one keeps it (the Comparer, #2094).

/// The request an item is, or is the response to, and where it was sent.
#[derive(Clone, Debug, PartialEq)]
pub struct Sent {
    pub request: Vec<u8>,
    pub host: String,
    pub port: u16,
    pub https: bool,
    /// The Repeater tab it is from; None for a request out of the traffic,
    /// in which nothing is a conversion tag.
    pub tab: Option<u64>,
}

impl Sent {
    /// The request of a history entry, as the tools get it.
    pub fn of(e: &crate::net::HistEntry) -> Sent {
        let text = crate::reqfmt::request_for_tools(&e.req_raw);
        Sent {
            request: crate::util::restore_binary_body(text.as_bytes()),
            host: e.host.clone(),
            port: e.port,
            https: e.https,
            tab: None,
        }
    }
}
