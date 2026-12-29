//! A request and where it was sent, as an item that a tool hands to another
//! one keeps it (the Comparer, #2094).

use webprobe_core::project::ProjectSent;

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
    /// Where an item came from: "GET http://a.test/x", or for the answer to
    /// that request "Response of GET http://a.test/x".
    pub fn label(&self, item: &str) -> String {
        let line = self.request.split(|b| *b == b'\n').next();
        let line = String::from_utf8_lossy(line.unwrap_or_default());
        let mut words = line.split_whitespace();
        let method = words.next().unwrap_or_default();
        let path = words.next().unwrap_or_default();
        let (scheme, default) = match self.https {
            true => ("https", 443),
            false => ("http", 80),
        };
        let port = match self.port {
            port if port == default || port == 0 => String::new(),
            port => format!(":{port}"),
        };
        let url = match path.contains("://") {
            true => path.to_string(),
            false => format!("{scheme}://{}{port}{path}", self.host),
        };
        match item.starts_with("HTTP/") {
            true => format!("Response of {method} {url}"),
            false => format!("{method} {url}"),
        }
    }

    /// As a project file keeps it.
    pub fn saved(&self) -> ProjectSent {
        ProjectSent {
            request: crate::util::b64_encode(&self.request),
            host: self.host.clone(),
            port: self.port,
            https: self.https,
        }
    }

    /// From a project file; `None` when the request in it cannot be read.
    pub fn restored(saved: &ProjectSent) -> Option<Sent> {
        Some(Sent {
            request: crate::util::b64_decode(&saved.request).ok()?,
            host: saved.host.clone(),
            port: saved.port,
            https: saved.https,
            // The project does not say which tab it was, so a tag in it is
            // sent as text.
            tab: None,
        })
    }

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_item_says_which_request_it_is_from() {
        let mut sent = Sent {
            request: b"GET /a?x=1 HTTP/1.1\r\nHost: a.test\r\n\r\n".to_vec(),
            host: "a.test".into(),
            port: 8443,
            https: true,
            tab: None,
        };
        assert_eq!(sent.label("GET /a"), "GET https://a.test:8443/a?x=1");
        assert_eq!(
            sent.label("HTTP/1.1 200 OK"),
            "Response of GET https://a.test:8443/a?x=1"
        );
        (sent.port, sent.request) = (443, b"broken".to_vec());
        assert_eq!(sent.label(""), "broken https://a.test");
    }
}
