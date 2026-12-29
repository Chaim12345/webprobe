//! Burp-style Organizer: a flat, named collection of saved requests and
//! responses that survives across tools. Items keep their id for their whole
//! lifetime; removing one never renumbers the others.

use std::sync::Arc;

/// Burp's Organizer item statuses, in its menu order.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Status {
    #[default]
    New,
    InProgress,
    Postponed,
    Done,
    Ignored,
}

impl Status {
    pub const ALL: [Status; 5] = [
        Status::New,
        Status::InProgress,
        Status::Postponed,
        Status::Done,
        Status::Ignored,
    ];

    /// The text Burp shows in the Status column.
    pub fn label(self) -> &'static str {
        match self {
            Status::New => "New",
            Status::InProgress => "In progress",
            Status::Postponed => "Postponed",
            Status::Done => "Done",
            Status::Ignored => "Ignored",
        }
    }

    /// The Montoya `OrganizerItemStatus` constant; also the project-file form.
    pub fn name(self) -> &'static str {
        match self {
            Status::New => "NEW",
            Status::InProgress => "IN_PROGRESS",
            Status::Postponed => "POSTPONED",
            Status::Done => "DONE",
            Status::Ignored => "IGNORED",
        }
    }

    /// The status with this `name`; anything unknown (an older project
    /// file has none) is New.
    pub fn from_name(name: &str) -> Self {
        Self::ALL
            .into_iter()
            .find(|s| s.name() == name)
            .unwrap_or_default()
    }
}

/// Parsed columns kept per item between frames (#931 review): the key is
/// the request and response lengths, so an item is parsed again only when
/// they change.
pub type ColumnCache = std::collections::HashMap<u64, ((usize, usize), ItemColumns)>;

/// The Organizer Contents columns, Burp's set and order (#931): the table
/// and the CSV export both use them.
pub const COLUMNS: [&str; 11] = [
    "#",
    "Time",
    "Status",
    "Tool",
    "Method",
    "Host",
    "Path",
    "Query",
    "Param count",
    "Status code",
    "Length",
];

/// The items as CSV with a header line, CRLF-terminated, in the order given:
/// the Contents table's columns ([`COLUMNS`]) and the item's notes. `time`
/// formats the Time column like the table does.
pub fn to_csv(items: &[&OrganizerItem], time: impl Fn(u64) -> String) -> String {
    let mut out = COLUMNS.join(",");
    out.push_str(",Notes\r\n");
    for item in items {
        let mut cells = item.cells(&item.columns(), &time).to_vec();
        cells.push(item.note.clone());
        out.push_str(
            &cells
                .iter()
                .map(|c| crate::logger::csv_field(c))
                .collect::<Vec<_>>()
                .join(","),
        );
        out.push_str("\r\n");
    }
    out
}

/// One saved request/response pair with user metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrganizerItem {
    pub id: u64,
    pub name: String,
    pub note: String,
    /// The messages are shared, so that a copy of the item is cheap.
    pub request: Arc<str>,
    pub response: Arc<str>,
    /// The exact bytes of a message that is not UTF-8 text, whose text above
    /// is only a view of it. `request_bytes` and `response_bytes` read both.
    pub request_raw: Option<Arc<[u8]>>,
    pub response_raw: Option<Arc<[u8]>>,
    pub created: u64,
    /// Owning collection id; 0 is the built-in Inbox.
    pub collection: u64,
    pub status: Status,
    /// Row highlight, an index into Burp's nine highlight colours.
    pub highlight: Option<u8>,
    /// The service the request was captured against, stored at capture
    /// time (issue #584). An empty host means unknown (items saved before
    /// this was tracked); `http_service` then falls back to the Host
    /// header.
    pub service_host: String,
    pub service_port: u16,
    pub service_https: bool,
    /// The tool the item was sent from (Burp's "Tool" column, #931):
    /// Proxy, Logger, Repeater or Extensions; empty for items saved before
    /// it was recorded.
    pub tool: String,
}

/// The parsed request and response data Burp's Organizer table shows
/// (#931): Method, Host, Path, Query, Param count and Status code.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ItemColumns {
    pub method: String,
    pub host: String,
    pub path: String,
    pub query: String,
    /// URL, body and cookie parameters.
    pub params: usize,
    /// Empty when there is no response.
    pub status_code: String,
}

/// The `name=value` pairs of an `&`-separated list that have a name.
fn count_pairs(text: &str, sep: char) -> usize {
    text.split(sep)
        .filter(|p| !p.split('=').next().unwrap_or_default().trim().is_empty())
        .count()
}

/// How many parameters `request` has: URL, body (form, JSON, XML, multipart)
/// and cookie ones.
pub fn parameter_count(request: &[u8]) -> usize {
    let req = crate::util::parse_http(request);
    let query = req.path.split_once('?').map_or("", |(_, query)| query);
    let query = query.split('#').next().unwrap_or_default();
    let body = request.get(req.head_len..).unwrap_or_default();
    count_parameters(&req.headers, query, body)
}

fn count_parameters(headers: &[(String, String)], query: &str, body: &[u8]) -> usize {
    let values = |name: &'static str| {
        let named = headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case(name));
        named.map(|(_, v)| v.as_str())
    };
    let kind = (values("Content-Type").next())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let text = || String::from_utf8_lossy(body);
    let in_body = if body.trim_ascii().is_empty() {
        0
    } else if kind.starts_with("application/x-www-form-urlencoded") {
        count_pairs(text().trim(), '&')
    } else if kind.contains("json") {
        serde_json::from_slice(body).map_or(0, |json| json_values(&json, false))
    } else if kind.starts_with("multipart/") {
        (text().lines())
            .filter(|line| {
                let line = line.to_ascii_lowercase();
                line.starts_with("content-disposition:") && line.contains("name=")
            })
            .count()
    } else if kind.contains("xml") {
        xml_values(&text())
    } else {
        0
    };
    let in_cookies: usize = values("Cookie").map(|v| count_pairs(v, ';')).sum();
    count_pairs(query, '&') + in_body + in_cookies
}

/// The members of a JSON body that have a value of their own; a list of plain
/// values is one.
fn json_values(json: &serde_json::Value, named: bool) -> usize {
    use serde_json::Value;
    match json {
        Value::Object(members) => members.values().map(|v| json_values(v, true)).sum(),
        Value::Array(items) if items.iter().any(|v| v.is_object() || v.is_array()) => {
            items.iter().map(|v| json_values(v, named)).sum()
        }
        _ => usize::from(named),
    }
}

/// The attributes of an XML body, and its elements that hold text alone.
fn xml_values(text: &str) -> usize {
    let mut count = 0;
    let mut rest = text;
    while let Some(at) = rest.find('<') {
        rest = &rest[at + 1..];
        let Some(end) = rest.find('>') else { break };
        let (tag, after) = (&rest[..end], &rest[end + 1..]);
        rest = after;
        if tag.starts_with(['?', '!', '/']) {
            continue;
        }
        // name="value": each value has two quotes.
        count += tag.matches("=\"").count() + tag.matches("='").count();
        let content = after.split('<').next().unwrap_or_default();
        let closes = after[content.len()..].starts_with("</");
        count += usize::from(!tag.ends_with('/') && closes);
    }
    count
}

/// The text of a message, and its bytes when the text cannot hold them.
fn text_and_bytes(message: &[u8]) -> (Arc<str>, Option<Arc<[u8]>>) {
    let text = String::from_utf8_lossy(message);
    let raw = matches!(text, std::borrow::Cow::Owned(_)).then(|| message.into());
    (text.as_ref().into(), raw)
}

impl OrganizerItem {
    /// The request as it was sent.
    pub fn request_bytes(&self) -> &[u8] {
        (self.request_raw.as_deref()).unwrap_or(self.request.as_bytes())
    }

    /// The response as it was received; empty when there is none.
    pub fn response_bytes(&self) -> &[u8] {
        (self.response_raw.as_deref()).unwrap_or(self.response.as_bytes())
    }

    /// The row's text in each of [`COLUMNS`], given its parsed columns.
    pub fn cells(&self, c: &ItemColumns, time: impl Fn(u64) -> String) -> [String; 11] {
        [
            self.id.to_string(),
            time(self.created),
            self.status.label().to_string(),
            self.tool.clone(),
            c.method.clone(),
            c.host.clone(),
            c.path.clone(),
            c.query.clone(),
            c.params.to_string(),
            c.status_code.clone(),
            self.length_text(),
        ]
    }

    /// How long the response is; empty without one.
    fn length_text(&self) -> String {
        match self.response_bytes().len() {
            0 => String::new(),
            len => len.to_string(),
        }
    }

    /// The columns parsed from the stored request and response.
    pub fn columns(&self) -> ItemColumns {
        let req = crate::util::parse_http(self.request.as_bytes());
        // A proxy-form target ("http://host/path?q") shows its path and
        // query only; the authority ends at the first "/" or "?".
        let target = match req.path.split_once("://") {
            Some((_, rest)) => {
                let tail = &rest[rest.find(['/', '?']).unwrap_or(rest.len())..];
                if tail.starts_with('/') {
                    tail.to_string()
                } else {
                    format!("/{tail}")
                }
            }
            None => req.path.clone(),
        };
        let (path, query) = target.split_once('?').unwrap_or((&target, ""));
        let query = query.split('#').next().unwrap_or_default();
        let body = self.request.as_bytes().get(req.head_len..);
        let params = count_parameters(&req.headers, query, body.unwrap_or_default());
        let status_code = if self.response.is_empty() {
            String::new()
        } else {
            crate::util::parse_http(self.response.as_bytes()).status
        };
        ItemColumns {
            method: req.method,
            host: self.http_service().0,
            path: path.to_string(),
            query: query.to_string(),
            params,
            status_code,
        }
    }

    /// `(host, port, https)` for this item: the service stored at capture
    /// time when there is one, else parsed from the request's Host header
    /// (port 80, not secure) — the pre-#584 behaviour, kept for items and
    /// project files that predate service capture.
    pub fn http_service(&self) -> (String, u16, bool) {
        if !self.service_host.is_empty() {
            return (
                self.service_host.clone(),
                self.service_port,
                self.service_https,
            );
        }
        let host = self
            .request
            .lines()
            .skip(1)
            .take_while(|l| !l.is_empty())
            .find_map(|l| {
                l.split_once(':')
                    .filter(|(k, _)| k.trim().eq_ignore_ascii_case("host"))
                    .map(|(_, v)| v.trim().to_string())
            })
            .unwrap_or_default();
        // `[v6]:port` keeps its brackets host-side here; a bare IPv6
        // literal has too many colons to carry a port unambiguously.
        if let Some(rest) = host.strip_prefix('[') {
            if let Some((h, p)) = rest.split_once("]:")
                && let Ok(port) = p.parse::<u16>()
            {
                return (format!("[{h}]"), port, false);
            }
            return (host, 80, false);
        }
        match host.rsplit_once(':') {
            Some((h, p)) if p.parse::<u16>().is_ok() => {
                (h.to_string(), p.parse::<u16>().unwrap_or(80), false)
            }
            _ => (host, 80, false),
        }
    }
}

/// A named user collection (Burp's Organizer "New collection").
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Collection {
    pub id: u64,
    pub name: String,
    /// Free-text description shown on the collection's About tab.
    pub description: String,
}

/// Ordered-by-id item store. Ids are monotonic and never reused.
#[derive(Debug)]
pub struct Organizer {
    pub items: Vec<OrganizerItem>,
    pub next_id: u64,
    pub collections: Vec<Collection>,
    pub next_collection_id: u64,
    /// Items added to the Inbox since the UI last saw it; drives the rail's
    /// orange new-item dot.
    pub inbox_new: u64,
}

impl Organizer {
    pub fn new() -> Self {
        Self {
            items: Vec::new(),
            next_id: 1,
            collections: Vec::new(),
            next_collection_id: 1,
            inbox_new: 0,
        }
    }

    fn unique_name(&self, name: &str, except: u64) -> String {
        let base = match name.trim() {
            "" => "New collection".to_string(),
            n => n.to_string(),
        };
        let mut unique = base.clone();
        let mut n = 2;
        while unique.eq_ignore_ascii_case("Inbox")
            || self
                .collections
                .iter()
                .any(|c| c.id != except && c.name == unique)
        {
            unique = format!("{base} ({n})");
            n += 1;
        }
        unique
    }

    /// Create a named collection and return its id. A blank name becomes
    /// "New collection"; a duplicate name (or "Inbox") gets " (2)", " (3)", ...
    /// appended, as Burp does.
    pub fn add_collection(&mut self, name: &str) -> u64 {
        let id = self.next_collection_id;
        self.next_collection_id = self.next_collection_id.saturating_add(1);
        let name = self.unique_name(name, 0);
        self.collections.push(Collection {
            id,
            name,
            description: String::new(),
        });
        id
    }

    /// Copy a collection and its items under a deduplicated name; returns the
    /// new collection id, or None when `id` does not exist.
    pub fn duplicate_collection(&mut self, id: u64) -> Option<u64> {
        let (name, description) = {
            let c = self.collections.iter().find(|c| c.id == id)?;
            (c.name.clone(), c.description.clone())
        };
        let new_id = self.add_collection(&name);
        if let Some(c) = self.collections.iter_mut().find(|c| c.id == new_id) {
            c.description = description;
        }
        let items: Vec<OrganizerItem> = self
            .items
            .iter()
            .filter(|i| i.collection == id)
            .cloned()
            .collect();
        for i in items {
            let nid = self.next_id;
            self.next_id = self.next_id.saturating_add(1);
            self.items.push(OrganizerItem {
                id: nid,
                collection: new_id,
                ..i
            });
        }
        Some(new_id)
    }

    /// Copy an item into a collection (0 = Inbox) and return the copy's id.
    pub fn copy_item(&mut self, id: u64, collection: u64) -> Option<u64> {
        if collection != 0 && !self.collections.iter().any(|c| c.id == collection) {
            return None;
        }
        let item = self.items.iter().find(|i| i.id == id)?.clone();
        let nid = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        self.items.push(OrganizerItem {
            id: nid,
            collection,
            ..item
        });
        Some(nid)
    }

    /// Set a collection's About-tab description; false when it does not exist.
    pub fn set_collection_description(&mut self, id: u64, text: &str) -> bool {
        match self.collections.iter_mut().find(|c| c.id == id) {
            Some(c) => {
                c.description = text.to_string();
                true
            }
            None => false,
        }
    }

    /// Rename with the same uniqueness rules; blank names are rejected.
    pub fn rename_collection(&mut self, id: u64, name: &str) -> bool {
        if name.trim().is_empty() || !self.collections.iter().any(|c| c.id == id) {
            return false;
        }
        let name = self.unique_name(name, id);
        if let Some(c) = self.collections.iter_mut().find(|c| c.id == id) {
            c.name = name;
        }
        true
    }

    /// Delete a collection; its items move to the Inbox (collection 0),
    /// they are not deleted (policy D-CEO-02). False when the id does not
    /// exist.
    pub fn remove_collection(&mut self, id: u64) -> bool {
        let before = self.collections.len();
        self.collections.retain(|c| c.id != id);
        if self.collections.len() != before {
            for i in self.items.iter_mut() {
                if i.collection == id {
                    i.collection = 0;
                }
            }
            true
        } else {
            false
        }
    }

    /// Point every item whose collection no longer exists back at the Inbox.
    pub fn repair_collections(&mut self) {
        let ids: Vec<u64> = self.collections.iter().map(|c| c.id).collect();
        for i in self.items.iter_mut() {
            if i.collection != 0 && !ids.contains(&i.collection) {
                i.collection = 0;
            }
        }
    }

    pub fn collection_len(&self, id: u64) -> usize {
        self.items.iter().filter(|i| i.collection == id).count()
    }

    /// Store a new item in the Inbox and return its id. `now` is the
    /// creation timestamp supplied by the caller (epoch seconds or millis).
    /// Measured Burp Community 2026.11.2: Send to Organizer always lands in
    /// the Inbox, even with a custom collection selected; items move into
    /// collections only via move/copy.
    pub fn add(&mut self, name: &str, note: &str, request: &str, response: &str, now: u64) -> u64 {
        self.add_with_service(name, note, request, response, now, "", 80, false)
    }

    /// Like `add`, recording the service the request was captured against
    /// so `OrganizerItem::http_service` never has to guess it from the
    /// Host header (issue #584).
    #[expect(
        clippy::too_many_arguments,
        reason = "add() plus the service captured with the item; a struct would only move the list to the call sites"
    )]
    pub fn add_with_service(
        &mut self,
        name: &str,
        note: &str,
        request: &str,
        response: &str,
        now: u64,
        service_host: &str,
        service_port: u16,
        service_https: bool,
    ) -> u64 {
        self.add_exchange(
            name,
            note,
            request.as_bytes(),
            response.as_bytes(),
            now,
            (service_host, service_port, service_https),
        )
    }

    /// Store an exchange as its exact bytes, with the service (host, port,
    /// TLS) it was captured against; an empty host means unknown.
    pub fn add_exchange(
        &mut self,
        name: &str,
        note: &str,
        request: &[u8],
        response: &[u8],
        now: u64,
        (service_host, service_port, service_https): (&str, u16, bool),
    ) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        self.inbox_new = self.inbox_new.saturating_add(1);
        let (request, request_raw) = text_and_bytes(request);
        let (response, response_raw) = text_and_bytes(response);
        self.items.push(OrganizerItem {
            id,
            name: name.to_string(),
            note: note.to_string(),
            request,
            response,
            request_raw,
            response_raw,
            created: now,
            collection: 0,
            status: Status::New,
            highlight: None,
            service_host: service_host.to_string(),
            service_port,
            service_https,
            tool: String::new(),
        });
        id
    }

    /// Record the tool an item was sent from (#931).
    pub fn set_tool(&mut self, id: u64, tool: &str) {
        if let Some(i) = self.items.iter_mut().find(|i| i.id == id) {
            i.tool = tool.to_string();
        }
    }

    /// Note that the UI is showing the Inbox; clears the new-item dot.
    pub fn mark_inbox_seen(&mut self) {
        self.inbox_new = 0;
    }

    /// Remove the item with `id`; false when it does not exist.
    pub fn remove(&mut self, id: u64) -> bool {
        let before = self.items.len();
        self.items.retain(|i| i.id != id);
        self.items.len() != before
    }

    /// Remove the item with `id` and hand it back with the index it had, for
    /// [`Self::put_back`].
    pub fn take(&mut self, id: u64) -> Option<(usize, OrganizerItem)> {
        let at = self.items.iter().position(|i| i.id == id)?;
        Some((at, self.items.remove(at)))
    }

    /// Put back what [`Self::take`] returned; in the Inbox when its collection
    /// is gone. False when its id is in use.
    pub fn put_back(&mut self, at: usize, mut item: OrganizerItem) -> bool {
        if self.get(item.id).is_some() {
            return false;
        }
        if !self.collections.iter().any(|c| c.id == item.collection) {
            item.collection = 0;
        }
        self.items.insert(at.min(self.items.len()), item);
        true
    }

    pub fn rename(&mut self, id: u64, name: &str) -> bool {
        match self.items.iter_mut().find(|i| i.id == id) {
            Some(item) => {
                item.name = name.to_string();
                true
            }
            None => false,
        }
    }

    pub fn set_status(&mut self, id: u64, status: Status) -> bool {
        match self.items.iter_mut().find(|i| i.id == id) {
            Some(item) => {
                item.status = status;
                true
            }
            None => false,
        }
    }

    pub fn set_highlight(&mut self, id: u64, highlight: Option<u8>) -> bool {
        match self.items.iter_mut().find(|i| i.id == id) {
            Some(item) => {
                item.highlight = highlight;
                true
            }
            None => false,
        }
    }

    pub fn set_note(&mut self, id: u64, note: &str) -> bool {
        match self.items.iter_mut().find(|i| i.id == id) {
            Some(item) => {
                item.note = note.to_string();
                true
            }
            None => false,
        }
    }

    pub fn get(&self, id: u64) -> Option<&OrganizerItem> {
        self.items.iter().find(|i| i.id == id)
    }

    /// All items sorted by id (insertion order, since ids only grow).
    pub fn list(&self) -> Vec<&OrganizerItem> {
        let mut out: Vec<&OrganizerItem> = self.items.iter().collect();
        out.sort_by_key(|i| i.id);
        out
    }

    /// Case-insensitive substring match over name and note.
    pub fn search(&self, text: &str) -> Vec<&OrganizerItem> {
        let needle = text.trim().to_lowercase();
        let mut out: Vec<&OrganizerItem> = if needle.is_empty() {
            self.items.iter().collect()
        } else {
            self.items
                .iter()
                .filter(|i| {
                    i.name.to_lowercase().contains(&needle)
                        || i.note.to_lowercase().contains(&needle)
                })
                .collect()
        };
        out.sort_by_key(|i| i.id);
        out
    }

    /// Move an item into a collection (0 = Inbox).
    pub fn move_item(&mut self, id: u64, collection: u64) -> bool {
        if collection != 0 && !self.collections.iter().any(|c| c.id == collection) {
            return false;
        }
        match self.items.iter_mut().find(|i| i.id == id) {
            Some(i) => {
                i.collection = collection;
                true
            }
            None => false,
        }
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
}

/// Ids start at 1, as in [`Organizer::new`]; id 0 is never handed out.
impl Default for Organizer {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_body_of_any_kind_has_its_parameters_counted() {
        let count = |kind: &str, body: &str| {
            let head =
                format!("POST /a?x=1 HTTP/1.1\r\nCookie: s=1\r\nContent-Type: {kind}\r\n\r\n");
            // Without the one in the URL and the cookie.
            parameter_count(format!("{head}{body}").as_bytes()) - 2
        };
        assert_eq!(count("application/x-www-form-urlencoded", "a=1&b=2"), 2);
        assert_eq!(count("application/json", r#"{"q":"x"}"#), 1);
        let nested = r#"{"user":{"name":"a","age":1},"tags":["x","y"],"of":[{"id":1},{"id":2}]}"#;
        assert_eq!(count("application/vnd.api+json; charset=utf-8", nested), 5);
        assert_eq!(count("application/json", "{not json"), 0);
        assert_eq!(count("application/json", "{}"), 0);
        let xml = "<?xml version=\"1.0\"?><a id='1'><b>text</b><c/><d x=\"2\">y</d></a>";
        assert_eq!(count("text/xml", xml), 4);
        let part = |name: &str| {
            format!("--b\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\nv\r\n")
        };
        let parts = format!("{}{}--b--\r\n", part("a"), part("f"));
        assert_eq!(count("multipart/form-data; boundary=b", &parts), 2);
        assert_eq!(count("text/plain", "a=1"), 0);
    }

    /// #1878: a message that is not text keeps its bytes, also in a copy.
    #[test]
    fn a_binary_message_keeps_its_bytes() {
        let mut o = Organizer::new();
        let request = b"POST /up HTTP/1.1\r\nHost: h\r\n\r\n\xff\x00\xfe";
        let service = ("h", 8443, true);
        let id = o.add_exchange("up", "", request, b"HTTP/1.1 200 OK\r\n\r\nok", 1, service);
        let copy = o.copy_item(id, 0).unwrap();
        for id in [id, copy] {
            let item = o.get(id).unwrap();
            assert_eq!(item.request_bytes(), request);
            assert!(item.request.ends_with("\u{fffd}\0\u{fffd}"));
            assert_eq!(item.response_bytes(), b"HTTP/1.1 200 OK\r\n\r\nok");
            assert!(item.response_raw.is_none(), "text is held once");
            assert_eq!(item.http_service(), ("h".to_string(), 8443, true));
        }
    }

    /// #1874: an item taken out goes back to its place, and to the Inbox when
    /// its collection was deleted meanwhile.
    #[test]
    fn a_taken_item_is_put_back() {
        let mut o = Organizer::new();
        let coll = o.add_collection("c");
        let ids: Vec<u64> = ["a", "b", "c"]
            .iter()
            .map(|name| o.add(name, "", "", "", 1))
            .collect();
        o.items[1].collection = coll;
        let (at, item) = o.take(ids[1]).unwrap();
        assert!(o.take(ids[1]).is_none());
        assert!(o.put_back(at, item.clone()));
        let order: Vec<u64> = o.items.iter().map(|i| i.id).collect();
        assert_eq!(order, ids);
        assert_eq!(o.items[1].collection, coll);
        assert!(!o.put_back(at, item), "its id is in use");
        let (at, item) = o.take(ids[1]).unwrap();
        o.remove_collection(coll);
        assert!(o.put_back(at, item));
        assert_eq!(o.items[1].collection, 0);
    }

    /// #931 review: the CSV has the Contents table's columns and values,
    /// then the notes.
    #[test]
    fn csv_has_the_table_columns_and_the_notes() {
        let mut o = Organizer::new();
        let id = o.add_with_service(
            "Login",
            "auth flow",
            "GET http://app.test?next=1 HTTP/1.1\r\nHost: app.test\r\n\r\n",
            "HTTP/1.1 200 OK\r\n\r\n",
            10,
            "app.test",
            80,
            false,
        );
        o.set_tool(id, "Repeater");
        o.set_status(id, Status::Done);
        let csv = to_csv(&o.list()[..1], |t| format!("t{t}"));
        assert_eq!(
            csv,
            "#,Time,Status,Tool,Method,Host,Path,Query,Param count,Status code,Length,Notes\r\n1,t10,Done,Repeater,GET,app.test,/,next=1,1,200,19,auth flow\r\n"
        );
    }

    #[test]
    fn status_and_highlight_are_set_by_id_and_follow_a_copy() {
        let mut o = org();
        let id = o.list()[0].id;
        assert_eq!(o.get(id).unwrap().status, Status::New);
        assert!(o.set_status(id, Status::InProgress));
        assert!(o.set_highlight(id, Some(4)));
        assert!(!o.set_status(9_999, Status::Done));
        let copy = o.copy_item(id, 0).unwrap();
        let copied = o.get(copy).unwrap();
        assert_eq!(
            (copied.status, copied.highlight),
            (Status::InProgress, Some(4))
        );
        for status in Status::ALL {
            assert_eq!(Status::from_name(status.name()), status);
        }
        assert_eq!(Status::from_name(""), Status::New);
    }

    fn org() -> Organizer {
        let mut o = Organizer::new();
        o.add("Login", "auth flow", "GET /login HTTP/1.1", "200 OK", 10);
        o.add(
            "Upload",
            "file upload",
            "POST /up HTTP/1.1",
            "201 Created",
            20,
        );
        o.add(
            "Admin",
            "admin panel",
            "GET /admin HTTP/1.1",
            "403 Forbidden",
            30,
        );
        o
    }

    #[test]
    fn add_and_get() {
        let o = org();
        assert_eq!(o.len(), 3);
        let item = o.get(2).expect("item 2");
        assert_eq!(item.name, "Upload");
        assert_eq!(item.note, "file upload");
        assert_eq!(&*item.request, "POST /up HTTP/1.1");
        assert_eq!(&*item.response, "201 Created");
        assert_eq!(item.created, 20);
        assert!(o.get(99).is_none());
    }

    #[test]
    fn new_collection_is_named_and_not_an_inbox_item() {
        let mut o = org();
        let items_before = o.len();
        let a = o.add_collection("");
        let b = o.add_collection("Auth bugs");
        let c = o.add_collection("Auth bugs");
        assert_eq!(o.len(), items_before, "+ New must not add an item");
        assert!(o.items.iter().all(|i| i.name != "New item"));
        assert_eq!(o.collections.len(), 3);
        assert_eq!(o.collections[0].name, "New collection");
        assert_eq!(o.collections[1].name, "Auth bugs");
        assert_eq!(o.collections[2].name, "Auth bugs (2)", "Burp dedupe suffix");
        assert!(a != b && b != c);
        assert!(o.rename_collection(b, "Renamed"));
        assert!(!o.rename_collection(b, "  "));
        assert!(!o.rename_collection(99, "x"));
        assert_eq!(o.collection_len(0), items_before);
        assert!(o.move_item(1, b));
        assert!(!o.move_item(1, 99));
        assert_eq!(o.collection_len(b), 1);
        assert_eq!(o.collection_len(0), items_before - 1);
        assert!(o.rename_collection(b, "New collection"));
        assert_eq!(
            o.collections[1].name, "New collection (2)",
            "rename dedupes"
        );
        assert!(o.rename_collection(b, "inbox"));
        assert_eq!(o.collections[1].name, "inbox (2)");
        let filed = o.add("sent", "", "GET /", "", 50);
        assert_eq!(
            o.get(filed).unwrap().collection,
            0,
            "sends always land in the Inbox (measured Burp 2026.11.2)"
        );
        o.move_item(filed, b);
        assert_eq!(o.get(filed).unwrap().collection, b);
        o.move_item(3, c);
        let before_1 = o.get(1).unwrap().clone();
        let before_filed = o.get(filed).unwrap().clone();
        assert!(o.remove_collection(b));
        for (id, before) in [(1, before_1), (filed, before_filed)] {
            let after = o.get(id).expect("items survive the delete");
            assert_eq!(after.id, before.id, "id preserved");
            assert_eq!(after.name, before.name, "name preserved");
            assert_eq!(after.note, before.note, "note preserved");
            assert_eq!(after.request, before.request, "request evidence preserved");
            assert_eq!(
                after.response, before.response,
                "response evidence preserved"
            );
            assert_eq!(after.created, before.created, "timestamp preserved");
            assert_eq!(after.collection, 0, "moved to the Inbox (D-CEO-02)");
        }
        assert_eq!(
            o.get(3).unwrap().collection,
            c,
            "unrelated collections untouched"
        );
        assert!(!o.remove_collection(b), "repeated deletion is a no-op");
        assert_eq!(o.get(1).unwrap().collection, 0, "still in the Inbox");
        o.items[0].collection = 77;
        o.repair_collections();
        assert_eq!(o.items[0].collection, 0, "orphans remapped");
        assert_eq!(o.add_collection("Inbox"), 4);
        assert_eq!(o.collections.last().unwrap().name, "Inbox (2)");
    }

    #[test]
    fn duplicate_collection_copies_items_under_a_deduped_name() {
        let mut o = org();
        let b = o.add_collection("Auth bugs");
        o.move_item(1, b);
        o.move_item(2, b);
        let copy = o.duplicate_collection(b).expect("duplicate");
        assert!(copy != b);
        let name = o
            .collections
            .iter()
            .find(|c| c.id == copy)
            .unwrap()
            .name
            .clone();
        assert_eq!(name, "Auth bugs (2)");
        assert_eq!(o.collection_len(copy), 2, "items copied");
        assert_eq!(o.collection_len(b), 2, "originals kept");
        let new_ids: Vec<u64> = o
            .items
            .iter()
            .filter(|i| i.collection == copy)
            .map(|i| i.id)
            .collect();
        assert!(new_ids.iter().all(|id| *id > 3), "copies get fresh ids");
        assert!(o.duplicate_collection(99).is_none());
    }

    #[test]
    fn copy_item_clones_into_the_target_collection() {
        let mut o = org();
        let b = o.add_collection("Auth bugs");
        let nid = o.copy_item(1, b).expect("copy");
        assert!(nid > 3, "fresh id");
        let item = o.get(nid).unwrap();
        assert_eq!(item.name, "Login");
        assert_eq!(item.note, "auth flow");
        assert_eq!(item.collection, b);
        assert_eq!(o.get(1).unwrap().collection, 0, "original stays in Inbox");
        assert!(o.copy_item(1, 99).is_none());
        assert!(o.copy_item(99, b).is_none());
        assert!(o.set_collection_description(b, "about this"));
        assert!(!o.set_collection_description(99, "nope"));
        assert_eq!(
            o.collections
                .iter()
                .find(|c| c.id == b)
                .unwrap()
                .description,
            "about this"
        );
    }

    #[test]
    fn sends_always_land_in_the_inbox() {
        // Measured Burp Community 2026.11.2: Send to Organizer (Ctrl+O) always
        // lands in the Inbox, even with a custom collection selected.
        let mut o = Organizer::new();
        o.add_collection("Auth");
        let sent = o.add("sent", "", "GET /", "", 1);
        assert_eq!(o.get(sent).unwrap().collection, 0);
        assert_eq!(o.inbox_new, 1, "new-item dot count grows");
        o.mark_inbox_seen();
        assert_eq!(o.inbox_new, 0);
        o.add("again", "", "GET /", "", 2);
        assert_eq!(o.inbox_new, 1);
    }

    #[test]
    fn remove_reports_success() {
        let mut o = org();
        assert!(o.remove(2));
        assert!(!o.remove(2));
        assert_eq!(o.len(), 2);
        assert!(o.get(2).is_none());
    }

    #[test]
    fn rename_and_set_note() {
        let mut o = org();
        assert!(o.rename(1, "Login v2"));
        assert!(o.set_note(1, "updated note"));
        assert!(!o.rename(42, "nope"));
        assert!(!o.set_note(42, "nope"));
        let item = o.get(1).unwrap();
        assert_eq!(item.name, "Login v2");
        assert_eq!(item.note, "updated note");
        // Other items untouched.
        assert_eq!(o.get(2).unwrap().name, "Upload");
    }

    #[test]
    fn search_matches_name_and_note_case_insensitively() {
        let o = org();
        assert_eq!(o.search("login").len(), 1);
        assert_eq!(o.search("LOGIN")[0].id, 1);
        assert_eq!(o.search("file").len(), 1); // note only
        assert_eq!(o.search("panel").len(), 1); // note only
        assert!(o.search("missing").is_empty());
        assert_eq!(o.search("  ").len(), 3); // empty query lists all
    }

    #[test]
    fn ids_stay_stable_after_removal() {
        let mut o = org();
        o.remove(2);
        assert_eq!(o.add("New", "", "GET /new", "", 40), 4);
        let ids: Vec<u64> = o.list().iter().map(|i| i.id).collect();
        assert_eq!(ids, vec![1, 3, 4]);
        assert_eq!(o.get(3).unwrap().name, "Admin");
    }

    #[test]
    fn list_is_sorted_by_id() {
        let mut o = Organizer::new();
        // Insertion order is already id order; list must be stable regardless.
        let a = o.add("a", "", "", "", 1);
        let b = o.add("b", "", "", "", 2);
        let ids: Vec<u64> = o.list().iter().map(|i| i.id).collect();
        assert_eq!(ids, vec![a, b]);
    }

    /// #584: an HTTPS capture reports the service stored at capture time,
    /// even when the Host header carries no port (or a misleading one).
    #[test]
    fn http_service_prefers_the_stored_service() {
        let mut o = Organizer::new();
        let id = o.add_with_service(
            "GET /",
            "",
            "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
            "",
            1,
            "example.com",
            8443,
            true,
        );
        assert_eq!(
            o.get(id).unwrap().http_service(),
            ("example.com".to_string(), 8443, true)
        );
        // HTTP on 443 must not masquerade as HTTPS either.
        let id = o.add_with_service(
            "GET /",
            "",
            "GET / HTTP/1.1\r\nHost: plain.example:443\r\n\r\n",
            "",
            2,
            "plain.example",
            443,
            false,
        );
        assert_eq!(
            o.get(id).unwrap().http_service(),
            ("plain.example".to_string(), 443, false)
        );
    }

    /// Items saved before service capture fall back to the Host header:
    /// explicit port honoured, bare host is port 80 and not secure.
    #[test]
    fn http_service_falls_back_to_the_host_header() {
        let mut o = Organizer::new();
        let id = o.add(
            "GET /",
            "",
            "GET / HTTP/1.1\r\nHost: explicit.example:8080\r\n\r\n",
            "",
            1,
        );
        assert_eq!(
            o.get(id).unwrap().http_service(),
            ("explicit.example".to_string(), 8080, false)
        );
        let id = o.add(
            "GET /",
            "",
            "GET / HTTP/1.1\r\nHost: bare.example\r\n\r\n",
            "",
            2,
        );
        assert_eq!(
            o.get(id).unwrap().http_service(),
            ("bare.example".to_string(), 80, false)
        );
    }
}
