//! `pm.sendRequest`: what a script asks for as a request on the wire, and
//! the rule for where it may go. A script can come from a collection a
//! stranger wrote and it can read every variable, tokens included, so it
//! must not choose its own destinations.

use super::{Answer, ScriptErr, ScriptPort, ScriptReply, ScriptRequest};
use std::collections::BTreeSet;

/// The hosts the scripts of a run may send to.
#[derive(Clone, Debug, Default)]
pub struct ScriptHosts {
    /// The project has a scope, which decides instead.
    by_scope: bool,
    names: BTreeSet<String>,
}

impl ScriptHosts {
    /// With `by_scope` the run's own scope check decides. Otherwise only
    /// `names` are allowed: the hosts the run's requests use, and those the
    /// user allows for the run.
    pub fn new(by_scope: bool, names: impl IntoIterator<Item = String>) -> ScriptHosts {
        let bare = |h: String| h.trim().trim_matches(['[', ']']).to_ascii_lowercase();
        ScriptHosts {
            by_scope,
            names: names
                .into_iter()
                .map(bare)
                .filter(|h| !h.is_empty())
                .collect(),
        }
    }

    fn refusal(&self, host: &str) -> Option<String> {
        let host = host.trim_matches(['[', ']']).to_ascii_lowercase();
        (!self.by_scope && !self.names.contains(&host)).then(|| {
            format!(
                "{host} is not a host of these requests. Allow it for this run as a script host \
                 if the script may send to it"
            )
        })
    }
}

/// A script's request as it goes out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outgoing {
    pub https: bool,
    pub host: String,
    pub port: u16,
    pub raw: Vec<u8>,
}

impl Outgoing {
    /// The request on the wire. An error for a URL that names no host, and
    /// for text that would make it more than the one request it is checked
    /// as.
    pub fn of(r: &ScriptRequest) -> Result<Outgoing, ScriptErr> {
        let url = r.url.trim();
        let bad = || ScriptErr(format!("{} is not a URL to send to", without_query(url)));
        let (scheme, rest) = url.split_once("://").unwrap_or(("http", url));
        let https = match scheme.to_ascii_lowercase().as_str() {
            "https" => true,
            "http" => false,
            _ => return Err(bad()),
        };
        let at = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = rest[..at].rsplit('@').next().unwrap_or_default();
        let odd = |c: char| c.is_whitespace() || c.is_control();
        if authority.is_empty() || authority.contains(|c: char| odd(c) || "{}\\".contains(c)) {
            return Err(bad());
        }
        let default = if https { 443 } else { 80 };
        let (host, port) = crate::net::split_h_p(authority, default);
        let target = rest[at..].split('#').next().unwrap_or_default();
        let target = target.replace(' ', "%20");
        let target = match target.strip_prefix('/') {
            Some(_) => target,
            None => format!("/{target}"),
        };
        let method = match r.method.trim() {
            "" => "GET".to_string(),
            m => m.to_ascii_uppercase(),
        };
        if target.contains(odd) || method.contains(odd) {
            return Err(bad());
        }
        let mut head = format!("{method} {target} HTTP/1.1\r\nHost: {authority}\r\n");
        for (name, value) in &r.headers {
            let split = |c: char| matches!(c, '\r' | '\n' | '\0');
            if name.is_empty()
                || name.contains(|c: char| odd(c) || c == ':')
                || value.contains(split)
            {
                return Err(format!("the header {name:?} cannot be sent").into());
            }
            if name.eq_ignore_ascii_case("host") {
                if !value.trim().eq_ignore_ascii_case(authority) {
                    return Err("the Host header names another server than the URL".into());
                }
                continue;
            }
            // The body's own length is written below.
            if !name.eq_ignore_ascii_case("content-length")
                && !name.eq_ignore_ascii_case("transfer-encoding")
            {
                head.push_str(&format!("{name}: {value}\r\n"));
            }
        }
        if !r.body.is_empty() || matches!(method.as_str(), "POST" | "PUT" | "PATCH") {
            head.push_str(&format!("Content-Length: {}\r\n", r.body.len()));
        }
        let mut raw = head.into_bytes();
        raw.extend_from_slice(b"\r\n");
        raw.extend_from_slice(&r.body);
        Ok(Outgoing {
            https,
            host,
            port,
            raw,
        })
    }

    pub fn url(&self) -> String {
        crate::net::request_url(&self.host, self.port, self.https, &self.raw)
    }
}

/// A URL to show: its query can hold a token.
fn without_query(url: &str) -> &str {
    url.split(['?', '#']).next().unwrap_or_default()
}

/// Sends a script's requests, when the rules of its run let them go. What is
/// refused is also written down for the user: the script may ignore it.
pub struct GuardedPort<'a> {
    hosts: &'a ScriptHosts,
    /// The run's own reason not to send a request (its scope).
    refuse: &'a dyn Fn(&Outgoing) -> Option<String>,
    wire: &'a dyn Fn(&Outgoing) -> Result<Answer, ScriptErr>,
    notes: Vec<String>,
}

impl<'a> GuardedPort<'a> {
    pub fn new(
        hosts: &'a ScriptHosts,
        refuse: &'a dyn Fn(&Outgoing) -> Option<String>,
        wire: &'a dyn Fn(&Outgoing) -> Result<Answer, ScriptErr>,
    ) -> GuardedPort<'a> {
        GuardedPort {
            hosts,
            refuse,
            wire,
            notes: Vec::new(),
        }
    }

    fn checked(&self, request: &ScriptRequest) -> Result<Outgoing, ScriptErr> {
        let out = Outgoing::of(request)?;
        match self
            .hosts
            .refusal(&out.host)
            .or_else(|| (self.refuse)(&out))
        {
            Some(why) => Err(why.into()),
            None => Ok(out),
        }
    }
}

impl ScriptPort for GuardedPort<'_> {
    fn send(&mut self, request: ScriptRequest) -> ScriptReply {
        match self.checked(&request) {
            Ok(out) => (self.wire)(&out),
            Err(why) => {
                let place = without_query(&request.url);
                let note = format!("pm.sendRequest to {place} was not sent: {why}");
                if !self.notes.contains(&note) {
                    self.notes.push(note);
                }
                Err(why)
            }
        }
    }

    fn take_notes(&mut self) -> Vec<String> {
        std::mem::take(&mut self.notes)
    }
}

/// Headers a script gave, as it gave them.
pub(super) fn header_list(list: &serde_json::Value) -> Vec<(String, String)> {
    let text = |v: Option<&serde_json::Value>| {
        v.and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    list.as_array()
        .into_iter()
        .flatten()
        .map(|pair| (text(pair.get(0)), text(pair.get(1))))
        .collect()
}

/// The answer as the prelude takes it: `{"parts": .., "body": ..}`, or
/// `{"err": why}`.
pub(super) fn reply_json(reply: &ScriptReply) -> String {
    let answer = reply.as_ref().map_err(Clone::clone);
    match answer.and_then(|a| Ok((super::host::parts_of(a), super::host::body_of(a)?))) {
        Ok((parts, body)) => serde_json::json!({ "parts": parts, "body": body }),
        Err(why) => serde_json::json!({ "err": why.0 }),
    }
    .to_string()
}
