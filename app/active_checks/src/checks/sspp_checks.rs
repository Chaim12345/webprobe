//! Server-side parameter pollution (WebProbe extra: Burp has no such issue
//! type, so this runs and reports only with "WebProbe extra checks" on).
//!
//! A value the server pastes, unencoded, into a request it makes to an
//! internal API lets the client add parameters, path segments or JSON
//! members to that request. Each technique pairs probes with controls that
//! differ only by the delimiter (`&`, `/`, `#`, `"` against `*`), and
//! every answer is compared with the sent values taken out (raw, URL-,
//! HTML- and JSON-escaped), so an echo, a validator that names the
//! character, a filter that truncates the value or a serialiser that
//! escapes it does not count:
//!
//! 1. Query string: `v&wpq=1` (an unknown parameter) and `v&name=wpzz` (a
//!    duplicate) answer differently from each other, while their controls
//!    `v*wpq=1` and `v*name=wpzz` answer alike, three times in different
//!    orders.
//! 2. REST path: `wpzz/../v` answers like the original value while its
//!    control does not (the value sits in a path that is normalised), and
//!    `v#` and `v?wpq=1` answer alike but unlike `v*` (something follows
//!    the value in a URL the server composed).
//! 3. Structured data: `v","wpq":"1` answers unlike a bare `v"` and unlike
//!    its control, twice (the injected member closed the document).
//!
//! Requests that look like writes, mail or password resets, and values
//! that are URLs or addresses, are not probed.

use super::*;

pub const SSPP_QUERY_ISSUE: &str = "Server-side parameter pollution (query string)";
pub const SSPP_PATH_ISSUE: &str = "Server-side parameter pollution (REST path)";
pub const SSPP_JSON_ISSUE: &str = "Server-side parameter pollution (structured data)";

/// A request whose probes could change data or send mail.
fn side_effect(cx: &ScanCtx) -> bool {
    let path = cx.entry.path.to_ascii_lowercase();
    if write_path(&path)
        || [
            "forgot",
            "password",
            "mail",
            "notify",
            "send",
            "unsubscribe",
            "invite",
        ]
        .iter()
        .any(|w| path.contains(w))
    {
        return true;
    }
    let body = cx.req.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
    let target = cx.req.split("\r\n").next().unwrap_or("");
    let all = util::url_decode(&format!("{target}&{body}")).to_ascii_lowercase();
    all.contains("mail") || all.contains('@')
}

/// Every escaped form of `s` a response could echo it in.
fn echo_forms(s: &str) -> Vec<String> {
    let json = serde_json::to_string(s).unwrap_or_default();
    let json = json
        .strip_prefix('"')
        .and_then(|j| j.strip_suffix('"'))
        .unwrap_or(&json)
        .to_string();
    let mut v = vec![
        s.to_string(),
        util::encode_url_param(s),
        util::encode_url_param(s).replace("%20", "+"),
        util::html_encode(s),
        s.replace('&', "&amp;"),
        s.replace('\'', "&#39;").replace('"', "&#34;"),
        json.clone(),
        json.replace('&', "\\u0026"),
    ];
    v.sort_by_key(|x| std::cmp::Reverse(x.len()));
    v.dedup();
    v
}

/// Status and body of `resp` with every form of each sent value removed.
fn stripped(resp: &[u8], sent: &[&str]) -> (u16, String) {
    let p = util::parse_http(resp);
    let code = p
        .status
        .split_whitespace()
        .next()
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    let mut body = String::from_utf8_lossy(&resp[p.head_len.min(resp.len())..]).into_owned();
    let mut forms: Vec<String> = sent
        .iter()
        .filter(|s| s.len() > 1)
        .flat_map(|s| echo_forms(s))
        .collect();
    forms.sort_by_key(|x| std::cmp::Reverse(x.len()));
    for f in forms {
        body = body.replace(&f, "");
    }
    (code, body)
}

/// Server-side parameter pollution in the query string, REST path or
/// structured data an application builds from a parameter.
pub struct ServerSideParameterPollution;

impl PointCheck for ServerSideParameterPollution {
    fn id(&self) -> &'static str {
        "active.server-side-parameter-pollution"
    }
    fn issue(&self) -> &'static str {
        SSPP_QUERY_ISSUE
    }
    fn applies_to(&self, ip: &InsertionPoint) -> bool {
        matches!(ip.kind, IpKind::Query | IpKind::Body | IpKind::Json(_))
    }
    fn server_side(&self) -> bool {
        true
    }
    fn run(&self, cx: &ScanCtx, _st: &mut ScanState, pt: &mut PointRun) {
        let ip = pt.ip;
        let v = util::url_decode(&ip.value);
        if cx.stopped()
            || !cx.runs(self.issue())
            || v.is_empty()
            || v.len() > 64
            || v.contains("://")
            || v.starts_with('/')
            || side_effect(cx)
        {
            return;
        }
        let Some(base) = cx.baseline.resp.as_deref() else {
            return;
        };
        let name = util::url_decode(&ip.name);
        let encode = !matches!(ip.kind, IpKind::Json(_));
        let send = |val: &str| -> Option<(String, Vec<u8>)> {
            let payload = if encode {
                util::encode_url_param(val)
            } else {
                val.to_string()
            };
            let req = inject_payload(&cx.req, ip, &payload);
            let resp = cx.send(req.as_bytes())?;
            Some((req, resp))
        };
        let found = query_string(&|| cx.stopped(), &v, &name, &send)
            .or_else(|| rest_path(cx, &v, base, &send))
            .or_else(|| structured(cx, &v, &send));
        if let Some((issue, detail, ev)) = found {
            cx.report(vec![
                mk_point(issue, "medium", "Firm", &cx.entry, ip, detail).with_evidence(ev),
            ]);
        }
        cx.progress();
    }
}

type Sender<'a> = dyn Fn(&str) -> Option<(String, Vec<u8>)> + 'a;
type Found = Option<(&'static str, String, Vec<ScanEvidence>)>;

fn query_string(stopped: &dyn Fn() -> bool, v: &str, name: &str, send: &Sender) -> Found {
    let unknown = format!("{v}&wpq=1");
    let dup = format!("{v}&{name}=wpzz");
    let (c1, c2) = (format!("{v}*wpq=1"), format!("{v}*{name}=wpzz"));
    let sent = [unknown.as_str(), dup.as_str(), c1.as_str(), c2.as_str(), v];
    let (ureq, uresp) = send(&unknown)?;
    let (dreq, dresp) = send(&dup)?;
    let (_, c1r) = send(&c1)?;
    let (_, c2r) = send(&c2)?;
    let a = |r: &[u8]| stripped(r, &sent);
    if a(&uresp) == a(&dresp) || a(&c1r) != a(&c2r) || stopped() {
        return None;
    }
    // A server that answers by the moment (its database is being reset, one of
    // several backends is down) can look like this too. So each value again,
    // in other orders.
    for order in [[2, 0, 3, 1], [1, 3, 0, 2]] {
        for i in order {
            let (value, before) = [(&unknown, &uresp), (&dup, &dresp), (&c1, &c1r), (&c2, &c2r)][i];
            if a(&send(value)?.1) != a(before) {
                return None;
            }
        }
    }
    Some((
        SSPP_QUERY_ISSUE,
        format!(
            "Adding an unknown parameter (<b>{}</b>) and repeating the parameter (<b>{}</b>) inside the value drew two different answers, each repeated, while the same values with <b>*</b> in place of <b>&amp;</b> were answered alike. The server pastes the value unencoded into the query string of a request it makes, so a client can add parameters to that request.",
            util::html_encode(&unknown),
            util::html_encode(&dup)
        ),
        vec![
            ScanEvidence::new(ureq.as_bytes(), Some(&uresp)),
            ScanEvidence::new(dreq.as_bytes(), Some(&dresp)),
        ],
    ))
}

fn rest_path(cx: &ScanCtx, v: &str, base: &[u8], send: &Sender) -> Found {
    if cx.stopped() {
        return None;
    }
    let walk = format!("wpzz/../{v}");
    let walk_c = format!("wpzz*..*{v}");
    let (hash, ques, star, star_q) = (
        format!("{v}#"),
        format!("{v}?wpq=1"),
        format!("{v}*"),
        format!("{v}*wpq=1"),
    );
    let sent = [
        walk.as_str(),
        walk_c.as_str(),
        hash.as_str(),
        ques.as_str(),
        star.as_str(),
        star_q.as_str(),
    ];
    let a = |r: &[u8]| stripped(r, &sent);
    let b = |r: &[u8]| stripped(r, &[v]);
    let (wreq, wresp) = send(&walk)?;
    if b(&wresp) != b(base) {
        return None;
    }
    let (_, wc) = send(&walk_c)?;
    if b(&wc) == b(base) {
        return None;
    }
    let (hreq, hresp) = send(&hash)?;
    let (_, qresp) = send(&ques)?;
    let (_, sresp) = send(&star)?;
    let (_, sqresp) = send(&star_q)?;
    if a(&hresp) != a(&qresp) || a(&hresp) == a(&sresp) || a(&sresp) != a(&sqresp) {
        return None;
    }
    Some((
        SSPP_PATH_ISSUE,
        format!(
            "The value <b>{}</b> was answered like the original value, while <b>{}</b> was not: the server places the value in a path it resolves. <b>{}</b> and <b>{}</b> were answered alike but unlike <b>{}</b>: something follows the value in the URL, and the client can cut it off or add segments to it.",
            util::html_encode(&walk),
            util::html_encode(&walk_c),
            util::html_encode(&hash),
            util::html_encode(&ques),
            util::html_encode(&star)
        ),
        vec![
            ScanEvidence::new(wreq.as_bytes(), Some(&wresp)),
            ScanEvidence::new(hreq.as_bytes(), Some(&hresp)),
        ],
    ))
}

/// The response body is JSON holding the member `key: value` somewhere.
fn has_member(resp: &[u8], key: &str, value: &str) -> bool {
    fn walk(v: &serde_json::Value, key: &str, value: &str) -> bool {
        match v {
            serde_json::Value::Object(m) => m
                .iter()
                .any(|(k, x)| (k == key && x.as_str() == Some(value)) || walk(x, key, value)),
            serde_json::Value::Array(a) => a.iter().any(|x| walk(x, key, value)),
            _ => false,
        }
    }
    let p = util::parse_http(resp);
    serde_json::from_slice::<serde_json::Value>(&resp[p.head_len.min(resp.len())..])
        .is_ok_and(|v| walk(&v, key, value))
}

fn structured(cx: &ScanCtx, v: &str, send: &Sender) -> Found {
    if cx.stopped() {
        return None;
    }
    let bare = format!("{v}\"");
    let closed = format!("{v}\",\"wpq\":\"1");
    let control = format!("{v}*,*wpq*:*1");
    let sent = [closed.as_str(), bare.as_str(), control.as_str(), v];
    let a = |r: &[u8]| stripped(r, &sent);
    let (_, bresp) = send(&bare)?;
    let (creq, cresp) = send(&closed)?;
    let (_, ctl) = send(&control)?;
    if a(&cresp) == a(&bresp) || a(&cresp) == a(&ctl) {
        return None;
    }
    let (_, c2) = send(&closed)?;
    let (_, b2) = send(&bare)?;
    if a(&c2) != a(&cresp) || a(&b2) != a(&bresp) {
        return None;
    }
    // The added member was parsed: it is either ignored (the answer is the
    // plain value's) or returned as a member of its own. An endpoint that
    // hashes or transforms its input answers every value differently and
    // shows neither.
    let (_, plain) = send(v)?;
    let member = has_member(&cresp, "wpq", "1");
    if a(&cresp) != a(&plain) && !member {
        return None;
    }
    // As for the query string: a server that wavers. Each value again, in
    // other orders.
    for order in [[2, 0, 3, 1], [1, 3, 0, 2]] {
        for i in order {
            let plain_value = v.to_string();
            let (value, before) = [
                (&closed, &cresp),
                (&bare, &bresp),
                (&control, &ctl),
                (&plain_value, &plain),
            ][i];
            if a(&send(value)?.1) != a(before) {
                return None;
            }
        }
    }
    Some((
        SSPP_JSON_ISSUE,
        format!(
            "The value <b>{}</b> was answered unlike a bare <b>{}</b> and unlike <b>{}</b>, each repeated: the quote closed a string and the server parsed the added member. The value is pasted unescaped into a JSON document the server builds, so a client can add members to it.",
            util::html_encode(&closed),
            util::html_encode(&bare),
            util::html_encode(&control)
        ),
        vec![ScanEvidence::new(creq.as_bytes(), Some(&cresp))],
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(st: &str, b: &str) -> Vec<u8> {
        format!("HTTP/1.1 {st}\r\nContent-Length: {}\r\n\r\n{b}", b.len()).into_bytes()
    }

    /// Whether a server is reported that answers by the number of the request
    /// and the value sent.
    fn verdict(answer: impl Fn(usize, &str) -> &'static str) -> bool {
        let sent = std::cell::Cell::new(0);
        let send = |value: &str| {
            let n = sent.replace(sent.get() + 1);
            Some((value.to_string(), page("200 OK", answer(n, value))))
        };
        query_string(&|| false, "carlos", "username", &send).is_some()
    }

    #[test]
    fn a_query_built_from_the_value_is_told_from_a_server_that_wavers() {
        assert!(verdict(|_, value| match value {
            "carlos&wpq=1" => "Parameter is not supported",
            "carlos&username=wpzz" => "Invalid username",
            _ => "Unknown user",
        }));
        assert!(!verdict(|_, _| "Unknown user"));
        // The first and the fifth request meet a database that is not there.
        assert!(!verdict(|n, _| match n {
            0 | 4 => "An error occurred!",
            _ => "Username does not exist",
        }));
        // As the first of each round does.
        assert!(!verdict(|n, _| match n % 4 {
            0 => "An error occurred!",
            _ => "Username does not exist",
        }));
    }

    #[test]
    fn a_member_is_found_only_in_json() {
        assert!(has_member(
            &page("200 OK", r#"{"saved":{"name":"carlos","wpq":"1"}}"#),
            "wpq",
            "1"
        ));
        assert!(!has_member(
            &page("200 OK", r#"{"saved":{"name":"carlos\",\"wpq\":\"1"}}"#),
            "wpq",
            "1"
        ));
        assert!(!has_member(
            &page("200 OK", "<p>carlos\",\"wpq\":\"1</p>"),
            "wpq",
            "1"
        ));
    }

    #[test]
    fn echoes_in_any_escaping_are_taken_out() {
        let sent = ["carlos\",\"wpq\":\"1", "carlos\""];
        assert_eq!(
            stripped(
                &page("200 OK", r#"{"saved":{"name":"carlos\",\"wpq\":\"1"}}"#),
                &sent
            ),
            stripped(&page("200 OK", r#"{"saved":{"name":"carlos\""}}"#), &sent)
        );
        let sent = ["carlos&wpq=1", "carlos*wpq=1"];
        assert_eq!(
            stripped(&page("404 Not Found", "no user carlos&amp;wpq=1"), &sent),
            stripped(&page("404 Not Found", "no user carlos*wpq=1"), &sent)
        );
        assert_ne!(
            stripped(
                &page("400 Bad Request", "Parameter is not supported."),
                &sent
            ),
            stripped(&page("200 OK", "carlos@carlos-montoya.example"), &sent)
        );
    }
}
