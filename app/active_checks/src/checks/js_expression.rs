//! Injection into a JavaScript expression that the server evaluates, such as
//! MongoDB's `$where`, told by what the expression comes to.
//!
//! The timing payloads need well over a hundred characters and a server that
//! may wait. These need nine. `[] == ''` is true in JavaScript alone: with
//! SQL's `||`, in PHP and in Python it is false or an error, so an answer that
//! goes by it was made by JavaScript.

use super::evidence::{Recorder, evidence};
use super::*;

/// A condition added with "or": true, and a twin of the same shape that is
/// false. The second pair turns the literals around, so that a search that
/// reads the payload as words does not follow both.
struct Context {
    phrase: &'static str,
    pairs: [[&'static str; 2]; 2],
}

const SINGLE: Context = Context {
    phrase: "a single-quoted context",
    pairs: [["'||[]=='", "'||[0]=='"], ["'||[1]=='1", "'||[1]=='2"]],
};
const DOUBLE: Context = Context {
    phrase: "a double-quoted context",
    pairs: [
        ["\"||[]==\"", "\"||[0]==\""],
        ["\"||[1]==\"1", "\"||[1]==\"2"],
    ],
};
const UNQUOTED: Context = Context {
    phrase: "an unquoted context",
    pairs: [["||[]==0", "||[0]==1"], ["||[1]==1", "||[1]==2"]],
};

/// What is compared of an answer: its status, and its body without the
/// payload in the ways a page may write it.
fn says(resp: &[u8], payload: &str) -> (String, String) {
    let parts = util::parse_http(resp);
    let mut body = String::from_utf8_lossy(&resp[parts.head_len.min(resp.len())..]).into_owned();
    let in_json = payload.replace('"', "\\\"");
    for written in [
        payload.to_string(),
        in_json,
        util::html_encode(payload),
        payload.replace('\'', "&#39;"),
        payload.replace('"', "&#34;"),
        util::encode_url_param(payload),
    ] {
        body = body.replace(&written, "");
    }
    (parts.status, body)
}

/// Whether the answers follow the conditions: `falses` are the answers of the
/// unchanged request and of the false conditions, which have to be alike, and
/// every one of `trues` differs from them.
fn follows(falses: &[(String, String)], trues: &[(String, String)]) -> bool {
    let Some((status, _)) = falses.first() else {
        return false;
    };
    if falses.iter().any(|(s, _)| s != status) {
        return false;
    }
    let same: Vec<&str> = falses.iter().map(|(_, body)| body.as_str()).collect();
    // An answer that is only refused was not evaluated.
    let refused = |s: &str| !s.starts_with('2') && !s.starts_with('3');
    let steady = (0..same.len()).all(|i| {
        let mut others = same.clone();
        let one = others.remove(i);
        others.is_empty() || !noise::differs_beyond_noise(&others, one)
    });
    steady
        && trues.iter().all(|(s, body)| {
            !refused(s) && (s != status || noise::differs_beyond_noise(&same, body))
        })
}

/// The check (WebProbe extra, run only with "WebProbe extra checks" on).
pub struct JsExpression;

impl PointCheck for JsExpression {
    fn id(&self) -> &'static str {
        "active.server-side-js-expression"
    }
    fn issue(&self) -> &'static str {
        time_checks::ServerSideJsInjection.issue()
    }
    fn applies_to(&self, ip: &InsertionPoint) -> bool {
        time_checks::ServerSideJsInjection.applies_to(ip)
    }
    fn server_side(&self) -> bool {
        true
    }
    fn run(&self, cx: &ScanCtx, _st: &mut ScanState, pt: &mut PointRun) {
        if crate::scan_config::run_extra_checks(&cx.shared) && probe(cx, pt.ip) {
            cx.state()
                .openapi_hosts
                .lock()
                .insert(found_key(cx, pt.idx));
        }
        cx.progress();
    }
}

fn found_key(cx: &ScanCtx, point: usize) -> String {
    format!(
        "js-expression|{}:{}|{}|{}|{point}",
        cx.host, cx.port, cx.entry.method, cx.entry.path
    )
}

/// Whether [`JsExpression`] reported the point, so that no wait is needed.
pub(super) fn was_found(cx: &ScanCtx, point: usize) -> bool {
    cx.state()
        .openapi_hosts
        .lock()
        .contains(&found_key(cx, point))
}

/// Whether the point's value gets into such an expression; reports it.
fn probe(cx: &ScanCtx, ip: &InsertionPoint) -> bool {
    let value_point = matches!(
        ip.kind,
        IpKind::Query
            | IpKind::Body
            | IpKind::Json(_)
            | IpKind::GraphqlArg { .. }
            | IpKind::Multipart { .. }
            | IpKind::PathFolder(_)
            | IpKind::PathFilename(_)
            | IpKind::XmlParam { .. }
            | IpKind::XmlTag { .. }
            | IpKind::XmlAttr { .. }
            | IpKind::Base64 { .. }
    );
    // "Or true" on a request that writes would write to every record.
    let method = cx.req.split(' ').next().unwrap_or("");
    let writes =
        !matches!(method, "GET" | "POST" | "HEAD") || nosql_checks::write_path(&cx.entry.path);
    if !value_point || writes {
        return false;
    }
    let Some(original) = cx.baseline.resp.as_deref() else {
        return false;
    };
    let number = !ip.value.is_empty() && ip.value.bytes().all(|b| b.is_ascii_digit());
    let mut contexts = vec![SINGLE, DOUBLE];
    if number {
        contexts.insert(0, UNQUOTED);
    }
    let rec = Recorder::default();
    for context in contexts {
        let send = |payload: &str| {
            if cx.stopped() {
                return None;
            }
            let raw = inject_payload(&cx.req, ip, &format!("{}{payload}", ip.value));
            let resp = rec.send(cx, payload, raw.as_bytes())?;
            Some(says(&resp, payload))
        };
        let mut falses = vec![says(original, "")];
        let mut trues = Vec::new();
        let [first, second] = context.pairs;
        // Both pairs, and both again.
        let mut goes_by_it = || {
            for [holds, fails] in [first, second, first, second] {
                trues.push(send(holds)?);
                falses.push(send(fails)?);
                if !follows(&falses, &trues) {
                    return Some(false);
                }
            }
            Some(true)
        };
        match goes_by_it() {
            None => return false,
            Some(false) => continue,
            Some(true) => {}
        }
        let [holds, fails] = first;
        let text = format!(
            "The {} appears to be vulnerable to server-side JavaScript code injection attacks. The submitted value appears to be placed into a dynamically evaluated JavaScript expression, within {}, as in a <b>$where</b> condition of a MongoDB query.<br><br>The payloads <b>{}</b> and <b>{}</b> were each appended to the value of the {}. The first adds a condition that is true in JavaScript, the second one that is false. The second was answered like the original request and the first was not. The same held for <b>{}</b> and <b>{}</b>, and for all four again.",
            ip.describe_short(true),
            context.phrase,
            util::html_encode(holds),
            util::html_encode(fails),
            ip.describe_short(false),
            util::html_encode(second[0]),
            util::html_encode(second[1]),
        );
        let mut i = mk(
            "high",
            "Server-side JavaScript code injection",
            &cx.entry,
            text,
        );
        i.confidence = "Firm".into();
        cx.report(vec![
            i.with_evidence(evidence([rec.last(holds), rec.last(fails)])),
        ]);
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(body: &str) -> (String, String) {
        ("200".into(), body.into())
    }

    #[test]
    fn answers_have_to_go_by_the_condition() {
        let one = || answer(r#"{"data":[{"id":1}]}"#);
        let all = || answer(r#"{"data":[{"id":1},{"id":2}]}"#);
        assert!(follows(&[one(), one()], &[all()]));
        // Every payload changes the answer: a search, or an error.
        assert!(!follows(&[one(), all()], &[all()]));
        assert!(!follows(&[one(), one()], &[one()]));
        // The true condition is refused by a filter.
        assert!(!follows(
            &[one(), one()],
            &[("403".into(), "blocked".into())]
        ));
        // A page that changes by itself.
        assert!(!follows(&[answer("a1"), answer("b2")], &[answer("c3")]));
    }

    #[test]
    fn an_echoed_payload_is_taken_out() {
        let resp = b"HTTP/1.1 200 OK\r\n\r\n{\"orderId\":\"1'||[0]=='\"}";
        assert_eq!(says(resp, "'||[0]=='").1, r#"{"orderId":"1"}"#);
        let resp = b"HTTP/1.1 200 OK\r\n\r\n{\"orderId\":\"1\\\"||[0]==\\\"\"}";
        assert_eq!(says(resp, "\"||[0]==\"").1, r#"{"orderId":"1"}"#);
    }
}
