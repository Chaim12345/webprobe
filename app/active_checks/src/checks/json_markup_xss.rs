//! Reflected XSS through a JSON field that carries markup (WebProbe extra
//! technique for Burp's issue type, run only with "WebProbe extra checks"
//! on).
//!
//! A JSON answer is not markup, so a reflected tag in it is harmless until
//! a page inserts one of its string fields as HTML. This check only reports
//! a field that already carries markup in the original answer (a fragment
//! the page is meant to render), and only when the submitted tag comes back
//! in that field, decoded, as a raw tag, twice with fresh names.
//!
//! A shared cache that ignores the query string serves every visitor the
//! first answer, so a probe would only see the cached one. When the answer
//! shows a cache and the probe's tag is missing, the probe is resent with a
//! random extra path segment, which such a cache keys on.

use super::*;

pub struct JsonMarkupXss;

/// The string fields of a JSON value, keyed by their path.
fn string_fields(v: &serde_json::Value, path: &str, out: &mut Vec<(String, String)>) {
    match v {
        serde_json::Value::String(s) => out.push((path.to_string(), s.clone())),
        serde_json::Value::Array(a) => {
            for (i, x) in a.iter().enumerate() {
                string_fields(x, &format!("{path}[{i}]"), out);
            }
        }
        serde_json::Value::Object(o) => {
            for (k, x) in o {
                string_fields(x, &format!("{path}.{k}"), out);
            }
        }
        _ => {}
    }
}

/// A `<` followed by a letter: the field holds an HTML tag.
fn has_markup(s: &str) -> bool {
    s.as_bytes()
        .windows(2)
        .any(|w| w[0] == b'<' && w[1].is_ascii_alphabetic())
}

fn json_body(resp: &[u8]) -> Option<serde_json::Value> {
    let p = util::parse_http(resp);
    let ct = util::get_header(&p.headers, "content-type")
        .unwrap_or_default()
        .to_ascii_lowercase();
    if !ct.contains("json") {
        return None;
    }
    serde_json::from_slice(&resp[p.head_len.min(resp.len())..]).ok()
}

/// The fields of the original answer that carry markup.
pub(crate) fn markup_fields(resp: &[u8]) -> Vec<String> {
    let Some(v) = json_body(resp) else {
        return Vec::new();
    };
    let mut f = Vec::new();
    string_fields(&v, "$", &mut f);
    f.into_iter()
        .filter(|(_, s)| has_markup(s))
        .map(|(k, _)| k)
        .collect()
}

/// The markup field of `resp` that holds `tag` raw.
pub(crate) fn field_with_tag(resp: &[u8], fields: &[String], tag: &str) -> Option<String> {
    let v = json_body(resp)?;
    let mut f = Vec::new();
    string_fields(&v, "$", &mut f);
    f.into_iter()
        .find(|(k, s)| fields.contains(k) && s.contains(tag))
        .map(|(k, _)| k)
}

/// The request with `/segment` appended to its path, before the query.
pub(crate) fn with_path_segment(raw: &str, segment: &str) -> Option<String> {
    let line_end = raw.find("\r\n")?;
    let line = &raw[..line_end];
    let mut parts = line.splitn(3, ' ');
    let (method, target, version) = (parts.next()?, parts.next()?, parts.next()?);
    let (path, query) = match target.find('?') {
        Some(i) => (&target[..i], &target[i..]),
        None => (target, ""),
    };
    let sep = if path.ends_with('/') { "" } else { "/" };
    Some(format!(
        "{method} {path}{sep}{segment}{query} {version}{}",
        &raw[line_end..]
    ))
}

fn random_name() -> String {
    use rand::Rng;
    let mut g = rand::thread_rng();
    format!(
        "zq{}",
        (0..8)
            .map(|_| (b'a' + g.gen_range(0..26)) as char)
            .collect::<String>()
    )
}

impl PointCheck for JsonMarkupXss {
    fn id(&self) -> &'static str {
        "active.json-markup-xss"
    }
    fn issue(&self) -> &'static str {
        "Cross-site scripting (reflected)"
    }
    fn applies_to(&self, ip: &InsertionPoint) -> bool {
        matches!(ip.kind, IpKind::Query | IpKind::Body | IpKind::Json(_))
    }
    fn server_side(&self) -> bool {
        false
    }
    fn run(&self, cx: &ScanCtx, _st: &mut ScanState, pt: &mut PointRun) {
        let ip = pt.ip;
        if cx.stopped() || !crate::scan_config::run_extra_checks(&cx.shared) {
            return;
        }
        let fields = markup_fields(&cx.baseline.raw);
        if fields.is_empty() {
            cx.progress();
            return;
        }
        let rec = Recorder::default();
        let mut busted = false;
        let mut hit: Option<(String, String)> = None;
        for round in 0..2 {
            if cx.stopped() {
                return;
            }
            let tag = format!("<{} x=1>", random_name());
            let payload = format!("{}{tag}", ip.value);
            let raw = inject_payload(&cx.req, ip, &payload);
            let mut found = None;
            if !busted {
                let resp = rec.send(cx, &payload, raw.as_bytes());
                found = resp
                    .as_deref()
                    .and_then(|r| field_with_tag(r, &fields, &tag));
                if found.is_none()
                    && round == 0
                    && resp.as_deref().is_some_and(super::cache::shows_cache)
                {
                    busted = true;
                }
            }
            if found.is_none() && busted {
                let Some(b) = with_path_segment(&raw, &random_name()) else {
                    break;
                };
                let resp = rec.send(cx, &payload, b.as_bytes());
                found = resp
                    .as_deref()
                    .and_then(|r| field_with_tag(r, &fields, &tag));
            }
            match found {
                Some(field) => {
                    hit.get_or_insert((payload, field));
                }
                None => {
                    hit = None;
                    break;
                }
            }
        }
        if let Some((payload, field)) = hit {
            let detail = format!(
                "The value of the {} is copied into the <b>{}</b> field of a JSON response, and that field carries HTML markup in the original response, so the page that consumes it probably inserts it as HTML. The payload <b>{}</b> was submitted and came back in that field unmodified.{} This proof-of-concept attack demonstrates that it is possible to inject arbitrary HTML into the fragment the page renders. You should confirm how the page inserts this field.",
                ip.describe_short(false),
                util::html_encode(&field),
                util::html_encode(&payload),
                if busted {
                    " The response is served from a shared cache that ignores the query string, so each probe carried a random extra path segment to reach the application."
                } else {
                    ""
                },
            );
            cx.report(vec![
                mk_point(
                    "Cross-site scripting (reflected)",
                    "high",
                    "Tentative",
                    &cx.entry,
                    ip,
                    detail,
                )
                .with_evidence(evidence([rec.last(&payload)])),
            ]);
        }
        cx.progress();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resp(body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    #[test]
    fn only_a_markup_field_holding_the_raw_tag_counts() {
        let base = resp(r#"{"content":"<p>Banner: hello</p>","banner":"hello"}"#);
        let fields = markup_fields(&base);
        assert_eq!(fields, vec!["$.content".to_string()]);
        let raw = resp(r#"{"content":"\u003cp\u003eBanner: \u003czqab x=1\u003e\u003c/p\u003e"}"#);
        assert_eq!(
            field_with_tag(&raw, &fields, "<zqab x=1>").as_deref(),
            Some("$.content")
        );
        let escaped = resp(r#"{"content":"<p>Banner: &lt;zqab x=1&gt;</p>"}"#);
        assert!(field_with_tag(&escaped, &fields, "<zqab x=1>").is_none());
        let own_field = resp(r#"{"content":"<p>Banner</p>","banner":"<zqab x=1>"}"#);
        assert!(field_with_tag(&own_field, &fields, "<zqab x=1>").is_none());
    }

    #[test]
    fn the_path_segment_goes_before_the_query() {
        let r = "GET /cx/banner/view?banner=x HTTP/1.1\r\nHost: a\r\n\r\n";
        assert_eq!(
            with_path_segment(r, "zqx").unwrap(),
            "GET /cx/banner/view/zqx?banner=x HTTP/1.1\r\nHost: a\r\n\r\n"
        );
    }
}
