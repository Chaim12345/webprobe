//! XML external entity injection in a value that is itself an XML document: a
//! form field, a JSON string, an uploaded file, a Base64 parameter such as a
//! SAML message. A request whose whole body is XML is left to
//! [`XxeFileRead`].

use super::xxe_collaborator::{WAYS, fetch_issue};
use super::*;

pub struct XxeInValue;

/// Whether `value` looks like an XML document or a piece of one.
fn is_document(value: &str) -> bool {
    let value = value.trim();
    value.len() > 3 && value.starts_with('<') && value.ends_with('>')
}

fn slot(way: usize) -> String {
    format!("xxe{way}")
}

/// The Collaborator slots of insertion point `idx`, one per way of fetching.
pub(super) fn slots(
    idx: usize,
    ip: &InsertionPoint,
    config: &crate::scan_config::ScanConfig,
) -> Vec<String> {
    if !check_applies(&XxeInValue, ip, config) || !is_document(&ip.decoded_value()) {
        return Vec::new();
    }
    (0..WAYS.len())
        .map(|way| format!("#{idx}:{}", slot(way)))
        .collect()
}

impl PointCheck for XxeInValue {
    fn id(&self) -> &'static str {
        "active.xxe-in-value"
    }
    fn issue(&self) -> &'static str {
        XxeFileRead.issue()
    }
    fn applies_to(&self, ip: &InsertionPoint) -> bool {
        match &ip.kind {
            // The whole body has a check of its own, and a name is no document.
            IpKind::EntireBody | IpKind::ParamName(_) | IpKind::XmlTag { .. } => false,
            IpKind::Query
            | IpKind::Body
            | IpKind::Json(_)
            | IpKind::GraphqlArg { .. }
            | IpKind::Multipart { .. }
            | IpKind::MultipartFilename { .. }
            | IpKind::Cookie
            | IpKind::Header
            | IpKind::PathFolder(_)
            | IpKind::PathFilename(_)
            | IpKind::XmlParam { .. }
            | IpKind::XmlAttr { .. }
            | IpKind::Base64 { .. } => true,
        }
    }
    fn server_side(&self) -> bool {
        true
    }
    fn run(&self, cx: &ScanCtx, st: &mut ScanState, pt: &mut PointRun) {
        let ip = pt.ip;
        let document = ip.decoded_value();
        if !is_document(&document) || cx.stopped() {
            return;
        }
        let entity = format!("xxe{}", rnd_letters(5).to_ascii_lowercase());
        let rec = Recorder::default();
        let send = |payload: &str| -> Option<String> {
            if cx.stopped() {
                return None;
            }
            let resp = rec.send(cx, payload, inject_payload(&cx.req, ip, payload).as_bytes())?;
            Some(String::from_utf8_lossy(status_body(&resp).1).into_owned())
        };
        if let Some(hit) = run_xxe_check(&document, &cx.baseline.body, &entity, send) {
            let sent = rec.since_last(&hit.payload);
            cx.report(vec![
                mk_point(
                    self.issue(),
                    "high",
                    "Firm",
                    &cx.entry,
                    ip,
                    format!(
                        "The value is an XML document. An external entity in it expanded {} content into the response (markers: {}); the same entity naming a file that does not exist did not.",
                        hit.file,
                        hit.markers.join(", ")
                    ),
                )
                .with_evidence(evidence([sent.first().cloned(), sent.last().cloned()])),
            ]);
            cx.progress();
            return;
        }
        for (way, (_, how, called)) in WAYS.iter().enumerate() {
            let Some((_, token, domain)) =
                oob_slot(&cx.oob, pt.idx, &ip.name, &slot(way), &mut st.oob_used)
            else {
                continue;
            };
            if !named_vuln_checks::reachable(domain) {
                continue;
            }
            if cx.stopped() {
                return;
            }
            let url = format!("http://{domain}/{entity}.dtd");
            let Some(payload) = xxe_fetch_document(&document, *how, &entity, &url) else {
                continue;
            };
            let request = inject_payload(&cx.req, ip, &payload);
            let resp = cx.send(request.as_bytes());
            let issue = mk_point(
                self.issue(),
                "high",
                "Firm",
                &cx.entry,
                ip,
                format!(
                    "The value is an XML document. {}",
                    fetch_issue(&url, called)
                ),
            )
            .with_evidence(vec![ScanEvidence::new(request.as_bytes(), resp.as_deref())]);
            cx.shared.oob.register(token.clone(), Some("DNS"), issue);
        }
        cx.progress();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;

    /// The application's view of a request: its body with Base64, JSON and
    /// URL encoding undone.
    fn document_of(raw: &str) -> String {
        let body = raw.split_once("\r\n\r\n").map_or("", |(_, b)| b);
        if let Some(json) = body.strip_prefix('{') {
            return json.replace("\\\"", "\"").replace("\\/", "/");
        }
        let value = util::url_decode(&body.replace('+', " "));
        let value = value.split_once('=').map_or("", |(_, v)| v);
        match base64::engine::general_purpose::STANDARD.decode(value) {
            Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
            Err(_) => value.to_string(),
        }
    }

    /// Audit one request against a parser that reads local files, or shows
    /// nothing. The documents that reached it, and the issues.
    fn scan(kind: &str, body: &str, shows: bool) -> (Arc<Shared>, Vec<String>) {
        crate::test_checks();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = seen.clone();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = super::super::tests::lab_serve(listener, move |_, _, raw| {
            let document = document_of(raw);
            let reads = shows && document.contains("SYSTEM \"file:///etc/passwd\"");
            log.lock().unwrap().push(document);
            let answer = if reads {
                "root:x:0:0:root:/root:/bin/sh\n"
            } else {
                "saved"
            };
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}",
                answer.len()
            )
        });
        let shared = crate::net::Shared::in_memory();
        let mut cfg = crate::scan_config::ScanConfig::default();
        for (id, ..) in crate::scan::check_catalogue() {
            if id != XxeInValue.id() {
                cfg.disabled_checks.insert(id.into());
            }
        }
        *crate::scan_config::shared_config(&shared).lock() = cfg;
        let mut e = HistEntry {
            method: "POST".into(),
            host: "127.0.0.1".into(),
            port,
            path: "/import".into(),
            ..Default::default()
        };
        e.req_raw = format!(
            "POST /import HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
        .into();
        let oob: Vec<_> = (crate::scan::oob_slots(&shared, &e.req_raw).into_iter())
            .filter(|slot| slot.contains(":xxe"))
            .enumerate()
            .map(|(n, slot)| (slot, format!("tok{n}"), format!("tok{n}.oast.test")))
            .collect();
        crate::scan::start_active_scan(shared.clone(), e, &oob, &[]);
        shared.scan.wait_idle(None);
        let sent = (seen.lock().unwrap().iter())
            .filter(|d| d.contains("<!DOCTYPE") || d.contains("<!ENTITY"))
            .cloned()
            .collect();
        (shared, sent)
    }

    const FORM: &str = "application/x-www-form-urlencoded";

    fn found(shared: &Shared) -> Vec<ScanIssue> {
        (shared.issues.lock().iter())
            .filter(|i| i.name == XxeFileRead.issue())
            .cloned()
            .collect()
    }

    #[test]
    fn a_document_in_a_value_reads_a_file() {
        let base64 = base64::engine::general_purpose::STANDARD
            .encode("<saml:Response xmlns:saml=\"s\"><Name>x</Name></saml:Response>");
        let base64 = format!("SAMLResponse={}", util::url_encode_key(&base64));
        for (kind, body) in [
            (
                FORM,
                "doc=%3Cbook%3E%3Ctitle%3Ex%3C%2Ftitle%3E%3C%2Fbook%3E",
            ),
            (
                "application/json",
                "{\"doc\":\"<book><title>x</title></book>\"}",
            ),
            (FORM, &base64),
        ] {
            let (shared, sent) = scan(kind, body, true);
            let issues = found(&shared);
            assert_eq!(issues.len(), 1, "{body}: {sent:?}");
            assert!(
                issues[0].detail.contains("/etc/passwd"),
                "{}",
                issues[0].detail
            );
            assert!(!issues[0].insertion_point.is_empty());
        }
    }

    #[test]
    fn a_parser_that_shows_nothing_is_found_by_its_lookup() {
        let (shared, sent) = scan(FORM, "doc=%3Cbook%3Ex%3C%2Fbook%3E", false);
        let fetches: Vec<_> = sent.iter().filter(|d| d.contains("oast.test")).collect();
        assert_eq!(fetches.len(), WAYS.len(), "{sent:?}");
        // The parameter entity arrives whole: its percent signs are data.
        assert!(
            fetches
                .iter()
                .any(|d| d.contains("<!ENTITY % xxe") && d.contains("\">%xxe")),
            "{fetches:?}"
        );
        assert!(found(&shared).is_empty(), "nothing before the lookup");
        let issues = shared
            .oob
            .match_interactions(&[super::super::named_vuln_tests::lookup("tok0")]);
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].name, XxeFileRead.issue());
    }

    #[test]
    fn other_values_get_no_document() {
        for body in ["doc=book", "doc=%3C3", "doc=1+%3C+2"] {
            let (shared, sent) = scan(FORM, body, true);
            assert!(sent.is_empty(), "{body}: {sent:?}");
            assert!(shared.oob.is_pending_empty() && found(&shared).is_empty());
        }
    }
}
