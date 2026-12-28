//! XML external entity injection that shows nothing in the answer (#2215):
//! the parser is made to fetch a name of the Collaborator server. It finds
//! what reading a file cannot: a parser that returns no entity values, or
//! that was told to load no external entities and still loads parameter
//! entities or the document's DTD. Nothing is read from the server.

use super::*;

/// The Collaborator slot of each way, and how a report calls it.
pub(super) const WAYS: [(&str, XxeFetch, &str); 3] = [
    ("#xxe:parameter", XxeFetch::Parameter, "a parameter entity"),
    ("#xxe:general", XxeFetch::General, "an external entity"),
    ("#xxe:dtd", XxeFetch::Dtd, "an external DTD"),
];

/// The Collaborator slots for a request with these insertion points: one per
/// way when its body is XML.
pub(super) fn slots(
    points: &[InsertionPoint],
    config: &crate::scan_config::ScanConfig,
) -> Vec<String> {
    let xml = points.iter().any(|p| {
        matches!(
            p.kind,
            IpKind::XmlParam { .. } | IpKind::XmlTag { .. } | IpKind::XmlAttr { .. }
        )
    });
    if !xml
        || !config.check_enabled(XxeFileRead.id())
        || !config.issue_allowed(XxeFileRead.issue(), true)
    {
        return Vec::new();
    }
    WAYS.iter().map(|(slot, ..)| slot.to_string()).collect()
}

/// The report's text for a parser that looked up the name in `url`.
pub(super) fn fetch_issue(url: &str, called: &str) -> String {
    format!(
        "The document names the Collaborator address <b>{}</b> as {called}, and the XML parser of the application tried to load it. File contents did not come back in the response. An attacker can use such a parser to send requests from the server to internal systems and, with a DTD of their own, to read files from it. Switch off document type declarations in the parser, or at least external entities, parameter entities and external DTDs.",
        util::html_encode(url)
    )
}

/// Send the document once in each way there is a Collaborator name for.
/// `entity` is a name the document does not use.
pub(super) fn probe(cx: &ScanCtx, entity: &str) {
    for (slot, how, called) in WAYS {
        let Some((_, token, domain)) = (cx.oob.iter())
            .find(|(k, _, domain)| k == slot && named_vuln_checks::reachable(domain))
        else {
            continue;
        };
        if cx.stopped() {
            return;
        }
        let url = format!("http://{domain}/{entity}.dtd");
        let Some(document) = xxe_fetch_document(request_body(cx), how, entity, &url) else {
            continue;
        };
        let head = &cx.req.as_bytes()[..cx.parts.head_len.min(cx.req.len())];
        let request = xml_body_request(head, &document);
        let resp = cx.send(&request);
        cx.progress();
        let mut issue = mk_burp(
            XxeFileRead.issue(),
            "high",
            "Firm",
            &cx.entry,
            "(XML body)",
            fetch_issue(&url, called),
        )
        .with_evidence(vec![ScanEvidence::new(&request, resp.as_deref())]);
        issue.insertion_point = "XML body".into();
        cx.shared.oob.register(token.clone(), Some("DNS"), issue);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_document_names_the_url_in_each_way() {
        let build = |body: &str, how| xxe_fetch_document(body, how, "e", "http://c/e.dtd");
        let plain = "<?xml version=\"1.0\"?><r><a>1</a></r>";
        assert_eq!(
            build(plain, XxeFetch::Parameter).as_deref(),
            Some(
                "<?xml version=\"1.0\"?><!DOCTYPE foo [<!ENTITY % e SYSTEM \"http://c/e.dtd\">%e; ]><r><a>1</a></r>"
            )
        );
        assert_eq!(
            build(plain, XxeFetch::General).as_deref(),
            Some(
                "<?xml version=\"1.0\"?><!DOCTYPE foo [<!ENTITY e SYSTEM \"http://c/e.dtd\"> ]><r><a>1&e;</a></r>"
            )
        );
        assert_eq!(
            build(plain, XxeFetch::Dtd).as_deref(),
            Some("<?xml version=\"1.0\"?><!DOCTYPE foo SYSTEM \"http://c/e.dtd\"><r><a>1</a></r>")
        );
        // The declarations a document has stay, and stay the only ones.
        let own = "<!DOCTYPE r [<!ENTITY co \"x\">]><r>&co;</r>";
        assert_eq!(
            build(own, XxeFetch::Parameter).as_deref(),
            Some(
                "<!DOCTYPE r [<!ENTITY % e SYSTEM \"http://c/e.dtd\">%e;<!ENTITY co \"x\">]><r>&co;</r>"
            )
        );
        assert_eq!(build(own, XxeFetch::Dtd), None);
    }

    fn scan(content_type: &str, body: &str, answer: &'static str) -> (Arc<Shared>, Vec<String>) {
        crate::test_checks();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = seen.clone();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = super::super::tests::lab_serve(listener, move |_, _, raw| {
            log.lock().unwrap().push(raw.to_string());
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}",
                answer.len()
            )
        });
        let shared = crate::net::Shared::in_memory();
        let mut cfg = crate::scan_config::ScanConfig::default();
        for (id, ..) in crate::scan::check_catalogue() {
            if id != XxeFileRead.id() {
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
            "POST /import HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
        .into();
        let oob: Vec<_> = (crate::scan::oob_slots(&shared, &e.req_raw).into_iter())
            .filter(|slot| slot.starts_with("#xxe:"))
            .enumerate()
            .map(|(n, slot)| (slot, format!("tok{n}"), format!("tok{n}.oast.test")))
            .collect();
        crate::scan::start_active_scan(shared.clone(), e, &oob, &[]);
        shared.scan.wait_idle(None);
        let sent = (seen.lock().unwrap().iter())
            .filter(|raw| raw.contains("oast.test"))
            .cloned()
            .collect();
        (shared, sent)
    }

    #[test]
    fn a_parser_that_only_fetches_is_reported_when_it_looks_the_name_up() {
        let (shared, sent) = scan("application/xml", "<book><title>x</title></book>", "saved");
        assert_eq!(sent.len(), 3, "{sent:?}");
        let count = |shared: &Shared| {
            (shared.issues.lock().iter())
                .filter(|i| i.name == XxeFileRead.issue())
                .count()
        };
        assert_eq!(count(&shared), 0, "nothing before the lookup");
        let found = shared
            .oob
            .match_interactions(&[super::super::named_vuln_tests::lookup("tok0")]);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].name, XxeFileRead.issue());
        assert!(found[0].detail.contains("a parameter entity"));
        assert!(found[0].detail.contains("http://tok0.oast.test/"));
    }

    #[test]
    fn other_bodies_get_no_collaborator_document() {
        let (shared, sent) = scan("application/x-www-form-urlencoded", "title=x", "saved");
        assert!(sent.is_empty(), "{sent:?}");
        assert!(shared.oob.is_pending_empty());
    }
}
