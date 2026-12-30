/// R-13 (b) vertical slice: a page passing location.hash into
/// document.write is DOM-based XSS; a page that never touches the
/// hash is not. Skipped when no Chromium is available.
#[test]
fn dom_xss_hash_slice_against_a_live_lab() {
    crate::test_checks();
    if crate::crawl::chromium_binary().is_none() {
        return;
    }
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, |_method, path, _raw| {
        let body = if path.starts_with("/xss") {
            "<html><body><script>document.write('<p>' + location.hash.slice(1) + '</p>');</script></body></html>"
        } else {
            "<html><body><p>hello</p></body></html>"
        };
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    let host = format!("127.0.0.1:{port}");
    let got = lab_scan(
        port,
        &["active.dom-xss"],
        "GET",
        "/xss",
        format!("GET /xss HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert!(
        got.iter()
            .any(|(n, s, c)| n == "Cross-site scripting (DOM-based)" && s == "high" && c == "Firm"),
        "{got:?}"
    );
    let got = lab_scan(
        port,
        &["active.dom-xss"],
        "GET",
        "/benign",
        format!("GET /benign HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert!(
        !got.iter()
            .any(|(n, ..)| n == "Cross-site scripting (DOM-based)"),
        "{got:?}"
    );
}

/// #1862: the wrapped `RegExp` has the static members of the real one, so a
/// page script that uses them reaches its sink. Skipped when no Chromium is
/// available.
#[test]
fn a_page_that_uses_regexp_statics_is_analysed_against_a_live_lab() {
    crate::test_checks();
    if crate::crawl::chromium_binary().is_none() {
        return;
    }
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, |_method, _path, _raw| {
        let body = "<html><body><script>\
            /(\\w+)=(\\d+)/.test('key=12');\
            var seen = RegExp.$1.toUpperCase() + RegExp.lastMatch.length;\
            RegExp.input = 'set';\
            class Tagged extends RegExp { tag() { return this.source; } }\
            Tagged.count = 1;\
            var same = /a/;\
            if (seen === 'KEY6' && RegExp.input === 'set' && RegExp[Symbol.species]\
                && new Tagged('b').tag() === 'b' && Tagged[Symbol.species] === Tagged\
                && RegExp.count === undefined && RegExp(same) === same\
                && new RegExp('c') instanceof RegExp && /d/ instanceof RegExp) {\
              document.write('<p>' + location.hash.slice(1) + '</p>');\
            }</script></body></html>";
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    let got = lab_scan(
        port,
        &["active.dom-xss"],
        "GET",
        "/statics",
        format!("GET /statics HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
    );
    assert!(
        got.iter()
            .any(|(n, ..)| n == "Cross-site scripting (DOM-based)"),
        "{got:?}"
    );
}

/// R-13 batch 1: the JavaScript-injection, open-redirection and
/// cookie-manipulation DOM families against live lab pages driven by a
/// real browser. Skipped when no Chromium is available.
#[test]
fn dom_families_batch1_against_a_live_lab() {
    crate::test_checks();
    if crate::crawl::chromium_binary().is_none() {
        return;
    }
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, |_method, path, _raw| {
        let body = if path.starts_with("/js-inj") {
            "<html><body><script>eval(location.hash.slice(1));</script></body></html>"
        } else if path.starts_with("/openredir") {
            "<html><body><script>window.open(location.hash.slice(1));</script></body></html>"
        } else if path.starts_with("/cookie") {
            "<html><body><script>document.cookie = 'x=' + location.hash.slice(1);</script></body></html>"
        } else {
            "<html><body><p>hello</p></body></html>"
        };
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    let host = format!("127.0.0.1:{port}");
    let expect = [
        (
            "/js-inj",
            "active.dom-javascript-injection",
            "JavaScript injection (DOM-based)",
            "high",
            "Firm",
        ),
        (
            "/openredir",
            "active.dom-open-redirection",
            "Open redirection (DOM-based)",
            "low",
            "Tentative",
        ),
        (
            "/cookie",
            "active.dom-cookie-manipulation",
            "Cookie manipulation (DOM-based)",
            "low",
            "Firm",
        ),
    ];
    for (page, id, name, sev, conf) in expect {
        let got = lab_scan(
            port,
            &[id],
            "GET",
            page,
            format!("GET {page} HTTP/1.1\r\nHost: {host}\r\n\r\n"),
        );
        assert!(
            got.iter()
                .any(|(n, s, c)| n == name && s == sev && c == conf),
            "{name}: {got:?}"
        );
    }
    // A benign page reports none of the three.
    let got = lab_scan(
        port,
        &[
            "active.dom-javascript-injection",
            "active.dom-open-redirection",
            "active.dom-cookie-manipulation",
        ],
        "GET",
        "/benign2",
        format!("GET /benign2 HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert!(got.is_empty(), "{got:?}");
}

/// R-13 batch 2: the storage, JSON-injection, XPath-injection and
/// document-domain DOM families against live lab pages driven by a
/// real browser. Skipped when no Chromium is available.
#[test]
fn dom_families_batch2_against_a_live_lab() {
    crate::test_checks();
    if crate::crawl::chromium_binary().is_none() {
        return;
    }
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, |_method, path, _raw| {
        let body = if path.starts_with("/storage") {
            "<html><body><script>localStorage.setItem('k', location.hash.slice(1));</script></body></html>"
        } else if path.starts_with("/json") {
            "<html><body><script>JSON.parse(location.hash.slice(1));</script></body></html>"
        } else if path.starts_with("/xpath") {
            "<html><body><script>document.evaluate(location.hash.slice(1), document, null, 0, null);</script></body></html>"
        } else if path.starts_with("/domain") {
            "<html><body><script>document.domain = location.hash.slice(1);</script></body></html>"
        } else {
            "<html><body><p>hello</p></body></html>"
        };
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    let host = format!("127.0.0.1:{port}");
    let expect = [
        (
            "/storage",
            "active.dom-storage-manipulation",
            "HTML5 storage manipulation (DOM-based)",
            "info",
            "Firm",
        ),
        (
            "/json",
            "active.dom-json-injection",
            "Client-side JSON injection (DOM-based)",
            "low",
            "Firm",
        ),
        (
            "/xpath",
            "active.dom-xpath-injection",
            "Client-side XPath injection (DOM-based)",
            "low",
            "Firm",
        ),
        (
            "/domain",
            "active.dom-document-domain",
            "Document domain manipulation (DOM-based)",
            "medium",
            "Firm",
        ),
    ];
    for (page, id, name, sev, conf) in expect {
        let got = lab_scan(
            port,
            &[id],
            "GET",
            page,
            format!("GET {page} HTTP/1.1\r\nHost: {host}\r\n\r\n"),
        );
        assert!(
            got.iter()
                .any(|(n, s, c)| n == name && s == sev && c == conf),
            "{name}: {got:?}"
        );
    }
    let got = lab_scan(
        port,
        &[
            "active.dom-storage-manipulation",
            "active.dom-json-injection",
            "active.dom-xpath-injection",
            "active.dom-document-domain",
        ],
        "GET",
        "/benign3",
        format!("GET /benign3 HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert!(got.is_empty(), "{got:?}");
}

use super::*;

#[test]
fn react2shell_requires_the_specific_marker() {
    assert!(react2shell_hit("500", r#"...E{"digest":"abc"}..."#));
    // generic error words alone are just an error page, not React2Shell
    assert!(!react2shell_hit("500", "Error: invalid digest supplied"));
    assert!(!react2shell_hit("200", r#"E{"digest":"abc"}"#));
}

fn xpath_response(body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

#[test]
fn xpath_boolean_detection_requires_a_repeated_true_false_difference() {
    let baseline = xpath_response("baseline");
    let found = xpath_boolean_detection(
        Some(&baseline),
        webprobe_variations::Accuracy::Normal,
        "1",
        &xpath_boolean_pairs("1", false),
        |payload| {
            let truth = (payload.contains("true()") && !payload.contains("not(true())"))
                || payload.contains("not(false())");
            let body = if truth { "allowed" } else { "denied" };
            Some(xpath_response(body))
        },
    );
    assert!(found.is_some());
    let absent = xpath_boolean_detection(
        Some(&baseline),
        webprobe_variations::Accuracy::Normal,
        "1",
        &xpath_boolean_pairs("1", false),
        |_| Some(xpath_response("same")),
    );
    assert!(absent.is_none());
    let reflected = xpath_boolean_detection(
        Some(&baseline),
        webprobe_variations::Accuracy::Normal,
        "1",
        &xpath_boolean_pairs("1", false),
        |payload| Some(xpath_response(&format!("echo {payload}"))),
    );
    assert!(
        reflected.is_none(),
        "payload reflection alone is not an XPath vulnerability: {reflected:?}"
    );
    // An endpoint that answers with a digest of its input tells any two
    // values apart, true()/false() included.
    let hashed = xpath_boolean_detection(
        Some(&baseline),
        webprobe_variations::Accuracy::Normal,
        "1",
        &xpath_boolean_pairs("1", false),
        |payload| {
            let h = payload
                .bytes()
                .fold(7u64, |h, b| h.wrapping_mul(31).wrapping_add(b as u64));
            Some(xpath_response(&format!("digest {h:016x}")))
        },
    );
    assert!(
        hashed.is_none(),
        "a digest of the input is not XPath: {hashed:?}"
    );
    // Another check's PUT has made a page of the false payload.
    let stored = xpath_boolean_detection(
        Some(&baseline),
        webprobe_variations::Accuracy::Normal,
        "1",
        &xpath_boolean_pairs("1", false),
        |payload| {
            let known = payload.contains("and false()");
            Some(xpath_response(if known { "a note" } else { "none" }))
        },
    );
    assert!(stored.is_none(), "a stored page is not XPath: {stored:?}");
}

/// The registries are the run order; reordering changes which duplicate
/// is reported first and must be deliberate.
#[test]
fn registry_order_is_pinned() {
    let points: Vec<&str> = POINT_CHECKS.iter().map(|c| c.id()).collect();
    assert_eq!(
        points,
        [
            "active.regular-expression-dos",
            "active.server-side-js-expression",
            "active.light-probes",
            "active.external-interaction",
            "active.os-command-injection",
            "active.os-command-injection-time",
            "active.file-path-traversal",
            "active.link-manipulation",
            "active.css-injection",
            "active.client-side-hpp",
            "active.form-action-hijacking",
            "active.file-path-manipulation",
            "active.ssi-injection",
            "active.server-side-template-injection",
            "active.xss-reflected",
            "active.client-side-template-injection",
            "active.php-code-injection",
            "active.input-returned-reflected",
            "active.suspicious-input-transformation",
            "active.http-response-header-injection",
            "active.open-redirection",
            "active.sql-injection-error",
            "active.sql-injection-boolean",
            "active.sql-injection-time",
            "active.code-injection-time",
            "active.server-side-js-injection",
            "active.xml-injection-collaborator",
            "active.xml-injection-error",
            "active.ldap-injection",
            "active.smtp-header-injection",
            "active.stored-echo",
            "active.jwt",
            "active.expression-language-injection",
            "active.xpath-injection",
            "active.static-js-reflected",
            "active.weak-crypto-of-input",
            "active.nosql-injection",
            "active.insecure-deserialization",
            "active.server-side-parameter-pollution",
            "active.llm-prompt-injection",
            "active.code-eval-echo",
            "active.json-markup-xss",
            "active.ssrf-in-band",
            "active.xxe-in-value",
            "active.xml-entity-expansion-in-value",
            "active.markdown-link-xss",
        ]
    );
    // Stage A4 (burp.Zwp6) runs once per stored-input pair.
    assert_eq!(
        STORED_CHECKS.iter().map(|c| c.id()).collect::<Vec<_>>(),
        [
            "active.link-manipulation-stored",
            "active.css-injection-stored",
            "active.client-side-hpp-stored",
            "active.form-action-hijacking-stored",
            "active.open-redirection-stored",
            "active.xss-stored",
            "active.sql-injection-second-order",
            "active.suspicious-input-transformation-stored",
            "active.static-js-stored",
            "active.server-side-template-injection-stored",
            "active.markdown-link-xss-stored",
        ]
    );
    let requests: Vec<(&str, Scope, Option<&str>)> = REQUEST_CHECKS
        .iter()
        .map(|c| (c.id(), c.scope(), c.group()))
        .collect();
    assert_eq!(
        requests,
        [
            ("active.dom-xss", Scope::Request, Some(BURP_GROUP)),
            (
                "active.dom-javascript-injection",
                Scope::Request,
                Some(BURP_GROUP)
            ),
            (
                "active.dom-open-redirection",
                Scope::Request,
                Some(BURP_GROUP)
            ),
            (
                "active.dom-cookie-manipulation",
                Scope::Request,
                Some(BURP_GROUP)
            ),
            (
                "active.dom-data-manipulation",
                Scope::Request,
                Some(BURP_GROUP)
            ),
            (
                "active.dom-link-manipulation",
                Scope::Request,
                Some(BURP_GROUP)
            ),
            (
                "active.dom-websocket-poisoning",
                Scope::Request,
                Some(BURP_GROUP)
            ),
            ("active.dom-dos", Scope::Request, Some(BURP_GROUP)),
            (
                "active.dom-ajax-header-manipulation",
                Scope::Request,
                Some(BURP_GROUP)
            ),
            (
                "active.dom-storage-manipulation",
                Scope::Request,
                Some(BURP_GROUP)
            ),
            (
                "active.dom-web-message-manipulation",
                Scope::Request,
                Some(BURP_GROUP)
            ),
            (
                "active.dom-json-injection",
                Scope::Request,
                Some(BURP_GROUP)
            ),
            (
                "active.dom-local-file-path",
                Scope::Request,
                Some(BURP_GROUP)
            ),
            (
                "active.dom-xpath-injection",
                Scope::Request,
                Some(BURP_GROUP)
            ),
            (
                "active.dom-document-domain",
                Scope::Request,
                Some(BURP_GROUP)
            ),
            (
                "active.dom-prototype-pollution",
                Scope::Request,
                Some(BURP_GROUP)
            ),
            ("active.cors", Scope::Request, Some(BURP_GROUP)),
            (
                "active.path-relative-style-sheet-import",
                Scope::Request,
                Some(BURP_GROUP)
            ),
            ("active.http-trace-enabled", Scope::Host, Some(BURP_GROUP)),
            ("active.robots-txt", Scope::Host, Some(BURP_GROUP)),
            ("active.react2shell", Scope::Host, Some(BURP_GROUP)),
            ("active.tls-certificate", Scope::Host, Some(BURP_GROUP)),
            ("active.openapi-definition", Scope::Host, Some(BURP_GROUP)),
            (
                "active.flash-cross-domain-policy",
                Scope::Host,
                Some(BURP_GROUP)
            ),
            (
                "active.silverlight-cross-domain-policy",
                Scope::Host,
                Some(BURP_GROUP)
            ),
            ("active.collaborator-everywhere", Scope::Host, None),
            (
                "active.server-trace-echo",
                Scope::Request,
                Some(SERVER_GROUP)
            ),
            (
                "active.server-options-methods",
                Scope::Request,
                Some(SERVER_GROUP)
            ),
            ("active.header-manipulation", Scope::Request, None),
            ("active.xxe-file-read", Scope::Request, None),
            (
                "active.xml-entity-expansion",
                Scope::Request,
                Some(BURP_GROUP)
            ),
            ("active.csrf", Scope::Request, None),
            ("active.http-put-enabled", Scope::Host, None),
            ("active.aspnet-tracing", Scope::Host, None),
            ("active.aspnet-debugging", Scope::Host, None),
            ("active.hidden-http2", Scope::Host, None),
            ("active.request-smuggling-timeout", Scope::Host, None),
            ("active.jwk-set-disclosed", Scope::Host, None),
            ("active.graphql-introspection", Scope::Request, None),
            ("active.graphql-suggestions", Scope::Request, None),
            ("active.graphql-content-type", Scope::Request, None),
            ("active.spoofable-client-ip", Scope::Request, None),
            ("active.broken-access-control", Scope::Request, None),
            ("active.referer-dependent-response", Scope::Request, None),
            ("active.user-agent-dependent-response", Scope::Request, None),
            ("active.backup-file", Scope::Request, None),
            ("active.graphql-endpoint-discovered", Scope::Host, None),
            ("active.web-cache-poisoning", Scope::Request, None),
            ("active.web-cache-poisoning-unkeyed", Scope::Request, None),
            ("active.web-cache-deception", Scope::Request, None),
            ("active.client-side-desync", Scope::Host, None),
            ("active.grpc-sql-injection", Scope::Request, None),
            ("active.host-header-injection", Scope::Request, None),
            ("active.spoofed-ip-access-bypass", Scope::Request, None),
            ("active.username-enumeration", Scope::Request, None),
            ("active.jwt-handling", Scope::Request, None),
            ("active.client-ip-header-shown", Scope::Request, None),
            ("active.oauth-authorization", Scope::Request, None),
            ("active.password-reset-request", Scope::Request, None),
            ("active.password-reset-flow", Scope::Request, None),
            ("active.session-management", Scope::Request, None),
            ("active.idor", Scope::Request, None),
            ("active.forged-client-state", Scope::Request, None),
            (
                "active.server-side-prototype-pollution",
                Scope::Request,
                None
            ),
            ("active.race-condition", Scope::Request, None),
            ("active.graphql-batching", Scope::Request, None),
            ("active.graphql-depth", Scope::Request, None),
            ("active.graphql-debug", Scope::Request, None),
            ("active.cswsh", Scope::Request, None),
            ("active.auth-rate-limit", Scope::Request, None),
            ("active.mass-assignment", Scope::Request, None),
            ("active.uploaded-file", Scope::Request, None),
            ("active.tls-deprecated-protocol", Scope::Host, None),
            ("active.api-auth-not-enforced", Scope::Request, None),
            ("active.api-old-version", Scope::Request, None),
            ("active.dom-template-injection", Scope::Request, None),
            ("active.shellshock", Scope::Request, None),
            ("active.log4shell", Scope::Request, None),
            ("active.struts-content-type", Scope::Request, None),
            ("active.jsonp-callback", Scope::Request, None),
        ]
    );
    let mut ids: Vec<&str> = points
        .iter()
        .copied()
        .chain(requests.iter().map(|r| r.0))
        .collect();
    ids.sort();
    ids.dedup();
    assert_eq!(
        ids.len(),
        POINT_CHECKS.len() + REQUEST_CHECKS.len(),
        "ids must be unique"
    );
}

/// AR-10 / F14: every check kind exposes the same metadata record, and a
/// check id is unique across all four registries (the scan configuration
/// switches and exports key on it).
#[test]
fn every_check_kind_exposes_one_meta_record() {
    fn record(ids: &mut std::collections::BTreeSet<&'static str>, m: CheckMeta) {
        assert!(!m.id.is_empty());
        assert!(!m.issue.is_empty());
        assert!(
            ids.insert(m.id),
            "duplicate check id {} across registries",
            m.id
        );
    }
    let mut ids = std::collections::BTreeSet::new();
    for c in POINT_CHECKS {
        record(&mut ids, c.meta());
    }
    for c in REQUEST_CHECKS {
        record(&mut ids, c.meta());
    }
    for c in STORED_CHECKS {
        record(&mut ids, c.meta());
    }
    for c in crate::scan::passive_checks::PASSIVE_CHECKS {
        let m = c.meta();
        assert!(m.severity.is_some(), "{} needs a severity", m.id);
        assert!(m.confidence.is_some(), "{} needs a confidence", m.id);
        record(&mut ids, m);
    }
    assert!(ids.contains("active.xss-reflected"));
    assert!(ids.contains("passive.hsts-missing"));
}

/// A check that ports a Burp check names Burp's issue, so its issues
/// get Burp's type id; WebProbe's own probes name theirs and get 0.
#[test]
fn check_issue_names_resolve_to_burp_types() {
    let own = [
        "active.light-probes",
        "active.stored-echo",
        "active.server-trace-echo",
        "active.server-options-methods",
        "active.header-manipulation",
        "active.weak-crypto-of-input",
        "active.host-header-injection",
        "active.nosql-injection",
        "active.spoofed-ip-access-bypass",
        "active.insecure-deserialization",
        "active.username-enumeration",
        "active.server-side-parameter-pollution",
        "active.jwt-handling",
        "active.oauth-authorization",
        "active.password-reset-request",
        "active.password-reset-flow",
        "active.session-management",
        "active.idor",
        "active.llm-prompt-injection",
        "active.forged-client-state",
        "active.server-side-prototype-pollution",
        "active.race-condition",
        "active.graphql-batching",
        "active.graphql-depth",
        "active.graphql-debug",
        "active.cswsh",
        "active.auth-rate-limit",
        "active.api-auth-not-enforced",
        "active.api-old-version",
        "active.tls-deprecated-protocol",
        "active.ssrf-in-band",
        "active.shellshock",
        "active.log4shell",
        "active.struts-content-type",
        "active.jsonp-callback",
        "active.regular-expression-dos",
    ];
    let issues = POINT_CHECKS
        .iter()
        .map(|c| (c.id(), c.issue()))
        .chain(REQUEST_CHECKS.iter().map(|c| (c.id(), c.issue())));
    for (id, issue) in issues {
        assert_eq!(
            issue_type_id(issue) == 0,
            own.contains(&id),
            "{id}: {issue}"
        );
    }
}

#[test]
fn every_burp_issue_name_has_a_type() {
    for name in KB_ISSUE_NAMES.lines() {
        assert_ne!(issue_type_id(name), 0, "{name}");
    }
    assert_eq!(
        webprobe_support::issues::KB_ISSUE_TYPES.len(),
        KB_ISSUE_NAMES.lines().count()
    );
    assert_eq!(issue_type_id("SQL injection"), 0x0010_0200);
    // The four generated types (burp.Zcot and the KnowledgeBase file names).
    assert_eq!(issue_type_id("Extension generated issue"), 0x0800_0000);
    assert_eq!(issue_type_id("Manually generated issue"), 0x0800_8000);
    assert_eq!(issue_type_id("BCheck generated issue"), 0x0900_0000);
    assert_eq!(issue_type_id("Bambda generated issue"), 0x0900_8000);
    // No two names share a type.
    let mut ids: Vec<u64> = webprobe_support::issues::KB_ISSUE_TYPES
        .iter()
        .map(|(_, id)| *id)
        .collect();
    ids.sort_unstable();
    let total = ids.len();
    ids.dedup();
    assert_eq!(ids.len(), total, "two issue names share a type id");
    // An issue an extension reports is filed under the extension type,
    // whatever its name, even a name Burp's own scanner uses.
    for name in ["My custom finding", "SQL injection"] {
        let i = crate::ext_host::issue_of(
            &serde_json::json!({"name": name, "baseUrl": "https://example.com/a", "severity": "HIGH"}),
            "Ext",
        );
        assert_eq!((i.name.as_str(), i.type_id), (name, 0x0800_0000));
    }
    assert_eq!(
        issue_type_id("External service interaction (DNS)"),
        3_146_240
    );
    assert_eq!(
        issue_type_id("Active probe: TRACE method enabled (cross-site tracing)"),
        0
    );
    use webprobe_analysis::burp_checks::CorsKind;
    for k in [
        CorsKind::Generic,
        CorsKind::Arbitrary,
        CorsKind::Subdomains,
        CorsKind::Unencrypted,
    ] {
        assert_ne!(issue_type_id(k.kb_name()), 0, "{}", k.kb_name());
    }
}

/// A server whose pages redirect as `to` says, and the paths it was asked for.
fn redirecting_lab(
    to: impl Fn(&str) -> Option<&'static str> + Send + Sync + 'static,
) -> (
    u16,
    std::sync::Arc<webprobe_support::sync::Mutex<Vec<String>>>,
) {
    let seen = std::sync::Arc::new(webprobe_support::sync::Mutex::new(Vec::new()));
    let log = seen.clone();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, move |_method, path, _raw| {
        log.lock().push(path.to_string());
        match to(path) {
            Some(location) => format!(
                "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            ),
            None => "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".into(),
        }
    });
    (port, seen)
}

/// #1858: a check's redirects reach the page the site sent it to, each
/// resolved against the request that was redirected.
#[test]
fn a_check_follows_redirects_as_a_browser_does() {
    let (port, seen) = redirecting_lab(|path| match path {
        "/a/page" => Some("?step=2"),
        "/a/page?step=2" => Some("../b/./c#top"),
        "/b/c" => Some("//other.test/x"),
        _ => None,
    });
    let cx = timing_gate_tests::ctx(&crate::net::Shared::in_memory(), port);
    let chain = cx.send_following(&format!(
        "GET /a/page HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
    ));
    assert_eq!(chain.len(), 3);
    assert_eq!(*seen.lock(), ["/a/page", "/a/page?step=2", "/b/c"]);
}

/// #1858: the PHP check's second redirect is relative to the first one's
/// page, not to the upload form.
#[test]
fn the_php_check_follows_a_chain_of_relative_redirects() {
    crate::test_checks();
    let (port, seen) = redirecting_lab(|path| match path {
        "/form/upload" => Some("/files/list"),
        "/files/list" => Some("?new=1"),
        "/files/list?new=1" => Some("last"),
        _ => None,
    });
    let body = "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\nhi\r\n--b--\r\n";
    let issues = lab_scan(
        port,
        &["active.php-code-injection"],
        "POST",
        "/form/upload",
        format!(
            "POST /form/upload HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: multipart/form-data; boundary=b\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ),
    );
    assert!(issues.is_empty(), "{issues:?}");
    let seen = seen.lock();
    assert!(
        seen.ends_with(&[
            "/files/list".into(),
            "/files/list?new=1".into(),
            "/files/last".into()
        ]),
        "{seen:?}"
    );
}

#[test]
fn kind_applicability() {
    let pt = |kind: IpKind| InsertionPoint::new(kind, "x", "v");
    let multipart_file = pt(IpKind::Multipart {
        index: 0,
        filename: Some("a.txt".into()),
    });
    let multipart_plain = pt(IpKind::Multipart {
        index: 0,
        filename: None,
    });
    assert!(PhpCodeInjection.applies_to(&multipart_file));
    assert!(!PhpCodeInjection.applies_to(&multipart_plain));
    assert!(!PhpCodeInjection.applies_to(&pt(IpKind::Query)));
    assert!(!XmlInjectionError.applies_to(&pt(IpKind::Header)));
    assert!(XmlInjectionError.applies_to(&pt(IpKind::Cookie)));
}

#[test]
fn point_rules_follow_the_burp_check_classes() {
    let pt = |kind: IpKind, name: &str, value: &str| InsertionPoint::new(kind, name, value);
    let ua = pt(IpKind::Header, "User-Agent", "Mozilla");
    let referer = pt(IpKind::Header, "Referer", "https://h/");
    let xff = pt(IpKind::Header, "X-Forwarded-For", "1.2.3.4");
    let folder = pt(IpKind::PathFolder(0), "URL path folder 1", "api");
    // burp.Zexx / Zgcg: no URL path folders, no User-Agent or Referer.
    for c in [&SsiInjection as &dyn PointCheck, &SmtpHeaderInjection] {
        assert!(
            !c.applies_to(&ua) && !c.applies_to(&referer) && !c.applies_to(&folder),
            "{}",
            c.id()
        );
        assert!(c.applies_to(&xff), "{}", c.id());
    }
    // burp.Zibp.ZZ (Zp3a): no headers at all.
    for c in [&PathTraversal as &dyn PointCheck, &FilePathManipulation] {
        assert!(!c.applies_to(&xff), "{}", c.id());
    }
    assert!(PathTraversal.applies_to(&folder));
    // burp.Zp3a.Zw: file path manipulation never on URL path points nor
    // on an http(s) URL value.
    assert!(
        !FilePathManipulation.applies_to(&folder)
            && !FilePathManipulation.applies_to(&pt(
                IpKind::PathFilename(1),
                "URL path filename",
                "styles.css"
            ))
    );
    assert!(
        !FilePathManipulation.applies_to(&pt(IpKind::Query, "f", "https://x/a.txt"))
            && FilePathManipulation.applies_to(&pt(IpKind::Query, "f", "a/b.txt"))
    );
    // burp.Zxfo: no folders, no User-Agent; Zibp.ZU: no true / false values.
    assert!(
        !ExternalInteraction.applies_to(&ua)
            && !ExternalInteraction.applies_to(&folder)
            && ExternalInteraction.applies_to(&referer)
    );
    assert!(
        !ExternalInteraction.applies_to(&pt(IpKind::Query, "f", "TRUE"))
            && !ExternalInteraction.applies_to(&pt(IpKind::Query, "f", "a\u{2}b"))
    );
    // burp.Zx8l: no true / false values (the query value is decoded first).
    assert!(
        !OsCommandInjection.applies_to(&pt(IpKind::Query, "f", "%66alse"))
            && OsCommandInjection.applies_to(&pt(IpKind::Query, "f", "1"))
    );
}

#[test]
fn recorder_picks_probe_and_control() {
    let r = Recorder::default();
    r.note("a", b"GET /a", Some(&b"HTTP/1.1 200 OK\r\n\r\nA"[..]));
    r.note("b", b"GET /b", Some(&b"HTTP/1.1 200 OK\r\n\r\nB"[..]));
    r.note("a", b"GET /a2", None);
    r.note("c", b"GET /c", Some(&b"HTTP/1.1 404 Not Found\r\n\r\n"[..]));
    assert_eq!(&*r.last("a").unwrap().request, b"GET /a2");
    assert_eq!(&*r.next_after("a").unwrap().request, b"GET /c");
    assert!(r.next_after("c").is_none());
    assert!(r.last("zz").is_none());
    assert_eq!(r.since_last("b").len(), 3);
}

/// R-10 batch 1 host checks against a live lab: PUT store/retrieve,
/// trace.axd with the tracecontent span, DEBUG with the 500 marker.
#[test]
fn r10_host_checks_against_a_live_lab() {
    crate::test_checks();
    use std::io::{Read, Write};
    use std::sync::Arc;
    use webprobe_support::sync::Mutex;
    let files: Arc<Mutex<std::collections::HashMap<String, Vec<u8>>>> =
        Arc::new(Mutex::new(std::collections::HashMap::new()));
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let files_t = files.clone();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            let files = files_t.clone();
            std::thread::spawn(move || {
                let mut s = s;
                let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                let mut raw = Vec::new();
                let mut buf = [0u8; 8192];
                loop {
                    let n = s.read(&mut buf).unwrap_or(0);
                    raw.extend_from_slice(&buf[..n]);
                    let done = String::from_utf8_lossy(&raw)
                        .find("\r\n\r\n")
                        .is_some_and(|h| {
                            let cl = String::from_utf8_lossy(&raw[..h])
                                .lines()
                                .find_map(|l| {
                                    l.to_ascii_lowercase()
                                        .strip_prefix("content-length:")
                                        .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                                })
                                .unwrap_or(0);
                            raw.len() >= h + 4 + cl
                        });
                    if n == 0 || done {
                        break;
                    }
                }
                let text = String::from_utf8_lossy(&raw).to_string();
                let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
                let method = head.split_whitespace().next().unwrap_or("").to_string();
                let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                let resp = if method == "PUT" {
                    files.lock().insert(path, body.as_bytes().to_vec());
                    "HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string()
                } else if method == "GET" && path == "/trace.axd" {
                    let b = "<html><body><span class=\"tracecontent\">trace</span></body></html>";
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                        b.len()
                    )
                } else if method == "DEBUG" {
                    let b = "DebugSessionID corrupted or not provided.";
                    format!(
                        "HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                        b.len()
                    )
                } else if method == "GET" {
                    match files.lock().get(&path) {
                        Some(b) => format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", b.len(), String::from_utf8_lossy(b)),
                        None => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
                    }
                } else {
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string()
                };
                let _ = s.write_all(resp.as_bytes());
            });
        }
    });
    let shared = crate::net::Shared::new();
    let host = format!("127.0.0.1:{port}");
    // Only the three checks under test run.
    let mut cfg = crate::scan_config::ScanConfig {
        write_methods: true,
        ..Default::default()
    };
    let keep = [
        "active.http-put-enabled",
        "active.aspnet-tracing",
        "active.aspnet-debugging",
    ];
    for (id, ..) in crate::scan::check_catalogue() {
        if !keep.contains(&id) {
            cfg.disabled_checks.insert(id.into());
        }
    }
    *crate::scan_config::shared_config(&shared).lock() = cfg;
    let mut e = crate::net::HistEntry {
        method: "GET".into(),
        host: "127.0.0.1".into(),
        port,
        path: "/".into(),
        ..Default::default()
    };
    e.req_raw = format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n")
        .into_bytes()
        .into();
    crate::scan::start_active_scan(shared.clone(), e, &[], &[]);
    let t0 = std::time::Instant::now();
    while shared.scan.is_busy() && t0.elapsed() < std::time::Duration::from_secs(60) {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(!shared.scan.is_busy(), "scan did not finish");
    let issues = shared.issues.lock();
    let got: Vec<(&str, &str, &str)> = issues
        .iter()
        .map(|i| (i.name.as_str(), i.sev.as_str(), i.confidence.as_str()))
        .collect();
    assert!(
        got.contains(&("HTTP PUT method is enabled", "high", "Certain")),
        "{got:?}"
    );
    assert!(
        got.contains(&("ASP.NET tracing enabled", "high", "Certain")),
        "{got:?}"
    );
    assert!(
        got.contains(&("ASP.NET debugging enabled", "medium", "Firm")),
        "{got:?}"
    );
}

/// burp.Zwws / Zw8f: what counts as a JWK Set and as private material.
#[test]
fn jwk_set_private_material_follows_burp() {
    let f = |s: &str| jwk_set_private_material(s.as_bytes());
    // A public RSA key and a public EC key: a set, nothing private.
    assert_eq!(
        f(
            r#"{"keys":[{"kty":"RSA","n":"abc","e":"AQAB"},{"kty":"EC","crv":"P-256","x":"1","y":"2"}]}"#
        ),
        Some(vec![])
    );
    // Private members per key type; non-string members do not count.
    assert_eq!(
        f(
            r#"{"keys":[{"kty":"RSA","d":"D","p":"P","q":"Q","dp":"DP","dq":"DQ","qi":"QI","oth":["O1",2,"O3"]},{"kty":"oct","k":"K"},{"kty":"EC","d":"ED"},{"kty":"OKP","d":"OD"},{"kty":"oct","d":"not-private-for-oct"},{"kty":"RSA","d":5}]}"#
        ),
        Some(
            ["D", "P", "Q", "DP", "DQ", "QI", "O1", "O3", "K", "ED", "OD"]
                .map(String::from)
                .to_vec()
        )
    );
    // Not a set: no keys member, an empty array, keys without a string kty,
    // a top-level array, text that is not JSON.
    for s in [
        r#"{"jwks_uri":"https://example.com/jwks.json"}"#,
        r#"{"keys":[]}"#,
        r#"{"keys":[{"kid":"1"},{"kty":7}]}"#,
        r#"[{"kty":"RSA"}]"#,
        "<html>not found</html>",
    ] {
        assert_eq!(f(s), None, "{s}");
    }
    // A non-object element ends the reading; the keys before it count.
    assert_eq!(
        f(r#"{"keys":[{"kty":"oct","k":"K"},"x",{"kty":"EC","d":"late"}]}"#),
        Some(vec!["K".to_string()])
    );
    assert_eq!(f(r#"{"keys":["x",{"kty":"oct","k":"K"}]}"#), None);
}

/// JWK Set disclosure against a live lab: a public set at one of Burp's
/// paths and a set with a private key at another; other paths answer 404.
#[test]
fn jwk_set_disclosed_against_a_live_lab() {
    crate::test_checks();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, |_method, path, _raw| {
        let body = match path {
            "/.well-known/jwks.json" => r#"{"keys":[{"kty":"RSA","n":"abc","e":"AQAB"}]}"#,
            "/id/keys" => r#"{"keys":[{"kty":"oct","k":"c2VjcmV0"}]}"#,
            _ => {
                return "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .into();
            }
        };
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    let shared = crate::net::Shared::new();
    let host = format!("127.0.0.1:{port}");
    let mut cfg = crate::scan_config::ScanConfig::default();
    for (id, ..) in crate::scan::check_catalogue() {
        if id != "active.jwk-set-disclosed" {
            cfg.disabled_checks.insert(id.into());
        }
    }
    *crate::scan_config::shared_config(&shared).lock() = cfg;
    let mut e = crate::net::HistEntry {
        method: "GET".into(),
        host: "127.0.0.1".into(),
        port,
        path: "/".into(),
        ..Default::default()
    };
    e.req_raw = format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n")
        .into_bytes()
        .into();
    crate::scan::start_active_scan(shared.clone(), e, &[], &[]);
    let t0 = std::time::Instant::now();
    while shared.scan.is_busy() && t0.elapsed() < std::time::Duration::from_secs(60) {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(!shared.scan.is_busy(), "scan did not finish");
    let issues = shared.issues.lock();
    let mut got: Vec<(&str, &str, &str, &str)> = issues
        .iter()
        .filter(|i| i.name == "Json Web Key Set disclosed")
        .map(|i| {
            (
                i.path.as_str(),
                i.sev.as_str(),
                i.confidence.as_str(),
                i.detail.as_str(),
            )
        })
        .collect();
    got.sort();
    assert_eq!(
        got,
        [
            (
                "/.well-known/jwks.json",
                "info",
                "Certain",
                "The application publicly exposes a JSON Web Key (JWK) Set. Although no private keys have been found in the JWK set, exposed public key components can also be useful for attackers."
            ),
            (
                "/id/keys",
                "high",
                "Certain",
                "The application publicly exposes a JSON Web Key (JWK) Set that contains private keys. These could be used by an attacker to generate arbitrary valid JWTs."
            ),
        ]
    );
}

/// What one connection to [`hidden_h2_lab`] was: whether ALPN selected
/// `h2`, and how the lab answered.
type H2LabLog = std::sync::Arc<webprobe_support::sync::Mutex<Vec<(bool, &'static str)>>>;

/// Replays the bytes the lab already read before the rest of the stream.
struct Replay<S> {
    pre: Vec<u8>,
    io: S,
}

impl<S: std::io::Read> std::io::Read for Replay<S> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if self.pre.is_empty() {
            return self.io.read(out);
        }
        let n = self.pre.len().min(out.len());
        out[..n].copy_from_slice(&self.pre[..n]);
        self.pre.drain(..n);
        Ok(n)
    }
}

impl<S: std::io::Write> std::io::Write for Replay<S> {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.io.write(b)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.io.flush()
    }
}

/// A TLS lab for the hidden HTTP/2 check. ALPN advertises `alpn` (empty:
/// no ALPN at all). A connection that negotiated `h2` or opens with the
/// HTTP/2 preface is served HTTP/2 when `speaks_h2`, else answered with
/// an HTTP/1.1 400 and closed; any other request gets an HTTP/1.1 200.
fn hidden_h2_lab(alpn: Vec<Vec<u8>>, speaks_h2: bool) -> (u16, H2LabLog) {
    hidden_h2_lab_answering(
        alpn,
        speaks_h2,
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
    )
}

/// [`hidden_h2_lab`] whose HTTP/2 streams get `h2_resp` (HTTP/1.1 bytes).
fn hidden_h2_lab_answering(
    alpn: Vec<Vec<u8>>,
    speaks_h2: bool,
    h2_resp: &'static [u8],
) -> (u16, H2LabLog) {
    use std::io::{Read, Write};
    let config = crate::net::Shared::new()
        .mitm
        .server_config_with_alpn("localhost", alpn)
        .unwrap();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let log: H2LabLog = Default::default();
    let record = log.clone();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            let (config, record) = (config.clone(), record.clone());
            std::thread::spawn(move || {
                let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                let conn = rustls::ServerConnection::new(config).unwrap();
                let mut tls = rustls::StreamOwned::new(conn, s);
                if tls.conn.complete_io(&mut tls.sock).is_err() {
                    record.lock().push((false, "handshake failed"));
                    return;
                }
                let alpn_h2 = tls.conn.alpn_protocol() == Some(b"h2".as_slice());
                let mut head = vec![0u8; webprobe_h2::h2::PREFACE.len()];
                if tls.read_exact(&mut head).is_err() {
                    return;
                }
                if head == webprobe_h2::h2::PREFACE {
                    if !speaks_h2 {
                        record.lock().push((alpn_h2, "refused h2"));
                        let _ = tls.write_all(
                            b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                        let _ = tls.flush();
                        return;
                    }
                    record.lock().push((alpn_h2, "h2"));
                    let _ = tls
                        .sock
                        .set_read_timeout(Some(std::time::Duration::from_millis(50)));
                    let handler: webprobe_h2::h2_server::Handler =
                        std::sync::Arc::new(move |_raw, mut out| {
                            let _ = out.write_all(h2_resp);
                        });
                    webprobe_h2::h2_server::serve(&mut Replay { pre: head, io: tls }, handler);
                    return;
                }
                let mut b = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if tls.read_exact(&mut b).is_err() {
                        return;
                    }
                    head.push(b[0]);
                }
                record.lock().push((alpn_h2, "http/1.1"));
                let _ = tls.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
                );
                let _ = tls.flush();
            });
        }
    });
    (port, log)
}

/// Scan `GET /` on 127.0.0.1:`port` with only the hidden HTTP/2 check
/// on; the (path, severity, confidence, detail) of each Hidden HTTP 2.
fn hidden_h2_scan(port: u16, https: bool) -> Vec<(String, String, String, String)> {
    hidden_h2_scan_with_http2(port, https, true)
}

/// The same scan with the project option `http.http2.enable_http2` set.
fn hidden_h2_scan_with_http2(
    port: u16,
    https: bool,
    http2_enabled: bool,
) -> Vec<(String, String, String, String)> {
    let shared = crate::net::Shared::new();
    let mut cfg = crate::scan_config::ScanConfig::default();
    for (id, ..) in crate::scan::check_catalogue() {
        if id != "active.hidden-http2" {
            cfg.disabled_checks.insert(id.into());
        }
    }
    shared
        .conn
        .http2
        .store(http2_enabled, std::sync::atomic::Ordering::SeqCst);
    *crate::scan_config::shared_config(&shared).lock() = cfg;
    let mut e = crate::net::HistEntry {
        method: "GET".into(),
        host: "127.0.0.1".into(),
        port,
        path: "/".into(),
        https,
        ..Default::default()
    };
    e.req_raw = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
        .into_bytes()
        .into();
    crate::scan::start_active_scan(shared.clone(), e, &[], &[]);
    let t0 = std::time::Instant::now();
    while shared.scan.is_busy() && t0.elapsed() < std::time::Duration::from_secs(60) {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(!shared.scan.is_busy(), "scan did not finish");
    let issues = shared.issues.lock();
    issues
        .iter()
        .filter(|i| i.name == "Hidden HTTP 2")
        .map(|i| {
            (
                i.path.clone(),
                i.sev.clone(),
                i.confidence.clone(),
                i.detail.clone(),
            )
        })
        .collect()
}

/// burp.Zwfq, verbatim.
const HIDDEN_H2_DETAIL: &str = "The server did not list <b>h2</b> in the ALPN field during the TLS handshake. However, when a HTTP/2 request was sent over the TLS connection, a HTTP/2 response was received. This indicates that the server does support HTTP/2, despite not advertising it.";

/// burp.Zpfw: a TLS server without ALPN that answers the HTTP/2 preface.
/// The baseline goes out over HTTP/1.1, the forced probe over HTTP/2 on
/// a handshake whose ALPN selected nothing: reported, Information,
/// Certain, at the base request.
#[test]
fn hidden_http2_is_reported_when_h2_answers_without_alpn() {
    crate::test_checks();
    let (port, log) = hidden_h2_lab(vec![], true);
    assert_eq!(
        hidden_h2_scan(port, true),
        [(
            "/".to_string(),
            "info".to_string(),
            "Certain".to_string(),
            HIDDEN_H2_DETAIL.to_string()
        )]
    );
    assert_eq!(*log.lock(), [(false, "http/1.1"), (false, "h2")]);
}

/// Burp's project option http.http2.enable_http2 off (Zps6.ZUp, logging
/// Zm8i.H2_DISABLED) skips the check entirely: the baseline request still
/// goes out, but no forced HTTP/2 probe is sent (S-05).
#[test]
fn hidden_http2_is_skipped_when_the_project_http2_setting_is_off() {
    crate::test_checks();
    let (port, log) = hidden_h2_lab(vec![], true);
    assert_eq!(hidden_h2_scan_with_http2(port, true, false), []);
    assert_eq!(*log.lock(), [(false, "http/1.1")], "no forced probe");
}

/// A server that advertises h2: the probe's handshake selects h2 (Burp
/// skips the host it already knows speaks h2, burp.Zhx5.ZS): not reported.
#[test]
fn hidden_http2_is_not_reported_when_alpn_advertises_h2() {
    crate::test_checks();
    let (port, log) = hidden_h2_lab(vec![b"h2".to_vec(), b"http/1.1".to_vec()], true);
    assert_eq!(hidden_h2_scan(port, true), []);
    let log = log.lock();
    assert!(log.contains(&(true, "h2")), "probe sent: {log:?}");
}

/// HTTP/1.1 only. Without ALPN the probe's preface gets an HTTP/1 answer,
/// which is no HTTP/2 response. With `http/1.1` advertised the server
/// refuses the probe's handshake, which offers only `h2` (burp.Zb0u.Zi
/// for FORCE_HTTP2_NON_POOLED), while the baseline's h2/http1.1 offer
/// agrees on HTTP/1.1. Neither is reported.
#[test]
fn hidden_http2_is_not_reported_for_http1_only_servers() {
    crate::test_checks();
    let (port, log) = hidden_h2_lab(vec![], false);
    assert_eq!(hidden_h2_scan(port, true), []);
    assert_eq!(*log.lock(), [(false, "http/1.1"), (false, "refused h2")]);
    let (port, log) = hidden_h2_lab(vec![b"http/1.1".to_vec()], false);
    assert_eq!(hidden_h2_scan(port, true), []);
    assert_eq!(
        *log.lock(),
        [(false, "http/1.1"), (false, "handshake failed")]
    );
}

/// burp.Zpfw.Zw reports only a response whose status is not 0
/// (Zx9j.ZKz): an HTTP/2 answer with `:status` 000 reaches the check
/// as a response (the forced send returns it) but is not reported.
#[test]
fn hidden_http2_is_not_reported_for_status_zero() {
    crate::test_checks();
    let zero: &[u8] = b"HTTP/1.1 000 Zero\r\nContent-Length: 0\r\n\r\n";
    let (port, _) = hidden_h2_lab_answering(vec![], true, zero);
    let shared = crate::net::Shared::new();
    let req = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    let up = {
        let forced = crate::net::SendContext::capture().with_http2(Some(crate::net::Http2Choice {
            want_h2: Some(true),
            strip_connection: true,
            force_h2: true,
            force_h3: false,
            reuse: Default::default(),
        }));
        crate::net::send_tls_raw_with(&shared, &forced, "127.0.0.1", port, req.as_bytes(), None)
    };
    let resp = up
        .resp
        .unwrap_or_else(|| panic!("forced send: {:?}", up.error));
    assert_eq!(status_body(&resp).0, 0);
    let (port, log) = hidden_h2_lab_answering(vec![], true, zero);
    assert_eq!(hidden_h2_scan(port, true), []);
    assert_eq!(*log.lock(), [(false, "http/1.1"), (false, "h2")]);
}

/// burp.Zpfw.Zw returns unless the target is HTTPS (Zp42.ZLX): a plain
/// HTTP target gets the baseline only.
#[test]
fn hidden_http2_skips_plain_http() {
    crate::test_checks();
    let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = hits.clone();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, move |_, _, _| {
        count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into()
    });
    assert_eq!(hidden_h2_scan(port, false), []);
    assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
}

/// The forced send (Zwk0.FORCE_HTTP2_NON_POOLED) is not pooled, even with
/// keep-alive on, and an ordinary send to the same server still speaks
/// HTTP/1.1.
#[test]
fn forced_http2_send_is_not_pooled() {
    let (port, _log) = hidden_h2_lab(vec![], true);
    let shared = crate::net::Shared::new();
    crate::scan_config::set_keep_alive(&shared, true);
    let req = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    let up = {
        let forced = crate::net::SendContext::capture().with_http2(Some(crate::net::Http2Choice {
            want_h2: Some(true),
            strip_connection: true,
            force_h2: true,
            force_h3: false,
            reuse: Default::default(),
        }));
        let up = crate::net::send_tls_raw_with(
            &shared,
            &forced,
            "127.0.0.1",
            port,
            req.as_bytes(),
            None,
        );
        assert_eq!(up.protocol, crate::net::HTTP2_WITHOUT_ALPN);
        up
    };
    assert!(
        up.resp.as_deref().is_some_and(|r| r.ends_with(b"hello")),
        "forced send: {:?}",
        up.error
    );
    assert!(shared.egress.h2_pool_is_empty());
    assert!(shared.egress.tls_pool.lock().is_empty());
    let plain = crate::net::send_tls_raw(&shared, "127.0.0.1", port, req.as_bytes());
    assert!(plain.resp.is_some(), "ordinary send: {:?}", plain.error);
    assert_eq!(plain.protocol, "HTTP/1.1");
}

/// One lab request/response cycle: read a full request (headers plus
/// Content-Length body), answer with the handler's response.
pub(super) fn lab_serve(
    l: std::net::TcpListener,
    handler: impl Fn(&str, &str, &str) -> String + Send + Sync + 'static,
) -> u16 {
    use std::io::{Read, Write};
    let port = l.local_addr().unwrap().port();
    let handler = std::sync::Arc::new(handler);
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            let handler = handler.clone();
            std::thread::spawn(move || {
                let mut s = s;
                let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                let mut raw = Vec::new();
                let mut buf = [0u8; 8192];
                loop {
                    let n = s.read(&mut buf).unwrap_or(0);
                    raw.extend_from_slice(&buf[..n]);
                    let done = String::from_utf8_lossy(&raw)
                        .find("\r\n\r\n")
                        .is_some_and(|h| {
                            let cl = String::from_utf8_lossy(&raw[..h])
                                .lines()
                                .find_map(|l| {
                                    l.to_ascii_lowercase()
                                        .strip_prefix("content-length:")
                                        .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                                })
                                .unwrap_or(0);
                            raw.len() >= h + 4 + cl
                        });
                    if n == 0 || done {
                        break;
                    }
                }
                let text = String::from_utf8_lossy(&raw).to_string();
                let (head, _) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
                let method = head.split_whitespace().next().unwrap_or("").to_string();
                let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                let _ = s.write_all(handler(&method, &path, &text).as_bytes());
            });
        }
    });
    port
}

/// Run one scan against the lab with only `keep` checks enabled and
/// return the (name, severity, confidence) of every issue it raises.
fn lab_scan(
    port: u16,
    keep: &[&str],
    method: &str,
    path: &str,
    req_raw: String,
) -> Vec<(String, String, String)> {
    lab_scan_with(port, keep, method, path, req_raw, |_| {})
}

/// [`lab_scan`] with a change to the scan configuration.
fn lab_scan_with(
    port: u16,
    keep: &[&str],
    method: &str,
    path: &str,
    req_raw: String,
    tweak: impl FnOnce(&mut crate::scan_config::ScanConfig),
) -> Vec<(String, String, String)> {
    lab_scan_on(
        crate::net::Shared::new(),
        port,
        keep,
        method,
        path,
        req_raw,
        tweak,
    )
}

/// [`lab_scan`] with WebProbe's own checks on.
fn lab_scan_extra(port: u16, keep: &[&str], path: &str, req: String) -> Vec<(String, String)> {
    let shared = crate::net::Shared::in_memory();
    let extra = &shared.scan_cfg.extra_checks;
    extra.store(true, std::sync::atomic::Ordering::SeqCst);
    lab_scan_on(shared, port, keep, "GET", path, req, |_| {})
        .into_iter()
        .map(|(_, severity, confidence)| (severity, confidence))
        .collect()
}

fn lab_scan_on(
    shared: std::sync::Arc<crate::net::Shared>,
    port: u16,
    keep: &[&str],
    method: &str,
    path: &str,
    req_raw: String,
    tweak: impl FnOnce(&mut crate::scan_config::ScanConfig),
) -> Vec<(String, String, String)> {
    let mut cfg = crate::scan_config::ScanConfig::default();
    for (id, ..) in crate::scan::check_catalogue() {
        if !keep.contains(&id) {
            cfg.disabled_checks.insert(id.into());
        }
    }
    tweak(&mut cfg);
    *crate::scan_config::shared_config(&shared).lock() = cfg;
    let mut e = crate::net::HistEntry {
        method: method.into(),
        host: "127.0.0.1".into(),
        port,
        path: path.into(),
        ..Default::default()
    };
    e.req_raw = req_raw.into_bytes().into();
    crate::scan::start_active_scan(shared.clone(), e, &[], &[]);
    let t0 = std::time::Instant::now();
    // A page takes a browser of its own: on a busy Windows machine more than
    // a minute.
    while shared.scan.is_busy() && t0.elapsed() < std::time::Duration::from_secs(180) {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(!shared.scan.is_busy(), "scan did not finish");
    // Shown only when the calling test fails: why a browser probe that
    // found nothing found nothing.
    for line in shared.events.lock().iter().filter(|l| l.contains("DOM")) {
        eprintln!("lab scan log: {line}");
    }
    for record in shared.scan.dom_outcomes.lock().iter() {
        eprintln!("lab scan DOM record: {record:?}");
    }
    let issues = shared.issues.lock();
    issues
        .iter()
        .map(|i| (i.name.clone(), i.sev.clone(), i.confidence.clone()))
        .collect()
}

/// #2183: a value put into a shell command line. The shell complains about
/// the open quote in the words a database uses, and there is no database.
/// And a page that lists the headers it got uses none of them.
#[test]
fn a_shells_error_is_not_sql_and_a_header_list_trusts_no_address() {
    crate::test_checks();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(listener, |_, path, raw| {
        let body = if let Some((_, host)) = path.split_once("host=") {
            let host = util::url_decode(host.split('&').next().unwrap_or(""));
            if host.matches('\'').count() % 2 == 1 {
                "sh: 1: Syntax error: Unterminated quoted string".to_string()
            } else {
                "ping: Name or service not known".to_string()
            }
        } else if path == "/headers" {
            raw.split("\r\n\r\n")
                .next()
                .unwrap_or("")
                .replace("\r\n", "\n")
        } else if raw.contains("X-Forwarded-For: 127.0.0.1") {
            "Welcome to the internal console, all functions are open".to_string()
        } else {
            "Forbidden".to_string()
        };
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    let get = |path: &str| format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    let names = |checks: &[&str], path: &str| -> Vec<String> {
        lab_scan(port, checks, "GET", path, get(path))
            .into_iter()
            .map(|(name, ..)| name)
            .collect()
    };
    assert_eq!(
        names(&["active.sql-injection-error"], "/ping?host=127.0.0.1"),
        ["OS command injection"]
    );
    let spoof = ["active.spoofable-client-ip"];
    assert!(names(&spoof, "/headers").is_empty());
    assert_eq!(names(&spoof, "/console"), ["Spoofable client IP address"]);
}

/// A lookup by name that shows only whether something was found, with the
/// value put into an XPath or an SQL condition as it is. `' or '1'='1` works
/// in both, and `true()` tells which it was.
#[test]
fn a_blind_condition_is_named_after_its_language() {
    fn term(t: &str, xpath: bool) -> Option<bool> {
        match t.trim() {
            "true()" | "not(false())" if xpath => return Some(true),
            "false()" | "not(true())" if xpath => return Some(false),
            _ => {}
        }
        let literal = |s: &str| {
            let s = s.trim();
            if s == "name" {
                return Some("alice".to_string());
            }
            let inner = s
                .strip_prefix('\'')
                .and_then(|s| s.strip_suffix('\''))
                .filter(|s| !s.contains('\''));
            let number = !s.is_empty() && s.chars().all(|c| c.is_ascii_digit());
            (inner.or(number.then_some(s))).map(String::from)
        };
        let (l, r) = t.split_once('=')?;
        Some(literal(l)? == literal(r)?)
    }
    fn holds(condition: &str, xpath: bool) -> Option<bool> {
        let mut any = false;
        for side in condition.split(" or ") {
            let mut all = true;
            for t in side.split(" and ") {
                all &= term(t, xpath)?;
            }
            any |= all;
        }
        Some(any)
    }
    crate::test_checks();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(listener, |_, path, _| {
        let value = path.split_once("name=").map_or("", |(_, v)| v);
        let value = util::url_decode(value.split('&').next().unwrap_or(""));
        let xpath = path.starts_with("/xpath");
        let equal = (value.split(" or ").nth(1))
            .and_then(|c| c.split(" and ").next())
            .and_then(|c| c.trim_end_matches("-- ").split_once('='))
            .is_some_and(|(l, r)| l.replace('\'', "") == r.replace('\'', ""));
        let condition = if path.starts_with("/filter") {
            format!("1={}", u8::from(equal))
        } else {
            format!("name='{value}'")
        };
        let condition = match condition.split_once("-- ") {
            Some((before, _)) if !xpath => before,
            _ => condition.as_str(),
        };
        let body = if holds(condition, xpath) == Some(true) {
            "One person has this name."
        } else {
            "Nobody here."
        };
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    let names = |checks: &[&str], path: &str| -> Vec<String> {
        let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        lab_scan(port, checks, "GET", path, req)
            .into_iter()
            .map(|(name, ..)| name)
            .collect()
    };
    let both = ["active.sql-injection-boolean", "active.xpath-injection"];
    assert_eq!(names(&both, "/xpath?name=alice"), ["XPath injection"]);
    assert_eq!(names(&both, "/xpath?name=bob"), ["XPath injection"]);
    assert_eq!(names(&both, "/sql?name=alice"), ["SQL injection"]);
    assert_eq!(names(&both, "/sql?name=bob"), ["SQL injection"]);
    // Refuses a comparison of equal values, and evaluates nothing.
    assert!(names(&both, "/filter?name=bob").is_empty());
    assert_eq!(names(&both[1..], "/xpath?name=alice"), ["XPath injection"]);
    assert!(names(&both[1..], "/sql?name=alice").is_empty());
}

/// A page with a request limit refuses each request the first time (#2190).
#[test]
fn a_probe_that_was_refused_with_429_is_sent_again() {
    crate::test_checks();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let seen = std::sync::Mutex::new(std::collections::HashSet::new());
    let port = lab_serve(listener, move |_, path, _| {
        let (status, body) = if seen.lock().unwrap().insert(path.to_string()) {
            ("429 Too Many Requests", "Slow down")
        } else if path.contains('\'') || path.contains("%27") {
            ("500 Internal Server Error", "Unclosed quotation mark")
        } else {
            ("200 OK", "ok")
        };
        format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    let req = format!("GET /login?user=x HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    let checks = ["active.sql-injection-error"];
    let found = lab_scan(port, &checks, "GET", "/login?user=x", req);
    assert!(
        found.iter().any(|(name, ..)| name == "SQL injection"),
        "{found:?}"
    );
}

/// A page that names a long wait, and answers nothing meanwhile, refuses the
/// same request for good as far as a scan is concerned, so repeating it is a
/// waste.
#[test]
fn a_probe_is_not_sent_again_when_the_page_names_a_long_wait() {
    crate::test_checks();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let refused = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = refused.clone();
    let port = lab_serve(listener, move |_, path, _| {
        let mut seen = seen.lock().unwrap();
        let original = path.ends_with("user=x");
        let status = if original && seen.is_empty() {
            "200 OK"
        } else {
            if !original {
                seen.push(path.to_string());
            }
            "429 Too Many Requests\r\nRetry-After: 300"
        };
        format!("HTTP/1.1 {status}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
    });
    let req = format!("GET /login?user=x HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    let checks = ["active.sql-injection-error"];
    lab_scan(port, &checks, "GET", "/login?user=x", req);
    let refused = refused.lock().unwrap();
    let different: std::collections::HashSet<_> = refused.iter().collect();
    assert!(!refused.is_empty());
    assert_eq!(different.len(), refused.len(), "{refused:?}");
}

/// Three items are audited at once with Burp's pool of ten. Three pages that
/// hang on their first request leave that pool half empty, so the fourth must not
/// wait for them.
#[test]
fn slow_pages_do_not_hold_up_the_others() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    crate::test_checks();
    let last_audited =
        std::sync::Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
    let late = std::sync::Arc::new(AtomicUsize::new(0));
    let timed_out = late.clone();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(listener, move |_, path, _| {
        let (audited, changed) = &*last_audited;
        if path.starts_with("/last") && !path.ends_with("q=base") {
            *audited.lock().unwrap() = true;
            changed.notify_all();
        }
        if path.starts_with("/slow") {
            let wait = std::time::Duration::from_secs(20);
            let guard = audited.lock().unwrap();
            let (_guard, waited) = changed
                .wait_timeout_while(guard, wait, |done| !*done)
                .unwrap();
            timed_out.fetch_add(usize::from(waited.timed_out()), Ordering::SeqCst);
        }
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_string()
    });
    let shared = crate::net::Shared::in_memory();
    let mut cfg = crate::scan_config::ScanConfig::default();
    for (id, ..) in crate::scan::check_catalogue() {
        if id != "active.sql-injection-error" {
            cfg.disabled_checks.insert(id.into());
        }
    }
    *crate::scan_config::shared_config(&shared).lock() = cfg;
    let items = ["/slow1", "/slow2", "/slow3", "/last"].map(|path| crate::net::HistEntry {
        method: "GET".into(),
        host: "127.0.0.1".into(),
        port,
        path: format!("{path}?q=base"),
        req_raw: format!("GET {path}?q=base HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
            .into_bytes()
            .into(),
        ..Default::default()
    });
    crate::scan::audit_requests(&shared, items.to_vec());
    assert_eq!(late.load(Ordering::SeqCst), 0);
}

/// The template probes are one request at a point whose value the page does
/// not show, and all of them where it does.
#[test]
fn template_probes_follow_only_where_the_value_shows() {
    crate::test_checks();
    let sent = std::sync::Arc::new(webprobe_support::sync::Mutex::new(Vec::new()));
    let log = sent.clone();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(listener, move |_, path, _| {
        let value = path.split_once("q=").map_or("", |(_, v)| v);
        let value = util::url_decode(value.split('&').next().unwrap_or(""));
        if value != "shoes" && !value.is_empty() {
            log.lock().push(value.clone());
        }
        let body = if path.starts_with("/echo") {
            format!("Results for {value}")
        } else {
            "Results".to_string()
        };
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    let probes = |path: &str| {
        sent.lock().clear();
        let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        let check = ["active.server-side-template-injection"];
        assert!(lab_scan(port, &check, "GET", path, req).is_empty());
        sent.lock().len()
    };
    assert_eq!(probes("/quiet?q=shoes"), 1);
    assert!(probes("/echo?q=shoes") > 10);
}

/// R-13 batch 3: the WebSocket-poisoning, denial-of-service and
/// Ajax-header DOM families against live lab pages driven by a real
/// browser. Skipped when no Chromium is available.
#[test]
fn dom_families_batch3_against_a_live_lab() {
    crate::test_checks();
    if crate::crawl::chromium_binary().is_none() {
        return;
    }
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, |_method, path, _raw| {
        let body = if path.starts_with("/ws-statics") {
            // the sink only runs when the constructor kept its constants
            "<html><body><script>if (WebSocket.OPEN === 1) { new WebSocket(location.hash.slice(1)); }</script></body></html>"
        } else if path.starts_with("/ws") {
            "<html><body><script>new WebSocket(location.hash.slice(1));</script></body></html>"
        } else if path.starts_with("/dos") {
            "<html><body><script>new RegExp(location.hash.slice(1));</script></body></html>"
        } else if path.starts_with("/ajax") {
            "<html><body><script>new XMLHttpRequest().setRequestHeader('X-T', location.hash.slice(1));</script></body></html>"
        } else {
            "<html><body><p>hello</p></body></html>"
        };
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    let host = format!("127.0.0.1:{port}");
    let expect = [
        (
            "/ws",
            "active.dom-websocket-poisoning",
            "WebSocket URL poisoning (DOM-based)",
            "high",
            "Firm",
        ),
        (
            "/ws-statics",
            "active.dom-websocket-poisoning",
            "WebSocket URL poisoning (DOM-based)",
            "high",
            "Firm",
        ),
        (
            "/dos",
            "active.dom-dos",
            "Denial of service (DOM-based)",
            "info",
            "Firm",
        ),
        (
            "/ajax",
            "active.dom-ajax-header-manipulation",
            "Ajax request header manipulation (DOM-based)",
            "low",
            "Firm",
        ),
    ];
    for (page, id, name, sev, conf) in expect {
        let got = lab_scan(
            port,
            &[id],
            "GET",
            page,
            format!("GET {page} HTTP/1.1\r\nHost: {host}\r\n\r\n"),
        );
        assert!(
            got.iter()
                .any(|(n, s, c)| n == name && s == sev && c == conf),
            "{name}: {got:?}"
        );
    }
    let got = lab_scan(
        port,
        &[
            "active.dom-websocket-poisoning",
            "active.dom-dos",
            "active.dom-ajax-header-manipulation",
        ],
        "GET",
        "/benign4",
        format!("GET /benign4 HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert!(got.is_empty(), "{got:?}");
}

/// R-13 batch 4: the setter-heavy DOM families (data manipulation,
/// link manipulation, setAttribute onclick as XSS) against live lab
/// pages driven by a real browser. Skipped when no Chromium is
/// available.
#[test]
fn dom_families_batch4_against_a_live_lab() {
    crate::test_checks();
    if crate::crawl::chromium_binary().is_none() {
        return;
    }
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, |_method, path, _raw| {
        let body = if path.starts_with("/datamanip-text") {
            // display only: text written into an ordinary element
            "<html><body><div id=o></div><script>document.getElementById('o').textContent = location.hash.slice(1);</script></body></html>"
        } else if path.starts_with("/datamanip") {
            "<html><body><script>var s = document.createElement('script'); s.textContent = location.hash.slice(1);</script></body></html>"
        } else if path.starts_with("/linkmanip") {
            "<html><body><script>var f = document.createElement('form'); f.action = location.hash.slice(1);</script></body></html>"
        } else if path.starts_with("/xss-setattr") {
            "<html><body><script>document.body.setAttribute('onclick', location.hash.slice(1));</script></body></html>"
        } else if path.starts_with("/pushstate-state") {
            // only the state object (argument 0) carries it: not a sink hit
            "<html><body><script>history.pushState({x: location.hash}, '', '/clean');</script></body></html>"
        } else if path.starts_with("/pushstate") {
            // the URL argument carries the source value: a hit
            "<html><body><script>history.pushState({}, '', '/p' + location.hash);</script></body></html>"
        } else {
            "<html><body><p>hello</p></body></html>"
        };
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    let host = format!("127.0.0.1:{port}");
    let expect = [
        (
            "/datamanip",
            "active.dom-data-manipulation",
            "DOM data manipulation (DOM-based)",
            "info",
            "Firm",
        ),
        (
            "/linkmanip",
            "active.dom-link-manipulation",
            "Link manipulation (DOM-based)",
            "low",
            "Firm",
        ),
        (
            "/xss-setattr",
            "active.dom-xss",
            "Cross-site scripting (DOM-based)",
            "high",
            "Firm",
        ),
    ];
    for (page, id, name, sev, conf) in expect {
        let got = lab_scan(
            port,
            &[id],
            "GET",
            page,
            format!("GET {page} HTTP/1.1\r\nHost: {host}\r\n\r\n"),
        );
        assert!(
            got.iter()
                .any(|(n, s, c)| n == name && s == sev && c == conf),
            "{name}: {got:?}"
        );
    }
    let got = lab_scan(
        port,
        &[
            "active.dom-data-manipulation",
            "active.dom-link-manipulation",
            "active.dom-xss",
        ],
        "GET",
        "/benign5",
        format!("GET /benign5 HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert!(got.is_empty(), "{got:?}");
    // textContent of an ordinary element is display, not a sink
    // (BurpSy /dm/safe/domdata; Burp does not report it).
    let got = lab_scan(
        port,
        &["active.dom-data-manipulation"],
        "GET",
        "/datamanip-text",
        format!("GET /datamanip-text HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert!(got.is_empty(), "element.textContent: {got:?}");
    // history.pushState/replaceState: the URL argument is the sink
    let got = lab_scan(
        port,
        &["active.dom-data-manipulation"],
        "GET",
        "/pushstate",
        format!("GET /pushstate HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert!(
        got.iter()
            .any(|(n, ..)| n == "DOM data manipulation (DOM-based)"),
        "URL argument: {got:?}"
    );
    let got = lab_scan(
        port,
        &["active.dom-data-manipulation"],
        "GET",
        "/pushstate-state",
        format!("GET /pushstate-state HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert!(
        !got.iter()
            .any(|(n, ..)| n == "DOM data manipulation (DOM-based)"),
        "state object must not be recorded: {got:?}"
    );
}

/// Tentative confidence (burp.Zwf8.Zd flag 4). The lab inlines a
/// minimal window.jQuery (no network). Skipped when no Chromium is
/// available.
#[test]
fn dom_jquery_sinks_are_tentative_against_a_live_lab() {
    crate::test_checks();
    if crate::crawl::chromium_binary().is_none() {
        return;
    }
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, |_method, path, _raw| {
        let body = if path.starts_with("/jquery") {
            r#"<html><body><script>
window.jQuery = window.$ = function () { return Object.create(jQuery.fn); };
jQuery.fn = jQuery.prototype = {
  html: function (v) { this.v = v; return this; },
  attr: function (n, v) { return this; }
};
setTimeout(function () { jQuery('<p>x</p>').html(location.hash.slice(1)); }, 50);
</script></body></html>"#
        } else {
            "<html><body><p>hello</p></body></html>"
        };
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    let host = format!("127.0.0.1:{port}");
    let got = lab_scan(
        port,
        &["active.dom-xss"],
        "GET",
        "/jquery",
        format!("GET /jquery HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert!(
        got.iter()
            .any(|(n, s, c)| n == "Cross-site scripting (DOM-based)"
                && s == "high"
                && c == "Tentative"),
        "jQuery sink: {got:?}"
    );
}

/// S-04, the dynamic part: a page that passes location.hash as the name of
/// a file-system entry is Local file path manipulation (DOM-based). The
/// calls fail (no directory behind them), which is after the sink is seen.
#[test]
fn dom_local_file_path_against_a_live_lab() {
    crate::test_checks();
    if crate::crawl::chromium_binary().is_none() {
        return;
    }
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, |_method, path, _raw| {
        let body = if path.starts_with("/opfs") {
            r#"<html><body><script>
var name = decodeURIComponent(location.hash.slice(1));
try { var p = FileSystemDirectoryHandle.prototype.getFileHandle.call({}, name); if (p && p.catch) { p.catch(function () {}); } } catch (e) {}
</script></body></html>"#
        } else if path.starts_with("/entry") {
            r#"<html><body><script>
var name = decodeURIComponent(location.hash.slice(1));
try {
  webkitRequestFileSystem(0, 1024, function (fs) {
    fs.root.getFile(name, { create: false }, function () {}, function () {});
  }, function () { document.title = "no file system"; });
} catch (e) {}
</script></body></html>"#
        } else {
            "<html><body><p>hello</p></body></html>"
        };
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    let host = format!("127.0.0.1:{port}");
    for path in ["/opfs", "/entry"] {
        let got = lab_scan(
            port,
            &["active.dom-local-file-path"],
            "GET",
            path,
            format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n"),
        );
        assert!(
            got.iter()
                .any(|(n, s, c)| n == "Local file path manipulation (DOM-based)"
                    && s == "high"
                    && c == "Firm"),
            "{path}: {got:?}"
        );
    }
}

/// #242: a jQuery method attached after the library was published, and
/// called in the same task, is still seen (no wait for the next poll).
#[test]
fn dom_jquery_method_attached_late_against_a_live_lab() {
    crate::test_checks();
    if crate::crawl::chromium_binary().is_none() {
        return;
    }
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, |_method, path, _raw| {
        let body = if path.starts_with("/jqlate") {
            r#"<html><body><script>
var j = function () { return Object.create(j.fn); };
j.fn = j.prototype = { attr: function (n, v) { return this; } };
window.jQuery = j;
// Same task: the method arrives now and is called at once.
jQuery.fn.html = function (v) { this.v = v; return this; };
jQuery().html(decodeURIComponent(location.hash.slice(1)));
</script></body></html>"#
        } else {
            "<html><body><p>hello</p></body></html>"
        };
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    let host = format!("127.0.0.1:{port}");
    let got = lab_scan(
        port,
        &["active.dom-xss"],
        "GET",
        "/jqlate",
        format!("GET /jqlate HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert!(
        got.iter()
            .any(|(n, s, c)| n == "Cross-site scripting (DOM-based)"
                && s == "high"
                && c == "Tentative"),
        "late jQuery.fn.html: {got:?}"
    );
}

/// #242: markup handed to the jQuery constructor (the receiver of appendTo
/// and friends) is a DOM XSS sink. The stand-in jQuery builds objects the
/// way jQuery does: `new jQuery.fn.init(selector)`.
#[test]
fn dom_jquery_constructor_markup_against_a_live_lab() {
    crate::test_checks();
    if crate::crawl::chromium_binary().is_none() {
        return;
    }
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, |_method, path, _raw| {
        let body = if path.starts_with("/jqinit") {
            r#"<html><body><script>
window.jQuery = window.$ = function (sel) { return new jQuery.fn.init(sel); };
jQuery.fn = jQuery.prototype = {
  init: function (sel) { this.sel = sel; return this; },
  appendTo: function (t) { return this; }
};
jQuery.fn.init.prototype = jQuery.fn;
setTimeout(function () {
  var made = jQuery(decodeURIComponent(location.hash.slice(1)));
  if (typeof made.appendTo !== "function") { document.title = "broken"; }
  made.appendTo("body");
}, 50);
</script></body></html>"#
        } else {
            "<html><body><p>hello</p></body></html>"
        };
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    let host = format!("127.0.0.1:{port}");
    let got = lab_scan(
        port,
        &["active.dom-xss"],
        "GET",
        "/jqinit",
        format!("GET /jqinit HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert!(
        got.iter()
            .any(|(n, s, c)| n == "Cross-site scripting (DOM-based)"
                && s == "high"
                && c == "Tentative"),
        "jQuery constructor sink: {got:?}"
    );
}

/// R-13 web-message family: a page passing location.hash into
/// window.postMessage is HTML5 web message manipulation (DOM-based).
/// Skipped when no Chromium is available.
#[test]
fn dom_web_message_against_a_live_lab() {
    crate::test_checks();
    if crate::crawl::chromium_binary().is_none() {
        return;
    }
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, |_method, path, _raw| {
        let body = if path.starts_with("/webmsg-url") {
            "<html><body><script>window.postMessage(location.href, '*');</script></body></html>"
        } else if path.starts_with("/webmsg") {
            "<html><body><script>window.postMessage(location.hash.slice(1), '*');</script></body></html>"
        } else {
            "<html><body><p>hello</p></body></html>"
        };
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    let host = format!("127.0.0.1:{port}");
    let got = lab_scan(
        port,
        &["active.dom-web-message-manipulation"],
        "GET",
        "/webmsg",
        format!("GET /webmsg HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert!(
        got.iter().any(
            |(n, s, c)| n == "HTML5 web message manipulation (DOM-based)"
                && s == "info"
                && c == "Firm"
        ),
        "postMessage sink: {got:?}"
    );
    let got = lab_scan(
        port,
        &["active.dom-web-message-manipulation"],
        "GET",
        "/benign",
        format!("GET /benign HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert!(
        !got.iter()
            .any(|(n, ..)| n == "HTML5 web message manipulation (DOM-based)"),
        "{got:?}"
    );
    // posting the page URL itself (iframe resize, analytics) is not
    // web message manipulation even though the probe URL carries the
    // canary
    let got = lab_scan(
        port,
        &["active.dom-web-message-manipulation"],
        "GET",
        "/webmsg-url",
        format!("GET /webmsg-url HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert!(
        !got.iter()
            .any(|(n, ..)| n == "HTML5 web message manipulation (DOM-based)"),
        "whole-URL post must not report: {got:?}"
    );
}

/// Ajax header name as sink: setRequestHeader's first argument is
/// recorded as xhr.setRequestHeader.name. Skipped when no Chromium is
/// available.
#[test]
fn dom_ajax_header_name_against_a_live_lab() {
    crate::test_checks();
    if crate::crawl::chromium_binary().is_none() {
        return;
    }
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, |_method, path, _raw| {
        let body = if path.starts_with("/ajax-name") {
            "<html><body><script>new XMLHttpRequest().setRequestHeader(location.hash.slice(1), 'v');</script></body></html>"
        } else {
            "<html><body><p>hello</p></body></html>"
        };
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    let host = format!("127.0.0.1:{port}");
    let got = lab_scan(
        port,
        &["active.dom-ajax-header-manipulation"],
        "GET",
        "/ajax-name",
        format!("GET /ajax-name HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert!(
        got.iter().any(
            |(n, s, c)| n == "Ajax request header manipulation (DOM-based)"
                && s == "low"
                && c == "Firm"
        ),
        "header name sink: {got:?}"
    );
}

/// setAttribute per-attribute split: action/src/data/formaction map to
/// DOM data manipulation, href to link manipulation, onclick to XSS.
/// Skipped when no Chromium is available.
#[test]
fn dom_setattribute_variants_against_a_live_lab() {
    crate::test_checks();
    if crate::crawl::chromium_binary().is_none() {
        return;
    }
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, |_method, path, _raw| {
        let body = if path.starts_with("/setattr-data") {
            "<html><body><form id=f></form><script>var f=document.getElementById('f'); f.setAttribute('action', location.hash.slice(1));</script></body></html>"
        } else if path.starts_with("/setattr-src") {
            "<html><body><script>var i=document.createElement('img'); i.setAttribute('src', location.hash.slice(1));</script></body></html>"
        } else if path.starts_with("/setattr-href") {
            "<html><body><a id=a>x</a><script>document.getElementById('a').setAttribute('href', location.hash.slice(1));</script></body></html>"
        } else if path.starts_with("/replacestate") {
            "<html><body><script>history.replaceState({}, '', '/r' + location.hash);</script></body></html>"
        } else {
            "<html><body><p>hello</p></body></html>"
        };
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    let host = format!("127.0.0.1:{port}");
    for (page, id, name) in [
        (
            "/setattr-data",
            "active.dom-data-manipulation",
            "DOM data manipulation (DOM-based)",
        ),
        (
            "/setattr-src",
            "active.dom-data-manipulation",
            "DOM data manipulation (DOM-based)",
        ),
        (
            "/setattr-href",
            "active.dom-link-manipulation",
            "Link manipulation (DOM-based)",
        ),
        (
            "/replacestate",
            "active.dom-data-manipulation",
            "DOM data manipulation (DOM-based)",
        ),
    ] {
        let got = lab_scan(
            port,
            &[id],
            "GET",
            page,
            format!("GET {page} HTTP/1.1\r\nHost: {host}\r\n\r\n"),
        );
        assert!(
            got.iter().any(|(n, ..)| n == name),
            "{name} on {page}: {got:?}"
        );
    }
}

/// jQuery attr/prop and helper sinks, all Tentative (jQuery-dependent,
/// burp.Zwf8.Zd flag 4): the /jq-attr page aggregates attr href and
/// prop action to establish the link family, and /jq-parse establishes
/// the XSS and JavaScript-injection families via parseHTML and
/// globalEval. Per-API attribution inside a family is not asserted.
/// The lab inlines a minimal window.jQuery. Skipped when no Chromium
/// is available.
#[test]
fn dom_jquery_attr_and_helpers_against_a_live_lab() {
    crate::test_checks();
    if crate::crawl::chromium_binary().is_none() {
        return;
    }
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, |_method, path, _raw| {
        let jq = r#"window.jQuery = window.$ = function () { return Object.create(jQuery.fn); };
jQuery.fn = jQuery.prototype = {
  attr: function (n, v) { return this; },
  prop: function (n, v) { return this; }
};
jQuery.parseHTML = function (v) { return []; };
jQuery.globalEval = function (v) {};
"#;
        let body: String = if path.starts_with("/jq-attr") {
            format!(
                r#"<html><body><script>{jq}setTimeout(function () {{ jQuery('a').attr('href', location.hash.slice(1)); jQuery('form').prop('action', location.hash.slice(1)); }}, 50);</script></body></html>"#
            )
        } else if path.starts_with("/jq-parse") {
            format!(
                r#"<html><body><script>{jq}setTimeout(function () {{ jQuery.parseHTML(location.hash.slice(1)); jQuery.globalEval(location.hash.slice(1)); }}, 50);</script></body></html>"#
            )
        } else {
            "<html><body><p>hello</p></body></html>".to_string()
        };
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    let host = format!("127.0.0.1:{port}");
    let got = lab_scan(
        port,
        &["active.dom-link-manipulation"],
        "GET",
        "/jq-attr",
        format!("GET /jq-attr HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert!(
        got.iter()
            .any(|(n, s, c)| n == "Link manipulation (DOM-based)"
                && s == "low"
                && c == "Tentative"),
        "jQuery attr/prop: {got:?}"
    );
    let got = lab_scan(
        port,
        &["active.dom-xss", "active.dom-javascript-injection"],
        "GET",
        "/jq-parse",
        format!("GET /jq-parse HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert!(
        got.iter()
            .any(|(n, s, c)| n == "Cross-site scripting (DOM-based)"
                && s == "high"
                && c == "Tentative"),
        "jQuery.parseHTML: {got:?}"
    );
    assert!(
        got.iter()
            .any(|(n, s, c)| n == "JavaScript injection (DOM-based)"
                && s == "high"
                && c == "Tentative"),
        "jQuery.globalEval: {got:?}"
    );
}

/// R-13 gap closure: jQuery.parseJSON (client-side JSON injection) and
/// jQuery.parseXML (client-side XPath injection) are wrapped on the
/// jQuery constructor. The lab inlines a minimal window.jQuery (no
/// network). Positive: the hash token reaches both sinks (both families
/// fire, Tentative per burp.Zwf8.Zd flag 4). Positive with query
/// provenance: location.search reaches jQuery.parseJSON (Tentative).
/// Benign negative: jQuery present but no sink call reports nothing.
/// Skipped when no Chromium is available.
#[test]
fn dom_jquery_parsejson_parsexml_against_a_live_lab() {
    crate::test_checks();
    if crate::crawl::chromium_binary().is_none() {
        return;
    }
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, |_method, path, _raw| {
        let jq = r#"window.jQuery = window.$ = function () { return Object.create(jQuery.fn); };
jQuery.fn = jQuery.prototype = {};
jQuery.parseJSON = function (v) { window.__pj = v; return null; };
jQuery.parseXML = function (v) { window.__px = v; return null; };
"#;
        let body: String = if path.starts_with("/jq-json-hash") {
            format!(
                r#"<html><body><script>{jq}setTimeout(function () {{ jQuery.parseJSON(location.hash.slice(1)); }}, 50);</script></body></html>"#
            )
        } else if path.starts_with("/jq-xml-hash") {
            format!(
                r#"<html><body><script>{jq}setTimeout(function () {{ jQuery.parseXML(location.hash.slice(1)); }}, 50);</script></body></html>"#
            )
        } else if path.starts_with("/jq3-json-now") {
            // jQuery 3 shape: the complete constructor is published in one
            // assignment, parseJSON is the (already wrapped) JSON.parse
            // itself, and the call happens in the same task.
            r#"<html><body><script>var j = function () {}; j.fn = j.prototype = {}; j.parseJSON = JSON.parse;
window.jQuery = j; try { jQuery.parseJSON(location.hash.slice(1)); } catch (e) {}</script></body></html>"#.to_string()
        } else if path.starts_with("/jq3-json-reviver") {
            // A reviver runs inside the wrapped parse and writes the
            // tainted value to innerHTML: that sink is its own finding.
            r#"<html><body><script>var j = function () {}; j.fn = j.prototype = {}; j.parseJSON = JSON.parse;
window.jQuery = j;
jQuery.parseJSON(JSON.stringify({ a: location.hash.slice(1) }), function (k, v) {
  if (typeof v === "string") { document.body.innerHTML = v; }
  return v;
});</script></body></html>"#.to_string()
        } else if path.starts_with("/jq-xml-late") {
            // Constructor published without fn, the static attached
            // afterwards and called before any poll tick.
            r#"<html><body><script>window.jQuery = function () {};
jQuery.parseXML = function (v) { window.__px = v; return null; };
jQuery.parseXML(location.hash.slice(1));</script></body></html>"#
                .to_string()
        } else if path.starts_with("/jq-xml-second") {
            // A second jQuery copy replaces a first, already wrapped one.
            format!(
                r#"<html><body><script>{jq}setTimeout(function () {{
var j = function () {{}}; j.fn = j.prototype = {{}}; j.parseXML = function (v) {{ window.__px2 = v; return null; }};
window.jQuery = j; jQuery.parseXML(location.hash.slice(1)); }}, 100);</script></body></html>"#
            )
        } else if path.starts_with("/jq-json-search") {
            format!(
                r#"<html><body><script>{jq}setTimeout(function () {{ jQuery.parseJSON(location.search.slice(1)); }}, 50);</script></body></html>"#
            )
        } else {
            // Benign negative: jQuery loaded, token present, no sink call.
            format!(
                r#"<html><body><script>{jq}setTimeout(function () {{ void location.hash; void location.search; }}, 50);</script></body></html>"#
            )
        };
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    let host = format!("127.0.0.1:{port}");
    let got = lab_scan(
        port,
        &["active.dom-json-injection"],
        "GET",
        "/jq-json-hash",
        format!("GET /jq-json-hash HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert!(
        got.iter()
            .any(|(n, s, c)| n == "Client-side JSON injection (DOM-based)"
                && s == "low"
                && c == "Tentative"),
        "jQuery.parseJSON hash: {got:?}"
    );
    let got = lab_scan(
        port,
        &["active.dom-xpath-injection"],
        "GET",
        "/jq-xml-hash",
        format!("GET /jq-xml-hash HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert!(
        got.iter()
            .any(|(n, s, c)| n == "Client-side XPath injection (DOM-based)"
                && s == "low"
                && c == "Tentative"),
        "jQuery.parseXML hash: {got:?}"
    );
    // Query provenance: same sink, search token -> still Tentative.
    let got = lab_scan(
        port,
        &["active.dom-json-injection"],
        "GET",
        "/jq-json-search",
        format!("GET /jq-json-search HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert!(
        got.iter()
            .any(|(n, s, c)| n == "Client-side JSON injection (DOM-based)"
                && s == "low"
                && c == "Tentative"),
        "jQuery.parseJSON search: {got:?}"
    );
    // Same-task call on a jQuery 3 shaped copy: seen without waiting for
    // the poll, and the nested native JSON.parse adds no second (Firm) hit.
    let got = lab_scan(
        port,
        &["active.dom-json-injection"],
        "GET",
        "/jq3-json-now",
        format!("GET /jq3-json-now HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert_eq!(
        got,
        [(
            "Client-side JSON injection (DOM-based)".to_string(),
            "low".to_string(),
            "Tentative".to_string()
        )],
        "jQuery 3 parseJSON, one Tentative finding"
    );
    // Only the delegated native sink is suppressed: a sink reached from a
    // reviver during the same call keeps its own finding.
    let got = lab_scan(
        port,
        &["active.dom-json-injection", "active.dom-xss"],
        "GET",
        "/jq3-json-reviver",
        format!("GET /jq3-json-reviver HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert_eq!(
        got.iter()
            .filter(|(n, ..)| n == "Client-side JSON injection (DOM-based)")
            .map(|(_, _, c)| c.as_str())
            .collect::<Vec<_>>(),
        ["Tentative"],
        "one Tentative parser finding: {got:?}"
    );
    assert!(
        got.iter()
            .any(|(n, _, c)| n == "Cross-site scripting (DOM-based)" && c == "Firm"),
        "the reviver's innerHTML write keeps its finding: {got:?}"
    );
    for path in ["/jq-xml-late", "/jq-xml-second"] {
        let got = lab_scan(
            port,
            &["active.dom-xpath-injection"],
            "GET",
            path,
            format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n"),
        );
        assert!(
            got.iter()
                .any(|(n, s, c)| n == "Client-side XPath injection (DOM-based)"
                    && s == "low"
                    && c == "Tentative"),
            "jQuery.parseXML {path}: {got:?}"
        );
    }
    // Benign negative: no sink call -> no finding.
    let got = lab_scan(
        port,
        &["active.dom-json-injection", "active.dom-xpath-injection"],
        "GET",
        "/jq-benign",
        format!("GET /jq-benign HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert!(
        got.is_empty(),
        "benign jQuery page must not report: {got:?}"
    );
}

/// The location.search source reaches six selected families beyond the
/// XSS sinks: the wpdom query canary into storage, cookie,
/// document.domain, JSON.parse and document.evaluate. Coverage is
/// these six, not all fourteen families; the rest are exercised for
/// location.hash in their own fixtures. Skipped when no Chromium is
/// available.
#[test]
fn dom_search_source_reaches_selected_families_against_a_live_lab() {
    crate::test_checks();
    if crate::crawl::chromium_binary().is_none() {
        return;
    }
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, |_method, path, _raw| {
        let body = if path.starts_with("/qsrc") {
            // The probe's query payload is `__proto__[tok_s]=tok_s`; reading
            // location.search wholesale carries tok_s to the sinks.
            r#"<html><body><script>
var s = location.search.slice(1);
document.write('<p>' + s + '</p>');
localStorage.setItem('k', s);
document.cookie = 'x=' + s;
try { document.domain = s; } catch (e) {}
try { JSON.parse(s); } catch (e) {}
try { document.evaluate(s, document, null, 0, null); } catch (e) {}
</script></body></html>"#
        } else {
            "<html><body><p>hello</p></body></html>"
        };
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    let host = format!("127.0.0.1:{port}");
    let got = lab_scan(
        port,
        &[
            "active.dom-xss",
            "active.dom-storage-manipulation",
            "active.dom-cookie-manipulation",
            "active.dom-document-domain",
            "active.dom-json-injection",
            "active.dom-xpath-injection",
        ],
        "GET",
        "/qsrc",
        format!("GET /qsrc HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    // burp.Zwf8's confidence mapping is established for location.hash
    // only: a location.search hit is the base issue at Tentative.
    for name in [
        "Cross-site scripting (DOM-based)",
        "HTML5 storage manipulation (DOM-based)",
        "Cookie manipulation (DOM-based)",
        "Document domain manipulation (DOM-based)",
        "Client-side JSON injection (DOM-based)",
        "Client-side XPath injection (DOM-based)",
    ] {
        assert!(
            got.iter().any(|(n, _, c)| n == name && c == "Tentative"),
            "{name}: {got:?}"
        );
    }
}

/// A script that reads one named query parameter (issue #1832), against
/// the same page written safely. Skipped when no Chromium is available.
#[test]
fn dom_named_query_parameter_against_a_live_lab() {
    crate::test_checks();
    if crate::crawl::chromium_binary().is_none() {
        return;
    }
    let requests = std::sync::Arc::new(webprobe_support::sync::Mutex::new(Vec::new()));
    let seen = requests.clone();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, move |_method, path, raw| {
        if raw.is_empty() {
            return String::new();
        }
        seen.lock().push(path.to_string());
        let (page, query) = path.split_once('?').unwrap_or((path, ""));
        let param = |name: &str| {
            query
                .split('&')
                .find_map(|p| p.strip_prefix(&format!("{name}=")))
                .map(util::url_decode)
                .unwrap_or_default()
        };
        const Q: &str = "var p = new URLSearchParams(location.search), q = p.get('q');\
             var o = document.getElementById('o');";
        const ESC: &str =
            "function esc(s) { return s.replace(/&/g, '&amp;').replace(/</g, '&lt;'); }";
        let body = match page {
            // The four pages of the issue.
            "/d1" => "o.innerHTML = new URLSearchParams(location.search).get('q');".to_string(),
            "/d2" => "var v = {}; location.search.slice(1).split('&').forEach(function (kv) {\
                      var i = kv.indexOf('='); v[kv.slice(0, i)] = decodeURIComponent(kv.slice(i + 1)); });\
                      o.innerHTML = v.q;"
                .into(),
            "/d3" => format!("{Q} o['inner' + 'HTML'] = q;"),
            "/d4" => "o.innerHTML = location.hash;".into(),
            // Deep in a template, and a parameter with a bracket in its name.
            "/deep" => format!("{Q} o.innerHTML = '<p>' + 'x'.repeat(600) + q + '</p>';"),
            // So with the fragment, after many sinks that prove nothing, and
            // on a page that changes how lists are written as JSON (#1979).
            "/deephash" => "o.innerHTML = '<p>' + 'x'.repeat(600) + location.hash + '</p>';".into(),
            "/crowded" => format!(
                "{Q} for (var i = 0; i < 400; i++) {{\
                 document.createElement('a').href = '/find?n=' + i + '&q=' + encodeURIComponent(q); }}\
                 o.innerHTML = q;"
            ),
            "/tojson" => format!(
                "Array.prototype.toJSON = function () {{ return 'list'; }}; {Q} o.innerHTML = q;"
            ),
            "/bracket" => format!("{Q} o.innerHTML = p.get('f[x]');"),
            // The script hangs on another parameter's value.
            "/mode" => format!("{Q} if (p.get('mode') === 'view') {{ o.innerHTML = q; }}"),
            // The server does: any other id is not found.
            "/id" => format!("{Q} o.innerHTML = q;"),
            "/idhash" => "o.innerHTML = location.hash;".into(),
            // The safe twins.
            "/s1" => format!("{Q} o.textContent = q;"),
            "/s2" => format!("{ESC} {Q} o.innerHTML = '<b>' + esc(q) + '</b>';"),
            "/s3" => format!("{Q} o.innerHTML = '<i>' + encodeURIComponent(q) + '</i>';"),
            "/s4" => format!("{Q} o.title = q; o['text' + 'Content'] = q;"),
            // Only the server reflects it, encoded; the script moves the markup.
            "/s5" => "document.getElementById('c').innerHTML = document.getElementById('r').innerHTML;".into(),
            // Reflected as it is, which the reflected check is for.
            "/s6" => "o.innerHTML = '<p>static</p>';".into(),
            // Links and requests that pass the value on as an argument.
            "/s7" => format!(
                "{Q} var a = document.createElement('a'); a.href = '/find?q=' + encodeURIComponent(q);\
                 history.replaceState(null, '', '?q=' + encodeURIComponent(q));"
            ),
            _ => String::new(),
        };
        let reflected = match page {
            "/s5" => util::html_encode(&param("q")),
            "/s6" => param("q"),
            _ => String::new(),
        };
        let found = !page.starts_with("/id") || param("id") == "5";
        let body = if found {
            format!(
                "<html><body><div id=o></div><p id=r>{reflected}</p><p id=c></p><script>{body}</script></body></html>"
            )
        } else {
            "<html><body>not found</body></html>".into()
        };
        format!(
            "HTTP/1.1 {}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            if found { "200 OK" } else { "404 Not Found" },
            body.len()
        )
    });
    let host = format!("127.0.0.1:{port}");
    let dom: Vec<&str> = crate::scan::check_catalogue()
        .into_iter()
        .map(|(id, ..)| id)
        .filter(|id| id.starts_with("active.dom-"))
        .collect();
    let scan = |path: &str| {
        let got = lab_scan(
            port,
            &dom,
            "GET",
            path,
            format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n"),
        );
        let page = |p: &str| p.split('?').next().unwrap_or(p).to_string();
        let requests = requests.lock();
        let sent = requests.iter().filter(|p| page(p) == page(path));
        (got, sent.count())
    };
    let xss = |confidence: &str| {
        vec![(
            "Cross-site scripting (DOM-based)".to_string(),
            "high".to_string(),
            confidence.to_string(),
        )]
    };
    // (page, its findings, requests: the baseline, then the loads and, for
    // a page that refused the changed values, one per value).
    let cases = [
        ("/d1?q=hello", xss("Tentative"), 2),
        ("/d2?q=hello", xss("Tentative"), 2),
        ("/d3?q=hello", xss("Tentative"), 2),
        ("/d4?q=hello", xss("Firm"), 2),
        ("/deep?q=", xss("Tentative"), 2),
        ("/deephash?q=hello", xss("Firm"), 2),
        ("/crowded?q=hello", xss("Tentative"), 2),
        ("/tojson?q=hello", xss("Tentative"), 2),
        ("/bracket?f[x]=hello", xss("Tentative"), 2),
        ("/mode?mode=view&q=hello", xss("Tentative"), 3),
        ("/id?id=5&q=hello", xss("Tentative"), 5),
        ("/idhash?id=5", xss("Firm"), 3),
        ("/s1?q=hello", vec![], 2),
        ("/s2?q=hello", vec![], 2),
        ("/s3?q=hello", vec![], 2),
        ("/s4?q=hello", vec![], 2),
        ("/s5?q=hello", vec![], 2),
        ("/s6?q=hello", vec![], 2),
        ("/s7?q=hello", vec![], 2),
    ];
    let mut wrong: Vec<String> = Vec::new();
    for group in cases.chunks(3) {
        std::thread::scope(|threads| {
            let running: Vec<_> = group
                .iter()
                .map(|(path, ..)| threads.spawn(|| scan(path)))
                .collect();
            for ((path, findings, sent), scan) in group.iter().zip(running) {
                let got = scan.join().unwrap();
                if (&got.0, got.1) != (findings, *sent) {
                    wrong.push(format!("{path}: {got:?}"));
                }
            }
        });
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// DOM family scope: a POST history entry and a non-HTML baseline each
/// produce empty findings. Only the findings are asserted here;
/// browser launch and request traffic are not.
#[test]
fn dom_families_skip_non_get_and_non_html() {
    crate::test_checks();
    if crate::crawl::chromium_binary().is_none() {
        return;
    }
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, |_method, path, _raw| {
        let (body, ct) = if path.starts_with("/plain") {
            ("plain text, no script context", "text/plain")
        } else {
            (
                "<html><body><script>document.write(location.hash.slice(1));</script></body></html>",
                "text/html",
            )
        };
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    let host = format!("127.0.0.1:{port}");
    let got = lab_scan(
        port,
        &["active.dom-xss"],
        "POST",
        "/xss",
        format!("POST /xss HTTP/1.1\r\nHost: {host}\r\nContent-Length: 0\r\n\r\n"),
    );
    assert!(got.is_empty(), "POST entry produced DOM findings: {got:?}");
    let got = lab_scan(
        port,
        &["active.dom-xss"],
        "GET",
        "/plain",
        format!("GET /plain HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert!(
        got.is_empty(),
        "non-HTML baseline produced DOM findings: {got:?}"
    );
}

/// Property-assignment fixtures for the setter sinks (the wrapSetter
/// and constructor-adjacent hooks): the pages assign the actual DOM
/// properties, not setAttribute strings. The aggregate /prop-data page
/// (input.value, document.title, window.name, anchor.target,
/// script.text) establishes the data family from property assignment;
/// per-setter attribution is not asserted. The link sinks are split
/// per case: anchor.href, button.formAction and input.formAction (the
/// camelCase IDL property). Skipped when no Chromium is available.
#[test]
fn dom_property_assignment_fixtures_against_a_live_lab() {
    crate::test_checks();
    if crate::crawl::chromium_binary().is_none() {
        return;
    }
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, |_method, path, _raw| {
        let body = if path.starts_with("/prop-data") {
            r#"<html><body><script>
var h = location.hash.slice(1);
var i = document.createElement('input'); i.value = h;
document.title = h;
window.name = h;
var a = document.createElement('a'); a.target = h;
var s = document.createElement('script'); s.text = h;
</script></body></html>"#
        } else if path.starts_with("/prop-link") {
            r#"<html><body><script>
var a = document.createElement('a'); a.href = location.hash.slice(1);
</script></body></html>"#
        } else if path.starts_with("/prop-formaction-btn") {
            // the IDL property is camelCase formAction: a lowercase
            // `formaction` hook never sees this assignment
            "<html><body><script>var b = document.createElement('button'); b.formAction = location.hash.slice(1);</script></body></html>"
        } else if path.starts_with("/prop-formaction-input") {
            "<html><body><script>var i = document.createElement('input'); i.formAction = location.hash.slice(1);</script></body></html>"
        } else {
            "<html><body><p>hello</p></body></html>"
        };
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    let host = format!("127.0.0.1:{port}");
    let got = lab_scan(
        port,
        &["active.dom-data-manipulation"],
        "GET",
        "/prop-data",
        format!("GET /prop-data HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert!(
        got.iter()
            .any(|(n, s, c)| n == "DOM data manipulation (DOM-based)"
                && s == "info"
                && c == "Firm"),
        "property assignments: {got:?}"
    );
    for page in [
        "/prop-link",
        "/prop-formaction-btn",
        "/prop-formaction-input",
    ] {
        let got = lab_scan(
            port,
            &["active.dom-link-manipulation"],
            "GET",
            page,
            format!("GET {page} HTTP/1.1\r\nHost: {host}\r\n\r\n"),
        );
        assert!(
            got.iter()
                .any(|(n, s, c)| n == "Link manipulation (DOM-based)" && s == "low" && c == "Firm"),
            "{page}: {got:?}"
        );
    }
}

/// R-10 batch 2: the three GraphQL checks against a live endpoint.
/// The lab answers the introspection query with a schema, the
/// `query{__type}` probe with a suggestion error, and the query in
/// every carrying style (JSON body, GET parameter, form body).
#[test]
fn r10_graphql_checks_against_a_live_lab() {
    crate::test_checks();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, |_method, _path, raw| {
        let (body, ct) = if raw.contains("__schema") {
            (r#"{"data":{"__schema":{"queryType":{"name":"Query"},"mutationType":null,"types":[]}}}"#.to_string(), "application/json")
        } else if raw.contains("__typename") {
            (
                r#"{"data":{"__typename":"Query"}}"#.to_string(),
                "application/json",
            )
        } else if raw.contains("query{__type}") || raw.contains("query%7B__type%7D") {
            (r#"{"errors":[{"message":"Field '__type' must have a selection of subfields. Did you mean '__type { ... }'?"}]}"#.to_string(), "application/json")
        } else {
            (
                r#"{"data":{"user":{"name":"alice"}}}"#.to_string(),
                "application/json",
            )
        };
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    let host = format!("127.0.0.1:{port}");
    let req = format!(
        "POST /graphql HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: 32\r\n\r\n{{\"query\":\"query{{ user {{ name }} }}\"}}"
    );
    let got = lab_scan(
        port,
        &[
            "active.graphql-introspection",
            "active.graphql-suggestions",
            "active.graphql-content-type",
        ],
        "POST",
        "/graphql",
        req,
    );
    let got: Vec<(&str, &str, &str)> = got
        .iter()
        .map(|(a, b, c)| (a.as_str(), b.as_str(), c.as_str()))
        .collect();
    assert!(
        got.contains(&("GraphQL introspection enabled", "low", "Certain")),
        "{got:?}"
    );
    assert!(
        got.contains(&("GraphQL suggestions enabled", "low", "Certain")),
        "{got:?}"
    );
    assert!(
        got.contains(&("GraphQL content type not validated", "low", "Certain")),
        "{got:?}"
    );
}

/// F-02 (#1296) acceptance: all five GraphQL issue types against a
/// permissive lab, and none of the three misconfigurations against a
/// hardened one (introspection off, no field suggestions, JSON only).
#[test]
fn f02_graphql_pack_all_five_and_nothing_on_a_hardened_server() {
    crate::test_checks();
    fn reply(ct: &str, status: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }
    let gql = |hardened: bool| {
        move |_method: &str, path: &str, raw: &str| {
            let json = raw
                .split_once("\r\n\r\n")
                .map(|(h, _)| {
                    h.to_ascii_lowercase()
                        .contains("content-type: application/json")
                })
                .unwrap_or(false);
            if !path.starts_with("/graphql") {
                return reply("text/html", "404 Not Found", "<html>none</html>");
            }
            if hardened && !json {
                return reply(
                    "application/json",
                    "415 Unsupported Media Type",
                    r#"{"errors":[{"message":"Unsupported content type"}]}"#,
                );
            }
            let body = if raw.contains("__schema") {
                if hardened {
                    r#"{"errors":[{"message":"GraphQL introspection is not allowed"}]}"#
                } else {
                    r#"{"data":{"__schema":{"queryType":{"name":"Query"},"mutationType":null,"types":[]}}}"#
                }
            } else if raw.contains("query{__type}") || raw.contains("query%7B__type%7D") {
                if hardened {
                    r#"{"errors":[{"message":"Validation error"}]}"#
                } else {
                    r#"{"errors":[{"message":"Field '__type' must have a selection of subfields. Did you mean '__type { ... }'?"}]}"#
                }
            } else if raw.contains("__typename") {
                r#"{"data":{"__typename":"Query"}}"#
            } else {
                r#"{"data":{"user":{"name":"alice"}}}"#
            };
            reply("application/json", "200 OK", body)
        }
    };
    let checks = [
        "active.graphql-endpoint-discovered",
        "active.graphql-introspection",
        "active.graphql-suggestions",
        "active.graphql-content-type",
    ];
    let scan = |hardened: bool| {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = lab_serve(l, gql(hardened));
        let host = format!("127.0.0.1:{port}");
        let req = format!(
            "POST /graphql HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: 32\r\n\r\n{{\"query\":\"query{{ user {{ name }} }}\"}}"
        );
        let mut got: Vec<String> = lab_scan(port, &checks, "POST", "/graphql", req.clone())
            .into_iter()
            .map(|(n, ..)| n)
            .collect();
        // The passive type, on the item's own exchange.
        let resp = reply(
            "application/json",
            "200 OK",
            r#"{"data":{"user":{"name":"alice"}}}"#,
        );
        let e = crate::net::HistEntry {
            method: "POST".into(),
            host: "127.0.0.1".into(),
            port,
            path: "/graphql".into(),
            req_raw: req.into_bytes().into(),
            resp_raw: Some(resp.into_bytes().into()),
            ..Default::default()
        };
        got.extend(
            crate::scan::passive_checks::run_passive(&e, &|id| {
                id == "passive.graphql-endpoint-found"
            })
            .into_iter()
            .map(|i| i.name),
        );
        got.sort();
        got.dedup();
        got
    };
    assert_eq!(
        scan(false),
        [
            "GraphQL content type not validated",
            "GraphQL endpoint discovered",
            "GraphQL endpoint found",
            "GraphQL introspection enabled",
            "GraphQL suggestions enabled",
        ]
    );
    assert_eq!(
        scan(true),
        ["GraphQL endpoint discovered", "GraphQL endpoint found"],
        "a hardened server is still a GraphQL endpoint, and nothing more"
    );
}

/// F-02 (#1296): the per-host discovery finds a GraphQL endpoint at one of
/// Burp's common paths from a request to another page.
#[test]
fn graphql_endpoint_discovered_against_a_live_lab() {
    crate::test_checks();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, |_method, path, raw| {
        let gql = path.split('?').next() == Some("/graphql") && raw.contains("__typename");
        let (status, body, ct) = if gql {
            (
                "200 OK",
                r#"{"data":{"__typename":"Query"}}"#,
                "application/json",
            )
        } else {
            ("404 Not Found", "not here", "text/plain")
        };
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    let host = format!("127.0.0.1:{port}");
    let req = format!("GET /home HTTP/1.1\r\nHost: {host}\r\n\r\n");
    let got = lab_scan(
        port,
        &["active.graphql-endpoint-discovered"],
        "GET",
        "/home",
        req,
    );
    let got: Vec<(&str, &str, &str)> = got
        .iter()
        .map(|(a, b, c)| (a.as_str(), b.as_str(), c.as_str()))
        .collect();
    assert_eq!(got, [("GraphQL endpoint discovered", "info", "Certain")]);
}

/// F-02 (#1296): the same three checks against a hardened GraphQL server
/// report nothing. It refuses introspection, gives no field suggestions,
/// and answers 415 to anything but a JSON POST.
#[test]
fn graphql_checks_stay_quiet_on_a_hardened_server() {
    crate::test_checks();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, |method, _path, raw| {
        let json_post = method == "POST"
            && raw.lines().any(|l| {
                l.to_ascii_lowercase()
                    .starts_with("content-type: application/json")
            });
        let (status, body, ct) = if !json_post {
            (
                "415 Unsupported Media Type",
                "send JSON".to_string(),
                "text/plain",
            )
        } else if raw.contains("__schema") {
            (
                "200 OK",
                r#"{"errors":[{"message":"GraphQL introspection is not allowed"}]}"#.to_string(),
                "application/json",
            )
        } else if raw.contains("__type") {
            (
                "200 OK",
                r#"{"errors":[{"message":"Field '__type' must have a selection of subfields."}]}"#
                    .to_string(),
                "application/json",
            )
        } else {
            (
                "200 OK",
                r#"{"data":{"user":{"name":"alice"}}}"#.to_string(),
                "application/json",
            )
        };
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    let host = format!("127.0.0.1:{port}");
    let req = format!(
        "POST /graphql HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: 32\r\n\r\n{{\"query\":\"query{{ user {{ name }} }}\"}}"
    );
    let got = lab_scan(
        port,
        &[
            "active.graphql-introspection",
            "active.graphql-suggestions",
            "active.graphql-content-type",
        ],
        "POST",
        "/graphql",
        req,
    );
    assert!(
        got.iter().all(|(name, _, _)| !name.starts_with("GraphQL")),
        "{got:?}"
    );
}

/// R-10 batch 3: SpoofableClientIp and BackupFile against a live lab.
/// The lab echoes the X-Forwarded-For value in its page and serves a
/// copy of /files/index.php at /files/index.php~; everything else
/// under /files/ is a 404, so the random-name controls stay flat.
#[test]
fn r10_spoofable_ip_and_backup_file_against_a_live_lab() {
    crate::test_checks();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, |_method, path, raw| {
        let xff = raw.lines().find_map(|l| {
            l.to_ascii_lowercase()
                .strip_prefix("x-forwarded-for:")
                .map(|v| v.trim().to_string())
        });
        let client = xff.unwrap_or_else(|| "direct".into());
        let (status, body) = match path {
            "/files/index.php" => (
                "200 OK",
                format!("<html><body>files<!-- client {client} --></body></html>"),
            ),
            "/files/index.php~" => ("200 OK", "<?php // backup source ?>".to_string()),
            _ => ("404 Not Found", String::new()),
        };
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    let host = format!("127.0.0.1:{port}");
    let req = format!("GET /files/index.php HTTP/1.1\r\nHost: {host}\r\n\r\n");
    let got = lab_scan(
        port,
        &["active.spoofable-client-ip", "active.backup-file"],
        "GET",
        "/files/index.php",
        req,
    );
    let got: Vec<(&str, &str, &str)> = got
        .iter()
        .map(|(a, b, c)| (a.as_str(), b.as_str(), c.as_str()))
        .collect();
    assert!(
        got.contains(&("Spoofable client IP address", "info", "Firm")),
        "{got:?}"
    );
    assert!(got.contains(&("Backup file", "info", "Certain")), "{got:?}");
}

/// The first four refuse a wrong token, each in its own way, but not a
/// missing one. `/data` looks at none, `/page` is a page that a session
/// rule's token was added to, and the last three give a wrong token no
/// answer that says anything about it.
#[test]
fn credentials_nothing_looks_at_are_no_missing_check() {
    crate::test_checks();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, |_method, target, raw| {
        let json = "application/json";
        let forged = raw.contains("Bearer wp");
        let (status, ct, body) = match target {
            "/checked" if forged => ("401 Unauthorized", json, "{\"error\":1}"),
            "/bad" if forged => ("400 Bad Request", json, "{\"error\":1}"),
            "/crash" if forged => ("500 Internal Server Error", "text/plain", "jwt malformed"),
            "/login" if forged => ("302 Found\r\nLocation: /signin", "text/html", ""),
            "/busy" if forged => ("429 Too Many Requests", json, "{}"),
            "/lost" | "/lost-page" if forged => return String::new(),
            "/checked" | "/bad" | "/crash" | "/login" | "/data" | "/busy" | "/lost" => {
                ("200 OK", json, "{\"id\":1,\"name\":\"a\"}")
            }
            "/page" | "/lost-page" => ("200 OK", "text/html", "<html><title>t</title>home</html>"),
            _ => ("404 Not Found", json, "{}"),
        };
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    let scan = |path: &str| {
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer t\r\n\r\n"
        );
        lab_scan_extra(port, &["active.api-auth-not-enforced"], path, req)
    };
    let is = |severity: &str, confidence: &str| vec![(severity.into(), confidence.into())];
    for path in ["/checked", "/bad", "/crash", "/login"] {
        assert_eq!(scan(path), is("medium", "Firm"), "{path}");
    }
    assert_eq!(scan("/data"), is("low", "Tentative"));
    for path in ["/busy", "/lost", "/lost-page"] {
        assert_eq!(scan(path), is("medium", "Tentative"), "{path}");
    }
    assert!(scan("/page").is_empty());
}

/// R-10 G.15: the lab serves the same page with or without the
/// session cookie on /open (broken access control) and 403s without
/// it on /guarded (enforced). The check must report /open only.
#[test]
fn r10_broken_access_control_against_a_live_lab() {
    crate::test_checks();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, |_method, target, raw| {
        let authed = raw.to_ascii_lowercase().contains("\r\ncookie:");
        let (status, body) = match (target.split('?').next().unwrap_or(""), authed) {
            ("/open", _) => (
                "200 OK",
                "<html><head><title>account</title></head><body>same</body></html>".to_string(),
            ),
            ("/guarded", true) => (
                "200 OK",
                "<html><head><title>account</title></head><body>same</body></html>".to_string(),
            ),
            ("/guarded", false) => (
                "403 Forbidden",
                "<html><head><title>denied</title></head></html>".to_string(),
            ),
            _ => ("404 Not Found", String::new()),
        };
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    let host = format!("127.0.0.1:{port}");
    // Session material removed (cookie + x-*) and the page unchanged:
    // reported.
    let req = format!("GET /open HTTP/1.1\r\nHost: {host}\r\nCookie: sid=abc\r\nX-Csrf: t\r\n\r\n");
    let got = lab_scan(port, &["active.broken-access-control"], "GET", "/open", req);
    assert!(
        got.iter()
            .any(|(i, s, c)| i == "Broken access control" && s == "info" && c == "Tentative"),
        "{got:?}"
    );
    // The response changes without the session: not reported.
    let req = format!("GET /guarded HTTP/1.1\r\nHost: {host}\r\nCookie: sid=abc\r\n\r\n");
    let got = lab_scan(
        port,
        &["active.broken-access-control"],
        "GET",
        "/guarded",
        req,
    );
    assert!(got.is_empty(), "{got:?}");
    // Nothing to remove: not reported.
    let req = format!("GET /open HTTP/1.1\r\nHost: {host}\r\n\r\n");
    let got = lab_scan(port, &["active.broken-access-control"], "GET", "/open", req);
    assert!(got.is_empty(), "{got:?}");
    // Only a preference cookie and an x- header, no session: not run.
    let req = format!(
        "GET /open HTTP/1.1\r\nHost: {host}\r\nCookie: language=en\r\nX-User-Email: a@b\r\n\r\n"
    );
    let got = lab_scan(port, &["active.broken-access-control"], "GET", "/open", req);
    assert!(got.is_empty(), "{got:?}");
    // A bearer token is session material: reported.
    let req = format!("GET /open HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer t\r\n\r\n");
    let got = lab_scan(port, &["active.broken-access-control"], "GET", "/open", req);
    assert!(
        got.iter().any(|(i, _, _)| i == "Broken access control"),
        "{got:?}"
    );
}

#[test]
fn bac_non_get_sends_no_requests_beyond_the_scanner_baseline() {
    crate::test_checks();
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    let requests = Arc::new(AtomicUsize::new(0));
    let seen = requests.clone();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(listener, move |_, _, _| {
        seen.fetch_add(1, Ordering::SeqCst);
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".into()
    });
    for method in ["POST", "HEAD"] {
        requests.store(0, Ordering::SeqCst);
        let req = format!(
            "{method} / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: sid=abc\r\nContent-Length: 0\r\n\r\n"
        );
        let issues = lab_scan(port, &["active.broken-access-control"], method, "/", req);
        assert!(issues.is_empty(), "{method} must be skipped");
        assert_eq!(
            requests.load(Ordering::SeqCst),
            1,
            "{method}: only the scanner baseline is allowed"
        );
    }
}

#[test]
fn host_probe_checks_use_expected_requests_and_reject_soft_errors() {
    crate::test_checks();
    use std::sync::Arc;
    use webprobe_support::sync::Mutex;
    for positive in [true, false] {
        let captured = Arc::new(Mutex::new(Vec::<(String, String, String)>::new()));
        let seen = captured.clone();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = lab_serve(listener, move |method, path, raw| {
            seen.lock().push((method.into(), path.into(), raw.into()));
            let (status, content_type, body) = if path == "/robots.txt" {
                if positive {
                    ("200 OK", "text/plain", "User-agent: *\nDisallow: /admin")
                } else {
                    ("200 OK", "text/html", "<html>User-agent: * Allow: /</html>")
                }
            } else if method == "POST" {
                if positive {
                    (
                        "500 Internal Server Error",
                        "text/x-component",
                        "0:E{\"digest\":\"abc\"}",
                    )
                } else {
                    (
                        "500 Internal Server Error",
                        "text/plain",
                        "Error: invalid digest supplied",
                    )
                }
            } else {
                ("200 OK", "text/x-component", "ok")
            };
            format!(
                "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        });
        let req = format!("GET /start HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        let issues = lab_scan(
            port,
            &["active.robots-txt", "active.react2shell"],
            "GET",
            "/start",
            req,
        );
        assert_eq!(issues.len(), if positive { 2 } else { 0 }, "{issues:?}");
        let captured = captured.lock();
        assert_eq!(captured.len(), 3, "one baseline and two probes");
        assert_eq!(
            captured
                .iter()
                .filter(|(m, p, _)| m == "GET" && p == "/robots.txt")
                .count(),
            1
        );
        let post = captured
            .iter()
            .find(|(m, p, _)| m == "POST" && p == "/")
            .unwrap();
        assert!(post.2.contains("Next-Action:"));
        assert!(post.2.contains("[\"$1:a:a\"]"));
    }
}

#[test]
fn react2shell_does_not_post_without_a_fingerprint() {
    crate::test_checks();
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    let count = Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(listener, move |_, _, _| {
        seen.fetch_add(1, Ordering::SeqCst);
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".into()
    });
    let req = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    let issues = lab_scan(port, &["active.react2shell"], "GET", "/", req);
    assert!(issues.is_empty());
    assert_eq!(count.load(Ordering::SeqCst), 1, "baseline only, no POST");
    assert!(is_burp_issue(
        "React Server Components remote code execution (React2Shell)"
    ));
}

/// Host-probe dedupe claims must be released when the probe's transport
/// fails, so a later scan of the same host retries instead of treating
/// the host as done. The lab drops the first /robots.txt GET and the
/// first React2Shell POST (accepted, then closed without a response)
/// and answers the retries; a second scan of the same entry must send
/// both probes again and report both issues.
#[test]
fn host_probe_claim_is_released_when_the_probe_transport_fails() {
    crate::test_checks();
    use std::io::{Read, Write};
    use std::sync::Arc;
    use webprobe_support::sync::Mutex;
    // (robots GET attempts, react2shell POST attempts), across both scans.
    let attempts = Arc::new(Mutex::new((0usize, 0usize)));
    let seen = attempts.clone();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in listener.incoming().flatten() {
            let seen = seen.clone();
            std::thread::spawn(move || {
                let mut s = s;
                let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                // Peek (without consuming) until the request head classifies.
                // For a "dropped" probe the socket is then closed with the
                // request still unread, which makes the kernel RST the
                // connection: a real transport failure, not a clean EOF.
                let mut buf = [0u8; 8192];
                let head_len = loop {
                    match s.peek(&mut buf) {
                        Ok(0) => return,
                        Ok(m) => {
                            if String::from_utf8_lossy(&buf[..m])
                                .find("\r\n\r\n")
                                .is_some()
                            {
                                break m;
                            }
                        }
                        Err(_) => return,
                    }
                };
                let head = String::from_utf8_lossy(&buf[..head_len]).to_string();
                let method = head.split_whitespace().next().unwrap_or("").to_string();
                let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                let probe = if path == "/robots.txt" {
                    let mut a = seen.lock();
                    a.0 += 1;
                    Some((a.0, false))
                } else if method == "POST" {
                    let mut a = seen.lock();
                    a.1 += 1;
                    Some((a.1, true))
                } else {
                    None
                };
                if let Some((1, _)) = probe {
                    // First probe of each kind: drop with the request unread.
                    return;
                }
                // Answered request: consume it fully, then respond.
                let mut raw = Vec::new();
                loop {
                    let n = s.read(&mut buf).unwrap_or(0);
                    raw.extend_from_slice(&buf[..n]);
                    let done = String::from_utf8_lossy(&raw)
                        .find("\r\n\r\n")
                        .is_some_and(|h| {
                            let cl = String::from_utf8_lossy(&raw[..h])
                                .lines()
                                .find_map(|l| {
                                    l.to_ascii_lowercase()
                                        .strip_prefix("content-length:")
                                        .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                                })
                                .unwrap_or(0);
                            raw.len() >= h + 4 + cl
                        });
                    if n == 0 || done {
                        break;
                    }
                }
                let resp = match probe {
                    Some((_, false)) => {
                        let body = "User-agent: *\nDisallow: /admin";
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    }
                    Some((_, true)) => {
                        let body = "0:E{\"digest\":\"abc\"}";
                        format!(
                            "HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/x-component\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    }
                    None => {
                        // Baseline: Next.js/RSC fingerprint so React2Shell arms.
                        "HTTP/1.1 200 OK\r\nContent-Type: text/x-component\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_string()
                    }
                };
                let _ = s.write_all(resp.as_bytes());
            });
        }
    });
    // One Shared for both scans: start_active_scan does not reset
    // scan_state (only crawl_and_audit does), so a claim that survives
    // the first scan would suppress the retry in the second.
    let shared = crate::net::Shared::new();
    let mut cfg = crate::scan_config::ScanConfig::default();
    for (id, ..) in crate::scan::check_catalogue() {
        if !["active.robots-txt", "active.react2shell"].contains(&id) {
            cfg.disabled_checks.insert(id.into());
        }
    }
    *crate::scan_config::shared_config(&shared).lock() = cfg;
    let run_scan = |shared: &Arc<crate::net::Shared>| {
        let mut e = crate::net::HistEntry {
            method: "GET".into(),
            host: "127.0.0.1".into(),
            port,
            path: "/start".into(),
            ..Default::default()
        };
        e.req_raw = format!("GET /start HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
            .into_bytes()
            .into();
        crate::scan::start_active_scan(shared.clone(), e, &[], &[]);
        let t0 = std::time::Instant::now();
        while shared.scan.is_busy() && t0.elapsed() < std::time::Duration::from_secs(60) {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(!shared.scan.is_busy(), "scan did not finish");
    };
    // First scan: both probes die on the wire, so nothing is reported and
    // both claims must be released.
    run_scan(&shared);
    assert_eq!(*attempts.lock(), (1, 1), "one attempt each");
    assert!(
        shared.issues.lock().is_empty(),
        "dropped probes report nothing"
    );
    // Second scan of the same host: a retained claim would skip the probe;
    // released claims mean both probes run again and both issues report.
    run_scan(&shared);
    assert_eq!(*attempts.lock(), (2, 2), "released claims are retried");
    let issues = shared.issues.lock();
    let names: Vec<&str> = issues.iter().map(|i| i.name.as_str()).collect();
    assert!(names.contains(&"Robots.txt file"), "{names:?}");
    assert!(
        names.contains(&"React Server Components remote code execution (React2Shell)"),
        "{names:?}"
    );
}

/// R-10 web cache poisoning (Zp22 / Zg1g rule): reported only when a
/// clean request with the probe's cache buster gets the poisoned page
/// back. The lab reflects X-Forwarded-Host; with `cache` on it caches
/// whole responses keyed on the full request target (path + query).
fn cache_lab(cache: bool) -> u16 {
    let store = std::sync::Arc::new(webprobe_support::sync::Mutex::new(
        std::collections::HashMap::<String, String>::new(),
    ));
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    lab_serve(l, move |_method, target, raw| {
        if cache && let Some(hit) = store.lock().get(target) {
            return hit.clone();
        }
        let xfh = raw
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("x-forwarded-host")
                    .then(|| v.trim().to_string())
            })
            .unwrap_or_else(|| "lab.test".into());
        let body = format!(
            "<html><head><script src=\"//{xfh}/app.js\"></script></head><body>home</body></html>"
        );
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nCache-Control: public, max-age=60\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        if cache {
            store.lock().insert(target.to_string(), resp.clone());
        }
        resp
    })
}

#[test]
fn r10_cache_poisoning_needs_a_clean_retrieval() {
    crate::test_checks();
    let keep = ["active.web-cache-poisoning"];
    let port = cache_lab(true);
    let req = format!("GET /home HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    let got = lab_scan(port, &keep, "GET", "/home", req);
    assert!(
        got.iter()
            .any(|(n, s, c)| n == "Web cache poisoning" && s == "high" && c == "Certain"),
        "cached lab: {got:?}"
    );
    // Reflection with no cache: never poisoning.
    let port = cache_lab(false);
    let req = format!("GET /home HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    let got = lab_scan(port, &keep, "GET", "/home", req);
    assert!(
        !got.iter().any(|(n, ..)| n == "Web cache poisoning"),
        "uncached lab: {got:?}"
    );
}

/// R-10 point checks: Expression Language and XPath injection against
/// a live lab. The lab "evaluates" Burp's EL probe (echoing d1 z b z
/// d2 back) and answers a value with a trailing quote with an XPath
/// error message.
#[test]
fn r10_el_and_xpath_against_a_live_lab() {
    crate::test_checks();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, |_method, target, _raw| {
        let q = target
            .split_once('?')
            .map(|(_, q)| q.to_string())
            .unwrap_or_default();
        let v = q
            .split('&')
            .find_map(|kv| kv.strip_prefix("name="))
            .unwrap_or("");
        let v = util::url_decode(&v.replace('+', " "));
        let el = regex::Regex::new(r#"([a-z]+)\$\{"z([a-z]+)z"\.toString\(\)\.replace\("([a-z]+)", "([a-z]+)"\)\}([a-z]+)"#).unwrap();
        let body = if let Some(c) = el.captures(&v) {
            format!(
                "<html><body>profile {}{}{}{}{}</body></html>",
                &c[1], "z", &c[4], "z", &c[5]
            )
        } else if v.ends_with('\'') || v.ends_with('"') {
            "<html><body>javax.xml.xpath.XPathExpressionException: Unexpected quote</body></html>"
                .to_string()
        } else {
            "<html><body>profile page</body></html>".to_string()
        };
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    let host = format!("127.0.0.1:{port}");
    let req = format!("GET /profile?name=x HTTP/1.1\r\nHost: {host}\r\n\r\n");
    let got = lab_scan(
        port,
        &[
            "active.expression-language-injection",
            "active.xpath-injection",
        ],
        "GET",
        "/profile?name=x",
        req,
    );
    let got: Vec<(&str, &str, &str)> = got
        .iter()
        .map(|(a, b, c)| (a.as_str(), b.as_str(), c.as_str()))
        .collect();
    assert!(
        got.contains(&("Expression Language injection", "high", "Certain")),
        "{got:?}"
    );
    assert!(
        got.contains(&("XPath injection", "high", "Firm")),
        "{got:?}"
    );
}

/// F-01 (#1295) false side of the EL and XPath lab: a page that shows
/// the value as sent (the EL expression unevaluated, quotes and all) and
/// never errors raises neither issue.
#[test]
fn el_and_xpath_are_not_reported_on_a_page_that_only_echoes() {
    crate::test_checks();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, |_method, target, _raw| {
        let v = target
            .split_once('?')
            .and_then(|(_, q)| q.split('&').find_map(|kv| kv.strip_prefix("name=")))
            .unwrap_or("")
            .to_string();
        let v = util::url_decode(&v.replace('+', " "));
        let body = format!("<html><body>profile of {v} (xpath lookup ok)</body></html>");
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    let host = format!("127.0.0.1:{port}");
    let req = format!("GET /profile?name=x HTTP/1.1\r\nHost: {host}\r\n\r\n");
    let got = lab_scan(
        port,
        &[
            "active.expression-language-injection",
            "active.xpath-injection",
        ],
        "GET",
        "/profile?name=x",
        req,
    );
    assert!(
        !got.iter()
            .any(|(n, ..)| n == "Expression Language injection" || n == "XPath injection"),
        "{got:?}"
    );
}

#[test]
fn collaborator_everywhere_builds_burps_request_set() {
    let collab = |slot: &str| Some(format!("{slot}.oast.test"));
    let probes = everywhere_probes("shop.test:8080", "shop.test", 8080, true, false, &collab);
    let first_lines: Vec<&str> = probes
        .iter()
        .map(|p| p.request.split("\r\n").next().unwrap())
        .collect();
    assert_eq!(
        first_lines,
        vec![
            "GET / HTTP/1.1",
            "GET / HTTP/1.1",
            "GET / HTTP/1.1",
            "GET @authfrag.oast.test/ HTTP/1.1",
            "GET http://absurl.oast.test/ HTTP/1.1",
            "GET / HTTP/1.1",
            "CONNECT connect.oast.test:443 HTTP/1.1"
        ]
    );
    assert!(probes[0].request.contains("\r\nHost: host.oast.test\r\nPragma: no-cache\r\nCache-Control: no-cache, no-transform\r\nConnection: close\r\n\r\n"));
    assert!(
        probes[1]
            .request
            .contains("\r\nHost: shop.test:8080\r\nX-Forwarded-Host: xfh.oast.test\r\n")
    );
    assert!(
        probes[2]
            .request
            .contains("\r\nHost: shop.test:8080@hostauth.oast.test\r\n")
    );
    // One request carries the six client-IP / Referer headers, an id each.
    let combined = &probes[5];
    assert_eq!(
        combined.ids.iter().map(|(s, _, _)| *s).collect::<Vec<_>>(),
        vec!["xff", "tci", "xrip", "referer", "wap", "scraped"]
    );
    assert!(combined.request.contains(
        "\r\nReferer: http://referer.oast.test/\r\nX-WAP-Profile: http://wap.oast.test/wap.xml\r\n"
    ));
    assert_eq!(combined.ids[3].2, "HTTP Referer header");
    // Behind an upstream proxy: no request-line variants (Zs61.Zu).
    let proxied = everywhere_probes("shop.test", "shop.test", 80, false, false, &collab);
    assert_eq!(proxied.len(), 4);
    assert!(
        probes.iter().all(|p| p.sni.is_none()),
        "no SNI variant over plain HTTP"
    );
    // No Collaborator ids: nothing to send.
    assert!(everywhere_probes("h", "h", 80, true, true, &|_| None).is_empty());
}

/// D-12: an HTTPS target adds burp.Zs61.Zu's SNI request after the
/// request-line variants and before the combined headers (also behind
/// an upstream proxy: it sits outside the direct-only branch).
#[test]
fn collaborator_everywhere_sni_probe_for_https_targets() {
    let collab = |slot: &str| Some(format!("{slot}.oast.test"));
    for direct in [true, false] {
        let probes = everywhere_probes("shop.test", "shop.test", 443, direct, true, &collab);
        let slots: Vec<&str> = probes.iter().map(|p| p.ids[0].0).collect();
        let want: &[&str] = if direct {
            &[
                "host", "xfh", "hostauth", "authfrag", "absurl", "sni", "xff", "connect",
            ]
        } else {
            &["host", "xfh", "hostauth", "sni", "xff"]
        };
        assert_eq!(slots, want);
        let sni = probes.iter().find(|p| p.ids[0].0 == "sni").unwrap();
        assert_eq!(sni.sni.as_deref(), Some("sni.oast.test"));
        assert_eq!(
            sni.request,
            "GET / HTTP/1.1\r\nHost: sni.oast.test\r\nPragma: no-cache\r\nCache-Control: no-cache, no-transform\r\nConnection: close\r\n\r\n"
        );
        assert_eq!(
            sni.ids,
            vec![(
                "sni",
                "sni.oast.test".to_string(),
                "SSL SNI value and the HTTP Host header"
            )]
        );
        assert_eq!(probes.iter().filter(|p| p.sni.is_some()).count(), 1);
    }
}

/// D-12 at a loopback HTTPS lab: the scan's Collaborator-everywhere
/// check connects to the target and sends the SNI probe with the
/// Collaborator name in the ClientHello; every other request carries
/// the target's own name.
#[test]
fn collaborator_everywhere_sends_the_sni_probe_to_a_tls_lab() {
    crate::test_checks();
    let shared = crate::net::Shared::new();
    let (port, log) = crate::net::tls_sni_lab(&shared);
    let mut cfg = crate::scan_config::ScanConfig::default();
    for (id, ..) in crate::scan::check_catalogue() {
        if id != "active.collaborator-everywhere" {
            cfg.disabled_checks.insert(id.into());
        }
    }
    *crate::scan_config::shared_config(&shared).lock() = cfg;
    let mut e = crate::net::HistEntry {
        method: "GET".into(),
        host: "localhost".into(),
        port,
        path: "/".into(),
        https: true,
        ..Default::default()
    };
    e.req_raw = format!("GET / HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n")
        .into_bytes()
        .into();
    let oob: Vec<(String, String, String)> = ["host", "sni"]
        .iter()
        .map(|s| {
            (
                format!("#host:ce:{s}"),
                format!("tok{s}"),
                format!("tok{s}.oast.test"),
            )
        })
        .collect();
    crate::scan::start_active_scan(shared.clone(), e, &oob, &[]);
    let t0 = std::time::Instant::now();
    while shared.scan.is_busy() && t0.elapsed() < std::time::Duration::from_secs(60) {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(!shared.scan.is_busy(), "scan did not finish");
    let seen: Vec<(Option<String>, Option<String>)> = log
        .lock()
        .iter()
        .map(|(_, sni, head)| {
            (
                sni.clone(),
                head.lines()
                    .find_map(|l| l.strip_prefix("Host: ").map(str::to_string)),
            )
        })
        .collect();
    let s = |v: &str| Some(v.to_string());
    assert!(
        seen.contains(&(s("toksni.oast.test"), s("toksni.oast.test"))),
        "{seen:?}"
    );
    assert!(
        seen.contains(&(s("localhost"), s("tokhost.oast.test"))),
        "{seen:?}"
    );
    assert_eq!(
        seen.iter()
            .filter(|(sni, _)| sni.as_deref() != Some("localhost"))
            .count(),
        1,
        "{seen:?}"
    );
}

#[test]
fn inband_oob_resource_load_uses_burps_text() {
    let token = "abc123xyz";
    let marker = webprobe_collab::collaborator::inband_marker(token);
    assert_eq!(marker, "zyx321cba");
    let resp = format!(
        "HTTP/1.1 200 OK\r\n\r\n<p>Preview: <html><body>{}</body></html></p>",
        marker.to_uppercase()
    );
    assert!(inband_hit(resp.as_bytes(), token), "searched ignoring case");
    assert!(
        !inband_hit(b"HTTP/1.1 200 OK\r\n\r\nabc123xyz", token),
        "the id echoed as sent is not the served content"
    );
    let e = HistEntry {
        host: "h".into(),
        path: "/p?u=1".into(),
        ..Default::default()
    };
    let delivery = webprobe_collab::oob::delivery_sentence(
        "The payload",
        "abc123xyz.oast.test",
        "<b>u</b> parameter",
        "",
    );
    let i = oob_resource_load_issue(
        &e,
        &delivery,
        "GET /p?u=x HTTP/1.1\r\n\r\n",
        resp.as_bytes(),
    );
    assert_eq!(
        (i.name.as_str(), i.sev.as_str(), i.confidence.as_str()),
        ("Out-of-band resource load (HTTP)", "high", "Certain")
    );
    assert_eq!(
        i.detail,
        "It is possible to induce the application to retrieve the contents of an arbitrary external URL and return those contents in its own response.<br><br>The payload <b>abc123xyz.oast.test</b> was submitted in the <b>u</b> parameter.<br><br>The application performed an HTTP request to the specified domain. The response from that request was then included in the application's own response."
    );
    assert_eq!(i.evidence.len(), 1);
}

/// #2183: a page that turns its input round shows the token reversed too.
#[test]
fn a_page_that_reverses_its_input_fetched_nothing() {
    let reversed = |text: &str| {
        let text: String = text.chars().rev().collect();
        format!("HTTP/1.1 200 OK\r\n\r\nbackwards: {text}").into_bytes()
    };
    let token = "abc123xyz";
    let resp = reversed("abc123xyz.oast.test");
    assert!(!fetched_in_band(&resp, token, |host| Some(reversed(host))));
    let refused = b"HTTP/1.1 502 Bad Gateway\r\n\r\n".to_vec();
    assert!(fetched_in_band(&resp, token, |_| Some(refused)));
    assert!(fetched_in_band(&resp, token, |_| None));
}

#[test]
fn hardening_recorder_missing_keys_have_no_implicit_evidence() {
    let recorder = Recorder::default();
    recorder.note("present", b"request", None);
    assert!(recorder.last("absent").is_none());
    assert!(recorder.next_after("absent").is_none());
    assert!(recorder.since_last("absent").is_empty());
}

#[test]
fn hardening_recorder_repeated_payload_selects_latest_probe_and_followups() {
    let recorder = Recorder::default();
    recorder.note("probe", b"old", Some(b"old response"));
    recorder.note("control", b"old control", None);
    recorder.note("probe", b"new", None);
    recorder.note("control", b"new control", Some(b"negative"));
    recorder.note("retrieve", b"retrieve", Some(b"stored"));
    let exchanges = recorder.since_last("probe");
    assert_eq!(
        exchanges
            .iter()
            .map(|e| e.request.as_ref())
            .collect::<Vec<_>>(),
        [
            b"new".as_slice(),
            b"new control".as_slice(),
            b"retrieve".as_slice()
        ]
    );
    assert_eq!(recorder.last("probe"), Some(exchanges[0].clone()));
    assert_eq!(recorder.next_after("probe"), Some(exchanges[1].clone()));
    assert!(exchanges[0].response.is_none());
    assert!(recorder.next_after("retrieve").is_none());
}

#[test]
fn hardening_recorder_owns_bounded_snapshot_of_exchange() {
    let recorder = Recorder::default();
    let mut request = vec![b'q'; EVIDENCE_MAX_BYTES + 10];
    let mut response = vec![b'r'; EVIDENCE_MAX_BYTES + 10];
    recorder.note("payload", &request, Some(&response));
    request.fill(b'x');
    response.fill(b'y');
    let saved = recorder.last("payload").unwrap();
    assert_eq!(saved.request.len(), EVIDENCE_MAX_BYTES);
    assert!(saved.request.iter().all(|b| *b == b'q'));
    let saved_response = saved.response.unwrap();
    assert_eq!(saved_response.len(), EVIDENCE_MAX_BYTES);
    assert!(saved_response.iter().all(|b| *b == b'r'));
}

#[test]
fn hardening_evidence_filter_preserves_order_and_empty_responses() {
    let first = ScanEvidence::new(b"first", None);
    let second = ScanEvidence::new(b"second", Some(b""));
    assert_eq!(
        evidence([None, Some(first.clone()), None, Some(second.clone())]),
        [first, second]
    );
    assert!(evidence([None, None]).is_empty());
}

#[test]
fn dom_families_share_one_probe_and_refresh_on_the_next_run() {
    crate::test_checks();
    if crate::crawl::chromium_binary().is_none() {
        return;
    }
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };
    let vulnerable = Arc::new(AtomicBool::new(true));
    let enabled = vulnerable.clone();
    let visits = Arc::new(AtomicUsize::new(0));
    let count = visits.clone();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(listener, move |_, path, _| {
        // The DOM navigation carries the probe payload in the query
        // string ("/cache?..."); the baseline is the bare "/cache".
        if path == "/cache" || path.starts_with("/cache?") {
            count.fetch_add(1, Ordering::SeqCst);
        }
        let body = if enabled.load(Ordering::SeqCst) {
            r#"<html><body><script>
            var s=location.hash.slice(1);
            document.body.innerHTML='<p>'+s+'</p>';
            try { eval(s); } catch(e) {}
            window.open(s); document.cookie='x='+s; localStorage.setItem('k',s);
            try { JSON.parse(s); } catch(e) {}
            try { document.evaluate(s,document,null,0,null); } catch(e) {}
            try { document.domain=s; } catch(e) {}
            </script></body></html>"#
        } else {
            "<html><body>benign<script>void 0</script></body></html>"
        };
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    let shared = crate::net::Shared::new();
    let mut config = crate::scan_config::ScanConfig::default();
    for (id, ..) in crate::scan::check_catalogue() {
        if !id.starts_with("active.dom-") {
            config.disabled_checks.insert(id.into());
        }
    }
    *crate::scan_config::shared_config(&shared).lock() = config;
    let entry = || crate::net::HistEntry {
        method: "GET".into(),
        host: "127.0.0.1".into(),
        port,
        path: "/cache".into(),
        req_raw: format!("GET /cache HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
            .into_bytes()
            .into(),
        ..Default::default()
    };
    let run = || {
        crate::scan::start_active_scan(shared.clone(), entry(), &[], &[]);
        let start = std::time::Instant::now();
        while shared.scan.is_busy() && start.elapsed() < std::time::Duration::from_secs(60) {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(!shared.scan.is_busy());
    };
    run();
    assert_eq!(
        shared.issues.lock().len(),
        8,
        "all families must share one browser result"
    );
    assert_eq!(
        visits.load(Ordering::SeqCst),
        2,
        "one baseline outside DOM budget and one shared DOM navigation (stored submissions are disabled)"
    );
    vulnerable.store(false, Ordering::SeqCst);
    shared.issues.lock().clear();
    run();
    assert!(
        shared.issues.lock().is_empty(),
        "previous run's hits must not leak"
    );
    assert_eq!(
        visits.load(Ordering::SeqCst),
        4,
        "next run gets a fresh DOM probe"
    );
}

/// Two-token source provenance matrix: hash-only
/// evidence keeps the family confidence; search-only and mixed evidence
/// are reported conservatively as Tentative; a reflected token that never
/// reaches a wrapped sink, a pre-existing unrelated Object.prototype
/// property and a benign page report nothing. Live Chromium, skipped when
/// no browser is available.
#[test]
fn dom_source_provenance_matrix_against_a_live_lab() {
    crate::test_checks();
    if crate::crawl::chromium_binary().is_none() {
        return;
    }
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, |_method, path, _raw| {
        let body = if path.starts_with("/hashonly") {
            "<html><body><script>document.write('<p>' + location.hash.slice(1) + '</p>');</script></body></html>"
        } else if path.starts_with("/searchonly") {
            "<html><body><script>document.write('<p>' + location.search.slice(1) + '</p>');</script></body></html>"
        } else if path.starts_with("/both") {
            "<html><body><script>document.write('<p>' + location.search.slice(1) + '|' + location.hash.slice(1) + '</p>');</script></body></html>"
        } else if path.starts_with("/reflect") {
            // The tokens reach the page but no wrapped sink: no finding.
            "<html><body><script>var d=document.createElement('div'); d.appendChild(document.createTextNode(location.search+location.hash)); document.body.appendChild(d);</script></body></html>"
        } else if path.starts_with("/preexisting") {
            // An unrelated pre-existing prototype property is not a finding.
            "<html><body><script>Object.prototype.wpPreExisting123='x';</script></body></html>"
        } else {
            "<html><body><p>hello</p><script>void 0</script></body></html>"
        };
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    let host = format!("127.0.0.1:{port}");
    let shared = crate::net::Shared::new();
    let mut config = crate::scan_config::ScanConfig::default();
    for (id, ..) in crate::scan::check_catalogue() {
        if !id.starts_with("active.dom-") {
            config.disabled_checks.insert(id.into());
        }
    }
    *crate::scan_config::shared_config(&shared).lock() = config;
    let scan = |path: &str| {
        shared.issues.lock().clear();
        let entry = crate::net::HistEntry {
            method: "GET".into(),
            host: "127.0.0.1".into(),
            port,
            path: path.into(),
            req_raw: format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n")
                .into_bytes()
                .into(),
            ..Default::default()
        };
        crate::scan::start_active_scan(shared.clone(), entry, &[], &[]);
        let start = std::time::Instant::now();
        while shared.scan.is_busy() && start.elapsed() < std::time::Duration::from_secs(60) {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(!shared.scan.is_busy());
        shared.issues.lock().clone()
    };
    let names = |issues: &[webprobe_support::issues::ScanIssue]| {
        issues
            .iter()
            .map(|i| format!("{}|{}|{}", i.name, i.sev, i.confidence))
            .collect::<Vec<_>>()
            .join("; ")
    };
    let xss = |issues: &[webprobe_support::issues::ScanIssue]| {
        issues
            .iter()
            .filter(|i| i.name == "Cross-site scripting (DOM-based)")
            .count()
    };
    let hit = |issues: &[webprobe_support::issues::ScanIssue]| {
        assert_eq!(xss(issues), 1, "{}", names(issues));
        issues
            .iter()
            .find(|i| i.name == "Cross-site scripting (DOM-based)")
            .unwrap()
            .clone()
    };
    let hash = scan("/hashonly");
    let h = hit(&hash);
    assert_eq!(h.confidence, "Firm", "{}", names(&hash));
    assert!(
        h.detail.contains("read from <b>location.hash</b>"),
        "{}",
        h.detail
    );
    let search = scan("/searchonly");
    let h = hit(&search);
    assert_eq!(h.confidence, "Tentative", "{}", names(&search));
    assert!(
        h.detail.contains("read from <b>location.search</b>"),
        "{}",
        h.detail
    );
    let both = scan("/both");
    let h = hit(&both);
    assert_eq!(h.confidence, "Tentative", "{}", names(&both));
    assert!(
        h.detail
            .contains("read from <b>location.hash and location.search</b>"),
        "{}",
        h.detail
    );
    for page in ["/reflect", "/preexisting", "/benignp"] {
        let got = scan(page);
        assert!(got.is_empty(), "{page}: {}", names(&got));
    }
}

/// R-13 reflected-DOM variant: a page whose response copies the query
/// payload's token into a JavaScript string literal and passes it to a
/// sink is the reflected variant; the plain location.hash page stays the
/// DOM variant. Under the conservative confidence mapping the reflected
/// variant is Tentative (burp.Zwf8's mapping is established for
/// location.hash only). Skipped when no Chromium is available.
#[test]
fn dom_xss_reflected_variant_against_a_live_lab() {
    crate::test_checks();
    if crate::crawl::chromium_binary().is_none() {
        return;
    }
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, |_method, path, _raw| {
        let body = if path.starts_with("/reflxss") {
            let q = path.split('?').nth(1).unwrap_or("");
            format!(
                "<html><body><script>var t = '{q}'; document.write('<p>' + t + '</p>');</script></body></html>"
            )
        } else if path.starts_with("/xss") {
            "<html><body><script>document.write('<p>' + location.hash.slice(1) + '</p>');</script></body></html>".to_string()
        } else {
            "<html><body><p>hello</p></body></html>".to_string()
        };
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    let host = format!("127.0.0.1:{port}");
    let got = lab_scan(
        port,
        &["active.dom-xss"],
        "GET",
        "/reflxss",
        format!("GET /reflxss HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert!(
        got.iter().any(
            |(n, s, c)| n == "Cross-site scripting (reflected DOM-based)"
                && s == "high"
                && c == "Tentative"
        ),
        "reflected variant: {got:?}"
    );
    assert!(
        !got.iter()
            .any(|(n, ..)| n == "Cross-site scripting (DOM-based)"),
        "not the plain variant: {got:?}"
    );
    let got = lab_scan(
        port,
        &["active.dom-xss"],
        "GET",
        "/xss",
        format!("GET /xss HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert!(
        got.iter()
            .any(|(n, s, c)| n == "Cross-site scripting (DOM-based)" && s == "high" && c == "Firm"),
        "plain variant: {got:?}"
    );
}

/// R-13 stored-DOM variant: the lab remembers the previous request's
/// query payload and embeds it in a JavaScript string literal of the next
/// page, which passes it to document.write: the stored variant, not the
/// plain or reflected ones (Tentative, like every non-location.hash
/// provenance). Skipped when no Chromium is available.
///
/// The stored submission is opt-in (`stored_dom`, roadmap review R-7): with
/// it off, the same lab reports no stored variant and the page is never
/// requested with a stored token.
#[test]
fn dom_xss_stored_variant_against_a_live_lab() {
    crate::test_checks();
    if crate::crawl::chromium_binary().is_none() {
        return;
    }
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let stored = std::sync::Arc::new(webprobe_support::sync::Mutex::new(String::new()));
    let st = stored.clone();
    let port = lab_serve(l, move |_method, path, _raw| {
        // Render the value stored BEFORE this request, then store this
        // request's query payload: the stored token can only reach a page
        // through an earlier request.
        let embed = st.lock().clone();
        if let Some(q) = path.split('?').nth(1) {
            *st.lock() = q.to_string();
        }
        let body = if path.starts_with("/storexss") {
            format!(
                "<html><body><script>var t = '{embed}'; document.write('<p>' + t + '</p>');</script></body></html>"
            )
        } else {
            "<html><body><p>hello</p></body></html>".to_string()
        };
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    let host = format!("127.0.0.1:{port}");
    let off = lab_scan(
        port,
        &["active.dom-xss"],
        "GET",
        "/storexss",
        format!("GET /storexss HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert!(
        !off.iter().any(|(n, ..)| n.contains("(stored DOM-based)")),
        "off by default: {off:?}"
    );
    let got = lab_scan_with(
        port,
        &["active.dom-xss"],
        "GET",
        "/storexss",
        format!("GET /storexss HTTP/1.1\r\nHost: {host}\r\n\r\n"),
        |c| c.stored_dom = true,
    );
    assert!(
        got.iter()
            .any(|(n, s, c)| n == "Cross-site scripting (stored DOM-based)"
                && s == "high"
                && c == "Tentative"),
        "stored variant: {got:?}"
    );
    assert!(
        !got.iter()
            .any(|(n, ..)| n == "Cross-site scripting (DOM-based)"
                || n == "Cross-site scripting (reflected DOM-based)"),
        "not the other variants: {got:?}"
    );
}

/// Session-preserving wire evidence for all DOM requests, with a mixed
/// stored/hash flow through the SAME sink. The baseline is counted apart
/// from the two-request admitted DOM operation.
#[test]
fn dom_session_headers_and_mixed_same_sink_against_a_live_lab() {
    crate::test_checks();
    if crate::crawl::chromium_binary().is_none() {
        return;
    }
    let seen = std::sync::Arc::new(webprobe_support::sync::Mutex::new(Vec::<String>::new()));
    let captured = seen.clone();
    let stored = std::sync::Arc::new(webprobe_support::sync::Mutex::new(String::new()));
    let st = stored.clone();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(listener, move |_, path, raw| {
        let prior = st.lock().clone();
        if let Some(q) = path.split('?').nth(1) {
            *st.lock() = q.into();
        }
        if !raw.is_empty() {
            captured.lock().push(raw.into());
        }
        let body = format!(
            "<html><head><link rel='icon' href='data:,'></head><body><script>document.write('<p>'+location.hash+'</p>');document.write('<p>{prior}</p>');</script></body></html>"
        );
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    let got = lab_scan(
        port,
        &["active.dom-xss"],
        "GET",
        "/mixed",
        format!(
            "GET /mixed HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: session=kept\r\nAuthorization: Bearer lab-only\r\nConnection: X-Remove\r\nX-Remove: unsafe\r\nProxy-Authorization: lab-proxy\r\n\r\n"
        ),
    );
    // Stored submissions are disabled by default, so only the plain
    // location.hash variant is expected from this mixed page.
    assert!(
        got.iter()
            .any(|(n, _, _)| n == "Cross-site scripting (DOM-based)"),
        "missing plain DOM XSS: {got:?}"
    );
    let wire = seen.lock();
    assert_eq!(
        wire.len(),
        2,
        "baseline + one token navigation (stored submissions are disabled): {wire:?}"
    );
    for raw in wire.iter().skip(1) {
        let lower = raw.to_ascii_lowercase();
        assert!(lower.contains("cookie: session=kept"), "{raw}");
        assert!(lower.contains("authorization: bearer lab-only"), "{raw}");
        assert!(!lower.contains("proxy-authorization:"), "{raw}");
        assert!(!lower.contains("x-remove:"), "{raw}");
        assert!(!lower.contains("transfer-encoding:"), "{raw}");
        assert!(raw.ends_with("\r\n\r\n"), "{raw}");
    }
}

/// The server applies the submission then drops the connection. The
/// submission is not replayed, no browser navigation follows, and the
/// per-URL cache prevents every other family from trying again.
#[test]
fn dom_unknown_submission_outcome_is_not_replayed_against_a_live_lab() {
    crate::test_checks();
    if crate::crawl::chromium_binary().is_none() {
        return;
    }
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let requests = std::sync::Arc::new(webprobe_support::sync::Mutex::new(Vec::<String>::new()));
    let capture = requests.clone();
    let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let end = done.clone();
    let server = std::thread::spawn(move || {
        while !end.load(std::sync::atomic::Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    // On Windows and macOS the listener's mode comes with the connection.
                    stream.set_nonblocking(false).unwrap();
                    stream
                        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
                        .unwrap();
                    let mut data = Vec::new();
                    let mut b = [0; 4096];
                    while let Ok(n) = stream.read(&mut b) {
                        if n == 0 {
                            break;
                        }
                        data.extend_from_slice(&b[..n]);
                        if data.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    let raw = String::from_utf8_lossy(&data).to_string();
                    let is_submission = raw.split_whitespace().nth(1).unwrap_or("").contains('?');
                    if raw.is_empty() {
                        continue;
                    }
                    capture.lock().push(raw);
                    if !is_submission {
                        let body = "<html><script>document.write(location.hash)</script></html>";
                        let _ = write!(
                            stream,
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                    }
                }
                Err(_) => std::thread::sleep(std::time::Duration::from_millis(10)),
            }
        }
    });
    let got = lab_scan(
        port,
        &["active.dom-xss", "active.dom-javascript-injection"],
        "GET",
        "/drop",
        format!("GET /drop HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
    );
    done.store(true, std::sync::atomic::Ordering::SeqCst);
    server.join().unwrap();
    assert!(
        got.is_empty(),
        "unknown outcome is not clean evidence: {got:?}"
    );
    let wire = requests.lock();
    assert_eq!(
        wire.len(),
        2,
        "baseline + exactly one effect-then-drop submission: {wire:?}"
    );
}

/// Reflection classification uses the actual navigation response, even
/// when a hypothetical subsequent query fetch would contain script text.
#[test]
fn dom_reflection_uses_only_fulfilled_navigation_response_against_a_live_lab() {
    crate::test_checks();
    if crate::crawl::chromium_binary().is_none() {
        return;
    }
    let n = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = n.clone();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, move |_, path, raw| {
        if raw.is_empty() {
            return String::new();
        }
        let q = path.split('?').nth(1).unwrap_or("");
        let attempt = count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let body = if attempt >= 3 {
            format!("<html><script>var reflected='{q}';</script></html>")
        } else {
            "<html><head><link rel='icon' href='data:,'></head><script>document.write(location.search)</script></html>".into()
        };
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    let got = lab_scan(
        port,
        &["active.dom-xss"],
        "GET",
        "/response",
        format!("GET /response HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
    );
    assert!(
        got.iter()
            .any(|(name, _, _)| name == "Cross-site scripting (DOM-based)"),
        "{got:?}"
    );
    assert!(
        !got.iter()
            .any(|(name, _, _)| name == "Cross-site scripting (reflected DOM-based)"),
        "{got:?}"
    );
    assert_eq!(
        n.load(std::sync::atomic::Ordering::SeqCst),
        2,
        "no later query repetition"
    );
}

/// The outer stored submission and every resource request consume the
/// same 64-request operation cap. Baseline is outside that operation.
#[test]
fn dom_outer_submission_and_resources_share_request_cap_against_a_live_lab() {
    crate::test_checks();
    if crate::crawl::chromium_binary().is_none() {
        return;
    }
    let n = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = n.clone();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, move |_, path, raw| {
        if raw.is_empty() {
            return String::new();
        }
        count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let body = if path.starts_with("/cap") {
            let imgs = (0..100)
                .map(|i| format!("<img src='/resource/{i}'>"))
                .collect::<String>();
            format!(
                "<html><head><link rel='icon' href='data:,'></head><script>void 0</script>{imgs}</html>"
            )
        } else {
            String::new()
        };
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    let got = lab_scan(
        port,
        &["active.dom-xss"],
        "GET",
        "/cap",
        format!("GET /cap HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
    );
    assert!(got.is_empty(), "{got:?}");
    assert_eq!(
        n.load(std::sync::atomic::Ordering::SeqCst),
        1 + crate::crawl::DOM_MAX_REQUESTS_PER_PROBE,
        "one baseline plus 64 admitted-operation requests including submission"
    );
}

#[test]
fn dom_form_action_real_properties_against_a_live_lab() {
    crate::test_checks();
    if crate::crawl::chromium_binary().is_none() {
        return;
    }
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, move |_, path, _| {
        let tag = if path.starts_with("/button") {
            "button"
        } else {
            "input"
        };
        let body = format!(
            "<html><head><link rel='icon' href='data:,'></head><script>var e=document.createElement('{tag}');e.formAction=location.hash;</script></html>"
        );
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    for path in ["/button", "/input"] {
        let got = lab_scan(
            port,
            &["active.dom-link-manipulation"],
            "GET",
            path,
            format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
        );
        assert!(
            got.iter()
                .any(|(n, _, c)| n == "Link manipulation (DOM-based)" && c == "Firm"),
            "{path}: {got:?}"
        );
    }
}

/// R-13 prototype pollution on the shared DOM probe, under two-token
/// source attribution: a page deep-merging the query string pollutes
/// Object.prototype from __proto__[key] (location.search provenance,
/// reported Tentative under the conservative rule); a page deep-merging
/// the fragment does the same (location.hash, Firm); a page that only
/// reflects the payload into a sink has NOT polluted (reflection is not
/// pollution); a page filtering those keys is clean. Bounded fixtures:
/// loopback-only lab, throwaway browser profile per probe, random inert
/// tokens, so the pollution lives only inside the probe browser.
/// Skipped when no Chromium is available.
#[test]
fn dom_prototype_pollution_against_a_live_lab() {
    crate::test_checks();
    if crate::crawl::chromium_binary().is_none() {
        return;
    }
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, |_method, path, _raw| {
        let merge = r#"function setpath(o, parts, v) { var cur = o; for (var i = 0; i < parts.length - 1; i++) { if (typeof cur[parts[i]] !== 'object' || cur[parts[i]] === null) { cur[parts[i]] = {}; } cur = cur[parts[i]]; } cur[parts[parts.length - 1]] = v; }
function parseqs(s, filter) { var cfg = {}; s.replace(/^[?#]/, '').split('&').forEach(function (p) { if (!p) { return; } var kv = p.split('='); var parts = kv[0].split('[').map(function (x) { return x.replace(/\]$/, ''); }); if (filter && (parts[0] === '__proto__' || parts[0] === 'constructor' || parts[0] === 'prototype')) { return; } setpath(cfg, parts, decodeURIComponent(kv[1] || '')); }); }"#;
        let body = if path.starts_with("/vulnpp-hash") {
            format!(
                "<html><body><script>\n{merge}\nparseqs(location.hash, false);\n</script></body></html>"
            )
        } else if path.starts_with("/vulnpp") {
            format!(
                "<html><body><script>\n{merge}\nparseqs(location.search, false);\n</script></body></html>"
            )
        } else if path.starts_with("/reflectpp") {
            "<html><body><script>document.write('<p>' + location.hash + '</p>');</script></body></html>".to_string()
        } else if path.starts_with("/safepp") {
            format!(
                "<html><body><script>\n{merge}\nparseqs(location.search, true);\nparseqs(location.hash, true);\n</script></body></html>"
            )
        } else {
            "<html><body><p>hello</p></body></html>".to_string()
        };
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    let host = format!("127.0.0.1:{port}");
    for (page, confidence) in [
        ("/vulnpp", Some("Tentative")),
        ("/vulnpp-hash", Some("Firm")),
        ("/reflectpp", None),
        ("/safepp", None),
    ] {
        let got = lab_scan(
            port,
            &["active.dom-prototype-pollution"],
            "GET",
            page,
            format!("GET {page} HTTP/1.1\r\nHost: {host}\r\n\r\n"),
        );
        let hit = got
            .iter()
            .find(|(n, s, _)| n == "Client-side prototype pollution" && s == "info");
        match confidence {
            Some(c) => assert_eq!(hit.map(|(_, _, x)| x.as_str()), Some(c), "{page}: {got:?}"),
            None => assert!(hit.is_none(), "{page}: {got:?}"),
        }
    }
}

/// Multi-family isolation regression, one navigation: a page that
/// deep-merges the query string (query token) AND passes the fragment to
/// an HTML sink (fragment token) must yield one pollution finding and
/// one DOM-XSS finding, each keeping its own family, source and
/// confidence - neither token may label the other family's finding. A
/// page that only reflects the fragment (no new Object.prototype own
/// key) yields the XSS finding and NO pollution finding, and a page that
/// leaves the prototype unchanged yields neither. This coverage is
/// ADDITION-ONLY: it pins detection and attribution of added properties
/// and makes no overwrite-detection claim (tracked as a follow-up).
/// Bounded: loopback lab, one throwaway browser profile per run, random
/// inert tokens. Skipped when no Chromium is available.
#[test]
fn dom_prototype_pollution_multi_family_isolation_against_a_live_lab() {
    crate::test_checks();
    if crate::crawl::chromium_binary().is_none() {
        return;
    }
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    let visits = Arc::new(AtomicUsize::new(0));
    let count = visits.clone();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, move |_method, path, _raw| {
        if path.starts_with("/mixed") {
            count.fetch_add(1, Ordering::SeqCst);
        }
        let merge = r#"function setpath(o, parts, v) { var cur = o; for (var i = 0; i < parts.length - 1; i++) { if (typeof cur[parts[i]] !== 'object' || cur[parts[i]] === null) { cur[parts[i]] = {}; } cur = cur[parts[i]]; } cur[parts[parts.length - 1]] = v; }
function parseqs(s) { var cfg = {}; s.replace(/^[?#]/, '').split('&').forEach(function (p) { if (!p) { return; } var kv = p.split('='); var parts = kv[0].split('[').map(function (x) { return x.replace(/\]$/, ''); }); setpath(cfg, parts, decodeURIComponent(kv[1] || '')); }); }"#;
        let body = if path.starts_with("/mixed") {
            // Query token pollutes the prototype; fragment token reaches
            // an HTML sink. One navigation, two families.
            format!(
                "<html><body><script>\n{merge}\nparseqs(location.search);\ndocument.body.innerHTML = '<p>' + location.hash + '</p>';\n</script></body></html>"
            )
        } else if path.starts_with("/reflectonly") {
            "<html><body><script>document.body.innerHTML = '<p>' + location.hash + '</p>';</script></body></html>".to_string()
        } else if path.starts_with("/unchanged") {
            "<html><body><script>var x = 1 + 1; document.title = 't' + x;</script></body></html>"
                .to_string()
        } else {
            "<html><body><p>hello</p></body></html>".to_string()
        };
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    let run = |path: &str| {
        let shared = crate::net::Shared::new();
        let mut config = crate::scan_config::ScanConfig::default();
        for (id, ..) in crate::scan::check_catalogue() {
            if !["active.dom-prototype-pollution", "active.dom-xss"].contains(&id) {
                config.disabled_checks.insert(id.into());
            }
        }
        *crate::scan_config::shared_config(&shared).lock() = config;
        let e = crate::net::HistEntry {
            method: "GET".into(),
            host: "127.0.0.1".into(),
            port,
            path: path.into(),
            req_raw: format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
                .into_bytes()
                .into(),
            ..Default::default()
        };
        crate::scan::start_active_scan(shared.clone(), e, &[], &[]);
        let start = std::time::Instant::now();
        while shared.scan.is_busy() && start.elapsed() < std::time::Duration::from_secs(60) {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(!shared.scan.is_busy(), "scan did not finish");
        let issues = shared.issues.lock();
        (issues
            .iter()
            .map(|i| {
                (
                    i.name.clone(),
                    i.sev.clone(),
                    i.confidence.clone(),
                    i.detail.clone(),
                )
            })
            .collect::<Vec<_>>(),)
    };
    let (mixed,) = run("/mixed");
    let pp: Vec<_> = mixed
        .iter()
        .filter(|(n, ..)| n == "Client-side prototype pollution")
        .collect();
    let xss: Vec<_> = mixed
        .iter()
        .filter(|(n, ..)| n == "Cross-site scripting (DOM-based)")
        .collect();
    assert_eq!(pp.len(), 1, "one pollution finding: {mixed:?}");
    assert_eq!(xss.len(), 1, "one DOM-XSS finding: {mixed:?}");
    // The pollution finding belongs to the query token: search
    // provenance, conservative Tentative, and no hash labeling.
    assert_eq!(pp[0].1, "info");
    assert_eq!(pp[0].2, "Tentative", "{:?}", pp[0].3);
    assert!(pp[0].3.contains("location.search"), "{:?}", pp[0].3);
    assert!(!pp[0].3.contains("location.hash"), "{:?}", pp[0].3);
    // The XSS finding belongs to the fragment token: hash provenance,
    // Firm, and no search labeling.
    assert_eq!(xss[0].1, "high");
    assert_eq!(xss[0].2, "Firm", "{:?}", xss[0].3);
    assert!(xss[0].3.contains("location.hash"), "{:?}", xss[0].3);
    assert!(!xss[0].3.contains("location.search"), "{:?}", xss[0].3);
    let visits = visits.load(Ordering::SeqCst);
    assert!(
        (2..=3).contains(&visits),
        "one baseline plus at most one submission and one shared DOM navigation served both families, got {visits}"
    );
    // A reflected token with no new Object.prototype own key: XSS yes,
    // pollution no.
    let (reflect,) = run("/reflectonly");
    assert!(
        reflect
            .iter()
            .any(|(n, ..)| n == "Cross-site scripting (DOM-based)"),
        "{reflect:?}"
    );
    assert!(
        !reflect
            .iter()
            .any(|(n, ..)| n == "Client-side prototype pollution"),
        "reflection must not be reported as pollution: {reflect:?}"
    );
    // Unchanged prototype: neither family reports.
    let (unchanged,) = run("/unchanged");
    assert!(unchanged.is_empty(), "{unchanged:?}");
}

/// Combined #186/pollution contract, addition-only. Stored-only prototype
/// additions are deliberately not covered. One admitted operation serves
/// both families, including separate hash/query pollution and stored DOM
/// evidence. No overwrite-detection claim.
///
/// The stored half needs the opt-in stored submission (`stored_dom`).
#[test]
fn dom_pollution_stored_exclusion_and_combined_budget_against_a_live_lab() {
    crate::test_checks();
    if crate::crawl::chromium_binary().is_none() {
        return;
    }
    use std::sync::Arc;
    use webprobe_support::sync::Mutex;
    let wire = Arc::new(Mutex::new(Vec::<String>::new()));
    let captured = wire.clone();
    let previous = Arc::new(Mutex::new(
        std::collections::HashMap::<String, String>::new(),
    ));
    let store = previous.clone();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, move |_, path, raw| {
        if raw.is_empty() {
            return String::new();
        }
        captured.lock().push(path.to_string());
        let (route, query) = path.split_once('?').unwrap_or((path, ""));
        let prior = store.lock().get(route).cloned().unwrap_or_default();
        if !query.is_empty() {
            store.lock().insert(route.into(), query.into());
        }
        let merge = r#"function merge(s) { s.replace(/^[?#]/,'').split('&').forEach(function(p) {var m=/^__proto__\[([^\]]+)\]=(.*)$/.exec(p);if(m) Object.prototype[m[1]]=decodeURIComponent(m[2]);}); }"#;
        let script = match route {
            "/ppmixed" | "/ppcap" => format!(
                "{merge} merge('{prior}');merge(location.search);merge(location.hash);document.write('<p>{prior}</p>');document.write('<p>{prior}</p>');"
            ),
            "/ppstored" => format!("{merge} merge('{prior}');document.write('<p>{prior}</p>');"),
            "/ppmixedtoken" => format!(
                "var m=/__proto__\\[([^\\]]+)\\]/.exec(location.search);if(m)Object.prototype[m[1]]='{prior}';document.write('<p>{prior}</p>');"
            ),
            "/ppreflect" => "document.write('<p>'+location.hash+'</p>');".into(),
            _ => "void 0".into(),
        };
        let resources = if route == "/ppcap" {
            (0..100)
                .map(|i| format!("<img src='/ppresource/{i}'>"))
                .collect::<String>()
        } else {
            String::new()
        };
        let body = format!(
            "<html><head><link rel='icon' href='data:,'></head><body><script>{script}</script>{resources}</body></html>"
        );
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    for route in [
        "/ppmixed",
        "/ppstored",
        "/ppmixedtoken",
        "/ppreflect",
        "/ppunchanged",
        "/ppcap",
    ] {
        wire.lock().clear();
        let shared = crate::net::Shared::new();
        let mut config = crate::scan_config::ScanConfig {
            stored_dom: true,
            ..Default::default()
        };
        for (id, ..) in crate::scan::check_catalogue() {
            if !["active.dom-prototype-pollution", "active.dom-xss"].contains(&id) {
                config.disabled_checks.insert(id.into());
            }
        }
        *crate::scan_config::shared_config(&shared).lock() = config;
        let e = crate::net::HistEntry {
            method: "GET".into(),
            host: "127.0.0.1".into(),
            port,
            path: route.into(),
            req_raw: format!("GET {route} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
                .into_bytes()
                .into(),
            ..Default::default()
        };
        crate::scan::start_active_scan(shared.clone(), e, &[], &[]);
        let start = std::time::Instant::now();
        while shared.scan.is_busy() && start.elapsed() < std::time::Duration::from_secs(60) {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(!shared.scan.is_busy(), "scan timeout: {route}");
        let issues = shared.issues.lock();
        let summary = issues
            .iter()
            .map(|i| (&i.name, &i.confidence, &i.detail))
            .collect::<Vec<_>>();
        let pollution: Vec<_> = issues
            .iter()
            .filter(|i| i.name == "Client-side prototype pollution")
            .collect();
        let stored: Vec<_> = issues
            .iter()
            .filter(|i| i.name == "Cross-site scripting (stored DOM-based)")
            .collect();
        // The scan's own baseline GET of the bare route, then the DOM
        // operation: the stored submission and the navigation (the probe's
        // budget counts the submission, so /ppcap stops at its cap).
        let requests = wire.lock();
        let expected = if route == "/ppcap" {
            1 + crate::crawl::DOM_MAX_REQUESTS_PER_PROBE
        } else {
            3
        };
        assert_eq!(
            requests.len(),
            expected,
            "shared operation count: {route}: {requests:?}"
        );
        let submission = requests[1].split_once('?').unwrap().1;
        let stored_token = submission
            .split_once('[')
            .unwrap()
            .1
            .split(']')
            .next()
            .unwrap();
        let query = requests[2].split_once('?').unwrap().1;
        let query_token = query.split_once('[').unwrap().1.split(']').next().unwrap();
        assert_ne!(stored_token, query_token);
        match route {
            "/ppmixed" | "/ppcap" => {
                assert_eq!(pollution.len(), 2, "separate query/hash dedup: {summary:?}");
                for (source, confidence) in
                    [("location.search", "Tentative"), ("location.hash", "Firm")]
                {
                    let found: Vec<_> = pollution
                        .iter()
                        .filter(|i| i.detail.contains(&format!("read from <b>{source}</b>")))
                        .collect();
                    assert_eq!(found.len(), 1, "{source}: {summary:?}");
                    assert_eq!(found[0].confidence, confidence);
                    assert_eq!(found[0].sev, "info");
                    assert!(
                        !found[0].detail.contains(stored_token),
                        "stored must not label pollution"
                    );
                    assert_eq!(
                        found[0].detail.contains(query_token),
                        source == "location.search",
                        "token isolation"
                    );
                }
                assert_eq!(stored.len(), 1, "stored XSS dedup: {summary:?}");
                assert_eq!(issues.len(), 3, "no extra variants: {summary:?}");
            }
            "/ppstored" | "/ppmixedtoken" => {
                assert!(
                    pollution.is_empty(),
                    "stored pollution must not be reported: {summary:?}"
                );
                assert_eq!(stored.len(), 1);
                assert_eq!(issues.len(), 1);
            }
            "/ppreflect" => {
                assert!(
                    pollution.is_empty(),
                    "reflection is not pollution: {summary:?}"
                );
                assert_eq!(issues.len(), 1);
                assert_eq!(issues[0].name, "Cross-site scripting (DOM-based)");
                assert_eq!(issues[0].confidence, "Firm");
            }
            _ => assert!(issues.is_empty(), "unchanged prototype: {summary:?}"),
        }
        for hit in stored {
            assert_eq!(hit.confidence, "Tentative");
            assert_eq!(hit.sev, "high");
            assert!(hit.detail.contains(stored_token));
            assert!(!hit.detail.contains(query_token));
            assert!(!hit.detail.contains("location.hash"));
            assert!(!hit.detail.contains("location.search"));
        }
    }
}

// ---- tests preserved from the #181 and #201 integrations ----
fn lab_scan_full(
    port: u16,
    keep: &[&str],
    method: &str,
    path: &str,
    req_raw: String,
) -> Vec<(String, String, String, String)> {
    let shared = crate::net::Shared::new();
    let mut cfg = crate::scan_config::ScanConfig::default();
    for (id, ..) in crate::scan::check_catalogue() {
        if !keep.contains(&id) {
            cfg.disabled_checks.insert(id.into());
        }
    }
    *crate::scan_config::shared_config(&shared).lock() = cfg;
    let mut e = crate::net::HistEntry {
        method: method.into(),
        host: "127.0.0.1".into(),
        port,
        path: path.into(),
        ..Default::default()
    };
    e.req_raw = req_raw.into_bytes().into();
    crate::scan::start_active_scan(shared.clone(), e, &[], &[]);
    let t0 = std::time::Instant::now();
    while shared.scan.is_busy() && t0.elapsed() < std::time::Duration::from_secs(60) {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(!shared.scan.is_busy(), "scan did not finish");
    let issues = shared.issues.lock();
    issues
        .iter()
        .map(|i| {
            (
                i.name.clone(),
                i.sev.clone(),
                i.confidence.clone(),
                i.detail.clone(),
            )
        })
        .collect()
}

fn file_param_lab(
    known_file: bool,
    seen: std::sync::Arc<webprobe_support::sync::Mutex<Vec<String>>>,
) -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    lab_serve(l, move |_method, target, _raw| {
        let q = target
            .split_once('?')
            .map(|(_, q)| q.to_string())
            .unwrap_or_default();
        let v = q
            .split('&')
            .find_map(|kv| kv.strip_prefix("file="))
            .unwrap_or("");
        let v = util::url_decode(&v.replace('+', " "));
        seen.lock().push(v.clone());
        let resolved: Vec<&str> = v
            .split(['/', '\\'])
            .filter(|s| !s.is_empty() && *s != ".")
            .collect();
        let (status, body) = match resolved.as_slice() {
            ["img", "logo.png"] => ("200 OK", "PNG image data ".repeat(20)),
            ["img", "Web.config"] if known_file => (
                "200 OK",
                "<configuration><system.web><compilation/></system.web></configuration>"
                    .to_string(),
            ),
            _ => ("404 Not Found", "<h1>404 Not Found</h1>".to_string()),
        };
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    })
}

#[test]
fn r10_file_path_manip_pulls_a_known_file() {
    crate::test_checks();
    let seen = std::sync::Arc::new(webprobe_support::sync::Mutex::new(Vec::<String>::new()));
    let port = file_param_lab(true, seen.clone());
    let host = format!("127.0.0.1:{port}");
    let req = format!("GET /view?file=img/logo.png HTTP/1.1\r\nHost: {host}\r\n\r\n");
    let got = lab_scan_full(
        port,
        &["active.file-path-manipulation"],
        "GET",
        "/view?file=img/logo.png",
        req,
    );
    let Some((n, s, c, detail)) = got.iter().find(|(n, ..)| n == "File path manipulation") else {
        panic!("differential must report: {got:?}");
    };
    assert_eq!(
        (n.as_str(), s.as_str(), c.as_str()),
        ("File path manipulation", "high", "Firm")
    );
    assert!(detail.contains("Web.config"), "retrieval named: {detail}");
    assert!(detail.contains("<system.web"), "marker named: {detail}");
    // The follow-up stops at the first retrieved file: exactly one probe
    // and one control, and the later known files are never fetched.
    let seen = seen.lock();
    assert_eq!(
        seen.iter()
            .filter(|v| v.as_str() == "img/Web.config")
            .count(),
        1,
        "{seen:?}"
    );
    assert_eq!(
        seen.iter()
            .filter(|v| v.as_str() == "img/Web.configX")
            .count(),
        1,
        "{seen:?}"
    );
    assert!(
        !seen
            .iter()
            .any(|v| v.contains("web.xml") || v.contains(".htaccess")),
        "early stop: {seen:?}"
    );

    // Without the known file: the differential still reports, the detail
    // names no retrieval, and the follow-up spends exactly one probe per
    // known file (controls are only sent after a marker hit, so none here).
    let seen = std::sync::Arc::new(webprobe_support::sync::Mutex::new(Vec::<String>::new()));
    let port = file_param_lab(false, seen.clone());
    let host = format!("127.0.0.1:{port}");
    let req = format!("GET /view?file=img/logo.png HTTP/1.1\r\nHost: {host}\r\n\r\n");
    let got = lab_scan_full(
        port,
        &["active.file-path-manipulation"],
        "GET",
        "/view?file=img/logo.png",
        req,
    );
    let Some((_, severity, _, detail)) = got.iter().find(|(n, ..)| n == "File path manipulation")
    else {
        panic!("differential must report: {got:?}");
    };
    assert_eq!(severity, "info", "a value in a path, and no other file");
    assert!(!detail.contains("known file"), "no retrieval: {detail}");
    let seen = seen.lock();
    for f in ["img/Web.config", "img/WEB-INF/web.xml", "img/.htaccess"] {
        assert_eq!(
            seen.iter().filter(|v| v.as_str() == f).count(),
            1,
            "{f}: {seen:?}"
        );
        assert_eq!(
            seen.iter()
                .filter(|v| v.as_str() == format!("{f}X"))
                .count(),
            0,
            "no marker hit, no control: {f}X: {seen:?}"
        );
    }
}

/// A server that answers `answer(value)` for the decoded `v` parameter.
fn value_lab(answer: impl Fn(&str) -> (String, String) + Send + Sync + 'static) -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    lab_serve(l, move |_method, target, _raw| {
        let query = target.split_once('?').map_or("", |(_, q)| q);
        let v = query
            .split('&')
            .find_map(|pair| pair.strip_prefix("v="))
            .unwrap_or_default();
        let (head, body) = answer(&util::url_decode(&v.replace('+', " ")));
        format!(
            "HTTP/1.1 {head}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    })
}

/// The names of the issues `check` reports for `GET /p?v=value`.
fn names_for(port: u16, check: &str, value: &str) -> Vec<String> {
    let path = format!("/p?v={value}");
    let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    lab_scan_full(port, &[check], "GET", &path, req)
        .into_iter()
        .map(|(name, ..)| name)
        .collect()
}

/// #2183: a browser sends a URL in a parameter encoded, and the checks that
/// build on the value need the URL itself. This server takes every address
/// that starts like its client's.
#[test]
fn an_encoded_url_value_is_read_as_the_url() {
    crate::test_checks();
    let port = value_lab(|v| {
        if v.starts_with("https://client.example") {
            (format!("302 Found\r\nLocation: {v}"), String::new())
        } else {
            ("400 Bad Request".into(), "unknown client".into())
        }
    });
    for value in [
        "https://client.example/callback",
        "https%3A%2F%2Fclient.example%2Fcallback",
    ] {
        let got = names_for(port, "active.open-redirection", value);
        assert!(
            got.iter().any(|n| n.starts_with("Open redirection")),
            "{value}: {got:?}"
        );
    }
}

/// #2183: a file is as often chosen by a plain word as by a path.
#[test]
fn a_plain_word_can_choose_a_file() {
    crate::test_checks();
    let files = |v: &str| {
        let parts: Vec<&str> = v
            .split(['/', '\\'])
            .filter(|s| !s.is_empty() && *s != ".")
            .collect();
        if parts == ["carlos"] {
            ("200 OK".into(), "the notes of carlos ".repeat(20))
        } else {
            ("404 Not Found".into(), "no such file".into())
        }
    };
    let check = "active.file-path-manipulation";
    let got = names_for(value_lab(files), check, "carlos");
    assert_eq!(got, ["File path manipulation"]);
    // A name looked up as it is: every variant is an unknown one.
    let names = |v: &str| {
        if v == "carlos" {
            ("200 OK".into(), "the notes of carlos ".repeat(20))
        } else {
            ("404 Not Found".into(), "no such user".into())
        }
    };
    assert!(names_for(value_lab(names), check, "carlos").is_empty());
}

/// R-10 follow-up: the cross-domain policy checks against a live lab.
/// Flash's policy trusts everyone (reported, once per host); the
/// Silverlight policy 404s (silent).
#[test]
fn r10_crossdomain_policy_against_a_live_lab() {
    crate::test_checks();
    let paths = std::sync::Arc::new(webprobe_support::sync::Mutex::new(Vec::<String>::new()));
    let paths2 = paths.clone();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, move |_method, path, _raw| {
        paths2.lock().push(path.to_string());
        let (status, ct, body) = match path {
            "/crossdomain.xml" => (
                "200 OK",
                "text/xml",
                "<?xml version=\"1.0\"?><cross-domain-policy><allow-access-from domain=\"*\"/></cross-domain-policy>".to_string(),
            ),
            _ => ("404 Not Found", "text/html", "<h1>404</h1>".to_string()),
        };
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    let host = format!("127.0.0.1:{port}");
    let req = format!("GET /home HTTP/1.1\r\nHost: {host}\r\n\r\n");
    let got = lab_scan(
        port,
        &[
            "active.flash-cross-domain-policy",
            "active.silverlight-cross-domain-policy",
        ],
        "GET",
        "/home",
        req,
    );
    let got: Vec<(&str, &str, &str)> = got
        .iter()
        .map(|(a, b, c)| (a.as_str(), b.as_str(), c.as_str()))
        .collect();
    assert_eq!(
        got,
        [("Flash cross-domain policy", "high", "Certain")],
        "wildcard Flash policy only: {got:?}"
    );
    // The per-host budget: each policy file fetched exactly once.
    let paths = paths.lock();
    assert_eq!(
        paths
            .iter()
            .filter(|p| p.as_str() == "/crossdomain.xml")
            .count(),
        1,
        "{paths:?}"
    );
    assert_eq!(
        paths
            .iter()
            .filter(|p| p.as_str() == "/clientaccesspolicy.xml")
            .count(),
        1,
        "{paths:?}"
    );

    // A policy that trusts only unrelated domains: quiet.
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, |_method, path, _raw| {
        let (status, ct, body) = match path {
            "/crossdomain.xml" | "/clientaccesspolicy.xml" => (
                "200 OK",
                "text/xml",
                "<cross-domain-policy><allow-access-from domain=\"unrelated.io\"/></cross-domain-policy>".to_string(),
            ),
            _ => ("404 Not Found", "text/html", "<h1>404</h1>".to_string()),
        };
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    let host = format!("127.0.0.1:{port}");
    let req = format!("GET /home HTTP/1.1\r\nHost: {host}\r\n\r\n");
    let got = lab_scan(
        port,
        &[
            "active.flash-cross-domain-policy",
            "active.silverlight-cross-domain-policy",
        ],
        "GET",
        "/home",
        req,
    );
    assert!(got.is_empty(), "unrelated policy must stay quiet: {got:?}");
}

/// R-10 follow-up: the header-dependent response checks against a live
/// lab. The lab serves a different page to a Google Referer and to an
/// iPhone User-Agent; a header-independent lab stays silent.
#[test]
fn r10_header_dependent_response_against_a_live_lab() {
    crate::test_checks();
    let dependent = |_method: &str, _path: &str, raw: &str| {
        let referer = raw
            .lines()
            .find_map(|l| {
                l.to_ascii_lowercase()
                    .strip_prefix("referer:")
                    .map(|v| v.trim().to_string())
            })
            .unwrap_or_default();
        let ua = raw
            .lines()
            .find_map(|l| {
                l.to_ascii_lowercase()
                    .strip_prefix("user-agent:")
                    .map(|v| v.trim().to_string())
            })
            .unwrap_or_default();
        // NB: the header values above come from the lower-cased line.
        let mut body = String::from("<html><body>home");
        // The scanner's foreign Referer is http://<random>.com/ (burp.Zxlg).
        if referer.ends_with(".com/") && !referer.contains("127.0.0.1") {
            body.push_str(" from-elsewhere");
        }
        if ua.contains("iphone") {
            body.push_str(" mobile");
        }
        body.push_str("</body></html>");
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    };
    let count = std::sync::Arc::new(webprobe_support::sync::Mutex::new(0usize));
    let count2 = count.clone();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, move |m, p, r| {
        *count2.lock() += 1;
        dependent(m, p, r)
    });
    let host = format!("127.0.0.1:{port}");
    let req = format!(
        "GET /home HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/121.0\r\n\r\n"
    );
    let got = lab_scan(
        port,
        &[
            "active.referer-dependent-response",
            "active.user-agent-dependent-response",
        ],
        "GET",
        "/home",
        req,
    );
    let got: Vec<(&str, &str, &str)> = got
        .iter()
        .map(|(a, b, c)| (a.as_str(), b.as_str(), c.as_str()))
        .collect();
    assert!(
        got.contains(&("Referer-dependent response", "info", "Tentative")),
        "referer lab: {got:?}"
    );
    assert!(
        got.contains(&("User agent-dependent response", "info", "Tentative")),
        "ua lab: {got:?}"
    );
    // The pinned budget: the baseline fetch plus two checks x two sends x
    // the accuracy's rounds (Normal = 6), no retries on top.
    assert_eq!(*count.lock(), 1 + 2 * 2 * 6);

    // A header-independent page: neither check reports.
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, |_m, _p, _r| {
        let body = "<html><body>home</body></html>";
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    let host = format!("127.0.0.1:{port}");
    let req = format!("GET /home HTTP/1.1\r\nHost: {host}\r\n\r\n");
    let got = lab_scan(
        port,
        &[
            "active.referer-dependent-response",
            "active.user-agent-dependent-response",
        ],
        "GET",
        "/home",
        req,
    );
    assert!(got.is_empty(), "static page must stay quiet: {got:?}");
}

/// R-10 follow-up: the entity-expansion check end to end. The lab
/// behaves like a quadratic parser, expanding whatever probe it gets;
/// a plain lab that never expands must stay silent.
#[test]
fn r10_xml_entity_expansion_against_a_live_lab() {
    crate::test_checks();
    let expander = |_method: &str, _path: &str, raw: &str| {
        let body = raw.split("\r\n\r\n").nth(1).unwrap_or("");
        let expanded = (|| {
            let e0 = body.find("<!ENTITY ")? + "<!ENTITY ".len();
            let name_end = body[e0..].find('0')? + e0;
            let name = &body[e0..name_end];
            let seed_start = body[name_end..].find('"')? + name_end + 1;
            let seed_end = body[seed_start..].find('"')? + seed_start;
            let seed = &body[seed_start..seed_end];
            let depth = if body.contains(&format!("<!ENTITY {name}3")) {
                3
            } else if body.contains(&format!("<!ENTITY {name}2")) {
                2
            } else {
                return None;
            };
            Some(seed.repeat(1 << depth))
        })();
        match expanded {
            Some(b) => format!("HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}", b.len()),
            None => "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: 4\r\nConnection: close\r\n\r\nnone".to_string(),
        }
    };
    let audit = |host: &str| {
        let body = r#"<?xml version="1.0"?><order><id>7</id></order>"#;
        format!(
            "POST /order HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    };
    let count = std::sync::Arc::new(webprobe_support::sync::Mutex::new(0usize));
    let count2 = count.clone();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, move |m, p, r| {
        *count2.lock() += 1;
        expander(m, p, r)
    });
    let got = lab_scan(
        port,
        &["active.xml-entity-expansion"],
        "POST",
        "/order",
        audit(&format!("127.0.0.1:{port}")),
    );
    assert!(
        got.iter()
            .any(|(n, s, c)| n == "XML entity expansion" && s == "medium" && c == "Firm"),
        "expanding parser: {got:?}"
    );
    // The pinned budget: the baseline, the depth-2 probe and the depth-3
    // confirmation, exactly once each.
    assert_eq!(*count.lock(), 3);
    let count = std::sync::Arc::new(webprobe_support::sync::Mutex::new(0usize));
    let count2 = count.clone();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, move |_m, _p, _r| {
        *count2.lock() += 1;
        "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: 4\r\nConnection: close\r\n\r\nnone".to_string()
    });
    let got = lab_scan(
        port,
        &["active.xml-entity-expansion"],
        "POST",
        "/order",
        audit(&format!("127.0.0.1:{port}")),
    );
    assert!(
        !got.iter().any(|(n, ..)| n == "XML entity expansion"),
        "plain parser must stay quiet: {got:?}"
    );
    // No marker at depth 2: no confirmation send either (baseline + 1).
    assert_eq!(*count.lock(), 2);
}

/// R-10 web cache poisoning (Zp22 / Zg1g rule): reported only when a
/// clean request with the probe's cache buster gets the poisoned page
/// back. The lab reflects X-Forwarded-Host; with `cache` on it caches
/// whole responses keyed on the full request target (path + query).
#[test]
fn xml_body_request_framing_is_always_valid() {
    let base = "POST /order HTTP/1.1\r\nHost: h\r\nContent-Type: application/xml\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\nContent-Length: 99\r\n\r\n".as_bytes();
    let body = "<?xml version=\"1.0\"?><order><id>7</id></order>";
    let req = xml_body_request(base, body);
    let p = util::parse_http(&req);
    assert_eq!(
        util::get_header(&p.headers, "Content-Length").as_deref(),
        Some(body.len().to_string().as_str())
    );
    assert_eq!(
        p.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            .count(),
        1
    );
    assert!(util::get_header(&p.headers, "Content-Encoding").is_none());
    assert!(util::get_header(&p.headers, "Transfer-Encoding").is_none());
    // The body follows the head exactly.
    assert_eq!(&req[p.head_len..], body.as_bytes());
    // A base without those headers frames the same way.
    let base = "POST /order HTTP/1.1\r\nHost: h\r\n\r\n".as_bytes();
    let req = xml_body_request(base, body);
    let p = util::parse_http(&req);
    assert_eq!(&req[p.head_len..], body.as_bytes());
    assert_eq!(
        util::get_header(&p.headers, "Content-Length").as_deref(),
        Some(body.len().to_string().as_str())
    );
}

#[test]
fn host_probe_incomplete_wire_attempts_wait_for_a_new_explicit_scan() {
    crate::test_checks();
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    for check in ["active.robots-txt", "active.react2shell"] {
        for (wire, complete) in [
            ("", false),
            ("HTTP/1.1 200 OK\r\nContent-Leng", false),
            ("HTTP/1.1 100 Continue\r\n\r\n", false),
            ("HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nno", false),
            ("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nno", true),
        ] {
            let attempts = Arc::new(AtomicUsize::new(0));
            let seen = attempts.clone();
            let port = lab_serve(
                std::net::TcpListener::bind("127.0.0.1:0").unwrap(),
                move |method, path, _| {
                    if (check == "active.robots-txt" && path == "/robots.txt")
                        || (check == "active.react2shell" && method == "POST")
                    {
                        seen.fetch_add(1, Ordering::SeqCst);
                        wire.to_string()
                    } else {
                        "HTTP/1.1 200 OK\r\nContent-Type: text/x-component\r\nContent-Length: 0\r\n\r\n".into()
                    }
                },
            );
            let shared = crate::net::Shared::new();
            let mut cfg = crate::scan_config::ScanConfig::default();
            for (id, ..) in crate::scan::check_catalogue() {
                if id != check {
                    cfg.disabled_checks.insert(id.into());
                }
            }
            *crate::scan_config::shared_config(&shared).lock() = cfg;
            let run = || {
                let e = crate::net::HistEntry {
                    method: "GET".into(),
                    host: "127.0.0.1".into(),
                    port,
                    path: "/start".into(),
                    req_raw: format!("GET /start HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
                        .into_bytes()
                        .into(),
                    ..Default::default()
                };
                crate::scan::start_active_scan(shared.clone(), e, &[], &[]);
                assert!(
                    shared
                        .scan
                        .wait_idle(Some(std::time::Duration::from_secs(10)))
                );
            };
            let batch = crate::scan::StoredBatch::open(&shared, false);
            run();
            run();
            assert_eq!(
                attempts.load(Ordering::SeqCst),
                1,
                "same batch must not resend {wire:?}"
            );
            drop(batch);
            run();
            assert_eq!(
                attempts.load(Ordering::SeqCst),
                if complete { 1 } else { 2 },
                "next explicit run {wire:?}"
            );
            assert!(shared.issues.lock().is_empty());
            if !complete {
                assert!(
                    shared
                        .events
                        .lock()
                        .iter()
                        .any(|e| e.contains("incomplete"))
                );
            }
        }
    }
}

#[test]
fn host_probe_unknown_routed_batch_has_zero_direct_egress() {
    crate::test_checks();
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    let direct = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    direct.set_nonblocking(true).unwrap();
    let target = direct.local_addr().unwrap().port();
    let attempts = Arc::new(AtomicUsize::new(0));
    let seen = attempts.clone();
    let proxy_port = lab_serve(
        std::net::TcpListener::bind("127.0.0.1:0").unwrap(),
        move |_, path, _| {
            if path.ends_with("/robots.txt") {
                seen.fetch_add(1, Ordering::SeqCst);
                String::new()
            } else {
                "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".into()
            }
        },
    );
    let shared = crate::net::Shared::new();
    *shared.egress.upstream.lock() = webprobe_upstream::upstream::UpstreamConfig {
        kind: webprobe_upstream::upstream::UpstreamKind::Http,
        host: "127.0.0.1".into(),
        port: proxy_port.to_string(),
        ..Default::default()
    };
    let mut cfg = crate::scan_config::ScanConfig::default();
    for (id, ..) in crate::scan::check_catalogue() {
        if id != "active.robots-txt" {
            cfg.disabled_checks.insert(id.into());
        }
    }
    *crate::scan_config::shared_config(&shared).lock() = cfg;
    let run = || {
        let e = crate::net::HistEntry {
            method: "GET".into(),
            host: "127.0.0.1".into(),
            port: target,
            path: "/start".into(),
            req_raw: format!("GET /start HTTP/1.1\r\nHost: 127.0.0.1:{target}\r\n\r\n")
                .into_bytes()
                .into(),
            ..Default::default()
        };
        crate::scan::start_active_scan(shared.clone(), e, &[], &[]);
        assert!(
            shared
                .scan
                .wait_idle(Some(std::time::Duration::from_secs(10)))
        );
    };
    let batch = crate::scan::StoredBatch::open(&shared, false);
    run();
    run();
    assert_eq!(attempts.load(Ordering::SeqCst), 1);
    drop(batch);
    run();
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    assert!(matches!(direct.accept(),Err(e) if e.kind()==std::io::ErrorKind::WouldBlock));
}

/// Suspicious input transformation (reflected) against a live lab: /double
/// URL-decodes `q` a second time; /echo shows it as received, which must
/// raise nothing (Burp sends `%41` as `%2541`).
#[test]
fn suspicious_input_transformation_against_a_live_lab() {
    crate::test_checks();
    fn decode(s: &str) -> Vec<u8> {
        let b = s.as_bytes();
        let mut out = Vec::new();
        let mut i = 0;
        while i < b.len() {
            let hex = |c: u8| (c as char).to_digit(16);
            if b[i] == b'%'
                && let (Some(h), Some(l)) = (
                    b.get(i + 1).and_then(|c| hex(*c)),
                    b.get(i + 2).and_then(|c| hex(*c)),
                )
            {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
            out.push(b[i]);
            i += 1;
        }
        out
    }
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, move |_method, target, _raw| {
        let q = target
            .split_once("?q=")
            .map(|(_, v)| v.split('&').next().unwrap_or(""))
            .unwrap_or("");
        let once = decode(q);
        let shown = if target.starts_with("/double") {
            decode(&String::from_utf8_lossy(&once))
        } else {
            once
        };
        let body = format!(
            "<html><body><p>{}</p></body></html>",
            String::from_utf8_lossy(&shown)
        );
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    let host = format!("127.0.0.1:{port}");
    let name = "Suspicious input transformation (reflected)";
    let scan = |path: &str| {
        lab_scan_full(
            port,
            &["active.suspicious-input-transformation"],
            "GET",
            path,
            format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n"),
        )
        .into_iter()
        .filter(|i| i.0 == name)
        .collect::<Vec<_>>()
    };
    let got = scan("/double?q=x");
    assert_eq!(got.len(), 1, "{got:?}");
    let (_, sev, conf, detail) = &got[0];
    assert_eq!((sev.as_str(), conf.as_str()), ("info", "Firm"));
    assert!(
        detail.starts_with("The application appears to URL-decode the value of the <b>q</b> request parameter, and echo the result in the response.<br><br>The payload <strong>")
            && detail.contains("</strong> was submitted in the q parameter. This payload contains the %41 sequence, corresponding to the character 'A'. The input was copied into the application's response as <strong>")
            && detail.ends_with("</strong> indicating that the application URL-decoded the sequence.<br><br>It might be possible to use this behavior to bypass input validation by submitting superfluous URL-encodings of any filtered characters."),
        "{detail}"
    );
    assert!(scan("/echo?q=x").is_empty(), "a plain echo");
}

/// A server that answers every path with a page naming that path has no
/// backup files: the answers differ only by the echoed name.
#[test]
fn a_server_that_echoes_the_path_has_no_backup_file() {
    crate::test_checks();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, |_method, path, _raw| {
        let body = format!("<html><body>hello {path}</body></html>");
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    let req = format!("GET /files/index.php HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    let got = lab_scan(
        port,
        &["active.backup-file"],
        "GET",
        "/files/index.php",
        req,
    );
    assert!(
        !got.iter().any(|(issue, _, _)| issue == "Backup file"),
        "{got:?}"
    );
}

/// Juice Shop, 2026-12-19: names that start like a routed directory fall
/// through to the single-page application's home page, other names get a
/// 403, and an API echoes the decoded name it was asked for. Neither is a
/// backup copy.
#[test]
fn a_home_page_fallback_or_a_decoded_echo_is_no_backup_file() {
    crate::test_checks();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, |_method, path, _raw| {
        let home = "<html><head><title>shop</title><link href=\"/css?a=1&amp;b=2\"></head><body><app-root></app-root></body></html>";
        let (status, ctype, body) = if path == "/" || path.starts_with("/ftp/quarantine") {
            ("200 OK", "text/html", home.to_string())
        } else if let Some(id) = path.strip_prefix("/rest/track-order/") {
            let id = webprobe_support::util::url_decode(id);
            (
                "200 OK",
                "application/json",
                format!("{{\"status\":\"success\",\"data\":[{{\"orderId\":\"{id}\"}}]}}"),
            )
        } else {
            (
                "403 Forbidden",
                "text/html",
                "<html>Only .md and .pdf files are allowed</html>".to_string(),
            )
        };
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    for path in ["/ftp/quarantine", "/rest/track-order/5267-f9cd5882f54c75a3"] {
        let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        let got = lab_scan(port, &["active.backup-file"], "GET", path, req);
        assert!(
            !got.iter().any(|(issue, _, _)| issue == "Backup file"),
            "{path}: {got:?}"
        );
    }
}

/// A real backup copy on a server that answers every other name with one
/// page is still found once the per-name controls are skipped (RV-20).
#[test]
fn a_backup_copy_on_a_catch_all_server_is_found() {
    crate::test_checks();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, |_method, path, _raw| {
        let body = if path == "/files/index.php.bak" {
            "<?php $db_password = 'x'; // the source ?>".to_string()
        } else {
            "<html><body>welcome to the site</body></html>".to_string()
        };
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    let req = format!("GET /files/index.php HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    let got = lab_scan(
        port,
        &["active.backup-file"],
        "GET",
        "/files/index.php",
        req,
    );
    assert!(
        got.iter().any(|(issue, _, _)| issue == "Backup file"),
        "{got:?}"
    );
}

/// RV-20: the backup-file check's request count per audited path, pinned.
/// One request per backup name (52 for a .php file) when the server
/// answers 404. A server that answers 200 with one page for every name
/// gets one random name beside them, 53 in all: a candidate that cannot be
/// told from that page gets no control of its own. The check runs
/// once per host and path (Burp's per-URL burp.Zbdu): the same path with
/// another query string sends nothing more.
#[test]
fn backup_file_requests_per_path_are_pinned() {
    crate::test_checks();
    use std::sync::{Arc, Mutex};
    let count = |ok: bool| {
        let seen: Arc<Mutex<Vec<String>>> = Arc::default();
        let log = seen.clone();
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = lab_serve(l, move |_method, path, _raw| {
            log.lock().unwrap().push(path.to_string());
            let base = path.starts_with("/files/index.php?");
            let status = if base || ok {
                "200 OK"
            } else {
                "404 Not Found"
            };
            let body = "<html><body>same page</body></html>";
            format!(
                "HTTP/1.1 {status}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        });
        let shared = crate::net::Shared::in_memory();
        let mut cfg = crate::scan_config::ScanConfig::default();
        for (id, ..) in crate::scan::check_catalogue() {
            if id != "active.backup-file" {
                cfg.disabled_checks.insert(id.into());
            }
        }
        *crate::scan_config::shared_config(&shared).lock() = cfg;
        let mut sent = Vec::new();
        for query in ["?a=1", "?b=2"] {
            let path = format!("/files/index.php{query}");
            let mut e = crate::net::HistEntry {
                method: "GET".into(),
                host: "127.0.0.1".into(),
                port,
                path: path.clone(),
                ..Default::default()
            };
            e.req_raw = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
                .into_bytes()
                .into();
            seen.lock().unwrap().clear();
            crate::scan::start_active_scan(shared.clone(), e, &[], &[]);
            let t0 = std::time::Instant::now();
            std::thread::sleep(std::time::Duration::from_millis(100));
            while shared.scan.is_busy() && t0.elapsed() < std::time::Duration::from_secs(60) {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            assert!(!shared.scan.is_busy(), "scan did not finish");
            sent.push(
                seen.lock()
                    .unwrap()
                    .iter()
                    .filter(|p| !p.starts_with("/files/index.php?"))
                    .count(),
            );
        }
        sent
    };
    assert_eq!(super::backup_pairs("index", "x", ".php").len(), 52);
    assert_eq!(count(false), [52, 0], "404 server");
    assert_eq!(count(true), [53, 0], "server answering 200 to every name");
}

/// Command injection with the output returned: a server that runs the value
/// in a shell is found from its response alone; one that only echoes the
/// value, or ignores it, is not. The scan sends these payloads only when
/// "WebProbe extra checks" is on; this calls the detector itself.
#[test]
fn os_command_output_is_found_and_an_echo_is_not() {
    let page = |text: &str| {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{text}",
            text.len()
        )
        .into_bytes()
    };
    // What `sh -c "echo pinging <value>"` prints, for the substitution
    // payload: the inner echo's output replaces `$(...)`.
    let shell = |value: &str| {
        let out = match (value.find("$(echo "), value.rfind("$(echo ")) {
            (Some(outer), Some(inner)) if outer != inner => {
                let a = &value[outer + 7..inner];
                let b = value[inner + 7..].trim_end_matches(')');
                format!("{}{a}{b}", &value[..outer])
            }
            _ => value.to_string(),
        };
        Some((value.as_bytes().to_vec(), page(&format!("pinging {out}"))))
    };
    let (payload, _, response) = os_cmd_output_hit("localhost", shell).expect("found");
    assert!(payload.starts_with("localhost$(echo "), "{payload}");
    assert!(String::from_utf8_lossy(&response).contains("pinging localhost"));

    // What `cmd /c "echo pinging <value>"` prints: `&` starts a new
    // command and the caret escape is dropped.
    let read = |text: &str| text.replace("^^", "\0").replace('^', "").replace('\0', "^");
    let cmd = |value: &str| {
        let out: String = value.split('&').map(read).collect::<Vec<_>>().join("\r\n");
        Some((value.as_bytes().to_vec(), page(&format!("pinging {out}"))))
    };
    let (payload, _, _) = os_cmd_output_hit("localhost", cmd).expect("found on cmd.exe");
    assert!(
        payload.contains("&echo ") && payload.contains('^'),
        "{payload}"
    );

    let echo = |value: &str| Some((value.as_bytes().to_vec(), page(&format!("pinging {value}"))));
    assert!(
        os_cmd_output_hit("localhost", echo).is_none(),
        "an echo is not execution"
    );
    let ignore = |value: &str| Some((value.as_bytes().to_vec(), page("ok")));
    assert!(os_cmd_output_hit("localhost", ignore).is_none());
    let drops_carets = |value: &str| echo(&value.replace('^', ""));
    assert!(
        os_cmd_output_hit("localhost", drops_carets).is_none(),
        "a filter is not execution"
    );
    // Behind a pipe cmd.exe reads the command twice, and only its output is
    // shown.
    let piped = |value: &str| {
        let out = value
            .rsplit_once("|echo ")
            .map(|(_, text)| read(&read(text)));
        let out = out.filter(|_| !value.contains('&'));
        Some((value.as_bytes().to_vec(), page(&out.unwrap_or_default())))
    };
    let (payload, _, _) = os_cmd_output_hit("localhost", piped).expect("found behind a pipe");
    assert!(payload.contains("|echo "), "{payload}");

    // A first payload the server gives no answer to does not end the check
    // (#1837).
    let filtered = |value: &str| (!value.contains("$(")).then(|| cmd(value)).flatten();
    let (payload, _, _) = os_cmd_output_hit("localhost", filtered).expect("a later payload");
    assert!(payload.contains('^'), "{payload}");
}

/// How the HTTP/2 front-end of [`h2_downgrade_lab`] writes a request out
/// as HTTP/1.1 for its Transfer-Encoding back-end.
#[derive(Clone, Copy, PartialEq)]
enum Downgrade {
    /// Every header as given: `transfer-encoding` reaches the back-end.
    PassTe,
    /// `transfer-encoding` dropped, other values written raw: a CRLF in a
    /// value still smuggles one in.
    StripTe,
    /// A `transfer-encoding` header or a CR/LF in a value is refused (400).
    Strict,
}

/// A TLS lab with an HTTP/2 front-end that downgrades to HTTP/1.1 per
/// `mode`, and a back-end, simulated inline, that honours
/// Transfer-Encoding: an unfinished chunk makes it wait (no answer); any
/// complete request gets 200. HTTP/1.1 requests (no h2 preface) get 200 at
/// once, so the HTTP/1 permutations never hang here.
fn h2_downgrade_lab(mode: Downgrade) -> u16 {
    use std::io::{Read, Write};
    use webprobe_h2::h2::*;
    let config = crate::net::Shared::in_memory()
        .mitm
        .server_config_with_alpn("localhost", vec![b"h2".to_vec(), b"http/1.1".to_vec()])
        .unwrap();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            let config = config.clone();
            std::thread::spawn(move || {
                let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(30)));
                let conn = rustls::ServerConnection::new(config).unwrap();
                let mut tls = rustls::StreamOwned::new(conn, s);
                if tls.conn.complete_io(&mut tls.sock).is_err() {
                    return;
                }
                let mut head = vec![0u8; PREFACE.len()];
                if tls.read_exact(&mut head).is_err() {
                    return;
                }
                if head != PREFACE {
                    let _ = tls.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    );
                    let _ = tls.flush();
                    return;
                }
                let mut out = Vec::new();
                let _ = write_frame(&mut out, FRAME_SETTINGS, 0, 0, &[]);
                let _ = tls.write_all(&out);
                let _ = tls.flush();
                let (mut buf, mut block, mut body) = (Vec::new(), Vec::new(), Vec::new());
                let mut chunk = [0u8; 8192];
                let mut fields: Option<Vec<(Vec<u8>, Vec<u8>)>> = None;
                let mut ended = false;
                while !ended {
                    match parse_frame(&buf, 1 << 20) {
                        Ok(Some((f, used))) => {
                            buf.drain(..used);
                            match f.ty {
                                FRAME_SETTINGS if f.flags & FLAG_ACK == 0 => {
                                    let mut ack = Vec::new();
                                    let _ = write_frame(&mut ack, FRAME_SETTINGS, FLAG_ACK, 0, &[]);
                                    let _ = tls.write_all(&ack);
                                    let _ = tls.flush();
                                }
                                FRAME_HEADERS | FRAME_CONTINUATION => {
                                    let frag = if f.ty == FRAME_HEADERS {
                                        header_fragment(f.flags, &f.payload)
                                            .unwrap_or_default()
                                            .to_vec()
                                    } else {
                                        f.payload.clone()
                                    };
                                    block.extend_from_slice(&frag);
                                    if f.flags & FLAG_END_HEADERS != 0 {
                                        fields = hpack::Decoder::new().decode(&block).ok();
                                    }
                                    ended = f.flags & FLAG_END_STREAM != 0;
                                }
                                FRAME_DATA => {
                                    body.extend_from_slice(
                                        data_payload(f.flags, &f.payload).unwrap_or_default(),
                                    );
                                    ended = f.flags & FLAG_END_STREAM != 0;
                                }
                                _ => {}
                            }
                        }
                        Ok(None) => match tls.read(&mut chunk) {
                            Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                            _ => return,
                        },
                        Err(_) => return,
                    }
                }
                let Some(fields) = fields else { return };
                // The downgrade.
                let mut http1 = String::new();
                let mut refused = false;
                for (k, v) in &fields {
                    let (k, v) = (String::from_utf8_lossy(k), String::from_utf8_lossy(v));
                    if k.starts_with(':') {
                        continue;
                    }
                    let crlf = v.contains('\r') || v.contains('\n');
                    match mode {
                        Downgrade::Strict if k == "transfer-encoding" || crlf => refused = true,
                        Downgrade::StripTe if k == "transfer-encoding" => continue,
                        _ => {}
                    }
                    http1.push_str(&format!("{k}: {v}\r\n"));
                }
                let te = http1.lines().any(|l| {
                    l.to_ascii_lowercase()
                        .starts_with("transfer-encoding: chunked")
                });
                let status = if refused {
                    "400"
                } else if te && !body.ends_with(b"\r\n0\r\n\r\n") {
                    // The back-end waits for the rest of the chunk.
                    let _ = tls.read(&mut chunk);
                    return;
                } else {
                    "200"
                };
                let mut enc = hpack::Encoder::new();
                let fields: Vec<(&[u8], &[u8])> = vec![
                    (b":status".as_slice(), status.as_bytes()),
                    (b"content-length".as_slice(), b"0".as_slice()),
                ];
                let resp = enc.encode(fields);
                let mut out = Vec::new();
                let _ = write_frame(
                    &mut out,
                    FRAME_HEADERS,
                    FLAG_END_HEADERS | FLAG_END_STREAM,
                    1,
                    &resp,
                );
                let _ = tls.write_all(&out);
                let _ = tls.flush();
                let _ = tls.read(&mut chunk);
            });
        }
    });
    port
}

/// #1300: the H2_TE permutations over a real TLS + HTTP/2 connection
/// (`net::send_h2_probe`), with short attack timeouts.
fn h2_smuggling_against(
    mode: Downgrade,
) -> crate::scan::timing::smuggling::SmuggleOutcome<Vec<u8>> {
    use crate::scan::timing::smuggling::{H2Send, H2Sent, run_h2_smuggling_timeout};
    struct Sender {
        shared: std::sync::Arc<crate::net::Shared>,
        port: u16,
    }
    impl H2Send for Sender {
        type Evidence = Vec<u8>;
        fn send_h2(
            &mut self,
            req: &webprobe_h2::h2::H2Request,
            timeout: Option<std::time::Duration>,
        ) -> H2Sent<Vec<u8>> {
            let got = crate::net::send_h2_probe(
                &self.shared,
                "127.0.0.1",
                self.port,
                req,
                timeout.unwrap_or(std::time::Duration::from_secs(5)),
            );
            if got.not_h2 {
                return H2Sent::NotH2;
            }
            let resp = got.response.unwrap_or_default();
            if resp.is_empty() && !got.timed_out {
                return H2Sent::Refused(resp);
            }
            H2Sent::Answered(resp.clone(), resp)
        }
    }
    let port = h2_downgrade_lab(mode);
    let req = format!("GET /item?id=1 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    let mut s = Sender {
        shared: crate::net::Shared::in_memory(),
        port,
    };
    run_h2_smuggling_timeout(&mut s, &req, std::time::Duration::from_millis(400))
}

#[test]
fn h2_te_smuggling_is_found_on_a_downgrading_front_end() {
    use crate::scan::timing::smuggling::{SmuggleOutcome, Technique, Variant};
    let SmuggleOutcome::Hit(hit) = h2_smuggling_against(Downgrade::PassTe) else {
        panic!("expected a hit on a front-end that passes transfer-encoding")
    };
    assert_eq!(
        (hit.technique, hit.variant),
        (Technique::NoModification, Variant::H2Te)
    );
    let SmuggleOutcome::Hit(hit) = h2_smuggling_against(Downgrade::StripTe) else {
        panic!("expected a hit through a CRLF in a header value")
    };
    assert_eq!(
        (hit.technique, hit.variant),
        (Technique::Http2CrlfBoogaloo, Variant::H2Te)
    );
    // A strict front-end answers every probe (400): nothing to report.
    assert!(matches!(
        h2_smuggling_against(Downgrade::Strict),
        SmuggleOutcome::Miss
    ));
}

/// The check as a scan runs it: the HTTP/1 permutations miss on this lab
/// (it answers HTTP/1.1 at once), then H2_TE reports HTTP request
/// smuggling, medium and tentative, with HTTP/2 evidence.
#[test]
fn request_smuggling_check_reports_h2_te_over_https() {
    crate::test_checks();
    let port = h2_downgrade_lab(Downgrade::PassTe);
    let shared = crate::net::Shared::in_memory();
    let mut cfg = crate::scan_config::ScanConfig {
        desync_checks: true,
        ..Default::default()
    };
    for (id, ..) in crate::scan::check_catalogue() {
        if id != "active.request-smuggling-timeout" {
            cfg.disabled_checks.insert(id.into());
        }
    }
    *crate::scan_config::shared_config(&shared).lock() = cfg;
    let mut e = crate::net::HistEntry {
        method: "GET".into(),
        host: "127.0.0.1".into(),
        port,
        path: "/item?id=1".into(),
        https: true,
        ..Default::default()
    };
    e.req_raw = format!("GET /item?id=1 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
        .into_bytes()
        .into();
    crate::scan::start_active_scan(shared.clone(), e, &[], &[]);
    let t0 = std::time::Instant::now();
    while shared.scan.is_busy() && t0.elapsed() < std::time::Duration::from_secs(180) {
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    assert!(!shared.scan.is_busy(), "scan did not finish");
    let issues = shared.issues.lock();
    let hit = issues
        .iter()
        .find(|i| i.name == "HTTP request smuggling")
        .unwrap_or_else(|| {
            panic!(
                "no smuggling issue: {:?}",
                issues.iter().map(|i| &i.name).collect::<Vec<_>>()
            )
        });
    assert_eq!(
        (hit.sev.as_str(), hit.confidence.as_str()),
        ("medium", "Tentative")
    );
    let control = String::from_utf8_lossy(&hit.evidence[0].request).into_owned();
    assert!(
        control.contains(" HTTP/2\r\n")
            && control
                .to_ascii_lowercase()
                .contains("transfer-encoding: chunked"),
        "{control}"
    );
}

/// One stand-alone server that reads chunked bodies by the book and closes
/// the connection on a chunk size that is none. `closed` counts those.
fn closes_on_a_bad_chunk(closed: std::sync::Arc<std::sync::atomic::AtomicUsize>) -> u16 {
    use std::io::{BufRead, BufReader, Write};
    /// None: the body breaks the rules, or the client went away.
    fn read_body(r: &mut impl BufRead, chunked: bool, length: usize) -> Option<()> {
        if !chunked {
            return r.read_exact(&mut vec![0; length]).ok();
        }
        loop {
            let mut line = String::new();
            r.read_line(&mut line).ok()?;
            let size = usize::from_str_radix(line.trim_end(), 16).ok()?;
            // The chunk (or the empty trailer) and its line end.
            r.read_exact(&mut vec![0; size + 2]).ok()?;
            if size == 0 {
                return Some(());
            }
        }
    }
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            let closed = closed.clone();
            std::thread::spawn(move || {
                let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(20)));
                let mut r = BufReader::new(s);
                let (mut chunked, mut length) = (false, 0);
                loop {
                    let mut line = String::new();
                    if r.read_line(&mut line).is_err() || line.is_empty() {
                        return;
                    }
                    let line = line.trim_end().to_ascii_lowercase();
                    if line.is_empty() {
                        break;
                    }
                    chunked |= line == "transfer-encoding: chunked";
                    if let Some(n) = line.strip_prefix("content-length: ") {
                        length = n.parse().unwrap_or(0);
                    }
                }
                if read_body(&mut r, chunked, length).is_none() {
                    closed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    return;
                }
                let _ = r.get_mut().write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            });
        }
    });
    port
}

/// A server that refuses the attack by closing the connection did not hang
/// on it: no smuggling issue (#1833).
#[test]
fn request_smuggling_check_does_not_take_a_closed_connection_for_a_hang() {
    crate::test_checks();
    let closed = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let port = closes_on_a_bad_chunk(closed.clone());
    let shared = crate::net::Shared::in_memory();
    let mut cfg = crate::scan_config::ScanConfig {
        desync_checks: true,
        ..Default::default()
    };
    for (id, ..) in crate::scan::check_catalogue() {
        if id != "active.request-smuggling-timeout" {
            cfg.disabled_checks.insert(id.into());
        }
    }
    *crate::scan_config::shared_config(&shared).lock() = cfg;
    let mut e = crate::net::HistEntry {
        method: "GET".into(),
        host: "127.0.0.1".into(),
        port,
        path: "/item?id=1".into(),
        ..Default::default()
    };
    e.req_raw = format!("GET /item?id=1 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
        .into_bytes()
        .into();
    crate::scan::start_active_scan(shared.clone(), e, &[], &[]);
    let t0 = std::time::Instant::now();
    while shared.scan.is_busy() && t0.elapsed() < std::time::Duration::from_secs(180) {
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    assert!(!shared.scan.is_busy(), "scan did not finish");
    assert!(
        closed.load(std::sync::atomic::Ordering::SeqCst) > 0,
        "the attack was sent and refused"
    );
    let names: Vec<String> = shared
        .issues
        .lock()
        .iter()
        .map(|i| i.name.clone())
        .collect();
    assert!(
        !names.iter().any(|n| n == "HTTP request smuggling"),
        "{names:?}"
    );
}

/// A gRPC lab over TLS + HTTP/2 (any number of streams on a connection), like
/// `qa/grpc-scan-2026-12-11/grpclab.go`: `POST /shop.Orders/Find` takes a
/// message whose field 1 goes into a query (an odd number of quotes is
/// MySQL's syntax error, sent trailers-only in a percent-encoded
/// `grpc-message`) and whose field 2 is handled safely.
fn grpc_sql_lab() -> u16 {
    grpc_sql_lab_with(None)
}

/// The same lab. With `drop_confirms`, the first request whose field 1
/// ends in two quotes gets no answer (the connection is closed after the
/// request is read), and every such request is counted there.
fn grpc_sql_lab_with(drop_confirms: Option<std::sync::Arc<std::sync::atomic::AtomicUsize>>) -> u16 {
    use std::io::{Read, Write};
    use webprobe_h2::h2::*;
    let config = crate::net::Shared::in_memory()
        .mitm
        .server_config_with_alpn("localhost", vec![b"h2".to_vec()])
        .unwrap();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            let config = config.clone();
            let drop_confirms = drop_confirms.clone();
            std::thread::spawn(move || {
                let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(30)));
                let conn = rustls::ServerConnection::new(config).unwrap();
                let mut tls = rustls::StreamOwned::new(conn, s);
                if tls.conn.complete_io(&mut tls.sock).is_err() {
                    return;
                }
                let mut head = vec![0u8; PREFACE.len()];
                if tls.read_exact(&mut head).is_err() || head != PREFACE {
                    return;
                }
                let mut out = Vec::new();
                let _ = write_frame(&mut out, FRAME_SETTINGS, 0, 0, &[]);
                let _ = tls.write_all(&out);
                let _ = tls.flush();
                let mut buf = Vec::new();
                let mut chunk = [0u8; 8192];
                // The messages under way, by stream; the encoder's table is
                // the connection's.
                let mut bodies = std::collections::HashMap::<u32, Vec<u8>>::new();
                let mut enc = hpack::Encoder::new();
                loop {
                    let sid = match parse_frame(&buf, 1 << 20) {
                        Ok(Some((f, used))) => {
                            buf.drain(..used);
                            match f.ty {
                                FRAME_SETTINGS if f.flags & FLAG_ACK == 0 => {
                                    let mut ack = Vec::new();
                                    let _ = write_frame(&mut ack, FRAME_SETTINGS, FLAG_ACK, 0, &[]);
                                    let _ = tls.write_all(&ack);
                                    let _ = tls.flush();
                                    continue;
                                }
                                FRAME_HEADERS if f.flags & FLAG_END_STREAM != 0 => f.stream,
                                FRAME_DATA => {
                                    bodies.entry(f.stream).or_default().extend_from_slice(
                                        data_payload(f.flags, &f.payload).unwrap_or_default(),
                                    );
                                    if f.flags & FLAG_END_STREAM == 0 {
                                        continue;
                                    }
                                    f.stream
                                }
                                _ => continue,
                            }
                        }
                        Ok(None) => match tls.read(&mut chunk) {
                            Ok(n) if n > 0 => {
                                buf.extend_from_slice(&chunk[..n]);
                                continue;
                            }
                            _ => return,
                        },
                        Err(_) => return,
                    };
                    let body = bodies.remove(&sid).unwrap_or_default();
                    let fields = if body.len() > 5 {
                        webprobe_support::grpc::text_fields(&body[5..])
                    } else {
                        Vec::new()
                    };
                    let field1 = fields
                        .iter()
                        .find(|f| f.name == "1")
                        .map(|f| f.value.clone())
                        .unwrap_or_default();
                    if let Some(seen) = &drop_confirms
                        && field1.ends_with("''")
                        && seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0
                    {
                        return;
                    }
                    let mut out = Vec::new();
                    if field1.matches('\'').count() % 2 == 1 {
                        let message = "You%20have%20an%20error%20in%20your%20SQL%20syntax%3B%20check%20the%20manual%20that%20corresponds%20to%20your%20MySQL%20server%20version";
                        let block = enc.encode(vec![
                            (b":status".as_slice(), b"200".as_slice()),
                            (b"content-type".as_slice(), b"application/grpc".as_slice()),
                            (b"grpc-status".as_slice(), b"2".as_slice()),
                            (b"grpc-message".as_slice(), message.as_bytes()),
                        ]);
                        let _ = write_frame(
                            &mut out,
                            FRAME_HEADERS,
                            FLAG_END_HEADERS | FLAG_END_STREAM,
                            sid,
                            &block,
                        );
                    } else {
                        let head = enc.encode(vec![
                            (b":status".as_slice(), b"200".as_slice()),
                            (b"content-type".as_slice(), b"application/grpc".as_slice()),
                        ]);
                        let _ = write_frame(&mut out, FRAME_HEADERS, FLAG_END_HEADERS, sid, &head);
                        let mut reply = vec![0x0a, 2];
                        reply.extend_from_slice(b"ok");
                        let _ = write_frame(
                            &mut out,
                            FRAME_DATA,
                            0,
                            sid,
                            &webprobe_support::grpc::frame_message(&reply),
                        );
                        let trailers =
                            enc.encode(vec![(b"grpc-status".as_slice(), b"0".as_slice())]);
                        let _ = write_frame(
                            &mut out,
                            FRAME_HEADERS,
                            FLAG_END_HEADERS | FLAG_END_STREAM,
                            sid,
                            &trailers,
                        );
                    }
                    let _ = tls.write_all(&out);
                    let _ = tls.flush();
                }
            });
        }
    });
    port
}

/// #1318 "scanned": an active scan of a gRPC request through the scan
/// engine, against a real TLS + HTTP/2 gRPC server, reports SQL injection
/// on field 1 only (Firm: two quotes clear the error), with extra checks
/// on; with them off, no gRPC probe is sent and nothing is reported.
#[test]
fn a_grpc_request_is_scanned_end_to_end_against_a_grpc_server() {
    crate::test_checks();
    let port = grpc_sql_lab();
    let scan = |extra: bool| {
        let shared = crate::net::Shared::in_memory();
        shared
            .scan_cfg
            .extra_checks
            .store(extra, std::sync::atomic::Ordering::SeqCst);
        let mut cfg = crate::scan_config::ScanConfig::default();
        for (id, ..) in crate::scan::check_catalogue() {
            if id != "active.grpc-sql-injection" {
                cfg.disabled_checks.insert(id.into());
            }
        }
        *crate::scan_config::shared_config(&shared).lock() = cfg;
        let mut msg = vec![0x0a, 5];
        msg.extend_from_slice(b"alice");
        msg.extend_from_slice(&[0x12, 4]);
        msg.extend_from_slice(b"note");
        let body = webprobe_support::grpc::frame_message(&msg);
        let mut raw = format!(
            "POST /shop.Orders/Find HTTP/2\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/grpc\r\nTE: trailers\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        raw.extend_from_slice(&body);
        let mut e = crate::net::HistEntry {
            method: "POST".into(),
            host: "127.0.0.1".into(),
            port,
            path: "/shop.Orders/Find".into(),
            https: true,
            ..Default::default()
        };
        e.req_raw = raw.into();
        crate::scan::start_active_scan(shared.clone(), e, &[], &[]);
        let t0 = std::time::Instant::now();
        while shared.scan.is_busy() && t0.elapsed() < std::time::Duration::from_secs(120) {
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        assert!(!shared.scan.is_busy(), "scan did not finish");
        shared.issues.lock().clone()
    };
    let on = scan(true);
    let sqli: Vec<_> = on.iter().filter(|i| i.name == "SQL injection").collect();
    assert_eq!(
        sqli.len(),
        1,
        "{:?}",
        on.iter().map(|i| &i.name).collect::<Vec<_>>()
    );
    assert_eq!(sqli[0].insertion_point, "gRPC field 1");
    assert_eq!(
        (sqli[0].sev.as_str(), sqli[0].confidence.as_str()),
        ("high", "Firm")
    );
    let off = scan(false);
    assert!(
        off.iter().all(|i| i.name != "SQL injection"),
        "no gRPC probes without extra checks"
    );
}

/// #1467: with extra checks on, a gRPC request is audited through its JSON
/// view, so Burp's own error-based SQL injection check (not the gRPC one)
/// finds the injectable field and leaves the safe one alone; each probe
/// reaches the server as gRPC. With extra checks off, nothing is reported.
#[test]
fn a_point_check_finds_sql_injection_in_a_grpc_field_through_the_json_view() {
    crate::test_checks();
    let port = grpc_sql_lab();
    let scan = |extra: bool| {
        let shared = crate::net::Shared::in_memory();
        shared
            .scan_cfg
            .extra_checks
            .store(extra, std::sync::atomic::Ordering::SeqCst);
        let mut cfg = crate::scan_config::ScanConfig::default();
        for (id, ..) in crate::scan::check_catalogue() {
            if id != "active.sql-injection-error" {
                cfg.disabled_checks.insert(id.into());
            }
        }
        *crate::scan_config::shared_config(&shared).lock() = cfg;
        let mut msg = vec![0x0a, 5];
        msg.extend_from_slice(b"alice");
        msg.extend_from_slice(&[0x12, 4]);
        msg.extend_from_slice(b"note");
        let body = webprobe_support::grpc::frame_message(&msg);
        let mut raw = format!(
            "POST /shop.Orders/Find HTTP/2\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/grpc\r\nTE: trailers\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        raw.extend_from_slice(&body);
        let mut e = crate::net::HistEntry {
            method: "POST".into(),
            host: "127.0.0.1".into(),
            port,
            path: "/shop.Orders/Find".into(),
            https: true,
            ..Default::default()
        };
        e.req_raw = raw.into();
        crate::scan::start_active_scan(shared.clone(), e, &[], &[]);
        let t0 = std::time::Instant::now();
        while shared.scan.is_busy() && t0.elapsed() < std::time::Duration::from_secs(120) {
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        assert!(!shared.scan.is_busy(), "scan did not finish");
        shared.issues.lock().clone()
    };
    let on = scan(true);
    let sqli: Vec<_> = on.iter().filter(|i| i.name == "SQL injection").collect();
    assert_eq!(
        sqli.len(),
        1,
        "{:?}",
        on.iter()
            .map(|i| (&i.name, &i.insertion_point))
            .collect::<Vec<_>>()
    );
    assert!(
        sqli[0].insertion_point.contains('1') && !sqli[0].insertion_point.contains('2'),
        "{}",
        sqli[0].insertion_point
    );
    let off = scan(false);
    assert!(off.iter().all(|i| i.name != "SQL injection"));
}

/// The confirming send (two quotes) that gets no answer is sent once more,
/// so a dropped connection does not lower the finding to Tentative.
#[test]
fn a_grpc_confirm_without_an_answer_is_sent_again() {
    crate::test_checks();
    let seen = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let port = grpc_sql_lab_with(Some(seen.clone()));
    let shared = crate::net::Shared::in_memory();
    shared
        .scan_cfg
        .extra_checks
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let mut cfg = crate::scan_config::ScanConfig::default();
    for (id, ..) in crate::scan::check_catalogue() {
        if id != "active.grpc-sql-injection" {
            cfg.disabled_checks.insert(id.into());
        }
    }
    *crate::scan_config::shared_config(&shared).lock() = cfg;
    let mut msg = vec![0x0a, 5];
    msg.extend_from_slice(b"alice");
    let body = webprobe_support::grpc::frame_message(&msg);
    let mut raw = format!(
        "POST /shop.Orders/Find HTTP/2\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/grpc\r\nTE: trailers\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    raw.extend_from_slice(&body);
    let mut e = crate::net::HistEntry {
        method: "POST".into(),
        host: "127.0.0.1".into(),
        port,
        path: "/shop.Orders/Find".into(),
        https: true,
        ..Default::default()
    };
    e.req_raw = raw.into();
    crate::scan::start_active_scan(shared.clone(), e, &[], &[]);
    let t0 = std::time::Instant::now();
    while shared.scan.is_busy() && t0.elapsed() < std::time::Duration::from_secs(120) {
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    assert!(!shared.scan.is_busy(), "scan did not finish");
    let issues = shared.issues.lock().clone();
    let sqli: Vec<_> = issues
        .iter()
        .filter(|i| i.name == "SQL injection")
        .collect();
    assert_eq!(sqli.len(), 1);
    assert_eq!(sqli[0].confidence, "Firm");
    assert!(
        seen.load(std::sync::atomic::Ordering::SeqCst) >= 2,
        "the unanswered confirm was not sent again"
    );
}

/// #1301: the reflected DOM variant beyond XSS. Each page embeds the
/// request's query in a JavaScript string literal and passes it to its
/// family's sink, so the source is the response, not location: each is
/// reported under its "(reflected DOM-based)" name, with the family's
/// severity and the conservative Tentative confidence, and never as the
/// plain variant. Skipped when no Chromium is available.
#[test]
fn reflected_dom_variants_of_other_families_against_a_live_lab() {
    crate::test_checks();
    if crate::crawl::chromium_binary().is_none() {
        return;
    }
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, |_method, path, _raw| {
        let q = path.split('?').nth(1).unwrap_or("");
        let sink = if path.starts_with("/r-js") {
            "eval(t);"
        } else if path.starts_with("/r-redir") {
            "window.open(t);"
        } else if path.starts_with("/r-cookie") {
            "document.cookie = 'x=' + t;"
        } else {
            ""
        };
        let body = format!("<html><body><script>var t = '{q}'; {sink}</script></body></html>");
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    let host = format!("127.0.0.1:{port}");
    for (page, id, family, sev) in [
        (
            "/r-js",
            "active.dom-javascript-injection",
            "JavaScript injection",
            "high",
        ),
        (
            "/r-redir",
            "active.dom-open-redirection",
            "Open redirection",
            "low",
        ),
        (
            "/r-cookie",
            "active.dom-cookie-manipulation",
            "Cookie manipulation",
            "low",
        ),
    ] {
        let got = lab_scan(
            port,
            &[id],
            "GET",
            page,
            format!("GET {page} HTTP/1.1\r\nHost: {host}\r\n\r\n"),
        );
        let reflected = format!("{family} (reflected DOM-based)");
        assert!(
            got.iter()
                .any(|(n, s, c)| *n == reflected && s == sev && c == "Tentative"),
            "{reflected}: {got:?}"
        );
        let plain = format!("{family} (DOM-based)");
        assert!(
            !got.iter().any(|(n, ..)| *n == plain),
            "not the plain variant: {got:?}"
        );
    }
}
