//! An audit from a WSDL alone: it needs the API definitions, which are above
//! the engine, and the checks.

/// One lab request/response cycle: read a full request (headers plus
/// Content-Length body), answer with the handler's response.
pub(crate) fn lab_serve(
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

/// R-16: an API-only scan from a WSDL alone. The SOAP service's `symbol`
/// field is injectable (an odd number of quotes gives a MySQL error); the
/// definition's operations become audited requests and the issue is
/// reported on that field, and the safe `days` field gets nothing.
#[test]
fn a_wsdl_alone_drives_an_audit_that_finds_sql_injection() {
    crate::test_checks();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, |_method, _path, raw| {
        let body = raw.split("\r\n\r\n").nth(1).unwrap_or("");
        let symbol = body
            .split("<symbol>")
            .nth(1)
            .and_then(|r| r.split("</symbol>").next())
            .unwrap_or("");
        let (status, text) = if symbol.matches('\'').count() % 2 == 1 {
            (
                "500 Internal Server Error",
                "<soap:Fault>You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near ''' at line 1</soap:Fault>".to_string(),
            )
        } else {
            ("200 OK", "<quote>42</quote>".to_string())
        };
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: text/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
            text.len()
        )
    });
    let wsdl = r#"<?xml version="1.0"?>
<definitions targetNamespace="http://quote.test/ns" xmlns="http://schemas.xmlsoap.org/wsdl/"
  xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/" xmlns:tns="http://quote.test/ns"
  xmlns:xsd="http://www.w3.org/2001/XMLSchema">
  <types><xsd:schema targetNamespace="http://quote.test/ns">
    <xsd:element name="GetQuote"><xsd:complexType><xsd:sequence>
      <xsd:element name="symbol" type="xsd:string"/><xsd:element name="days" type="xsd:int"/>
    </xsd:sequence></xsd:complexType></xsd:element></xsd:schema></types>
  <message name="In"><part name="parameters" element="tns:GetQuote"/></message>
  <portType name="P"><operation name="GetQuote"><input message="tns:In"/></operation></portType>
  <binding name="B" type="tns:P"><soap:binding style="document" transport="http://schemas.xmlsoap.org/soap/http"/>
    <operation name="GetQuote"><soap:operation soapAction="urn:GetQuote"/></operation></binding>
  <service name="S"><port name="P" binding="tns:B"><soap:address location="http://quote.test/soap"/></port></service>
</definitions>"#;
    let reqs = crate::api_defs::requests(wsdl, Some(&format!("http://127.0.0.1:{port}"))).unwrap();
    assert_eq!(reqs.len(), 1);
    let shared = crate::net::Shared::in_memory();
    let mut cfg = crate::scan_config::ScanConfig::default();
    for (id, ..) in crate::scan::check_catalogue() {
        if id != "active.sql-injection-error" {
            cfg.disabled_checks.insert(id.into());
        }
    }
    *crate::scan_config::shared_config(&shared).lock() = cfg;
    let entries: Vec<_> = reqs
        .iter()
        .map(|r| crate::crawl::fetch_request(&shared, r.https, &r.raw).expect("baseline"))
        .collect();
    assert_eq!(
        entries[0].status, "200",
        "the generated envelope is accepted"
    );
    crate::scan::audit_requests(&shared, entries);
    let issues = shared.issues.lock().clone();
    let sqli: Vec<_> = issues
        .iter()
        .filter(|i| i.name == "SQL injection")
        .collect();
    assert!(
        sqli.iter().any(|i| i.detail.contains("symbol")),
        "SQL injection on symbol: {:?}",
        issues
            .iter()
            .map(|i| (&i.name, &i.detail))
            .collect::<Vec<_>>()
    );
    assert!(
        !sqli.iter().any(|i| i.detail.contains("<b>days</b>")),
        "nothing on days"
    );
}
