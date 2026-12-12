//! Burp's "Save items" XML (roadmap review G-6): the way to bring traffic
//! from a Burp project into WebProbe, since WebProbe cannot read Burp's
//! binary project format. Each `<item>` becomes a [`HistEntry`] with its
//! request and response (base64 or plain, as Burp wrote them) and comment.

use webprobe_support::hist::HistEntry;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum BurpItemsError {
    #[error("not a Burp items file: no <items> root element")]
    NotItems,
    #[error("the Burp items XML could not be read: {0}")]
    Xml(String),
    #[error("item {index}: {what}")]
    Item { index: usize, what: String },
}

#[derive(Default)]
struct Raw {
    fields: Vec<(String, String, bool)>,
}

impl Raw {
    fn get(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(n, ..)| n == name)
            .map(|(_, v, _)| v.as_str())
    }
    fn bytes(&self, name: &str) -> Result<Option<Vec<u8>>, String> {
        let Some((_, v, b64)) = self.fields.iter().find(|(n, ..)| n == name) else {
            return Ok(None);
        };
        if v.is_empty() {
            return Ok(None);
        }
        if *b64 {
            let clean: String = v.chars().filter(|c| !c.is_whitespace()).collect();
            webprobe_support::util::b64_decode(&clean)
                .map(Some)
                .map_err(|e| format!("{name} is not base64: {e}"))
        } else {
            Ok(Some(v.as_bytes().to_vec()))
        }
    }
}

/// The items of a Burp "Save items" XML file, in file order.
pub fn parse(text: &str) -> Result<Vec<HistEntry>, BurpItemsError> {
    use quick_xml::events::Event;
    let mut reader = quick_xml::Reader::from_str(text);
    let mut seen_root = false;
    let mut items: Vec<Raw> = Vec::new();
    let mut current: Option<Raw> = None;
    // The open field of the current item: name, base64 flag, text so far.
    let mut field: Option<(String, bool, String)> = None;
    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let name = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                match name.as_str() {
                    "items" => seen_root = true,
                    "item" if seen_root => current = Some(Raw::default()),
                    _ if current.is_some() => {
                        let b64 = e
                            .attributes()
                            .flatten()
                            .any(|a| a.key.as_ref() == b"base64" && a.value.as_ref() == b"true");
                        field = Some((name, b64, String::new()));
                    }
                    _ => {}
                }
            }
            Ok(Event::Text(t)) => {
                if let Some((_, _, buf)) = field.as_mut() {
                    let raw = String::from_utf8_lossy(t.as_ref()).into_owned();
                    buf.push_str(&unescape(&raw));
                }
            }
            Ok(Event::CData(t)) => {
                if let Some((_, _, buf)) = field.as_mut() {
                    buf.push_str(&String::from_utf8_lossy(t.as_ref()));
                }
            }
            Ok(Event::GeneralRef(r)) => {
                if let Some((_, _, buf)) = field.as_mut() {
                    buf.push_str(&unescape(&format!(
                        "&{};",
                        String::from_utf8_lossy(r.as_ref())
                    )));
                }
            }
            Ok(Event::End(e)) => {
                let name = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                if name == "item" {
                    if let Some(item) = current.take() {
                        items.push(item);
                    }
                } else if let Some((fname, b64, buf)) = field.take() {
                    if fname == name {
                        if let Some(item) = current.as_mut() {
                            item.fields.push((fname, buf, b64));
                        }
                    } else {
                        field = Some((fname, b64, buf));
                    }
                }
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(e) => return Err(BurpItemsError::Xml(e.to_string())),
        }
    }
    if !seen_root {
        return Err(BurpItemsError::NotItems);
    }
    items
        .iter()
        .enumerate()
        .map(|(i, raw)| entry(raw, i + 1))
        .collect()
}

fn unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn entry(raw: &Raw, index: usize) -> Result<HistEntry, BurpItemsError> {
    let bad = |what: String| BurpItemsError::Item { index, what };
    let req = raw
        .bytes("request")
        .map_err(bad)?
        .ok_or_else(|| bad("no request".into()))?;
    let resp = raw.bytes("response").map_err(bad)?;
    let https = raw.get("protocol").map_or_else(
        || raw.get("url").is_some_and(|u| u.starts_with("https:")),
        |p| p.eq_ignore_ascii_case("https"),
    );
    let host = raw.get("host").unwrap_or("").to_string();
    if host.is_empty() {
        return Err(bad("no host".into()));
    }
    let port = raw
        .get("port")
        .and_then(|p| p.trim().parse().ok())
        .unwrap_or(if https { 443 } else { 80 });
    let req_text = String::from_utf8_lossy(&req);
    let mut first = req_text.lines().next().unwrap_or("").split(' ');
    let method = raw
        .get("method")
        .map(str::to_string)
        .or_else(|| first.next().map(str::to_string))
        .unwrap_or_else(|| "GET".into());
    let path = raw
        .get("path")
        .map(str::to_string)
        .or_else(|| first.next().map(str::to_string))
        .unwrap_or_else(|| "/".into());
    let status = match raw.get("status").map(str::trim) {
        Some(s) if !s.is_empty() => s.to_string(),
        _ => resp
            .as_deref()
            .map(|r| webprobe_support::util::parse_http(r).status.to_string())
            .unwrap_or_default(),
    };
    let extension = raw
        .get("extension")
        .filter(|e| *e != "null")
        .unwrap_or("")
        .to_ascii_lowercase();
    Ok(HistEntry {
        method,
        host,
        port,
        https,
        path,
        status,
        resp_len: resp.as_ref().map_or(0, Vec::len),
        req_raw: req.into(),
        resp_raw: resp.map(Into::into),
        note: raw
            .get("comment")
            .filter(|c| !c.is_empty())
            .map(str::to_string),
        extension,
        ..Default::default()
    })
}

/// Add the items to Proxy history as new rows (fresh ids, derived
/// columns filled in, bodies in the history store). Returns how many.
pub fn import_into_history(shared: &crate::net::Shared, items: Vec<HistEntry>) -> usize {
    use std::sync::atomic::Ordering;
    let n = items.len();
    for mut e in items {
        e.id = shared.ids.next_id.fetch_add(1, Ordering::SeqCst);
        e.ts = webprobe_support::util::now_secs();
        e.req_raw = webprobe_support::body::spill(&e.req_raw);
        e.resp_raw = e.resp_raw.as_ref().map(webprobe_support::body::spill);
        let (params, extension, title, cookies) = crate::net::derive_history_fields(&e);
        e.params = params;
        if e.extension.is_empty() {
            e.extension = extension;
        }
        e.title = title;
        e.cookies = cookies;
        shared.push_history(e);
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn burp_saved_items_become_history_entries() {
        let req =
            webprobe_support::util::b64_encode(b"GET /a?x=1 HTTP/1.1\r\nHost: shop.test\r\n\r\n");
        let resp =
            webprobe_support::util::b64_encode(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi");
        let xml = format!(
            r#"<?xml version="1.0"?>
<!DOCTYPE items [<!ELEMENT items (item*)>]>
<items burpVersion="2026.11.3" exportTime="Thu Dec 11 10:00:00 UTC 2026">
  <item>
    <time>Thu Dec 11 10:00:00 UTC 2026</time>
    <url><![CDATA[https://shop.test/a?x=1]]></url>
    <host ip="10.0.0.5">shop.test</host>
    <port>443</port>
    <protocol>https</protocol>
    <method><![CDATA[GET]]></method>
    <path><![CDATA[/a?x=1]]></path>
    <extension>null</extension>
    <request base64="true"><![CDATA[{req}]]></request>
    <status>200</status>
    <responselength>40</responselength>
    <mimetype>text</mimetype>
    <response base64="true"><![CDATA[{resp}]]></response>
    <comment>login &amp; cart</comment>
  </item>
  <item>
    <url><![CDATA[http://shop.test:8080/p]]></url>
    <host ip="">shop.test</host><port>8080</port><protocol>http</protocol>
    <method><![CDATA[POST]]></method><path><![CDATA[/p]]></path>
    <request base64="false"><![CDATA[POST /p HTTP/1.1
Host: shop.test:8080

a=1]]></request>
    <status></status><response base64="true"></response><comment></comment>
  </item>
</items>"#
        );
        let got = parse(&xml).unwrap();
        assert_eq!(got.len(), 2);
        let a = &got[0];
        assert!(a.https);
        assert_eq!(
            (a.host.as_str(), a.port, a.method.as_str(), a.path.as_str()),
            ("shop.test", 443, "GET", "/a?x=1")
        );
        assert_eq!(a.status, "200");
        assert_eq!(
            a.resp_raw.as_deref(),
            Some(&b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi"[..])
        );
        assert_eq!(a.note.as_deref(), Some("login & cart"));
        assert_eq!(a.extension, "");
        let b = &got[1];
        assert!(!b.https && b.port == 8080 && b.method == "POST");
        assert!(b.resp_raw.is_none());
        assert!(String::from_utf8_lossy(&b.req_raw).ends_with("a=1"));
    }

    #[test]
    fn imported_items_are_history_rows() {
        let shared = crate::net::Shared::in_memory();
        let xml = "<items><item><host>h.test</host><port>80</port><protocol>http</protocol>\
            <request base64=\"false\"><![CDATA[GET /q?a=1 HTTP/1.1\r\nHost: h.test\r\n\r\n]]></request>\
            </item></items>";
        let n = import_into_history(&shared, parse(xml).unwrap());
        assert_eq!(n, 1);
        let rows = shared.history.snapshot();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].path, "/q?a=1");
        assert!(rows[0].params, "derived columns are filled in");
    }

    #[test]
    fn other_files_are_refused() {
        assert_eq!(
            parse("<issues></issues>").err(),
            Some(BurpItemsError::NotItems)
        );
        assert!(matches!(
            parse("<items><item><host>h</host></item></items>").err(),
            Some(BurpItemsError::Item { index: 1, .. })
        ));
    }
}
