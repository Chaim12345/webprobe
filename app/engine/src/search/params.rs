//! The parameters of a request, for the Locator: every one there is, as it
//! was sent and decoded, repeats included.

use webprobe_support::insertion::IpKind;
use webprobe_support::util;

/// Where in a request a parameter is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ParamPlace {
    Url,
    Body,
    Cookie,
    Multipart,
    Json,
    Xml,
}

impl ParamPlace {
    pub(super) fn label(self) -> &'static str {
        match self {
            ParamPlace::Url => "URL parameter",
            ParamPlace::Body => "Body parameter",
            ParamPlace::Cookie => "Cookie",
            ParamPlace::Multipart => "Multipart parameter",
            ParamPlace::Json => "JSON parameter",
            ParamPlace::Xml => "XML parameter",
        }
    }

    /// Whether names and values are URL-encoded there.
    fn encoded(self) -> bool {
        matches!(
            self,
            ParamPlace::Url | ParamPlace::Body | ParamPlace::Cookie
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Param {
    pub place: ParamPlace,
    /// The name; of a JSON member with those it is in: `user.address.city`.
    pub name: String,
    pub value: String,
}

impl Param {
    /// Each way `text` can be read here: as sent, then decoded if that is
    /// something else.
    pub(super) fn readings(&self, text: &str) -> Vec<String> {
        let mut out = vec![text.to_string()];
        if self.place.encoded() {
            let decoded = util::url_decode(text);
            if decoded != text {
                out.push(decoded);
            }
        }
        // A JSON member is also known by its own name.
        if self.place == ParamPlace::Json
            && text == self.name
            && let Some((_, own)) = text.rsplit_once('.')
        {
            out.push(own.to_string());
        }
        out
    }
}

/// JSON nested deeper than this is not looked into.
const DEPTH: usize = 64;

pub(super) fn params_of(request: &[u8]) -> Vec<Param> {
    let parts = util::parse_http(request);
    let mut out = Vec::new();
    let mut pairs = |text: &str, sep: char, place: ParamPlace| {
        for pair in text.split(sep).map(str::trim).filter(|p| !p.is_empty()) {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            out.push(Param {
                place,
                name: name.to_string(),
                value: value.to_string(),
            });
        }
    };
    if let Some((_, query)) = parts.path.split_once('?') {
        let query = query.split('#').next().unwrap_or_default();
        pairs(query, '&', ParamPlace::Url);
    }
    for (name, value) in &parts.headers {
        if name.eq_ignore_ascii_case("Cookie") {
            pairs(value, ';', ParamPlace::Cookie);
        }
    }
    let body = &request[parts.head_len.min(request.len())..];
    let body = String::from_utf8_lossy(body);
    let text = body.trim();
    if text.is_empty() {
        return out;
    }
    let content_type = util::get_header(&parts.headers, "Content-Type").unwrap_or_default();
    let kind = content_type.to_ascii_lowercase();
    if let Some(boundary) = crate::scan::multipart_boundary(&content_type) {
        for part in crate::scan::multipart_parts(&body, &boundary) {
            let value = match part.filename {
                Some(file) => file,
                None => body[part.content.0..part.content.1].to_string(),
            };
            out.push(Param {
                place: ParamPlace::Multipart,
                name: part.name,
                value,
            });
        }
    } else if kind.contains("json") || text.starts_with(['{', '[']) {
        if let Ok(json) = serde_json::from_str(text) {
            members(&json, "", 0, &mut out);
        }
    } else if kind.contains("xml") || (text.starts_with('<') && text.ends_with('>')) {
        xml(request, &mut out);
    } else if kind.contains("x-www-form-urlencoded") || (kind.is_empty() && text.contains('=')) {
        pairs(text, '&', ParamPlace::Body);
    }
    out
}

fn members(json: &serde_json::Value, name: &str, depth: usize, out: &mut Vec<Param>) {
    use serde_json::Value;
    if depth > DEPTH {
        return;
    }
    let mut add = |value: String| {
        // The body's own value has no name to be found by.
        if !name.is_empty() {
            out.push(Param {
                place: ParamPlace::Json,
                name: name.to_string(),
                value,
            });
        }
    };
    match json {
        Value::Object(map) => {
            // Found by its name, though its value is in its members.
            add(String::new());
            for (key, value) in map {
                let below = match name.is_empty() {
                    true => key.clone(),
                    false => format!("{name}.{key}"),
                };
                members(value, &below, depth + 1, out);
            }
        }
        Value::Array(items) => {
            if items.is_empty() {
                add(String::new());
            }
            for item in items {
                members(item, name, depth + 1, out);
            }
        }
        Value::String(text) => add(text.clone()),
        other => add(other.to_string()),
    }
}

/// The scanner's XML reader, with none of its limits on what to test.
fn xml(request: &[u8], out: &mut Vec<Param>) {
    let config = crate::scan_config::ScanConfig {
        max_points: usize::MAX,
        ..Default::default()
    };
    let request = String::from_utf8_lossy(request);
    for point in crate::scan::insertion::audit_points(&request, &config) {
        let of_body = matches!(point.kind, IpKind::XmlParam { .. } | IpKind::XmlAttr { .. });
        if of_body && point.parent.is_none() {
            out.push(Param {
                place: ParamPlace::Xml,
                name: point.name,
                value: point.value,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn listed(request: &str) -> Vec<(&'static str, String, String)> {
        let params = params_of(request.as_bytes()).into_iter();
        params.map(|p| (p.place.label(), p.name, p.value)).collect()
    }

    fn row(place: &'static str, name: &str, value: &str) -> (&'static str, String, String) {
        (place, name.into(), value.into())
    }

    #[test]
    fn a_request_gives_every_parameter_it_has() {
        assert_eq!(
            listed(
                "POST /p?a=1&a=2&flag HTTP/1.1\r\nCookie: sid=x; t=y\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nq=a%20b&a=3"
            ),
            [
                row("URL parameter", "a", "1"),
                row("URL parameter", "a", "2"),
                row("URL parameter", "flag", ""),
                row("Cookie", "sid", "x"),
                row("Cookie", "t", "y"),
                row("Body parameter", "q", "a%20b"),
                row("Body parameter", "a", "3"),
            ]
        );
    }

    #[test]
    fn json_members_are_found_at_any_depth() {
        assert_eq!(
            listed(
                "POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{\"user\":{\"id\":7,\"tags\":[\"x\",\"y\"]},\"on\":true}"
            ),
            [
                row("JSON parameter", "on", "true"),
                row("JSON parameter", "user", ""),
                row("JSON parameter", "user.id", "7"),
                row("JSON parameter", "user.tags", "x"),
                row("JSON parameter", "user.tags", "y"),
            ]
        );
    }

    #[test]
    fn multipart_and_xml_bodies_have_parameters() {
        assert_eq!(
            listed(
                "POST / HTTP/1.1\r\nContent-Type: multipart/form-data; boundary=B\r\n\r\n--B\r\nContent-Disposition: form-data; name=\"n\"\r\n\r\nv\r\n--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.png\"\r\n\r\nbytes\r\n--B--\r\n"
            ),
            [
                row("Multipart parameter", "n", "v"),
                row("Multipart parameter", "f", "a.png"),
            ]
        );
        let xml = listed(
            "POST / HTTP/1.1\r\nContent-Type: text/xml\r\n\r\n<order id=\"9\"><item>pen</item></order>",
        );
        assert!(
            xml.contains(&row("XML parameter", "item", "pen")),
            "{xml:?}"
        );
        assert!(xml.contains(&row("XML parameter", "id", "9")), "{xml:?}");
    }

    #[test]
    fn a_body_of_another_kind_has_none() {
        let png = "POST / HTTP/1.1\r\nContent-Type: image/png\r\n\r\nabc=def";
        assert!(listed(png).is_empty());
        let broken = "POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{\"a\":";
        assert!(listed(broken).is_empty());
    }
}
