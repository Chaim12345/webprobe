//! The parameters of a request by name and value, for rules that match them.

use crate::util::{find_sub, get_header, parse_http, url_decode};

/// The names and values of the parameters in the URL and in a form,
/// multipart or JSON body of `request`, decoded, in that order. Cookies are
/// not among them.
pub fn named_values(request: &[u8]) -> Vec<(String, String)> {
    let parts = parse_http(request);
    let query = parts.path.split_once('?').map_or("", |(_, query)| query);
    let mut out = pairs(query.split('#').next().unwrap_or_default());
    let body = request.get(parts.head_len..).unwrap_or_default();
    let kind = get_header(&parts.headers, "Content-Type").unwrap_or_default();
    out.extend(body_values(body, &kind).unwrap_or_default());
    out
}

/// The names and values in a `body` of the type `content_type`, decoded and in
/// order; None for one that is no form, multipart or JSON.
pub fn body_values(body: &[u8], content_type: &str) -> Option<Vec<(String, String)>> {
    let lower = content_type.to_ascii_lowercase();
    if lower.starts_with("application/x-www-form-urlencoded") {
        Some(pairs(String::from_utf8_lossy(body).trim()))
    } else if lower.starts_with("multipart/") {
        let fields = multipart_fields(body, content_type).into_iter();
        let value = |field: Field| {
            let value = String::from_utf8_lossy(&body[field.value]).into_owned();
            (field.name, value)
        };
        Some(fields.map(value).collect())
    } else if lower.contains("json") {
        let mut out = Vec::new();
        members(&serde_json::from_slice(body).ok()?, None, &mut out);
        Some(out)
    } else {
        None
    }
}

/// The names and values in a query or a URL-encoded form, decoded.
pub fn pairs(text: &str) -> Vec<(String, String)> {
    let decoded = |text: &str| url_decode(&text.replace('+', " "));
    text.split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| pair.split_once('=').unwrap_or((pair, "")))
        .map(|(name, value)| (decoded(name), decoded(value)))
        .collect()
}

/// What the attribute `name` of a header is: `a; name="x"`.
fn attribute<'a>(header: &'a str, name: &str) -> Option<&'a str> {
    header.split(';').skip(1).find_map(|part| {
        let (key, value) = part.split_once('=')?;
        let value = value.trim().trim_matches('"');
        key.trim().eq_ignore_ascii_case(name).then_some(value)
    })
}

/// A field of a multipart body: where its value is in the body.
pub struct Field {
    pub name: String,
    pub value: std::ops::Range<usize>,
    /// The content of a file.
    pub is_file: bool,
}

/// The fields of a multipart `body` of the type `content_type`, in order.
pub fn multipart_fields(body: &[u8], content_type: &str) -> Vec<Field> {
    let mut out = Vec::new();
    let Some(boundary) = attribute(content_type, "boundary").filter(|b| !b.is_empty()) else {
        return out;
    };
    let mark = format!("--{boundary}").into_bytes();
    let next = |from: usize| find_sub(&body[from..], &mark).map(|at| from + at);
    // What stands before the first boundary is no part.
    let mut end = next(0);
    while let Some(start) = end.map(|end| end + mark.len()) {
        end = next(start);
        let part = &body[start..end.unwrap_or(body.len())];
        let Some(head_len) = find_sub(part, b"\r\n\r\n") else {
            continue;
        };
        let head = String::from_utf8_lossy(&part[..head_len]);
        let disposition = (head.lines())
            .filter_map(|line| line.split_once(':'))
            .find(|(name, _)| name.trim().eq_ignore_ascii_case("Content-Disposition"));
        let Some(name) = disposition.and_then(|(_, value)| attribute(value, "name")) else {
            continue;
        };
        let value = &part[head_len + 4..];
        let value = value.strip_suffix(b"\r\n").unwrap_or(value).len();
        let from = start + head_len + 4;
        out.push(Field {
            name: name.to_string(),
            value: from..from + value,
            is_file: disposition.is_some_and(|(_, value)| attribute(value, "filename").is_some()),
        });
    }
    out
}

/// The values of a JSON body, each with the name of the member it is in.
fn members(json: &serde_json::Value, name: Option<&str>, out: &mut Vec<(String, String)>) {
    use serde_json::Value;
    match (json, name) {
        (Value::Object(all), _) => (all.iter()).for_each(|(name, v)| members(v, Some(name), out)),
        (Value::Array(all), _) => all.iter().for_each(|v| members(v, name, out)),
        (Value::String(text), Some(name)) => out.push((name.to_string(), text.clone())),
        (other, Some(name)) => out.push((name.to_string(), other.to_string())),
        (_, None) => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn values(kind: &str, body: &str) -> Vec<(String, String)> {
        let request = format!(
            "POST /a?q=x+y&flag&n=%31#f=2 HTTP/1.1\r\nCookie: sid=1\r\nContent-Type: {kind}\r\n\r\n{body}"
        );
        named_values(request.as_bytes())
    }

    #[test]
    fn parameters_are_read_from_the_url_and_each_kind_of_body() {
        let url = [("q", "x y"), ("flag", ""), ("n", "1")];
        for (kind, body, more) in [
            ("text/plain", "a=1", vec![]),
            (
                "application/x-www-form-urlencoded",
                "a=%26&b=",
                vec![("a", "&"), ("b", "")],
            ),
            (
                "multipart/form-data; boundary=\"XX\"",
                "--XX\r\nContent-Disposition: form-data; name=\"t\"\r\n\r\none\r\ntwo\r\n--XX\r\nContent-Type: text/plain\r\ncontent-disposition: form-data; name=f; filename=\"a.txt\"\r\n\r\nfile\r\n--XX--\r\n",
                vec![("t", "one\r\ntwo"), ("f", "file")],
            ),
            ("multipart/form-data", "--XX\r\n\r\n", vec![]),
            (
                "application/json",
                r#"{"a":{"b":"c"},"list":[1,true],"no":null}"#,
                vec![("b", "c"), ("list", "1"), ("list", "true"), ("no", "null")],
            ),
            ("application/json", "{", vec![]),
        ] {
            let want: Vec<(String, String)> = (url.into_iter().chain(more))
                .map(|(name, value)| (name.to_string(), value.to_string()))
                .collect();
            assert_eq!(values(kind, body), want, "{kind}");
        }
    }
}
