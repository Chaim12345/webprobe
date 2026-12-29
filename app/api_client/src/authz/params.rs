//! Parameters an identity sets to a value of its own or takes out of the
//! request (#1752): in the query, in a form body, and in a JSON body at any
//! depth. The rest of the message stays as it is, byte for byte.

use webprobe_support::util;

use crate::macros;

/// Whether the body of `request` has parts that are not looked into.
pub(super) fn is_multipart(request: &[u8]) -> bool {
    media_type(request).starts_with("multipart/")
}

fn media_type(request: &[u8]) -> String {
    let kind = util::get_header(&util::parse_http(request).headers, "Content-Type");
    let kind = kind.unwrap_or_default();
    let kind = kind.split(';').next().unwrap_or_default();
    kind.trim().to_ascii_lowercase()
}

/// `request` with every parameter `name` it has set to `value`.
pub(super) fn set(request: &[u8], name: &str, value: &str) -> Vec<u8> {
    let encoded = macros::url_encode(value);
    edit(
        request,
        &|pair_name| (pair_name == name).then_some(Some(&encoded)),
        &|json| {
            let mut out = String::with_capacity(json.len());
            let mut at = 0;
            for m in members(json, name) {
                out.push_str(&json[at..m.value.start]);
                out.push_str(&json_value(&json[m.value.clone()], value));
                at = m.value.end;
            }
            out + &json[at..]
        },
    )
}

/// `request` without any parameter in `names`.
pub(super) fn remove(request: &[u8], names: &[String]) -> Vec<u8> {
    let names: Vec<&str> = names.iter().map(|n| n.trim()).collect();
    edit(request, &|n| names.contains(&n).then_some(None), &|json| {
        let mut json = json.to_string();
        for name in &names {
            while let Some(m) = members(&json, name).into_iter().next() {
                json.replace_range(m.with_comma(&json), "");
            }
        }
        json
    })
}

/// What a pair becomes: `None` stays, `Some(None)` goes, else a new value.
type PairEdit<'a> = &'a dyn Fn(&str) -> Option<Option<&'a String>>;

fn edit(request: &[u8], pair: PairEdit<'_>, json: &dyn Fn(&str) -> String) -> Vec<u8> {
    let parts = util::parse_http(request);
    let (head, body) = request.split_at(parts.head_len.min(request.len()));
    let line_end = head.iter().position(|b| *b == b'\n').unwrap_or(head.len());
    let mut out = match std::str::from_utf8(&head[..line_end]) {
        Ok(line) => edit_line(line, pair).into_bytes(),
        Err(_) => head[..line_end].to_vec(),
    };
    out.extend_from_slice(&head[line_end..]);
    let kind = media_type(request);
    let new_body = match std::str::from_utf8(body) {
        Ok(text) if kind == "application/x-www-form-urlencoded" => pairs(text, pair),
        Ok(text)
            if (kind == "application/json" || kind.ends_with("+json"))
                && serde_json::from_str::<serde::de::IgnoredAny>(text).is_ok() =>
        {
            json(text)
        }
        _ => return [out.as_slice(), body].concat(),
    };
    out.extend_from_slice(new_body.as_bytes());
    if new_body.as_bytes() != body && util::get_header(&parts.headers, "Content-Length").is_some() {
        let length = new_body.len().to_string();
        out = util::replace_or_add_header(&out, "Content-Length", &length);
    }
    out
}

fn edit_line(line: &str, pair: PairEdit<'_>) -> String {
    let mut words = line.splitn(3, ' ');
    let (Some(method), Some(target), Some(rest)) = (words.next(), words.next(), words.next())
    else {
        return line.to_string();
    };
    let Some((path, query)) = target.split_once('?') else {
        return line.to_string();
    };
    let query = pairs(query, pair);
    let mark = if query.is_empty() { "" } else { "?" };
    format!("{method} {path}{mark}{query} {rest}")
}

fn pairs(text: &str, edit: PairEdit<'_>) -> String {
    let kept = text.split('&').filter_map(|p| {
        let name = p.split_once('=').map_or(p, |(n, _)| n);
        match edit(&util::url_decode(name)) {
            None => Some(p.to_string()),
            Some(None) => None,
            Some(Some(value)) => Some(format!("{name}={value}")),
        }
    });
    kept.collect::<Vec<_>>().join("&")
}

/// `value` as JSON in place of `old`: a number, true, false or null stays
/// one when `value` can be read so, everything else is a string.
fn json_value(old: &str, value: &str) -> String {
    let bare = !old.starts_with(['"', '{', '['])
        && !value.starts_with(['"', '{', '['])
        && serde_json::from_str::<serde_json::Value>(value).is_ok();
    if bare {
        value.trim().to_string()
    } else {
        serde_json::Value::from(value).to_string()
    }
}

/// One member of a JSON object in its text.
struct Member {
    start: usize,
    value: std::ops::Range<usize>,
}

impl Member {
    /// The member and the comma that goes with it.
    fn with_comma(&self, json: &str) -> std::ops::Range<usize> {
        let after = json[self.value.end..].trim_start();
        if after.starts_with(',') {
            return self.start..json.len() - after.len() + 1;
        }
        let before = json[..self.start].trim_end();
        let start = before.strip_suffix(',').map_or(self.start, str::len);
        start..self.value.end
    }
}

/// The members called `name` in valid JSON, at any depth, first to last; not
/// those inside another one found.
fn members(json: &str, name: &str) -> Vec<Member> {
    let bytes = json.as_bytes();
    let mut found = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] != b'"' {
            at += 1;
            continue;
        }
        let end = string_end(bytes, at);
        let gap = json[end..].len() - json[end..].trim_start().len();
        let is_key = bytes.get(end + gap) == Some(&b':');
        if is_key && serde_json::from_str::<String>(&json[at..end]).is_ok_and(|k| k == name) {
            let rest = &json[end + gap + 1..];
            let from = json.len() - rest.trim_start().len();
            let value = from..value_end(bytes, from);
            let next = value.end;
            found.push(Member { start: at, value });
            at = next;
        } else {
            at = end;
        }
    }
    found
}

/// The end of the string that starts at `at`.
fn string_end(bytes: &[u8], at: usize) -> usize {
    let mut i = at + 1;
    while i < bytes.len() && bytes[i] != b'"' {
        i += if bytes[i] == b'\\' { 2 } else { 1 };
    }
    (i + 1).min(bytes.len())
}

/// The end of the value that starts at `at`.
fn value_end(bytes: &[u8], at: usize) -> usize {
    let (mut i, mut depth) = (at, 0usize);
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                i = string_end(bytes, i);
                if depth == 0 {
                    return i;
                }
                continue;
            }
            b'{' | b'[' => depth += 1,
            b'}' | b']' if depth == 0 => return i,
            b'}' | b']' => {
                depth -= 1;
                if depth == 0 {
                    return i + 1;
                }
            }
            b',' | b' ' | b'\t' | b'\r' | b'\n' if depth == 0 => return i,
            _ => {}
        }
        i += 1;
    }
    i
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(line: &str, kind: &str, body: &str) -> Vec<u8> {
        let length = body.len();
        format!("{line} HTTP/1.1\r\nHost: a\r\nContent-Type: {kind}\r\nContent-Length: {length}\r\n\r\n{body}")
            .into_bytes()
    }

    const JSON: &str = "application/json; charset=utf-8";
    const FORM: &str = "application/x-www-form-urlencoded";

    #[test]
    fn a_value_is_set_in_query_form_and_json_and_a_number_stays_one() {
        let got = set(&request("GET /a?id=1&x=id&i%64=2", "", ""), "id", "7 8");
        assert_eq!(got, request("GET /a?id=7+8&x=id&i%64=7+8", "", ""));
        let got = set(&request("POST /a", FORM, "a=1&id=1"), "id", "77");
        assert_eq!(got, request("POST /a", FORM, "a=1&id=77"));
        let body = r#"{"id": 5, "s":"id", "in":[{"id":"x\"}","n":12345678901234567890}], "id2":1}"#;
        let want = r#"{"id": 77, "s":"id", "in":[{"id":"77","n":12345678901234567890}], "id2":1}"#;
        let got = set(&request("POST /a", JSON, body), "id", "77");
        assert_eq!(got, request("POST /a", JSON, want));
        let got = set(&request("POST /a", JSON, r#"{"id":5}"#), "id", "bob\"");
        assert_eq!(got, request("POST /a", JSON, r#"{"id":"bob\""}"#));
    }

    #[test]
    fn a_parameter_is_taken_out_and_the_json_stays_valid() {
        let names = ["role".to_string(), "b".to_string()];
        let got = remove(&request("GET /a?role=1&x=2&b", "", ""), &names);
        assert_eq!(got, request("GET /a?x=2", "", ""));
        let got = remove(&request("GET /a?role=1", "", ""), &names);
        assert_eq!(got, request("GET /a", "", ""));
        let got = remove(&request("POST /a", FORM, "role=1&c=3&b=2"), &names);
        assert_eq!(got, request("POST /a", FORM, "c=3"));
        for (body, want) in [
            (r#"{"role":{"a":[1,"]"]},"c":1}"#, r#"{"c":1}"#),
            (r#"{"c":1 , "role":"x"}"#, r#"{"c":1 }"#),
            (r#"{"role":1,"b":2}"#, "{}"),
            (r#"{"c":[{"b":null,"d":1}],"role":2}"#, r#"{"c":[{"d":1}]}"#),
            (r#"["role",{"x":"b"}]"#, r#"["role",{"x":"b"}]"#),
        ] {
            let got = remove(&request("POST /a", JSON, body), &names);
            assert_eq!(got, request("POST /a", JSON, want), "{body}");
        }
    }

    #[test]
    fn a_body_that_cannot_be_read_stays_as_it_is() {
        for (kind, body) in [(JSON, r#"{"id":"#), ("text/plain", "id=1")] {
            let raw = request("POST /a", kind, body);
            assert_eq!(set(&raw, "id", "2"), raw);
            assert_eq!(remove(&raw, &["id".to_string()]), raw);
        }
        assert!(is_multipart(&request(
            "POST /",
            "Multipart/Form-Data; boundary=x",
            ""
        )));
    }
}
