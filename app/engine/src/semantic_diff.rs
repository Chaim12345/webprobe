//! Two requests or two responses compared by what they say, not by their
//! text (#2094): method, path, status, headers, cookies and parameters. The
//! order of headers and parameters does not matter.

use crate::reflection::request_parameters;
use webprobe_support::util;

/// Something that only one of the two has, or that they have differently.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Difference {
    /// "Header", "Cookie", ...
    pub part: &'static str,
    /// Its name; empty where the part says it all (the method).
    pub name: String,
    pub left: Option<String>,
    pub right: Option<String>,
}

/// What a message says: part, name and value, in its order.
type Facts = Vec<(&'static str, String, String)>;

fn is_response(message: &str) -> bool {
    message.starts_with("HTTP/")
}

fn is_request(message: &str) -> bool {
    let first = message.lines().next().unwrap_or_default();
    let mut words = first.split(' ');
    let method = words.next().unwrap_or_default();
    !method.is_empty()
        && method.bytes().all(|b| b.is_ascii_alphabetic() || b == b'-')
        && first.contains(" HTTP/")
}

fn facts(message: &str) -> Facts {
    let parts = util::parse_http(message.as_bytes());
    let mut out = Facts::new();
    let first = message.lines().next().unwrap_or_default();
    let mut say = |part, name: &str, value: &str| {
        out.push((part, name.to_string(), value.to_string()));
    };
    let response = is_response(message);
    if response {
        let mut words = first.splitn(3, ' ');
        say("Protocol", "", words.next().unwrap_or_default());
        say("Status", "", words.next().unwrap_or_default());
    } else {
        say("Method", "", &parts.method);
        let path = parts.path.split(['?', '#']).next().unwrap_or_default();
        say("Path", "", path);
        say("Protocol", "", first.rsplit(' ').next().unwrap_or_default());
    }
    for (name, value) in &parts.headers {
        // Cookies are listed one by one.
        if response && name.eq_ignore_ascii_case("set-cookie") {
            let (cookie, value) = value.split_once('=').unwrap_or((value, ""));
            say("Cookie", cookie.trim(), value.trim());
        } else if response || !name.eq_ignore_ascii_case("cookie") {
            say("Header", &name.to_ascii_lowercase(), value.trim());
        }
    }
    let body = message.as_bytes().get(parts.head_len..).unwrap_or_default();
    // A scan takes any body it does not know for a form. Here it is one when
    // it says so, or says nothing and looks like one.
    let form = match util::get_header(&parts.headers, "content-type") {
        Some(kind) => (kind.to_ascii_lowercase()).contains("x-www-form-urlencoded"),
        None => body.contains(&b'='),
    };
    let mut in_body = false;
    if !response {
        for (name, place, value) in request_parameters(message) {
            if place == "body" && !form {
                continue;
            }
            in_body |= !matches!(place, "URL" | "cookie");
            let part = if place == "cookie" {
                "Cookie"
            } else {
                "Parameter"
            };
            let name = if place == "cookie" {
                name
            } else {
                format!("{name} ({place})")
            };
            say(part, &name, &value);
        }
    }
    // A body whose parameters are listed says nothing more.
    if !in_body {
        let kind = if body.is_empty() {
            "none".to_string()
        } else {
            format!(
                "{} bytes, {}",
                body.len(),
                &crate::signing::sha256_hex(body)[..12]
            )
        };
        say("Body", "", &kind);
    }
    out
}

/// What differs between two requests or two responses, in the order of the
/// left one, then what only the right one has. An error says why they cannot
/// be compared.
pub fn differences(left: &[u8], right: &[u8]) -> Result<Vec<Difference>, &'static str> {
    let (left, right) = (
        String::from_utf8_lossy(left),
        String::from_utf8_lossy(right),
    );
    let same_kind =
        (is_response(&left) && is_response(&right)) || (is_request(&left) && is_request(&right));
    if !same_kind {
        return Err("Only two requests or two responses can be compared by what they say");
    }
    let mut rest = facts(&right);
    let mut out = Vec::new();
    for (part, name, value) in facts(&left) {
        // The nth of a name on one side is the nth on the other.
        let at = rest.iter().position(|(p, n, _)| *p == part && *n == name);
        let other = at.map(|at| rest.remove(at).2);
        if other.as_ref() != Some(&value) {
            out.push(Difference {
                part,
                name,
                left: Some(value),
                right: other,
            });
        }
    }
    out.extend(rest.into_iter().map(|(part, name, value)| Difference {
        part,
        name,
        left: None,
        right: Some(value),
    }));
    // Together with its own kind.
    let order = [
        "Method",
        "Path",
        "Status",
        "Protocol",
        "Header",
        "Cookie",
        "Parameter",
        "Body",
    ];
    out.sort_by_key(|d| order.iter().position(|p| *p == d.part));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(left: &str, right: &str) -> Vec<String> {
        let show = |v: &Option<String>| v.clone().unwrap_or_else(|| "-".into());
        let all = differences(left.as_bytes(), right.as_bytes()).unwrap();
        all.iter()
            .map(|d| {
                format!(
                    "{} {}: {} | {}",
                    d.part,
                    d.name,
                    show(&d.left),
                    show(&d.right)
                )
            })
            .collect()
    }

    #[test]
    fn requests_differ_in_what_they_say_not_in_their_order() {
        let left =
            "GET /a?x=1&y=2 HTTP/1.1\r\nHost: a.test\r\nX-One: 1\r\nCookie: s=1; t=2\r\n\r\n";
        let turned =
            "GET /a?y=2&x=1 HTTP/1.1\r\nx-one: 1\r\nCookie: t=2; s=1\r\nHost: a.test\r\n\r\n";
        assert!(found(left, turned).is_empty());
        let right = "POST /b?x=9&z=3 HTTP/2\r\nHost: a.test\r\nX-Two: 2\r\nCookie: s=5\r\n\r\n";
        assert_eq!(
            found(left, right),
            [
                "Method : GET | POST",
                "Path : /a | /b",
                "Protocol : HTTP/1.1 | HTTP/2",
                "Header x-one: 1 | -",
                "Header x-two: - | 2",
                "Cookie s: 1 | 5",
                "Cookie t: 2 | -",
                "Parameter x (URL): 1 | 9",
                "Parameter y (URL): 2 | -",
                "Parameter z (URL): - | 3",
            ]
        );
    }

    #[test]
    fn a_body_is_compared_by_its_parameters_or_as_a_whole() {
        let form = |body: &str| {
            format!(
                "POST / HTTP/1.1\r\nHost: a.test\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n{body}"
            )
        };
        assert_eq!(
            found(&form("a=1&b="), &form("b=&a=2")),
            ["Parameter a (body): 1 | 2"]
        );
        let json = |body: &str| {
            format!(
                "POST / HTTP/1.1\r\nHost: a.test\r\nContent-Type: application/json\r\n\r\n{body}"
            )
        };
        let one = found(&json(r#"{"a":"x","b":"y"}"#), &json(r#"{"b":"y","a":"z"}"#));
        assert_eq!(one.len(), 1, "{one:?}");
        assert!(one[0].starts_with("Parameter ") && one[0].ends_with("(JSON): x | z"));
        let text = |body: &str| {
            format!("POST / HTTP/1.1\r\nHost: a.test\r\nContent-Type: text/plain\r\n\r\n{body}")
        };
        let one = found(&text("plain one"), &text("plain two"));
        assert!(
            one.len() == 1 && one[0].starts_with("Body : 9 bytes, "),
            "{one:?}"
        );
    }

    #[test]
    fn responses_differ_in_status_headers_and_cookies() {
        let left =
            "HTTP/1.1 200 OK\r\nServer: x\r\nSet-Cookie: s=1; Path=/\r\nSet-Cookie: t=2\r\n\r\nhi";
        let right = "HTTP/1.1 403 Forbidden\r\nSet-Cookie: t=2\r\nServer: x\r\nSet-Cookie: s=1; Path=/; Secure\r\n\r\nhi";
        assert_eq!(
            found(left, right),
            [
                "Status : 200 | 403",
                "Cookie s: 1; Path=/ | 1; Path=/; Secure"
            ]
        );
    }

    #[test]
    fn other_items_are_refused() {
        let request = b"GET / HTTP/1.1\r\n\r\n";
        let response = b"HTTP/1.1 200 OK\r\n\r\n";
        assert!(differences(request, response).is_err());
        assert!(differences(b"two words", b"more words").is_err());
        assert!(differences(b"", b"").is_err());
        assert_eq!(differences(request, request), Ok(Vec::new()));
    }
}
