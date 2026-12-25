//! Which part of a URL a value ends up in, and what that lets it do (#2183).
//! At the start it chooses the site, in the path another page of it, and in
//! the query it can add a parameter. Reflected and stored checks share this.

use super::{G11Context, g11_contexts};
use webprobe_support::util::{html_decode, html_encode, url_decode};

/// The part of a URL a value is in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UrlPart {
    /// The scheme or the host.
    Site,
    Path,
    Query,
    Fragment,
}

/// The part of `url` that begins at `at`.
pub fn url_part(url: &str, at: usize) -> UrlPart {
    // A browser takes no notice of blanks before a URL.
    let before = url.get(..at).unwrap_or(url).trim_start();
    if before.contains('#') {
        return UrlPart::Fragment;
    }
    if before.contains('?') {
        return UrlPart::Query;
    }
    // Browsers read a backslash as a slash.
    let slashes = |c: char| c == '/' || c == '\\';
    let authority = match before.split_once(':') {
        Some((scheme, rest)) if !scheme.contains(slashes) => Some(rest),
        _ => Some(before).filter(|b| b.starts_with("//") || b.starts_with("/\\")),
    };
    let host_open = authority.is_some_and(|a| !a.trim_start_matches(slashes).contains(slashes));
    if before.is_empty() || host_open {
        UrlPart::Site
    } else {
        UrlPart::Path
    }
}

/// The first of `urls` with `value` in a part that `wanted` accepts.
fn holding(
    urls: impl IntoIterator<Item = String>,
    value: &str,
    wanted: fn(UrlPart) -> bool,
) -> Option<String> {
    urls.into_iter().find(|url| {
        url.match_indices(value)
            .any(|(at, _)| wanted(url_part(url, at)))
    })
}

/// The site or the page is chosen, not only a parameter for it.
fn leads(part: UrlPart) -> bool {
    matches!(part, UrlPart::Site | UrlPart::Path)
}

/// The link or redirect of `resp` that `value` leads elsewhere.
pub fn led_elsewhere(resp: &[u8], value: &str) -> Option<String> {
    holding(crate::crawl::link_targets(resp), value, leads)
}

/// Where `resp` puts `pair` (`a&b=1`) into the query of a URL, with the `&`
/// still separating parameters. In an attribute `&amp;` is such an `&` too:
/// the browser decodes it. A value shown in some header, or in a script that
/// builds no URL with it, adds no parameter to anything.
pub fn added_parameter(resp: &[u8], pair: &str) -> Option<String> {
    let query = |part| part == UrlPart::Query;
    let url = holding(crate::crawl::link_targets(resp), pair, query)
        .or_else(|| holding(script_strings(resp, pair), pair, query))?;
    Some(format!("the query of the URL <b>{}</b>", html_encode(&url)))
}

/// The string literals of the page's scripts that hold `text`.
fn script_strings(resp: &[u8], text: &str) -> Vec<String> {
    if !g11_contexts(resp, text).contains(&G11Context::JsText) {
        return Vec::new();
    }
    let page = String::from_utf8_lossy(resp);
    let quote = |c: char| matches!(c, '"' | '\'' | '`');
    page.match_indices(text)
        .take(32)
        .filter_map(|(at, _)| {
            let start = page[..at].rfind(quote)? + 1;
            let end = page[at..].find(quote)? + at;
            let literal = &page[start..end];
            (!literal.contains(char::is_whitespace)).then(|| literal.to_string())
        })
        .collect()
}

/// The form target of `resp` that `value` leads elsewhere, as the report
/// words it. In the query of the target it sends the form to the same place.
pub fn form_led_elsewhere(resp: &[u8], value: &str) -> Option<String> {
    g11_contexts(resp, value).into_iter().find_map(|context| {
        let G11Context::Attr { attr, attrs, .. } = &context else {
            return None;
        };
        let target = attrs.iter().find(|(name, _)| name == attr)?;
        (super::g11_form_action_match(&context)
            && holding([html_decode(&target.1)], value, leads).is_some())
        .then(|| context.describe())
    })
}

/// Whether a link of `resp` passes `value` on in its query: then a probe that
/// keeps the value is worth a request.
pub fn query_holds(resp: &[u8], value: &str) -> bool {
    !value.is_empty()
        && crate::crawl::link_targets(resp).iter().any(|url| {
            let url = url.split('#').next().unwrap_or_default();
            url.split_once('?')
                .is_some_and(|(_, query)| url_decode(query).contains(value))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(body: &str) -> Vec<u8> {
        format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n{body}").into_bytes()
    }

    #[test]
    fn the_part_of_a_url_a_value_is_in() {
        for (before, part) in [
            ("", UrlPart::Site),
            (" \t", UrlPart::Site),
            ("https://", UrlPart::Site),
            ("https://app.test", UrlPart::Site),
            ("https:/\\", UrlPart::Site),
            ("//", UrlPart::Site),
            ("/\\", UrlPart::Site),
            ("/", UrlPart::Path),
            ("img/", UrlPart::Path),
            ("https://app.test/", UrlPart::Path),
            ("/a:b/", UrlPart::Path),
            ("/go?next=", UrlPart::Query),
            ("/go?next=https://", UrlPart::Query),
            ("?a=", UrlPart::Query),
            ("/go?a=1#", UrlPart::Fragment),
            ("#/route?a=", UrlPart::Fragment),
        ] {
            assert_eq!(
                url_part(&format!("{before}V"), before.len()),
                part,
                "{before:?}"
            );
        }
    }

    /// #2183: twelve pages that only showed the value in a header, a path or
    /// a script were reported as parameter pollution.
    #[test]
    fn a_parameter_is_added_only_in_the_query_of_a_url() {
        let pair = "abc&def=1";
        let redirect =
            |to: &str| format!("HTTP/1.1 302 Found\r\nLocation: {to}\r\n\r\n").into_bytes();
        for resp in [
            page(&format!("<a href=\"/go?next={pair}\">x</a>")),
            page("<a href=\"/go?next=abc&amp;def=1\">x</a>"),
            page(&format!("<script src='/w.js?cb={pair}'></script>")),
            page(&format!(
                "<form method=post action=\"/pay?next={pair}\"></form>"
            )),
            page(&format!("<script>var u = '/go?next={pair}';</script>")),
            redirect(&format!("https://app.test/?code=1&state={pair}")),
        ] {
            let text = String::from_utf8_lossy(&resp).into_owned();
            assert!(added_parameter(&resp, pair).is_some(), "{text}");
        }
        for resp in [
            format!("HTTP/1.1 200 OK\r\nX-Echo: {pair}\r\n\r\nok").into_bytes(),
            redirect(&format!("/{pair}")),
            page(&format!("<script>var greeting = '{pair}';</script>")),
            page(&format!("<script>var q = 'is it? {pair}';</script>")),
            page(&format!("<div data-x=\"/go?a={pair}\">{pair}</div>")),
            page("<a href=\"/go?next=abc%26def%3D1\">x</a>"),
            page(&format!("<a href=\"/#/route?next={pair}\">x</a>")),
        ] {
            let text = String::from_utf8_lossy(&resp).into_owned();
            assert_eq!(added_parameter(&resp, pair), None, "{text}");
        }
    }

    #[test]
    fn a_form_is_led_elsewhere_by_the_start_of_its_target_only() {
        let value = "https://evil.test/x";
        let form = |action: &str| page(&format!("<form method=post action=\"{action}\"></form>"));
        assert!(form_led_elsewhere(&form(value), value).is_some());
        assert!(form_led_elsewhere(&form(&format!("/pay?next={value}")), value).is_none());
        let button = page(&format!("<button formaction='{value}'>x</button>"));
        assert!(form_led_elsewhere(&button, value).is_some());
        assert!(form_led_elsewhere(&page(&format!("<a href=\"{value}\">x</a>")), value).is_none());
    }

    #[test]
    fn a_link_is_led_elsewhere_by_its_site_or_path() {
        let led = |href: &str| led_elsewhere(&page(&format!("<a href=\"{href}\">x</a>")), "tok");
        assert_eq!(led("tok").as_deref(), Some("tok"));
        assert_eq!(led("/users/tok").as_deref(), Some("/users/tok"));
        assert_eq!(led("/go?next=tok"), None);
        assert_eq!(led("/go#tok"), None);
        let resp = page("<a href=\"/go?next=%2Fcart\">x</a>");
        assert!(query_holds(&resp, "/cart"));
        assert!(!query_holds(&resp, "/go"));
        assert!(!query_holds(&resp, ""));
    }
}
