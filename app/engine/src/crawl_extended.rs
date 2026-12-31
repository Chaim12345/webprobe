//! Extended link discovery for the static crawl (crawl setting "Extended
//! link discovery", WebProbe; off by default). It adds what Katana, gospider and hakrawler find beyond
//! plain href/src/action links:
//! - `srcset`, `data-src`/`data-href`/`data-url`, `poster` and `<object
//!   data>` attributes;
//! - endpoints quoted in scripts, both script files and inline scripts
//!   (Katana's `-jc`, LinkFinder);
//! - `sourceMappingURL` comments, which name the source map;
//! - URL strings in JSON answers;
//! - well-known files (Katana's `-kf`): security.txt, OpenID and OpenAPI
//!   documents, cross-domain policies and the web app manifest.

/// Well-known files to try once per origin, each with a word its
/// Content-Type must contain for the answer to count (so a catch-all page
/// does not add them all).
pub const KNOWN_FILES: &[(&str, &str)] = &[
    ("/.well-known/security.txt", "text/plain"),
    ("/security.txt", "text/plain"),
    ("/humans.txt", "text/plain"),
    ("/.well-known/openid-configuration", "json"),
    ("/.well-known/oauth-authorization-server", "json"),
    ("/openapi.json", "json"),
    ("/swagger.json", "json"),
    ("/v2/api-docs", "json"),
    ("/v3/api-docs", "json"),
    ("/api-docs", "json"),
    ("/manifest.json", "json"),
    ("/crossdomain.xml", "xml"),
    ("/clientaccesspolicy.xml", "xml"),
];

/// Whether `resp` (raw) is a real answer for a known file wanting `ct_word`.
pub fn known_file_found(resp: &[u8], ct_word: &str) -> bool {
    let p = webprobe_support::util::parse_http(resp);
    p.status.trim().starts_with('2')
        && webprobe_support::util::get_header(&p.headers, "Content-Type")
            .is_some_and(|ct| ct.to_ascii_lowercase().contains(ct_word))
}

pub(crate) fn content_type(resp: &[u8]) -> String {
    webprobe_support::util::get_header(
        &webprobe_support::util::parse_http(resp).headers,
        "Content-Type",
    )
    .unwrap_or_default()
    .to_ascii_lowercase()
}

fn body(resp: &[u8]) -> String {
    let p = webprobe_support::util::parse_http(resp);
    let start = p.head_len.min(resp.len());
    let end = resp.len().min(start + 4 * 1024 * 1024);
    String::from_utf8_lossy(&resp[start..end]).into_owned()
}

/// Attribute values of `attr` (lower-case, with `=`) in `html`.
fn attr_values(html: &str, low: &str, attr: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(a) = low[i..].find(attr).map(|x| x + i) {
        // A whole attribute name: preceded by whitespace.
        let whole = a == 0 || low.as_bytes()[a - 1].is_ascii_whitespace();
        let vs = a + attr.len();
        i = vs;
        if !whole {
            continue;
        }
        let rest = &html[vs.min(html.len())..];
        let val = match rest.as_bytes().first() {
            Some(q @ (b'"' | b'\'')) => rest[1..].split(*q as char).next().unwrap_or(""),
            _ => rest.split([' ', '>', '\t', '\n']).next().unwrap_or(""),
        };
        if !val.is_empty() {
            out.push(val.to_string());
        }
    }
    out
}

/// URL attributes the base crawl does not read: lazy-loading and data
/// attributes, framework bindings (AngularJS `ng-href`/`ng-src`, Angular
/// `routerlink`), SVG `xlink:href` and legacy HTML (`background`,
/// `lowsrc`, `longdesc`, `cite`, `ping`, `manifest`, `codebase`,
/// `archive`), as Katana and gospider read them.
const EXTRA_ATTRS: &[&str] = &[
    "data-src=",
    "data-href=",
    "data-url=",
    "data-action=",
    "data-endpoint=",
    "data-api=",
    "poster=",
    "data=",
    "ng-href=",
    "ng-src=",
    "routerlink=",
    "xlink:href=",
    "background=",
    "lowsrc=",
    "longdesc=",
    "cite=",
    "ping=",
    "manifest=",
    "codebase=",
    "archive=",
];

/// Paths and URLs left in HTML comments (`<!-- old: /admin/debug.php -->`):
/// each word that starts with `/` (not `//`), `http://` or `https://`,
/// with surrounding quotes and punctuation trimmed. Paths without a
/// further `/` or `.` are skipped so prose like "and/or" does not count.
fn comment_urls(html: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = html;
    while let Some(start) = rest.find("<!--") {
        let after = &rest[start + 4..];
        let end = after.find("-->").unwrap_or(after.len());
        for word in after[..end].split(|c: char| c.is_whitespace() || c == ',' || c == ';') {
            let w = word.trim_matches(|c: char| {
                matches!(
                    c,
                    '"' | '\'' | '(' | ')' | '<' | '>' | '[' | ']' | '.' | ':'
                )
            });
            let path_like = w.starts_with('/')
                && !w.starts_with("//")
                && w.len() > 1
                && w[1..].contains(['/', '.']);
            if path_like || w.starts_with("http://") || w.starts_with("https://") {
                out.push(w.to_string());
            }
        }
        rest = &after[end.min(after.len())..];
    }
    out
}

/// Client-side routes from single-page-app router tables, as Katana's
/// jsluice mode reads them: Angular and Vue `{ path: 'users/list' }`,
/// React Router `<Route path="/users">` / `path="/users"` and
/// `createBrowserRouter([{ path: ... }])`. A route with a parameter
/// (`:id`), a wildcard or nothing in it is skipped; one without a leading
/// slash is taken from the site root (where these routers mount by
/// default). The browser crawl then loads each route like any other page.
fn spa_routes(text: &str) -> Vec<String> {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re = RE.get_or_init(|| {
        regex::Regex::new(r#"(?:\bpath\s*:\s*|<Route\b[^>]*?\bpath\s*=\s*\{?\s*)["'`]([A-Za-z0-9_\-./]{1,100})["'`]"#)
            .expect("route pattern")
    });
    let mut out = Vec::new();
    for c in re.captures_iter(text) {
        let Some(route) = c.get(1).map(|m| m.as_str()) else {
            continue;
        };
        let route = route.trim_start_matches("./");
        if route.is_empty()
            || route == "/"
            || route.contains("..")
            || route.contains("//")
            || route.ends_with(".js")
            || route.ends_with(".css")
        {
            continue;
        }
        out.push(if route.starts_with('/') {
            route.to_string()
        } else {
            format!("/{route}")
        });
    }
    out
}

/// URL-looking string values anywhere in a JSON document.
fn json_urls(v: &serde_json::Value, out: &mut Vec<String>) {
    match v {
        serde_json::Value::String(s) => {
            let t = s.trim();
            if (t.starts_with('/') && !t.starts_with("//") && t.len() > 1 && !t.contains(' '))
                || t.starts_with("http://")
                || t.starts_with("https://")
            {
                out.push(t.to_string());
            }
        }
        serde_json::Value::Array(a) => a.iter().for_each(|x| json_urls(x, out)),
        serde_json::Value::Object(m) => m.values().for_each(|x| json_urls(x, out)),
        _ => {}
    }
}

/// What only a comment of the page, or a script in it or of its own, names.
pub(crate) fn hidden_targets(resp: &[u8]) -> Vec<String> {
    let kind = content_type(resp);
    let page = kind.contains("html");
    if !page && !kind.contains("javascript") && !kind.contains("ecmascript") {
        return Vec::new();
    }
    let text = body(resp);
    let mut out = crate::js_recon::endpoints_in(&text);
    if page {
        out.extend(comment_urls(&text));
    }
    out.retain(|v| !v.contains(['{', '}', '$', '`', '\\']));
    out.sort();
    out.dedup();
    out
}

/// Link values `resp` names beyond the plain crawl's, as written; the
/// caller resolves them against the page and keeps those on its origin.
pub fn extra_targets(resp: &[u8]) -> Vec<String> {
    let ct = content_type(resp);
    let text = body(resp);
    let mut out = Vec::new();
    if ct.contains("html") {
        let low = text.to_ascii_lowercase();
        for v in attr_values(&text, &low, "srcset=") {
            // "a.png 1x, b.png 2x": the URL is each candidate's first word.
            out.extend(
                v.split(',')
                    .filter_map(|c| c.split_whitespace().next())
                    .map(str::to_string),
            );
        }
        for attr in EXTRA_ATTRS {
            out.extend(attr_values(&text, &low, attr));
        }
        out.extend(crate::js_recon::endpoints_in(&text));
        out.extend(comment_urls(&text));
        out.extend(spa_routes(&text));
    } else if ct.contains("javascript") || ct.contains("ecmascript") {
        out.extend(crate::js_recon::endpoints_in(&text));
        out.extend(spa_routes(&text));
    } else if ct.contains("json")
        && let Ok(v) = serde_json::from_str::<serde_json::Value>(&text)
    {
        json_urls(&v, &mut out);
    }
    if let Some(i) = text.rfind("sourceMappingURL=") {
        let map = text[i + "sourceMappingURL=".len()..]
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim_end_matches("*/");
        if !map.is_empty() && !map.starts_with("data:") {
            out.push(map.to_string());
        }
    }
    out.retain(|v| !v.contains(['{', '}', '$', '`', '\\']));
    out.sort();
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resolved(resp: &[u8]) -> Vec<String> {
        webprobe_crawl::crawl::resolve_links("http://h.test", "/app/page", extra_targets(resp))
    }

    #[test]
    fn spa_router_routes_are_found() {
        let got = resolved(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\n\r\nconst routes=[{path:'users/list',component:A},{ path: \"admin\" },{path:'item/:id'},{path:'**'},{path:''}];\nh(Route,{path:\"/reports/daily\"});\nconst el=<Route path=\"/settings/profile\" element={x}/>;",
        );
        for want in [
            "/users/list",
            "/admin",
            "/reports/daily",
            "/settings/profile",
        ] {
            assert!(
                got.iter().any(|g| g.ends_with(want)),
                "{want} not in {got:?}"
            );
        }
        assert!(
            !got.iter().any(|g| g.contains(":id") || g.contains("**")),
            "{got:?}"
        );
    }

    #[test]
    fn comments_and_framework_attributes_are_found() {
        let got = resolved(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<!-- old page: /admin/debug.php, see http://h.test/legacy/ and/or ask -->\n<a ng-href=\"/ng/item\">x</a><a routerLink='/dashboard/main'></a><svg><use xlink:href=\"/icons/s.svg\"/></svg><td background=/img/bg.gif></td><a href=/x ping=/track/click>y</a>",
        );
        for want in [
            "/admin/debug.php",
            "/legacy/",
            "/ng/item",
            "/dashboard/main",
            "/icons/s.svg",
            "/img/bg.gif",
            "/track/click",
        ] {
            assert!(
                got.iter().any(|g| g.ends_with(want)),
                "{want} not in {got:?}"
            );
        }
        assert!(!got.iter().any(|g| g.ends_with("/or")), "{got:?}");
    }

    #[test]
    fn html_attributes_and_inline_script_endpoints_are_found() {
        let got = resolved(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<img srcset=\"/i/a.png 1x, big.png 2x\"><div data-url='/api/items'></div><video poster=/v/p.jpg></video><script>fetch('/api/v1/orders?all=1');var t='http://other.test/x';</script>",
        );
        for want in [
            "/i/a.png",
            "/app/big.png",
            "/api/items",
            "/v/p.jpg",
            "/api/v1/orders?all=1",
        ] {
            assert!(got.iter().any(|g| g == want), "{want} in {got:?}");
        }
        assert!(!got.iter().any(|g| g.contains("other.test")), "{got:?}");
    }

    #[test]
    fn scripts_json_and_source_maps_are_read() {
        let js = resolved(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\n\r\naxios.get(\"/internal/report\");\n//# sourceMappingURL=main.js.map",
        );
        assert!(js.contains(&"/internal/report".to_string()), "{js:?}");
        assert!(js.contains(&"/app/main.js.map".to_string()), "{js:?}");
        let json = resolved(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"next\":\"/api/page/2\",\"items\":[{\"self\":\"http://h.test/api/item/7\"}],\"name\":\"a / b\"}",
        );
        let mut json = json;
        json.sort();
        assert_eq!(
            json,
            vec!["/api/item/7".to_string(), "/api/page/2".to_string()]
        );
    }

    #[test]
    fn a_known_file_needs_its_content_type() {
        assert!(known_file_found(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nContact: x",
            "text/plain"
        ));
        assert!(!known_file_found(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html>",
            "text/plain"
        ));
        assert!(!known_file_found(
            b"HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\n\r\nno",
            "text/plain"
        ));
    }
}
