// Split from net.rs (L5, issue #35). Bodies unchanged; visibility promoted
// to pub where siblings across the split need access.

use super::*;

pub fn split_host_port(authority: &str, default_port: u16) -> (String, u16) {
    if let Some(i) = authority.rfind(':')
        && let Ok(p) = authority[i + 1..].parse::<u16>()
    {
        return (authority[..i].to_string(), p);
    }
    (authority.to_string(), default_port)
}

pub fn host_of(parts: &util::HttpParts, default_port: u16) -> (String, u16) {
    util::get_header(&parts.headers, "Host")
        .map(|h| split_host_port(&h, default_port))
        .unwrap_or_else(|| {
            // no Host header: fall back to the authority embedded in an absolute-form URI
            let p = &parts.path;
            if let Some(rest) = p.strip_prefix("http://") {
                let auth = rest.split(['/', '?']).next().unwrap_or("");
                if !auth.is_empty() {
                    return split_host_port(auth, default_port);
                }
            }
            ("".to_string(), default_port)
        })
}

/// Where a request on a connection that is no tunnel goes: the address in its
/// request line, else its Host header. The line wins (RFC 9112 3.2.2): it is
/// what a client set up to use the proxy says it wants, and the header may be
/// what is being tested.
pub fn request_target(parts: &util::HttpParts, default_port: u16) -> (String, u16) {
    let address = parts.path.strip_prefix("http://").unwrap_or_default();
    let address = address.split(['/', '?', '#']).next().unwrap_or_default();
    // A login in front of the host is no part of it.
    let address = address.rsplit('@').next().unwrap_or_default();
    if address.is_empty() {
        host_of(parts, default_port)
    } else {
        split_host_port(address, 80)
    }
}

/// A request as rules, extensions and the user see it, however it reached the
/// proxy (#2050). A client set up to use the proxy writes the whole address of
/// an `http://` site in the request line: the scheme and the host are taken out
/// when the Host header says the same. Without that header, or with another
/// host in it, the line stays: only it says where the client wanted to go.
pub fn without_proxy_address(req: Vec<u8>) -> Vec<u8> {
    let target = util::first_line_words(&req).nth(1);
    if !target.is_some_and(|t| req[t].starts_with(b"http://")) {
        return req;
    }
    let parts = util::parse_http(&req);
    let rest = parts.path.strip_prefix("http://").unwrap_or_default();
    let address = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let place = |authority: &str| {
        let (host, port) = split_host_port(authority, 80);
        (host.to_ascii_lowercase(), port)
    };
    let host = util::get_header(&parts.headers, "Host");
    if host.is_none_or(|host| place(&host) != place(address)) {
        return req;
    }
    util::origin_form(&req).into_owned()
}

pub fn path_of(parts: &util::HttpParts) -> String {
    if parts.path.starts_with("http://") {
        return util::target_path(&parts.path).into_owned();
    }
    if parts.path.is_empty() {
        "/".into()
    } else {
        parts.path.clone()
    }
}

/// The origin a start URL crawls, as one key: scheme (default http), host,
/// and port, with the scheme's default port dropped. The crawler and the
/// run's "robots.txt and sitemap.xml once per origin" set share this, so a
/// scheme-less start URL, an explicit default port and a query with no path
/// all key the way the crawl itself does (#763, #827 review).
pub fn origin_key(url: &str) -> String {
    let (https, rest) = split_scheme(url);
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (host, port) = split_h_p(&rest[..end], if https { 443 } else { 80 });
    // Host names are case-insensitive (RFC 3986 3.2.2): A.test and a.test
    // are one origin with one robots.txt and sitemap.xml (#876).
    let host = webprobe_crawl::crawl::lower_host(&host);
    let (scheme, default_port) = if https { ("https", 443) } else { ("http", 80) };
    if port == default_port {
        format!("{scheme}://{host}")
    } else {
        format!("{scheme}://{host}:{port}")
    }
}

/// Whether a start URL is https, and the rest after its scheme. The scheme
/// is case-insensitive (RFC 3986 3.1), so HTTPS://h is https, not a
/// scheme-less URL whose host is "HTTPS:" (#876). No scheme means http.
pub(crate) fn split_scheme(url: &str) -> (bool, &str) {
    let has = |scheme: &str| {
        url.get(..scheme.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(scheme))
    };
    if has("https://") {
        (true, &url["https://".len()..])
    } else if has("http://") {
        (false, &url["http://".len()..])
    } else {
        (false, url)
    }
}
