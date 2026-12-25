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
    if !host.is_some_and(|host| place(&host) == place(address)) {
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
