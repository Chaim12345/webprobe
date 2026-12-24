//! Where a redirection leads: a `Location` value worked out against the
//! request it answers, as Repeater and extension sends follow it.

use crate::ext::HttpService;

/// Strip an absolute-form request target to its path.
pub fn request_path(target: &str) -> &str {
    match web_url(target) {
        Some((_, rest)) => rest.find('/').map_or("/", |i| &rest[i..]),
        None => target,
    }
}

/// Whether an http or https URL is TLS, and what follows its `//`; None for
/// anything else. The scheme has no case.
fn web_url(url: &str) -> Option<(bool, &str)> {
    let after = |scheme: &str| {
        let head = url.get(..scheme.len())?;
        head.eq_ignore_ascii_case(scheme)
            .then(|| &url[scheme.len()..])
    };
    after("https://")
        .map(|rest| (true, rest))
        .or_else(|| after("http://").map(|rest| (false, rest)))
}

/// The host, without the brackets of an IPv6 literal, and the port of an
/// authority.
fn host_and_port(authority: &str, default: u16) -> (&str, u16) {
    let split = (authority.rsplit_once(':')).and_then(|(h, p)| Some((h, p.parse().ok()?)));
    let (host, port) = split.unwrap_or((authority, default));
    (host.trim_start_matches('[').trim_end_matches(']'), port)
}

/// Resolve a Location value against the service and request target that
/// produced it (Zpj9.Zf). Returns the next service and origin-form path.
pub fn resolve(from: &HttpService, target: &str, location: &str) -> Option<(HttpService, String)> {
    let mut loc = location.trim().to_string();
    let (service, path) = if loc.is_empty() || loc.starts_with('?') || loc.starts_with('#') {
        // Query-only references replace the query on the current path;
        // fragment-only/empty references keep the current path and query.
        let current = request_path(target).split('#').next().unwrap_or("/");
        let resolved = if loc.starts_with('?') {
            format!("{}{}", current.split('?').next().unwrap_or("/"), loc)
        } else {
            current.to_string()
        };
        (from.clone(), resolved)
    } else {
        if loc.starts_with("//") {
            loc = format!("{}:{loc}", if from.secure { "https" } else { "http" });
        }
        if let Some((https, rest)) = web_url(&loc) {
            let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
            let authority = &rest[..end];
            let authority = authority.rsplit_once('@').map_or(authority, |x| x.1);
            if authority.is_empty() {
                return None;
            }
            let (host, port) = host_and_port(authority, if https { 443 } else { 80 });
            (HttpService::new(host, port, https), rest[end..].to_string())
        } else if loc.starts_with('/') {
            (from.clone(), loc)
        } else {
            // Relative to the directory of the request path (query dropped).
            let base = request_path(target);
            let base = base.split(['?', '#']).next().unwrap_or("/");
            let dir = base.rfind('/').map_or("/", |i| &base[..=i]);
            (from.clone(), format!("{dir}{loc}"))
        }
    };
    let mut path = without_dot_segments(&path);
    // URL.getFile(): the fragment never reaches the wire.
    if let Some(i) = path.find('#') {
        path.truncate(i);
    }
    if path.is_empty() {
        path = "/".into();
    }
    if path.starts_with('?') {
        path = format!("/{path}");
    }
    Some((service, path.replace(' ', "%20")))
}

/// A path with its `.` and `..` segments worked out, as a browser does
/// before it sends the request; the query stays as it is.
fn without_dot_segments(target: &str) -> String {
    let end = target.find(['?', '#']).unwrap_or(target.len());
    let (path, rest) = target.split_at(end);
    if !path.split('/').any(|s| matches!(s, "." | "..")) {
        return target.to_string();
    }
    let mut kept: Vec<&str> = Vec::new();
    let mut segments = path.split('/').skip(1).peekable();
    while let Some(segment) = segments.next() {
        let dots = matches!(segment, "." | "..");
        if segment == ".." {
            kept.pop();
        } else if !dots {
            kept.push(segment);
        }
        // "/a/.." is the directory "/", with its slash.
        if dots && segments.peek().is_none() {
            kept.push("");
        }
    }
    format!("/{}{rest}", kept.join("/"))
}
