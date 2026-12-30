//! What a scan must not request: the excluded prefixes of the scan (#1027) and
//! the exclude rules of the Target scope (#1794). The crawl, the audit's
//! requests (#2406) and content discovery all ask here.
//!
//! A page that the user has audited, or a folder that they have searched, in
//! spite of a rule is `own`: a rule that matches it does not count then, and
//! the others do.

use crate::net::Shared;

/// Whether anything is excluded for a scan with these `prefixes`.
pub fn any(shared: &Shared, prefixes: &[String]) -> bool {
    !prefixes.is_empty() || shared.scope.lock().has_excludes()
}

/// Whether `url` is excluded, as it is written or as a server resolves it.
pub fn excludes(shared: &Shared, prefixes: &[String], url: &str, own: Option<&str>) -> bool {
    let resolved = resolved_url(url);
    std::iter::once(url)
        .chain(resolved.as_deref())
        .any(|url| by_prefix(prefixes, url, own) || shared.scope.lock().excludes_beyond(url, own))
}

/// Whether `url` (absolute) falls under one of `prefixes`: the start of a URL,
/// or of a path on any origin when it starts with "/". Compared without regard
/// to case, so an exclusion errs towards leaving out.
pub fn by_prefix(prefixes: &[String], url: &str, own: Option<&str>) -> bool {
    let under = |url: &str, prefix: &str| {
        let path = url
            .split_once("://")
            .map_or(url, |(_, rest)| rest.find('/').map_or("/", |i| &rest[i..]));
        match prefix.starts_with('/') {
            true => path.starts_with(prefix),
            false => url.starts_with(prefix),
        }
    };
    let url = url.to_ascii_lowercase();
    let own = own.map(str::to_ascii_lowercase);
    (prefixes.iter())
        .map(|p| p.trim().to_ascii_lowercase())
        .filter(|p| !p.is_empty() && under(&url, p))
        .any(|p| !own.as_ref().is_some_and(|own| under(own, &p)))
}

/// `url` with its path's escapes, dots and doubled slashes resolved. None
/// when it has none.
fn resolved_url(url: &str) -> Option<String> {
    let host = url.find("://")? + 3;
    let (origin, rest) = url.split_at(host + url[host..].find('/')?);
    let (path, query) = rest.split_at(rest.find('?').unwrap_or(rest.len()));
    if !["%", "/.", "//"].iter().any(|mark| path.contains(mark)) {
        return None;
    }
    let path = webprobe_support::util::url_decode(path);
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => drop(parts.pop()),
            part => parts.push(part),
        }
    }
    let is_dir = ["/", "/.", "/.."].iter().any(|end| path.ends_with(end));
    let end = if is_dir && !parts.is_empty() { "/" } else { "" };
    Some(format!("{origin}/{}{end}{query}", parts.join("/")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_is_also_compared_as_a_server_resolves_it() {
        for (url, resolved) in [
            ("http://a.test/x/../admin/", Some("http://a.test/admin/")),
            (
                "http://a.test//%61dmin/x?q=%20",
                Some("http://a.test/admin/x?q=%20"),
            ),
            ("http://a.test/..", Some("http://a.test/")),
            ("http://a.test/a.b/c?d=/../e", None),
            ("http://a.test", None),
        ] {
            assert_eq!(resolved_url(url).as_deref(), resolved, "{url}");
        }
        let shared = Shared::in_memory();
        let prefixes = ["/admin".to_string()];
        assert!(excludes(
            &shared,
            &prefixes,
            "http://a.test/x/../admin",
            None
        ));
        assert!(!excludes(
            &shared,
            &prefixes,
            "http://a.test/x?y=/admin",
            None
        ));
    }

    #[test]
    fn a_rule_that_the_page_itself_matches_does_not_count() {
        let prefixes = ["/admin".to_string(), "https://lab.local/private".into()];
        let page = Some("http://a.test/admin/users");
        assert!(by_prefix(&prefixes, "http://a.test/admin/x", None));
        assert!(!by_prefix(&prefixes, "http://a.test/admin/x", page));
        assert!(by_prefix(&prefixes, "https://LAB.local/Private/1", page));
    }
}
