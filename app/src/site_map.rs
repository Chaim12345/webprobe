//! Site map helpers: the filter and the issue markers of Target > Site map.

/// Burp's site map filter (the subset WebProbe offers).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SiteFilter {
    /// Kept when the host or path contains it (case-insensitive).
    pub text: String,
    pub in_scope_only: bool,
    pub hide_unrequested: bool,
    /// Burp's settings-mode rules (status, MIME type, extension, request
    /// type), with Burp's defaults.
    pub rules: webprobe_core::project::SiteFilterRules,
}

impl SiteFilter {
    /// Whether an item at `origin` + `path` is shown. `in_scope` is only
    /// asked when the scope matters.
    pub fn keeps(&self, origin: &str, path: &str, in_scope: impl FnOnce() -> bool) -> bool {
        let t = self.text.trim().to_lowercase();
        if !t.is_empty() && !origin.to_lowercase().contains(&t) && !path.to_lowercase().contains(&t)
        {
            return false;
        }
        !self.in_scope_only || in_scope()
    }

    /// Whether a requested item also passes the settings-mode rules.
    pub fn keeps_entry(&self, e: &crate::net::HistEntry) -> bool {
        if self.rules.only_commented && e.note.as_deref().is_none_or(|n| n.trim().is_empty()) {
            return false;
        }
        if self.rules.only_highlighted && e.highlight.is_none() {
            return false;
        }
        self.rules.keeps(
            crate::net::burp_mime_of(e),
            &e.status,
            &e.extension,
            e.params,
        )
    }
}

/// Whether a request path belongs under the site map node `node` (its
/// path from the root): a folder holds everything below it; a file holds
/// itself with any query, but not a longer name (`/app` is not `/apple`).
pub fn node_holds(path: &str, node: &str) -> bool {
    if node.is_empty() || node.ends_with('/') {
        return path.starts_with(node);
    }
    path.strip_prefix(node)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(['?', '#']))
}

/// The most severe issue (lowest severity index: 0 = High) located at or
/// under the node `prefix` on `host`, or `None`. A file node takes only
/// its own issues (any query), not a longer sibling's (#951 review).
pub fn worst_issue(issues: &[(String, String, usize)], host: &str, prefix: &str) -> Option<usize> {
    let prefix = if prefix.is_empty() { "/" } else { prefix };
    issues
        .iter()
        .filter(|(h, p, _)| h == host && node_holds(p, prefix))
        .map(|(_, _, rank)| *rank)
        .min()
}

/// The folder a request path is in, with its trailing slash, or `None`
/// for an item at the root: `/a/b/c.php?x=1` is in `/a/b/`.
pub fn folder_of(path: &str) -> Option<String> {
    let path = path.split(['?', '#']).next().unwrap_or(path);
    let end = path.rfind('/')?;
    (end > 0).then(|| path[..=end].to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_folder_of_a_path() {
        assert_eq!(folder_of("/a/b/c.php?x=/y/"), Some("/a/b/".into()));
        assert_eq!(folder_of("/a/"), Some("/a/".into()));
        assert_eq!(folder_of("/index.html"), None);
        assert_eq!(folder_of("/"), None);
        assert_eq!(folder_of(""), None);
    }

    #[test]
    fn empty_folders_are_hidden_by_default_and_older_projects_load() {
        assert!(webprobe_core::project::SiteFilterRules::default().hide_empty_folders);
        let old: webprobe_core::project::SiteFilterRules =
            serde_json::from_str(r#"{"only_commented":true}"#).unwrap();
        assert!(old.hide_empty_folders && old.only_commented);
    }

    #[test]
    fn filter_matches_text_and_scope() {
        let mut f = SiteFilter::default();
        assert!(f.keeps("http://a.test", "/x", || false));
        f.text = "ADMIN".into();
        assert!(f.keeps("http://a.test", "/admin/users", || false));
        assert!(f.keeps("http://admin.test", "/", || false));
        assert!(!f.keeps("http://a.test", "/public", || true));
        f.text.clear();
        f.in_scope_only = true;
        assert!(f.keeps("http://a.test", "/", || true));
        assert!(!f.keeps("http://a.test", "/", || false));
        // The scope is not consulted when the text already rules an item out.
        f.text = "zzz".into();
        assert!(!f.keeps("http://a.test", "/", || panic!("scope must not be asked")));
    }

    /// Burp's defaults (`target.filter` in ProjectDefaults.json): 4xx,
    /// not-found, CSS, images and other binary items are hidden.
    #[test]
    fn the_default_rules_hide_what_burps_defaults_hide() {
        let r = webprobe_core::project::SiteFilterRules::default();
        assert!(r.keeps("HTML", "200", "", false));
        assert!(
            r.keeps("script", "302", "js", false),
            "extensions are not hidden by default"
        );
        assert!(r.keeps("JSON", "500", "", true));
        assert!(
            r.keeps("", "", "", false),
            "an item without a response stays"
        );
        assert!(!r.keeps("HTML", "404", "", false));
        assert!(!r.keeps("HTML", "403", "", false));
        assert!(!r.keeps("CSS", "200", "css", false));
        assert!(!r.keeps("PNG", "200", "png", false));
        assert!(!r.keeps("app", "200", "", false));
        let all = webprobe_core::project::SiteFilterRules::show_all();
        for (m, st) in [
            ("HTML", "404"),
            ("CSS", "200"),
            ("PNG", "200"),
            ("app", "403"),
        ] {
            assert!(all.keeps(m, st, "", false), "{m} {st}");
        }
        let mut r = all;
        r.hide_specific = true;
        assert!(!r.keeps("script", "200", ".JS", false));
        r.only_parameterized = true;
        assert!(!r.keeps("HTML", "200", "", false) && r.keeps("HTML", "200", "", true));
        r = webprobe_core::project::SiteFilterRules::show_all();
        r.hide_not_found = true;
        assert!(!r.keeps("HTML", "404", "", false) && r.keeps("HTML", "403", "", false));
    }

    /// A project saved before the rules existed loads with Burp's defaults.
    #[test]
    fn an_older_project_site_filter_gets_the_default_rules() {
        let f: webprobe_core::project::ProjectSiteFilter =
            serde_json::from_str(r#"{"text":"x","in_scope_only":true}"#).unwrap();
        assert_eq!(f.rules, Default::default());
        assert!(f.in_scope_only && f.text == "x");
    }

    #[test]
    fn worst_issue_takes_the_most_severe_under_a_node() {
        let issues = vec![
            ("a.test".to_string(), "/shop/cart".to_string(), 2),
            ("a.test".to_string(), "/shop/pay".to_string(), 0),
            ("a.test".to_string(), "/blog".to_string(), 3),
            ("b.test".to_string(), "/shop".to_string(), 1),
        ];
        assert_eq!(worst_issue(&issues, "a.test", "/"), Some(0));
        assert_eq!(worst_issue(&issues, "a.test", "/shop/cart"), Some(2));
        assert_eq!(worst_issue(&issues, "a.test", "/blog"), Some(3));
        assert_eq!(worst_issue(&issues, "a.test", "/none"), None);
        assert_eq!(worst_issue(&issues, "b.test", ""), Some(1));
        // A file node is not marked by a longer sibling or a child path.
        let more = vec![
            ("a.test".to_string(), "/apple".to_string(), 0),
            ("a.test".to_string(), "/app/child".to_string(), 1),
            ("a.test".to_string(), "/app?x=1".to_string(), 2),
        ];
        assert_eq!(worst_issue(&more, "a.test", "/app"), Some(2));
        assert_eq!(worst_issue(&more, "a.test", "/app/"), Some(1));
    }
}
