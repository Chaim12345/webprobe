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

/// Burp's `target.filter` in project options (shape and defaults from
/// Burp 2026.11.3's `ProjectDefaults.json`).
impl SiteFilter {
    /// The filter as Burp writes it. Settings WebProbe does not offer are
    /// written with Burp's defaults.
    pub fn to_burp_options(&self) -> serde_json::Value {
        use serde_json::json;
        let r = &self.rules;
        let hide: Vec<String> = r
            .hide_items
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        json!({
            "by_annotation": {
                "show_only_commented_items": r.only_commented,
                "show_only_highlighted_items": r.only_highlighted
            },
            "by_file_extension": {
                "hide_items": hide,
                "hide_specific": r.hide_specific,
                "show_items": ["asp", "aspx", "jsp", "php"],
                "show_only_specific": false
            },
            "by_folders": { "hide_empty_folders": r.hide_empty_folders },
            "by_mime_type": {
                "show_css": r.show_css,
                "show_flash": r.show_flash,
                "show_html": r.show_html,
                "show_images": r.show_images,
                "show_other_binary": r.show_other_binary,
                "show_other_text": r.show_other_text,
                "show_script": r.show_script,
                "show_xml": r.show_xml
            },
            "by_request_type": {
                "hide_not_found_items": r.hide_not_found,
                "show_only_in_scope_items": self.in_scope_only,
                "show_only_parameterized_requests": r.only_parameterized,
                "show_only_requested_items": self.hide_unrequested
            },
            "by_search": {
                "case_sensitive": false,
                "negative_search": false,
                "regex": false,
                "term": self.text
            },
            "by_status_code": {
                "show_2xx": r.show_status[0],
                "show_3xx": r.show_status[1],
                "show_4xx": r.show_status[2],
                "show_5xx": r.show_status[3]
            },
            "filter_mode": "SETTINGS"
        })
    }

    /// Takes the settings a Burp options file holds. Absent keys keep their
    /// value; settings WebProbe does not offer, when switched on, are
    /// reported in `notes` and ignored.
    pub fn apply_burp_options(&mut self, v: &serde_json::Value, notes: &mut Vec<String>) {
        let flag = |path: &str| v.pointer(path).and_then(serde_json::Value::as_bool);
        let set = |slot: &mut bool, path: &str| {
            if let Some(b) = flag(path) {
                *slot = b;
            }
        };
        let r = &mut self.rules;
        set(
            &mut r.only_commented,
            "/by_annotation/show_only_commented_items",
        );
        set(
            &mut r.only_highlighted,
            "/by_annotation/show_only_highlighted_items",
        );
        set(&mut r.hide_specific, "/by_file_extension/hide_specific");
        if let Some(items) = v
            .pointer("/by_file_extension/hide_items")
            .and_then(serde_json::Value::as_array)
        {
            r.hide_items = items
                .iter()
                .filter_map(serde_json::Value::as_str)
                .collect::<Vec<_>>()
                .join(",");
        }
        set(&mut r.hide_empty_folders, "/by_folders/hide_empty_folders");
        set(&mut r.show_css, "/by_mime_type/show_css");
        set(&mut r.show_flash, "/by_mime_type/show_flash");
        set(&mut r.show_html, "/by_mime_type/show_html");
        set(&mut r.show_images, "/by_mime_type/show_images");
        set(&mut r.show_other_binary, "/by_mime_type/show_other_binary");
        set(&mut r.show_other_text, "/by_mime_type/show_other_text");
        set(&mut r.show_script, "/by_mime_type/show_script");
        set(&mut r.show_xml, "/by_mime_type/show_xml");
        set(
            &mut r.hide_not_found,
            "/by_request_type/hide_not_found_items",
        );
        set(
            &mut r.only_parameterized,
            "/by_request_type/show_only_parameterized_requests",
        );
        for (i, code) in ["2xx", "3xx", "4xx", "5xx"].iter().enumerate() {
            set(
                &mut r.show_status[i],
                &format!("/by_status_code/show_{code}"),
            );
        }
        set(
            &mut self.in_scope_only,
            "/by_request_type/show_only_in_scope_items",
        );
        set(
            &mut self.hide_unrequested,
            "/by_request_type/show_only_requested_items",
        );
        if let Some(t) = v
            .pointer("/by_search/term")
            .and_then(serde_json::Value::as_str)
        {
            self.text = t.to_string();
        }
        // WebProbe's search box is a case-insensitive substring match on
        // the host and path.
        let unsupported = [
            "/by_file_extension/show_only_specific",
            "/by_search/case_sensitive",
            "/by_search/negative_search",
            "/by_search/regex",
        ];
        for path in unsupported {
            if flag(path) == Some(true) {
                notes.push(format!(
                    "target.filter{} is not supported; ignored",
                    path.replace('/', ".")
                ));
            }
        }
        if v.pointer("/filter_mode")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|m| m != "SETTINGS")
        {
            notes.push(
                "target.filter.filter_mode other than SETTINGS is not imported; the settings filter is used"
                    .to_string(),
            );
        }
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

    /// Burp 2026.11.3's default `target.filter`, read into a fresh filter
    /// and written again, gives the same object.
    #[test]
    fn burp_default_target_filter_round_trips() {
        let burp = serde_json::json!({
            "by_annotation": {"show_only_commented_items": false, "show_only_highlighted_items": false},
            "by_file_extension": {
                "hide_items": ["js","gif","jpg","png","ico","css","woff","woff2","ttf","svg"],
                "hide_specific": false,
                "show_items": ["asp","aspx","jsp","php"],
                "show_only_specific": false
            },
            "by_folders": {"hide_empty_folders": true},
            "by_mime_type": {
                "show_css": false, "show_flash": true, "show_html": true, "show_images": false,
                "show_other_binary": false, "show_other_text": true, "show_script": true, "show_xml": true
            },
            "by_request_type": {
                "hide_not_found_items": true, "show_only_in_scope_items": false,
                "show_only_parameterized_requests": false, "show_only_requested_items": false
            },
            "by_search": {"case_sensitive": false, "negative_search": false, "regex": false, "term": ""},
            "by_status_code": {"show_2xx": true, "show_3xx": true, "show_4xx": false, "show_5xx": true},
            "filter_mode": "SETTINGS"
        });
        let mut f = SiteFilter {
            rules: webprobe_core::project::SiteFilterRules::show_all(),
            ..Default::default()
        };
        let mut notes = Vec::new();
        f.apply_burp_options(&burp, &mut notes);
        assert!(notes.is_empty(), "{notes:?}");
        assert_eq!(f.rules, webprobe_core::project::SiteFilterRules::default());
        assert_eq!(f.to_burp_options(), burp);
    }

    #[test]
    fn a_changed_target_filter_is_applied_and_unsupported_switches_are_named() {
        let burp = serde_json::json!({
            "by_annotation": {"show_only_commented_items": true},
            "by_file_extension": {"hide_items": ["map"], "hide_specific": true, "show_only_specific": true},
            "by_folders": {"hide_empty_folders": false},
            "by_request_type": {"show_only_in_scope_items": true, "show_only_requested_items": true},
            "by_search": {"term": "shop", "regex": true},
            "by_status_code": {"show_4xx": true},
            "filter_mode": "BAMBDA"
        });
        let mut f = SiteFilter::default();
        let mut notes = Vec::new();
        f.apply_burp_options(&burp, &mut notes);
        assert!(f.rules.only_commented && f.rules.hide_specific && f.rules.show_status[2]);
        assert!(!f.rules.hide_empty_folders);
        assert_eq!(f.rules.hide_items, "map");
        assert!(f.in_scope_only && f.hide_unrequested);
        assert_eq!(f.text, "shop");
        // An absent key keeps its value.
        assert!(!f.rules.show_css);
        assert_eq!(notes.len(), 3, "{notes:?}");
        assert!(notes[0].contains("by_file_extension.show_only_specific"));
        assert!(notes[1].contains("by_search.regex"));
        assert!(notes[2].contains("filter_mode"));
    }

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
