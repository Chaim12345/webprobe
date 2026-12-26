//! Scan configuration: which audit checks run and which insertion point
//! types they attack (Burp's scan configuration "Issues reported" and
//! "Insertion point types" sections). Everything is on by default.

use std::collections::BTreeSet;

/// Burp's insertion point types, as (key, label): AuditDefaults.json
/// scanner.insertion_point_types (insert_url_params, insert_body_params,
/// insert_cookies, insert_param_name, insert_http_headers,
/// insert_entire_body, insert_url_path_folders, insert_url_path_filename).
/// A key is stored only when switched off, so a configuration saved before
/// a type existed loads with that type on, as in Burp's defaults.
pub const INSERTION_TYPES: [(&str, &str); 8] = [
    ("url", "URL parameter values"),
    ("body", "Body parameter values"),
    ("cookie", "Cookie parameter values"),
    ("param_name", "Parameter name"),
    ("header", "HTTP headers"),
    ("entire_body", "Entire body"),
    ("folder", "URL path folders"),
    ("filename", "URL path filename"),
];

/// "Use nested insertion points" (AuditDefaults.json
/// scanner.misc_insertion_point_options.use_nested_insertion_points, on by
/// default), kept with the switched-off insertion types under this key.
pub const NESTED_KEY: &str = "nested";
pub const NESTED_LABEL: &str = "Use nested insertion points";

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ScanConfig {
    /// Check ids (see `scan::check_catalogue`) that do not run.
    pub disabled_checks: BTreeSet<String>,
    /// Insertion point type keys (see [`INSERTION_TYPES`]) not attacked.
    pub disabled_insertion: BTreeSet<String>,
    /// Crawl limits for "Crawl and audit" scans.
    pub crawl: CrawlLimits,
}

/// Burp's crawl settings (CrawlDefaults.json): link depth, unique locations,
/// and whether robots.txt and sitemap.xml are requested.
#[derive(Clone, Debug, PartialEq)]
pub struct CrawlLimits {
    pub max_depth: usize,
    pub max_locations: usize,
    pub robots: bool,
    pub sitemap: bool,
    /// Wall-clock cap in minutes (0 = no cap); `crawl_limits.maximum_crawl_time`.
    pub max_minutes: u32,
    /// Headless engine for the JavaScript crawl: "" = Chromium over CDP
    /// (the default), or "Lightpanda" / "Obscura" (headless::js_crawl).
    pub engine: String,
}

/// Burp's per-issue JSON entry (`scanner.issues_reported.selected_issues`
/// items): a numeric type index, whether it is enabled, and the detection
/// methods Burp names for it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct BurpIssueSelection {
    pub type_index: u64,
    pub enabled: bool,
    pub detection_methods: Vec<String>,
}

/// One saved Burp scan configuration, either a BuiltInConfig from the
/// shipped `resources/BuiltInConfigs` or a user's file. `supports_active`
/// is the union of the issue types and audit group switches the file names;
/// `supports_insertion` the union of its insertion-point switches.
#[derive(Clone, Debug, PartialEq)]
pub struct ScanConfigFile {
    pub name: String,
    /// Burp's `scanner.issues_reported`, when the file names issues.
    pub issues: Option<BurpIssuesReported>,
    /// Burp's `scanner.audit_optimization.scan_speed`.
    pub speed: Option<String>,
    /// Burp's `scanner.audit_optimization.scan_accuracy`.
    pub accuracy: Option<String>,
    /// Burp's `scanner.insertion_point_types` and the named insertion
    /// options, when the file names them.
    pub insertion: Option<BurpInsertionOptions>,
    /// Burp's `crawler.crawl_limits` and `crawl_optimization`, when present.
    pub crawl: Option<BurpCrawlOptions>,
    /// Settings of these sections WebProbe does not model yet, kept so a
    /// file saved and re-imported keeps them (Burp's JSON is its text).
    pub extra: serde_json::Value,
}

/// Burp's `scanner.issues_reported` section.
#[derive(Clone, Debug, PartialEq)]
pub struct BurpIssuesReported {
    pub intrusive_active: bool,
    pub light_active: bool,
    pub medium_active: bool,
    pub passive: bool,
    pub javascript_analysis: bool,
    pub select_individual: bool,
    pub selected: Vec<BurpIssueSelection>,
}

/// Burp's `scanner.insertion_point_types` and the named insertion options.
#[derive(Clone, Debug, PartialEq)]
pub struct BurpInsertionOptions {
    pub insert_url_params: bool,
    pub insert_body_params: bool,
    pub insert_cookies: bool,
    pub insert_param_name: bool,
    pub insert_http_headers: bool,
    pub insert_entire_body: bool,
    pub insert_url_path_folders: bool,
    pub insert_url_path_filename: bool,
    pub use_nested_insertion_points: bool,
    pub max_insertion_points_per_base_request: Option<u32>,
}

/// Burp's `crawler.crawl_limits` and `crawl_optimization` sections.
#[derive(Clone, Debug, PartialEq)]
pub struct BurpCrawlOptions {
    pub max_minutes: Option<u32>,
    pub max_locations: Option<u32>,
    pub max_depth: Option<u32>,
}

impl Default for BurpInsertionOptions {
    fn default() -> Self {
        Self {
            insert_url_params: true,
            insert_body_params: true,
            insert_cookies: true,
            insert_param_name: false,
            insert_http_headers: true,
            insert_entire_body: false,
            insert_url_path_folders: false,
            insert_url_path_filename: false,
            use_nested_insertion_points: true,
            max_insertion_points_per_base_request: None,
        }
    }
}

impl Default for CrawlLimits {
    fn default() -> Self {
        // crawl_optimization.maximum_link_depth = 4,
        // crawl_limits.maximum_unique_locations = 1500,
        // customization.request_robots_txt / request_sitemap = true.
        Self { max_depth: 4, max_locations: 1500, robots: true, sitemap: true, engine: String::new() }
    }
}

impl ScanConfig {
    pub fn check_enabled(&self, id: &str) -> bool {
        !self.disabled_checks.contains(id)
    }

    pub fn insertion_enabled(&self, key: &str) -> bool {
        !self.disabled_insertion.contains(key)
    }
}

impl ScanConfig {
    /// The configuration a project file holds. Ids and keys are kept as
    /// saved (unknown ones are harmless: nothing asks for them), so a check
    /// or insertion type added later loads switched on; crawl limits out of
    /// range are clamped (depth 1..=50, locations 1..=100000) and missing
    /// ones take Burp's defaults.
    pub fn from_saved(s: &crate::project::ProjectScanner) -> Self {
        let d = CrawlLimits::default();
        ScanConfig {
            disabled_checks: s.disabled_checks.iter().cloned().collect(),
            disabled_insertion: s.disabled_insertion_points.iter().cloned().collect(),
            crawl: CrawlLimits {
                max_depth: s.crawl_max_depth.unwrap_or(d.max_depth).clamp(1, 50),
                max_locations: s.crawl_max_locations.unwrap_or(d.max_locations).clamp(1, 100_000),
                robots: s.crawl_robots.unwrap_or(d.robots),
                sitemap: s.crawl_sitemap.unwrap_or(d.sitemap),
                engine: s.crawl_engine.clone().unwrap_or_default(),
            },
        }
    }

    /// Write this configuration into a project's scanner section.
    pub fn save_into(&self, s: &mut crate::project::ProjectScanner) {
        s.disabled_checks = self.disabled_checks.iter().cloned().collect();
        s.disabled_insertion_points = self.disabled_insertion.iter().cloned().collect();
        s.crawl_max_depth = Some(self.crawl.max_depth);
        s.crawl_max_locations = Some(self.crawl.max_locations);
        s.crawl_robots = Some(self.crawl.robots);
        s.crawl_sitemap = Some(self.crawl.sitemap);
        s.crawl_engine = Some(self.crawl.engine.clone()).filter(|e| !e.is_empty());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::project::ProjectScanner;

    #[test]
    fn round_trips_through_a_project_file() {
        let mut c = ScanConfig::default();
        c.disabled_checks.insert("passive.ssn-disclosed".into());
        c.disabled_insertion.insert("header".into());
        c.disabled_insertion.insert(NESTED_KEY.into());
        c.crawl = CrawlLimits { max_depth: 7, max_locations: 200, robots: false, sitemap: true, engine: "Lightpanda".into() };
        let mut saved = ProjectScanner::default();
        c.save_into(&mut saved);
        let json = serde_json::to_string(&saved).unwrap();
        let back: ProjectScanner = serde_json::from_str(&json).unwrap();
        assert_eq!(ScanConfig::from_saved(&back), c);
    }

    #[test]
    fn old_and_odd_files_load_with_defaults_and_clamps() {
        // A file from before crawl limits and insertion switches existed.
        let old: ProjectScanner = serde_json::from_str(r#"{"speed":1,"accuracy":1,"extra_checks":false,"disabled_checks":["active.csrf"]}"#).unwrap();
        let c = ScanConfig::from_saved(&old);
        assert_eq!(c.crawl, CrawlLimits::default());
        assert!(!c.check_enabled("active.csrf"));
        assert!(c.check_enabled("passive.vulnerable-js-dependency"), "checks added later load on");
        assert!(INSERTION_TYPES.iter().all(|(k, _)| c.insertion_enabled(k)) && c.insertion_enabled(NESTED_KEY));
        let odd = ProjectScanner { crawl_max_depth: Some(0), crawl_max_locations: Some(10_000_000), crawl_engine: Some(String::new()), ..ProjectScanner::default() };
        let c = ScanConfig::from_saved(&odd);
        assert_eq!((c.crawl.max_depth, c.crawl.max_locations, c.crawl.engine.as_str()), (1, 100_000, ""));
        let mut back = ProjectScanner::default();
        c.save_into(&mut back);
        assert_eq!(back.crawl_engine, None, "the default engine is not written");
    }
}
