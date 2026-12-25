//! "Filter by method" (#2104): which request methods a filtered table shows,
//! in the Proxy history, the site map, the Logger and the Organizer. The
//! field names are the keys of Burp 2026.12.4's `by_method`.

use serde::{Deserialize, Serialize};

/// One tick per method; [`Self::show_other`] stands for every method that has
/// no tick of its own. All are on by default, so a project saved before this
/// filter existed shows every row.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MethodFilter {
    pub show_get: bool,
    pub show_post: bool,
    pub show_put: bool,
    pub show_patch: bool,
    pub show_delete: bool,
    pub show_head: bool,
    pub show_options: bool,
    pub show_other: bool,
}

impl Default for MethodFilter {
    fn default() -> Self {
        Self {
            show_get: true,
            show_post: true,
            show_put: true,
            show_patch: true,
            show_delete: true,
            show_head: true,
            show_options: true,
            show_other: true,
        }
    }
}

impl MethodFilter {
    /// Whether nothing is hidden.
    pub fn is_all(&self) -> bool {
        *self == Self::default()
    }

    /// Whether a request with `method` is shown. Upper and lower case are the
    /// same; a row without a method counts as "Other".
    pub fn shows(&self, method: &str) -> bool {
        let mut all = *self;
        all.ticks()
            .into_iter()
            .find(|(name, _)| method.trim().eq_ignore_ascii_case(name))
            .map_or(self.show_other, |(_, on)| *on)
    }

    /// The ticks with their labels, in the order they are drawn.
    pub fn ticks(&mut self) -> [(&'static str, &mut bool); 8] {
        [
            ("GET", &mut self.show_get),
            ("POST", &mut self.show_post),
            ("PUT", &mut self.show_put),
            ("PATCH", &mut self.show_patch),
            ("DELETE", &mut self.show_delete),
            ("HEAD", &mut self.show_head),
            ("OPTIONS", &mut self.show_options),
            ("Other", &mut self.show_other),
        ]
    }

    /// What the filter strip says of it: "hiding OPTIONS, HEAD requests", or
    /// None when every method is shown.
    pub fn summary(&self) -> Option<String> {
        let mut all = *self;
        let hidden: Vec<&str> = all
            .ticks()
            .into_iter()
            .filter(|(_, on)| !**on)
            .map(|(name, _)| {
                if name == "Other" {
                    "other-method"
                } else {
                    name
                }
            })
            .collect();
        (!hidden.is_empty()).then(|| format!("hiding {} requests", hidden.join(", ")))
    }

    /// Burp's `by_method` object.
    pub fn to_burp_options(&self) -> serde_json::Value {
        serde_json::to_value(self).unwrap_or_default()
    }

    /// Takes the `by_method` of a Burp display filter. Absent keys keep their
    /// value.
    pub fn apply_burp_options(&mut self, display_filter: &serde_json::Value) {
        let Some(by_method) = display_filter.get("by_method") else {
            return;
        };
        for (name, on) in self.ticks() {
            let key = format!("show_{}", name.to_ascii_lowercase());
            if let Some(value) = by_method.get(&key).and_then(serde_json::Value::as_bool) {
                *on = value;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_method_without_a_tick_is_other() {
        let f = MethodFilter {
            show_options: false,
            show_other: false,
            ..Default::default()
        };
        assert!(f.shows("GET") && f.shows("post") && f.shows("DELETE"));
        assert!(!f.shows("OPTIONS") && !f.shows("options"));
        assert!(!f.shows("PROPFIND") && !f.shows("") && !f.shows("other method"));
        assert!(MethodFilter::default().shows("PROPFIND"));
        assert_eq!(
            f.summary().as_deref(),
            Some("hiding OPTIONS, other-method requests")
        );
        assert_eq!(MethodFilter::default().summary(), None);
        assert!(!f.is_all() && MethodFilter::default().is_all());
    }

    #[test]
    fn the_keys_are_burps_and_absent_ones_keep_their_value() {
        let capture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../qa/burp-captures-2026-12-25/burp-2026.12.4/project-options-new.json"
        ))
        .unwrap();
        for path in [
            "/proxy/http_history_display_filter",
            "/target/filter",
            "/logger/display_filter",
            "/organiser/display_filter",
        ] {
            let burp = &capture.pointer(path).expect(path)["by_method"];
            assert_eq!(&MethodFilter::default().to_burp_options(), burp, "{path}");
        }
        let mut f = MethodFilter {
            show_head: false,
            ..Default::default()
        };
        f.apply_burp_options(&json!({"by_method": {"show_options": false, "show_get": "no"}}));
        assert!(!f.show_head && !f.show_options && f.show_get);
        f.apply_burp_options(&json!({"by_search": {}}));
        assert!(!f.show_options);
        let old: MethodFilter = serde_json::from_str("{}").unwrap();
        assert!(old.is_all());
    }
}
