//! WebProbe's own built-in scan configurations: the read-only entries of
//! the scan configuration library. They are written for WebProbe (names
//! follow the familiar "Crawl strategy - ..." / "Audit checks - ..." pattern
//! so projects and scripts that name a built-in keep working) and set only
//! keys WebProbe applies (see scan_library::tree_to_config). Nothing is read
//! from a Burp install.

use serde_json::{Value, json};

use crate::scan_library::LibraryConfig;

fn entry(name: &str, tree: Value) -> LibraryConfig {
    LibraryConfig {
        name: name.to_string(),
        tree,
        built_in: true,
    }
}

fn crawl_strategy(label: &str, strategy: &str, depth: u64, what: &str) -> LibraryConfig {
    entry(
        &format!("Crawl strategy - {label}"),
        json!({
            "description": format!("Crawl {what}."),
            "crawler": {"crawl_optimization": {
                "crawl_strategy": strategy,
                "maximum_link_depth": depth
            }}
        }),
    )
}

fn crawl_limit(minutes: u64) -> LibraryConfig {
    entry(
        &format!("Crawl limit - {minutes} minutes"),
        json!({
            "description": format!("Stop crawling after {minutes} minutes."),
            "crawler": {"crawl_limits": {"maximum_crawl_time": minutes}}
        }),
    )
}

/// Which scan types an "Audit checks" entry turns on: light, medium,
/// intrusive and JavaScript analysis (passive is always on).
fn audit_types(name: &str, what: &str, on: [bool; 4]) -> LibraryConfig {
    entry(
        &format!("Audit checks - {name}"),
        json!({
            "description": format!("Report {what}."),
            "scanner": {"issues_reported": {
                "select_individual_issues": false,
                "scan_type_passive": true,
                "scan_type_light_active": on[0],
                "scan_type_medium_active": on[1],
                "scan_type_intrusive_active": on[2],
                "scan_type_javascript_analysis": on[3]
            }}
        }),
    )
}

/// The built-in configurations, in library order (by name).
pub fn builtins() -> Vec<LibraryConfig> {
    let mut v = vec![
        crawl_strategy(
            "fastest",
            "fastest",
            4,
            "quickly, following links only a few levels deep, for a first look at a large site",
        ),
        crawl_strategy(
            "faster",
            "faster",
            6,
            "faster than normal, following fewer links deep",
        ),
        crawl_strategy(
            "more complete",
            "more complete",
            12,
            "more of the site than normal, taking longer",
        ),
        crawl_strategy(
            "most complete",
            "most complete",
            20,
            "as much of the site as possible; slow on large applications",
        ),
        crawl_limit(10),
        crawl_limit(30),
        crawl_limit(60),
        audit_types(
            "passive",
            "only what can be seen in the traffic, sending no attack requests",
            [false; 4],
        ),
        audit_types(
            "light active",
            "passive findings and checks that send a few harmless requests",
            [true, false, false, false],
        ),
        audit_types(
            "medium active",
            "passive, light and medium active findings, with no intrusive checks",
            [true, true, false, false],
        ),
        audit_types(
            "all except JavaScript analysis",
            "every check except JavaScript analysis",
            [true, true, true, false],
        ),
        entry(
            "Audit coverage - maximum",
            json!({
                "description": "Audit as thoroughly as WebProbe can: nested insertion points and every array element, the most requests per check.",
                "scanner": {
                    "audit_optimization": {"scan_speed": "thorough", "scan_accuracy": "minimise_false_negatives"},
                    "misc_insertion_point_options": {
                        "use_nested_insertion_points": true,
                        "create_insertion_points_for_all_array_elements": true
                    }
                }
            }),
        ),
        entry(
            "Audit coverage - thorough",
            json!({
                "description": "Spend more requests per check than normal to find more issues.",
                "scanner": {"audit_optimization": {"scan_speed": "thorough"}}
            }),
        ),
        entry(
            "Audit coverage - fast",
            json!({
                "description": "Fewer requests per check, for a quick audit.",
                "scanner": {"audit_optimization": {"scan_speed": "fast"}}
            }),
        ),
        entry(
            "Minimize false negatives",
            json!({
                "description": "Report an issue on weaker evidence, so fewer real issues are missed.",
                "scanner": {"audit_optimization": {"scan_accuracy": "minimise_false_negatives"}}
            }),
        ),
        entry(
            "Minimize false positives",
            json!({
                "description": "Report an issue only on strong evidence, so fewer reports are wrong.",
                "scanner": {"audit_optimization": {"scan_accuracy": "minimise_false_positives"}}
            }),
        ),
        entry(
            "Never stop crawl due to application errors",
            json!({
                "description": "Keep crawling however many requests time out.",
                "crawler": {"error_handling": {
                    "pause_task_requests_timed_out_count": 0,
                    "pause_task_requests_timed_out_percentage": 0
                }}
            }),
        ),
        entry(
            "Never stop audit due to application errors",
            json!({
                "description": "Keep auditing however many audit items fail.",
                "scanner": {"error_handling": {
                    "pause_task_failed_audit_item_count": 0,
                    "pause_task_failed_audit_item_percentage": 0
                }}
            }),
        ),
        entry(
            "Lightweight crawl and audit",
            json!({
                "description": "A quick first pass: fastest crawl, 10 minutes at most, light active checks.",
                "crawler": {
                    "crawl_optimization": {"crawl_strategy": "fastest", "maximum_link_depth": 4},
                    "crawl_limits": {"maximum_crawl_time": 10}
                },
                "scanner": {
                    "audit_optimization": {"scan_speed": "fast"},
                    "issues_reported": {
                        "select_individual_issues": false,
                        "scan_type_passive": true,
                        "scan_type_light_active": true,
                        "scan_type_medium_active": false,
                        "scan_type_intrusive_active": false,
                        "scan_type_javascript_analysis": false
                    }
                }
            }),
        ),
    ];
    v.sort_by_key(|c| c.name.to_lowercase());
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan_library::{apply, not_applied};

    #[test]
    fn built_ins_are_unique_read_only_and_only_set_applied_keys() {
        let all = builtins();
        let mut names: Vec<&str> = all.iter().map(|c| c.name.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), all.len(), "unique names");
        for c in &all {
            assert!(c.built_in);
            assert!(
                c.tree
                    .get("description")
                    .and_then(Value::as_str)
                    .is_some_and(|d| !d.is_empty()),
                "{} has a description",
                c.name
            );
            let missing = not_applied(&[c]);
            assert!(
                missing.is_empty(),
                "{} sets something WebProbe does not apply: {missing:?}",
                c.name
            );
        }
    }

    #[test]
    fn a_built_in_changes_the_scan_settings() {
        let all = builtins();
        let base = crate::scan_config::ScanConfig::default();
        let pick = |n: &str| all.iter().find(|c| c.name == n).unwrap();
        let fast = apply(&[pick("Crawl strategy - fastest")], &base, 1, 1);
        assert_eq!(fast.config.crawl.strategy, "fastest");
        assert_eq!(fast.config.crawl.max_depth, 4);
        let thorough = apply(&[pick("Audit coverage - thorough")], &base, 1, 1);
        assert_eq!(thorough.speed, 2);
        let limit = apply(&[pick("Crawl limit - 30 minutes")], &base, 1, 1);
        assert_eq!(limit.config.crawl.max_minutes, 30);
    }
}
