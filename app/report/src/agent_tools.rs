//! The report writer as a catalog tool, so the REST API, the MCP server
//! and the CLI can produce a report without the window. Registered by each
//! binary at start (the engine's catalog cannot depend on this crate).

use std::sync::Arc;

use serde_json::{Value, json};
use webprobe_core::agent::artex::{model::ToolSpec, suite};
use webprobe_core::history::Which;
use webprobe_core::net::Shared;

use crate::report::{self, ReportFormat, ReportOptions};

/// Add `report_write` to the tool catalog.
pub fn register() {
    suite::register_extra(
        ToolSpec::new(
            "report_write",
            "Write the Issues list as a report file: Burp's HTML report or XML issue export, SARIF 2.1.0, or JUnit XML. The format follows the file extension (.html, .xml, .sarif) unless format says otherwise; JUnit needs format \"junit\".",
            json!({
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "file to write"},
                    "format": {"type": "string", "description": "html, xml, sarif or junit; default by extension"},
                    "include_false_positives": {"type": "boolean", "description": "default false"},
                    "fail_on": {"type": "string", "description": "junit only: high, medium, low or info; an issue at or above it fails its test case (default high)"},
                },
                "required": ["path"],
            }),
        ),
        report_write,
    );
}

fn report_write(shared: &Arc<Shared>, args: &Value) -> suite::ToolReply {
    let path = args
        .get("path")
        .and_then(Value::as_str)
        .filter(|p| !p.is_empty())
        .ok_or("report_write needs a path")?;
    let format = args
        .get("format")
        .and_then(Value::as_str)
        .map(str::to_ascii_lowercase);
    let junit = format.as_deref() == Some("junit");
    let mut options = ReportOptions {
        format: match format.as_deref() {
            None | Some("junit") => ReportFormat::for_path(path),
            Some("html") => ReportFormat::Html,
            Some("xml") => ReportFormat::Xml,
            Some("sarif") => ReportFormat::Sarif,
            Some(other) => return Err(format!("report_write: unknown format '{other}'").into()),
        },
        ..Default::default()
    };
    if let Some(include) = args.get("include_false_positives").and_then(Value::as_bool) {
        options.include_false_positives = include;
    }
    let issues = shared.issues.lock().clone();
    let chosen = report::select_issues(&issues, &options);
    let mut known = report::rows_named_by(&chosen, &shared.crawl.items, Which::All);
    known.extend(report::rows_named_by(
        &chosen,
        &shared.history,
        Which::Proxied,
    ));
    let kb = report::KnowledgeBase::discover();
    let mut items = report::build_report_issues(&chosen, &known, &kb);
    let hidden = crate::mask_sensitive(shared, &mut items);
    let bytes = if junit {
        let fail_at = match args.get("fail_on").and_then(Value::as_str) {
            None => 0,
            Some(name) => ["high", "medium", "low", "info"]
                .iter()
                .position(|s| s.eq_ignore_ascii_case(name))
                .ok_or_else(|| format!("report_write: unknown fail_on '{name}'"))?,
        };
        let text = crate::junit::junit_report(&items, fail_at);
        std::fs::write(path, &text).map(|()| text.len() as u64)
    } else {
        crate::write_file(&items, &options, webprobe_core::util::now_secs(), path)
    }
    .map_err(|e| format!("could not write {path}: {e}"))?;
    Ok(json!({
        "path": path,
        "format": if junit { "junit" } else { options.format.extension() },
        "issues": items.len(),
        "bytes": bytes,
        "places_hidden_by_sensitive_data_rules": hidden,
    })
    .to_string())
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use webprobe_core::net::Shared;

    #[test]
    fn report_write_is_in_the_catalog_and_writes_each_format() {
        super::register();
        let shared = Shared::in_memory();
        shared.issues.lock().push(webprobe_core::scan::ScanIssue {
            id: 1,
            name: "Test issue".into(),
            sev: "high".into(),
            confidence: "Certain".into(),
            host: "http://example.test".into(),
            path: "/a".into(),
            ..Default::default()
        });
        let dir = std::env::temp_dir().join(format!("wp-report-tool-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let call = |args: serde_json::Value| {
            webprobe_core::agent::artex::catalog::call(
                &shared,
                1,
                "t",
                "g",
                &[],
                "report_write",
                args,
            )
        };
        for (file, format, marker) in [
            ("r.html", None, "<html"),
            ("r.xml", None, "<issues"),
            ("r.sarif", None, "\"version\""),
            ("r-junit.xml", Some("junit"), "<testsuite"),
        ] {
            let path = dir.join(file);
            let mut args = json!({"path": path.to_string_lossy()});
            if let Some(format) = format {
                args["format"] = format.into();
            }
            let out = call(args);
            assert_eq!(out["ok"], true, "{out}");
            let text = std::fs::read_to_string(&path).unwrap();
            assert!(
                text.contains(marker),
                "{file}: {}",
                &text[..text.len().min(200)]
            );
        }
        assert_eq!(call(json!({}))["ok"], false);
        assert_eq!(call(json!({"path": "x", "format": "pdf"}))["ok"], false);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
