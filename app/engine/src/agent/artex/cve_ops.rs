//! The `known_vulnerabilities` tool: a product and version looked up in the
//! CVE List that was downloaded to this machine. It sends nothing, and it
//! cannot start the download: that is the user's to do.

use serde_json::{Value, json};

use crate::cve_list::{self, products::PRODUCTS};

use super::model::{ToolCall, ToolSpec};
use super::tools::{ToolCtx, ToolOutcome};

const NAME: &str = "known_vulnerabilities";
/// How the user gets the list.
const HOW: &str = "The user downloads the list under Settings > Tasks, or with webprobe-headless cve-list update; CISA's list of exploited CVEs is fetched in the same place, or with cve-list update --exploited.";

pub fn specs() -> Vec<ToolSpec> {
    let text = |d: &str| json!({"type": "string", "description": d});
    vec![
        ToolSpec::new(
            NAME,
            "Look a product and version up in the CVE List kept on this machine, without sending anything: the CVE numbers whose records name that version as affected. The answer keeps 'no record names this version' (looked_up, no cves; a third of the records, most of the older ones, name no product, so this is no clean bill) apart from no_data, not_looked_up (a product that is not covered), no_version and version_too_vague. A Linux distribution may have fixed a fault without changing the version, so each result is only a lead. exploited has those of the cves on CISA's list of CVEs known to be exploited, with the day each was added; null means that the user has not downloaded that list. Without arguments: which products are covered, and how old the data is.",
            json!({
                "type": "object",
                "properties": {
                    "product": text("a name as identify_technologies gives it, such as Nginx"),
                    "version": text("the version the site shows, such as 1.25.3"),
                },
            }),
        )
        .reads(),
    ]
}

fn run(args: &Value) -> ToolOutcome {
    let text = |name: &str| args.get(name).and_then(Value::as_str);
    let index = cve_list::installed();
    let problem = index.as_ref().err().cloned().flatten();
    let index = index.ok();
    let source = json!({
        "source": cve_list::SOURCE,
        "copyright": cve_list::COPYRIGHT,
        "date": index.as_ref().and_then(|i| i.date()),
        "status": cve_list::status_text(),
        "exploited_source": cve_list::exploited::SOURCE,
        "exploited_status": cve_list::exploited_status_text(),
    });
    let mut out = match text("product") {
        Some(product) => {
            // Its name in any case.
            let known = PRODUCTS
                .iter()
                .find(|p| p.tech.eq_ignore_ascii_case(product));
            let name = known.map_or(product, |p| p.tech);
            let found = cve_list::lookup(index.as_deref(), name, text("version"));
            let mut out = found.json(index.as_deref());
            out["product"] = name.into();
            out["version"] = text("version").into();
            out
        }
        None => json!({ "products": PRODUCTS.iter().map(|p| p.tech).collect::<Vec<_>>() }),
    };
    out["cve_list"] = source;
    if index.is_none() {
        out["how_to_get_it"] = HOW.into();
        out["problem"] = problem.into();
    }
    ToolOutcome::ok(out.to_string())
}

/// Handle one of [`specs`]' tools; `None` means another module owns the name.
pub fn execute(_ctx: &mut ToolCtx<'_>, call: &ToolCall) -> Option<ToolOutcome> {
    (call.name == NAME).then(|| run(&call.args))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asked(args: Value) -> Value {
        let out = run(&args);
        assert!(!out.is_error, "{}", out.content);
        serde_json::from_str(&out.content).unwrap()
    }

    /// Without the list, the tool says so and how the user gets it; a
    /// product that is not covered is told apart. It has no way to download.
    #[test]
    fn the_tool_only_looks_up() {
        let out = asked(json!({"product": "nginx", "version": "1.25.3"}));
        assert_eq!(
            (&out["state"], &out["product"]),
            (&json!("no_data"), &json!("Nginx"))
        );
        assert!(
            out["how_to_get_it"]
                .as_str()
                .unwrap()
                .contains("The user downloads")
        );
        let out = asked(json!({"product": "Microsoft IIS", "version": "10.0"}));
        assert_eq!(out["state"], "not_looked_up");
        let out = asked(json!({}));
        assert!(out["products"].as_array().unwrap().contains(&json!("PHP")));
        assert_eq!(out["cve_list"]["copyright"], cve_list::COPYRIGHT);
        assert_eq!(
            out["cve_list"]["exploited_status"],
            "CISA's list of exploited CVEs is not downloaded"
        );
        assert!(cve_list::running().is_none());
        let hints = specs()[0].hints.unwrap();
        assert!(hints.read_only && !hints.open_world);
    }
}
