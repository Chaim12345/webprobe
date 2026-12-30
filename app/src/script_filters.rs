//! The view filters of a Burp options file that are scripts (Bambdas): the
//! file's `bambda` section has their text, and a filter's `filter_mode` says
//! that its script is used and not its settings (#2366).

use crate::App;
use crate::bambda_tables::{Choice, Table};
use serde_json::Value;

/// The table, its filter in Burp's tree, and its script in `bambda`.
const FILTERS: [(Table, &str, &str); 4] = [
    (
        Table::History,
        "/proxy/http_history_display_filter",
        "http_history_display_filter",
    ),
    (
        Table::Websocket,
        "/proxy/web_sockets_history_display_filter",
        "web_sockets_history_display_filter",
    ),
    (Table::SiteMap, "/target/filter", "sitemap_display_filter"),
    (
        Table::Logger,
        "/logger/display_filter",
        "logger_display_filter",
    ),
];

/// Choose the scripts that `json`, a tree of project options, filters by. A
/// script can read files and reach the network, so none is run: that is for
/// the user, with Apply. The settings of such a filter are off in Burp, and
/// here they show everything.
pub fn choose(app: &mut App, json: &Value, notes: &mut Vec<String>) {
    let find = |path: &str| {
        json.pointer(path)
            .or_else(|| json.pointer(&format!("/project_options{path}")))
    };
    for (table, filter, key) in FILTERS {
        let mode = find(&format!("{filter}/filter_mode")).and_then(Value::as_str);
        if mode.is_none_or(|mode| mode == "SETTINGS") {
            continue;
        }
        let text = |field: &str| {
            find(&format!("/bambda/{key}/{field}"))
                .and_then(Value::as_str)
                .map_or("", str::trim)
        };
        let name = table.label();
        let source = text("bambda");
        if source.is_empty() {
            notes.push(format!(
                "{name}: filtered by a script in Burp, which the file does not have; the settings filter is used"
            ));
            continue;
        }
        show_all(app, table);
        let slot = &mut app.bambdas.tables.of(table).filter;
        slot.reset();
        slot.choice = None;
        // What Burp puts there for a new filter hides nothing.
        if source == "return true;" {
            notes.push(format!(
                "{name}: its script in Burp hides nothing, so everything is shown"
            ));
            continue;
        }
        let title = Some(text("bambda_name")).filter(|t| !t.is_empty());
        slot.choice = Some(Choice::of_options(
            table,
            text("bambda_id"),
            title.unwrap_or("From Burp's options"),
            source,
        ));
        notes.push(format!(
            "{name}: the script that filters it is chosen but not run, because a script can read files and use the network; press Apply there to run it"
        ));
    }
}

/// Take the settings filter of `table` away.
fn show_all(app: &mut App, table: Table) {
    match table {
        Table::History => {
            app.hist.filter.show_all();
            app.hist.cache.invalidate();
        }
        Table::Websocket => app.rops.ws_filter = Default::default(),
        Table::SiteMap => {
            let filter = &mut app.target.site_filter;
            filter.rules = webprobe_core::project::SiteFilterRules::show_all();
            filter.text.clear();
            (filter.in_scope_only, filter.hide_unrequested) = (false, false);
        }
        Table::Logger => app.log.filter = Default::default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn load(json: &Value) -> (App, Vec<String>) {
        let mut app = App::new(crate::net::Shared::in_memory());
        let mut notes = Vec::new();
        crate::tools::apply_view_options(&mut app, json, &mut notes);
        (app, notes)
    }

    /// Burp's own file, with each filter set to its script.
    fn by_scripts() -> Value {
        let mut burp: Value = serde_json::from_str(include_str!(
            "../../qa/burp-comparison-2026-12-07/mcp/project-options.json"
        ))
        .unwrap();
        for (_, filter, key) in FILTERS {
            let script = &mut burp["bambda"][key];
            assert_eq!(script["bambda"], "return true;", "{key} is Burp's name");
            script["bambda"] = json!(format!("return {key}();"));
            let (section, name) = filter[1..].split_once('/').unwrap();
            burp[section][name]["filter_mode"] = json!("BAMBDA");
        }
        burp
    }

    #[test]
    fn a_filter_by_script_is_chosen_and_not_run() {
        let (mut app, notes) = load(&by_scripts());
        let told = |name: &str| {
            notes
                .iter()
                .any(|n| n.starts_with(name) && n.contains("Apply"))
        };
        for (table, _, key) in FILTERS {
            assert!(told(table.label()), "{notes:?}");
            let slot = &app.bambdas.tables.of(table).filter;
            let choice = slot.choice.as_ref().expect(key);
            assert!(choice.source.contains(&format!("return {key}();")));
            assert_eq!(choice.name, "From Burp's options");
            assert!(!slot.busy() && slot.applied().is_none());
        }
        // The settings do not hide rows beside the script.
        assert!(app.hist.filter.show_css && app.hist.filter.show_images);
        assert!(app.target.site_filter.rules.show_css);
    }

    #[test]
    fn a_filter_by_settings_stays_one_and_a_missing_script_is_told() {
        // The file has scripts, and none is in use.
        let mut burp = by_scripts();
        burp["proxy"]["http_history_display_filter"]["filter_mode"] = json!("SETTINGS");
        burp["bambda"]["web_sockets_history_display_filter"]["bambda"] = json!("return true;");
        burp["bambda"]["logger_display_filter"] = json!({});
        burp["bambda"]["sitemap_display_filter"]["bambda_name"] = json!("Only mine");
        // The tree of a project is one level down.
        let (mut app, notes) = load(&json!({ "project_options": burp }));
        let mut chosen = |table| {
            let choice = &app.bambdas.tables.of(table).filter.choice;
            choice.as_ref().map(|c| c.name.clone())
        };
        assert_eq!(chosen(Table::History), None);
        assert_eq!(chosen(Table::Websocket), None);
        assert_eq!(chosen(Table::Logger), None);
        assert_eq!(chosen(Table::SiteMap).as_deref(), Some("Only mine"));
        assert!(!app.hist.filter.show_css, "Burp's settings are in force");
        let missing = |n: &String| n.starts_with("Logger: ") && n.contains("does not have");
        assert!(notes.iter().any(missing), "{notes:?}");
    }
}
