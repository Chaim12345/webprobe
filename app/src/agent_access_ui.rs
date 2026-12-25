//! Settings > REST API > Connected agents (#2105): what each connection may
//! do, a switch to pause it, and the calls it made.

use std::collections::BTreeSet;

use eframe::egui::{self, RichText, Ui};
use webprobe_core::agent_access::{self, AgentAccess, Call, Connection, Ended, Setup, access};
use webprobe_core::burp_config::ApiConfig;
use webprobe_core::net::Shared;

use crate::feedback::{Level, toast};
use crate::theme;
use crate::tools::hint;

/// The calls the page shows.
const SHOWN_CALLS: usize = 100;

fn section(ui: &mut Ui, text: &str) {
    ui.add_space(8.0);
    ui.label(RichText::new(text).strong().size(13.0).color(theme::ink()));
}

pub(crate) fn show(shared: &Shared, ui: &mut Ui, api: &ApiConfig) {
    section(ui, "Connected agents");
    let access = access(shared);
    if let Some(problem) = access.problem() {
        ui.colored_label(
            theme::bad(),
            format!("No connection may use a tool: {problem}"),
        );
        hint(
            ui,
            "Put the file right or delete it, then change a setting here to read it again.",
        );
    }
    let connections = connections(api);
    if connections.is_empty() {
        hint(ui, "Make an API key above for each agent.");
    }
    for (connection, label) in &connections {
        ui.push_id(connection, |ui| one(&access, ui, connection, label));
    }
    if api.insecure_mode {
        hint(
            ui,
            "Access without an API key is allowed, so an agent can leave its key out: only the limits for access without a key hold.",
        );
    }
    hint(
        ui,
        "An agent is known by its API key, not by the name it gives. A change here holds from its next call on. A pause also stops the calls that are running; a scan that was started goes on and is stopped in the Dashboard. Some tools run code or write files (extension_load, project_save, report_write): an agent that may use them can do more than its list says.",
    );
    calls(&access, ui, &connections);
}

/// The connections there can be, with what the page calls them.
fn connections(api: &ApiConfig) -> Vec<(Connection, String)> {
    if api.insecure_mode {
        return vec![(Connection::Keyless, "without a key".to_string())];
    }
    api.keys
        .iter()
        .map(|key| {
            // As the list of keys above shows it.
            let start: String = key.chars().take(4).collect();
            (Connection::of_key(key), format!("{start}..."))
        })
        .collect()
}

fn save(access: &AgentAccess, connection: &Connection, setup: Setup) {
    // One that says nothing is one nobody has set up.
    let setup = (setup != Setup::default()).then_some(setup);
    if let Err(e) = access.set(connection, setup) {
        toast(
            Level::Error,
            format!("The change holds until WebProbe is closed, but was not saved: {e}"),
        );
    }
}

fn one(access: &AgentAccess, ui: &mut Ui, connection: &Connection, label: &str) {
    let mut setup = access.setup(connection).unwrap_or_default();
    let before = setup.clone();
    ui.horizontal(|ui| {
        ui.label(RichText::new(label).monospace().color(theme::ink()));
        name_field(ui, &mut setup.name);
        let button = if setup.paused { "Resume" } else { "Pause" };
        if ui.button(button).clicked() {
            setup.paused = !setup.paused;
        }
        if setup.paused {
            ui.colored_label(theme::bad(), "Paused");
        }
    });
    ui.horizontal(|ui| {
        ui.label("Tools:");
        if ui.radio(setup.tools.is_none(), "All").clicked() {
            setup.tools = None;
        }
        let read_only = agent_access::read_only_tools();
        let reads = setup.tools.as_ref() == Some(read_only);
        if ui
            .radio(reads, "Read only")
            .on_hover_text("The tools that change nothing and send nothing")
            .clicked()
        {
            setup.tools = Some(read_only.clone());
        }
        let chosen = setup.tools.as_ref().filter(|_| !reads);
        let text = chosen.map_or_else(
            || "Chosen".to_string(),
            |tools| format!("Chosen ({})", tools.len()),
        );
        if ui.radio(chosen.is_some(), text).clicked() && setup.tools.is_none() {
            // From here the user takes away or adds.
            setup.tools = Some(BTreeSet::new());
        }
    });
    if setup.tools.is_some() {
        egui::CollapsingHeader::new("Choose tools")
            .id_salt("choose")
            .show(ui, |ui| choose(ui, setup.tools.get_or_insert_default()));
    }
    if setup != before {
        save(access, connection, setup);
    }
}

/// The name, taken over when the field is left: each change is saved.
fn name_field(ui: &mut Ui, name: &mut String) {
    let id = ui.scope_id().with("name");
    let mut text: String = ui
        .data_mut(|d| d.get_temp(id))
        .unwrap_or_else(|| name.clone());
    let field = ui.add(
        egui::TextEdit::singleline(&mut text)
            .desired_width(180.0)
            .char_limit(60)
            .hint_text("Name"),
    );
    if field.lost_focus() {
        *name = text.trim().to_string();
    }
    if field.has_focus() {
        ui.data_mut(|d| d.insert_temp(id, text));
    } else {
        ui.data_mut(|d| d.remove::<String>(id));
    }
}

fn choose(ui: &mut Ui, tools: &mut BTreeSet<String>) {
    let id = ui.scope_id().with("find");
    let mut find: String = ui.data_mut(|d| d.get_temp(id)).unwrap_or_default();
    ui.add(
        egui::TextEdit::singleline(&mut find)
            .desired_width(240.0)
            .hint_text("Find a tool"),
    );
    let wanted = find.trim().to_lowercase();
    ui.data_mut(|d| d.insert_temp(id, find));
    egui::ScrollArea::vertical()
        .id_salt("tools")
        .max_height(220.0)
        .min_scrolled_height(220.0)
        .show(ui, |ui| {
            for spec in agent_access::tools() {
                if !spec.name.contains(&wanted) {
                    continue;
                }
                let mut on = tools.contains(&spec.name);
                let does = spec
                    .hints
                    .map_or("", |h| match (h.read_only, h.open_world) {
                        (true, _) => "reads",
                        (false, true) => "sends or reaches out",
                        (false, false) => "changes",
                    });
                ui.horizontal(|ui| {
                    if ui
                        .checkbox(&mut on, &spec.name)
                        .on_hover_text(&spec.description)
                        .changed()
                    {
                        if on {
                            tools.insert(spec.name.clone());
                        } else {
                            tools.remove(&spec.name);
                        }
                    }
                    ui.weak(does);
                });
            }
        });
}

/// What the list says of the end of a call.
fn ended(call: &Call) -> String {
    match &call.ended {
        Ended::Running => "running".into(),
        Ended::Ok => format!("done, {} ms", call.ms),
        Ended::Failed => format!("failed, {} ms", call.ms),
        Ended::Refused(agent_access::Refusal::Paused) => "refused: paused".into(),
        Ended::Refused(agent_access::Refusal::NotAllowed(_)) => "refused: not allowed".into(),
        Ended::Refused(agent_access::Refusal::Unreadable(_)) => {
            "refused: the settings cannot be read".into()
        }
    }
}

/// Who made a call, as the user named it.
fn who(access: &AgentAccess, call: &Call, connections: &[(Connection, String)]) -> String {
    let name = access.setup(&call.connection).map(|s| s.name);
    name.filter(|n| !n.is_empty()).unwrap_or_else(|| {
        let known = connections.iter().find(|(c, _)| *c == call.connection);
        known.map_or_else(|| "a removed key".to_string(), |(_, label)| label.clone())
    })
}

fn calls(access: &AgentAccess, ui: &mut Ui, connections: &[(Connection, String)]) {
    let calls = access.calls(SHOWN_CALLS);
    section(ui, "Calls");
    if calls.is_empty() {
        hint(ui, "No agent has called a tool since WebProbe was started.");
        return;
    }
    egui::ScrollArea::both()
        .id_salt("agent_calls")
        .max_height(240.0)
        // Inside a page that scrolls itself, or it shows a single row.
        .min_scrolled_height(240.0)
        .show(ui, |ui| {
            egui::Grid::new("agent_calls_grid")
                .num_columns(5)
                .striped(true)
                .show(ui, |ui| {
                    for title in ["Time", "Connection", "Tool", "Arguments", "Result"] {
                        ui.strong(title);
                    }
                    ui.end_row();
                    for call in &calls {
                        let args: Vec<String> =
                            call.args.iter().map(|(n, v)| format!("{n}: {v}")).collect();
                        ui.label(crate::timefmt::time_of_day(call.at));
                        ui.label(who(access, call, connections));
                        ui.label(&call.tool);
                        ui.label(args.join("; "));
                        ui.label(ended(call));
                        ui.end_row();
                    }
                });
        });
    if ui.button("Clear calls").clicked() {
        access.clear_calls();
    }
    hint(
        ui,
        "The newest 100 calls. The list is not saved, and it shows of a text only how long it is, since secrets can stand there.",
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn without_a_needed_key_there_is_one_connection() {
        let mut api = ApiConfig {
            keys: vec!["abcdefgh".into(), "ijklmnop".into()],
            ..Default::default()
        };
        let labels = |api: &ApiConfig| -> Vec<String> {
            connections(api)
                .into_iter()
                .map(|(_, label)| label)
                .collect()
        };
        assert_eq!(labels(&api), ["abcd...", "ijkl..."]);
        api.insecure_mode = true;
        assert_eq!(connections(&api)[0].0, Connection::Keyless);
        assert_eq!(connections(&api).len(), 1);
    }

    #[test]
    fn a_setup_that_says_nothing_is_forgotten() {
        let shared = Shared::in_memory();
        let access = access(&shared);
        let one = Connection::of_key("one");
        let paused = Setup {
            paused: true,
            ..Setup::default()
        };
        save(&access, &one, paused.clone());
        assert_eq!(access.setup(&one), Some(paused));
        save(&access, &one, Setup::default());
        assert_eq!(access.setup(&one), None);
    }
}
