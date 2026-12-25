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
    let connections = connections(api, &access.serving());
    if connections.is_empty() {
        hint(ui, "Make an API key above for each agent.");
    }
    saved(access.hold_new(api));
    let left = access.left_over(api);
    for (connection, label) in &connections {
        ui.push_id(connection, |ui| one(&access, ui, connection, label, &left));
    }
    removed(&access, ui, &left);
    if api.insecure_mode {
        hint(
            ui,
            "Access without an API key is allowed, so an agent can leave its key out: only the limits for access without a key hold.",
        );
    }
    hint(
        ui,
        "An agent is known by its API key, not by the name it gives. A change here holds from its next call on. A pause also stops the calls that are running. What a call started in the background goes on: a scan, a crawl, a high-rate attack. Some tools run code (extension_load) or write files (project_save, report_write, the exports): an agent that may use them can do more than its list says.",
    );
    calls(&access, ui, &connections);
}

/// The connections there can be, with what the page calls them: those of the
/// settings, and those the running service lets in though the settings have
/// changed.
fn connections(api: &ApiConfig, serving: &[Connection]) -> Vec<(Connection, String)> {
    let label = |i: usize| match api.keys.get(i).filter(|_| !api.insecure_mode) {
        // As the list of keys above shows it.
        Some(key) => format!("{}...", key.chars().take(4).collect::<String>()),
        None => "without a key".to_string(),
    };
    let all = agent_access::connections(api).into_iter().enumerate();
    let mut out: Vec<(Connection, String)> = all.map(|(i, c)| (c, label(i))).collect();
    for connection in serving {
        if out.iter().all(|(c, _)| c != connection) {
            let label = match connection {
                Connection::Keyless => "without a key, until the service is stopped",
                _ => "a key no longer listed, until the service is stopped",
            };
            out.push((connection.clone(), label.to_string()));
        }
    }
    out
}

fn saved(result: Result<(), agent_access::FileError>) {
    if let Err(e) = result {
        toast(
            Level::Error,
            format!("The change holds until WebProbe is closed, but was not saved: {e}"),
        );
    }
}

/// A new connection, and limits of a removed key that may be meant for it.
/// True when it was given one of those.
fn ask(
    access: &AgentAccess,
    ui: &mut Ui,
    connection: &Connection,
    setup: &mut Setup,
    left: &[(String, Setup)],
) -> bool {
    ui.colored_label(
        theme::warn(),
        "New, and held back: choose its tools, or give it the limits of a key you removed.",
    );
    let mut taken = false;
    ui.horizontal_wrapped(|ui| {
        for (id, old) in left {
            if ui
                .button(format!("Use the limits of {}", title(id, old)))
                .clicked()
            {
                saved(access.take_over(connection, id));
                taken = true;
            }
        }
        if ui.button("Allow all tools").clicked() {
            setup.undecided = false;
        }
    });
    taken
}

/// What a removed key is called.
fn title(id: &str, setup: &Setup) -> String {
    if setup.name.is_empty() {
        let end: String = id.chars().skip(7).take(8).collect();
        format!("a removed key ({end})")
    } else {
        format!("\"{}\"", setup.name)
    }
}

fn removed(access: &AgentAccess, ui: &mut Ui, left: &[(String, Setup)]) {
    if left.is_empty() {
        return;
    }
    ui.add_space(4.0);
    ui.label(
        "Limits of removed keys. While there are any, a new key is held back until you choose.",
    );
    for (id, setup) in left {
        ui.horizontal(|ui| {
            ui.label(title(id, setup));
            if ui.small_button("Forget").clicked() {
                saved(access.forget(id));
            }
        });
    }
}

fn one(
    access: &AgentAccess,
    ui: &mut Ui,
    connection: &Connection,
    label: &str,
    left: &[(String, Setup)],
) {
    let mut setup = access.setup(connection).unwrap_or_default();
    let before = setup.clone();
    if setup.undecided && ask(access, ui, connection, &mut setup, left) {
        // It has another setup now; the next frame shows it.
        return;
    }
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
        if ui
            .radio(setup.tools.is_none() && !setup.undecided, "All")
            .clicked()
        {
            setup.undecided = false;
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
        // Choosing tools answers the question a new key raises.
        setup.undecided &= setup.tools == before.tools;
        saved(access.set(connection, Some(setup)));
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
    let again = if call.times > 1 {
        format!(", {} times", call.times)
    } else {
        String::new()
    };
    let how = match &call.ended {
        Ended::Running => "running".into(),
        Ended::Ok => format!("done, {} ms", call.ms),
        Ended::Failed => format!("failed, {} ms", call.ms),
        Ended::Refused(agent_access::Refusal::Paused) => "refused: paused".into(),
        Ended::Refused(agent_access::Refusal::Undecided) => "refused: not chosen yet".into(),
        Ended::Refused(agent_access::Refusal::NotAllowed(_)) => "refused: not allowed".into(),
        Ended::Refused(agent_access::Refusal::Unreadable(_)) => {
            "refused: the settings cannot be read".into()
        }
    };
    how + &again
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
            connections(api, &[])
                .into_iter()
                .map(|(_, label)| label)
                .collect()
        };
        assert_eq!(labels(&api), ["abcd...", "ijkl..."]);
        api.insecure_mode = true;
        assert_eq!(connections(&api, &[])[0].0, Connection::Keyless);
        assert_eq!(connections(&api, &[]).len(), 1);
        // A key that still signs in stays in reach.
        let old = Connection::of_key("old");
        assert_eq!(connections(&api, std::slice::from_ref(&old))[1].0, old);
    }

    /// The page holds a new key back before the service hears from it.
    #[test]
    fn a_key_in_place_of_a_limited_one_is_held_back() {
        let shared = Shared::in_memory();
        let access = access(&shared);
        let old = Setup {
            name: "Report helper".into(),
            tools: Some(BTreeSet::new()),
            ..Setup::default()
        };
        assert_eq!(title("sha256:0123456789", &old), "\"Report helper\"");
        access.set(&Connection::of_key("old"), Some(old)).unwrap();
        let api = ApiConfig {
            keys: vec!["new-key".into()],
            ..Default::default()
        };
        agent_access::before_start(&shared, &api);
        let new = access.setup(&Connection::of_key("new-key")).unwrap();
        assert!(new.undecided);
    }
}
