//! The Agent task's Dashboard card (F-22 D2): goal and scope, the
//! budget counters, the journaled timeline, and the steering input.
//! Pause/resume/cancel ride the card rail's ordinary task menu (the
//! engine routes those for agent tasks through the steering channel).
//! Rendering and controls only; the loop, rails and journal are the
//! engine's (`webprobe_core::agent`).

use egui::{RichText, Ui};

use webprobe_core::agent;
use webprobe_core::agent::journal::{AgentJournal, JournalEntry, TerminalState};
use webprobe_core::tasks::{ScanTask, TaskKind};

use crate::{App, theme};

/// The selected card's parsed journal, re-read only when the file's
/// mtime changes or another task's card is selected: egui repaints
/// continuously, and an unconditional read + parse of the whole file
/// every frame made a running task's growing journal the per-frame
/// cost (reviewer, #1373 r1).
#[derive(Default)]
pub struct JournalCache {
    task: u64,
    mtime: Option<std::time::SystemTime>,
    journal: Option<AgentJournal>,
}

impl JournalCache {
    /// The task's journal, fresh whenever the selected task or the
    /// file's mtime differs from the cached read.
    pub fn get(&mut self, task: u64, path: &std::path::Path) -> Option<&AgentJournal> {
        let mtime = std::fs::metadata(path).and_then(|m| m.modified()).ok();
        if self.task != task || self.mtime != mtime {
            self.journal = agent::journal::read(path).ok();
            self.task = task;
            self.mtime = mtime;
        }
        self.journal.as_ref()
    }
}

/// The card's budget counters from the journal. Sends count as the
/// loop's budget counts them: a send the rails denied (or whose args
/// were rejected) never reached the wire and does not count - the
/// ToolCall entry is journaled before the rails run, so counting calls
/// would show more sends than the loop's budget usage (reviewer,
/// #1373 r1).
fn budget_counts(journal: Option<&AgentJournal>) -> (u32, u32, u64) {
    let mut send_ids: std::collections::HashSet<&str> = std::collections::HashSet::new();
    let (mut turns, mut sends, mut bytes) = (0u32, 0u32, 0u64);
    if let Some(j) = journal {
        for e in &j.entries {
            match e {
                JournalEntry::ModelCall { .. } => turns += 1,
                JournalEntry::ToolCall { call, .. } if call.tool == "agent.send_one" => {
                    send_ids.insert(call.id.as_str());
                }
                JournalEntry::ToolOutcome { id, outcome, .. } => {
                    bytes += outcome.context_bytes;
                    // #1388: a multi-send tool journals its own count.
                    if let Some(n) = outcome.sends {
                        sends += n;
                    } else if send_ids.contains(id.as_str())
                        && agent::tools::counted_send_result(&outcome.result)
                    {
                        sends += 1;
                    }
                }
                _ => {}
            }
        }
    }
    (turns, sends, bytes)
}

/// The card body for a selected agent task (Summary tab).
pub fn agent_panel(app: &mut App, ui: &mut Ui, task: &ScanTask) {
    let TaskKind::Agent(spec) = &task.kind else {
        return;
    };
    let Some(handles) = agent::handles(&app.shared, task.id) else {
        ui.label(
            RichText::new(
                "This agent task's handles are not registered (it predates this session).",
            )
            .size(12.5)
            .color(theme::ink_dim()),
        );
        return;
    };

    egui::Grid::new("agent_spec")
        .num_columns(2)
        .spacing([40.0, 8.0])
        .show(ui, |ui| {
            ui.label(
                RichText::new("Goal:")
                    .strong()
                    .size(12.5)
                    .color(theme::ink()),
            );
            ui.label(RichText::new(&spec.goal).size(12.5).color(theme::ink_dim()));
            ui.end_row();
            ui.label(
                RichText::new("Scope:")
                    .strong()
                    .size(12.5)
                    .color(theme::ink()),
            );
            ui.label(
                RichText::new(spec.scope_origins.join(", "))
                    .size(12.5)
                    .color(theme::ink_dim()),
            );
            ui.end_row();
            ui.label(
                RichText::new("Model:")
                    .strong()
                    .size(12.5)
                    .color(theme::ink()),
            );
            ui.label(
                RichText::new(&spec.model_name)
                    .size(12.5)
                    .color(theme::ink_dim()),
            );
            ui.end_row();
        });
    ui.add_space(8.0);

    let journal = app.dash.agent_journal.get(task.id, &handles.journal);
    let (turns, sends, bytes) = budget_counts(journal);
    let rows: Vec<String> = journal
        .map(|j| j.entries.iter().map(entry_text).collect())
        .unwrap_or_default();
    ui.label(
        RichText::new(format!(
            "Turns {turns}/{max_turns} - sends {sends}/{max_sends} - model context {bytes}/{max_bytes} bytes",
            max_turns = spec.max_turns,
            max_sends = spec.max_sends,
            max_bytes = spec.max_response_bytes_total
        ))
        .size(12.5)
        .color(theme::ink()),
    );
    ui.add_space(8.0);

    ui.label(
        RichText::new("Timeline")
            .strong()
            .size(13.0)
            .color(theme::ink()),
    );
    egui::ScrollArea::vertical()
        .max_height(240.0)
        .show(ui, |ui| {
            if rows.is_empty() {
                ui.label(
                    RichText::new("No journal entries yet.")
                        .size(12.0)
                        .color(theme::ink_dim()),
                );
            } else {
                for row in &rows {
                    ui.label(
                        RichText::new(row)
                            .size(12.0)
                            .color(theme::ink_dim())
                            .monospace(),
                    );
                }
            }
        });
    ui.add_space(8.0);

    // Steering: redirect text for the next turn boundary (design 5.4).
    // It never interrupts an in-flight send and never widens scope or
    // budgets.
    ui.label(
        RichText::new("Steering")
            .strong()
            .size(13.0)
            .color(theme::ink()),
    );
    ui.horizontal(|ui| {
        ui.add(
            egui::TextEdit::singleline(&mut app.dash.agent_draft)
                .desired_width(360.0)
                .hint_text("Redirect the task at the next turn boundary"),
        );
        let draft = app.dash.agent_draft.trim().to_string();
        if ui
            .add_enabled(
                !draft.is_empty() && task.state.is_open(),
                egui::Button::new("Send"),
            )
            .clicked()
            && agent::steer(&app.shared, task.id, draft)
        {
            app.dash.agent_draft.clear();
        }
    });
}

/// One timeline row per journal entry.
fn entry_text(e: &JournalEntry) -> String {
    match e {
        JournalEntry::ModelCall { turn } => format!("turn {turn}: model call"),
        JournalEntry::ToolCall { turn, call } => {
            format!("turn {turn}: {} ({})", call.tool, call.id)
        }
        JournalEntry::ToolOutcome { turn, id, outcome } => {
            let mut row = format!("turn {turn}: {id} -> {}", outcome.result);
            if let Some(d) = &outcome.detail {
                row.push_str(&format!(" ({d})"));
            }
            if !outcome.history.is_empty() {
                row.push_str(&format!(" evidence {:?}", outcome.history));
            }
            row
        }
        JournalEntry::Rejection { turn, reason } => {
            format!("turn {turn}: reply rejected: {reason}")
        }
        JournalEntry::Steering { turn, text } => format!("turn {turn}: steering: {text}"),
        JournalEntry::Terminal { turn, state } => {
            let what = match state {
                TerminalState::Done => "done".to_string(),
                TerminalState::Budget { kind } => format!("budget spent: {kind}"),
                TerminalState::ParseFailures => "reply parse failures".to_string(),
                TerminalState::Paused => "paused".to_string(),
                TerminalState::Cancelled => "cancelled".to_string(),
                TerminalState::Error { detail } => format!("error: {detail}"),
            };
            format!("turn {turn}: {what}")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use webprobe_core::agent::journal::OutcomeRecord;

    #[test]
    fn timeline_rows_cover_every_entry_kind() {
        let entries = [
            JournalEntry::ModelCall { turn: 1 },
            JournalEntry::ToolCall {
                turn: 1,
                call: webprobe_core::agent::call::ToolCall {
                    schema: 1,
                    tool: "proxy.history_list".into(),
                    args: serde_json::json!({}),
                    id: "t1".into(),
                },
            },
            JournalEntry::ToolOutcome {
                turn: 1,
                id: "t1".into(),
                outcome: OutcomeRecord {
                    result: "ok".into(),
                    context_bytes: 10,
                    history: vec![7],
                    detail: None,
                    context: String::new(),
                    sends: None,
                },
            },
            JournalEntry::Rejection {
                turn: 2,
                reason: "bad json".into(),
            },
            JournalEntry::Steering {
                turn: 2,
                text: "focus q".into(),
            },
            JournalEntry::Terminal {
                turn: 3,
                state: TerminalState::Done,
            },
        ];
        let rows: Vec<String> = entries.iter().map(entry_text).collect();
        assert_eq!(rows[0], "turn 1: model call");
        assert_eq!(rows[1], "turn 1: proxy.history_list (t1)");
        assert!(
            rows[2].contains("t1 -> ok") && rows[2].contains("[7]"),
            "{}",
            rows[2]
        );
        assert!(rows[3].contains("bad json"));
        assert!(rows[4].contains("focus q"));
        assert_eq!(rows[5], "turn 3: done");
    }

    fn spec() -> AgentJournalSpec {
        AgentJournalSpec {
            goal: "g".into(),
            scope_origins: vec!["http://127.0.0.1:1/".into()],
            max_turns: 32,
            max_sends: 16,
            max_response_bytes_total: 1024 * 1024,
            max_response_bytes: 64 * 1024,
            wall_secs: 600,
            max_parse_retries: 3,
            model_endpoint: String::new(),
            model_name: "mock".into(),
        }
    }

    use webprobe_core::agent::journal::TaskSpec as AgentJournalSpec;

    /// #1373 r1 item 5: the card's sends counter matches the loop's
    /// budget usage - a send the rails denied never reached the wire
    /// and does not count.
    #[test]
    fn denied_sends_do_not_count() {
        let mut j = AgentJournal::new(spec());
        let call = |id: &str| JournalEntry::ToolCall {
            turn: 1,
            call: webprobe_core::agent::call::ToolCall {
                schema: 1,
                tool: "agent.send_one".into(),
                args: serde_json::json!({}),
                id: id.into(),
            },
        };
        let outcome = |id: &str, result: &str| JournalEntry::ToolOutcome {
            turn: 1,
            id: id.into(),
            outcome: OutcomeRecord {
                result: result.into(),
                context_bytes: 0,
                history: vec![],
                detail: None,
                context: String::new(),
                sends: None,
            },
        };
        j.push(call("a"));
        j.push(outcome("a", "denied:out_of_scope"));
        j.push(call("b"));
        j.push(outcome("b", "response_received"));
        let (turns, sends, _bytes) = budget_counts(Some(&j));
        assert_eq!(turns, 0);
        assert_eq!(sends, 1, "only the send that ran counts");
    }

    /// #1373 r1 item 2: the cache reports no journal while the file is
    /// missing and picks it up once it exists, re-reading on change.
    #[test]
    fn the_journal_cache_follows_the_file() {
        let dir = std::env::temp_dir().join(format!("agent-card-cache-{}", std::process::id()));
        let path = dir.join("p.agent-7.json");
        let mut cache = JournalCache::default();
        assert!(cache.get(7, &path).is_none(), "no file, no journal");
        std::fs::create_dir_all(&dir).unwrap();
        let mut j = AgentJournal::new(spec());
        j.push(JournalEntry::ModelCall { turn: 1 });
        agent::journal::write_atomic(&path, &j).unwrap();
        assert_eq!(cache.get(7, &path).map(|j| j.entries.len()), Some(1));
        std::fs::remove_dir_all(&dir).ok();
    }
}
