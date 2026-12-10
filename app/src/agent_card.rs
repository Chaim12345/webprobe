//! The Agent task's Dashboard card (F-22 D2): goal and scope, the
//! budget counters, the journaled timeline, and the steering input.
//! Pause/resume/cancel ride the card rail's ordinary task menu (the
//! engine routes those for agent tasks through the steering channel).
//! Rendering and controls only; the loop, rails and journal are the
//! engine's (`webprobe_core::agent`).

use egui::{RichText, Ui};

use webprobe_core::agent;
use webprobe_core::agent::journal::{JournalEntry, TerminalState};
use webprobe_core::tasks::{ScanTask, TaskKind};

use crate::{App, theme};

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

    let journal = agent::journal::read(&handles.journal).ok();
    let (mut turns, mut sends, mut bytes) = (0u32, 0u32, 0u64);
    if let Some(j) = &journal {
        for e in &j.entries {
            match e {
                JournalEntry::ModelCall { .. } => turns += 1,
                JournalEntry::ToolCall { call, .. } if call.tool == "agent.send_one" => sends += 1,
                JournalEntry::ToolOutcome { outcome, .. } => bytes += outcome.context_bytes,
                _ => {}
            }
        }
    }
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
        .show(ui, |ui| match &journal {
            Some(j) if !j.entries.is_empty() => {
                for e in &j.entries {
                    ui.label(
                        RichText::new(entry_text(e))
                            .size(12.0)
                            .color(theme::ink_dim())
                            .monospace(),
                    );
                }
            }
            _ => {
                ui.label(
                    RichText::new("No journal entries yet.")
                        .size(12.0)
                        .color(theme::ink_dim()),
                );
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
}
