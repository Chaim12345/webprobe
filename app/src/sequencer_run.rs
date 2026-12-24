//! The Sequencer's analysis on a thread of its own, so the window goes on
//! while 20,000 tokens are tested: one run at a time, with its progress and a
//! Cancel button.

use std::sync::Arc;

use eframe::egui::{self, RichText, Ui};
use webprobe_core::util::plurals;

use crate::App;
use crate::analysis;
use crate::seq_bits;
use crate::theme;

/// What an analysis leaves for the view.
struct Outcome {
    bits: Result<seq_bits::Report, seq_bits::Refusal>,
    stats: analysis::TokenStats,
    report: analysis::SequencerReport,
}

/// Stops the analysis when its result is not wanted any more: cancelled,
/// replaced by a newer one, or the project was closed.
struct StopOnDrop(Arc<seq_bits::Progress>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.stop();
    }
}

struct Running {
    tokens: usize,
    progress: StopOnDrop,
    worker: std::thread::JoinHandle<Outcome>,
}

/// The Sequencer's analysis thread, as its view sees it.
#[derive(Default)]
pub struct AnalysisRun {
    running: Option<Running>,
    /// Tokens for another automatic analysis came in while this one ran.
    again: bool,
    /// How the last run ended.
    note: String,
}

impl AnalysisRun {
    pub fn is_running(&self) -> bool {
        self.running.is_some()
    }
}

fn compute(
    samples: &[Vec<u8>],
    settings: &seq_bits::Settings,
    progress: &seq_bits::Progress,
) -> Outcome {
    let bits = seq_bits::analyze_watched(samples, settings, progress);
    let tokens: Vec<String> = samples
        .iter()
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect();
    Outcome {
        bits,
        stats: analysis::analyze_tokens(samples),
        report: analysis::analyze_sequence(&tokens),
    }
}

/// Analyse the tokens there are now. A run that is still going is stopped:
/// its tokens are not the ones on screen any more.
pub fn start(app: &mut App) {
    let seq = &mut app.sequencer;
    seq.analysis = AnalysisRun::default();
    let progress = Arc::new(seq_bits::Progress::default());
    let (samples, settings) = (seq.samples.clone(), seq.settings.clone());
    let tokens = samples.len();
    let watched = progress.clone();
    let worker = webprobe_core::util::try_spawn_named("sequencer-analysis", move || {
        compute(&samples, &settings, &watched)
    });
    match worker {
        Ok(worker) => {
            seq.analysis.running = Some(Running {
                tokens,
                progress: StopOnDrop(progress),
                worker,
            });
        }
        Err(e) => seq.analysis.note = format!("The analysis could not start: {e}"),
    }
}

/// Analyse for "Analyze now": what is shown belongs to other tokens and goes.
pub fn start_afresh(app: &mut App) {
    app.sequencer.stats = None;
    app.sequencer.report = None;
    app.sequencer.bits = None;
    start(app);
}

/// Analyse for "Auto analyze": the last results stay until the new ones are
/// there, and a run that is still going is finished first.
pub fn start_or_queue(app: &mut App) {
    if app.sequencer.analysis.is_running() {
        app.sequencer.analysis.again = true;
    } else {
        start(app);
    }
}

pub fn cancel(app: &mut App) {
    app.sequencer.analysis = AnalysisRun {
        note: "Analysis cancelled.".into(),
        ..Default::default()
    };
}

/// Take the result of a run that has ended.
pub fn poll(app: &mut App) {
    let seq = &mut app.sequencer;
    let Some(run) = seq.analysis.running.take_if(|run| run.worker.is_finished()) else {
        return;
    };
    let again = std::mem::take(&mut seq.analysis.again);
    match run.worker.join() {
        Ok(done) => {
            seq.stats = Some(done.stats);
            seq.report = Some(done.report);
            seq.bits = Some(done.bits);
            seq.analysis.note = plurals(format!("Analyzed {} token(s).", run.tokens));
        }
        Err(_) => seq.analysis.note = "The analysis failed; the event log has the reason.".into(),
    }
    if again {
        start(app);
    }
}

/// The line above the results: what is running and Cancel, or how it ended.
pub fn show(app: &mut App, ui: &mut Ui) {
    let mut stop = false;
    if let Some(run) = &app.sequencer.analysis.running {
        let (step, percent) = run.progress.0.now();
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.add_space(28.0);
            ui.add(egui::Spinner::new().size(14.0));
            let text = plurals(format!(
                "Analyzing {} token(s): {step}, {percent}%",
                run.tokens
            ));
            ui.label(RichText::new(text).size(12.5).color(theme::ink()));
            stop = ui.button("Cancel").clicked();
        });
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_millis(100));
    } else if !app.sequencer.analysis.note.is_empty() {
        ui.add_space(6.0);
        crate::tools::hint(ui, &app.sequencer.analysis.note);
    }
    if stop {
        cancel(app);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tokens(n: usize) -> Vec<Vec<u8>> {
        (0..n)
            .map(|i| format!("{:08x}", (i as u32).wrapping_mul(0x9E37_79B9)).into_bytes())
            .collect()
    }

    fn finish(app: &mut App) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while app.sequencer.analysis.is_running() {
            assert!(std::time::Instant::now() < deadline, "the analysis ends");
            std::thread::yield_now();
            poll(app);
        }
    }

    /// #1790: the results come from the thread, and are those of a direct
    /// analysis of the same tokens.
    #[test]
    fn an_analysis_runs_beside_the_view_and_leaves_its_results() {
        let mut app = App::new(crate::net::Shared::in_memory());
        app.sequencer.samples = tokens(150);
        start_afresh(&mut app);
        assert!(app.sequencer.analysis.is_running());
        assert!(app.sequencer.stats.is_none(), "nothing is computed here");
        finish(&mut app);
        let seq = &app.sequencer;
        assert_eq!(
            seq.bits,
            Some(seq_bits::analyze(&seq.samples, &seq.settings))
        );
        assert_eq!(seq.stats.as_ref().unwrap().sample_count, 150);
        assert_eq!(seq.report.as_ref().unwrap().token_count, 150);
        assert_eq!(seq.analysis.note, "Analyzed 150 tokens.");
    }

    /// A capture that reaches the next size during a run gets one more run,
    /// with the tokens there are then.
    #[test]
    fn an_automatic_analysis_waits_for_the_one_that_runs() {
        let mut app = App::new(crate::net::Shared::in_memory());
        app.sequencer.samples = tokens(100);
        start_or_queue(&mut app);
        app.sequencer.samples = tokens(200);
        start_or_queue(&mut app);
        app.sequencer.samples = tokens(300);
        start_or_queue(&mut app);
        assert_eq!(
            app.sequencer.analysis.running.as_ref().unwrap().tokens,
            100,
            "one at a time"
        );
        finish(&mut app);
        assert_eq!(app.sequencer.stats.as_ref().unwrap().sample_count, 300);
    }

    /// Cancel stops the thread's work and leaves no result.
    #[test]
    fn a_cancelled_analysis_leaves_nothing() {
        let mut app = App::new(crate::net::Shared::in_memory());
        app.sequencer.samples = tokens(200);
        start_afresh(&mut app);
        let progress = app
            .sequencer
            .analysis
            .running
            .as_ref()
            .unwrap()
            .progress
            .0
            .clone();
        cancel(&mut app);
        assert!(progress.stopped());
        poll(&mut app);
        assert!(app.sequencer.stats.is_none() && app.sequencer.bits.is_none());
        assert_eq!(app.sequencer.analysis.note, "Analysis cancelled.");
    }
}
