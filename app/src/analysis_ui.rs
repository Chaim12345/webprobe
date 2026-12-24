//! UI for the integrated Sequencer report and Comparer workspaces.

use eframe::egui::{self, RichText, Ui};

use crate::analysis;
use crate::theme;

fn hint(ui: &mut Ui, text: &str) {
    ui.add(
        egui::Label::new(RichText::new(text).size(12.0).color(theme::ink_dim()))
            .wrap_mode(egui::TextWrapMode::Wrap),
    );
}

fn stat_row(ui: &mut Ui, key: &str, value: String) {
    ui.label(RichText::new(key).size(12.5).color(theme::ink_dim()));
    ui.monospace(value);
    ui.end_row();
}

fn number(value: f64) -> String {
    if !value.is_finite() {
        "n/a".into()
    } else if (value.abs() >= 1e9) || (value != 0.0 && value.abs() < 1e-4) {
        format!("{value:.6e}")
    } else {
        format!("{value:.4}")
    }
}

fn optional_number(value: Option<f64>) -> String {
    value.map(number).unwrap_or_else(|| "n/a".into())
}

pub fn show_sequencer_report(ui: &mut Ui, report: &analysis::SequencerReport) {
    egui::Grid::new("sequencer_workspace_stats")
        .striped(crate::ui_prefs::striped())
        .num_columns(2)
        .show(ui, |ui| {
            stat_row(ui, "tokens", report.token_count.to_string());
            stat_row(ui, "unique tokens", report.unique_tokens.to_string());
            stat_row(ui, "total characters", report.total_characters.to_string());
            stat_row(
                ui,
                "pooled character entropy (bits/char)",
                format!(
                    "{:.4} (effective alphabet {:.2})",
                    report.entropy_bits_per_character, report.effective_alphabet
                ),
            );
            stat_row(
                ui,
                "chi-square",
                match &report.chi_square {
                    Some(chi) => format!(
                        "{:.4} (df {}, p = {})",
                        chi.statistic,
                        chi.degrees_of_freedom,
                        optional_number(chi.p_value)
                    ),
                    None => "n/a (needs 2+ distinct characters)".into(),
                },
            );
        });

    if let Some(numeric) = &report.numeric {
        ui.add_space(4.0);
        egui::Grid::new("sequencer_workspace_numeric")
            .striped(crate::ui_prefs::striped())
            .num_columns(2)
            .show(ui, |ui| {
                stat_row(ui, "numeric tokens", numeric.count.to_string());
                stat_row(ui, "minimum", number(numeric.min));
                stat_row(ui, "maximum", number(numeric.max));
                stat_row(ui, "mean", number(numeric.mean));
                stat_row(ui, "std dev (population)", number(numeric.std_dev));
            });
    } else {
        ui.add_space(4.0);
        hint(ui, "no decimal tokens; numeric statistics unavailable");
    }
}

// ================= Comparer =================

/// The Sequencer results (Burp's analysis window): the overall result, the
/// effective entropy at each significance level, the reliability, notes, a
/// bar per bit, the character- and bit-level test details and the export
/// buttons. `export_path` is the file the buttons write to.
pub fn show_bit_report(
    ui: &mut egui::Ui,
    report: &crate::seq_bits::Report,
    samples: &[Vec<u8>],
    export_path: &mut String,
) {
    use crate::seq_bits as sb;
    let heading = |ui: &mut Ui, text: &str| {
        ui.add_space(6.0);
        ui.label(
            egui::RichText::new(text)
                .strong()
                .size(13.0)
                .color(theme::ink()),
        );
    };
    ui.add_space(10.0);
    ui.label(
        egui::RichText::new("Overall result")
            .strong()
            .size(14.0)
            .color(theme::ink()),
    );
    hint(ui, &sb::summary(report));
    heading(ui, "Effective entropy");
    egui::Grid::new("seq_effective_entropy")
        .striped(crate::ui_prefs::striped())
        .num_columns(2)
        .spacing([24.0, 3.0])
        .show(ui, |ui| {
            ui.label(
                egui::RichText::new("Significance level")
                    .size(12.5)
                    .color(theme::ink_faint()),
            );
            ui.label(
                egui::RichText::new("Bits")
                    .size(12.5)
                    .color(theme::ink_faint()),
            );
            ui.end_row();
            for (label, bits) in sb::LEVEL_LABELS.iter().zip(report.overall) {
                ui.label(egui::RichText::new(*label).size(12.5).color(theme::ink()));
                ui.label(
                    egui::RichText::new(sb::decimal(bits))
                        .size(12.5)
                        .color(theme::ink_dim()),
                );
                ui.end_row();
            }
        });
    heading(ui, "Reliability");
    hint(ui, &sb::reliability_text(report));
    for note in sb::notes(report) {
        hint(ui, &note);
    }
    heading(ui, "Sample");
    hint(
        ui,
        &format!(
            "{} tokens, length {} to {} ({} padded), {} bits analysed per token.",
            report.samples, report.min_length, report.max_length, report.padded, report.total_bits
        ),
    );
    ui.add_space(6.0);
    ui.label(
        egui::RichText::new(
            "Bit-level significance (one bar per bit, bit 0 at the left; red is below 1%)",
        )
        .size(12.5)
        .color(theme::ink()),
    );
    // One bar per bit: height is the significance on a log scale from
    // 0.0001% (empty) to 100% (full).
    let sig = &report.bit_significance;
    let width = ui
        .available_width()
        .min(sig.len() as f32 * 6.0 + 2.0)
        .max(60.0);
    let (rect, _) = ui.allocate_exact_size(egui::vec2(width, 90.0), egui::Sense::hover());
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, 0.0, theme::chrome());
    let step = rect.width() / sig.len().max(1) as f32;
    for (i, &p) in sig.iter().enumerate() {
        let frac = ((p.max(1e-6).log10() + 6.0) / 6.0).clamp(0.0, 1.0) as f32;
        let x0 = rect.left() + i as f32 * step;
        let bar = egui::Rect::from_min_max(
            egui::pos2(x0 + 0.5, rect.bottom() - 2.0 - frac * (rect.height() - 4.0)),
            egui::pos2(x0 + step - 0.5, rect.bottom()),
        );
        painter.rect_filled(
            bar,
            0.0,
            if p >= 0.01 {
                crate::theme::good()
            } else {
                crate::theme::bad()
            },
        );
    }
    show_test_details(ui, report);
    ui.add_space(6.0);
    ui.horizontal(|ui| {
        crate::file_chooser::path_field(
            ui,
            "analysis_export",
            export_path,
            "file",
            290.0,
            crate::file_chooser::Mode::Save,
        );
        let ctx = ui.ctx().clone();
        let write = |what: &str, bytes: Vec<u8>, path: &str| {
            if path.trim().is_empty() {
                crate::feedback::toast(crate::feedback::Level::Warn, "Enter a file path first");
                return;
            }
            if !crate::export_guard::may_write(&ctx, &format!("sequencer-{what}"), path.trim()) {
                return;
            }
            // Tokens and analyses hold session material: private, atomic,
            // and never through a symlink (webprobe_core::util).
            match webprobe_core::util::write_private_atomic(
                std::path::Path::new(path.trim()),
                &bytes,
            ) {
                Ok(()) => crate::feedback::toast(
                    crate::feedback::Level::Success,
                    format!("{what} saved to {}", path.trim()),
                ),
                Err(e) => crate::feedback::toast(
                    crate::feedback::Level::Error,
                    format!("Could not save {what}: {e}"),
                ),
            }
        };
        if ui.button("Copy tokens").clicked() {
            ui.ctx()
                .copy_text(String::from_utf8_lossy(&sb::tokens_text(samples)).into_owned());
            crate::feedback::toast(
                crate::feedback::Level::Success,
                webprobe_core::util::plurals(format!("{} token(s) copied", samples.len())),
            );
        }
        if ui.button("Save tokens").clicked() {
            write("Tokens", sb::tokens_text(samples), export_path);
        }
        if ui.button("Export analysis (CSV)").clicked() {
            write("Analysis", sb::report_csv(report).into_bytes(), export_path);
        }
        if ui.button("Export analysis (JSON)").clicked() {
            write(
                "Analysis",
                sb::report_json(report).into_bytes(),
                export_path,
            );
        }
    });
}

/// One collapsible section per test: significance summary, FIPS passes and
/// the anomalies Burp lists (the first 100, with the total).
fn show_test_details(ui: &mut Ui, report: &crate::seq_bits::Report) {
    use crate::seq_bits as sb;
    let anomalies = |ui: &mut Ui, a: &sb::Anomalies| {
        for item in &a.items {
            hint(ui, item);
        }
        if a.total > a.items.len() {
            hint(ui, &format!("... {} more", a.total - a.items.len()));
        }
    };
    let lowest = |v: &[f64]| v.iter().copied().fold(1.0f64, f64::min);
    ui.add_space(6.0);
    egui::CollapsingHeader::new("Character-level analysis")
        .id_salt("seq_char_level")
        .show(ui, |ui| {
            if report.char_tests_skipped {
                hint(
                    ui,
                    "Not performed: the sample is too small for the character set.",
                );
            }
            for (name, test) in [
                ("Count analysis", &report.count),
                ("Transition analysis", &report.transitions),
            ] {
                let Some(t) = test else { continue };
                ui.label(egui::RichText::new(name).strong().size(12.5));
                egui::Grid::new(("seq_char_grid", name))
                    .striped(crate::ui_prefs::striped())
                    .num_columns(3)
                    .show(ui, |ui| {
                        for h in ["Position", "Characters", "Significance"] {
                            ui.label(egui::RichText::new(h).size(12.0).color(theme::ink_faint()));
                        }
                        ui.end_row();
                        for (j, p) in t.significance.iter().enumerate() {
                            ui.monospace(j.to_string());
                            ui.monospace(report.charset_sizes[j].to_string());
                            ui.monospace(number(*p));
                            ui.end_row();
                        }
                    });
                anomalies(ui, &t.anomalies);
            }
        });
    egui::CollapsingHeader::new("Bit-level analysis")
        .id_salt("seq_bit_level")
        .show(ui, |ui| {
            for (name, test) in [
                ("FIPS monobit test", &report.monobit),
                ("FIPS poker test", &report.poker),
                ("FIPS runs tests", &report.runs),
                ("FIPS long runs test", &report.long_run),
                ("Spectral tests", &report.spectral),
                ("Correlation test", &report.correlation),
            ] {
                let Some(t) = test else { continue };
                let mut line = format!(
                    "{name}: lowest significance {}",
                    number(lowest(&t.significance))
                );
                if let Some(pass) = &t.fips_pass {
                    line.push_str(&format!(
                        ", {} of {} bits pass FIPS 140-2",
                        pass.iter().filter(|p| **p).count(),
                        pass.len()
                    ));
                }
                ui.label(egui::RichText::new(line).size(12.5).color(theme::ink()));
                anomalies(ui, &t.anomalies);
            }
            if let Some(cz) = &report.compression {
                ui.label(
                    egui::RichText::new(format!(
                        "Compression test: highest ratio {}",
                        number(cz.ratio.iter().copied().fold(0.0f64, f64::max))
                    ))
                    .size(12.5)
                    .color(theme::ink()),
                );
                anomalies(ui, &cz.notes);
            }
        });
}
