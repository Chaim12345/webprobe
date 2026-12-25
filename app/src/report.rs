//! The "Report issues" options window. The report generators are engine
//! code (`webprobe_report::report`).

use crate::dialog::WindowExt as _;
use eframe::egui;

pub use webprobe_report::report::*;

use std::path::Path;
use std::sync::Arc;

use crate::scan::ScanIssue;
use webprobe_core::history::Which;

/// State of the report dialog.
#[derive(Clone, Debug, Default)]
pub struct ReportDialog {
    pub open: bool,
    pub options: ReportOptions,
    /// Issue ids chosen in the issues view (empty = report nothing).
    pub issue_ids: Vec<u64>,
    pub path: String,
    pub limit_req: String,
    pub limit_resp: String,
    pub status: String,
}

impl ReportDialog {
    /// Open the dialog for these issue ids.
    pub fn open_for(&mut self, ids: Vec<u64>) {
        self.issue_ids = ids;
        self.open = true;
        self.status.clear();
        if self.path.is_empty() {
            self.path = default_report_path(self.options.format);
        }
    }
}

/// `webprobe-report.html|xml` in the default folder for saves (#1702).
pub fn default_report_path(fmt: ReportFormat) -> String {
    crate::save_dir::default_path(&format!("webprobe-report.{}", fmt.extension()))
}

fn swap_extension(path: &str, fmt: ReportFormat) -> String {
    let ext = fmt.extension();
    let p = Path::new(path);
    match p.extension().and_then(|e| e.to_str()) {
        Some("html") | Some("htm") | Some("xml") | Some("sarif") => {
            p.with_extension(ext).display().to_string()
        }
        _ => path.to_string(),
    }
}

fn mode_radio(
    ui: &mut egui::Ui,
    mode: &mut MessageMode,
    limit: &mut String,
    noun: &str,
    xml: bool,
) {
    ui.radio_value(mode, MessageMode::Omit, format!("Do not include {noun}"));
    ui.add_enabled_ui(!xml, |ui| {
        ui.radio_value(mode, MessageMode::Extract, "Include relevant extract");
    });
    ui.radio_value(mode, MessageMode::Full, format!("Include full {noun}"));
    ui.horizontal(|ui| {
        ui.label("Limit to");
        ui.add(egui::TextEdit::singleline(limit).desired_width(70.0));
        ui.label("bytes");
    });
}

fn parse_limit(s: &str) -> Option<usize> {
    s.trim().parse::<usize>().ok().filter(|n| *n >= 1)
}

/// What writing a report came to: the texts it was written with, for the next
/// one, and the dialog's status line.
pub struct Written {
    kb: Arc<KnowledgeBase>,
    status: String,
}

fn write_report(
    shared: &crate::net::Shared,
    chosen: &[ScanIssue],
    kb: Option<Arc<KnowledgeBase>>,
    options: &ReportOptions,
    path: &str,
) -> Written {
    use crate::feedback::{Level, toast};
    let selected = select_issues(chosen, options);
    // As the headless report: what the crawler fetched counts too.
    let mut history = rows_named_by(&selected, &shared.crawl.items, Which::All);
    history.extend(rows_named_by(&selected, &shared.history, Which::Proxied));
    let kb = kb.unwrap_or_else(|| {
        let (kb, note) = KnowledgeBase::discover_checked();
        if let Some(note) = note {
            toast(Level::Warn, note);
        }
        Arc::new(kb)
    });
    let mut ris = build_report_issues(&selected, &history, &kb);
    let hidden = webprobe_report::mask_sensitive(shared, &mut ris);
    let status = match webprobe_report::write_file(&ris, options, crate::util::now_secs(), path) {
        Ok(bytes) => {
            crate::save_dir::remember(path);
            toast(Level::Success, format!("Report saved to {path}"));
            let mut status = webprobe_core::util::plurals(format!(
                "Wrote {} issue(s), {bytes} bytes, to {}",
                ris.len(),
                crate::save_dir::full_path(path)
            ));
            if let Some(note) = webprobe_report::masked_note(hidden) {
                status.push_str(&format!(". {note}"));
            }
            status
        }
        Err(e) => {
            let failed = format!("Could not write {path}: {e}");
            toast(Level::Error, failed.clone());
            failed
        }
    };
    Written { kb, status }
}

/// The report dialog window. Collects the chosen issues, their history
/// evidence and the knowledge base, renders and writes the file.
pub fn report_window(app: &mut crate::App, ctx: &egui::Context) {
    if !app.eng.report.open {
        return;
    }
    if let Some(written) = app.eng.report_job.take() {
        app.eng.kb = Some(written.kb);
        app.eng.report.status = written.status;
    }
    let writing = app.eng.report_job.is_running();
    let mut open = true;
    let mut generate = false;
    let n = app.eng.report.issue_ids.len();
    crate::dialog::window("Report issues")
        .resizable(true)
        .default_width(560.0)
        .default_pos(ctx.content_rect().center() - egui::vec2(280.0, 300.0))
        .show_dialog(ctx, &mut open, |ui| {
            let d = &mut app.eng.report;
            let o = &mut d.options;
            egui::ScrollArea::vertical()
                .max_height(560.0)
                .show(ui, |ui| {
                    ui.label(webprobe_core::util::plurals(format!(
                        "{n} issue(s) selected for the report."
                    )));
                    ui.separator();
                    ui.strong("Choose the format:");
                    let before = o.format;
                    ui.radio_value(&mut o.format, ReportFormat::Html, "Generate report (HTML)");
                    ui.radio_value(&mut o.format, ReportFormat::Xml, "Export issue data (XML)");
                    ui.radio_value(
                        &mut o.format,
                        ReportFormat::Sarif,
                        "Export for CI tools (SARIF)",
                    );
                    ui.add_enabled(
                        o.format == ReportFormat::Xml,
                        egui::Checkbox::new(&mut o.base64, "Base64-encode requests and responses"),
                    );
                    if o.format != before {
                        d.path = swap_extension(&d.path, o.format);
                    }
                    let xml = o.format == ReportFormat::Xml;
                    if xml {
                        // Zrac.ZX: XML has no "relevant extract".
                        if o.requests == MessageMode::Extract {
                            o.requests = MessageMode::Full;
                        }
                        if o.responses == MessageMode::Extract {
                            o.responses = MessageMode::Full;
                        }
                    }
                    ui.separator();
                    ui.add_enabled_ui(!xml, |ui| {
                        egui::Grid::new("report_layout")
                            .num_columns(2)
                            .show(ui, |ui| {
                                ui.label("Report title");
                                ui.text_edit_singleline(&mut o.title);
                                ui.end_row();
                                ui.label("Issue organization");
                                egui::ComboBox::from_id_salt("report_org")
                                    .selected_text(o.organization.label())
                                    .show_ui(ui, |ui| {
                                        for org in Organization::ALL {
                                            ui.selectable_value(
                                                &mut o.organization,
                                                org,
                                                org.label(),
                                            );
                                        }
                                    });
                                ui.end_row();
                                ui.label("Table of contents levels");
                                egui::ComboBox::from_id_salt("report_toc")
                                    .selected_text(o.toc_levels.to_string())
                                    .show_ui(ui, |ui| {
                                        for l in 1..=3u8 {
                                            ui.selectable_value(
                                                &mut o.toc_levels,
                                                l,
                                                l.to_string(),
                                            );
                                        }
                                    });
                                ui.end_row();
                            });
                        ui.checkbox(&mut o.summary_table, "Summary table");
                        ui.checkbox(&mut o.bar_chart, "Summary bar chart");
                    });
                    ui.separator();
                    ui.strong("Select the severities and confidences to include in the report.");
                    ui.horizontal(|ui| {
                        for (s, l) in SEVERITIES.iter().enumerate() {
                            ui.checkbox(&mut o.severities[s], *l);
                        }
                    });
                    ui.horizontal(|ui| {
                        for (c, l) in CONFIDENCES.iter().enumerate() {
                            ui.checkbox(&mut o.confidences[c], *l);
                        }
                    });
                    ui.checkbox(&mut o.include_false_positives, "Include false positives");
                    ui.separator();
                    ui.strong("Select the types of details to include in the report.");
                    ui.checkbox(&mut o.issue_background, "Issue background");
                    ui.checkbox(&mut o.remediation_background, "Remediation background");
                    ui.checkbox(&mut o.issue_detail, "Issue detail [where applicable]");
                    ui.checkbox(
                        &mut o.remediation_detail,
                        "Remediation detail [where applicable]",
                    );
                    ui.checkbox(&mut o.references, "References");
                    ui.checkbox(
                        &mut o.classifications,
                        "Vulnerability classifications [where applicable]",
                    );
                    ui.separator();
                    ui.columns(2, |cols| {
                        cols[0].strong("Requests");
                        mode_radio(
                            &mut cols[0],
                            &mut o.requests,
                            &mut d.limit_req,
                            "requests",
                            xml,
                        );
                        cols[1].strong("Responses");
                        mode_radio(
                            &mut cols[1],
                            &mut o.responses,
                            &mut d.limit_resp,
                            "responses",
                            xml,
                        );
                    });
                    o.request_limit = parse_limit(&d.limit_req);
                    o.response_limit = parse_limit(&d.limit_resp);
                    ui.separator();
                    ui.horizontal(|ui| {
                        ui.label("Save to");
                        crate::file_chooser::path_field(
                            ui,
                            "report_save",
                            &mut d.path,
                            "report.html",
                            390.0,
                            crate::file_chooser::Mode::Save,
                        );
                    });
                    ui.horizontal(|ui| {
                        generate = ui
                            .add_enabled(!writing, egui::Button::new("Save report"))
                            .clicked();
                        if writing {
                            ui.spinner();
                        }
                    });
                    if !d.status.is_empty() {
                        ui.label(
                            egui::RichText::new(&d.status)
                                .size(12.0)
                                .color(crate::theme::ink_dim()),
                        );
                    }
                });
        });
    if generate && crate::export_guard::may_write(ctx, "report", &app.eng.report.path) {
        let ids = app.eng.report.issue_ids.clone();
        let chosen: Vec<ScanIssue> = {
            let all = app.shared.issues.lock();
            let by_id: std::collections::HashMap<u64, &ScanIssue> =
                all.iter().map(|i| (i.id, i)).collect();
            ids.iter()
                .filter_map(|id| by_id.get(id).map(|i| (*i).clone()))
                .collect()
        };
        let (shared, kb) = (app.shared.clone(), app.eng.kb.clone());
        let (options, path) = (app.eng.report.options.clone(), app.eng.report.path.clone());
        app.eng.report.status = "Writing the report...".into();
        (app.eng.report_job).start(&app.shared, "report", move || {
            write_report(&shared, &chosen, kb, &options, &path)
        });
    }
    if !open {
        app.eng.report.open = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Switching the format renames the chosen file's extension, but only
    /// an extension the dialog itself put there.
    #[test]
    fn format_switch_renames_only_report_extensions() {
        assert_eq!(
            swap_extension("/tmp/r.html", ReportFormat::Xml),
            "/tmp/r.xml"
        );
        assert_eq!(
            swap_extension("/tmp/r.htm", ReportFormat::Xml),
            "/tmp/r.xml"
        );
        assert_eq!(
            swap_extension("/tmp/r.xml", ReportFormat::Html),
            "/tmp/r.html"
        );
        assert_eq!(
            swap_extension("/tmp/r.txt", ReportFormat::Xml),
            "/tmp/r.txt"
        );
        assert_eq!(
            swap_extension("/tmp/report", ReportFormat::Html),
            "/tmp/report"
        );
        assert!(default_report_path(ReportFormat::Xml).ends_with("webprobe-report.xml"));
    }

    /// "Limit to N bytes": a positive whole number, else no limit.
    #[test]
    fn message_limit_parses_positive_numbers_only() {
        assert_eq!(parse_limit(" 4096 "), Some(4096));
        assert_eq!(parse_limit("0"), None);
        assert_eq!(parse_limit("-5"), None);
        assert_eq!(parse_limit("lots"), None);
        assert_eq!(parse_limit(""), None);
    }
}
