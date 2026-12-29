// Issue detail view (Burp's Advisory / Request / Response tabs).
//
// Burp shows a selected issue as an advisory (severity, confidence, host,
// path, issue detail, background, remediation) plus one request and one
// response tab per piece of evidence. The evidence is the exchange the
// scanner stored on the issue when it confirmed it (scan::ScanEvidence).

use crate::view_menu::{ViewMenu, pane};
use std::sync::{Arc, OnceLock};

use eframe::egui::cache::{ComputerMut, FrameCache};
use eframe::egui::{self, RichText, Ui};

use crate::App;
use crate::report::KnowledgeBase;
use crate::scan::ScanIssue;
use crate::theme;

/// The issue definitions, read once: WebProbe's own and the user's set.
fn knowledge_base() -> &'static KnowledgeBase {
    static KB: OnceLock<KnowledgeBase> = OnceLock::new();
    KB.get_or_init(KnowledgeBase::discover)
}

/// Severity and confidence filter of the issue list (Burp's issue activity
/// filter bar). Everything is shown by default; false positives follow their
/// own switch because Burp files them under a separate severity.
#[derive(Clone, Debug, PartialEq)]
pub struct IssueFilter {
    /// High, Medium, Low, Information.
    pub severity: [bool; 4],
    /// Certain, Firm, Tentative.
    pub confidence: [bool; 3],
    pub false_positives: bool,
    /// How the list is arranged; not part of the filter proper.
    pub grouping: Grouping,
}

/// Burp's issue pane lists issues grouped by type ("SQL injection [3]"), each
/// group opening to its locations; the flat table is WebProbe's other view.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Grouping {
    #[default]
    None,
    IssueType,
    Host,
}

impl Grouping {
    pub const ALL: [Grouping; 3] = [Grouping::None, Grouping::IssueType, Grouping::Host];

    pub fn label(self) -> &'static str {
        match self {
            Grouping::None => "No grouping",
            Grouping::IssueType => "Issue type",
            Grouping::Host => "Host",
        }
    }
}

fn severity_rank(issue: &ScanIssue) -> usize {
    if issue.false_positive {
        return 4;
    }
    match issue.sev.to_ascii_lowercase().as_str() {
        "high" => 0,
        "medium" => 1,
        "low" => 2,
        _ => 3,
    }
}

/// Issues arranged into groups: the most severe group first, then by name;
/// inside a group the most severe issue first, then by host and path. With
/// `Grouping::None` there is one unnamed group in the given order. A host's
/// group is that of its origin (`origin_of`): two sites on one machine are two.
pub fn group_issues(
    issues: &[ScanIssue],
    grouping: Grouping,
    origin_of: impl Fn(&ScanIssue) -> Arc<str>,
) -> Vec<(String, Vec<ScanIssue>)> {
    if grouping == Grouping::None {
        return vec![(String::new(), issues.to_vec())];
    }
    let mut groups: Vec<(String, Vec<ScanIssue>)> = Vec::new();
    for issue in issues {
        let key = match grouping {
            Grouping::Host => origin_of(issue).to_string(),
            _ => issue.name.clone(),
        };
        match groups.iter_mut().find(|(k, _)| *k == key) {
            Some((_, v)) => v.push(issue.clone()),
            None => groups.push((key, vec![issue.clone()])),
        }
    }
    for (_, v) in &mut groups {
        v.sort_by_cached_key(|i| {
            let of_issue = (i.path.clone(), i.name.clone());
            (severity_rank(i), origin_of(i), of_issue)
        });
    }
    groups.sort_by(|a, b| {
        let worst = |v: &Vec<ScanIssue>| v.iter().map(severity_rank).min().unwrap_or(4);
        (worst(&a.1), &a.0).cmp(&(worst(&b.1), &b.0))
    });
    groups
}

/// What the issue context menu asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IssueAction {
    Report,
    SetSeverity(&'static str),
    SetConfidence(&'static str),
    ToggleFalsePositive,
    CopyUrl,
    Delete,
}

/// Burp's issue context menu (Target / Dashboard issue lists).
pub fn issue_menu(ui: &mut Ui, issue: &ScanIssue) -> Option<IssueAction> {
    let mut out = None;
    if ui.button("Report selected issues").clicked() {
        out = Some(IssueAction::Report);
    }
    ui.separator();
    ui.menu_button("Set severity", |ui| {
        for (label, sev) in [
            ("High", "high"),
            ("Medium", "medium"),
            ("Low", "low"),
            ("Information", "info"),
        ] {
            if ui.button(label).clicked() {
                out = Some(IssueAction::SetSeverity(sev));
            }
        }
    });
    ui.menu_button("Set confidence", |ui| {
        for c in CONFIDENCES {
            if ui.button(c).clicked() {
                out = Some(IssueAction::SetConfidence(c));
            }
        }
    });
    if ui
        .button(if issue.false_positive {
            "Unmark as false positive"
        } else {
            "Mark as false positive"
        })
        .clicked()
    {
        out = Some(IssueAction::ToggleFalsePositive);
    }
    ui.separator();
    if ui.button("Copy URL").clicked() {
        out = Some(IssueAction::CopyUrl);
    }
    if ui.button("Delete issue").clicked() {
        out = Some(IssueAction::Delete);
    }
    if out.is_some() {
        ui.close();
    }
    out
}

/// Apply a menu action to the shared issue list; returns the issues to
/// report for `Report`.
pub fn apply_issue_action(
    issues: &mut Vec<ScanIssue>,
    id: u64,
    action: &IssueAction,
) -> Option<Vec<u64>> {
    match action {
        IssueAction::Report => return Some(vec![id]),
        IssueAction::Delete => issues.retain(|i| i.id != id),
        IssueAction::SetSeverity(sev) => issues
            .iter_mut()
            .filter(|i| i.id == id)
            .for_each(|i| i.sev = sev.to_string()),
        IssueAction::SetConfidence(c) => issues
            .iter_mut()
            .filter(|i| i.id == id)
            .for_each(|i| i.confidence = c.to_string()),
        IssueAction::ToggleFalsePositive => issues
            .iter_mut()
            .filter(|i| i.id == id)
            .for_each(|i| i.false_positive = !i.false_positive),
        IssueAction::CopyUrl => {}
    }
    None
}

/// The grouped issue list: one collapsible header per group with its count,
/// coloured by the group's worst severity. Clicking a row selects the issue.
pub fn grouped_list(
    ui: &mut Ui,
    shared: &Arc<webprobe_core::net::Shared>,
    groups: &[(String, Vec<ScanIssue>)],
    grouping: Grouping,
    selected: &mut Option<u64>,
    origin_of: impl Fn(&ScanIssue) -> Arc<str>,
    severity: impl Fn(&ScanIssue) -> (String, egui::Color32),
) -> Option<(u64, IssueAction)> {
    let mut action = None;
    let row_height = ui.spacing().interact_size.y.max(19.0);
    for (key, members) in groups {
        let Some(first) = members.first() else {
            continue;
        };
        let header = RichText::new(format!("{key} [{}]", members.len()))
            .size(13.0)
            .color(severity(first).1);
        egui::CollapsingHeader::new(header)
            .id_salt(("issue-group", key))
            .default_open(members.len() <= 5)
            .show(ui, |ui| {
                for issue in members {
                    if crate::table::skip_hidden_row(ui, row_height) {
                        continue;
                    }
                    let (sev_label, sev_colour) = severity(issue);
                    let row = ui
                        .horizontal(|ui| {
                            let rr = egui::Rect::from_min_size(
                                ui.cursor().min,
                                egui::vec2(ui.available_width(), 19.0),
                            );
                            if *selected == Some(issue.id) {
                                ui.painter().rect_filled(rr, 0.0, theme::selection_bg());
                            }
                            ui.add_sized(
                                [86.0, 19.0],
                                egui::Label::new(
                                    RichText::new(sev_label.as_str())
                                        .size(12.5)
                                        .color(sev_colour),
                                )
                                .selectable(false),
                            );
                            ui.add_sized(
                                [74.0, 19.0],
                                egui::Label::new(
                                    RichText::new(&issue.confidence)
                                        .size(12.5)
                                        .color(theme::ink_dim()),
                                )
                                .selectable(false),
                            );
                            let where_ = match grouping {
                                Grouping::Host => format!("{}  {}", issue.name, issue.path),
                                _ => format!("{}{}", origin_of(issue), issue.path),
                            };
                            ui.add(
                                egui::Label::new(
                                    RichText::new(where_).size(12.5).color(theme::ink_dim()),
                                )
                                .selectable(false)
                                .truncate(),
                            );
                        })
                        .response
                        .interact(egui::Sense::click());
                    if row.clicked() {
                        *selected = Some(issue.id);
                    }
                    crate::table::note_row_in(ui, row.rect, || {
                        format!(
                            "{}\t{}\t{}\t{}{}",
                            issue.name,
                            sev_label,
                            issue.confidence,
                            origin_of(issue),
                            issue.path
                        )
                    });
                    row.context_menu(|ui| {
                        if let Some(a) = issue_menu(ui, issue) {
                            action = Some((issue.id, a));
                        }
                        crate::ext_menu::issue_submenu(ui, shared, issue, "Scanner");
                        ui.separator();
                        crate::table::copy_menu(ui);
                    });
                }
            });
    }
    action
}

impl Default for IssueFilter {
    fn default() -> Self {
        IssueFilter {
            severity: [true; 4],
            confidence: [true; 3],
            false_positives: true,
            grouping: Grouping::None,
        }
    }
}

pub const SEVERITIES: [&str; 4] = ["High", "Medium", "Low", "Information"];
pub const CONFIDENCES: [&str; 3] = ["Certain", "Firm", "Tentative"];

/// Room the "Group by" label and its combo need on one line (#381).
const GROUP_BY_WIDTH: f32 = 230.0;

impl IssueFilter {
    pub fn matches(&self, issue: &ScanIssue) -> bool {
        if issue.false_positive {
            return self.false_positives;
        }
        let sev = match issue.sev.to_ascii_lowercase().as_str() {
            "high" => 0,
            "medium" => 1,
            "low" => 2,
            _ => 3,
        };
        let conf = match issue.confidence.to_ascii_lowercase().as_str() {
            "certain" => 0,
            "firm" => 1,
            _ => 2,
        };
        self.severity[sev] && self.confidence[conf]
    }

    /// True when nothing is filtered out (the grouping does not filter).
    pub fn is_default(&self) -> bool {
        self.severity == [true; 4] && self.confidence == [true; 3] && self.false_positives
    }

    /// The row of checkboxes above the issue table.
    pub fn bar(&mut self, ui: &mut Ui) {
        // Wraps when narrow (#381); "Group by" and its combo stay together.
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new("Severity")
                    .size(12.0)
                    .color(theme::ink_faint()),
            );
            for (i, name) in SEVERITIES.iter().enumerate() {
                ui.checkbox(&mut self.severity[i], *name);
            }
            ui.add_space(10.0);
            ui.label(
                RichText::new("Confidence")
                    .size(12.0)
                    .color(theme::ink_faint()),
            );
            for (i, name) in CONFIDENCES.iter().enumerate() {
                ui.checkbox(&mut self.confidence[i], *name);
            }
            ui.add_space(10.0);
            ui.checkbox(&mut self.false_positives, "False positives");
            ui.add_space(10.0);
            // Room left on this line (available_width is the whole wrapped
            // area's).
            if ui.max_rect().right() - ui.cursor().left() < GROUP_BY_WIDTH {
                ui.end_row();
            }
            ui.label(
                RichText::new("Group by")
                    .size(12.0)
                    .color(theme::ink_faint()),
            );
            egui::ComboBox::from_id_salt("issue-grouping")
                .selected_text(self.grouping.label())
                .show_ui(ui, |ui| {
                    for g in Grouping::ALL {
                        ui.selectable_value(&mut self.grouping, g, g.label());
                    }
                });
        });
    }
}

/// Tab labels for an issue with `evidence` request/response pairs: Burp
/// numbers them only when there is more than one.
pub fn tab_labels(evidence: usize) -> Vec<String> {
    let mut labels = vec!["Advisory".to_string()];
    for i in 0..evidence {
        if evidence == 1 {
            labels.push("Request".to_string());
            labels.push("Response".to_string());
        } else {
            labels.push(format!("Request {}", i + 1));
            labels.push(format!("Response {}", i + 1));
        }
    }
    labels
}

/// The tabs to draw, each with the tab index it opens. Collapsed, a piece of
/// evidence is one tab until it is the one shown.
fn shown_tabs(evidence: usize, open: usize, expanded: bool) -> Vec<(String, usize)> {
    let open = tab_target(open).map(|(n, _)| n);
    let mut tabs = Vec::new();
    for (i, label) in tab_labels(evidence).into_iter().enumerate() {
        match tab_target(i) {
            Some((n, response)) if !expanded && open != Some(n) => {
                if !response {
                    tabs.push((format!("Evidence {}", n + 1), i));
                }
            }
            _ => tabs.push((label, i)),
        }
    }
    tabs
}

/// Which evidence item and which side a tab index shows (`None` = Advisory).
pub fn tab_target(tab: usize) -> Option<(usize, bool)> {
    let t = tab.checked_sub(1)?;
    Some((t / 2, t % 2 == 1))
}

/// Plain text of a knowledge-base HTML fragment, without control characters:
/// a fragment can come from a file that is not to be trusted.
pub fn advisory_text(html: &str) -> String {
    let text = html2text::from_read(html.as_bytes(), 110)
        .unwrap_or_else(|e| format!("This text cannot be shown: {e}"));
    text.trim_end()
        .chars()
        .filter(|c| !c.is_control() || matches!(c, '\n' | '\t'))
        .collect()
}

/// The issue detail as plain text. Scanner details follow Burp and carry
/// inline markup (`<b>q</b> parameter`); details without closing tags are
/// already plain and are shown as they are.
pub fn detail_text(detail: &str) -> String {
    // "&lt;" and "&gt;" are what sanitize_issue_html leaves of a tag it
    // refused (#980): decode them instead of showing the entity spelling.
    if detail.contains("</")
        || detail.contains("<br")
        || detail.contains("&lt;")
        || detail.contains("&gt;")
    {
        advisory_text(detail)
    } else {
        detail.to_string()
    }
}

/// One row of Target > Issues (#955), Burp's issue definitions browser.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DefinitionRow {
    pub name: String,
    pub severity: String,
    pub type_index: u64,
}

/// Burp writes a type index as eight hex digits: 0x00100100.
pub fn type_index_text(t: u64) -> String {
    format!("0x{t:08x}")
}

/// The knowledge base's definitions sorted by name, keeping those whose name
/// or type index contains `filter` (case-insensitive).
pub fn definition_rows(kb: &KnowledgeBase, filter: &str) -> Vec<DefinitionRow> {
    let f = filter.trim().to_lowercase();
    let mut rows: Vec<DefinitionRow> = kb
        .entries
        .values()
        .filter(|e| {
            f.is_empty()
                || e.name.to_lowercase().contains(&f)
                || type_index_text(e.type_index).contains(&f)
        })
        .map(|e| DefinitionRow {
            name: e.name.clone(),
            severity: e.typical_severity.clone().unwrap_or_default(),
            type_index: e.type_index,
        })
        .collect();
    rows.sort_by_key(|r| r.name.to_lowercase());
    rows
}

/// Target > Issues: Burp's issue definitions (Name, Typical severity, Type
/// index) with the selected definition's description, remediation and
/// references below (#955).
pub fn issue_definitions(app: &mut App, ui: &mut Ui) {
    let kb = knowledge_base();
    ui.horizontal(|ui| {
        ui.label(
            RichText::new("Issue definitions")
                .strong()
                .size(14.0)
                .color(theme::ink()),
        );
        ui.add_space(12.0);
        ui.add(
            egui::TextEdit::singleline(&mut app.target.defs_filter)
                .hint_text("Filter by name or type index")
                .desired_width(260.0),
        );
    });
    ui.add_space(4.0);
    let filter = app.target.defs_filter.clone();
    let rows =
        (app.target.defs_rows).rows_for(filter, || definition_rows(kb, &app.target.defs_filter));
    let list_h = (ui.available_height() * 0.45).max(120.0);
    egui::ScrollArea::vertical()
        .id_salt("issue_definitions_list")
        .max_height(list_h)
        .auto_shrink([false, true])
        .show(ui, |ui| {
            egui::Grid::new("issue_definitions_grid")
                .num_columns(3)
                .striped(crate::ui_prefs::striped())
                .spacing([18.0, 3.0])
                .show(ui, |ui| {
                    for h in ["Name", "Typical severity", "Type index"] {
                        ui.label(RichText::new(h).strong().size(12.5).color(theme::ink()));
                    }
                    ui.end_row();
                    for r in rows.iter() {
                        let sel = app.target.defs_sel == Some(r.type_index);
                        if ui.selectable_label(sel, &r.name).clicked() {
                            app.target.defs_sel = Some(r.type_index);
                        }
                        ui.label(RichText::new(&r.severity).size(12.5));
                        ui.label(
                            RichText::new(type_index_text(r.type_index))
                                .size(12.5)
                                .monospace(),
                        );
                        ui.end_row();
                    }
                });
        });
    ui.separator();
    let Some(entry) = app
        .target
        .defs_sel
        .and_then(|t| kb.entries.values().find(|e| e.type_index == t))
    else {
        ui.label(
            RichText::new("Select an issue definition to see its description.")
                .size(12.5)
                .color(theme::ink_dim()),
        );
        return;
    };
    egui::ScrollArea::vertical()
        .id_salt("issue_definition_detail")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.label(
                RichText::new(&entry.name)
                    .strong()
                    .size(15.0)
                    .color(theme::ink()),
            );
            let _ = open_in_browser(ui, entry);
            html_section(ui, "Description", entry.background.as_deref());
            html_section(ui, "Remediation", entry.remediation.as_deref());
            html_section(ui, "References", entry.references.as_deref());
            let classifications = entry.classifications.as_deref();
            html_section(ui, "Vulnerability classifications", classifications);
        });
}

/// The page a definition points to: the first web link of its references.
/// None when it has none; other schemes are never handed to the system.
pub fn reference_url(entry: &crate::report::KbEntry) -> Option<String> {
    entry
        .references
        .as_deref()?
        .split("href=")
        .skip(1)
        .find_map(|rest| {
            let quote = rest.chars().next().filter(|c| matches!(c, '"' | '\''))?;
            let url = rest[1..].split(quote).next()?.replace("&amp;", "&");
            (url.starts_with("https://") || url.starts_with("http://")).then_some(url)
        })
}

/// Burp's "Open in browser" under a definition: its reference page in the
/// system browser.
fn open_in_browser(ui: &mut Ui, entry: &crate::report::KbEntry) -> egui::Response {
    let url = reference_url(entry);
    let button = ui.add_enabled(url.is_some(), egui::Button::new("Open in browser"));
    match url {
        Some(url) => {
            let button = button.on_hover_text(url.as_str());
            if button.clicked() {
                ui.ctx().open_url(egui::OpenUrl::new_tab(url));
            }
            button
        }
        None => button.on_disabled_hover_text("This definition has no reference link."),
    }
}

/// The text of an HTML fragment, worked out when it is first shown; egui
/// keeps it for as long as a view shows it.
#[derive(Default)]
struct Shown;

impl ComputerMut<(&str, bool), Arc<str>> for Shown {
    fn compute(&mut self, (html, detail): (&str, bool)) -> Arc<str> {
        if detail {
            detail_text(html).into()
        } else {
            advisory_text(html).into()
        }
    }
}

/// [`detail_text`] of an issue's detail, or [`advisory_text`] of a part of a
/// definition.
fn shown(ui: &Ui, html: &str, detail: bool) -> Arc<str> {
    type Cache = FrameCache<Arc<str>, Shown>;
    ui.memory_mut(|m| m.caches.cache::<Cache>().get((html, detail)).clone())
}

/// A section of a definition: a fragment of HTML it may have.
fn html_section(ui: &mut Ui, title: &str, html: Option<&str>) {
    if let Some(html) = html {
        let text = shown(ui, html, false);
        section(ui, title, &text);
    }
}

fn section(ui: &mut Ui, title: &str, body: &str) {
    if body.trim().is_empty() {
        return;
    }
    ui.add_space(8.0);
    ui.label(RichText::new(title).strong().size(13.5).color(theme::ink()));
    ui.add_space(2.0);
    ui.label(RichText::new(body).size(12.5).color(theme::ink_dim()));
}

/// Draw the detail of `issue` in the remaining space. Returns true when the
/// user pressed the false-positive button.
pub fn issue_detail(
    app: &mut App,
    ui: &mut Ui,
    issue: &ScanIssue,
    sev_label: &str,
    sev_colour: egui::Color32,
) -> bool {
    let mut toggle_fp = false;
    let evidence = issue.evidence.len();
    if app.detail.issue_tab > 2 * evidence {
        app.detail.issue_tab = 0;
    }
    let expanded = crate::ui_prefs::with(|p| p.evidence_tabs).expanded(evidence);
    let tabs = shown_tabs(evidence, app.detail.issue_tab, expanded);
    let refs: Vec<&str> = tabs.iter().map(|t| t.0.as_str()).collect();
    let at = tabs.iter().position(|t| t.1 == app.detail.issue_tab);
    if let Some(i) = crate::msgpane::sub_tabs(ui, &refs, at.unwrap_or(0)) {
        app.detail.issue_tab = tabs[i].1;
    }
    let h = ui.available_height().max(120.0);
    match tab_target(app.detail.issue_tab) {
        None => {
            egui::ScrollArea::vertical()
                .id_salt("issue_advisory")
                .max_height(h)
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(&issue.name)
                            .strong()
                            .size(16.0)
                            .color(theme::ink()),
                    );
                    ui.add_space(4.0);
                    egui::Grid::new("issue_advisory_facts")
                        .num_columns(2)
                        .spacing([18.0, 3.0])
                        .show(ui, |ui| {
                            let key = |ui: &mut Ui, k: &str| {
                                ui.label(RichText::new(k).size(12.5).color(theme::ink_faint()));
                            };
                            key(ui, "Severity:");
                            ui.label(
                                RichText::new(sev_label)
                                    .strong()
                                    .size(12.5)
                                    .color(sev_colour),
                            );
                            ui.end_row();
                            key(ui, "Confidence:");
                            ui.label(
                                RichText::new(&issue.confidence)
                                    .size(12.5)
                                    .color(theme::ink()),
                            );
                            ui.end_row();
                            key(ui, "Host:");
                            let mut origins = app.detail.issue_origins.borrow_mut();
                            let origin = origins.of(&app.shared, issue);
                            ui.label(RichText::new(&*origin).size(12.5).color(theme::ink()));
                            ui.end_row();
                            key(ui, "Path:");
                            ui.label(RichText::new(&issue.path).size(12.5).color(theme::ink()));
                            ui.end_row();
                        });
                    // burp.Ziiz.ZN marks an issue the user raised by hand.
                    let manual = crate::scan::is_manual_issue(issue);
                    if manual {
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new("Note: This issue was generated manually.")
                                .size(12.5)
                                .color(theme::ink_dim()),
                        );
                    }
                    let detail = shown(ui, &issue.detail, true);
                    section(ui, "Issue detail", &detail);
                    // A manual issue carries the user's name: its background is
                    // that of its type (Burp's issue definition for
                    // MANUALLY_GENERATED).
                    let kb = if manual {
                        knowledge_base().lookup(crate::scan::MANUAL_ISSUE_TYPE)
                    } else {
                        knowledge_base().lookup(&issue.name)
                    };
                    if let Some(kb) = kb {
                        html_section(ui, "Issue background", kb.background.as_deref());
                        html_section(ui, "Issue remediation", kb.remediation.as_deref());
                        html_section(ui, "References", kb.references.as_deref());
                        let classifications = kb.classifications.as_deref();
                        html_section(ui, "Vulnerability classifications", classifications);
                    }
                    ui.add_space(8.0);
                    crate::clickbandit_ui::issue_button(app, ui, issue);
                    // Burp's False positive classification (build 52685, burp.Ze1r line 12).
                    if ui
                        .button(if issue.false_positive {
                            "Unmark false positive"
                        } else {
                            "Mark as false positive"
                        })
                        .clicked()
                    {
                        toggle_fp = true;
                    }
                    ui.add_space(6.0);
                });
        }
        Some((n, is_response)) => {
            let ev = issue.evidence.get(n);
            let bytes: Option<&[u8]> = match (ev, is_response) {
                (Some(e), false) => Some(&e.request[..]),
                (Some(e), true) => e.response.as_deref(),
                (None, _) => None,
            };
            let id = if is_response {
                "issue_resp"
            } else {
                "issue_req"
            };
            // #1398: the evidence's highlights (a manual issue's editor
            // selection), painted where the pane shows the stored bytes.
            app.detail.issue_pane.marks = match (ev, is_response) {
                (Some(e), false) => e.request_marks.clone(),
                (Some(e), true) => e.response_marks.clone(),
                (None, _) => Vec::new(),
            };
            let menu = ev.map(|_| {
                let shared = app.shared.clone();
                ViewMenu::new(app, "Scanner", move || {
                    webprobe_core::search::evidence_entry(&shared, issue, n).unwrap_or_default()
                })
            });
            let has_response = ev.is_some_and(|e| e.response.is_some());
            let st = &mut app.detail.issue_pane;
            pane(
                menu.as_ref(),
                ui,
                id,
                bytes,
                st,
                is_response,
                h,
                has_response,
            );
            if let Some(menu) = menu {
                menu.finish(app, ui.ctx());
            }
        }
    }
    toggle_fp
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #955: the definitions list is sorted by name and filters on the name
    /// or the hex type index.
    #[test]
    fn definition_rows_sort_and_filter() {
        let mut kb = KnowledgeBase::default();
        for (name, t, sev) in [
            ("SQL injection", 0x0010_0200, "High"),
            ("Cookie without HttpOnly flag set", 0x0050_0600, "Low"),
        ] {
            kb.entries.insert(
                name.to_lowercase(),
                crate::report::KbEntry {
                    type_index: t,
                    name: name.into(),
                    typical_severity: Some(sev.into()),
                    ..Default::default()
                },
            );
        }
        let all = definition_rows(&kb, "");
        assert_eq!(
            all.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(),
            ["Cookie without HttpOnly flag set", "SQL injection"]
        );
        assert_eq!(all[1].severity, "High");
        assert_eq!(type_index_text(0x0010_0200), "0x00100200");
        assert_eq!(definition_rows(&kb, "sql").len(), 1);
        assert_eq!(
            definition_rows(&kb, "00500600")[0].name,
            "Cookie without HttpOnly flag set"
        );
    }

    #[test]
    fn open_in_browser_opens_the_first_web_link_of_the_definition() {
        let entry = crate::report::KbEntry {
            references: Some(
                "<ul><li><a href=\"javascript:x()\">no</a></li>\
                 <li><a href='https://docs.test/a?x=1&amp;y=2'>first</a></li>\
                 <li><a href=\"https://docs.test/b\">second</a></li></ul>"
                    .into(),
            ),
            ..Default::default()
        };
        assert_eq!(
            reference_url(&entry).as_deref(),
            Some("https://docs.test/a?x=1&y=2")
        );

        let ctx = egui::Context::default();
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(400.0, 200.0));
        let frame = |events: Vec<egui::Event>| {
            let raw = egui::RawInput {
                screen_rect: Some(screen),
                events,
                ..Default::default()
            };
            let mut at = egui::Pos2::ZERO;
            let out = ctx.run_ui(raw, |ui| {
                egui::CentralPanel::default().show(ui, |ui| {
                    at = open_in_browser(ui, &entry).rect.center();
                });
            });
            let opened: Vec<String> = out
                .platform_output
                .commands
                .iter()
                .filter_map(|c| match c {
                    egui::OutputCommand::OpenUrl(open) => Some(open.url.clone()),
                    _ => None,
                })
                .collect();
            out.drop_without_applying_deltas();
            (at, opened)
        };
        frame(Vec::new());
        let (at, _) = frame(Vec::new());
        frame(vec![egui::Event::PointerMoved(at)]);
        let press = |pressed| egui::Event::PointerButton {
            pos: at,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: Default::default(),
        };
        let mut opened = frame(vec![press(true)]).1;
        opened.extend(frame(vec![press(false)]).1);
        assert_eq!(opened, ["https://docs.test/a?x=1&y=2"]);
    }

    #[test]
    fn open_in_browser_is_disabled_without_a_reference_link() {
        for (references, enabled) in [
            (None, false),
            (Some("<p>plain text</p>"), false),
            (Some("<a href='https://docs.test/a'>a</a>"), true),
        ] {
            let entry = crate::report::KbEntry {
                references: references.map(str::to_string),
                ..Default::default()
            };
            let mut shown = None;
            egui::Context::default()
                .run_ui(egui::RawInput::default(), |ui| {
                    shown = Some(open_in_browser(ui, &entry).enabled());
                })
                .drop_without_applying_deltas();
            assert_eq!(shown, Some(enabled), "{references:?}");
        }
    }

    #[test]
    fn a_definition_without_a_web_link_has_nothing_to_open() {
        let entry = |references: Option<&str>| crate::report::KbEntry {
            references: references.map(str::to_string),
            ..Default::default()
        };
        assert_eq!(reference_url(&entry(None)), None);
        assert_eq!(reference_url(&entry(Some("<p>plain text</p>"))), None);
        assert_eq!(
            reference_url(&entry(Some("<a href=\"file:///etc/x\">x</a>"))),
            None
        );
    }

    #[test]
    fn issue_actions_edit_the_list() {
        let mk = |id, sev: &str| ScanIssue {
            base_url: None,
            id,
            sev: sev.into(),
            name: "X".into(),
            host: "h".into(),
            path: "/".into(),
            detail: String::new(),
            false_positive: false,
            confidence: "Firm".into(),
            ts: 0,
            type_id: 0,
            evidence: Vec::new(),
            ident: String::new(),
            insertion_point: String::new(),
        };
        let mut v = vec![mk(1, "high"), mk(2, "low")];
        apply_issue_action(&mut v, 2, &IssueAction::SetSeverity("medium"));
        apply_issue_action(&mut v, 2, &IssueAction::SetConfidence("Certain"));
        apply_issue_action(&mut v, 2, &IssueAction::ToggleFalsePositive);
        assert_eq!(
            (
                v[1].sev.as_str(),
                v[1].confidence.as_str(),
                v[1].false_positive
            ),
            ("medium", "Certain", true)
        );
        assert_eq!(
            apply_issue_action(&mut v, 1, &IssueAction::Report),
            Some(vec![1])
        );
        apply_issue_action(&mut v, 1, &IssueAction::Delete);
        assert_eq!(v.iter().map(|i| i.id).collect::<Vec<_>>(), [2]);
    }

    #[test]
    fn filter_selects_by_severity_confidence_and_false_positive() {
        let mk = |sev: &str, conf: &str, fp: bool| ScanIssue {
            sev: sev.into(),
            confidence: conf.into(),
            false_positive: fp,
            ..Default::default()
        };
        let mut f = IssueFilter::default();
        assert!(f.is_default());
        assert!(
            f.matches(&mk("high", "Certain", false))
                && f.matches(&mk("info", "Tentative", false))
                && f.matches(&mk("low", "Firm", true))
        );
        f.severity[3] = false; // hide Information
        assert!(!f.matches(&mk("info", "Certain", false)));
        assert!(f.matches(&mk("high", "Certain", false)));
        f.confidence[2] = false; // hide Tentative
        assert!(!f.matches(&mk("high", "Tentative", false)));
        assert!(f.matches(&mk("high", "Firm", false)));
        // A false positive is governed only by its own switch.
        assert!(f.matches(&mk("info", "Tentative", true)));
        f.false_positives = false;
        assert!(!f.matches(&mk("high", "Certain", true)));
        assert!(!f.is_default());
    }

    #[test]
    fn groups_put_the_most_severe_first_and_count_members() {
        let mk = |id: u64, sev: &str, name: &str, host: &str, path: &str| ScanIssue {
            id,
            sev: sev.into(),
            name: name.into(),
            host: host.into(),
            path: path.into(),
            confidence: "Firm".into(),
            ..Default::default()
        };
        let issues = vec![
            mk(
                1,
                "info",
                "Input returned in response (reflected)",
                "a.test",
                "/s",
            ),
            mk(2, "high", "SQL injection", "b.test", "/z"),
            mk(3, "low", "Unencrypted communications", "a.test", "/"),
            mk(4, "high", "SQL injection", "a.test", "/item"),
            mk(
                5,
                "info",
                "Input returned in response (reflected)",
                "a.test",
                "/a",
            ),
        ];
        let host_of = |i: &ScanIssue| Arc::from(i.host.as_str());
        let by_type = group_issues(&issues, Grouping::IssueType, host_of);
        let shape: Vec<(&str, Vec<u64>)> = by_type
            .iter()
            .map(|(k, v)| (k.as_str(), v.iter().map(|i| i.id).collect()))
            .collect();
        assert_eq!(
            shape,
            vec![
                ("SQL injection", vec![4, 2]), // a.test before b.test
                ("Unencrypted communications", vec![3]),
                ("Input returned in response (reflected)", vec![5, 1]), // /a before /s
            ]
        );
        let by_host = group_issues(&issues, Grouping::Host, host_of);
        assert_eq!(
            by_host
                .iter()
                .map(|(k, v)| (k.as_str(), v.len()))
                .collect::<Vec<_>>(),
            vec![("a.test", 4), ("b.test", 1)]
        );
        // Inside a host the high issue leads.
        assert_eq!(by_host[0].1[0].id, 4);
        // No grouping keeps the caller's order in one group.
        let flat = group_issues(&issues, Grouping::None, host_of);
        assert_eq!(flat.len(), 1);
        assert_eq!(
            flat[0].1.iter().map(|i| i.id).collect::<Vec<_>>(),
            vec![1, 2, 3, 4, 5]
        );
        // Two sites on one machine are two groups.
        let by_port = |i: &ScanIssue| Arc::from(format!("http://{}:{}", i.host, 8000 + i.id % 2));
        let sites = group_issues(&issues, Grouping::Host, by_port);
        let named: Vec<(&str, usize)> = sites.iter().map(|(k, v)| (k.as_str(), v.len())).collect();
        assert_eq!(
            named,
            [
                ("http://a.test:8000", 1),
                ("http://b.test:8000", 1),
                ("http://a.test:8001", 3),
            ]
        );
    }

    #[test]
    fn tabs_follow_burps_numbering() {
        assert_eq!(tab_labels(0), ["Advisory"]);
        assert_eq!(tab_labels(1), ["Advisory", "Request", "Response"]);
        assert_eq!(
            tab_labels(2),
            [
                "Advisory",
                "Request 1",
                "Response 1",
                "Request 2",
                "Response 2"
            ]
        );
        let shown = |open, expanded| shown_tabs(3, open, expanded);
        assert_eq!(shown(0, true).len(), 7);
        let names = |open| -> Vec<String> { shown(open, false).into_iter().map(|t| t.0).collect() };
        assert_eq!(
            names(0),
            ["Advisory", "Evidence 1", "Evidence 2", "Evidence 3"]
        );
        assert_eq!(
            names(4),
            [
                "Advisory",
                "Evidence 1",
                "Request 2",
                "Response 2",
                "Evidence 3"
            ]
        );
        assert_eq!(shown(4, false)[4].1, 5, "opens the third request");
        assert_eq!(tab_target(0), None);
        assert_eq!(tab_target(1), Some((0, false)));
        assert_eq!(tab_target(2), Some((0, true)));
        assert_eq!(tab_target(3), Some((1, false)));
        assert_eq!(tab_target(4), Some((1, true)));
    }

    #[test]
    fn detail_markup_is_rendered_and_plain_details_are_untouched() {
        let d = detail_text("The <b>q</b> parameter appears to be vulnerable.");
        assert!(
            d.contains("q") && d.contains("parameter appears") && !d.contains("<b>"),
            "{d}"
        );
        // No closing tag: plain text, kept byte for byte (a literal '<' stays).
        assert_eq!(
            detail_text("Length 5 < 10 for header X"),
            "Length 5 < 10 for header X"
        );
    }

    #[test]
    fn advisory_text_drops_markup_and_keeps_the_words() {
        let text = advisory_text(
            "<p>SQL injection arises when <b>user-controllable</b> data is used.</p><ul><li>First</li><li>Second</li></ul>",
        );
        assert!(text.contains("SQL injection arises when"), "{text}");
        assert!(text.contains("user-controllable"), "{text}");
        assert!(text.contains("First") && text.contains("Second"), "{text}");
        assert!(!text.contains("<p>") && !text.contains("<li>"), "{text}");
    }

    /// #2377: also from a link, whose address html2text writes out.
    #[test]
    fn advisory_text_has_no_control_characters() {
        let text = advisory_text(
            "<p>a\u{1b}[31mb</p><pre>one\ntwo&#27;[2J</pre><a href=\"http://x/\u{1b}]0;t\u{7}\">c</a>",
        );
        assert!(text.contains("one\ntwo") && text.contains('c'), "{text:?}");
        assert!(
            !text.chars().any(|c| c.is_control() && c != '\n'),
            "{text:?}"
        );
    }

    #[test]
    fn detail_text_decodes_the_tags_the_sanitizer_encoded() {
        let text = detail_text("a &lt;script&gt;x()&lt;/script&gt; b");
        assert_eq!(text, "a <script>x()</script> b");
    }
}
