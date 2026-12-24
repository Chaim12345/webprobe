//! Issues the user raises by hand: the "Record an issue" submenu of
//! WebProbe's message editors, the "Create an issue" dialog and the "Add to
//! an issue" picker.
//!
//! Ported from the reference build:
//! - burp.Zgmp.getContextMenuItems puts a "Record an issue" submenu after
//!   "Open response in browser" and before "Request in browser", with
//!   "Create an issue" (burp.Zipf.MANUALLY_CREATE_ISSUE, 133392) and "Add to
//!   manually created issue" (ADD_TO_MANUALLY_CREATED_ISSUE, 133397). It is
//!   offered when the editor's message has a request and a response.
//! - burp.Zudh.Zu handles both: the dialog gets the message's service and the
//!   request-line target (burp.Zudh.Zc); nothing opens when the request line
//!   has no target.
//! - burp.Zgwg (dialog) and burp.Zr7j (its fields, defaults and validation),
//!   burp.Zsl_ (the "Invalid: ..." line and the button state), burp.Zp_6
//!   (the issue it records).
//! - burp.Zgwd / burp.Zr7e (the picker), burp.Zxwl (its columns), burp.Zm81
//!   (the manual issues it lists) and burp.Zchl (what "Add to issue" does).
//!
//! The engine side (issue construction, validation, appending evidence) is
//! in webprobe-core's scan::issue_types.

use crate::dialog::WindowExt as _;
use eframe::egui::{self, RichText, Ui};

use crate::scan::{self, ManualIssueForm};
use crate::theme;

/// The message a dialog was opened on.
#[derive(Clone, Debug, Default)]
pub(crate) struct Message {
    request: Vec<u8>,
    pub(crate) response: Option<Vec<u8>>,
    /// The part of the request selected in the editor the menu came from,
    /// as byte ranges into `request`: it becomes the evidence's highlight
    /// (#1334).
    pub(crate) request_marks: Vec<(usize, usize)>,
}

/// "Create an issue" (burp.Zgwg).
#[derive(Clone, Debug, Default)]
pub(crate) struct CreateDialog {
    form: ManualIssueForm,
    /// The messages it was opened on: one for a single row, one per row for
    /// a multi-row selection (#1333).
    pub(crate) messages: Vec<Message>,
    /// Burp validates on the first edit of the name, service or path
    /// (burp.Zr7j adds its document listener to those three, after setting
    /// the defaults): until then the button is disabled and no error shows.
    edited: bool,
    /// Focus the Name field on the first frame (burp.Zr7j lambda$new$0).
    focus_name: bool,
}

/// "Add to an issue" (burp.Zgwd).
#[derive(Clone, Debug, Default)]
struct AddDialog {
    messages: Vec<Message>,
    /// The search box over the manual-issues table (Burp's docs: "Use the
    /// search box to find the manually created issue").
    filter: String,
    /// The selected manual issue (burp.Zr7e.Zr takes the first selected row).
    selected: Option<u64>,
    /// Burp enables "Add to issue" on the first selection and never disables
    /// it again (burp.Zr7e lambda$new$1).
    enabled: bool,
}

/// Both dialogs; one field of the engagement state.
#[derive(Clone, Debug, Default)]
pub struct State {
    pub(crate) create: Option<CreateDialog>,
    add: Option<AddDialog>,
}

/// The item picked in the "Record an issue" submenu.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pick {
    Create,
    AddTo,
}

/// Burp's "Record an issue" submenu (burp.Zgmp, Pro labels). Drawn only for
/// a message with a request and a response.
pub fn record_menu(ui: &mut Ui, has_request: bool, has_response: bool) -> Option<Pick> {
    if !(has_request && has_response) {
        return None;
    }
    let mut out = None;
    ui.menu_button(RichText::new("Record an issue").size(13.0), |ui| {
        ui.set_min_width(220.0);
        // Burp 2026.11.3's wording (qa/ui-gap-2026-12-22); 2026.7.3 had
        // "Create an issue" and "Add to manually created issue".
        for (label, pick) in [
            ("Create a new issue", Pick::Create),
            ("Add to existing issue", Pick::AddTo),
        ] {
            if ui
                .add(
                    egui::Button::new(RichText::new(label).size(13.0))
                        .wrap_mode(egui::TextWrapMode::Extend),
                )
                .clicked()
            {
                out = Some(pick);
                ui.close();
            }
        }
    });
    out
}

impl State {
    /// Whether "Add to an issue" is open.
    #[cfg(test)]
    pub(crate) fn add_is_open(&self) -> bool {
        self.add.is_some()
    }

    /// Open the dialog `pick` for a message (burp.Zudh.Zu, cases 133392 and
    /// 133397). Returns false, and opens nothing, when the request line has
    /// no target (Burp's Zudh.Zc returns null and the action does nothing).
    pub fn open(
        &mut self,
        pick: Pick,
        host: &str,
        port: u16,
        https: bool,
        request: &[u8],
        response: Option<&[u8]>,
    ) -> bool {
        self.open_multi(pick, host, port, https, &[(request, response)])
    }

    /// `open` for a multi-row selection (#1333, Burp's docs: "One or more
    /// rows in Proxy > HTTP history or Target > Site map"). The first
    /// message's request prefills the dialog (docs: "Burp populates the HTTP
    /// service and path from the first selected request"); every message is
    /// attached as evidence. Returns false, and opens nothing, when the
    /// selection is empty or the first request line has no target.
    pub fn open_multi(
        &mut self,
        pick: Pick,
        host: &str,
        port: u16,
        https: bool,
        messages: &[(&[u8], Option<&[u8]>)],
    ) -> bool {
        let Some((first_request, _)) = messages.first() else {
            return false;
        };
        if scan::request_target(first_request).is_none() || host.is_empty() {
            return false;
        }
        let form = ManualIssueForm::for_message(host, port, https, first_request);
        let messages: Vec<Message> = messages
            .iter()
            .map(|(request, response)| Message {
                request: request.to_vec(),
                response: response.map(<[u8]>::to_vec),
                request_marks: Vec::new(),
            })
            .collect();
        match pick {
            Pick::Create => {
                self.create = Some(CreateDialog {
                    form,
                    messages,
                    edited: false,
                    focus_name: true,
                })
            }
            Pick::AddTo => {
                self.add = Some(AddDialog {
                    messages,
                    ..Default::default()
                })
            }
        }
        true
    }

    /// #1334: the open dialog's single message gets `marks` as the part of
    /// its request the user selected. Nothing changes for a multi-message
    /// dialog (no editor selection spans several rows).
    pub(crate) fn set_request_marks(&mut self, marks: &[(usize, usize)]) {
        let messages = match (self.create.as_mut(), self.add.as_mut()) {
            (Some(d), _) => &mut d.messages,
            (None, Some(d)) => &mut d.messages,
            (None, None) => return,
        };
        if let [m] = messages.as_mut_slice() {
            m.request_marks = marks.to_vec();
        }
    }

    /// Test hook: the text typed into the Add dialog's search box.
    #[cfg(test)]
    pub(crate) fn set_add_filter(&mut self, text: &str) {
        if let Some(d) = self.add.as_mut() {
            d.filter = text.to_string();
        }
    }

    /// Test hook: select an issue in the Add dialog.
    #[cfg(test)]
    pub(crate) fn set_add_selection(&mut self, id: Option<u64>) {
        if let Some(d) = self.add.as_mut() {
            d.selected = id;
            d.enabled = id.is_some();
        }
    }

    /// Test hook: the Add dialog's selected issue.
    #[cfg(test)]
    pub(crate) fn add_selection(&self) -> Option<u64> {
        self.add.as_ref().and_then(|d| d.selected)
    }
}

/// Open `pick` on a history-style message, with a toast when Burp would do
/// nothing.
/// `request` and `response` are the messages as the panes show them (an
/// item's Original or Auto-modified view, #942).
pub fn open_for_entry(
    app: &mut crate::App,
    pick: Pick,
    e: &crate::net::HistEntry,
    request: &[u8],
    response: Option<&[u8]>,
) {
    if !app
        .eng
        .manual_issue
        .open(pick, &e.host, e.port, e.https, request, response)
    {
        crate::feedback::toast(
            crate::feedback::Level::Warn,
            "The request has no request line target",
        );
    }
}

/// `open_for_entry` with the part of the request the user selected in the
/// editor, as byte ranges into `request`: the evidence keeps them as its
/// highlight (#1334).
pub fn open_for_entry_marked(
    app: &mut crate::App,
    pick: Pick,
    e: &crate::net::HistEntry,
    request: &[u8],
    response: Option<&[u8]>,
    request_marks: &[(usize, usize)],
) {
    open_for_entry(app, pick, e, request, response);
    app.eng.manual_issue.set_request_marks(request_marks);
}

/// Open `pick` on a multi-row history selection (#1333): `messages` are the
/// selected rows in table order, `first` the row the dialog prefills from
/// (the first selected row). Same toast as `open_for_entry`.
pub fn open_for_entries(
    app: &mut crate::App,
    pick: Pick,
    first: &crate::net::HistEntry,
    messages: &[(&[u8], Option<&[u8]>)],
) {
    if !app
        .eng
        .manual_issue
        .open_multi(pick, &first.host, first.port, first.https, messages)
    {
        crate::feedback::toast(
            crate::feedback::Level::Warn,
            "The request has no request line target",
        );
    }
}

/// Draw whichever dialog is open. Called every frame from
/// `engagement::windows`.
pub fn windows(app: &mut crate::App, ctx: &egui::Context) {
    create_window(app, ctx);
    add_window(app, ctx);
}

fn label(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).size(13.0).color(theme::ink()));
}

/// burp.Zgwg + burp.Zr7j: Name, HTTP service, Path, Issue severity | Issue
/// confidence, Issue detail (optional), Remediation (optional); the error
/// line left of Cancel / Create issue.
fn create_window(app: &mut crate::App, ctx: &egui::Context) {
    let Some(d) = app.eng.manual_issue.create.as_mut() else {
        return;
    };
    let mut open = true;
    let mut close = false;
    let mut create = false;
    crate::dialog::window("Create an issue")
        .id(egui::Id::unique("manual_issue_create"))
        .default_pos(theme::window_pos(ctx))
        .resizable(true)
        .min_width(400.0)
        .min_height(400.0)
        .default_width(520.0)
        .show_dialog(ctx, &mut open, |ui| {
            // Docs: "If you selected multiple requests or responses, the
            // dialog also shows how many it will attach."
            let n_messages = d.messages.len();
            let f = &mut d.form;
            let mut changed = false;
            let full = ui.available_width();
            if n_messages > 1 {
                label(
                    ui,
                    &format!(
                        "{n_messages} requests and responses will be attached to the issue as evidence."
                    ),
                );
                ui.add_space(10.0);
            }
            label(ui, "Name");
            let name = ui.add(
                egui::TextEdit::singleline(&mut f.name)
                    .id_salt("manualIssueCreationName")
                    .desired_width(full),
            );
            if d.focus_name {
                name.request_focus();
                d.focus_name = false;
            }
            changed |= name.changed();
            ui.add_space(10.0);
            label(ui, "HTTP service");
            changed |= ui
                .add(
                    egui::TextEdit::singleline(&mut f.service)
                        .id_salt("manualIssueCreationService")
                        .desired_width(full),
                )
                .changed();
            ui.add_space(10.0);
            label(ui, "Path");
            changed |= ui
                .add(
                    egui::TextEdit::singleline(&mut f.path)
                        .id_salt("manualIssueCreationPath")
                        .desired_width(full),
                )
                .changed();
            ui.add_space(10.0);
            let half = (full - 15.0) / 2.0;
            ui.horizontal(|ui| {
                ui.allocate_ui(egui::vec2(half, 20.0), |ui| {
                    ui.set_width(half);
                    label(ui, "Issue severity");
                });
                ui.add_space(15.0);
                label(ui, "Issue confidence");
            });
            ui.horizontal(|ui| {
                egui::ComboBox::from_id_salt("manualIssueCreationSeverity")
                    .width(half - 8.0)
                    .selected_text(f.severity.clone())
                    .show_ui(ui, |ui| {
                        for s in scan::MANUAL_SEVERITIES {
                            ui.selectable_value(&mut f.severity, s.to_string(), s);
                        }
                    });
                ui.add_space(15.0);
                egui::ComboBox::from_id_salt("manualIssueCreationConfidence")
                    .width(half - 8.0)
                    .selected_text(f.confidence.clone())
                    .show_ui(ui, |ui| {
                        for c in scan::MANUAL_CONFIDENCES {
                            ui.selectable_value(&mut f.confidence, c.to_string(), c);
                        }
                    });
            });
            ui.add_space(10.0);
            // Burp validates on edits of these three only (burp.Zr7j listens
            // to the name, service and path documents).
            d.edited |= changed;
            label(ui, "Issue detail (optional)");
            ui.add(
                egui::TextEdit::multiline(&mut f.detail)
                    .id_salt("manualIssueCreationDetail")
                    .desired_rows(5)
                    .desired_width(full),
            );
            ui.add_space(10.0);
            label(ui, "Remediation (optional)");
            ui.add(
                egui::TextEdit::multiline(&mut f.remediation)
                    .id_salt("manualIssueCreationRemediation")
                    .desired_rows(5)
                    .desired_width(full),
            );
            ui.add_space(8.0);
            ui.separator();
            let error = if d.edited { f.error_text() } else { None };
            let can_create = d.edited && error.is_none();
            ui.horizontal(|ui| {
                if let Some(e) = &error {
                    ui.label(RichText::new(e).size(12.5).color(theme::ink_dim()));
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .add_enabled(can_create, egui::Button::new("Create issue"))
                        .clicked()
                    {
                        create = true;
                    }
                    if ui.button("Cancel").clicked() {
                        close = true;
                    }
                });
            });
        });
    if create {
        let d = app.eng.manual_issue.create.take();
        if let Some(d) = d {
            let messages: Vec<(&[u8], Option<&[u8]>)> = d
                .messages
                .iter()
                .map(|m| (m.request.as_slice(), m.response.as_deref()))
                .collect();
            if let Some(mut issue) = scan::mk_manual_issue_multi(&d.form, &messages) {
                // #1334: each message's editor selection is its evidence's
                // highlight (one evidence entry per message, in order).
                for (ev, m) in issue.evidence.iter_mut().zip(&d.messages) {
                    *ev = ev.clone().marked(&m.request_marks, &[]);
                }
                scan::add_issues(&app.shared, vec![issue]);
                crate::feedback::toast(
                    crate::feedback::Level::Success,
                    format!("Issue created: {}", d.form.name),
                );
            }
        }
    } else if close || !open {
        app.eng.manual_issue.create = None;
    }
}

/// The severity text Burp shows for an issue (burp.Ze1r.ZX).
fn severity_text(i: &scan::ScanIssue) -> &'static str {
    if i.false_positive {
        return "False positive";
    }
    match i.sev.to_ascii_lowercase().as_str() {
        "high" => "High",
        "medium" => "Medium",
        "low" => "Low",
        _ => "Information",
    }
}

/// burp.Zgwd + burp.Zr7e: "Manual issues" / "All issues raised manually.",
/// the table of manual issues (burp.Zxwl: Name, Host, Path, Severity,
/// Confidence) and Cancel / Add to issue.
fn add_window(app: &mut crate::App, ctx: &egui::Context) {
    let Some(d) = app.eng.manual_issue.add.as_mut() else {
        return;
    };
    let needle = d.filter.trim().to_lowercase();
    // The search box matches Burp's visible columns (the exact match rule
    // is unconfirmed; a case-insensitive substring over Name/Host/Path).
    let all = app.shared.issues.snapshot();
    let issues: Vec<&scan::ScanIssue> = all
        .iter()
        .filter(|i| scan::is_manual_issue(i))
        .filter(|i| {
            needle.is_empty()
                || i.name.to_lowercase().contains(&needle)
                || i.host.to_lowercase().contains(&needle)
                || i.path.to_lowercase().contains(&needle)
        })
        .collect();
    let unfiltered = needle.is_empty();
    // A selection the search box now hides is dropped, so "Add to issue"
    // cannot attach to an issue the user cannot see.
    if let Some(id) = d.selected
        && !issues.iter().any(|i| i.id == id)
    {
        d.selected = None;
        d.enabled = false;
    }
    let mut open = true;
    let mut close = false;
    let mut add = false;
    crate::dialog::window("Add to an issue")
        .id(egui::Id::unique("manual_issue_add"))
        .default_pos(theme::window_pos(ctx))
        .resizable(true)
        .min_width(400.0)
        .min_height(400.0)
        .default_width(640.0)
        .show_dialog(ctx, &mut open, |ui| {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("Manual issues")
                        .strong()
                        .size(15.0)
                        .color(theme::ink()),
                );
                ui.add_space(10.0);
                ui.label(
                    RichText::new("All issues raised manually.")
                        .size(12.5)
                        .color(theme::ink_dim()),
                );
            });
            ui.add_space(8.0);
            // The search box (Burp's docs: "Use the search box to find the
            // manually created issue").
            ui.horizontal(|ui| {
                label(ui, "Search");
                ui.add(
                    egui::TextEdit::singleline(&mut d.filter)
                        .id_salt("manualIssueAddFilter")
                        .hint_text("Name, host or path")
                        .desired_width(240.0),
                );
            });
            ui.add_space(8.0);
            let widths = [0.30, 0.18, 0.26, 0.13, 0.13];
            // Room for the scroll bar and the gaps between cells, so the
            // rows never widen the window.
            let full = ui.available_width() - 40.0;
            let row = |ui: &mut Ui, cells: [&str; 5], strong: bool| {
                ui.horizontal(|ui| {
                    for (c, w) in cells.iter().zip(widths) {
                        let t = RichText::new(*c).size(12.5);
                        let t = if strong {
                            t.strong()
                        } else {
                            t.color(theme::ink_dim())
                        };
                        ui.allocate_ui_with_layout(
                            egui::vec2(full * w, 20.0),
                            egui::Layout::left_to_right(egui::Align::Center),
                            |ui| {
                                ui.set_width(full * w);
                                ui.add(egui::Label::new(t).truncate().selectable(false));
                            },
                        );
                    }
                })
                .response
            };
            row(ui, ["Name", "Host", "Path", "Severity", "Confidence"], true);
            ui.separator();
            let table_h = (ui.available_height() - 44.0).max(160.0);
            egui::ScrollArea::vertical()
                .id_salt("manualIssueAddIssueTable")
                .max_height(table_h)
                .min_scrolled_height(table_h)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    let height = ui.spacing().interact_size.y.max(20.0);
                    for &i in &issues {
                        if crate::table::skip_hidden_row(ui, height) {
                            continue;
                        }
                        let top = ui.cursor().min;
                        if d.selected == Some(i.id) {
                            ui.painter().rect_filled(
                                egui::Rect::from_min_size(top, egui::vec2(full, 22.0)),
                                0.0,
                                theme::selection_bg(),
                            );
                        }
                        let r = row(
                            ui,
                            [&i.name, &i.host, &i.path, severity_text(i), &i.confidence],
                            false,
                        )
                        .interact(egui::Sense::click());
                        if r.clicked() {
                            d.selected = Some(i.id);
                            d.enabled = true;
                        }
                    }
                    if issues.is_empty() {
                        ui.add_space(8.0);
                        let empty = if unfiltered {
                            "No issue has been raised manually yet."
                        } else {
                            "No manual issue matches the search."
                        };
                        ui.label(RichText::new(empty).size(12.5).color(theme::ink_faint()));
                    }
                });
            ui.separator();
            ui.horizontal(|ui| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .add_enabled(d.enabled, egui::Button::new("Add to issue"))
                        .clicked()
                    {
                        add = true;
                    }
                    if ui.button("Cancel").clicked() {
                        close = true;
                    }
                });
            });
        });
    if add {
        if let Some(d) = app.eng.manual_issue.add.take()
            && let Some(id) = d.selected
        {
            let added = app
                .shared
                .issues
                .lock()
                .iter_mut()
                .find(|i| i.id == id)
                .map(|i| {
                    d.messages
                        .iter()
                        .filter(|m| {
                            let added =
                                scan::add_manual_evidence(i, &m.request, m.response.as_deref());
                            if added && let Some(ev) = i.evidence.last_mut() {
                                *ev = ev.clone().marked(&m.request_marks, &[]);
                            }
                            added
                        })
                        .count()
                })
                .unwrap_or(0);
            if added == d.messages.len() {
                crate::feedback::toast(crate::feedback::Level::Success, "Added to the issue");
            } else if added > 0 {
                crate::feedback::toast(
                    crate::feedback::Level::Success,
                    format!(
                        "Added {added} of {} messages to the issue",
                        d.messages.len()
                    ),
                );
            }
        }
    } else if close || !open {
        app.eng.manual_issue.add = None;
    }
}

#[cfg(test)]
mod mark_tests {
    use super::*;

    /// #1334: the editor selection lands on the single message of the open
    /// dialog, Create or Add; a multi-row dialog is left without highlights.
    #[test]
    fn the_editor_selection_reaches_the_dialog_message() {
        let req = b"GET /x HTTP/1.1\r\nHost: a\r\n\r\n";
        let mut st = State::default();
        assert!(st.open(
            Pick::Create,
            "a",
            80,
            false,
            req,
            Some(b"HTTP/1.1 200 OK\r\n\r\n")
        ));
        st.set_request_marks(&[(4, 6)]);
        assert_eq!(
            st.create.as_ref().unwrap().messages[0].request_marks,
            [(4, 6)]
        );

        let mut st = State::default();
        assert!(st.open(Pick::AddTo, "a", 80, false, req, None));
        st.set_request_marks(&[(0, 3)]);
        assert_eq!(st.add.as_ref().unwrap().messages[0].request_marks, [(0, 3)]);

        let mut st = State::default();
        let two: [(&[u8], Option<&[u8]>); 2] = [(req, None), (req, None)];
        assert!(st.open_multi(Pick::Create, "a", 80, false, &two));
        st.set_request_marks(&[(0, 3)]);
        assert!(
            st.create
                .as_ref()
                .unwrap()
                .messages
                .iter()
                .all(|m| m.request_marks.is_empty())
        );
    }
}
