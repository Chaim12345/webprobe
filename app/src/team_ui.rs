//! Team-server attach (F-26, design section 9): the desktop connects to a
//! running team server, replaces its whole session with the server snapshot
//! (R8: attach is from a clean session only; there is no merge), and keeps
//! applying every op the server sequences. Annotation edits (history notes
//! and highlights) go through the server while attached; everything else
//! stays local. Phase 1 is online-only: when the feed drops, the client
//! says why instead of editing stale state; there is no offline queue.

use std::sync::mpsc;

use webprobe_core::util;
use webprobe_teamclient::ops::{OpRecord, OpRequest, ProjectRuntime};
use webprobe_teamclient::{ClientError, Feed, Sequencer, TeamClient};

use crate::App;
use crate::feedback::{self, Level};

/// Burp's row highlight colours, index to name (ui.highlight.N.background
/// in LightTheme.json). Lives here, not in the history view, so this
/// module stays off the ui module cycle (ADR 0002).
pub(crate) const HIGHLIGHT_NAMES: [&str; 9] = [
    "Red", "Orange", "Yellow", "Green", "Cyan", "Blue", "Pink", "Magenta", "Gray",
];

/// The suggested server address: the team server listens on loopback by
/// default (TLS and real LAN binding are the F-26 hardening slice).
pub const DEFAULT_TEAM_ADDR: &str = "127.0.0.1:8722";

/// A live team attachment: the UI-side copy of the server-sequenced
/// state, the client for posts, and the channel the feed thread reports
/// on. The ONE Attached session lives on the feed thread (R2): attaching
/// twice - once for the state and once for the feed - would drop every op
/// sequenced between the two attaches.
pub struct TeamState {
    sequencer: Sequencer,
    client: TeamClient,
    project_id: String,
    address: String,
    online: bool,
    offline_reason: String,
    rx: mpsc::Receiver<FeedEvent>,
    /// The audit log view: its user filter, the rows last loaded, and the
    /// error of the last load.
    pub audit_user: String,
    pub audit_rows: Vec<[String; 5]>,
    pub audit_error: String,
    /// The audit page a worker thread is fetching, if one is (#1471).
    audit_loading: Option<mpsc::Receiver<AuditLoaded>>,
    /// The cursor of the page before the oldest row shown, when the
    /// server has one: "Load older" fetches it.
    audit_previous: Option<u64>,
    /// The user filter the shown rows were loaded with: older pages use
    /// it, not whatever the field holds now, so two filters' rows never
    /// mix.
    audit_loaded_user: String,
    /// Where "Export with audit log" writes the bundle.
    pub export_path: String,
}

/// One audit page a worker fetched: its rows newest first, the cursor of
/// the page before, and whether it continues the rows shown or replaces
/// them.
struct AuditLoaded {
    result: Result<(Vec<[String; 5]>, Option<u64>), String>,
    older: bool,
    /// The user filter the page was asked for.
    user: String,
}

/// What the background follower thread reports.
enum FeedEvent {
    /// An op the server sequenced for our project.
    Op(OpRecord),
    /// The feed's since= range was compacted away: the server told the
    /// follower to reload, and this is the fresh state (R2).
    Resync(ProjectRuntime),
    /// The feed ended; the string says why.
    Offline(String),
}

impl TeamState {
    /// The server address, for the chooser's attached status line.
    pub fn address(&self) -> &str {
        &self.address
    }

    /// The attached project id.
    pub fn project_id(&self) -> &str {
        &self.project_id
    }

    /// False once the feed has dropped (phase 1: online-only).
    pub fn online(&self) -> bool {
        self.online
    }

    /// Why the feed dropped, when it did.
    pub fn offline_reason(&self) -> &str {
        &self.offline_reason
    }
}

/// The address field's value, or the loopback default when left empty.
pub fn team_address(input: &str) -> String {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        DEFAULT_TEAM_ADDR.to_string()
    } else {
        trimmed.to_string()
    }
}

/// The `GET /v1/team/projects` answer as (id, created-by, role) rows for
/// the chooser's project picker.
pub fn project_rows(list: &serde_json::Value) -> Vec<(String, String, String)> {
    list.get("projects")
        .and_then(|p| p.as_array())
        .map(|rows| {
            rows.iter()
                .filter_map(|p| {
                    let id = p.get("project_id")?.as_str()?.to_string();
                    let by = p
                        .get("created_by")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let role = p
                        .get("role")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    Some((id, by, role))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Row-uuid to note/highlight over every live annotation, so the history
/// and logger tables render server state without walking it per cell.
#[derive(Default)]
pub struct RowMap {
    active: bool,
    notes: std::collections::BTreeMap<String, String>,
    highlights: std::collections::BTreeMap<String, u8>,
}

impl RowMap {
    /// True when a team session is attached and the server state, not the
    /// local row fields, is what the tables should draw.
    pub fn is_active(&self) -> bool {
        self.active
    }

    pub fn note_of(&self, item_uuid: Option<&str>) -> Option<&str> {
        item_uuid
            .and_then(|uuid| self.notes.get(uuid))
            .map(String::as_str)
    }

    pub fn highlight_of(&self, item_uuid: Option<&str>) -> Option<u8> {
        item_uuid.and_then(|uuid| self.highlights.get(uuid).copied())
    }
}

/// The annotation snapshot, or an inactive empty map when not attached.
pub fn row_map(app: &App) -> RowMap {
    let mut map = RowMap::default();
    let Some(team) = app.proj.team.as_ref() else {
        return map;
    };
    map.active = true;
    for (item_uuid, a) in &team.sequencer.runtime().annotations {
        if let Some(name) = &a.highlight
            && let Some(index) = HIGHLIGHT_NAMES.iter().position(|n| n == name)
        {
            map.highlights.insert(item_uuid.clone(), index as u8);
        }
        // The desktop shows one note per row: the newest live comment.
        if let Some(c) = a.comments.iter().rev().find(|c| !c.deleted)
            && !c.body.trim().is_empty()
        {
            map.notes.insert(item_uuid.clone(), c.body.clone());
        }
    }
    map
}

/// R8's clean-session rule: no project file, no history, no logger rows.
pub fn session_is_clean(app: &App) -> bool {
    app.proj.path.is_empty() && app.shared.history.is_empty() && app.log.logger.is_empty()
}

/// Attach to a team project: fetch the snapshot, replace the local
/// session with it wholesale (no merge, R8), seed the UI state from the
/// one attach, and hand that session to the feed thread.
pub fn connect(app: &mut App, address: &str, token: &str, project_id: &str) -> Result<(), String> {
    if !session_is_clean(app) {
        return Err(
            "attach needs a clean session: save or close the current project first".to_string(),
        );
    }
    let client = TeamClient::new(address, token);
    let attached = client.attach(project_id).map_err(|e| e.to_string())?;
    let sequencer = Sequencer::new(attached.runtime().state_clone());
    // The snapshot is the on-disk document form; parse it through the same
    // loader the Open path uses.
    static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let tmp = std::env::temp_dir().join(format!(
        "webprobe-team-attach-{}-{}.json",
        std::process::id(),
        TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::write(&tmp, attached.snapshot_bytes())
        .map_err(|e| format!("cannot stage the server snapshot: {e}"))?;
    let data = webprobe_core::project::load(&tmp);
    let _ = std::fs::remove_file(&tmp);
    let data = data.map_err(|e| format!("the server snapshot did not parse: {e}"))?;
    crate::project_io::apply_project(app, &data, true);

    let (tx, rx) = mpsc::channel();
    util::spawn_named("team-feed", move || {
        let mut attached = attached;
        let ended = attached.follow_events(|event| {
            let event = match event {
                Feed::Op(record) => FeedEvent::Op(record.clone()),
                Feed::Resync(runtime) => FeedEvent::Resync(runtime.state_clone()),
            };
            tx.send(event).is_ok()
        });
        let reason = match ended {
            Ok(()) => "the team feed stopped".to_string(),
            Err(e) => e.to_string(),
        };
        let _ = tx.send(FeedEvent::Offline(reason));
    });
    app.proj.team = Some(TeamState {
        sequencer,
        client,
        project_id: project_id.to_string(),
        address: address.to_string(),
        online: true,
        offline_reason: String::new(),
        rx,
        audit_user: String::new(),
        audit_rows: Vec::new(),
        audit_error: String::new(),
        audit_loading: None,
        audit_previous: None,
        audit_loaded_user: String::new(),
        export_path: String::new(),
    });
    // The server holds the document; there is no local file to autosave.
    app.proj.path = String::new();
    feedback::toast(
        Level::Success,
        format!("Attached to team project {project_id}"),
    );
    Ok(())
}

/// The newest audit records one load shows.
pub const AUDIT_ROWS: usize = 200;

/// The view's rows for an audit page: seq, user, op, item and the new
/// value (or, for a rejected attempt, the reason), newest first.
pub fn audit_rows(page: &serde_json::Value) -> Vec<[String; 5]> {
    let text = |r: &serde_json::Value, k: &str| r[k].as_str().unwrap_or("").to_string();
    let mut rows: Vec<[String; 5]> = page["records"]
        .as_array()
        .map(|a| a.as_slice())
        .unwrap_or(&[])
        .iter()
        .map(|r| {
            let rejected = r["result"].as_str() == Some("rejected");
            [
                r["seq"].as_u64().map(|s| s.to_string()).unwrap_or_default(),
                text(r, "user"),
                if rejected {
                    format!("{} (rejected)", text(r, "op"))
                } else {
                    text(r, "op")
                },
                text(r, "item_uuid"),
                if rejected {
                    text(r, "reason")
                } else {
                    text(r, "new")
                },
            ]
        })
        .collect();
    rows.reverse();
    rows
}

impl TeamState {
    /// A page of the audit log is being fetched.
    pub fn audit_is_loading(&self) -> bool {
        self.audit_loading.is_some()
    }

    /// The server has rows older than the ones shown, for the filter the
    /// field holds: after an edit, Load starts over instead.
    pub fn audit_has_older(&self) -> bool {
        self.audit_previous.is_some() && self.audit_user.trim() == self.audit_loaded_user
    }

    /// Take a fetched audit page into the view. True when one arrived.
    fn take_audit_page(&mut self) -> bool {
        let Some(rx) = &self.audit_loading else {
            return false;
        };
        let loaded = match rx.try_recv() {
            Ok(loaded) => loaded,
            Err(mpsc::TryRecvError::Empty) => return false,
            Err(mpsc::TryRecvError::Disconnected) => AuditLoaded {
                result: Err("the audit log could not be loaded".into()),
                older: true,
                user: self.audit_loaded_user.clone(),
            },
        };
        self.audit_loading = None;
        match loaded.result {
            Ok((rows, previous)) => {
                if loaded.older {
                    self.audit_rows.extend(rows);
                } else {
                    self.audit_rows = rows;
                }
                self.audit_previous = previous;
                self.audit_loaded_user = loaded.user;
                self.audit_error.clear();
            }
            Err(e) => self.audit_error = e,
        }
        true
    }
}

/// The query for one audit page: the newest [`AUDIT_ROWS`] records, of
/// `user` when one is named, before `before` when older rows are asked for.
fn audit_query(user: &str, before: Option<u64>) -> String {
    let mut query = format!("order=newest&limit={AUDIT_ROWS}");
    if let Some(before) = before {
        query.push_str(&format!("&before={before}"));
    }
    if !user.is_empty() {
        query.push_str(&format!("&user={}", util::url_encode_key(user)));
    }
    query
}

/// Load the attached project's audit log, filtered by the view's user
/// field: the newest [`AUDIT_ROWS`] records, or with `older` the page
/// before the rows shown. One bounded page, fetched on a worker thread
/// (#1471); [`poll`] takes the result into the view.
pub fn load_audit(app: &mut App, older: bool) {
    let shared = app.shared.clone();
    let Some(team) = app.proj.team.as_mut() else {
        return;
    };
    if team.audit_loading.is_some() {
        return;
    }
    // Older rows continue the shown ones: same filter, the page before.
    let (user, before) = if older {
        match team.audit_previous {
            Some(before) => (team.audit_loaded_user.clone(), Some(before)),
            None => return,
        }
    } else {
        (team.audit_user.trim().to_string(), None)
    };
    let query = audit_query(&user, before);
    let (client, project_id) = (team.client.clone(), team.project_id.clone());
    let (tx, rx) = mpsc::channel();
    let spawned = util::try_spawn_named("team-audit-load", move || {
        let result = client
            .audit(&project_id, &query)
            .map(|page| (audit_rows(&page), page["previous"].as_u64()))
            .map_err(|e| e.to_string());
        let _ = tx.send(AuditLoaded {
            result,
            older,
            user,
        });
        shared.wake();
    });
    match spawned {
        Ok(_) => team.audit_loading = Some(rx),
        Err(e) => team.audit_error = format!("the audit log could not be loaded: {e}"),
    }
}

fn export_exists(path: &str) -> String {
    format!("{path} already exists: choose another name, or remove the file first")
}

/// Write an export to a path nothing is at yet. A file already there is
/// left as it is: an export never replaces one.
fn write_new(path: &str, text: &str) -> Result<(), String> {
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::AlreadyExists => export_exists(path),
            _ => format!("could not write {path}: {e}"),
        })?;
    file.write_all(text.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|e| {
            // The file is this call's own: a part-written one is not left
            // to block the next try as "already exists".
            drop(file);
            let _ = std::fs::remove_file(path);
            format!("could not write {path}: {e}")
        })
}

/// Save the server's export bundle (snapshot plus full audit log) to the
/// chosen path. Admins only; the server's refusal is the error.
pub fn export_with_audit(app: &mut App) -> Result<(), String> {
    let Some(team) = app.proj.team.as_ref() else {
        return Err("not attached to a team server".to_string());
    };
    let path = team.export_path.trim().to_string();
    if path.is_empty() {
        return Err("choose a file to export to".to_string());
    }
    // Checked before the server is asked, and again by the write itself.
    if std::path::Path::new(&path).exists() {
        return Err(export_exists(&path));
    }
    let bundle = team
        .client
        .export_with_audit(&team.project_id)
        .map_err(|e| e.to_string())?;
    let records = bundle["audit"].as_array().map_or(0, Vec::len);
    let text = serde_json::to_string_pretty(&bundle).map_err(|e| e.to_string())?;
    write_new(&path, &text)?;
    feedback::toast(
        Level::Success,
        format!("Exported the project with {records} audit records to {path}"),
    );
    Ok(())
}

/// Drop the attach. The feed thread ends when its sends start failing.
pub fn disconnect(app: &mut App) {
    if app.proj.team.take().is_some() {
        feedback::toast(Level::Success, "Disconnected from the team server");
    }
}

/// Drain the feed channel into the session. Returns true when anything
/// changed, so the UI repaints.
pub fn poll(app: &mut App) -> bool {
    let Some(team) = app.proj.team.as_mut() else {
        return false;
    };
    let mut changed = team.take_audit_page();
    while let Ok(event) = team.rx.try_recv() {
        changed = true;
        match event {
            FeedEvent::Op(record) => team.sequencer.push(record),
            FeedEvent::Resync(runtime) => {
                team.sequencer.replace(runtime);
                team.online = true;
                team.offline_reason.clear();
            }
            FeedEvent::Offline(reason) => {
                team.online = false;
                team.offline_reason = reason;
            }
        }
    }
    changed
}

/// Report a posted op's outcome: a reachability failure flips the session
/// offline (phase 1 shows the reason); a server rejection is just a toast.
fn posted(app: &mut App, result: Result<(), ClientError>) {
    match result {
        Ok(_) => {}
        Err(e @ (ClientError::Connect { .. } | ClientError::Io(_))) => {
            let reason = e.to_string();
            if let Some(team) = app.proj.team.as_mut() {
                team.online = false;
                team.offline_reason = reason.clone();
            }
            feedback::toast(Level::Warn, reason);
        }
        Err(e) => feedback::toast(Level::Error, e.to_string()),
    }
}

/// Route a note edit through the team session when attached. Returns true
/// when the team session handled it and the caller skips its local write.
/// An empty body clears the note (the comment tombstones, R5). The
/// returned record is applied to the UI runtime at once; the feed's
/// redelivery of it folds idempotently (R2).
pub fn add_note(app: &mut App, item_uuid: &str, body: &str) -> bool {
    if app.proj.team.is_none() {
        return false;
    }
    let team = app.proj.team.as_mut().expect("checked is_some above");
    let existing = team
        .sequencer
        .runtime()
        .annotations
        .get(item_uuid)
        .and_then(|a| a.comments.iter().rev().find(|c| !c.deleted))
        .map(|c| c.comment_uuid.clone());
    let op = match (existing, body.trim().is_empty()) {
        (Some(comment_uuid), true) => OpRequest::DeleteComment {
            item_uuid: item_uuid.to_string(),
            op_id: webprobe_teamclient::new_op_id(),
            comment_uuid,
        },
        (Some(comment_uuid), false) => OpRequest::EditComment {
            item_uuid: item_uuid.to_string(),
            op_id: webprobe_teamclient::new_op_id(),
            comment_uuid,
            body: body.to_string(),
        },
        (None, true) => return true,
        (None, false) => OpRequest::AddComment {
            item_uuid: item_uuid.to_string(),
            op_id: webprobe_teamclient::new_op_id(),
            body: body.to_string(),
        },
    };
    let result = team.client.post_op(&team.project_id, &op);
    let applied = result.map(|record| team.sequencer.push(record));
    posted(app, applied);
    true
}

/// Route a highlight change through the team session when attached, with
/// the same handled-or-local contract as add_note.
pub fn set_highlight(app: &mut App, item_uuid: &str, index: Option<u8>) -> bool {
    if app.proj.team.is_none() {
        return false;
    }
    let name = index.and_then(|i| HIGHLIGHT_NAMES.get(i as usize).copied());
    let op = OpRequest::SetHighlight {
        item_uuid: item_uuid.to_string(),
        op_id: webprobe_teamclient::new_op_id(),
        highlight: name.map(str::to_string),
    };
    let team = app.proj.team.as_mut().expect("checked is_some above");
    let result = team.client.post_op(&team.project_id, &op);
    let applied = result.map(|record| team.sequencer.push(record));
    posted(app, applied);
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The audit view shows newest first; a rejected attempt shows its
    /// reason where an applied op shows the new value.
    #[test]
    fn audit_rows_are_newest_first_with_rejections_explained() {
        let page = serde_json::json!({"records": [
            {"seq": 1, "user": "ana", "op": "import", "result": "ok"},
            {"seq": 2, "user": "bob", "op": "add_comment", "item_uuid": "i1", "new": "hi", "result": "ok"},
            {"seq": 3, "user": "eve", "op": "edit_comment", "item_uuid": "i1", "result": "rejected",
             "reason": "only the author or an admin may edit a comment"},
        ], "next": null});
        let rows = audit_rows(&page);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0][0], "3");
        assert_eq!(rows[0][2], "edit_comment (rejected)");
        assert!(rows[0][4].contains("only the author"));
        assert_eq!(
            rows[1],
            ["2", "bob", "add_comment", "i1", "hi"].map(String::from)
        );
        assert_eq!(rows[2][2], "import");
    }

    /// #1471: the view asks for one bounded page of the newest records,
    /// and for the page before the rows shown when older ones are wanted.
    #[test]
    fn the_audit_view_asks_for_one_bounded_page() {
        assert_eq!(audit_query("", None), "order=newest&limit=200");
        assert_eq!(
            audit_query("ana b", Some(41)),
            format!(
                "order=newest&limit=200&before=41&user={}",
                util::url_encode_key("ana b")
            )
        );
    }

    /// #1470: an export never replaces a file that is already there.
    #[test]
    fn an_export_leaves_an_existing_file_as_it_is() {
        let path =
            std::env::temp_dir().join(format!("wp-audit-export-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let path = path.to_str().unwrap();
        write_new(path, "first").unwrap();
        let refused = write_new(path, "second").unwrap_err();
        assert!(refused.contains("already exists"), "{refused}");
        assert_eq!(std::fs::read_to_string(path).unwrap(), "first");
        let _ = std::fs::remove_file(path);
    }
}
