//! Team-server attach (F-26, design section 9): the desktop connects to a
//! running team server, replaces its whole session with the server snapshot
//! (R8: attach is from a clean session only; there is no merge), and keeps
//! applying every op the server sequences. Annotation edits (history notes
//! and highlights) go through the server while attached; everything else
//! stays local. Phase 1 is online-only: while the server is away the notes
//! and highlights cannot be changed, and the views say why. Only edits made
//! before the connection was lost wait here, until the server answers again.

use std::sync::mpsc;
use std::time::{Duration, Instant};

use webprobe_core::util;
use webprobe_teamclient::ops::{Comment, OpRecord, OpRequest, ProjectRuntime};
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

/// How long to wait after a batch that did not get through, and before the
/// first and any later try to reach a server whose feed ended.
const RETRY_POST: Duration = Duration::from_secs(5);
const RETRY_FEED: Duration = Duration::from_secs(2);
const RETRY_FEED_MAX: Duration = Duration::from_secs(60);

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
    /// The account this session acts as, once the server has said it.
    me: Option<String>,
    /// Why the feed is down, and why the last batch did not get through.
    feed_error: Option<String>,
    post_error: Option<String>,
    rx: mpsc::Receiver<FeedEvent>,
    /// Dropped with this state: the feed thread stops trying to reconnect.
    _attached: mpsc::Sender<()>,
    /// The edits made here that wait to be posted, oldest first.
    outbox: Vec<Waiting>,
    /// The batch a worker is posting, and its answers.
    posting: Option<(Vec<Waiting>, mpsc::Receiver<Posted>)>,
    /// When to try again after a batch that did not get through.
    retry_at: Option<Instant>,
    /// What the tables draw: rebuilt when the state or an edit changes.
    rows: std::sync::Arc<RowMap>,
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
    /// Where "Export with audit log" writes the bundle, and the export being
    /// written.
    pub export_path: String,
    pub exporting: crate::background_job::Job<()>,
}

/// A note or highlight set here that the server has not sequenced yet.
#[derive(Clone, Debug, PartialEq)]
struct Edit {
    item_uuid: String,
    value: EditValue,
}

#[derive(Clone, Debug, PartialEq)]
enum EditValue {
    /// The item's note; blank removes it.
    Note(String),
    Highlight(Option<u8>),
}

impl Edit {
    /// Whether `other` sets the same thing.
    fn same_field(&self, other: &Edit) -> bool {
        self.item_uuid == other.item_uuid
            && matches!(self.value, EditValue::Note(_)) == matches!(other.value, EditValue::Note(_))
    }

    /// The op that makes this edit on `state`; `None` when there is nothing
    /// to change. A note edit changes or removes the newest live comment of
    /// the user `me` (R5), never somebody else's (#1880).
    fn op(&self, state: &ProjectRuntime, me: Option<&str>) -> Option<OpRequest> {
        let (item_uuid, op_id) = (self.item_uuid.clone(), webprobe_teamclient::new_op_id());
        let now = state.annotations.get(&item_uuid);
        match &self.value {
            EditValue::Highlight(index) => {
                let name = index.and_then(|i| HIGHLIGHT_NAMES.get(i as usize).copied());
                let same = now.and_then(|a| a.highlight.as_deref()) == name;
                (!same).then(|| OpRequest::SetHighlight {
                    item_uuid,
                    op_id,
                    highlight: name.map(str::to_string),
                })
            }
            EditValue::Note(body) => {
                let mine = |c: &&Comment| !c.deleted && Some(c.author.as_str()) == me;
                let comment = now.and_then(|a| a.comments.iter().rev().find(mine));
                match comment {
                    None if body.trim().is_empty() => None,
                    None => Some(OpRequest::AddComment {
                        item_uuid,
                        op_id,
                        body: body.clone(),
                    }),
                    Some(c) if c.body == *body => None,
                    Some(c) if body.trim().is_empty() => Some(OpRequest::DeleteComment {
                        item_uuid,
                        op_id,
                        comment_uuid: c.comment_uuid.clone(),
                    }),
                    Some(c) => Some(OpRequest::EditComment {
                        item_uuid,
                        op_id,
                        comment_uuid: c.comment_uuid.clone(),
                        body: body.clone(),
                    }),
                }
            }
        }
    }
}

/// An edit in the queue.
struct Waiting {
    edit: Edit,
    /// The op it was posted as when the answer did not come. The server may
    /// have it: it is posted again as it is, and the server knows its id.
    sent: Option<OpRequest>,
}

/// What came of a posted batch: the ops the server sequenced and those it
/// refused, in order, up to the first that did not get through.
#[derive(Default)]
struct Posted {
    applied: Vec<OpRecord>,
    refused: Vec<ClientError>,
    lost: Option<ClientError>,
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

    /// Why the server cannot be reached, when it cannot.
    pub fn offline_reason(&self) -> Option<&str> {
        (self.feed_error.as_deref()).or(self.post_error.as_deref())
    }

    /// How many changes made here the server has not answered yet.
    pub fn unsent(&self) -> usize {
        self.outbox.len() + self.posting.as_ref().map_or(0, |(batch, _)| batch.len())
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

/// The server's project list as (id, created-by, role) rows for the
/// chooser's project picker.
pub fn project_rows(list: &serde_json::Value) -> Vec<(String, String, String)> {
    let text = |p: &serde_json::Value, key: &str| p[key].as_str().unwrap_or("").to_string();
    list.as_array()
        .into_iter()
        .flatten()
        .filter(|p| p["project_id"].is_string())
        .map(|p| {
            (
                text(p, "project_id"),
                text(p, "created_by"),
                text(p, "role"),
            )
        })
        .collect()
}

/// Row-uuid to note/highlight over every live annotation, so the history
/// and logger tables render server state without walking it per cell.
#[derive(Default)]
pub struct RowMap {
    active: bool,
    /// Why nothing can be changed now, when the server is away.
    blocked: Option<String>,
    notes: std::collections::BTreeMap<String, String>,
    /// The user's own newest comment, which the note fields edit, and the
    /// other comments with their authors, oldest first.
    mine: std::collections::BTreeMap<String, String>,
    others: std::collections::BTreeMap<String, Vec<(String, String)>>,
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

    /// Why the note fields are switched off, when they are.
    pub fn blocked(&self) -> Option<&str> {
        self.blocked.as_deref()
    }

    /// What a note field of the item starts with.
    pub fn my_note_of(&self, item_uuid: Option<&str>) -> &str {
        let mine = item_uuid.and_then(|uuid| self.mine.get(uuid));
        mine.map_or("", String::as_str)
    }

    /// The other comments on the item, to show beside a note field.
    pub fn show_others(&self, ui: &mut eframe::egui::Ui, item_uuid: Option<&str>) {
        let others = item_uuid.and_then(|uuid| self.others.get(uuid));
        for (author, body) in others.into_iter().flatten() {
            let text = eframe::egui::RichText::new(format!("{author}: {body}"));
            ui.label(text.size(12.0).color(crate::theme::ink_dim()));
        }
    }

    pub fn highlight_of(&self, item_uuid: Option<&str>) -> Option<u8> {
        item_uuid.and_then(|uuid| self.highlights.get(uuid).copied())
    }

    /// The server's `state` with `edits`, made here by `me` since, on top.
    /// While the server is away (`offline` says why) their notes are marked.
    fn new<'a>(
        state: &ProjectRuntime,
        me: Option<&str>,
        edits: impl Iterator<Item = &'a Edit>,
        offline: Option<&str>,
    ) -> RowMap {
        let mut map = RowMap {
            active: true,
            blocked: offline.map(offline_text),
            ..Default::default()
        };
        for (item_uuid, a) in &state.annotations {
            if let Some(name) = &a.highlight
                && let Some(index) = HIGHLIGHT_NAMES.iter().position(|n| n == name)
            {
                map.highlights.insert(item_uuid.clone(), index as u8);
            }
            // The tables show one note per row: the newest live comment.
            for c in &a.comments {
                if c.deleted || c.body.trim().is_empty() {
                    continue;
                }
                map.notes.insert(item_uuid.clone(), c.body.clone());
                let other = if Some(c.author.as_str()) == me {
                    map.mine.insert(item_uuid.clone(), c.body.clone())
                } else {
                    Some(c.body.clone())
                };
                if let Some(body) = other {
                    let others = map.others.entry(item_uuid.clone()).or_default();
                    others.push((c.author.clone(), body));
                }
            }
        }
        for edit in edits {
            let uuid = edit.item_uuid.clone();
            match &edit.value {
                EditValue::Highlight(Some(k)) => {
                    map.highlights.insert(uuid, *k);
                }
                EditValue::Highlight(None) => {
                    map.highlights.remove(&uuid);
                }
                EditValue::Note(text) if text.trim().is_empty() => {
                    map.mine.remove(&uuid);
                    match map.others.get(&uuid).and_then(|o| o.last()) {
                        Some((_, body)) => map.notes.insert(uuid, body.clone()),
                        None => map.notes.remove(&uuid),
                    };
                }
                EditValue::Note(text) => {
                    let mark = offline.map_or("", |_| " (not sent yet)");
                    map.notes.insert(uuid.clone(), format!("{text}{mark}"));
                    map.mine.insert(uuid, text.clone());
                }
            }
        }
        map
    }
}

/// The annotations the tables draw, or an inactive empty map when not
/// attached. A shared handle: nothing is built here.
pub fn row_map(app: &App) -> std::sync::Arc<RowMap> {
    app.proj
        .team
        .as_ref()
        .map(|team| team.rows.clone())
        .unwrap_or_default()
}

impl TeamState {
    fn refresh_rows(&mut self) {
        let posting = self.posting.iter().flat_map(|(batch, _)| batch);
        let edits = posting.chain(&self.outbox).map(|w| &w.edit);
        self.rows = std::sync::Arc::new(RowMap::new(
            self.sequencer.runtime(),
            self.me.as_deref(),
            edits,
            self.offline_reason(),
        ));
    }

    /// Queue `edits` and start posting them, unless a batch is on its way.
    /// While the server is away they are refused: there is no offline work on
    /// a shared project (F-26, section 9).
    fn send(&mut self, shared: &std::sync::Arc<webprobe_core::net::Shared>, edits: Vec<Edit>) {
        if let Some(reason) = self.offline_reason() {
            let (state, me) = (self.sequencer.runtime(), self.me.as_deref());
            if edits.iter().any(|e| e.op(state, me).is_some()) {
                feedback::toast(
                    Level::Error,
                    format!("Not changed. {}", offline_text(reason)),
                );
            }
            return;
        }
        queue(&mut self.outbox, edits);
        self.post_next(shared);
        self.refresh_rows();
    }

    /// Post the waiting edits on a worker thread, one batch at a time, so
    /// that each op is made from the state the last batch left.
    fn post_next(&mut self, shared: &std::sync::Arc<webprobe_core::net::Shared>) {
        // With a gap the state may lack a comment posted a moment ago, and
        // the next edit of it would be added as another one.
        if self.posting.is_some()
            || self.outbox.is_empty()
            || self.sequencer.has_gap()
            || self.retry_at.is_some_and(|at| Instant::now() < at)
        {
            return;
        }
        self.retry_at = None;
        let batch = next_batch(
            &mut self.outbox,
            self.sequencer.runtime(),
            self.me.as_deref(),
        );
        if batch.is_empty() {
            return;
        }
        let ops: Vec<OpRequest> = batch.iter().filter_map(|w| w.sent.clone()).collect();
        let (client, project_id) = (self.client.clone(), self.project_id.clone());
        let (tx, rx) = mpsc::channel();
        let shared = shared.clone();
        let spawned = util::try_spawn_named("team-ops", move || {
            let _ = tx.send(post_all(&ops, |op| client.post_op(&project_id, op)));
            shared.wake();
        });
        match spawned {
            Ok(_) => self.posting = Some((batch, rx)),
            Err(e) => self.not_sent(batch, e.to_string()),
        }
    }

    /// Put a batch that did not get through back in front of the queue.
    fn not_sent(&mut self, batch: Vec<Waiting>, reason: String) {
        if self.offline_reason().is_none() {
            let text = format!("{reason}. The last changes are sent when it answers again");
            feedback::toast(Level::Warn, text);
        }
        self.post_error = Some(reason);
        self.retry_at = Some(Instant::now() + RETRY_POST);
        put_back(&mut self.outbox, batch);
    }

    /// Take the answer to the posted batch. True when there was one.
    fn take_posted(&mut self) -> bool {
        let Some((mut batch, rx)) = self.posting.take() else {
            return false;
        };
        let posted = match rx.try_recv() {
            Err(mpsc::TryRecvError::Empty) => {
                self.posting = Some((batch, rx));
                return false;
            }
            Ok(posted) => posted,
            Err(mpsc::TryRecvError::Disconnected) => Posted {
                lost: Some(ClientError::Io("the change was not sent".into())),
                ..Posted::default()
            },
        };
        batch.drain(..(posted.applied.len() + posted.refused.len()).min(batch.len()));
        // Applied at once; the feed's redelivery folds idempotently (R2).
        for record in posted.applied {
            self.me.get_or_insert_with(|| record.user.clone());
            self.sequencer.push(record);
        }
        for e in posted.refused {
            feedback::toast(Level::Error, e.to_string());
        }
        match posted.lost {
            Some(e) => self.not_sent(batch, e.to_string()),
            None => self.post_error = None,
        }
        true
    }
}

fn offline_text(reason: &str) -> String {
    format!(
        "The team server is away ({reason}): notes and highlights cannot be changed until it answers again"
    )
}

/// Add `edits` to the queue. An edit replaces one of the same field that was
/// never posted; one that may have reached the server stays before it.
fn queue(outbox: &mut Vec<Waiting>, edits: Vec<Edit>) {
    outbox.retain(|old| old.sent.is_some() || !edits.iter().any(|new| new.same_field(&old.edit)));
    outbox.extend(edits.into_iter().map(|edit| Waiting { edit, sent: None }));
}

/// The edits to post next, each with its op: at most one per field, as the
/// op of a second one depends on what the first one did.
fn next_batch(outbox: &mut Vec<Waiting>, state: &ProjectRuntime, me: Option<&str>) -> Vec<Waiting> {
    let mut batch: Vec<Waiting> = Vec::new();
    let mut rest = std::mem::take(outbox).into_iter();
    for mut next in rest.by_ref() {
        if batch.iter().any(|w| w.edit.same_field(&next.edit)) {
            outbox.push(next);
            break;
        }
        next.sent = next.sent.or_else(|| next.edit.op(state, me));
        if next.sent.is_some() {
            batch.push(next);
        }
    }
    outbox.extend(rest);
    batch
}

/// Put `batch` back in front of the queue after its first op did not get
/// through. That one may have reached the server; the others were not tried,
/// so a newer edit of their field replaces them.
fn put_back(outbox: &mut Vec<Waiting>, batch: Vec<Waiting>) {
    let newer = std::mem::take(outbox);
    for (i, mut waiting) in batch.into_iter().enumerate() {
        if i > 0 {
            waiting.sent = None;
            if newer.iter().any(|n| n.edit.same_field(&waiting.edit)) {
                continue;
            }
        }
        outbox.push(waiting);
    }
    outbox.extend(newer);
}

fn unreachable(e: &ClientError) -> bool {
    matches!(e, ClientError::Connect { .. } | ClientError::Io(_))
}

/// Post `ops` in order. A refused op does not stop the rest; an
/// unreachable server does.
fn post_all(
    ops: &[OpRequest],
    mut post: impl FnMut(&OpRequest) -> Result<OpRecord, ClientError>,
) -> Posted {
    let mut out = Posted::default();
    for op in ops {
        match post(op) {
            Ok(record) => out.applied.push(record),
            Err(e) if unreachable(&e) => {
                out.lost = Some(e);
                break;
            }
            Err(e) => out.refused.push(e),
        }
    }
    out
}

/// Follow the feed for the UI, and reconnect after the server was away. Ends
/// with the attachment, or when the server refuses it.
fn follow_feed(
    mut attached: webprobe_teamclient::Attached,
    tx: &mpsc::Sender<FeedEvent>,
    detached: &mpsc::Receiver<()>,
    shared: &webprobe_core::net::Shared,
) {
    let tell = |event| {
        let heard = tx.send(event).is_ok();
        shared.wake();
        heard
    };
    let refused = |e: &ClientError| {
        matches!(
            e,
            ClientError::Http {
                status: 400..=499,
                ..
            }
        )
    };
    loop {
        let ended = attached.follow_events(|event| {
            tell(match event {
                Feed::Op(record) => FeedEvent::Op(record.clone()),
                Feed::Resync(runtime) => FeedEvent::Resync(runtime.state_clone()),
            })
        });
        // It ends without an error only when nobody listens any more.
        let Err(e) = ended else { return };
        if !tell(FeedEvent::Offline(e.to_string())) || refused(&e) {
            return;
        }
        let mut wait = RETRY_FEED;
        loop {
            if detached.recv_timeout(wait) != Err(mpsc::RecvTimeoutError::Timeout) {
                return;
            }
            match attached.reload_annotations() {
                Ok(()) => break,
                Err(e) if refused(&e) => {
                    tell(FeedEvent::Offline(e.to_string()));
                    return;
                }
                Err(_) => wait = (wait * 2).min(RETRY_FEED_MAX),
            }
        }
        if !tell(FeedEvent::Resync(attached.runtime().state_clone())) {
            return;
        }
    }
}

/// R8's clean-session rule: no project file, no history, no logger rows.
pub fn session_is_clean(app: &App) -> bool {
    app.proj.path.is_empty()
        && app.shared.history.is_empty()
        && app.log.store.lock().logger.is_empty()
}

fn needs_clean_session(app: &App) -> Result<(), String> {
    if session_is_clean(app) && app.proj.opening.is_none() {
        return Ok(());
    }
    Err("attach needs a clean session: save or close the current project first".to_string())
}

/// A team project as the server sent it, ready to become the session.
pub struct Arrived {
    client: TeamClient,
    attached: webprobe_teamclient::Attached,
    data: webprobe_core::project::ProjectData,
    history: webprobe_core::project::Prepared,
    address: String,
    project_id: String,
}

/// Attach to a team project: fetch the snapshot on a worker. [`poll`] puts it
/// in when it is there; closing the chooser before that gives it up.
pub fn connect(app: &mut App, address: &str, token: &str, project_id: &str) -> Result<(), String> {
    needs_clean_session(app)?;
    let client = TeamClient::new(address, token);
    let (address, project_id) = (address.to_string(), project_id.to_string());
    (app.proj.team_connecting).start(&app.shared, "team-connect", move || {
        fetch(client, address, project_id).map(Box::new)
    });
    Ok(())
}

fn fetch(client: TeamClient, address: String, project_id: String) -> Result<Arrived, String> {
    let attached = client.attach(&project_id).map_err(|e| e.to_string())?;
    // The snapshot is the on-disk document form; parse it through the same
    // loader the Open path uses.
    static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let tmp = std::env::temp_dir().join(format!(
        "webprobe-team-attach-{}-{}.json",
        std::process::id(),
        TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    util::write_private_atomic(&tmp, attached.snapshot_bytes())
        .map_err(|e| format!("cannot stage the server snapshot: {e}"))?;
    let data = webprobe_core::project::load(&tmp);
    let _ = webprobe_core::files::remove(&tmp);
    let data = data.map_err(|e| format!("the server snapshot did not parse: {e}"))?;
    Ok(Arrived {
        history: crate::project_io::history_entries(&data),
        client,
        attached,
        data,
        address,
        project_id,
    })
}

/// Take what [`connect`] fetched. True when it ended.
fn poll_connect(app: &mut App) -> bool {
    if !app.proj.team_connecting.is_running() {
        return false;
    }
    if !app.proj.chooser.open {
        app.proj.team_connecting = Default::default();
        return true;
    }
    let Some(result) = app.proj.team_connecting.take() else {
        return false;
    };
    match result.and_then(|arrived| attach(app, *arrived)) {
        Ok(()) => app.proj.chooser.close(),
        Err(e) => feedback::toast(Level::Error, e),
    }
    true
}

/// Replace the local session with the server's wholesale (no merge, R8), seed
/// the UI state from the one attach, and hand that attach to the feed thread.
fn attach(app: &mut App, arrived: Arrived) -> Result<(), String> {
    // Traffic may have come in while the server was answering.
    needs_clean_session(app)?;
    let Arrived {
        client,
        attached,
        data,
        history,
        address,
        project_id,
    } = arrived;
    let sequencer = Sequencer::new(attached.runtime().state_clone());
    crate::project_io::apply_project_with(app, &data, true, Some(history));

    let me = attached.user().map(str::to_string);
    let (tx, rx) = mpsc::channel();
    let (alive, detached) = mpsc::channel();
    let shared = app.shared.clone();
    util::spawn_named("team-feed", move || {
        follow_feed(attached, &tx, &detached, &shared);
    });
    let rows = RowMap::new(sequencer.runtime(), me.as_deref(), std::iter::empty(), None);
    app.proj.team = Some(TeamState {
        outbox: Vec::new(),
        posting: None,
        retry_at: None,
        rows: std::sync::Arc::new(rows),
        me,
        sequencer,
        client,
        project_id: project_id.clone(),
        address,
        feed_error: None,
        post_error: None,
        rx,
        _attached: alive,
        audit_user: String::new(),
        audit_rows: Vec::new(),
        audit_error: String::new(),
        audit_loading: None,
        audit_previous: None,
        audit_loaded_user: String::new(),
        export_path: String::new(),
        exporting: Default::default(),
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
            let _ = webprobe_core::files::remove(path.as_ref());
            format!("could not write {path}: {e}")
        })
}

/// Save the server's export bundle (snapshot plus full audit log) to the
/// chosen path, on a worker, which says how it went. Admins only; the
/// server's refusal is the error.
pub fn export_with_audit(app: &mut App) -> Result<(), String> {
    let Some(team) = app.proj.team.as_mut() else {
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
    let (client, project_id) = (team.client.clone(), team.project_id.clone());
    team.exporting.start(&app.shared, "team-export", move || {
        match write_bundle(&client, &project_id, &path) {
            Ok(records) => feedback::toast(
                Level::Success,
                format!("Exported the project with {records} audit records to {path}"),
            ),
            Err(e) => feedback::toast(Level::Error, e),
        }
    });
    Ok(())
}

/// How many audit records the bundle written to `path` has.
fn write_bundle(client: &TeamClient, project_id: &str, path: &str) -> Result<usize, String> {
    let bundle = client
        .export_with_audit(project_id)
        .map_err(|e| e.to_string())?;
    let text = serde_json::to_string_pretty(&bundle).map_err(|e| e.to_string())?;
    write_new(path, &text)?;
    Ok(bundle["audit"].as_array().map_or(0, Vec::len))
}

/// Drop the attach. The feed thread ends when its sends start failing.
pub fn disconnect(app: &mut App) {
    let Some(team) = app.proj.team.take() else {
        return;
    };
    feedback::toast(Level::Success, "Disconnected from the team server");
    // The batch on its way still arrives; what waited behind it does not.
    if !team.outbox.is_empty() {
        let lost = util::plurals(format!("{} change(s) were not sent", team.outbox.len()));
        feedback::toast(Level::Warn, lost);
    }
}

/// Drain the feed channel into the session. Returns true when anything
/// changed, so the UI repaints.
pub fn poll(app: &mut App) -> bool {
    let connected = poll_connect(app);
    let Some(team) = app.proj.team.as_mut() else {
        return connected;
    };
    let exported = team.exporting.take().is_some();
    let mut changed = team.take_audit_page() || connected || exported;
    let mut rows_changed = team.take_posted();
    while let Ok(event) = team.rx.try_recv() {
        changed = true;
        match event {
            FeedEvent::Op(record) => {
                team.sequencer.push(record);
                rows_changed = true;
            }
            FeedEvent::Resync(runtime) => {
                rows_changed = true;
                team.sequencer.replace(runtime);
                (team.feed_error, team.post_error) = (None, None);
                team.retry_at = None;
            }
            FeedEvent::Offline(reason) => {
                rows_changed = true;
                team.feed_error = Some(reason);
            }
        }
    }
    team.post_next(&app.shared);
    if rows_changed {
        team.refresh_rows();
    }
    changed || rows_changed
}

/// Route a note edit through the team session when attached. Returns true
/// when the team session handled it and the caller skips its local write.
/// An empty body clears the note (the comment tombstones, R5). The post
/// runs on a worker; the row shows the edit meanwhile.
pub fn add_note(app: &mut App, item_uuid: &str, body: &str) -> bool {
    let edit = Edit {
        item_uuid: item_uuid.to_string(),
        value: EditValue::Note(body.to_string()),
    };
    send_edits(app, vec![edit])
}

/// Route a highlight change of one or more items through the team session
/// when attached, with the same handled-or-local contract as add_note.
pub fn set_highlight(app: &mut App, item_uuids: &[&str], index: Option<u8>) -> bool {
    let edits = item_uuids.iter().map(|uuid| Edit {
        item_uuid: uuid.to_string(),
        value: EditValue::Highlight(index),
    });
    send_edits(app, edits.collect())
}

fn send_edits(app: &mut App, edits: Vec<Edit>) -> bool {
    let Some(team) = app.proj.team.as_mut() else {
        return false;
    };
    team.send(&app.shared, edits);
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

    /// A team server that answers `times` requests, each with `body` once
    /// the test lets it go.
    fn slow_server(times: usize, body: &'static str) -> (String, mpsc::Sender<()>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let (go, gate) = mpsc::channel();
        util::spawn_named("slow-team-server", move || {
            for _ in 0..times {
                let (mut stream, _) = listener.accept().unwrap();
                let _ = stream.read(&mut [0; 4096]);
                if gate.recv().is_err() {
                    return;
                }
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        (address, go)
    }

    /// The desktop looked for the list a level too deep, and so listed no
    /// project of any server.
    #[test]
    fn the_projects_of_the_server_are_listed() {
        let (address, go) = slow_server(
            1,
            r#"{"projects": [{"project_id": "p1", "created_by": "ana", "created_at": 1, "role": "admin"}]}"#,
        );
        go.send(()).unwrap();
        let list = TeamClient::new(address, "t").list_projects().unwrap();
        assert_eq!(
            project_rows(&list),
            [("p1".to_string(), "ana".to_string(), "admin".to_string())]
        );
    }

    /// #1787: the window does not wait for the server, a connection that
    /// fails says so, and closing the chooser gives one up.
    #[test]
    fn connecting_does_not_wait_for_the_server() {
        let mut app = App::new(webprobe_core::net::Shared::in_memory());
        app.proj.path.clear();
        app.proj.chooser.open = true;
        // The snapshot, the annotations, and the second try.
        let (address, go) = slow_server(3, "{}");
        connect(&mut app, &address, "t", "p1").unwrap();
        assert!(!poll(&mut app) && app.proj.team_connecting.is_running());
        go.send(()).unwrap();
        go.send(()).unwrap();
        crate::background_job::tests::wait_for(|| poll(&mut app).then_some(()));
        assert!(!app.proj.team_connecting.is_running() && app.proj.team.is_none());
        assert!(app.proj.chooser.open, "to try again");

        connect(&mut app, &address, "t", "p1").unwrap();
        app.proj.chooser.close();
        assert!(poll(&mut app) && !app.proj.team_connecting.is_running());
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

    fn edit(item: &str, value: EditValue) -> Edit {
        Edit {
            item_uuid: item.into(),
            value,
        }
    }

    fn state() -> ProjectRuntime {
        let mut state = ProjectRuntime::default();
        let annotation = serde_json::from_value(serde_json::json!({
            "highlight": "Red",
            "comments": [{"comment_uuid": "c1", "author": "ana", "created_at": 1,
                          "body": "old", "deleted": false}],
        }))
        .unwrap();
        state.annotations.insert("i1".into(), annotation);
        state
    }

    /// An edit becomes the op that makes it, and none when the server
    /// already says so.
    #[test]
    fn an_edit_becomes_the_op_the_state_needs() {
        let (state, note) = (state(), |t: &str| EditValue::Note(t.into()));
        let op = |item: &str, value| edit(item, value).op(&state, Some("ana"));
        assert!(
            matches!(op("i1", note("new")), Some(OpRequest::EditComment { comment_uuid, .. }) if comment_uuid == "c1")
        );
        assert!(matches!(
            op("i1", note(" ")),
            Some(OpRequest::DeleteComment { .. })
        ));
        assert!(matches!(
            op("i2", note("new")),
            Some(OpRequest::AddComment { .. })
        ));
        assert!(op("i1", note("old")).is_none() && op("i2", note("")).is_none());
        // Bob's note is a comment of his own, beside ana's (#1880).
        let bob = |value| edit("i1", value).op(&state, Some("bob"));
        assert!(matches!(
            bob(note("new")),
            Some(OpRequest::AddComment { .. })
        ));
        assert!(bob(note("")).is_none());
        assert!(op("i1", EditValue::Highlight(Some(0))).is_none());
        assert!(matches!(
            op("i1", EditValue::Highlight(None)),
            Some(OpRequest::SetHighlight {
                highlight: None,
                ..
            })
        ));
    }

    /// The tables show an edit before the server has answered.
    #[test]
    fn rows_show_edits_that_are_still_on_their_way() {
        let edits = [
            edit("i1", EditValue::Note("new".into())),
            edit("i1", EditValue::Highlight(None)),
            edit("i2", EditValue::Highlight(Some(3))),
        ];
        let me = Some("ana");
        let rows = RowMap::new(&state(), me, std::iter::empty(), None);
        assert_eq!(rows.note_of(Some("i1")), Some("old"));
        assert_eq!(rows.highlight_of(Some("i1")), Some(0));
        let rows = RowMap::new(&state(), me, edits.iter(), Some("gone"));
        assert!(rows.blocked().is_some_and(|why| why.contains("gone")));
        assert_eq!(rows.note_of(Some("i1")), Some("new (not sent yet)"));
        assert_eq!(rows.my_note_of(Some("i1")), "new");
        let rows = RowMap::new(&state(), me, edits.iter(), None);
        assert!(rows.blocked().is_none());
        assert_eq!(rows.note_of(Some("i1")), Some("new"));
        assert_eq!(rows.highlight_of(Some("i1")), None);
        assert_eq!(rows.highlight_of(Some("i2")), Some(3));

        // For bob, ana's comment is one to read, not to edit.
        let own = [edit("i1", EditValue::Note("mine".into()))];
        let rows = RowMap::new(&state(), Some("bob"), own.iter(), None);
        assert_eq!(rows.my_note_of(Some("i1")), "mine");
        assert_eq!(rows.others["i1"], [("ana".to_string(), "old".to_string())]);
        let gone = [edit("i1", EditValue::Note(String::new()))];
        let rows = RowMap::new(&state(), Some("bob"), gone.iter(), None);
        assert_eq!(rows.note_of(Some("i1")), Some("old"));
    }

    /// #1880: what does not get through stays queued, in order. The op whose
    /// answer is missing goes out again as it was; a newer edit waits for it,
    /// and replaces one that was never tried.
    #[test]
    fn unsent_edits_wait_for_the_server() {
        let state = ProjectRuntime::default();
        let note = |item: &str, text: &str| edit(item, EditValue::Note(text.into()));
        let bodies = |queue: &[Waiting]| -> Vec<String> {
            let body = |w: &Waiting| match &w.edit.value {
                EditValue::Note(text) => text.clone(),
                other => format!("{other:?}"),
            };
            queue.iter().map(body).collect()
        };
        let mut outbox = Vec::new();
        queue(
            &mut outbox,
            vec![note("i1", "a"), note("i2", "b"), note("i3", "")],
        );
        let batch = next_batch(&mut outbox, &state, None);
        assert_eq!(bodies(&batch), ["a", "b"], "nothing to remove on i3");
        assert!(outbox.is_empty());
        let first = batch[0].sent.clone().unwrap();

        // Typed while the batch was on its way; then the server is gone.
        queue(&mut outbox, vec![note("i1", "a2"), note("i2", "b2")]);
        put_back(&mut outbox, batch);
        assert_eq!(bodies(&outbox), ["a", "a2", "b2"]);
        queue(&mut outbox, vec![note("i1", "a3")]);
        assert_eq!(bodies(&outbox), ["a", "b2", "a3"]);

        let again = next_batch(&mut outbox, &state, None);
        assert_eq!(bodies(&again), ["a", "b2"]);
        assert_eq!(again[0].sent.as_ref().unwrap().op_id(), first.op_id());
        assert_eq!(bodies(&outbox), ["a3"], "its op depends on the first");
    }

    /// A refused op does not stop the batch; an unreachable server does.
    #[test]
    fn a_batch_ends_when_the_server_is_unreachable() {
        let state = ProjectRuntime::default();
        let ops: Vec<_> = (0..5)
            .map(|i| edit(&format!("i{i}"), EditValue::Highlight(Some(1))))
            .filter_map(|e| e.op(&state, None))
            .collect();
        let mut n = 0;
        let posted = post_all(&ops, |_| {
            n += 1;
            Err(match n {
                3 => ClientError::Io("gone".into()),
                _ => ClientError::Parse("rejected".into()),
            })
        });
        assert_eq!((n, posted.refused.len()), (3, 2));
        assert!(posted.lost.is_some());
    }
}
