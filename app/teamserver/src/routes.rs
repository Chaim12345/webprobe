//! `/v1/team` routing (design §8: its own versioned namespace, so Burp API
//! compatibility under `/v0.1` is never bent by collaboration needs).
//! Slice 2: project upload, list, meta and export. The ops endpoints and
//! the SSE feed land in slice 3.

use serde_json::json;

use crate::ServerState;
use crate::accounts::AccountStore;
use crate::ops::{self, OpRequest};
use crate::store::{self, Role, StoreError};

/// One parsed HTTP/1.1 request (the reader lives in `http`).
pub struct IncomingRequest {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

pub struct Response {
    pub status: u16,
    pub content_type: &'static str,
    pub body: Vec<u8>,
}

impl Response {
    pub fn json(status: u16, value: serde_json::Value) -> Self {
        Response {
            status,
            content_type: "application/json",
            body: serde_json::to_vec(&value).unwrap_or_else(|_| b"{}".to_vec()),
        }
    }

    pub fn json_error(status: u16, message: &str) -> Self {
        Response::json(status, json!({"error": message}))
    }
}

pub fn dispatch(request: &IncomingRequest, state: &ServerState) -> Response {
    let response = route(request, state);
    retain_audit(request, state);
    response
}

/// Audit retention (`serve --audit-max-records`): after a request that can
/// have written audit records for a project, move a live log that is past
/// the cap to an archive file. The check reads the two ends of the log, so
/// it costs little when there is nothing to move. A failure is logged and
/// the request's answer stands: the records are still in the live log.
fn retain_audit(request: &IncomingRequest, state: &ServerState) {
    let Some(max_records) = state.audit_max_records else {
        return;
    };
    let path = request.path.split('?').next().unwrap_or("");
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let ["v1", "team", "projects", id, action] = segments.as_slice() else {
        return;
    };
    if request.method != "POST" && *action != "export" {
        return;
    }
    match store::enforce_audit_retention(&state.data_dir, id, max_records) {
        Ok(Some(archive)) => {
            tracing::info!(
                project = *id,
                archive,
                "audit records moved to an archive file"
            );
        }
        Ok(None) | Err(StoreError::NotFound(_)) => {}
        Err(e) => tracing::error!(error = %e, project = *id, "audit retention failed"),
    }
}

fn route(request: &IncomingRequest, state: &ServerState) -> Response {
    let Some(account) = authenticate(&request.headers, &state.accounts) else {
        return unauthorized();
    };
    let path = request.path.split('?').next().unwrap_or("");
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    match segments.as_slice() {
        ["v1", "team", "projects"] => match request.method.as_str() {
            "POST" => upload(request, state, &account),
            "GET" => list(state, &account),
            _ => Response::json_error(405, "method not allowed"),
        },
        ["v1", "team", "projects", id] => match request.method.as_str() {
            "GET" => meta(state, id, &account),
            _ => Response::json_error(405, "method not allowed"),
        },
        ["v1", "team", "projects", id, "export"] => match request.method.as_str() {
            "GET" => export(
                state,
                id,
                &account,
                request.path.split_once('?').map_or("", |q| q.1),
            ),
            _ => Response::json_error(405, "method not allowed"),
        },
        ["v1", "team", "projects", id, "ops"] => match request.method.as_str() {
            "POST" => post_op(request, state, id, &account),
            _ => Response::json_error(405, "method not allowed"),
        },
        ["v1", "team", "projects", id, "history"] => match request.method.as_str() {
            "POST" => post_history(request, state, id, &account),
            "GET" => history_read(
                state,
                id,
                &account,
                request.path.split_once('?').map_or("", |q| q.1),
            ),
            _ => Response::json_error(405, "method not allowed"),
        },
        ["v1", "team", "projects", id, "snapshot"] => match request.method.as_str() {
            "GET" => snapshot(state, id, &account),
            _ => Response::json_error(405, "method not allowed"),
        },
        ["v1", "team", "projects", id, "annotations"] => match request.method.as_str() {
            "GET" => annotations(state, id, &account),
            _ => Response::json_error(405, "method not allowed"),
        },
        ["v1", "team", "projects", id, "audit"] => match request.method.as_str() {
            "GET" => audit_read(
                state,
                id,
                &account,
                request.path.split_once('?').map_or("", |q| q.1),
            ),
            _ => Response::json_error(405, "method not allowed"),
        },
        _ => Response::json_error(404, "not found"),
    }
}

/// The bearer token names the account (design §7: "the authenticated
/// account, never a self-claimed name").
pub(crate) fn authenticate(
    headers: &[(String, String)],
    accounts: &AccountStore,
) -> Option<String> {
    let (_, value) = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("authorization"))?;
    let (scheme, token) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    accounts.authenticate(token.trim())
}

/// The answer to a request without a valid token.
pub(crate) fn unauthorized() -> Response {
    Response::json_error(401, "every /v1/team request needs a valid bearer token")
}

/// `POST /v1/team/projects`: upload a project file once (design §3 import
/// bridge, D4 redaction inside `store::create_project`).
#[derive(Debug, thiserror::Error)]
enum BodyError {
    /// from_utf8_lossy would silently mutate the bytes before the parse;
    /// an invalid body is rejected instead.
    #[error("the body is not valid UTF-8")]
    NotUtf8,
    #[error("{0}")]
    Json(#[from] serde_json::Error),
}

/// A project document body: the on-disk form (`WEBPROBE PROJECT
/// <version>` header line, then the JSON) or bare JSON. A desktop export
/// carries the header, so the import bridge must take it.
fn parse_project_body(body: &[u8]) -> Result<webprobe_engine::project::ProjectData, BodyError> {
    let text = std::str::from_utf8(body).map_err(|_| BodyError::NotUtf8)?;
    let json = text
        .strip_prefix(webprobe_engine::project::PROJECT_MAGIC)
        .and_then(|rest| rest.split_once('\n').map(|(_, json)| json))
        .unwrap_or(text);
    Ok(serde_json::from_str(json)?)
}

fn upload(request: &IncomingRequest, state: &ServerState, account: &str) -> Response {
    let data: webprobe_engine::project::ProjectData = match parse_project_body(&request.body) {
        Ok(data) => data,
        Err(e) => {
            return Response::json_error(400, &format!("body is not a project document: {e}"));
        }
    };
    let _one_at_a_time = state.transfers.lock();
    match store::create_project(&state.data_dir, account, data) {
        Ok((project_id, summary)) => Response::json(
            201,
            json!({
                "project_id": project_id,
                "import_summary": summary,
            }),
        ),
        Err(StoreError::Capacity(limit)) => Response::json_error(
            429,
            &format!(
                "the server holds its project limit of {limit}; its operator can make room with `webprobe-server project retire`"
            ),
        ),
        Err(e) => Response::json_error(500, &format!("import failed: {e}")),
    }
}

/// `GET /v1/team/projects`: the projects the account belongs to.
fn list(state: &ServerState, account: &str) -> Response {
    match store::list_projects(&state.data_dir, account) {
        Ok(projects) => Response::json(200, json!({"projects": projects})),
        Err(e) => Response::json_error(500, &format!("list failed: {e}")),
    }
}

/// `GET /v1/team/projects/{id}`: the project's meta, any member.
fn meta(state: &ServerState, id: &str, account: &str) -> Response {
    match store::role_of(&state.data_dir, id, account) {
        Ok(Some(role)) => Response::json(200, json!({"project_id": id, "role": role})),
        Ok(None) => Response::json_error(403, "not a member of this project"),
        Err(StoreError::NotFound(_)) => Response::json_error(404, "no such project"),
        Err(e) => Response::json_error(500, &format!("read failed: {e}")),
    }
}

/// `GET /v1/team/projects/{id}/export`: admins only (design §8 roles);
/// byte-faithful to the stored snapshot. With `?include=audit` the answer
/// is a bundle, so a leaving project takes its history with it (§7):
/// `{"format": EXPORT_BUNDLE_FORMAT, "project": <snapshot text>, "audit":
/// [every record, oldest first, this export's own record last]}`.
fn export(state: &ServerState, id: &str, account: &str, query: &str) -> Response {
    let with_audit = match query {
        "" => false,
        "include=audit" => true,
        _ => {
            return Response::json_error(400, "the only export option is include=audit");
        }
    };
    match store::role_of(&state.data_dir, id, account) {
        Ok(Some(Role::Admin)) => {}
        Ok(Some(_)) => return Response::json_error(403, "export requires the admin role"),
        Ok(None) => return Response::json_error(403, "not a member of this project"),
        Err(StoreError::NotFound(_)) => return Response::json_error(404, "no such project"),
        Err(e) => return Response::json_error(500, &format!("read failed: {e}")),
    }
    // History added after the upload leaves with the project: it is merged
    // into the exported document (`history::merged_snapshot`). A project
    // without any is exported as stored, byte for byte.
    let batches = match loaded(state, id) {
        Ok(registry) => registry[id].history_batches.clone(),
        Err(response) => return response,
    };
    // The files are read without the registry's lock: the snapshot does not
    // change, and the logs only grow behind what `batches` names.
    let _one_at_a_time = state.transfers.lock();
    let exported = store::export_project(&state.data_dir, id, account).and_then(|bytes| {
        if batches.is_empty() {
            return Ok(bytes);
        }
        let pdir = store::projects_dir(&state.data_dir).join(id);
        crate::history::merged_snapshot(&pdir, &batches)
    });
    match exported {
        Ok(bytes) if with_audit => {
            let all = store::AuditQuery {
                limit: usize::MAX,
                ..Default::default()
            };
            match store::read_audit(&state.data_dir, id, &all) {
                Ok(page) => Response::json(
                    200,
                    json!({
                        "format": EXPORT_BUNDLE_FORMAT,
                        "project": String::from_utf8_lossy(&bytes),
                        "audit": page.records,
                    }),
                ),
                Err(e) => Response::json_error(500, &format!("export failed: {e}")),
            }
        }
        Ok(bytes) => Response {
            status: 200,
            content_type: "application/json",
            body: bytes,
        },
        Err(StoreError::NotFound(_)) => Response::json_error(404, "no such project"),
        Err(e) => Response::json_error(500, &format!("export failed: {e}")),
    }
}

/// Write an audit event; on failure the op log still carries the mutation
/// (user, seq, op, old/new are derivable by replay), so the request is not
/// failed over the audit copy (phase-1 threat model, §7).
fn audit(state: &ServerState, project_id: &str, event: store::AuditEvent) {
    if let Err(e) = store::record_audit(&state.data_dir, project_id, event) {
        tracing::error!(error = %e, project = project_id, "audit write failed");
    }
}

/// Load the project's runtime into the registry on first use (§5: state
/// is derived from the snapshot plus the op log).
///
/// The files are read without the registry's lock, so the other projects go
/// on. Appends to a project's logs are made under that lock and only while the
/// registry has the project, and only this function puts one there. So nothing
/// is appended to the logs it reads, and cuts at an unfinished end.
fn ensure_runtime(state: &ServerState, id: &str) -> Result<(), Response> {
    if state.projects.lock().contains_key(id) {
        return Ok(());
    }
    let _one_at_a_time = state.loading.lock();
    if state.projects.lock().contains_key(id) {
        return Ok(());
    }
    let pdir = store::projects_dir(&state.data_dir).join(id);
    match ops::load_runtime(&pdir) {
        Ok(runtime) => {
            state.projects.lock().insert(id.to_string(), runtime);
            Ok(())
        }
        Err(e) => Err(Response::json_error(
            500,
            &format!("project state failed to load: {e}"),
        )),
    }
}

type Registry = std::collections::BTreeMap<String, ops::ProjectRuntime>;

/// The registry, locked, with the project `id` in it. Another request may take
/// it out between the load and the lock ([`reload_if_unfinished`]); then it is
/// loaded again.
pub(crate) fn loaded<'a>(
    state: &'a ServerState,
    id: &str,
) -> Result<webprobe_support::sync::MutexGuard<'a, Registry>, Response> {
    loop {
        ensure_runtime(state, id)?;
        let registry = state.projects.lock();
        if registry.contains_key(id) {
            return Ok(registry);
        }
    }
}

/// After an append that left an unfinished frame in a log, forget the
/// project's state: nothing may be appended behind that frame. The next
/// request loads the project from disk, which removes the frame, or fails
/// while the disk does. The live feeds end and reconnect with `since=`.
fn reload_if_unfinished(registry: &mut Registry, id: &str, error: &StoreError) {
    if matches!(error, StoreError::Unfinished { .. }) {
        tracing::error!(error = %error, project = id, "the project is loaded again");
        registry.remove(id);
    }
}

/// `POST /v1/team/projects/{id}/ops`: one annotation op (§5.2). Validate,
/// append to the op log (fsynced), apply, audit, answer with the sequenced
/// record. A retry with a seen op_id returns the sequenced op instead of
/// applying twice (R2).
fn post_op(request: &IncomingRequest, state: &ServerState, id: &str, account: &str) -> Response {
    let role = match store::role_of(&state.data_dir, id, account) {
        Ok(Some(role)) => role,
        Ok(None) => return Response::json_error(403, "not a member of this project"),
        Err(StoreError::NotFound(_)) => return Response::json_error(404, "no such project"),
        Err(e) => return Response::json_error(500, &format!("read failed: {e}")),
    };
    let op: OpRequest = match serde_json::from_slice(&request.body) {
        Ok(op) => op,
        Err(e) => return Response::json_error(400, &format!("body is not an operation: {e}")),
    };
    // Without an id, a second op would be answered as a retry of the first.
    if op.op_id().is_empty() || op.op_id().len() > ops::MAX_OP_ID_BYTES {
        return Response::json_error(400, "op_id must be 1 to 128 bytes");
    }
    let pdir = store::projects_dir(&state.data_dir).join(id);
    let mut registry = match loaded(state, id) {
        Ok(registry) => registry,
        Err(response) => return response,
    };
    let runtime = registry.get_mut(id).expect("loaded");

    // R2: the idempotency check runs before the role gate and validation,
    // so a retried op returns its sequenced copy even if the author was
    // demoted to viewer since, or the op would now be rejected (r2
    // finding 5). It applies nothing new, and a member can read the feed
    // anyway, so answering it discloses nothing.
    if let Some(record) = runtime.record_for_op_id(op.op_id()) {
        return Response::json(200, json!({"op": record, "idempotent_replay": true}));
    }

    if role == Role::Viewer {
        let mut event = store::AuditEvent::rejected(
            account,
            op.name(),
            "the viewer role is read-only".to_string(),
        );
        event.op_id = Some(op.op_id().to_string());
        event.item_uuid = Some(op.item_uuid().to_string());
        audit(state, id, event);
        return Response::json_error(403, "the viewer role is read-only");
    }

    let (log_op, fields) = match ops::validate(runtime, role, account, &op) {
        Ok(validated) => validated,
        Err(rejection) => {
            let mut event =
                store::AuditEvent::rejected(account, op.name(), rejection.reason.clone());
            event.op_id = Some(op.op_id().to_string());
            event.item_uuid = rejection.audit.item_uuid.clone();
            event.comment_uuid = rejection.audit.comment_uuid.clone();
            event.field = rejection.audit.field;
            event.old = rejection.audit.old.clone();
            audit(state, id, event);
            return Response::json_error(rejection.status, &rejection.reason);
        }
    };

    let record = ops::sequence(runtime, account, op.op_id(), log_op);
    if let Err(e) = ops::append_op(&pdir, &record) {
        reload_if_unfinished(&mut registry, id, &e);
        return match e {
            StoreError::LogFull(cap) => Response::json_error(
                429,
                &format!("the op log reached its {cap} byte cap; compaction lands with slice 4"),
            ),
            StoreError::OpTooLarge(size) => Response::json_error(
                429,
                &format!("the op payload is {size} bytes, past the 64 KiB per-op cap"),
            ),
            _ => Response::json_error(500, &format!("the op could not be recorded: {e}")),
        };
    }
    ops::commit(runtime, &record);

    let mut event = store::AuditEvent::ok(account, op.name(), Some(op.op_id().to_string()));
    event.item_uuid = fields.item_uuid;
    event.comment_uuid = fields.comment_uuid;
    event.field = fields.field;
    event.old = fields.old;
    event.new = fields.new;
    event.op_seq = Some(record.seq);
    audit(state, id, event);

    Response::json(201, json!({"op": record}))
}

/// `POST /v1/team/projects/{id}/history`: a batch of history items a
/// member recorded after the upload (annotator or admin). The items the
/// project does not hold yet are stored, sequenced as one `history_added`
/// op and sent on the live feed; the audit log gets one record for the
/// batch with the count and the identities, never the bodies.
///
/// Answers: 201 `{"op": <record>, "added": [...], "duplicates": [...]}`;
/// 200 with `"op": null` when the project already holds every item; 200
/// with `"idempotent_replay": true` for a retried `op_id`; 413 when a cap
/// is passed (items per batch, bytes per item, bytes per batch).
fn post_history(
    request: &IncomingRequest,
    state: &ServerState,
    id: &str,
    account: &str,
) -> Response {
    use crate::history;
    const OP: &str = "history_added";
    let role = match store::role_of(&state.data_dir, id, account) {
        Ok(Some(role)) => role,
        Ok(None) => return Response::json_error(403, "not a member of this project"),
        Err(StoreError::NotFound(_)) => return Response::json_error(404, "no such project"),
        Err(e) => return Response::json_error(500, &format!("read failed: {e}")),
    };
    let push: history::HistoryPush = match serde_json::from_slice(&request.body) {
        Ok(push) => push,
        // serde's message names the field and position, not the content.
        Err(e) => {
            return Response::json_error(400, &format!("body is not a history batch: {e}"));
        }
    };
    if push.op_id.is_empty() || push.op_id.len() > ops::MAX_OP_ID_BYTES {
        return Response::json_error(400, "op_id must be 1 to 128 bytes");
    }
    let pdir = store::projects_dir(&state.data_dir).join(id);
    let mut registry = match loaded(state, id) {
        Ok(registry) => registry,
        Err(response) => return response,
    };
    let runtime = registry.get_mut(id).expect("loaded");

    // R2, as for annotation ops: a retried batch returns the op it was
    // sequenced as, before the role gate and the caps.
    if let Some(record) = runtime.record_for_op_id(&push.op_id) {
        let added = match &record.op {
            ops::LogOp::HistoryAdded { item_uuids } => item_uuids.clone(),
            _ => {
                return Response::json_error(409, "this op_id belongs to an op of another kind");
            }
        };
        return Response::json(
            200,
            json!({"op": record, "added": added, "duplicates": [], "idempotent_replay": true}),
        );
    }

    let rejected = |reason: &str, count: usize| {
        let mut event = store::AuditEvent::rejected(account, OP, reason.to_string());
        event.op_id = Some(push.op_id.clone());
        event.count = Some(count as u64);
        audit(state, id, event);
    };
    if role == Role::Viewer {
        rejected("the viewer role is read-only", push.items.len());
        return Response::json_error(403, "the viewer role is read-only");
    }
    if let Err(refusal) = history::validate_batch(&push.items) {
        rejected(&refusal.reason, push.items.len());
        return Response::json_error(refusal.status, &refusal.reason);
    }

    let (fresh, duplicates) = history::split_new(&runtime.items, push.items);
    if fresh.is_empty() {
        // Nothing changes, so nothing is sequenced or audited.
        return Response::json(
            200,
            json!({"op": null, "added": [], "duplicates": duplicates}),
        );
    }
    let added: Vec<String> = fresh.iter().map(|item| item.item_uuid.clone()).collect();
    let record = ops::sequence(
        runtime,
        account,
        &push.op_id,
        ops::LogOp::HistoryAdded {
            item_uuids: added.clone(),
        },
    );
    let batch = history::HistoryBatch {
        seq: record.seq,
        ts: record.ts,
        user: record.user.clone(),
        items: fresh,
    };
    // The items first, flushed; then the op that names them (`history`).
    let stored = history::append_batch(&pdir, &batch).and_then(|location| {
        if let Err(e) = ops::append_op(&pdir, &record) {
            // The op may be whole in the log after all, and then it names
            // the batch: the reload finds out.
            if matches!(e, StoreError::Unfinished { .. }) {
                return Err(e);
            }
            // No op names the batch: take it back out, so the sequence
            // this op did not get can go to another batch.
            if let Err(undo) = history::discard_batch(&pdir, location) {
                tracing::error!(error = %undo, project = id, "a history batch was not removed");
            }
            return Err(e);
        }
        Ok(location)
    });
    let location = match stored {
        Ok(location) => location,
        Err(e) => {
            reload_if_unfinished(&mut registry, id, &e);
            return match e {
                StoreError::LogFull(_) | StoreError::HistoryFull(_) => {
                    Response::json_error(429, &e.to_string())
                }
                StoreError::OpTooLarge(_) | StoreError::HistoryBatchTooLarge(_) => {
                    Response::json_error(413, &e.to_string())
                }
                _ => Response::json_error(500, &format!("the batch could not be recorded: {e}")),
            };
        }
    };
    // The location before the broadcast: a feed that receives the op
    // looks its items up under this same lock.
    runtime.history_batches.insert(record.seq, location);
    ops::commit(runtime, &record);

    let mut event = store::AuditEvent::ok(account, OP, Some(push.op_id.clone()));
    event.field = Some("history");
    event.count = Some(added.len() as u64);
    event.item_uuids = Some(added.clone());
    event.op_seq = Some(record.seq);
    audit(state, id, event);

    Response::json(
        201,
        json!({"op": record, "added": added, "duplicates": duplicates}),
    )
}

/// A page of `GET .../history` never holds more stored bytes than this
/// (one batch is always sent, whatever its size).
const HISTORY_PAGE_MAX_BYTES: usize = crate::history::MAX_HISTORY_BATCH_BYTES * 2;

/// `GET /v1/team/projects/{id}/history?after=SEQ&limit=N`: the history
/// added after the upload, for any member, as whole batches in sequence
/// order. `after` is an op sequence (0 or absent: from the start); `limit`
/// is the most items to return (1 to 500, default 100; a page always
/// holds at least one batch, so it can exceed the limit by part of a
/// batch). Answers `{"batches": [{"seq", "ts", "user", "items": [...]}],
/// "next": <the `after` of the next page, or null>, "seq": <the project's
/// current op sequence>}`. A client that attaches reads all pages, then
/// follows the feed from the `seq` it attached at; an item that arrives
/// both ways has the same `item_uuid`.
fn history_read(state: &ServerState, id: &str, account: &str, query: &str) -> Response {
    use crate::history;
    match store::role_of(&state.data_dir, id, account) {
        Ok(Some(_)) => {}
        Ok(None) => return Response::json_error(403, "not a member of this project"),
        Err(StoreError::NotFound(_)) => return Response::json_error(404, "no such project"),
        Err(e) => return Response::json_error(500, &format!("read failed: {e}")),
    }
    let mut after = 0u64;
    let mut limit = history::HISTORY_PAGE_DEFAULT_ITEMS;
    for pair in query.split('&').filter(|pair| !pair.is_empty()) {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        match name {
            "after" => match value.parse() {
                Ok(v) => after = v,
                Err(_) => {
                    return Response::json_error(
                        400,
                        "the after parameter must be a sequence number",
                    );
                }
            },
            "limit" => match value.parse::<usize>() {
                Ok(v) if (1..=history::HISTORY_PAGE_MAX_ITEMS).contains(&v) => limit = v,
                _ => return Response::json_error(400, "the limit parameter must be 1 to 500"),
            },
            _ => return Response::json_error(400, &format!("unknown history parameter {name}")),
        }
    }
    // Under the lock: choose the batches. The file reads happen after it.
    let (chosen, next, seq) = {
        let registry = match loaded(state, id) {
            Ok(registry) => registry,
            Err(response) => return response,
        };
        let runtime = &registry[id];
        let mut chosen = Vec::new();
        let mut next = None;
        let (mut items, mut bytes) = (0usize, 0usize);
        for (&batch_seq, &location) in runtime.history_batches.range(after + 1..) {
            if !chosen.is_empty() && (items >= limit || bytes >= HISTORY_PAGE_MAX_BYTES) {
                next = chosen.last().map(|(seq, _)| *seq);
                break;
            }
            items += match runtime.record_for_seq(batch_seq).map(|record| &record.op) {
                Some(ops::LogOp::HistoryAdded { item_uuids }) => item_uuids.len(),
                _ => 1,
            };
            bytes += location.len as usize;
            chosen.push((batch_seq, location));
        }
        (chosen, next, runtime.seq)
    };
    let pdir = store::projects_dir(&state.data_dir).join(id);
    // Each stored batch is already one JSON object: the page is put
    // together from those bytes, without a parse of the bodies.
    let mut body = b"{\"batches\":[".to_vec();
    for (index, (batch_seq, location)) in chosen.iter().enumerate() {
        match history::read_batch_json(&pdir, *batch_seq, *location) {
            Ok(json) => {
                if index > 0 {
                    body.push(b',');
                }
                body.extend_from_slice(&json);
            }
            Err(e) => return Response::json_error(500, &format!("history read failed: {e}")),
        }
    }
    body.extend_from_slice(b"],\"next\":");
    body.extend_from_slice(
        next.map_or("null".to_string(), |n| n.to_string())
            .as_bytes(),
    );
    body.extend_from_slice(format!(",\"seq\":{seq}}}").as_bytes());
    Response {
        status: 200,
        content_type: "application/json",
        body,
    }
}

/// `GET /v1/team/projects/{id}/snapshot`: the stored project bytes for
/// attach and resync (§9). Any member may read; unlike export this is the
/// feed's routine companion, so it is not audit-recorded (§7 records
/// mutations and the export that leaves the server).
fn snapshot(state: &ServerState, id: &str, account: &str) -> Response {
    match store::role_of(&state.data_dir, id, account) {
        Ok(Some(_)) => {}
        Ok(None) => return Response::json_error(403, "not a member of this project"),
        Err(StoreError::NotFound(_)) => return Response::json_error(404, "no such project"),
        Err(e) => return Response::json_error(500, &format!("read failed: {e}")),
    }
    let path = store::projects_dir(&state.data_dir)
        .join(id)
        .join(store::SNAPSHOT_FILE);
    match std::fs::read(path) {
        Ok(bytes) => Response {
            status: 200,
            content_type: "application/octet-stream",
            body: bytes,
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Response::json_error(404, "no such project")
        }
        Err(e) => Response::json_error(500, &format!("snapshot read failed: {e}")),
    }
}

/// `GET /v1/team/projects/{id}/annotations`: current annotation state and
/// the sequence it reflects (§5), so a client resyncing from a snapshot
/// knows which ops it still lacks; `user` is the account asking, so a client
/// can tell its own comments. Any member may read.
fn annotations(state: &ServerState, id: &str, account: &str) -> Response {
    match store::role_of(&state.data_dir, id, account) {
        Ok(Some(_)) => {}
        Ok(None) => return Response::json_error(403, "not a member of this project"),
        Err(StoreError::NotFound(_)) => return Response::json_error(404, "no such project"),
        Err(e) => return Response::json_error(500, &format!("read failed: {e}")),
    }
    let registry = match loaded(state, id) {
        Ok(registry) => registry,
        Err(response) => return response,
    };
    let runtime = &registry[id];
    Response::json(
        200,
        json!({"seq": runtime.seq, "annotations": runtime.annotations, "user": account}),
    )
}

/// The most audit records one page returns, and the default page.
const AUDIT_PAGE_MAX: usize = 500;
/// The `format` tag of an export bundle that carries the audit log.
pub const EXPORT_BUNDLE_FORMAT: &str = "webprobe-team-export/1";
const AUDIT_PAGE_DEFAULT: usize = 100;

/// `GET /v1/team/projects/{id}/audit` (design §7 read path): who changed
/// what, for any member, filtered by `user`, `op` and `item`, paged by
/// `after` (a sequence number) and `limit`; `next` is the cursor for the
/// following page, null on the last.
fn audit_read(state: &ServerState, id: &str, account: &str, query: &str) -> Response {
    match store::role_of(&state.data_dir, id, account) {
        Ok(Some(_)) => {}
        Ok(None) => return Response::json_error(403, "not a member of this project"),
        Err(StoreError::NotFound(_)) => return Response::json_error(404, "no such project"),
        Err(e) => return Response::json_error(500, &format!("read failed: {e}")),
    }
    let mut q = store::AuditQuery {
        limit: AUDIT_PAGE_DEFAULT,
        ..Default::default()
    };
    for pair in query.split('&').filter(|pair| !pair.is_empty()) {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        let value = webprobe_support::util::url_decode(&value.replace('+', " "));
        match name {
            "after" => match value.parse() {
                Ok(v) => q.after = v,
                Err(_) => {
                    return Response::json_error(
                        400,
                        "the after parameter must be a sequence number",
                    );
                }
            },
            "limit" => match value.parse::<usize>() {
                Ok(v) if (1..=AUDIT_PAGE_MAX).contains(&v) => q.limit = v,
                _ => return Response::json_error(400, "the limit parameter must be 1 to 500"),
            },
            "before" => match value.parse() {
                Ok(v) => q.before = Some(v),
                Err(_) => {
                    return Response::json_error(
                        400,
                        "the before parameter must be a sequence number",
                    );
                }
            },
            // #1471: the newest matches, for a view of recent activity.
            "order" => match value.as_str() {
                "newest" => q.newest = true,
                "oldest" => q.newest = false,
                _ => return Response::json_error(400, "the order parameter is newest or oldest"),
            },
            "user" => q.user = Some(value),
            "op" => q.op = Some(value),
            "item" => q.item_uuid = Some(value),
            _ => return Response::json_error(400, &format!("unknown audit filter {name}")),
        }
    }
    match store::read_audit(&state.data_dir, id, &q) {
        Ok(page) => Response::json(
            200,
            json!({"records": page.records, "next": page.next, "previous": page.previous}),
        ),
        Err(StoreError::NotFound(_)) => Response::json_error(404, "no such project"),
        Err(e) => Response::json_error(500, &format!("read failed: {e}")),
    }
}

/// `GET /v1/team/projects/{id}/ops` is the live feed (§9): a long-lived
/// text/event-stream response the one-shot dispatcher cannot return, so
/// the HTTP layer asks here first. `Some(Ok)` serves the stream,
/// `Some(Err)` answers with an ordinary error response, `None` is not a
/// feed request.
pub fn event_stream_target(
    request: &IncomingRequest,
    state: &ServerState,
) -> Option<Result<(String, u64), Response>> {
    if request.method != "GET" {
        return None;
    }
    let (path, query) = match request.path.split_once('?') {
        Some((path, query)) => (path, query),
        None => (request.path.as_str(), ""),
    };
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let ["v1", "team", "projects", id, "ops"] = segments.as_slice() else {
        return None;
    };
    Some(feed_checks(request, state, id, query))
}

fn feed_checks(
    request: &IncomingRequest,
    state: &ServerState,
    id: &str,
    query: &str,
) -> Result<(String, u64), Response> {
    let account = authenticate(&request.headers, &state.accounts).ok_or_else(unauthorized)?;
    match store::role_of(&state.data_dir, id, &account) {
        // Every member may read the feed; the viewer role is read-only
        // about writes, not about watching them.
        Ok(Some(_)) => {}
        Ok(None) => return Err(Response::json_error(403, "not a member of this project")),
        Err(StoreError::NotFound(_)) => return Err(Response::json_error(404, "no such project")),
        Err(e) => return Err(Response::json_error(500, &format!("read failed: {e}"))),
    }
    let mut since = 0u64;
    for pair in query.split('&').filter(|pair| !pair.is_empty()) {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        if name != "since" {
            continue;
        }
        since = value.parse::<u64>().map_err(|_| {
            Response::json_error(400, "the since parameter must be a sequence number")
        })?;
    }
    Ok((id.to_string(), since))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::sync::Arc;

    fn request(method: &str, path: &str, token: Option<&str>, body: &[u8]) -> IncomingRequest {
        let mut headers = vec![("Host".to_string(), "127.0.0.1".to_string())];
        if let Some(token) = token {
            headers.push(("Authorization".to_string(), format!("Bearer {token}")));
        }
        IncomingRequest {
            method: method.to_string(),
            path: path.to_string(),
            headers,
            body: body.to_vec(),
        }
    }

    fn state_with_account(tag: &str) -> (std::path::PathBuf, Arc<ServerState>, String) {
        let dir = crate::test_dir(tag);
        let token = crate::accounts::add(&dir.join(crate::accounts::ACCOUNTS_FILE_NAME), "ana")
            .expect("add");
        let state = Arc::new(ServerState::new(dir.clone()));
        (dir, state, token)
    }

    fn project_doc() -> Vec<u8> {
        serde_json::to_vec(&webprobe_engine::project::ProjectData::new_project()).expect("doc")
    }

    #[test]
    fn invalid_utf8_is_rejected_not_lossy_parsed() {
        assert!(matches!(
            parse_project_body(&[0xff, 0xfe, b'{']),
            Err(BodyError::NotUtf8)
        ));
        // The on-disk header form still parses.
        let mut doc = webprobe_engine::project::PROJECT_MAGIC.to_string();
        doc.push_str(" 14\n");
        doc.push_str(&String::from_utf8(project_doc()).expect("utf8"));
        assert!(parse_project_body(doc.as_bytes()).is_ok());
    }

    #[test]
    fn auth_is_required_for_everything() {
        let (_dir, state, token) = state_with_account("routes-auth");
        for (method, path) in [
            ("GET", "/v1/team/projects"),
            ("POST", "/v1/team/projects"),
            ("GET", "/v1/team/projects/00000000000000000000000000000000"),
        ] {
            let denied = dispatch(&request(method, path, None, &[]), &state);
            assert_eq!(denied.status, 401, "{method} {path}");
            let denied = dispatch(&request(method, path, Some("wrong"), &[]), &state);
            assert_eq!(denied.status, 401, "{method} {path} bad token");
        }
        let ok = dispatch(
            &request("GET", "/v1/team/projects", Some(&token), &[]),
            &state,
        );
        assert_eq!(ok.status, 200);
    }

    #[test]
    fn upload_then_export_is_a_round_trip() {
        let (_dir, state, token) = state_with_account("routes-roundtrip");
        let created = dispatch(
            &request("POST", "/v1/team/projects", Some(&token), &project_doc()),
            &state,
        );
        assert_eq!(
            created.status,
            201,
            "{}",
            String::from_utf8_lossy(&created.body)
        );
        let body: serde_json::Value = serde_json::from_slice(&created.body).expect("json");
        let id = body["project_id"].as_str().expect("id").to_string();

        let listed = dispatch(
            &request("GET", "/v1/team/projects", Some(&token), &[]),
            &state,
        );
        assert_eq!(listed.status, 200);
        assert!(String::from_utf8_lossy(&listed.body).contains(&id));

        let meta = dispatch(
            &request("GET", &format!("/v1/team/projects/{id}"), Some(&token), &[]),
            &state,
        );
        assert_eq!(meta.status, 200);
        assert!(String::from_utf8_lossy(&meta.body).contains("\"admin\""));

        let exported = dispatch(
            &request(
                "GET",
                &format!("/v1/team/projects/{id}/export"),
                Some(&token),
                &[],
            ),
            &state,
        );
        assert_eq!(exported.status, 200);
        // Byte-faithful to the stored snapshot: the on-disk header line
        // leads the JSON.
        assert!(
            exported
                .body
                .starts_with(webprobe_engine::project::PROJECT_MAGIC.as_bytes()),
            "export keeps the on-disk document form"
        );
        let parsed: webprobe_engine::project::ProjectData =
            parse_project_body(&exported.body).expect("export parses as a project");
        let uploaded: webprobe_engine::project::ProjectData =
            serde_json::from_slice(&project_doc()).expect("upload parses as a project");
        assert_eq!(parsed.version, uploaded.version);

        // With the audit log: a bundle whose project text is the same
        // snapshot and whose audit ends with this export's own record.
        let bundle = dispatch(
            &request(
                "GET",
                &format!("/v1/team/projects/{id}/export?include=audit"),
                Some(&token),
                &[],
            ),
            &state,
        );
        assert_eq!(bundle.status, 200);
        let bundle: serde_json::Value = serde_json::from_slice(&bundle.body).expect("bundle json");
        assert_eq!(bundle["format"], EXPORT_BUNDLE_FORMAT);
        assert_eq!(
            bundle["project"].as_str().expect("project text").as_bytes(),
            &exported.body[..],
            "the bundled project is the byte-faithful snapshot"
        );
        let audit = bundle["audit"].as_array().expect("audit");
        let ops: Vec<&str> = audit.iter().filter_map(|r| r["op"].as_str()).collect();
        assert_eq!(ops.first(), Some(&"import"), "{ops:?}");
        assert_eq!(ops[ops.len() - 2..], ["export", "export"], "{ops:?}");
        let seqs: Vec<u64> = audit.iter().filter_map(|r| r["seq"].as_u64()).collect();
        assert!(
            seqs.windows(2).all(|w| w[1] == w[0] + 1),
            "gap-free: {seqs:?}"
        );
        let odd = dispatch(
            &request(
                "GET",
                &format!("/v1/team/projects/{id}/export?include=everything"),
                Some(&token),
                &[],
            ),
            &state,
        );
        assert_eq!(odd.status, 400);

        // A malformed body is a 400, and unknown paths stay 404.
        let bad = dispatch(
            &request("POST", "/v1/team/projects", Some(&token), b"not json"),
            &state,
        );
        assert_eq!(bad.status, 400);
        let missing = dispatch(&request("GET", "/v1/team/nope", Some(&token), &[]), &state);
        assert_eq!(missing.status, 404);
    }

    fn project_doc_with_item(uuid: &str) -> Vec<u8> {
        let mut data = webprobe_engine::project::ProjectData::new_project();
        let entry = webprobe_support::hist::HistEntry {
            item_uuid: Some(uuid.to_string()),
            ..Default::default()
        };
        data.history
            .push(webprobe_engine::project::ProjectHistory::from_entry(&entry));
        serde_json::to_vec(&data).expect("doc")
    }

    #[test]
    fn annotation_ops_sequence_audit_and_stay_idempotent() {
        let (dir, state, token) = state_with_account("routes-ops");
        let created = dispatch(
            &request(
                "POST",
                "/v1/team/projects",
                Some(&token),
                &project_doc_with_item("item-a"),
            ),
            &state,
        );
        assert_eq!(created.status, 201);
        let body: serde_json::Value = serde_json::from_slice(&created.body).expect("json");
        let id = body["project_id"].as_str().expect("id").to_string();
        let ops = format!("/v1/team/projects/{id}/ops");

        let add = br#"{"op":"add_comment","item_uuid":"item-a","op_id":"op-1","body":"hello"}"#;
        let first = dispatch(&request("POST", &ops, Some(&token), add), &state);
        assert_eq!(
            first.status,
            201,
            "{}",
            String::from_utf8_lossy(&first.body)
        );
        let sequenced: serde_json::Value = serde_json::from_slice(&first.body).expect("json");
        assert_eq!(sequenced["op"]["seq"], 1);
        let comment_uuid = sequenced["op"]["comment_uuid"]
            .as_str()
            .expect("comment_uuid")
            .to_string();

        // A retry with the same op_id returns the sequenced op (R2).
        let retry = dispatch(&request("POST", &ops, Some(&token), add), &state);
        assert_eq!(retry.status, 200);
        let replayed: serde_json::Value = serde_json::from_slice(&retry.body).expect("json");
        assert_eq!(replayed["op"]["seq"], 1);
        assert_eq!(replayed["idempotent_replay"], true);

        // A viewer's attempt is rejected and audit-logged.
        let bo = crate::accounts::add(&dir.join(crate::accounts::ACCOUNTS_FILE_NAME), "bo")
            .expect("add bo");
        store::set_role(&dir, &id, "bo", Role::Viewer).expect("role");
        let denied = dispatch(
            &request(
                "POST",
                &ops,
                Some(&bo),
                br#"{"op":"add_comment","item_uuid":"item-a","op_id":"op-bo","body":"nope"}"#,
            ),
            &state,
        );
        assert_eq!(denied.status, 403);

        // Delete then edit: tombstone wins (R5), the rejection is audited.
        let delete = serde_json::json!({
            "op": "delete_comment",
            "item_uuid": "item-a",
            "op_id": "op-2",
            "comment_uuid": comment_uuid,
        })
        .to_string();
        let deleted = dispatch(
            &request("POST", &ops, Some(&token), delete.as_bytes()),
            &state,
        );
        assert_eq!(
            deleted.status,
            201,
            "{}",
            String::from_utf8_lossy(&deleted.body)
        );
        let edit = serde_json::json!({
            "op": "edit_comment",
            "item_uuid": "item-a",
            "op_id": "op-3",
            "comment_uuid": comment_uuid,
            "body": "back",
        })
        .to_string();
        let rejected = dispatch(
            &request("POST", &ops, Some(&token), edit.as_bytes()),
            &state,
        );
        assert_eq!(rejected.status, 409);

        // Unknown items and unknown projects are 404s.
        let ghost = dispatch(
            &request(
                "POST",
                &ops,
                Some(&token),
                br#"{"op":"set_highlight","item_uuid":"no-such","op_id":"op-4","highlight":"red"}"#,
            ),
            &state,
        );
        assert_eq!(ghost.status, 404);

        // The audit trail carries sequenced ops AND rejected attempts.
        let audit =
            std::fs::read_to_string(store::projects_dir(&dir).join(&id).join(store::AUDIT_FILE))
                .expect("audit");
        assert!(audit.contains("\"op\":\"import\""), "{audit}");
        assert!(audit.contains("\"op\":\"add_comment\""), "{audit}");
        assert!(audit.contains("\"op_seq\":1"), "{audit}");
        assert!(audit.contains("\"result\":\"rejected\""), "{audit}");
        assert!(audit.contains("tombstone"), "{audit}");
    }

    #[test]
    fn over_the_wire_from_a_loopback_socket() {
        let (dir, state, token) = state_with_account("routes-wire");
        let listener = crate::http::bind("127.0.0.1:0".parse().expect("addr"), &dir).expect("bind");
        let addr = listener.local_addr().expect("addr");
        webprobe_support::util::spawn_named("teamserver-test-accept", move || {
            crate::http::accept_loop(listener, state);
        });

        let doc = project_doc();
        let port = addr.port();
        let request_text = format!(
            concat!(
                "POST /v1/team/projects HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n",
                "Authorization: Bearer {token}\r\nContent-Length: {}\r\n",
                "Connection: close\r\n\r\n"
            ),
            doc.len(),
            port = port,
            token = token,
        );
        let mut stream = std::net::TcpStream::connect(addr).expect("connect");
        stream.write_all(request_text.as_bytes()).expect("write");
        stream.write_all(&doc).expect("write body");
        let mut response = Vec::new();
        stream.read_to_end(&mut response).expect("read");
        let text = String::from_utf8_lossy(&response);
        assert!(text.starts_with("HTTP/1.1 201"), "{text}");

        // No token: 401 over the same wire.
        let mut stream = std::net::TcpStream::connect(addr).expect("connect");
        let unauthenticated = format!(
            "GET /v1/team/projects HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(unauthenticated.as_bytes()).expect("write");
        let mut response = Vec::new();
        stream.read_to_end(&mut response).expect("read");
        assert!(String::from_utf8_lossy(&response).starts_with("HTTP/1.1 401"));
    }

    fn upload_project_with_item(state: &ServerState, token: &str) -> String {
        let created = dispatch(
            &request(
                "POST",
                "/v1/team/projects",
                Some(token),
                &project_doc_with_item("item-a"),
            ),
            state,
        );
        assert_eq!(
            created.status,
            201,
            "{}",
            String::from_utf8_lossy(&created.body)
        );
        let body: serde_json::Value = serde_json::from_slice(&created.body).expect("json");
        body["project_id"].as_str().expect("id").to_string()
    }

    /// `/dev/full` refuses the write and cannot be cut back either: the
    /// project is loaded again before the next append (#1784).
    #[cfg(target_os = "linux")]
    #[test]
    fn an_append_that_cannot_be_undone_reloads_the_project() {
        let (dir, state, token) = state_with_account("routes-unfinished");
        let id = upload_project_with_item(&state, &token);
        let post = |op_id: &str| {
            let body = format!(
                r#"{{"op":"add_comment","item_uuid":"item-a","op_id":"{op_id}","body":"{op_id}"}}"#
            );
            dispatch(
                &request(
                    "POST",
                    &format!("/v1/team/projects/{id}/ops"),
                    Some(&token),
                    body.as_bytes(),
                ),
                &state,
            )
        };
        assert_eq!(post("op-1").status, 201);
        let log = ops::ops_log_path(&store::projects_dir(&dir).join(&id));
        let aside = log.with_extension("aside");
        std::fs::rename(&log, &aside).expect("aside");
        std::os::unix::fs::symlink("/dev/full", &log).expect("link");
        assert_eq!(post("op-2").status, 500);
        assert!(!state.projects.lock().contains_key(&id));

        std::fs::remove_file(&log).expect("unlink");
        std::fs::rename(&aside, &log).expect("back");
        assert_eq!(post("op-2").status, 201);
        state.projects.lock().clear();
        assert!(ensure_runtime(&state, &id).is_ok());
        assert_eq!(state.projects.lock()[&id].log.len(), 2);
    }

    #[test]
    fn snapshot_and_annotations_are_member_reads() {
        let (dir, state, token) = state_with_account("routes-reads");
        let id = upload_project_with_item(&state, &token);
        let posted = dispatch(
            &request(
                "POST",
                &format!("/v1/team/projects/{id}/ops"),
                Some(&token),
                br#"{"op":"add_comment","item_uuid":"item-a","op_id":"op-1","body":"looks odd"}"#,
            ),
            &state,
        );
        assert_eq!(
            posted.status,
            201,
            "{}",
            String::from_utf8_lossy(&posted.body)
        );

        // A viewer member may read both; a non-member may read neither.
        let viewer = crate::accounts::add(&dir.join(crate::accounts::ACCOUNTS_FILE_NAME), "vic")
            .expect("add");
        store::set_role(&dir, &id, "vic", Role::Viewer).expect("role");
        let outsider = crate::accounts::add(&dir.join(crate::accounts::ACCOUNTS_FILE_NAME), "eve")
            .expect("add");

        let snapshot = dispatch(
            &request(
                "GET",
                &format!("/v1/team/projects/{id}/snapshot"),
                Some(&viewer),
                &[],
            ),
            &state,
        );
        assert_eq!(
            snapshot.status,
            200,
            "{}",
            String::from_utf8_lossy(&snapshot.body)
        );
        assert!(
            snapshot
                .body
                .starts_with(webprobe_engine::project::PROJECT_MAGIC.as_bytes()),
            "the snapshot serves the stored document form"
        );
        let denied = dispatch(
            &request(
                "GET",
                &format!("/v1/team/projects/{id}/snapshot"),
                Some(&outsider),
                &[],
            ),
            &state,
        );
        assert_eq!(denied.status, 403);

        let annotations = dispatch(
            &request(
                "GET",
                &format!("/v1/team/projects/{id}/annotations"),
                Some(&viewer),
                &[],
            ),
            &state,
        );
        assert_eq!(
            annotations.status,
            200,
            "{}",
            String::from_utf8_lossy(&annotations.body)
        );
        let body: serde_json::Value = serde_json::from_slice(&annotations.body).expect("json");
        assert_eq!(body["seq"], 1);
        assert!(body["user"].is_string());
        let text = body.to_string();
        assert!(text.contains("looks odd"), "{text}");
        let denied = dispatch(
            &request(
                "GET",
                &format!("/v1/team/projects/{id}/annotations"),
                Some(&outsider),
                &[],
            ),
            &state,
        );
        assert_eq!(denied.status, 403);
    }

    /// While a whole project is on its way in or out, or another one is being
    /// loaded, comments go on (#1787).
    #[test]
    fn a_transfer_or_a_load_does_not_stop_a_loaded_project() {
        let (_dir, state, token) = state_with_account("routes-transfer");
        let id = upload_project_with_item(&state, &token);
        let post = |op_id: &str| {
            let body = format!(
                r#"{{"op":"add_comment","item_uuid":"item-a","op_id":"{op_id}","body":"b"}}"#
            );
            let path = format!("/v1/team/projects/{id}/ops");
            dispatch(
                &request("POST", &path, Some(&token), body.as_bytes()),
                &state,
            )
            .status
        };
        assert_eq!(post("op-1"), 201);

        let transfer = state.transfers.lock();
        let loading = state.loading.lock();
        let export = {
            let (state, token, id) = (state.clone(), token.clone(), id.clone());
            webprobe_support::util::spawn_named("teamserver-export-test", move || {
                let path = format!("/v1/team/projects/{id}/export");
                dispatch(&request("GET", &path, Some(&token), b""), &state).status
            })
        };
        assert_eq!(post("op-2"), 201);
        drop((transfer, loading));
        assert_eq!(export.join().expect("export"), 200);
    }

    /// The first op without an id would answer every later one (#1787).
    #[test]
    fn an_op_without_an_id_is_refused() {
        let (_dir, state, token) = state_with_account("routes-no-op-id");
        let id = upload_project_with_item(&state, &token);
        let body = br#"{"op":"add_comment","item_uuid":"item-a","op_id":"","body":"hi"}"#;
        let path = format!("/v1/team/projects/{id}/ops");
        let refused = dispatch(&request("POST", &path, Some(&token), body), &state);
        assert_eq!(refused.status, 400);
    }

    /// r2 finding 5: a member demoted to viewer after their op sequenced
    /// still gets the idempotent replay on retry (R2); a fresh op_id meets
    /// the read-only gate as before.
    #[test]
    fn a_demoted_members_retry_replays_instead_of_rejecting() {
        let (dir, state, _token) = state_with_account("routes-demoted");
        let id = upload_project_with_item(&state, &_token);
        let bob = crate::accounts::add(&dir.join(crate::accounts::ACCOUNTS_FILE_NAME), "bob")
            .expect("add");
        store::set_role(&dir, &id, "bob", Role::Annotator).expect("role");
        let ops = format!("/v1/team/projects/{id}/ops");
        let body = br#"{"op":"add_comment","item_uuid":"item-a","op_id":"bob-1","body":"hi"}"#;
        let posted = dispatch(&request("POST", &ops, Some(&bob), body), &state);
        assert_eq!(
            posted.status,
            201,
            "{}",
            String::from_utf8_lossy(&posted.body)
        );

        store::set_role(&dir, &id, "bob", Role::Viewer).expect("role");
        let replayed = dispatch(&request("POST", &ops, Some(&bob), body), &state);
        assert_eq!(
            replayed.status,
            200,
            "{}",
            String::from_utf8_lossy(&replayed.body)
        );
        assert!(String::from_utf8_lossy(&replayed.body).contains("idempotent_replay"));

        let fresh = dispatch(
            &request(
                "POST",
                &ops,
                Some(&bob),
                br#"{"op":"add_comment","item_uuid":"item-a","op_id":"bob-2","body":"new"}"#,
            ),
            &state,
        );
        assert_eq!(fresh.status, 403);
    }

    /// F-26 acceptance 2 through the read path (§7): two members annotate
    /// one item; the audit log names who did what, with before and after
    /// values, in gap-free order; it filters by user, op and item, pages
    /// with a cursor, and is closed to non-members.
    #[test]
    fn the_audit_log_says_who_changed_what() {
        let (dir, state, ana) = state_with_account("routes-audit-read");
        let id = upload_project_with_item(&state, &ana);
        let accounts = dir.join(crate::accounts::ACCOUNTS_FILE_NAME);
        let bob = crate::accounts::add(&accounts, "bob").expect("add");
        let eve = crate::accounts::add(&accounts, "eve").expect("add");
        store::set_role(&dir, &id, "bob", Role::Annotator).expect("role");
        let ops = format!("/v1/team/projects/{id}/ops");
        for (token, body) in [
            (
                &ana,
                &br#"{"op":"add_comment","item_uuid":"item-a","op_id":"a-1","body":"from ana"}"#[..],
            ),
            (
                &bob,
                &br#"{"op":"add_comment","item_uuid":"item-a","op_id":"b-1","body":"from bob"}"#[..],
            ),
        ] {
            let r = dispatch(&request("POST", &ops, Some(token), body), &state);
            assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.body));
        }
        let read = |token: &str, query: &str| {
            let r = dispatch(
                &request(
                    "GET",
                    &format!("/v1/team/projects/{id}/audit{query}"),
                    Some(token),
                    &[],
                ),
                &state,
            );
            let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap_or_default();
            (r.status, v)
        };
        let (status, all) = read(&ana, "");
        assert_eq!(status, 200);
        let records = all["records"].as_array().expect("records");
        let seqs: Vec<u64> = records.iter().filter_map(|r| r["seq"].as_u64()).collect();
        assert_eq!(
            seqs,
            (1..=seqs.len() as u64).collect::<Vec<_>>(),
            "gap-free"
        );
        assert_eq!(records[0]["op"], "import");
        let by_bob = read(&bob, "?user=bob&item=item-a").1;
        let by_bob = by_bob["records"].as_array().expect("records");
        assert_eq!(by_bob.len(), 1, "{by_bob:?}");
        assert_eq!(by_bob[0]["user"], "bob");
        assert_eq!(by_bob[0]["op"], "add_comment");
        assert_eq!(by_bob[0]["new"], "from bob");
        let first = read(&ana, "?op=add_comment&limit=1").1;
        assert_eq!(first["records"][0]["user"], "ana");
        let after = first["next"].as_u64().expect("a next page");
        let second = read(&ana, &format!("?op=add_comment&limit=1&after={after}")).1;
        assert_eq!(second["records"][0]["user"], "bob");
        assert!(second["next"].is_null(), "the last page");
        // #1471: the newest page, bounded, and the page before it.
        let total = seqs.len() as u64;
        let newest = read(&ana, "?order=newest&limit=2").1;
        let newest_seqs: Vec<u64> = newest["records"]
            .as_array()
            .expect("records")
            .iter()
            .filter_map(|r| r["seq"].as_u64())
            .collect();
        assert_eq!(newest_seqs, [total - 1, total], "in sequence order");
        assert!(newest["next"].is_null());
        let previous = newest["previous"].as_u64().expect("an earlier page");
        assert_eq!(previous, total - 1);
        let older = read(&ana, &format!("?order=newest&limit=500&before={previous}")).1;
        let older = older["records"].as_array().expect("records").clone();
        assert_eq!(older.len() as u64, total - 2);
        assert_eq!(older.last().unwrap()["seq"].as_u64(), Some(total - 2));
        assert!(read(&ana, "?order=newest&limit=500").1["previous"].is_null());
        assert_eq!(read(&ana, "?order=sideways").0, 400);
        assert_eq!(read(&ana, "?before=x").0, 400);
        assert_eq!(read(&eve, "").0, 403, "not a member");
        assert_eq!(read(&ana, "?limit=0").0, 400);
        assert_eq!(read(&ana, "?colour=red").0, 400);
    }

    /// Read from `stream` until `needle` appears or the deadline passes.
    fn read_until(stream: &mut std::net::TcpStream, needle: &str) -> String {
        stream
            .set_read_timeout(Some(std::time::Duration::from_millis(200)))
            .expect("timeout");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        while std::time::Instant::now() < deadline {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    if String::from_utf8_lossy(&buf).contains(needle) {
                        break;
                    }
                }
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut => {}
                Err(e) => panic!("read failed: {e}"),
            }
        }
        String::from_utf8_lossy(&buf).to_string()
    }

    #[test]
    fn event_stream_replays_then_streams_live_ops() {
        let (dir, state, token) = state_with_account("routes-sse");
        let id = upload_project_with_item(&state, &token);
        let ops_path = format!("/v1/team/projects/{id}/ops");
        let first = dispatch(
            &request(
                "POST",
                &ops_path,
                Some(&token),
                br#"{"op":"add_comment","item_uuid":"item-a","op_id":"op-1","body":"one"}"#,
            ),
            &state,
        );
        assert_eq!(
            first.status,
            201,
            "{}",
            String::from_utf8_lossy(&first.body)
        );

        let listener = crate::http::bind("127.0.0.1:0".parse().expect("addr"), &dir).expect("bind");
        let addr = listener.local_addr().expect("addr");
        let serving = Arc::clone(&state);
        webprobe_support::util::spawn_named("teamserver-test-accept", move || {
            crate::http::accept_loop(listener, serving);
        });
        let port = addr.port();

        let feed_request = |since: &str, token: &str| {
            format!(
                concat!(
                    "GET {ops_path}?since={since} HTTP/1.1\r\n",
                    "Host: 127.0.0.1:{port}\r\n",
                    "Authorization: Bearer {token}\r\n\r\n"
                ),
                ops_path = ops_path,
                since = since,
                port = port,
                token = token
            )
        };

        // Replay from the start, then a live op committed after the
        // subscription is registered.
        let mut stream = std::net::TcpStream::connect(addr).expect("connect");
        stream
            .write_all(feed_request("0", &token).as_bytes())
            .expect("write");
        let replayed = read_until(&mut stream, "\"seq\":1");
        assert!(replayed.starts_with("HTTP/1.1 200"), "{replayed}");
        assert!(
            replayed.contains("Content-Type: text/event-stream"),
            "{replayed}"
        );
        assert!(replayed.contains("id: 1\nevent: op\ndata: "), "{replayed}");
        assert!(replayed.contains("\"add_comment\""), "{replayed}");

        // The replayed frame proves the subscription is registered (both
        // happen under the registry lock), so this commit must stream.
        let second = dispatch(
            &request(
                "POST",
                &ops_path,
                Some(&token),
                br#"{"op":"set_highlight","item_uuid":"item-a","op_id":"op-2","highlight":"red"}"#,
            ),
            &state,
        );
        assert_eq!(
            second.status,
            201,
            "{}",
            String::from_utf8_lossy(&second.body)
        );
        let live = read_until(&mut stream, "\"seq\":2");
        assert!(live.contains("\"set_highlight\""), "{live}");

        // since=1 skips the first op; a viewer may watch the feed.
        let viewer = crate::accounts::add(&dir.join(crate::accounts::ACCOUNTS_FILE_NAME), "vic")
            .expect("add");
        store::set_role(&dir, &id, "vic", Role::Viewer).expect("role");
        let mut stream = std::net::TcpStream::connect(addr).expect("connect");
        stream
            .write_all(feed_request("1", &viewer).as_bytes())
            .expect("write");
        let replayed = read_until(&mut stream, "\"seq\":2");
        assert!(!replayed.contains("\"seq\":1"), "{replayed}");
        assert!(replayed.contains("\"seq\":2"), "{replayed}");

        // A malformed since is an ordinary 400, not a stream.
        let mut stream = std::net::TcpStream::connect(addr).expect("connect");
        stream
            .write_all(feed_request("abc", &token).as_bytes())
            .expect("write");
        let mut response = Vec::new();
        stream.read_to_end(&mut response).expect("read");
        assert!(String::from_utf8_lossy(&response).starts_with("HTTP/1.1 400"));
    }
    fn json_of(response: &Response) -> serde_json::Value {
        serde_json::from_slice(&response.body)
            .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&response.body)))
    }

    fn history_body(op_id: &str, items: &[crate::history::HistoryItem]) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({"op_id": op_id, "items": items})).expect("body")
    }

    #[test]
    fn pushed_history_is_stored_once_sequenced_audited_and_survives_a_restart() {
        use crate::history::tests::item;
        let (dir, state, token) = state_with_account("routes-history");
        let created = dispatch(
            &request(
                "POST",
                "/v1/team/projects",
                Some(&token),
                &project_doc_with_item("item-a"),
            ),
            &state,
        );
        let id = json_of(&created)["project_id"]
            .as_str()
            .expect("id")
            .to_string();
        let path = format!("/v1/team/projects/{id}/history");
        let secret_request = b"GET /one HTTP/1.1\r\nCookie: session=SECRET-COOKIE\r\n\r\n";
        let binary = [0u8, 255, 1, 254];

        // One new item, one the snapshot already holds, one repeated.
        let batch = [
            item("item-b", secret_request, Some(&binary)),
            item("item-a", b"dup", None),
            item("item-b", b"second copy", None),
        ];
        let first = dispatch(
            &request("POST", &path, Some(&token), &history_body("push-1", &batch)),
            &state,
        );
        assert_eq!(
            first.status,
            201,
            "{}",
            String::from_utf8_lossy(&first.body)
        );
        let first = json_of(&first);
        assert_eq!(first["op"]["seq"], 1);
        assert_eq!(first["op"]["op"], "history_added");
        assert_eq!(first["op"]["item_uuids"], serde_json::json!(["item-b"]));
        assert_eq!(first["added"], serde_json::json!(["item-b"]));
        assert_eq!(first["duplicates"], serde_json::json!(["item-a", "item-b"]));
        assert!(
            !first.to_string().contains("SECRET"),
            "no bodies in the answer"
        );

        // A retry under the same op id returns the same op; the same items
        // under a new op id add nothing and take no sequence.
        let retry = dispatch(
            &request("POST", &path, Some(&token), &history_body("push-1", &batch)),
            &state,
        );
        assert_eq!(retry.status, 200);
        assert_eq!(json_of(&retry)["idempotent_replay"], true);
        assert_eq!(json_of(&retry)["op"]["seq"], 1);
        let again = dispatch(
            &request(
                "POST",
                &path,
                Some(&token),
                &history_body("push-2", &batch[..1]),
            ),
            &state,
        );
        assert_eq!(again.status, 200);
        assert!(json_of(&again)["op"].is_null());
        assert_eq!(json_of(&again)["duplicates"], serde_json::json!(["item-b"]));

        // The added item can be annotated; the next batch takes seq 3.
        let annotate = dispatch(
            &request(
                "POST",
                &format!("/v1/team/projects/{id}/ops"),
                Some(&token),
                br#"{"op":"set_highlight","item_uuid":"item-b","op_id":"op-h","highlight":"red"}"#,
            ),
            &state,
        );
        assert_eq!(annotate.status, 201);
        let more = [
            item("item-c", b"GET /c HTTP/1.1\r\n\r\n", None),
            item("item-d", b"d", None),
        ];
        let second = dispatch(
            &request("POST", &path, Some(&token), &history_body("push-3", &more)),
            &state,
        );
        assert_eq!(json_of(&second)["op"]["seq"], 3);

        // A viewer may read the added history but not add to it.
        let vic = crate::accounts::add(&dir.join(crate::accounts::ACCOUNTS_FILE_NAME), "vic")
            .expect("add");
        store::set_role(&dir, &id, "vic", Role::Viewer).expect("role");
        let denied = dispatch(
            &request("POST", &path, Some(&vic), &history_body("push-v", &more)),
            &state,
        );
        assert_eq!(denied.status, 403);
        let outsider = crate::accounts::add(&dir.join(crate::accounts::ACCOUNTS_FILE_NAME), "oz")
            .expect("add");
        for method in ["POST", "GET"] {
            let refused = dispatch(
                &request(
                    method,
                    &path,
                    Some(&outsider),
                    &history_body("push-o", &more),
                ),
                &state,
            );
            assert_eq!(refused.status, 403, "{method}");
        }

        let read = |state: &ServerState, query: &str| {
            let page = dispatch(
                &request("GET", &format!("{path}{query}"), Some(&vic), &[]),
                state,
            );
            assert_eq!(page.status, 200, "{}", String::from_utf8_lossy(&page.body));
            json_of(&page)
        };
        let all = read(&state, "");
        assert_eq!(all["seq"], 3);
        assert!(all["next"].is_null());
        let batches = all["batches"].as_array().expect("batches");
        assert_eq!(batches.len(), 2);
        assert_eq!(
            (&batches[0]["seq"], &batches[1]["seq"]),
            (&serde_json::json!(1), &serde_json::json!(3))
        );
        assert_eq!(batches[0]["user"], "ana");
        let stored: crate::history::HistoryItem =
            serde_json::from_value(batches[0]["items"][0].clone()).expect("item");
        assert_eq!(stored, batch[0], "the first copy, byte for byte");
        // Paging: one item a page gives one batch a page.
        let page_one = read(&state, "?limit=1");
        assert_eq!(page_one["batches"].as_array().expect("batches").len(), 1);
        assert_eq!(page_one["next"], 1);
        let page_two = read(&state, "?after=1&limit=1");
        assert_eq!(page_two["batches"][0]["seq"], 3);
        assert_eq!(
            page_two["batches"][0]["items"]
                .as_array()
                .expect("items")
                .len(),
            2
        );
        assert!(page_two["next"].is_null());
        assert!(
            read(&state, "?after=3")["batches"]
                .as_array()
                .expect("b")
                .is_empty()
        );
        for bad in ["?limit=0", "?limit=501", "?after=x", "?nope=1"] {
            let refused = dispatch(
                &request("GET", &format!("{path}{bad}"), Some(&vic), &[]),
                &state,
            );
            assert_eq!(refused.status, 400, "{bad}");
        }

        // The audit log: one record a batch with the count and the
        // identities, the refused attempt too, and never a body.
        let audit =
            std::fs::read_to_string(store::projects_dir(&dir).join(&id).join(store::AUDIT_FILE))
                .expect("audit");
        assert!(!audit.contains("SECRET"), "{audit}");
        assert!(!audit.contains(&webprobe_support::util::b64_encode(secret_request)));
        let records: Vec<serde_json::Value> = audit
            .lines()
            .map(|line| serde_json::from_str(line).expect("json"))
            .filter(|record: &serde_json::Value| record["op"] == "history_added")
            .collect();
        assert_eq!(records.len(), 3, "{audit}");
        assert_eq!(records[0]["count"], 1);
        assert_eq!(records[0]["item_uuids"], serde_json::json!(["item-b"]));
        assert_eq!(records[0]["op_seq"], 1);
        assert_eq!(records[1]["count"], 2);
        assert_eq!(
            records[1]["item_uuids"],
            serde_json::json!(["item-c", "item-d"])
        );
        assert_eq!(
            (&records[2]["result"], &records[2]["user"]),
            (&serde_json::json!("rejected"), &serde_json::json!("vic"))
        );
        // The audit read finds the batch by any of its items.
        let by_item = dispatch(
            &request(
                "GET",
                &format!("/v1/team/projects/{id}/audit?item=item-d"),
                Some(&token),
                &[],
            ),
            &state,
        );
        let by_item = json_of(&by_item);
        assert_eq!(by_item["records"].as_array().expect("records").len(), 1);
        assert_eq!(by_item["records"][0]["op_seq"], 3);
        assert!(
            store::verify_audit(&dir, &id, None)
                .expect("verify")
                .intact()
        );

        // The export carries the added history, in sequence order, after
        // the uploaded rows, under fresh row ids.
        let exported = dispatch(
            &request(
                "GET",
                &format!("/v1/team/projects/{id}/export"),
                Some(&token),
                &[],
            ),
            &state,
        );
        assert_eq!(
            exported.status,
            200,
            "{}",
            String::from_utf8_lossy(&exported.body)
        );
        let project = parse_project_body(&exported.body).expect("a project document");
        let uuids: Vec<&str> = project
            .history
            .iter()
            .filter_map(|row| row.item_uuid.as_deref())
            .collect();
        assert_eq!(uuids, ["item-a", "item-b", "item-c", "item-d"]);
        assert_eq!(&project.history[1].request[..], &secret_request[..]);
        assert_eq!(
            project.history[1].response.as_deref(),
            Some(&binary[..]),
            "binary bodies survive the export"
        );
        let mut ids: Vec<u64> = project.history.iter().map(|row| row.id).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), 4, "row ids are distinct");
        let leftovers: Vec<String> = std::fs::read_dir(store::projects_dir(&dir).join(&id))
            .expect("dir")
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains("export"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");

        // A restarted server finds the items again: the identities from
        // the op log, the bodies from history.log.
        let restarted = ServerState::new(dir.clone());
        let after = read(&restarted, "");
        assert_eq!(after["batches"], all["batches"]);
        let dup = dispatch(
            &request(
                "POST",
                &path,
                Some(&token),
                &history_body("push-9", &batch[..1]),
            ),
            &restarted,
        );
        assert_eq!(dup.status, 200);
        assert!(json_of(&dup)["op"].is_null(), "still known after a restart");
    }

    #[test]
    fn a_history_batch_past_a_cap_is_refused_with_413_and_stores_nothing() {
        use crate::history::{self, tests::item};
        let (dir, state, token) = state_with_account("routes-history-caps");
        let created = dispatch(
            &request("POST", "/v1/team/projects", Some(&token), &project_doc()),
            &state,
        );
        let id = json_of(&created)["project_id"]
            .as_str()
            .expect("id")
            .to_string();
        let path = format!("/v1/team/projects/{id}/history");
        let post = |op_id: &str, items: &[history::HistoryItem]| {
            dispatch(
                &request("POST", &path, Some(&token), &history_body(op_id, items)),
                &state,
            )
        };

        let many: Vec<history::HistoryItem> = (0..=history::MAX_HISTORY_BATCH_ITEMS)
            .map(|n| item(&format!("u-{n}"), b"x", None))
            .collect();
        let refused = post("cap-1", &many);
        assert_eq!(refused.status, 413);
        let message = json_of(&refused)["error"]
            .as_str()
            .expect("error")
            .to_string();
        assert!(message.contains("101 items"), "{message}");
        assert!(message.contains("100 items per batch"), "{message}");

        let big = item("u-big", &vec![b'Z'; history::MAX_HISTORY_ITEM_BYTES], None);
        let refused = post("cap-2", std::slice::from_ref(&big));
        assert_eq!(refused.status, 413);
        let message = json_of(&refused)["error"]
            .as_str()
            .expect("error")
            .to_string();
        assert!(
            message.contains("u-big") && message.contains("per item"),
            "{message}"
        );
        assert!(!message.contains("ZZZZ"), "no body in the message");

        let chunk = vec![b'Y'; history::MAX_HISTORY_ITEM_BYTES - 4096];
        let heavy: Vec<history::HistoryItem> = (0..5)
            .map(|n| item(&format!("h-{n}"), &chunk, None))
            .collect();
        let refused = post("cap-3", &heavy);
        assert_eq!(refused.status, 413);
        assert!(
            json_of(&refused)["error"]
                .as_str()
                .expect("error")
                .contains("per batch"),
            "{}",
            String::from_utf8_lossy(&refused.body)
        );

        // Malformed batches are 400s.
        assert_eq!(post("cap-4", &[]).status, 400);
        assert_eq!(post("", &many[..1]).status, 400);
        let not_base64 = br#"{"op_id":"x","items":[{"item_uuid":"u","method":"GET","host":"h","port":1,"request_b64":"***"}]}"#;
        assert_eq!(
            dispatch(&request("POST", &path, Some(&token), not_base64), &state).status,
            400
        );

        // Nothing was stored or sequenced; each refusal is in the audit
        // log with its reason and without bytes.
        let pdir = store::projects_dir(&dir).join(&id);
        assert!(!pdir.join(history::HISTORY_LOG_FILE).exists());
        assert!(!ops::ops_log_path(&pdir).exists());
        let audit = std::fs::read_to_string(pdir.join(store::AUDIT_FILE)).expect("audit");
        assert_eq!(
            audit.matches("\"result\":\"rejected\"").count(),
            4,
            "{audit}"
        );
        assert!(audit.contains("per item"), "{audit}");
        assert!(!audit.contains("ZZZZ") && !audit.contains("YYYY"));

        // The largest batch the caps allow goes through.
        let fits: Vec<history::HistoryItem> = (0..3)
            .map(|n| item(&format!("h-{n}"), &chunk, None))
            .collect();
        assert_eq!(post("cap-5", &fits).status, 201);
    }

    #[test]
    fn the_server_archives_a_long_audit_log_as_requests_come_in() {
        let dir = crate::test_dir("routes-retention");
        let token = crate::accounts::add(&dir.join(crate::accounts::ACCOUNTS_FILE_NAME), "ana")
            .expect("add");
        let state = ServerState::new(dir.clone()).with_audit_max_records(Some(4));
        let created = dispatch(
            &request(
                "POST",
                "/v1/team/projects",
                Some(&token),
                &project_doc_with_item("item-a"),
            ),
            &state,
        );
        let id = json_of(&created)["project_id"]
            .as_str()
            .expect("id")
            .to_string();
        for n in 0..10 {
            let op = serde_json::json!({
                "op": "set_highlight", "item_uuid": "item-a",
                "op_id": format!("op-{n}"), "highlight": format!("c{n}"),
            })
            .to_string();
            let posted = dispatch(
                &request(
                    "POST",
                    &format!("/v1/team/projects/{id}/ops"),
                    Some(&token),
                    op.as_bytes(),
                ),
                &state,
            );
            assert_eq!(posted.status, 201);
        }
        let pdir = store::projects_dir(&dir).join(&id);
        let live = std::fs::read_to_string(pdir.join(store::AUDIT_FILE)).expect("audit");
        assert!(live.lines().count() <= 4, "{live}");
        assert!(
            live.lines()
                .next()
                .expect("first")
                .contains("audit_archive")
        );
        let archives = std::fs::read_dir(&pdir)
            .expect("dir")
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("audit-archive-")
            })
            .count();
        assert!(archives >= 2, "{archives} archives");

        // The audit endpoint and the export bundle still hold every record.
        let page = dispatch(
            &request(
                "GET",
                &format!("/v1/team/projects/{id}/audit?op=set_highlight&limit=500"),
                Some(&token),
                &[],
            ),
            &state,
        );
        assert_eq!(
            json_of(&page)["records"].as_array().expect("records").len(),
            10
        );
        let bundle = dispatch(
            &request(
                "GET",
                &format!("/v1/team/projects/{id}/export?include=audit"),
                Some(&token),
                &[],
            ),
            &state,
        );
        let bundle = json_of(&bundle);
        let seqs: Vec<u64> = bundle["audit"]
            .as_array()
            .expect("audit")
            .iter()
            .filter_map(|r| r["seq"].as_u64())
            .collect();
        assert_eq!(seqs.first(), Some(&1));
        assert!(seqs.windows(2).all(|w| w[1] == w[0] + 1), "{seqs:?}");
        let report = store::verify_audit(&dir, &id, None).expect("verify");
        assert!(report.intact(), "{report:?}");
        assert!(report.files.len() >= 3, "{:?}", report.files);
    }

    #[test]
    fn the_feed_sends_the_items_of_a_history_op_before_the_op() {
        use crate::history::tests::item;
        let (dir, state, token) = state_with_account("routes-history-feed");
        let created = dispatch(
            &request("POST", "/v1/team/projects", Some(&token), &project_doc()),
            &state,
        );
        let id = json_of(&created)["project_id"]
            .as_str()
            .expect("id")
            .to_string();
        let path = format!("/v1/team/projects/{id}/history");
        let posted = dispatch(
            &request(
                "POST",
                &path,
                Some(&token),
                &history_body(
                    "p-1",
                    &[item("u-1", b"GET /backlog HTTP/1.1\r\n\r\n", None)],
                ),
            ),
            &state,
        );
        assert_eq!(posted.status, 201);

        let listener = crate::http::bind("127.0.0.1:0".parse().expect("addr"), &dir).expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = Arc::clone(&state);
        webprobe_support::util::spawn_named("teamserver-history-feed-test", move || {
            crate::http::accept_loop(listener, server);
        });
        let mut stream = std::net::TcpStream::connect(addr).expect("connect");
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .expect("timeout");
        stream
            .write_all(
                format!(
                    "GET /v1/team/projects/{id}/ops?since=0 HTTP/1.1\r\nHost: 127.0.0.1\r\n\
                     Authorization: Bearer {token}\r\n\r\n"
                )
                .as_bytes(),
            )
            .expect("write");
        let read_until = |stream: &mut std::net::TcpStream, needle: &str| {
            let mut seen = String::new();
            let mut chunk = [0u8; 4096];
            while !seen.contains(needle) {
                let n = stream.read(&mut chunk).expect("the feed stalls");
                assert!(n > 0, "the feed closed: {seen}");
                seen.push_str(&String::from_utf8_lossy(&chunk[..n]));
            }
            seen
        };
        // The backlog: the items, then the op that names them.
        let backlog = read_until(&mut stream, "event: op\ndata: {\"seq\":1");
        let items_at = backlog
            .find("event: history\ndata: {\"seq\":1")
            .expect("history event");
        assert!(
            items_at < backlog.find("event: op").expect("op event"),
            "{backlog}"
        );
        assert!(backlog.contains(&webprobe_support::util::b64_encode(
            b"GET /backlog HTTP/1.1\r\n\r\n"
        )));

        // Live: the same pair for a batch posted while the feed is open.
        let posted = dispatch(
            &request(
                "POST",
                &path,
                Some(&token),
                &history_body("p-2", &[item("u-2", b"GET /live HTTP/1.1\r\n\r\n", None)]),
            ),
            &state,
        );
        assert_eq!(posted.status, 201);
        let live = read_until(&mut stream, "\"item_uuids\":[\"u-2\"]");
        assert!(live.contains("event: history\ndata: {\"seq\":2"), "{live}");
        assert!(live.contains(&webprobe_support::util::b64_encode(
            b"GET /live HTTP/1.1\r\n\r\n"
        )));
    }
}
