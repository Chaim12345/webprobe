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
    let Some(account) = authenticate(request, &state.accounts) else {
        return Response::json_error(401, "every /v1/team request needs a valid bearer token");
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
fn authenticate(request: &IncomingRequest, accounts: &AccountStore) -> Option<String> {
    let (_, value) = request
        .headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("authorization"))?;
    let (scheme, token) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    accounts.authenticate(token.trim())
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
    // Serializes the meta/audit write against concurrent imports. The
    // store also takes the project's file lock around every audit append,
    // which is what orders this process against `webprobe-server member`.
    let _guard = state.projects.lock();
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
            &format!("the server holds its project limit of {limit}; export or retire one first"),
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
    let _guard = state.projects.lock();
    match store::export_project(&state.data_dir, id, account) {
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
pub(crate) fn ensure_runtime(state: &ServerState, id: &str) -> Result<(), Response> {
    let pdir = store::projects_dir(&state.data_dir).join(id);
    let mut registry = state.projects.lock();
    if registry.contains_key(id) {
        return Ok(());
    }
    match ops::load_runtime(&pdir) {
        Ok(runtime) => {
            registry.insert(id.to_string(), runtime);
            Ok(())
        }
        Err(e) => Err(Response::json_error(
            500,
            &format!("project state failed to load: {e}"),
        )),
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
    if op.op_id().len() > ops::MAX_OP_ID_BYTES {
        return Response::json_error(400, "op_id exceeds the 128 byte cap");
    }
    let pdir = store::projects_dir(&state.data_dir).join(id);
    if let Err(response) = ensure_runtime(state, id) {
        return response;
    }
    let mut registry = state.projects.lock();
    let runtime = registry.get_mut(id).expect("loaded above");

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
/// knows which ops it still lacks. Any member may read.
fn annotations(state: &ServerState, id: &str, account: &str) -> Response {
    match store::role_of(&state.data_dir, id, account) {
        Ok(Some(_)) => {}
        Ok(None) => return Response::json_error(403, "not a member of this project"),
        Err(StoreError::NotFound(_)) => return Response::json_error(404, "no such project"),
        Err(e) => return Response::json_error(500, &format!("read failed: {e}")),
    }
    if let Err(response) = ensure_runtime(state, id) {
        return response;
    }
    let registry = state.projects.lock();
    let runtime = registry.get(id).expect("loaded above");
    Response::json(
        200,
        json!({"seq": runtime.seq, "annotations": runtime.annotations}),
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
    let account = authenticate(request, &state.accounts).ok_or_else(|| {
        Response::json_error(401, "every /v1/team request needs a valid bearer token")
    })?;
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
}
