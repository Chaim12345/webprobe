# F-26 — Collaboration server: design review

> **Design review only.** This document is the lane deliverable for issue
> #1317 (roadmap F-26). It proposes and reviews a design; it implements
> nothing. Base: `parity/2026-11-17` at `41b5921`.
>
> Author: Instinct (lane agent). Reviewer: named in §10 with its findings.

## 1. What the issue asks

From #1317 (roadmap `docs/ROADMAP-NEXT-2026-11-22.md` row F-26):

- **Scope:** team server for shared projects, synced annotations and
  comments on history items, multi-user audit log.
- **Effort / risk:** XL. First server component; conflicts with the
  single-user project-file model.
- **Acceptance:** two clients annotate the same history item and converge;
  the audit log records who changed what.
- **Lane note:** UNSTARTED (XL). Design review first (first server
  component).

The roadmap also carries open question 4 — "Is a team server (F-26) in
scope for this project, or does WebProbe stay single-user?" — and lists
F-26 among the "bets, one at a time with owner sign-off". The owner's
2026-12-10 "start all lanes" instruction assigns this lane the design
review only; implementation still needs its own sign-off. The CEO
confirmed the phase-1 scope on 2026-12-10 (§12).

## 2. Current state, from the source

Everything below is read from `parity/2026-11-17` at `41b5921`. No code
was executed.

### 2.1 The project file is the unit of persistence, and it is single-user

- A project is one pretty-JSON document (`ProjectData`,
  `app/project/src/project.rs`): format version 2, or 3 when a
  client-certificate key is named by keychain reference (#1026). It holds
  `history`, `issues`, `repeaters` and the rest of the tool state in one
  file.
- Load/save is whole-file. `project_files::check`
  (`app/project/src/project_files.rs`) validates header, version and JSON
  before opening and refuses a damaged file rather than half-loading it.
- `AGENTS.md` rules: new project-file fields need `#[serde(default)]` so
  older projects still load; a feature must work from the desktop app,
  `webprobe-headless proxy` and `webprobe-headless scan`.
- `docs/specs/ar10-extensibility-and-project-format.md` (AR-10/F15):
  project files stay version 2 until a measured trigger forces a format
  plan.

### 2.2 History item identity is per-session

- Proxy history items are `HistEntry` (`app/support/src/hist.rs`) with a
  `u64 id` handed out by `shared.ids.next_id.fetch_add`
  (`app/engine/src/net/hist.rs:211`). The counter starts over in each
  process, so `id` identifies an item only inside one running session.
- The Logger (`app/support/src/logger.rs`) keeps its own growing `u64`
  ids; a proxy row mirrors its history item through `hist_id`.
- The project file persists history rows with their session `id`
  (`ProjectHistory.id`), so ids are stable across a close/reopen of the
  same file, but two sessions that both capture traffic into "the same
  project" have no shared identity space.

### 2.3 Annotations today: one note string and one highlight per row

- `HistEntry` carries `note: Option<String>` and `highlight: Option<u8>`
  (Burp's nine highlight colours). `LogEntry` carries the same pair, set
  through `Logger::annotate(id, ...)` (`app/support/src/logger.rs:254`).
- Montoya `Annotations` (`app/support/src/ext.rs:528`) model the same
  pair (comment + highlight) for extension hooks, so the whole product
  speaks "one comment string + one colour per exchange".
- Both persist in the project file (`ProjectHistory.note`,
  `.highlight`), so annotations already survive save/reopen locally.

### 2.4 The only network server is the loopback REST API

- `app/core/src/rest_api.rs` (R-15): Burp's `/v0.1` REST API on a
  `std::net::TcpListener` thread. Defaults: loopback only (127.0.0.1),
  port 1337, API key required; unless `insecure_mode` is set the key is
  part of the base path (`/{key}/v0.1/scan`) and is never logged.
  `MAX_API_CLIENTS` 32, `MAX_API_TASKS` 256, one running scan at a time.
- There is no account, session or permission model anywhere in the
  workspace: the one API key is the whole of authentication today.

### 2.5 Architecture constraints that bind this design

- ADR 0002 (`docs/adr/0002-engine-architecture-and-migration.md`):
  layered modular monolith with gated boundaries; "Not required:
  horizontal scale, multi-user, high availability. Async everywhere is
  not a goal." The engine already runs a tokio runtime on its own thread
  (`app/rt/src/rt.rs`) for probe pools and timers, and the arch gate
  (`scripts/arch-gate.py`) caps `net::Shared`/`App` growth.
- Threading model is thread-per-connection with a poison-tolerant
  `Mutex` wrapper (`webprobe_support::sync::Mutex`, re-exported as
  `webprobe_core::sync::Mutex`); no async request handling exists in
  the app.
- **Name collision to avoid:** `collab` is taken. `app/src/collab_runtime.rs`
  and `webprobe_core::collaborator` are Burp Collaborator (out-of-band
  interaction) plumbing, unrelated to team collaboration. This design
  uses "team server" / `teamserver` in names, never bare `collab`.

## 3. The core conflict and how the design resolves it

The issue names the risk: a team server conflicts with the single-user
project-file model. The conflict is real only if the server tries to make
several clients share one JSON file. This design does not do that:

- **The single-user project file stays exactly as it is.** Format 2/3,
  whole-file load/save, autosave, integrity check — untouched. A tester
  who never connects to a team server sees no change.
- **A shared project is a server-side store, not a shared file.** The
  team server owns persistence for shared projects: a snapshot plus an
  append-only operation log in its own storage (§6). Clients attach to a
  shared project over the network; the server, never the clients' file
  systems, is the writer.
- **Import/export bridges the two worlds.** Creating a shared project
  uploads a local project file once (the existing format is the import
  format). Exporting a shared project produces the same format back, with
  the multi-user annotation model flattened by a documented rule (§5.3),
  so work done on a server can leave the server.

## 4. Item identity: the one change that unlocks everything

Synced annotations need an item identity that two clients and the server
agree on. Session `u64` ids (§2.2) cannot do that.

**Decision D1 — stable item UUIDs.** Every history item and logger row
gets an additional `item_uuid`, assigned once, persisted beside the
existing `id`, and never reused. The numeric `id` stays what it is: the
per-session display column ("#"). All annotation operations, the sync
protocol and the audit log address items by `item_uuid`.

Two rules keep the identity scheme honest (review finding R1):

- **The UUID is never an ordering signal.** Cross-client ordering comes
  only from server sequence numbers (§5.2). UUID v7 is used for
  uniqueness and local insert convenience only; a client clock that is
  fast or slow cannot corrupt anything, because nothing sorts by it.
- **The server owns identity at the boundary.** In phase 1, items enter
  a shared project only by import (live capture into a shared project
  is explicitly out of scope, §1/§9). At import the server assigns a
  UUID to every row that lacks one and keeps existing UUIDs as opaque
  values. When live ingest is designed later, the server assigns or
  re-stamps identity at intake, never trusting client clocks.

Consequences:

- Project files gain one optional field per history row
  (`#[serde(default)]`, per the AGENTS.md rule); files written before
  this change load with `None`, and a row without a UUID gets one
  assigned on first annotation in a shared session.
- Logger rows mirror the same UUID next to `hist_id`.
- No renumbering, no migration of existing ids, no change to any table
  column the UI shows today.

**Reviewed alternative:** content hashing (method+host+path+body hash) as
identity. Rejected: Repeater resends and Intruder attacks legitimately
produce identical exchanges, so content is not unique; and editing
(intercept, match-and-replace, #942's original/auto-modified pair)
changes content under a fixed identity.

## 5. Annotation model

### 5.1 From one note string to comment objects

Burp parity gives WebProbe "one comment + one highlight per exchange"
(§2.3). Multi-user annotations need authorship per comment, so the
shared model is:

```
Annotation(item_uuid) {
  highlight: Option<Colour>,            // single, per item (matches Burp)
  comments: [Comment { comment_uuid, author, created_at, edited_at,
                       body, deleted }] // ordered, append-only
}
```

- **Comments are objects, not one string.** Any member may add a comment;
  a comment's author (or a project admin) may edit or tombstone it.
  Ordering is by server sequence (§5.2), so every client renders the same
  list.
- **Tombstone wins (review finding R5).** A delete that is sequenced
  makes the comment permanently tombstoned: an `edit_comment` sequenced
  later for the same `comment_uuid` is rejected with an error (and the
  rejected attempt is audit-logged like any mutation attempt). There is
  no resurrection path; re-adding means a new comment with a new
  `comment_uuid`.
- **Highlight stays single-valued per item**, as in Burp: setting it
  replaces the previous value. This is the one last-writer-wins field.

### 5.2 Convergence: server-authoritative total order

The acceptance criterion is "two clients annotate the same history item
and converge". The design gets convergence from a single writer of
record, not from CRDTs:

1. A client sends an operation (`add_comment`, `edit_comment`,
   `delete_comment`, `set_highlight`) addressed by `item_uuid`, carrying
   a client-generated `op_id` (UUID) for idempotency.
2. The server validates it (auth, item exists, comment exists for
   edit/delete), assigns the next per-project sequence number, appends
   it to the operation log, applies it to its state, and broadcasts it.
3. Clients apply operations in sequence-number order. Two clients that
   have seen the same prefix of the log show the same annotations —
   that is the convergence guarantee, and it is testable by construction.

Simultaneous edits of the same comment by two users serialise through
the server: both succeed, the later sequence wins the visible text, and
both operations stay in the audit log. Highlight races resolve the same
way. There is no merge function and no conflict state.

A client renders **only server-sequenced state** (review finding R2):
an operation the local user just sent is shown as pending until its
sequenced copy arrives back on the feed, and an idempotent retry with
the same `op_id` returns the already-sequenced operation instead of
applying twice. On SSE reconnect the client sends `since=<last seq>`;
if the server no longer holds that gap (compaction, §6) it answers with
a resync signal and the client re-pulls the snapshot and current `seq`
before applying anything further. A blind delta over a gap is never
applied.

**Reviewed alternative:** CRDT (per-item LWW-registers / RGA for comment
lists), which would allow offline edits and peer sync. Rejected for
phase 1: the acceptance criterion is server-mediated convergence, CRDT
metadata inflates every record, and WebProbe has no offline-sync
requirement on record. The op-log shape keeps a later CRDT migration
possible (the log is already the source of truth).

### 5.3 Flattening back to the single-user file

Exporting a shared project to the format-2/3 file maps the annotation
model onto Burp's pair:

- `highlight` exports as-is.
- `comments` flatten into `note`: with one non-deleted comment, its body
  becomes the note; with several, the note holds all of them
  oldest-first, one `author: body` line per comment. The exact rule is
  written into the export path's docs when implemented; the audit log on
  the server keeps the un-flattened truth.

## 6. The server component

**Decision D2 — a separate binary, `webprobe-server`, in the existing
workspace.** Not a thread inside the desktop app, not a new repository.
Self-hosted only: teams run their own binary; no hosted service is in
scope (CEO decision, 2026-12-10). The binary joins the arch-gate's
allowed set as a new top-level binary with `publish = false` (CEO
decision, 2026-12-10), so `scripts/arch-gate.py` covers it from the
first implementation slice.

- It reuses `webprobe-core`/`webprobe-support` types (`HistEntry`,
  `ProjectData`, `Body`) so a shared project and a file project are the
  same data.
- It is a headless entry point, which keeps the AGENTS.md rule
  satisfiable: desktop, `webprobe-headless`, and server all build from
  one workspace.
- Storage is one directory per server: `<project>/snapshot.json` (the
  current state, written with the same atomic publish discipline as the
  desktop's save path) plus `<project>/ops.log` (append-only operation
  records, one JSON object per line, sequence-numbered) and
  `<project>/audit.log` (§7). Snapshots are checkpoints of the op log;
  the log is the truth, so a damaged snapshot replays from the log.
- **Log integrity and compaction (review findings R3, R6).** Appends are
  length-prefixed records with a per-record checksum, flushed with
  fsync; replay stops at and discards a torn final record, so a crash
  mid-append never aborts recovery. Snapshotting compacts the log: ops
  at or below the snapshot's `seq` are elided, and startup replays only
  the tail. A size cap and rotation cadence are named in the
  implementation slice, not invented here.
- Concurrency: the existing pattern — a listener thread per connection
  and the poison-tolerant `Mutex` around project state — matches the
  expected load (a team, not a fleet). ADR 0002's tokio runtime is
  available inside core if a later slice needs timers or pooling.
- Capacity limits follow the REST API's example (§2.4): explicit caps on
  clients, projects, ops retained, and comment size, named in the
  implementation slice, not invented here.

**Decision D3 — one writer, no multi-attach of local files.** While a
project is shared, the server is its only writer. A desktop client
attached to a shared project disables its local autosave for that
project (the server persists); the client's crash-recovery story for
shared projects is "reconnect and re-pull", matching the
single-user model where recovery comes from the file.

**Decision D4 — import is explicit about what leaves the machine.**
Uploading a local project to a server shares everything in it with
every member of the shared project, and history bodies routinely
contain credentials, session cookies and tokens. Client-certificate
private keys are worse: today they can sit in the project file as
cleartext PEM (#571, still undecided). So:

- The upload flow (desktop dialog and CLI alike) states plainly what is
  about to be shared and with whom, and needs an explicit confirmation;
  there is no silent or one-click upload. The confirmation says
  explicitly that every member of the shared project, including
  read-only `viewer`s, sees the raw history: request and response
  bodies with any cookies, Authorization headers and tokens in them.
  The consent flow is the only protection for that content; phase 1
  has no field-level redaction of history bodies.
- Client-cert private-key material is redacted on import: the server
  never stores PEM keys, and the shared project refers to the key by
  its keychain reference instead, as format 3 already does for the
  file. Each member's own client resolves the reference locally. An
  embedded PEM with no keychain reference (exactly the #571 cleartext
  case) is dropped on import: the importer removes the key, keeps the
  certificate entry without key material, and names every dropped key
  in the import summary so the uploader can re-supply it locally.

**Decision D5 — shared history is append-only in phase 1.** There are
no item-delete or history-clear operations in a shared session: not in
the protocol, not in the UI. When deletion is designed (with the live
history ingest slice, which is out of phase-1 scope), it is an
admin-only tombstoning operation through the same op log, audit-logged
like every mutation, so the audit trail never has a silent gap. Logger
rows in a shared session follow the same rule.

## 7. Audit log

The acceptance criterion is "the audit log records who changed what".

- **One record per mutation**, appended by the server at the moment the
  operation is sequenced: `{seq, ts, user, op, item_uuid, comment_uuid?,
  field?, old?, new?, op_id}`. Annotation ops are the phase-1 content;
  the record shape is generic so later mutations (shared history ingest,
  membership changes, project settings) log through the same path.
- **Who:** the authenticated account (§8), never a self-claimed name.
- **Tamper evidence is a hardening option, not phase 1 (review finding
  R4).** The phase-1 audit log is a plain append-only record. A SHA-256
  hash chain over records is deferred to the hardening slice (§13), and
  when it lands it must say how a verifier anchors trust (exported
  genesis hash or a server signing key), because a chain alone does not
  stop a hostile admin from rewriting the tail and recomputing hashes.
  The phase-1 threat model is accidental damage and casual revision,
  not a hostile admin.
- **Read path:** per-project query endpoint and a UI view (filterable by
  user, op, item), capped and paged like the REST API's other lists.
- **Retention:** bounded per project with the cap named in the
  implementation slice; export includes the audit log so a leaving
  project takes its history with it.

## 8. Accounts, access, transport security

- **Accounts:** phase-1 accounts authenticate with **generated tokens
  only** — no passwords are stored, so no password-hashing primitive is
  needed. That matters because the workspace has no argon2/bcrypt/
  scrypt dependency (only `ring` and `sha2`); if a later slice adds
  passwords, the named primitive is `ring::pbkdf2`, never a hand-rolled
  hash. Accounts are created by the server admin CLI; there is no
  self-registration in phase 1 (CEO decision, 2026-12-10: admin CLI
  only, invite flows deferred). The same CLI revokes and rotates
  tokens, and the server reloads the account file without a restart
  (review finding R7).
- **Membership and roles:** per project — `viewer` (read, including
  audit log), `annotator` (plus annotation ops), `admin` (plus
  membership and export). The first member is the uploader. Phase 1 has
  no per-item ACLs.
- **Wire security:** the client authenticates with its token on every
  request. Binding follows and tightens the existing REST API posture:
  **loopback by default**, and the server **refuses to bind a
  non-loopback address without TLS configured** (rustls is already a
  workspace dependency). There is no cleartext network mode at all —
  reviewer finding: a read-only cleartext mode would still leak history
  bodies and bearer tokens, and the REST API itself refuses to start
  without auth, so the team server fails closed the same way.
- The server gets its own versioned namespace (`/v1/team/...`), separate
  from the Burp-compatible `/v0.1` API, so Burp API compatibility is
  never bent by collaboration needs.

## 9. Sync transport and client integration

- **Mutations:** REST POSTs under `/v1/team/projects/{id}/ops`.
- **Live feed:** one SSE stream per project
  (`/v1/team/projects/{id}/ops?since=<seq>`), server-sent events chosen
  over WebSocket because the feed is one-directional and the workspace
  already serves streaming responses over plain HTTP; a disconnected
  client reconnects with its last seen `seq` and replays the gap from
  the op log.
- **Desktop client:** a "Connect to team server" session type beside
  Open/New project on the start screen. Attaching always starts from a
  clean session: the server's snapshot **replaces** client state
  wholesale, there is no merge, and a client with a local project open
  must close it first (review finding R8). There is therefore no path
  that silently discards unsynced local work. The annotation UI
  (history table Notes column, comment editing) reads and writes
  through the team session when attached, through the local model when
  not.
- **Phase 1 is online-only.** There is no offline edit queue: without a
  connection the annotation controls in a shared session are disabled
  with the reason shown. This is the honest scope of "converge" for the
  acceptance test and keeps CRDT concerns out (§5.2).

## 10. Acceptance mapping and review record

### 10.1 How the acceptance criteria are demonstrated (when implemented)

1. **"Two clients annotate the same history item and converge":** a
   headless server plus two scripted clients; both add comments and set
   highlights on the same `item_uuid` concurrently; both then read the
   item and present identical annotation state (same comment list order,
   same highlight). The op-log prefix argument (§5.2) is the proof
   obligation the test encodes.
2. **"Audit log records who changed what":** the same run then queries
   the audit log and shows, for every op, the authenticated user, the
   operation, the item, and the before/after values, with sequence
   numbers monotonic and gap-free. Hash-chain verification is checked
   only after the hardening slice lands it (§7).

### 10.2 Design-review findings and resolutions

Independent reviewer: **Gemini 2.5 Flash** (Google AI Studio), a
different model from the author (Instinct). Verdict:
SOUND-WITH-CHANGES. Findings and how this revision resolves them:

- **R1 (§4):** client-generated UUID v7 timestamps are unreliable under
  clock skew. Resolved: UUIDs are never an ordering signal (sequence
  numbers are), and the server owns identity at the import boundary.
- **R2 (§5.2/§9):** a client can miss a mutation when the connection
  drops after the server logs but before the feed delivers. Resolved:
  clients render only server-sequenced state, idempotent `op_id` retry
  returns the sequenced op, and reconnect replays from `since=<seq>` or
  forces a full resync when the gap was compacted.
- **R3 (§6):** a torn final `ops.log` line could break replay.
  Resolved: length-prefixed checksummed records, fsync, and
  discard-the-tail replay.
- **R4 (§7):** hash-chain tamper evidence is over-built for the stated
  trusted-admin phase-1 model and lacks a trust anchor. Resolved:
  deferred to the hardening slice with the anchoring requirement
  written down.
- **R5 (§5.1):** delete-vs-edit race semantics were undefined.
  Resolved: tombstone wins; later edits are rejected and audit-logged;
  no resurrection.
- **R6 (§6):** unbounded `ops.log` growth and linear replay. Resolved:
  snapshot compaction elides old ops; caps/rotation named for the
  implementation slice.
- **R7 (§8):** no token revocation story. Resolved: admin CLI
  revoke/rotate with live reload.
- **R8 (§9):** unclear what happens to local client state on attach.
  Resolved: attach only from a clean session; server snapshot replaces
  state wholesale; no merge.

Second review pass (company reviewer, 2026-12-10), findings and
resolutions:

- **F1 (§8):** the TLS-or-read-only rule was fail-open — cleartext
  reads still leak history bodies and bearer tokens. Resolved: the
  server refuses to bind non-loopback without TLS; no cleartext
  network mode.
- **F2 (§6):** import uploads raw history with credentials and
  possibly cleartext client-cert keys (#571) to a server every viewer
  can read. Resolved: Decision D4 — explicit consent flow stating what
  is shared, and client-cert private-key redaction on import.
- **F3 (§8):** password hashing was unspecified and the workspace has
  no argon2/bcrypt/scrypt (only `ring` and `sha2`). Resolved: phase-1
  accounts use generated tokens only; `ring::pbkdf2` is named if
  passwords ever arrive.
- **F4 (§6):** item delete and history clear in a shared session were
  undefined. Resolved: Decision D5 — shared history is append-only in
  phase 1; later deletion is admin-only, tombstoning, audit-logged.
- **F5 (§10.1):** the acceptance demonstration required the deferred
  hash chain. Resolved: acceptance now checks sequence integrity;
  hash-chain verification moves with the hardening slice.
- **F6 (§2.5, §5.3):** wrong paths (`core/src/rt.rs` →
  `app/rt/src/rt.rs`; the Mutex lives in `webprobe_support::sync`,
  re-exported by `webprobe_core::sync`) and a garbled flatten-rule
  sentence. Resolved in place.
- **F7:** the named-reviewer gate. This document records who authored
  and who reviewed (top of file); whether the gate is satisfied is
  checked by the gate owner at merge time, not asserted here.

## 11. Risks this design accepts or defers

| Risk | Disposition |
| --- | --- |
| Single-user file model conflict (the issue's named risk) | Resolved by design: server-side store + import/export bridge (§3); the file format gains only optional fields (§4) |
| Session-id identity collision across clients | Resolved: `item_uuid` (§4) |
| Comment model breaks Burp parity of the single Notes field | Contained: local model unchanged; flattening rule only on export (§5.3); the Montoya `Annotations` pair is untouched |
| First network-exposed surface beyond loopback | Mitigated: loopback default, refuses non-loopback bind without TLS, token auth, explicit caps (§8) |
| Server as single point of write/availability | Accepted: documented in §6; backups = export; no HA per ADR 0002 |
| Audit log grows unbounded | Deferred: retention cap named in the implementation slice (§7) |
| Import uploads credential-bearing history (and PEM keys, #571) to a shared store | Mitigated: explicit consent flow + client-cert key redaction on import (§6, D4) |
| Scope creep into live history streaming / shared scanner state | Rejected for phase 1: annotations + audit log only (§1, §9) |

## 12. Decisions on the open questions (CEO, 2026-12-10)

Source of truth: the CEO's decision comment on issue #1317 of
2026-12-10; the five rulings below are that comment restated.

1. **Phase-1 scope confirmed:** annotations + audit log only,
   online-only, no offline queue (§9).
2. **Hosting:** self-hosted binary only; no hosted service (§6, D2).
3. **Comment model:** per-comment objects with authorship, as proposed
   (§5.1).
4. **Account creation:** admin CLI only; invite flows deferred (§8).
5. **Arch gate:** `webprobe-server` joins `scripts/arch-gate.py`'s
   allowed set as a new top-level binary, `publish = false` (§6, D2).

## 13. Suggested slices (for the implementation lane, not this PR)

1. `item_uuid` on `HistEntry`/`LogEntry` + serde-default persistence +
   backfill-on-annotate. Small, independently mergeable, no server.
2. `webprobe-server` skeleton: accounts, token auth, project
   upload/export over `/v1/team`, loopback only. No sync yet.
3. Op log + annotation ops + SSE feed + desktop attach. The acceptance
   test lands here.
4. Audit log view + export. *Read endpoint landed:* `GET
   /v1/team/projects/{id}/audit` for any member, filtered by `user`, `op`
   and `item`, paged by `after` (sequence) and `limit` (default 100, at
   most 500), with a `next` cursor; a torn final line is skipped.
   `order=newest` gives the newest `limit` matches instead (still in
   sequence order) with a `previous` cursor, and `before` (sequence)
   takes the page before it (#1471).
   *Desktop view landed:* the attached-team section of the project
   start screen loads the newest 200 records, optionally for one user.
   *Export landed:* `GET .../export?include=audit` (admins) answers
   `{"format": "webprobe-team-export/1", "project": <snapshot text>,
   "audit": [...]}`, the full log oldest first ending with the export's
   own record; a plain export stays the byte-faithful snapshot.
   The desktop's "Export with audit log" (attached-team section) saves
   that bundle to a chosen file.
5. Hardening: TLS-required-when-exposed, caps, retention, hash-chain
   tamper evidence with an explicit trust anchor (§7).
   *Parked (2026-12-11, roadmap review G-8 / tasks.json GV-8):* slice 5 is
   not started. Burp has no team server, so this is beyond parity, and the
   review asks for beyond-Burp work to wait until the parity tasks
   (review R-1 to R-11) are done. Until then the server stays
   loopback-only and refuses a non-loopback bind (§8), which makes it a
   single-host tool: clients on other hosts are not supported. Resume
   with TLS (rustls, already in the tree) and a Host check against the
   configured name in place of the loopback-only Host rule.
   *2026-12-19 (#1466):* TLS landed. `webprobe-server serve --tls-cert
   CERT.pem --tls-key KEY.pem [--listen 0.0.0.0:8722]` serves HTTPS and
   may bind any address; without TLS the loopback-only bind and Host
   rule stay. Over TLS the loopback Host rule is skipped, because a
   rebound name fails certificate validation. Clients connect to an
   `https://host:port` address and check the server certificate against
   the public roots plus `WEBPROBE_EXTRA_CA` (a private CA). Retention
   and the hash chain are still open.
   *2026-12-22:* the hash chain and retention landed.
   - *Hash chain (§7, R4).* Every audit record carries `prev`, the
     SHA-256 of the line before it; the first record chains from a fixed
     anchor that includes the project id. The project lock covers reading
     the previous line and appending. `webprobe-server audit verify
     PROJECT --data-dir DIR` walks the log and exits 1 at the first broken
     link. The trust anchor R4 asks for is the exported head hash: verify
     prints it, the operator keeps it off the server, and `--expect-head
     HASH` fails when that record is no longer in the log. There is no
     server signing key. A log from before the field reads as an unchained
     prefix; the first new record chains from its last line.
   - *Retention (§7).* `serve --audit-max-records N` (default: no cap).
     Past N records the live log moves whole to
     `audit-archive-<first seq>-<last seq>.jsonl` and restarts with a link
     record whose `prev` is the archive's last hash, so one chain runs
     through all files. Nothing is deleted; the read endpoint, the export
     and verify follow the archives.
   - *Still open in this slice:* op-log compaction (the op log still
     refuses ops at its 256 MiB cap), and a way to publish the head hash
     over the API so a client can keep it.
6. Shared history ingest (the live history D5 left out of phase 1).
   *Landed 2026-12-22, server and client library; the desktop does not
   call it yet.* `POST /v1/team/projects/{id}/history` (annotator or
   admin) takes a batch of items (`item_uuid`, method, host, port, tls,
   path, status, timestamps, request and response bytes as base64, source
   tool). Caps: 100 items and 16 MiB a batch, 4 MiB an item; past one the
   batch is refused with 413. Items are de-duplicated by `item_uuid`
   (first wins, D5: append-only). Each accepted batch is ONE op,
   `history_added`, which carries only the identities, so the op log
   keeps its total order, its 64 KiB record cap and its in-memory size;
   the items go to a sibling log, `history.log`, written before the op.
   The feed sends a `history` event with the items just before the op.
   One audit record per batch: count and identities, never bodies.
   `GET .../history?after=SEQ&limit=N` pages the added history for a
   client that attaches later (the snapshot endpoint still returns the
   upload as stored). Export merges the added items into the exported
   document as history rows. Client: `TeamClient::push_history_all`,
   `TeamClient::added_history`, `Attached::follow_team_events`
   (`TeamEvent::HistoryAdded`). *Open:* the desktop wiring, delete
   (D5's admin tombstone), and merging annotations into the export.
