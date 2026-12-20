# F-22 agentic testing tasks: design review

Status: design review, docs only; no implementation. Date: 2026-12-10.
Base: `parity/2026-11-17` at `41b5921b`. Tracking issue: #1314.
Reviewed corpus: the ARTEX design proposal (#122), the ARTEX integration
plan (#127), the CTO agent-contract amendment (#135, decision lines
CTO-D02/D04/D05), the CEO licensing position (#133) and its clarification
(#144), and the roadmap (#121).

## 1. What F-22 asks

Roadmap line (docs/ROADMAP-NEXT-2026-11-22.md, F-22):

> Agentic testing tasks (Burp AT equivalent): a tool-using loop over the
> WebProbe engine APIs, one Dashboard card per task, user can pause/redirect.

Acceptance: a scripted lab scenario where an agent task finds a seeded
vulnerability and writes an issue with evidence, with no human input after
the prompt. Effort XL. Depends on F-21 (landed) and F-11 (landed). The
owner's 2026-12-09 instruction: design review first, then build lanes.

## 2. What the existing corpus already decided

Four decisions from 2026-11-22/23 still govern this work; this review
applies them rather than reopening them:

1. **Autonomy without per-step approval.** The owner's 2026-11-22 steering
   (plan section 1, decision 3) dropped the design proposal's strict
   per-invocation human approval. CTO-D02 records the replacement
   contract: typed tools, explicit target scope, bounded
   task/request/time/byte/provider budgets, no shell or default
   dispatcher, untrusted-evidence provenance, no unknown-outcome replay,
   and no per-step approval prompts. F-22's acceptance (no human input
   after the prompt) is consistent with this. The design proposal's open
   question 3 is settled; do not re-litigate it in the build lanes.
2. **One-shot transport contract (CTO-D04).** Agent target sends go
   through a dedicated one-shot port with exact effective-byte accounting,
   host-enforced limits, cancellation, and typed delivery certainty
   (NotStarted / PossiblySent / ResponseReceived). The port must not run
   cookie-jar substitution, session rules, macros, redirects, retries or
   extension hooks, and must not reuse the ordinary Repeater wrappers.
3. **License gate (D-CEO-05).** ARTEX stays a private, local,
   separate-process evaluation. ARTEX code is not linked into WebProbe,
   and nothing combined is distributed. Isolated kernel/mock work in
   artex-rs may continue.
4. **Sequencing.** Local-first desktop integration; personal BYOK provider
   keys; tests use local owned fixtures only; no evasion/stealth
   capability.

## 3. State check at 41b5921b

Verified in the tree on 2026-12-10; this is what the design builds on.

### 3.1 F-21 landed (the dependency)

- `app/engine/src/ai.rs`: the AI transport. `AiError` (typed, thiserror),
  `parse_reply`, `AiMessage`, `AiOptions`, `prompt_body`, `prompt`,
  `perform`. One blocking OpenAI-compatible chat completion through
  `net::send_raw` / `net::send_tls_raw`, with chunked decoding and typed
  HTTP errors.
- `app/engine/src/ext_ai.rs`: session AI configuration (`ExtAiConfig`:
  endpoint, model, key; env-sourced, never persisted) and the
  per-extension per-session consent registry. The state is a process
  global because the ADR 0002 gate forbids a new `Shared` field; its
  module comment documents that pattern explicitly. Headless (no consent
  hook) allows when configured.
- The Montoya `ai()` bridge (sidecar + `engine/src/ext_calls.rs`) answers
  `ai.enabled` / `ai.prompt`; prompt content is exact and capped at
  64 KiB per call.
- `app/core/src/ai.rs`: the AI chat tab's `AiChat`, re-exporting the
  engine transport. Nothing is sent until an endpoint is configured.

### 3.2 F-11 landed (the other dependency)

`app/core/src/rest_api.rs`: POST `/v0.1/scan`, GET `/v0.1/scan/{id}`, GET
`/v0.1/knowledge_base/issue_definitions`. Loopback by default, keyed path
auth, JSON-only POSTs, loopback Host enforcement. There is no issues
endpoint and no task-control endpoint.

### 3.3 The task model the Dashboard shows

- `app/support/src/tasks.rs`: `ScanTask` (id, name, kind, state, done,
  total, issues_found, errors, timestamps, config_name), `TaskKind`
  (Audit, Single, CrawlAudit, Crawl), `TaskState` (Queued, Running,
  Paused, Finished, Cancelled).
- `app/engine/src/tasks.rs`: the queue. A single runner thread drives
  scan tasks one at a time; `pause` (line 280), `resume` (line 303),
  `cancel` (line 330); a condvar (`TaskSignal`) wakes the runner on state
  changes. Unfinished scan tasks persist into the project file as
  `ProjectScanTask` (`app/engine/src/project.rs`, line 1879) and re-queue
  on open.
- `app/src/dash_view.rs`: one Dashboard card per task (0 live crawl, 1
  live audit, 2 direct active scan, 1000 + id per queued task).

### 3.4 The issue model the acceptance writes

- `app/support/src/issues.rs`: `ScanIssue` (sev, name, host, path,
  detail, confidence as Certain/Firm/Tentative, ts, type_id, evidence,
  ident) and `ScanEvidence` (request + optional response, capped at
  `EVIDENCE_MAX_BYTES` = 256 KiB).
- The ingestion path used by the manual-issue UI is
  `scan::add_issues(&shared, vec![issue])` (`app/src/manual_issue_ui.rs`,
  line 302). Issues live in `shared.issues`
  (`app/engine/src/net/shared.rs`, line 14).

### 3.5 The lab fixture the acceptance needs

`demo/lab-app.py` (landed for F-20): a loopback-only standard-library app
with a deliberately seeded reflected XSS (`/?q=` reflects unescaped). A
crawl+audit of it flags "Cross-site scripting (reflected)". This is the
natural seeded-vulnerability fixture for the F-22 acceptance scenario.

### 3.6 The send path and its wrappers

`app/engine/src/net/send.rs`: `send_raw` delegates to `send_raw_with`,
which applies `jar_request` (cookie jar) and `session_request` (session
rules/macros) before the write. Both live in
`app/engine/src/net/tool_log.rs` (lines 144-200, with `session_after`
and `jar_response`), and every one of them is a no-op when the
`SendContext`'s `tool` is `None`: that `None` is the bypass seam for the
agent port, not `in_session`. This is exactly the wrapper behavior
CTO-D04 forbids on the agent path. On this tree `send.rs` itself
contains no redirect following, no retries and no extension-hook
dispatch (Repeater's follow-redirection flow lives in the caller,
`app/src/repeater_ops.rs`); the one-shot contract still needs its own
verified entry point and tests pinning all of D04's properties against
drift, not an assumption that `send_raw`'s name establishes them (D04
says so verbatim).

### 3.7 The architecture gate

`scripts/arch-gate.py` with `scripts/arch-baseline.json`: shared_fields
34, app_fields 42, result_string_core 89, no cycles. (app_fields drops
to 31 when #1321's F-15 field-group moves land; the gate tracks the
baseline file, not this number.) Any agent design
that adds a `Shared` or `App` field, a module cycle, or a
`Result<_, String>` signature fails the gate. The established compliant
pattern for new process-wide state is the `ext_ai.rs` registry (process
global behind a module, typed errors, no struct fields).

### 3.8 The Nov 22 file map is stale

The integration plan's section 4 anchors were verified against
`7be2efd`, before the workspace restructure. Current locations:

| Plan anchor (Nov 22) | Current location |
| --- | --- |
| `app/core/src/net.rs` (HistEntry, in_scope, send_raw) | `app/engine/src/net/` (`mod.rs`, `scope_rules.rs`, `send.rs`) |
| `app/core/src/history.rs` | `app/engine/src/net/hist.rs` |
| `app/core/src/repeater_run.rs` | `app/repeater_run/src/repeater_run.rs` (its own crate) |
| `app/core/src/intruder_run.rs` | `app/engine/src/intruder_run.rs` |
| `app/core/src/scan.rs` | `app/engine/src/scan/` |
| `app/core/src/project.rs` | `app/engine/src/project.rs` |
| `app/core/src/ai.rs` (AiChat) | unchanged; transport moved to `app/engine/src/ai.rs` |

Every lane file-ownership list in the plan's section 7 needs re-anchoring
before it is handed to a builder.

## 4. Findings

### F-22-1. The approval debate is settled; do not reopen it

The corpus ends with per-step approval dropped (owner) and rails mandated
(CTO-D02). The roadmap acceptance assumes the same. A build lane that
reintroduces approval cards contradicts three recorded decisions. The
`PolicyGate`-style hook the plan keeps for a future toggle is cheap and
worth preserving in the design, but nothing in F-22 v1 asks for it.

### F-22-2. The license gate still blocks in-process ARTEX linking

The plan's lane L2 adds an `artex-kernel` git dependency to
`app/Cargo.toml`. D-CEO-05 forbids exactly that until the owner records a
new position. Two compliant routes exist today:

- **Route A (recommended): a native agent loop inside WebProbe.** No
  ARTEX code. The loop is small (one bounded frontier turn per iteration:
  model proposes one typed tool call, rails check it, the tool executes,
  the outcome is journaled) and everything it needs is already in the
  tree (section 3). The corpus' contracts (typed `ToolCall`, budgets,
  journal events, delivery certainty) are kept verbatim so a later
  ARTEX kernel can replace the loop's backend without a redesign.
- **Route B: ARTEX kernel as a separate subprocess over ACP stdio**, with
  WebProbe as the ACP client (the plan's M4 pulled forward). Compliant
  with D-CEO-05's separate-process wording and keeps the ARTEX reuse
  intent, but adds a subprocess lifecycle and a JSON-RPC layer that
  enforce nothing (ACP's own security section says permission requests
  are advisory), and it depends on the kernel existing in artex-rs.
  This lane cannot verify the kernel's state: artex-rs is private and
  unreachable without credentials (GitHub API returns 404
  unauthenticated, checked 2026-12-10).

Recommendation: Route A for the F-22 acceptance scope. Decision for the
owner (section 8, D1).

### F-22-3. "One Dashboard card per task, user can pause/redirect" is not in the corpus

The plan builds a separate Agent workspace panel with Start/Stop only.
The roadmap line asks for Dashboard cards and pause/redirect. The
Dashboard already has the machinery (section 3.3). Recommended mapping:

- New `TaskKind::Agent { goal, scope, budgets }` in
  `app/support/src/tasks.rs`; one Dashboard card per agent task through
  the existing `dash_view.rs` rendering (agent tasks share the queue
  namespace: cards `1000 + id`).
- Pause/resume reuse `TaskState::Paused` and the existing
  pause/resume/cancel entry points. The agent loop checks state between
  turns (never mid-send); pausing between turns is the honest semantic,
  and the card says so.
- **Redirect** is a steering channel: the user posts text on the card;
  the loop drains it at the next turn boundary and appends it to the
  model context, visible in the card's timeline. Redirect never
  interrupts an in-flight send and never rewrites history. This is new
  surface area with no corpus precedent; semantics in section 5.4.
- Agent tasks run on a dedicated bounded worker, not the scan runner:
  the queue runs one scan at a time, and an LLM-paced task would block
  queued scans for minutes. One concurrent agent task in v1.
- Agent tasks do **not** persist into `ProjectScanTask`. The agent
  journal is the durable record; an unfinished agent task at shutdown is
  journaled as interrupted and never auto-resumes on project open,
  matching the corpus' restart rule.
- Adding the `TaskKind::Agent` variant breaks four exhaustive matches,
  and the build lane owns an arm for each: `ProjectScanTask::save_tasks`
  (`app/engine/src/project.rs`, ~1928-1968: skip agent tasks; the
  journal is their record), the `enqueue` progress-total match
  (`app/engine/src/tasks.rs`, line 222: `None`), the runner's items
  match (same file, ~490: the scan runner's `claim_next` skips agent
  tasks so the dedicated agent worker is their only claimant), and the
  `task_configuration` card match (`app/src/dash_view.rs`, ~110: the
  Agent card arm, replacing its current fall-through).

### F-22-4. The acceptance needs issue-writing in v1

The plan schedules `findings.draft` in M3. F-22's acceptance ("writes an
issue with evidence") pulls it into the first build. Two shapes:

- **Real issue (recommended):** `findings.write` creates a `ScanIssue`
  through `scan::add_issues` with confidence `Tentative`, an agent-origin
  marker in the detail, and `ScanEvidence` built from the journaled
  exchanges. This matches the acceptance text and Burp's behavior of
  listing agent findings among issues.
- Draft-only (the corpus' M3 preference): findings stay unverified until
  a human confirms. Safer, but the acceptance says "writes an issue", so
  this reading makes the acceptance a draft write instead.

Recommendation: real issue, Tentative, agent-marked. Decision for the
owner (section 8, D2).

### F-22-5. "Tool-using loop over the WebProbe engine APIs" means internal typed tools, not the REST API

The F-11 REST surface has three endpoints and no issue or task-control
verbs. Routing the agent through loopback HTTP to its own process would
add self-call key handling for no benefit. The agent's tools call engine
internals directly (`shared` history, the one-shot send port,
`scan::add_issues`). REST stays the F-20/F-28 contract; exposing agent
task status there is a later, separate decision (section 8, D6).

### F-22-6. Reuse F-21's provider path; no second key store

The agent's model calls go through `engine::ai::prompt`/`perform` with
the session `ExtAiConfig` registry. Agent mode is unavailable when no
endpoint is configured (same rule as the AI tab). The key stays
session-only and never enters the journal, project files, logs or model
context. Provider traffic keeps F-21's separate-transport property: it
does not flow through captured-target history. Tests use the corpus'
mock-model pattern (a local std::net server answering chat completions,
as in `core/src/ai.rs`'s tests); the acceptance scenario is driven by a
scripted mock model, not a live provider.

### F-22-7. The design fits the arch ratchet

- Agent state follows the `ext_ai.rs` process-global registry pattern;
  no new `Shared` or `App` fields.
- Typed errors with thiserror; no new `Result<_, String>`.
- Feature `agent`, default off, on the desktop and headless manifests
  (CTO-D04 test 7 names both manifests); feature-off builds compile no
  agent code, verified by `cargo tree`.
- No new third-party dependencies are expected for Route A (serde,
  serde_json, thiserror are already in the workspace). If a lane adds
  one, the usual gates apply: publish = false for any new crate, hosted
  `cargo deny` and `cargo audit` green with the licence table in the PR
  body.
- Threads: the agent worker spawns through the named spawner; no Tokio
  or blocking engine work on the egui frame thread; the UI polls events
  through bounded, nonblocking reads.

### F-22-8. Milestone shape changes against the Nov plan

- M1 (kernel + history_list + send_one) and the findings slice of M3
  merge into the F-22 v1 build, because the acceptance needs both.
- The plan's M2 (journal, BYOK unification, redaction, budgets) is
  partly obsoleted by F-21 (provider unification now has a landed
  shape); redaction and budgets remain v1 requirements per CTO-D02.
- M4 (ACP) and M5 (Intruder/Scanner tools) stay out of F-22 v1. The
  scanner/intruder per-candidate interfaces are the natural F-22
  follow-up and should be filed as their own issue when v1 lands
  (section 8, D5).

## 5. Recommended design (Route A)

### 5.1 Module map (all new files, feature-gated)

```
app/engine/src/agent/mod.rs          // registry, task lifecycle, feature gate
app/engine/src/agent/loop.rs         // the bounded frontier loop
app/engine/src/agent/call.rs         // ToolCall/ToolOutcome types (serde, deny_unknown_fields)
app/engine/src/agent/rails.rs        // scope check, budget accounting, typed denials
app/engine/src/agent/tools/history.rs   // proxy.history_list, proxy.exchange_read
app/engine/src/agent/tools/send.rs      // agent.send_one (CTO-D04 port)
app/engine/src/agent/tools/findings.rs  // findings.write
app/engine/src/agent/journal.rs      // <project>.agent.json, atomic writes
app/engine/src/agent/steering.rs     // the redirect channel
app/src/agent_card.rs                // Dashboard card rendering + controls
```

`app/support/src/tasks.rs` gains `TaskKind::Agent`. Manifests gain the
`agent` feature (default off) in `app/Cargo.toml` and, per CTO-D04's
manifest test, wherever the headless binary selects features.

### 5.2 The loop

One turn: build the model context (system prompt, goal, scope, budget
counters, steering log, journaled tool results), ask for exactly one
`ToolCall` (schema-versioned, `deny_unknown_fields`, args capped at
16 KiB and depth 8, per the plan's section 5.1), run the rails (tool
known, target in task scope, budgets not exhausted), execute the tool,
journal the outcome, repeat. The loop ends on: model declares done,
budget exhausted, parse/schema failure past a small retry budget, pause,
cancel, or error. Every model call and tool execution carries the task's
cancellation token and deadline; cancellation before a send prevents the
send (CTO-D04).

### 5.3 Tools v1

| Tool | Behavior | Bounds |
| --- | --- | --- |
| `proxy.history_list` | Metadata rows (id, method, host, path, status, length) filtered by task scope | Page cap 50 rows; no bodies |
| `proxy.exchange_read` | One exchange by id, header/body slices | 16 KiB per message; redacted per 5.6 before provider disclosure |
| `agent.send_one` | The CTO-D04 one-shot port: exact request bytes to an explicit scheme/host/port in task scope; no jar, session rules, macros, redirects, retries or extension hooks; response journaled as evidence | Per-send response cap (default 64 KiB); typed outcome NotStarted/PossiblySent/ResponseReceived with byte counts; scope checked on the effective target |
| `findings.write` | One `ScanIssue` via `scan::add_issues`: name from the knowledge-base vocabulary or free text, severity, confidence Tentative, detail, evidence from journaled exchanges | Evidence ids must belong to this task's journal; cross-project ids rejected |

Agent sends appear in proxy history tagged to the agent task, so the
evidence trail is the ordinary one. `send_raw`'s scope refusal
(`out_of_scope::refuse_out_of_scope`, `send.rs` line 27) applies on top
of the task scope; the two scope checks are complementary, and the build
lane tests both.

### 5.4 Pause, redirect, cancel

- Pause: the loop finishes its current turn boundary action (a model
  call in flight completes or times out; a send in flight is journaled)
  and parks with `TaskState::Paused`. Resume continues the loop from the
  journal. The card labels this "pauses between steps".
- Redirect: steering text is queued on the card, journaled, and appended
  to the model context at the next turn. The model sees it as user
  instruction with the same untrusted-content framing as tool output:
  it steers, it does not widen scope or budgets (rails re-check every
  proposed call regardless).
- Cancel: stops new turns and sends, journals the terminal state, keeps
  the evidence trail. PossiblySent outcomes stay visible and are never
  retried automatically (CTO-D04).

### 5.5 Journal

`<project>.agent.json`, written with the project save discipline
(temp file, fsync, atomic rename, single writer). Records: task spec
(goal, scope, budgets, model destination), every tool call and outcome
with delivery certainty, steering events, terminal state. Request and
response bodies stay in the history store; the journal references ids
only. History clear/delete needs tombstones or durable snapshots for
entries an agent journal references before it may remove the only copy
(CTO-D04 persistence section); v1 may instead refuse to clear referenced
entries and say so in the UI. Provider keys and captured credentials are
never journaled.

### 5.6 Rails and budgets (CTO-D02)

- Task scope is explicit at creation (default: the project's target
  scope; the task may narrow, never widen it). The check applies to the
  effective scheme/authority/port.
- Finite per-task budgets with documented defaults: 32 turns, 16 sends,
  1 MiB total response bytes, 64 KiB per response, 10 minutes wall time,
  3 parse retries. Zero is not unlimited. Recommended values; the owner
  confirms (section 8, D3).
- Redaction before provider disclosure: Authorization, Cookie,
  Set-Cookie and bearer tokens are masked in anything that leaves for
  the model; the task setup card shows a context preview.
- The mock-model acceptance fixture uses tighter deterministic caps (per
  CTO-D02's fixture guidance) so the scenario is exactly testable.

## 6. Acceptance scenario walkthrough

The roadmap acceptance, mapped onto this design as a deterministic test:

1. Fixture: `demo/lab-app.py` on 127.0.0.1 (seeded reflected XSS), plus
   a scripted mock model server (the `core/src/ai.rs` test pattern) that
   replays a fixed tool-call script.
2. Setup: the user browses the lab app through the proxy (history rows
   exist), then starts an agent task: goal "test the lab app for
   reflected XSS and report what you find", scope 127.0.0.1:port,
   default budgets. No further human input.
3. Turn 1: the model calls `proxy.history_list`; the loop returns the
   scoped rows. Turn 2: `proxy.exchange_read` on the `/?q=` exchange.
4. Turn 3: `agent.send_one` with `GET /?q=<script>alert(1)</script>`;
   the fixture answers 200 with `q` reflected unescaped; the exchange is
   journaled and appears in history tagged to the task.
5. Turn 4: `findings.write` files "Cross-site scripting (reflected)",
   severity high, confidence Tentative, agent-marked, evidence pointing
   at the turn-3 exchange. The Dashboard card shows issues_found 1.
6. Turn 5: the model declares done; the card shows Finished with the
   timeline, budget counters and evidence links.

Test assertions: the fixture received exactly the scripted requests; the
issue exists with its evidence; the journal replays the task; feature-off
builds compile none of it; pause mid-script parks between turns; a
redirect message appears in the next model context; budget exhaustion
stops the loop; an out-of-scope or unknown tool call is denied before
any network activity.

## 7. Risks

| Risk | Mitigation |
| --- | --- |
| Prompt injection through captured traffic steers the agent | Tool output and traffic are data, framed as untrusted; rails re-check every call; scope/budgets cannot be widened by model or steering text |
| Runaway provider cost | Turn/token/wall-time budgets; fail closed when usage data is missing (CTO-D02); provider spending needs an established user budget before any real-provider use |
| Agent traffic surprises the target | Explicit task scope, one-shot sends only, no scanner fan-out in v1, per-send caps |
| Crash after send | Journaled intent, PossiblySent stays visible, never auto-replayed |
| Feature creep toward autonomous scanning | v1 tool enum is closed; Intruder/Scanner tools are a separate issue (D5) |
| License position drift | Route A adds no ARTEX dependency; if Route B is chosen later, the ACP subprocess keeps the D-CEO-05 boundary |

## 8. Decisions for the owner / CTO

1. **D1, route:** Route A (native loop, recommended) or Route B (ACP
   subprocess driving an artex-rs kernel). Route C (in-process ARTEX
   linking) remains blocked by D-CEO-05.
2. **D2, findings:** real Tentative agent-marked issues (recommended,
   matches the acceptance) or draft-only findings (corpus M3 posture).
3. **D3, budget defaults:** confirm or adjust the section 5.6 numbers.
4. **D4, redirect semantics:** steering text appended to context at turn
   boundaries (recommended) vs task reset with a new goal.
5. **D5, follow-up filing:** file "agent Intruder/Scanner tools" as a
   separate issue when v1 lands (recommended), so F-22 closes with the
   acceptance as written.
6. **D6, headless/REST:** whether agent tasks get a CLI/REST surface in
   v1 (recommended: no; engine code is shared so a later surface is
   additive) and whether task status joins the F-11 API later.

## 9. Suggested build lanes (after D1-D4)

- **D-lane 1, agent core:** `app/engine/src/agent/**` (loop, call types,
  rails, journal, steering, tools) + the `agent` feature in manifests +
  `TaskKind::Agent`. Owns `app/Cargo.toml`/`Cargo.lock` this wave.
  Acceptance: the section 6 scenario green, feature on and off, fmt,
  clippy `-D warnings`, arch gate, full workspace tests.
- **D-lane 2, Dashboard card:** `app/src/agent_card.rs` plus the
  `dash_view.rs`/`main.rs` wiring spots only. Visual checks at small
  window and high DPI; manual Proxy/Repeater/Scanner flows unchanged
  with the feature off.
- **D-lane 3, one-shot port hardening:** the verified D04 entry point in
  `engine/src/net`, its cancellation/certainty tests, and the
  `refuse_out_of_scope` interaction tests. Lands before D-lane 1's send
  tool is enabled, or as D-lane 1's first commits with the tool gated.

Lanes branch off `parity/2026-11-17`, PR into it, and rebase if the
parity tip moves. Per the merge-gate rules, each PR names its author and
a reviewer of a different model in the description.

## 10. What this review does not change

No code, manifest, dependency or test changes. No reopening of settled
decisions (approval model, no-timing rule, license position). Burp's
agentic feature is referenced at the product level only; nothing here
quotes or derives from Burp internals.

## 11. Verification of this docs-only change

Only this Markdown file is added. Section 3's paths, line anchors and
behaviors were read in the tree at `41b5921b` on 2026-12-10; the corpus
documents were read at their merged revisions on parity. The artex-rs
repository is private and was not read for this review (section 4,
F-22-2); the kernel-state question is flagged as unverified rather than
assumed. `git diff --check` is clean. No Rust compilation, tests or
model calls were needed or run for this change.

## 12. Sources

1. #1314 (F-22 tracking issue) and docs/ROADMAP-NEXT-2026-11-22.md (F-22, F-21, F-11 lines)
2. docs/specs/ARTEX-native-agent-design.md (#122)
3. docs/specs/ARTEX-native-integration-plan.md (#127)
4. docs/management/cto-decisions-agent-contract-20261122.md (#135)
5. docs/management/CEO-DECISIONS-2026-11-22.md (#133) and CEO-LICENSE-CLARIFICATION-2026-11-22.md (#144)
6. docs/management/AGPL-POSITION-2026-11-22.md (#143)
7. Tree at 41b5921b: app/engine/src/{ai.rs, ext_ai.rs, tasks.rs, net/send.rs, net/tool_log.rs, net/shared.rs, project.rs}, app/core/src/{ai.rs, rest_api.rs}, app/support/src/{tasks.rs, issues.rs}, app/src/{dash_view.rs, manual_issue_ui.rs}, demo/lab-app.py, scripts/arch-baseline.json
