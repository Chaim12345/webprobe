# Concurrent scan tasks (#1428): design

Status: proposal, 2026-12-11. Nothing here is built yet.

## Why

Burp runs scan tasks side by side. In Burp 2026.7.1 (51467) the scanner corpus showed the next Montoya audit sending requests 32.8 s after the first one started, while the first audit's client-side desync pause pass (62 s) was still waiting (#1428, wire log in `qa/burp-captures-2026-12-11/client-desync/`).

WebProbe runs one scan at a time on purpose (N-07). #1419's client-side desync check needs a 62 s pause, so it cannot be registered while a pause blocks every other task.

## What is one-at-a-time today

All of this lives in one `ScanRun` (`scan_state/src/scan_run.rs`, `Shared::scan`) or in one tool-state slot:

| State | Where | Readers (non-test, approx.) |
|---|---|---|
| `busy` claim and `wait_idle` | `ScanRun`, `try_claim` | 6 claim sites, about 57 `is_busy` reads, 6 `wait_idle` |
| `stop` cancel token | `ScanRun` | about 51 reads: checks, sends, crawl, DOM, BChecks |
| `paused` | `ScanRun` | 13: `scan_send`, `net/scanner_io`, `tasks` |
| progress `total` / `done` | `ScanRun` | 20: Dashboard and Target cards, engine |
| `running_task` id | `ScanRun` | 20: send counts, audit ranges, event log, extension calls |
| `probe_errors` and `task_errors_base` | `ScanRun` | 11 |
| `dom_outcomes` | `ScanRun` | 3 |
| task settings copy (#1120) | `RunningSettings` slot | `run_config` 35, `run_speed` 8, `run_accuracy` 6, `run_extra_checks` 13 |
| stored-input batch | `Shared::stored` (`stored/src/stored.rs`) | one open batch at a time |
| host-probe attempt scope | `HostAdmission` slot | one batch scope, shared by nested batches |
| REST API issue collection | `ScanRun::collected` | one generation at a time |

## Proposal

**1. A per-task run handle.** Add `TaskRun` holding what belongs to one task: id, its own `stop` token, `paused`, `total`/`done`, error count, DOM outcomes, the frozen `RunSettings`, its stored-input store and its attempt scope. `ScanRun` keeps a registry of live `TaskRun`s and the global "pause task execution" flag.

**2. How code finds its run.** Scan code reaches its state as `shared.scan.run().X` (slice 1). `run()` asks a resolver the engine registers, and falls back to the default run. The engine's resolver reads the task run held in the **send context** (AR-04): `SendContext::capture` already carries the tool, HTTP/2 choice, SNI and listener port to every thread a scan starts, and now carries the task run too. That adds no new `thread_local!` block (the arch gate counts blocks), and the run travels the same way the rest of the send context does. The one hand-over that carried no context, `spawn_engine` in `start_active_scan`, now captures it before spawning and installs it on the pool thread, and its stop watch holds the run itself. A thread-local of its own, or passing the handle through every check's signature, was considered and rejected: the first adds hidden state the gate forbids, the second touches about 100 signatures for the same result.

**3. The runner.** `ensure_runner` claims every queued task and runs each on its own thread. Requests stay bounded by the resource pool and the per-host limits, not by the number of tasks. This matches Burp, where tasks share a resource pool.

**4. Things that must stay process-wide.** The issue list (deduplicated across tasks, as in Burp), the Collaborator pool, the scan dedup of passive issues, and the live proxy audit.

## Slices

1. **Run handle, behaviour unchanged.** Add `TaskRun` and the thread-local; move stop, pause, progress, errors and settings behind it. The runner still runs one task. Every existing test must pass unchanged.
2. **Stored input and host probes per task.** Each task gets its own stored-input store and attempt scope; nested batches inside one task still share.
3. **a. Routing (no behaviour change).** The send context carries the task run; `spawn_engine` carries the send context. Tested: a scan started inside a task's run counts its progress there and leaves the default run alone.
   **b-1. Own run per task** (claim opens it; pause, resume and cancel act on it; kept until the task leaves the list).
   **b-2. Concurrent runner.** Per-run busy claim, settings, error count and host-probe admission; `ScanRun::current_task`; the runner starts each audit task on its own thread. Crawl tasks first still ran alone.
   **b-3. Crawl tasks side by side.** The crawler's one piece of shared state was the application-login session: it is now kept per task (`crawl_login::LoginJar`, by task id), so one task's session cookie never reaches another task's site and one task ending does not end another's session. A starting task installs its queued settings and takes its own copy under one lock (`tasks::SettingsHandOff`), and an ending task clears its crawl-only settings under the same lock, so tasks starting together cannot swap settings. Tested: `two_logged_in_crawl_tasks_run_side_by_side_with_their_own_sessions`.
   **c. Enable client-side desync** (#1419) once #1429 is in.
   Former text of b: Claim and run tasks side by side. Dashboard cards read each task's own progress. Register `ClientSideDesync` (#1419) and check that `montoya_scanner_matches_burp` still matches Burp.

## Open questions

- ~~Does Burp cap how many tasks run at once beyond the resource pool?~~ Measured 2026-12-11 (`qa/burp-captures-2026-12-11/concurrency/`): no. Eight active audits started together all ran side by side; at most 10 requests were in flight (the default pool), and each audit sent the same number of requests (150 in 150 s). Slice 3 therefore runs every claimed task at once and shares the pool's slots evenly between them.
- ~~Does Burp's "pause task execution" pause running tasks or only stop new ones from starting?~~ Measured 2026-12-11 (`qa/burp-captures-2026-12-11/pause-running/`): it pauses running tasks. No request started during a 30 s pause; requests in flight finished, and sending went on at the same rate after the resume. So the global pause in slice 1's `ScanRun` holds every task's run, and a task's own pause holds only its run.

## Per-host checks are per task

Measured 2026-12-11 (`qa/burp-captures-2026-12-11/per-host-per-task/`): with two audits on the same host, Burp requested `/robots.txt`, `/favicon.ico`, `/sitemap.xml` and the `/etc/passwd` probes once per audit, twice in all. Slice 3 therefore gives each task its own host-probe attempt scope (`HostAdmission`), as slice 2 did for the stored-input store.

## Risk

This is an engine change across about 200 call sites. Each slice needs the exact-head CTO pin and green CI before it merges.
