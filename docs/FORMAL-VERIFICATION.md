# Proof-driven Burp parity for WebProbe

## Mission

WebProbe's competitive goal is to become a credible Burp Suite alternative: matching the workflows security testers depend on, documenting every known difference, and demonstrating that important behavior is correct and stable.

Formal methods are an **assurance layer** for that goal. They do not replace missing Burp features, scanner checks, Montoya APIs, or real-Burp comparison. A proof that a model is correct is not proof that WebProbe has feature parity.

The strategy:

1. **Parity first:** implement and measure user-visible capability against a pinned Burp version.
2. **Evidence always:** maintain loopback fixtures, differential tests, and a dated capability matrix.
3. **Formalize stateful guarantees:** use TLA+ and everystate for concurrency, lifecycle, resource accounting, and isolation.
4. **Connect model to code:** map transitions to Rust, test counterexample traces, and check recorded executions where practical.
5. **Never overclaim:** distinguish feature presence, measured behavioral parity, bounded model checking, and mathematical proof.

## Competitive parity map

The repository roadmap and measured parity reports identify these core workstreams. Historical numbers are snapshots; re-score against current HEAD before changing task status.

| Burp capability / WebProbe area | Competitive acceptance target | Best assurance method |
|---|---|---|
| Scanner | Every claimed issue type has true/false fixtures; coverage is code-derived and regressions fail CI; DOM and OAST paths are explicitly covered | Differential lab fixtures, false-positive corpus, coverage gate |
| Proxy / HTTP history | Request/response fidelity, streaming, HTTP/2, WebSocket lifecycle, and enforced scanner routing | Protocol integration tests, property tests, routing invariants |
| Repeater | All send modes and groups behave predictably; extension HTTP handlers run on Repeater traffic as they do on proxy traffic | Real-Burp fixture; model group lifecycle and cancellation |
| Intruder | Payload processors, resource pools, baseline behavior, extension payloads, and deterministic scheduling match expected semantics | Differential payload corpus; bounded scheduler and budget models |
| Sequencer | Manual-load and live-capture analysis agree with constant/random fixtures; entropy labels are statistically meaningful | Statistical characterization tests; model sample collection lifecycle |
| Montoya extensions | API breadth, callback dispatch across tools, BApp compatibility, and safe unsupported-call behavior | API conformance suite against pinned Burp runtime; extension lifecycle model |
| BChecks / Bambda | Interpreter semantics, validation, filters, custom columns, and issue generation | Golden semantic corpus; parser/property tests; bounded execution model |
| Collaborator / OAST | DNS/HTTP/SMTP interaction lifecycle, retention, and correct issue attribution | Loopback/private interaction fixtures; correlation/expiry model |
| Project / task lifecycle | Restart, pause/resume, persistence, and consistent desktop/headless behavior | Serialization compatibility tests; state-machine model |
| Reporting / CI | Reproducible output, SARIF/JUnit, severity exit codes, scan diffs | Golden report fixtures; pipeline integration tests |

## What counts as parity?

Use explicit evidence levels instead of a single “Burp compatible” label:

- **P0 — Exists:** capability is present in code or UI. Weak evidence by itself.
- **P1 — Functional:** WebProbe-specific unit/integration tests demonstrate the workflow.
- **P2 — Differential:** the same controlled fixture produces equivalent relevant behavior in a pinned Burp version and WebProbe.
- **P3 — Regression protected:** differential fixture or stable equivalent runs in CI and fails on regression.
- **P4 — Assurance-backed:** critical state/safety properties have an explicit model, checked assumptions, model-checking evidence, and a documented mapping to implementation behavior.

A capability can be P2 without P4. Scanner accuracy is primarily a differential-fixture question; model checking cannot prove that a SQL injection detector recognizes the same real-world vulnerabilities as Burp. Conversely, a Repeater send-group state machine is an excellent model-checking target.

## Formal methods in the context of Burp parity

| Technique | Contribution | WebProbe example | Limitation |
|---|---|---|---|
| Unit / integration tests | Evidence for selected executions | Repeater modes, proxy parsing, issue creation | Does not cover all schedules or inputs |
| Differential testing | Direct behavioral comparison to Burp | Same HTTP fixture, extension, payloads, and scan target | Only covers tested fixtures and versions |
| Property-based testing | Broad input generation and minimized failures | HTTP parser, payload encoders, BCheck expressions | Not exhaustive |
| Fuzzing | Finds crashes and parser/state robustness failures | HTTP/2 frames, WebSocket frames, project files | A clean campaign is not proof of absence |
| Model checking | Exhaustive exploration of a finite abstract state space | Send-group lifecycle, request budgets, cancellation, OAST correlation | Proves the model, not automatically Rust |
| Refinement / trace conformance | Connects concrete executions to abstract transitions | Check scheduler/lifecycle traces against TLA+ | Requires trustworthy event mapping |
| Theorem proving | Mathematical derivation under explicit assumptions | Critical algorithm needing unbounded reasoning | Higher cost; does not validate product requirements |
| Runtime monitoring | Detects violations in observed executions | Budget, transition, and ownership assertions | Only sees observed executions |

These techniques complement one another. Formal proof does not replace compatibility testing.

## What does a proof actually mean?

A proof is a justified chain from explicit assumptions to a conclusion. The property must be precise, the state machine must represent the behavior of interest, and assumptions must match the environment.

- **Safety:** something bad never happens. Examples: request budget is never exceeded; a cancelled attack never dispatches another payload; an extension callback cannot mutate another project's state.
- **Liveness:** something good eventually happens. Example: a queued Intruder item eventually completes or reaches a terminal error, assuming workers keep running and the target eventually responds.
- **Invariant:** a predicate true in every reachable state. Example: `dispatched <= configured_budget`.
- **Temporal property:** a statement about sequences of states, often used for liveness.
- **Fairness assumption:** prevents a model from “proving” liveness by allowing a worker to be ignored forever.
- **Refinement:** a relation showing concrete implementation steps correspond to allowed abstract specification steps.

A safety failure normally has a finite counterexample trace. Liveness failures can require reasoning about infinite behaviors and fairness. A bounded model-checking pass only covers selected bounds; it is not an unbounded theorem.

## Priority models for WebProbe

These are candidates derived from parity workflows and known evidence. Confirm each against current Rust implementation before writing the specification.

### 1. Repeater / Intruder send-group lifecycle

Model states such as queued, ready, dispatched, awaiting-response, completed, cancelled, and failed.

Candidate safety properties:
- A request is dispatched at most once per group item unless retry semantics explicitly permit otherwise.
- A cancelled group does not dispatch new work.
- In-flight requests never exceed configured concurrency.
- A single-packet group does not release its barrier before all participants are ready.
- A failed participant releases or aborts the barrier according to documented policy; no group remains permanently stuck.

Candidate liveness property:
- Every accepted group item eventually completes, fails, or is cancelled, assuming workers and network operations continue to make progress.

### 2. Scanner request budget and host routing

Model per-scan budgets, host scopes, route decisions, and worker dispatch.

Candidate safety properties:
- Total dispatched requests never exceed the configured scan budget.
- Out-of-scope requests are never sent.
- Every browser-originated request is routed through scanner transport or explicitly rejected; no silent direct-egress fallback.
- A request is charged to the budget exactly once.
- Concurrent workers cannot claim the same exclusive host lease.

Candidate liveness property:
- Eligible queued work eventually runs while budget remains and workers are available.

### 3. Extension callback lifecycle and isolation

Model extension registration, enable/disable, callback dispatch, timeout, failure, and unload.

Candidate safety properties:
- An unloaded extension receives no new callbacks.
- An extension cannot mutate another project's state.
- A request traverses each applicable handler exactly once and in documented order.
- A failed/timed-out extension cannot permanently stall proxy forwarding.
- Unsupported Montoya methods fail predictably and do not crash the host.

Candidate liveness property:
- A proxy request eventually continues or fails with a defined error even if an extension handler stalls, under a stated timeout policy.

### 4. Collaborator / OAST correlation and retention

Model interaction identifiers, DNS/HTTP/SMTP events, scan ownership, expiry, and issue attribution.

Candidate safety properties:
- An interaction is attributed only to the scan/request that owns its correlation token.
- Expired interactions cannot be resurrected.
- Retention cleanup cannot delete a still-live interaction.
- One interaction cannot be attributed to two unrelated scans.

Candidate liveness property:
- A valid interaction is eventually surfaced to its owning scan before retention expiry, assuming event delivery.

### 5. Project, scan, pause/resume, and restart

Model project and running-task lifecycle, including persistence boundaries.

Candidate safety properties:
- A task cannot be both terminal and active.
- A paused task does not dispatch new work.
- Restart restores only states documented as resumable.
- Project switching cannot leak task results or extension state across projects.
- Older project files have a defined default interpretation.

Candidate liveness property:
- A resumable task eventually returns to running or reaches a terminal outcome after restart, assuming dependencies are available.

## Real-Burp differential harness remains mandatory

For every user-visible feature, use a pinned Burp release and controlled local fixture. Record:
- exact Burp version and edition;
- exact WebProbe commit and build configuration;
- fixture source and input corpus;
- request/response captures and relevant UI evidence;
- expected behavior and accepted differences;
- reproduction steps and test result;
- explicit limitations (Community-only behavior does not establish Professional parity).

Never infer parity from a matching UI. A passing fixture establishes only the behavior it exercised. Re-run the matrix after major merges and update the evidence date.

## Recommended delivery sequence

1. **Re-score current baseline.** Reconcile parity matrix with `tasks.json`, open PRs, and current code; do not use stale roadmap counts as current truth.
2. **Close high-impact measured gaps.** Check whether the previously observed Repeater handler dispatch, Sequencer manual-load analysis/labels, response-variation support, keyword normalization/empty-term semantics, and Intruder baseline behavior have already been fixed. Reproduce any still-open difference against pinned Burp before implementation.
3. **Protect scanner coverage.** Build a code-derived coverage recount and CI gate; require true/false fixtures for every claimed issue type and document exclusions.
4. **Add models beside stateful code.** Start with send groups and scanner request-budget/scope routing.
5. **Turn counterexamples into Rust regressions.** Every discovered bug becomes a deterministic test before the model is updated to reflect the fix.
6. **Add trace conformance where useful.** Instrument selected transitions and check recorded traces against the specification.
7. **Publish evidence, not slogans.** Report differential coverage, test results, model bounds/state counts, assumptions, and unverified gaps.

## What everystate contributes

[everystate](https://github.com/mattzcarey/everystate) is a native, TLC-compatible TLA+ model checker. Its README documents safety and liveness checking, fairness, symmetry, random simulation, parallel search, PlusCal translation, and `everystate conform` for checking recorded executions against a specification.

Important limitations:
- It stores the explored state space in memory; very large state spaces can become impractical.
- Random simulation samples behaviors and is not exhaustive.
- TLAPS proof checking is **not** provided; proof constructs are parsed and skipped.
- A passing model check validates the supplied specification and configuration, not the production implementation.
- It is not a Burp compatibility oracle; differential tests against Burp remain necessary.

## References

- [WebProbe Burp parity roadmap](ROADMAP-NEXT-2026-11-22.md)
- [Real Burp / WebProbe parity check](parity/2026-11-22-real-burp/README.md)
- [Montoya coverage matrix](MONTOYA-COVERAGE.md)
- [Scanner issue coverage](ISSUE-COVERAGE-2026-11-18.md)
- [everystate README and capabilities](https://github.com/mattzcarey/everystate)
- [everystate formal-verification agent skill](https://github.com/mattzcarey/everystate/tree/main/skills/formal-verification)
- [Learn TLA+: introduction and FAQ](https://learntla.com/intro/faq.html)
- [Apalache: symbolic model checking for TLA+](https://apalache-mc.org/)
- [TLAPS: TLA+ proof system](https://proofs.tlapl.us/)

## Validation status

This is a strategy document. It does not claim candidate models have been implemented or checked, or that listed parity gaps remain open on current HEAD. Refresh the parity matrix and task ledger before implementation planning. No Rust code, TLA+ model, or CI workflow is added by this document.
