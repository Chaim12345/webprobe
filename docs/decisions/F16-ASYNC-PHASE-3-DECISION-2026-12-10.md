# F-16: Async Phase 3 decision (2026-12-10)

Part of #1310. Ratifies the 2026-11-30 closure of #44, pending owner confirmation. Roadmap item F-16 (`docs/ROADMAP-NEXT-2026-11-22.md`) asks whether to build Async Phase 3, the optional migration of the proxy accept/connection loop, the hand-rolled h2 handling and TLS onto tokio (`#44`). The roadmap acceptance (owner decision recorded in the repo) still needs the owner; this record presents the evidence for that call.

## Decision

Do not build Async Phase 3. The threaded proxy loop stays as it is. This record ratifies the 2026-11-30 closure of #44 as not planned, pending owner confirmation, and supplies the benchmark citation the F-16 acceptance asks for ("if rejected, close #44 with the benchmark citation"). The owner confirms or reverses the call.

## Evidence

**PR #88 — benchmark, baseline vs Phase 1/2 stack.** 4,608 measured exchanges completed without failures on an owned loopback fixture, 3 repeats per concurrency and listener mode (`qa/async-benchmark/README.md`, raw samples in `results.json` / `main-listener-results.json`):

- Main listener, serial: 19.95 vs 19.96 connections/s, p50 50.08 ms on both. Serial time was dominated by the main listener's fixed 50 ms accept poll, not by the runtime choice.
- Main listener, concurrency 64: 935.88 vs 924.42 connections/s, p95 75.80 vs 82.18 ms, sampled peak 72 vs 73 proxy threads.
- Private browser-listener serial control (blocking accept, no 50 ms poll): 1331.96 vs 1342.16 connections/s, p50 0.72 ms each.
- Thread counts grow with concurrent clients in both versions; the Phase 1/2 runtime is lazy and the proxy-only workload does not activate scanning, attacks or OAST, so these are regression controls, not evidence of async benefits.

No regression either way, and no measured gain. PR #88's own conclusion: do not start #44 on these numbers; investigate a smaller accept-strategy improvement first.

**PR #89 — the smaller improvement, done.** The main listener now wakes on OS readability instead of always sleeping 50 ms (2,304 measured requests, zero failures):

- Serial: 19.95 to 511.48 connections/s; p50 50.09 to 1.92 ms; p95 50.38 to 2.04 ms.
- Concurrency 16: 308.25 to 1046.23 connections/s; p95 60.90 to 19.43 ms.
- Concurrency 64: 733.73 to 865.04 connections/s; p95 100.72 to 69.96 ms.

The one measured pain point behind the Phase 3 idea was removed without a runtime migration. Thread-per-connection behavior remains and is accepted.

PR #89's own limits: short Linux measurements only; Windows/macOS and TLS/h2 performance were not measured. And PR #89 was measured on a different baseline (parity `7be2efd`) than PR #88 (PR45 `4cddee0` against the async stack `7bdf2c9`), so the two are not one series.

## Why not build

The roadmap prices F-16 as "S to decide, XL to build" with the risk noted as "rewrite risk for no measured gain". PR #88 measured no regression and no benefit on the proxy path, PR #89 removed the only measured latency contributor, and #44's closure already required a measurement at a load that matters before reopening. Nothing since has produced one.

## Reopen conditions

Reopen #44 only with new measurements showing a concrete limit of the threaded loop at a load that matters: sustained idle or slow connections, TLS/h2 traffic, and an active mixed workload (scanning, attacks, Collaborator) against owned fixtures. Any migration proposal must name an explicit improvement target and correctness/cancellation gates, per PR #88's guidance. #44's constraints remain standing rules for any such proposal: keep `std::sync::Mutex`, no guard across `.await`, extension hooks stay on `spawn_blocking`.

## References

- #44 (Async Phase 3, closed 2026-11-30 as not planned)
- PR #88 (proxy benchmark baseline vs Phase 1/2 stack)
- PR #89 (readiness-wake accept loop)
- `qa/async-benchmark/README.md` (method, measurements, limits)
- `docs/ROADMAP-NEXT-2026-11-22.md` (F-16 row; open owner question 2, presented here for the owner's call)
- ADR 0002 (`docs/adr/0002-engine-architecture-and-migration.md`)
