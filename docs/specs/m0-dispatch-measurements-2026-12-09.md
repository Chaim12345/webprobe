# M0 follow-up: real ext_host dispatch measured (#629)

**Run:** 2026-12-09, `cargo test -p webprobe-engine --release -- --ignored m0_dispatch --nocapture` (test `ext_host::tests::m0_dispatch_latency`, extension `sidecar/stage-tests/DispatchBenchExtension.java`).
**Machine:** WSL2 on 10 cores. **Not a quiet box:** load average about 2.1 during the run, with rust-analyzer and other sessions active. Prerequisite 5 (a quiet-box run) is still open.

The host calls `run_request_hooks_annotated` for one HTTP handler that passes the request on unchanged. That is the real `ext_host` dispatch over the sidecar pipe, not the echo peer M0 used. Each case had 300 warm-up calls and 3,000 measured calls; times are wall-clock per call, taken on the host.

| case | calls | p50 | p99 | max |
|---|---|---|---|---|
| 4 KB body | 3000 | 418.8 µs | 1290.5 µs | 5217.3 µs |
| 10 KB body | 3000 | 1017.7 µs | 1646.4 µs | 8254.6 µs |
| 100 KB body | 3000 | 1260.9 µs | 3656.7 µs | 7726.0 µs |
| 4 KB, one re-entrant host call (`scope().isInScope` inside the handler) | 3000 | 538.6 µs | 1168.5 µs | 2016.8 µs |

Java-only dispatch baseline: a bridged value object's accessor called 200,000 times inside the handler, with no wire involved, costs **53 ns per call**.

A debug build gave the same picture: 4 KB p50 464.7 µs, 100 KB p50 1226.2 µs, baseline 55 ns per call. So the cost is not in code that optimisation removes.

## Reading

- The M0 prototype recorded an HTTP handler p50 of about 53 µs and p99 of about 75–79 µs at 4 KB or less, against an echo peer (#629, ADR 0004). The real dispatch here is about **8× slower at p50 and about 16× at p99**. The accepted latency budget therefore does not hold for the real path, on this machine, as the code stands.
- The Java-side proxy dispatch (53 ns) is negligible. The time is in the round trip: message encoding, the pipe, thread hand-offs, and the reply path. Which of these dominates is not measured here. The next step is a per-stage breakdown: host encode, write, sidecar read and decode, handler, encode, write, host read and decode.
- 10 KB at p50 costs over twice 4 KB, while 100 KB costs only about 25% more than 10 KB. With JSON and base64 framing, the size step alone does not explain that jump. A step in the transport (buffer or chunk size) is a candidate; that is an inference, not a measurement.
- One re-entrant host call adds about 120 µs at p50. Re-entrancy works and does not deadlock.

## Status of the M5 prerequisites (ADR 0004)

| # | prerequisite | status |
|---|---|---|
| 1 | real ext_host dispatch | measured here |
| 2 | 10 KB and 100 KB bodies | measured here; the binary-frame question stays open until the breakdown above exists |
| 3 | re-entrancy | measured here: works, about +120 µs at p50 |
| 4 | Java-only baseline | measured here: 53 ns per call |
| 5 | quiet box | open |
| 6 | Persistence ops cached Java-side | open (M5 design) |
