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
- 10 KB at p50 costs over twice 4 KB, while 100 KB costs only about 25% more than 10 KB. The breakdown runs below do not repeat this step (10 KB is within 5% of 4 KB there), so it came from warm-up or from noise on the machine, not from the transport.
- One re-entrant host call adds about 120 µs at p50. Re-entrancy works and does not deadlock.

## Status of the M5 prerequisites (ADR 0004)

| # | prerequisite | status |
|---|---|---|
| 1 | real ext_host dispatch | measured here |
| 2 | 10 KB and 100 KB bodies | measured here; the breakdown below puts the size cost on the bridge's read and decode of the line |
| 3 | re-entrancy | measured here: works, about +120 µs at p50 |
| 4 | Java-only baseline | measured here: 53 ns per call |
| 5 | quiet box | open |
| 6 | Persistence ops cached Java-side | open (M5 design) |

## Per-stage breakdown (2026-12-09, later the same day)

The bench now splits each round trip in two. The bench extension returns `System.nanoTime()` in the notes as the handler returns (the request carries `X-Stamp`). On Linux this is `CLOCK_MONOTONIC`, the clock the host's `Instant` reads, so the host can place that time between its own start and end times. The bench also times the host's message encoding (base64 and JSON) on its own, and one thread-to-thread hop: half the round trip of a channel ping-pong between two host threads. Warm-up is now 1,000 calls; there are still 3,000 measured calls per case.

Two runs, with the box still not quiet. During the first run a release build of the workspace had just finished. During the second the load average was 2.0 to 2.4.

**Second run (the steadier one):**

| case | round trip p50 | host to handler exit p50 | handler exit to host p50 | host JSON encode p50 |
|---|---|---|---|---|
| empty body | 372.8 µs | 243.5 µs | 125.6 µs | 1.5 µs |
| 4 KB | 338.4 µs | 229.5 µs | 107.8 µs | 6.3 µs |
| 10 KB | 350.6 µs | 262.2 µs | 81.5 µs | 12.1 µs |
| 100 KB | 1214.6 µs | 1092.2 µs | 115.2 µs | 107.9 µs |
| 4 KB, one re-entrant host call | 623.7 µs | 535.5 µs | 91.2 µs | 6.6 µs |

One host thread hop (channel ping-pong / 2): p50 23.0 µs. Java-only baseline: 51 ns per call.

The first run had the same shape at higher values: empty body 537 µs (352 out, 179 back), 4 KB 1465 µs, 10 KB 774 µs, 100 KB 1758 µs (1566 out, 183 back).

### Reading

- **The fixed cost per message dominates.** An empty body costs as much as 4 KB and 10 KB (about 340–370 µs at p50 in the second run). The host's JSON and base64 encoding is at most 12 µs up to 10 KB. A smaller encoding or a binary frame would not change the result much at these sizes.
- **The outward leg is about twice the return leg** (about 240 µs against about 110 µs). The outward path crosses four threads: host caller, host writer thread, bridge stdin reader, bridge main loop, bridge lane. The return path crosses two: the lane writes the reply itself, then the host reader thread and the host caller. One in-process hop costs 23 µs on this machine, so the hops alone account for about 140 µs of the round trip. The rest is the two pipe wake-ups between processes and the bridge's work on each message: JSON parse, building the request object, the handler. The bench does not yet split these.
- **Body size matters only at 100 KB.** There the outward leg grows by about 850 µs, of which the host's encoding is 108 µs. So about 750 µs is on the bridge side, reading and decoding a line of about 137 KB: `readLine` into a String, the hand-written JSON parser, base64 decode, and parsing the HTTP request. This is an inference from the subtraction; the bridge's own stages are not stamped yet.
- **A re-entrant host call adds about 290 µs** (second run): one more round trip, in the other direction.

### What this means for M5

Ordered by expected gain at the sizes the proxy usually sees (up to about 10 KB):

1. **Fewer thread hops.** The bridge's stdin reader could hand a message to its lane directly, without the main loop, and the host caller could write the pipe itself under a lock, without the writer thread. That removes two of the six hops on every message.
2. **Stamp the bridge stages.** Add stamps at stdin read, at lane start and at reply write, so the outward leg splits into pipe, parse and queue time. This is a change to bridge code, so it belongs to M5, not to this measurement.
3. **Binary framing for large bodies only.** It is worth doing above some size (100 KB costs over 1 ms), not as the general fix.

The latency budget from ADR 0004 (about 53 µs at p50) is still about 6–7× below what the real path does at 4 KB, and the gap is in the per-message fixed cost.
