# Moving the proxy from threads to tokio: effort estimate (2026-12-18)

Asked by the owner. This estimates the move, splits it into chunks that each ship as their own pull request (one implementing subagent and one independent reviewer subagent per chunk), and states a recommendation. It does not reverse the F-16 decision (`F16-ASYNC-PHASE-3-DECISION-2026-12-10.md`) or ADR 0002; the owner decides.

## Where the code is today

- **Proxy:** one thread per connection (`engine/src/net/engine.rs:384`, capped at 1,024). Accept waits on OS readiness (PR #89). Blocking rustls `StreamOwned` MITM with rcgen certificates. Pass-through relay is two blocking copy threads.
- **Already on tokio:** scans and Intruder submit futures to a current-thread runtime (`rt/src/rt.rs`), with semaphores bounding probes and `spawn_blocking` for blocking bodies. h3up runs its own runtime.
- **Not present:** hyper, hyper-util, tokio-rustls, tokio-util.

Inventory by text search (rg/wc). Not checked by hand, so treat the numbers as sizes, not exact counts:

| Chunk | LOC | Socket uses | Spawn sites | Blocking read/write sites | Related tests |
|---|---|---|---|---|---|
| 1 Proxy accept, connection, MITM, relay, upstream proxy | 8,065 | 82 | 24 | 118 | about 180 (net/tests.rs alone: 109, about 86 on real sockets) |
| 2 Upstream client, pools, one-shot, scanner I/O | 7,818 | 25 | 16 | 53 | about 80 |
| 3 h2 (client and server) and h3 | 4,673 | 4 | 3 | 20 | about 80 |
| 4 WebSockets | 2,519 | 3 | 1 | 17 | about 48 |
| 5 Intercept queue and UI bridge | 2,297 | 0 | 0 | 0 | about 50 |
| 6 Extensions and sidecar | 17,091 | 14 | 34 | 38 | about 215 |
| 7 Collaborator, team server, REST/MCP, browser | 16,650 | 90 | 23 | 100+ | about 150 |

Across the scanned test files, 618 of about 893 tests are in files that open real sockets.

## What makes it hard

1. **The send context lives in thread-locals.** `TOOL`, `TASK_RUN`, `TASK_TIMEOUTS`, `IN_SESSION`, `H2_CHOICE`, `LISTENER_PORT`, `TLS_SNI` and others are read at 66 `.with` sites and captured at 78 `SendContext::capture()` sites. None of them survive an `.await` on a multi-thread runtime. They must become an explicit context argument (ADR 0002 phase 3 already plans this) or `tokio::task_local!`.
2. **Parity needs control at the level of raw bytes.** Smuggling, desync and h2 checks, and Burp's exact wire behaviour, rely on the hand-rolled HTTP/1 reader and h2 framer. hyper normalises exactly what those checks need to break. So the move would change the I/O layer only and keep the parsers; it would not adopt hyper.
3. **Extension hooks block.** JVM and process sidecars talk over blocking pipes and run inside the proxy pipeline, so they stay on `spawn_blocking`.
4. **Cancellation is spread out.** Most net code uses its own `AtomicBool` (49 references) rather than the one `CancelToken`, so there is no single token to replace.
5. **Tests:** about 300 socket tests in chunks 1 to 4 need a tokio harness, or must keep running against blocking test servers.

## Chunks, in order

Each chunk is one or more pull requests to `parity/2026-11-17`. Each is written by its own subagent in an isolated worktree, read by a separate reviewer subagent that gets the diff and not the author's conclusions, and merged on local gates and tests. The critical path runs through chunks 0, 1, 2 and 3; chunks 4 to 7 can run in parallel after chunk 3.

| # | Chunk | PRs | Effort (one engineer) | Useful without the rest? |
|---|---|---|---|---|
| 0 | Explicit `SendCtx` in place of the send-context thread-locals | 4–6 | 1.5–2 weeks | Yes: ADR 0002 phase 3 wants it anyway |
| 1 | One cancellation token plus a connection registry (track every client connection; stopping a listener, shutting down or switching projects can close them) | 2 | 3–4 days | Yes: closes the open-connections gap found on 2026-12-18 |
| 2 | Multi-thread runtime; accept loop and connection spawn as tokio tasks, each connection's body still blocking under `spawn_blocking` | 2 | about 1 week | Partly: tracking and cancellation, no I/O gain |
| 3 | Async I/O for the proxy pipeline: `ProxyIo` on `AsyncRead`/`AsyncWrite`, tokio-rustls MITM, async request reader, async upstream client and pools (chunks 1 and 2 of the inventory) | 10–15 | 5–7 weeks | No |
| 4 | h2 client and server on async I/O, same framer | 3–5 | 2–3 weeks | No |
| 5 | WebSockets relay and Repeater; intercept queue on `tokio::sync::oneshot` | 3–4 | 1–2 weeks | No |
| 6 | Collaborator, team server, REST/MCP servers | 6–8 | 2–3 weeks | Optional |
| — | Extensions | — | — | Stay blocking behind `spawn_blocking` |

**Total: about 30–42 PRs and 3–4 months for one engineer.** With a subagent per chunk running in parallel after chunk 3, wall time is about 7–10 weeks, bounded by chunk 3 and by review. Add 20–30 % for parity regressions found by the BurpSy runs and the Montoya suite.

## Expected gain

None measured. PR #88 found no difference at 64 concurrent clients (936 vs 924 connections/s). PR #89 removed the one latency problem without a runtime change. The likely gains are fewer threads with many idle or slow connections and simpler cancellation, which chunks 0 and 1 deliver on their own.

## Recommendation

Do chunks 0 and 1 now: they pay off in the threaded design and are the prerequisites for everything else. Start chunk 2 onward only once a benchmark meets the F-16 reopen conditions: sustained idle or slow connections, TLS and h2 traffic, and a mixed workload of scanning, attacks and Collaborator, run against owned test servers, with an improvement target named in advance.

## Not verified

The inventory counts come from text search, not compilation. Files were assigned to chunks by judgement. Effort figures are estimates from size and coupling, not from a prototype.

## Chunk 0 progress

- **Slice 1 (done, 2026-12-18):** the HTTP/2 choice no longer lives in a thread-local (`H2_CHOICE`, `http2_scope`, `sender_choice` removed). It travels only in `SendContext` (`SendContext::with_http2`). Repeater passes the tab's choice and each redirect hop's choice explicitly, and extension sends set their HTTP mode on the context. Two unused functions that read the thread-local (`tls_client_config`, `EffectiveTlsPolicy::config_with_sender_choice`) were removed. The arch-gate `thread_locals` count is unchanged: the same `thread_local!` block still holds `LAST_EXCHANGE_REUSABLE`.
- **Slice 2 (done, 2026-12-18):** `LAST_EXCHANGE_REUSABLE`, an output side channel, is now `Upstream::reusable`, returned with the exchange (`Answered` carries it). The proxy reads the outer exchange's own outcome, so the save and restore around post-request macros is no longer needed. That `thread_local!` block is gone: the arch-gate `thread_locals` count is 12 -> 11.
- **Slice 3 (done, 2026-12-18):** `IN_SESSION` is gone. Session-handling sends already passed the flag on their own explicit context, so the thread-local was only ever false in production. `SendContext::for_session()` replaces the test-only `in_session(f)`. arch-gate `thread_locals` 11 -> 10.
- **Slice 4 (done, 2026-12-18):** `TLS_SNI` is gone. The SNI override travels on `SendContext::with_sni`: Repeater passes the tab's Override SNI to every hop, extension sends set their SNI option on the context, and the Collaborator-everywhere probe already did. arch-gate `thread_locals` 10 -> 9.
- **Slice 5 (done, 2026-12-18):** `LISTENER_PORT` is gone. The listener port is read from the client connection (`ProxyIo::conn_addrs`; an HTTP/2 stream carries its connection's addresses) and passed explicitly to `upstream_target`, `capture_unforwardable` and `refuse_ambiguous`. arch-gate `thread_locals` 9 -> 8.
- **Slice 6 (done, 2026-12-18):** the transport no longer reads a task's timeout overrides from thread state. `support::dns::set_task_source` (a registered callback that read `TASK_TIMEOUTS`) is gone. `connect_target_for`, `connect_tls_target_for`, `connect_timeout_ms_for` and `read_timeout_ms_for` take the overrides from the send context (`SendContext::task_timeouts`). `TASK_TIMEOUTS` is now read only by `SendContext::capture`, so the count is unchanged (8).
- **Stopped here (2026-12-18).** Merging `TASK_TIMEOUTS` and `TASK_RUN` changes no count: the gate counts `thread_local!` blocks, and they already share one. What is left (`TOOL`, the task scope, `SCANNER_SENDS`, the scanner's expected-response marker and the budget context) is read only by `SendContext::capture`. It goes only when every scan, crawl and tool send site passes an explicit context instead of setting a scope: about 30 `tool_scope` callers, plus the scan checks' send helpers. That is the multi-PR part of chunk 0. Per the recommendation above and the F-16 reopen conditions, it waits for a benchmark that shows the thread-per-connection model is the bottleneck. The full workspace suite passed after slices 1-6 (3180 passed, 0 failed, all features, on `e65ecd8d`).

## Benchmark: idle and slow connections (2026-12-18)

A first measurement towards the F-16 reopen conditions, run in the cloud container against a local BurpSy target (Go, plain HTTP). It used the release `webprobe-headless proxy` and the script `qa/bench-2026-12-18/proxy_conn_bench.py`; raw results are in `qa/bench-2026-12-18/results.jsonl`. At each level the script holds N connections open, either idle after one keep-alive request or trickling one header line every 5 s. It then times 100 sequential requests and 500 requests from 20 concurrent clients, each on a fresh connection.

| Held connections | Proxy threads | RSS (MB) | Sequential p50 / p99 (ms) | Concurrent p50 / p99 (ms) | Concurrent req/s |
|---|---|---|---|---|---|
| 0 | 4 | 13.5 | 0.22 / 0.55 | 2.05 / 18.08 | 3546 |
| 500 idle | 504 | 130.7 | 0.22 / 0.48 | 1.43 / 5.69 | 4168 |
| 1000 idle | 1004 | 162.8 | 0.25 / 0.65 | 1.93 / 8.20 | 4087 |
| 1000 slow-header | 1004 | 133.0 | 0.24 / 0.48 | 1.72 / 7.49 | 3837 |

Findings:
- Latency and throughput do not degrade with 1000 held connections. Each held connection costs one thread and roughly 0.05-0.2 MB of RSS.
- Idle keep-alive connections are closed after the read timeout (threads went back to 4 within 125 s), so idle clients do not pin slots for long.
- The limit is `MAX_CONNECTIONS` (1024), not the thread model. A 2000-connection level was answered with resets once the cap was reached. A client that trickles header bytes keeps its slot indefinitely, because the read timeout applies to each read rather than to the whole request head.
- TLS through CONNECT (`tls_bench.py` against `tls_up.py`, a Python TLS server): each sample is a fresh CONNECT, the client-side TLS handshake with WebProbe's generated certificate, WebProbe's upstream TLS handshake, and one GET.

  | Held TLS tunnels | Proxy threads | RSS (MB) | Sequential p50 / p99 (ms) | Concurrent p50 / p99 (ms) | Tunnels/s (20 clients) |
  |---|---|---|---|---|---|
  | 0 | 4 | 11.9 | 2.17 / 2.94 | 14.24 / 29.10 | 1080 |
  | 250 | 254 | 107.3 | 2.38 / 2.93 | 14.52 / 36.35 | 1057 |
  | 500 | 504 | 130.2 | 2.42 / 3.82 | 13.90 / 36.59 | 1101 |

  Held tunnels do not slow new ones: p50 is flat and p99 rises by about 7 ms. The tunnel rate is bounded by the Python client and upstream, not by the proxy. The Python server does its TLS handshakes on the accepting thread: curl straight to it, with 100 parallel connections, took 122 s for 2,000 requests and 65 failed.
- HTTP/1.1 and HTTP/2 through CONNECT against a Go TLS server (`qa/bench-2026-12-18/goup/`): curl sent 2,000 GETs with up to 100 in parallel (`-Z --parallel-max 100`), reusing connections.

  | Path | HTTP/1.1 | HTTP/2 |
  |---|---|---|
  | Direct to the server | 0.14 s | 0.08 s |
  | Through WebProbe (TLS intercepted) | 0.81 s, all 200 | 0.69 s, all 200 |

  That is about 2,500 requests/s over HTTP/1.1 and 2,900 over HTTP/2 through the intercepting proxy, with 4 threads left after the run.
- Proxy traffic during a scan in the same process: `webprobe-headless api --proxy-port`, then a `scan_start` audit of 60 BurpSy URLs, which reported issues throughout. The scan used about 4% of a core and held about 18 upstream connections, because the scanner's default concurrency is low, as in Burp.

  | | Proxy threads | RSS (MB) | Sequential p50 / p99 (ms) | Concurrent p50 / p99 (ms) | Concurrent req/s |
  |---|---|---|---|---|---|
  | No scan | 5 | 14.3 | 0.22 / 0.50 | 2.16 / 42.08 | 2945 |
  | Scan running (1st) | 10 | 93.0 | 0.22 / 0.47 | 1.47 / 6.36 | 3822 |
  | Scan running (2nd) | 10 | 93.6 | 0.22 / 0.75 | 1.70 / 7.36 | 5450 |

  The scan does not slow proxy traffic. Not measured: Intruder and Collaborator polling at the same time, and a scan at high concurrency.

So far this does not justify chunk 2 onward: the thread-per-connection model is not the bottleneck at these loads. The slow-header hold is now fixed without tokio: the request head must arrive within the read timeout, counted from its first byte (`read_request_outcome`). Re-run with 50 trickling clients: all 50 were closed between 120 and 140 s, and threads went back from 54 to 4. `MAX_CONNECTIONS` stays at 1024.
