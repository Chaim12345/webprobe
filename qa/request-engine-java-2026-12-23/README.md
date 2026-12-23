# The request engine as it was in Java

`java-request-engine.txt` is what `http().createRequestEngine` did while its
pools, scheduling, pause, cancel and stats were in the sidecar's
`Bridge.java` (git blob `4f406d9a4a319edcd9c0f68fcf05b0a7b9a36734`, unchanged
since `c6a92fd2`). It is recorded before MX-1 and MX-2 move them to the host,
and `montoya_request_engine_matches_the_recorded_java` in
`app/engine/src/ext_host.rs` compares every later engine with it.

Burp is not the oracle here: Burp 2026.7.1 never sends from its request engine
(`qa/burp-captures-2026-12-09/montoya-request-engine/README.md`).

The lines come from `app/sidecar/stage-tests/RequestEngineDiffExtension.java`.
It serves its own loopback server on a free port and holds each request until
the test releases it, so nothing in the file depends on speed. A line that
differs between two runs of the same engine is a fault in the extension: turn
it into an invariant there and record again.

## Record

Only on a tree whose `Bridge.java` is the blob above. From `app/`:

```
WEBPROBE_REQUIRE_JAVA=1 WEBPROBE_RECORD_REQUEST_ENGINE=1 cargo test --locked --all-features -p webprobe-engine --lib -- --exact ext_host::tests::montoya_request_engine_matches_the_recorded_java
```

A run in which a wait ran out or a scenario threw is refused. Without the
second variable the same command compares.

## Intended differences

- Cancel ends a wait for the pool's throttle within a tenth of a second. In Java the run stayed
  open until the delay was over. The lines are the same either way: how soon
  the run ends is not in them.
- A request queued on a running execution goes out at once while the pool has
  room. In Java it waited until a worker that was busy came free. No line has
  this: the scenarios that queue on a run use a pool of one.

The project's named pools are not in the recording, since the Java engine had
none. `ext_engine::tests` covers them, a limit that changes during a run
included.
