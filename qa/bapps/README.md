# BApp exercise harness

`verify.py` drives the desktop app on the QA display (Xvfb `:97`) with
unmodified, SHA-256-pinned store jars against two planted servers from
`planted_server.py` (HTTP `127.0.0.1:17668`, WebSocket echo `17669`).
Pass criteria are fixed per BApp; some are still
negative-only or traffic-only (tracked in #666). See
`evidence/` for the captured runs and `docs/MONTOYA-COVERAGE.md` for the
per-BApp status.

Environment notes:

- The plant's `/reflect` endpoint is an intentional loopback target: it
  reflects query input so probe payloads (for example Backslash's) are
  visible in the plant log. It is not a vulnerability in the harness.
- The Xvfb display runs with no X auth, by design: the QA box is
  single-lane and the display is local-only.

Harness properties that keep a PASS honest (see #666):

- The WebSocket Turbo Intruder driver seeds its history row THROUGH the
  WebProbe proxy (CONNECT) and tags its own frames with a marker the pass
  predicate excludes, so only an extension-sent message can pass.
- HTTP seed requests carry an `X-WebProbe-QA-Seed` header and every probe
  predicate excludes it: merely reaching the plant never counts.
- One run at a time (`flock` on `/tmp/webprobe-bapps.lock`), and a reused
  `BAPP_RESULTS` directory must be empty (`BAPP_RESULTS_ALLOW_REUSE=1`
  overrides); the plant log from a previous run is deleted at startup.
- The harness reaps its D-Bus session daemon and stale AT-SPI buses so
  repeated runs do not leak them.
