# BApp exercise harness

`verify.py` drives the desktop app on the QA display (Xvfb `:97`) with
unmodified, SHA-256-pinned store jars against two planted servers from
`planted_server.py` (HTTP `127.0.0.1:17668`, WebSocket echo `17669`). Each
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

Known harness limitation (#666): the WebSocket Turbo Intruder driver
connects straight to the plant instead of going through the WebProbe proxy,
and its own frame satisfies the plant check. WS rows in any run report are
therefore menu-check results only, never PASS/FAIL measurements of the WS
proxy path.
