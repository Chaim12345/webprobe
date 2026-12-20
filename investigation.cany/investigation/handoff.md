# Handoff

2026-12-11 wave (WebProbe parity).

Where we are:
- #1419 client-side desync check: PR #1429, CI green at 89157335, waiting for the CTO pin. The check is ported but NOT registered: its 62 s pause would hold the serial task queue. The issue-coverage baseline counts it as named.
- #1428 concurrent scan tasks: stacked PRs #1430 (design + slice 1), #1431, #1432, #1434 and #1435 (audit tasks run side by side). All have local suites green; CI green on #1430, #1431, #1432 and #1434, and #1435's CI is running. Crawl tasks still run alone. After #1429 merges, register ClientSideDesync in scan_checks/interface.rs.
- Burp 2026.7.1 captures (qa/burp-captures-2026-12-11/):
  - concurrency: tasks run side by side, with no task cap; the default pool allows 10 requests in flight, shared evenly.
  - pause-running: pausing the task engine holds running audits.
  - per-host-per-task: per-host checks (robots, favicon, sitemap, /etc/passwd) run in both of two overlapping audits.
  - per-host-sequential: an audit that starts after another finished does not repeat them; it also skipped the path-filename insertion point attacks (unexplained, open).
- #1433 filed: neither the Dashboard's "Pause task execution" button nor Montoya's setState(PAUSED) holds running scan tasks; in Burp it does.
- Waiting for the CTO pin: #1421, #1423, #1424, #1425, #1426, #1392, #1414, #1429, #1430, #1431; #1427 after #1426.
- Waiting for an owner decision: #1313 (restart: Dashboard and paused tasks as Burp 2026.11?), #1306 (Academy tab).

Next:
- #1433 (global pause holds running tasks); Dashboard per-task progress cards; crawl tasks concurrent.
- Then F-27 slice 2 (GraphQL subscriptions) and slice 3 (HTTP/3); extensions (B7) last.

Traps:
- CI only runs for PRs whose base is parity/**; stacked PRs get no checks.
- zsh does not word-split $var; pipe the file list to xargs or edit in JS.
- The arch gate fails on improvements too: run --update and commit the baseline.
- Build one worktree at a time (shared target dir); -j 2.

Update 2026-12-11 (later):
- #1428 chain also has #1435 (audit tasks side by side, CI green), #1436 (fixes #1433: Pause task execution holds running and queued tasks; CI green) and #1437 (Dashboard cards read their own task's run; CI green, untested in the GUI). All wait for the CTO pin.
- F-27 slice 2 (GraphQL subscriptions over WebSocket) is done in code: #1438 decoding, #1439 stream by operation id, #1440 WebSocket Repeater summary, #1441 end-to-end test through the proxy. All are green and wait for the pin, merging in that order.
- F-27 slice 3 (HTTP/3 upstream):
  - #1442 Alt-Svc parser and cache: green, pin requested.
  - #1443 webprobe-h3 client on quinn and h3: green at 7f991a2c, pin requested.
  - #1444 egress wiring: opt-in switch, off by default, saved in the project; direct routes only; falls back to TCP and forgets the endpoint; 3 s handshake cap. CI is running.
  - Open: QUIC pooling, an HTTP/3 entry in Repeater's protocol menu, timings for HTTP/3 sends.
- sqlmap-rs (the owner's repo) is GPL-2.0: nothing copied. At most it is an external cross-check of the scanner's SQL injection results.
