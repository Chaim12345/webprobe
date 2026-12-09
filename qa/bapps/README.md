# BApp exercise harness

`verify.py` drives the desktop app on the QA display (Xvfb `:97`) with
unmodified, SHA-256-pinned store jars against two planted servers from
`planted_server.py` (HTTP and WebSocket echo on two free loopback ports
picked per run; `PLANT_HTTP` and `PLANT_WS` pin them).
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
- The harness runs only on its own Xvfb display (`QA_DISPLAY`, default
  `:97`): `xroot.py` captures the whole X root, so a desktop display would
  put every window on it into the evidence. `:0` and a display no Xvfb
  serves are refused at startup.
- Dependencies: `python3`, `Xvfb`, `xdotool`, `xwd` (package
  `x11-apps`), `dbus-daemon`, `pgrep`, `curl`, and a JDK for the
  sidecar (`WEBPROBE_JAVA`). A missing `xwd` fails the capture with a
  HARNESS message.

Running third-party jars (#634): `run-sandboxed.sh RESULTS_DIR [bapp ...]`
runs `verify.py` under bubblewrap with `/root` and `/home` empty, a
cleared environment and a loopback-only network namespace, so no repo
credentials (gh token, SSH keys, agent settings) are in reach of the jars.
It starts its own Xvfb inside the sandbox; see the script for the binary,
JDK and jar paths it takes from the environment.

Targeting (2026-12-09): drivers find rows, menu items and buttons by their
accessible label through egui-mcp (`mcp_click`), not by screen
coordinates. The project persists between runs, so a fixed row position
can hold a stale row whose port is dead. Menu items are picked by their
full flattened label (`Param Miner > Guess query params`), not by
keyboard counts. Extensions built on albinowax's utilities (Smuggler, Param
Miner) open an "Attack Config" Swing dialog before attacking;
`accept_swing_dialog` captures it and accepts the defaults.

Harness properties that keep a PASS honest (see #666):

- Driver isolation is by plant-log offset: each driver records the log
  position after its own seeding and only records past that line count,
  so seeds and earlier BApps' traffic never satisfy a probe check. The
  WebSocket driver additionally tags its own frames with a marker the
  pass predicate excludes, so only an extension-sent message can pass.
- One run at a time (`flock` on `/tmp/webprobe-bapps.lock`), and a reused
  `BAPP_RESULTS` directory must be empty (`BAPP_RESULTS_ALLOW_REUSE=1`
  overrides); the plant log from a previous run is deleted at startup.
- The harness reaps its D-Bus session daemon and stale AT-SPI buses so
  repeated runs do not leak them.
- The plant listens on per-run ports and serves a per-run token (on
  `/__plant` and in its WebSocket handshake); the startup preflight
  requires the token on both ports, so a stale plant holding a port cannot
  pass as this run's (#706 items 5, 12).
- A Swing window counts only when the app's session owns it: the
  window's `_NET_WM_PID` must be in the session of the PID `qa.sh`
  started (`QA_PIDFILE`), so a same-titled window from anything else on
  the display never satisfies a driver (#706 item 18).
- The Turbo Intruder results-table capture waits for the screen to stop
  changing (`xroot.py --settle`), since the JTable repaints late on Xvfb
  (#706 item 15).

Verdicts:

- Scan-type BApps (Backslash, Smuggler) run their driver twice per sweep:
  once with the jar and once without (the control pass), and the gate
  compares the two. Each pass runs with its own empty `WEBPROBE_DATA_DIR`
  (the app keeps its project there), removed afterwards, so scan state never
  carries from one pass to the next and the QA project is never moved. A
  `WEBPROBE_EXT_JAR` in the harness's own environment is dropped for every
  pass; only the jar the pass names is loaded, and installed extensions are off
  (`WEBPROBE_NO_EXTENSIONS=1`) so they cannot be credited to the BApp. PASS only on an extension-attributable difference
  (probe shapes or findings the control never produced), FAIL when the
  jar pass shows nothing, INCONCLUSIVE when the two are identical or the
  baseline itself voids attribution (#666, #706 items 6-7). Probe shapes
  normalise only the nonces: a token that does not occur in both passes
  becomes `#`, and every other character is kept. Findings are compared
  by identity (issue name and path, read from the All issues table in both
  passes); a higher issue count alone attributes nothing (#1071 item 5).
- INCONCLUSIVE means the harness gathered evidence but cannot honestly
  call PASS. INCONCLUSIVE exits 1, same as FAIL.
- A BApp that loads and registers but whose core workflow provably never
  runs is a FAIL with its own issue, not INCONCLUSIVE: Reshaper's proxy
  handler throws on the bridge's unsupported
  InterceptedRequest/InterceptedResponse.listenerInterface before its
  rule engine (extension Errors pane evidence), so its rules transform
  nothing (#880). That failure was observed manually in a QA-lane
  session: drive_reshaper checks registration and the window only and
  does not automate a rule run.

Known limits and CI posture:

- Swing window detection matches on the window TITLE only (xdotool
  `search --name`). A future tightening should also match the owning PID
  (the sidecar JVM) and `WM_CLASS`, so a same-named window from another
  source can never satisfy a rendering check. Until then the QA display
  is single-lane, which keeps a title collision unlikely.
- `verify.py` exits 1 while ANY BApp fails, including ones whose D1 bug
  is still open upstream (smuggler #622, paramminer #623,
  wsturbointruder #626). Do NOT gate CI on a
  zero exit code until every tracked BApp passes; use the per-BApp rows
  in `REPORT.md` instead.
- Turbo Intruder's window shows a trailing "User Python error ... line
  8, in queueRequests" after "done": the jar's default script
  (examples/default.py) queues xrange(10,20), ten requests, then reaches `open('/usr/share/dict/words')`,
  which does not exist on the QA box. Expected environment artifact,
  not a bridge bug. The pass criterion does not need all ten: it is at
  least 5 HTTP requests reaching the plant after the driver's log offset
  within 20 s, plus the results-table screenshot.
- Smuggler's gate counts requests whose headers carry both Content-Length
  and Transfer-Encoding; it reads headers only and claims nothing about
  the body. The gate JSON keeps up to three such requests (method, path
  and the two header values) and the window each pass waited (#1071).