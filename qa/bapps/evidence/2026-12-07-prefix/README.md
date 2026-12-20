# Pre-fix BApp exercise evidence (2026-12-07)

Baseline run of `qa/bapps/verify.py` (all eight BApps, one sweep) on parity
tip `5f39911c`, before the lane-1 bridge fixes for #622-#627. Captured for
review; the post-fix re-runs supersede these rows as the fixes land.

Re-captured 12:25 IST after review found the first capture's plant had
failed to bind: a stale planted server from an earlier single-BApp run held
ports 17668/17669 and logged to its own file, so that sweep's plant-anchored
criteria read an empty log. This set is from a sweep whose plant passed the
new liveness preflight (the harness now refuses to run against a dead
plant). Only Backslash's criterion is purely plant-anchored; the menu-based
signatures were unaffected and reproduce identically here.

Run environment: app on Xvfb :97, proxy 127.0.0.1:16566, planted servers
127.0.0.1:17668 (HTTP) and 127.0.0.1:17669 (WebSocket echo), JDK Temurin
21.0.13.1, Montoya API 2026.7, store jars pinned by SHA-256 in `verify.py`.
All screenshots show WebProbe's own UI; none carry Burp Suite content.

- `REPORT.md` - sweep report as written by the harness.
- `plant-log.txt` - planted-server stdout for the sweep.
- `backslash-fail.png` - #625: no probe payloads reach the plant.
- `smuggler-fail.png` - #622: no Extensions flyout on the history row.
- `paramminer-no-guess-items.png` - #623: flyout shows only
  "Route requests..." - none of Param Miner's "Guess ..." items.
- `turbointruder-fail.png` - #624: no Extensions flyout.
- `wsturbointruder-fail.png` - #626: no Extensions flyout. Menu check only,
  NOT a proxy-path measurement: the driver's WS probe connects straight to
  the plant and counts its own frame, so this row is not trustworthy WS
  evidence either way (#666).
- `stepper-stepper-menu.png` - Stepper flyout item present (send-to reached);
  the sequence run itself is not automated yet (harness gap, tracked
  separately).
- `reshaper-loaded.png` - CORRECTION (2026-12-07, #666): the Reshaper row
  in this run's REPORT.md was a VACUOUS PASS. The driver declared "full
  Swing UI rendered" from a screenshot that shows no Reshaper window (the
  MCP screenshot captures only the egui app window, never Swing windows),
  and "no errors at load" is not a UI signal. Re-check at the current tip:
  Reshaper loads (sidecar line present) but renders no window and no
  Extensions-tab UI. Treat this row as: loads, UI not exercised/failing.
- `eventlog-check.png` - the positive load proof the harness reads: Event log
  line "Sidecar JVM loaded Montoya extension" (last checked: Reshaper).
- `sharpener-eventlog.png` - #627 signature: "Sidecar JVM failed to load
  .../sharpener.jar: sidecar closed" and "extension unloaded itself".
- `sharpener-fail.png` - Sharpener end state after self-unload.
