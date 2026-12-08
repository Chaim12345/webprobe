# Sharpener post-#637 closing evidence (2026-12-07)

Re-run of `python3 qa/bapps/verify.py sharpener` at branch head `2d09bd0e`,
which merges parity `6ff219f5` (the #637 merge: Burp-shaped `version()` and
suite-frame menu bar). This is the in-app QA load the CEO required as the
closing evidence for #627; the pre-fix baseline is in
`../2026-12-07-prefix/` (`sharpener-eventlog.png` there shows the
"extension unloaded itself" signature).

Result: PASS - "loaded and stayed loaded".

- `sharpener-eventlog.png` - Event log line "Sidecar JVM loaded Montoya
  extension: Sharpener (sharpener.jar)" with no "failed to load" and no
  "extension unloaded itself" line (12:57:36 IST run).
- `sharpener-loaded.png`, `sharpener-final.png` - loaded and end state.
- `REPORT.md` - harness report for the run.

Same environment as the pre-fix sweep: Xvfb :97, proxy 127.0.0.1:16566,
plant 127.0.0.1:17668/17669 (liveness-preflighted), JDK Temurin 21.0.13.1,
Montoya API 2026.7, sharpener.jar pinned by SHA-256. WebProbe's own UI only;
no vendor content.
