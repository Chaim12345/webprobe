# Sharpener QA at parity tip cf1b2680 (2026-12-07)

Run of `python3 qa/bapps/verify.py sharpener` at parity tip `cf1b2680`
(which merges #637 and the #654 harness), requested by the CEO as the
run that closes #627. Artifacts are hosted on the merged M6 branch because
the run's checkout was the detached parity tip.

Result: PASS - "loaded and stayed loaded".

- `sharpener-eventlog.png` - Event log line "Sidecar JVM loaded Montoya
  extension: Sharpener (sharpener.jar)" (13:42:47 IST), no "failed to load"
  line, no "extension unloaded itself". The positive load line was verified
  on the image, not only from the harness verdict.
- `sharpener-loaded.png`, `sharpener-final.png` - loaded and end state.
- `REPORT.md` - harness report for the run.

Environment: Xvfb :97, proxy 127.0.0.1:16566, liveness-preflighted plant
127.0.0.1:17668/17669, JDK Temurin 21.0.13.1, Montoya API 2026.7, pinned
sharpener.jar. App rebuilt at cf1b2680 (`cargo build --features mcp`).
Durable copy outside the repo: `/home/sandbox/m6-evidence/sharpener-tip-cf1b2680/`.
Pre-fix baseline: `../2026-12-07-prefix/`; post-#637 branch run:
`../2026-12-07-sharpener-637/`.
