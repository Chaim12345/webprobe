# BApp registry (roadmap F-23)

Every night the `bapp-registry` workflow downloads each BApp below from the
BApp Store at test time (never vendored), verifies the pinned bundle SHA-256
and loads it headless against the Montoya sidecar
(`bapp_compat_survey`, JDK 21, the pinned Montoya API 2026.7 jar and the
pinned legacy Extender API 2.3 jar). Bundles and both API jars ride the
cross-run cache keyed by their pinned SHA-256 (a cache hit is verified
before use and a mismatch is re-fetched once; Maven Central rate limits
stay off the critical path). `qa/bapps/registry.json` pins each
bundle and records the baseline below; a run that drifts from the baseline
fails its matrix job and files or updates an issue named
`[bapp-registry] <BApp>: <verdict>` with the unsupported Montoya call. Jars
run sandboxed (bubblewrap, empty `/home` and `/root`, cleared environment,
no network, no repo credentials on the checkout); the issue-filing job never
runs a jar.

Run the same check locally:

```sh
cargo test -p webprobe-engine-base --locked --lib --no-run   # from app/
python3 scripts/bapp_registry_check.py --all \
  --test-binary <the printed Executable path> \
  --java /path/to/jdk21/bin/java \
  --montoya-jar /path/to/montoya-api.jar \
  --legacy-jar /path/to/burp-extender-api.jar
```

## The registry

| BApp (store serial) | Headless load | Unsupported calls reached | Notes |
|---|---|---|---|
| JWT Monitor (10) | loads | none | QA-verified on the display |
| JSON Web Tokens (33) | fails headless | - | its own `Config.loadConfig` NPEs on a null `IOException` cause during `initialize()`; QA-verified on the display |
| JWT Editor (22) | fails headless | - | calls `suiteFrame()` at `initialize`; the headless bridge frame has no Swing tree; QA-verified on the display |
| MCP Server (17) | loads | none | QA-verified on the display |
| Param Miner (39) | loads | none | harness PASS 2026-12-09 |
| Reshaper (28) | fails headless | - | builds Swing components in UI init (`HeadlessException`); loads in the GUI, rule run open (#880, #881) |
| Hackvertor (70) | loads | `IBurpExtenderCallbacks.registerMessageEditorTabFactory` | legacy entry, loads through the legacy shim with the legacy Extender API jar on the class path |
| Turbo Intruder (69) | loads | none | harness PASS |
| HTTP Request Smuggler (52) | loads | none | harness PASS 2026-12-09 |
| Stepper (11) | loads | none | logs a headless UI tab-registration error but loads healthy; harness PASS 2026-12-09 |
| Backslash Powered Scanner (29) | loads | none | harness PASS 2026-12-09 |
| Sharpener (46) | fails headless | none reported before unload | Sidecar closed stdout after AWT event-dispatch frames; a different signature from serial 45. Remeasured 2026-12-17; GUI behavior not retested. |
| WebSocket Turbo Intruder (5) | loads | none | harness PASS 2026-12-09 |
| InQL | store-missing | - | delisted from the BApp Store between 2026-12-06 and 2026-12-09; the load check re-enables if it returns |

Unless noted, the baseline was measured 2026-12-09 on parity `aeb27111`
(headless). MCP Server serial 17, Hackvertor serial 70 and Stepper serial 11
were measured 2026-12-23 by the registry workflow on a hosted runner (run
51337933265), with the same verdicts as their earlier builds. Sharpener serial 46 was measured 2026-12-17 at pin commit
`7f9965ad` on parity `6ba1accc` (GitHub Codespaces Linux x86_64, Rust 1.100.0,
Temurin 21.0.13.1+2, checksum-verified Montoya 2026.7 and Extender 2.3).
The bubblewrap 0.9.0 probe passed, a separate check confirmed an isolated
network namespace and empty `/home` and `/root`, and the report showed no
fallback.

"Loads" is a
load check only: a quiet Errors pane is not a health signal (stubs that
return null never log), so the GUI exercise harness in `qa/bapps/` remains
the functional gate. `docs/MONTOYA-COVERAGE.md` carries the per-call bridge
coverage and the GUI harness verdicts.

## Drift handling

- **regression** (fails where the baseline loads, or reaches new unsupported
  calls, or fails for a different reason than the baseline's recorded
  `failure_signature`): the issue names the calls or the unexpected failure;
  fix the bridge or move the baseline with the fix that explains the change.
- **store_updated** (the download no longer matches the pin): the store
  serves a new build. Re-pin the registry to the new bundle's SHA-256 and
  re-measure the baseline in the same change.
- **store_missing** beyond the recorded InQL: the BApp left the store;
  decide whether to keep the row as store-missing.
- **improved** does not fail the run; move the baseline up with the next
  registry touch so the gain is locked in.
