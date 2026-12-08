# Legacy shim lane gate (jar-dependent tests and real-BApp runs)

CI does NOT run anything in this file: it needs the user-supplied Burp jar
(see #636, #659). This is the lane's local run log. No Burp or BApp jar is
committed; this file holds logs and results only. Raw probe log:
`legacy-shim-probe-real-burp-2026.3.3-47134.log.txt` (probe source and
reasoning in `legacy-shim-probe.md`).

Box: JDK 21.0.13 Temurin; Montoya API 2026.7 jar (the CI pin) first on the
classpath, user-supplied Burp Community 2026.3.3 build 47134 supplying the
legacy burp.* interfaces (`WEBPROBE_BURP_LEGACY_JAR`).

## Jar-dependent tests

Command, from `app/`:
`WEBPROBE_REQUIRE_JAVA=1 WEBPROBE_BURP_LEGACY_JAR=<burp jar> cargo test -p webprobe-engine --lib ext_host::tests::legacy_ --locked`

```
running 2 tests
test ext_host::tests::legacy_entry_failure_does_not_stop_initialize ... ok
test ext_host::tests::legacy_dual_entry_runs_callbacks_then_initialize ... ok
test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 828 filtered out; finished in 3.50s
```

These two prove the real names and the real callbacks and helpers object.
The jar-free stand-in tests (`stage7_*`, in EXPECTED_TESTS) prove order and
entry isolation in CI; they cannot prove the real interface names.

## Real BApps, lane-reported (harness drives the bridge over its JSON-lines protocol)

| BApp | Result |
| --- | --- |
| Turbo Intruder 2.0.1 | loads; "Send to turbo intruder" menu builds; a 5-request script returned 5 rows (all 200, completed) |
| HTTP Request Smuggler | loads; no NPE; one init; 1 HTTP handler |
| Hackvertor | loads; legacy registerIntruderPayloadProcessor and addSuiteTab logged unsupported (#656) |
| Param Miner 1.59 | loads; Guess headers / query params / cookies / body params menu items appear; its legacy proxy listener is not run (#658) |
| Backslash Powered Scanner 1.30 | slice 2: check registered and run, see below |
| InQL | got past the legacy entry, then stopped on HttpRequest.withDefaultHeaders; implemented in #657, not re-measured, so not a pass yet |

## Slice 2 (#625): legacy scan checks, lane-measured

Real Backslash Powered Scanner 1.30, JDK 21, harness driving the bridge, planted targets.

| Target | Result |
| --- | --- |
| /reflect (benign) | check runs, 14 requests sent, 0 issues |
| /xform (500 SQL error on an unescaped apostrophe) | issue "String - apostrophe" reported, 59 requests sent |
| passive scan | 0 issues (check reached) |

Review fixes, each shown red first with its fix removed (lane-run, test `legacy_scan_check_runs_in_real_passive_and_active_scans`):

| Fix removed | Result |
| --- | --- |
| per-point catch (one point throws) | test does not finish: the later point never reports (hangs, killed at 55 s) |
| consolidation | FAILED: 4 "Legacy dup" issues, expected 1 |
| False positive severity | FAILED: false positive kept as info |
| duplicate registration guard | FAILED: two adapters registered for one check |
| diff-based payload offsets | FAILED: `dupright=false enc=no-offsets` |

Jar-dependent test run with all fixes (WEBPROBE_REQUIRE_JAVA=1, legacy interfaces from the user-supplied jar, not committed):

```
test ext_host::tests::legacy_entry_failure_does_not_stop_initialize ... ok
test ext_host::tests::legacy_dual_entry_runs_callbacks_then_initialize ... ok
test ext_host::tests::stage7_failing_legacy_entry_does_not_stop_initialize_with_a_stand_in ... ok
test ext_host::tests::stage7_legacy_entry_runs_before_initialize_with_a_stand_in ... ok
test intruder_run::tests::missing_response_never_retries_even_with_legacy_retry_settings ... ok
test project::tests::load_accepts_legacy_bare_json ... ok
test ext_host::tests::legacy_scan_check_runs_in_real_passive_and_active_scans ... ok
test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 935 filtered out; finished in 7.16s
```

Backslash control run repeated on the final tree: /reflect 14 requests, /xform 59 requests with the apostrophe issue.

These tests are jar-dependent: CI does not run them and they are not in EXPECTED_TESTS.
Consolidation: the legacy consolidateDuplicateIssues answer is applied inside the adapter against issues that check already reported (keep existing drops the new one). The engine itself does not call consolidateIssues (#849); an issue already reported is never retracted.

## #631: legacy updateParameter adds a missing parameter (lane-run)

Box: JDK 21.0.13 Temurin; Montoya API 2026.7 first on the classpath; Burp
Community 2026.3.3 build 47134 as `WEBPROBE_BURP_LEGACY_JAR`. Lane-run only,
CI does not run it.

Real Burp measurement (a probe extension loaded into real Burp 2026.3.3
under Xvfb; the probe prints the helpers' results, no Burp code is read or
committed). `GET /pm?a=1 HTTP/1.1` with:

| call | result |
| --- | --- |
| `updateParameter(req, buildParameter("TCZq", "", PARAM_URL))` (absent) | `GET /pm?a=1&TCZq=` |
| `updateParameter(req, buildParameter("zz", "v", PARAM_URL))` (absent) | `GET /pm?a=1&zz=v` |
| `updateParameter(req, buildParameter("a", "2", PARAM_URL))` (present) | `GET /pm?a=2` |

Montoya `withUpdatedParameters` only changes existing parameters, so the shim
did nothing for the absent cases. Param Miner's bulk guess builds the batch
request this way, so no wordlist batch went out. Fix: `Legacy.editParam`
mode `u` adds the parameter when `hasParameter` is false.

Test `ext_host::tests::legacy_update_parameter_adds_a_missing_parameter`
(`WEBPROBE_REQUIRE_JAVA=1 WEBPROBE_BURP_LEGACY_JAR=<burp jar> cargo test -p webprobe-engine --lib ext_host::tests::legacy_update_parameter --locked`):

- Without the fix (Legacy.java at the parent commit): FAILED, the log shows
  `missing empty: GET /pm?a=1 HTTP/1.1` and `missing valued: GET /pm?a=1 HTTP/1.1`.
- With the fix: `1 passed; 0 failed`.

Param Miner 1.59 "Guess query params" against a planted `/pm` endpoint whose
answer differs only for the parameter `debug` (HTML, Content-Type text/html,
exact-name match): "Identified parameter on 127.0.0.1: debug". Reporting it
then stops on `IBurpExtenderCallbacks.addScanIssue` (#1001). Acceptance of
"finding recorded in WebProbe" is NOT met by this PR.

Also measured, not fixed here: real Burp's `IResponseInfo.getInferredMimeType`
is a body sniff (plain text "text", HTML tags "HTML", `[1,2]` "JSON", PNG/GIF
magic "PNG"/"GIF", empty or binary ""), while the shim returns the stated
mime for both. Param Miner keeps a response body in its fingerprint only for
text-like types, so a response without Content-Type is fingerprinted by
headers alone. Separate branch and PR, part of #631.

Lane gate on this branch (base parity b9cb8529, JDK 21.0.13): `cargo fmt --all -- --check` ok;
`cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` clean;
`python3 scripts/arch-gate.py` ok; `WEBPROBE_BURP_JAR=<montoya 2026.7> WEBPROBE_REQUIRE_JAVA=1 python3 scripts/ci-jvm-tests.py`
exit 0 (11 stage tests + demo test); with `WEBPROBE_BURP_LEGACY_JAR=<burp jar>`,
`ext_host::tests::legacy_` is 4 passed, 0 failed. Lane-run, not hosted CI.

## #1018: updateParameter delimiters, encoding and bodyless BODY parameters

Real Burp Community 2026.7.1 build 52685, temporary project under Xvfb,
bundled OpenJDK 26.0.1. The probe was compiled with JDK 25.0.5 against the
user-supplied Burp jar and printed only `IExtensionHelpers.updateParameter`
results. No Burp implementation code was read or committed. Raw observed
output: `legacy-update-parameter-probe-real-burp-2026.7.1-52685.log.txt`.

| Case | Real Burp result |
| --- | --- |
| URL `?a=1;b=2`, update `b=3` | `?a=1;b=2&b=3`: semicolon is not a parameter delimiter, so this is an add |
| URL `?a=1;b=2`, add `c=4` | `?a=1;b=2&c=4` |
| URL `?a=1&b=2`, update `a=9` | `?b=2&a=9`: the updated parameter moves to the end |
| Body `a=1;b=2`, update `b=3` | Body `a=1;b=2&b=3`, Content-Length 11 |
| Add name `a b`, value `x y&z` | Appends `a b=x y&z` verbatim; no percent encoding is inserted |
| Add name `a%20b`, value `x%26y` | Appends `a%20b=x%26y` verbatim; no double encoding |
| Existing `a%20b=old`, update with raw name `a b` | Adds a separate `a b=new`; the raw and encoded names are distinct |
| Existing `a%20b=old`, update with encoded name `a%20b` | Replaces it with `a%20b=new` |
| Update value with `a b`, `a%20b`, or `a+b` | Preserves each value verbatim |
| Bodyless GET or POST, add BODY `debug=1` | Adds `Content-Type: application/x-www-form-urlencoded`, `Content-Length: 7`, and body `debug=1` |
| Existing body `a=1;b=2`, add BODY `debug=1` | Body `a=1;b=2&debug=1`, Content-Length 15 |

The expanded `LegacyParameterHelpersExtension` and
`ext_host::tests::legacy_update_parameter_adds_a_missing_parameter` carry the
full observed matrix, including the cases summarized above.

Red first, before the shim change: exactly one assertion failed. For
`?a=1&b=2` with `a=9`, WebProbe logged `?a=9&b=2`; Burp moves the updated
parameter to the end as `?b=2&a=9`. Every delimiter, percent-encoding and
bodyless-BODY assertion already matched in that red run. The only code fix is
therefore in legacy update mode: an existing parameter is removed and added
again, rather than updated in place. A missing parameter still uses add mode.

Green command, from `app/`:
`WEBPROBE_REQUIRE_JAVA=1 WEBPROBE_BURP_LEGACY_JAR=<burp jar> cargo test -p webprobe-engine --lib ext_host::tests::legacy_update_parameter_adds_a_missing_parameter --locked -- --nocapture`

Result: `1 passed; 0 failed`. Jar-dependent lane run; hosted CI does not run
this test. Duplicate names, cookies, JSON/XML/multipart parameters, and the
separate addParameter/removeParameter calls were not probed in this slice.

## #964: headless extension loading (not yet lane-run)

`webprobe-headless proxy|scan --extension JAR` loads the jar through the same
loader as the desktop app and waits for it before any traffic. CI covers the
flag parsing, the egress note, the disable rule and the failure paths
(`app/tests/headless_extensions.rs`, `ext_store::tests`) without a JVM. The
row below needs a JDK and a staged check jar, so it is run here and logged
when it has been run:

| Run | Result |
| --- | --- |
| `webprobe-headless scan --extension <staged Montoya check jar> <planted target>` reports the check's issue | not run yet |
| the same with `--disable-extensions`: no issue, no JVM | not run yet |
