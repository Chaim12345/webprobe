# Roadmap review, 2026-12-11

Reviewed: branch `claude/nifty-franklin-6x5ln0` at `91a12d16` (base `parity/2026-11-17` plus draft PR #1452, 113 files, +11,273 / -443 against the base). Target: Burp Suite Professional 2026.11.3.

How this review was done: reading code, tests, QA records, the roadmap, the decision records, PR #1452's body and the 24 open issues with their latest comments. I ran `python3 scripts/issue-coverage.py` and nothing else: no cargo tests, no scans, no GUI drive, no Burp (none in this container). "Test exists" below means I found the test by name in the tree, not that I ran it.

## 1. Executive summary

WebProbe is close to Burp on surface and on measured lab results, and further away than the headline numbers say on verification.

- **What is solid.** The 13 tabs score 12 match / 1 partial against a 2026.11.3 text inventory. On the one labelled target (BurpSy demo-target) WebProbe finds 93 of 324 vulnerable rows against Burp's 78, with an audit item count of 648 against Burp's 637. The scan configuration library now applies almost every key of Burp's 29 built-ins. Audit and crawl tasks run side by side. Nightly fuzz and BApp registry jobs run and pass.
- **What the numbers hide.**
  - "179 of 183 issue types" counts a name that appears in check code. 16 of those are stored DOM-based types whose detection is switched off in production, so at most 163 can be reported today.
  - The accuracy baseline compares against Burp 2026.7 (build 52685), run on 2026-12-07 without DOM analysis and without a Collaborator. It is one target, one run. 229 labelled rows found by neither scanner, and 88 more WebProbe issues than Burp outside the labelled rows, are unexamined.
  - About ten scanner behaviours added in #1452 are WebProbe's own guesses where Burp publishes nothing (frequent insertion points, failed-check rule, maintain session, crawl strategies, ineffective-check skips). Each has a unit test for WebProbe's rule, none has a Burp capture behind it.
  - Almost none of #1452's new desktop settings were driven in the running app.
  - Montoya is pinned to the 2026.7 API and its golden corpora were captured from Burp 2026.7.1.
- **Roadmap state.** Most open F-issues are finished or nearly so and carry stale "UNSTARTED" or "IN FLIGHT" bodies. Seven can close now, five more after one small step each. The real remaining parity work is: verification against Burp 2026.11.3, Montoya completion (#628 family), a shared resource pool across tasks, stored DOM variants, and several features no issue tracks (section 3).
- **Effort is drifting off parity.** F-22, F-25, F-26, F-27 and F-28 are "beyond Burp". They took a large share of the last three days and none moves the parity number. I recommend parking what is left of them.

## 2. Open issues: true status

Status key: MET, PARTIAL, NOT MET, EXTERNAL-BLOCKED.

| # | Item | Status | Evidence | Recommendation |
|---|---|---|---|---|
| #1446 | 2026.11.3 payload changes | Part 1 MET; part 2 EXTERNAL-BLOCKED | Ping set in `app/engine/src/scan/timing/os.rs:38-47`, pinned in `os_tests.rs:105`. No code for the `Expect: notright` / `Tzansfer-Encoding` probe (decision: not ported from a guess). | **Split.** Close this one; open "identify the request-line header probe" needing a Burp 2026.11.3 capture against a server answering 417 / 501. |
| #1428 | Concurrent scan tasks | MET | `claim_next` in `engine/src/tasks.rs:545`; tests `two_audit_tasks_run_side_by_side`, `two_logged_in_crawl_tasks_run_side_by_side_with_their_own_sessions`; `active.client-side-desync` registered (`scan_checks/time_checks.rs:459`). | **Close**, and open the resource-pool gap in section 3.1, which the issue's own comment promised ("Slice 3 will do the same") and I could not find. |
| #1318 | F-27 protocols | PARTIAL | `app/h3up`, `support/src/grpc.rs`, `support/src/graphql_ws.rs`, `scan_checks/grpc_checks.rs`, `net/h3_tests.rs`. Acceptance says "proxied, replayed and scanned" for each protocol: gRPC scanning is one SQLi check behind `--extra-checks`, against hand-written framing. Body says UNSTARTED. | **Re-scope and close.** Burp has no HTTP/3 and no gRPC insertion points. Move "general protobuf insertion point" to a non-parity backlog. |
| #1317 | F-26 team server | PARTIAL | Acceptance tests exist (`two_clients_annotate_the_same_item_and_converge`, `the_audit_log_says_who_changed_what`). But `teamserver/src/http.rs:45` refuses any non-loopback bind until TLS lands, so two people on two machines cannot use it. Body says UNSTARTED. | **Re-scope**: close F-26 phase 1; one follow-up "TLS and non-loopback bind (slice 5)". Not parity; park. |
| #1316 | F-25 Wasm sandbox | MET (by reading) | `app/wasmext` (fuel, epoch, disabled proposals in `engine.rs`), `tests/sample_guest.rs` (`sample_registers_one_passive_check`, `server_header_yields_one_issue`), wired through `core/src/ext_wasm.rs` and `ext_store.rs`. Body says UNSTARTED. | **Close.** Not parity. |
| #1315 | F-23 BApp registry CI | MET | `.github/workflows/bapp-registry.yml`; scheduled run 2026-12-10 succeeded on `parity/2026-11-17`; 14 BApps in `qa/bapps/registry.json`; `docs/BAPP-REGISTRY.md`. | **Close.** Watch that the schedule fires nightly: the last five runs show one scheduled run. |
| #1314 | F-22 agent tasks | MET as written | `engine/src/agent/`, `acceptance_scripted_task_files_a_tentative_finding` (scripted mock model). Never run with a real model. Body says UNSTARTED. | **Close**; file the D5 follow-up the CEO decision asked for. Not parity (Burp AI/AT is out of scope by decision). |
| #1313 | F-19 restart parity | MET on this branch | `a_restart_opens_on_dashboard_and_restores_paused_tasks`, `the_desktop_app_starts_with_task_execution_paused`, `proxy_on_an_existing_project_starts_paused_unless_unpaused`. | **Close when #1452 merges.** Note one known difference: Burp 2026.11.3 stays paused with `--unpause-spider-and-scanner`; WebProbe follows the documentation and unpauses. |
| #1308 | F-14 private Collaborator | PARTIAL; rest EXTERNAL-BLOCKED | `retention_drops_old_interactions_and_poll_interval_is_clamped` (`collab/src/collaborator.rs:2108`); `docs/COLLABORATOR-PRIVATE-SERVER.md`; `qa/collab-interactsh-2026-12-11/` (loopback, private CA). "Deploy doc followed on a fresh VM" not done. | **Keep, narrowed** to the fresh-VM run with real DNS delegation. Needs a domain and a host. |
| #1307 | F-13 Montoya completion | PARTIAL | `docs/MONTOYA-COVERAGE.md`: six accessors still partial (ai, burpSuite, http, scanner, userInterface, websockets). Ten more BApps load (per #262). API pinned at 2026.7. | **Close as duplicate of #628/#633**, which track the same rows. |
| #1306 | F-12 UI re-score | MET with stated limits | `qa/parity-scores-2026-12-10.md`: text inventory of each tab's default view in 2026.7.1 and 2026.11.3. It does not drive workflows, dialogs or context menus. | **Close** after #1452. Open the workflow-level re-score in section 4 (R-4). |
| #1303 | F-09 scan config library | PARTIAL, near MET | 20+ named tests in `scan_library.rs`, `scan/tests.rs`; all 29 built-ins load, but only from a Burp jar (`WEBPROBE_BURP_APP_JAR`). "Selection UI verified": only headless egui render tests; not driven by hand. | **Close after one GUI drive** (task R-2). Split the leftover keys into one small issue (task R-9). |
| #1301 | F-07 DOM analysis | PARTIAL by decision | `scan_checks/dom.rs:293-311`: stored-token submission disabled, so the 16 "stored DOM-based" types are dormant. Two tests ignored for the same reason. Acceptance asked for "stored, reflected and DOM variants". | **Re-scope**: close F-07 with reflected and DOM variants; open "opt-in stored DOM variants from every entry point" (task R-7). |
| #1300 | F-06 smuggling and desync | PARTIAL | CL.TE / TE.CL (`smuggling_tests.rs`, front-end/back-end pair test), `h2_te_smuggling_is_found_on_a_downgrading_front_end`, client-side desync. Missing: the intrusive follow-up that upgrades a TIMEOUT finding; a measured false-positive rate. | **Close and split**: one issue for the follow-up (needs a Burp capture), false-positive rate folded into #609. |
| #1299 | F-05 SMTP end to end | PARTIAL | `smtp_to_a_plain_payload_is_an_external_service_interaction` (`scan/tests.rs:8`) builds the interaction by hand. No test where a scanned application really sends mail to the listener. #1452 says "SMTP interactions: not verified". | **Keep.** Doable locally (task R-3). |
| #1296 | F-02 GraphQL pack | MET | `f02_graphql_pack_all_five_and_nothing_on_a_hardened_server`. | **Close.** PR #1450 ("closes #1296") and #1452 section 23 overlap; merge one, close the other. |
| #1295 | F-01 injection families | PARTIAL | Checks exist (second-order SQLi in `scan_checks/stored_input.rs:170`, time-based code injection, XPath, EL). False side: `el_and_xpath_are_not_reported_on_a_page_that_only_echoes`. No per-type true/false fixture table showing every family in the title is covered. | **Keep until** a one-page matrix (type, true fixture, false fixture) is committed; then close. Size S. |
| #763 | Audits 5x Burp's items | MET on count | `qa/baseline-2026-12-11/README.md`: 648 vs 637. "Request count measured" was never done; wall time 74 min vs Burp's 63. | **Close after** the request count is measured (task R-5), or close now and carry that into #609. |
| #635 | Montoya M5 (surface in Rust) | PARTIAL, in progress | Golden corpora under `qa/burp-captures-2026-12-09/montoya-*` (Burp 2026.7.1). `app/sidecar/*.java` is 12,640 lines today; #628 quoted 5,201 on 2026-12-07. The Java side is growing, not shrinking. | **Keep.** Ask for a per-interface table: Rust-owned, Java-owned, lines left. |
| #633 | Montoya M4 accessor gaps | PARTIAL | Row 1 (throttle, retries, `existingResourcePool`, `queue`, `sendAll` overloads) reads as done in `MONTOYA-COVERAGE.md`; `connections.timeouts` added in #1452. The body's row list is stale. | **Keep; rewrite the body** as the rows still open (project-options paths, WS editors, #722 not-planned rows). |
| #628 | Montoya tracking | PARTIAL | See #633, #635. Acceptance "every row has an exercised test; no Montoya behaviour left in the sidecar beyond stubs" is far off. | **Keep** as the one Montoya umbrella. |
| #610 | Collaborator vs a real server | MET on loopback; public half EXTERNAL-BLOCKED | `qa/collab-interactsh-2026-12-11/`: interactsh-server 1.4.1, a real scan reports both blind SSRF rows; a real bug (payload-id alphabet) found and fixed. | **Close**; the public deployment lives in #1308. |
| #609 | Scanner accuracy on real apps | PARTIAL | One target (BurpSy demo-target). Juice Shop, DVWA, WebGoat not scanned. "Each miss is its own issue" not done. Burp side is 2026.7, no DOM analysis, no Collaborator. | **Keep.** The most important open issue for the parity claim (tasks R-1, R-5, R-6). Juice Shop / DVWA need container images, nothing else. |
| #262 | Inventory | Stale | Body is "as of 2026-12-01"; one unchecked item (`blaze`). | **Close**; replace with a fresh inventory built from section 3 of this review. |

Count: 7 can close now (#1428, #1316, #1315, #1314, #1296, #610, #262), 5 more after one small step (#1446 split, #1313 and #1306 on merge, #1303 after a GUI drive, #763 after a request count), 3 should be re-scoped and closed (#1318, #1317, #1301), #1307 folds into #628.

## 3. Untracked gaps

None of these has an open issue (checked against the titles of all 407 issues).

### 3.1 No request cap shared across scan tasks
Burp's default resource pool caps requests in flight at 10 across all tasks that share it (measured on 2026-12-11, comment on #1428: eight audits, at most 10 requests in flight). In WebProbe `ScanSettings.concurrency` (`engine/src/net/scan_settings.rs:20-23`) is "how many insertion points an active audit works on at once", applied per audit item (`scan/engine.rs:189`). With tasks now concurrent, eight tasks can mean eight times the load. I found no cross-task limiter. The New scan dialog offers "Create new resource pool" with a concurrency number only: no named pools, no delay between requests, no auto-throttle. This is the riskiest gap for a user pointing WebProbe at a production site.

### 3.2 The coverage number counts dormant checks
`scripts/issue-coverage.py` says so itself ("an upper bound on reported"). It reports 179 of 183. 16 names in `kb_issue_names.txt` are stored DOM-based types, and `dom.rs:293-311` sends no stored token in production. The honest figure is "179 named, at most 163 reachable". The gate has no status for "named but switched off".

### 3.3 Payloads were compared with 2026.11.3 on one request only
#1446 came from one spot check (`GET /item?id=1`, `qa/burp-captures-2026-12-11/timing-spot-check/`) and found two differences. The rest of the payload sets were ported from 2026.7 builds. Nobody has diffed a full audit's requests between 2026.7.3 and 2026.11.3 across insertion point types (body, cookie, JSON, XML, header, path).

### 3.4 Scanner behaviours that are guesses
Each is recorded in `OWNER-DECISIONS-2026-12-11.md` as WebProbe's choice because Burp publishes no rule:
- frequent insertion points: threshold 3, one-request light audit;
- a failed audit check: more than half its requests unanswered; follow-up pass re-runs the whole item;
- skip ineffective checks: one documented example ported, character list invented;
- maintain session: one extra request per item, re-login on a login page;
- crawl strategies: "more complete" and "most complete" behave the same;
- modified parameter locations: no Collaborator payloads.

All are measurable with the Burp 2026.11.3 build that the QA workstation already has, against a logging server. None is.

### 3.5 Montoya is one release behind the target
The API jar is pinned at 2026.7; golden corpora come from Burp 2026.7.1; `version()` reports 2026.11.2 (`MONTOYA-COVERAGE.md`, burpSuite row). An extension built against the 2026.11 API that calls a new method gets `NoSuchMethodError` or an unsupported call. Nobody has diffed the 2026.7 and 2026.11 API jars.

### 3.6 Python extensions: decided, not built, not tracked
`OWNER-DECISIONS-2026-12-09.md`, Q-PY-RUBY: "Implement" Jython legacy extensions with a user-supplied jar. No Jython code in `app/sidecar` or `app/ext_process`, no open issue. Autorize and many other popular BApps are Python.

### 3.7 Menu items that are permanently greyed out
`app/src/ui/menus.rs` and `ui/mod.rs` use `off(...)` for items Burp has working:
- Intruder: "Open saved attack" (`menus.rs:93`, done in PR #1452), "Copy attack config > With / Without payload positions" (`:119-120`; the comment "WebProbe has one Intruder tab" is stale since #1163), "Configure predefined payload lists" (`:157`, done in PR #1452), "Scan defined insertion points > Do passive scan / Do active scan" (`:161-162`, done in PR #1452).
- Burp menu: "Clickbandit" (`ui/mod.rs:213`), project "Rename" (`:257`).
- Infiltrator is decided out of scope; Clickbandit has no decision on record.

"Scan defined insertion points" is the one testers use most: it is how Burp audits a hand-marked position.

### 3.8 Features that need a Burp install to work at all
From `support/src/paths.rs:236-365`: without `WEBPROBE_BURP_JAR` (or equivalents) WebProbe has no Burp built-in scan configurations, does not check "Vulnerable JavaScript dependency" (the baseline run missed that row for this reason), and cannot load Java extensions. This is the clean-room rule at work, but on a clean machine it is three missing features. The retire.js repository is open source and could be fetched from its own project (`WEBPROBE_RETIREJS` already takes one).

### 3.9 Crawl inputs Burp has and WebProbe does not
- Recorded login sequences: `crawl_login.rs` does username and password form login only. No multi-step, SSO or MFA-style recorded login.
- API definitions: OpenAPI is handled (`src/discovery.rs`, `scan_checks/graphql.rs`); no SOAP WSDL and no Postman collection input (zero hits).
- No DOM Invader equivalent in the launched browser (zero hits).

### 3.10 Linux only
Every CI job runs on `ubuntu-latest`. There is one `cfg(windows)` in the workspace and no release or packaging workflow. #262 already notes keep-alive was "not measured on macOS and Windows". Burp ships for all three.

### 3.11 Project files are named `.burp` but are not Burp projects
`project_start.rs:35` names new projects `YYYY-MM-DD-name.burp`. A real Burp project is refused ("not a WebProbe project file", `engine/src/project.rs:63`), and Burp will not open a WebProbe file. There is no import of a Burp project. A user moving between the two tools will hit this in the first minute.

### 3.12 The roadmap has no ledger
`tasks.json` is "generated 2026-11-18", holds 142 tasks, all done or rejected, and has no F-item status. `MILESTONES.md` and `PROGRESS.md` are history from November. The only live record of the roadmap is issue bodies, and 12 of the 17 F-issue bodies carry a wrong Status line.

## 4. Next tasks

Smallest high-value first within each list. "External" says what is needed beyond this container.

### 4.1 Roadmap (parity)

| # | Title | Why it matters | Scope | Acceptance test | Size | External |
|---|---|---|---|---|---|---|
| R-1 | Make the coverage gate honest | The 179/183 headline is wrong by 16 | Add a "dormant" status to `scripts/issue-coverage.py` and its baseline for types whose check cannot fire in production (the 16 stored DOM types). Print "named / reachable". | The script prints `179 named, 163 reachable`; CI fails if a dormant type is counted as reachable. | S | none |
| R-2 | Drive #1452's desktop settings once | Twelve sections of #1452 end "not driven in the GUI" | One egui-mcp session: Timeouts, error handling, frequent points, audit optimization, parameter moves, crawl strategy, maintain session, live crawl settings and scope, Repeater HTTP/3 entry, start-up pause and Resume, team audit panel. Set each, save, reopen, confirm. | A dated `qa/` record with one line per setting: set, persisted, took effect. Bugs filed singly. | S | QA display |
| R-3 | SMTP interaction from a real send (#1299) | The only SMTP evidence builds the interaction by hand | Loopback lab app that mails an address from a parameter; private Collaborator SMTP listener on; headless scan. | A scan test reports "External service interaction (SMTP)" on the injectable parameter and nothing on a fixed-recipient twin. | S | none |
| R-4 | Close and re-scope the stale issues | 12 wrong Status lines mislead every planner | Apply section 2: close 7, split #1446, re-scope #1318 / #1317 / #1301, fold #1307 into #628, rewrite #633's body. | Open-issue list matches section 2; every remaining body has a correct status and a "done when". | S | owner / maintainer rights |
| R-5 | Request counts on the baseline (#763, #609) | Audit items match Burp; nobody knows if requests do. Burp sent 117,470. | Put the counting proxy in the path of the BurpSy run; record requests per item and per check. | `qa/baseline-*/` records WebProbe's total and the top ten checks by request count beside Burp's 117,470. | S | BurpSy target |
| R-6 | Shared resource pool across scan tasks | Section 3.1; safety on real targets | One limiter per pool that every scan task's sends pass through; default pool 10; "new resource pool" makes a named pool; add delay between requests. Works from desktop, `proxy` and `scan`. Use an existing tool-state slot. | Test: eight concurrent audits against a counting server never exceed 10 in flight, and each task gets a fair share (Burp: equal counts). | M | none |
| R-7 (done in PR #1452) | Opt-in stored DOM variants | 16 issue types Burp reports and WebProbe cannot | A scan configuration switch, off by default, from all three entry points; enable the two ignored tests. | Lab test reports a stored DOM XSS with the switch on, sends no stored token with it off; R-1's "reachable" rises to 179 with the switch documented. | M | none |
| R-8 | Full payload diff, 2026.7.3 vs 2026.11.3 | Section 3.3; one spot check found two changes | Run both Burp builds against the logging server over one request per insertion point type; diff request sets; port each difference with a pinning test. Include the 417 / 501 server for #1446 part 2. | A committed capture pair and a table of differences, each "ported (test name)" or "not ported (reason)". | M | Burp 2026.7.3 and 2026.11.3 on the QA host |
| R-9 | Measure the guessed scanner behaviours | Section 3.4 | With Burp 2026.11.3 and a logging server: frequent-point threshold and light-audit request; failed-check rule; maintain-session extra requests; "more" vs "most complete"; ineffective-check skips. Then the leftover config keys (idle thresholds, detection methods in the editor, advanced live-crawl scope). | Per behaviour: a capture, and WebProbe's constant changed to match or the difference recorded. | M | Burp 2026.11.3 on the QA host |
| R-10 | Montoya 2026.11 API | Section 3.5 | Diff the 2026.7 and 2026.11 API jars; list new or changed methods; implement or record each; re-pin; fix `version()` to 2026.11.3. Re-run the golden corpora on 2026.11.3 and record drift. | A table of API differences with a state per row; the corpus tests pass against 2026.11.3 captures. | M | Burp 2026.11.3; Maven Central |
| R-11 | Juice Shop and DVWA accuracy runs (#609) | The parity claim rests on one target | Containers, a known-vulnerability list per app, WebProbe and Burp 2026.11.3 with DOM analysis and a Collaborator on both. Triage the 229 "found by neither" rows and the 88 extra WebProbe issues on BurpSy. | Found / missed / false-positive table per app and per tool; each miss filed as its own issue. | L | container images; Burp 2026.11.3; BurpSy |
| R-12 | Intruder menu stubs | Section 3.7 | "Scan defined insertion points" (passive and active), "Open saved attack", "Copy attack config" to another tab, "Configure predefined payload lists". | Each item enabled with a test; an active scan from marked positions audits exactly those positions. | M | none |
| R-13 (done in PR #1452) | Python (Jython) legacy extensions | Section 3.6; a decision with no work behind it | Start Jython in the sidecar from a user-chosen jar; pass the Python `BurpExtender` to the legacy shim; a setting for the jar path. | Autorize (or a small Python extension) loads and its HTTP listener sees a proxied request; no jar bundled or downloaded. | M | Jython standalone jar |
| R-14 | Workflow-level UI re-score | F-12's inventory reads default views only | For each tab, drive five to ten core workflows in Burp 2026.11.3 and WebProbe (dialogs, context menus, sub-tabs) and score them. Decide Clickbandit and project Rename. | A dated score sheet per tab with workflow rows, not only tab rows. | M | Burp 2026.11.3; QA display |
| R-15 | Smuggling follow-up (#1300 remainder) | A TIMEOUT finding stays tentative where Burp confirms it | Capture Burp's intrusive follow-up on the CL.TE pair; port; measure false positives on the labs. | The pair fixture yields Burp's stronger issue; consistent pairs yield nothing. | M | Burp 2026.11.3 |
| R-16 (API inputs done in PR #1452; recorded logins open) | Recorded logins and more API inputs | Section 3.9 | Import Burp's recorded login JSON and replay it in the browser crawl; WSDL and Postman as scan inputs. | A two-step login lab is crawled behind the login; a WSDL lab's operations become audit items. | L | Burp's recorder output for a sample |

### 4.2 General and engineering health

| # | Title | Why | Scope | Acceptance | Size | External |
|---|---|---|---|---|---|---|
| G-1 | Split PR #1452 | 31 sections, 15 issues, 113 files in one draft; unreviewable; its body contradicts itself (sections 14 and 21 say `maintain_session` is not applied, 27 applies it; 15 vs 20 on form submissions) | Land in order: #1313, HTTP/3, Collaborator fix, desync false-positive fix (a real bug on the base branch), then the scan-config slices, then the team server. Close #1450 or drop section 23. | No PR over about 1,500 lines; each lists what ran and what was not verified. | S | none |
| G-2 (done in PR #1452) | A live roadmap ledger | Section 3.12 | Add the F-items and this review's tasks to `tasks.json` (UTF-8, `summary.by_status` kept in step), or retire `tasks.json` in favour of issues and say so in `AGENTS.md`. Fix `AGENTS.md`: the default branch is now `parity/2026-11-17`, not `master`. | One place answers "what is open"; it agrees with GitHub. | S | none |
| G-3 (done in PR #1452) | Fix the decision record's contradictions | `OWNER-DECISIONS-2026-12-11.md` lists `crawl_strategy` under "still not applied" and, further down, as applied | Reorder into "applied", "not applied", "WebProbe's choice (unverified against Burp)". | Each key appears once. | S | none |
| G-4 | Vulnerable-JS check without a Burp jar (done in PR #1452: the retire.js repository is now embedded, `app/engine/data/retirejs/`, so no jar or download is needed) | Section 3.8; one baseline row was missed for it | Document and test fetching retire.js's repository from its own project into `WEBPROBE_RETIREJS`; say clearly at start-up which features are off for lack of a jar. | A scan on a clean machine reports the vulnerable jQuery row after one documented step. | S | network to the retire.js repository |
| G-5 | Build and smoke test on Windows and macOS | Section 3.10 | CI jobs that build the workspace and run the core lib tests on both; list what fails. | Two green (or explicitly allowed-to-fail, with a filed list) jobs. | M | hosted runners |
| G-6 (done in PR #1452) | Decide `.burp` | Section 3.11 | Either a distinct extension with `.burp` still opened for old files, or a clear error and a documented import path from Burp's XML/JSON exports. | Opening a real Burp project gives an actionable message; the choice is in the decisions folder. | S | owner decision |
| G-7 (done in PR #1452) | Montoya M5 burn-down table (#635) | Java in the sidecar went from 5,201 to 12,640 lines while the goal is "stubs only" | One table per interface: owner (Rust / Java), lines, golden corpus, done. | The table is in `MONTOYA-COVERAGE.md` and the Java line count is tracked by `arch-gate.py` so it only goes down. | S | none |
| G-8 (parked, see F-26 design §13) | Team server TLS, or park it | Loopback-only makes F-26 a demo | Slice 5 (TLS, non-loopback bind) or an explicit "parked" note in the design doc. | Two clients on two hosts converge over TLS, or the park is recorded. | M | none |

## 5. Risks and process notes

1. **Self-certified parity.** The same agent sessions write the feature, the test, the decision record ("owner delegated") and the issue comment that calls it done. Where Burp publishes nothing, the test checks WebProbe's own guess. Burp 2026.11.3 is on the QA workstation; use it as the oracle before more settings are marked applied (R-8, R-9).
2. **Delegated owner decisions.** Both decision files were written by an agent on the owner's behalf. Some are real product calls: stored DOM stays off, the Academy tab is not copied, `--unpause-spider-and-scanner` differs from what Burp 2026.11.3 actually does, one false positive is kept. The owner should read the 2026-12-11 file once and initial it.
3. **Version drift in the evidence.** UI scores are against 2026.11.3, the accuracy baseline against 2026.7 (build 52685), Montoya against 2026.7.1, built-in configurations from a Community jar (build 47134). "Parity with 2026.11.3" is only as true as the oldest of these.
4. **Beyond-Burp work is crowding out parity.** F-22, F-25, F-26, F-27 and F-28 each add attack surface (a model-driven agent, a Wasm host, a network server, QUIC with new dependencies) and maintenance cost. None is needed for parity. Park them until section 4.1 through R-11 is done.
5. **Default-on timing checks.** Smuggling, client-side desync and time-based injection run by default, as in Burp. One flaky desync false positive already reached the base branch (fixed in #1452 section 8, not yet merged). Until R-6 lands, concurrent tasks multiply their load. Merge the desync fix first (G-1).
6. **A comparison that flatters.** The baseline credits WebProbe with 16 rows "Burp did not find", mostly DOM types, because Burp's run had no browser. Re-run Burp with DOM analysis before quoting 93 vs 78 anywhere.
7. **Ignored tests.** 41 `#[ignore]` in the workspace; 17 need a JDK and the Montoya jar, 2 are the stored DOM tests. Check that the JVM ones run in the `jvm-bridge` CI job and are not ignored everywhere.
8. **Merge discipline.** #262 records merges without hosted CI and two that went in with clippy errors. CI on #1452's head was still running during this review (`mergeable_state: unstable`). Wait for green.
9. **External blockers, in one place.** A Burp 2026.11.3 capture session unblocks #1446 part 2, R-8, R-9, R-10, R-14 and R-15. A domain and a public host unblock #1308. Container images unblock #609. BurpSy is needed for R-5. Batch the Burp work into one sitting on the QA host.
