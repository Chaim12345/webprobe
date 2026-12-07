# UI parity re-score, all 13 tabs — 2026-12-07 (GUI-driven)

Task: R-19. Base: `origin/parity/2026-11-17` at `da1dd134` (includes #559–#567).
Evidence screenshots: `qa/r19-2026-12-07/` (46 shots, named `r19-<n>-<what>.png` in drive order).

This pass **drove the running GUI** — it is not a source review. The app was built
with `--features mcp`, launched on Xvfb via `qa/qa.sh` (1440×900, proxy
127.0.0.1:6566, collaborator 127.0.0.1:6567) against local fixtures only
(`qa/uat/fixtures/local_origin.py` on 127.0.0.1:17666, a small WebSocket echo
server on 127.0.0.1:17668, and the seeded project history). Controls were driven
over the egui MCP (`find_by_label`/`click_element`/`focus`) with `qa.sh`
coordinates/drags/keyboard where AT-SPI could not reach. Logger, Organizer and
WebSocket intercept were driven end-to-end over the MCP as R-19 requires.

Reference basis: Burp itself cannot be launched on this machine (no licence key
in `~/.BurpSuite/UserConfig.json`; it stops at the activation dialog — see
`qa/QA-RUNBOOK.md`). The Burp side of every comparison below is therefore Burp's
own shipped documentation screenshots (extracted under `/root/webprobe-shots/burp-ref/`)
plus `docs/PRD-UI.md` §6, the same reference the 2026-12-01 source-reviewed pass used.

Method notes worth knowing before trusting any "pass" below:

- `qa/QA-RUNBOOK.md`'s measured coordinates have drifted (the tab row sits at
  y≈47, not y=17; sub-tabs at y≈90). All clicks in this pass were re-measured
  from fresh screenshots.
- this shell exports `NO_PROXY=127.0.0.1,localhost`, which made curl bypass the
  proxy entirely until unset (`env -u NO_PROXY`). Early intercept attempts that
  "passed straight through" were that env, not the product; with it unset the
  requests were held correctly.
- One GUI launch ran with `WEBPROBE_BURP_JAR` pinned to the 2026.7 jar (see the
  Extensions defect below); the first launch in this pass did not, which is how
  that defect was found.

## Rubric

| Score | Meaning |
|---|---|
| **match** | The documented Burp surface is present and its main workflows were driven live. |
| **partial** | The tab's main workflow is present (and mostly driven), but a documented Burp element is absent, divergent, or could not be driven. |
| **gap** | The tab's defining surface is missing. |

## Scores

| # | Tab | Score | Driven this pass |
|---:|---|---|---|
| 1 | Dashboard | partial | Task selection (card body), Summary/Issues per task, Audit items list, task log |
| 2 | Target | partial | Site map tree + contents selection, Scope rule add/remove |
| 3 | Proxy | partial | HTTP history (select, sort, filter dialog), HTTP + WebSocket intercept hold/forward both directions, Match and replace view |
| 4 | Intruder | partial | Send-to, Auto § positions, Simple-list payloads, full attack run with results window |
| 5 | Repeater | partial | Send-to (Ctrl+R), tab switching, Send cycle with response + inspector |
| 6 | Collaborator | partial | Get started, gear config, Start HTTP listener, generate payload, HTTP interaction recorded |
| 7 | Sequencer | partial | Send-to, token-location config, live capture start/stop |
| 8 | Decoder | partial | Smart decode (base64 → text), Decode-as menu |
| 9 | Comparer | partial | Send-to (request), item selection (both lists), Word compare window |
| 10 | Logger | **match** | Live rows with tool attribution, row select, text filter, status dropdown, context-menu send-tos |
| 11 | Organizer | partial | Send-to (toast + Inbox item), Status submenu set, Notes edit |
| 12 | Extensions | partial | Installed > Add (Java + process catalogue install), Details/Output/Errors, all six subtabs opened |
| 13 | Discover | partial | Setup checklist live values, Send sample traffic (history count incremented) |

No tab is a **gap**: every tab's defining surface is present and was driven.
Only Logger earns **match**; every other tab has at least one documented
divergence or undriven surface named below.

## Per tab

### 1. Dashboard — partial

`r19-27-dashboard.png`, `r19-29-dashboard-task2b.png`, `r19-88-dashboard-audit-items.png`, `r19-07-eventlog.png`

Driven: Tasks rail (New scan, New live task, Filter/Search, two live tasks with
Capturing toggles and issue pills 0/2/41/70), Summary subtab (most serious
issues table, Task configuration, Task progress, Task log), Audit items subtab.
Selecting a task by clicking its card body switches the detail correctly:
Task configuration switches "Live passive crawl" ↔ "Live audit", and the
Summary issue list shows that task's issues (Session token in URL, Unencrypted
communications, Strict transport security not enforced, …). Subtabs present:
Summary, Audit items, Issues, Event log, Logger, Audit log.

Gaps, ranked:

1. Task progress counters, the Task log, and the Audit items list are global,
   not per-task: both tasks show identical progress (3 completed, 7 network
   errors) and identical log lines, and Audit items lists the full 205-row
   proxy history under task 2. Filed as #578.
2. MCP `click_element` on the task *title label* did not select the task (only
   a card-body click does) — fine for a human, but the title looks clickable.
3. There is still no Live crawl view (UI-DB-03, carried from 2026-12-01).
4. Minor: Event log long messages are clipped in the table cell (the
   demo-extension load error is cut off mid-path with no wrap).

### 2. Target — partial

`r19-30-target.png`, `r19-31-target-selected.png`, `r19-32-target-scope.png`, `r19-34-scope-cleaned.png`

Driven: Site map tree (hosts with issue dots, our 127.0.0.1:17666 `/seed` and
17668 `/echo?case=r19ws` nodes present), host selection filters the contents
table (Host/Method/URL/Params/Status/Length/MIME/Title/Comment), row selection
fills Request/Response panes, URL view / Crawl paths view toggle, host/path
filter + in-scope/unrequested checkboxes. Scope subtab: "+ scope rule" adds an
include + pattern + regex-flag rule with a remove (×) control and live
validation text ("Rule 1: empty pattern, ignored").

Gaps:

1. Scope is still the simple pattern+regex list. Burp's advanced scope control
   (protocol, host, port and file columns, "Use advanced scope control") is
   absent (UI-TG-03, carried from 2026-12-01).
2. The Issues subtab was not driven in this pass.

### 3. Proxy — partial

`r19-02-proxy-selected.png`, `r19-03-intercept-off.png`, `r19-09-intercept-held-clear.png`,
`r19-22-ws-handshake-held.png`, `r19-24-ws-message-held2.png`, `r19-25-ws-after-forward.png`,
`r19-26-websockets-history-rows.png`, `r19-76-history-sorted-status.png`,
`r19-77-history-filter-expanded.png`, `r19-89-match-replace.png`

Driven, all over the MCP where the acceptance asks for it:

- HTTP history: row selection fills Pretty request/response + Inspector
  (attributes, query/body params, headers with counts); Status code header
  sorts ascending with an arrow; the filter dialog is Burp-shaped (request
  type, status-code classes, MIME types, search term + Regex, file-extension
  hide list `js,gif,jpg,png,ico,css,woff,woff2`, method/status/MIME contains,
  Show all/Hide all/Revert).
- HTTP intercept: toggling Intercept on and sending a curl request through
  6566 held it in the queue (Time/Type/Direction/Method/URL/Length table,
  editable Raw request, "1 held" in the status bar); Forward over the MCP
  released it and curl completed with the origin body. The off state matches
  Burp's empty state ("Intercept is off" + Open browser).
- WebSocket intercept: a Python `websockets` client through the proxy had its
  handshake held in the same queue; after forwarding, its text message was
  held as `WS → To server` ("r19-ws-hello" in the Message editor), forwarded,
  and the server echo was held again as `WS ← To client`, then forwarded and
  received by the client (`recv:echo:r19-ws-hello`). WebSockets history then
  showed 12 rows (text/ping/pong/close, both directions colour-coded).
- Match and replace: Request rules table (the seeded X-UAT header rule) and
  Response rules section with add-row controls are present.

Gaps:

1. The "Proxy settings" subtab (gear) opens the global Settings window instead
   of an in-tab Proxy settings panel as in Burp. The comment at
   `app/src/ui/proxy.rs:66` says this is deliberate ("the gear tab opens
   Settings > Tools > Proxy"), and the settings themselves are all there
   (listeners, intercept rules, CA, HTTP/2, keep-alive — see
   `r19-05-proxy-settings.png`/`r19-86-settings-window.png`), but it is a visible
   layout divergence from Burp.
2. Match-and-replace rules were viewed, not driven end-to-end in this pass.
3. Intercept holding is rule-gated (correct, Burp-like), which means a
   first-time user who turns Intercept on with a filtered ruleset sees
   pass-through with no explanation in the Intercept view.

### 4. Intruder — partial

`r19-38-intruder-sent.png`, `r19-39-intruder-auto-positions.png`, `r19-41-intruder-results.png`, `r19-42-intruder-result-selected.png`

Driven: Send-to from history (Ctrl+I), Sniper attack type, Target field,
Add §/Clear §/Auto § (Auto § wrapped the query value as `§r19ws§`, "1 payload
position"), Payloads rail (Simple list, preloaded alpha/beta, Paste/Load/
Remove/Clear/Deduplicate/Add-from-list, add-item box), Start attack → results
window ("Finished: 3 requests", null payload + alpha + beta, status/length
columns, Save as CSV/XML with path field), result-row selection fills
Request (payload-substituted, Host updated to target) and Response panes.

Gaps: payload types beyond Simple list, the other attack types (Battering
ram/Pitchfork/Cluster bomb), Resource pool and Settings rails were not driven
in this pass. The attack type dropdown and rails are present.

### 5. Repeater — partial

`r19-35-repeater-sent.png`, `r19-37-repeater-sent-ws.png`

Driven: Send-to from history (Ctrl+R) created/selected a tab with the request
in the Raw editor and Target derived from it; tab switching works; Send ran a
full cycle (status bar "373 bytes | 5 millis | HTTP/1.1", Response pane,
Inspector gains Response headers). Sending the WebSocket handshake request
returns the server's plain-HTTP 426 — expected, Repeater is an HTTP sender;
noted so nobody reads it as a regression.

Gaps: Repeater groups were not seen or driven in this pass; the seeded tabs
(1/3/4/5) come from the loaded project.

### 6. Collaborator — partial

`r19-44-collaborator.png`, `r19-46-collaborator-gear.png`, `r19-47-collaborator-payload.png`, `r19-48-collaborator-interaction.png`

Driven: Get started → main view (Copy to clipboard, Include server location,
Poll now, Export, interaction table); gear panel (interactsh server field
oast.pro, Public/private, auth token, poll interval, retention; HTTP listener
port 6567; DNS listener port 15353; generated-payloads list); Start HTTP →
"listening on 127.0.0.1:6567"; Generate payload → `a916e91d…local` with
`http://127.0.0.1:6567/<token>` and copy HTTP/DNS actions; curling the payload
URL recorded an HTTP interaction row (time, token, source IP).

Gaps: DNS listener was not started or queried; interactsh polling was not
configured against a server in this pass (no external server); SMTP capture
is loopback-only by design and was not exercised.

### 7. Sequencer — partial

`r19-50-sequencer-sent.png`, `r19-51-sequencer-capturing.png`, `r19-52-sequencer-stopped.png`

Driven: Send-to from Logger landed on Live capture with the request listed;
token-location config (Cookie dropdown, Form field, Custom regex + Configure);
Start live capture looped requests at the fixture (visible in the origin log)
and a second click on the same button stopped it (request count froze).

Gaps: no Stop button label, no progress/token count, and the "live capture
running" text remained after stopping — filed as #577. No analysis results
were obtained: the fixture 404s `/echo` and sets no session cookie, so no
tokens existed to analyse; Manual load was not driven.

### 8. Decoder — partial

`r19-54-decoder-smart.png`, `r19-55-decoder-decode-menu.png`

Driven: Smart decode turned the seeded `SGVsbG8gVUFU` into `Hello UAT` in the
stacked second pane; the Decode-as menu lists URL/HTML/Base64/ASCII hex/Hex/
Octal/Binary decode; Text/Hex input toggle present.

Gaps: Encode-as and Hash menus were not exercised in this pass.

### 9. Comparer — partial

`r19-58-logger-menu4.png`, `r19-60-comparer-words.png`

Driven: Send to Comparer (request) from the Logger context menu added the
request to the shared item list (the two lists show the same items with
independent selections, as Burp does); selecting different rows in each list
and clicking Words opened the compare window ("Word compare of #2 and #3
(2 differences)", Modified/Deleted/Added key, Text/Hex, Sync views, Export
to `/tmp/comparer.html`).

Gaps: Bytes/Characters compare modes, Paste and file Load were present but
not driven.

### 10. Logger — match

`r19-11-logger.png`, `r19-12-logger-filter.png`, `r19-13-logger-filter2.png`, `r19-14-logger-contextmenu.png`

Driven live: proxied curl requests appear immediately with Tool attribution
(Proxy rows for the intercept-forwarded and normal requests, alongside older
Intruder/Repeater rows), Capture filter summary, Search box (text filter
narrows 631 rows to the one matching row), All tools / Any status (1xx–5xx
dropdown) / MIME filters, Logging on toggle, Export, Bambda row, columns
(#/Time/Tool/Method/Host/Path/Status/Length/MIME/Notes), row selection fills
Request/Response panes, and the context menu offers the full send-to set
(Intruder/Repeater/Sequencer/Organizer/Comparer, scan, scope, notes,
highlight, Copy URL, Copy as curl). This is the documented Burp Logger
surface, driven end-to-end over the MCP.

Caveat: applying a saved Bambda filter from the Bambda row and the Export
action were not exercised; the controls are present.

### 11. Organizer — partial

`r19-15-organizer-sent.png`, `r19-16-organizer-item-menu.png`, `r19-18-organizer-status-submenu.png`, `r19-19-organizer-status-set.png`, `r19-20-organizer-note.png`

Driven over the MCP: Send to Organizer from Logger produced the
"Sent to Organizer" toast and an Inbox item (`GET /seed/json?case=r19logger`,
Status New); selecting it fills Notes + Request/Response panes; the context
menu's Status submenu (New/In progress/Postponed/Done/Ignored) set the item
to "In progress"; typing a note updated the Notes column live. Collections
rail (+ New, Search, Inbox), Delete, status filter and Export are present.

Gaps: creating a collection, Move/Copy to collection, Highlight, Delete and
Export were present but not driven to completion in this pass.

### 12. Extensions — partial

`r19-62-extensions.png`, `r19-63-extensions-add-dialog.png`, `r19-66-extension-loaded.png`,
`r19-69-jwtmonitor-loaded.png`, `r19-70-extensions-details.png`, `r19-73-extensions-errors2.png`,
`r19-79-bapp-store.png`, `r19-80-bapp-installed-secheaders.png`, `r19-81-extensions-apis.png`,
`r19-82-custom-scan-checks.png`, `r19-83-bambda-library.png`, `r19-84-bambda-new-filter.png`,
`r19-85-extensions-settings.png`

Driven: Installed > Add with Extension type Java (Montoya API, sidecar JVM)
and a jar path field; loading JWT Monitor 1.1.1 (with the pinned-jar
workaround below) listed it Running with "Montoya HTTP + Proxy handlers
(sidecar JVM)" hooks, Details (loaded/source/runtime), and Output/Errors
showing the bridge log ("JWT Monitor loaded successfully!", "1 HTTP handler").
The bundled Montoya demo extension also loads. BApp Store tab is a local
catalogue (Marker reflection, Security headers review, Montoya demo) —
installing Security headers review from there worked with a toast
confirmation. APIs tab documents the process API/Montoya/Rust extension
routes. Custom scan checks shows BChecks file loading + Bambdas. Bambda
library opens a real editor (New filter prefilled with a status-code Java
snippet, trust checkbox gating Compile-and-preview, Save/Export). Extensions
settings shows the resolved Java runtime jar path.

Defects and gaps, ranked:

1. **Jar resolver picks a stale Montoya jar and every Java extension fails**
   (#575). First GUI load attempt (no `WEBPROBE_BURP_JAR`): "the Montoya
   bridge did not compile … package burp.api.montoya.http.execution does not
   exist" (11 errors, `r19-66-extension-loaded.png`). The resolver prefers
   `~/.m2/.../montoya-api-2026.4.jar` (no `http.execution`) over Burp's
   bundled 2026.7.3 jar. With `WEBPROBE_BURP_JAR` pinned to 2026.7 the same
   jar loads cleanly (evidence above). CI misses this because it pins the jar.
2. **Extension suite tabs open in a separate JVM-owned window** (corrected
   after review; #576 was filed on a mistaken observation and closed): Details
   lists "JWT Monitor [Open]" with the explanation that Swing tabs live in a
   window owned by the extension's JVM. Clicking Open does raise that window
   ("JWT Monitor - WebProbe", verified by window list and a full-display
   capture, `r19-92-jwt-window.png` — JWT Token field, LOG/HEADER/PAYLOAD/
   SIGNATURE panes); the first pass missed it because `qa.sh` screenshots
   capture only WebProbe's own window. The desktop sidecar is headless only
   when no display exists. The remaining divergence from Burp is placement:
   Burp embeds the tab in its main frame, WebProbe shows a separate window.
3. There is no online BApp Store: the tab is a 3-item local catalogue and the
   text says so ("Burp .jar extensions (BApps) load through Installed > Add >
   Java"). Honest divergence from Burp, scored partial for it.
4. Bambda compile-and-preview and BCheck file loading were opened but not run
   to completion in this pass.

### 13. Discover — partial

`r19-74-discover.png`, `r19-75-discover-sample.png`

Driven: hero + cards (Documentation, Keyboard shortcuts, Command palette);
the "Set up WebProbe" checklist shows live values (proxy running on
127.0.0.1:6566, 134 HTTPS exchanges intercepted/decrypted, traffic flowing,
intercept off) and Send sample traffic incremented the history count
(156 → 157, the sample hit example.com through the proxy). CA actions (Copy/
Export certificate, Install the CA, Proxy listener docs) are present.

Gaps: the cards are mostly external-doc links; Copy/Export CA certificate
were not clicked in this pass.

## Cross-cutting

- Settings (gear, `r19-86-settings-window.png`, `r19-87-settings-hotkeys.png`):
  searchable settings window with All/User/Project scopes and a rail matching
  Burp's groups (Tools, Project, Sessions, Network, User interface, Suite,
  Extensions, Configuration library). Appearance (dark/light/high-contrast,
  compact/comfortable, font scale) and Hotkeys (grouped bindings with Clear,
  click-then-press capture, Esc cancels) are present. The Proxy settings
  subtab opening this window instead of an in-tab panel is the one layout
  divergence (see Proxy above).
- Performance feel: at 124 fps under Xvfb software rendering, tab switches,
  sorts and filters over the seeded 200-row / 631-row tables were immediate;
  no lag was observed in any driven interaction.
- The ten-BApp Montoya check and all R-20 extension surfaces referenced here
  were landed under #559–#566; this pass re-verified the GUI side of them
  (user-options bridge is exercised indirectly: the loaded project and
  settings above round-tripped through the rebuilt binary without loss).

## Issues filed from this pass

- #575 — Java extensions fail in GUI: jar resolver picks stale .m2 Montoya
  2026.4 over bundled newer Burp jar (sidecar compile fails on http.execution).
- #576 — Extension suite-tab Open (filed on a mistaken observation, corrected
  and closed: Open raises the JVM-owned "JWT Monitor - WebProbe" window;
  the divergence is separate-window placement vs Burp's embedded tabs).
- #577 — Sequencer live capture: no stop button, progress, or token count.
- #578 — Dashboard: task progress, task log and audit items are global, not
  per-task.

## Supersedes

`qa/parity-scores-2026-12-01.md` (source-reviewed, not live-driven) and, for
the parity branch, `qa/parity-scores-2026-11-28.md` (read against `master`
at `010fdfa`). This file is the dated GUI-driven result for
`parity/2026-11-17` at `da1dd134`.


## Live-Burp verification (Craft Anything, 2026-12-07)

After the GUI drive, the installed Burp artifact itself was inspected with the
Craft Anything MCP (Deep mode): `/opt/BurpSuite/burpsuite.jar`
(Implementation-Version 52685, 54,868 classes; extracted to
`/tmp/craft-anything-extract-e1deff0b0bacc51a`, evidence `ev_f05d6d9e…`).
Burp was not run (no licence key); verdicts below come from Burp's own shipped
documentation pages and classes in that jar. Investigation findings
`fnd_1`–`fnd_9` carry the evidence ids.

| Scorecard claim | Live-Burp verdict |
|---|---|
| Sequencer live capture has no visible Stop/progress (issue #577) | **Confirmed.** Burp's results window has explicit Pause/Resume, **Stop** ("Permanently stop the capture"), Copy tokens, Save tokens and Analyze now buttons, plus request/token/error counts (`ev_d36e1115…`). |
| Organizer Status menu values New/In progress/Postponed/Done/Ignored | **Matches Burp verbatim** — same five statuses documented in Burp's Organizer annotation page (`ev_50767848…`). |
| Target scope is a simple pattern list; Burp advanced scope control absent | **Confirmed.** Burp advanced rules carry Protocol (HTTP/HTTPS/any), Host or IP range, Port and File regex fields behind a "Use advanced scope control" checkbox (`ev_cba940b9…`); Burp also has out-of-scope request handling (Drop all / suite vs custom scope, `ev_eadef0ea…`) which WebProbe lacks entirely. |
| Extension suite tabs: Burp embeds them in its frame; WebProbe's Open raises a separate JVM-owned window (issue #576, corrected and closed as not-a-bug) | **Placement divergence only.** Burp's `UserInterface.registerSuiteTab` implementations (`burp.Zfwa`/`Zgd7`/`Zj30`) delegate `(caption, component)` to a frame collaborator (`burp.Zzem.Zf`), wiring tabs into its own frame (`ev_a3db44c0…`, `ev_6ce79c37…`). WebProbe's Open works the same way from the user's side — it raises the extension JVM's own window (`r19-92-jwt-window.png`) — but as a separate top-level window rather than an embedded tab. |
| BApp Store is a local 3-item catalogue, not Burp's online store | **Confirmed divergence.** Burp installs "community-created extensions from the BApp Store with a single click" (`ev_17abcd2a…`). |
| Dashboard progress/log/audit-items are global, not per-task (issue #578) | **Corroborated.** Burp tasks are individually controlled/inspected (per-task play/pause header buttons; capturing toggle distinct from pausing, `ev_c29b6285…`, `ev_47bfc7ef…`). |
| WebSockets history columns (#/URL/Direction/Edited/Length/Opcode/Time) | **Consistent.** Burp documents the same leading columns (`ev_834a477c…`). |
| Logger is a match | **Stands.** Burp Logger docs confirm custom columns, message-editor/Inspector viewing and context-menu send-to tools (`tools/logger/entries.html` in the same extract) — the surface driven live here. |

No scorecard verdict changed as a result of this verification: every
divergence it recorded is present in the shipped Burp binary's own
documentation/classes, and the one exact-match claim it made (Organizer
status names) checks out verbatim.
