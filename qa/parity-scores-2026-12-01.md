# UI parity re-score, all 13 tabs — 2026-12-01

Task: R-19 / issue #258. Worktree `fix/issue-258-parity-score-20261201`, base `origin/parity/2026-11-17` at `1bf35a5`.

Every row below is **source-reviewed, not live-driven**. This pass did not open the Burp binary, did not drive the WebProbe window, and did not use the egui MCP. A score is what the current UI source does, checked against how this repo documents Burp (`docs/PRD-UI.md` §6, jar comments in the tab files, and the QA writeups listed below).

`qa/parity-scores-2026-11-28.md` is not the score for this branch. That file says it read `master` at `010fdfa`, and its line numbers point at a single `app/src/ui.rs` that this tree has already split. Several gaps it lists are closed in the files read here (WebSocket direction labels, Discover card actions, table sort, Logger tool/status/MIME filters, Organizer collections). `docs/PRD-UI.md` status cells are older than this tree too; where a cell still says a control is missing and the source now draws it, the source wins.

## What was opened

QA and requirement docs:

- `docs/PRD-UI.md` §6 (the documented Burp requirements).
- `qa/parity-scores-2026-11-28.md` and the note at its top (superseded snapshot).
- `qa/UI-QA-2026-11-20.md`, `qa/UI-QA-2-2026-11-20.md`, `qa/UI-QA-5-2026-11-22.md`, `qa/UI-QA-B-2026-11-22.md`.
- `docs/qa/sequencer-20261122/README.md`.
- `qa/parity-2026-11-18/SUMMARY.md` (scanner counts only; it does not score these tabs).

Not in this worktree, so not used: `qa/MCP-UAT*.md`, `docs/qa/uar-2026-11-30`.

The live runs those QA files describe are their own, on older branches. They are cited as records in those files. They are not clicks from this re-score.

## Rubric

| Score | Meaning |
|---|---|
| **match** | The documented Burp surface for the tab is present in the source. |
| **partial** | The tab's main workflow is in the source, and a documented Burp requirement is still absent. |
| **gap** | The tab's defining surface is missing from the source. |

## Scores

| # | Tab | Score | Basis | Primary source |
|---:|---|---|---|---|
| 1 | Dashboard | partial | source-reviewed, not live-driven | `app/src/ui/target.rs` |
| 2 | Target | partial | source-reviewed, not live-driven | `app/src/ui/target.rs` |
| 3 | Proxy | partial | source-reviewed, not live-driven | `app/src/ui/proxy.rs` |
| 4 | Intruder | partial | source-reviewed, not live-driven | `app/src/ui/intruder_tab.rs` |
| 5 | Repeater | partial | source-reviewed, not live-driven | `app/src/ui/repeater.rs` |
| 6 | Collaborator | partial | source-reviewed, not live-driven | `app/src/collaborator_ui.rs` |
| 7 | Sequencer | partial | source-reviewed, not live-driven | `app/src/sequencer_ui.rs` |
| 8 | Decoder | partial | source-reviewed, not live-driven | `app/src/ui/decoder.rs` |
| 9 | Comparer | partial | source-reviewed, not live-driven | `app/src/ui/views.rs` |
| 10 | Logger | partial | source-reviewed, not live-driven | `app/src/ui/views.rs` |
| 11 | Organizer | partial | source-reviewed, not live-driven | `app/src/ui/views.rs` |
| 12 | Extensions | partial | source-reviewed, not live-driven | `app/src/extensions_ui.rs` |
| 13 | Discover | partial | source-reviewed, not live-driven | `app/src/ui/target.rs` |

Tab order is `TABS` in `app/src/ui/mod.rs` (Dashboard through Discover). No tab is a **gap**: each one draws its Burp-shaped shell. No tab is a **match**: each one still lacks something `docs/PRD-UI.md` §6, or the tab's own Burp comment, asks for.

## Per tab

### 1. Dashboard — partial

Source-reviewed, not live-driven.

Files: `app/src/ui/target.rs` (`dashboard`, `dashboard_summary`), `app/src/ui/mod.rs`.

Matches the documented Burp surface: "Task execution is paused" with Resume; Tasks rail with New scan, New live task, search, and pause/resume; live-task cards with a Capturing toggle and severity pills; scan-task cards with pause, cancel, and delete; sub-tabs Summary, Audit items, Issues, Event log, Logger, Audit log; Summary cards for the most serious issues, task configuration, and task progress; New scan as crawl-and-audit or audit-selected URLs, with the configuration-library picker.

Remaining gap: there is no Live crawl view (`docs/PRD-UI.md` UI-DB-03). Audit items lists the newest 2,000 history rows, not the selected task's items. Task configuration is fixed text ("Live audit", "Proxy (all traffic)", "Audit checks - passive") for every selected card. The rail's "Filter" is a label next to search, and cards cannot be renamed. `qa/UI-QA-B-2026-11-22.md` already recorded the summary staying on the live audit while a finished task was selected; `dashboard_summary` still paints that live-audit configuration.

### 2. Target — partial

Source-reviewed, not live-driven.

Files: `app/src/ui/target.rs` (`target`, `path_segments`), `app/src/tools.rs` (`scope_editor`).

Matches: Site map, Scope, and Issues; URL view and Crawl paths view; host/path filter, in-scope only, hide unrequested; grey unrequested nodes and bold in-scope hosts; issue dots; a tree context menu; a sortable contents table (Host, Method, URL, Params, Status code, Length, MIME type, Title, Comment); request and response panes; a draggable tree split; the empty state "Site map URL view is empty".

Remaining gap: Scope is an include/exclude pattern list with a regex flag (`scope_editor`). It is not Burp's include/exclude tables with protocol, host, port, and file, and there is no "Use advanced scope control" (`docs/PRD-UI.md` UI-TG-03). A query string is folded onto the last path segment (`path_segments`); it is not its own parameterized-request node. Issues is the shared scanner view.

### 3. Proxy — partial

Source-reviewed, not live-driven.

Files: `app/src/ui/proxy.rs` (`proxy`, `proxy_intercept`, `proxy_match_replace`), `app/src/ui/history.rs` (HTTP history columns), `app/src/repeater_ops.rs` (WebSocket history filter and direction labels), `app/src/rules_ui.rs`, `app/support/src/rules.rs` (`MrScope`).

Matches: Intercept, HTTP history, WebSockets history, Match and replace, and Proxy settings. Intercept has the on/off toggle, Forward and Drop with Forward all and Drop all, Open browser, a held-message table, and an editor. WebSocket rows are labeled to the server or to the client. HTTP history has Burp's column set through Listener port, plus a Diff count column, and the history view sorts. `qa/UI-QA-2-2026-11-20.md` records an older-branch intercept forward and drop against a loopback fixture; that run is not repeated here.

Remaining gap: no Edit target on the intercept pane (`docs/PRD-UI.md` UI-PX-03; the control is not in `proxy_intercept`). No Start response timer or End response timer columns (`docs/PRD-UI.md` UI-PX-05; the column list in `history.rs` stops at Listener port, then Diff count). Match and replace is request rules and response rules; `MrScope` has header, body, parameter, and first-line scopes and no WebSocket scope, and `rules_ui.rs` has no import, export, or rule test.

### 4. Intruder — partial

Source-reviewed, not live-driven.

Files: `app/src/ui/intruder_tab.rs` (`intruder`, `payload_source_config`), `app/src/intruder_ui.rs` (`resource_pool_panel`, `settings_panel`, `results_window`).

Matches: the empty state that tells the user to send a request to Intruder; Sniper, Battering ram, Pitchfork, and Cluster bomb; Add §, Clear §, and Auto §; a target field and "Update Host header to match target"; payload sets with Paste, Load, Remove, Clear, Deduplicate, Add, and Add from list; per-type payload configuration; a resource pool (concurrency and delay); Grep - Match, Grep - Extract, Grep - Payloads, and payload encoding; a results window with pause/resume and a context menu (Send to Repeater, send request or response to Comparer, copy as curl). `qa/UI-QA-2-2026-11-20.md` records an older-branch three-payload run; that run is not repeated here. `qa/UI-QA-2026-11-20.md` records the empty state as left matching Burp.

Remaining gap: one configuration surface, not numbered attack tabs with rename, close, and + (`docs/PRD-UI.md` UI-IN-01). The Retries controls are drawn disabled, and the panel says automatic retries are not applied. There is no payload-processing rules table (Add / Edit / Remove / Up / Down) in the Settings dock (`docs/PRD-UI.md` UI-IN-04). The results menu does not include Scan, show response in browser, record issue, or a CSRF PoC (`docs/PRD-UI.md` UI-IN-08).

### 5. Repeater — partial

Source-reviewed, not live-driven.

Files: `app/src/ui/repeater.rs` (`repeater`, `cancel_repeater_send`), `app/src/repeater_ops.rs` (`tab_strip`), `app/src/repeater_groups.rs` (dialog and menu, called from the tab).

Matches: numbered tabs with close and +, and the tab strip's rename, duplicate, and reorder; send groups from the tab menu; Send, the settings menu, and Cancel, which abandons the in-flight send; back/forward request history; Target with the edit pencil; Follow redirection; Request, Response, and Inspector with a draggable split; a WebSocket Repeater view when the tab has a WebSocket session. `qa/UI-QA-2-2026-11-20.md` records an older-branch Send that the fixture logged; that run is not repeated here. The 2026-11-28 note that Cancel does not abort is stale against `cancel_repeater_send`.

Remaining gap: the panes stay Request | Response | Inspector. There is no horizontal / vertical / combined layout toggle (`docs/PRD-UI.md` UI-RP-03).

### 6. Collaborator — partial

Source-reviewed, not live-driven.

Files: `app/src/collaborator_ui.rs` (`show`, `settings_panel`).

Matches: onboarding (Get started / Learn more); Copy to clipboard with "Include Collaborator server location"; Poll now; the gear for server and loopback listeners; an interactions table (#, Time, Type, Payload, Source IP address, Comment) with sort state; Description, Request to Collaborator, and Response from Collaborator, including HTTP, DNS, and SMTP detail. `qa/UI-QA-2-2026-11-20.md` records an older-branch loopback HTTP and DNS interaction and says public interactsh and SMTP were not exercised. That run is not repeated here.

Remaining gap: the tab has no export of interactions (`docs/PRD-UI.md` UI-CB-01). The main bar generates one payload per click; it does not ask for a count. The Comment column is drawn; this file does not edit it.

### 7. Sequencer — partial

Source-reviewed, not live-driven.

Files: `app/src/sequencer_ui.rs` (`sequencer`), `app/src/analysis_ui.rs` (`show_sequencer_report`, `show_bit_report`), `docs/qa/sequencer-20261122/README.md`.

Matches: Live capture, Manual load, and Sequencer settings; a sortable request list with Remove and Clear; Cookie, Form field, and Custom location; Start live capture and Stop live capture; a token cap; Auto analyze and Analyze now; character and numeric summary stats; an overall result, effective entropy at Burp's significance labels, a bit-level bar chart, and Save tokens. The sequencer QA note records a manual-load of 1,024 constant tokens showing "extremely poor" and zero effective bits, and says that run did not rerun Burp.

Remaining gap: no character-level chart (`docs/PRD-UI.md` UI-SQ-01; `show_bit_report` draws one bar per bit). No pause during capture, only Stop. The same QA note says spectral, cross-bit correlation, and compression tests are unimplemented and disclosed in the summary, and that variable-length analysis uses the common prefix only.

### 8. Decoder — partial

Source-reviewed, not live-driven.

Files: `app/src/ui/decoder.rs` (`decoder`).

Matches: a stack of stages; Text and Hex per stage; Decode as, Encode as, and Hash menus (URL, HTML, Base64, ASCII hex, hex, octal, binary, gzip, the hash menu, ROT13) and Smart decode. Applying an operation truncates the stages below it and appends the result.

Remaining gap: Hex is display-only (`interactive(false)` on the hex editor). The stage column has no clear-chain control and no save (`docs/PRD-UI.md` UI-DC-01 asks for both; the PRD status cell that marks this done does not match this file). An error is written into the stage as `<error: …>`.

### 9. Comparer — partial

Source-reviewed, not live-driven.

Files: `app/src/ui/views.rs` (`comparer`).

Matches: "Select item 1" and "Select item 2" tables (#, Length, Data) with their own sort state; Paste, Load, Remove, and Clear; Words, Bytes, and Characters. The comparison window can write an HTML page of both sides.

Remaining gap: Paste, Load, Remove, and Clear act on one shared `comparer.items` list shown in both tables, which matches Burp's behaviour (closed in #392) and satisfies `UI-CP-01`. Still not live-driven against Burp on large diffs or sync-views edge cases.

### 10. Logger — partial

Source-reviewed, not live-driven.

Files: `app/src/ui/views.rs` (`logger_view`, `LOGGER_MENU`).

Matches: a capture-filter bar, search, tool / status-class / MIME view filters, Logging on, Clear, and CSV export of the filtered rows; a sortable table (#, Time, Tool, Method, Host, Path, Status code, Length, MIME type, Notes) plus an optional Bambda column; row highlight and notes; a context menu with scope, scan, and send-to Intruder, Repeater, Sequencer, Organizer, and Comparer; request and response panes; an empty state. `qa/UI-QA-B-2026-11-22.md` records Logger rows leaving with a new project and returning from a saved project. That run is not repeated here. The 2026-11-28 claim that tool, status, and MIME filters are unreachable is stale against this function.

Remaining gap: the capture filter is a painted sentence ("Logger memory limit set to N entries | Capturing requests and responses in full"). It is not Burp's capture-filter dialog for a memory limit in megabytes and a per-message size (`docs/PRD-UI.md` UI-LG-01).

### 11. Organizer — partial

Source-reviewed, not live-driven.

Files: `app/src/ui/views.rs` (`organizer_view`, `organizer_modals`).

Matches: a Collections rail with New, search, Inbox, and custom collections; inline rename, plus rename, duplicate, and delete; About and Contents on a custom collection; a status filter; CSV export of the rows shown; a share sheet that copies an export of the collection; notes and Delete. This replaces the 2026-11-28 finding that the rail was an Inbox over a flat list.

Remaining gap: the view has no highlight control on an item (`docs/PRD-UI.md` UI-OR-01). Share copies text out; the view has no import of a collection.

### 12. Extensions — partial

Source-reviewed, not live-driven.

Files: `app/src/extensions_ui.rs` (`extensions`, `extensions_installed`, `bapp_store`, `bcheck_checks`).

Matches: Installed, BApp Store, APIs, Custom scan checks, Bambda library, and Extensions settings. Installed has a system-impact line, Add / Remove / Up / Down, a Loaded / Type / Name / Hooks table, and Details / Output / Errors plus the extension's own UI. The BApp Store reads the installation catalogue and can Install. Custom scan checks lists BChecks. The Bambda library is a real editor, not the stub the 2026-11-28 file described.

Remaining gap: the table has no AI enabled, AI credits used, or Auto-reload columns (`docs/PRD-UI.md` UI-EX-01). System impact is the words None or Low for the whole list, not a per-extension estimate. The APIs sub-tab is one explanatory paragraph.

### 13. Discover — partial

Source-reviewed, not live-driven.

Files: `app/src/ui/target.rs` (`discover`, `discover_body`). `app/src/discovery.rs` is the separate "Discover content" window, not this tab.

Matches what this repo documents for the slot: a learning page in Burp's Discover tab, with a hero, three cards, and the first-run checklist. The cards act: Documentation opens the PortSwigger desktop docs in a browser, Keyboard shortcuts opens Settings > Hotkeys, and Command palette opens Ctrl+K. The page scrolls so the checklist stays reachable. `qa/UI-QA-2026-11-20.md` records an earlier spacing and contrast fix on this page. That run is not repeated here. The 2026-11-28 claim that the cards are inert labels is stale.

Remaining gap: the page is WebProbe's replacement, not Burp's Discover content. Documentation leaves the app; there is no in-app documentation index.

## Not claimed

No screenshot from this pass. No side-by-side with a live Burp window. Follow-ups #506, #507, #508, #509, and #510 are outside this score and stay open.
