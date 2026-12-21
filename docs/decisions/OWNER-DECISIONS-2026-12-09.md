# Owner decisions, 2026-12-09

The owner delegated every pending "owner decision" to one batch. Each item below has a decision, the action on the issue, and, for a "match" decision, the smallest acceptable change with its acceptance check. The same content is in `OWNER-DECISIONS-2026-12-09.json`.

Policy used: match Burp where the difference changes what a user can do, what a tool produces, compatibility or muscle-memory workflows; keep WebProbe extras that are additive and cheap; keep WebProbe for pure presentation; never copy Burp code, images, branding or marketing text. Evidence is the issue text and comments as of 2026-12-09, plus `qa/parity-inventory-2026-12-08.md` and `docs/MONTOYA-COVERAGE.md` on `parity/2026-11-17`.

## Summary

| ID | Title | Decision | Action | Confidence | Summary |
|---|---|---|---|---|---|
| #976 | repeater: Inspector lacks Request cookies section | match-burp | keep-open-implement | high | Add a "Request cookies" section to the Inspector, shown with its count even when it is 0. |
| #1037 | discover: Setup checklist exists only in WebProbe | keep-webprobe | close-not-planned | high | Keep the "Set up WebProbe" checklist on Discover. |
| #988 | comparer: Characters mode exists only in WebProbe | keep-webprobe | close-not-planned | high | Keep the Characters compare mode as a WebProbe extra. |
| #975 | repeater: Send footer format differs (protocol suffix) | keep-webprobe | close-not-planned | high | Keep the "\| HTTP/1.1" suffix in the Repeater status line as an intended difference. |
| #925 | decoder: Smart decode heuristic differs from Burp | not-a-decision | close-done | high | Already decided on 2026-12-08: keep WebProbe's printable-result Smart decode; the inventory row is written. |
| #927 | decoder: Hex decode semantics differ from Burp | not-a-decision | close-done | high | Already decided and implemented: Hex decode and encode match Burp (#948, #985, release note a7189ab4). |
| #964 | Headless entry points never load the sidecar, so legacy checks never run there (scope decision) | not-a-decision | keep-open-implement | high | Already decided (headless loads extensions, opt-in) and implemented; finish the lane-run staged-jar headless scan test, then close. |
| #956 | target: Site map Inspector pane absent in WebProbe | match-burp | keep-open-implement | medium | Add the Inspector pane beside Request/Response in the site map, reusing the Repeater Inspector read-only. |
| #928 | decoder: invalid Smart decode handling differs from Burp | not-a-decision | close-done | high | Already decided on 2026-12-08: keep WebProbe's inline error for invalid Smart decode input; the inventory row is written. |
| #926 | decoder: ASCII hex decode format differs from Burp | not-a-decision | close-done | high | Already decided and implemented: ASCII hex accepts bare pairs as in Burp, and \xNN escapes keep working (#935, #982). |
| #1039 | discover: 'Send sample traffic' action exists only in WebProbe | keep-webprobe | keep-open-implement | high | Keep "Send sample traffic", but send it to WebProbe's own built-in page instead of example.com. |
| #990 | comparer: HTML export exists only in WebProbe diff window | keep-webprobe | close-not-planned | high | Keep the HTML export in the compare window as a WebProbe extra. |
| #942 | proxy: History retains original message (Original/Auto-modified panes) | match-burp | keep-open-implement | high | Keep the original request and response in HTTP history when a match-and-replace rule changed them, with an Original / Auto-modified selector like Burp. |
| #932 | organizer: Notes/About editors rich-text vs plain-text | keep-webprobe | close-not-planned | medium | Keep plain-text Notes and About editors; revisit only if Burp notes round-trip becomes a project-file target. |
| #1038 | discover: CA copy/export actions exist only in WebProbe Discover | keep-both | keep-open-implement | high | Keep Copy/Export CA on Discover; also make sure the Burp location (Proxy settings) offers the same CA export, and let export choose its folder. |
| #1028 | dashboard: 'New live task' has no configuration dialog in WebProbe | match-burp | keep-open-implement | medium | Make "New live task" open a dialog with task type (live audit / live passive crawl), tools scope (Proxy, Repeater, Intruder), URL scope (everything, suite scope, custom) and the duplicate-items option, which creates a new task. |
| #1006 | extensions: APIs tab differs (browsable API source vs plain text) | keep-webprobe | keep-open-implement | high | Keep the text summary on the APIs tab; add links to the public Montoya API javadoc and to WebProbe's own API docs instead of building a source browser. |
| #1004 | extensions: Details pane schema differs (provider counts vs status/runtime) | keep-webprobe | close-not-planned | medium | Keep WebProbe's Details fields (status, hooks, runtime); add per-type registration counts only if cheap. |
| #991 | comparer: Load affordance differs (file chooser vs inline path field) | keep-both | keep-open-implement | medium | Add a native file chooser ("Select file...") beside the Comparer Load path field, through one shared helper used by every file field in the app; keep the typed path. |
| #973 | repeater: '+' new-tab affordance differs (menu vs direct HTTP tab) | match-burp | keep-open-implement | high | Make the Repeater "+" button open a menu: New HTTP tab, New WebSocket tab, New tab group, Reopen closed tab, Close all tabs. |
| #953 | target: Scope tab surface differs (default mode and advanced layout) | match-burp | keep-open-implement | medium | Use separate Include and Exclude tables with Add/Edit/Remove/Paste URL/Load in the scope tab; keep WebProbe's current default mode until Burp's default is confirmed. |
| #952 | target: Contents table columns differ (Notes/Time requested vs Comment) | match-burp | keep-open-implement | high | Rename the site map "Comment" column to "Notes" and add a sortable "Time requested" column. |
| #930 | organizer: Share transport differs (encrypted link vs plain JSON export) | keep-webprobe | keep-open-implement | high | Keep the local JSON export as the Share transport (no upload to any service); add "Share collection" to the collection rail menu, and say plainly in the dialog that nothing is uploaded. |
| #931 | organizer: Contents table columns differ (parsed metadata vs Item+Notes) | match-burp | keep-open-implement | high | Replace the Contents columns with Burp's: #, Time, Status, Tool, Method, Host, Path, Query, Param count, Status code. |
| #1030 | dashboard: Issues sub-tab differs (findings table vs embedded scanner controls) | keep-webprobe | close-not-planned | medium | Keep the scanner controls above the Dashboard findings table; no change to the Issues sub-tab now. |
| #1005 | extensions: BApp Store differs (online catalogue vs local three-item catalogue) | match-burp | keep-open-implement | high | Superseded 2026-12-21 by the owner, in line with ROADMAP-DECISIONS-2026-12-09 ("fetch the online store, as Burp does"): Extensions > BApp Store lists PortSwigger's full store, fetched when the tab is opened or on Refresh (never at startup), with the last list kept for offline use; Install downloads and loads the BApp. The local catalogue stays under the store, folded, and Installed > Add still takes a downloaded file. Agent and CI sessions still do not download or run BApps. The original decision was: keep the local catalogue; do not build an online BApp Store. |
| #1002 | extensions: Add-extension dialog surface differs (output routing vs minimal form) | match-burp | keep-open-implement | medium | Add Burp's load options to the Add extension dialog: output and error routing (Show in UI, Save to file, system console), "Reload extension automatically when file changes", and a result screen with output and errors. |
| #992 | comparer: Repeater Send-to-Comparer entries split three ways in WebProbe | keep-webprobe | close-not-planned | high | Keep the extra "Send response to Comparer" and "Send request and response to Comparer" entries in the Repeater editor menu. |
| #989 | comparer: Byte-diff counting differs (3 vs 2 on identical pair) | match-burp | keep-open-design | low | Match Burp's byte-compare counting, but only after a small capture corpus shows a diff rule that reproduces Burp on every case. |
| #972 | repeater: Untargeted-tab Send differs (target dialog vs auto-derived target) | match-burp | keep-open-implement | high | On Send from a tab with no target, open a "Configure target details" dialog (host and port prefilled from the Host header, Use HTTPS, Override SNI); never derive the target silently from the Host header. |
| #970 | repeater: Group strip presentation differs (collapsible group band vs colour chip) | keep-webprobe | close-not-planned | medium | Keep the colour chip on grouped tabs; do not build Burp's collapsible group band now. |
| #939 | proxy: HTTP rules lack 'Only apply to in-scope items' toggle | match-burp | keep-open-implement | high | Add "Only apply to in-scope items" for HTTP match-and-replace rules, as Burp has above the HTTP table. |
| #1031 | dashboard: Audit items surface differs (phase badges + base panes vs audited list) | match-burp | keep-open-implement | medium | Add Base request, Base response and Insertion points panes under the Audit items table; add passive and active phase status columns. |
| #1029 | dashboard: Task cards differ (numbered status cards vs live-task capturing cards) | keep-webprobe | close-not-planned | medium | Keep WebProbe's task rail; do not add Intruder attacks as task cards now. |
| #1008 | extensions: Bambda library creation affordances differ (New/Import vs four typed creators) | keep-both | keep-open-implement | medium | Show the saved-scripts table (Name, Function, Location, Date last modified) with Search on the Bambda library landing view, with New (a menu of the four types) and Import buttons. |
| #1003 | extensions: Installed table columns differ (AI/system-impact vs Hooks; search field) | keep-both | keep-open-implement | medium | Add a Search field and an Auto-reload column to the Installed table; keep the Hooks column; leave out the AI columns (Burp AI is out of scope, Q-BURP-AI). |
| #974 | repeater: Tab context menu surface differs (Duplicate tab vs Tab view settings) | keep-both | keep-open-design | low | Keep "Duplicate tab"; add "Tab view settings" only after its entries are captured from live Burp. |
| #971 | repeater: Group-send affordance differs (Send caret menu vs tab-menu items) | match-burp | keep-open-implement | high | Add a caret menu on the Send button with Burp's four modes, relabel the button with the chosen group mode, and label the parallel mode "(last-byte sync)". |
| #969 | repeater: Group creation membership differs (multi-select tabs vs current tab only) | match-burp | keep-open-implement | high | Add an "Add tabs to group" checklist of open tabs (current tab ticked, Select all) to the Create group dialog. |
| #955 | target: Issues sub-tab content differs (issue definitions browser vs scanner panel) | match-burp | keep-open-implement | medium | Make Target > Issues an issue-definitions browser (Name, Typical severity, Type index, with Description, Remediation, References); the scanner panel stays on the Dashboard. |
| #954 | target: Site map filter presentation differs (summary line vs text field + checkboxes) | keep-webprobe | close-not-planned | medium | Keep the text field and checkboxes for site map filtering; no Burp summary line. |
| #941 | proxy: WebSocket match-and-replace placement differs (same tab vs Proxy settings) | match-burp | keep-open-implement | high | Show the WebSocket match-and-replace rules table on the Match and replace tab, under the HTTP rules, with its own in-scope toggle. |
| #940 | proxy: Default rule set differs (Burp ships disabled presets, WebProbe starts empty) | match-burp | keep-open-implement | medium | Ship a set of disabled preset rules in a new project, covering Burp's observed presets, with WebProbe's own wording. |
| #933 | organizer: Item context menu surface differs (full send-to set vs subset) | match-burp | keep-open-implement | high | Build Burp's full Organizer item menu in the five slices proposed on the issue, send-to entries first. |
| #1027 | dashboard: New scan configuration surface differs (five-step wizard vs single-page form) | match-burp | keep-open-implement | medium | Match the options of Burp's New scan (scan type incl. Crawl only, detailed scope, protocol settings, application login, resource pool), not the five-step wizard form; keep the single page. |
| #1009 | extensions: Extensions settings surface differs (full settings sections vs one-line runtime note) | match-burp | keep-open-implement | medium | Add the Java parts of Burp's extension settings: reload extensions on startup, hide dialog on reload, Java library JAR folder; Python environment only as decided in Q-PY-RUBY; no BApp auto-update and no Ruby. |
| #1007 | extensions: Custom scan checks surface differs (New/Import table vs file-load sections) | match-burp | keep-open-implement | medium | Make Custom scan checks a managed library: a BCheck table (Name, Author, Tags, enabled) with Search, Import and New, stored per user; Bambda checks listed in the same table. |
| #938 | proxy: Rule editing surface differs (modal dialog with test pane vs inline table) | match-burp | keep-open-implement | medium | Add an Add/Edit rule dialog with a Test pane (original vs auto-modified request), keeping inline table editing as a secondary path; Script mode is a later slice. |
| #1036 | discover: Hero/promotional content differs (Burp AT hero + social cards vs plain product hero) | keep-webprobe | close-not-planned | high | Keep WebProbe's plain hero; do not copy Burp's promotional hero or social cards. |
| #951 | target: Site map leaf label includes query string (vs Burp grouping variants under path node) | match-burp | keep-open-implement | high | Group query variants under one path node in the site map tree; the leaf label excludes the query string and the variants appear as Contents rows. |
| #831 | target: out-of-scope request handling (opt-in setting to drop out-of-scope requests), design first | match-burp | keep-open-implement | medium | Approve the design in the issue: a project setting "Drop all out-of-scope requests", off by default, suite or custom scope, enforced at one point in the shared send path. |
| #830 | dashboard: store the scan configuration name on the task (needs project-file sign-off) | match-burp | keep-open-implement | high | Approve the project-file change: store the scan configuration name on the task, as an optional field with a serde default. |
| #995 | Montoya WS: in-handler WebSocket connections bypass proxy and history, document it | keep-webprobe | close-done | medium | Do not offer an opt-in to log in-handler WebSocket connections; the documentation note is enough for now. |
| #958 | Decoder stage is String-based and cannot hold lone non-UTF-8 bytes (e.g. 0xa0); Burp passes them through byte-exact; current path is from_utf8_lossy showing U+FFFD | match-burp | keep-open-implement | medium | Change Decoder stages to hold bytes, rendering text only for display, so lone non-UTF-8 bytes such as 0xa0 pass through byte-exact as in Burp. |
| #919 | Intruder match/replace wiring: replacement syntax and invalid-regex differences from Burp (a, b, c) | not-a-decision | keep-open-implement | high | Items (a) and (b) are done (Java replacement syntax, #919 commits 18db5188 and d38267cc); finish (c): reject an invalid regex when the rule is created, and never send with a saved invalid rule silently skipped. |
| #894 | Percent-encoding case audit: remaining uppercase hex encoders vs Burp | not-a-decision | keep-open-implement | high | Plain audit work: for each listed encoder, capture Burp, then change only where Burp differs (rule 5). |
| #722 | Montoya rows recorded not planned (M4: rows 8, 13, 14, 23, 24; row 11 not a gap) | out-of-scope | close-not-planned | high | Confirm the not-planned Montoya rows (8 shutdown, 13 embedded Swing, 14 Burp's ANOMALY ranking, 23 connection pinning, 24 per-request TLS verification off); row 11 is not a gap and row 19 is #663. |
| #663 | Montoya: sendToIntruder ignores the tab name (WebProbe has one Intruder tab) | match-burp | keep-open-implement | medium | Support several Intruder tabs, as Burp does; then sendToIntruder(request, tabName) opens a tab with that name. |
| #645 | Montoya: WebSocket message editors (createWebSocketMessageEditor) are accepted but not shown (row 12, #628 M3) | keep-webprobe | close-done | medium | Keep extension WebSocket message editors in the extension window ("Open in extension editors"), as for HTTP editors; no embedding in the history pane. |
| #649 | Montoya: createWebSocket to wss:// targets through the proxy (needs WebProbe CA in the sidecar trust, #628 M3) | implement | keep-open-design | medium | Let the sidecar trust the WebProbe CA for createWebSocket only, so wss:// sockets go through the proxy and appear in history; write the design note first. |
| #636 | Legacy burp.* shim: licence position and CI coverage (M1) | needs-human | keep-open-design | high | Accept jar-only coverage for the legacy shim now (option b/c, in writing); whether WebProbe may check in re-declared legacy Burp interfaces (option a) is a licence question for the user or counsel. |
| #1061 | docs(specs): design note for loading the sidecar in webprobe-headless (part of #964) | not-a-decision | close-done | high | Merged design note for #964; the design is approved as written and is implemented. |
| #1018 | helpers.updateParameter: probe delimiter, percent-encoded and bodyless-body-param inputs not compared against real Burp | not-a-decision | keep-open-implement | high | Plain work: capture real Burp for the three updateParameter cases and make WebProbe match, red first. |
| #1118 | Intruder payload processing: rule types not yet offered, and Substring semantics (follow-up to #891) | match-burp | keep-open-implement | medium | Offer Burp's missing payload processing rules and align Substring to Burp's offset-and-length; "Invoke Burp extension" becomes a rule at its place in the list. |
| #1120 | A running scan task picks up scanner setting edits made while it runs (follow-up to #875) | match-burp | keep-open-implement | medium | Option 1: a running task reads only its own settings snapshot; edits made while it runs apply to later tasks. |
| #909 | scope: simple mode with no includes still fails open (separate audited PR, 64 call sites) | match-burp | keep-open-implement | medium | Make simple-mode scope with no include rules hold nothing, as Burp does, after the call-site audit is posted; places that meant "all traffic" must say so explicitly instead of relying on an empty scope. |
| Q-BAPP-STORE | Online BApp Store catalogue vs local catalogue | out-of-scope | close-not-planned | high | No online BApp Store in WebProbe; keep the local catalogue and loading BApps from downloaded .jar or .bapp files through Installed > Add. |
| Q-PY-RUBY | Python (Jython) / Ruby (JRuby) legacy extensions | implement | keep-open-design | medium | Support Python (Jython) legacy extensions through a user-supplied Jython standalone JAR on the legacy burp.* shim; record Ruby (JRuby) extensions as unsupported for now. |
| Q-BURP-AI | Burp AI features (Montoya ai().prompt, AI pane) | out-of-scope | close-not-planned | high | Burp AI is out of scope: Montoya ai() stays disabled (isEnabled false, prompt throws), and no AI pane or AI columns are copied from Burp. |
| Q-INFILTRATOR | Burp Infiltrator | out-of-scope | close-not-planned | high | Burp Infiltrator is out of scope; keep the menu item shown disabled with "not in WebProbe". |

## Items

### #976: repeater: Inspector lacks Request cookies section

- Decision: **match-burp** (confidence high)
- Action: keep-open-implement
- Summary: Add a "Request cookies" section to the Inspector, shown with its count even when it is 0.

Rationale: Burp shows six Inspector sections for the same request, including "Request cookies (0)"; WebProbe shows five. Cookies are the most edited part of a request in session and authorization testing, and Burp users look for them in the Inspector. The data is already in the Cookie header, so the cost is small.

Implementation: Parse the Cookie header(s) into name/value rows in the shared Inspector widget, between body parameters and headers, with the count in the title. If the Inspector supports editing, a cookie edit rewrites the Cookie header. Acceptance: the evidence request from qa/repeater-r1 shows six sections with "Request cookies (0)"; a request with "Cookie: a=1; b=2" shows "Request cookies (2)".

### #1037: discover: Setup checklist exists only in WebProbe

- Decision: **keep-webprobe** (confidence high)
- Action: close-not-planned
- Summary: Keep the "Set up WebProbe" checklist on Discover.

Rationale: Burp's Discover has no checklist; it is promotional cards. The checklist is additive, live and helps first-run setup (listener, CA trust, traffic, intercept); it hides nothing Burp users expect and has a Hide button. Rule 2.

Implementation: No change. Record as an extra in the parity inventory.

### #988: comparer: Characters mode exists only in WebProbe

- Decision: **keep-webprobe** (confidence high)
- Action: close-not-planned
- Summary: Keep the Characters compare mode as a WebProbe extra.

Rationale: Burp offers Words and Bytes; WebProbe adds Characters. The extra is additive, Words and Bytes still match Burp's workflow, and the inventory already lists it as an extra. Rule 2.

Implementation: No change.

### #975: repeater: Send footer format differs (protocol suffix)

- Decision: **keep-webprobe** (confidence high)
- Action: close-not-planned
- Summary: Keep the "| HTTP/1.1" suffix in the Repeater status line as an intended difference.

Rationale: Burp shows "159 bytes | 2 millis"; WebProbe shows the same two fields with the protocol added. The bytes and millis fields match, so nothing a user reads from Burp is missing, and the protocol is useful when testing HTTP/2 downgrades. Pure presentation, rule 3.

Implementation: Record as an intended difference in the parity inventory. No code change.

### #925: decoder: Smart decode heuristic differs from Burp

- Decision: **not-a-decision** (confidence high)
- Action: close-done
- Summary: Already decided on 2026-12-08: keep WebProbe's printable-result Smart decode; the inventory row is written.

Rationale: The CEO ruling on the issue keeps WebProbe's layer detection (Burp reads 68656c6c6f as Base64 garbage), and the intended-difference row is in qa/parity-inventory-2026-12-08.md (commit c06b2d28). The optional "deadbeef as hex integer" suggestion is not wanted now.

Implementation: Close. No code change.

### #927: decoder: Hex decode semantics differ from Burp

- Decision: **not-a-decision** (confidence high)
- Action: close-done
- Summary: Already decided and implemented: Hex decode and encode match Burp (#948, #985, release note a7189ab4).

Rationale: The user said "Do it" on 2026-12-08; #948 makes Hex decode a hex integer to decimal and #985 makes Hex encode convert a leading decimal run, both merged on parity/2026-11-17, with a release note. The capture precondition for encode was met by qa/decoder-r1b.

Implementation: Close after confirming the acceptance tests from the ruling (68656c6c6f -> 448378203247, 776f726c64 -> 512970878052, invalid and beyond-u64 inputs) are on parity.

### #964: Headless entry points never load the sidecar, so legacy checks never run there (scope decision)

- Decision: **not-a-decision** (confidence high)
- Action: keep-open-implement
- Summary: Already decided (headless loads extensions, opt-in) and implemented; finish the lane-run staged-jar headless scan test, then close.

Rationale: The CEO ruled on 2026-12-08 that headless entry points load the sidecar with the #842 opt-in and egress rules. The design note (#1061) is merged and its status says the flags, the shared loader and the decode subcommand (PR #1077) are implemented. Only the staged-jar headless scan test, which needs a JDK, is left.

Implementation: Run the staged Montoya and legacy IScannerCheck jars through webprobe-headless scan with --extension and record the result in the legacy-shim lane gate; close when it passes.

Guard rails: Keep as built: off by default; --disable-extensions wins; egress note on stderr naming each jar; non-zero exit and no traffic if a requested extension fails to load.

### #956: target: Site map Inspector pane absent in WebProbe

- Decision: **match-burp** (confidence medium)
- Action: keep-open-implement
- Summary: Add the Inspector pane beside Request/Response in the site map, reusing the Repeater Inspector read-only.

Rationale: Burp shows an Inspector with counted sections for the selected site map row; WebProbe shows only the two panes. Users read parameters and cookies there before choosing what to attack. The Inspector widget already exists.

Implementation: Reuse the Inspector component with the selected row's request and response, collapsible like Burp's. Acceptance: the two evidence rows from qa/target-r1 show the counts Burp showed (Request attributes 2 and Request headers 14; and 2/1/1/6/3), plus Request cookies once #976 lands.

### #928: decoder: invalid Smart decode handling differs from Burp

- Decision: **not-a-decision** (confidence high)
- Action: close-done
- Summary: Already decided on 2026-12-08: keep WebProbe's inline error for invalid Smart decode input; the inventory row is written.

Rationale: The CEO ruling keeps the error because Burp's silent empty output hides a failed decode; the row is in qa/parity-inventory-2026-12-08.md (c06b2d28).

Implementation: Close. No code change.

### #926: decoder: ASCII hex decode format differs from Burp

- Decision: **not-a-decision** (confidence high)
- Action: close-done
- Summary: Already decided and implemented: ASCII hex accepts bare pairs as in Burp, and \xNN escapes keep working (#935, #982).

Rationale: The CEO ruling chose "accept both"; #935 and #982 (bare pair-scan with pass-through, matches the captured Burp separator behaviour) are merged.

Implementation: Close.

### #1039: discover: 'Send sample traffic' action exists only in WebProbe

- Decision: **keep-webprobe** (confidence high)
- Action: keep-open-implement
- Summary: Keep "Send sample traffic", but send it to WebProbe's own built-in page instead of example.com.

Rationale: Burp has no equivalent; the action is additive (rule 2). But app/src/onboarding.rs sends the sample to http://example.com through the proxy, which is traffic to a host outside any engagement scope from a button on the first screen. On a client engagement that must not happen by accident.

Implementation: Serve the sample page from a one-shot server WebProbe starts on 127.0.0.1 and send the request through the proxy, so it is recorded like any proxied request and no request leaves the machine. (The proxy's own http://webprobe page is answered by the listener and never enters history, so it cannot be the target.) Acceptance: with no network, the button still toasts a 200 and history grows by one; a recording test shows no outbound connection.

Guard rails: The sample request must never leave the machine. If an external sample is ever offered, it needs an explicit label naming the host.

### #990: comparer: HTML export exists only in WebProbe diff window

- Decision: **keep-webprobe** (confidence high)
- Action: close-not-planned
- Summary: Keep the HTML export in the compare window as a WebProbe extra.

Rationale: Burp's compare window has no export; WebProbe's writes a highlighted HTML file. It is additive and useful for reports, and the default path is only a default. Rule 2.

Implementation: No change. Optional: use the shared file chooser from #991 for the path.

### #942: proxy: History retains original message (Original/Auto-modified panes)

- Decision: **match-burp** (confidence high)
- Action: keep-open-implement
- Summary: Keep the original request and response in HTTP history when a match-and-replace rule changed them, with an Original / Auto-modified selector like Burp.

Rationale: Burp shows the pre-rule request and response beside the modified ones; WebProbe keeps only the modified text, so the user cannot see or prove what the client really sent or what the server really answered. That changes evidence in a pentest, not just layout.

Implementation: Store the original bytes only when a rule changed the message (no cost otherwise); show the selector only on such rows; save in the project with #[serde(default)]. Same for headless saved projects. The original bytes follow the project file's existing handling: a project file already holds full traffic, credentials included, so a rule that strips a credential does not make a saved project safe to share; redaction belongs to export and sharing, not to this change. Acceptance: the qa/proxy-matchreplace-r1 case shows Original request "POST /mr-probe?case=tau9" and Auto-modified "case=regexed9", and the response pair "body_len": 8 vs "bodylen": 8.

### #932: organizer: Notes/About editors rich-text vs plain-text

- Decision: **keep-webprobe** (confidence medium)
- Action: close-not-planned
- Summary: Keep plain-text Notes and About editors; revisit only if Burp notes round-trip becomes a project-file target.

Rationale: Burp has rich-text toolbars; WebProbe has plain text. Notes are short operator text, egui has no rich-text editor, and plain text round-trips safely. The draft recommendation on the issue says the same.

Implementation: Record as an intended difference (evidence PR #934). Make the item Notes field multi-line if it is not, so longer notes fit.

### #1038: discover: CA copy/export actions exist only in WebProbe Discover

- Decision: **keep-both** (confidence high)
- Action: keep-open-implement
- Summary: Keep Copy/Export CA on Discover; also make sure the Burp location (Proxy settings) offers the same CA export, and let export choose its folder.

Rationale: Burp has CA management in Proxy settings only; WebProbe adds it to Discover. The extra is additive (rule 2). WebProbe already has an Export CA button in the Proxy UI (app/src/ui/proxy.rs), so the Burp path exists; the Discover export writes webprobe-ca.pem into the current working directory with no choice of location, which surprises users.

Implementation: Check the Proxy settings export writes DER and PEM like Burp's Import/export CA dialog; let both export buttons take a path (shared file-chooser helper from #991). Acceptance: CA can be exported from Proxy settings and from Discover to a chosen path; the file opens as a certificate.

Guard rails: Export only the CA certificate, never the private key, from Discover. Key export, if offered, stays in Proxy settings behind an explicit choice, as in Burp.

### #1028: dashboard: 'New live task' has no configuration dialog in WebProbe

- Decision: **match-burp** (confidence medium)
- Action: keep-open-implement
- Summary: Make "New live task" open a dialog with task type (live audit / live passive crawl), tools scope (Proxy, Repeater, Intruder), URL scope (everything, suite scope, custom) and the duplicate-items option, which creates a new task.

Rationale: Burp's New live task configures which tools and URLs a live task covers; WebProbe's button only switches on the one existing live audit. Without the scope choices a user cannot limit live auditing to in-scope traffic or to Repeater, which changes what the scanner sends. This is the scope-control workflow, not decoration.

Implementation: Slice 1: dialog with the four groups and a scan configuration choice from the library; the created task filters by tool and URL scope. Resource pool step comes later. Acceptance: a live audit task limited to "Suite scope" and "Repeater" audits a Repeater send to an in-scope host and ignores a Proxy request and an out-of-scope Repeater send.

### #1006: extensions: APIs tab differs (browsable API source vs plain text)

- Decision: **keep-webprobe** (confidence high)
- Action: keep-open-implement
- Summary: Keep the text summary on the APIs tab; add links to the public Montoya API javadoc and to WebProbe's own API docs instead of building a source browser.

Rationale: Burp's APIs tab browses the Montoya interface source; copying that source into WebProbe is not allowed (rule 4) and the public javadoc covers the same need. WebProbe's extension APIs differ (JSON-lines, sidecar, Rust hooks), so its own docs are what users need there.

Implementation: Add two links. No tree, no source viewer.

### #1004: extensions: Details pane schema differs (provider counts vs status/runtime)

- Decision: **keep-webprobe** (confidence medium)
- Action: close-not-planned
- Summary: Keep WebProbe's Details fields (status, hooks, runtime); add per-type registration counts only if cheap.

Rationale: Burp lists Name, type, filename and counts of handlers by type; WebProbe lists the same identity facts plus status and runtime, with hooks as one line. Nothing a user acts on is missing; it is presentation (rule 3).

Implementation: Record as an intended difference. Optional: print handler counts by type in the Hooks line.

### #991: comparer: Load affordance differs (file chooser vs inline path field)

- Decision: **keep-both** (confidence medium)
- Action: keep-open-implement
- Summary: Add a native file chooser ("Select file...") beside the Comparer Load path field, through one shared helper used by every file field in the app; keep the typed path.

Rationale: Burp's Load opens a file chooser; WebProbe reads a typed path. A file dialog is the workflow every Burp user expects and typing absolute paths is error-prone. The same path-field pattern appears in BCheck load, Bambda import, extension load and exports, and the app has no file-dialog dependency today, so the fix belongs in one helper.

Implementation: Add a file-dialog crate (for example rfd, XDG portal on Linux) behind a helper; the button fills the path field and runs Load. Acceptance: Comparer Load via the chooser adds the 159-byte req-gamma.txt item verbatim; typing a path still works; the build still works on a machine without a portal (button falls back to the path field).

### #973: repeater: '+' new-tab affordance differs (menu vs direct HTTP tab)

- Decision: **match-burp** (confidence high)
- Action: keep-open-implement
- Summary: Make the Repeater "+" button open a menu: New HTTP tab, New WebSocket tab, New tab group, Reopen closed tab, Close all tabs.

Rationale: Burp's "+" opens a five-entry menu; WebProbe's creates an HTTP tab directly. WebProbe already has WebSocket Repeater tabs (repeater_ops.rs ws_repeater_view), tab groups and reopen-closed-tab, so every entry maps to an existing action; today a new WebSocket tab cannot be made from the place Burp users look for it.

Implementation: A small popup menu on "+" wired to the existing actions. Acceptance: each of the five entries works; Ctrl+T or the existing new-tab hotkey still opens an HTTP tab directly.

### #953: target: Scope tab surface differs (default mode and advanced layout)

- Decision: **match-burp** (confidence medium)
- Action: keep-open-implement
- Summary: Use separate Include and Exclude tables with Add/Edit/Remove/Paste URL/Load in the scope tab; keep WebProbe's current default mode until Burp's default is confirmed.

Rationale: Burp shows separate Include and Exclude tables, each with Paste URL and Load; WebProbe has one combined table and no Paste URL or Load. Loading a scope list from a file is how engagement scope from the SOW gets in, so this is workflow, not layout. The evidence project had advanced mode ticked, which does not show Burp's default for a new project.

Implementation: Split the advanced table into Include and Exclude tables over the existing rule model; add Paste URL (clipboard URL to rule) and Load (one URL per line from a file). Check Burp's default on a fresh project in live Burp before changing WebProbe's default. Acceptance: Load of a 3-line file adds 3 include rules; Paste URL adds a rule from the clipboard; exclude still wins.

### #952: target: Contents table columns differ (Notes/Time requested vs Comment)

- Decision: **match-burp** (confidence high)
- Action: keep-open-implement
- Summary: Rename the site map "Comment" column to "Notes" and add a sortable "Time requested" column.

Rationale: Burp's Contents columns end with Notes and Time requested; WebProbe's end with Comment. Notes is Burp's current name for the same field, and Time requested lets users sort by when a request was made. Both are cheap.

Implementation: Rename the column header; add Time requested from the stored request time. Acceptance: the column set matches Burp's list in the issue; sorting by Time requested orders rows by time.

### #930: organizer: Share transport differs (encrypted link vs plain JSON export)

- Decision: **keep-webprobe** (confidence high)
- Action: keep-open-implement
- Summary: Keep the local JSON export as the Share transport (no upload to any service); add "Share collection" to the collection rail menu, and say plainly in the dialog that nothing is uploaded.

Rationale: Burp's Share encrypts and uploads the collection to PortSwigger's service and returns a link. WebProbe has no such service, and uploading client requests to a third party is not acceptable in a pentest tool. The rail menu entry is Burp's second path and cheap to add.

Implementation: Add "Share collection" to the rail context menu (same action as the header button); dialog text says "Copy this JSON to share; nothing is uploaded." Keep the button name "Share" so Burp users find it. Acceptance: right-click a collection, Share opens the JSON modal.

Guard rails: No network upload of collections, now or later, without a separate design and an opt-in.

### #931: organizer: Contents table columns differ (parsed metadata vs Item+Notes)

- Decision: **match-burp** (confidence high)
- Action: keep-open-implement
- Summary: Replace the Contents columns with Burp's: #, Time, Status, Tool, Method, Host, Path, Query, Param count, Status code.

Rationale: Burp's Organizer table shows parsed request data for triage; WebProbe's shows Item and Notes. The data is already stored with each item, so this is a render-time change, and notes stay in the lower pane as in Burp. The draft recommendation on the issue says the same.

Implementation: Change the table definition and extract method/host/path/query/param count/status code from the stored item; sortable like other tables. Acceptance: a test for the column set and the param-count and status-code extraction; Inbox and a collection show the same columns.

### #1030: dashboard: Issues sub-tab differs (findings table vs embedded scanner controls)

- Decision: **keep-webprobe** (confidence medium)
- Action: close-not-planned
- Summary: Keep the scanner controls above the Dashboard findings table; no change to the Issues sub-tab now.

Rationale: Burp's task Issues sub-tab is a findings table with filter and search; WebProbe has a findings table with filters plus scanner controls above it. The findings are there and filterable; the extra controls are additive (rule 2). The missing "View all" link is cosmetic.

Implementation: Record as an intended difference. If the table lacks a Search field, add it in the same PR as #1003's search field.

### #1005: extensions: BApp Store differs (online catalogue vs local three-item catalogue)

- Decision: **keep-webprobe** (confidence high)
- Action: keep-open-implement
- Summary: Keep the local catalogue; do not build an online BApp Store. Installing a downloaded BApp file (.jar or .bapp) through Installed > Add stays the supported path (see Q-BAPP-STORE).

Rationale: Burp's BApp Store is PortSwigger's online catalogue with ratings and installs from their service. WebProbe cannot copy that content (rule 4) and has no store of its own; BApps already load from files through the sidecar, and the tab already says so.

Implementation: Add a line in the BApp Store tab pointing to the public BApp Store web page for manual download. No network fetch of PortSwigger's catalogue.

### #1002: extensions: Add-extension dialog surface differs (output routing vs minimal form)

- Decision: **match-burp** (confidence medium)
- Action: keep-open-implement
- Summary: Add Burp's load options to the Add extension dialog: output and error routing (Show in UI, Save to file, system console), "Reload extension automatically when file changes", and a result screen with output and errors.

Rationale: Burp's dialog routes output, offers auto-reload and shows a success or error screen; WebProbe's closes itself. Extension authors rely on auto-reload, and the result screen is where a failed load is seen at once. These change what users can do, not only layout.

Implementation: Slice 1: result screen and Save-to-file routing; slice 2: auto-reload via a file watcher (same reload path as the Installed toggle). Acceptance: loading a broken jar shows its error in the dialog; with auto-reload on, replacing the jar reloads it and the Output pane shows the new load.

### #992: comparer: Repeater Send-to-Comparer entries split three ways in WebProbe

- Decision: **keep-webprobe** (confidence high)
- Action: close-not-planned
- Summary: Keep the extra "Send response to Comparer" and "Send request and response to Comparer" entries in the Repeater editor menu.

Rationale: Burp has one "Send to Comparer" entry there; WebProbe has the same entry with the same name plus two more. Burp users find their entry; the extras save a trip to the history table. Rule 2.

Implementation: No change.

### #989: comparer: Byte-diff counting differs (3 vs 2 on identical pair)

- Decision: **match-burp** (confidence low)
- Action: keep-open-design
- Summary: Match Burp's byte-compare counting, but only after a small capture corpus shows a diff rule that reproduces Burp on every case.

Rationale: On one 158-byte pair Burp reports 3 differences (a modified byte plus deleted bytes) where WebProbe counts 2 runs; Word compare matches. Rule 5 says match counts unless Burp is shown wrong, but one pair does not reveal Burp's grouping rule, and the rule must come from observed outputs, not from Burp's code.

Implementation: Capture 8 to 10 Byte compares in live Burp (equal-length substitution, insertion, deletion, mixed, adjacent runs) with counts and highlight spans; implement the grouping that reproduces all of them; tests per capture. If no simple rule fits, record as an intended difference instead.

### #972: repeater: Untargeted-tab Send differs (target dialog vs auto-derived target)

- Decision: **match-burp** (confidence high)
- Action: keep-open-implement
- Summary: On Send from a tab with no target, open a "Configure target details" dialog (host and port prefilled from the Host header, Use HTTPS, Override SNI); never derive the target silently from the Host header.

Rationale: Burp keeps the target separate from the Host header and asks once, at the first Send; WebProbe derives the target from the Host header while the user types. For a pentester this matters: Host header injection tests rely on the Host header being editable without moving the connection, and a silently derived target can send traffic to a host that is not in the engagement scope.

Implementation: Untargeted tabs show "Target: Not specified"; Send opens the dialog prefilled from the Host header; OK sets the target, Cancel sends nothing. After that, editing the Host header does not change the target. Acceptance: new tab, type a request with "Host: 127.0.0.1:18765", Send shows the dialog; after OK, change Host to evil.example and Send: the request still goes to 127.0.0.1:18765.

Guard rails: The target must never change as a side effect of editing request text. Only the dialog or the target field sets it.

### #970: repeater: Group strip presentation differs (collapsible group band vs colour chip)

- Decision: **keep-webprobe** (confidence medium)
- Action: close-not-planned
- Summary: Keep the colour chip on grouped tabs; do not build Burp's collapsible group band now.

Rationale: Burp draws a collapsible band with folder icon, name and count; WebProbe draws a colour chip and shows the name in tooltips and menus. Grouping, group sends and group management all work in WebProbe, so this is presentation (rule 3). Revisit if users with many tabs ask for collapse.

Implementation: Record as an intended difference. No code change.

### #939: proxy: HTTP rules lack 'Only apply to in-scope items' toggle

- Decision: **match-burp** (confidence high)
- Action: keep-open-implement
- Summary: Add "Only apply to in-scope items" for HTTP match-and-replace rules, as Burp has above the HTTP table.

Rationale: Burp has the toggle for HTTP and WebSocket rules; WebProbe has it only for WebSocket rules. Whether a rule touches out-of-scope traffic changes what is sent, which rule 1 says must match. WebProbe already has the WebSocket version, so the scope check exists.

Implementation: One project setting read in the HTTP rule application path, off by default as in Burp; in project file and project options import/export; honoured by desktop and headless proxy. Acceptance: with the toggle on, a rule rewrites an in-scope request and leaves an out-of-scope one unchanged; the setting survives save and reload and works in webprobe-headless proxy.

### #1031: dashboard: Audit items surface differs (phase badges + base panes vs audited list)

- Decision: **match-burp** (confidence medium)
- Action: keep-open-implement
- Summary: Add Base request, Base response and Insertion points panes under the Audit items table; add passive and active phase status columns.

Rationale: Burp's Audit items show what was audited per item and at which insertion points; WebProbe shows only a checkmark. Seeing which insertion points were tested is how a tester checks scan coverage. Viewers exist already; insertion points come from the engine.

Implementation: Selecting a row shows its base request, base response and the list of insertion points the audit used; columns Passive phase and Active phase show done/running/queued. Numbered phase badges are not required. Acceptance: after a scan of a request with two parameters, the row lists both insertion points and both phases show done.

### #1029: dashboard: Task cards differ (numbered status cards vs live-task capturing cards)

- Decision: **keep-webprobe** (confidence medium)
- Action: close-not-planned
- Summary: Keep WebProbe's task rail; do not add Intruder attacks as task cards now.

Rationale: Burp lists Intruder attacks as numbered task cards; WebProbe shows live and scan tasks and keeps Intruder results in the Intruder tab. Intruder results are not lost and are reachable where the attack ran, so the gap is presentation. Revisit with multiple Intruder tabs (#663), when an attack list becomes useful.

Implementation: Record as an intended difference.

### #1008: extensions: Bambda library creation affordances differ (New/Import vs four typed creators)

- Decision: **keep-both** (confidence medium)
- Action: keep-open-implement
- Summary: Show the saved-scripts table (Name, Function, Location, Date last modified) with Search on the Bambda library landing view, with New (a menu of the four types) and Import buttons.

Rationale: Burp's library tab is a table with New and Import; WebProbe shows four typed creators and no table, so saved scripts are not visible where Burp users look. The typed creators are useful and become New's menu, so nothing is lost.

Implementation: Table over the existing library directory; New opens a menu of the four types; Import takes a file through the shared chooser (#991). Acceptance: two saved scripts appear as two rows; Import of a .bambda file adds a row.

### #1003: extensions: Installed table columns differ (AI/system-impact vs Hooks; search field)

- Decision: **keep-both** (confidence medium)
- Action: keep-open-implement
- Summary: Add a Search field and an Auto-reload column to the Installed table; keep the Hooks column; leave out the AI columns (Burp AI is out of scope, Q-BURP-AI).

Rationale: Burp's table has AI enabled, AI credits, System impact, Auto-reload and a Search field; WebProbe has Hooks and no search. Search and auto-reload are workflow (auto-reload ties to #1002); AI columns have nothing behind them in WebProbe.

Implementation: Search filters by name; Auto-reload column shows and toggles the #1002 setting. Acceptance: with five extensions, typing part of a name leaves one row; toggling Auto-reload persists across restart.

### #974: repeater: Tab context menu surface differs (Duplicate tab vs Tab view settings)

- Decision: **keep-both** (confidence low)
- Action: keep-open-design
- Summary: Keep "Duplicate tab"; add "Tab view settings" only after its entries are captured from live Burp.

Rationale: Burp's tab menu has "Tab view settings" (submenu) and no "Duplicate tab"; WebProbe has the reverse. Duplicate tab is additive and conflicts with nothing (rule 2). The issue does not record what the Tab view settings submenu contains, so there is nothing to build yet.

Implementation: Capture the Tab view settings submenu entries in live Burp, then add the ones that map to existing WebProbe view options. Acceptance: the WebProbe tab menu contains every Burp entry from the capture, plus Duplicate tab.

### #971: repeater: Group-send affordance differs (Send caret menu vs tab-menu items)

- Decision: **match-burp** (confidence high)
- Action: keep-open-implement
- Summary: Add a caret menu on the Send button with Burp's four modes, relabel the button with the chosen group mode, and label the parallel mode "(last-byte sync)".

Rationale: In Burp the Send button's caret is the main path to group sends, and choosing a mode relabels the button; WebProbe has the modes only in the grouped tab's context menu. This is muscle memory for race-condition testing. WebProbe's parallel send already withholds the last byte behind a barrier (core/src/send_group.rs), so the label is accurate.

Implementation: Caret menu with "Send (current tab)", "Send group in sequence (single connection)", "Send group in sequence (separate connections)", "Send group in parallel (last-byte sync)"; the button label follows the selection; group entries disabled when the tab is not grouped. Keep the tab-menu entries. Acceptance: choose the separate-connections mode, the button reads "Send group (separate connections)" and a click sends the group.

### #969: repeater: Group creation membership differs (multi-select tabs vs current tab only)

- Decision: **match-burp** (confidence high)
- Action: keep-open-implement
- Summary: Add an "Add tabs to group" checklist of open tabs (current tab ticked, Select all) to the Create group dialog.

Rationale: Burp's Create new group dialog groups several tabs in one step; WebProbe's groups only the current tab and needs one menu action per extra tab. Setting up a race-condition group of 20 tabs is a common workflow, and the cost is a checklist in an existing dialog.

Implementation: Checklist in the existing dialog, using the existing add-to-group operation for each ticked tab. Acceptance: with five tabs open, tick three and create; the group holds those three in tab order.

### #955: target: Issues sub-tab content differs (issue definitions browser vs scanner panel)

- Decision: **match-burp** (confidence medium)
- Action: keep-open-implement
- Summary: Make Target > Issues an issue-definitions browser (Name, Typical severity, Type index, with Description, Remediation, References); the scanner panel stays on the Dashboard.

Rationale: Burp's Target > Issues is the issue definitions reference; WebProbe puts its scanner panel there, which is already on the Dashboard Issues sub-tab (#1030). Users look up definitions in this place. The definitions list already exists for the REST API (#492).

Implementation: Table and detail pane over the existing issue-definitions data; Open in browser opens the reference link. Acceptance: the list has one row per issue type WebProbe reports (183), with severity and type index; selecting a row shows its text.

Guard rails: Clean room: the description and remediation text shipped with WebProbe must be WebProbe's own writing, not text copied from Burp. Text read at run time from a user's installed Burp may be shown but not bundled.

### #954: target: Site map filter presentation differs (summary line vs text field + checkboxes)

- Decision: **keep-webprobe** (confidence medium)
- Action: close-not-planned
- Summary: Keep the text field and checkboxes for site map filtering; no Burp summary line.

Rationale: Burp shows a one-line filter summary; WebProbe shows the filter controls directly. Both filter the same tree, and the controls are visible without opening a dialog. This is presentation (rule 3). Differences in filter options, if any, belong in their own issue.

Implementation: Record as an intended difference.

### #941: proxy: WebSocket match-and-replace placement differs (same tab vs Proxy settings)

- Decision: **match-burp** (confidence high)
- Action: keep-open-implement
- Summary: Show the WebSocket match-and-replace rules table on the Match and replace tab, under the HTTP rules, with its own in-scope toggle.

Rationale: Burp puts both tables on one tab; WebProbe hides the WebSocket rules in Proxy settings, where Burp users do not look. The rules and storage already exist, so this is a move of the UI.

Implementation: Render the existing WebSocket rules table (Add/Edit/Remove/Up/Down, Enabled/Direction/Match/Replace/Type/Comment) on the tab; the settings section may link to it. Acceptance: a WebSocket rule added on the tab rewrites a proxied WebSocket message; the old settings location shows the same rules.

### #940: proxy: Default rule set differs (Burp ships disabled presets, WebProbe starts empty)

- Decision: **match-burp** (confidence medium)
- Action: keep-open-implement
- Summary: Ship a set of disabled preset rules in a new project, covering Burp's observed presets, with WebProbe's own wording.

Rationale: Burp starts with disabled presets (Emulate Edge/iOS/Android, Require non-cached response, Hide Referer, Remove HSTS headers, Disable browser XSS protection and more); WebProbe starts empty. Users switch these on rather than write them, so an empty table removes a one-click workflow. Rule content is functional (header names, public user-agent strings); comments are written fresh (rule 4).

Implementation: Capture the full preset list in live Burp (the issue lists the first rows only); add each as a disabled rule in the default project. Existing projects are not changed. Acceptance: a fresh project lists every captured preset, all disabled; enabling "Remove HSTS headers" strips Strict-Transport-Security from a proxied response; an old project loads with its own rules only.

### #933: organizer: Item context menu surface differs (full send-to set vs subset)

- Decision: **match-burp** (confidence high)
- Action: keep-open-implement
- Summary: Build Burp's full Organizer item menu in the five slices proposed on the issue, send-to entries first.

Rationale: Burp's item menu has send-to, copy, scope, scan and browser entries; WebProbe has four submenus. Organizer is a hub, so without Send to Repeater/Intruder it is a dead end. Each entry already exists elsewhere in the UI.

Implementation: Slices in order: (1) Send to Intruder/Repeater/Sequencer/Comparer (request, response)/Organizer; (2) Copy URL, Copy as curl (bash), Export as CSV, Add notes; (3) Add to scope, Delete item, top-level Move to/Copy to; (4) Passive/Active scan selected message; (5) Request in browser / Open response in browser using WebProbe's own browser launch. Acceptance per slice: each entry does what the same entry does in Proxy history.

### #1027: dashboard: New scan configuration surface differs (five-step wizard vs single-page form)

- Decision: **match-burp** (confidence medium)
- Action: keep-open-implement
- Summary: Match the options of Burp's New scan (scan type incl. Crawl only, detailed scope, protocol settings, application login, resource pool), not the five-step wizard form; keep the single page.

Rationale: Burp's New scan has protocol settings, detailed scope, application login and resource pool; WebProbe's form has none of them. Those options change what a scan reaches (logged-in areas, excluded paths), so rule 1 applies to them; the step-by-step layout is presentation (rule 3).

Implementation: Add sections to the existing form, each mapped to an existing engine option; an option the engine lacks gets its own issue instead of a dead control. The "https://example.com/" prefill becomes empty, so no scan targets a host by accident. Acceptance: a scan with an excluded path does not request it; a scan with login credentials reaches a page behind login on a local test server.

### #1009: extensions: Extensions settings surface differs (full settings sections vs one-line runtime note)

- Decision: **match-burp** (confidence medium)
- Action: keep-open-implement
- Summary: Add the Java parts of Burp's extension settings: reload extensions on startup, hide dialog on reload, Java library JAR folder; Python environment only as decided in Q-PY-RUBY; no BApp auto-update and no Ruby.

Rationale: Burp's Extensions settings control startup reload, load dialogs and the Java, Python and Ruby environments; WebProbe shows one line. The library JAR folder is used by extensions that need extra jars on the classpath, and startup reload is a user choice in Burp.

Implementation: Settings section with the three Java items, saved per user; the library folder is added to the sidecar classpath. Python (Jython JAR location, modules folder) arrives with Q-PY-RUBY. Acceptance: an extension that needs a jar from the library folder loads; with startup reload off, installed extensions are listed but not loaded at start.

### #1007: extensions: Custom scan checks surface differs (New/Import table vs file-load sections)

- Decision: **match-burp** (confidence medium)
- Action: keep-open-implement
- Summary: Make Custom scan checks a managed library: a BCheck table (Name, Author, Tags, enabled) with Search, Import and New, stored per user; Bambda checks listed in the same table.

Rationale: Burp keeps BChecks in a library with New and Import; WebProbe loads one file at a time and lists nothing. A library is how users keep their checks between sessions and choose which run; load-by-file loses that.

Implementation: Import copies the .bcheck into a library directory and parses its metadata; the table toggles enabled; New opens an editor with a template. Headless scan reads the enabled library checks too (every entry point). Acceptance: import two BChecks, disable one, a scan runs only the enabled one; both remain after restart.

### #938: proxy: Rule editing surface differs (modal dialog with test pane vs inline table)

- Decision: **match-burp** (confidence medium)
- Action: keep-open-implement
- Summary: Add an Add/Edit rule dialog with a Test pane (original vs auto-modified request), keeping inline table editing as a secondary path; Script mode is a later slice.

Rationale: Burp edits rules in a modal with a Test button that shows the effect before saving; WebProbe edits inline with no test. Testing a regex before it touches live traffic is a real workflow and avoids broken requests during a test.

Implementation: Slice 1: dialog with Type, Match, Replace, Regex, Comment, an editable sample request and a Test button that runs the same rule engine; invalid regex is rejected in the dialog (shared check_regex, see #919). Slice 2: Script mode on the Bambda runtime. Acceptance: the Test pane shows the rewritten request for the evidence rule; an invalid regex cannot be saved.

### #1036: discover: Hero/promotional content differs (Burp AT hero + social cards vs plain product hero)

- Decision: **keep-webprobe** (confidence high)
- Action: close-not-planned
- Summary: Keep WebProbe's plain hero; do not copy Burp's promotional hero or social cards.

Rationale: Burp's Discover is a "Burp, redefined" hero, Burp AT buttons and social-follower counts. That is PortSwigger marketing content, which rule 4 forbids copying, and it has no workflow value. WebProbe's documentation, shortcut and command-palette cards cover the useful part.

Implementation: No change.

### #951: target: Site map leaf label includes query string (vs Burp grouping variants under path node)

- Decision: **match-burp** (confidence high)
- Action: keep-open-implement
- Summary: Group query variants under one path node in the site map tree; the leaf label excludes the query string and the variants appear as Contents rows.

Rationale: For the same traffic Burp shows one "mr-probe" node with each query variant as a Contents row; WebProbe shows one leaf per query string. With real applications this floods the tree and breaks "scan this branch" and scope-from-node workflows.

Implementation: Build tree keys from path segments only; keep the full URL in Contents. Acceptance: the qa/target-r1 traffic gives one mr-probe leaf with five Contents rows (alpha, delta, gamma, regexed, regexed9).

### #831: target: out-of-scope request handling (opt-in setting to drop out-of-scope requests), design first

- Decision: **match-burp** (confidence medium)
- Action: keep-open-implement
- Summary: Approve the design in the issue: a project setting "Drop all out-of-scope requests", off by default, suite or custom scope, enforced at one point in the shared send path.

Rationale: Burp documents "Drop all out-of-scope requests" with suite or custom scope; WebProbe cannot refuse an out-of-scope request at all. For pentesters this is a scope-safety feature (no traffic outside target.json). Answers to the open questions: (a) first PR covers every send that goes through the engine's shared send path (Proxy, Repeater, Intruder, Scanner, Sequencer, extension HTTP calls); (b) what the browser receives is checked in live Burp before ship, and until then the connection is closed and an event-log line is written; (c) extension calls through the Montoya HTTP API are covered; sockets an extension opens itself cannot be, and the UI says so.

Implementation: One check in the shared send path; setting in project file and project options import/export with Burp's documented key names, #[serde(default)] off. Desktop, headless proxy and headless scan read it. Acceptance: the scope matrix (in, out, advanced rule, custom scope) and the recording-origin harness show zero connections to the origin for dropped requests.

Guard rails: Off by default. Enforced in one place, not per tool, so no path skips it. A dropped request writes an event-log line (host and reason) so a missing response is explainable. Fail closed: if the scope cannot be evaluated, drop. Document that extension-owned sockets and the sidecar's direct connections (#995, #649) are outside the guard.

### #830: dashboard: store the scan configuration name on the task (needs project-file sign-off)

- Decision: **match-burp** (confidence high)
- Action: keep-open-implement
- Summary: Approve the project-file change: store the scan configuration name on the task, as an optional field with a serde default.

Rationale: Burp shows which configuration each task used; WebProbe forgets it after reopening a project. The change is the safe kind (new optional field, old files load) that AGENTS.md already allows with #[serde(default)].

Implementation: As written in the issue: a name field on ScanTask and ProjectScanTask with #[serde(default)], set by the New scan dialog and headless scan. Acceptance: start a scan with a named library configuration, save, reopen: the task card names it; a project file from before the change loads and shows "Not recorded for this task".

### #995: Montoya WS: in-handler WebSocket connections bypass proxy and history, document it

- Decision: **keep-webprobe** (confidence medium)
- Action: close-done
- Summary: Do not offer an opt-in to log in-handler WebSocket connections; the documentation note is enough for now.

Rationale: Sockets a handler creates connect directly because a proxied handshake would re-enter the waiting handler (#667); docs/MONTOYA-COVERAGE.md already says these sockets bypass WebSockets history. No user or BApp case in the issue needs them logged, and the issue does not show what Burp does.

Implementation: Close. Reopen with a concrete extension that needs it.

Guard rails: The doc must keep saying that these sockets bypass the proxy, scope and history, so a tester knows that traffic is not recorded.

### #958: Decoder stage is String-based and cannot hold lone non-UTF-8 bytes (e.g. 0xa0); Burp passes them through byte-exact; current path is from_utf8_lossy showing U+FFFD

- Decision: **match-burp** (confidence medium)
- Action: keep-open-implement
- Summary: Change Decoder stages to hold bytes, rendering text only for display, so lone non-UTF-8 bytes such as 0xa0 pass through byte-exact as in Burp.

Rationale: Burp passes 0xa0 through byte-exact; WebProbe's String stage turns it into U+FFFD through from_utf8_lossy, so a decode, view and re-encode chain changes the bytes. Rule 5: byte correctness matches Burp. The limit is documented (docs/decoder-representation.md), but documentation does not fix wrong output.

Implementation: One dedicated PR: stage value becomes Vec<u8>; ops take and return bytes; the Text view renders lossily and edits re-encode as UTF-8; the Hex view edits bytes. Project file: add a bytes field with #[serde(default)], fall back to the saved text for old projects. Acceptance: Base64 "oA==" decoded shows a0 in Hex view and re-encodes to "oA=="; the qa/decoder-r1c cases match; old projects load.

### #919: Intruder match/replace wiring: replacement syntax and invalid-regex differences from Burp (a, b, c)

- Decision: **not-a-decision** (confidence high)
- Action: keep-open-implement
- Summary: Items (a) and (b) are done (Java replacement syntax, #919 commits 18db5188 and d38267cc); finish (c): reject an invalid regex when the rule is created, and never send with a saved invalid rule silently skipped.

Rationale: Item (c) was already decided in the issue (reject at creation, matching Burp). check_regex exists but no dialog calls it yet (#891).

Implementation: Call check_regex from the Intruder processing-rule editor and the match-and-replace dialog (#938); a project loaded with an invalid rule shows the rule as invalid and the attack refuses to start until it is fixed. Acceptance: entering "(" as a regex shows an error and does not save; loading a project with an invalid rule blocks the attack with a message.

### #894: Percent-encoding case audit: remaining uppercase hex encoders vs Burp

- Decision: **not-a-decision** (confidence high)
- Action: keep-open-implement
- Summary: Plain audit work: for each listed encoder, capture Burp, then change only where Burp differs (rule 5).

Rationale: The issue is an audit plan with its own rule (no change without a capture); there is no product choice left.

Implementation: Per encoder: capture, record WebProbe output, change and update its tests in the same PR, "part of #894". Scan payloads that must be sent exactly are not changed.

### #722: Montoya rows recorded not planned (M4: rows 8, 13, 14, 23, 24; row 11 not a gap)

- Decision: **out-of-scope** (confidence high)
- Action: close-not-planned
- Summary: Confirm the not-planned Montoya rows (8 shutdown, 13 embedded Swing, 14 Burp's ANOMALY ranking, 23 connection pinning, 24 per-request TLS verification off); row 11 is not a gap and row 19 is #663.

Rationale: Each row has a stated reason in docs/MONTOYA-COVERAGE.md: an extension should not quit the app, Swing cannot be embedded in egui, Burp's ranking algorithm is undocumented, pinning needs a different pool, and turning upstream TLS verification off per request weakens security. None blocks a BApp in the load survey.

Implementation: Close as not planned; the doc rows stay as the record.

Guard rails: Row 24 stays off: upstream TLS verification is never disabled by an extension without a separate design and a visible warning.

### #663: Montoya: sendToIntruder ignores the tab name (WebProbe has one Intruder tab)

- Decision: **match-burp** (confidence medium)
- Action: keep-open-implement
- Summary: Support several Intruder tabs, as Burp does; then sendToIntruder(request, tabName) opens a tab with that name.

Rationale: Burp has named, numbered Intruder tabs (the Montoya sendToIntruder tabName parameter exists for that); WebProbe has one, so a second "Send to Intruder" replaces the attack being prepared. That loses work and blocks a normal workflow of setting up several attacks.

Implementation: Tab strip for Intruder like Repeater's (new tab per Send to Intruder, rename, close); each tab owns its positions, payloads and settings; ToolSend::Intruder carries the name. Project file keeps all tabs with #[serde(default)]. Acceptance: two sends make two tabs that keep separate payloads; sendToIntruder(req, "login") makes a tab named "login"; an old project loads into one tab.

### #645: Montoya: WebSocket message editors (createWebSocketMessageEditor) are accepted but not shown (row 12, #628 M3)

- Decision: **keep-webprobe** (confidence medium)
- Action: close-done
- Summary: Keep extension WebSocket message editors in the extension window ("Open in extension editors"), as for HTTP editors; no embedding in the history pane.

Rationale: Since #847 and #1011 a WebSockets history row hands its message to every registered WebSocket editor provider, shown in the extension's window, which is how WebProbe shows HTTP extension editors too. Embedding Swing inside the egui window was ruled not feasible (#722 row 13).

Implementation: Close. When WebSocket Repeater gets an extension menu, add the same "Open in extension editors" entry there.

### #649: Montoya: createWebSocket to wss:// targets through the proxy (needs WebProbe CA in the sidecar trust, #628 M3)

- Decision: **implement** (confidence medium)
- Action: keep-open-design
- Summary: Let the sidecar trust the WebProbe CA for createWebSocket only, so wss:// sockets go through the proxy and appear in history; write the design note first.

Rationale: Today wss:// createWebSocket connects directly and is invisible to history, handlers and intercept, while ws:// already goes through the proxy. Routing both the same way matches what extensions expect from the Montoya proxy path and puts that traffic under scope and upstream settings. The issue itself asks for a design note because trust widens.

Implementation: Design note, then a custom SSLContext on the one HttpClient used by createWebSocket, trusting only the current project CA certificate. Acceptance: a wss:// createWebSocket to a local TLS echo server appears in WebSockets history and its messages reach handlers and the intercept.

Guard rails: Trust is scoped to that one HttpClient, never the JVM default SSLContext or the system store. The sidecar gets the CA certificate only, never the private key. It is used only when connecting to WebProbe's own loopback listener. WebProbe's proxy keeps verifying the real server's certificate upstream. A project switch or CA regeneration refreshes the trusted certificate.

### #636: Legacy burp.* shim: licence position and CI coverage (M1)

- Decision: **needs-human** (confidence high)
- Action: keep-open-design
- Summary: Accept jar-only coverage for the legacy shim now (option b/c, in writing); whether WebProbe may check in re-declared legacy Burp interfaces (option a) is a licence question for the user or counsel.

Rationale: The Montoya jar's POM names the Burp Professional Licence Agreement and no one has read the legacy API terms; deciding that WebProbe may re-declare Burp's interface signatures is a legal call, not a product one. The product part is decidable: jar-only coverage with the lane gate is accepted, which unblocks M1.

Implementation: Record the acceptance on the issue; keep the lane gate (docs/specs/legacy-shim-lane-gate.md) as the regression check. If counsel approves (a), add the declarations in a test-only path and enable the CI job.

Guard rails: No Burp classes or re-declared Burp signatures are checked in until counsel says so.

### #1061: docs(specs): design note for loading the sidecar in webprobe-headless (part of #964)

- Decision: **not-a-decision** (confidence high)
- Action: close-done
- Summary: Merged design note for #964; the design is approved as written and is implemented.

Rationale: This is a merged pull request, not an open decision. Its rules (opt-in, egress note, one loader, loud failure) are the guard rails recorded under #964.

Implementation: None.

### #1018: helpers.updateParameter: probe delimiter, percent-encoded and bodyless-body-param inputs not compared against real Burp

- Decision: **not-a-decision** (confidence high)
- Action: keep-open-implement
- Summary: Plain work: capture real Burp for the three updateParameter cases and make WebProbe match, red first.

Rationale: Byte correctness of a Burp helper is a match-Burp item by default (rule 5); the issue already lists the cases and the harness (#631).

Implementation: Cases: & and ; delimiters, percent-encoded names and values (no double encoding), body parameter on a request with no body (content type and Content-Length). Each: capture, failing test, fix.

### #1118: Intruder payload processing: rule types not yet offered, and Substring semantics (follow-up to #891)

- Decision: **match-burp** (confidence medium)
- Action: keep-open-implement
- Summary: Offer Burp's missing payload processing rules and align Substring to Burp's offset-and-length; "Invoke Burp extension" becomes a rule at its place in the list.

Rationale: Burp's rule list (docs/burp-intruder.md section 4) has Reverse substring, Add raw payload, more Decode types, constructed-string Encode, Replace placeholder with base value or Collaborator payload, and Invoke extension as an ordered rule. Payload processing changes what Intruder sends, so rule 1 and 5 apply.

Implementation: Add each missing rule with a test; change Substring to offset + length after a live capture (keep loading old projects by converting start/end); move the extension processor into the ordered rule list, keeping the old field as a migration. For copy-other and recursive-grep sets, capture Burp's behaviour for Skip-if-matches and Make unique before changing anything. Acceptance: one test per rule from a Burp capture; an old project with an extension processor runs it at the same point as before.

### #1120: A running scan task picks up scanner setting edits made while it runs (follow-up to #875)

- Decision: **match-burp** (confidence medium)
- Action: keep-open-implement
- Summary: Option 1: a running task reads only its own settings snapshot; edits made while it runs apply to later tasks.

Rationale: After #1117 a task starts with the settings of when it was queued, but mid-run edits still reach it. The issue notes that in Burp a task's scan configuration is fixed once created (to confirm). Option 1 gives the predictable result either way; option 2 surprises users who edit for the next scan.

Implementation: Route the about 60 reads of scan_config::shared_config and scan_cfg.speed/accuracy through the task's settings, passed from the task context. Snapshot only the per-scan settings: project-wide settings, namely the HTTP options (HTTP/2, keep-alive) and the BChecks loaded on the Extensions tab, keep reading the live project configuration. Acceptance: start a slow scan, change speed and a check toggle mid-run, the running scan keeps its values (test via a recording server), a new scan uses the new values. Confirm in live Burp that resource pool is the only thing editable mid-run.

### #909: scope: simple mode with no includes still fails open (separate audited PR, 64 call sites)

- Decision: **match-burp** (confidence medium)
- Action: keep-open-implement
- Summary: Make simple-mode scope with no include rules hold nothing, as Burp does, after the call-site audit is posted; places that meant "all traffic" must say so explicitly instead of relying on an empty scope.

Rationale: Burp returns false for every URL when the include list is empty in simple mode, and WebProbe already does this in advanced mode (#869). Treating an empty scope as "everything" is a fail-open default: scope-limited features (scope-only scans, the out-of-scope drop in #831, in-scope match-and-replace in #939) would act on every host. The 64 call sites need the audit because some are "all traffic" features, which Burp expresses with an "Everything" choice, not an empty scope.

Implementation: Post the audit listing each call site and whether it means "in scope" or "all traffic"; switch the "all traffic" ones to an explicit flag; then flip the default. Acceptance: is_in_scope is false for any URL with no include rules in both modes; the "Live audit from Proxy (all traffic)" task still audits everything; headless and desktop print a one-line note when a scope-limited action runs with an empty scope.

Guard rails: Fail closed. A scan or send the user started explicitly must not silently do nothing: show the note that the scope is empty.

### Q-BAPP-STORE: Online BApp Store catalogue vs local catalogue

- Decision: **out-of-scope** (confidence high)
- Action: close-not-planned
- Summary: No online BApp Store in WebProbe; keep the local catalogue and loading BApps from downloaded .jar or .bapp files through Installed > Add.

Rationale: Burp's store is PortSwigger's hosted service with their descriptions, ratings and download endpoints (#1005). Copying its content breaks rule 4, and fetching it automatically from a competing product would need a terms review. Users can download BApps from the public BApp Store page or their source repositories, and the sidecar already loads them unmodified.

Implementation: Point to the public page in the BApp Store tab; keep the .bapp unpacking in the bridge. Acceptance: a .bapp downloaded by hand loads through Installed > Add.

Guard rails: No automatic download or catalogue fetch from PortSwigger's servers.

### Q-PY-RUBY: Python (Jython) / Ruby (JRuby) legacy extensions

- Decision: **implement** (confidence medium)
- Action: keep-open-design
- Summary: Support Python (Jython) legacy extensions through a user-supplied Jython standalone JAR on the legacy burp.* shim; record Ruby (JRuby) extensions as unsupported for now.

Rationale: Several widely used BApps are Python (for example Autorize), and Burp itself needs the user to point at a Jython JAR, so WebProbe can do the same without shipping Jython. The legacy shim (#630) already gives registerExtenderCallbacks a working callbacks object, so the extra work is starting Jython in the sidecar and passing it the Python object. Ruby BApps are rare and can wait.

Implementation: Design note, then: Extensions settings get "Jython JAR location" and "modules folder" (#1009); Add extension gets type Python (.py); the sidecar loads the Jython JAR, runs the file, and hands the BurpExtender instance to the legacy shim. Acceptance: Autorize loads from its .py with a user-supplied jython-standalone 2.7 JAR and its tab and HTTP listener work. Ruby: a clear "not supported" message on load.

Guard rails: WebProbe does not download or bundle Jython; the user points at a JAR they chose, as in Burp. (Superseded 2026-12-21 for BApp Store installs: see OWNER-DECISIONS-2026-12-11, Python extensions.) Python extensions go through the same opt-in and egress rules as Java extensions (#842, #964).

### Q-BURP-AI: Burp AI features (Montoya ai().prompt, AI pane)

- Decision: **out-of-scope** (confidence high)
- Action: close-not-planned
- Summary: Burp AI is out of scope: Montoya ai() stays disabled (isEnabled false, prompt throws), and no AI pane or AI columns are copied from Burp.

Rationale: Burp AI runs on PortSwigger's paid AI service and credits; WebProbe has no such service and copying its UI adds nothing that works. Extensions already handle the disabled state (Hackvertor, WebSocket Turbo Intruder load and report AI off, MONTOYA-COVERAGE.md). WebProbe's own assistant is a separate feature.

Implementation: None. Any later bridge from ai().prompt to WebProbe's own assistant is a new decision.

Guard rails: If a bridge is ever built, it is opt-in per extension, off by default, and states that request data leaves the machine.

### Q-INFILTRATOR: Burp Infiltrator

- Decision: **out-of-scope** (confidence high)
- Action: close-not-planned
- Summary: Burp Infiltrator is out of scope; keep the menu item shown disabled with "not in WebProbe".

Rationale: Infiltrator instruments the target application with an agent that reports to Collaborator, which means installing code on the client's system: rare in pentests, often outside the rules of engagement, and a large separate product. The PRD already lists it as a disabled menu item.

Implementation: None.
