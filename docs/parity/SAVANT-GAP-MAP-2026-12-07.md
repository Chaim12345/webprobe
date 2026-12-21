# SAVANT gap map: WebProbe vs Burp Suite Professional 2026.7.3 (build 52685)

Generated 2026-12-07 by a deep reverse-engineering / codebase-analysis subagent.
This is a **gap map**, not a parity score. It enumerates features, states what
WebProbe has, and names the next slice for each gap.

## Build skew and evidence layers (read before citing anything)

| Layer | What it is | Build it speaks for |
|---|---|---|
| Burp Montoya API sources + javadoc | `/tmp/burpcls/burp/api/montoya/**` (277 `.java`, 282 types) | **live 52685** (extracted from `/opt/BurpSuite/burpsuite.jar`) |
| Burp decompiled internals | `/root/burp-re/out/clean/jdt_src/burp` (19,309 files, obfuscated names, ZKM-stripped) | **51467 / 2026.7.1** — one build behind the live instance |
| Burp shipped resources | `/tmp/craft-anything-extract-e1deff0b0bacc51a/resources/**` (KnowledgeBase, Preferences, Scanner, BuiltInConfigs) | **live 52685 jar** |
| Live Burp observations | OCR'd READMEs in `qa/parity-live-2026-12-07`, `qa/comparer-2026-12-07` (screenshots exist; this session cannot read images) | **live 52685**, 2026-12-07 |
| WebProbe source | `/root/Documents/Craft Anything/burpsuite/app/**` working tree | current tip (2026-12-07) |

Rules applied throughout: a 51467 internal class name is never presented as
live-52685 truth; live behaviour claims come only from the live API sources,
shipped resources, or the OCR'd live notes. Where a claim rests on the
decompiled 51467 tree it is tagged **[SRC-51467]**; on Montoya sources
**[API-52685]**; on the live notes **[LIVE-52685]**; on WebProbe code
**[WP-CODE]**.

Known contradictions in the input documents were checked, not copied:
`MECHANICS.md` still says "no JVM/Montoya extension runtime is embedded"
(line 249) although the sidecar exists; `qa/ZOOM-OUT-REVIEW-2026-11-18.md`
lists "no HTTP/2 browser-side" although `app/core/src/h2_server.rs` implements
it (R-05); `BURP_COMPONENTS_TECHNICAL_REPORT.md` describes a Netty core and a
SQLite store that `SOURCE-OF-TRUTH.md` §11 records as non-existent.

## Status legend

| Status | Meaning |
|---|---|
| **FULL** | The feature exists and the code path is complete for its documented contract. |
| **PARTIAL** | Exists, but misses sub-features listed in the row. |
| **MISSING** | No implementation found. |
| **N/A-justified** | Burp feature that does not apply, with the reason. |
| **UNVERIFIED** | Code exists but the behaviour was never driven/measured (no GUI run in this session). |

Confidence per row: **H** (read the code or source directly), **M** (inferred
from code shape or a secondary doc), **L** (name-level only).

---

## 1. Executive summary

| Tool | Verdict | Biggest remaining gap | Tracked |
|---|---|---|---|
| Dashboard | PARTIAL (M) | Live crawl view (UI-DB-03); task configuration text | #605, #578 |
| Target | PARTIAL (H) | Advanced scope fields (protocol/host-IP/port/file) and out-of-scope request handling | #605 |
| Proxy | PARTIAL (H) | Settings live in a separate window; a few Burp options absent | #605 |
| Intruder | PARTIAL (H) | Predefined payload lists; extension generator sees one base value | #257 |
| Repeater | PARTIAL (H) | Connection-reuse / streaming-timeout / line-ending settings shown disabled | #605 |
| Collaborator | PARTIAL (H) | Real/private Collaborator server unverified; no SMTP listener | #610 |
| Sequencer | PARTIAL (H) | Spectral, correlation and compression tests; Pause / Copy / Save tokens | #577 |
| Decoder | FULL in code (H), UNVERIFIED GUI | Encode-as / Hash menus never driven | #605 |
| Comparer | FULL in code (H), UNVERIFIED GUI | Words/Bytes/Paste/Load never driven; WebProbe adds Characters (Burp has none) | #605 |
| Logger | PARTIAL (H) | Montoya Logger API interfaces are not bridged; capture-filter UI simplified | #612 |
| Organizer | PARTIAL (H) | Highlight/status, some collection operations; Montoya status is always NEW | #605 |
| Extensions | PARTIAL (H) | Legacy `IBurpExtender` unsupported; tabs open in a separate JVM window; local BApp catalogue only | #606, #607, #608 |
| Scanner | PARTIAL (H) | 33 of Burp's 183 issue types never referenced; JS/browser analysis depth; accuracy unmeasured | #609, #605 |
| Suite (Settings/Project/CLI/REST) | PARTIAL (H) | 15 settings pages vs Burp's ~40 persisted sections; project Montoya API unsupported | #612 |
| Sessions / Search | PARTIAL (H) | Session actions: extension action gets an empty macro list | #612 |
| Burp AI | MISSING (H) | Placeholder only; WebProbe has no AI gateway | #605 |
| Discover | PARTIAL (H) | Cards are mostly external-doc links | #605 |
| Infiltrator | MISSING (H) | Disabled placeholder in the menu | — |

Overall: the codebase is **far ahead of its 2026-11-18 documentation**. Several
items the old reviews called missing are implemented at the current tip:
browser-side HTTP/2 (R-05), Repeater send groups including single-packet
attacks (R-12), BCheck and Bambda engines (R-14/R-16), the scan-configuration
library (R-11), CLI flags (R-15), response streaming (R-06), and command
palette. What genuinely remains clusters in **extension/API breadth**
(Montoya bridge), **scanner depth and accuracy**, **legacy extension
compatibility**, and **settings/UI surface**.

---

## 2. Coverage matrix per Burp tool

### 2.1 Dashboard

Burp's Dashboard is a view over the task engine: a task rail, task cards with progress, and tabs
Summary / Audit items / Issues / Event log / Logger / Audit log. Evidence for the Burp shape
**[SRC-51467]**: `Zsq4` (dashboard panel builder), `Zr_o` (pause/resume all), `Zrex` (task progress),
`Zr__` (paused banner), `Zbuz`/`Zhnf` (event/activity log tables), `Zrb9` (task view adapter),
`Zbcc` (progress normalisation) in `out/clean/jdt_src/burp`; component names in
`out/strings/map_root.tsv`. **[LIVE-52685]** `qa/parity-live-2026-12-07/README.md` drove Target only,
not Dashboard.

| Feature | Burp | WebProbe status | WebProbe evidence | Gap / suggested slice |
|---|---|---|---|---|
| Task execution paused banner + Resume | Yes [SRC-51467 `Zr__`] | FULL (H) | `app/src/ui/target.rs:63-99` paints the banner and Resume sets `scan_enabled` | — |
| Tasks rail: New scan / New live task, filter, search | Yes [SRC-51467 `Zr_o`] | PARTIAL (H) | `app/src/ui/target.rs:125-240` builds the rail, task cards, pause/resume/cancel/delete | No per-task filter/search found in the rail; verify against live Burp |
| Task cards with progress | Yes | FULL (H) | `app/src/ui/target.rs:212-430`; scan tasks from `app/shared/tasks` | — |
| Summary view | Yes | FULL (H) | `app/src/ui/target.rs:746-856` (`dashboard_summary`) | — |
| Audit items view | Yes | FULL (H) | `app/src/ui/target.rs:580-650` audit items table with Audited column | — |
| Issues view + severity buckets | Yes | FULL (H) | `app/src/ui/target.rs:108-118`, `:511`; 5 buckets incl. false positive | — |
| Event log view | Yes [SRC-51467 `Zbuz`] | FULL (H) | `app/src/ui/target.rs:653-700` events from `shared.events` | Verify event wording/persistence against live |
| Logger view inside Dashboard | Yes | PARTIAL (M) | `app/src/ui/target.rs:580` tab row includes Logger; its content is the global Logger tab | Confirm Burp's per-task logger filter |
| Audit log view | Yes | PARTIAL (M) | Tab row `app/src/ui/target.tsx`:580 lists "Audit log"; content is the global event trail | Burp's audit log is per scan item; not clearly separated |
| **Live crawl view** | Yes | **MISSING (H)** | not found in `app/src/ui/target.rs`; #605 UI-DB-03 | Slice: add the Live crawl view fed by the live passive crawl queue |
| Task configuration text | Yes | FIXED per #605 (M) | `app/src/ui/target.rs:805` fixed rows (`Task type`, `Scope`, `Configuration`) | Re-check against live after #605 |

Slice suggestion: UI-DB-03 (Live crawl view) is the only structural Dashboard gap; everything else
is verification against a live instance.

### 2.2 Target (site map / scope / issues)

Burp's Target: Site map | Scope | Issues, with a URL tree, contents table, advisory panel and
include/exclude prefix rules [SRC-51467 component names `siteMapTree`, `siteMapContentsTable`,
`siteMapIssueDisplayPanel`, `includePrefixRulesPanel`, `excludePrefixRulesPanel`; `Zg4s` tab enum].
**[LIVE-52685]** `qa/parity-live-2026-12-07` drove Site map, Scope and Issues; the Issues tab shows
the **Issue definitions** listing (name, severity, type index, description), and the site map was
empty only because no proxy listener was running.

| Feature | Burp | WebProbe status | WebProbe evidence | Gap / suggested slice |
|---|---|---|---|---|
| Site map URL tree | Yes | FULL (H) | `app/src/ui/target.rs:923-1300`, `app/src/site_map.rs` (71 lines) | Tree is rebuilt only on change (cache key); fine |
| Site map contents table | Yes | FULL (H) | `app/src/ui/target.rs:1240-1260` columns Host/Method/URL/Params/Status code/Length/MIME type/Title/Comment | Compare column set with live Burp's contents table |
| Crawl paths view | Burp has a crawl view | FULL (H) | `app/src/ui/target.rs:944` "URL view"/"Crawl paths view"; `:1145` | Burp's exact view name is unverified |
| Site map filters (text, in-scope, unrequested) | Yes | FULL (H) | `app/src/ui/target.rs:978-1005` | MIME/status filters exist in Proxy history but maybe not here |
| Issue advisory panel | Yes | PARTIAL (M) | Issue detail lives in `app/src/issue_view.rs` (705 lines) and the Scanner tab, not in Target | Decide whether Target > Issues should show issue definitions (Burp) vs found issues |
| Issue definitions browser | Yes [LIVE-52685 OCR] | PARTIAL (M) | `app/src/issue_view.rs` reads the knowledge base; REST API exposes definitions (`app/core/src/rest_api.rs:206`) | Expose the definitions list in Target > Issues like Burp |
| Scope include/exclude rules | Yes | PARTIAL (H) | `app/src/tools.rs:27-88`: enabled/include-exclude/pattern/regex rows | Burp's advanced fields (protocol, host or IP range, port, file regex) are absent; #605 |
| Out-of-scope request handling | Yes | MISSING (M) | not found in scope editor | Slice: out-of-scope request handling options (drop / pass / intercept) |
| Target tab "Tasks" | Burp puts scans in Dashboard, not Target | DIVERGENT (M) | Tasks and scan details are inside Target `app/src/ui/target.rs:580+` | Not a gap in capability; a layout divergence. Note, do not "fix" without a decision |

### 2.3 Proxy

Burp's Proxy: Intercept | HTTP history | WebSockets history | Match and replace | Proxy settings
(gear). Settings include listeners, interception rules, WebSockets, response modification, TLS pass
through, HTTP/2, upstream, SOCKS, CA. [SRC-51467 `Zx5h` sub-tab keys; component names
`proxyForwardRequestButton`, `proxyDropRequestButton`, `proxyIntercept...`, `proxyHttpShow*Checkbox`
(45 `proxy*` components); `Zcfq` match&replace].
[LIVE-52685]: `qa/parity-live-2026-12-07/README.md` did **not** drive Proxy match&replace end to end.

| Feature | Burp | WebProbe status | WebProbe evidence | Gap / suggested slice |
|---|---|---|---|---|
| Intercept tab, request hold | Yes | FULL (H) | `app/src/ui/proxy.rs:257-556`; `app/core/src/net/intercept.rs` | Forward/Drop split-button menus not implemented (single buttons) |
| Forward / Drop | Yes (split buttons) | PARTIAL (M) | `proxy_intercept` has Forward and Drop; no split-menu actions | Slice: split-button menus (Forward with edit / Drop all, etc.) |
| Response interception | Yes | FULL (H) | `app/src/proxy_settings.rs:402` response rules; `net/intercept.rs` handles responses; GUI verified 2026-11-17 per SOURCE-PARITY ledger | Re-verify at tip |
| Intercept rules table (client request / server response) | Yes | FULL (H) | `app/src/proxy_settings.rs` `intercept_rules_table`; rules matched in `app/support/src/intercept_rules.rs` | Rule fields vs Burp (file extension, in-scope, etc.) not fully diffed |
| HTTP history | Yes | FULL (H) | `app/src/ui/history.rs:462-480`: 18 columns incl. Params, Edited, Extension, Title, Notes, TLS, IP, Cookies, Time, Listener port, Diff count | Burp's exact column set differs; WebProbe is a superset |
| History filter / search | Yes | FULL (H) | `app/src/history_filter.rs`; `app/src/ui/history.rs:400+` | Regex/case/negative, MIME/status filters exist in filter model |
| History annotations (highlight, notes) | Yes | FULL (H) | `app/src/ui/history.rs:189-204`, context menu | — |
| WebSockets history | Yes | FULL (H) | `app/src/repeater_ops.rs:2315` (`ws_history_view`); `app/core/src/ws_history.rs`; filter bar | Verify columns against live |
| Intercept WS messages (both directions, in-scope only) | Yes | FULL (H) | `app/src/ui/proxy.rs:118-156` three switches; `app/core/src/net/ws.rs` | — |
| Match and replace, 7 scopes, regex, CL restamp | Yes | FULL (H) | `app/support/src/rules.rs:78-140` (7 scopes), `:205-225` CL restamp; two tables in Proxy options | Global (Suite-level) M&R rules? See 2.14 |
| WS match and replace | Yes | FULL (H) | `app/src/proxy_settings.rs` `ws_match_replace` | Rules scopes for WS are narrower; verify |
| Proxy listeners table (Running/Interface/Invisible/Redirect/Certificate/TLS/HTTP2) | Yes | PARTIAL (H) | `app/src/proxy_settings.rs:31-260`: 7 columns, Add/Edit/Remove, redirect | "Invisible" is plain-HTTP only (no invisible TLS); Certificate is always per-host; TLS protocols always Default |
| Multiple listeners | Yes | FULL (H) | listeners are a list with per-port redirects, `shared.listener_redirects` | Verify per-listener config persistence |
| CA import/export/regenerate | Yes | PARTIAL (H) | `app/src/proxy_settings.rs:281-400` export CA; per-host certs | Import of existing CA / regenerate not evident; CA private key is memory-only (documented difference) |
| TLS pass through | Yes | FULL (H) | `app/src/proxy_settings.rs:452-470`; `tls_bypass` in `Shared` | — |
| Upstream proxy (HTTP/SOCKS5, auth) | Yes | FULL (H) | `app/src/tools.rs:88-255`; `app/core/src/upstream.rs` | SOCKS5 as a *listener* is N/A (Burp upstream only) |
| Response modification | Yes | FULL (H) | `app/src/proxy_settings.rs:402` | Unpack/compress toggles verified in `qa/comparer-2026-12-07` |
| Streaming responses | Yes | FULL (H) | `app/core/src/streaming.rs`; options in proxy settings | R-06 done |
| HTTP/2 listener support | Yes [SRC-51467 string "This setting enables use of the HTTP/2 protocol by the listener."] | FULL (H) | `app/core/src/h2_server.rs` (browser side) + `app/core/src/h2.rs` (upstream); per-listener HTTP/2 column `proxy_settings.rs` | Kettled HTTP/2 requests (Burp string "This request contains a kettled HTTP/2 request.") not modelled |
| HTTP/2 browser→proxy | Yes | FULL (H) | `app/core/src/h2_server.rs:1-35` (R-05) | Contradicts the 2026-11-18 review which said "no HTTP/2 browser-side" |
| Proxy settings in-tab vs separate window | Burp opens Settings > Tools > Proxy | DIVERGENT (H) | `app/src/ui/proxy.rs:225-229`: gear opens the Settings window | #605 says this is a known divergence |
| Pipelining | Burp supports HTTP/1 pipelining | PARTIAL (H) | `app/core/src/net/engine.rs:426-430` reads pipelined requests under strict framing | No pipelined *responses* / explicit pipelining option found |
| WebSocket upgrades (plain + TLS) | Yes | FULL (H) | `app/core/src/net/ws.rs` (1110 lines), `relay_ws_tls` | Max frame 16 MiB; larger frames relayed raw |
| Proxy history persistence across project save | Yes | FULL (H) | `app/core/src/project.rs`, disk-backed body store `app/support/src/body.rs` | — |
| Proxy WebSocket send/close from extensions | Yes (Montoya) | MISSING (H) | `burp.api.montoya.proxy.websocket.ProxyWebSocket` has `sendText/sendBinary/close`; sidecar registers only message handlers | See Montoya section |
| Intercept "Open browser" | Yes | FULL (H) | `app/src/ui/proxy.rs` Open browser; `app/src/tools.rs:1813` `launch_preconfigured_browser` | Browser is an external Chromium, not embedded |

Proxy is the most complete tool. Its remaining gaps are UI placement (settings window), a few
listener column semantics, kettled h2, and the WS send/close API.

### 2.4 Intruder

Burp Intruder: Positions | Payloads (attack types; payload types; payload processing; resource pool;
settings), results table with Grep match/extract/payloads. [SRC-51467 `Zija` "Payloads", `Zr7k`
"Positions", `Zg3a` payload enum (19 constants), component names `intruderAttackFrameTabBar`,
`intruderResourcePoolTab`, `intruderSettingsTab`, `intruderTargetField`, `intruderPayloadPositionsEditor`,
`intruderProgressLabel`, `intruderCaptureFilter...`].

| Feature | Burp | WebProbe status | WebProbe evidence | Gap / suggested slice |
|---|---|---|---|---|
| Positions: Auto § / Add § / Clear § | Yes | FULL (H) | `app/src/ui/intruder_tab.rs` (`Auto §`, `Add §`, `Clear §` at positions UI); `app/core/src/intruder.rs:68-406` (`parse_markers`, `auto_mark`, `add_marker`) | Placement heuristics vs Burp's insertion points could differ |
| Attack types Sniper/Battering ram/Pitchfork/Cluster bomb | Yes [SRC-51467 `Zg3a`, runtime `Zgu5`] | FULL (H) | `app/core/src/intruder.rs:21-49` labels match Burp's runtime strings; counting `:191`, request generation `:212-287`, runtime `:1592+` | — |
| Payload types | 19 in Burp [SRC-51467 `Zg3a`] | FULL (H) | `app/core/src/intruder.rs:424-560` has 19 `PayloadSource` variants covering every `Zg3a` constant | Per-type option parity (e.g. bit-flipper fields) not each verified |
| Payload lists (predefined) | Yes (Burp ships lists) | PARTIAL (H) | `app/src/ui/intruder_tab.rs` looks for payload lists and shows "No payload lists found" when Burp's resources are unavailable | Slice: bundle/point at Burp's `PayloadStrings` resource (present in live jar) |
| Payload processing | Yes | FULL (H) | `app/core/src/intruder.rs:2165-2210` 16 processors; UI `intruder_ui.rs`; extension processor |
| Grep - Match | Yes | FULL (H) | `app/src/intruder_ui.rs:701-751` |
| Grep - Extract | Yes [SRC-51467 `Zh5c`] | FULL (H) | `app/src/intruder_ui.rs:75-105, 753-820`; `intruder_run.rs` unescape/body offset |
| Grep - Payloads | Yes | FULL (H) | `app/src/intruder_ui.rs:828-840` |
| Recursive grep payload type | Yes | FULL (H) | `PayloadSource::RecursiveGrep` `intruder.rs:495`; runner feeds extracts `:2043` |
| Copy other payload | Yes | FULL (H) | `PayloadSource::CopyOtherPayload` `intruder.rs:524` |
| Resource pool (concurrency, delay, increments, random) | Yes | FULL (H) | `app/src/intruder_ui.rs:658-696`; `intruder_run.rs:221+`, `throttle_delay_ms` |
| Settings: redirect, retries, store requests/responses, update CL | Yes | PARTIAL (H) | `AttackSettings` = pool/retry/grep/encoding (`intruder_run.rs:221-260`); CL restamped `:1042-1054`; retry is effectively one attempt by design (`send_with_retry` no-ops) |
| Capture filter (status codes, hide) | Yes [SRC-51467 `intruderCaptureFilter...`] | PARTIAL (M) | `app/src/intruder_ui.rs` results window has filtering; exact capture-filter dialog parity unverified | Slice: capture filter dialog with 2xx/3xx/4xx/5xx toggles as Burp names them |
| Results table / sort / columns / CSV export | Yes | FULL (H) | `app/src/intruder_ui.rs:29-52` (`order`, `csv_path`), `results_window:910` |
| Send row to Repeater | Yes | FULL (H) | `app/src/intruder_ui.rs:883` |
| Save/restore attack | Yes | UNVERIFIED (M) | not found in the quick pass | Check project persistence of attacks |
| Extension payload generator | Yes | PARTIAL (H) | `PayloadSource::Extension`; docs/MONTOYA-COVERAGE says the generator sees the first position's base value for every position | Fix base-value plumbing per position |

Intruder is close to full in mechanics. The main real gaps are predefined lists, the extension
generator's base value, and some settings/capture-filter surface.

### 2.5 Repeater

Burp's Repeater panels [SRC-51467 UI_BACKEND_MAP §3, `Zcu0`, `Zfw1`, `Zfw8`, `Zg6w`; component names
`repeaterSendButton`, `repeaterCancelButton`, `repeaterTargetLabel`, `repeaterProtocolLabel`,
`repeaterStatusLabel`, `repeaterExploreButton`, `repeaterWebSocketHistoryTable`]:

| Control / panel | Burp | WebProbe | WebProbe evidence | Status / gap |
|---|---|---|---|---|
| Tab strip with numbered tabs, close ×, + | Yes | FULL (H) | `app/src/repeater_ops.rs:1622` `tab_strip`, `:1734` "+" | — |
| Tab context menu: rename, close, duplicate, close others/left/right, reopen | Yes | FULL (H) | `app/src/repeater_ops.rs:1536-1580` | Burp also has "Move to group" |
| Tab groups, 15 colours | Yes [SRC-51467 `Zxpb` GROUP_0..14] | FULL (H) | `app/src/repeater_groups.rs:19-30`; dialog `:223` | — |
| Send group: in sequence (single connection), in sequence (separate), in parallel | Yes | FULL (H) | `app/src/repeater_groups.rs:175-195`; `SendGroup::run_sequence`, `run_parallel` | Single-packet attack implemented (`send_group.rs:598`, `h2_group.rs:82`) |
| Send | Yes | FULL (H) | `app/src/ui/repeater.rs:51-60` | — |
| Send split-button options | Yes [SRC-51467 `Zcu0`] | PARTIAL (M) | Send has no split menu; settings gear holds options | No "Send to" / per-send options menu |
| Cancel | Yes | FULL (H) | `app/src/ui/repeater.rs:76-86`; `cancel_repeater_send:571` | — |
| Follow redirection | Yes [SRC-51467 "Follow the redirection in the current response"] | FULL (H) | `app/src/ui/repeater.rs:87-99`; `repeater_ops.rs:1851-1876` | — |
| Target label + Edit target | Yes | FULL (H) | `app/src/ui/repeater.rs:28-47`; target edit in `repeater_ops.rs` | Accepted as host:port / HTTPS checkbox |
| Protocol label / HTTP version switch | Yes [SRC-51467 `Zcu0` strings] | FULL (H) | `app/src/repeater_ops.rs:3709-3745` (`is_http2`, `with_protocol`, `http2_choice`) | Inspector protocol switch also rewrites the request (`app/src/msgpane.rs:1327`) |
| Request history back/forward | Yes | FULL (H) | `app/src/ui/repeater.rs:100-120`; history `RepTab.history`, `hist_pos` | — |
| Request editor Pretty/Raw/Hex | Yes | FULL (H) | `app/src/msgpane.rs` message pane | Editable Hex tab `msgpane.rs:1140` |
| Response Pretty/Raw/Hex/Render | Yes | FULL (H) | `app/src/msgpane.rs:572-654` | Render uses `html2text`, images decoded |
| Inspector | Yes | FULL (H) | `app/src/msgpane.rs:1244-1398` | Read-only in history; editable in Repeater |
| Notes dock | Yes | FULL (H) | `app/src/msgpane.rs:1454-1460` | — |
| Explanations / Custom actions panels | Yes [Burp 52685] | MISSING (M) | only Inspector/Notes labels at `msgpane.rs:1458` | Slice: placeholder panels only (AI-backed in Burp) |
| "Update Content-Length" | Yes [SRC-51467 `Zcu0`] | FULL (H) | `app/src/repeater_ops.rs:1806` checkbox; `app/src/ui/repeater.rs:422` | Applied on send |
| "Process cookies in redirections" | Yes | FULL (H) | `repeater_ops.rs:1809-1815` | — |
| Follow-redirections mode | Yes | FULL (H) | `FollowMode::ALL` in `repeater_ops.rs` | Never / on-site / always / in-scope? (Burp's list includes in-scope, on-site) |
| "Enable HTTP/1 connection reuse" | Yes [SRC-51467 `Zcu0`] | **MISSING (displayed disabled)** (H) | `app/src/menus.rs:219-226` renders it with `add_enabled(false, …)` | Slice: wire to `shared.keep_alive` per tab |
| "Enable HTTP/2 connection reuse" | Yes | **MISSING (displayed disabled)** (H) | same | Slice: h2 pool reuse per tab |
| "Normalize HTTP/1 line endings" | Yes | **MISSING (displayed disabled)** (H) | same | Slice: normalize on send |
| "Enforce protocol choice on cross-domain redirections" | Yes | **MISSING (displayed disabled)** (H) | same | Slice: enforce in redirect handler |
| "Allow HTTP/2 ALPN override" | Yes | FULL (H) | `menus.rs:236` checkbox `h2_alpn_override` | — |
| "Strip Connection header over HTTP/2" | Yes | FULL (H) | `menus.rs:233-235` | — |
| "Streaming response timeout" | Yes | **MISSING (displayed disabled)** (H) | `menus.rs:238` `off(ui, …)` | Slice: read `streaming_response_timeout_millis` |
| "Unpack compressed responses" | Yes | FULL (H) | `codec.rs`; comparer QA 2026-12-07 confirms default unpack | Decompressor edit-in-place tab missing (see 2.12) |
| WebSocket Repeater tab | Yes [SRC-51467 `Zfw1` "New WebSocket tab"] | PARTIAL (H) | `app/src/repeater_ops.rs:2590` `ws_repeater_view`; tabs created from WS history (`:2550`) | No explicit "New WebSocket tab" option; WS history filters `ws_row_visible:1301` |
| WebSocket message send / select next received | Yes [SRC-51467 "Send WebSocket message", "Select next message received"] | PARTIAL (H) | `ws_repeater_view` handles both; `Select next message received` checkbox exists per Burp string? | Verify controls |
| Search bar with highlight counts | Yes | FULL (H) | search in `msgpane`/history filter; `msgpane` search | Verify per-panel |
| Burp AI button | Yes | MISSING (H) | not in Repeater toolbar | Out of scope for now (presence only) |
| Per-tab settings menu | Yes [SRC-51467 `Zcu0`] | PARTIAL (H) | `settings_menu:1799` (Update CL, follow mode, cookies) | Missing reuse/normalize/streaming settings above |

Byte-level note: Repeater preserves the request bytes as edited; `update_content_length` only runs when the toggle is on (`app/src/ui/repeater.rs:422-425`). Response bodies are unpacked for display (`codec.rs`) but the stored history entry keeps the raw bytes.

### 2.6 Collaborator

| Control / panel | Burp [SRC-51467 labels + LIVE-52685 API] | WebProbe | Evidence | Status / gap |
|---|---|---|---|---|
| Onboarding ("Get started") | Yes | FULL (H) | `app/src/collaborator_ui.rs:73-100` | — |
| Generate payload + Copy to clipboard | Yes | FULL (H) | `collaborator_ui.rs:106-120` | Custom-data payloads unsupported (Montoya `CollaboratorPayload.customData`) |
| Include Collaborator server location | Yes | FULL (H) | `collaborator_ui.rs:124`; server() empty when requested bare (MONTOYA-COVERAGE:92) | — |
| Poll now | Yes | FULL (H) | `collaborator_ui.rs:126`; polling `app/core/src/collaborator/polling.rs` | Automatic polling too |
| Interactions table (# Time Type Payload Source IP Comment) | Yes [columns in Burp's table] | FULL (H) | `collaborator_ui.rs:161-166` | No "Interactions export" action found (Burp has it) |
| Interaction details: Request / Response / SMTP conversation tabs | Yes [SRC-51467 `collaboratorHttpInteractionTabbedPane`, `collaboratorDnsInteractionTabbedPane`, `collaboratorSmtpInteractionTabbedPane`] | FULL (H) | `collaborator_ui.rs:210` Request/Response; SMTP conversation rendered | SMTP only from interactsh (no local SMTP listener) |
| DNS interactions | Yes | FULL (H) | `app/core/src/collaborator.rs:406-470` loopback DNS (A/ANY -> 127.0.0.1), port 15353 default | Public DNS not queried by the listener |
| HTTP interactions | Yes | FULL (H) | `collaborator.rs:302+` loopback HTTP capture | Loopback only unless interactsh is configured |
| SMTP interactions | Yes | PARTIAL (H) | `SmtpInteraction` type `collaborator.rs:118`; no SMTP listener | Only via a public interactsh server |
| Private Collaborator server | Yes | PARTIAL (H) | interactsh server + auth token `collaborator_ui.rs:267-313`; `collaborator/polling.rs` | Burp's own Collaborator protocol is not implemented; #610 says never verified against a real server |
| Server settings (host, token, poll interval) | Yes (Project > Collaborator) | FULL (H) | `collaborator_ui.rs:267-313`; settings page also `SettingsPane::Collaborator` | Burp has more server options (poll interval, DNS, per-project server) |

### 2.7 Sequencer

Burp's Sequencer panels [SRC-51467 `Zrdy` "Start live capture", `sequencerCookieRadioButton`,
`sequencerFormFieldRadioButton`, `sequencerCustomLocationRadioButton`, `sequencerConfigureCustomLocationButton`,
`sequencerRequestsTable`; ProjectDefaults `sequencer.token_analysis/token_handling/live_capture`]:

| Control / panel | Burp | WebProbe | Evidence | Status / gap |
|---|---|---|---|---|
| Live capture request list (Remove/Clear) | Yes | FULL (H) | `app/src/tools.rs:323-468` | — |
| Token location: Cookie / Form field / Custom location | Yes | FULL (H) | `tools.rs` token-location radios; `extract_token:255`, `set_cookie_names:300`, `form_field_names:314` | Custom location expression format may differ |
| Start live capture / Stop | Yes | FULL (H) | `tools.rs:476-499`; `start_live_capture:833` | Burp has Pause; WebProbe only Stop |
| Stop after N tokens | Yes | FULL (H) | `tools.rs:501-511`, range 100..20000 | — |
| Auto analyze | Yes | FULL (H) | `tools.rs:512`; refresh every 100 tokens | Burp analyzes at 100-token minimum too |
| Manual load | Yes | FULL (H) | `tools.rs:664-720` paste/load + Analyze now | Burp has "Load" from file; WebProbe reads pasted text (check file load) |
| Analyze now | Yes | FULL (H) | `tools.rs:517,720` | — |
| Token handling settings (URL-safe base64, ...) | Yes [ProjectDefaults token_handling] | PARTIAL (M) | settings sub-tab exists; exact fields unverified | Diff against `ProjectDefaults.json sequencer.token_handling` |
| Bit-level FIPS tests: monobit, poker, runs, long runs | Yes | FULL (H) | `app/support/src/seq_bits.rs:117-167`, analyzed `:168` | 4 tests implemented |
| Spectral, correlation, compression tests | Yes | **MISSING (H)** | `seq_bits.rs:11-13` states they are not implemented | Slice: spectral/correlation/compression |
| Character-level analysis (entropy, effective alphabet, chi-square) | Yes | FULL (H) | `app/support/src/analysis.rs`; `tools.rs:342-349` | Custom formulas documented in MECHANICS |
| Copy / Save tokens | Yes | **MISSING (H)** | not found in `tools.rs` Sequencer section | Slice: Copy tokens / Save tokens |
| Pause capture | Yes | **MISSING (H)** | only Stop | Slice: pause flag in live capture |

### 2.8 Decoder

| Control / panel | Burp [SRC-51467 `decoderTextArea`, `decoderHexRadioButton`, `decoderTextRadioButton`, `decoderDecodeAsCombo`, `decoderEncodeAsCombo`] | WebProbe | Evidence | Status / gap |
|---|---|---|---|---|
| Stage stack (each result opens below) | Yes | FULL (H) | `app/src/ui/decoder.rs:6-72` | — |
| Text / Hex toggle per stage | Yes | FULL (H) | `decoder.rs:28-33` | Hex view is read-only (`:26`) |
| Decode as menu | Yes | FULL (H) | `decoder.rs:37-47` URL, HTML, Base64, ASCII hex, Hex, Octal, Binary, Gzip | Transform set matches `decoder_ops::Op` |
| Encode as menu | Yes | FULL (H) | same list of encode ops | — |
| Hash menu | Yes | FULL (H) | `hash_menu_ops()`; `app/support/src/hash_list.rs` (data-driven, 80+ specs) | Verify exact menu list against live Burp |
| Smart decode | Yes | FULL (H) | `Op::SmartDecode`; `decoder_ops.rs:47` | Heuristic differs from Burp by nature |
| Byte handling | Burp operates on bytes | PARTIAL (H) | `decoder_ops::apply(op, &str)` takes `&str`; binary goes through `String::from_utf8_lossy` in places | Byte-level: non-UTF8 input cannot round-trip exactly. Evidence: signature at `app/support/src/decoder_ops.rs:51` |
| GUI verification | n/a | UNVERIFIED | #605: Encode-as and Hash never driven | Drive and record |

### 2.9 Comparer

| Control / panel | Burp [SRC-51467 labels; LIVE-52685 `qa/comparer-2026-12-07`] | WebProbe | Evidence | Status / gap |
|---|---|---|---|---|
| Two item tables (#, Length, Data) | Yes | FULL (H) | `app/src/ui/views.rs:33-35` columns | WebProbe uses editors + tables |
| Paste / Load / Remove / Clear | Yes | FULL (H) | `views.rs:130-161` | GUI unverified (#605) |
| Compare Words | Yes | FULL (H) | `views.rs:169-190`; `app/support/src/compare.rs:14-16` | GUI unverified |
| Compare Bytes | Yes | FULL (H) | same; `Unit::Bytes` | GUI unverified |
| Compare Characters | **Burp has no such mode** [LIVE-52685] | EXTRA (H) | `Unit::Chars`; `views.rs:169` lists "Characters" | Divergence: WebProbe adds a mode; harmless |
| Results window: next/previous diff, sync views, line wrap | Yes [SRC-51467 `comparerResultsFrom*`] | PARTIAL (H) | `views.rs` results area with diff navigation? only "Sync views" label found | Verify next/prev diff + wrap controls |
| Export comparison | Burp: yes? | PARTIAL (M) | `views.rs:270` Export button (HTML with highlighted differences `:272`) | Burp's export surface unverified |

### 2.10 Logger

| Control / panel | Burp [SRC-51467 `loggerTable`, `loggerCaptureFilterBar`, `loggerRequestResponseViewerPanel`, `loggerViewFilterBar`, `loggerCaptureFilterDialog`] | WebProbe | Evidence | Status / gap |
|---|---|---|---|---|
| Capture filter bar + Logging on/off | Yes | FULL (H) | `app/src/ui/views.rs:511-535`; `app.log_on` toggle | Memory limit shown; Burp's full capture-filter dialog is not replicated |
| Display filter / search | Yes | FULL (H) | `views.rs:520-525` (`app.log_filter`) | Regex/case/negative? see `app/src/history_filter.rs` |
| Table columns # Time Tool Method Host Path Status Length MIME | Yes (Burp's set is different) | PARTIAL (H) | `views.rs:574-583` | No Extension column, no custom columns |
| Custom columns (Bambda) | Yes [SRC-51467 "Add custom column"] | MISSING (M) | not in Logger view; Bambda columns exist only in the Bambda library | Slice: reuse `app/core/src/bambda.rs` `Kind::Column` for Logger |
| Clear log | Yes | FULL (H) | `views.rs:530` | — |
| Request/response viewer | Yes | FULL (H) | `views.rs:1420` `logger_response` helper; panes after the table | — |
| Export | Burp: CSV? | FULL (H) | `views.rs:535-548` Export as CSV | Burp's exact format unverified |
| Montoya Logger API (`logger()` accessor) | Yes [API-52685 `burp.api.montoya.logger`] | MISSING (H) | `MontoyaApi.logger` not registered in `Bridge.api()` (`Bridge.java:71-93`) | Slice: LoggerHttpRequestResponse bridge |
| "Pro version only" / Script error labels | Burp UI strings | N/A | — | Community/Pro distinction |

### 2.11 Organizer

| Control / panel | Burp [SRC-51467 `organizerTable`, `organizerMainPanel`, `organizerAddNotesContextMenuItem`, `organizerDeleteItemContextMenuItem`; labels "New collection", "Copy to...", "Move to...", "Entries export"] | WebProbe | Evidence | Status / gap |
|---|---|---|---|---|
| Collections rail: Inbox + custom collections, New, search | Yes | FULL (H) | `app/src/ui/views.rs:737-900` | — |
| About tab for a custom collection | Yes | FULL (H) | `views.rs` collection header | — |
| Contents table | Yes | FULL (H) | `views.rs:1049-1052` (# Time Item Notes) | Burp has more columns (status, highlight) |
| Add / edit notes | Yes | FULL (H) | `views.rs` notes editor; `app/support/src/organizer.rs` | — |
| Move to / Copy to collection | Yes | FULL (H) | `views.rs:1111-1130` | — |
| Delete item / collection | Yes [SRC-51467 `organizerDeleteItemContextMenuItem`] | FULL (H) | `views.rs:947,1303-1330` | — |
| Highlight colour / status flag | Yes | MISSING (H) | no highlight/status in organizer code (`app/support/src/organizer.rs`) | Slice: status NEW/IN_PROGRESS/DONE + highlight |
| Export collection | Yes [SRC-51467 "Entries export"] | FULL (H) | `views.rs:1384-1401` export text + Copy to clipboard | Burp exports entries; format may differ |
| Request in browser / Send to Comparer | Yes [SRC-51467 organizer strings] | PARTIAL (M) | context menu in Organizer view | Verify both actions |
| Montoya Organizer API | Yes [API-52685] | PARTIAL (H) | `organizer.send/items` ops (`ext_calls.rs:295-317`); `OrganizerItem.status` always NEW (MONTOYA-COVERAGE:24) | Slice: status persistence |
| GUI verification | n/a | UNVERIFIED | #605 collections/Move/Copy/Highlight/Delete/Export never driven | Drive and record |

### 2.12 Extensions

| Control / panel | Burp [SRC-51467 `Zg26` sub-tabs; `Zmx_`/`Zg26` BApp store; `Ze7n` legacy bridge] | WebProbe | Evidence | Status / gap |
|---|---|---|---|---|
| Sub-tabs Installed / BApp Store / APIs / Custom scan checks / Bambda library / Settings | Yes (6) | FULL (H) | `app/src/tools.rs:1919-1972` (all 6) | — |
| Installed table + Add / Remove / Up / Down / enable | Yes | FULL (H) | `tools.rs:2116-2360` | — |
| Details / Output / Errors panes | Yes | FULL (H) | `tools.rs:2354+` | Verify output/error capture |
| Extension's own suite tab | Yes, embedded | PARTIAL (H) | extension UI rendered by `ext_ui_section` `tools.rs:4223`; issue #605: tabs open in a separate JVM-owned window, not embedded | Slice: embed via `registerSuiteTab` panel into WebProbe's tab strip |
| BApp Store | Online catalogue | PARTIAL (H) | local `extensions/catalogue.json` (`tools.rs:1979+`); #605 calls it a 3-item local catalogue | Slice: online BApp catalogue is out of scope unless required |
| Java Montoya extensions | Yes | FULL (H) | sidecar JVM `app/sidecar/*.java`, `app/core/src/ext_host.rs:206+` | Bridge breadth gaps in §3 |
| Legacy `IBurpExtender` extensions | Yes [SRC-51467 `IBurpExtender.java`, `Ze7n`] | **MISSING (H)** | sidecar discovers only `BurpExtension` (`MontoyaBridge.java:169-191`); #606 (Hackvertor, InQL) | Slice: legacy `IBurpExtenderCallbacks` adapter (`Ze7n` shape) |
| Python / Ruby extensions (Jython/JRuby) | Yes | MISSING (H) | only Java/process/Rust paths found | Not planned unless required |
| Process (JSON-lines) extensions | Burp has none | EXTRA (H) | `app/core/src/ext_process.rs`; `docs/extensions.md` | WebProbe-specific |
| Rust in-process extensions | Burp has none | EXTRA (H) | `app/core/src/ext_host.rs` `ProxyHooks` | WebProbe-specific |
| BCheck checks | Yes | FULL (H) | `app/core/src/bcheck/*`; UI `tools.rs:4341` `bcheck_checks`; API `BChecks` partial | Verify BCheck language version (v2-beta) |
| Bambda library | Yes | FULL (H) | `app/src/bambda_ui.rs`; `app/core/src/bambda*.rs`; library file persistence | API `MontoyaApi.bambda()` unsupported (`Bridge.java:71-93`) |
| Custom scan checks | Yes | PARTIAL (H) | sub-tab exists; UI/registration unverified | Verify with a Java scan-check extension |
| Extension settings (Java runtime) | Yes (Burp ships JVM) | PARTIAL (H) | `tools.rs:1967-1971` reports the Montoya jar; JDK must be present (docs/MONTOYA-COVERAGE:8) | Bundle a JVM or document the dependency |
| Extender APIs listing | Yes | FULL (H) | `tools.rs:1947-1952` text | — |

### 2.13 Scanner

| Control / panel | Burp | WebProbe | Evidence | Status / gap |
|---|---|---|---|---|
| Scan launcher: Crawl and audit / Audit selected items | Yes | FULL (H) | `app/src/ui/target.rs:710-717`; `start_url_scan:857` | Credentials / resource pool not in launcher |
| Scan configuration selector + library | Yes [29 built-ins in `resources/BuiltInConfigs`] | FULL (H) | `app/src/settings_dialog.rs:399-646`; `app/core/src/scan_library.rs` (R-11) | Built-ins are read from the user's Burp install, not bundled (`scan_library.rs:1-6`) |
| Scan speed / accuracy | Yes | FULL (H) | `app/src/ui/scanner.rs:190-215` (Fast/Normal/Thorough; min FN/normal/min FP) | Speed affects checks (`scan_budget.rs`) |
| WebProbe extra checks toggle | n/a | EXTRA (H) | `scanner.rs:216-228` | Off = Burp-like behaviour |
| Run active scan on selected request | Yes | FULL (H) | `scanner.rs:240-260` | — |
| Pause / resume / stop | Yes | FULL (H) | task pause/resume/cancel `app/src/tasks.rs`; `scanner.rs` | — |
| Issue table + severity/confidence | Yes | FULL (H) | `scanner.rs:171+`; `app/src/issue_view.rs` | Severity labels match Burp (`scanner.rs:162`) |
| Issue grouping | Yes | FULL (H) | `issue_view.rs:53-54,334` (No grouping / Issue type / Group by) | More grouping keys in Burp? |
| Issue detail: detail / background / remediation / classifications | Yes | FULL (H) | `issue_view.rs:462-501`; knowledge base from `app/report` | References/classifications verified in `report.rs` |
| Mark false positive | Yes | FULL (H) | `issue_view.rs:146-155`; `ScanIssue.false_positive` | 5th dashboard bucket |
| Report selected issues | Yes | FULL (H) | `issue_view.rs:121`; `app/report/src/report.rs` HTML + XML | PDF? Burp can export HTML/XML; check |
| Clear issues | Yes | FULL (H) | `scanner.rs` Clear issues | — |
| Issue definitions browser | Yes [LIVE-52685] | PARTIAL (H) | `issue_view.rs` knows the KB; Target > Issues shows found issues, not definitions | See 2.2 |
| Audit items queue view | Yes | FULL (H) | `app/src/ui/target.rs:580-650` | — |
| Scan comparison | Yes (Burp can compare scans) | MISSING (M) | not found | Slice: compare two issue sets |
| Record an issue manually | Yes | MISSING (M) | not found | Slice: manual issue recorder |
| Custom scan check tester | Yes [SRC-51467 `customScanCheckTester...`] | MISSING (M) | not found | Slice: test a BCheck/Bambda against a request |
| Insertion point categories (all Burp defaults) | Yes [SRC-51467 `Zuq.Zs`] | PARTIAL (H) | `app/core/src/insertion.rs` (Wave 58); open: `MULTIPART_PARAM_ATTR`, moved-parameter points, value-based exclusions | See SOURCE-PARITY:939-942 |
| BCheck checks | Yes | FULL (H) | `app/core/src/bcheck/*` | API BChecks partial |
| Bambda checks | Yes | FULL (H) | `app/core/src/bambda.rs` | API unsupported |
| JS analysis / browser-driven DOM scan | Yes | PARTIAL (H) | `app/core/src/crawl.rs` browser crawl + DOM probe; `scan_checks/dom.rs` (48 DOM issue types) | Depth vs Burp's JS engine unmeasured; #605; R-13 |
| Scanner accuracy | Yes | UNVERIFIED | #609: never measured on a real/deliberately vulnerable app at the current tip | Measure against Juice Shop + lab |

### 2.14 Suite: Settings, project, user options, session, network, browser, palette, CLI, REST, MCP, AI

| Area | Burp | WebProbe | Evidence | Status / gap |
|---|---|---|---|---|
| Settings window: search, All/User/Project pills, tree, page | Yes [SRC-51467 `settingsWindowTree/List/Search...`] | FULL (H) | `app/src/settings_dialog.rs:140-646` | 15 pages vs Burp's ~40 settings sections (see below) |
| Tools settings: Proxy/Intruder/Repeater/Sequencer/Comparer | Yes | PARTIAL (H) | `settings_dialog.rs` pages for all 5 | Each page is a subset of Burp's fields |
| Project settings: Scope/Collaborator/Tasks | Yes | FULL (H) | `SettingsPane::{Scope,Collaborator,Tasks}` | — |
| Sessions settings | Yes | FULL (H) | `SettingsPane::Sessions`; `app/core/src/net/session.rs`, `macros.rs`, `cookie_jar.rs` | — |
| Network settings (upstream, SOCKS, timeouts, DNS) | Yes | FULL (H) | `SettingsPane::Network`; `app/src/tools.rs:88-255`; upstream/SOCKS code | DNS options? `app/core/src/net` + `dns.rs` in support |
| User interface settings (display, hotkeys) | Yes | PARTIAL (H) | `SettingsPane::{Appearance,Hotkeys}`; `app/src/shortcuts.rs` (158 labels) | Theme/fonts/density subset |
| Suite settings (project file, updates, REST API, misc) | Yes | PARTIAL (H) | `SettingsPane::Suite`; `project_controls:3656`; `burp_options_json:3685` | Updates not applicable (no licensing/updates) |
| Extension settings | Yes | PARTIAL (H) | `SettingsPane::Extensions` | Java runtime only |
| Configuration library | Yes | FULL (H) | `SettingsPane::ConfigurationLibrary`; project option snapshots `settings_dialog.rs:327-337` | — |
| Total persisted settings keys | 86 user + 332 project + 58 audit + 35 crawl + 10 live crawl = **521** [API resources live jar] | PARTIAL | WebProbe implements the keys it models (`app/core/src/project.rs`, `burp_config.rs`) | Not all 521 modelled; diff per section is the next slice |
| Project file save/restore | `.burp` file [SRC-51467 `Zb4p.java:23`] | FULL (H) | `app/core/src/project.rs`, `project_files.rs`; `app/src/tools.rs:2857-3656` snapshot/apply/restore | Format is WebProbe's own (JSON?), not Burp's `.burp` container. Check `project_files.rs` |
| Project options / user options JSON export-import | Yes | FULL (H) | `app/src/tools.rs:3685-3800`; `app/core/src/burp_config.rs` | Burp-format JSON; unknown keys preserved (`scan_library.rs` rule) |
| Command palette | Yes [SRC-51467 `Zgw6` "Open command palette", Ctrl+K default] | FULL (H) | `app/src/ui/actions.rs:61`; `app/src/ui/mod.rs:131,373`; `app/src/main.rs:157` | Shortcut default Ctrl+K matches Burp docs |
| Suite search | Yes [SRC-51467 `suiteSearchButton`] | PARTIAL (M) | Search tab and window `app/src/ui/search.rs` + command palette | Burp's global search is a dialog over all tools |
| REST API | Yes [SRC-51467 `Zm1m` net.portswigger.api OpenAPI plugin] | PARTIAL (H) | `app/core/src/rest_api.rs` v0.1: issues + knowledge-base issue definitions | Burp's API has many more resources; auth differs |
| CLI flags / headless | Yes | FULL (H) | `app/src/main.rs:1071-1139` (project-file, config-file, user-config-file, unpause-spider-and-scanner, disable-extensions, temporary-project, data-dir, diagnostics, screenshot); `app/src/bin/webprobe-headless.rs` | Burp has more flags; WebProbe covers the main ones |
| MCP | Burp ships MCP/agentic tooling [SRC-51467 `out/ai_agentic` 818 classes] | PARTIAL/EXTRA (H) | WebProbe has egui-mcp UI automation (`app/src/mcp_hook.rs`, feature `mcp`, off by default) | Different purpose: Burp's MCP exposes Burp tools to AI; WebProbe's drives its UI |
| Burp AI | Yes (AI gateway, chat, explain, Explore, AT agent) | MISSING (H) | `app/src/ui/views.rs:404` placeholder; `app/core/src/ai.rs` is a minimal OpenAI-compatible client for the WebProbe AI pane | Presence/absence only per brief |
| Infiltrator | Yes (Burp Infiltrator) | MISSING (H) | disabled "WebProbe Infiltrator" menu item `app/src/ui/mod.rs:178` | Presence only |
| Discover | Yes in 52685 | PARTIAL (H) | `app/src/ui/target.rs:7` `discover`; #605 cards are external-doc links | Content gap |
| Embedded browser | Yes (Chromium inside Burp) | PARTIAL (H) | External Chromium launched with a profile (`app/src/tools.rs:1813`); `app/core/src/crawl.rs` headless engines | Not embedded; arguably fine, but UI parity differs |
| Licensing / updates / login | Yes | N/A-justified | `burpSuite.version` reports WebProbe 1.0 / COMMUNITY_EDITION (`Bridge.java:119-127`) | Omitted per brief |
| Session handling: rule editor actions table + macros | Yes [SRC-51467 `sessionHandlingRuleEditor*`] | FULL (H) | `app/core/src/net/session.rs:9-18` 8 actions; `app/src/tools.rs:1104` sessions view; `macros.rs` | Extension action receives an empty macro list (MONTOYA-COVERAGE:36) |
| Cookie jar panel | Yes | FULL (H) | `app/src/tools.rs:914` `cookie_jar_panel`; `app/core/src/cookie_jar.rs` | Montoya `cookieJar` partial (cookies/setCookie) |
| Search tool | Yes (dialog) | PARTIAL (H) | Engine `app/engine/src/search.rs` (bytes, worker, cancel, progress); window and tab `app/src/ui/search.rs` `search_view`; agent/API/MCP `history_search` uses the same engine (#1706) | Options (regex, case sensitive, negative match, four locations, in-scope only, tool filter), a virtualized results table with the request/response panes and the send-to menu. Searches Proxy history, Repeater tabs (current message only), Scanner issues and WebSocket messages; Burp also searches Target, Intruder and Sequencer items and has "Dynamic update". Wording and layout not compared against a live Burp |

---

## 3. Montoya API granularity

### Method

API surface: the **live 52685** Montoya sources in `/tmp/burpcls/burp/api/montoya/**/*.java`
(277 types - 218 interfaces, 53 enums, 6 classes - with 1,647 method declarations, including
methods sub-interfaces redeclare from their parents, so counts overstate *unique* methods). Bridge surface: every `.on("<method>")`
registration in `app/sidecar/*.java`, plus generic dispatch in `Api.java`, `Factory.java` and
`Persist.java`.

The "bridged" column is the count of non-default methods registered by name on a chain ending in
that interface. It is an **UNDER-estimate** where an interface is populated by a helper that takes
an `Api.Obj` (`Engine.proxyApi`, `Engine.scannerApi`, `Messages.common`, `Persist.store`,
`Factory.action/wsAction`) and an **OVER-estimate** for methods that are only `default` (defaults run
their own body through `Api.make`'s `invokeDefault`). Corrections for the interfaces that matter are
given after the tables. Static creators (`HttpRequest.httpRequest`, `ByteArray.byteArray`, …) are
counted as methods but served by `Factory.java`'s generic dispatch.

Severity scale for the gap list:
- **BLOCKING** - a common BApp calls it during load or its main workflow.
- **NICHE** - only specialized extensions call it.
- **N/A** - the method is an SPI the extension is supposed to implement, an enum surface, or
  already handled generically.

### 3.1 `MontoyaApi` accessors

| Accessor | Bridged? | Where | Severity if missing |
|---|---|---|---|
| `extension()` | YES | `Bridge.java:72` | — |
| `burpSuite()` | YES | `:73` | — |
| `http()` | YES | `:74` | — |
| `logging()` | YES | `:75` | — |
| `userInterface()` | YES | `:76` | — |
| `proxy()` | YES | `:77` | — |
| `persistence()` | YES | `:78` | — |
| `scope()` | YES | `:79` | — |
| `collaborator()` | YES | `:80` | — |
| `siteMap()` | YES | `:81` | — |
| `repeater()` | YES | `:82` | — |
| `intruder()` | YES | `:83` | — |
| `organizer()` | YES | `:84` | — |
| `comparer()` | YES | `:85` | — |
| `decoder()` | YES | `:86` | — |
| `websockets()` | YES | `:87` | — |
| `ai()` | PARTIAL | `:89` `isEnabled` -> false; `prompt` unsupported | AI-dependent BApps degrade gracefully |
| `scanner()` | PARTIAL | `:90`; `Engine.scannerApi` registers 4 of 9 | BLOCKING for scan-triggering BApps |
| `utilities()` | PARTIAL | `:91`; no `rankingUtils`, `shellUtils` | NICHE |
| `bambda()` | **NO** | absent from `Bridge.api()` | NICHE (Bambda-based filters) |
| `project()` | **NO** | absent | NICHE |

### 3.2 Package summary (live 52685 API vs sidecar registrations)

| Package | Ifaces | Methods | Bridged (exact) | Missing |
|---|---:|---:|---:|---:|
| `burp.api.montoya(root)` | 2 | 24 | 2 | 22 |
| `burp.api.montoya.ai` | 1 | 2 | 1 | 1 |
| `burp.api.montoya.ai.chat` | 4 | 10 | 3 | 7 |
| `burp.api.montoya.bambda` | 2 | 3 | 0 | 3 |
| `burp.api.montoya.burpsuite` | 2 | 10 | 3 | 7 |
| `burp.api.montoya.collaborator` | 12 | 37 | 22 | 15 |
| `burp.api.montoya.comparer` | 1 | 1 | 0 | 1 |
| `burp.api.montoya.core` | 8 | 69 | 35 | 34 |
| `burp.api.montoya.decoder` | 1 | 1 | 0 | 1 |
| `burp.api.montoya.extension` | 2 | 6 | 1 | 5 |
| `burp.api.montoya.http` | 4 | 32 | 7 | 25 |
| `burp.api.montoya.http.execution` | 12 | 50 | 11 | 39 |
| `burp.api.montoya.http.handler` | 6 | 122 | 30 | 92 |
| `burp.api.montoya.http.message` | 4 | 47 | 25 | 22 |
| `burp.api.montoya.http.message.params` | 2 | 12 | 6 | 6 |
| `burp.api.montoya.http.message.requests` | 1 | 73 | 25 | 48 |
| `burp.api.montoya.http.message.responses` | 1 | 51 | 14 | 37 |
| `burp.api.montoya.http.message.responses.analysis` | 4 | 10 | 0 | 10 |
| `burp.api.montoya.http.sessions` | 4 | 11 | 6 | 5 |
| `burp.api.montoya.internal` | 1 | 161 | 54 | 107 |
| `burp.api.montoya.intruder` | 10 | 32 | 18 | 14 |
| `burp.api.montoya.logger` | 2 | 24 | 2 | 22 |
| `burp.api.montoya.logging` | 1 | 11 | 3 | 8 |
| `burp.api.montoya.organizer` | 3 | 7 | 5 | 2 |
| `burp.api.montoya.persistence` | 4 | 116 | 2 | 114 |
| `burp.api.montoya.project` | 1 | 2 | 0 | 2 |
| `burp.api.montoya.proxy` | 5 | 47 | 30 | 17 |
| `burp.api.montoya.proxy.http` | 9 | 152 | 32 | 120 |
| `burp.api.montoya.proxy.websocket` | 10 | 46 | 12 | 34 |
| `burp.api.montoya.repeater` | 3 | 8 | 3 | 5 |
| `burp.api.montoya.scanner` | 9 | 30 | 2 | 28 |
| `burp.api.montoya.scanner.audit` | 2 | 10 | 1 | 9 |
| `burp.api.montoya.scanner.audit.insertionpoint` | 2 | 7 | 2 | 5 |
| `burp.api.montoya.scanner.audit.issues` | 2 | 18 | 10 | 8 |
| `burp.api.montoya.scanner.bchecks` | 2 | 4 | 1 | 3 |
| `burp.api.montoya.scanner.scancheck` | 2 | 6 | 2 | 4 |
| `burp.api.montoya.scope` | 3 | 5 | 1 | 4 |
| `burp.api.montoya.sitemap` | 3 | 11 | 4 | 7 |
| `burp.api.montoya.ui` | 2 | 25 | 6 | 19 |
| `burp.api.montoya.ui.contextmenu` | 9 | 31 | 5 | 26 |
| `burp.api.montoya.ui.editor` | 5 | 38 | 0 | 38 |
| `burp.api.montoya.ui.editor.extension` | 8 | 32 | 2 | 30 |
| `burp.api.montoya.ui.hotkey` | 3 | 6 | 0 | 6 |
| `burp.api.montoya.ui.menu` | 4 | 14 | 4 | 10 |
| `burp.api.montoya.ui.settings` | 5 | 29 | 12 | 17 |
| `burp.api.montoya.ui.swing` | 1 | 3 | 2 | 1 |
| `burp.api.montoya.utilities` | 10 | 70 | 37 | 33 |
| `burp.api.montoya.utilities.json` | 8 | 76 | 12 | 64 |
| `burp.api.montoya.utilities.rank` | 2 | 4 | 1 | 3 |
| `burp.api.montoya.utilities.shell` | 2 | 11 | 3 | 8 |
### 3.3 Corrections for helper-populated interfaces (exact, hand-computed)

These supersede the raw table rows for the same interface. Method sets were read from the live
Montoya sources and checked against `Messages.java`, `Factory.java`, `Persist.java`, `Ui.java`,
`Engine.java` (`proxyApi`, `scannerApi`).

| Interface | Real missing methods (non-default) | Notes / severity |
|---|---|---|
| `HttpRequest` | `http2Request` (static creator), `isInScope`, `withDefaultHeaders`, `withTransformationApplied` | 4 of 48 non-default. `httpRequest`/`httpRequestFromUrl` are served by `Factory.java:62-74`. `isInScope` is BLOCKING for scope-aware BApps |
| `HttpResponse` | `attributes`, `cookie`, `cookieValue`, `cookies`, `inferredMimeType`, `keywordCounts`, `mimeType`, `statedMimeType` | `httpResponse` served by `Factory.java:75`. `attributes`/`keywordCounts` are the analysis API (also `analysis.*` interfaces entirely unbridged) - NICHE but visible in Scanner BApps |
| `HttpService` | `toString` | `httpService` static creators served by `Factory.java:55-61`. LOW |
| `HttpHeader` | `toString` | `httpHeader` served by `Factory.java:44-46`. LOW |
| `HttpRequestResponse` | `contains`, `contentType`, `copyToTempFile`, `withRequestMarkers`, `withResponseMarkers` | NICHE; `requestResponse` served by `Factory.java:77` |
| `ByteArray` | `setBytes` | static creators served by `Factory.java:47-54` |
| `Annotations` | none | static `annotations` served by `Factory.java:79-86` |
| `Proxy` | none | `proxyApi` covers the 8 non-default methods |
| `Intruder` | none | `Engine.java:433` registers generator provider, processor and `sendToIntruder` |
| `Repeater` | none | `Engine.java:329` registers `sendToRepeater` |
| `Scanner` | `bChecks`, `generateReport`, `registerAuditIssueHandler`, `startAudit`, `startCrawl` | 4 of 9 bridged (`scannerApi`). `startAudit`/`startCrawl` are BLOCKING for automated-scan BApps |
| `UserInterface` | `registerHotKeyHandler` | 17 of 18 bridged (`Ui.java`); MONTOYA-COVERAGE.md's "partial" is stale on editors/tabs/settings/menu |
| `Persistence` | none by name | `Persist.java` dispatches `get*/set*/delete*` generically for `PersistedObject` (81) and `Preferences` (24); supported value kinds are the documented set, child objects and lists |
| `MontoyaObjectFactory` | generic fallback | `Factory.java:136-139` handles `*Action`, `persisted*List`, Text/Binary message actions; unknown creators throw |

### 3.4 Per-package and per-interface tables (exact-chain measure)

Counts include inherited methods redeclared by sub-interfaces. Apply §3.3 before citing a row.

| `burp.api.montoya.websocket.extension` | 3 | 10 | 1 | 9 |


### `burp.api.montoya.core`
| Interface | Methods | Bridged | Notable missing (exact-chain measure) |
|---|---:|---:|---|
| Annotations | 12 | 5 | annotations, hasHighlightColor, hasNotes, highlightColor, notes, setHighlightColor, setNotes |
| ByteArray | 37 | 23 | byteArray, byteArrayOfLength, copy, copyToTempFile, countMatches, getByte, getBytes, indexOf, length, setByte, setBytes, subArray… |
| Marker | 3 | 1 | marker, range |
| Range | 4 | 0 | contains, endIndexExclusive, range, startIndexInclusive |
| Registration | 2 | 0 | deregister, isRegistered |
| Task | 2 | 0 | delete, statusMessage |
| ToolSource | 2 | 0 | isFromTool, toolType |
| Version | 7 | 6 | toString |

### `burp.api.montoya.http`
| Interface | Methods | Bridged | Notable missing (exact-chain measure) |
|---|---:|---:|---|
| Http | 13 | 5 | cookieJar, createRequestEngine, createResponseKeywordsAnalyzer, createResponseVariationsAnalyzer, registerHttpHandler, registerSessionHandlingAction, sendRequest, sendRequests |
| HttpService | 8 | 2 | host, httpService, ipAddress, port, secure, toString |
| RequestOptions | 7 | 0 | requestOptions, withConnectionId, withHttpMode, withRedirectionMode, withResponseTimeout, withServerNameIndicator, withUpstreamTLSVerification |
| RequestResponseSelection | 4 | 0 | hasRequestSelection, hasResponseSelection, requestSelection, responseSelection |

### `burp.api.montoya.http.message`
| Interface | Methods | Bridged | Notable missing (exact-chain measure) |
|---|---:|---:|---|
| Cookie | 5 | 5 |  |
| HttpHeader | 6 | 2 | httpHeader, name, toString, value |
| HttpMessage | 15 | 3 | body, bodyOffset, bodyToString, contains, hasHeader, header, headerValue, headers, httpVersion, markers, toByteArray, toString |
| HttpRequestResponse | 21 | 15 | contains, contentType, copyToTempFile, httpRequestResponse, withRequestMarkers, withResponseMarkers |

### `burp.api.montoya.http.message.requests`
| Interface | Methods | Bridged | Notable missing (exact-chain measure) |
|---|---:|---:|---|
| HttpRequest | 73 | 25 | body, bodyOffset, bodyToString, contains, contentType, copyToTempFile, fileExtension, hasHeader, hasParameter, hasParameters, header, headerValue… |

### `burp.api.montoya.http.message.responses`
| Interface | Methods | Bridged | Notable missing (exact-chain measure) |
|---|---:|---:|---|
| HttpResponse | 51 | 14 | attributes, body, bodyOffset, bodyToString, contains, cookie, cookieValue, cookies, copyToTempFile, hasCookie, hasHeader, header… |

### `burp.api.montoya.http.handler`
| Interface | Methods | Bridged | Notable missing (exact-chain measure) |
|---|---:|---:|---|
| HttpHandler | 2 | 0 | handleHttpRequestToBeSent, handleHttpResponseReceived |
| HttpRequestToBeSent | 58 | 15 | annotations, body, bodyOffset, bodyToString, contains, contentType, copyToTempFile, hasHeader, hasParameter, hasParameters, header, headerValue… |
| HttpResponseReceived | 45 | 9 | annotations, attributes, body, bodyOffset, bodyToString, contains, cookie, cookieValue, cookies, hasCookie, hasHeader, header… |
| RequestToBeSentAction | 9 | 4 | annotations, continueWith, drop, request, spoof |
| ResponseReceivedAction | 5 | 2 | annotations, continueWith, response |
| TimingData | 3 | 0 | timeBetweenRequestSentAndEndOfResponse, timeBetweenRequestSentAndStartOfResponse, timeRequestSent |

### `burp.api.montoya.http.execution`
| Interface | Methods | Bridged | Notable missing (exact-chain measure) |
|---|---:|---:|---|
| CompletionHandler | 1 | 0 | onComplete |
| ExecutionStats | 6 | 0 | completed, elapsed, failed, inFlight, pending, requested |
| RequestEngineOptions | 3 | 0 | requestEngineOptions, withName, withResourcePool |
| RequestExecution | 4 | 1 | lifetime, queue, stats |
| RequestExecutionEngine | 10 | 8 | queue, sendAll |
| RequestExecutionLifetime | 6 | 0 | awaitCompletion, cancel, finished, onComplete, pause, resume |
| RequestExecutionResult | 3 | 0 | cancelled, results, stats |
| RequestResult | 3 | 0 | label, requestResponse, status |
| RequestSource | 3 | 1 | from, next |
| ResourcePool | 6 | 0 | defaultResourcePool, existingResourcePool, resourcePool, withConcurrentRequestLimit, withMaxRetries, withThrottle |
| ResponseHandler | 1 | 0 | onResponse |
| SourcedRequest | 4 | 1 | label, request, sourcedRequest |

### `burp.api.montoya.proxy`
| Interface | Methods | Bridged | Notable missing (exact-chain measure) |
|---|---:|---:|---|
| Proxy | 10 | 2 | disableIntercept, enableIntercept, history, isInterceptEnabled, registerRequestHandler, registerResponseHandler, registerWebSocketCreationHandler, webSocketHistory |
| ProxyHistoryFilter | 1 | 0 | matches |
| ProxyHttpRequestResponse | 24 | 22 | mimeType, timingData |
| ProxyWebSocketHistoryFilter | 1 | 0 | matches |
| ProxyWebSocketMessage | 11 | 6 | contains, editedPayload, listenerPort, upgradeRequest, webSocketId |

### `burp.api.montoya.proxy.http`
| Interface | Methods | Bridged | Notable missing (exact-chain measure) |
|---|---:|---:|---|
| InterceptedHttpMessage | 4 | 0 | destinationIpAddress, listenerInterface, messageId, sourceIpAddress |
| InterceptedRequest | 60 | 15 | annotations, body, bodyOffset, bodyToString, contains, contentType, copyToTempFile, destinationIpAddress, hasHeader, hasParameter, hasParameters, header… |
| InterceptedResponse | 48 | 9 | annotations, attributes, body, bodyOffset, bodyToString, contains, cookie, cookieValue, cookies, destinationIpAddress, hasCookie, hasHeader… |
| ProxyRequestHandler | 2 | 0 | handleRequestReceived, handleRequestToBeSent |
| ProxyRequestReceivedAction | 11 | 3 | action, annotations, continueWith, doNotIntercept, drop, intercept, proxyRequestReceivedAction, request |
| ProxyRequestToBeSentAction | 7 | 1 | action, annotations, continueWith, drop, proxyRequestToBeSentAction, request |
| ProxyResponseHandler | 2 | 0 | handleResponseReceived, handleResponseToBeSent |
| ProxyResponseReceivedAction | 11 | 3 | action, annotations, continueWith, doNotIntercept, drop, intercept, proxyResponseReceivedAction, response |
| ProxyResponseToBeSentAction | 7 | 1 | action, annotations, continueWith, drop, proxyResponseToReturnAction, response |

### `burp.api.montoya.proxy.websocket`
| Interface | Methods | Bridged | Notable missing (exact-chain measure) |
|---|---:|---:|---|
| BinaryMessageReceivedAction | 9 | 3 | action, continueWith, doNotIntercept, drop, intercept, payload |
| BinaryMessageToBeSentAction | 5 | 1 | action, continueWith, drop, payload |
| InterceptedBinaryMessage | 3 | 0 | annotations, direction, payload |
| InterceptedTextMessage | 3 | 0 | annotations, direction, payload |
| ProxyMessageHandler | 5 | 1 | handleBinaryMessageReceived, handleBinaryMessageToBeSent, handleTextMessageReceived, handleTextMessageToBeSent |
| ProxyWebSocket | 4 | 1 | close, sendBinaryMessage, sendTextMessage |
| ProxyWebSocketCreation | 2 | 2 |  |
| ProxyWebSocketCreationHandler | 1 | 0 | handleWebSocketCreation |
| TextMessageReceivedAction | 9 | 3 | action, continueWith, doNotIntercept, drop, intercept, payload |
| TextMessageToBeSentAction | 5 | 1 | action, continueWith, drop, payload |

### `burp.api.montoya.scanner`
| Interface | Methods | Bridged | Notable missing (exact-chain measure) |
|---|---:|---:|---|
| AuditConfiguration | 1 | 0 | auditConfiguration |
| AuditResult | 3 | 2 | auditResult |
| Crawl | 4 | 0 | delete, errorCount, requestCount, statusMessage |
| CrawlAndAudit | 4 | 0 | delete, errorCount, requestCount, statusMessage |
| CrawlConfiguration | 2 | 0 | crawlConfiguration, seedUrls |
| ScanCheck | 3 | 0 | activeAudit, consolidateIssues, passiveAudit |
| ScanConfiguration | 0 | 0 |  |
| ScanTask | 4 | 0 | delete, errorCount, requestCount, statusMessage |
| Scanner | 9 | 0 | bChecks, generateReport, registerActiveScanCheck, registerAuditIssueHandler, registerInsertionPointProvider, registerPassiveScanCheck, registerScanCheck, startAudit, startCrawl |

### `burp.api.montoya.scanner.audit`
| Interface | Methods | Bridged | Notable missing (exact-chain measure) |
|---|---:|---:|---|
| Audit | 9 | 1 | addRequest, addRequestResponse, delete, errorCount, insertionPointCount, issues, requestCount, statusMessage |
| AuditIssueHandler | 1 | 0 | handleNewAuditIssue |

### `burp.api.montoya.scanner.audit.insertionpoint`
| Interface | Methods | Bridged | Notable missing (exact-chain measure) |
|---|---:|---:|---|
| AuditInsertionPoint | 6 | 2 | auditInsertionPoint, baseValue, buildHttpRequestWithPayload, name |
| AuditInsertionPointProvider | 1 | 0 | provideInsertionPoints |

### `burp.api.montoya.scanner.audit.issues`
| Interface | Methods | Bridged | Notable missing (exact-chain measure) |
|---|---:|---:|---|
| AuditIssue | 12 | 10 | auditIssue, definition |
| AuditIssueDefinition | 6 | 0 | auditIssueDefinition, background, name, remediation, typeIndex, typicalSeverity |

### `burp.api.montoya.scanner.scancheck`
| Interface | Methods | Bridged | Notable missing (exact-chain measure) |
|---|---:|---:|---|
| ActiveScanCheck | 3 | 1 | checkName, doCheck |
| PassiveScanCheck | 3 | 1 | checkName, doCheck |

### `burp.api.montoya.intruder`
| Interface | Methods | Bridged | Notable missing (exact-chain measure) |
|---|---:|---:|---|
| AttackConfiguration | 2 | 2 |  |
| GeneratedPayload | 4 | 2 | end, payload |
| HttpRequestTemplate | 6 | 5 | httpRequestTemplate |
| Intruder | 6 | 3 | registerPayloadGeneratorProvider, registerPayloadProcessor, sendToIntruder |
| IntruderInsertionPoint | 1 | 1 |  |
| PayloadData | 3 | 3 |  |
| PayloadGenerator | 1 | 0 | generatePayloadFor |
| PayloadGeneratorProvider | 2 | 0 | displayName, providePayloadGenerator |
| PayloadProcessingResult | 5 | 2 | payloadProcessingResult, skipPayload, usePayload |
| PayloadProcessor | 2 | 0 | displayName, processPayload |

### `burp.api.montoya.repeater`
| Interface | Methods | Bridged | Notable missing (exact-chain measure) |
|---|---:|---:|---|
| EditorPane | 4 | 2 | replace, set |
| HttpEditor | 2 | 0 | requestPane, responsePane |
| Repeater | 2 | 1 | sendToRepeater |

### `burp.api.montoya.collaborator`
| Interface | Methods | Bridged | Notable missing (exact-chain measure) |
|---|---:|---:|---|
| Collaborator | 3 | 0 | createClient, defaultPayloadGenerator, restoreClient |
| CollaboratorClient | 6 | 2 | generatePayload, getAllInteractions, getInteractions, server |
| CollaboratorPayload | 4 | 3 | toString |
| CollaboratorPayloadGenerator | 1 | 0 | generatePayload |
| CollaboratorServer | 2 | 2 |  |
| DnsDetails | 2 | 2 |  |
| HttpDetails | 2 | 2 |  |
| Interaction | 9 | 9 |  |
| InteractionFilter | 3 | 0 | interactionIdFilter, interactionPayloadFilter, matches |
| InteractionId | 1 | 0 | toString |
| SecretKey | 2 | 0 | secretKey, toString |
| SmtpDetails | 2 | 2 |  |

### `burp.api.montoya.ui`
| Interface | Methods | Bridged | Notable missing (exact-chain measure) |
|---|---:|---:|---|
| Selection | 5 | 4 | selection |
| UserInterface | 20 | 2 | applyThemeToComponent, createHttpRequestEditor, createHttpResponseEditor, createRawEditor, createWebSocketMessageEditor, currentDisplayFont, currentEditorFont, currentTheme, menuBar, openSettingsWindow, registerContextMenuItemsProvider, registerHotKeyHandler… |

### `burp.api.montoya.ui.contextmenu`
| Interface | Methods | Bridged | Notable missing (exact-chain measure) |
|---|---:|---:|---|
| AuditIssueContextMenuEvent | 1 | 0 | selectedIssues |
| ComponentEvent | 1 | 0 | inputEvent |
| ContextMenuEvent | 3 | 0 | messageEditorRequestResponse, selectedIssues, selectedRequestResponses |
| ContextMenuItemsProvider | 6 | 5 | emptyList |
| InvocationSource | 2 | 0 | invocationType, isFrom |
| MessageEditorHttpRequestResponse | 6 | 0 | caretPosition, requestResponse, selectionContext, selectionOffsets, setRequest, setResponse |
| WebSocketContextMenuEvent | 2 | 0 | messageEditorWebSocket, selectedWebSocketMessages |
| WebSocketEditorEvent | 6 | 0 | caretPosition, getContents, isReadOnly, selectionOffsets, setContents, webSocketMessage |
| WebSocketMessage | 4 | 0 | annotations, direction, payload, upgradeRequest |

### `burp.api.montoya.ui.editor`
| Interface | Methods | Bridged | Notable missing (exact-chain measure) |
|---|---:|---:|---|
| Editor | 6 | 0 | caretPosition, isModified, selection, setCaretPosition, setSearchExpression, uiComponent |
| HttpRequestEditor | 8 | 0 | caretPosition, getRequest, isModified, selection, setCaretPosition, setRequest, setSearchExpression, uiComponent |
| HttpResponseEditor | 8 | 0 | caretPosition, getResponse, isModified, selection, setCaretPosition, setResponse, setSearchExpression, uiComponent |
| RawEditor | 9 | 0 | caretPosition, getContents, isModified, selection, setCaretPosition, setContents, setEditable, setSearchExpression, uiComponent |
| WebSocketMessageEditor | 7 | 0 | caretPosition, getContents, isModified, selection, setContents, setSearchExpression, uiComponent |

### `burp.api.montoya.ui.editor.extension`
| Interface | Methods | Bridged | Notable missing (exact-chain measure) |
|---|---:|---:|---|
| EditorCreationContext | 2 | 2 |  |
| ExtensionProvidedEditor | 6 | 0 | caption, isEnabledFor, isModified, selectedData, setRequestResponse, uiComponent |
| ExtensionProvidedHttpRequestEditor | 7 | 0 | caption, getRequest, isEnabledFor, isModified, selectedData, setRequestResponse, uiComponent |
| ExtensionProvidedHttpResponseEditor | 7 | 0 | caption, getResponse, isEnabledFor, isModified, selectedData, setRequestResponse, uiComponent |
| ExtensionProvidedWebSocketMessageEditor | 7 | 0 | caption, getMessage, isEnabledFor, isModified, selectedData, setMessage, uiComponent |
| HttpRequestEditorProvider | 1 | 0 | provideHttpRequestEditor |
| HttpResponseEditorProvider | 1 | 0 | provideHttpResponseEditor |
| WebSocketMessageEditorProvider | 1 | 0 | provideMessageEditor |

### `burp.api.montoya.ui.settings`
| Interface | Methods | Bridged | Notable missing (exact-chain measure) |
|---|---:|---:|---|
| SettingData | 3 | 0 | getBoolean, getInteger, getString |
| SettingsPanel | 3 | 1 | emptySet, uiComponent |
| SettingsPanelBuilder | 9 | 1 | build, settingsPanel, withDescription, withKeywords, withPersistence, withSetting, withSettings, withTitle |
| SettingsPanelSetting | 14 | 10 | booleanSetting, integerSetting, listSetting, stringSetting |
| SettingsPanelWithData | 0 | 0 |  |

### `burp.api.montoya.utilities`
| Interface | Methods | Bridged | Notable missing (exact-chain measure) |
|---|---:|---:|---|
| Base64Utils | 6 | 3 | decode, encode, encodeToString |
| ByteUtils | 12 | 10 | countMatches, indexOf |
| CompressionUtils | 2 | 0 | compress, decompress |
| CryptoUtils | 1 | 0 | generateDigest |
| HtmlUtils | 3 | 1 | decode, encode |
| NumberUtils | 19 | 3 | convertBinary, convertBinaryToDecimal, convertBinaryToHex, convertBinaryToOctal, convertDecimal, convertDecimalToBinary, convertDecimalToHex, convertDecimalToOctal, convertHex, convertHexToBinary, convertHexToDecimal, convertHexToOctal… |
| RandomUtils | 8 | 5 | CharacterSet, PRINTABLE, randomString |
| StringUtils | 2 | 0 | convertAsciiToHexString, convertHexStringToAscii |
| URLUtils | 5 | 5 |  |
| Utilities | 12 | 10 | rankingUtils, shellUtils |

### `burp.api.montoya.utilities.json`
| Interface | Methods | Bridged | Notable missing (exact-chain measure) |
|---|---:|---:|---|
| JsonArrayNode | 18 | 4 | add, addBoolean, addNumber, addString, asList, get, getBoolean, getDouble, getLong, getNumber, getString, getValue… |
| JsonBooleanNode | 2 | 0 | getValue, jsonBooleanNode |
| JsonNode | 16 | 0 | asArray, asBoolean, asDouble, asLong, asNumber, asObject, asString, getValue, isArray, isBoolean, isNull, isNumber… |
| JsonNullNode | 2 | 0 | getValue, jsonNullNode |
| JsonNumberNode | 4 | 2 | getValue, jsonNumberNode |
| JsonObjectNode | 23 | 3 | asMap, get, getBoolean, getDouble, getLong, getNumber, getString, getValue, has, hasArray, hasBoolean, hasNumber… |
| JsonStringNode | 2 | 0 | getValue, jsonStringNode |
| JsonUtils | 9 | 3 | isValidJson, read, readBoolean, readDouble, readLong, readString |

### `burp.api.montoya.persistence`
| Interface | Methods | Bridged | Notable missing (exact-chain measure) |
|---|---:|---:|---|
| PersistedList | 9 | 0 | persistedBooleanList, persistedByteArrayList, persistedHttpRequestList, persistedHttpRequestResponseList, persistedHttpResponseList, persistedIntegerList, persistedLongList, persistedShortList, persistedStringList |
| PersistedObject | 81 | 0 | booleanKeys, booleanListKeys, byteArrayKeys, byteArrayListKeys, byteKeys, childObjectKeys, deleteBoolean, deleteBooleanList, deleteByte, deleteByteArray, deleteByteArrayList, deleteChildObject… |
| Persistence | 2 | 2 |  |
| Preferences | 24 | 0 | booleanKeys, byteKeys, deleteBoolean, deleteByte, deleteInteger, deleteLong, deleteShort, deleteString, getBoolean, getByte, getInteger, getLong… |

### `burp.api.montoya.extension`
| Interface | Methods | Bridged | Notable missing (exact-chain measure) |
|---|---:|---:|---|
| Extension | 5 | 1 | filename, isBapp, setName, unload |
| ExtensionUnloadingHandler | 1 | 0 | extensionUnloaded |

### `burp.api.montoya.burpsuite`
| Interface | Methods | Bridged | Notable missing (exact-chain measure) |
|---|---:|---:|---|
| BurpSuite | 8 | 3 | exportProjectOptionsAsJson, exportUserOptionsAsJson, importProjectOptionsFromJson, importUserOptionsFromJson, shutdown |
| TaskExecutionEngine | 2 | 0 | getState, setState |

### `burp.api.montoya.project`
| Interface | Methods | Bridged | Notable missing (exact-chain measure) |
|---|---:|---:|---|
| Project | 2 | 0 | id, name |

### `burp.api.montoya.bambda`
| Interface | Methods | Bridged | Notable missing (exact-chain measure) |
|---|---:|---:|---|
| Bambda | 1 | 0 | importBambda |
| BambdaImportResult | 2 | 0 | importErrors, status |

### `burp.api.montoya.ai`
| Interface | Methods | Bridged | Notable missing (exact-chain measure) |
|---|---:|---:|---|
| Ai | 2 | 1 | prompt |

### `burp.api.montoya.ai.chat`
| Interface | Methods | Bridged | Notable missing (exact-chain measure) |
|---|---:|---:|---|
| Message | 3 | 0 | assistantMessage, systemMessage, userMessage |
| Prompt | 4 | 3 | execute |
| PromptOptions | 2 | 0 | promptOptions, withTemperature |
| PromptResponse | 1 | 0 | content |

### `burp.api.montoya.websocket`
| Interface | Methods | Bridged | Notable missing (exact-chain measure) |
|---|---:|---:|---|
| BinaryMessage | 2 | 0 | direction, payload |
| BinaryMessageAction | 6 | 1 | action, binaryMessageAction, continueWith, drop, payload |
| MessageHandler | 3 | 1 | handleBinaryMessage, handleTextMessage |
| TextMessage | 2 | 0 | direction, payload |
| TextMessageAction | 6 | 1 | action, continueWith, drop, payload, textMessageAction |
| WebSocket | 4 | 1 | close, sendBinaryMessage, sendTextMessage |
| WebSocketCreated | 3 | 3 |  |
| WebSocketCreatedHandler | 1 | 0 | handleWebSocketCreated |
| WebSockets | 3 | 2 | createWebSocket |

### `burp.api.montoya.websocket.extension`
| Interface | Methods | Bridged | Notable missing (exact-chain measure) |
|---|---:|---:|---|
| ExtensionWebSocket | 4 | 0 | close, registerMessageHandler, sendBinaryMessage, sendTextMessage |
| ExtensionWebSocketCreation | 3 | 0 | status, upgradeResponse, webSocket |
| ExtensionWebSocketMessageHandler | 3 | 1 | binaryMessageReceived, textMessageReceived |

---

## 4. Scanner check inventory

### 4.1 Burp's issue type catalogue

Source: `resources/KnowledgeBase/Issues/` in the **live 52685** jar, catalogued in
`/root/burp-re/out/scanner_spec/issue_catalog.tsv` (183 rows, each with `typeIndex`, `typeHex`,
name, typical severity, classifications, references and a per-issue JSON/HTML file).
Corroborated in the decompiled tree **[SRC-51467]** by the 183-constant issue enum `Zcot`
(`out/clean/jdt_src/burp/Zcot.java:10`, `implements Zp9h`) and the 7 audit phases `Zefx`
(`Zefx.java:7`).

| Metric | Value |
|---|---|
| Issue types | 183 |
| By typical severity | INFO 68, HIGH 57, LOW 36, MEDIUM 22 |
| DOM-based families | 48 |
| Client-side families | 14 |
| Type-id ranges (`typeHex` prefix) | `00` 174, `01` 5, `08` 2, `09` 2 |
| Example categories | injection, XSS (reflected/stored/DOM), SSRF/OOB, TLS/headers, GraphQL, JWT, cache, CORS, path traversal, file disclosure, generated issues |

Burp's scanner mechanics beyond the catalogue (all **[SRC-51467]**, some names PROBABLE):
insertion-point expansion `Zuq.Zs`, lazy check dispatcher `Zcud`, issue dedup `Zbvp` with a CRC32
signature `Zby4`, audit item state machine `Zq5` (15 states), audit phases `Zefx` (7), BCheck
interpreter (embedded v2-beta grammar; built-in BCheck templates visible in `Zht9`), and the
scanner API facade `Zcps` (implements `Zxg5, Zxzc, Zx5o, Zxdb, Ze0f`). Scan configuration defaults:
`resources/Preferences/AuditDefaults.json` (58 keys), `CrawlDefaults.json` (35),
`LivePassiveCrawlDefaults.json` (10), plus 29 built-in configs in `resources/BuiltInConfigs/`.

### 4.2 WebProbe's check registry

Source **[WP-CODE]**: `app/core/src/scan_checks/interface.rs`.

| Registry | Entries | Notes |
|---|---|---|
| Active point checks (`POINT_CHECKS`) | 27 | OS command, SQL (error/boolean), XSS reflected, SSTI, SSI, PHP/EL injection, XPath, LDAP, SMTP header, path traversal, file path manipulation, open redirect, header injection, XML/XXE (error + OOB), CSS, HPP, form action, link manipulation, JWT attacks, stored echo, input reflected, external interaction |
| Active request/host checks (`REQUEST_CHECKS`) | 49 | 16 DOM families, CORS, TRACE/OPTIONS, robots, TLS cert, OpenAPI, cross-domain policies, Collaborator-everywhere, header manipulation, XXE file read, XML entity expansion, CSRF, PUT, ASP.NET tracing/debugging, GraphQL (introspection/suggestions/content-type/endpoint), spoofable client IP, broken access control, header-dependent responses, backup file, web cache poisoning/deception, React2Shell |
| Passive registry entries | 88 | 61 in `passive_checks.rs`, 25 via `passive_pack`, 2 direct; includes mime/charset, cookies, CORS, CSP, HSTS, frameable, disclosures, JWT weak secret/private key, GraphQL endpoint, OpenAPI, RetireJS, robots, git/env exposure, directory listing |

Issue-name coverage measured by exact string search of every one of Burp's 183 names across
`app/core/src/**/*.rs` (excluding the name list itself):

| Class | Count | Meaning |
|---|---|---|
| Referenced in check code | 149 | The name appears in at least one check/mapping source file. **Not proof the check fires** - some are only in mappings or test fixtures. |
| Test-only reference | 1 | `External service interaction (HTTP)` appears only in `scan/tests.rs`. |
| Never referenced | 33 | No WebProbe code names them. Listed in §4.3. |

The 2026-11-18 review measured **48 of 183** issue types; the current tip references **149**. The
difference is real code added since (GraphQL, JWT, DOM, cache, React2Shell, CORS variants, …), but
"referenced" is weaker than "emitted", so treat 149 as an upper bound and 48 as a stale lower bound.

### 4.3 The 33 issue types with no WebProbe reference

Severity is Burp's typical severity. "Nearest" is the closest existing WebProbe capability, not a
claim of equivalence.

| # | Issue type | Sev | Nearest WebProbe capability | Verdict |
|---|---|---|---|---|
| 1 | SQL injection (second order) | HIGH | `stored.rs` pairing + SQL checks | NEW - no second-order SQL probe |
| 2 | Server-side JavaScript code injection | HIGH | PHP/EL injection only | NEW |
| 3 | Perl code injection | HIGH | PHP injection only | NEW (or excluded if timing-only) |
| 4 | Ruby code injection | HIGH | PHP injection only | NEW |
| 5 | Python code injection | HIGH | PHP injection only | NEW |
| 6 | Unidentified code injection | HIGH | SSTI/EL/PHP | NEW |
| 7 | HTTP request smuggling | HIGH | strict framing `strict_request.rs`, `strict_chunked.rs` (no timing probes) | NEW / policy-excluded (timing) |
| 8 | Client-side desync | MEDIUM | none | NEW / policy-excluded (timing) |
| 9-11 | Client-side SQL injection (DOM / reflected DOM / stored DOM) | HIGH | DOM lane `scan_checks/dom.rs` | NEW - DOM lane lacks SQLi sinks |
| 12-14 | Local file path manipulation (DOM / reflected DOM / stored DOM) | LOW | file path manipulation active check | NEW - DOM lane lacks this family |
| 15 | External service interaction (SMTP) | MEDIUM | SMTP header injection; OOB DNS/HTTP | NEW - OOB SMTP channel missing |
| 16 | SQL statement in request parameter | INFO | SQL error signatures | NEW passive check |
| 17 | Cross-domain POST | INFO | none | NEW |
| 18 | ASP.NET ViewState without MAC enabled | HIGH | ASP.NET tracing/debugging | NEW |
| 19 | Long redirection response | INFO | none | NEW |
| 20-21 | Suspicious input transformation (reflected / stored) | HIGH | BCheck sample in `Zht9` does this | NEW (template exists in Burp's built-in BChecks) |
| 22 | Open redirection (stored) | MEDIUM | reflected + DOM open redirect | NEW - stored variant |
| 23 | Cross-domain Referer leakage | INFO | none | NEW |
| 24 | File upload functionality | INFO | none | NEW passive |
| 25 | Browser cross-site scripting filter disabled | INFO | none | NEW passive |
| 26 | Json Web Key Set disclosed | INFO | JWT checks | NEW - JWKS detection |
| 27 | Base64-encoded data in parameter | INFO | none | NEW passive |
| 28 | Content type incorrectly stated | LOW | "Multiple content types specified" | NEW - distinct check |
| 29 | Hidden HTTP 2 | INFO | h2 client/server | NEW - h2-specific detection |
| 30 | Extension generated issue | INFO | `issue_of` in `ext_host.rs` | PARTIAL by mechanism - extension issues work, name not used |
| 31 | Manually generated issue | INFO | none | NEW - manual issue recorder absent |
| 32 | BCheck generated issue | INFO | BCheck engine | PARTIAL by mechanism - verify name |
| 33 | Bambda generated issue | INFO | Bambda engine | PARTIAL by mechanism - verify name |

### 4.4 Where WebProbe is stronger or different

- **WebProbe extra checks** (`app/src/ui/scanner.rs:216-228`): a toggle for checks Burp does not
  have (passive header/version checks, reflected-DOM canary, stored echo, TRACE echo, OPTIONS
  methods, header reflection). With it off, the scan is intended to behave like Burp's.
- **DOM lane with a real browser runtime** (`crawl.rs` DOM probe + `scan_checks/dom.rs`): Burp also
  does JS analysis; depth is unmeasured on both sides (#609).
- **Web cache poisoning/deception** checks exist as first-class request checks
  (`scan_checks/cache_checks.rs`), matching Burp's issue types by name.
- **GraphQL** checks are extensive (`scan_checks/graphql.rs`, 2,777 lines) including introspection,
  suggestions, content-type validation and endpoint discovery.

### 4.5 Scanner configuration and reporting

| Feature | Burp | WebProbe | Evidence |
|---|---|---|---|
| Scan speed/accuracy | Yes | FULL (H) | `scanner.rs:190-215`; `scan_budget.rs` |
| 29 built-in scan configs | Yes | FULL if a Burp install is present (H) | `scan_library.rs:1-6,245-263` reads `BuiltInConfigs` from the Burp install |
| Issue selection per config | Yes | FULL (H) | `settings_dialog.rs:567` `issues_reported_editor`; `scan_config.rs` |
| Insertion point options | Yes | PARTIAL (H) | `insertion.rs`; open: multipart param attr, moved parameters (`SOURCE-PARITY:939-942`) |
| Crawl limits/optimisation | Yes | FULL (H) | `CrawlDefaults` honoured (`crawl.rs:1-8`) |
| Report: HTML | Yes | FULL (H) | `app/report/src/report.rs:1150` `html_report` |
| Report: XML | Yes | FULL (H) | `report.rs:594` `xml_report` |
| Report: PDF/Markdown | Burp HTML/XML primarily | N/A | `render` at `report.rs:1181` |
| Issue severity/confidence/remediation/references | Yes | FULL (H) | `report.rs` `KbEntry` from the knowledge base; `issue_types.rs:30-60` |
| Issue dedup/consolidation | Yes (`Zbvp`, KEEP_EXISTING/BOTH/NEW) | PARTIAL (H) | `scan/state.rs`/`scan_resolver.rs`; consolidation actions modelled? | 
| Scan comparison | Yes | MISSING | not found |

---

## 5. Mechanics and byte-level comparison

### 5.1 Message pipeline order in WebProbe (as implemented)

From `app/sidecar/MontoyaBridge.java:45-49` and `app/core/src/ext_host.rs`:

```
request : proxy received handlers -> proxy to-be-sent handlers -> HTTP handlers to-be-sent
response: HTTP handlers received -> proxy received handlers -> proxy to-be-sent handlers
```

WebProbe's own processing (session rules, match & replace, extension hooks) runs before the
message is recorded; `SOURCE-PARITY-2026-11-15.md:185-194` states extensions run **after** session
rules and match/replace, and the sidecar sees every proxied message at all three proxy sites
(HTTP, plain WS handshake, TLS WS handshake). Burp's internal order is not proven from the
decompiled tree in this pass - the classes that would settle it are the proxy pipeline in
`Zcur`/`Za2u` **[SRC-51467]**, and I did not trace them fully. **UNVERIFIED** for Burp.
What would settle it: a runtime test with one session rule, one M&R rule and one extension each
annotating a header, observing the final order.

### 5.2 Byte-level diff checklist

Legend: **PRESERVED** = bytes pass unchanged; **NORMALISED** = a documented rewrite happens;
**LOSSY** = bytes can be changed irreversibly; **UNKNOWN** = not provable from code read so far.
Every row is OBSERVED from code unless marked INFERRED.

#### A. Inbound proxy framing and parsing

| Aspect | Burp | WebProbe | Verdict | Evidence |
|---|---|---|---|---|
| Request framing | Tolerant HTTP/1 parser | Tolerant `read_request`/`read_request_pending` | UNKNOWN equivalence | `app/core/src/net/http_io.rs:26+` |
| Smuggling-safe strict framing | Burp rejects/handles ambiguous CL+TE | Implemented but **not wired** | GAP | `app/core/src/strict_request.rs:1-2` "Nothing calls it yet"; `strict_chunked.rs:1-3` |
| CL+TE conflict | Reject or TE wins | `codec` tolerant path; strict path would reject | UNKNOWN | `strict_request.rs` RequestFramingError variants |
| Bare LF / obs-fold | Accepted historically | Strict path rejects, tolerant path accepts | UNKNOWN | `strict_request.rs:20-30` |
| Pipelined requests | Supported | Read and carried into next read under strict framing | PARTIAL | `net/engine.rs:426-430,491` |
| Request body caps | Burp streams large bodies | 64 MiB cap for proxied bodies (per code review fix #4) | DIFFERENT LIMIT | SOURCE-PARITY:885 |

#### B. Header order, casing, values

| Aspect | Burp | WebProbe | Verdict | Evidence |
|---|---|---|---|---|
| Header order | Preserved | Preserved by `Messages.Raw.build` (list order) | PRESERVED | `app/sidecar/Messages.java:185-193` |
| Header name casing | Preserved | Preserved: stored as sent, `set` reuses the original line's name | PRESERVED | `Messages.java:197-208`, `headerName:263` |
| Header value whitespace | Burp trims OWS | `trim()` on parse | NORMALISED | `Messages.java:180` |
| Request line | Absolute-form from clients normalised for origin | `origin_form` rewrites only an `http://` target; `absolute_form_request` rewrites first line to `HTTP/1.1` for an HTTP upstream | NORMALISED | `support/src/util.rs:314-339`; `core/src/upstream.rs:268-298` |
| `Connection` header | Managed by Burp | Rewritten to keep-alive/close, duplicates dropped | NORMALISED | `net/conn_reuse.rs:1-30,197+` |
| `Host` header | Kept/used | Kept; Intruder can update it to the target (`with_target_host`) | PRESERVED / optional | `app/src/ui/intruder_tab.rs:8` |
| Transfer-Encoding on body edit | Burp reframes | `Raw.setBody` **removes** `Transfer-Encoding: chunked` and sets CL | NORMALISED | `Messages.java:210-217` |

#### C. Body bytes: binary, non-UTF8, compression

| Aspect | Burp | WebProbe | Verdict | Evidence |
|---|---|---|---|---|
| Proxy history storage | Bytes | Bytes, `Body` (inline or mmap segment), moved to disk store | PRESERVED | `app/support/src/body.rs:1-30`; `HistEntry.req_raw/resp_raw` `support/src/hist.rs:19-20` |
| Repeater request storage | Byte array | **`String`** (`RepTab.request`), edits via `from_utf8_lossy` | **LOSSY** for non-UTF8 | `app/src/ui/repeater.rs:272,310,355`; `repeater_ops.rs:523,1920` |
| Intruder request/payload storage | Bytes | `String` requests and payloads | **LOSSY** for non-UTF8 | `core/src/intruder_run.rs:1042-1054` (`request.as_bytes()`); `PayloadSource` items are `Vec<String>` `intruder.rs:433` |
| Extension HTTP message | ByteArray | `Messages.Raw` over `byte[]`, but many getters return ISO-8859-1 Strings | PRESERVED for bytes; String views lossy only for display | `Messages.java:29` (`L1 = ISO_8859_1`) |
| Compressed responses | Burp unpacks for display by default; option to disable | `codec.rs` inflates gzip/deflate/br/zstd for display; stored raw | PRESERVED on disk | `app/core/src/codec.rs`; QA `qa/comparer-2026-12-07/README.md` |
| Content-Encoding on edit | Burp keeps semantics | Edits go through the unpacked text; re-compression is not automatic | GAP (edit-in-place) | QA comparer README |
| Large bodies | Streaming | Streaming sink for responses (`streaming.rs`); history spill | PARTIAL/FULL | `app/core/src/streaming.rs` |

#### D. Content-Length / Transfer-Encoding recalculation

| Path | Behaviour | Evidence |
|---|---|---|
| Match & replace | CL restamped **only when a body or parameter rule changed the message** | `app/support/src/rules.rs:205-225` |
| Intruder | CL restamped on every request (Burp's "Update Content-Length header", on by default) | `core/src/intruder_run.rs:1042-1054` |
| Repeater | CL restamped only when the "Update Content-Length" toggle is on | `app/src/ui/repeater.rs:422-425`; `menus.rs:1806` |
| Proxy intercept edit | Edited message forwarded as edited; no automatic restamp unless the edit path calls `update_content_length` | `net/intercept.rs` (no CL call found) |
| Montoya `withBody` | `Raw.setBody` restamps CL and drops chunked TE | `Messages.java:210-217` |
| Chunked requests | Not re-chunked after edit in the String-based tools | `intruder_run.rs:520` drops `Transfer-Encoding`/`Content-Length` when rebuilding |

`update_content_length` itself is byte-based (`&[u8] -> Vec<u8>`) and leaves a chunked message
alone (`support/src/util.rs:620-637`) - correct on the wire, but the callers above are
String-based, so a non-UTF8 body is already lossy before it runs.

#### E. Connection reuse and pooling

| Aspect | Burp | WebProbe | Verdict | Evidence |
|---|---|---|---|---|
| HTTP/1 keep-alive default | Per-tool settings; project default off | `shared.keep_alive`, default off (`ProjectDefaults http.http1.enable_keep_alive=false`) | MATCH default | `net/conn_reuse.rs:197`; MECHANICS:141 |
| Pool key | Per host/port/scheme | `(host, port)` | PARTIAL (scheme not in key) | `conn_reuse.rs` `let key = (host.to_string(), port);` |
| Reuse decision | Framing + connection headers | `response_headers_allow_reuse` **and** authoritative read outcome; pooled socket with pending bytes discarded | STRONG | `conn_reuse.rs:157-171,260+` |
| HTTP/2 reuse | Yes (per-tab setting) | h2 `Conn` per send/group; Repeater's H2 reuse checkbox disabled | PARTIAL | `h2.rs`, `menus.rs:219-226` |
| Upstream proxy connection | Burp pools per upstream | Route-aware `upstream_for(host)`; pool key ignores upstream config | POSSIBLE BUG | `conn_reuse.rs:191-210` |

#### F. HTTP/2 vs HTTP/1

| Aspect | Burp | WebProbe | Verdict | Evidence |
|---|---|---|---|---|
| Browser->proxy h2 | Yes | Yes, h2 server role, one thread per connection, bounded | FULL | `h2_server.rs:1-35` |
| Upstream h2 via ALPN | Yes | Yes (`h2.rs`), h2c upgrade opt-in `WEBPROBE_H2C=1` | FULL | `h2.rs:1-10`; `conn_reuse.rs:224+` |
| h2 -> h1 normalisation | Burp keeps h2 in editors | Responses converted to HTTP/1.1-shaped bytes; requests shown as HTTP/2 are sent as HTTP/1.1 on cleartext | **DIVERGENT** | `h2.rs:6-8,401-424`; `conn_reuse.rs:250` comment |
| Pseudo-header mapping | n/a | `:method/:scheme/:authority/:path` from request line + Host | INFERRED correct | `h2.rs:796-800` |
| Kettled requests | Burp has "kettled HTTP/2 request" handling | Not modelled | MISSING | Burp string in `Zrxd`/others [SRC-51467] |
| Connection header over h2 | Stripped | `is_connection_header` strips connection-specific headers | MATCH | `h2.rs` import; Repeater toggle `menus.rs:233` |
| h2 flow control / padding / CONTINUATION bounds | n/a | Implemented and fuzzed | STRONG | `h2_server.rs:16-34`; `fuzz_tests.rs:372` |

#### G. WebSocket frames

| Aspect | Burp | WebProbe | Verdict | Evidence |
|---|---|---|---|---|
| Frame parse (FIN, RSV, opcode, mask, len 7/16/64) | Yes | Yes, unmask text/binary | PRESERVED | `net/ws.rs:35-80` |
| Rebuild after edit | Yes | `build_ws_frame(first, payload, masked)` keeps FIN/RSV/opcode and client masking | PRESERVED | `ws.rs:78-100` |
| Max buffered frame | Burp refuses huge messages | 16 MiB; larger relayed raw without parse | DOCUMENTED LIMIT | `ws.rs:17-25` |
| Extensions (permessage-deflate) | Burp negotiates | `Strip Sec-WebSocket-Extensions` option (default?) | PARTIAL | `ui/proxy.rs:146-156` |
| Interception | Both directions, in-scope filter | Both directions, in-scope filter | FULL | `ui/proxy.rs:118-156` |

#### H. TLS and certificates

| Aspect | Burp [SRC-51467 live jar per MECHANICS §TLS] | WebProbe | Verdict | Evidence |
|---|---|---|---|---|
| Per-host leaf | CA-signed, host CN + DNS SANs | Same | MATCH | MECHANICS:60-90; `core/src/tls_cert.rs` |
| Key/signature | RSA 2048 SHA256withRSA (legacy 1024 fallback) | RSA 2048 SHA256; no fallback | MATCH (stronger policy) | MECHANICS:60-64 |
| CA validity | notBefore min(year,2014), +10 years | Same formula | MATCH | MECHANICS:65-68 |
| Leaf validity | -14d .. +199d | Same | MATCH | MECHANICS:73-75 |
| Serial | time-seeded int, abs+increment wrap | `unsigned_abs`, documented | MATCH with documented overflow choice | MECHANICS:76-82 |
| CA persistence | Reloaded from Java preferences | Memory-only, public PEM export | **DIVERGENT** | MECHANICS:88-89 |
| Trust setup | Burp installs CA in browser/OS | Manual trust of exported CA | PARTIAL | MECHANICS:191-193,234 |
| Client TLS certificates | Yes (#505/#506) | Yes, project setting; private keys stored cleartext PEM (#571 decision) | PARTIAL | `docs` issue #506/#571 |

#### I. History storage

| Field | Burp analogue | WebProbe | Notes |
|---|---|---|---|
| id/ts/method/host/port/https/path/status/resp_len | History columns | `HistEntry` `support/src/hist.rs:7-45` | Derived fields computed once at insert |
| req_raw/resp_raw | Raw bytes | `Body` (inline/mmap) | Memory-mapped segment, unlinked |
| note/highlight | Annotations | `Option<String>`, `Option<u8>` | 9 highlight colours |
| audited/edited/params/extension/title/cookies/listener_port/ip/diffs | Burp columns | all persisted/derived | DiffTracker compares response attributes per location |
| Persistence format | Burp project container | `ProjectHistory` JSON inside ProjectData | Own format, not `.burp` |

#### J. Project file contents

`ProjectData` (`app/core/src/project.rs:1027-1107`) serialises: version, saved_at, appearance,
history, match request/response rules, scope, session rules, cookie jar, intercept rules, macros,
repeaters, repeater groups, issues, websockets, logger, organizer items/collections, intruder,
decoder, target, collaborator, upstream config + per-destination rules, listener port, crawl items,
site links, scanner, proxy, tasks, layout, editors, CA fingerprint, extension data. **Field-by-field
round-trip is covered by serde defaults and restore code (`app/src/tools.rs:2857-3656`); no test was
run in this pass.** Burp's `.burp` container format is not documented in the tree; only its
extension is proven (`Zb4p.java:23` [SRC-51467]). Verdict: **different format by design, same
conceptual content is UNVERIFIED**.

#### K. Extension message shapes

| Shape | Burp | WebProbe | Verdict | Evidence |
|---|---|---|---|---|
| HttpRequest/Response | Interface over byte array | Proxy over `Raw` parsed from bytes; `toByteArray` returns the original bytes | PRESERVED bytes | `Messages.java:276-380,482-540` |
| with* mutators | Return new immutable message | Rebuild the raw bytes; CL restamped by `setBody` | PRESERVED semantics, NORMALISED reframing | `Messages.java:313-350` |
| Annotations | Mutable notes/highlight | Mutable holder | MATCH | `Messages.java:527-545` |
| ByteArray | Byte sequence | Proxy over `byte[]` | PRESERVED | `Messages.java:74-109` |
| Handler actions (continue/drop/intercept) | Enum | Factory builds action objects from the interface's own enum | INFERRED correct | `Factory.java:147-204` |
| HTTP/2 request object | h2-aware | Normalised to h1-shaped bytes | DIVERGENT | as §F |

#### L. Session and cookie storage

| Aspect | Burp | WebProbe | Verdict | Evidence |
|---|---|---|---|---|
| Cookie model | Name/value/domain/path/expiry/secure | `Cookie { domain, host_only, path, name, value, secure, expires }` | WebProbe has host_only; Burp semantics unverified | `core/src/cookie_jar.rs` |
| Jar monitored by | Proxy only default | `sessions.cookie_jar.monitor_proxy` honoured | MATCH default | MECHANICS:148 |
| Montoya cookie jar | Full | `cookies()` + `setCookie()` only | PARTIAL | `Engine.java:395-406`; `ext_calls.rs:318-337` |

#### M. Intruder payload byte handling and processing

| Aspect | Burp | WebProbe | Verdict | Evidence |
|---|---|---|---|---|
| Marker syntax | `§...§` | `§...§` | MATCH | `intruder.rs:68-95` |
| Payload encoding | Default encode set before placement, configurable | `PayloadEncoding` default set ` ./\\=<>?+&*;:"{}|^`#` | MATCH default (from `Zg3x`/`Zr71`) | `intruder_run.rs:234-260` |
| Processing order | Payload processing rules in order, then encoding | `process_set` then encode then insert; CL restamp | INFERRED MATCH | `intruder.rs:2207-2250`; `intruder_run.rs:1042-1054` |
| Binary payloads | Byte arrays | `String` payloads | LOSSY | `intruder.rs:433` |
| Recursive grep | Yes | Yes, runner-driven | FULL | `intruder.rs:495,2043` |
| Copy-other-payload | Yes | Yes | FULL | `intruder.rs:524` |
| Extension generator base value | Per position | First position's base for every position (documented) | GAP | docs/MONTOYA-COVERAGE:22 |

#### N. Repeater history

`RepTab` holds `request: String`, `response: Option<Vec<u8>>`, `result_line`, `history:
Vec<(String, Option<Vec<u8>>, String)>`, `response_sources`, `hist_pos`, `ws` (`app/core/src/net/types.rs`
per `ext_calls.rs:261-273`). Editing a historical entry loads the String request; binary request
history is therefore already normalised when it was first stored. Burp keeps byte arrays per
history entry. **LOSSY** for non-UTF8 requests, same root cause as §C.

#### O. Response rendering

| View | Burp | WebProbe | Evidence |
|---|---|---|---|
| Pretty | Reformat JSON/XML/HTML | JSON indent, XML indent, HTML via message lines | `msgpane.rs:194-230,335+` |
| Raw | Bytes as text | `from_utf8_lossy` lines | `msgpane.rs:335-336` |
| Hex | Offset, 16-byte cells, ASCII | Same, virtualized, editable | `msgpane.rs:1140-1230` |
| Render | HTML rendered, images shown | `html2text` for HTML; image decode with size caps | `msgpane.rs:503-545` |
| Non-UTF8 display | Burp shows lossy text in text views too | Lossy text; Hex is the byte-accurate view | INFERRED MATCH |

#### P. Tokenization

| Area | Burp | WebProbe | Verdict | Evidence |
|---|---|---|---|---|
| Comparer words | Word/whitespace tokens | alnum+underscore+high-byte runs, whitespace runs, punctuation per char | INFERRED equivalent | `compare.rs:79-106` |
| Comparer bytes | Per byte | Per byte | MATCH | `compare.rs:55` |
| Comparer chars | **No such mode** | UTF-8-aware char tokens, invalid bytes split | EXTRA | `compare.rs:57-74` |
| Diff algorithm | Myers (reported) | Myers over tokens, prefix/suffix strip, `MAX_EDITS=2000` cap | INFERRED equivalent, capped | `compare.rs:1-10,43` |
| Sequencer token extraction | Cookie/form/custom | Cookie/form/custom; only the common token prefix is analysed | PARTIAL | `seq_bits.rs:10-13,83`; `tools.rs:255-320` |
| Sequencer tests | FIPS + spectral/correlation/compression | 4 FIPS tests only | GAP | `seq_bits.rs:11-13` |
| Decoder transforms | URL/HTML/Base64/hex/octal/binary/gzip/hashes/smart | Same set + gzip + 80+ hashes + smart | FULL | `decoder_ops.rs:12-48`; `hash_list.rs` |

#### Q. Scanner insertion points

`app/core/src/insertion.rs` builds (documented at `:804-810`): entire XML/JSON body; URL params;
body params (form, multipart part, JSON value, XML attribute/element) in request order; `X-*`
headers; cookies; path/file points; self-closing XML elements; nested points (URL-encoded, JSON, XML,
Base64, Base64url); parameter-name points. Encoders follow Burp's `Zfw9.Zr` per point type
(`insertion.rs:1095`). Open: `MULTIPART_PARAM_ATTR`, moved-parameter points, value-based exclusions
(`SOURCE-PARITY:939-942`). **PARTIAL.**

#### R. Scanner probe construction and matching semantics

| Check family | WebProbe matching rule | Evidence |
|---|---|---|
| Reflected XSS | Full quote/angle-bracket probe must return unencoded; not just a marker | MECHANICS:242; `scan/checks_*` |
| SQL error | Error signatures; boolean differential `AND 1=1 / 1=2` | `scan/checks_sql.rs` |
| OS command | Collaborator CNAME method (Burp `Zc99`), no timing-only flows | SOURCE-PARITY:862 |
| Time-based | Only OS command baseline; no timing-based detection ported | `SOURCE-PARITY:862` |
| SSTI | `${7*7}`-style expression evaluated (EL/other), expected output in response | `scan/checks_ssi_ssti.rs:139` |
| XXE | Error + OOB; depth-3 confirmation | `scan/checks_xxe.rs:138-166` |
| Path traversal | `passwd` content markers, baseline-suppressed | `scan/checks_traversal.rs:234` |
| Stored input | Token in every payload, scan-wide response search, post-audit per pair | `stored.rs`; SOURCE-PARITY:960-964 |
| DOM | Browser runtime sink/source hits with a per-run budget (2 browsers, 100 probes) | `scan_checks/dom.rs`; `dedup.rs:43-65` |
| Collaborator interactions | Matched by token in OOB state, runs every frame | `oob.rs`; SOURCE-PARITY ledger row 623 |

#### S. Issue evidence, dedup, severity, confidence, remediation, references

| Field | WebProbe | Evidence |
|---|---|---|
| Evidence exchanges | `Vec<ScanEvidence>` (request + optional response), each capped at 256 KiB | `support/src/issues.rs:7-30` |
| Merge key / pervasive ident | severity+name+service+base URL for passive consolidation; `ident` for pervasive values | `scan/issue_types.rs:129-133`; `ScanIssue.ident` |
| Consolidation actions | KEEP_EXISTING modelled; KEEP_BOTH/KEEP_NEW not exposed | `scan/issue_types.rs:129-133` |
| Severity vocabulary | high/medium/low/info (+ false positive flag) | `ScanIssue.sev`; `ui/scanner.rs:162` |
| Confidence vocabulary | Certain/Firm/Tentative | `ScanIssue.confidence`; `Engine.java:314-316` |
| Numeric type id | Burp KnowledgeBase `typeIndex` or 0 | `support/src/issues.rs` `KB_ISSUE_TYPES` |
| Remediation / background / references | Read from the KnowledgeBase HTML/JSON | `app/report/src/report.rs:216-300` |
| Report formats | HTML and XML | `report.rs:594,1150,1181` |

#### T. Project round-trip

`ProjectData` has serde defaults for every field added over time, so older files load with Burp's
defaults (`project.rs:1027-1107`). `apply_project` and `restore_project` install them into the live
`App` (`app/src/tools.rs:3209-3460`). Known loss areas are tracked in issue #508 ("Project file:
state that is still lost when a project is reopened"). **PARTIAL**, evidence: issue #508; no
round-trip test was run here.

### 5.3 Where byte-level equivalence cannot be shown from code

1. Burp's internal pipeline order (§5.1) - needs a runtime experiment or a full trace of `Zcur`/`Za2u` in the 51467 tree.
2. Burp's tokenizer and diff algorithm - the decompiled handoff proves only that Comparer forwards a `ByteArray` (`MECHANICS:44`); the algorithm is not established, so "Myers" is an inference from WebProbe's own docs.
3. TLS trust installation - Burp's exact browser/OS trust behaviour was not re-derived here.
4. h2 request/response byte mapping in Burp - needs a live capture with h2 to compare.
5. Project file contents of Burp - only the `.burp` extension is proven.
6. Every GUI-driven claim in §2 that is marked UNVERIFIED.

---

## 6. Per-module appendix: Burp subsystem ↔ WebProbe module

Burp internal names are from the **51467** decompiled tree (obfuscated names are exact; recovered roles are
PROBABLE unless the class was read). Montoya types are from the **live 52685** API sources.
WebProbe paths are current-tip.

| Subsystem | Burp side | WebProbe side | Coverage |
|---|---|---|---|
| HTTP/1 parsing & framing | decompiled HTTP parser classes in `jdt_src` (not named here) | `app/core/src/net/http_io.rs`, `codec.rs`, `strict_request.rs`, `strict_chunked.rs` | PARTIAL - strict paths unwired |
| Proxy engine | `Za2u` (proxy model), `Zedh` (history), `Zcur` (intercept dispatch) [SRC-51467] | `app/core/src/net/engine.rs`, `intercept.rs`, `shared.rs`, `net/history.rs` | PARTIAL |
| Match & replace | `Zmo7` (rule store), `Zkga` (rule actions, M&R ordinal 8), `Z_0x` (adapter), `Zb4e` (request/response lists), `Zcfq` (UI) [SRC-51467] | `app/support/src/rules.rs`, `app/core/src/net/match_replace.rs`, `app/src/ui/scanner.rs::mr_table` | FULL - 7 scopes |
| Scope | `Z_dm.isInScope`, `Zjv2.ZF` policy dispatch, `Zk1j.ZF` include/not-exclude [SRC-51467] | `app/core/src/net/scope_rules.rs`, `url_helpers.rs`, `app/src/tools.rs:27` | PARTIAL - advanced fields |
| TLS / certificates | `Zeq0` (CA), `Zg88` (dates), `Zagi` (leaf), `Zta7` (serial) [SRC-51467, read in MECHANICS from live jar] | `app/core/src/tls_cert.rs`, `net/tls_client.rs`, `net/sni.rs` | FULL with documented CA-persistence difference |
| HTTP/2 | h2 classes in `jdt_src` (e.g. `Zrxd` carries HTTP/2 strings) [SRC-51467] | `app/core/src/h2.rs` (client), `h2_server.rs` (proxy side), `h2_group.rs` (groups) | FULL - with h1-shaped normalisation difference |
| WebSocket | WS classes incl. `Zbvn` (history columns) [SRC-51467] | `app/core/src/net/ws.rs`, `ws_history.rs`, `ws_repeater.rs`, `ws_rules.rs` | FULL |
| Scanner engine | `Zuq` (insertion points), `Zcud` (lazy checks), `Zefx` (7 audit phases), `Zq5` (15 item states), `Zbvp`/`Zby4` (dedup/CRC32) [SRC-51467] | `app/core/src/scan/*`, `scan_checks/*`, `insertion.rs`, `scan_budget.rs`, `scan_config.rs`, `scan_library.rs`, `scan_lifecycle.rs`, `scan_resolver.rs`, `scan_run.rs` | PARTIAL |
| Scanner issue taxonomy | `Zcot` (183 constants) [SRC-51467] + `resources/KnowledgeBase/Issues` [live] | `app/core/src/kb_issue_names.txt`, `scan/issue_types.rs`, `app/support/src/issues.rs`, `app/report` | 149/183 referenced |
| Intruder | `Zg3a` (payload types), `Zija` (Payloads), `Zr7k` (Positions), `Zgu5` (attack types) [SRC-51467] | `app/core/src/intruder.rs`, `intruder_run.rs`, `app/src/intruder_ui.rs`, `ui/intruder_tab.rs` | PARTIAL-strong |
| Repeater | `Zcu0` (menu), `Zb_y` (service), `Zfw1`/`Zfw8` (WS/HTTP tab options), `Zg6w` (CL/connection warnings) [SRC-51467] | `app/core/src/repeater_run.rs`, `app/src/repeater_ops.rs`, `repeater_groups.rs`, `ui/repeater.rs` | PARTIAL-strong |
| Send groups | `Zr4d` (validation), `Zx_o` (h2 group) [names from code comments/51467] | `app/core/src/send_group.rs`, `h2_group.rs`, `app/src/repeater_groups.rs` | FULL - 3 modes + single-packet |
| Collaborator | Collaborator client/server classes [SRC-51467] | `app/core/src/collaborator.rs`, `collaborator/polling.rs`, `oob.rs`, `interactsh.rs`, `app/src/collaborator_ui.rs` | PARTIAL |
| Sequencer | `Zrdy` (live capture UI) [SRC-51467]; `ProjectDefaults.sequencer` | `app/support/src/seq_bits.rs`, `analysis.rs`, `app/src/tools.rs:323` | PARTIAL |
| Comparer | Comparer classes (`MECHANICS:44` cites the handoff) | `app/support/src/compare.rs`, `app/src/ui/views.rs:8` | FULL + extra mode |
| Decoder | Decoder classes [SRC-51467] | `app/support/src/decoder_ops.rs`, `hash_list.rs`, `app/src/ui/decoder.rs` | FULL in code |
| Logger | `Zi96` (tab), `Zrop` (table) [SRC-51467] | `app/support/src/logger.rs`, `app/src/ui/views.rs:511` | PARTIAL |
| Organizer | `Zr86` (tab/UI) [SRC-51467] | `app/support/src/organizer.rs`, `app/src/ui/views.rs:737` | PARTIAL |
| Extensions (legacy) | `IBurpExtender`, `IBurpExtenderCallbacks`, `Ze7n` facade [SRC-51467] | none | MISSING |
| Extensions (Montoya) | `burp.api.montoya.*` [API-52685], facade `Zcps` [SRC-51467] | `app/sidecar/*.java`, `app/core/src/ext_host.rs`, `ext_calls.rs`, `ext_store.rs` | PARTIAL |
| Extension UI | Swing embedded; `Zg13` frame manager [SRC-51467] | `ext_ui_section` `app/src/tools.rs:4223`; separate JVM window | PARTIAL |
| Bambda | Bambda engine/UI classes (`Zb1d`, `Zbkv`, `Zbmx`, …) [SRC-51467] | `app/core/src/bambda.rs`, `bambda_library.rs`, `app/src/bambda_ui.rs` | FULL engine; API accessor missing |
| BCheck | Built-in templates `Zht9`; interpreter [SRC-51467] | `app/core/src/bcheck/{mod,exec,runner,scan}.rs`; UI `tools.rs:4341` | FULL engine; API partial |
| Session handling | `Zkga` actions; `projectOptionsSessionHandlingRules*` components [SRC-51467] | `app/core/src/net/session.rs`, `macros.rs`, `cookie_jar.rs`, `tools.rs:1104` | FULL |
| Project persistence | `Zb4p` (`.burp` extension) [SRC-51467] | `app/core/src/project.rs`, `project_files.rs`, `app/src/tools.rs:2857+` | PARTIAL (#508) |
| Settings model | `resources/Preferences/*.json` [live] | `app/core/src/burp_config.rs`, `app/src/settings_dialog.rs` | PARTIAL - 15 pages |
| Browser & crawl | embedded browser + crawler [SRC-51467] | `app/core/src/crawl.rs`, `headless.rs`, `app/src/tools.rs:1541-1918` | PARTIAL |
| Upstream / SOCKS / DNS | connection settings [Preferences] | `app/core/src/upstream.rs`, `net/upstream_conn.rs`, `app/support/src/dns.rs` | FULL upstream; SOCKS as upstream only |
| REST API | `net.portswigger.api` OpenAPI plugin `Zm1m` [SRC-51467] | `app/core/src/rest_api.rs` | PARTIAL |
| MCP / agentic | `out/ai_agentic` 818 classes [SRC-51467] | `app/src/mcp_hook.rs` (UI automation, not tool access) | DIFFERENT |
| Burp AI | AI gateway (`Zeao`, `Zhag`, `Zbsu` - PROBABLE per report) [SRC-51467] | `app/core/src/ai.rs` (OpenAI-compatible chat), placeholder tab | MISSING parity |
| Reports | Burp reporter classes [SRC-51467] | `app/report/src/report.rs` | FULL HTML/XML |
| History & body storage | Burp project storage (format undocumented here) | `app/core/src/history.rs`, `app/support/src/hist.rs`, `body.rs` | OWN FORMAT |
| Macros / recorded login | Yes | `app/core/src/macros.rs`; `macro_safety_tests.rs` | FULL (recorded login generator is browser-driven in Burp; WebProbe records macros) |
| Upstream TLS/client certs | Yes | `app/core/src/net/tls_client.rs`; project setting (#506) | PARTIAL |
| Variation analysis | `Analyzer` API | `app/sidecar/VariationAnalysis.java`, `KeywordAnalysis.java`, `app/core/src/analysis.rs` | PARTIAL (documented constants) |
| REST/JSON utilities | Montoya utilities | `app/sidecar/Utils.java`, `app/core/src/rest_api.rs` | PARTIAL (no shell/ranking, no Brotli) |

---

## 7. Corrections and addendum cross-check (follow-up)

Corrections to earlier text in this file (applied here rather than silently rewriting it):

| Earlier claim | Corrected | Basis |
|---|---|---|
| "15 settings pages" | **16** `PageDef` entries | `app/src/settings_dialog.rs` |
| "Burp has ~40 persisted settings sections" | 521 persisted keys across 86 user + 332 project + 58 audit + 35 crawl + 10 live-crawl, in the sections named in §2.14 | `resources/Preferences/*.json` [API-52685] |
| `MOINTOYA-COVERAGE.md` says `userInterface` is partial with many missing | **17 of 18** `UserInterface` methods are bridged; only `registerHotKeyHandler` is missing | `app/sidecar/Ui.java` |
| `ZOOM-OUT-REVIEW-2026-11-18` says "no HTTP/2 browser-side" | HTTP/2 browser→proxy is implemented | `app/core/src/h2_server.rs` (R-05) |
| `MECHANICS.md:249` says no JVM/Montoya extension runtime | The sidecar JVM exists | `app/sidecar/*.java`, `app/core/src/ext_host.rs` |
| `MECHANICS.md` attributes proxy-intercept dispatch to `burp.Zcur.ZU` | In the 51467 tree `Zcur.java` is **Intruder UI** (`INTRUDER_PATH` at `:136`, `:24`); the proxy attribution is unconfirmed and may come from the live 52685 jar. Treat as a document contradiction until re-checked on the live jar | `Zcur.java` [SRC-51467] |
| §5.1 pipeline order (provisional) | Exact order proven: request intercept → session → M&R → extensions → upstream; response M&R → extensions → intercept → client | `net/engine.rs:480,724,766,1030,1039-1047,1131-1166` |

Addendum cross-check: the lead's appended addendum records live-Burp verification of several
surfaces (Repeater extension dispatch, context menu, #508 round-trip closing). I **confirm the
addendum is present and internally consistent with the code I read** where it overlaps (Repeater
HTTP-handler dispatch exists in `repeater_ops.rs`; the context-menu entries exist in
`history_menu_windows`/`repeater_ops`). I did **not** rerun its tests, so I do not restate them as
my own observations; the `PARTIAL (#508)` tag in §5.2/T is superseded by that addendum's recorded
run, not by my measurement.

## 8. Ranked top-30 gaps

Ranked by tester impact and blocker severity. "Tracked" is the GitHub issue/task id, or NEW.

| # | Gap | Evidence | Suggested slice | Tracked |
|---|---|---|---|---|
| 1 | Legacy `IBurpExtender` extensions cannot load (Hackvertor, InQL) | `MontoyaBridge.java:169-191` discovers only `BurpExtension`; `IBurpExtender.java`, `Ze7n.java` [SRC-51467] | Legacy callbacks adapter in the sidecar | #606 |
| 2 | Montoya Scanner `startAudit`, `startCrawl`, `generateReport`, `registerAuditIssueHandler`, `bChecks` unbridged | `Engine.scannerApi` registers 4 of 9; API-52685 | Bridge the 5 | #612, #257 |
| 3 | Montoya request engine `http.execution` mostly unbridged (10 interfaces, 50 methods) | §3 tables; `Bridge.http()` | Bridge `RequestExecutionEngine`, `ExecutionStats` | #599 |
| 4 | Extension suite tabs open in a separate JVM window, not embedded | `tools.rs:4223`; #605 | Embed registered tabs/panels in the tab strip | #605 |
| 5 | `UserInterface.registerHotKeyHandler` missing | `Ui.java` | Bridge hotkeys | #612 |
| 6 | Montoya message gaps: `HttpRequest.isInScope`, `HttpResponse.attributes/cookies/mimeType`, `HttpRequestResponse` helpers | §3.3 | Add one by one with tests | #612 |
| 7 | Montoya Logger API unbridged; Logger has no custom columns | `burp.api.montoya.logger`; `views.rs:511` | Logger bridge + Bambda columns | #612 |
| 8 | `MontoyaApi.bambda()` and `project()` unsupported | `Bridge.java:71-93` | Bridge `bambda()` import/export; `project()` read-only | #612 |
| 9 | Montoya AI/chat packages unbridged | §3 tables; `ai()` returns enabled=false | Keep graceful-degradation tests | #605 |
| 10 | Utilities gaps: `rankingUtils`, `shellUtils`, Brotli, many `NumberUtils`/`Json*` methods | `Utils.java:1-6`; §3 tables | Add ranking/shell/Brotli | #257 |
| 11 | Proxy WebSocket `sendText/sendBinary/close` and `websockets().createWebSocket` unsupported | `Engine`; #626 | WS send/close + create | #626 |
| 12 | BApp Store is a local catalogue, not the online store | `tools.rs:1979+`; #605 | Decision: keep local or fetch catalogue | #605 |
| 13 | Scanner JS/browser analysis depth vs Burp | `crawl.rs` browser crawl; `scan_checks/dom.rs`; #605 | Drive both on a JS-heavy app and compare | #605, R-13 |
| 14 | Scanner accuracy never measured at the current tip | #609 | Juice Shop + lab scan, per-type comparison | #609 |
| 15 | 33 Burp issue types never referenced; 1 test-only | §4.3 | Second-order SQLi, code injection family, DOM SQLi/path, OOB SMTP first | #262, #605 |
| 16 | Collaborator never verified against a real/private server; no SMTP listener | #610; `collaborator.rs:118` | Run against a private interactsh/Collaborator; add SMTP listener or document | #610 |
| 17 | Sequencer missing spectral/correlation/compression tests, Pause, Copy/Save tokens | `seq_bits.rs:11-13`; `tools.rs:323` | Add the three tests + token copy/save | #577 |
| 18 | Target advanced scope fields and out-of-scope request handling | `tools.rs:27-88`; #605 | Add protocol/host-IP/port/file fields + handling options | #605 |
| 19 | Repeater H1/H2 connection reuse, streaming timeout, line-ending normalisation, protocol enforcement shown disabled | `menus.rs:219-238` | Wire each to the engine | #605 |
| 20 | Dashboard Live crawl view missing | #605 UI-DB-03 | Add the view fed by the live passive crawl | #605 |
| 21 | Proxy settings open a separate window | `ui/proxy.rs:225-229`; #605 | In-tab settings panel | #605 |
| 22 | Binary/non-UTF8 loss in Repeater and Intruder (`String` storage) | `ui/repeater.rs:272-355`; `intruder_run.rs:1042` | Move those paths to byte buffers | NEW |
| 23 | Strict RFC 9112 framing implemented but not wired | `strict_request.rs:1-2`; `strict_chunked.rs:1-3` | Wire behind a "smuggling-safe" option + tests | NEW |
| 24 | Burp AI absent (placeholder) | `views.rs:404`; `core/src/ai.rs` minimal client | Presence only; out of scope | #605 |
| 25 | Infiltrator absent | `ui/mod.rs:178` disabled item | Presence only | NEW |
| 26 | Discover cards are mostly external links | `ui/target.rs:7`; #605 | Populate real discovery content | #605 |
| 27 | Organizer highlight/status missing; Montoya status always NEW | `views.rs:737+`; `MONTOYA-COVERAGE:24` | Add status + highlight columns | NEW |
| 28 | Scanner manual issue recording, scan comparison, custom scan-check tester absent | §2.13 | Add one at a time | #262 |
| 29 | Settings surface: 16 pages vs ~40 sections / 521 keys | §2.14; `settings_dialog.rs` | Section-by-section settings diff | #612 |
| 30 | Python/Ruby extension languages unsupported | only Java/process/Rust found | Decision required | #606 |

Additional verified-but-not-tracked items that did not make the top 30: Comparer export
(`views.rs:270`), Collaborator interactions export missing, Logger custom column, `withParameter`
only URL/form/cookie in the bridge, pool key missing scheme/upstream, and Repeater's explicit
"New WebSocket tab" option.

## 9. Already-tracked cross-reference

| Id | Kind | Title / area | Relation to this map |
|---|---|---|---|
| #605 | issue | 12 of 13 tabs still partial; surfaces never driven | Tracker for §2 UNVERIFIED rows |
| #599 | issue | Montoya http RequestOptions / request engine gaps | §3 `http.execution`, `http` |
| #612 | issue | Montoya accessors still partial (#599) | §3 accessors and per-package gaps |
| #257 | task issue | R-20 Montoya leftovers + wider BApp check | §3 utilities, BApps |
| #606 | issue | Hackvertor/InQL fail - legacy `IBurpExtender` only | Top gap 1 |
| #607 | issue | Reshaper/Sharpener fail headless (Swing) | Extension UI/sidecar |
| #608 | issue | Six BApps load healthy but workflows never exercised | Verification |
| #609 | issue | Scanner accuracy never measured | Top gap 14 |
| #610 | issue | Collaborator never verified against a real/private server | Top gap 16 |
| #611 | issue | AR-02 headless Collaborator ids and project saves | Headless/project |
| #613 | issue | Parity evidence stale; re-score ran without Burp | §10 |
| #626 | issue | Turbo Intruder cannot exercise scripts - `createWebSocket` unsupported | Top gap 11 |
| #625 | issue | Backslash Powered Scanner never scans - legacy `IScannerCheck` not bridged | Top gap 1 |
| #624 | issue | Turbo Intruder context-menu NPE - `burp.Utilities.helpers` null | §3 legacy helpers |
| #623 | issue | Param Miner guess workflow unreachable - context menu lacks Guess items | §3 UI context menu |
| #622 | issue | HTTP Request Smuggler broken - `LiveScan` NPE storm | §3 request engine |
| #571 | issue/decision | Client-cert private keys stored cleartext PEM | §5.2 H TLS |
| #506 | issue | Client TLS certificate settings + headless scan | §2.14 network |
| #508 | issue | Project file lost state | Closed by the lead addendum's recorded run |
| #510 | issue | Decisions waiting for owner (scanner parity, tab order, PRs) | Cross-cutting |
| #517 | issue | Extract hand-painted UI into custom widgets | UI architecture, not parity |
| #527 | issue | Move synchronous extension IPC off the UI thread | Sidecar perf |
| #554 | issue | arch-gate measures engine/browser crates | Build, not parity |
| #262 | issue | Inventory of everything known missing (2026-12-01) | Umbrella for §4.3, §2 |
| #258 | issue | R-19 re-score UI parity for 13 tabs | §2 verdicts |
| #259 | issue | Architecture backlog AR-02..AR-07, AR-10, R-18 | Cross-cutting |
| R-01..R-19 | tasks.json epic R | Zoom-out roadmap | Many now done (R-05/R-06/R-11/R-12/R-14/R-15/R-16 evidence above); R-13/R-17/R-19 remain |
| UI-DB-03 | task id | Live crawl view | Top gap 20 |
| D-09..D-12 | task ids | Collaborator variants, stored pairing, insertion points, SNI/scheme payloads | Scanner |

## 10. Unverified

| Item | Why unverified | What would settle it |
|---|---|---|
| Every GUI surface marked UNVERIFIED in §2 | This session could not drive the WebProbe GUI and read no new live Burp screenshots; image reading is unavailable, only OCR'd notes exist | Run each surface and record shots/OCR |
| Sections 7-10 of the original brief (decompiled confirmations per gap, top-30, tracked, unverified) were not written before the first run ended | They are now replaced by §7-§10 here plus the addendum | n/a |
| Burp's internal message pipeline order | Not traced through `Zcur`/`Za2u` in 51467 | Runtime header-stamping experiment |
| Burp's Comparer diff algorithm and tokenizer | Decompiled handoff only proves ByteArray forwarding (MECHANICS:44) | Read the comparer classes end to end |
| Burp's HTTP/2 byte mapping in editors | No live capture compared | h2 capture on both tools |
| Burp's project container contents | Only `.burp` extension proven (`Zb4p.java:23`) | Open/resave/diff a real project |
| Montoya "bridged" counts | Exact-chain measure under-counts helper-populated interfaces and over-counts inherited redeclarations | Corrected per §3.3 for key interfaces; the rest remain approximate |
| Scanner "149 referenced" | Name presence is not proof a check fires | Per-type scan runs on the parity lab |
| `BURP_COMPONENTS_TECHNICAL_REPORT.md` claims | SOURCE-OF-TRUTH §11 records wrong attributions and fabricated hexes; its Netty/SQLite claims are contradicted | Ignore those claims; use jdt_src |
| ZOOM-OUT / GAP-REPORT / parity-scores 2026-11-15/18 | Dated snapshots, partly superseded by later code | Re-score at tip |
| `qa/parity-scores-2026-12-07.md` referenced by #605 | Not present in the working tree | Regenerate or attach it |
| The lead addendum's test runs | I did not rerun them | The addendum is the record; rerun if needed |

## 11. Byte-level coverage counts (follow-up pass)

| Area | Rows with a WebProbe source citation | Rows with a Burp source citation | Rows marked U |
|---|---:|---:|---:|
| A Request pipeline | 5 | 0 (order) | 1 |
| B Response pipeline | 5 | 0 | 0 |
| C CL/TE/framing | 8 | 2 (Burp CL warning `Zg6w`) | 6 |
| D Header order/casing | 6 | 1 (Strip Connection h2) | 5 |
| E Body preservation | 7 | 1 (Unpack option, live) | 4 |
| F HTTP/1.1 | 7 | 1 (shipped default) | 5 |
| G HTTP/2 | 7 | 2 (h2 listener strings) | 4 |
| H WebSocket | 6 | 1 (WS M&R settings) | 4 |
| I TLS | 8 | 8 (MECHANICS live-jar read) | 0 |
| J Project file | 2 | 1 (`.burp` extension) | 1 |
| K Extension shapes | 7 | 7 (Montoya API) | 2 |
| L Session/cookies | 4 | 1 (shipped default) | 2 |
| M Intruder payloads | 5 | 2 (`Zg3a`, `Zg3x`) | 2 |
| N Repeater history | 1 | 0 | 1 |
| O Response rendering | 5 | 0 | 5 |
| P Tokenization | 7 | 1 (no Characters mode, live) | 3 |
| Q Insertion points | 1 | 1 (`Zuq.Zs`) | 0 |
| R Probe matching | 9 | 1 (`Zc99`) | 7 |
| S Issue fields/dedup | 8 | 3 (KB, enums, consolidation default) | 2 |
| T Project round trip | 1 | 1 (`.burp`) | 1 |
| **Total** | **~110** | **~32** | **~50** |

Burp-side byte behaviour is where the evidence is thinnest: the decompiled tree proves feature
existence and a handful of constants, not byte semantics. The cited Burp constants that *are*
proven: Intruder encode set (`Zg3x.java:14-15`), Repeater CL/connection warnings
(`Zg6w.java:22-24`), 19 payload types (`Zg3a.java:12-30`), 15 tool constants (`Zgdx.java:9-23`),
183 issue types (`Zcot.java`), 7 audit phases (`Zefx.java:7,78-80`), `.burp` extension
(`Zb4p.java:23`), built-in BCheck templates (`Zht9.java`), Extensions sub-tabs (`Zg26.java:42-62`),
WebSocket Repeater tab (`Zfw1.java:13-14`), HTTP/2 listener option (`Zg5l.java:1118`,
`Zu5t.java:12`), command palette (`Zgw6.java:56-113`), REST API (`Zm1m.java:11-12,95`).

## 2.15 Per-panel field inventory (follow-up pass)

Burp controls are named from the **51467** decompiled string table (`map_root.tsv`, component
names + tool-scoped strings); the live Montoya sources supply API-level fields. WebProbe fields are
from current-tip code. A field marked UNVERIFIED was not driven in this session.

### Proxy > Intercept

| Burp control [SRC-51467] | WebProbe equivalent | Evidence | Status |
|---|---|---|---|
| Intercept on/off toggle (master) | Intercept toggle | `app/src/ui/proxy.rs:257+`, `set_intercept:558` | FULL |
| Forward / Forward all | Forward only | `proxy_intercept` | PARTIAL - no Forward all |
| Drop / Drop all | Drop only | `proxy_intercept` | PARTIAL - no Drop all |
| Split-button menus on Forward/Drop | none | — | MISSING |
| Open browser / Open pre-configured browser | Open browser | `ui/proxy.rs`; `tools.rs:1813` | PARTIAL - one action |
| Edit target (intercept) | Edit target in Repeater; proxy target edit not confirmed | `repeater_ops` target edit | UNVERIFIED for Proxy |
| Intercept request / response tabs | Request and response both held | `proxy_settings.rs:402`; GUI check 2026-11-17 (SOURCE-PARITY ledger) | FULL |
| Held-message table columns | #, Method, URL, … | `app/core/src/net/types.rs` held rows | UNVERIFIED column set |
| Message editor Pretty/Raw/Hex | Pretty/Raw/Hex | `msgpane.rs` | FULL |
| "Master interception is turned off" state | "Intercept off" empty state | `ui/proxy.rs` | FULL |
| Intercept rules summary ("based on the following rules") | Rules table lives in Proxy settings | `ui/proxy.rs:105`, `proxy_settings` | PARTIAL - summary not in Intercept tab |
| "Intercept is on/off" strings | Present | `ui/proxy.rs` | FULL |

### Proxy > HTTP history

| Column / filter / action [SRC-51467] | WebProbe | Evidence |
|---|---|---|
| Columns Host, Method, URL, Params, Status code, Length, MIME type, Title, Notes, Time requested, Diff count | All present plus Edited, Extension, TLS, IP, Cookies, Listener port | `app/src/ui/history.rs:462-480` |
| MIME filters (CSS, Flash, HTML, Images, Other binary, Other text, Script, XML) | MIME filter model | `app/src/history_filter.rs` |
| Filter by annotation / extension / listener / request type / search term / status code | Text/regex/case/negative + status + in-scope + highlighted + commented + parameterized + hide unresponded + hide extensions | `history_filter.rs`; `ui/history.rs:400+` |
| Show only highlighted / in-scope / notes / parameterized | Present | `history_filter.rs` |
| Hide incoming / outgoing messages, hide items without responses | Hide unresponded present; incoming/outgoing may differ | `history_filter.rs` |
| Negative search, case sensitive, regex | Present | `history_filter.rs` |
| Send to Repeater / Intruder / Comparer / Decoder / Organizer / Sequencer | Present | `ui/history.rs:75-189` context menu; `bulk_history_command:276` |
| Request in browser | Present | `history_menu_windows` |
| Highlight / notes / delete / add to site map | Present | `ui/history.rs:189-204`, menu |
| Copy URL / copy as curl | Present (curl in Repeater ops; verify history menu) | `history_menu_windows` |
| Column chooser / view options | Table state persists columns | `app/src/table.rs` |
| Row diff count semantics | Status/length/cookies/response-header changes vs previous same location | `app/core/src/net/hist.rs` `derive_history_fields`; SOURCE-PARITY:87 |

### Repeater

| Burp field [SRC-51467] | WebProbe | Evidence | Status |
|---|---|---|---|
| Send, Send options menu | Send, settings gear | `ui/repeater.rs:49-71` | PARTIAL (no split menu) |
| Cancel | Cancel | `:72-86` | FULL |
| Target label + Edit target | Target label + edit | `:28-47` | FULL |
| Protocol label / HTTP version | Protocol switch via Inspector / `http2_choice` | `repeater_ops.rs:3709-3745`; `msgpane.rs:1327` | FULL |
| Request history < > | Yes | `ui/repeater.rs:100-120` | FULL |
| Follow redirection | Yes | `:87-99` | FULL |
| Update Content-Length | Yes | `repeater_ops.rs:1806` | FULL |
| Follow redirections (mode), Process cookies | Yes | `:1809-1815` | FULL |
| H1/H2 connection reuse | Shown disabled | `menus.rs:219-226` | MISSING behaviour |
| Normalize HTTP/1 line endings | Shown disabled | same | MISSING behaviour |
| Enforce protocol on cross-domain redirect | Shown disabled | same | MISSING behaviour |
| Allow HTTP/2 ALPN override | Yes | `menus.rs:236` | FULL |
| Strip Connection header over HTTP/2 | Yes | `menus.rs:233` | FULL |
| Streaming response timeout | Shown disabled | `menus.rs:238` | MISSING |
| Unpack compressed responses | Yes | `codec.rs`; QA comparer |
| Request/Response Pretty/Raw/Hex/Render | Yes | `msgpane.rs:572-654` | FULL |
| Inspector / Notes | Yes | `msgpane.rs:1244-1460` | FULL |
| Explanations / Custom actions | Absent | only two dock labels | MISSING |
| WebSocket tab: send message, select next received, WS ID | Partial | `repeater_ops.rs:2590+` | PARTIAL |
| Tab menu: rename/close/duplicate/close others/left/right/reopen | Yes | `repeater_ops.rs:1536-1580` | FULL |
| Groups + 15 colours + 3 send modes | Yes | `repeater_groups.rs:19-30,175-195` | FULL |

### Intruder

| Burp field [SRC-51467] | WebProbe | Evidence | Status |
|---|---|---|---|
| Positions: Auto § / Add § / Clear § | Yes | `ui/intruder_tab.rs`; `intruder.rs:68-406` | FULL |
| Attack type selector (4) | Yes | `intruder.rs:21-49` | FULL |
| Payload position editor / base value | Yes | `intruder_ui.rs:174-210` | FULL |
| Payload type menu (19) | 19 sources | `intruder.rs:424-560` | FULL |
| Payload processing rules table (add/edit/remove/up/down) | Yes | `intruder_ui.rs:212+`; `intruder.rs:2165` | FULL |
| Payload encoding chars | Yes, exact Burp default set | `intruder_run.rs:234-260` | FULL |
| Resource pool: max concurrent, delay, random, increment, retries, pause before retry | Yes | `intruder_ui.rs:658-696` | FULL |
| Settings: Grep match, extract, payloads | Yes | `intruder_ui.rs:697-840` | FULL |
| Capture filter (2xx/3xx/4xx/5xx, annotation, response type, search term, discard without responses, hide all) | Partial | `intruder_ui.rs` results filter | PARTIAL |
| Auto-pause list | Not found in WebProbe | `intruderSettingsTabAutoPauseList` Burp component | MISSING |
| Save attack / Save attack to project file | Not found | Burp strings | MISSING/UNVERIFIED |
| Start attack / pause / stop | Yes | `intruder_ui.rs:548-627` | FULL |
| Results table + sort + filter | Yes | `intruder_ui.rs:29-52,910+` | FULL |
| Save results as XML / CSV | Yes | `intruder_ui.rs:959-962` | FULL |
| Send row to Repeater / Comparer, copy curl | Yes | `intruder_ui.rs:883-910,1082-1085` | FULL |
| Update Host header to match target | Yes | `ui/intruder_tab.rs:8` | FULL |

### Scanner issue detail

| Burp field | WebProbe | Evidence | Status |
|---|---|---|---|
| Issue name, severity, confidence, host, path | Yes | `issue_view.rs`; `support/issues.rs` |
| Detail, background, remediation | Yes | `issue_view.rs:462-474`; `app/report` |
| Classifications / references | Yes | `issue_view.rs:490` |
| Request/response evidence | Yes (`Vec<ScanEvidence>`, 256 KiB cap) | `support/issues.rs:7-30` |
| Mark / unmark false positive | Yes | `issue_view.rs:146-155` |
| Set severity / set confidence | Yes | `issue_view.rs:125-137` |
| Copy URL, delete issue | Yes | `issue_view.rs:155-158` |
| Group by / no grouping / issue type | Yes | `issue_view.rs:53-54,334` |
| Report selected issues | Yes | `issue_view.rs:121` |
| Issue definitions listing | Not in Target > Issues (found issues shown instead) | `ui/target.rs:925` | PARTIAL |

### Comparer / Decoder / Sequencer / Logger / Organizer / Extensions

- **Comparer**: item tables (#, Length, Data) - WebProbe `views.rs:33-35`; Paste/Load/Remove/Clear -
  `:130-161`; Compare Words/Bytes/Characters - `:169-190`; results from/to panes, sync views, next/prev
  diff, line wrap - Burp components `comparerResultsFrom*/To*`; WebProbe has "Sync views" text but
  next/prev diff navigation is UNVERIFIED (`views.rs` results area).
- **Decoder**: stage stack, Text/Hex, Decode as / Encode as / Hash / Smart decode - WebProbe
  `ui/decoder.rs:6-72`; Burp components `decoderTextArea`, `decoderHexRadioButton`,
  `decoderTextRadioButton`, `decoderDecodeAsCombo`, `decoderEncodeAsCombo`. FULL in code.
- **Sequencer**: Live capture | Manual load | Settings subtabs; request table (#, Host, Request);
  Remove/Clear; token location Cookie/Form field/Custom; Start/Stop; stop after N; auto analyze;
  paste/load + Analyze now. Burp components `sequencerRequestsTable`,
  `sequencerCookieRadioButton`, `sequencerFormFieldRadioButton`,
  `sequencerCustomLocationRadioButton`, `sequencerConfigureCustomLocationButton`,
  `sequencerStartCaptureButton`. Missing: pause, copy/save tokens, spectral/correlation/compression.
- **Logger**: capture filter bar, logging on/off, search, clear, export CSV, table #/Time/Tool/Method/
  Host/Path/Status/Length/MIME, request/response panes. Burp has capture filter dialog, custom
  columns, Pro-only behaviours.
- **Organizer**: collections rail (Inbox + custom + New + search), About/Contents, item table
  (#/Time/Item/Notes), notes, move/copy, delete, export/share. Missing highlight/status.
- **Extensions**: 6 subtabs (Installed, BApp Store, APIs, Custom scan checks, Bambda library,
  Settings) match Burp's `Zg26` exactly; installed table with enable/add/remove/up/down;
  Details/Output/Errors; extension UI; BApp store local catalogue.


---

## 5.4 Deep byte-level pass (follow-up): areas A-T

This pass re-reads WebProbe source to line level and adds Burp-side byte evidence where the
decompiled tree or the shipped resources actually prove it. Burp rows marked **U** are UNVERIFIED:
no source line establishes them, and the row says what evidence would settle them. Tags:
OBSERVED (source read), INFERRED (shape/name evidence), UNVERIFIED. Build skew applies:
Burp internals are 51467, live behaviour 52685.

### A. Request pipeline (inbound → upstream)

WebProbe order is now proven from `app/core/src/net/engine.rs` (not just prose):

1. **Intercept** `intercept_request` at `engine.rs:480` (plain), `:724` (TLS), `:766` (h2/upgraded pipeline). Held requests may be edited by the user; Forward releases them.
2. **Session rules** `apply_session_rules` `engine.rs:1030`.
3. **Match & replace (request)** `rules::apply_rules(&req_session, &mr_request)` `engine.rs:1039`.
4. **Extension hooks** `ext_handle_request` `engine.rs:1040-1047`; a Drop returns a local HTML page `engine.rs:1048-1066` and never contacts upstream.
5. **Upstream send** via `upstream_target` and the pooling sender (`conn_reuse.rs`).

The code comment at `engine.rs:1029` states session-before-M&R "matching Burp's handling
chain", and `:1040-1041` states extensions run after the built-in chain. **Burp order: U** -
the claim is a WebProbe comment, not a Burp source read. Evidence that would settle it: a
runtime trace with a session rule, an M&R rule and an extension each stamping a header.

Byte facts: the request is `Vec<u8>` through the proxy path; `origin_form` (`support/src/util.rs:314`)
rewrites only an absolute `http://` target and keeps the version token; `absolute_form_request`
(`core/src/upstream.rs:268-298`) rewrites the first line to `HTTP/1.1` for an HTTP upstream and reuses
the original header/body bytes; `set_connection` (`net/conn_reuse.rs:9-30`) rewrites/removes
`Connection` headers.

### B. Response pipeline (upstream → client)

From `app/core/src/net/engine.rs:1128-1170`:

1. **Match & replace (response)** `apply_rules(&resp, &mr_response)` `:1131`.
2. **Extension hooks** `ext_handle_response` `:1132-1141`.
3. **Intercept response** `intercept_response` `:1145`.
4. **Write to client** `:1155`.
5. Reuse decision combines: write success, client keep-alive, authoritative upstream outcome,
   `response_headers_allow_reuse`, `stream_head_reusable`, `codec::body_complete` (`:1161-1166`).
   On an incomplete exchange the **original bytes as received** are recorded (`received` `:1130`),
   not the normalized display copy.

Byte facts: response bytes are streamed when `streaming::decide` says so (`engine.rs:1074-1077`);
otherwise fully buffered. Interim 1xx responses are skipped (code review fix #5). HEAD is framed
without a body (fix #6).

### C. Content-Length / Transfer-Encoding / framing

| Fact | WebProbe (OBSERVED) | Burp |
|---|---|---|
| `update_content_length` is byte-exact and leaves chunked messages alone | `support/src/util.rs:620-637` | U |
| Proxy inbound uses the tolerant reader; strict RFC 9112 scanner exists but has no caller | `core/src/net/http_io.rs:23,67`; `strict_request.rs:1-2`; `strict_chunked.rs:1-3` | Burp's framing policy is not established from source; U |
| Strict scanner rejects CL+TE, space-before-colon, obs-fold, bare CR/LF | `strict_request.rs` error variants | Burp accepts some of these historically; U |
| `Messages.Raw.setBody` drops `Transfer-Encoding: chunked` and writes CL | `sidecar/Messages.java:210-217` | U |
| Intruder always restamps CL | `intruder_run.rs:1042-1054` | Burp's "Update Content-Length header" default is on; exact default read in `Zg3x`-adjacent settings? U |
| Repeater restamps only when the toggle is on | `ui/repeater.rs:422-425` | Burp `Zg6w.java:22` proves Burp warns when CL mismatches and "Repeater is configured to not correct this automatically" → the toggle exists and is per-tab/global. CONFIRMED feature, defaults U |
| M&R restamps only after body/parameter edits | `support/src/rules.rs:205-225` | U |
| Proxy intercept edits are forwarded without an automatic restamp | `net/intercept.rs` (no `update_content_length` call) | U |
| Chunked bodies are reassembled for display/storage | `codec.rs` (chunked scan), SOURCE-PARITY code review #1 | U |

### D. Header order and casing

| Fact | WebProbe (OBSERVED) | Burp |
|---|---|---|
| Header order preserved | `sidecar/Messages.java:185-193` rebuilds in list order | U |
| Header name casing preserved; `set` reuses the original line's name | `Messages.java:197-208`, `headerName:263` | U |
| OWS around header values trimmed on parse | `Messages.java:180` | U |
| `Connection` rewritten (keep-alive/close) | `net/conn_reuse.rs:9-30,197+` | U |
| First line rewritten for origin/absolute form / HTTP/1.1 upstream | `util.rs:314-339`; `upstream.rs:268-298` | U |
| Duplicate headers: `set` collapses to one line, `add` appends | `Messages.java:202-206` | U |
| HTTP/2 connection-specific headers stripped | `h2.rs` `is_connection_header`; Repeater toggle `menus.rs:233` | Burp has "Strip Connection header over HTTP/2" (`Zcu0`) CONFIRMED feature |

### E. Body byte preservation and compression

| Fact | WebProbe (OBSERVED) | Burp |
|---|---|---|
| Proxy history stores raw request/response bytes, spilled to an mmap segment | `support/src/body.rs:1-30,282`; `support/src/hist.rs:19-20` | Burp storage format not documented in the tree; U |
| Repeater stores the request as `String`; edits go through `from_utf8_lossy` | `ui/repeater.rs:272,310,355`; `repeater_ops.rs:523` | Burp's editors are byte/char based; U for exact lossiness |
| Intruder requests and payloads are `String` | `intruder_run.rs:1042-1054`; `intruder.rs:433` | U |
| Extension messages are byte-backed (`Raw` over `byte[]`), ISO-8859-1 string views | `sidecar/Messages.java:29,160-193` | Montoya `ByteArray` is byte-based [API-52685] |
| gzip/deflate/br/zstd inflated for display; stored bytes stay compressed | `codec.rs` | Burp unpacks for display by default; "Unpack compressed responses" option CONFIRMED live (`qa/comparer-2026-12-07`) |
| Edit-and-recompress-in-place | Not implemented (QA comparer README) | Burp + Decompressor BApp: observed surface missing in current editor; U |

### F. HTTP/1.1

| Fact | WebProbe (OBSERVED) | Burp |
|---|---|---|
| Keep-alive default off | `shared.keep_alive`; `ProjectDefaults http.http1.enable_keep_alive=false` | Same default from the shipped resource [API-52685 resources] |
| Pool key `(host, port)` - scheme and upstream route not in the key | `conn_reuse.rs:203` | U (potential cross-scheme reuse bug worth a test) |
| Reuse only after a complete self-delimited body + connection headers | `conn_reuse.rs:157-171,260+` | U |
| HTTP/1.0 responses require explicit keep-alive | `conn_reuse.rs:162-170` | U |
| Pipelined request bytes carried to the next read | `engine.rs:426-430,491` | U |
| Request line version rewritten to 1.1 only for an HTTP upstream | `upstream.rs:292` | U |
| h2c upgrade opt-in `WEBPROBE_H2C=1`; Burp never sends it (comment) | `conn_reuse.rs:224-250` | U - the "Burp never" claim is a comment |

### G. HTTP/2

| Fact | WebProbe (OBSERVED) | Burp |
|---|---|---|
| Upstream h2 client with HPACK, flow control, multiplexed streams | `h2.rs:1-10` | Burp supports h2 upstream (strings "Support HTTP/2", "Default to HTTP/2 if the server supports it") |
| Browser-side h2 server, one thread per connection, bounded frames/streams/HPACK | `h2_server.rs:1-35`, `MAX_CONCURRENT_STREAMS=100`, header list 64 KiB | Burp's h2 listener CONFIRMED by `Zg5l.java:1118` "Support HTTP/2" and `Zu5t.java:12` column |
| Responses normalised to HTTP/1.1-shaped bytes (`HTTP/1.1 <status>`) | `h2.rs:6-8,292-310,401-424` | Burp keeps h2 semantics; U exact |
| Pseudo-headers built from method/scheme/authority/path | `h2.rs:796-800`; `request_from_raw:1383` | U |
| DATA frames converted to HTTP/1.1 chunks | `h2.rs:310` | U |
| Kettled h2 request handling | Not modelled | Burp string "This request contains a kettled HTTP/2 request." [SRC-51467] |
| h2 group single connection + single-packet parallel burst | `h2_group.rs:82-155` | Burp "Send group" modes; U names |

### H. WebSocket

| Fact | WebProbe (OBSERVED) | Burp |
|---|---|---|
| Frame parse: FIN/RSV/opcode, 7/16/64-bit len, mask key, unmask | `ws.rs:24-76` | U |
| Rebuild keeps `first` byte (FIN/RSV/opcode) and mask role | `ws.rs:82-100` | U |
| 16 MiB buffered frame cap; larger relayed raw | `ws.rs:20,57` | U |
| Both directions interceptable, in-scope filter, WS match&replace | `ui/proxy.rs:118-156`; `ws_rules.rs` | Burp has WS interception and M&R CONFIRMED (`Zx5h` subtab keys, `ProjectDefaults ws_match_replace_rules`) |
| TLS WebSocket relay | `relay_ws_tls` (SOURCE-PARITY ledger) | U |
| Binary frames carried as bytes in history | `ws_history.rs` `WsEntry.payload` | U |

### I. TLS

Burp constants below are from the live-jar read recorded in `MECHANICS.md` §"TLS certificate
constants"; WebProbe from `core/src/tls_cert.rs` and MECHANICS. This is the one area where a
WebProbe doc cites the **live** jar directly.

| Fact | Burp (MECHANICS, live 52685) | WebProbe |
|---|---|---|
| Leaf key | RSA 2048, SHA256withRSA, legacy 1024 fallback | RSA 2048 SHA256, no fallback |
| CA notBefore | `min(currentYear, 2014)` | same |
| CA notAfter | +10 calendar years | same |
| Leaf validity | -14d .. +199d | same |
| Serial | time-seeded int, abs then increment with 32-bit wrap | `unsigned_abs`, documented |
| CA persistence | Java preferences reload | memory only, public PEM export |
| Trust install | Burp installs into browser/OS | manual |
| SANs | host CN + DNS SANs, primary first | same |
| Client certificates | supported | supported (#505/#506), cleartext PEM key (#571) |

### J. Project file

WebProbe's `ProjectData` (`core/src/project.rs:1027-1107`) persists 40+ fields (history, rules,
scope, session rules, cookie jar, intercept rules, macros, repeaters + groups, issues, websockets,
logger, organizer + collections, intruder, decoder, target, collaborator, upstream + rules,
listener port, crawl items, site links, scanner, proxy, tasks, layout, editors, CA fingerprint,
extension data). Serialization is serde JSON with defaults for every later field. Burp's `.burp`
container: only the extension is proven (`Zb4p.java:23` [SRC-51467]); its internals are **U**.
What would settle a format comparison: a Burp project opened and re-saved with one changed setting,
diffed field by field - not done here.

### K. Extension message shapes

| Shape | WebProbe (OBSERVED) | Burp [API-52685] |
|---|---|---|
| `HttpRequest.toByteArray()` | returns the original/edited raw bytes | `ByteArray` |
| String getters (`bodyToString`, `toString`) | ISO-8859-1 view (`Messages.L1`) | documentation does not promise a charset; U |
| `withBody` | drops chunked TE, restamps CL | contract says a new message; exact framing U |
| `withHeader` / `withAddedHeader` | set/add on parsed lines, order preserved | U |
| `withParameter` | URL/form/cookie only, other types throw `UnsupportedOperationException` | Montage supports all parameter types; **GAP** (`Messages.java:409-450`) |
| `HttpService.ipAddress` | resolves the host live, throws `IllegalStateException` on failure | API defines it; failure behaviour U |
| Handler actions | Built from the interface's own action enum | Enum surface |
| `Annotations` | mutable notes/highlight | same semantics documented |

### L. Session and cookies

| Fact | WebProbe (OBSERVED) | Burp |
|---|---|---|
| Cookie fields | `domain, host_only, path, name, value, secure, expires` (`cookie_jar.rs`) | U |
| Jar monitoring default | Proxy only (`ProjectDefaults`) | Same shipped default |
| 8 session actions | set header, set cookie, use cookie, use cookie jar, run macro, check session, post-request macro, invoke extension (`net/session.rs:9-18`) | Burp's action list `Zkga` has 9 including match-and-replace; WebProbe's "use cookie" is its own older action → **DIVERGENT** |
| Extension action macro list | empty (MONTOYA-COVERAGE:36) | Burp passes the rule's macro items |
| Cookie jar Montoya API | `cookies()` + `setCookie()` only | full `CookieJar` [API-52685] |

### M. Intruder payload byte handling

| Fact | WebProbe (OBSERVED) | Burp |
|---|---|---|
| Default encode set | ` ./\\=<>?+&*;:"{}|^`#`, enabled | **Exactly the same** set in `Zg3x.java:14-15` (`Zhs.Zq(" ./\\=<>?+&*;:\"{}|^`#")`, `Zq=true`) [SRC-51467] |
| Pipeline | payload processors in order → URL encoding → insertion → CL restamp | U exact order; Burp docs say processing then placement |
| 19 payload sources | all of `Zg3a`'s 19 constants [SRC-51467] | Match |
| Binary payloads | String-only | U; Montoya payloads are ByteArray |
| Extension base value | first position's base for every position (documented gap) | per-position [API-52685 `IntruderInsertionPoint.baseValue()`] |

### N. Repeater history

`RepTab` keeps `request: String`, `response: Option<Vec<u8>>`, `result_line`,
`history: Vec<(String, Option<Vec<u8>>, String)>`, `response_sources`, `hist_pos`, `ws`
(shape used at `ext_calls.rs:261-273`). History entries are Strings for requests → non-UTF8 request
bytes are normalised at entry time. Responses stay bytes. Burp keeps full message objects per
history entry; exact byte fidelity **U**. Evidence that would settle it: paste an invalid-UTF8
request in Repeater, send, step back in history, compare bytes.

### O. Response rendering

| View | WebProbe (OBSERVED) | Burp |
|---|---|---|
| Pretty | JSON indent + XML indent + HTML lines (`msgpane.rs:196-230,335`) | Pretty reformats JSON/XML/HTML; U exact |
| Raw | `from_utf8_lossy` (`:335-336`) | U |
| Hex | offset + 16 cells + ASCII, editable, virtualized (`:1144`) | U |
| Render | `html2text`, images with caps (`:503-545`) | U |
| Search highlights | `match_ranges_cs` (`:371`) | U |

Hex editing limitation (OBSERVED): `hex_editor` edits a `&mut String`; `set_hex_byte` converts the
whole text through `from_utf8_lossy` (`msgpane.rs:1120-1130`). A byte sequence that is not valid
UTF-8 cannot be typed back exactly.

### P. Tokenization

| Area | WebProbe (OBSERVED) | Burp |
|---|---|---|
| Comparer words | runs of alnum/_/high-byte; whitespace runs; punctuation per char (`compare.rs:79-106`) | U |
| Comparer bytes | 1-byte tokens (`:55`) | U |
| Comparer chars | UTF-8-aware, invalid byte = 1 (`:57-74`) | **Burp has no Characters mode** [LIVE-52685] |
| Diff | Myers over tokens, common prefix/suffix stripped, `MAX_EDITS=2000` (`:1-10,50,205`) | U; the decompiled handoff only proves forwarding a ByteArray (MECHANICS:44) |
| Sequencer bits | common token prefix only; 4 FIPS tests (`seq_bits.rs:11-13,83,117-167`) | Burp runs spectral/correlation/compression too (stated in the same file, from Burp behaviour) |
| Sequencer stats | Shannon entropy, effective alphabet, population stats, chi-square (`analysis.rs`) | U formulas |
| Decoder | 23 ops + data-driven hash menu (`decoder_ops.rs:12-48`; `hash_list.rs`) | Transform list CONFIRMED by `decoder...Combo` components; exact hash list U |

### Q. Scanner insertion points

OBSERVED in `core/src/insertion.rs` (shape at `:804-810`): entire XML/JSON body; URL params;
body params (form, multipart part, JSON value, XML attribute/element) in request order; `X-*`
headers; cookies; path/file points; self-closing XML tags; nested points (URL-encoded, JSON, XML,
Base64, Base64url); parameter-name points. Encoders per point type at `:1095-1099`, following Burp's
`Zfw9.Zr`. Cap 30 points per base request, server-side skip list (`insertion.rs`; `scan_config.rs`).
Burp's point catalogue is `Zuq.Zs` [SRC-51467]. Open differences: `MULTIPART_PARAM_ATTR`,
moved-parameter points, value-based exclusions (`SOURCE-PARITY:939-942`). **PARTIAL**, confidence H.

### R. Scanner probe construction and matching

| Family | WebProbe rule (OBSERVED) | Burp |
|---|---|---|
| Reflected XSS | full quote/angle probe must return unencoded (MECHANICS:242) | U |
| SQL error | error signatures + boolean `1=1/1=2` differential (`scan/checks_sql.rs`) | U |
| OS command | Collaborator CNAME (`nslookup -q=cname`), no timing-only | Burp `Zc99` per SOURCE-PARITY:862 |
| SSTI | expression evaluated, expected output present (`checks_ssi_ssti.rs:139`) | U |
| XXE | error + OOB, depth-3 confirmation (`checks_xxe.rs:138-166`) | U |
| Path traversal | passwd markers baseline-suppressed (`checks_traversal.rs:234`) | U |
| Stored | token per point, scan-wide response search, post-audit per pair (`stored.rs`) | Burp class refs in SOURCE-PARITY:960-964 |
| DOM | Chromium runtime sink/source, budget 2 browsers / 100 probes (`dom.rs`, `dedup.rs:43-65`) | Burp JS analysis; depth U |
| OOB | interaction log matched by token every frame (`oob.rs`) | U |

### S. Issue evidence, dedup, severity, confidence, remediation, references

| Field | WebProbe (OBSERVED) | Burp |
|---|---|---|
| Evidence | `Vec<ScanEvidence>` request+response, each capped 256 KiB (`support/issues.rs:7-30`) | U cap |
| Pervasive ident | `ScanIssue.ident`, part of the merge key (`issues.rs:60-63`) | Burp `PERVASIVE_ISSUE_IDENTIFIER` (cited in the field comment) |
| Passive consolidation | first instance kept for same severity+name+service+base URL = KEEP_EXISTING (`scan/issue_types.rs:129-133`) | `AuditDefaults consolidate_passive_issues=true` [API resource] |
| KEEP_BOTH / KEEP_NEW | Not exposed | Montoya `ConsolidationAction` [API-52685] |
| Severity | `high/medium/low/info` + false positive flag | `AuditIssueSeverity` HIGH/MEDIUM/LOW/INFORMATION/FALSE_POSITIVE |
| Confidence | Certain/Firm/Tentative | same enum |
| Numeric type id | KnowledgeBase `typeIndex` or 0 (`KB_ISSUE_TYPES`) | 183 types |
| Remediation / background / references | read from the KnowledgeBase (`app/report/src/report.rs:216-300`) | Burp's KB is the same shipped data |

### T. Project round trip

`ProjectData` fields are listed in §5.2/J. `apply_project` and `restore_project`
(`app/src/tools.rs:3209-3460`) install them. Serde defaults let older files load. Issue #508 tracks
lost state; the lead's appended addendum records a 2026-12-07 verification and closes #508. **I did
not run that verification**; for this report the round trip stays UNVERIFIED except for the
addendum's recorded test run.
## Verification addendum (lead session, live-Burp verification 2026-12-07, build 52685)

Checks performed in the lead session AFTER this map was written; where they
conflict, this section is the more recently measured evidence. Nothing above
is silently rewritten.

1. **Comparer is driven live, not merely code-verified.** On live Burp
   52685: **Words** and **Bytes** runs on a 177-byte `POST /api/v1/orders`
   pair (3 differences each); **Paste** + **Load** from file; **no Characters
   mode exists in live Burp** (WebProbe adds it); `Compare …` is a label,
   not a third mode. Burp has **no Compressor**; the compression extension
   is **Decompressor v1.2**, checked live against a local gzip server.
   Evidence `qa/comparer-2026-12-07/` (12 shots + README); this session
   adds nothing contradicting. Correction to §1 row: Comparer = **FULL
   (LIVE-52685 verified)**, verdict `match`-ward; not merely UNVERIFIED.
   "Compressor" separately confirmed absent (public BApp store lists only
   Decompressor; live Extensions > BApp Store search shows no Compressor).
2. **Target > Scope advanced scope verified live.** Checking "Use advanced
   scope control" renders **Enabled | Protocol | Host / IP range | Port |
   File** on Include/Exclude; Paste URL / Load…; screenshot
   `qa/parity-live-2026-12-07/04-target-scope-advanced.png`. Confirms this
   map's "advanced scope fields (protocol/host-IP/port/file)" MISSING
   classification against WebProbe `ScopeRule { enabled, include, pattern,
   is_regex }`. Simple + advanced scope tables seen; out-of-scope request
   handling (Proxy-settings side) still undriven.
3. **Target verified live**: Sitemap / Scope / Issues; Target Issues =
   Scanner **issue definitions**; empty instance findings until a scan; site
   map empty because no proxy listeners running; screenshots
   `qa/parity-live-2026-12-07/01..03`. Consistent with §2.2.
4. **Repeater extension dispatch corrected.** An earlier lead-session scan
   suggested Repeater hooks weren't called; re-checking current tip shows
   `app/src/repeater_ops.rs` calls
   `webprobe_core::ext_host::run_http_request_hooks(..., "Repeater", ...)`
   (after match&replace, before `send_raw_with`/`send_tls_raw_with`; binary
   preserved; drops short-circuit; WS?). Context menu incl. **Send to
   Intruder**, Send to Repeater/Sequencer/Comparer/Decoder/Organizer,
   Passive/Active scan selected message, Record an issue, Change request
   method / body encoding, Engagement tools, Collaborator payload confirmed
   live. Nov-22 "Missing Repeater HTTP-handler dispatch" is stale.
5. **#508 verified + closed.** Field-by-field check of Repeater history +
   per-tab options (`update_cl`/`follow`/`process_cookies`), Intruder
   results + payload `sources` + run settings, Logger `source`, Decoder
   `steps`, Organizer + Comparer view state, Proxy history + Target site
   filters, match&replace `scope` + legacy-type restore log line, project
   round trip. Full `webprobe` app suite 253 + 10 passed; `project::` 46
   passed; `arch-gate` ok; then issue #508 closed on GitHub as verified
   implemented. The `PARTIAL (#508)` tag in §6 is stale as of this session.
6. **Repo hygiene.** Stray empty `app/Anything/` scratch removed. Nothing
   committed. Working tree on `qa/uat-definitions-20261130` has
   pre-existing user modifications; untouched.

### Session note
The JSON companion this map promised was not produced by the analysis run;
a machine-readable **addendum** accompanies this appendix at
`docs/parity/SAVANT-GAP-MAP-2026-12-07.addendum.json`. The full JSON is
left for a follow-up transform of this MD.

---


---

## Scanner count correction (lead session, verified 2026-12-07, appends to §4)

**Retraction.** The claims in §4.2–4.3 resting on "149 referenced / 1
test-only / 33 never referenced" (and my summary's "33/183 unreferenced")
were measured against **`app/core/src` only**; WebProbe's scanner checks
live in **`app/engine/src/scan_checks`, not `app/core`**. Registry
`POINT_CHECKS` / `REQUEST_CHECKS` are at
`app/engine/src/scan_checks/interface.rs`. Corrected measurements below
supersede those counts for *name-reference*; per-issue `webprobe_status`
rows in the JSON `scanner_checks.burp_issue_types` that say
`not-implemented` on the basis of the narrow scan are **not reliable**;
re-derivation against the engine tree is required and was not completed.

**Verified counts** (Burp catalog `/root/burp-re/out/scanner_spec/issue_catalog.tsv`,
183 names; WebProbe `app`, `src/`=app source):

| Scan scope | Referenced | Missing |
|---|---|---|
| `app/core/src` only | 9 | 174 |
| `app/core/src + app/engine/src` | 169 | 14 |
| `app/core/src + app/engine/src + app/support/src + app/src` | 183 *name* presence | 0 name-presence |

- The 14 names not in `app/core + app/engine` but found in `app/support`
  (not checks) are: Server-side JavaScript / Perl / Ruby / Python /
  Unidentified code injection; HTTP request smuggling; Client-side desync;
  Client-side SQL injection (DOM / reflected DOM / stored DOM); CORS
  unencrypted-origin-trusted; CORS all-subdomains-trusted; External
  service interaction (SMTP); Browser cross-site scripting filter disabled.
- But `app/support/src/issues.rs` holds only **163** issue names + ids;
  Burp's 183 catalog minus it = 20 names not in that table
  (e.g. `Client-side XPath injection (reflected DOM-based)`, `Content
  security policy: allowlisted script resources`, `React Server Components
  remote code execution (React2Shell)`…). Full name-presence across app
  relied on string scan incl. tests/comments; **not proof of emission**,
  which the caveat on `referenced-in-check-code` already says.
- **Reconciliation with other counts.** Four different measures coexist;
  no contradiction once named:
  1. WebProbe **registry**: 27 `POINT_CHECKS` + 49 `REQUEST_CHECKS` +
     88 passive entries (+others); registry entries ≠ Burp-issue-name
     matches; one check can emit several issue types; some Burp types are
     excluded or merged.
  2. **Name-reference** (this session, `core+engine`): 169 / 183; plus
     support/app name-tables scans are presence-only.
  3. **Emitted-type tracking** (Instinct citing `#262`/`tasks.json`):
     **172 of 183 reported; 11 excluded by decision; none to do**.
  4. **BurpSy** (separate repo `/root/burpsy-master`, *not* WebProbe):
     **183 runnable checks / 183 catalog; 0 declined** (its
     `docs/SCANNER-COVERAGE.md`; its full scanner test run timed out
     here on browser-dependent DOM tests, irrelevant per user scope) —
     but BurpSy's own honest caveat says *runnable is registration, not
     proof*.
  5. Its narrow earlier verdict "**Scanner: 33 issue types with no
     WebProbe reference**" = arithmetic on the mis-scoped scan, not a
     finding; corrected name-reference count at `core+engine` is
     **14 not in checks**, not 33.
**Source-level status, unverified per type here:** which of the 183
Burp types WebProbe *actually emits*, with what matching semantics, per
type; per-issue correctness remains UNVERIFIED / accuracy unmeasured
(#609); Instinct tracking says emission coverage 172 + 11 excluded.

---

## #508 per-item evidence + commit references (lead session, verified 2026-12-07, repo `origin/parity/2026-11-17`)

Correction: §5.4 **T. Project round-trip** saying "#508 PARTIAL; no
round-trip test was run" is stale; this session ran the full `webprobe`
app suite (253 + 10 passed, 2 ignored), `webprobe-engine` `project::`
(46 passed), `arch-gate` ok, and closed **#508** with the field checklist
below. Closure comment:
https://github.com/Chaim12345/webprobe/issues/508#issuecomment-7477418620

Checklist from issue #508, one row per original unchecked item:

| # | Checklist item | Fixed by (commit / PR) | Code evidence on current tip | Verification |
|---|---|---|---|---|
| 1 | Repeater per-tab `< >` history saved empty; Burp keeps it | `7bcfa0eb` (PR #511 merged as `cd363591`); request/response body bytes `276c5fb3`, `48ab2e45` (PR #541); restore not leaking + binary `b61ae710` (PR #537); per-entry `request_body` fallback `or_else` in `app/src/project_io.rs` | `ProjectRepeater.history`, `hist_pos`; `ProjectRepeaterHistory{request, response, response_b64, status, request_body_b64}`; restore `history`, `hist_pos: r.history.len()` (live editable item after saved entries, per `RepTab` docs); live position restored; `encode_request_body`/`encode_response`; `remember_saved_request_body` | full app suite; project round trip; `qa` + session checks |
| 2 | Repeater options: Update Content-Length, Follow redirections, "and the rest"; check Burp; verify persistence | `7bcfa0eb` (`repeater_options` save + restore incl. settings-only; defaults restored when absent); `4912f3b6` (project saved when only a setting changed, PR #528); Burp-parity enumeration Savant + live checks | `app.rops.update_cl`, `app.rops.follow`, `app.rops.process_cookies` saved `project::ProjectRepeaterOptions{update_cl, follow, process_cookies}`; restore lines ~1019-1029; Content-Length command `update_content_length` + per-request CL recalc; which Burp-only per-tab options beyond these three is unverified per Burp diff, but original checklist's WebProbe-persistence question is answered for what WebProbe has | full app suite |
| 3 | Intruder: attack results never saved (`results: Vec::new()`); Extension payload set saves last fetched payloads | `7bcfa0eb` (results saved/restored `RunState::restored`); `52046b29` (restore saved rows from plain rows); `b61ae710` (dropped Intruder rows + captured bytes); **Extension payloads `6ad8130c`** (`payloads` last-fetched list); payload type persistence `77f2b7f1`+`add57063` (PR #502, intruder payload types + attack settings `#503`); per-source type `PayloadSource::Extension { provider, payloads }` + serde; saved `sources` in `ProjectIntruder` + restored `app.intr.sets`/`app.intr.sources` | `project::ProjectIntruderResult{...}` + `results`; restore `RunState::restored(template, attack, target, settings, rows)`; `payload_sets` + `sources`; `run_settings` | full app suite; `project::` 46 passed |
| 4 | Logger row `source` restored empty | `7bcfa0eb` (source + `hist_id` + which tool + proxy-mirror); restore `source` non-empty else `e.tool.to_ascii_lowercase()` | `ProjectLoggerEntry.source`, `hist_id`, `https`, `note`, `highlight`, `mime`, `req_len`, `resp_len`; restore `source`, `hist_id`, tool; logger filter saved `logger_filter` | full app suite |
| 5 | Not audited: Proxy history filter | `6ad8130c` (display filters saved/restored) | `project::ProjectHistoryFilter` + `history_filter` saved + `apply_history_filter(app.hist.filter, data.history_filter)`; `history_filter_to_project`; fields incl text, tool, status, mime, scope, content, regex, hidden ext, etc. per serde | full app suite |
| 6 | Not audited: Target site map filter | `6ad8130c` | `project::ProjectSiteFilter{text, in_scope_only, hide_unrequested}` + `site_filter` saved; restore `app.target.site_filter.*`; hide-unrequested + in-scope + text | full app suite |
| 7 | Not audited: Organizer view state | `6ad8130c` (Organizer view saved) + `9a5d9aef` (organizer tab; clear stale) + `93ef1fce` (merge PR #532 `fix/issue-508-view-state`); items `7bcfa0eb`+ organizer ops; collections `82517975`, `2c346f16`, `359b1395`, `409198bd`; collections persisted in `organizer_collections` | `project::ProjectOrganizerView{collection, selected, search, tab}` + `organizer_view` saved `app/src/project_io.rs` + restored; `organizer.items` + `organizer_collections`; collections Move/Copy/Highlight/Delete saved; project-file round trip in `project::` tests incl `9a5d9aef` | full app suite; project tests |
| 8 | Not audited: Comparer view state | `6ad8130c` (Comparer view saved) + `9a5d9aef` (clear stale comparer) + `93ef1fce` | `project::ProjectComparerView{sel1, sel2, sync, unit, hex, bytes, window_open}` saved `comparer_view`; `restore_comparer_view`; `sync`, `hex`, `unit`, `sel1/2`, `window_open`, `bytes`, rebuilds `result`+window; `scroll` reset, not saved | full app suite; my Comparer live checks |
| 9 | Not audited: Decoder steps (`steps: Vec::new()`) | `7bcfa0eb` (stages + hex view saved/restored) | `ProjectDecoderStep{input, output, hex}` chain rebuild `project_io`; `app.decoder.chain`; restored `app.decoder.input` + `steps` | full app suite; my session reading + tests |
| 10 | Older projects load match&replace rules as header rules; no notice to set type again | **`77f2b7f1` + `add57063` (PR #502): save match&replace rule types**; `7bcfa0eb` (legacy restore log); `MrRule.scope` serde default + `ProjectRule.scope` `skip_serializing_if empty`; restore `legacy_rules` count + log | `apply_engine_settings`; log `"{n} match and replace rule(s) from an older project were restored as header rules; set their scope again"`; `ProjectRule::to_rule` fallback to side-default when scope names the other side; `scope: String::is_empty` for older files | full app suite; `arch-gate` |

Not separately verified per type in this session (not on original checklist,
original says stop at Repeater / those items unchecked): Collaborator
interactions kept session-server-side on purpose; Burp comparison per
checklist item vs live Burp rendering except Comparer; Burp's exact
"and the rest" per-tab Repeater options beyond the three WebProbe has;
whether any field inside Organizer/Comparer `view` structs is incomplete
against live Burp per field (Savant + live checks partially cover). No
fields renamed. Build skew irrelevant; these are WebProbe commits.
