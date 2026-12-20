# UI parity re-score, all 13 tabs — 2026-12-09 (live Burp, GUI-driven)

Task: R-19 (#258), follow-up to #605. WebProbe: `origin/parity/2026-11-17` at `adb96a36`, built with `--features mcp`.
Burp: **Burp Suite Professional v2026.7.3, run live** on a fresh isolated profile (own HOME, Xvfb :92, proxy listener 127.0.0.1:6570, no extensions).
This is the first pass with live Burp as the reference; the 2026-12-07 pass used Burp's documentation screenshots.

## Method

- Both apps were opened fresh and each of the 13 tabs was opened in turn. WebProbe ran on Xvfb :98 through `qa/qa.sh` (proxy 127.0.0.1:6566, collaborator 6567, own HOME/config). Every WebProbe control was reached by **label** over egui-mcp (`find_by_label_exact` + `click_element`), not by coordinates.
- Traffic came only from a local fixture (`/var/tmp/r19/token_server.py` on 127.0.0.1:18766), sent through each app's own proxy listener.
- Burp workflows driven live this pass: Sequencer live capture (start, pause, stop, analyse), Dashboard live crawl view, Comparer (Words, navigation, Sync views, Hex), Organizer (send-to, status, notes, delete). Notes: `burp-*-observed.txt` in this folder.
- WebProbe workflows driven this pass over egui-mcp: all 13 tabs by label; Proxy > Intercept; HTTP history row context menu; Send to Organizer (Ctrl+O) and Organizer Delete item; Logger rows from proxied fixture traffic; **WebSocket intercept in both directions** (a local echo server on 127.0.0.1:17668 reached through the proxy: the upgrade request, the client-to-server frame `r19-hello` and the server-to-client frame were each held and forwarded, and the client received `echo:r19-hello`; `wp-ws-1-held.png`, `wp-ws-2-msg-held.png`, `wp-ws-4.png`).
- Evidence: WebProbe screenshots in `qa/r19-2026-12-09/wp-*.png`. Burp screenshots are **not** committed (clean room: no Burp images in the repository); they stay with the tester under `/root/webprobe-shots/burp-live-2026-12-09/` with side-by-side pairs.
- Scoring follows `docs/decisions/OWNER-DECISIONS-2026-12-09.md`: a difference the owner decided to keep (keep WebProbe / keep both) or a pure presentation difference does not hold a tab at partial. A missing workflow or a behaviour difference does.

## Rubric

| Score | Meaning |
|---|---|
| **match** | Burp's surface is present, its main workflows were driven, and every remaining difference is a recorded decision or presentation only. |
| **partial** | The main workflow works, but a Burp workflow or behaviour is missing or different (issue linked). |
| **gap** | The tab's defining surface is missing. |

## Scores

| # | Tab | 2026-12-07 | 2026-12-09 | Open items |
|---:|---|---|---|---|
| 1 | Dashboard | partial | partial | #1207 Summary "View all" / "View configuration" links |
| 2 | Target | partial | **match** | — (Scope tables #953 decided and closed) |
| 3 | Proxy | partial | partial | #1204 Proxy opens on HTTP history, Burp on Intercept |
| 4 | Intruder | partial | **match** | — (empty Intruder shows a "1 +" tab strip; Burp shows none: presentation) |
| 5 | Repeater | partial | partial | #1205 no Custom actions panel (Explanations is Burp AI, out of scope) |
| 6 | Collaborator | partial | partial | #610 never verified against a real or private Collaborator server (deferred) |
| 7 | Sequencer | partial | partial | #1203 token location preselects Cookie "session" |
| 8 | Decoder | partial | **match** | — (extra Clear button: additive) |
| 9 | Comparer | partial | **match** | — (Characters mode #988 and file-path field #991 kept by decision) |
| 10 | Logger | match | partial | #1206 capture limits: 5000 entries vs Burp's 50MB memory and 1MB per message |
| 11 | Organizer | partial | **match** | — |
| 12 | Extensions | partial | partial | #606 / #630 legacy BApps (InQL shows Loaded but registers no suite tab yet) |
| 13 | Discover | partial | **match** | — (setup checklist #1037 and CA actions #1038 kept by decision; Burp's promotional content not copied) |

**6 match, 7 partial, 0 gap** (2026-12-07: 1 match, 12 partial).

## Re-check after the fixes (2026-12-09, parity head 0e01cb2d)

Each partial tab's fix was driven live in WebProbe on Xvfb `:97` through egui-mcp. Shots are in `qa/r19-2026-12-09/recheck/`, WebProbe only. The Burp side is unchanged from the pass above.

| # | Tab | Was | Now | What was checked |
|---|---|---|---|---|
| 1 | Dashboard | partial | **match** | #1207 (#1211): the task Summary shows "View all" and "View configuration". "View all" opens the task's Issues sub-tab; "View configuration" opens Settings > Configuration library (`v-dashboard.png`, `c-viewall.png`, `v-viewcfg.png`). |
| 3 | Proxy | partial | **match** | #1204 (#1211): a new project opens Proxy on Intercept (`c-proxy.png`). |
| 5 | Repeater | partial | **match** | #1205 (#1216): the Custom actions rail item lists library actions. A run on a typed request with no target printed the method, URL and parameter count (`repeater-custom-actions.png`). |
| 7 | Sequencer | partial | **match** | #1203 (#1211): no token location is selected and the controls are disabled until a request is chosen (`c-seq.png`). |
| 10 | Logger | partial | **match** | #1206 (#1212): "Logger memory limit set to 50MB \| Capturing requests up to 1MB; capturing responses up to 1MB" (`c-log.png`). |
| 12 | Extensions | partial | **match** | #606 and #630 are closed (#1209): InQL loads, runs, and registers its UI. Its Swing tab opens in the extension's window ("Extension UI: InQL [Open]", `qa/bapps/evidence-606/inql-details.png`). Embedded Swing is recorded as not planned (#722 row 13), so this is a decision, not a gap. #1210 (#1213) keeps raised events out of the Errors tab. |
| 6 | Collaborator | partial | partial | Unchanged: #610 (real or private Collaborator server) is deferred by the owner. |

**12 match, 1 partial, 0 gap.**

## Corrections to the inventory (`qa/parity-inventory-2026-12-08.md`)

- **Organizer "Delete item"**: the inventory recorded a confirmation dialog. Live Burp 2026.7.3 removes the item at once with no confirmation, and so does WebProbe (driven this pass). Both match.
- **Logger** was scored match on 2026-12-07 from documentation. Live Burp's capture filter shows a memory limit and per-message caps WebProbe does not have (#1206).

## Presentation differences recorded, not filed

Under the owner policy ("keep WebProbe for pure presentation") these stay as they are:

- Burp's empty states carry illustrations and, on Intruder and Collaborator, a "Don't show this again" link; WebProbe uses icons and has no such link.
- Burp's empty Logger and Organizer hide their toolbars; WebProbe shows Search, filters and Export on an empty view.
- Learn more is missing from WebProbe's empty Logger, empty Organizer and empty Inspector.
- Sequencer: WebProbe shows "Stop after / Auto analyze" beside Start live capture; Burp keeps them in Sequencer settings.
- Extensions: Burp's Details pane is an "Extension loaded" checkbox over an Item/Detail table; WebProbe shows text.

## Not covered in this pass

- Scanner and Collaborator accuracy (#609, #610): deferred by the owner on 2026-12-09.
- Intruder, Repeater, Decoder and Target workflows were not re-driven end to end today; their scores carry the 2026-12-07 driven evidence plus the divergence issues closed since, and today's first-screen comparison against live Burp.
