# Dashboard — tasks rail, summary and configuration surfaces (part of #605)

Evidence slice for the Dashboard tab, last in the evidence series.
Scanner execution itself is excluded from the parity goal;
this slice evidences the Dashboard shell: the Tasks rail,
task Summary/Audit items/Issues sub-tabs, and the New scan /
New live task configuration surfaces in both tools. Global
counter/log sharing is already filed as #578 and is not
re-evidenced here. Screenshots are client-area crops with
the main-window title/licence row removed; no
decompile-derived material and no Burp-internal identifiers
beyond observed UI text.

## Probes (literal as typed / observed)

| # | Input | Where |
|---|---|---|
| A | Scan type `Crawl` selected; the attempted URL `http://127.0.0.1:18765/` did not take in either tool (Burp's step-2 field is empty in `shots/03`; WebProbe kept its prefilled `https://example.com/`) | New scan dialogs, both tools |
| B | Task `2. Live audit from Proxy (all traffic)` selected in both rails | Both tools |

## Burp observations

Layout: Tasks rail (New scan / New live task buttons,
pause/settings/help icons, Filter + Search, numbered task
cards) and a detail pane whose sub-tabs are Summary /
Audit items / Issues / Event log / Logger / Audit log.

| Claim | Evidence |
|---|---|
| Rail cards are sequentially numbered with type/status lines (e.g. "25. Intruder attack of http://127.0.0…", "Sniper attack, simple list.", green "Finished") and overflow menus; the selected task is "2. Live audit from Proxy (all traffic)" | `shots/01` |
| Summary shows "Most serious vulnerabilities found (live)" with a View all link, Task configuration (Live audit / Proxy (all traffic) / Audit checks - passive / Capturing toggle on), Task progress (7 total, 0 pending, 0 in progress, 7 completed) and a Task log | `shots/01` |
| New scan is a wizard: step 1 Scan type cards (Crawl and audit / Crawl / API-only scan) | `shots/02` |
| Step 2 Scan details: URLs to scan, Protocol settings (HTTP & HTTPS / specified protocols), Detailed scope configuration, Run isolated scan | `shots/03` |
| Step 3 Scan configuration: Select a scan configuration dropdown with Save/Load; rail steps Scan type / Scan details / Scan configuration / Application login / Resource pool | `shots/04` |
| New live task opens a wizard: Task type (Live audit / Live passive crawl), Tools scope (Proxy/Repeater/Intruder), URL scope (Everything/Suite scope/Custom scope), Deduplication checkbox | `shots/05` |
| Issues sub-tab is a findings table (Time / Source / Issue type / Host / Path) with Filter + Search; two "Unencrypted communications" rows from Task 2 | `shots/06` |
| Audit items shows # / Host / URL / Status / Passive phases / Active phases columns with phase badges, plus Base request / Base response / Insertion points panes and an Inspector | `shots/07` |

## WebProbe observations

Layout mirrors the rail + sub-tabs, but the rail cards are
the two live tasks only.

| Claim | Evidence |
|---|---|
| Rail shows "2. Live audit from Proxy (all traffic)" (Audit checks - passive, Capturing toggle, Issues pills 0/0/1/0) and "1. Live passive crawl from Proxy (all traffic)" ("Add links. Add item itself, same domain and URLs in suite scope.", Capturing toggle); no finished Intruder cards | `shots/08` |
| Summary mirrors Burp's fields: most-serious table (one Unencrypted communications row, no View all link), Task configuration, Task progress (7/0/0/7, Requests 7, Network errors 0), Task log | `shots/08` |
| New scan is a single-page form: Scan type radios (Crawl and audit / Audit selected items), URLs to scan prefilled `https://example.com/`, Scan configuration "Select from library" dropdown + Add, OK/Cancel — no protocol, login or resource-pool steps | `shots/09` |
| "New live task" opens no dialog: clicking it enables live audit and selects task 2 (hover text "Live audit of proxy traffic"); no task-type/tools/URL-scope/deduplication options exist | behaviour observed on `shots/08` (button + unchanged surface); handler in `app/src/ui/target.rs` |
| Issues sub-tab embeds the Scanner panel (speed/accuracy/concurrent requests, Run active scan, live passive toggle, severity/confidence filters, Group by) above a Severity/Confidence/Issue/Host/Path table | `shots/10` |
| Audit items is a flat table (# / Host / Method / URL / Status / Audited) with checkmarks; no phase columns or base panes | `shots/11` |

## Comparison

Matches (same observed behaviour both tools): identical
sub-tab set (Summary / Audit items / Issues / Event log /
Logger / Audit log); New scan and New live task buttons;
Filter + Search in the rail; Task configuration fields
(task type, scope, configuration, Capturing); Task progress
fields; live-task names ("Live audit from Proxy (all
traffic)", "Live passive crawl…") in both rails.

Divergences — each filed separately as an owner decision
(match Burp or keep WebProbe's behaviour as an intended
difference):

1. New scan surface (#1027): five-step wizard (Burp) vs
   single-page form (WebProbe).
2. New live task (#1028): configuration wizard (Burp) vs
   no dialog — enable-and-select (WebProbe).
3. Task cards (#1029): numbered status cards incl. finished
   Intruder attacks (Burp) vs two live-task capturing cards
   with severity pills (WebProbe).
4. Issues sub-tab (#1030): findings-only table (Burp) vs
   embedded scanner controls + findings (WebProbe); also
   no "View all" link on WebProbe's Summary.
5. Audit items (#1031): phase badges + base
   request/response/insertion panes (Burp) vs flat audited
   list (WebProbe).

Not driven: running a scan from either dialog (scanner
excluded), Event log / Logger / Audit log sub-tab contents,
task overflow menus, pause/resume toggles, the Burp wizard's
Application login and Resource pool steps beyond their rail
entries.

## Gaps filed

- #1027 — New scan configuration surface differs (owner
  decision).
- #1028 — New live task has no dialog in WebProbe (owner
  decision).
- #1029 — Task cards differ (owner decision).
- #1030 — Issues sub-tab surface differs (owner decision).
- #1031 — Audit items surface differs (owner decision).

Global task counters/log sharing (#578) is referenced, not
refiled. The Live crawl view (UI-DB-03 in the scorecard)
exists but was not covered by this evidence slice.

## Evidence index

- `shots/01` Burp Dashboard (rail + Summary of live audit task).
- `shots/02` Burp New scan wizard step 1 (scan type cards).
- `shots/03` Burp New scan wizard step 2 (scan details).
- `shots/04` Burp New scan wizard step 3 (scan configuration).
- `shots/05` Burp New live task wizard (scan details).
- `shots/06` Burp Issues sub-tab (findings table).
- `shots/07` Burp Audit items (phase badges + base panes).
- `shots/08` WebProbe Dashboard (live-task cards + Summary).
- `shots/09` WebProbe New scan single-page form.
- `shots/10` WebProbe Issues sub-tab (scanner panel + findings).
- `shots/11` WebProbe Audit items (flat audited list).
