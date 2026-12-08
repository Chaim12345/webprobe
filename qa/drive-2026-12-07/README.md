# WebProbe GUI drive — 2026-12-07 (issue #605 undriven surfaces)

Live drive of the WebProbe GUI on this tip (`a93b8217`, parity `-r1` content),
covering the surfaces listed in #605 as "present but not driven". WebProbe side
only: no Burp instance was used, so #613's Burp-side re-run is still open.

## Setup

- Debug build run under Xvfb `:95`:
  `WEBPROBE_PORT=18080 webprobe --temporary-project --disable-extensions`
  (extensions off so the demo extension does not inject headers).
- Local HTTP echo server on `127.0.0.1:18765` recording raw requests
  (`x=1&y=2` style posts), so Intruder and match-and-replace effects are
  verified at the origin, not just in the UI.
- Driven with egui-mcp (AT-SPI) plus `xdotool` clicks/right-clicks; `curl`
  always with `--noproxy ""` (the shell `NO_PROXY` otherwise bypasses the proxy).
- Seed traffic: `POST /two` (`x=1&y=2`) and `GET /one?a=1` through the proxy.

## Results by surface

| Surface (#605 list) | Result | Evidence |
|---|---|---|
| Proxy match-and-replace, end to end | **Driven.** Request rule `x=1`→`x=999` (Request body direction) verified in the upstream capture; response rule replaced `eD0xJnk9Mg==` with `cmVzcG9uc2UtcnVsZS13b3JrZWQ=` (base64 of `response-rule-worked`) in the returned body. | `24` directions, `25` rule filled, `25b` upstream capture, `28` response rule |
| Intruder attack types | All four **executed** end to end and verified at the origin. Sniper: 3 payloads (CSV export). Pitchfork (2 positions, sets [7,8]×[20,30]): upstream `x=7&y=20`, `x=8&y=30`. Cluster Bomb (same sets): cartesian `x=7/8&y=20/30` all four received. Battering Ram (set [7,8] into both positions): `x=7&y=7`, `x=8&y=8`. (#681, follow-up drive.) | `03`, `03b`–`03e`, `06`, `06b` CSV, `06c` upstream captures; `40`–`42` + upstream bins for Pitchfork/Cluster/Battering |
| Intruder payload types | All **executed** end to end and verified at the origin (Sniper, one position): Simple list; Runtime file (`x=7/8/9&y=2`); Custom iterator list [7,8] → `x=7`, `x=8`; Character substitution on `a1` (a→4…) → `x=a1`, `x=41`; Case modification on `aB` (all forms) → `x=aB`, `x=AB`, `x=ab`, `x=Ab`; Illegal Unicode (`*`→encodings of `/`) → `x=%2f`, `x=%c0%af` (the dropdown entry is selectable despite grey styling); Recursive grep (initial `5`, extract item `"body_len": ([0-9]+)`, stop-on-duplicate) → `x=5`, extracted `7`, `x=7`, walk stops on duplicate. (#682, follow-up drive.) | `05`, `33` dropdown, `34` finished, `34b`–`34d` upstream; `43`–`47` + upstream bins for the five types above |
| Intruder positions / Resource pool / Settings | Position §1§ added via text selection + "Add position"; Resource pool panel (concurrency 10, delay) and Settings/Grep-Match panel opened. | `04`, `07`, `08` |
| Send to Intruder from Proxy history | **Driven** via row context menu (Ctrl+I also advertised). | `01`, `02`, `11` |
| Target Issues subtab | **Driven.** Passive scan had raised "Unencrypted communications" (Low/Certain, 127.0.0.1); severity/confidence filters, Group by, Columns, Report/Clear issues present. | `30` |
| Repeater groups | **Driven** (correction, #680 follow-up): tab right-click menu has Rename/Close/Duplicate/Close others…, plus a group section — ungrouped: "Add tab to new group…" (name + colour dialog) / "Add tab to group"; grouped: Remove tab from group, Edit group…, Ungroup tabs, Close all tabs in group, Send group (sequence single/separate, parallel). Created "UAT group": teal chip renders on the tab. The original drive's right-click missed the label. | `35` (initial miss), `50`, `50b`, `50c` |
| Collaborator DNS listener / polling | **Loopback driven** (#610 follow-up): gear panel starts loopback HTTP (8090) and DNS (15353) listeners; generated payload `20f19742…` — curl to its HTTP URL and `dig @127.0.0.1 -p 15353 <token>.local` both recorded as interactions (HTTP + DNS rows). Public interactsh registration (`Use server` → oast.pro) could not complete from this sandbox (direct egress to oast.pro hangs; no proxy env), so remote polling remains unverified — see #610. | `36`, `37`; `51`, `51b` |
| Sequencer Manual load + Live capture | **Both driven.** Manual: 20 tokens from file analyzed (pooled entropy 3.9901 bits/byte). Live (#683 follow-up): POST /two sent to Sequencer, Custom location regex `"n": ([0-9]+)` against the echo server's counter, capture replayed the request 11,530 times with 0 errors, stop + auto-analyze (samples 11503, pooled entropy 3.3102, chi-square 840.39 df9 p≈4e-175 — sequential counters correctly flagged). | `17`, `18`; `49`, `49b`, `49c` |
| Decoder Encode-as and Hash | **Driven.** `hello world` → Base64 `aGVsbG8gd29ybGQ=`; SHA-256 matches the known digest of `hello world`. Hash menu exposes ~100 algorithms. | `10`, `09` |
| Comparer Bytes / Characters / Paste / Load | **Driven.** Paste from clipboard; file Load (single shared item list shown in both panels, matching Burp's model); Words (3 diffs), Bytes hex (9 diffs) and Character (9 diffs) windows; HTML export written. | `19`–`23`, `29`, `22b` |
| Organizer collections / Move / Copy / Highlight / Delete / Export | New collection + rename **driven**; Move to collection **driven** end to end; Share = JSON export to clipboard **verified** (request+response in clipboard); Delete item **driven**. Copy to collection is in the same submenu but was not clicked separately. **Highlight does not exist** in the item context menu (Move/Copy only) — gap vs Burp. | `12`–`16`, `31`/`31b`, `32` |
| Bambda compile-and-preview | **Driven.** New filter (template code), trust checkbox gate, Compile and preview: first attempt hit the 15 s "Bambda deadline exceeded" on this cold host; retry succeeded — 6 recent exchanges evaluated, all `false` (correct: filter is status ≥ 400, history is all 200). Preview only, per UI text. | `38` |
| BCheck loading | **Driven.** Shipped fixture `app/engine/tests/fixtures/bchecks/passive.bcheck` loads and is listed by name. A hand-written fixture with wrong cookbook syntax was rejected with the parse error in the Event log. Audit execution verified in follow-up (#684): the loaded passive Akia check initially **never fired** live or on-demand — `add_passive_issues` dropped it because its display name is not a KB name; fixed by keying the gate on the BCheck `type_id` (PR #701), after which proxying an AKIA-bearing response raises "Response-level (passive) check" in Target Issues. | `39`, `48` |

## Defects / divergences observed while driving

1. **Match-and-replace duplicate widget ID.** Adding a response rule while a
   request rule exists renders egui's red "Second use of widget ID 763A" and
   the response direction dropdown stops responding; removing the request
   rule restores it. (`26`, `27`)
2. ~~Organizer has no Highlight action on items.~~ Superseded: #679 verified
   Organizer Highlight (nine colours, persistence, Copy). (`15`)
3. **Bambda cold compile exceeds the 15 s deadline** on first attempt on this
   host; retry succeeds. (`38`)
4. **Collaborator remote polling unverified**: the gear panel starts
   loopback HTTP/DNS listeners and records local interactions (verified
   in the #610 follow-up, `51`), but public/private interactsh server
   registration + polling was not verified (sandbox egress to oast.*
   hosts fails). (`37`)

(Correction, post-drive review: Comparer Load was initially recorded here as
diverging by appending to both lists; on inspection both panels render the
one shared item list — Burp's model, verified against live Burp 52685 in
`app/src/ui/views.rs` — so that behavior is correct. Issue #676 closed as
not-a-bug.)

## Not covered by this drive

- ~~Burp side of every comparison~~ Covered in
  `qa/burp-comparison-2026-12-07/` (#613, PR #738).
- Intruder payload types beyond the seven in the dropdown's default list
  (Numbers, Dates, Character blocks, Bit flipper, Username generator, ECB
  shuffler, Copy-other-payload, Collaborator, Extension-generated).
- Collaborator polling (no server configured in this environment; #610).
- Dashboard, Discover, Logger and Proxy settings were already scored in
  `qa/parity-scores-2026-12-07.md`; Logger/Proxy history were exercised
  incidentally by the flows above.
