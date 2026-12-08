# Scope control — Burp vs WebProbe evidence (part of #605)

Evidence for the scope-control target: advanced scope rules and scope
loaded from options JSON, observed live on both tools with the same rule
and the same requests. Every claim cites a screenshot (`shots/`) or a
tool output (`mcp/`) in this directory. No decompile-derived material;
screenshots are client-area crops with the top-right toolbar label area
blacked out.

## Setup

- Burp Suite Professional, temporary project, driven through its UI
  (OCR label map) and its MCP extension (`scope_check`,
  `project_options_get/set`).
- WebProbe driven through rerun's in-process `egui_mcp` on Xvfb (same
  method as `qa/egui-mcp-drive-2026-12-07/`).
- One rule used on both sides: protocol HTTP, host regex
  `127\.0\.0\.1`, port `18765`, file regex `/in-scope/.*` (WebProbe
  protocol left at Any in the editor drive; the imported Burp rule
  arrived as HTTP, see below).
- Requests: `GET /in-scope/yes`, `GET /out/no` (plus `/in-scope/again`,
  `/in-scope/secret`, `/anything-fresh` where noted) to a recording
  origin on 127.0.0.1:18765, through each tool's proxy.

## Burp observations

| Claim | Evidence |
|---|---|
| Advanced scope editor: “Use advanced scope control” checkbox, separate Include/Exclude tables (Enabled, Protocol, Host / IP range, Port, File), per-rule Add dialog (Protocol Any/HTTP/HTTPS dropdown; host/port/file are regex fields, blank matches any) | `shots/01`, `shots/02` |
| Adding the first include rule prompts “Proxy history logging — stop sending out-of-scope items to the history or other Burp tools?” with an “Always take the same action in future” checkbox | `shots/02` (dialog over the scope table; answered No for these drives) |
| Rule matching is per-component: protocol AND host AND port AND file must all match | `mcp/burp-scope-check.txt`: in-scope/yes=true; out/no=false; https variant=false; port 18766=false; `/in-scoped`=false |
| File matches path **including the query string** (file regex `yes\?z=1$` matches only with the query present) | `mcp/burp-empty-include-probes.txt` |
| An enabled exclude rule wins over a matching include (exclude file `secret`) | `mcp/burp-empty-include-probes.txt` (exclude probe appended there; probed live, rule restored after; raw output in `mcp/burp-exclude-probe-output.txt`) |
| Empty scope is nothing-in-scope in both modes: advanced on with `include=[]`, and simple mode with `include=[]`, both return false for every URL probed | `mcp/burp-empty-include-probes.txt` |
| JSON shape (both directions): `target.scope = {advanced_mode, include[], exclude[]}`, rule keys `enabled, protocol ("http"), host (regex string), port ("18765" as string), file` | `mcp/burp-options-scope-and-listeners.json` |
| Site-map contents list shows in- and out-of-scope rows identically at path granularity (no visual distinction in the contents table for these rows) | `shots/03` |

## WebProbe observations

| Claim | Evidence |
|---|---|
| Default is simple mode (advanced unchecked); the editor states its semantics inline: “With no include rules everything is in scope. A matching exclude rule always wins.” | `shots/04` |
| Advanced editor: one inline grid (Enabled, include/exclude toggle, Protocol combo, Host / IP range, Port, File, remove); hint says file is path with query string, regexes searched case-insensitively, invalid expressions are flagged inline | `shots/05` |
| **Fail-open:** advanced on with no rules + history “Show only in-scope items” still shows all rows (`2 of 2`, strip reads “Showing in-scope items only”) | `shots/06` → gap #853 |
| **Stale filter:** after adding the include rule in the editor, already-cached history rows were not re-evaluated (`3 of 3` incl. the out-of-scope row, while a fresh in-scope row was kept) | `shots/07` → gap #854 (fixed in this PR) |
| Export writes the same `target.scope` shape as Burp (keys and nesting identical; protocol value is the rule's own, `any` here) | `mcp/webprobe-options-export.json` |
| Import of a Burp-shaped file applies the rule (editor shows HTTP / `127\.0\.0\.1` / `18765` / `/loaded/.*` from the file), but the confirmation toast simultaneously lists `target.scope.*` as “(not applied by WebProbe)” | `shots/08` → gap #855 |
| Importing an empty-include advanced scope: fresh rows are then dropped by in-scope-only (import semantics), while pre-import cached rows remain visible | `shots/09` (count `3 of 4`) |
| With the cache-key fix (this PR), adding the rule narrows history immediately (`1 of 2`), no new traffic needed | `shots/10` |

Not driven live on the WebProbe side: exclude-rule precedence (code
path `advanced_decides` checks excludes first; Burp side probed above),
and invalid-regex handling on the Burp side.

## Gaps filed

- #853 `scope(target):` empty scope fails open in the UI/history path
  (decision needed; not fixed here).
- #854 `proxy(history):` in-scope filtering did not refresh on scope
  change — fixed in this PR (scope key added to the history cache key,
  mirroring the site-map key), verified in `shots/10`.
- #855 `options(import):` Load toast falsely reports `target.scope.*`
  as not applied after a successful import.

## Evidence index

- `shots/01`–`03` Burp: empty advanced editor, rule added (+ logging
  prompt answered No), site map contents.
- `shots/04`–`10` WebProbe: default simple editor, advanced empty,
  fail-open filter, stale rows, Burp-file import, empty-import fresh
  drop, post-fix narrowing.
- `mcp/burp-options-scope-and-listeners.json` — Burp serialization.
- `mcp/burp-scope-check.txt`, `mcp/burp-empty-include-probes.txt` —
  oracle outputs (rule restored after probes).
- `mcp/webprobe-options-export.json` — WebProbe serialization of the
  same rule.
