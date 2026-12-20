# Repeater — rename, view switching, Cancel, group sends (r2)

Evidence slice for Repeater, part of #605 and part of #977. It follows
`qa/repeater-r1/`. No product code changed.

Both tools were driven live. Requests used `Host: 127.0.0.1:18767`,
`X-R2`, simple form-urlencoded bodies, explicit `Content-Length`, and
`Connection: keep-alive` where shown. The echo server on `127.0.0.1:18767`
saved every request as `captures/echo-NNN.txt`, plus `captures/index.jsonl`
with arrival time, first line, byte count, and client port.

Screenshots in `shots/` are client-area crops. The main-window
title/licence row was removed. No decompile-derived material was used or
committed. Screenshots contain no Burp-internal identifiers or messages
beyond text rendered in the tool UI.

## What was checked

| Item | Burp | WebProbe |
|---|---|---|
| Tab rename completion | Context menu `Rename tab`; existing tab renamed to literal `rp-r2-renamed`; name persists after Enter | Context menu `Rename tab`; inline rename starts with current name; `command+a`, type `rp-r2-renamed`, Enter; label/value `rp-r2-renamed` |
| Request views | `Pretty`, `Raw`, `Hex`; switching restores the rendered view for a valid POST; original request content is preserved | `Pretty`, `Raw`, `Hex`; per-tab orange active underline checked after each click; rendered Pretty/Raw/Hex screenshots captured |
| Response views | `Pretty`, `Raw`, `Hex` on a JSON `200 OK` echo response; `Render` tab present; rendered Pretty/Raw/Hex screenshots captured | `Pretty`, `Raw`, `Hex`, `Render`; active underline checked after each click; `Render` also activates for a JSON response; rendered screenshots captured |
| In-flight Cancel | `/r2/slow`, 20 s server hold; `Cancel` becomes active; `Waiting` → `Cancelled`; origin had already received `/r2/slow` (echo-005) | `/r2/slow`, 20 s server hold; `Cancel` disabled → enabled → disabled; `Request cancelled`; origin had already received `/r2/slow` (echo-014) |
| Group send: in sequence (single connection) | Menu item `Send group in sequence (single connection)`; executed two-member group; see echo-009…010 | Menu item `in sequence (single connection)`; executed two-member group `rp-r2-group`; see echo-015…016 |
| Group send: in sequence (separate connections) | Menu item `Send group in sequence (separate connections)` shown; not executed in this slice | Menu item `in sequence (separate connections)` shown; not executed in this slice |
| Group send: in parallel | Menu item `Send group in parallel (last-byte sync)`; persistent mode label `Send group (parallel)`; executed; see echo-011…012 | Menu item `in parallel`; executed; see echo-017…018 |
| WebProbe Repeater settings gear | n/a | Send-adjacent settings gear opens `Repeater settings`: `Update Content-Length`, `Follow redirections`, `Process cookies in redirections`; `Follow redirections` offers `Never`, `On-site only`, `In-scope only`, `Always`. Checkbox states and changing any setting were not tested. |

### Group-send literal requests

Burp two-member group. The group member order in Burp was `rp-r2-renamed`
then `2`; each member received:

```http
POST /r2/group/y HTTP/1.1
Host: 127.0.0.1:18767
X-R2: burp
Content-Type: application/x-www-form-urlencoded
Content-Length: 6
Connection: keep-alive

seed=y
```

```http
POST /r2/group/a HTTP/1.1
Host: 127.0.0.1:18767
X-R2: burp
Content-Type: application/x-www-form-urlencoded
Content-Length: 6
Connection: keep-alive

seed=a
```

WebProbe two-member group `rp-r2-group`. Each member received:

```http
POST /r2/group/x HTTP/1.1
Host: 127.0.0.1:18767
X-R2: webprobe
Content-Type: application/x-www-form-urlencoded
Content-Length: 6
Connection: keep-alive

seed=x
```

```http
POST /r2/group/y HTTP/1.1
Host: 127.0.0.1:18767
X-R2: webprobe
Content-Type: application/x-www-form-urlencoded
Content-Length: 6
Connection: keep-alive

seed=y
```

## Connection evidence

All timings below are from committed `captures/index.jsonl`; “delta” is
milliseconds between the first and second request. Ports are client source
ports, not origin ports. Requests within each pair are the two group members.

| Run | Captures | Ports | Same TCP connection? | Delta ms | Order |
|---|---|---|---|---:|---|
| Burp single connection | echo-009…010 | 41062 → 41062 | yes | 12.483 | `/r2/group/y`, `/r2/group/a` |
| Burp parallel | echo-011…012 | 50592, 50594 | no | 1.379 | `/r2/group/y`, `/r2/group/a` |
| WebProbe single connection | echo-015…016 | 38510 → 38510 | yes | 1.820 | `/r2/group/x`, `/r2/group/y` |
| WebProbe parallel | echo-017…018 | 42380, 42386 | no | 0.425 | `/r2/group/x`, `/r2/group/y` |

Single connection therefore means two sequential requests reusing one
client source port. Parallel means the members arrive nearly together on
separate client connections in this run. “Last-byte sync” in Burp’s menu
name was not independently tested with packet capture; the evidence here
checks request arrival ordering, source ports, and arrival timing at the
origin. Cancellation stops client waiting; it does not retract a request
the origin has already received or stop origin-side work.

## Capture reconciliation

`echo-001.txt`…`echo-018.txt` are committed, byte-identical received
requests. `index.jsonl` has18 records.

- echo-001…004: `/r2/probe`, direct `/r2/rep/one`, proxied `/r2/rep/one`,
  first Repeater `/r2/rep/one` checks.
- echo-005: Burp in-flight `/r2/slow`, then Cancel.
- echo-006: Burp other tab `/r2/rep/two`.
- echo-007…008: earlier Burp `/r2/slow` group-send attempts, superseded by
  the clean echo-009…012 checks.
- echo-009…010: Burp single-connection group send.
- echo-011…012: Burp parallel group send.
- echo-013: WebProbe `/r2/wp/rename` sent check; origin saw
  `Connection: close` on this single send although the request editor showed
  `Connection: keep-alive`.
- echo-014: WebProbe in-flight `/r2/slow`, then Cancel.
- echo-015…016: WebProbe single-connection group send.
- echo-017…018: WebProbe parallel group send.

Rename/view-switching probes did not need separate origin checks beyond
confirming requests remained well formed; group-send checks use origin
arrival times and client ports. All `/r2/group/*` requests in echo-009…018
have the expected body `seed=*`, matching `Content-Length: 6`.

## Burp observations

Burp 2026.7.3 build 52685, `/opt/BurpSuite`, Xvfb `:95`, fresh temporary
project. Burp screenshots are `shots/01`…`shots/14`.

- Tab strip keeps renamed/numbered tabs and `+`; `Rename tab`, `Close tab`,
  `Close other tabs`, `Close tabs to the left/right`, `Reopen closed tab`,
  `Add tab to group`, and `Tab view settings`. This r2 slice checks rename
  only; `shots/01`.
- Request `Pretty`, `Raw`, `Hex`; response `Pretty`, `Raw`, `Hex`,
  `Render`. `Pretty`, `Raw`, `Hex` checked both panes. `Render` was not
  rechecked in this r2 slice; its presence was already covered in r1.
- `Send` caret menu lists `Send` (current tab),
  `Send group in sequence (single connection)`,
  `Send group in sequence (separate connections)`, and
  `Send group in parallel (last-byte sync)`. Current mode changes in the
  Send button label. `shots/10`, `shots/13`, `shots/14`.
- Group creation dialog has group name, `Add tabs to group`, `Select all`,
  colour swatches. Two-member group can be created around selected tabs.
  `shots/11`, `shots/12`.
- Footer remains `Done` + `bytes | millis`; in-flight footer `Waiting`;
  cancelled footer `Cancelled`.

## WebProbe observations

WebProbe at commit `40c472d9`, built `cargo build --bin webprobe
--features mcp`, launched with `EGUI_INSPECTION=1 --temporary-project
--disable-extensions`, `WEBPROBE_PORT=18080`, Xvfb `:95`. Driven with
`egui-mcp-rerun` (`ui_attach`, `ui_widget_tree`, `ui_click`, `ui_type_text`,
`ui_press_key`, `ui_screenshot`) on inspection port `127.0.0.1:5719`.
Fresh temporary project. WebProbe screenshots are `shots/15`…`shots/32`.

- `+` creates a tab directly. `Rename tab`, `Close tab`, `Duplicate tab`,
  `Close other tabs`, `Close tabs to the left/right`, `Reopen closed tab`,
  `Add tab to new group...`, `Add tab to group`, `Remove tab from group`,
  `Edit group`, `Ungroup tabs`, `Close all tabs in group`. Rename checked;
  `shots/15`.
- `Send`, Send-adjacent settings gear, `Cancel`, history arrows `<` `>`,
  `Target`, request `Pretty`/`Raw`/`Hex`, response
  `Pretty`/`Raw`/`Hex`/`Render`. `Pretty`, `Raw`, `Hex`, `Render` checked.
- Group send items are in the grouped tab context menu, not on the Send
  button. `Create Repeater tab group` starts with `Name`, colour, `Create
  group`. `Add tab to group` can add an ungrouped tab to an existing group.
  `shots/25`, `shots/26`, `shots/27`, `shots/29`, `shots/30`.
- Footer `Done` + `bytes | millis | HTTP/1.1`. Cancelled footer
  `Request cancelled`. `Send` and `Cancel` state changes verified.
- Repeater settings gear (Send-adjacent, unlabelled in the widget tree)
  opens `Repeater settings`. `shots/31`, `shots/32`.

## Comparison and divergences

**Matches checked in r2:** tab rename completion; request/response
`Pretty`/`Raw`/`Hex` switching; response `Render` presence, with WebProbe
activation rechecked; in-flight `Cancel`; group send in sequence on a
single connection; group send in parallel; single-connection reuse checked
by source port; parallel split checked by source port; parallel early
arrival checked by origin timestamps; separate-connection menu presence.

**Divergences relevant here:** Burp puts group-send modes on the Send
caret; WebProbe puts them on the grouped tab context menu. Burp’s menu says
`Send group in parallel (last-byte sync)`; WebProbe says `in parallel`.
Burp `Render` was not rechecked; WebProbe `Render` activation was checked,
not rendered-content fidelity. Group creation differs by tool: Burp offers
multi-select at creation in the r1 check; WebProbe creation starts with the
current tab and membership can be added afterward. These are recorded, not
resolved.

**Related filed parity items (not re-decided here):** #969 group creation
membership; #970 group strip presentation; #971 group-send affordance;
#973 `+` affordance; #974 tab-menu surface; #975 footer format; #976
Inspector cookies; #972 untargeted Send. HTTP/2 toggle and Burp New
WebSocket tab remain not checked in r2 scope.

## Not checked

- Editing inside any particular view; only switching, rendered
  representation, and request preservation. No exhaustive pretty-print
  formatting comparison; no rendered HTML correctness check.
- Burp `Render` switching in this r2 run; no rendered-content correctness
  check for `Render` in either tool.
- Executing `in sequence (separate connections)` /
  `Send group in sequence (separate connections)`; presence only.
- Burp `Share Confirm`; Param Miner acceptance; HTTP/2 toggle; Burp New
  WebSocket tab; WebSocket group sends; slow response cancellation on
  already-sent data; origin-side cancellation; group ordering across more
  than two tabs.
- Repeater settings checkbox current values; changing `Update
  Content-Length`, `Follow redirections`, `Process cookies in
  redirections`, or `Follow redirections` options.
- Capture `render` output details; no Burp-internal identifiers, messages,
  decompile material, licence/title text, or private data reviewed in
  screenshots beyond removing the main title/licence row and checking for
  forbidden title/licence strings.

## Evidence index

### Burp

- `shots/01` rename completion; `shots/02` request `Pretty`; `shots/03`
  request `Raw`; `shots/04` request `Hex`; `shots/05` response `Pretty`;
  `shots/06` response `Raw`; `shots/07` response `Hex`.
- `shots/08` in-flight `/r2/slow`, `Cancel` active; `shots/09` `Cancelled`.
- `shots/10` Send menu; `shots/11` create group; `shots/12` two-member
  grouped strip; `shots/13` single-connection result; `shots/14` parallel
  result.
- `shots/02` duplicates `shots/01`’s rendered checkpoint for request
  `Pretty`; both are committed to make the view-switch checklist explicit.

### WebProbe

- `shots/15` rename completion; `shots/16` request `Pretty`; `shots/17`
  request `Raw`; `shots/18` request `Hex`; `shots/19` response `Pretty`;
  `shots/20` response `Raw`; `shots/21` response `Hex`; `shots/22` response
  `Render`.
- `shots/23` in-flight `/r2/slow`, `Cancel` enabled; `shots/24`
  `Request cancelled`.
- `shots/25` Send menu (single-connection mode); `shots/26` create group;
  `shots/27` grouped strip; `shots/28` single-connection result;
  `shots/29` Send menu (parallel mode); `shots/30` parallel result.
- `shots/31` Repeater settings gear menu; `shots/32` `Follow redirections`
  submenu.

### Captures

`captures/echo-001.txt`…`captures/echo-018.txt`; `captures/index.jsonl`.
Relevant reconciliation: echo-009…012 Burp group sends; echo-015…018
WebProbe group sends; echo-005 Burp `/r2/slow`; echo-014 WebProbe
`/r2/slow`.
