# Repeater — send cycle, tabs and send-groups parity (part of #605)

Evidence slice for the Repeater tab, next in series order after
Target (#957). Both tools are driven live against the local
echo server on `127.0.0.1:18765`, which records every request
it receives (committed under `captures/`): Send cycles on
identical request literals, tab creation, the target
workflow on an untargeted tab, tab context menus, and tab
groups including an executed group send in each tool.
Screenshots are client-area crops with the main-window
title/licence row removed; no decompile-derived material and
no Burp-internal identifiers beyond observed UI text.

## Probes (literal as typed)

| # | Input | Where |
|---|---|---|
| A | `POST /org-probe?case=gamma HTTP/1.1`, `Host: 127.0.0.1:18765`, `Content-Type: application/x-www-form-urlencoded`, `Content-Length: 9`, `Connection: close`, body `org=gamma` (Burp paste declared `Content-Length: 10`; its editor showed 9) | New tab in Burp (tab `orgprobe` content replaced); tab 1 in WebProbe |
| B | Same shape with `case=delta`, body `org=delta` | Burp tab `2`; WebProbe tab `2` |
| B2 | Same delta request sent from Burp tab `orgprobe` while testing the editor, before tab `2` existed (echo-012) — hence B appears three times in Burp captures: editor test (echo-012), tab `2` single send (echo-014), group send (echo-016) | Burp only |
| C | Existing Burp tab `orgprobe` request (`case=beta`, body `org=beta`) re-sent unchanged | Burp only |
| D | Group creation: Burp dialog left at its prefilled name `Group 1` with tabs `orgprobe` (ticked by the tester) and `2` (pre-ticked) | Burp |
| E | Group creation: name typed literally `probe group`, current tab only | WebProbe |
| F | Group send mode `in sequence (separate connections)` executed | Both tools |

## Echo-server captures

The echo server saved every request it received, committed
under `captures/` as `echo-011.txt` … `echo-019.txt`
(byte-identical received requests; numbering continues from
the match-and-replace slice, which committed echo-001…010).
Counts reconcile to the probes: 9 captures = 6 Burp sends
(echo-011…016) + 3 WebProbe sends (echo-017…019).

| Capture | Probe | Received (first line / body) |
|---|---|---|
| `captures/echo-011.txt` | Burp C (beta resend) | `POST /org-probe?case=beta`, `org=beta` |
| `captures/echo-012.txt` | Burp B2 editor-test send in tab `orgprobe` (before tab `2` existed) | `POST /org-probe?case=delta`, `org=delta` |
| `captures/echo-013.txt` | Burp A in tab `orgprobe` | `POST /org-probe?case=gamma`, `org=gamma` |
| `captures/echo-014.txt` | Burp B in tab `2` (after target dialog) | `POST /org-probe?case=delta`, `org=delta` |
| `captures/echo-015.txt` | Burp F group send, member `orgprobe` | `POST /org-probe?case=gamma`, `org=gamma` |
| `captures/echo-016.txt` | Burp F group send, member `2` | `POST /org-probe?case=delta`, `org=delta` |
| `captures/echo-017.txt` | WebProbe A | `POST /org-probe?case=gamma`, `org=gamma` |
| `captures/echo-018.txt` | WebProbe B | `POST /org-probe?case=delta`, `org=delta` |
| `captures/echo-019.txt` | WebProbe F group send (1 member) | `POST /org-probe?case=delta`, `org=delta` |

## Burp observations

Layout: tab strip (named/numbered tabs, `+`), Send with
caret menu + Cancel + history arrows, Target field with
edit pencil and HTTP/1–2 toggle, Request (Pretty/Raw/Hex)
and Response (Pretty/Raw/Hex/Render) editors, Inspector
rail, footer status line ("Done", "159 bytes | 2 millis").

| Claim | Evidence |
|---|---|
| Send on the existing `orgprobe` tab returns the echo JSON (counter increments) and the footer reads "159 bytes \| 1 millis" | `shots/01` |
| Editing the request body in the Raw editor and sending returns the new echo response in the same tab | `shots/02` |
| Sending from a new tab with no target opens "Configure target details" (Host/Port prefilled from the Host header, Override SNI, Use HTTPS); the toolbar reads "Target: Not specified" until configured | `shots/03` |
| Tab context menu: Rename tab, Close tab, Close other tabs, Close tabs to the left/right, Add tab to group (submenu → "New tab group"), Reopen closed tab, Tab view settings (submenu) | `shots/04` |
| "Create new group" dialog: Group name field prefilled `Group 1`, "Add tabs to group" checklist of all open tabs with Select all, colour swatches | `shots/05` |
| After creation the strip shows a collapsible "Group 1" band (count badge 2) grouping tabs `orgprobe` and `2`; the Send button gains a caret whose menu (shown open) lists Send (current tab) / Send group in sequence (single connection) / (separate connections) / Send group in parallel (last-byte sync) | `shots/06` |
| Executing "Send group (separate connections)" sends both member tabs (echo-015 gamma, echo-016 delta) | `shots/07`, captures |

Inspector counts for the gamma request (Burp): Request
attributes 2, query parameters 1, body parameters 1,
cookies 0, Request headers 4, Response headers 3.

## WebProbe observations

Layout mirrors Burp: tab strip with `+`, Send + gear menu +
Cancel + arrows, Target field with pencil, Request
(Pretty/Raw/Hex) and Response (Pretty/Raw/Hex/Render)
editors, Inspector rail, footer status line.

| Claim | Evidence |
|---|---|
| Typing a request auto-derives the toolbar target from the Host header ("Target: http://127.0.0.1:18765") and populates the Inspector live; Send needs no dialog | `shots/08` |
| Send returns the echo response with footer "159 bytes \| 3 millis \| HTTP/1.1" | `shots/08` |
| `+` creates a new HTTP tab directly (empty editor, "Target: Not specified"); no menu | `shots/14` |
| Tab context menu: Rename tab, Close tab, Duplicate tab, Close other tabs, Close tabs to the left/right, Reopen closed tab, Add tab to new group... (no Tab view settings entry) | `shots/10` |
| "Create Repeater tab group" dialog: Name field (empty) + colour swatches only; the group is created around the current tab | `shots/11` |
| After creation the grouped tab shows a colour chip before its label; its context menu gains Remove tab from group / Edit group "probe group"... / Ungroup tabs / Close all tabs in group / Send group "probe group" in sequence (single connection) / in sequence (separate connections) / in parallel | `shots/12` |
| Executing "in sequence (separate connections)" from the tab menu sends the group (toast: Sending group "probe group" (1 requests)) | `shots/13`, capture echo-019 |

Inspector counts for the same gamma request (WebProbe):
Request attributes 2, query parameters 1, body parameters
1, Request headers 4, Response headers 3 — no Request
cookies section.

## Comparison

Matches (same observed behaviour both tools): Send cycle
(Request editors Pretty/Raw/Hex, Response Pretty/Raw/Hex/
Render, response arrives in-pane, footer "Done" +
bytes|millis); Inspector section counts for the gamma
request except cookies (attributes 2, query 1, body 1,
headers 4, response headers 3 in both); tab strip with
close buttons and `+`; Rename tab, Close tab, Close other
tabs, Close left/right and Reopen closed tab menu items in
both; tab groups exist in both with a 15-swatch colour
picker, a per-group send in sequence (separate connections)
mode that was executed in both (Burp echo-015/016,
WebProbe echo-019), plus single-connection and parallel
modes present in both menus.

Divergences — each filed separately as an owner decision
(match Burp or keep WebProbe's behaviour as an intended
difference):

1. Group creation membership (#969): Burp tick-box multi-select
   at creation; WebProbe current-tab only.
2. Group strip presentation (#970): Burp collapsible group
   band with name/count; WebProbe per-tab colour chip only.
3. Group-send affordance (#971): Burp Send-button caret menu
   with persistent mode label and "(last-byte sync)"
   annotation; WebProbe tab-menu items only.
4. Untargeted-tab Send (#972): Burp prompts "Configure target
   details" on Send; WebProbe auto-derives the target while
   editing.
5. `+` affordance (#973): Burp opens a menu (HTTP/WebSocket
   tab, new group, reopen, close all); WebProbe creates an
   HTTP tab directly.
6. Tab menu surface (#974): WebProbe has Duplicate tab;
   Burp has Tab view settings submenu.
7. Footer format (#975): WebProbe appends "| HTTP/1.1" to
   the bytes|millis footer.
8. Inspector cookies section (#976): Burp shows Request
   cookies (0); WebProbe has no cookies section.

Not driven: tab rename completion (menu item present in
both), Pretty/Hex view switching detail, in-flight Cancel,
HTTP/2 toggle, Burp's New WebSocket tab, group-send
single-connection and parallel execution (menu presence
only), WebProbe's Repeater settings gear menu beyond
presence.

## Gaps filed

- #969 — Group creation membership differs (owner decision).
- #970 — Group strip presentation differs (owner decision).
- #971 — Group-send affordance differs (owner decision).
- #972 — Untargeted-tab Send differs (owner decision).
- #973 — '+' affordance differs (owner decision).
- #974 — Tab context menu surface differs (owner decision).
- #975 — Send footer format differs (owner decision).
- #976 — Inspector cookies section absent (owner decision).

## Evidence index

- `shots/01` Burp Send on existing tab (beta resend).
- `shots/02` Burp edited request sent (gamma).
- `shots/03` Burp Configure target details dialog on new tab.
- `shots/04` Burp tab context menu.
- `shots/05` Burp Create new group dialog.
- `shots/06` Burp grouped strip + Send caret menu.
- `shots/07` Burp after executed group send.
- `shots/08` WebProbe Send (gamma), auto-derived target.
- `shots/09` WebProbe second tab sent (delta).
- `shots/10` WebProbe tab context menu.
- `shots/11` WebProbe Create Repeater tab group dialog.
- `shots/12` WebProbe grouped tab context menu (group sends).
- `shots/13` WebProbe after executed group send.
- `shots/14` WebProbe new tab via '+' (empty, untargeted).
- `captures/echo-011.txt` … `captures/echo-019.txt` echo-server received requests (see captures table above).
