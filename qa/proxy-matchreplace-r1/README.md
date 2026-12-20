# Proxy match-and-replace — rule behaviour parity (part of #605)

Evidence slice for the Proxy Match and replace tab, last in
the agreed parity order from #605 (after Organizer). The same
four rules are created in both tools and fired through each
tool's proxy against a local echo server, which records the
request it actually receives; response-side replacement is
checked in what the client receives back and in HTTP history.
Screenshots are client-area crops with the main-window
title/licence row removed; no decompile-derived material and
no Burp-internal identifiers beyond observed UI text.

## Probes (literal as typed)

Rules created in WebProbe:

| # | Direction | Match | Replace | Comment | Regex |
|---|---|---|---|---|---|
| W1 | Request body | `org=alpha` | `org=replaced` | `probe body rule` | off |
| W2 | Request header | `X-Probe: one` | `X-Probe: two` | `probe header rule` | off |
| W3 | Request first line | `case=[a-z]+` | `case=regexed` | `probe regex rule` | on |
| W4 | Response body | `body_len` | `bodylen` | `probe response rule` | off |

Rules created in Burp (same shapes; body literal adapted to
the item each tool carries):

| # | Type | Match | Replace | Comment | Regex match |
|---|---|---|---|---|---|
| B1 | Request body | `org=beta` | `org=replaced` | `probe body rule` | off |
| B2 | Request header | `X-Probe: one` | `X-Probe: two` | `probe header rule` | off |
| B3 | Request first line | `case=[a-z]+` | `case=regexed` | `probe regex rule` | on |
| B4 | Response body | `body_len` | `bodylen` | `probe response rule` | off |

Requests fired through the proxy (echo server on
`127.0.0.1:18765` records what arrives):

| Tool | Request | Server saw |
|---|---|---|
| WebProbe | POST `/mr-probe?case=alpha`, body `org=alpha` | body `org=replaced`, Content-Length recomputed 9 → 12 |
| WebProbe | POST `/mr-probe?case=gamma`, body `org=gamma` (negative control) | body unchanged `org=gamma` |
| WebProbe | POST `/mr-probe?case=delta`, header `X-Probe: one`, body `org=delta` | header `X-Probe: two`, body unchanged |
| WebProbe | POST `/mr-probe?case=omega`, body `org=zeta` | request line `case=regexed` |
| WebProbe | POST `/mr-probe?case=tau9`, body `org=tau9` | request line `case=regexed9` (regex `[a-z]+` stops at the digit; partial-substring replace) |
| WebProbe | POST `/mr-probe?case=theta`, body `org=theta` | client received response key `bodylen` instead of `body_len` |
| Burp | POST `/mr-probe?case=beta`, body `org=beta` | body `org=replaced` (echo `body_len` 12) |
| Burp | POST `/mr-probe?case=kappa`, header `X-Probe: one`, body `org=kappa` | header `X-Probe: two`, body unchanged `org=kappa` |
| Burp | POST `/mr-probe?case=sigma`, body `org=sigmax` | request line `case=regexed` |
| Burp | POST `/mr-probe?case=tau9`, body `org=tau9` | request line `case=regexed9`; client received response key `bodylen` |

Rule counts are matched (4 per tool); every rule is enabled
and carries the comment literal shown.

## Echo-server captures

The echo server saved every request it received, committed
under `captures/` as `echo-001.txt` … `echo-010.txt`
(byte-identical received requests). Counts reconcile to the
probe table: 10 captures = 6 WebProbe probes (echo-001…005
and echo-010) + 4 Burp probes (echo-006…009).

| Capture | Probe | Received (first line / salient lines) |
|---|---|---|
| `captures/echo-001.txt` | WebProbe W1 | `POST /mr-probe?case=alpha`, body `org=replaced` |
| `captures/echo-002.txt` | WebProbe negative control | `POST /mr-probe?case=gamma`, body `org=gamma` |
| `captures/echo-003.txt` | WebProbe W2 | `POST /mr-probe?case=delta`, header `X-Probe: two`, body `org=delta` |
| `captures/echo-004.txt` | WebProbe W3 | `POST /mr-probe?case=regexed`, body `org=zeta` |
| `captures/echo-005.txt` | WebProbe W4 request | `POST /mr-probe?case=regexed`, body `org=theta` (response rule is client-side; see shots/07) |
| `captures/echo-006.txt` | Burp B1 | `POST /mr-probe?case=beta`, body `org=replaced` |
| `captures/echo-007.txt` | Burp B2 | `POST /mr-probe?case=kappa`, header `X-Probe: two`, body `org=kappa` |
| `captures/echo-008.txt` | Burp B3 | `POST /mr-probe?case=regexed`, body `org=sigmax` |
| `captures/echo-009.txt` | Burp B3 partial + B4 request | `POST /mr-probe?case=regexed9`, body `org=tau9` |
| `captures/echo-010.txt` | WebProbe W3 partial | `POST /mr-probe?case=regexed9`, body `org=tau9` |

## Burp observations

Layout: "HTTP match and replace rules" table (Enabled / Item
/ Name / Match / Replace / Type / Comment) with
Add/Edit/Remove/Up/Down buttons and an "Only apply to
in-scope items" checkbox above it; a second "WebSocket match
and replace rules" table sits below on the same tab. Add
opens a dialog (Settings mode / Script mode tabs, Type
dropdown, Comment, Match, Replace, "Regex match" checkbox,
Original request pane with Test button and Auto-modified
request pane).

| Claim | Evidence |
|---|---|
| The tab ships disabled preset rules (rows visible: Emulate Edge, Emulate iOS, Emulate Android, Require non-cached response ×2, Hide Referer header) | `shots/01` |
| An "Only apply to in-scope items" checkbox sits above the HTTP table, and a second one above the WebSocket table | `shots/01` |
| Add opens the "Add match/replace rule" dialog with Type dropdown, Comment/Match/Replace fields, Regex match checkbox and Original/Auto-modified test panes | `shots/02` |
| The four probe rules are listed enabled at the bottom of the table with Type Literal/Literal/Regex/Literal and their comments | `shots/03` |
| History keeps the pre-rule text: the table URL shows the modified `/mr-probe?case=regexed9`, the Original request pane shows `POST /mr-probe?case=tau9`, and the Auto-modified response pane shows `"bodylen": 8` | `shots/04` |

Item values observed in Burp table rows: Request header,
Response header, Request body, Request first line, Response
body. The Type column reads `Literal` or `Regex`.

## WebProbe observations

Layout: "HTTP match and replace rules" page with separate
Request rules and Response rules tables. Columns: On
(checkbox), Direction (combo), Match/regex field, Replace
field, Comment field, Regex checkbox, move/Remove buttons;
"+ request rule" / "+ response rule" buttons add rows.
WebSocket rules live separately in Proxy settings.

| Claim | Evidence |
|---|---|
| Both tables start empty: "(no rules)" under Request rules and Response rules | `shots/05` |
| All four probe rules sit inline-editable in the tables (Request body / Request header / Request first line with Regex ticked / Response body), comments stored | `shots/06` |
| History rows show the modified URLs (`/mr-probe?case=regexed` ×2 and `/mr-probe?case=regexed9`); the selected `regexed9` row's Request pane shows `case=regexed9` and its Response pane shows `"bodylen": 8` | `shots/07` |
| "WebSocket match and replace rules" with its own "Only apply to in-scope items" checkbox is under Proxy settings (Proxy pane), not on the Match and replace tab | `shots/08` |

## Comparison

Matches (same observed behaviour both tools): the three
request rules fire identically at the server (echo-server
observed — see captures below): request-body literal
(Content-Length recomputed after replacement), request-header
literal, and request-first-line regex. The response-body
rule fires identically client-side in both tools (the client
received `bodylen` although the echo server sent `body_len`;
it acts on the upstream response).
Regex replacement is partial-substring in both (`case=tau9`
→ `case=regexed9` in both tools). Non-matching traffic passes
unchanged (WebProbe `org=gamma` negative control; Burp
`org=kappa` body untouched by the header rule). Per-rule
enabled state and comment text are stored in both. Direction
labels match for every scope observed in table rows.

Divergences — each filed separately as an owner decision
(match Burp or keep WebProbe's behaviour as an intended
difference):

1. Rule editing surface (#938): Burp edits rules in a modal
   dialog with Settings/Script modes and a live test pane;
   WebProbe edits inline in the table.
2. In-scope toggle for HTTP rules (#939): Burp has "Only
   apply to in-scope items" above the HTTP table (and above
   the WebSocket table); WebProbe has it only for WebSocket
   rules.
3. Default rule set (#940): Burp ships disabled presets;
   WebProbe starts with no rules.
4. WebSocket rules placement (#941): Burp puts the WebSocket
   table on the Match and replace tab; WebProbe puts it in
   Proxy settings.
5. Original message retention (#942): Burp history panes can
   show Original vs Auto-modified text; WebProbe history
   shows only the modified text.

Not driven: Request param name/value scopes, blank-match
header addition, blank-replace header removal, rule ordering
interactions, WebSocket rule firing, the in-scope-only
effect itself, Burp's Script mode and Test pane action,
HTTPS traffic.

## Gaps filed

- #938 — Rule editing surface differs (owner decision).
- #939 — HTTP in-scope toggle absent (owner decision).
- #940 — Default preset rules differ (owner decision).
- #941 — WebSocket rules placement differs (owner decision).
- #942 — History original-message retention differs (owner
  decision).

## Evidence index

- `shots/01` Burp Match and replace tab (presets, in-scope checkbox, WebSocket table).
- `shots/02` Burp Add match/replace rule dialog.
- `shots/03` Burp rule table bottom (four probe rules enabled).
- `shots/04` Burp HTTP history (modified URL, Original request, Auto-modified response).
- `shots/05` WebProbe Match and replace empty tables.
- `shots/06` WebProbe rule tables with the four probe rules.
- `shots/07` WebProbe HTTP history (modified rows, replaced response).
- `shots/08` WebProbe Proxy settings WebSocket rules section.
- `captures/echo-001.txt` … `captures/echo-010.txt` echo-server received requests (see captures table above).
