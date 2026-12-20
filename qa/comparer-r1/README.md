# Comparer — item selection, paste/load and diff windows (part of #605)

Evidence slice for the Comparer tab, next in series order after
Repeater (#977). Both tools are driven live: the same
gamma/delta request pair is compared in Words and Bytes in
each tool (with byte-identical 158-byte items), Paste and
Load are exercised in both, and WebProbe's extra modes and
export are driven. Screenshots are client-area crops with
the main-window title/licence row removed; no
decompile-derived material and no Burp-internal identifiers
beyond observed UI text.

## Probes (literal as typed / observed)

| # | Input | Where |
|---|---|---|
| A | Gamma request, 158 bytes sent form: `POST /org-probe?case=gamma HTTP/1.1`, `Host: 127.0.0.1:18765`, `Content-Type: application/x-www-form-urlencoded`, `Content-Length: 9`, `Connection: close`, body `org=gamma` — sent to Comparer from the Repeater editor | Burp item #5; WebProbe item #2 |
| B | Same shape with `case=delta`, body `org=delta` (158 bytes) | Burp item #6 (Repeater send-to); WebProbe item #5 (loaded from the echo capture of Burp's delta send, byte-identical) |
| C | `paste-probe-text` (16 bytes, clipboard) | Burp Paste → item #7 |
| D | File `req-gamma.txt` (159 bytes verbatim, `Content-Length: 10` as written) | Burp Load → items #8/#9 |
| E | WebProbe raw-file pair: gamma file pasted (153 bytes; clipboard paste normalised CRLF→LF) vs delta file loaded (159 bytes verbatim) | WebProbe items #1/#2 in the first pass |

## Burp observations

Layout: "Select item 1" and "Select item 2" tables
(# / Length / Data, data flattened to one line) sharing one
item list, Paste/Load/Remove/Clear buttons, and under
"Compare ..." only Words and Bytes buttons. The intro text
reads "word- or byte-level comparison".

| Claim | Evidence |
|---|---|
| Items sent from Repeater appear as #5 (gamma, 158) and #6 (delta, 158); the current selections are highlighted independently in the two tables | `shots/01` |
| Words on #5 vs #6 opens "Word compare of #5 and #6 (2 differences)" with Text/Hex tabs, Length 158 both sides, Key Modified/Deleted/Added and a Sync views checkbox; only `gamma`/`delta` tokens are highlighted | `shots/02` |
| Bytes on the same pair opens "Byte compare of #5 and #6 (3 differences)" in Hex view (offsets, hex, ASCII gutter) | `shots/03` |
| Paste adds the clipboard text as a new item (#7, 16, `paste-probe-text`) | `shots/04` |
| Load opens a file chooser dialog (Look In browser, File Name field, Open/Cancel) | `shots/05` |
| Loading `req-gamma.txt` adds it verbatim (159 bytes, `Content-Length: 10` as written) as items #8/#9 | `shots/06` |
| Words on #5 (sent, `Content-Length: 9`) vs #9 (loaded file, `Content-Length: 10`) reports "(1 difference)" — only the length digit is highlighted; no Export affordance is visible in the window (Text/Hex, Length, Key, Sync views, nav arrows) | `shots/07` |
| Reopened at the same default width as the 2026-12-07 run (~1590 px) and maximized in a second capture: still no Export affordance at either width (the 2026-12-07 README's Export mention is not corroborated by its own shots 04/05/06 either; correction filed as #1012) | `shots/15`, `shots/16` |
| The pane icon (≡) only toggles its highlight — no menu opens — and the pane right-click menu is Copy / Send to Decoder / Send to Repeater / Send to Intruder (no Export) | `shots/17`, `shots/18` |

## WebProbe observations

Layout mirrors Burp: Select item 1 / Select item 2 tables
(# / Length / Data), Paste/Load/Remove/Clear, and under
"Compare ..." three buttons: Words, Bytes, Characters
(disabled until both selections are made).

| Claim | Evidence |
|---|---|
| Empty state: both tables show "no matching entries"; compare buttons are greyed | `shots/08` |
| Paste adds the clipboard request as an item (153 bytes; CRLF normalised to LF by the clipboard round-trip) and Load adds the delta file verbatim (159 bytes) via the inline path field | `shots/09` |
| Words on that raw pair reports "(7 differences)" — the count includes line-ending differences between the normalised and verbatim items | `shots/10` |
| Words on the identical 158-byte pair (#2 gamma vs #5 delta) reports "(2 differences)" — the same count as Burp on the same bytes | `shots/11` |
| Bytes on the identical pair reports "(2 differences)" in Hex view (Burp reports 3 on the same bytes) | `shots/12` |
| Characters on the identical pair reports "(2 differences)" in a "Character compare" window — a mode Burp does not offer | `shots/13` |
| The result window has Text/Hex radios, Sync views, and an Export button beside a defaulted path field (`/tmp/comparer.html`); Export writes the highlighted HTML page (committed as `captures/wp-export.html`) and toasts "Comparison written to /tmp/comparer.html" | `shots/14`, captures |

In the Repeater editor, WebProbe's context menu splits the
destination three ways: "Send to Comparer", "Send response
to Comparer", "Send request and response to Comparer". The last two
appear only when the tab has a response (`has_response` in
`repeater_ops::request_menu`).

## Comparison

Matches (same observed behaviour both tools): shared item
list with independent selections in two tables
(# / Length / Data); Paste adds a clipboard item and Load
adds a file item in both; Word compare on the identical
158-byte pair reports 2 differences in both tools with the
same tokens highlighted; window title format
"{Word|Byte} compare of #A and #B (N differences)" in both;
Modified/Deleted/Added key, Text/Hex views, Length lines
and a Sync views checkbox in both result windows.

Divergences — each filed separately as an owner decision
(match Burp or keep WebProbe's behaviour as an intended
difference):

1. Characters mode (#988): WebProbe offers it; Burp offers
   only Words and Bytes.
2. Byte-diff counting (#989): on the identical pair Burp
   reports 3 differences, WebProbe 2 (same four substituted
   bytes in two runs).
3. HTML export (#990): WebProbe's result window exports an
   HTML page; Burp's result window shows no Export
   affordance at default width or maximized, nor in its
   pane menus (shots/15–18; correction to the 2026-12-07
   README filed as #1012).
4. Load affordance (#991): Burp opens a file chooser;
   WebProbe reads an inline path field (unreadable paths
   toast an inline error).
5. Send-to-Comparer entries (#992): WebProbe's Repeater
   menu splits request/response/both; Burp's Repeater menu
   has a single "Send to Comparer" (both menus captured
   with the same request and no selection).

Not driven: result-window navigation arrows, Sync views
effect, Hex tab inside Word mode, Remove/Clear clicks,
response-only item sends (menu presence only), Burp's
pre-seeded shop.example.test items (#1–#4 in shots/01).

## Gaps filed

- #988 — Characters mode exists only in WebProbe (owner
  decision).
- #989 — Byte-diff counting differs (owner decision).
- #990 — HTML export exists only in WebProbe (owner
  decision).
- #991 — Load affordance differs (owner decision).
- #992 — Send-to-Comparer entries differ (owner decision).
- #1012 — Correction: 2026-12-07 README Export claim (filed
  separately; old qa dir not edited in place).

## Evidence index

- `shots/01` Burp Comparer tab (items, selections, Words/Bytes).
- `shots/02` Burp Word compare #5/#6 (2 differences).
- `shots/03` Burp Byte compare #5/#6 (3 differences, Hex).
- `shots/04` Burp after Paste (item #7).
- `shots/05` Burp Load file chooser dialog.
- `shots/06` Burp after Load (items #8/#9).
- `shots/07` Burp Word compare #5/#9 (1 difference).
- `shots/08` WebProbe Comparer empty state.
- `shots/09` WebProbe items after Paste + Load.
- `shots/10` WebProbe Word compare on raw-file pair (7 differences).
- `shots/11` WebProbe Word compare on identical 158-byte pair (2 differences).
- `shots/12` WebProbe Byte compare on identical pair (2 differences).
- `shots/13` WebProbe Character compare (2 differences).
- `shots/14` WebProbe Export button + success toast.
- `shots/15` Burp compare window at default width (no Export).
- `shots/16` Burp compare window maximized (no Export).
- `shots/17` Burp compare pane icon toggled (no menu).
- `shots/18` Burp compare pane right-click menu (no Export).
- `shots/19` Burp Repeater editor menu (single Send to Comparer).
- `shots/20` WebProbe Repeater editor menu (three Comparer entries).
- `captures/wp-export.html` WebProbe exported comparison page.
