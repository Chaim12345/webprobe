# WebProbe driven through rerun `egui_mcp` — 2026-12-07

Re-drive of the #605 surface list using the in-process inspection stack landed
in #718 (`eframe/inspection` behind the `mcp` feature) instead of the dijdzv
AT-SPI server. Goal: prove the new stack can drive the same tabs by label and
widget id, with no AT-SPI/D-Bus and no xdotool coordinate math.

## Setup

- Tip `fe9d3ebb` (merge of #733) built with `cargo build --bin webprobe
  --features mcp`.
- Launched with `EGUI_INSPECTION=1`, `WEBPROBE_PORT=18080`,
  `--temporary-project --disable-extensions`, on Xvfb `:95`.
- Inspection listener on `127.0.0.1:5719`; driven with rerun `egui-mcp`
  0.4.0 over stdio (`ui_attach`, `ui_widget_tree`, `ui_click`, `ui_type_text`,
  `ui_press_key`, `ui_screenshot`).
- Origin: the same raw-request echo server as the earlier drives, here
  recording to `upstream/` (index order = arrival order).
- Fresh temporary project, so the only match-and-replace rule is the one added
  during this run.

## Results

| Surface | Driven action | Verified by |
|---|---|---|
| Proxy history | Row select loads request/response/Inspector; right-click opens the full context menu | `shots/01`, `shots/02` |
| Send-to Repeater | Context menu → Repeater loads the request in a new tab; body edited, Send | `shots/03`, `upstream/01` (`x=9&y=2`) |
| Intruder | Send-to Intruder, § position around `1` in `x=1&y=2` (Home + 2×Right + Shift+Right), payloads 7 and 8, Start attack | `shots/04`, `upstream/02`–`03` |
| Decoder | Base64 decode of `aGVsbG8gd29ybGQ=` | `shots/05` → `hello world` |
| Comparer | Two proxy requests sent to the shared item list, one per pane, Words compare | `shots/06` (4 differences) |
| Organizer | Send to Organizer, Inbox entry with status New | `shots/07` |
| Logger | Rows attributed to Proxy / Intruder / Repeater with status and length | `shots/08` |
| Match and replace | Request-body rule `x=1` → `x=999`, proxied request rewritten upstream | `shots/09`, `upstream/05` |
| Match and replace, two rules | Second rule added and edited; first row keeps its own values, distinct widget ids | `shots/10` (#675 regression) |
| Sequencer | Live capture from `/rand` with custom regex `"token": "([a-f0-9]+)"`, stop after 2000, auto-analyze | `shots/11`, `shots/12` |
| Intercept | Intercept on, request held with body visible, Forward releases it | `shots/13`, `shots/14`, `upstream/06` |

Sequencer summary from the run: 2000 samples, 0 errors, token length 32,
pooled byte entropy 3.9999 bits/byte, 2000 unique tokens, pooled character
entropy 3.9999 (effective alphabet 16.00), chi-square 10.9650 (df 15,
p = 0.7551).

## What this replaces

| | dijdzv + AT-SPI (old default) | rerun `egui_mcp` (this run) |
|---|---|---|
| Transport | a11y bus (AT-SPI), D-Bus | in-process inspection protocol on 127.0.0.1:5719 |
| Connection cost | one bus connection per call (leak fixed in #694) | none — the app publishes its own tree |
| Label/id targeting | roles from the a11y bridge | egui widget ids, stable within a frame |
| Right-click menus | needed `xdotool` at coordinates in some cases | `ui_click` with `button: "secondary"` on the widget id |
| Keyboard | `xdotool key` to the focused window | `ui_press_key` / `ui_type_text` into a widget id |
| Screenshots | `import`/`scrot` on the X display | `ui_screenshot` (client area only) |
| Coordinate math | OCR label map + crop offsets | none |

Everything above was driven with the six `ui_*` tools listed in Setup; no
`xdotool` calls and no OCR were used for this pass.

## Friction found

1. `ui_press_key` modifiers are an object (`{"ctrl": true}`), not a string —
   `"ctrl+a"` is rejected, and `ctrl` does not select-all inside a text edit;
   `command` does (Cmd on Mac, Ctrl elsewhere). Worth a doc line upstream.
2. Widget ids are positional and shift when rows are added (a history row's id
   is reused by the next row after new traffic). Every batch re-reads the tree
   before clicking, which the tool's own guidance already recommends.
3. Context menus overlay the table: a second row click in the same batch can
   land on the open menu. One menu action per batch, then verify.
4. `ui_attach` is per MCP session. The harness must keep one server process per
   drive (or re-attach per call batch), unlike the AT-SPI server which stays
   attached globally.

## Harness

`egui-mcp-rerun` is registered next to the existing `egui-mcp` entry so both
stacks are available; the AT-SPI server stays as fallback until the other
lanes migrate. Both need the app launched appropriately: the rerun stack needs
a `--features mcp` build with `EGUI_INSPECTION=1`.

## Evidence index

- `shots/01`–`14` — one screenshot per surface listed above (client area only,
  no desktop or host chrome).
- `upstream/01`–`06` — raw request as the origin received it: Repeater `x=9`,
  Intruder payloads 8 and 7, proxied `/three`, match-and-replace `x=999`,
  intercept-forwarded `/held2`.
