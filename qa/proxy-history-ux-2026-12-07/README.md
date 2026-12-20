# Proxy history UX — counts, empty states, hover, cell tooltips (#699, #700)

Verification for the two proxy-history issues, driven live through rerun's
in-process `egui_mcp` (the same stack as `qa/egui-mcp-drive-2026-12-07/`):
no AT-SPI, no xdotool, no OCR.

## Setup

- Tip built with `cargo build --bin webprobe --features mcp`, launched with
  `EGUI_INSPECTION=1`, `WEBPROBE_PORT=18080`, `--temporary-project
  --disable-extensions` on Xvfb `:95`.
- Traffic seeded through the proxy from curl to the raw-request echo origin
  (`upstream/` = the requests as the origin received them, arrival order):
  `POST /two`, `GET /one?a=1`, and one long path chosen to truncate in the
  URL column.

## #700 — visible count and empty states

| Step | Evidence |
|---|---|
| Empty capture: count reads `0 of 0`; body says no traffic captured yet, with no filter action offered | `shots/01` |
| After seeding: count reads `3 of 3` without hovering anything | `shots/02` |
| Search `zzzznomatch` hides everything: count `0 of 2`, body distinguishes captured-but-hidden and offers **Show all items** | `shots/06` |
| Clicking it clears the search/filters, rows return, count back to `2 of 2` | `shots/07` |
| At 900px wide the strip, search, switch and count still do not collide | `shots/08` |

Invalid-regex feedback is unchanged (the filter bar still reports a broken
pattern above the table).

## #699 — row hover and truncated-cell tooltips

| Step | Evidence |
|---|---|
| Hovering the truncated URL cell shows the full path in a delayed tooltip | `shots/03` |
| Hovering a plain row shows the hover wash; the short `/two` cell shows no tooltip | `shots/04` |
| The wash also reads over a zebra-striped row | `shots/05` |
| Regression: left-click selection and the right-click context menu still work, panes load on selection | `shots/09` |

Two findings from the drive, both fixed in the implementation:

1. The row's own hover sense never reports hovered — the cells `render`
   places afterwards occlude it. Hover is therefore decided from the
   pointer position against the row rect, and painted after `render` as a
   translucent wash so it reads over zebra/highlight rows too.
2. A wash of the selection colour itself is invisible in the light palette
   (the selection colour is `0xEBF1F6`). The wash uses a deeper step of it
   (`gamma_multiply(0.72)` at alpha 150), measured at (204,207,209) over a
   plain row against zebra (250,250,250) and selection `0xEBF1F6`.

## Tests

- `history_filter::tests::count_label_is_shown_of_total`
- `history_filter::tests::empty_hint_distinguishes_an_empty_capture_from_all_hidden`
- `history_filter::tests::show_all_restores_visibility_and_keeps_the_popup_state`
- `table::tests::cell_tooltip_decision_uses_the_real_text_width`
- Full bin suite: 261 passed, 2 ignored. Clippy `-D warnings` clean.

## Evidence index

- `shots/01`–`09` — one screenshot per step above (client area only).
- `upstream/*.bin` — the seeded proxied requests as received by the origin.
