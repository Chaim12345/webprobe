# UI/UX QA round — 2026-12-20

Live desktop round on `parity/2026-11-17` @ `12d4dedb`, driven through the
in-app egui-mcp client (clicks, text, screenshots) plus `qa/qa.sh` for the
inputs the MCP protocol cannot express (modifier shortcuts, real wheel
events, window resizes). Every tool tab, the Proxy sub-tabs and the new
Settings › Appearance customization UI were walked at 1440×900, then
re-checked at 1024×768 and 800×600. Test traffic stayed on loopback
(proxy 6566, local origin 17666).

Headless entry points (REST API, CLI, MCP, Python SDK, Rust SDK) were
covered in the same round by `qa/headless-round-2026-12-20/headless_qa.py`;
see that directory's `qa.log` (42/42 checks passed).

## Findings, ranked by tester impact

Filed as GitHub issues #1668-#1674 on Chaim12345/webprobe.

1. **Toast notifications never appeared in any captured frame.** Actions that
   raise a toast succeeded (importing a theme file changed the accent; importing
   a missing file should raise an error toast), with "Show notifications" on,
   corner Bottom right and 6 s TTL. Either the toast is painted off-screen /
   behind the window, or it is only drained on a later frame that never
   repaints. Could not separate a real regression from a screenshot-timing
   artifact; needs a human check. Evidence: `shots/25-accent-label-on.png`
   (accent applied, no toast), `shots/26-import-missing-no-toast-seen.png`.
2. **Settings search filters the nav but does not bring the matching control
   into view.** Typing `theme` leaves only *User interface → Appearance* in the
   left pane, but the right pane resets to the top of the page; the *Theme file*
   row is several screens further down. `shots/61-settings-search-theme.png`.
3. **Reopened Settings keeps the previous search text and filtered nav.** After
   closing and reopening, the dialog still shows the stale query, so it looks
   filtered with no visible reason. Minor, but confusing for a fresh open.
4. **Match and replace header labels clip at 1024×768.** The right-hand header
   texts (`Direction`, `Match / regex`, `Replace`, `Comment`, `Regex`) are cut to
   `Dir` at the window edge; rule rows overflow into a horizontal scrollbar.
   `shots/55-resize-1024x768.png`.
5. **History filter summary truncates mid-word at 800×600.** The line reads
   `Filter settings: Hiding CSS and image content; hid` with no ellipsis.
   `shots/57-proxy-history-800x600.png`.
6. **Selection is dropped when the selected row is filtered out.** Filtering by
   host or by status clears the message panes (`Select a message to inspect
   it.`). Reasonable behavior, worth knowing before reporting it as a bug.
7. **Light-theme horizontal scrollbars render near-black** (`#2B2B2B`), heavy
   against the light palette (`shots/38-SiteMap.png`, `shots/55-…`). Cosmetic.
8. **Decoder keeps a stale error after the input is fixed.** Picking Base64
   decode on an empty input shows `base64 input must be non-empty and a
   multiple of 4 bytes long (got 0)`; typing valid Base64 afterwards leaves the
   red error in place until the decode is run again. Minor.

## What passed

| Area | Result |
|---|---|
| All 13 tool tabs render (Dashboard, Target, Proxy, Intruder, Repeater, Collaborator, Sequencer, Decoder, Comparer, Site Map/Logger, Organizer, Extensions, WebProbe AI) | PASS |
| Tool-tab overflow `»` at 1024/800 lists the non-fitting tabs | PASS |
| Proxy sub-tabs: Intercept, HTTP history, WebSockets history, Match and replace, Proxy settings | PASS |
| HTTP history sort by Status code (asc/desc), text filter, clear filter, row selection → request/response/Inspector | PASS |
| History row → Ctrl+R (Repeater tab created) → edit → Send → 200 OK, 283 bytes, 39 ms | PASS |
| History row → Ctrl+I (Intruder request carried, Target set) | PASS |
| HTTP history filter dialog (status/MIME/search/extension toggles apply live) | PASS |
| Splitter drag (history table ↔ message pane, via `qa.sh`) | PASS |
| Intercept on → held request → Forward; second request → Drop | PASS |
| Settings › Appearance: palette switch (dark ↔ light, instant), accent picker, square corners, tab rename (`Logger` → `Site Map`), hidden tab (`Discover`), accent tab label, Clock (UTC), window title `QA {project}`, theme export → file, theme import → applied | PASS |
| Settings persistence across restart (`ui.json` reloaded: title, renamed/hidden tabs, accent, palette) | PASS |
| Project history restored after restart (1225 rows, 5xx filter kept) | PASS |
| Command palette Ctrl+K, filtering (`decode` → Base64/HTML/URL decode) | PASS |
| History row context menu (send-to tools, scan, copy, delete, …) | PASS |
| Message editor search highlights (`POST` → 1 highlight) | PASS |
| Decoder Base64 decode (`aGVsbG8=` → `hello`, chained stage) | PASS |
| Times format change (Burp → 12-hour) applied live to the history table | PASS |
| Intruder: Add § position, Simple-list payload, Start attack → results window with request/response panes and Save as CSV/XML | PASS |
| Responsive layout at 1440×900 / 1024×768 / 800×600 (no panics, panes stay usable) | PASS |

## Screenshots

| File | What it shows |
|---|---|
| `shots/01-baseline-proxy.png` | Proxy history, 200 seeded rows, dark palette |
| `shots/02-settings-open.png` | Settings › Appearance, top |
| `shots/03`-`06` | Appearance page scrolled (colours, shape, controls, text sizes, tabs, window, notifications, tables, theme file) |
| `shots/08-theme-dark.png` / `11-light-accent.png` | Palette toggle applied live |
| `shots/09`-`18` | Accent checkbox → colour picker → picked value |
| `shots/21-square-corners.png` | Square corners on |
| `shots/23`-`25` | Tab rename, hidden tab, accent label |
| `shots/30`-`40` | Every tool tab |
| `shots/41`-`43` | History sorted by status, filtered by `host0` |
| `shots/44` | Filter cleared, a row selected, message panes filled |
| `shots/45`-`46` | Repeater request edited and 200 OK response |
| `shots/47` | Intruder after Ctrl+I |
| `shots/48` | HTTP history filter dialog |
| `shots/49`-`52` | Proxy Intercept / WebSockets / Match and replace / Proxy settings |
| `shots/53`-`54` | Command palette, then filtered by `decode` |
| `shots/55`-`57` | 1024×768 and 800×600 layouts |
| `shots/58`-`60` | Restart: project start dialog, restored history, final state |

## Limits and boundaries

- Synthetic **drags do not move the proxy history splitter** through the
  egui-mcp input (press/move/release in one frame); a multi-step xdotool drag
  through `qa.sh` does work, and the splitter was verified that way (accent
  grip line, table grows, message pane shrinks).
- egui-mcp-injected **wheel events do not scroll the Settings pane at
  800×600**; real wheel events through `qa.sh` do. Checked with `qa.sh`
  there.
- Modifier shortcuts (Ctrl+K/R/I) were sent with xdotool; the egui-mcp input
  protocol has no modifier support.
- Resizes were done with xdotool because `ui_resize` belongs to the
  inspection-server app and this build does not run one.
- Background traffic on `127.0.0.1:6566` from another process on this machine
  (a `curl` client) polluted the history during the round; those rows are
  environment noise, not app behavior.
- The WebProbe AI tab was inspected only (endpoint config, empty chat); no
  model calls were made.
- Intercept on → held request → Forward was not exercised this round.
- Wide data tables keep horizontal scrolling at narrow widths instead of
  shrinking every column (same boundary as the 2026-11-29 retest).

## Verification

- Desktop binary: HEAD `12d4dedb`, built 2026-12-20 12:10, `--features mcp`
  (the egui-mcp socket is live, so the in-app MCP client is compiled in).
- Headless harness: `qa/headless-round-2026-12-20/headless_qa.py` →
  42/42 checks (REST API, CLI, MCP, Python SDK, Rust SDK).
- `cargo fmt --all -- --check` passed on the working tree.
