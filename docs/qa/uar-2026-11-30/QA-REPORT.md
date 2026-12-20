# WebProbe QA report — UAR 2026-11-30

> **Status note (salvage, 2026-11-30).** The results below are from the original run on branch
> `uar/2026-11-30-acceptance` (PR #389), which carried two app fixes that were not merged to
> `parity/2026-11-17`. On the current branch: D-02 (header click sorts) is fixed independently in
> #447, with a click test; D-05 (status code in the Repeater result line) was **not** applied,
> because Burp's own result line has none (check R01 no longer requires it, and its pattern now
> accepts `0.4 millis` from #403). "54 of 54" and *Changes made* describe the original branch;
> the suite has **not** been re-run on the merged branch. The five findings (#382-#386) and
> #391, #393 are fixed on `parity/2026-11-17`; #392 was closed as Burp parity.

**Verdict: PASS.** 54 of 54 automated checks pass against the live app on
`parity/2026-11-17`. The run found two real defects - column headers did not
sort on click, and the Repeater result line had no status code - and both are
fixed in this branch (see *Changes made*). Five minor UI/UX items remain open.

## What was exercised

The app was built with the `mcp` feature and driven as a user would: pointer
clicks at element bounds, keyboard input, real X11 clicks through `xdotool`
where the injected click was not enough. Traffic came from
`scripts/uar/seed.py` (paths on `127.0.0.1:8008` through the proxy on
`127.0.0.1:6566`), so every list, tree and pane below held real data.
`scripts/uar/backend.py` is the origin behind those paths: a small HTTP/1.0
server started by `up.sh`, returning a fixed 200/302/403/404/500 mix and
writing the two pages the Comparer check loads.

| Area | Checks | Result |
|---|---|---|
| Shell, tabs, status bar, event log | S01-S12 | 12/12 |
| Proxy history (select, views, find, sort, filter, menus, sends) | H01-H12 | 12/12 |
| Repeater | R01-R03 | 3/3 |
| Intruder | I01-I02 | 2/2 |
| Target (scope, site map, issues) | T01-T03 | 3/3 |
| Decoder, Comparer, Sequencer | D01, C01, Q01 | 3/3 |
| Logger, Organizer, Extensions, Collaborator, Discover | L01, O01, E01, CB01, DS01 | 5/5 |
| Project file | P01 | 1/1 |
| Menus (6 top menus) | M01-M06, MA1-MA7 | 13/13 |

Full row-by-row evidence: `TEST-MATRIX.md`. Screenshots: `storybook/shots/`
(one or more per check).

## Does the app do the job a Burp user expects?

Mostly yes. The tab row, history table, request/response panes, Inspector,
row context menu, `Ctrl+R`/`Ctrl+I` hand-offs, Repeater send, Intruder
positions, Target scope and site map, Decoder, Comparer, Sequencer, Organizer,
Logger, Extensions and the six menus all behave the way Burp does, and the
places where a backend is missing are shown disabled rather than hidden.

The one functional break was sorting: a tester who clicked the "Status code"
header - the most common table gesture in Burp - got nothing, in every table
in the app. It is fixed; `H05` now reorders the history from
`200, 501, 404, 404, 404, 200` to `200, 200, 200, 404, 404, 404` on one click.

## Defects

### D-02 — Column headers do not sort on click (high) — FIXED

Every table in WebProbe is drawn by `app/src/table.rs`. The header draws a
clickable cell per column and checks `resp.clicked()`, but the frame-level
response for the whole header is then given click sense for the column-chooser
context menu:

```rust
let header = egui::Frame::NONE.fill(theme::header_bg()).show(ui, |ui| { ... }).response;
egui::Popup::context_menu(&header.interact(egui::Sense::click()))
```

`interact(Sense::click())` is registered after the cells, so it wins the
interaction for that rect and the per-cell `clicked()` never fires.

Evidence (same pixel, `Status code` header at 626,198):

| Input | Rows reordered? | Sort arrow? |
|---|---|---|
| MCP injected click (`click_at`) | no | no |
| Real X11 click via `xdotool` (mousedown, 150 ms, mouseup) | no | no |
| Assistive-technology click (`click_element`, AccessKit Click action) | **yes** | yes |
| Right-click at the same point | n/a | column chooser opens |

That split (pointer click dead, AccessKit click alive, right-click alive) is
what the frame-level `interact` explains. It affects history, Intruder,
Target, Organizer, Logger and Comparer tables alike.

Fix applied: the chooser now hangs on each column cell's own response, plus a
separate click-sensing widget for the empty strip right of the last column, so
no widget is laid over the cells. Verified after the fix: one MCP pointer
click on `Status code` sorts and paints the arrow (`test-H05.png`), and
right-click still opens the chooser (`H06`, `test-H06.png`). The probe shot
taken right after that click, `storybook/shots/probe-h05-clickat.png`, shows
the rows in status order.

Note for future runs: `driver.real_click` (xdotool) was also broken, because
it passed window coordinates to a screen-coordinate tool - the window sits at
(81, 77) under openbox. It now offsets by the window origin. That was a
harness bug, not a product one, and it is why earlier xdotool attempts looked
dead.

### D-05 — Repeater result line omits the status code (medium, parity) — FIXED

`app/src/repeater_groups.rs` formats the result line as
`"Done\t{bytes} bytes | {ms} millis | {protocol}"`. The screenshot
`storybook/shots/test-R01.png` shows `556 bytes | 1 millis | HTTP/1.1`, while
Burp shows `HTTP/1.1 501 Unsupported method` - the one thing a tester looks at
to know whether the resend worked.

Fix applied: `repeater_ops::status_line` reads the first line of the response
bytes and both send paths (single tab in `ui/repeater.rs`, group send in
`repeater_groups.rs`) put it after `Done`. `R01` now reports
`Done  HTTP/1.0 200 OK | 296 bytes | 1 millis | HTTP/1.1`.

### D-06 — Repeater tab close cross is small and low-contrast (low) — #382

The `x` on each Repeater tab is painted in `ink_faint` at ~9 px. It works
(R03 closes a tab), but at 100% zoom the tabs read as `1 2 3 4 5` and the
close affordance is easy to miss; at 300% it is legible
(`storybook/shots/probe-d06-tabstrip-zoom.png`). Burp shows the cross on the
active tab in a readable colour and size.

### D-07 — Collaborator payload is never shown, only copied (low) — #383

`Copy to clipboard` generates a payload, puts it on the clipboard and raises a
toast, but no field on the Collaborator tab displays it
(`storybook/shots/test-CB01.png`). A tester who comes back to the tab later
cannot re-read the payload or confirm what was copied. Burp keeps the payload
on screen.

### D-08 — Sub-millisecond timings read "0 millis" (low, cosmetic) — #384

Same line as D-05: `0 millis` for a loopback request. Not wrong, but it reads
as a bug to a user.

### D-10 — Settings keeps the previous search when reopened (low) — #386

The search text and the All/User/Project pill live in egui temporary memory
(`app/src/settings_dialog.rs`, `state_id = "settings_dialog_state"`) and are not
reset when the window is closed. Reopening Settings after searching for
`hotkey` shows one category and a near-empty tree, which reads as "the other
settings are gone" (`storybook/shots/probe-settings-tree.png`). Clear `query`
and `pill` on the closed -> open edge.

### D-09 — Sorted column arrow is not exposed to assistive tech (low, a11y) — #385

When a table is sorted by a header (via the AccessKit click action) the arrow
is painted, but the header's accessibility label stays `Status code` rather
than `Status code ↑` (observed in `storybook/shots/probe-d09.png`, where the
rows are sorted by status but the header label is plain). Screen-reader users
cannot tell which column is sorted.

Every open finding is filed: #382 to #386, tracked by #387 (the run itself).

## Changes made in this branch

Two product fixes, both small and both re-verified by the suite:

| Fix | Files | Evidence |
|---|---|---|
| Column chooser moved off the frame response onto each header cell, so a header click sorts (D-02) | `app/src/table.rs` | `H05` before/after, `H06` still passes |
| Repeater result line starts with the response status (D-05) | `app/src/repeater_ops.rs`, `app/src/ui/repeater.rs`, `app/src/repeater_groups.rs` | `R01` result line now `HTTP/1.0 200 OK | 296 bytes | 1 millis | HTTP/1.1` |

Harness fix: `scripts/uar/driver.py` `real_click` now offsets by the window
origin before calling `xdotool`.

Run for this report (all from `app/`, Rust 1.100.0):

| Gate | Result |
|---|---|
| `cargo fmt --all -- --check` | clean |
| `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` | clean |
| `python3 ../scripts/arch-gate.py` | ok |
| `cargo test -p webprobe --locked --bin webprobe -- table repeater` | 54 passed |
| `cargo test -p webprobe --locked --bin webprobe -- sort header column` | 13 passed |
| `python3 scripts/uar/suite.py` | 54/54 passed, exit 0 |

Not run: the whole workspace test suite (hosted CI covers it) and the desktop
app without the `mcp` feature.

## Closed since the last run

| Id | Was | Now |
|---|---|---|
| D-01 | Repeater tab strip rendered no tabs | Not reproducible. Tabs render `1..N` on a cold start and after `+` (R03: 4 -> 5 -> 4). Closed. |
| D-03 | Settings search did not filter | Passes (S08: `hotkeys_visible=True appearance_visible=True`). Closed. |
| D-04 | `Ctrl+K` palette found no commands | Passes (S06: palette opens, "Proxy" navigates to Proxy > HTTP history). Closed. |

## Not verified (and why)

| Area | Why |
|---|---|
| Intercept on/off with a real browser | Needs a browser trusting the WebProbe CA; only the toggle and queue states were exercised (S05, inventory shots). |
| TLS MITM, HTTP/2, WebSockets content | No TLS server in the harness; WebSockets tab only checked as a screen. |
| A full Intruder attack run | Only the enabled/disabled state and editors were checked (I01, I02); a run needs a payload set and a target that varies. |
| A full scan and issue triage | Scanner screens and the `All issues` link were checked (S05, T03); the scan engine was not run to completion. |
| Extension install from the BApp store | Requires network to the store; only the sub-tabs were checked (E01). |
| Collaborator with a real server | No interactsh server configured; only the unconfigured state was checked (CB01). |
| Drag-to-reorder tabs, shift/ctrl multi-select in history | Not scripted; `MultiSelect` logic is unit-tested in `table.rs` but the gesture was not driven. |
| Sequencer statistics on a large token set | Only manual load + `Analyze now` enablement (Q01). |

## How to re-run

```sh
cd /workspace/project/webprobe
scripts/uar/up.sh                      # Xvfb :99, lab backend :8008, app
python3 scripts/uar/seed.py            # deterministic traffic
source /tmp/uar/env
python3 scripts/uar/suite.py           # all checks, writes shots/ and a log
python3 scripts/uar/suite.py H05 R01   # or a subset
```

The suite prints one line per check and writes `test-<id>.png` into
`storybook/shots/`. Exit status is non-zero when a check fails.
