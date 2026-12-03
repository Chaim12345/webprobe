# WebProbe UAR programme — plan (2026-11-30)

Full user-acceptance review of the WebProbe desktop app: every screen, every
button, every menu item. Deliverables are user stories, a storybook with real
screenshots, user-flow maps, a generated test matrix, and a QA + UI/UX report.

Baseline: branch `parity/2026-11-17`, `tasks.json` says 130/142 done.

## 1. What "UAR" means here

| Layer | Question it answers | Deliverable |
|---|---|---|
| User stories | What is the product *for*, per tool? | `USER-STORIES.md` |
| Storybook | What does each screen look like in each state? | `storybook/*.md` + `shots/` |
| Flow maps | How does a user move between screens to finish a job? | `FLOWS.md` (Mermaid) |
| Test matrix | What must be true for every control? | `TEST-MATRIX.md` |
| QA run | Does it actually behave that way? | `QA-REPORT.md` |
| UX analysis | Is the behaviour findable, consistent, forgiving? | `UX-FINDINGS.md` |

## 2. Harness (how the app is driven)

* Build `app` with `--features mcp`: the app then serves `egui-mcp-client`'s IPC
  socket and exposes an AccessKit (AT-SPI) tree.
* Build the vendored `vendor/egui-mcp-server` (MCP server over stdio).
* `scripts/uar/up.sh` starts Xvfb + a private D-Bus session + AT-SPI + the app
  with scripted-run switches (`WEBPROBE_NO_AUTOSAVE`, `WEBPROBE_TEMP_PROJECT`,
  `WEBPROBE_NO_START_SCREEN`, fixed ports 6566/6567).
* `scripts/uar/backend.py` is the origin server on `127.0.0.1:8008` (fixed
  status mix, plus the two pages the Comparer loads); `up.sh` starts it and
  `down.sh` stops it, so the suite needs no hand-made fixture.
* `scripts/uar/mcp.py` is a stdio MCP client: `list`, `tree`, `find`, `shot`,
  `click`, `dclick`, `rclick`, `drag`, `key`, `type`, `scroll`, `call`.

The UI tree is the **authoritative control inventory**: it is read from the
running app, not from the source, so painted/hand-drawn widgets are included.

## 3. Phases

### P0 — Environment and harness
Install Rust 1.100.0, X11/GL dev packages, AT-SPI, Xvfb. Build app + server.
Gate: `mcp.py list` returns tools; `mcp.py tree` returns a non-empty tree.

### P1 — Control inventory
For each of the 17 tabs and every sub-tab: dump the UI tree, save it, and list
controls with role, label, enabled state. Diff against `docs/PRD-UI.md` to find
controls that are present-but-disabled or missing.

### P2 — User stories
One story per user job, grouped by tool, each with verifiable acceptance
criteria. Stories are written from the *product* view (what a pentester does),
not from the code.

### P3 — Storybook
One page per screen. Each page: purpose, entry points, states
(empty/loading/error/populated), annotated screenshot, controls table, and the
related stories.

### P4 — Flow maps
Mermaid diagrams: proxy-intercept flow, history→repeater→intruder flow,
scan→issue→report flow, project lifecycle, settings/hotkeys, extension install,
collaborator, decoder/comparer/sequencer.

### P5 — Test matrix + generated tests
Every control gets at least one row: id, screen, control, precondition, action,
expected result, and an executable step (MCP coordinates or label). Automated
tests are generated for the deterministic subset (navigation, dialogs,
toggles, filters, editors, palette, menus) and run against the live app.

### P6 — QA run + report
Execute the automated suite plus scripted manual scenarios. Record pass/fail
with screenshot evidence. Produce `QA-REPORT.md` (verdict, coverage numbers,
defects) and `UX-FINDINGS.md` (heuristic review with severity).

## 4. Coverage targets

* 17 tabs, every sub-tab, every dialog and popup reachable from them.
* Every menu item in `WebProbe / Project / Intruder / Repeater / View / Help`,
  including disabled items (assert *why* they are disabled).
* Every toolbar button, toggle, filter input, table header, context-menu item.
* Every settings page in the Settings window.
* Keyboard: command palette, hotkeys, intercept shortcuts, find-in-message.

## 5. Honesty rules

* A control counts as *verified* only if the live app was exercised and the
  observed result is recorded (text or screenshot).
* Anything not exercised is listed in "Not verified" with the reason.
* Do not push to the repo or open a PR unless asked.

## 6. Status (end of run, 2026-11-30)

| Phase | Deliverable | State |
|---|---|---|
| P0 harness | `scripts/uar/{up,down}.sh`, `mcp.py`, `driver.py`, `seed.py`, `backend.py`, `suite.py` | Done |
| P1 inventory | UI-tree dumps + `storybook/shots/tab-*.png`, `settings-*.png`, `state-*.png` | Done |
| P2 stories | `USER-STORIES.md` (42 stories) | Done |
| P3 storybook | `storybook/README.md` + 12 pages | Done |
| P4 flows | `FLOWS.md` (9 Mermaid maps) | Done |
| P5 matrix + tests | `TEST-MATRIX.md` (54 executable checks) | Done |
| P6 report | `QA-REPORT.md`, `UX-FINDINGS.md` | Done |

Outcome on the original branch: 54/54 checks pass (not re-run on the merged branch; see the status note in QA-REPORT.md). Two defects found and fixed in this branch:
D-02 (column headers did not sort on click - the column chooser's frame-level
click sense swallowed the cell click) and D-05 (Repeater result line had no
status code). Five minor UI/UX items remain open (D-06 to D-10). D-01, D-03
and D-04 from the earlier partial run are closed as not reproducible or fixed.

Re-run with `scripts/uar/up.sh`, `scripts/uar/seed.py`, then
`python3 scripts/uar/suite.py` (exits non-zero if any check fails).
