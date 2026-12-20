# UI/UX retest — 2026-11-29

Follow-up to `qa/MCP-UAT-2026-11-29.md`. The four reproducible UAT defects were
fixed, then the responsive surfaces and the main local-only workflow were
re-tested at 1440×900, 1024×768 and 800×600.

## Fixed defects

1. **Repeater crash on an empty tab list** — `app/src/ui/repeater.rs` now draws
   an empty state instead of indexing `repeats[0]`; Send and paste paths are
   guarded too. Regression test:
   `ui::tests::repeater_fix_tests::empty_repeater_renders_without_panicking`.
2. **Header/tab collision at 1024 and 800** — the tool-tab row reserves the
   utilities' width and moves non-fitting tabs into **More ▾**
   (`app/src/ui/mod.rs`). The project title is painted only when it fits.
3. **Discover unreachable at 800×600** — the Discover page is vertically
   scrollable; the setup actions are reachable (`app/src/ui/target.rs`).
4. **Scanner “Group by” clipped at 800×600** — the issue filter keeps the
   “Group by” label and combo together on their own row when narrow
   (`app/src/issue_view.rs`).

## Additional retest fixes

- Dashboard rail narrows to 300 px at 800; Summary stacks vertically below
  700 px and scrolls, so Task configuration / progress / log are reachable.
- Logger's capture bar and controls use two rows at 800; Search, Logging,
  Clear and Export are no longer clipped.
- Extensions' introductory text wraps.
- Hotkey Settings keeps the missing-command note as a `—` tooltip at 800
  instead of clipping it.

## Local-only functional checks

| Flow | Result | Evidence |
|---|---|---|
| Proxy → local HTTP request → history row | PASS | local responder on `127.0.0.1:17666`, proxy on 6566 |
| History row → Repeater (Ctrl+R) → Send | PASS | `HTTP/1.0 200 OK`, 1,562 bytes |
| Repeater response Pretty / Raw / Hex | PASS | status, headers and body in all three views |
| History row → Intruder (Ctrl+I) → Add $ | PASS | request carried, `$$` position inserted, 1 position shown |
| Proxy Intercept on → held request → Forward | PASS | held row displayed, status bar `1 held`, history row received 200 |
| Decoder Base64 decode | PASS | `aGVsbG8=` → `hello` in a new stage |
| Command palette `Ctrl+K` → `Go to Intruder` | PASS | (covered by the original UAT pass) |
| Discover scroll to setup actions | PASS | `05-discover-scrolled-800.png` |

## Screenshots

| File | What it shows |
|---|---|
| `01-scanner-800.png` | Scanner filter wrapped; Group by fully visible |
| `03-dashboard-scroll-800.png` | Dashboard after scrolling; side cards visible |
| `04-dashboard-1024.png` | Summary stacked and scrollable at 1024 |
| `05-discover-scrolled-800.png` | Setup checklist and actions reachable |
| `06-logger-800.png` | Logger controls on two rows, nothing clipped |
| `07-settings-hotkeys-800.png` | Hotkeys table at 800 with tooltip fallback |
| `08-dashboard-1440.png` | Wide Dashboard, two-column summary |
| `09-more-menu-1024.png` | Tool-tab overflow menu at 1024 |

## Remaining boundaries

- Wide data tables (Proxy history, Logger, Extensions, Target site map) keep
  Burp's horizontal scrolling at 800 instead of shrinking every column.
- Intercept response handling was not exhaustively re-tested; only the held
  request → Forward → history path was exercised.
- No external targets were scanned. Active Scan, Report, and Clear issues were
  not invoked in this retest.

## Verification

- `cargo fmt --all -- --check` passes.
- `cargo test --bin webprobe`: **165 passed, 0 failed**.
