# WebProbe — Conventions

Scope/branch note: this checkout is `qa/uat-definitions-20261130`
(`/root/Documents/Craft Anything/burpsuite`, dirty). The live integration
branch is `parity/2026-11-17`; several items below are documented only on
that branch (`origin/parity/2026-11-17:AGENTS.md`, `:app/Cargo.toml`,
`:scripts/*`, `:qa/*-r1/*`) and are cited as such. On parity the workspace
was later split into many crates (analysis, codec, engine, intruder, …);
this checkout still has the monolithic `app/core` + `app/support` +
`app/report` layout in `/root/Documents/Craft Anything/burpsuite/app/Cargo.toml:307-317`.
Apply the convention, not the exact crate list, when porting.

## Code style

### rustfmt / clippy settings (if present)

- No `rustfmt.toml` / `.rustfmt.toml` / `clippy.toml` found in this checkout
  or on `origin/parity/2026-11-17` (checked `git ls-tree -r`): formatting is
  stock `cargo fmt`, lint policy is enforced by flags, not config files.
- Toolchain pin (this checkout only, untracked):
  `/root/Documents/Craft Anything/burpsuite/app/rust-toolchain.toml` —
  `nightly-2026-12-02`, components `clippy, rustfmt`, profile minimal,
  with a comment to bump deliberately.
- Parity `app/Cargo.toml` adds `[workspace.lints.clippy]` with
  `allow_attributes = "warn"`, `allow_attributes_without_reason = "warn"`,
  `dbg_macro = "warn"`, `todo = "warn"` — i.e. a suppression must use
  `#[expect(lint, reason = "..")]`, never bare `#[allow(...)]`.
  Member crates opt in via `[lints] workspace = true`.
- Zero-warning policy is a gate everywhere: CI runs
  `cargo clippy --workspace --all-targets [--all-features|--features mcp] --locked -- -D warnings`
  (see TESTING.md); parity `AGENTS.md` ("Before pushing") requires the same
  plus `cargo fmt --all -- --check` and `python3 ../scripts/arch-gate.py`
  all passing before handoff.
- Edition/MSRV: `[workspace.package] edition = "2024"`, `rust-version = "1.95"`
  (`app/Cargo.toml:315-317` here and on parity).

### Naming

- Rust defaults, enforced by the compiler/clippy above: `snake_case`
  modules/functions, `CamelCase` types, `SCREAMING_SNAKE_CASE` consts
  (e.g. theme tokens `ORANGE_1`, `MONO1` in `app/src/theme.rs:6-26`).
- UI tab/view functions are named after the tool, lowercase:
  `pub(crate) fn proxy/dashboard/scanner/intruder/repeater/decoder(app, ui)`
  in `app/src/ui/{proxy,target,scanner,intruder_tab,repeater,decoder}.rs`;
  a few keep an explicit suffix where the bare name collides:
  `logger_view`, `organizer_view` (`app/src/ui/views.rs:511,737`),
  `history_view`/`proxy_history` (`app/src/ui/history.rs:225,400`).
- Test modules are conventionally a trailing
  `#[cfg(test)] mod tests { … }` in the same file, or a sibling
  `*_tests.rs` file wired in `core/src/lib.rs:22-78` (e.g.
  `mod request_reader_tests;`, `mod ws_tests;`).

### Module organization

- Engine/UI split is the load-bearing rule: `app/core` (`webprobe-core`)
  has **no GUI dependency** and is usable headless
  (`app/README.md:11-16`, `app/core/src/lib.rs:1-4`); the egui app in
  `app/src/` sits on top; `webprobe-headless` (`app/src/bin/webprobe-headless.rs`,
  also `app/core/src/bin/` on other layouts) is the no-GUI front end and a
  layering test guards it (see TESTING.md).
- Desktop UI is a module directory, not one file:
  `app/src/ui/mod.rs:1,16-50` declares `history, proxy, scanner,
  intruder_tab, repeater, decoder, actions, widgets, windows, target,
  views` and re-exports them `pub(crate)`, with `use super::*;` in the
  children (e.g. `app/src/ui/widgets.rs:4`). Cross-cutting desktop modules
  live beside it in `app/src/` (`menus.rs`, `table.rs`, `msgpane.rs`,
  `shortcuts.rs`, `settings_dialog.rs`, `theme.rs`, `mcp_hook.rs`, …).
- Stage-A leaf modules were extracted to `webprobe-support` and re-exported
  from core so `webprobe_core::<module>` paths do not change
  (`app/core/src/lib.rs:36-41`: analysis, body, compare, diagnostics,
  sync, tls, util, …). Prefer adding a leaf there / re-exporting over
  changing call sites.
- Architecture ratchet (parity `scripts/arch-gate.py`, ADR 0002):
  numbers may only go **down** vs `scripts/arch-baseline.json`;
  both regressions *and* unrecorded improvements fail (the latter asks for
  `--update`). Parity `AGENTS.md`: do not add fields to `net::Shared` or
  `App` beyond what the gate allows — reuse an existing tool-state slot
  (`app/src/tool_state.rs`).

### Error handling patterns

- Two coexisting styles, chosen by layer:
  1. **Typed `thiserror` enums** at public boundaries —
     `app/core/src/project.rs:21-89` (`ProjectError`, every variant names
     the path and source), `app/core/src/bambda.rs:59-71`,
     `app/core/src/bambda_library.rs:43-53`, codec framing in
     `app/core/src/codec.rs:73`.
  2. **`Result<T, String>`** for internal/engine plumbing and UI-facing
     operations — pervasive in `app/core/src/{ext_store,ext_host,headless,retirejs,send_group}.rs`
     and the whole desktop app (`app/src/project_start.rs:40,51`,
     `app/src/intruder_ui.rs:566`, `app/src/shortcuts.rs:434,698,870`).
     UI callers turn `Err(e)` into a toast/notice, never a panic, e.g.
     `if let Err(e) = … { feedback::toast(Level::Error, e) }`
     (`app/src/ui/mod.rs:193-195,214-216,377-380`).
- Parity `AGENTS.md`: new project-file fields need `#[serde(default)]` so
  older projects still load; a setting/feature must work from **every**
  entry point (desktop, `webprobe-headless proxy`, `webprobe-headless scan`).

### Logging / observability patterns

- Source of truth: `/root/Documents/Craft Anything/burpsuite/app/docs/DIAGNOSTICS.md`.
  Operational events go to stderr via `tracing`; both executables install
  a subscriber without replacing an embedding app's, and only WebProbe
  targets are enabled. Headless issue JSON stays on stdout
  (`app/src/bin/webprobe-headless.rs:421` calls `diagnostics::init_stderr()`).
- Stable dotted event codes + static messages:
  `tracing::warn!(target: "webprobe", event_code = "ui.mcp.unavailable", …)`
  (`app/src/mcp_hook.rs:37`), codes like `scan.started`, `scan.failed`,
  `crawl.finished`, `tls.ca.save_failed`, `ui.screenshot.timeout`
  (`app/src/main.rs:680`), `worker.panic` (`app/src/main.rs:1060`).
- Traffic-safety rule (DIAGNOSTICS.md:7): context may carry only counts,
  flags and static labels — **never** raw requests/responses, URLs,
  headers, cookie values, auth material, exception strings or extension
  text. Use `diagnostics::emit` for standalone ops or `Shared::event`
  when the UI also needs it; add a safe categorical field instead of
  forwarding a formatted string. The legacy `Shared::log` is UI-only and
  is not exported to the diagnostic subscriber.
- Panics: location is metadata, payload is omitted from stderr
  (DIAGNOSTICS.md:11). `WB_TRACE` / `WB_INTERACTSH_DEBUG` opt into
  debug-level timing/OAST size events. `--diagnostics` is a CLI flag on
  both binaries (`app/src/main.rs:1112-1113`, headless `:437`).
- A few direct `eprintln!` remain on CLI/config-error paths
  (`app/src/main.rs:1158-1234`, `app/src/bin/webprobe-headless.rs:106-154`)
  — match the surrounding style rather than copying them into library code.

## egui UI conventions

### View functions

- One function per tool, signature `fn name(app: &mut App, ui: &mut Ui)`,
  dispatched by the `Tab` match in `app/src/ui/mod.rs:514-546`
  (`Tab::Dashboard => dashboard(app, ui)`, …). State that is not `App`
  (Collaborator) gets its own state struct:
  `collaborator_ui::show(&mut app.collab_state, ui, &app.shared)` (`mod.rs:541`).
- `app/src/ui/mod.rs::show` also owns the chrome: hotkey capture first
  (so a chord becomes a binding, not a command), command palette and
  Settings drawn above every tab, menu bar, hand-painted tool-tab row,
  status bar, then the `CentralPanel` dispatch (`mod.rs:90-140,145-546`).
- Windows/menus are separate `fn windows(app: &mut App, ctx: &egui::Context)`
  helpers drawn once per frame (`app/src/ui/windows.rs:27,58,126`,
  `settings_window` call at `mod.rs:135`); toasts are drawn once by
  `App::ui` after `show` returns — drawing them in both places doubles
  widget ids (`mod.rs:138-140`).

### Widget helpers

- Shared helpers live in `app/src/ui/widgets.rs` (`hint`, `sub_tabs` —
  returns `Option<usize>` = newly selected index, `add_marker` for `§`
  payload markers) and `app/src/msgpane.rs` (`underline_tabs`), reused
  rather than reimplemented per tab.
- Hand-painted controls must carry accessibility/automation identity:
  tab buttons call `resp.widget_info(|| WidgetInfo::selected(Role::Tab, …))`
  (`app/src/ui/mod.rs:313-316`); see also `app/src/table.rs`,
  `app/src/ui/history.rs` for the table/selection helpers.
- Items with no backend are shown **disabled**, not omitted or faked
  (`mod.rs:145-160,178-180,223` — the `off(ui, label)` closure).

### Theme module

- `app/src/theme.rs` is the single colour source. Legacy dark-theme
  constants transcribed from Burp's `DarkTheme.json` (`theme.rs:1-26`,
  `ORANGE`, `MONO1`, `METHOD_GET`, …) are wrapped by palette-aware
  semantic tokens: `Tokens::for_palette(Palette)` (`theme.rs:49-120`)
  resolves e.g. `chrome/surface/header_bg/zebra/selection_bg/ink/ink_dim/…`,
  with Dark keeping the legacy constants verbatim so only Light changes
  pixels. Call `theme::ink()`, `theme::chrome()`, `theme::line()` etc.
  (`theme.rs:131-163`) — do not hard-code `Color32` literals in views.
- Icons are Phosphor via `pub use egui_phosphor::regular as icon`
  (`theme.rs:29`); fonts are installed in `theme::install_fonts`
  (`theme.rs:328`, Hack fallback + glyph guard — see TESTING.md);
  window placement goes through `theme::window_pos(ctx)` (`theme.rs:651`)
  so windows open below the tab bar.

### State mutation patterns

- Single `App` struct (`app/src/main.rs:84-…`) mutated directly by view
  functions (`app.tab = Tab::Proxy; app.settings_open = true;`) — see
  `mod.rs:164-175,334-336,420-425`. Engine state lives in
  `Arc<net::Shared>` (`app.shared`) behind atomics/mutexes
  (`app.shared.intercept_on.load(SeqCst)`, `mod.rs:426-433`); UI mirrors
  engine cursors incrementally rather than re-deriving them
  (`log_seen`/`log_cursor` in `main.rs:91-96`).
- Selection is by stable id, not row index: `history_sel: Option<u64>`,
  `log_sel`, `org_sel`, `(is_crawl, id)` for the site map
  (`main.rs:79-82,102-118`). Multi-select is a dedicated type
  (`table::MultiSelect`, `main.rs:119`).
- Fallible actions return `Result<_, String>` and surface via
  `feedback::toast(feedback::Level::{Success,Error}, …)`
  (`app/src/feedback.rs`, used throughout `mod.rs`) or an inline notice
  field (`app.hotkey_notice`, `mod.rs:116,121`); the previous good state
  is kept on failure (duplicate-chord refusal leaves the table unchanged,
  `mod.rs:119-122`).

## Commit / branch conventions

- **Working branch is `parity/2026-11-17`.** Branch from its current head
  and open every PR against it; **never against `master`** (one old
  snapshot, no shared history — a PR there shows hundreds of unrelated
  files). (Parity `AGENTS.md`, "Branches".)
- Conventional-commit-style subjects with a scope: `fix(tls): …`,
  `test(h2): …`, `docs(qa): …`, `qa(decoder): …`, `feat(mcp): …`
  (examples: `29cc3809`, `f1e7cd95`, `24da318d` on parity).
- **Single-commit PRs / evidence slices:** each QA evidence slice is one
  commit adding one `qa/<tab>-r1/` directory (plus any fix it proves),
  e.g. `qa(intruder): payload processing slice 2 — Hash evidence (part of #605)`.
  Review-fix follow-ups are a *second* single commit on the same branch
  (`qa(intruder): #918 review fixes — … (part of #605)`, `07076a51`)
  rather than a rewrite, so the review delta stays inspectable.
- **`(part of #NNN)` trailer:** the parent tracker issue quantifies the
  campaign and stays open, so commits/PRs end the subject with
  `(part of #605)` (or `#853`/`#901` for those campaigns) instead of a
  closing keyword — merges into a non-default branch do not auto-close,
  so issues are closed by hand with an evidence comment (parity journal
  2026-12-07). Variants seen: `(part of #853, #854)`.
- Gaps found mid-slice are filed as their **own** issues and linked from
  the slice README, not fixed silently in the same commit
  (`qa/decoder-r1/README.md` → #925–#928; `qa/scope-control-evidence-r1/README.md` → #853–#855).
- Parity `AGENTS.md`: PR description must list what was run **and** what
  was not verified. Never commit a target listing or seed URLs — fixtures
  look like secrets to GitGuardian (parity journal 2026-12-07).

## Documentation conventions

- **README evidence tables:** a QA slice README is tables, not prose
  narrative — `Probes` (literal input → operation → independently computed
  expected), then `Burp observations` / `WebProbe observations` as
  `| Claim | Evidence |` rows citing `shots/NN`, `upstream/NN` or
  `mcp/…` per claim, then `Comparison`, `Gaps filed`, `Evidence index`
  (`origin/parity/2026-11-17:qa/decoder-r1/README.md`,
  `qa/sequencer-r1/README.md`, `qa/intruder-hash-r1/README.md`).
- **Literal-input rule:** record inputs exactly as typed, including
  percent-escapes, `\xNN` forms and charset edge cases (`é`, `日本`,
  empty string), and compute expected values independently (Python
  `base64`/`hashlib`) *before* comparing (`qa/intruder-hash-r1/README.md`
  "Known-answer check").
- **Screenshot rules:** screenshots are client-area crops with the
  top-right toolbar label area blacked out; every claim cites a shot or
  an origin capture; negative results are evidenced too (widget-tree
  searches returning no nodes are saved to `mcp/webprobe-tree-searches.txt`).
  Never claim the reference tool does something a screenshot does not
  show — if silent, say "not shown in the reference" (`qa/QA-RUNBOOK.md:159-161`).
- `tasks.json` is UTF-8; edit only the entries meant, never re-encode
  with `\uXXXX` escapes, keep `summary.by_status` in step
  (parity `AGENTS.md`).

## Prohibitions (as documented in repo files)

- **No decompile-derived material in QA evidence:** every `qa/*-r1/README.md`
  on parity states verbatim "No decompile-derived material and no
  Burp-internal identifiers; screenshots are client-area crops with the
  top-right toolbar label area blacked out" (`qa/decoder-r1/README.md:8-9`,
  `qa/sequencer-r1/README.md:8-10`, `qa/scope-control-evidence-r1/README.md:6-7`,
  `qa/intruder-{hash,matchreplace,rules,skipmatch}-r1/README.md`).
  Decompiled-source references *do* exist elsewhere in engine comments
  (e.g. `app/core/src/burp_checks.rs:1`) — the prohibition is scoped to
  the published evidence slices, not to all internal comments.
- **Nothing of PortSwigger's is bundled/redistributed:** the Montoya API
  jar is fetched at test time and checksum-pinned, never committed
  (`app/README.md:45,54`; every workflow's "Fetch pinned Montoya API,
  never redistribute it" step). External resources are located via env
  vars and the feature says what is missing (`app/README.md:45-57`).
- **Full digests:** not a clean stated prohibition. The Decoder slice
  truncates (`2cf24dba...9824`, `qa/decoder-r1/README.md`), but the
  Intruder Hash slice publishes full MD5/SHA-1/SHA-256 hex digests as
  known-answer evidence (`qa/intruder-hash-r1/README.md`) — treat
  "no full digests" as unverified/inconsistent, not a rule. What *is*
  consistent: no seed URLs/target listings committed (GitGuardian, above).
