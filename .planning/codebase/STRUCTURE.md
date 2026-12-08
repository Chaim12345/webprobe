# WebProbe — Repository Structure

> Codebase map derived from source on 2026-12-08. Paths are absolute where
> they identify files for navigation; the repo root is
> `/root/Documents/Craft Anything/burpsuite/`.

## 1. Top-level directory map (annotated)

```
/root/Documents/Craft Anything/burpsuite/
├── app/                  Rust workspace (the product). See §2.
│   ├── Cargo.toml        Package `webprobe` + workspace members
│   │                     core/support/report/workspace-hack; [[bin]]
│   │                     webprobe-headless; [patch] egui-mcp-client → ../vendor
│   ├── src/              GUI crate: main.rs (App), ui/, feature modules (§2.2)
│   ├── core/             webprobe-core engine crate (§2.3)
│   ├── support/          webprobe-support leaf-helper crate (§2.3)
│   ├── report/           webprobe-report crate (report.rs only)
│   ├── workspace-hack/   cargo-hakari unified-features crate
│   │                     (app/.config/hakari.toml; regenerate with
│   │                      `cargo hakari generate && cargo hakari manage-deps`)
│   ├── sidecar/          Java Montoya bridge sources (MontoyaBridge.java,
│   │                     Bridge/Wire/Api/Engine/Messages/Ui/Utils/
│   │                     Factory/Logs/Persist.java, BambdaRunner.java,
│   │                     VariationAnalysis/KeywordAnalysis.java),
│   │                     demo-ext/ (DemoExtension.java + built jar),
│   │                     stage-tests/ (Stage1–4 + payload/keyword/
│   │                     variation/repeater fixture extensions)
│   ├── extensions/       catalogue.json + examples/*.py (process-ext API)
│   ├── docs/             extensions.md, DIAGNOSTICS.md,
│   │                     collaborator-private-server.md
│   ├── shots/            screenshot evidence output dir
│   ├── MECHANICS.md / mechanics.json, README.md, rust-toolchain.toml
│   └── webprobe-ca.pem   local MITM CA (generated)
├── qa/                   QA evidence & drivers (§4): qa.sh live-window
│                         driver, tour.sh, dated parity/UI review slices,
│                         perf/loaded-proxy result JSON, uat/ fixtures
├── scripts/              ci.sh (CI gate), wp-queue.sh (cargo job queue:
│                         build/test/test-one shim), bench-proxy*.py,
│                         ci-jvm-tests.py + test-ci-jvm-tests.py,
│                         test-burp-app-smoke.py, bapp_montoya_survey.py,
│                         module-cycles.py
├── vendor/               vendored crates: egui-mcp-client (patched into
│                         app/Cargo.toml), egui-mcp-server (own cargo test)
├── docs/                 repo-level docs
├── checks/               check definitions/fixtures (top-level, not the
│                         scanner's core/src/scan_checks)
├── capture/              captures/evidence assets
├── re/                   reverse-engineering notes on the Burp reference
├── reference/            Burp reference material used for parity defaults
├── nss-trust/            NSS trust-store material for the local CA
├── inbox/                incoming drops
├── .planning/codebase/   this architecture/structure map (+ siblings)
├── .claude/ .cursor/ .pi/ .github/   agent/tooling config
├── .worktrees/           git worktree checkouts
├── graphify-out/         generated graph output
└── MILESTONES.md PROGRESS.md TASKS.md tasks.json craft.json feed.json
    usage.json webprobe-project.json   project bookkeeping / sample project
```

There is no root `Cargo.toml` — the workspace root is `app/Cargo.toml`.
There is no `app/analysis/` crate: analysis helpers are the `analysis`
module of `webprobe-support` (`app/support/src/analysis.rs`), re-exported
through `webprobe-core` (`app/core/src/lib.rs`).

## 2. The Rust workspace (`app/`)

Members (from `app/Cargo.toml`): package `webprobe` (default member) +
`core`, `support`, `report`, `workspace-hack`. `cargo build`/`cargo test`
in `app/` cover the GUI bin and core by default.

### 2.1 Module declaration roots

- GUI: no `lib.rs`; `app/src/main.rs` declares ~35 `mod`s and `use`s
  `webprobe_core::*` re-exports. Second bin: `app/src/bin/webprobe-headless.rs`.
- Engine: `app/core/src/lib.rs` (~60 public modules + `#[cfg(test)]` test modules).
- Support: `app/support/src/lib.rs` (30 modules).
- Report: `app/report/src/lib.rs` (`pub mod report;` only).

### 2.2 `app/src` module map, grouped by concern

**Shell / frame**
- `main.rs` — `App` struct + `eframe::App` impl, CLI/config merge at startup, screenshot/selftest hooks, logger mirroring (`sync_logger`/`mirror_history`/`mirror_tool_log`), autosave.
- `gl_env.rs` — renderer environment repair before diagnostics/threads (called first in `main`).
- `theme.rs` — palette/icons/fonts; `apply_current`.
- `mcp_hook.rs` — egui-MCP automation hook (no-op without `--features mcp`).
- `recovery.rs` — crash-recovery marker/prompt + shutdown.
- `onboarding.rs` — first-run setup panel.

**UI views — `app/src/ui/`** (declared in `ui/mod.rs`; `Tab` enum + 13-tab `TABS` + chrome drawn by `show()`)
- `ui/mod.rs` — menu bar, tab row, status bar, dispatch to views, `SettingsPane`, `MapNode`.
- `ui/target.rs` — Dashboard (tasks/new-scan), Target (site map/scope/issues), Discover view.
- `ui/proxy.rs` — Proxy tabs: Intercept queue, HTTP history, WebSockets, Options entry.
- `ui/history.rs` — HTTP-history tables/menus shared helpers.
- `ui/scanner.rs` — Scanner (issue list/detail; reached via status bar, not the tab row).
- `ui/intruder_tab.rs` — Intruder Positions/Payloads/results windows.
- `ui/repeater.rs` — Repeater editor/history view.
- `ui/decoder.rs` — Decoder view.
- `ui/views.rs` — Comparer, Logger, Organizer, Burp AI views.
- `ui/windows.rs` — Search window, Event-log window, history context-menu windows.
- `ui/actions.rs` — cross-view action helpers (send-to-tool etc.).
- `ui/widgets.rs` — shared widgets (message panes are in `msgpane.rs`, below).
- `ui/tests.rs` — `#[cfg(test)]` UI tests.

**Proxy**
- `proxy_settings.rs` — Proxy > Options editors (listeners, intercept rules, M&R, upstream, WS, TLS pass-through…).
- `history_filter.rs` — HTTP-history filter bar state.
- `msgpane.rs` — request/response message panes (Raw/Hex/Render/…), Inspector dock state.
- `table.rs` — shared table state/sorting/multi-select used by history, scanner, Intruder, Target, Logger, Organizer.

**Repeater**
- `repeater_ops.rs` — Repeater send/tab operations (`State`), drains into core `repeater_run`.
- `repeater_groups.rs` — Repeater tab groups (create/edit dialog, group send; persisted via core `send_group`).

**Intruder**
- `intruder_ui.rs` — attack preparation/run polling, settings panel, results-window support (`IntruderExtra`).

**Rules / scope / sessions**
- `rules_ui.rs` — match-and-replace + intercept-rule editors (engine: `app/support/src/rules.rs`, `intercept_rules.rs`).
- `tools.rs::scope_editor` — Target scope editor (engine: `core/src/net/scope_rules.rs`).
- `tools.rs::sessions` — Sessions tab: macros + session-rule editor (engine: `core/src/net/session.rs`).
- `tools.rs::upstream_options` — upstream proxy settings editor (engine: `core/src/upstream.rs`).

**Tools & misc tabs**
- `tools.rs` — Extensions tab, Sequencer, Search tab, browser launch/close, and project snapshot/apply/save plumbing (`project_snapshot`, `apply_project`, `save_project`, `autosave_project`, `drain_tool_sends`, `drain_save_results`).
- `collaborator_ui.rs` — Collaborator tab + settings (engine: `core/src/collaborator.rs`).
- `bambda_ui.rs` — Bambda script manager/library UI (engine: `core/src/bambda.rs`).
- `analysis_ui.rs` — Burp-AI/analysis-adjacent panels over `core/src/ai.rs`.
- `discovery.rs` — Discover (content discovery) UI state/logic.
- `engagement.rs` — engagement/reporting tools panel state.
- `report.rs` — GUI-side report actions over `webprobe-report`.
- `issue_view.rs` — scanner issue detail view/filter (Advisory/Request/Response tabs).
- `site_map.rs` — Target site-map tree/filter/cache (consumes `App.site_cache`).
- `sitemap_compare_ui.rs` — site-map compare UI (engine: `core/src/sitemap_compare.rs`).
- `scan_library_ui.rs` — scan Configuration Library + New-scan selection (engine: `core/src/scan_library.rs`).

**Settings / menus / chrome plumbing**
- `settings_dialog.rs` — Settings window (Appearance/Hotkeys/Suite pages, manage-settings save/load/restore).
- `shortcuts.rs` — hotkey bindings (`hotkeys.json`), command palette (Ctrl+K), capture handling.
- `menus.rs` — Project menu window, Intruder/Repeater/Help menus, save-copy.
- `project_start.rs` — start-window/project chooser (new temp/open/recent).
- `ext_menu.rs` — Extensions-tab context menus.
- `tool_state.rs` — App-side per-tool UI state (`RepeaterState`, `ComparerState`, `DecoderState`, `SequencerState` mangled into core `net::ToolState` where shared).
- `feedback.rs` — toasts consumed from core `notice` bus.

### 2.3 Engine crates

**`app/core/src/`** (webprobe-core; no UI deps) — by area:
- Transport/proxy: `net/` (§2.4), `upstream.rs`, `tls_cert.rs`, `h2.rs`, `h2_server.rs`, `h2_group.rs`, `codec.rs`, `strict_request.rs`, `strict_chunked.rs`.
- WebSocket: `ws_history.rs`, `ws_repeater.rs`, `ws_rules.rs` (+ `net/ws.rs` relay).
- Scanner: `scan/` (`mod.rs`, `engine.rs`, `state.rs`, `hooks.rs`, `passive_entry.rs`, `passive_library.rs`, `passive_merge.rs`, `passive_helpers.rs`, `issue_types.rs`, `request_builders.rs`, `detect_misc.rs`, `checks_{sql,csrf,header_redirect,ldap_xml,link_file,ssi_ssti,traversal,xxe}.rs`), `scan_checks/` (`mod.rs`, `interface.rs`, `context.rs`, `point_checks.rs`, `request_checks.rs`, `host_response.rs`, `cache_checks.rs`, `dom.rs`, `graphql.rs`, `collaborator_everywhere.rs`, `stored_input.rs`, `evidence.rs`), `active_checks.rs`, `passive_checks.rs`, `passive_pack.rs`, `passive_state.rs`, `scan_run.rs`, `scan_config.rs`, `scan_library.rs`, `scan_resolver.rs`, `scan_lifecycle.rs`, `scan_budget.rs` (test-only), `burp_checks.rs`, `csp.rs`, `retirejs.rs`, `kb_issue_names.txt`.
- Driving tools: `intruder.rs`, `intruder_run.rs`, `repeater_run.rs`, `send_group.rs`, `tasks.rs`, `rt.rs` (tokio probe runtime), `crawl.rs`, `headless.rs` (CDP browser crawl), `cookie_jar.rs`, `macros.rs`, `insertion.rs`, `stored.rs`, `host_probe_state.rs`, `url_payloads.rs`.
- Collaborator/OOB: `collaborator.rs`, `collaborator/polling.rs`, `oob.rs`, `interactsh.rs`.
- Extensions/scripts: `ext_host.rs`, `ext_calls.rs`, `ext_process.rs`, `ext_store.rs`, `bambda.rs`, `bambda_library.rs`, `bcheck/{mod,exec,runner,scan}.rs`, `inspector.rs`.
- Persistence/config/API: `project.rs`, `project_files.rs`, `burp_config.rs`, `history.rs` (`ProxyHistory`), `rest_api.rs`, `setup_page.rs`, `ai.rs`, `sitemap_compare.rs`.

**`app/core/src/net/`** — `mod.rs`, `engine.rs` (listeners + `serve_plain`/`handle_connect_pending`/`upstream_and_deliver`), `shared.rs` (`Shared`), `intercept.rs`, `match_replace.rs` (also `in_scope`/`pattern_matches`), `session.rs`, `scope_rules.rs` (`ScopeRule`/`SessionRule`/`Macro`), `types.rs` (`HistEntry` re-exports, `InterceptItem`, `ResponseInterceptRules`), `http_io.rs`, `upstream_conn.rs`, `tls_client.rs`, `send.rs`, `ws.rs`, `hist.rs`, `accept_wait.rs`, `conn_reuse.rs`, `sni.rs`, `attack.rs` (Intruder run state), `ext_source.rs` (`ExtHookSource`), `scan_hooks.rs`, `scanner_io.rs` (test seam), `tool_log.rs`, `tool_state.rs`, `url_helpers.rs`, plus `*_tests.rs` beside each.

**`app/support/src/`** (webprobe-support) — `analysis.rs`, `compare.rs`, `decoder_ops.rs`, `logger.rs`, `organizer.rs`, `rules.rs`, `intercept_rules.rs`, `seq_bits.rs`, `jwt.rs`, `xss.rs`, `mime.rs`, `body.rs`, `tls.rs`, `hist.rs`, `issues.rs`, `dedup.rs`, `insertion.rs`, `variations.rs`, `scan_filter.rs`, `ext.rs`, `hash_list.rs` (+`tests.rs`), `haraka.rs`/`haraka_tables.rs`, `dns.rs`, `paths.rs`, `sync.rs`, `diagnostics.rs`, `notice.rs`, `streaming.rs`, `tasks.rs`, `io_traits.rs`, `util.rs`.

**`app/report/src/`** — `lib.rs`, `report.rs` (`KnowledgeBase`, HTML/XML report + REST definitions).

## 3. Where key features live (one row per feature → files)

| Feature | UI (app/src) | Engine (app/core unless noted) |
|---|---|---|
| Dashboard tasks / new scan / crawl-audit | `ui/target.rs` `dashboard()`; `scan_library_ui.rs` | `tasks.rs`, `scan_run.rs`, `crawl.rs`, `headless.rs` |
| Target site map + scope + suite issues | `ui/target.rs` `target()`; `site_map.rs`; `tools.rs::scope_editor` | `history.rs`, `net/scope_rules.rs`, `net/match_replace.rs::in_scope` |
| Proxy listeners (primary + extras, HTTP/2, redirects) | `proxy_settings.rs`; status bar in `ui/mod.rs` | `net/engine.rs` (`start_proxy`, `start_extra_listeners`), `net/accept_wait.rs` |
| Intercept queue (request/response/WS) | `ui/proxy.rs`; `ui/history.rs` menus | `net/intercept.rs`, `support/intercept_rules.rs` (support crate), `net/shared.rs` queue |
| HTTP history + filters | `ui/proxy.rs`, `history_filter.rs`, `table.rs`, `msgpane.rs` | `history.rs`, `support/body.rs` (support), `net/hist.rs` |
| Match-and-replace (HTTP + WS) | `rules_ui.rs`, `proxy_settings.rs` | `support/src/rules.rs` (support), `net/match_replace.rs`, `net/ws.rs`, `core/ws_rules.rs` |
| Upstream proxy routing (direct/HTTP/SOCKS, per-host rules) | `tools.rs::upstream_options`, `proxy_settings.rs` | `upstream.rs`, `net/upstream_conn.rs`, `net/shared.rs::upstream_for` |
| TLS MITM / pass-through bypass / client certs | `proxy_settings.rs` | `support/tls.rs` (support), `net/engine.rs::handle_connect_pending`, `net/tls_client.rs`, `net/sni.rs`, `tls_cert.rs` |
| HTTP/2 (h2c upgrade flag, ALPN, pools) | `proxy_settings.rs` | `h2.rs`, `h2_server.rs`, `net/conn_reuse.rs` |
| WebSocket history/intercept/repeater | `ui/proxy.rs` (WS sub-tab) | `net/ws.rs`, `ws_history.rs`, `ws_repeater.rs`, `ws_rules.rs` |
| Scanner (active + live passive + BChecks) | `ui/scanner.rs`, `issue_view.rs` | `scan/`, `scan_checks/`, `bcheck/`, `scan_run.rs`, `tasks.rs`, `rt.rs` |
| Intruder (4 attack types, payload sets/processors) | `ui/intruder_tab.rs`, `intruder_ui.rs` | `intruder.rs`, `intruder_run.rs`, `net/attack.rs`, `rt.rs` |
| Repeater (+ groups, WS repeater) | `ui/repeater.rs`, `repeater_ops.rs`, `repeater_groups.rs` | `repeater_run.rs`, `send_group.rs`, `net/send.rs`, `ws_repeater.rs` |
| Collaborator / OOB (own server + interactsh) | `collaborator_ui.rs` | `collaborator.rs`, `collaborator/polling.rs`, `oob.rs`, `interactsh.rs`, `support/dns.rs` |
| Sequencer | `tools.rs::sequencer`; state `tool_state.rs` | `support/seq_bits.rs` (support) |
| Decoder / Comparer / Search | `ui/decoder.rs`, `ui/views.rs`, `tools.rs::search` | `support/decoder_ops.rs`, `support/compare.rs`, `support/analysis.rs` (support crate) |
| Logger | `ui/views.rs::logger_view`; mirror in `main.rs::sync_logger` | `support/logger.rs` (support), `net/tool_log.rs` |
| Organizer | `ui/views.rs::organizer_view` | `support/organizer.rs` (support), `net/shared.rs::organizer` |
| Sessions/macros/cookie jar/browser recovery | `tools.rs::sessions` | `net/session.rs`, `cookie_jar.rs`, `macros.rs` |
| Extensions tab (install/enable/data) | `tools.rs::extensions`, `ext_menu.rs` | `ext_store.rs`, `ext_host.rs`, `ext_process.rs`, `ext_calls.rs` |
| Montoya .jar extensions | `tools.rs::extensions` (Add dialog, Kind) | `ext_host.rs::JavaSidecar` + `app/sidecar/*.java` |
| Bambda | `bambda_ui.rs` | `bambda.rs`, `bambda_library.rs`, `app/sidecar/BambdaRunner.java` |
| BChecks | Extensions tab load path in `tools.rs` | `bcheck/{mod,exec,runner,scan}.rs` |
| Discover (content discovery) | `ui/target.rs::discover()`, `discovery.rs` | `crawl.rs`, `intruder.rs` payload machinery |
| Burp AI chat | `ui/views.rs::burp_ai()` (pill) | `ai.rs`, `analysis_ui.rs` |
| Project load/save/autosave/recovery | `tools.rs` (`project_snapshot`…), `project_start.rs`, `menus.rs`, `recovery.rs` | `project.rs`, `project_files.rs` |
| Settings / hotkeys / config files | `settings_dialog.rs`, `shortcuts.rs`, `theme.rs`, `scan_library_ui.rs` | `burp_config.rs`, `scan_config.rs`, `scan_library.rs`, `support/paths.rs` (support) |
| REST API / headless mode | — | `rest_api.rs`; `app/src/bin/webprobe-headless.rs` (GUI crate) |
| Reports (HTML/XML) | `report.rs` | `app/report/src/report.rs` (webprobe-report) |
| Embedded browser launch (setup page, show/repeat URLs) | `tools.rs::launch_preconfigured_browser` | `setup_page.rs`, `headless.rs`, `net/engine.rs` browser-item pages |

## 4. Test / QA layout

**In-tree Rust tests (primary suite).** Tests are `#[cfg(test)]` modules
living beside the code, heavily using `*_tests.rs` files:
`app/core/src/net/*_tests.rs` (hist, session rules, conn-reuse, framing,
replay safety, tool log/state, intercept-all, wake coalescing…),
`app/core/src/scan/*_tests.rs` + `scan_checks/*_tests.rs`,
`app/core/src/{jwt,ws,ws_repeater,codec_coverage,h2_coverage,
parser_fuzz,fuzz,strict_chunked,strict_request,request_reader,
framing_keepalive,streaming,intercept_release,macro_safety,
send_group_route,send_group_regression,interactsh_route,util}_tests.rs`,
`app/support/src/hash_list/tests.rs`, `app/src/ui/tests.rs`.
Run via `cargo test` in `app/` (workspace default members cover GUI+core;
`scripts/ci.sh` runs the full gate). Single-file/engine-test shortcut in
this tree: `scripts/wp-queue.sh test-one <file>` — it first looks for
`app/scripts/test-one.sh`, then `<root>/scripts/test-one.sh`, else falls
back to `cargo test --test <stem>` (see §4 note below).

**CI gate.** `/root/Documents/Craft Anything/burpsuite/scripts/ci.sh` —
the project's local CI (no hosted CI): (1) `cargo test` in `app/`,
(2) build `webprobe-headless`, (3) build GUI with `--features mcp`,
(4) `cargo test` in `vendor/egui-mcp-server`. JVM sidecar fixtures:
`scripts/ci-jvm-tests.py` (+ its own `scripts/test-ci-jvm-tests.py`)
against `app/sidecar/stage-tests/`; smoke: `scripts/test-burp-app-smoke.py`.
Cargo jobs on shared boxes go through `scripts/wp-queue.sh`
(build/test/test-one/check/clippy/fmt-check/run/status/log/wait/history).

**Live-window QA (`qa/qa.sh`).** `qa/qa.sh` drives the real GUI on a
private Xvfb (`up`/`down`/`info`/`shot`/`click`/`drag`/`type`/`key`/
`scroll`), launching `app/target/debug/webprobe` on QA ports; `qa/tour.sh`
walks the tabs. Evidence slices are dated directories of screenshots +
notes: `qa/parity-2026-11-18/`, `qa/parity-live-2026-12-07/`,
`qa/comparer-2026-12-07/`, `qa/r03-2026-11-18/`, `qa/r05-2026-11-18/`,
`qa/ui-qa-*-proof/`, `qa/ui-qa-retest-2026-11-29/`, `qa/mcp-uat-shots/`,
`qa/ui-lane-20261123-proof/`, plus review docs (`qa/*-2026-11-*.md`,
`qa/QA-RUNBOOK.md`, `qa/UAT-2026-11-16.md`). Repeatable QA fixtures:
`qa/uat/` (`manifest.yaml`, `flows/`, `fixtures/`, `micro/`), perf/load
slices `qa/perf-load/` (`drive.py`), `qa/loaded-proxy/` (JSON results),
`qa/accept-readiness/`, `qa/async-benchmark/`. In-app QA hooks used by
these drivers: `--screenshot`, `WEBPROBE_TAB`/`WEBPROBE_PROXY_SUB`/
`WEBPROBE_SELECT_ID`/`WEBPROBE_SEED_HISTORY`/`WEBPROBE_SEED_REPEATER`/
`WEBPROBE_SELFTEST[_SCAN]`/`WEBPROBE_NO_AUTOSAVE`/`WEBPROBE_NO_EXTENSIONS`
(env reads in `app/src/main.rs`).

> **Unverified / discrepancy:** the brief names `scripts/test-fast.sh` and
> `scripts/test-one.sh`. Neither exists in this checkout (searched
> `scripts/`, `app/scripts/`, and the whole tree): `scripts/wp-queue.sh`
> *references* a `test-one.sh` helper with a `cargo test --test <stem>`
> fallback, and the authoritative gates here are `scripts/ci.sh` +
> `cargo test`. The pentest-plugin convention (`ONLY=pure bash
> scripts/test-fast.sh`) belongs to a different repo. Treat
> `test-fast.sh`/`test-one.sh` as absent for WebProbe.
