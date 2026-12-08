# WebProbe — Architecture

> Codebase map derived from source on 2026-12-08. Paths are relative to the
> repository root `/root/Documents/Craft Anything/burpsuite/` unless noted.
> Key manifests: `app/Cargo.toml`, `app/core/Cargo.toml`,
> `app/report/Cargo.toml`, `app/support/Cargo.toml`.

## 1. System overview

WebProbe is a Burp Suite–parity intercepting proxy and web-security testing
GUI written in Rust on `eframe`/`egui` 0.37 (glow renderer, X11/Wayland).
The binary is a local MITM proxy plus a suite of manual/scanner tools
sharing one in-memory engine state.

### Entry points

| Entry point | File | Role |
|---|---|---|
| Desktop GUI (default bin) | `app/src/main.rs` (`fn main`) | Parses Burp-style flags (`--project-file`, `--config-file`, `--user-config-file`, `--disable-extensions`, `--temporary-project`, `--data-dir`, `--diagnostics`, `--screenshot`), registers scanner hooks, builds `net::Shared`, starts proxy listeners + extension loading, then runs the `eframe` window. SIGTERM/SIGINT set a flag so exit goes through the normal save path. |
| Headless proxy/scan | `app/src/bin/webprobe-headless.rs` (`[[bin]] webprobe-headless` in `app/Cargo.toml`) | Same engine without a window: `proxy` (live passive scan, line per exchange, optional `--project` save) and `scan URL... [--crawl] [--report FILE.html\|xml]`. Proves the engine has no UI dependency (`scripts/ci.sh` step 2). |
| REST API (in-process) | `app/core/src/rest_api.rs`, started from `main.rs` when user config enables it | Burp `user_options.misc.api` listener; definitions from `webprobe-report`. |

### The 13 top-level tabs

Defined as the `TABS` constant + `show()` dispatcher in
`app/src/ui/mod.rs` (`Tab` enum there has 17 variants; only 13 are in the
tab row). Burp order, verified in source:

| # | Tab | View function (UI) | Engine backing |
|---|---|---|---|
| 1 | Dashboard | `dashboard()` in `app/src/ui/target.rs` | `app/core/src/tasks.rs`, `scan_run.rs`, `crawl.rs`; task state in `Shared` |
| 2 | Target | `target()` in `app/src/ui/target.rs` (site map, scope, suite issues) | `app/core/src/net/scope_rules.rs`, `history.rs`/`crawl_items`, `app/src/site_map.rs` |
| 3 | Proxy | `proxy()` in `app/src/ui/proxy.rs` (Intercept, HTTP history, WebSockets, Options sub-tabs; `proxy_sub`) | `app/core/src/net/*` (listener, intercept, match-and-replace, upstream) |
| 4 | Intruder | `intruder()` in `app/src/ui/intruder_tab.rs`, attack state in `app/src/intruder_ui.rs` | `app/core/src/intruder.rs` (markers/payloads), `intruder_run.rs`, `rt.rs` |
| 5 | Repeater | `repeater()` in `app/src/ui/repeater.rs`, ops in `app/src/repeater_ops.rs`/`repeater_groups.rs` | `app/core/src/repeater_run.rs`, `send_group.rs`, `net/send.rs` |
| 6 | Collaborator | `collaborator_ui::show()` in `app/src/collaborator_ui.rs` | `app/core/src/collaborator.rs` + `collaborator/polling.rs`, `oob.rs`, `interactsh.rs` |
| 7 | Sequencer | `tools::sequencer()` in `app/src/tools.rs` | `app/support/src/seq_bits.rs` (token analysis) |
| 8 | Decoder | `decoder()` in `app/src/ui/decoder.rs` | `app/support/src/decoder_ops.rs` (incl. hash menu) |
| 9 | Comparer | `comparer()` in `app/src/ui/views.rs` | `app/support/src/compare.rs` (+ `app/core/src/sitemap_compare.rs` for site-map diff) |
| 10 | Logger | `logger_view()` in `app/src/ui/views.rs` | `app/support/src/logger.rs`; mirrored UI-side in `App::sync_logger` (`app/src/main.rs`) |
| 11 | Organizer | `organizer_view()` in `app/src/ui/views.rs` | `app/support/src/organizer.rs`, held on `Shared.organizer` |
| 12 | Extensions | `tools::extensions()` in `app/src/tools.rs` | `app/core/src/ext_host.rs`, `ext_process.rs`, `ext_store.rs`, `ext_calls.rs` |
| 13 | Discover | `discover()` in `app/src/ui/target.rs` | `app/src/discovery.rs` (content discovery UI/logic) |

Non-tab-row views reachable other ways (important for navigation code):
`Tab::Scanner` (`app/src/ui/scanner.rs`, via status-bar "All issues"),
`Tab::Sessions` (`tools::sessions()`), `Tab::Search` (`tools::search()` +
Search window in `ui/windows.rs`), and `Tab::BurpAi` (`burp_ai()` in
`ui/views.rs`, via the "WebProbe AI" pill; engine `app/core/src/ai.rs`).
Chrome (menu bar, tab row, status bar with listener/intercept/scan/memory
state, event-log/search windows) is drawn in `app/src/ui/mod.rs::show`;
command palette (Ctrl+K) and Settings window sit above all tabs.

## 2. Crate / layer breakdown

Workspace root is `app/Cargo.toml`: package `webprobe` (the GUI bin, no
`lib.rs` — modules are declared in `app/src/main.rs`), with
`[workspace] members = ["core", "support", "report", "workspace-hack"]`
and `default-members = [".", "core"]`. Edition 2024, rust-version 1.95.
Note: the brief's anticipated `app/analysis` crate does not exist —
analysis helpers are a *module* in `webprobe-support` (below).

```
webprobe  (app/                 GUI bin + webprobe-headless bin)
  ├─ depends on ─► webprobe-core  (app/core/)
  │                   ├─ depends on ─► webprobe-support (app/support/)
  │                   └─ depends on ─► workspace-hack  (app/workspace-hack/, cargo-hakari)
  └─ depends on ─► webprobe-report (app/report/)
                        └─ depends on ─► webprobe-core
```

Dependency direction is acyclic: `support` depends on nothing internal;
`core` re-exports support modules so `webprobe_core::<module>` paths keep
working (`app/core/src/lib.rs` lines 36–41); `report` sits downstream of
`core` (Stage A extraction, issue #37, per manifest comments).

### `webprobe` — UI layer (`app/`)

- `app/src/main.rs` — `App` struct, `eframe::App` impl (frame loop:
  sync logger mirror → refill/match Collaborator OOB → `ui::show` →
  repaint cadence), startup/config merging, screenshot/selftest QA hooks.
- `app/src/ui/` — tab views and chrome (see STRUCTURE.md for the map).
- Feature UIs at crate root: `app/src/tools.rs` (Extensions, Sequencer,
  Sessions, Search, scope/upstream editors, project snapshot/apply),
  `intruder_ui.rs`, `collaborator_ui.rs`, `bambda_ui.rs`, `rules_ui.rs`,
  `proxy_settings.rs`, `settings_dialog.rs`, `scan_library_ui.rs`,
  `repeater_ops.rs`/`repeater_groups.rs`, `site_map.rs`,
  `sitemap_compare_ui.rs`, `history_filter.rs`, `issue_view.rs`,
  `analysis_ui.rs`, `discovery.rs`, `engagement.rs`, plus plumbing:
  `msgpane.rs` (request/response panes + Inspector), `table.rs`,
  `menus.rs`, `theme.rs`, `shortcuts.rs`, `feedback.rs` (toasts),
  `mcp_hook.rs` (egui MCP automation, `--features mcp`), `gl_env.rs`.
- Optional MCP: `egui-mcp-client` (vendored at `vendor/egui-mcp-client`,
  patched in via `[patch.crates-io]`), feature-gated tokio.

### `webprobe-core` — engine (`app/core/src/`)

No UI dependency (doc comment in `lib.rs`: "a headless runner or an API
server can be another front end"). Organised as ~60 modules declared in
`app/core/src/lib.rs`, in groups:

- **Proxy/transport**: `net/` (see §3), `upstream.rs`, `tls_cert.rs`,
  `h2.rs`/`h2_server.rs`, `codec.rs`, `strict_request.rs`/`strict_chunked.rs`,
  `ws_history.rs`/`ws_repeater.rs`/`ws_rules.rs`.
- **Scanner**: `scan/` (engine, passive entry/library/merge, per-class
  `checks_*.rs`), `scan_checks/` (point/request/host/cache/DOM/GraphQL
  checks), `scan_run.rs`, `scan_config.rs`, `scan_library.rs`,
  `passive_checks.rs`/`passive_pack.rs`/`passive_state.rs`, `burp_checks.rs`,
  `tasks.rs` (queued Dashboard tasks), `rt.rs` (tokio runtime: probe pool,
  cooperative cancellation).
- **Tools engine**: `intruder.rs`/`intruder_run.rs`, `repeater_run.rs`,
  `send_group.rs`, `collaborator.rs`, `oob.rs`, `interactsh.rs`, `crawl.rs`,
  `headless.rs` (browser-driven crawl via CDP), `macros.rs`, `cookie_jar.rs`.
- **Extensions**: `ext_host.rs`, `ext_calls.rs`, `ext_process.rs`,
  `ext_store.rs`, `bambda.rs`, `bambda_library.rs`, `bcheck/` (see §5).
- **Persistence/config**: `project.rs`, `project_files.rs`, `burp_config.rs`,
  `rest_api.rs`, `setup_page.rs` (the `http://webprobe` CA page), `ai.rs`,
  `inspector.rs`, `stored.rs`, `host_probe_state.rs`.

### `webprobe-support` — acyclic leaf helpers (`app/support/src/`)

Pure helpers with no engine dependency (`lib.rs` doc): `analysis`
(Comparer/Search-hit types), `compare`, `decoder_ops`, `logger`
(`Logger`/`LogEntry`/`LogQuery`), `organizer`, `rules`
(match-and-replace), `intercept_rules`, `seq_bits`, `jwt`, `xss`, `mime`,
`body` (mmap'd history bodies — `memmap2`), `tls` (MITM CA authority,
upstream rustls config), `hist`, `issues`, `dedup`, `insertion`,
`variations`, `scan_filter`, `ext` (extension SDK vocabulary:
`ProxyHooks`, `HttpService`, annotations, installed-extension records),
`hash_list` + `haraka*` (hash catalogue), `dns`, `paths`
(`Lookup`: config/data dirs, `WEBPROBE_DATA_DIR`), `sync`
(poison-tolerant `Mutex`), `diagnostics`, `notice` (toast bus),
`streaming`, `tasks`, `io_traits`, `util` (HTTP parsing).

### `webprobe-report` — reporting (`app/report/src/report.rs`)

Downstream of core: `KnowledgeBase::discover()` (bundled
`app/core/src/kb_issue_names.txt` issue catalogue) and HTML/XML report
generation; used by the headless `scan --report` and main's REST-API
definition discovery. Single-module crate (`pub mod report`).

## 3. Request engine & proxy data flow

Core code: `app/core/src/net/` — `mod.rs` (thread-locals, module wiring),
`engine.rs` (listeners + connection serving), `intercept.rs`,
`match_replace.rs`, `session.rs`, `scope_rules.rs`, `shared.rs` (state),
`http_io.rs`, `upstream_conn.rs`, `tls_client.rs`, `send.rs`, `ws.rs`,
`hist.rs`, `accept_wait.rs`, `conn_reuse.rs`, `sni.rs`, `tool_log.rs`,
`tool_state.rs`, `ext_source.rs`, `attack.rs`, `scanner_io.rs`.

### Listener → connection

1. `net::start_proxy` / `start_extra_listeners` (`net/engine.rs`) spawn a
   worker per listener spec (`listener_specs`, primary 127.0.0.1 on
   `Shared.proxy_port`, default 8080, plus `Shared.listeners` extras with
   per-listener HTTP/2 flag). Workers watch `Shared.listener_generation`;
   restarts are flag-driven (`listener_running`/`listener_restart`).
   Accept readiness uses `polling` (`net/accept_wait.rs`) instead of a
   sleep loop. Each connection runs on its own contained thread
   (`util::spawn_contained`, panic-contained).
2. `handle_conn` → `serve_plain` (cleartext): strict-framing request read
   (`http_io.rs`, pipelined leftovers carried in `pending`), then
   `CONNECT` is peeled off to `handle_connect_pending`.
3. `CONNECT`: hosts matching `Shared.tls_bypass` (exact/`*.` wildcard) get
   an opaque `relay_tunnel` byte relay via `upstream::connect_target`;
   otherwise TLS is terminated with the per-host cert from
   `Shared.mitm` (`support/tls.rs` `MitmAuthority`), ALPN may negotiate
   HTTP/2 (`h2_server.rs`), and inner requests re-enter the same
   per-request pipeline (`serve_tls`/`upstream_and_deliver` paths in
   `engine.rs`). Target scope does **not** confine proxy egress — it gates
   scanner/tool traffic only (explicit comment in `serve_plain`).

### Per-request pipeline (verified order in `net/engine.rs::upstream_and_deliver`)

```
client bytes ─► intercept_request ─► [local hosts: webprobe setup page /
                 (net/intercept.rs)    browser-item pages, not recorded]
                                    ─► apply_session_rules ─► match-and-replace
                                       (net/session.rs)        (support/rules)
                                    ─► extension request hooks
                                       (Shared::ext_handle_request)
                                    ─► upstream send (direct / upstream
                                       proxy / SOCKS; pool reuse)
                                    ─► match-and-replace (response rules)
                                    ─► extension response hooks
                                    ─► intercept_response (response rules)
                                    ─► record to history ─► deliver to client
```

Details that matter:

- **Intercept (request)** runs before `upstream_and_deliver` on the plain
  path (`serve_plain`) and inside the TLS loop: if `Shared.intercept_on`
  is set *and* `intercept_rules::should_intercept` (`support/intercept_rules.rs`
  defaults on `Shared`) selects the message, the connection thread blocks
  in `intercept_wait` on a per-item channel; the UI forwards/drops/edits
  via `intercept_release`/`intercept_release_all` (ids from
  `Shared.next_queue_item_id`, one sequence shared by HTTP + WebSocket).
  Turning intercept off releases everything unchanged. Responses are held
  only when `Shared.response_rules` (`ResponseInterceptRules` in
  `net/types.rs`: was-modified / was-intercepted / status conditions) match.
- **Session rules before match-and-replace** (Burp's chain order, comment
  in `upstream_and_deliver`): `apply_session_rules` may run a macro first,
  validate the session, or prompt for in-browser recovery (blocks up to
  `BROWSER_RECOVERY_WAIT` = 300 s in `net/session.rs`). Macro/rule sends set
  the thread-local `IN_SESSION` so they don't retrigger rules.
- **Match-and-replace**: `rules::apply_rules(bytes, &Shared.mr_request|mr_response)`
  from `app/support/src/rules.rs` — literal byte matching or regex
  (`MrScope`: request/response header/body, param name/value, first line),
  Java-`Matcher.replaceAll`-compatible replacement syntax. Request rules
  run on session-processed bytes; response rules run on upstream bytes
  before extension response hooks. WebSocket M&R is separate
  (`Shared.ws_rules`, `net/ws.rs`, applied *before* WS interception).
- **Extension hooks** run after the built-in chain on requests and after
  M&R on responses (`Shared::ext_handle_request/response` in
  `net/shared.rs`): hooks may edit bytes in place, annotate
  (comment/highlight → history row), report issues, or drop — a dropped
  request gets a local "Request dropped" HTML page and **no** history
  entry and no upstream send.
- **Upstream**: destination resolved from Host/absolute-form (listener
  redirects in `Shared.listener_redirects` are transport-only; history
  keeps the client-requested origin). Routing via `upstream::choose`
  (per-destination `upstream_rules` before global `Shared.upstream`:
  direct/HTTP/SOCKS, `app/core/src/upstream.rs`). Idle connection pools on
  `Shared`: `pool` (cleartext), `tls_pool`, `h2_pool` (HTTP/2, next odd
  stream). Streaming responses (`support/streaming.rs` `streaming::decide`)
  are proxied straight through `ProxySink` and recorded on completion.
- **History**: `record`/`record_entry` append a `HistEntry` to
  `Shared.history` (`app/core/src/history.rs` `ProxyHistory`; bodies held
  as `support/body.rs` `Body` — mmap'd segment files beyond a threshold),
  bump `Shared.messages`, and `wake()` the UI (coalesced, `WAKE_COALESCE_MS`
  = 50 ms). Passive audit is reached via registered scan hooks
  (`net/scan_hooks.rs` + `scan::register_scan_hooks()` in `main`), so
  `net` never names `scan`. Crawler-only items go to `Shared.crawl_items`
  with their own id sequence; WebSocket handshakes/frames to
  `Shared.ws_history`. Tool sends (Repeater/Intruder/Scanner) are *not*
  history: they append `ToolExchange` to `Shared.tool_log`.
- **Logger** is a UI-side mirror, not an engine store: each frame
  `App::sync_logger` (`app/src/main.rs`) copies new history rows
  (`history.rows_since` cursor) into `logger::Logger` (`support/logger.rs`,
  cap 5000) and drains `tool_log`, unless the Logger's "Logging on" switch
  (`App.log_on`) is off. Lock discipline: rows are copied out, history lock
  dropped, then the Logger is touched — the hook must never re-enter the
  history mutex.
- **WebSockets**: upgrade requests branch to `handle_websocket` /
  `handle_tls_websocket` (`net/ws.rs`): optional extension hook on the
  handshake, per-direction intercept (both on by default, in-scope-only
  flag available), WS match-and-replace, history recording, byte relay
  with frame parsing; live sockets in `Shared.ws_live` are attachable from
  the WebSocket Repeater (`app/core/src/ws_repeater.rs`).

Concurrency model: engine threads are plain `std` threads (contained
panics, poison-tolerant locks via `support/sync.rs`); the scanner/intruder
probe path additionally runs futures on a dedicated tokio thread with a
semaphore pool (`app/core/src/rt.rs`). The UI registers a waker
(`Shared::set_waker` → `ctx.request_repaint`) and otherwise polls at
200 ms (busy) / 1 s (idle) — see `App::ui` in `main.rs`.

## 4. State model

### Two-level state: `Shared` (engine) + `App` (UI)

- **`Arc<net::Shared>`** (`app/core/src/net/shared.rs`, ~900 lines,
  constructed by `Shared::new() -> Arc<Self>`): everything cross-thread.
  Groups: MITM/upstream TLS (`mitm`, `tls_upstream`, `tls_roots`,
  `tls_bypass`, `client_certs`); listener state (`proxy_port`,
  `browser_port`, `listeners`, `listener_generation`, pools); intercept
  (`intercept_on`, `queue`, `intercept_rules`, `response_rules`);
  history/crawl/WS stores + id counters (`next_id`, `next_issue_id`,
  `next_queue_id`, `next_crawl_id`, `next_ws_id`); rules
  (`mr_request`/`mr_response`, `scope`, `session_rules`, `macros`,
  `ws_rules` + WS flags); scanner (`scan` run state, `scan_state` dedup,
  `host_admission`, `passive`, `stored`, `bcheck_ran`/`bcheck_defs`,
  `scan_locations`, `scan_speed`/`scan_accuracy`, `tasks` queue);
  tools (`repeaters`, `rep`, `attack`, `organizer`, `tool_sends`,
  `tool_log`, `tool_state`, `diff_tracker`); Collaborator/OOB (`oob`);
  project-adjacent config (`upstream`, `upstream_rules`,
  `listener_redirects`, `streaming`, `keep_alive`, `api_config`);
  extension host slot (`ext_hooks: Box<dyn ExtHookSource>`, default
  `NoExtHooks`); cookie jar + `macro_last_response`; wake/log plumbing
  (`waker`, `events` ring capped at 500, `messages` counter).
  Synchronization is fine-grained: `Mutex` (poison-tolerant wrapper) and
  atomics per field — there is no single global lock.
- **`App`** (`app/src/main.rs` lines 84–338, ~250 fields): everything
  egui-only — selected tab/sub-tabs, per-table `TableState`s and caches
  (history cache keyed on inputs, site-map cache/tree), message-pane
  states (`msgpane::PaneState` per view), dialogs/modals, Logger mirror
  cursors (`log_seen`, `log_cursor`, `log_cursor_id`), autosave
  bookkeeping (`autosave_at`, `autosave_sig`), Collaborator UI state,
  Intruder editor state, plus the `shared: Arc<net::Shared>` handle.
  Constructed via `App::new(shared)`; `main` then applies CLI/env choices.
  Per-frame work in `eframe::App::ui`: drain save/tool-send results,
  poll preparing Intruder attacks, `sync_logger`, `refill_oob_pool`,
  `match_oob`, draw, install waker once, repaint cadence.

### Project file load/save

- Format (`app/core/src/project.rs`): magic header line
  `WEBPROBE PROJECT <version>` + pretty JSON; current version 2, bare-JSON
  v1 still loads, newer versions rejected with a typed `ProjectError`.
  Save = serialise first, write temp file in same dir, atomic replace —
  a failed save never truncates the existing file.
- Snapshot assembly lives in the UI layer:
  `tools::project_snapshot` builds `project::ProjectData` from `App` +
  `Shared`; `tools::apply_project` installs it (history, issues,
  repeaters/groups, rules, scope, sessions/macros, listeners, upstream,
  scan config/library selection, extension data via
  `ExtensionHost::restore_data`). `save_project`/`autosave_project` run
  the write on a contained background thread; results drain per frame
  (`drain_save_results`).
- Autosave: every 60 s in `App::ui`, only if the
  `(history.len, issues.len, repeater bytes)` signature changed
  (`autosave_signature`); also on exit (`on_exit` releases held intercept
  messages, closes launched browsers, saves, shuts down recovery).
  Disabled by `WEBPROBE_NO_AUTOSAVE=1`. Default path
  `webprobe-project.json`; `--project-file FILE`, Project menu
  (new/open/recent/save-copy/import in `app/src/menus.rs` +
  `app/src/project_start.rs` chooser), recent list in
  `core/project_files.rs`. Crash recovery marker: `app/src/recovery.rs`
  (prompt on next start unless `--temporary-project`).
- Settings-only documents reuse the same envelope:
  `project::{settings_only, apply_settings, with_default_settings}`
  (Settings > Manage settings).

### Sessions

Engine: `app/core/src/net/session.rs` — `SessionRule` (defined in
`net/scope_rules.rs`) with 8 actions (`SESSION_ACTIONS`: set header,
set cookie, use cookie, use cookie jar, run macro, check session,
post-request macro, invoke extension), per-rule tool scope (default:
Target/Scanner/Repeater/Intruder/Sequencer — not Proxy), `Macro` raw
requests on `Shared.macros`, suite cookie jar (`app/core/src/cookie_jar.rs`,
fed by monitored tools' responses, applied to covered tools), and
`BrowserRecovery` (one shared in-browser re-login prompt, 300 s wait,
in `net/session.rs`). Rule sends run under the `IN_SESSION` thread-local
guard. UI: `tools::sessions()` (Sessions tab; macro editor + rule table),
`App.macro_name`/`macro_request` quick state, persisted inside the
project snapshot.

## 5. Extension system

Three extension kinds plus two script systems, all converging on one
Montoya-shaped hook surface. Vocabulary (types, `ProxyHooks` trait,
`HttpService`, `Annotations`, issue definitions) lives in
`app/support/src/ext.rs` and is re-exported by `app/core/src/ext_host.rs`;
the proxy pipeline talks to it only through `Shared::ext_handle_*` and the
`ExtHookSource` trait object (`app/core/src/net/ext_source.rs`), so `net`
never names the host type. Hooks run in registration order; first Drop
stops the chain. Host registry: `ExtensionHost` (in `ext_host.rs`, stored
in `Shared.ext_hooks` via `with_host`): enabled `LoadedExtension`s,
remembered failures (`not_loaded`), and per-extension saved data
(Montoya `extensionData()`) round-tripped through the project file.

1. **In-process Rust extensions (Path A)** — `impl ProxyHooks` directly on
   `LoadedExtension.hooks`. Built-in example: `ExampleHeaderExtension`
   (`ext_host.rs`, env `WEBPROBE_EXT_TEST=1`, adds `X-WebProbe-Extension`).
   This is also the target trait that B/C adapt to.
2. **Process extensions (WebProbe JSON-lines API v1)** —
   `app/core/src/ext_process.rs`: any executable speaking one JSON object
   per line on stdin/stdout (`hello`/`request`/`response`/`tab` ←→
   `register`/`action`/`text`), raw bytes base64. Crash-isolated: writer/
   reader threads, per-call deadline (`ext_store::HOOK_TIMEOUT` = 2 s;
   20 s register handshake), 3 consecutive failures ⇒ dead ⇒ pass-through,
   errors kept per extension for the Extensions tab. Examples:
   `app/extensions/examples/*.py`, catalogue `app/extensions/catalogue.json`.
3. **Montoya .jar via sidecar JVM (Path B)** — `JavaSidecar` in
   `ext_host.rs` spawns `java` running the bridge in `app/sidecar/*.java`
   (`MontoyaBridge.java`, `Bridge.java`, `Wire.java`, `Api.java`,
   `Engine.java`, `Messages.java`, `Ui.java`, …) against the Montoya API
   jar a resource resolver finds; JSON-lines over the child's stdio, same
   hook adaptation as process extensions. Bridge classes compile once per
   version into a cached class dir under the data dir
   (`support/paths.rs` sidecar location). Stage fixtures:
   `app/sidecar/stage-tests/Stage{1..4}Extension.java` etc., exercised by
   `scripts/ci-jvm-tests.py` (see STRUCTURE.md). Loaded at startup only
   via `WEBPROBE_EXT_JAR=<path>` hook in `main.rs::load_startup_extensions`
   or through the Extensions tab; `--disable-extensions` /
   `WEBPROBE_NO_EXTENSIONS=1` suppress all startup loading.

Installed-extension bookkeeping: `app/core/src/ext_store.rs` — user-level
list (not per-project) at `extensions.json` in the config dir
(`WEBPROBE_CONFIG_DIR` or CA dir), `Kind::{Process,Java}` per entry,
background-thread loading so a slow JVM never stalls startup/UI.
Extension→host callbacks (send to Intruder/Repeater tabs into App-owned
state, issue reporting, Collaborator payload requests) go through
`app/core/src/ext_calls.rs` (`host_link(shared)`, results drained per
frame via `tools::drain_tool_sends`).

**Bambda** (compiled Java batch scripts for history filtering/columns):
`app/core/src/bambda.rs` compiles trusted local Java against the sidecar
(`app/sidecar/BambdaRunner.java`), runs it off-thread with output/input/
source caps and deadlines; library in `app/core/src/bambda_library.rs`;
UI in `app/src/bambda_ui.rs` (`App.bambdas`). Explicitly *not* sandboxed —
file/network access is the user's.

**BChecks** (PortSwigger BCheck definitions): language front-end in
`app/core/src/bcheck/mod.rs` (lexer/parser/AST/validation: metadata block,
`given…then`, insertion-point kinds), execution in `bcheck/exec.rs`,
runner `bcheck/runner.rs`, scan integration `bcheck/scan.rs` (parsed-defs
cache + already-ran set on `Shared`, reset per scan claim). Loaded from
Extensions > Custom scan checks (`App.bcheck_load_path`, cache in
`app/src/tools.rs` `BcheckUiCache`); checks run inside the scanner over
`scan_checks/` point checks.

## 6. Cross-cutting concerns

### Settings

Layered, in apply order at startup (`main.rs`): defaults in code →
`--config-file` (project options: proxy listener via
`burp_config::apply_project_options`, plus scan-configuration library
entries via `scan_library::parse_config/apply`) → `--user-config-file`
(user options: REST API etc. via `apply_user_options`) → env overrides
(`WEBPROBE_PORT`, `WEBPROBE_INTERCEPT`, `WEBPROBE_DATA_DIR`).
`app/core/src/burp_config.rs` is the Burp-JSON compatibility layer; the
headless bin shares it. Runtime settings live on `Shared` (proxy options
edited in `app/src/proxy_settings.rs` + `ui/windows.rs`; Intruder settings
in `app/src/intruder_ui.rs::settings_panel`; Collaborator in
`collaborator_ui::settings_panel`). The Settings window
(`app/src/settings_dialog.rs`, `SettingsPane` enum in `ui/mod.rs`) covers
Appearance (theme in `app/src/theme.rs`), Hotkeys, Suite/network, and the
scan Configuration Library (`app/src/scan_library_ui.rs` over
`core/scan_library.rs` + `core/scan_config.rs` — the latter is the shared
scan-config slot reached via `scan_config::shared_config(&shared)`).
User-level (non-project) files: hotkeys at `~/.config/webprobe/hotkeys.json`
(`app/src/shortcuts.rs`), installed extensions `extensions.json`, CA +
sidecar classes under the data dir — all resolved by
`app/support/src/paths.rs::Lookup` (`config_dir`/`data_dir`, env-aware).
Settings documents can be saved/loaded/restored as JSON from the Settings
window (project-envelope `settings_only` subset).

### Scope engine

- Rules: `Shared.scope: Vec<ScopeRule>` (`app/core/src/net/scope_rules.rs`:
  enabled, include/exclude, pattern, is_regex). Evaluation:
  `net::in_scope` in `app/core/src/net/match_replace.rs` — any enabled
  matching exclude ⇒ out; no include entries ⇒ everything in scope;
  otherwise at least one include must match, using `pattern_matches`
  (literal `contains` or regex; invalid regex never matches; empty
  pattern matches all).
- Consumers: scanner admission/passive audit gating, Target suite views,
  `App.scope_only` UI toggle, WebSocket intercept/M&R in-scope-only flags,
  session-rule host matching (same pattern helper). The proxy listener
  itself is *not* scope-confined (see §3) — scope restricts tools, not
  egress. UI editor: `tools::scope_editor` in `app/src/tools.rs`
  (Target > Scope), persisted in the project snapshot.
- Adjacent rule systems (same pattern-matching idiom, different stores):
  intercept rules (`Shared.intercept_rules`, `support/intercept_rules.rs`),
  response intercept rules (`net/types.rs`), WS rules (`core/ws_rules.rs`),
  upstream rules (`core/upstream.rs`), session rules/traversal guards in
  `net/session.rs`.

### Diagnostics & safety plumbing (brief)

Structured events (`support/diagnostics.rs`: `Shared::event` → tracing +
bounded UI event ring), thread-local tool labelling (`net::TOOL` →
`tool_log`), panic containment at spawn boundaries
(`util::spawn_contained` + panic hook in `main` → toast bus
`support/notice.rs` → `app/src/feedback.rs`), poison-tolerant locks
(`support/sync.rs`). UI automation: egui-MCP hook (`app/src/mcp_hook.rs`)
behind `--features mcp`, plus `--screenshot` and `WEBPROBE_*` QA env hooks
in `main.rs`/`App::new` used by `qa/qa.sh` (see STRUCTURE.md §4).
