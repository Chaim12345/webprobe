# WebProbe — Concerns

Scope: codebase-map concerns for the Rust workspace at `/root/Documents/Craft Anything/burpsuite`
(main egui app in `app/`, engine in `app/core/`, support in `app/support/`).
Every claim below cites a file in this tree. Items that could not be verified
in this pass are listed as **Unverified** rather than asserted. This document
does not edit code and makes no runtime claims beyond what the cited sources
state.

Evidence date anchors: the freshest parity evidence in this tree is dated
2026-12-07 (`docs/parity/SAVANT-GAP-MAP-2026-12-07.md`,
`docs/parity/BURPSY-WEBPROBE-PROXY-TOOLS-HEAD2HEAD-2026-12-07.md`,
`qa/parity-live-2026-12-07/README.md`, `qa/comparer-2026-12-07/README.md`).
Several older audits (2026-11-18) are cited as dated snapshots — see
"stale-source warnings" in each section.

---

## 1. Known bugs & fragile areas

### 1.1 Markers in shipped code: essentially none — do not mistake this for "no stubs"

- A grep for `TODO|FIXME|HACK|XXX` over `app/` found no developer TODO/FIXME/HACK
  markers in shipped Rust. The only hits are string/test literals:
  `app/core/src/scan/passive_library.rs:35` (a `"TODO:"` passive-check pattern)
  and `app/src/engagement.rs:771,776` (test HTML containing `<!-- TODO: ... -->`).
- A grep for `todo!()|unimplemented!()` found none in production code.
  `unreachable!()` occurs only in tests (`app/core/src/ws_repeater_tests.rs`,
  `app/core/src/strict_request_tests.rs`, `app/core/src/jwt_tests.rs`) and in
  `app/core/src/bcheck/exec.rs` / `app/core/src/bcheck/mod.rs` `ModMode::Remove`
  arms, whose reachability from input was not re-verified in this pass.
- Fragility therefore lives in behaviour/docs/QA records, not in stub markers.
  The dated audits below are leads, not a current defect list.

### 1.2 Dated panic audit (2026-11-18) — largely fixed since; re-verify before use

Source: `qa/PANIC-AUDIT-2026-11-18.md`.

- Its one remaining HIGH finding at audit time, H3 (`retirejs::file_name` slicing
  `&url[1..]` on a non-ASCII script URL, `qa/PANIC-AUDIT-2026-11-18.md:90-102`),
  is **fixed in current source**: `app/core/src/retirejs.rs:318-320` now uses
  `url.rsplit_once('/').map_or(url, |(_, name)| name)`. Do not re-file H3.
- Its MEDIUM M3 (whole-file reads without size caps in project/payload/CA
  loaders, `qa/PANIC-AUDIT-2026-11-18.md:106-121`) is at least partly addressed:
  the CA loader now reads through a capped helper
  (`app/support/src/tls.rs:207-209`, `read_text_file_capped(..., MAX_TEXT_FILE_BYTES)`).
  Whether every reader named in M3 is capped today was **not** re-audited here.
- Its LOW L1 (unbounded `i64` flow-control window growth in `h2.rs`,
  `qa/PANIC-AUDIT-2026-11-18.md:125-136`) was explicitly "not practically
  reachable" (~52 GiB of WINDOW_UPDATE frames). Current state **unverified**.
- The audit itself warns line numbers drift and names functions as the stable
  reference (`qa/PANIC-AUDIT-2026-11-18.md:55-62`), and its "Not established"
  section (`qa/PANIC-AUDIT-2026-11-18.md:281-296`) leaves HPACK/serde_json
  third-party panic reachability and `util::encode_png` callers outside
  `app/core/src` unresolved.

### 1.3 QA-recorded defects that were still open at last record (2026-11-30)

Source: `qa/MCP-UAT-2026-11-29.md` (continued pass 2026-11-30).

- **Comparer item panes share one list**: "Select item 1" and "Select item 2"
  render the same store; one Paste fills both, Clear on item 1 empties both
  (`qa/MCP-UAT-2026-11-29.md:210`, restated `:241`, Issue #392).
- **Settings > Sessions rule row overflows** the default Settings width;
  per-rule Remove and the cookie-jar Target checkbox are clipped at 1040 px
  (`qa/MCP-UAT-2026-11-29.md:240`, Issue #391).
- **Intruder attack-results window ignores Escape**; X and row selection work
  (`qa/MCP-UAT-2026-11-29.md:242`, Issue #393).
- Earlier defects in the same file were rechecked as FIXED / NOT REPRODUCED on
  that build (`qa/MCP-UAT-2026-11-29.md:233-236`) — do not re-list those as open.

### 1.4 Disabled-but-visible controls (fragile UX contract)

- Repeater settings render several Burp options disabled:
  `app/src/menus.rs:227` (`add_enabled(false, ...)` checkboxes) and
  `app/src/menus.rs:234` ("Streaming response timeout"). The 2026-12-07
  gap map names them: HTTP/1 and HTTP/2 connection reuse, line-ending
  normalisation, cross-domain protocol-choice enforcement, streaming timeout
  (`docs/parity/SAVANT-GAP-MAP-2026-12-07.md:229-235`); the head-to-head
  measured the same disabled state via egui-mcp
  (`docs/parity/BURPSY-WEBPROBE-PROXY-TOOLS-HEAD2HEAD-2026-12-07.md:100-121`).
- Other permanently-off menu items exist across the shell, e.g.
  `app/src/ui/mod.rs:178-179` ("WebProbe Infiltrator", "WebProbe Clickbandit")
  and the `off(ui, ...)` helper at `app/src/menus.rs:15-16`. These are
  intentional placeholders per the gap map, but they are a standing
  "looks implemented, is not" trap for anyone scoring parity by eye.

### 1.5 Architecture-review findings still tracked as design debt (2026-11-18)

Source: `qa/ARCH-REVIEW-2026-11-18.md` (branch `parity/2026-11-18` era,
`qa/ARCH-REVIEW-2026-11-18.md:4`). Treat counts as dated; the shapes are the
concern:

- Engine work driven from the UI frame (`App::ui` refill/match of Collaborator,
  Logger mirror, extension tool sends), making headless runs functionally
  weaker (`qa/ARCH-REVIEW-2026-11-18.md:65-87`).
- Rules recompiled per message, often under shared locks; history filtering
  runs under the history lock (`qa/ARCH-REVIEW-2026-11-18.md:110-137`).
- No worker lifecycle/shutdown; sleep-polling loops; context in thread-locals
  (`qa/ARCH-REVIEW-2026-11-18.md:139-170`).
- `Shared` god-object and duplicated desktop/headless project mapping
  (`qa/ARCH-REVIEW-2026-11-18.md:172-194`).
- Current remediation state of F1–F15 (referenced there as AR-tasks in
  `tasks.json`) was **not** re-verified against today's tree in this pass.

### 1.6 Dated risk-register items worth carrying forward (2026-11-22)

Source: `docs/management/cto-risk-register.md` (snapshot 2026-11-22,
`docs/management/cto-risk-register.md:3`).

- T01: general tests compile in CI but only subsets execute; a green label can
  miss integration regressions (`docs/management/cto-risk-register.md:9`).
- T10: `project::load` memory-maps an externally selected file; its safety
  comment relies on replace-by-rename, which does not describe arbitrary
  external truncation (`docs/management/cto-risk-register.md:18`).
- T12: evidence can go stale during parallel merges; parity branch reported
  unprotected at snapshot time (`docs/management/cto-risk-register.md:20`).
  Current branch-protection state **unverified**.
- T14: module-cycle checker exists but was not invoked by inspected workflows;
  no stable toolchain pin found in the reviewed tree
  (`docs/management/cto-risk-register.md:22`).

---

## 2. Tech debt

### 2.1 Very large UI/engine files; duplicated patterns

Measured in this tree (`wc -l`, 2026-12-08): `app/src/tools.rs` 4452 lines,
`app/src/repeater_ops.rs` 3767, `app/core/src/intruder.rs` 3679,
`app/core/src/crawl.rs` 3180, `app/core/src/project.rs` 2932,
`app/core/src/ext_host.rs` 2570 — 93,998 lines across `app/src/*.rs`,
`app/src/ui/*.rs`, `app/core/src/*.rs`. Large single files are where the
2026-11-18 review already located god-object state and duplicated mapping
(`qa/ARCH-REVIEW-2026-11-18.md:172-183`), and the decomposition is tracked as
R-18/AR work rather than done (`qa/ARCH-REVIEW-2026-11-18.md:27`,
`docs/management/cto-risk-register.md:14` for cycle-checker context).

Duplication explicitly called out in-tree (dated, re-verify before acting):

- Two JSON-lines extension protocols with duplicated transport code, and two
  passive-check registries/tables (`qa/ARCH-REVIEW-2026-11-18.md:37`).
- Project capture/restore mapping exists in full in the desktop crate and
  partially in headless (`qa/ARCH-REVIEW-2026-11-18.md:73,181`).
- Severity/confidence/session-action/extension-op are stringly-typed seams
  (`qa/ARCH-REVIEW-2026-11-18.md:37`).

### 2.2 Vendored egui-mcp client + server

- The app depends on vendored copies: `vendor/egui-mcp-client` and
  `vendor/egui-mcp-server` (directory listing of `/root/Documents/Craft Anything/burpsuite/vendor`);
  the client is wired as a path dependency in `app/Cargo.toml:46` alongside a
  version dependency at `app/Cargo.toml:33`, and the feature is off by default
  (`app/Cargo.toml:31-33,43`).
- Licensing/compliance note in-tree: vendored egui-mcp is upstream
  dijdzv/egui-mcp, MIT OR Apache-2.0
  (`docs/management/SECURITY-COMPLIANCE-2026-11-22.md:17`), and the compliance
  doc records the app lock at 585 crate-versions with egui-mcp vendor locks
  adding the rest to 746 unique crate-versions
  (`docs/management/SECURITY-COMPLIANCE-2026-11-22.md:9`). Dated 2026-11-22;
  current lockfile counts **unverified**.
- The vendored server has been locally patched (IPC timeouts, error shapes),
  so it is no longer pristine upstream
  (`qa/MCP-UAT-2026-11-29.md:219-227`). Upstream upgrades must re-apply or
  reconcile those patches; the runbook still instructs building/installing the
  server from the vendored path (`qa/QA-RUNBOOK.md:60-66`).

### 2.3 AT-SPI vs egui-mcp duality (two UI-automation paths that disagree)

- Older UAT record: the stock build historically lacked `accesskit`, so it
  never joined the AT-SPI bus, and the installed egui-mcp-client required
  egui 0.33 while the tree was on 0.29 (`qa/UAT-2026-11-16.md:70-73`). That
  specific version skew is **superseded**: current `app/Cargo.toml:13-17`
  pins egui/eframe 0.37 with the `accesskit` feature enabled. Do not quote
  the 2026-11-16 skew as current.
- The duality persists as behaviour differences, recorded 2026-11-29:
  AT-SPI `set_text` updates the accessibility value without driving egui
  text state (use `keyboard_input` after focus), and element IDs change when
  floating windows reopen (`qa/MCP-UAT-2026-11-29.md:216`;
  `qa/QA-RUNBOOK.md:74-78`).
- Some surfaces are invisible to one path: the Search page's result labels are
  painted but not exposed in the AT-SPI tree, so tree-only checks report
  "no results yet" while screenshots show hits
  (`qa/MCP-UAT-2026-11-29.md:215`).
- Text-input limits of the egui-mcp path were hit during the 2026-12-07
  head-to-head: arbitrary-octet binary insertion into the GUI Repeater was
  not possible via egui-mcp text input, so binary replay was only proven at
  engine level (`docs/parity/BURPSY-WEBPROBE-PROXY-TOOLS-HEAD2HEAD-2026-12-07.md:164-171`).
- For the Burp reference side, agent-desktop failed on Swing windows with
  `native_window_unproven` (filed upstream), forcing xdotool/scrot evidence
  (`qa/comparer-2026-12-07/README.md:40-46`). That is a reference-target
  limitation; do not attribute it to WebProbe.

### 2.4 Temporary-project defaults and recovery paths

- `--temporary-project` sets `WEBPROBE_TEMP_PROJECT=1` ("nothing is saved or
  restored") at `app/src/main.rs:1126` (usage line `:1139`).
- Recovery UI offers "Temporary project in memory (leave the autosave
  untouched)" and computes a temp-dir project path via
  `temporary_project_path(&std::env::temp_dir(), ...)` in
  `app/src/recovery.rs:141,159,212-257`; the start screen has a matching
  "Temporary project" button (`app/src/project_start.rs:83,133`).
- Concern: a session started this way autosaves to a `/tmp`-style path, so
  data-loss/confusion risk is inherent — the head-to-head itself ran WebProbe
  as `--temporary-project --disable-extensions` for scratch isolation
  (`docs/parity/BURPSY-WEBPROBE-PROXY-TOOLS-HEAD2HEAD-2026-12-07.md:17-21`).
  Whether temp files are cleaned up on exit was **not verified** in this pass.
- Related: the CTO register flags that crash-after-send / duplicate-call
  semantics for agent tooling are unspecified (T05,
  `docs/management/cto-risk-register.md:13`) — dated, design-gap status there.

---

## 3. Security concerns

### 3.1 CA private key: UI copy says "never written to disk" — code persists it (contradiction)

This is the clearest doc/code contradiction in the tree:

- UI copy claims the opposite of persistence:
  `app/src/ui/proxy.rs:198` — "Its private key stays in memory and is never
  written to disk." The same claim appears in `app/MECHANICS.md:89` and
  `app/MECHANICS.md:234`, and is repeated in the gap map
  (`docs/parity/SAVANT-GAP-MAP-2026-12-07.md:154`, "CA private key is
  memory-only (documented difference)").
- Current code persists the CA: `app/support/src/tls.rs:1-5` states the key
  and certificate parameters live in `~/.config/webprobe/ca.json` (mode 0600,
  overridable via `WEBPROBE_CA_DIR`) so a trusting browser keeps trusting it.
  `load_or_create` writes `key_pkcs8` (base64) via `write_private`
  (`app/support/src/tls.rs:228-237`); `import_ca` stores an imported cert+key
  the same way (`app/support/src/tls.rs:75-82`); a test asserts the file mode
  is `0o600` on unix (`app/support/src/tls.rs:774-783`).
- Exposure shape: base64 is encoding, not encryption — protection rests on
  the 0600 file mode, and `write_private` only sets that mode under
  `#[cfg(unix)]` (`app/support/src/tls.rs:155-176`). Non-unix behaviour was
  **not verified**. "Regenerate" renames the old file aside rather than
  deleting it (`app/support/src/tls.rs:138-153`), so retired keys accumulate.
- Risk: anyone trusting the UI text underestimates at-rest exposure; anyone
  auditing from docs alone will miss the on-disk key entirely. Fix the copy
  or the behaviour — today both cannot be true for a default (non-test) run:
  `MitmAuthority::new()` loads/creates the persisted CA outside `cfg!(test)`
  (`app/support/src/tls.rs:194-201`).

### 3.2 Credential material in project files (partially by design, easy to overshare)

- **Upstream proxy password is serialised into the project**: `UpstreamConfig`
  derives `Serialize/Deserialize` with a plaintext `password: String` field
  (`app/core/src/upstream.rs:21-28`), it is embedded in `ProjectData.upstream`
  (`app/core/src/project.rs:1077`) and per-destination rules
  (`app/core/src/project.rs:1078-1080`). A shared `.webprobe`/project file
  therefore carries upstream credentials.
- **Captured traffic persists in the project**: `ProjectData.history` and
  `crawl_items` hold full request/response bodies
  (`app/core/src/project.rs:1035,1086`; entry shape at
  `app/core/src/project.rs:129-149`), i.e. Authorization headers, cookies and
  form passwords from engagements (`app/core/src/passive_state.rs:6-22`
  documents remembering submitted passwords per host/path in-session).
- **Deliberate exception**: the Collaborator auth token is explicitly *not*
  saved — "it is a secret and stays out of project files"
  (`app/core/src/project.rs:691-694`). The AI key is read from the
  `WEBPROBE_AI_KEY` environment variable (`app/core/src/ai.rs:34`).
- No encryption-at-rest layer for project files was found in the fields cited
  above; whether `project::save` encrypts the document was **not verified**
  in this pass (`app/core/src/project.rs:1160,1428` are the entry points to
  check). Treat project files as secret-bearing until proven otherwise.
- Extension data is also persisted per project, keyed by jar path
  (`app/core/src/project.rs:1104-1106`).

### 3.3 Extension JVM trust: full-trust sidecar, no sandbox in evidence

- Burp/Montoya extensions run in a sidecar JVM (`app/sidecar/*.java`, host in
  `app/core/src/ext_host.rs`/`ext_calls.rs`) and require JDK 17+ plus a
  user-supplied Montoya jar, which WebProbe does not ship
  (`docs/MONTOYA-COVERAGE.md:3-10`). No sandboxing, permission model, or
  capability restriction for extension jars is described in the cited docs.
- Extensions demonstrably alter traffic: the head-to-head had to run with
  `--disable-extensions` after the DemoExtension injected `X-Montoya-Demo: 1`
  (`docs/parity/BURPSY-WEBPROBE-PROXY-TOOLS-HEAD2HEAD-2026-12-07.md:17-19`).
- Unsupported Montoya calls throw and are logged once
  (`docs/MONTOYA-COVERAGE.md:4-6`) — fail-visible for API gaps, but say
  nothing about confining a malicious or compromised jar.
- Process (JSON-lines) and Rust in-process extensions also exist as
  WebProbe-specific extras (`docs/parity/SAVANT-GAP-MAP-2026-12-07.md:350-351`),
  widening the trusted-code surface beyond the JVM sidecar. Trust boundary
  documentation for these paths was **not verified** in this pass.
- Availability coupling: one Java extension serialises proxy hook handling —
  a slow/GC-paused extension stalls and can be marked dead after a 15 s
  silence (`qa/ARCH-REVIEW-2026-11-18.md:89-108`, dated; re-verify current
  `ext_host.rs` behaviour before relying on it).

### 3.4 Scope is fail-open by default (documented in code)

- `in_scope()` returns true for every URL when there are no enabled include
  rules: `app/core/src/net/match_replace.rs:20-36` — "With no include entries
  every URL is in scope" (`:20-21`), implemented at `:32-35`. An empty
  pattern also matches everything (`pattern_matches`, `:8-10`).
- Two different scope semantics coexist: Repeater redirects use
  `burp_in_scope`, where "an empty scope holds nothing"
  (`app/src/repeater_ops.rs:427-435`). Tool behaviour therefore differs by
  caller — a classic fail-open trap when a fresh/empty scope is assumed safe.
- WebSocket scope gates default **off**: `ws_match_replace_disable_out_of_scope`
  and `ws_intercept_in_scope_only` default false
  (`app/core/src/project.rs:805-806`; atomics at
  `app/core/src/net/shared.rs:324-325`), and the ws relay only applies its
  scope check when those flags are on (`app/core/src/net/ws.rs:556,580`).
- Contrast: BCheck destination gating is explicitly fail-closed
  (`app/core/src/bcheck/scan.rs:624` test `scope_gate_fails_closed_off_origin`).
  Scope safety is thus feature-dependent, not uniform.
- Burp-side advanced scope fields (protocol/host-IP/port/file) and
  out-of-scope request handling (drop/pass/intercept) are absent
  (`docs/parity/SAVANT-GAP-MAP-2026-12-07.md:126-127`), so there is no
  advanced-scope backstop to compensate.
- Upstream TLS verification is intentionally permissive for target traffic:
  `upstream_config()` accepts any server certificate
  (`app/support/src/tls.rs:496-508`, rationale `:496-500`), while WebPKI
  verification is reserved for WebProbe's own OAST service
  (`app/support/src/tls.rs:514-523`). Documented Burp-like behaviour, but it
  means a MITM between WebProbe and target is indistinguishable by design.
- Dependency advisories noted in-tree (2026-11-22): unmaintained
  `zbus_names`/`zvariant` (RUSTSEC-2026-0371/0370/0372) in the Linux desktop
  (AT-SPI/accesskit) stack, "no known exploit"
  (`docs/management/SECURITY-COMPLIANCE-2026-11-22.md:29`); the CTO register
  (T09) declined to assert whether locked `hpack 0.3.0`/`rsa 0.9.10` were
  vulnerable (`docs/management/cto-risk-register.md:17`). Current audit
  state **unverified** — rerun `cargo audit` before citing either way.

---

## 4. Performance concerns

### 4.1 Xvfb / software rendering is the QA (and sometimes production) path

- QA drives the live window on a private Xvfb display via `qa/qa.sh`
  (default `:97`, GLX + openbox, `qa/qa.sh:25,37-46`); the 2026-12-07 live
  Burp evidence used `DISPLAY :95` with xdotool/scrot because agent-desktop
  cannot prove Swing windows (`qa/comparer-2026-12-07/README.md:3-4,40-46`).
- The app itself repairs renderer environment before opening a window
  (`qa/qa.sh:19-21`, pointing at `app/src/gl_env.rs`); project history records
  the WSL2 root cause: `LIBGL_ALWAYS_INDIRECT=1` plus no `/dev/dri` render
  node fell through to software GL (`PROGRESS.md:85`).
- Historical but instructive: MCP idle CPU on Xvfb software GL dropped from
  ~110% of a core to ~11% when the 100 ms polling repaint was replaced with
  a waker (`qa/SOURCE-PARITY-2026-11-15.md:811`), and a present-but-unusable
  `/dev/dri/renderD128` once panicked the app at start until a one-shot
  software-GL retry was added (`qa/SOURCE-PARITY-2026-11-15.md:873`).
- A dated QA sweep reports large-entry first-render RSS 944 MB (flat on
  switching, 481 MB after reload) under Xvfb/software rendering
  (`docs/management/REVIEW-LEDGER.md:68`) — useful as an order-of-magnitude
  warning for large-body handling, not as a current measurement.

### 4.2 Large history: unbounded retention, partial mitigation

- Proxy history has **no entry cap** by design parity:
  `app/src/ui/proxy.rs:168` ("history cap: none; all session entries
  retained"); the mechanics ledger records the same Burp behaviour and notes
  WebProbe filters the complete retained history, rendering only the newest
  1000 matching rows because egui's `Grid` is not virtualised
  (`app/MECHANICS.md:232`).
- Bodies are disk-backed (`docs/parity/SAVANT-GAP-MAP-2026-12-07.md:164`),
  which bounds RAM but not total retained bytes; a long engagement grows the
  project/body store monotonically within a session.
- Dated perf architecture critique (`qa/ARCH-REVIEW-2026-11-18.md:38`):
  regexes compiled per message/row, history filtering under the proxy history
  lock, Logger sync O(n) per frame, whole project rewritten as one JSON
  document on every save. Current state of each item **unverified** — the
  review predates the split-crate tree measured in §2.1.
- Per-host TLS config cache is bounded (`MAX_CACHED_HOSTS = 4096`, cleared
  wholesale at the limit, `app/support/src/tls.rs:178-179,375-379`) — a
  useful contrast showing caps exist where retention was recognised as risky.

### 4.3 Proxy throughput paths: thread-per-connection and accept polling

- Sustained-load results (`qa/loaded-proxy/README.md:56-58`): thread counts
  scale with load (peak 29→175 threads across concurrency 16→128 in the
  control tables), "there is no claim of bounded connection-worker
  resources", and the synchronous connection workers are still the proxy
  data path. All measurements loopback/plain-HTTP only — no TLS, HTTP/2,
  extensions, slow clients, or soak duration (`qa/loaded-proxy/README.md:58`).
- Main-listener accept polling imposes a ~50 ms floor: at concurrency 1 the
  main listener measured ~20 conn/s vs ~1332 conn/s on the private browser
  listener (`qa/async-benchmark/README.md:42-47`), and the benchmark itself
  warns against starting the async migration (#44) on this evidence alone
  (`qa/async-benchmark/README.md:20-24`).
- The readiness-port gain is real but diminishing: ~6.8× at concurrency 16,
  shrinking as concurrency rises, with higher median peak RSS after the port
  (`qa/loaded-proxy/README.md:56`). Treat single-host, short-run numbers as
  regression controls, not capacity claims — both READMEs say so explicitly
  (`qa/loaded-proxy/README.md:54`, `qa/async-benchmark/README.md:22`).

---

## 5. Parity gaps vs Burp

### 5.1 State of the evidence in THIS tree (read first)

- `qa/parity-scores-2026-12-07.md` does **not exist** in this tree. The only
  scorecard present is `qa/parity-scores-2026-11-15.md`, and it marks itself
  superseded: "This report is a dated snapshot and is no longer the statement
  of where the project stands" (`qa/parity-scores-2026-11-15.md:3`). Its
  2026-11-15 totals (e.g. Dashboard 17/50, Repeater 30/50,
  `qa/parity-scores-2026-11-15.md:10-13`) must not be quoted as current.
- No `qa/*-r1*/README.md` slice READMEs were found in this tree. The current
  parity statement is the 2026-12-07 gap map, which explicitly is "a gap map,
  not a parity score" (`docs/parity/SAVANT-GAP-MAP-2026-12-07.md:3-5`), plus
  the same-day head-to-head and live-Burp READMEs cited throughout.
- The gap map warns the codebase is "far ahead of its 2026-11-18
  documentation" and several old "missing" items are now implemented
  (`docs/parity/SAVANT-GAP-MAP-2026-12-07.md:69-76`). Old reviews therefore
  under-claim; conversely its own build-skew rules (51467 internals vs live
  52685) must be respected when citing Burp-side claims
  (`docs/parity/SAVANT-GAP-MAP-2026-12-07.md:7-29`).

### 5.2 Biggest gaps (gap-map executive summary, 2026-12-07)

Overall verdict per tool is PARTIAL for almost everything; Burp AI and
Infiltrator are MISSING (`docs/parity/SAVANT-GAP-MAP-2026-12-07.md:48-67`):

- **Scanner depth/accuracy**: 33 of Burp's 183 issue types never referenced;
  JS/browser analysis depth and accuracy unmeasured
  (`docs/parity/SAVANT-GAP-MAP-2026-12-07.md:62,382-383`). The head-to-head
  explicitly tested no scanner at all
  (`docs/parity/BURPSY-WEBPROBE-PROXY-TOOLS-HEAD2HEAD-2026-12-07.md:161-163`).
- **Extensions/legacy**: `IBurpExtender` unsupported; extension tabs open in a
  separate JVM window; local BApp catalogue only
  (`docs/parity/SAVANT-GAP-MAP-2026-12-07.md:61,345-348`). Montoya breadth
  gaps are itemised at `docs/parity/SAVANT-GAP-MAP-2026-12-07.md:441-516`
  (e.g. `bambda()`/`project()` accessors absent, scanner accessors partial).
- **Settings surface**: 15 settings pages vs Burp's ~40 sections; 521
  persisted Burp keys not all modelled
  (`docs/parity/SAVANT-GAP-MAP-2026-12-07.md:63,389-398`).
- **Collaborator**: real/private server unverified (#610); no SMTP listener
  (`docs/parity/SAVANT-GAP-MAP-2026-12-07.md:55,257-258`).
- **Target/Dashboard**: advanced scope fields and out-of-scope handling
  missing; Dashboard live crawl view missing
  (`docs/parity/SAVANT-GAP-MAP-2026-12-07.md:51,103,126-127`).
- **Repeater**: connection-reuse/streaming/line-ending settings shown
  disabled (§1.4); Decoders/Comparers are FULL-in-code but UNVERIFIED-GUI in
  the gap map (`docs/parity/SAVANT-GAP-MAP-2026-12-07.md:57-58`) — note the
  comparer live run (`qa/comparer-2026-12-07/README.md:6-17`) post-dates
  part of that assessment for Burp-side behaviour only.
- **Sequencer**: spectral/correlation/compression tests, Pause, Copy/Save
  tokens missing (`docs/parity/SAVANT-GAP-MAP-2026-12-07.md:56,278-281`).

### 5.3 Divergences that are not gaps (don't "fix" blindly)

- Comparer **Characters mode exists in WebProbe but not in live Burp**
  (`qa/comparer-2026-12-07/README.md:13-14`;
  `docs/parity/SAVANT-GAP-MAP-2026-12-07.md:304`).
- No Burp **Compressor** exists; the gap vs the Decompressor BApp is the
  missing edit-and-recompress-in-place tab preserving `Content-Encoding`
  (`qa/comparer-2026-12-07/README.md:19-38`).
- Tasks live inside Target in WebProbe vs Dashboard in Burp — recorded as
  DIVERGENT, "do not fix without a decision"
  (`docs/parity/SAVANT-GAP-MAP-2026-12-07.md:128`).
- Proxy settings open the Settings window rather than an in-tab panel
  (`app/src/ui/proxy.rs:225-229`; flagged divergent at
  `docs/parity/SAVANT-GAP-MAP-2026-12-07.md:161`).

### 5.4 Explicitly unverified in the latest evidence (2026-12-07)

- Not driven/verified: proxy match&replace end-to-end (live), Intruder
  attack types/payload processing/resource pool, Repeater groups,
  Collaborator DNS/interactsh, Sequencer manual load, Decoder Encode-as/Hash,
  Organizer operations, Bambda, BCheck loading
  (`qa/parity-live-2026-12-07/README.md:30-37`).
- Head-to-head honest limits: no WS frame diff, no HTTP/2 wire capture, no
  TLS-origin verification, no response-side match&replace field diff, no
  licensed-Burp test, no Collaborator-server or BApp-workflow test
  (`docs/parity/BURPSY-WEBPROBE-PROXY-TOOLS-HEAD2HEAD-2026-12-07.md:159-182`).

---

## 6. Operational risks

### 6.1 Build weight and shared target-dir growth

- On this box on 2026-12-08, `~/.cache/cargo-target` measured **51G**
  (`du -sh`, this pass). That is a local observation, not a repo invariant —
  but it quantifies the "shared dependency cache / one target dir" model the
  benchmark READMEs assume (`qa/loaded-proxy/README.md:15`,
  `qa/async-benchmark/README.md:7`). Expect multi-GB growth per additional
  feature/profile combination and plan disk accordingly.
- CI is multiple heavy gates: the app README points at `scripts/ci.sh`
  running suites + headless build + MCP build + vendored-server tests
  (`app/README.md:77`); the CTO register warns green labels may cover only
  subsets (T01, `docs/management/cto-risk-register.md:9`) and that evidence
  goes stale under parallel merges (T12, `:20`). **Unverified**: whether the
  hosted workflows today run the full unfiltered suite.
- Local builds are serialised through a queue on shared boxes by design
  (documented in `scripts/ci.sh`'s wp-queue usage, summarised at
  `app/README.md:76-77`); expect queueing delay rather than parallel
  per-agent builds. Exact current `scripts/ci.sh` contents were not re-read
  in this pass.

### 6.2 Display and environment dependencies

- GUI QA requires Xvfb (+ GLX/XTEST/RANDR), openbox, xdotool and scrot
  (`qa/qa.sh:37-46`); evidence capture in the Burp-parity rounds depended on
  specific displays (`:95`, `:97`, `:99` across the cited READMEs). A box
  without `/dev/dri` or with hostile `LIBGL_*` env needs the app's `gl_env`
  repair or the software-GL retry (§4.1).
- Headless-vs-GUI selection keys off `DISPLAY`/`WAYLAND_DISPLAY` only
  (recorded as a decided-without-evidence item in
  `qa/SOURCE-PARITY-2026-11-15.md:1050`); Wayland-minimised windows may ignore
  repaint wake-ups, which matters for frame-driven engine work
  (`qa/ARCH-REVIEW-2026-11-18.md:79`, dated).
- Browser-launch evidence is environment-bound: agent-desktop reported
  WebProbe windows unproven/not on the accessibility bus in the QA
  environment, leaving the bounded `qa.sh` screenshot/input fallback as the
  reliable path (`qa/MCP-UAT-2026-11-29.md:119`).

### 6.3 External runtime dependencies that are not shipped

- Montoya extensions need JDK 17+ (CI uses Temurin 21; some regressions JDK
  25) and a user-supplied Montoya jar that WebProbe deliberately does not
  ship for licence reasons (`docs/MONTOYA-COVERAGE.md:8-10,99-100`). A clean
  machine without JDK/jar silently loses the extension surface.
- Scan-configuration built-ins are read from the user's Burp install, not
  bundled (`docs/parity/SAVANT-GAP-MAP-2026-12-07.md:363`); predefined
  Intruder payload lists similarly show "No payload lists found" when Burp
  resources are unavailable (`docs/parity/SAVANT-GAP-MAP-2026-12-07.md:184`).
- The vendored egui-mcp server must be built/installed from
  `vendor/egui-mcp-server` for GUI automation (`qa/QA-RUNBOOK.md:62-66`);
  with the MCP feature off by default (`app/Cargo.toml:31-33`), automation
  capability varies silently by build flags.

---

## 7. Unverified items (explicit)

1. Whether every M3 whole-file reader from `qa/PANIC-AUDIT-2026-11-18.md`
   is capped today (only the CA path was spot-checked, §1.2).
2. Current reachability of the h2 flow-control overflow (L1) and of
   `ModMode::Remove` `unreachable!()` arms in `app/core/src/bcheck/exec.rs`.
3. Remediation state of ARCH-REVIEW F1–F15 / AR-tasks against today's tree.
4. Whether project-file saving encrypts anything (`app/core/src/project.rs`
   save path not audited end-to-end).
5. CA file protection on non-unix platforms; cleanup of retired CA files and
   of temporary-project files in `/tmp`.
6. Trust/sandboxing model for process and Rust in-process extensions.
7. Current dependency-advisory state (any `cargo audit` run) and lockfile
   crate counts.
8. Hosted-CI coverage today (full unfiltered suite? cycle checker invoked?
   branch protection on parity?).
9. Current sizes/counts behind dated claims: `Shared` field count, spawn-site
   counts, MCP idle-CPU figures, large-entry RSS.
10. Any behaviour not covered by the 2026-12-07 evidence lists in §5.4 —
    treat as unknown, not as passing.
