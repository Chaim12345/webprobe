# WebProbe — Testing

Branch note: this checkout is `qa/uat-definitions-20261130` (older,
monolithic `app/core`). The live branch `parity/2026-11-17` has more
crates, an `advisories` job, and the `qa/*-r1/` evidence slices cited
below. Items are marked **[this checkout]** or **[parity]**; where the
tracked tree on both disagrees with a commonly repeated command, that is
stated explicitly.

## Test suites

### Unit tests in crates (in-file `#[cfg(test)]`)

- The bulk of coverage is inline: `#[cfg(test)] mod tests` at the end of
  most modules in `app/core/src/**` and `app/src/**` (e.g.
  `app/src/ui/tests.rs`, `app/src/tools.rs`, `app/src/settings_dialog.rs`,
  `app/src/main.rs`), plus sibling files wired from `app/core/src/lib.rs:22-78`
  (`h2_server_tests`, `request_reader_tests`, `ws_tests`, `jwt_tests`,
  `streaming_tests`, `intruder_run_edge_tests`).
- Run filtered, per parity `AGENTS.md` ("Before pushing"):
  `cargo test -p webprobe-core --locked --lib scope`,
  `cargo test -p webprobe-core --locked --test f9_intercept_disconnect`.
  Do **not** run the whole workspace suite for every change — hosted CI
  runs it on the PR; run it locally only for wide/shared changes
  (locking, proxy engine, project format).

### Integration / engine tests (`tests/` directories)

- `app/core/tests/` — one file per contract:
  `bambda.rs` (real-JVM, `#[ignore]`d, needs `WEBPROBE_BAMBDA_TEST_JAVA` +
  `WEBPROBE_BAMBDA_TEST_API`; `app/core/tests/bambda.rs:23-25`),
  `bambda_library.rs`, `hardening.rs`, `intruder_baseline.rs`,
  `macro_binary_all_bytes.rs`, `macro_binary_regressions.rs`,
  `macro_mime_regressions.rs`, `pipeline_matrix.rs`,
  `session_contracts.rs`; fixtures under `app/core/tests/fixtures/bchecks/`.
- **[parity]** adds `app/core/tests/{ar09_binary_tool_state,ar10_registration,ca_isolation,f9_intercept_disconnect}.rs`
  and `app/engine/tests/`; `ca_isolation.rs` enforces that tests never
  touch the user's real CA (the `test-ca` feature keeps test CAs in
  memory — `app/Cargo.toml` on parity, `scripts/ci.sh` step 4).
- **[this checkout]** `scripts/ci.sh` (38 lines) covers: `cargo test`
  (core + desktop, incl. `fuzz_tests`' 3000 seeded malformed inputs and
  a live-proxy test with hostile connections — `app/README.md:80`),
  headless binary build (layering guard), desktop build `--features mcp`,
  vendored `egui-mcp-server` tests; `CI_SKIP_MCP=1` skips the last two.
- **[parity]** `scripts/ci.sh` is the fuller gate: `wp-queue fmt-check`,
  clippy `--workspace --all-targets --features test-ca,mcp -- -D warnings`,
  arch ratchet (`scripts/test-arch-gate.py` + `scripts/arch-gate.py`),
  issue-coverage ratchet (`scripts/issue-coverage.py`), workspace tests
  with `test-ca,mcp`, desktop (default & `mcp`) and headless builds,
  vendored server tests.
- Python harness self-tests live beside the scripts and are run in CI:
  `scripts/test-ci-jvm-tests.py`, `scripts/test-ci-change-scope.py`,
  `scripts/test-burp-app-smoke.py`, **[parity]** `test-arch-gate.py`,
  `test-ci-montoya-cache.py`, `test-uar-mcp.py`, `test-fast-build-env.sh`.

### `scripts/test-fast.sh` / `ONLY=pure` and `scripts/test-one.sh` — UNVERIFIED in this repo

- **Not present** in this checkout or on `origin/parity/2026-11-17`
  (`git ls-tree -r` over all remote branches finds no
  `scripts/test-fast.sh`, `app/scripts/test-fast.sh`, `scripts/test-one.sh`
  or `app/scripts/test-one.sh`; `git grep ONLY=pure` on parity is empty).
  The `ONLY=pure` convention belongs to the separate pentest-plugin
  workspace (`/root/pentest-tooling-mvp/mods/pentest-guard/scripts/test-fast.sh`),
  not to WebProbe — do not cite it here.
- The only in-repo trace is the queue wrapper's fallback:
  `/root/Documents/Craft Anything/burpsuite/scripts/wp-queue.sh:63,320-323`
  — `wp-queue test-one <file>` calls `$APP_DIR/scripts/test-one.sh` or
  `../scripts/test-one.sh` **if it exists**, else falls back to
  `cargo test --test <stem>`. Use that fallback form (or a plain
  `cargo test --test <name>`) until such a script is actually added.
- For single-file runs in practice: `cargo test -p webprobe-core --locked --test <stem> <filter>`,
  and for cargo serialisation across agents use `scripts/wp-queue.sh`
  (`test`, `check`, `clippy`, `fmt-check`, `run -- <cmd>` subcommands).

## CI jobs

Workflows live in `/root/Documents/Craft Anything/burpsuite/.github/workflows/`
(three files on both this checkout and parity's tip; parity versions add
a `changes` gate via `scripts/ci-change-scope.py` + `test-ci-change-scope.py`
and use `Swatinem/rust-cache@v2`). All pin the Montoya API jar by
SHA-256 (`cb852b7b…b2a94`) fetched to `$RUNNER_TEMP`, never redistributed.

| Job | File | What it runs |
|---|---|---|
| `changes` **[parity]** | `ci.yml`, `workspace.yml`, `repeater-http.yml` | `scripts/test-ci-change-scope.py` then `scripts/ci-change-scope.py` — path-filter gate so docs-only changes skip heavy jobs |
| `core` | `ci.yml:22-58` | Matrix toolchains **`1.95.0` (MSRV) and `stable`** (`ci.yml:26`): `cargo check --workspace --all-targets --all-features --locked`, workspace clippy `-D warnings`, `cargo check -p webprobe-core`, `cargo test -p webprobe-core --locked --no-run`, core clippy `-D warnings` ("Zero-warning policy (issue #33)"), then Montoya regressions `ext_host::tests::montoya_` with `WEBPROBE_REQUIRE_JAVA=1` on JDK 21 |
| `bambda` | `ci.yml:59-76` | Real-JVM Bambda: `cargo test -p webprobe-core --test bambda --locked -- --ignored --test-threads=2` with `WEBPROBE_BAMBDA_TEST_JAVA/API` set **[parity adds a second `bambda_active` lib run]** |
| `workspace` | `workspace.yml:30-57` | Rust **1.100.0** pinned: `cargo fmt --all -- --check`, clippy `--workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked` (unfiltered, default features; **[parity]** `--features mcp`, plus a `cargo check --bin webprobe` and issue-coverage step); installs X11/GL dev libs; 45-min timeout |
| `jvm-bridge` | `workspace.yml:59-92` | JDK 21 + Rust 1.100.0: `python3 ../scripts/test-ci-jvm-tests.py` (gate-failure detection), then `python3 ../scripts/ci-jvm-tests.py` executing Montoya stage contracts with `WEBPROBE_REQUIRE_JAVA=1`, rejecting skips/empty filters |
| `repeater-http` | `repeater-http.yml:16-46` | fmt check, `cargo test --locked --no-run`, clippy `-D warnings`, then real-JVM loopback Repeater tests `cargo test --locked --bin webprobe repeater_ -- --test-threads=1 --nocapture` (**[parity]** `--features mcp`) |
| `advisories` **[parity only]** | `ci.yml` (parity) | `cargo audit` (0.23.0) **and** `cargo deny --locked check bans licenses sources` (0.22.2) against `app/deny.toml` (permissive licences only, yanked denied, unknown registry/git denied, wildcards denied). Absent from this older checkout's `ci.yml` |
| GitGuardian | **not a workflow** | External GitHub app check ("GitGuardian Security Checks", dashboard.gitguardian.com) seen on PRs; no repo-side scanner workflow exists — `docs/management/SECURITY-COMPLIANCE-2026-11-22.md:50-51` records it green-but-second-hand and recommends adding gitleaks. Do not commit target listings/seed URLs (they trip it) |

Triggers: `ci.yml` on push to `master`, `parity/**`, `roadmap/**` and on
PRs; `workspace.yml` on PRs and pushes to `parity/**`;
`repeater-http.yml` on PRs only. All workflows neutralise the
machine-local `app/.cargo/config.toml` (`CARGO_BUILD_RUSTC=rustc`,
wrapper/`RUSTFLAGS` emptied) so they build on fresh runners.

## GUI-driven QA

### `qa/qa.sh` + Xvfb (this checkout)

- Driver: `/root/Documents/Craft Anything/burpsuite/qa/qa.sh` (182 lines),
  runbook: `/root/Documents/Craft Anything/burpsuite/qa/QA-RUNBOOK.md`.
  `qa.sh up [VAR=val…]` starts Xvfb on a private display (`:97`,
  `1920x1080x24`, GLX/XTEST/RANDR) + openbox if needed, launches the app
  via `setsid` on proxy port **6566** / collaborator **6567** (never
  8080/8081 — those belong to other tools on this box), waits ≤60 s for
  the window to map. Primitives: `shot NAME`, `click/dclick/rclick/move`,
  `drag`, `type`, `key`, `scroll`, `info`, `down`.
- Discipline (QA-RUNBOOK.md:42-43): after **every** action take a
  screenshot, read it, then decide; never fire blind clicks; re-measure
  coordinates (window-relative, 1440×900) from a fresh shot.
- Startup switches: `WEBPROBE_TAB=dashboard|target|proxy|…`,
  `WEBPROBE_PROXY_SUB=0..3`, `WEBPROBE_SEED_HISTORY=N`,
  `WEBPROBE_SEED_REPEATER=<file>`, `WEBPROBE_SETTINGS=hotkeys|appearance`.
- Seed traffic: `qa/uat/fixtures/local_origin.py` on `127.0.0.1:17666`
  + `qa/uat/seed_local_history.sh` (one GET/HEAD/HTML/JSON/302/404/form-POST);
  replayable UAT definitions in `qa/uat/{flows,micro}/`, run record in
  `qa/MCP-UAT-2026-11-29.md`.

### egui-mcp driving (both mechanisms)

- **Vendored MCP server** (`vendor/egui-mcp-server`, client behind
  `--features mcp` in `app/Cargo.toml:31-43` here; on parity QA/CI build
  with `--features mcp` and `eframe/inspection`): needs
  `EGUI_MCP_APP_NAME=WebProbe` (case-insensitive), IPC bounded by
  `EGUI_MCP_IPC_TIMEOUT_MS` (default 10000). Prefer element clicks
  (`click_element`) and re-read the tree before each interaction (ids
  change when windows reopen); `set_text` does not drive egui text state
  — focus + `keyboard_input` instead (`qa/QA-RUNBOOK.md:60-78`).
  **[this checkout]** proof runs in `qa/mcp-uat-shots/` (150+ shots).
- **[parity] `scripts/uar/`** — Python wrapper over the same MCP tools:
  `scripts/uar/mcp.py` (minimal stdio JSON-RPC client, 60 s reply
  timeout), `driver.py` (tree/find/bounds/text helpers), `suite.py`,
  `tour.py`/`menus_tour.py`, `seed.py`, `up.sh`/`down.sh`;
  self-test `scripts/test-uar-mcp.py`.
- **[parity] rerun/egui-mcp-rerun:** evidence slices are driven via
  "rerun's in-process `egui_mcp` on Xvfb (same method as
  `qa/egui-mcp-drive-2026-12-07/`)" (`qa/scope-control-evidence-r1/README.md`);
  the enabling work is on branch `origin/spike/rerun-egui-mcp`
  (gate `eframe/inspection` behind `mcp`, #695) — it is a spike branch,
  not merged driver tooling in this checkout.

### Evidence slices under `qa/<tab>-r1/` **[parity]**

- One directory per campaign slice on parity: `qa/decoder-r1/`,
  `qa/sequencer-r1/`, `qa/intruder-{rules,hash,matchreplace,skipmatch}-r1/`,
  `qa/scope-control-evidence-r1/`, plus `qa/egui-mcp-drive-2026-12-07/`
  and `qa/drive-2026-12-07/`. Layout: `README.md` (evidence tables, see
  CONVENTIONS.md), `shots/NN-*.png` (both tools, client-area crops),
  `upstream/NN-*.bin` (requests exactly as the recording origin received
  them), `mcp/*.txt|json` (widget-tree searches / tool output records).
- Branches mirroring the slices exist locally/remotely
  (`qa/decoder-evidence-r1`, `qa/intruder-*-evidence-r1`,
  `qa/repeater-evidence-r1`, `qa/target-evidence-r1`,
  `qa/organizer-evidence-r1`, `qa/scope-control-evidence-r1`,
  `qa/sequencer-evidence-r1`); merged slices land as single commits
  `(part of #605)` — see CONVENTIONS.md.

## Verification habits

- **Before pushing (parity `AGENTS.md`):** from `app/` —
  `cargo fmt --all -- --check`,
  `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`,
  `python3 ../scripts/arch-gate.py`, then only the tests relevant to the
  change. Full local gate: `scripts/ci.sh` (see above).
- **Typecheck/build tiers:** `cargo check --workspace --all-targets`
  (CI core job) → targeted `cargo test -p <crate> --test <file>` →
  `cargo test --workspace --locked` (CI workspace job). Note core CI only
  *compiles* `webprobe-core` tests (`--no-run`) on the MSRV matrix; the
  unfiltered run is the workspace job.
- **Optional-feature coverage:** build/run with `--features mcp` (and
  `test-ca` on parity) at least once — CI's clippy/test steps include
  `mcp` so the automation hook cannot silently rot (`scripts/ci.sh`).
- **Live echo-server probes:** never judge a tool by its own UI alone —
  point it at a recording origin on loopback and assert on what arrived:
  fixture origin `127.0.0.1:17666` (`qa/uat/fixtures/local_origin.py`),
  parity slices use recording echo servers on `127.0.0.1:18765`
  (Intruder) / `:18766` (Sequencer token server, counts cross-checked in
  `mcp/request-counts.txt`). Expected outputs are computed independently
  (Python `hashlib`/`base64`) before comparing.
- **JVM tests must really run:** `WEBPROBE_REQUIRE_JAVA=1` makes a missing
  JDK/jar a failure instead of a skip (`ci.yml:45-58`); the standalone
  harness prints `BURP_APP_SMOKE_NOT_RUN` unless a source is configured
  and `scripts/test-burp-app-smoke.py` exercises its fixtures
  (`app/README.md:84-96`). Same principle for Bambda's `#[ignore]`d tests.
- **Visual QA is not compilation:** changed UI needs actual screenshots
  at a small window and high DPI (`docs/management/cto-architecture-and-merge-gates.md:52`);
  the glyph-coverage guard `every_glyph_the_ui_prints_can_be_drawn`
  (`app/src/theme.rs`) is part of the unit suite.
- **Honest reporting:** PR descriptions list what was run and what was
  not verified (parity `AGENTS.md`); known caveats stay recorded even on
  green runs (e.g. Logger pre-reload rows, `docs/management/REVIEW-LEDGER.md`).
