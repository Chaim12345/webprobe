# WebProbe — Stack

Rust workspace modelled on Burp Suite's workflow: intercepting proxy with HTTPS
interception plus Target, Repeater, Intruder, Scanner, Sequencer, Decoder,
Comparer, Logger, Organizer, Collaborator and Extensions
(`/root/Documents/Craft Anything/burpsuite/app/README.md:3-5`).

> Verification note: the brief assumed a sibling crate at `app/analysis`.
> There is none. The workspace members in `/root/Documents/Craft Anything/burpsuite/app/Cargo.toml:307-310`
> are `core`, `support`, `report`, `workspace-hack` (+ the root desktop crate);
> analysis-flavoured code lives as modules, e.g. `/root/Documents/Craft Anything/burpsuite/app/support/src/analysis.rs`.

## Languages & runtime

| Language | Where | Evidence |
|---|---|---|
| Rust (edition 2024, MSRV 1.95) | whole workspace | `[workspace.package] edition="2024"`, `rust-version="1.95"` — `/root/Documents/Craft Anything/burpsuite/app/Cargo.toml:315-317`; inherited via `edition.workspace=true` in each member |
| Rust, pinned nightly | local builds | `channel="nightly-2026-12-02"`, components `rustc-codegen-cranelift-preview`, `clippy`, `rustfmt`, profile minimal — `/root/Documents/Craft Anything/burpsuite/app/rust-toolchain.toml:3-6` |
| Java (JVM sidecar + Bambda) | Montoya bridge, Bambda runner | `/root/Documents/Craft Anything/burpsuite/app/sidecar/MontoyaBridge.java`, `BambdaRunner.java`; README requires `java` 22+ (`WEBPROBE_JAVA`) — `/root/Documents/Craft Anything/burpsuite/app/README.md:55`, resolver in `/root/Documents/Craft Anything/burpsuite/app/support/src/paths.rs:348-358`. CI instead installs Temurin 21 (`/root/Documents/Craft Anything/burpsuite/.github/workflows/ci.yml`, `workspace.yml` jvm-bridge job) — treat the exact minimum as "verified in CI on 21, documented as 22+", not re-proven here |
| Shell / Python | QA + CI helpers, not shipped runtime | `/root/Documents/Craft Anything/burpsuite/qa/qa.sh`, `/root/Documents/Craft Anything/burpsuite/scripts/ci.sh`, `scripts/ci-jvm-tests.py`, `scripts/bench-proxy*.py`, `scripts/test-burp-app-smoke.py` |
| Go (external only) | private interactsh server example | `go install github.com/projectdiscovery/interactsh/cmd/interactsh-server` — `/root/Documents/Craft Anything/burpsuite/app/docs/collaborator-private-server.md`; no Go code in this repo |

Desktop runtime is a single native binary (`webprobe`) plus a headless
binary (`webprobe-headless`, see "Runtime environment"). The engine crate has
no GUI dependency, so the headless binary builds/runs without GUI libraries
(`/root/Documents/Craft Anything/burpsuite/app/README.md:11-12`, `/root/Documents/Craft Anything/burpsuite/scripts/ci.sh` step 2).

## Frameworks & UI stack

### eframe / egui (desktop app, `/root/Documents/Craft Anything/burpsuite/app/src/`)

- `eframe 0.37`, `default-features=false`, features `glow`, `default_fonts`,
  `x11`, `clipboard`, `links`, `accesskit`;
  `egui 0.37` with `monochrome_emoji_fonts`, `experimental`;
  `egui_glow 0.37` — `/root/Documents/Craft Anything/burpsuite/app/Cargo.toml:13-17`.
  The emoji-fonts feature is load-bearing: egui 0.37 only bundles NotoEmoji
  glyphs behind it (comment, `app/Cargo.toml:15-16`).
- Renderer is Glow (`Renderer::Glow`, `eframe::NativeOptions` +
  `egui::ViewportBuilder`) — `/root/Documents/Craft Anything/burpsuite/app/src/main.rs:1347-1360,1506`.
- Helpers: `egui-pop-phosphor 0.15` (Render tab/status-bar gauge),
  `egui_extras 0.37`, `image 0.25` (png/jpeg/gif only, Render tab),
  `html2text 0.12`, `sysinfo 0.32` (system feature) — `app/Cargo.toml:24-30`.
- X11/GL environment is repaired in-process before any window exists
  (`gl_env::apply()`, software-GL re-exec fallback), because WSL2/Xvfb has no
  usable render node — `/root/Documents/Craft Anything/burpsuite/app/src/main.rs:1046,1519`,
  `/root/Documents/Craft Anything/burpsuite/app/src/gl_env.rs`. `WEBPROBE_GL=native` opts out
  (per `qa/SOURCE-PARITY-2026-11-15.md` P-13 evidence; not re-verified in code here).
- `accesskit` (eframe feature) exposes the widget tree used by the MCP layer
  below; several project sessions/documents note AT-SPI naming for hand-painted
  controls (`/root/Documents/Craft Anything/burpsuite/qa/MCP-UAT-2026-11-29.md`).

### Vendored egui-mcp (UI automation, off by default)

- Feature `mcp` is **not** in `default` (`default = []`); it pulls optional
  `egui-mcp-client 0.0.5` + `tokio` (rt-multi-thread/time/sync) —
  `/root/Documents/Craft Anything/burpsuite/app/Cargo.toml:33-34,41-43`.
- `[patch.crates-io]` replaces the client with the vendored tree:
  `egui-mcp-client = { path = "../vendor/egui-mcp-client" }` — `app/Cargo.toml:45-46`,
  i.e. `/root/Documents/Craft Anything/burpsuite/vendor/egui-mcp-client/` (edition 2024, egui 0.37,
  tokio full, parking_lot — its `Cargo.toml:13-55`).
- The separate MCP **server** binary lives at
  `/root/Documents/Craft Anything/burpsuite/vendor/egui-mcp-server/` (`[[bin]] egui-mcp-server`,
  `rmcp 0.13` server/transport-io, `atspi 0.29` on Linux) — its `Cargo.toml:32-93`.
  It is built/tested standalone, not linked into the app
  (`/root/Documents/Craft Anything/burpsuite/qa/QA-RUNBOOK.md:60-67`, `scripts/ci.sh` steps 3-4).
- In-app hook: `/root/Documents/Craft Anything/burpsuite/app/src/mcp_hook.rs:1-37` — with the feature
  on, the app runs the client's IPC server on its own tokio runtime; without
  it `Mcp` is a no-op (`main.rs:122-123,805`). README's "build with
  `--features mcp`" (`app/README.md:61-71`) matches the manifest; an upstream
  workspace note that the client "must be on by default" is **not** what this
  manifest says.
- IPC socket: `$EGUI_MCP_SOCKET`, else `$XDG_RUNTIME_DIR/egui-mcp.sock`
  (fallback temp dir) — `vendor/egui-mcp-client/src/lib.rs:78-82` and the
  `egui-mcp-protocol 0.0.5` `default_socket_path()` it delegates to.
  A second instance refuses to steal another app's socket
  (`vendor/egui-mcp-client/src/server.rs:26-32`). There is no TCP MCP port;
  server-side tree access is AT-SPI/D-Bus, screenshots/coordinate input use
  the IPC socket.
- MCP env (verified in code/docs): `EGUI_MCP_APP_NAME=WebProbe` required
  (case-insensitive) on the server side
  (`vendor/egui-mcp-server/src/main.rs:790`, `qa/QA-RUNBOOK.md:69`),
  `EGUI_MCP_IPC_TIMEOUT_MS` bounds every exchange, default 10 000 ms
  (`vendor/egui-mcp-server/src/ipc_client.rs:32-65`, `qa/QA-RUNBOOK.md:70-72`).

## Workspace layout (verified against manifests)

| Crate | Path | Role |
|---|---|---|
| `webprobe` (root package + desktop bin) | `/root/Documents/Craft Anything/burpsuite/app/` (`src/`) | egui desktop app; also declares the `webprobe-headless` bin |
| `webprobe-core` | `/root/Documents/Craft Anything/burpsuite/app/core/` | engine, no GUI dep: proxy/TLS MITM, HTTP/2, scanner+checks, Intruder, sessions, project files, Collaborator, extensions host, Bambda/BCheck, REST API, headless browser crawl (`app/README.md:11`, `app/core/Cargo.toml:1-47`) |
| `webprobe-support` | `/root/Documents/Craft Anything/burpsuite/app/support/` | acyclic leaf crate extracted from core (Stage A #37): paths, ext vocabulary, body store, decoder/hash ops, DNS (`app/support/Cargo.toml:7-46`) |
| `webprobe-report` | `/root/Documents/Craft Anything/burpsuite/app/report/` | downstream of core: HTML/XML report generation (`app/report/Cargo.toml:7-12`, only core + serde_json + time) |
| `workspace-hack` | `/root/Documents/Craft Anything/burpsuite/app/workspace-hack/` | cargo-hakari generated feature-unification crate |
| `nss-trust` (outside workspace) | `/root/Documents/Craft Anything/burpsuite/nss-trust/` | standalone edition-2021 crate+bin: adds a CA to an NSS `cert9.db` without shelling to certutil (its `Cargo.toml` description) — not a workspace member, listed here because it is part of the CA-trust story |

`[workspace] resolver="3"`, `members=["core","support","report","workspace-hack"]`,
`default-members=[".","core"]` — `/root/Documents/Craft Anything/burpsuite/app/Cargo.toml:307-310`.
Shared versions (tracing, serde, flate2, regex, rand, time, signal-hook) are
pinned once in `[workspace.dependencies]` (`app/Cargo.toml:315-328`).

Notable non-crate trees: `app/sidecar/` (Java bridge sources),
`app/extensions/` (catalogue `catalogue.json` + examples), `app/docs/`,
`/root/Documents/Craft Anything/burpsuite/vendor/egui-mcp-{client,server}`,
`/root/Documents/Craft Anything/burpsuite/qa/`, `/root/Documents/Craft Anything/burpsuite/scripts/`.

## Build system

### Cargo workspace + hakari

- `cargo-hakari` manages `workspace-hack`: regenerate with
  `cargo hakari generate` (+ `manage-deps`) after dependency changes; output
  is the BEGIN/END HAKARI SECTION in
  `/root/Documents/Craft Anything/burpsuite/app/workspace-hack/Cargo.toml:1-48`
  (unifies e.g. tokio `full`, rand `small_rng`, syn 2+3, zerocopy).
- Config: `/root/Documents/Craft Anything/burpsuite/app/.config/hakari.toml` —
  `hakari-package="workspace-hack"`, `dep-format-version="4"` (needs
  cargo-hakari ≥ 0.9.22), `resolver="2"`, platform triples all commented out.
- Both the root crate and core/support/report depend on `workspace-hack`.

### Toolchain, linker, codegen (project-local, machine-tuned)

`/root/Documents/Craft Anything/burpsuite/app/.cargo/config.toml:1-30` is authoritative for local builds:

- `rustc = "/usr/local/bin/rustc"` (rustup proxy honouring the nightly pin);
  sccache deliberately **not** set here (opt-in `WP_USE_SCCACHE=1` in the
  cargo wrapper).
- Target `x86_64-unknown-linux-gnu`: `linker="clang"`,
  rustflags `-C link-arg=-fuse-ld=mold` (**mold** linker) and `-Zthreads=8`
  (parallel rustc front-end; "the big win is webprobe-core (100k lines)").
- `[unstable] codegen-backend=true`; dev profile uses **Cranelift** for
  workspace crates, LLVM for dependencies (`[profile.dev.package."*"]`) and
  LLVM for `[profile.test]` — Cranelift cannot unwind panics, which would
  break `catch_unwind` isolation for extension hooks/Collaborator polling.

Repo profile settings in `/root/Documents/Craft Anything/burpsuite/app/Cargo.toml:48-55,57-303`:
release `opt-level=2`; dev/test `debug="line-tables-only"`; and
`[profile.dev.package."*"] opt-level=2` (deps optimised because most tests
build a 2048-bit RSA CA in `tls.rs`) with a long generated host-only list
pinned back to `opt-level=0` (proc-macros/build-scripts; syn/quote/proc-macro2
too — just for compile time).

### Global/machine config (not in the repo — read on this box, may drift)

- `~/.cargo/config.toml` sets `[build] target-dir="/root/.cache/cargo-target"`,
  mold via rustflags for `x86_64-unknown-linux-gnu`, and `[profile.dev] debug=false`.
  Note the tension: the repo sets `debug="line-tables-only"`, the global file
  sets `debug=false` — both were read verbatim; which wins is cargo's
  profile-merge behaviour, not asserted here.
- There is **no `AGENTS.md` in the repo root or `app/`** (checked; absent), so
  the user-supplied "as documented in repo/AGENTS.md" source does not exist in
  this tree. The jobserver/cgroup facts below come from the machine wrapper
  `/usr/local/bin/cargo` (read directly), not from the repo:
  heavy cargo commands run inside systemd `rust-builds.slice`
  (CPUQuota 800%, MemoryHigh 8.5G/Max 10G, etc. per its header) and attach to
  a shared GNU-Make FIFO jobserver at `/run/rust-jobserver.fifo`
  (`CARGO_MAKEFLAGS=--jobserver-auth=fifo:...`) unless `-j` is passed;
  sccache is disabled unless `WP_USE_SCCACHE=1`. Token counts quoted in older
  docs (10) vs the wrapper header (6 tokens, solo build gets 7 rustc jobs)
  differ — cite the wrapper, not the docs.
- CI deliberately neutralises the machine tuning: all three workflows set
  `CARGO_BUILD_RUSTC=rustc`, empty wrapper, `RUSTFLAGS=""`
  (`/root/Documents/Craft Anything/burpsuite/.github/workflows/ci.yml` header comment;
  `workspace.yml` additionally pins `CARGO_TARGET_..._LINKER=cc`, `CARGO_BUILD_JOBS=2`).

### Hosted CI (`.github/workflows/`)

| Workflow | Trigger | What it proves |
|---|---|---|
| `ci.yml` | push `master`/`parity/**`/`roadmap/**`, PRs | matrix Rust 1.95.0 + stable: `cargo check/clippy -D warnings` (workspace+core), core test compile; then **required** real-JVM Montoya tests (`ext_host::tests::montoya_`, `--test-threads=1`) and a `bambda` job running ignored Java Bambda tests — both fetch pinned `montoya-api-2026.7.jar` from Maven Central with sha256 `cb852b7b…` check |
| `workspace.yml` | PRs, push `parity/**` | fmt `--check`, clippy `-D warnings`, full `cargo test --workspace --locked` (toolchain pinned `1.100.0` — note: differs from MSRV 1.95 in `ci.yml`); separate `jvm-bridge` job runs `scripts/test-ci-jvm-tests.py` + `scripts/ci-jvm-tests.py` with `WEBPROBE_REQUIRE_JAVA=1` |
| `repeater-http.yml` | PRs | fmt, `cargo test --no-run`, clippy, then real-JVM loopback Repeater handler tests (`--bin webprobe repeater_`) |

Local gate (`/root/Documents/Craft Anything/burpsuite/scripts/ci.sh`, header: "the tree has no
hosted CI" — older than the workflows above): 1) `cargo test` (core+desktop),
2) headless binary build, 3) desktop build `--features mcp`, 4) vendored
egui-mcp-server tests. `CI_SKIP_MCP=1` skips 3-4. Desktop CI needs system libs
`pkg-config libx11-dev libxi-dev libxcursor-dev libxrandr-dev libgl1-mesa-dev`
(`workspace.yml`).

## Key dependencies (verified in manifests, not guessed)

### `webprobe-core` — `/root/Documents/Craft Anything/burpsuite/app/core/Cargo.toml:7-47`

- TLS/PKI: `rustls 0.23` (ring, std, tls12; no default features), `rcgen 0.13`
  (+`x509-parser`), `x509-parser 0.16` (+verify), `webpki-roots 0.26`,
  `rsa 0.9`, `ring 0.17`, `sha2 0.10`.
- HTTP: `hpack-patched =0.3.0` (package `hpack`, pinned for RUSTSEC-2023-0085),
  `brotli 7`, `flate2`, `polling 3` (accept-loop readiness, ~318→2200 conn/s
  per comment), `tungstenite 0.24` (handshake only — CDP over WebSocket).
- Crypto for OAST/JWT: `aes 0.8`, `ctr 0.9` (interactsh AES-CTR + RSA-OAEP),
  `base64 0.22`.
- Async: `tokio 1` (`rt`, `sync`, `time`, `macros`) — dedicated engine thread,
  semaphore probe pool (`core/src/rt.rs`, comment at `app/core/Cargo.toml:43-46`).
- Data/misc: `serde`/`serde_json`, `regex`, `rand 0.8`, `time 0.3`, `thiserror 2`,
  `memmap2 0.9` (history bodies in mapped, unlinked segment files),
  `yaml_serde 0.10.7`, `tracing`.

### `webprobe-support` — `/root/Documents/Craft Anything/burpsuite/app/support/Cargo.toml:10-46`

Leaf utilities: `tracing`+`tracing-subscriber` (fmt/ansi), `base64`, `flate2`,
`memmap2`, `rand`, `regex`, `ring`, `rsa`, `rustls` (same features as core),
`rcgen`/`x509-parser`/`webpki-roots`, `serde(_json)`, `time`, plus a large
hash zoo for Decoder parity (82 entries claimed in comment): `blake2`,
`blake3`, `gost94`, `kupyna`, `md2`, `md4`, `md-5`, `ripemd`, `sha1`, `sha3`,
`skein-hash`, `sm3`, `streebog`, `tiger`, `tiny-keccak`
(keccak/cshake/tuple_hash/parallel_hash/sp800), `whirlpool`, `keccak`.

### Desktop crate — `/root/Documents/Craft Anything/burpsuite/app/Cargo.toml:7-35`

`tracing`, `signal-hook 0.3` (SIGTERM/SIGINT → clean save), `webprobe-core`,
`webprobe-report`, eframe/egui stack above, `flate2`, `regex`, `rand`,
`serde(_json)`, `time`, `html2text`, `image`, `sysinfo`, optional MCP client.

### Vendored server — `/root/Documents/Craft Anything/burpsuite/vendor/egui-mcp-server/Cargo.toml`

`rmcp 0.13`, `clap 4`, `anyhow`, `base64`, `image`, `image-compare 0.4`,
`schemars 0.8`, `serde(_json)`, `thiserror 2`, `tokio full`, `tracing(-subscriber)`,
Linux-only `atspi 0.29`.

## Test & build tooling

- `cargo test` at `app/` (default members `.` + `core`); suites include
  parser fuzzing (3000 seeded cases, `app/core/src/fuzz_tests.rs`),
  chunked/gzip/brotli/keep-alive/HTTP-2/TLS-MITM/proxy tests and a live-proxy
  hostile-connection test (`app/README.md:73-80`, `scripts/ci.sh` header).
  Test files are colocated `*_tests.rs` modules across `app/core/src/`.
- Zero-warning clippy is blocking in CI (`-D warnings`, issue #33 noted in
  `ci.yml`); `cargo fmt --all -- --check` in `workspace.yml`/`repeater-http.yml`.
- JVM-gated tests must not silently skip: `WEBPROBE_REQUIRE_JAVA=1` +
  `WEBPROBE_BURP_JAR=<montoya-api.jar>`; harness in
  `/root/Documents/Craft Anything/burpsuite/scripts/ci-jvm-tests.py` (+ its own test
  `scripts/test-ci-jvm-tests.py`); Burp-app smoke helper
  `scripts/test-burp-app-smoke.py` (`app/README.md:84-96`).
- Live UI QA: `/root/Documents/Craft Anything/burpsuite/qa/qa.sh` + runbook
  `/root/Documents/Craft Anything/burpsuite/qa/QA-RUNBOOK.md` (see runtime env below);
  egui-mcp driver notes in `qa/QA-RUNBOOK.md:60-78` (`cargo install --path
  vendor/egui-mcp-server … --root /root/.cargo`).
- Perf helpers: `scripts/bench-proxy.py`, `scripts/bench-proxy-loaded.py`,
  `qa/perf-load/`, `qa/loaded-proxy/`, `qa/async-benchmark/`,
  `qa/accept-readiness/` (the `polling` crate benchmark).
- `cargo-nextest` is mentioned only as the measuring tool in a comment
  (`app/Cargo.toml:51-53`); it is not required by any script found.

## Runtime environment

### Platform / display

- Primary target is Linux x86_64 (`x86_64-unknown-linux-gnu` linker config in
  both cargo configs). eframe is built X11-only (`x11` feature, no Wayland
  feature listed) — `/root/Documents/Craft Anything/burpsuite/app/Cargo.toml:13`.
- **Xvfb `DISPLAY=:95`:** `:95` appears in this repo as the display for the
  *reference Burp* instance and MCP UAT runs
  (`/root/Documents/Craft Anything/burpsuite/qa/MCP-UAT-2026-11-29.md:9` "Display | Xvfb `:95`",
  `/root/Documents/Craft Anything/burpsuite/qa/parity-live-2026-12-07/README.md:3`,
  `/root/Documents/Craft Anything/burpsuite/docs/parity/BURPSY-WEBPROBE-PROXY-TOOLS-HEAD2HEAD-2026-12-07.md:20`),
  **not** as WebProbe's QA default. WebProbe's own driver defaults to a
  private Xvfb on `:97` (`QA_DISPLAY` override; starts `Xvfb … -nolisten tcp
  -ac +extension GLX +extension XTEST +extension RANDR`, plus openbox for
  focus) — `/root/Documents/Craft Anything/burpsuite/qa/qa.sh:25,37-47`.
  `gl_env.rs` makes the app survive Xvfb/Xwayland/WSL2 (drops
  `LIBGL_ALWAYS_INDIRECT`, unsets Wayland vars under X11, forces software GL
  when no render node) — `/root/Documents/Craft Anything/burpsuite/app/src/gl_env.rs:5-79`.
- QA window is 1440×900 by convention and coordinates are window-relative
  (`qa/QA-RUNBOOK.md:15-17`); screenshots go to `/root/webprobe-shots/`
  (`qa.sh` `QA_SHOTS`).

### `EGUI_INSPECTION` — NOT VERIFIED

No occurrence of `EGUI_INSPECTION` was found in `app/src/`, `vendor/`, or
`qa/` (searched). The inspection/automation envs that do exist are
`EGUI_MCP_SOCKET`, `EGUI_MCP_APP_NAME`, `EGUI_MCP_IPC_TIMEOUT_MS` (above).
Flagged as unverifiable rather than repeated as fact.

### Ports via environment (`WEBPROBE_PORT` et al.)

- Default proxy listener: **127.0.0.1:8080**, running, loopback_only
  (`ProxyListener::default`) — `/root/Documents/Craft Anything/burpsuite/app/core/src/burp_config.rs:33-52`.
- `WEBPROBE_PORT` overrides the project's saved port
  (`app/src/main.rs:1213-1219`, `app/README.md:25,38`), **but** an explicit
  `--config-file` proxy listener wins over `WEBPROBE_PORT` because it is the
  later, explicit source (`app/src/main.rs:1222-1231`).
- `WEBPROBE_COLLAB_PORT` overrides the local Collaborator **HTTP capture**
  port (`app/src/main.rs:1265-1270`, `app/README.md:38`); it does not move the
  DNS capture port (default UDP 15353, see INTEGRATIONS.md).
- QA rigs never use 8080/8081 on this machine: `qa.sh up` forces
  `WEBPROBE_PORT=6566`, `WEBPROBE_COLLAB_PORT=6567` (`QA_PORT`/`QA_COLLAB_PORT`
  overrides) — `/root/Documents/Craft Anything/burpsuite/qa/qa.sh:84`, `qa/QA-RUNBOOK.md:19-22`.
- Other runtime switches documented in `app/README.md:34-57`: `WEBPROBE_TAB`
  (open a tool, skips start screen), `WEBPROBE_NO_AUTOSAVE=1`,
  `WEBPROBE_NO_EXTENSIONS=1`, `WEBPROBE_INTERCEPT=1` (`app/src/main.rs:1220-1222`),
  `WEBPROBE_SEED_HISTORY=N` (perf/screenshot test hook, `app/src/main.rs:1271+`),
  `WEBPROBE_CONFIG_DIR`, `WEBPROBE_EXTENSIONS_DIR`, `WEBPROBE_BODY_DIR`
  (default `$XDG_CACHE_HOME/webprobe`, avoid tmpfs), `WEBPROBE_DATA_DIR`,
  `WEBPROBE_BURP_RESOURCES`, `WEBPROBE_KB_DIR`, `WEBPROBE_WORDLIST_DIR`,
  `WEBPROBE_RETIREJS`, `WEBPROBE_JWT_SECRETS(_DIR)`, `WEBPROBE_BURP_JAR`,
  `WEBPROBE_BURP_HOME`, `WEBPROBE_JAVA`, `WEBPROBE_CHROMIUM`/`WEBPROBE_BURP_BROWSER`
  (resolver: `/root/Documents/Craft Anything/burpsuite/app/support/src/paths.rs`).

### Headless binary

- Declared in the root manifest: `[[bin]] name="webprobe-headless"`,
  `path="src/bin/webprobe-headless.rs"` —
  `/root/Documents/Craft Anything/burpsuite/app/Cargo.toml:37-39`; the file itself is
  `/root/Documents/Craft Anything/burpsuite/app/src/bin/webprobe-headless.rs`.
  (README's layout table says `core/src/bin/webprobe-headless.rs`
  (`app/README.md:12`) — that path does not exist in this tree; the manifest
  and the actual file win.)
- Subcommands: `proxy [--port N] [--project FILE] [--seconds N]` (records
  traffic, live passive audit, prints one line per exchange, saves project on
  stop/Ctrl+C/stdin EOF) and `scan URL... [--crawl] [--speed fast|normal|thorough]
  [--report FILE.html|FILE.xml]` (JSON issues per line; Burp-style HTML/XML
  reports) — header of `app/src/bin/webprobe-headless.rs:1-29`.
- Burp-style global flags accepted before/after the subcommand:
  `--config-file` / `--user-config-file` (repeatable, last wins),
  `--project-file` (alias of `--project`; last occurrence in argument order
  wins — `app/README.md:105-106`), `--unpause-spider-and-scanner`,
  `--data-dir`, `--diagnostics`, `--version`, `--help`
  (`app/src/bin/webprobe-headless.rs:19-29`).
- Distinct from the *headless-browser* engine (Chromium/Lightpanda/Obscura
  behind `HeadlessBrowser` trait) in `/root/Documents/Craft Anything/burpsuite/app/core/src/headless.rs:1-40`.

### Data/state locations while running

Projects are single files with header `WEBPROBE PROJECT 2`, autosaved every
minute when changed, on a background thread (`app/README.md:28-29`). Proxy
history bodies live in mapped, unlinked segment files under
`~/.cache/webprobe` (nothing left after exit) — `app/README.md:31-32`,
`app/core/Cargo.toml:26-27` (memmap2), implementation
`/root/Documents/Craft Anything/burpsuite/app/support/src/body.rs`.
SIGTERM/SIGINT close cleanly: project saved, no crash-recovery prompt
(`app/README.md:59`, `signal-hook` dep).
