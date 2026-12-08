# WebProbe — Integrations

WebProbe is a Burp-Suite-shaped workbench (`app/README.md:3-5`) whose engine
is `webprobe-core` (`/root/Documents/Craft Anything/burpsuite/app/core/`). This file covers
every external service, protocol, local listener and config surface found in
the tree, plus the limits that follow from the code — not aspirations.
Paths are absolute so each claim can be re-checked.

## External services & protocols

### HTTP proxy engine (the core integration)

- Intercepting proxy with HTTPS MITM: per-host certificates generated with
  `rcgen` (+`x509-parser`), CA import from Proxy settings, verification
  against `webpki-roots` for upstream TLS — deps in
  `/root/Documents/Craft Anything/burpsuite/app/core/Cargo.toml:19-30`, implementation in
  `/root/Documents/Craft Anything/burpsuite/app/core/src/net/` (`tls_client.rs`, `engine.rs`, `send.rs`,
  `intercept.rs`) and `/root/Documents/Craft Anything/burpsuite/app/core/src/tls_cert.rs`.
- HTTP/1.1 and HTTP/2 both ways: `h2.rs`, `h2_server.rs`, HPACK via the
  patched crate `hpack-patched =0.3.0` (RUSTSEC-2023-0085) —
  `/root/Documents/Craft Anything/burpsuite/app/core/Cargo.toml:14-18`. Brotli/gzip decompression,
  chunked handling and WebSocket interception/history (`ws_history.rs`,
  `ws_repeater.rs`, `net/ws.rs`) sit in the same engine.
- Upstream routing: direct, HTTP CONNECT proxy, or SOCKS5 with remote DNS,
  chosen per-destination by rules (`*`, `*.example.com`, exact; first enabled
  match wins) then a global default —
  `/root/Documents/Craft Anything/burpsuite/app/core/src/upstream.rs:1-70`
  (`UpstreamKind::{None,Http,Socks5}`, `UpstreamConfig{host,port,username,password}`).
- The proxy answers `http://webprobe` and `http://burpsuite` itself with a
  setup page serving the CA (`/webprobe-ca.pem`, `/webprobe-ca.der`) on the
  real listener port — `/root/Documents/Craft Anything/burpsuite/app/src/onboarding.rs:186`,
  `/root/Documents/Craft Anything/burpsuite/app/core/src/setup_page.rs`.
- The CA is per-user, not per-project ("The CA itself is per user, as in
  Burp; the project only …") — `/root/Documents/Craft Anything/burpsuite/app/core/src/project.rs:1100`.
  A sibling crate `/root/Documents/Craft Anything/burpsuite/nss-trust/` installs that CA into an
  NSS `cert9.db` in pure Rust (no certutil shell-out).

### Collaborator — local loopback capture

Deliberately **not** a public service: "does not contact or emulate a public
Burp Collaborator service. It listens on loopback only … No public DNS or
cloud service is involved" —
`/root/Documents/Craft Anything/burpsuite/app/core/src/collaborator.rs:1-15`.

- HTTP capture: loopback `TcpListener`, parses request line/headers/body
  (Content-Length or chunked); DNS capture: loopback `UdpSocket`, parses the
  first question and answers A queries with 127.0.0.1 (`collaborator.rs:13-15`).
- Defaults avoid privileged/usual ports: HTTP **8090**, DNS **15353**
  (`DEFAULT_HTTP_PORT`/`DEFAULT_DNS_PORT`, `collaborator.rs:31-34`).
  `WEBPROBE_COLLAB_PORT` overrides only the HTTP port (`app/src/main.rs:1265-1270`).
- Interaction kinds modelled: HTTP, DNS, SMTP (`InteractionKind`,
  `collaborator.rs:59-75`); the local listeners themselves observe HTTP+DNS,
  SMTP conversations arrive via the interactsh client below.
- Bounds: 500 retained interactions, 32 generated payloads, 64 KiB max HTTP
  body (`collaborator.rs:35-48`).
- Montoya mapping is partial by design: `generatePayload`/`getAllInteractions`
  and DNS/HTTP detail types are provided; "behaviour beyond these documented
  local interactions is not claimed" (`collaborator.rs:8-15`).

### Collaborator — public/private interactsh OAST (remote targets)

A target on the internet can never reach loopback, so WebProbe also speaks
the ProjectDiscovery interactsh protocol —
`/root/Documents/Craft Anything/burpsuite/app/core/src/interactsh.rs:1-30`:

- Register `POST /register` {PEM RSA public key, secret-key UUID,
  20-char correlation-id}; payload host `<cid><13-char nonce>.<server>`;
  poll `GET /poll?id=&secret=` → RSA-OAEP-SHA256-unwrapped AES key,
  AES-CTR (big-endian counter) decrypts `iv(16)‖ciphertext`;
  `POST /deregister`. Crypto deps: `aes`, `ctr`, `sha2`, `rsa`, `ring`
  (`app/core/Cargo.toml:31-39`).
- Default public servers: `oast.pro`, `oast.live`, `oast.site`,
  `oast.online`, `oast.fun`, `oast.me` (`interactsh.rs:46-53`). Poll default
  every 3 s (`DEFAULT_POLL_SECS`, `collaborator.rs:38`).
- Egress discipline: register/poll/deregister follow the effective upstream
  route for the OAST host (per-destination rule, else global) via
  `upstream::connect_tls_target` — HTTP CONNECT or SOCKS5 when configured,
  **never a silent direct fallback** on route failure; TLS name/Host stay the
  OOB server while the proxy resolves the name (`interactsh.rs:21-30`).
- Private server recipe (own domain, public IPv4, NS delegation, open
  TCP 25/53/80/443 + UDP 53, `interactsh-server -domain … -token …`,
  WebProbe settings: server host[:port], auth token → `Authorization`
  header, poll interval, retention) —
  `/root/Documents/Craft Anything/burpsuite/app/docs/collaborator-private-server.md`.
  Scanner OOB checks share the same session (same doc, §3).
- Scanner consumption: Collaborator slots/ids are embedded by checks such as
  `active.collaborator-everywhere` (incl. an SNI probe variant) —
  `/root/Documents/Craft Anything/burpsuite/app/core/src/scan_checks/collaborator_everywhere.rs`,
  `/root/Documents/Craft Anything/burpsuite/app/core/src/url_payloads.rs`; extension API surfaces
  "no Collaborator payload available" until a server is configured
  (`/root/Documents/Craft Anything/burpsuite/app/core/src/ext_calls.rs:342`).

### Montoya JVM sidecar bridge (Java `.jar` extensions)

Two extension paths coexist (`/root/Documents/Craft Anything/burpsuite/app/core/src/ext_host.rs:1-11`):

- **Path A (in-process Rust):** Montoya-shaped `ProxyHooks` traits in
  `webprobe_support::ext` (`/root/Documents/Craft Anything/burpsuite/app/support/src/ext.rs`),
  re-exported from `ext_host`; hooks run in registration order, first Drop wins.
- **Path B (sidecar JVM):** real Burp Montoya `.jar`s run unchanged against
  the original Montoya API jar in a separate JVM process speaking
  **one JSON object per line over stdin/stdout, messages base64-encoded** —
  `/root/Documents/Craft Anything/burpsuite/app/sidecar/MontoyaBridge.java:28-58` (ping/pong,
  request/response hook round-trips, `send`/`sent` for `Http.sendRequest`,
  events, UI tabs/menus/editors, `persist` for `extensionData()`, shutdown).
  Bridge sources: `Api.java`, `Bridge.java`, `Engine.java`, `Factory.java`,
  `Logs.java`, `Messages.java`, `Persist.java`, `Ui.java`, `Utils.java`,
  `Wire.java`, `KeywordAnalysis.java`, `VariationAnalysis.java` in
  `/root/Documents/Craft Anything/burpsuite/app/sidecar/`; launched as
  `java -cp montoya-api.jar:CLASSES MontoyaBridge [--startup] [--data FILE] [--prefs DIR] <ext.jar>`
  (compiled once per version, or via Java's multi-file source launcher)
  (`MontoyaBridge.java:3-14`). Demo/stage extensions:
  `app/sidecar/demo-ext/`, `app/sidecar/stage-tests/Stage{1..4}Extension.java`.
- Prerequisites are **external and not shipped**: a Montoya API jar
  (`burpsuite.jar` or `montoya-api.jar`; licence is PortSwigger's) resolved by
  `WEBPROBE_BURP_JAR` → `~/.config/webprobe/montoya-api.jar` → Maven cache →
  Burp install dirs, and `java` 22+ via `WEBPROBE_JAVA`/`$JAVA_HOME`/`PATH` —
  `/root/Documents/Craft Anything/burpsuite/app/README.md:54-55`,
  `/root/Documents/Craft Anything/burpsuite/app/support/src/paths.rs:246-358`. Missing pieces produce a
  "what is missing / where it looked / how to provide it" error
  (`app/README.md:45-46`). CI fetches the pinned API jar from Maven Central
  with a sha256 check instead of redistributing it (`.github/workflows/ci.yml`).
- Coverage is staged and bounded: bridged accessors listed in
  `/root/Documents/Craft Anything/burpsuite/app/sidecar/Bridge.java:1-8`
  (`extension`, `burpSuite`, `http`, `proxy`, `logging`, `userInterface`,
  `persistence`, `scope`, `collaborator`, `siteMap`, `repeater`, `intruder`,
  `organizer`, `comparer`, `decoder`, `websockets`, `scanner`, `utilities`;
  `ai` hard-off). **Every other accessor/method throws
  `UnsupportedOperationException("<Interface>.<method> is not supported by
  WebProbe")`** (`Bridge.java:1-8`) — i.e. the bridge is a compatibility
  surface, not a complete Montoya implementation. Handler order follows Burp:
  Proxy request-received → request-to-be-sent → HTTP-handler
  request-to-be-sent, and the mirror order for responses, each seeing the
  previous edits (`MontoyaBridge.java:48-58`).
- Extension data persistence: `extensionData()` JSON is stored per-extension
  key in the project file (`saved_data`/`data_to_save`,
  `/root/Documents/Craft Anything/burpsuite/app/core/src/ext_host.rs:58-83`); failed-to-load
  extensions are remembered so saving the list doesn't forget them
  (`ext_host.rs:60-63`).

### Process extensions (WebProbe Extension API v1)

Any-language extensions as child processes: JSON lines on stdin/stdout,
registered via Extensions → Add → "WebProbe (process)" with a command line,
e.g. `python3 -I extensions/examples/marker_reflection.py` —
`/root/Documents/Craft Anything/burpsuite/app/docs/extensions.md:1-160` (protocol, hello/register,
base64 `raw`, `continue`/`drop`, issues, tab polling ~1/s).
Isolation/failure contract from the same doc: cleared environment (only
`PATH`, `HOME`, `LANG`, `WEBPROBE_EXT_API=1`), temp-dir cwd, 2 s per-call
deadline, pass-through on failure, stopped after 3 consecutive failures,
last 200 stderr/protocol-error lines kept, per-extension serialisation.
List persisted as `extensions.json` next to `recent-projects.json`
(`/root/Documents/Craft Anything/burpsuite/app/core/src/ext_store.rs:21-24`); `WEBPROBE_NO_EXTENSIONS=1`
skips loading. Catalogue/examples: `/root/Documents/Craft Anything/burpsuite/app/extensions/`
(`catalogue.json`, `examples/`).

### Bambda scripting (Java batches over recorded traffic)

- Compiled Java "Bambda" filter/column functions evaluated per recorded
  exchange in a **separate JVM process** (`BambdaRunner` main,
  `/root/Documents/Craft Anything/burpsuite/app/sidecar/BambdaRunner.java:1-60`: parent-PID watchdog,
  user stdout sunk so the row-result protocol can't be corrupted).
- Rust side: `/root/Documents/Craft Anything/burpsuite/app/core/src/bambda.rs:1-10` — explicit
  trust model: "Scripts are trusted local Java code, **not sandboxed**. The
  JVM has the user's file/network access. A timeout and output/heap caps
  protect responsiveness, not confidentiality." Caps: 8 MiB output, 16 MiB
  input, 128 KiB source, 1 MiB aggregate raw batch bytes
  (`MAX_RAW_BATCH_BYTES`, `bambda.rs:18-24`); call from a worker, never an
  egui frame. Batching is chunked (`ChunkedResults`).
- UI/library: `.bambda` files, import/export, function picker (Filter/Column),
  preview grid — `/root/Documents/Craft Anything/burpsuite/app/src/bambda_ui.rs:1-282`,
  library in `/root/Documents/Craft Anything/burpsuite/app/core/src/bambda_library.rs`; preview/run
  requires the same external Montoya jar (`bambda_ui.rs:120`).
- Stage test exercising `api.bambda()`: `app/sidecar/stage-tests/Stage1Extension.java:25`.

### BCheck scripting (definition language, Rust-native)

- Own lexer/parser/AST/validator for PortSwigger's BCheck v2-beta grammar:
  mandatory leading `metadata` block, optional `run for each`/`define`,
  exactly one `given … then` body, conditionals only inside it,
  `send request` forbidden under `given response`, `send payload` needs an
  insertion-point `given`, `report issue` requires severity+confidence —
  `/root/Documents/Craft Anything/burpsuite/app/core/src/bcheck/mod.rs:1-12`.
- Modules: `exec.rs`, `runner.rs`, `scan.rs` (scan integration) in
  `/root/Documents/Craft Anything/burpsuite/app/core/src/bcheck/`. No JVM involved — this is the
  one scripting surface that is pure Rust, hence usable in the headless binary.

### Burp project/settings compatibility (import surfaces)

**Native project files are WebProbe's own format, not Burp `.burp` files.**
This is the most important compatibility caveat in the tree:

- A project file is `WEBPROBE PROJECT <version>` header + pretty JSON
  (`PROJECT_MAGIC`, current 2); older bare-JSON files still load, **newer
  versions are rejected with a clear error**, and saves are serialize-first
  then atomic temp-file replace —
  `/root/Documents/Craft Anything/burpsuite/app/core/src/project.rs:1-15,111-112`.
  No `.burp` (PortSwigger binary) parser was found in `project.rs`/
  `project_files.rs`; a `.burp` *filename* in tests still contains WebProbe
  JSON (`app/src/bin/webprobe-headless.rs:545-549`). Do not claim binary
  Burp-project import.
- What *is* Burp-compatible is the **options JSON**: project-options export/
  import in Burp's shape (`proxy.request_listeners[]` with
  `certificate_mode:"per_host"`, `listen_mode`, `listener_port`, `running`)
  and user-options (`user_options.misc.api`) —
  `/root/Documents/Craft Anything/burpsuite/app/core/src/burp_config.rs:1-12,33-120`.
  Unknown sections are ignored **with a note** (Burp-like behaviour); scan
  configuration keys (`scanner`/`crawler`) are routed to the R-11 scan-library
  model (`scan_library`, `scan_config.rs`) instead of this module.
- CLI surface mirrors Burp's: `--config-file`/`--user-config-file`
  (repeatable, last wins per key), `--project`/`--project-file` aliases
  (last in argument order wins), `--unpause-spider-and-scanner`,
  `--data-dir` — `/root/Documents/Craft Anything/burpsuite/app/src/bin/webprobe-headless.rs:19-29`,
  `/root/Documents/Craft Anything/burpsuite/app/README.md:98-106`.
- Imported listener/API settings **do not live-rebind** a running proxy
  listener or restart a running REST server; restart WebProbe to apply
  changed address/port/keys (enabling an API for the first time can start it
  immediately) — `app/README.md:98-104`.
- Burp **resources** (not bundled; nothing of PortSwigger's shipped,
  `app/README.md:45-46`) are located at runtime: `resources/` extracted from
  `burpsuite.jar` via `WEBPROBE_BURP_RESOURCES`, KnowledgeBase issue texts
  (`WEBPROBE_KB_DIR`), content-discovery wordlists `*.pay`
  (`WEBPROBE_WORDLIST_DIR`), retire.js repository (`WEBPROBE_RETIREJS`),
  JWT HMAC secrets (`WEBPROBE_JWT_SECRETS`) — resolver in
  `/root/Documents/Craft Anything/burpsuite/app/support/src/paths.rs:148-200+`, table in
  `app/README.md:48-57`. Missing resources degrade per-feature with guidance
  rather than failing the app.
- Real-Burp smoke test is opt-in and source-explicit:
  `WEBPROBE_BURP_APP_JAR` (full app jar) or `WEBPROBE_BURP_BUILTINS`
  (extracted BuiltInConfigs tree); without either it prints
  `BURP_APP_SMOKE_NOT_RUN`, with `WEBPROBE_REQUIRE_BURP_APP=1` absence fails
  (`app/README.md:84-96`, `scripts/test-burp-app-smoke.py`).

### REST API (Burp-compatible, off by default)

- Endpoints (R-15): `POST /v0.1/scan`, `GET /v0.1/scan/{task_id}`,
  `GET /v0.1/knowledge_base/issue_definitions` —
  `/root/Documents/Craft Anything/burpsuite/app/core/src/rest_api.rs:1-12`.
- Auth/config: from `user_options.misc.api` (`ApiConfig` in
  `burp_config.rs:54-82`): default **disabled, loopback-only 127.0.0.1:1337,
  API key required**; unless `insecure_mode`, the key is in the path
  (`/{key}/v0.1/scan`); the key is never written to logs or responses.
  `listen_mode` supports `loopback_only`/`all_interfaces` only
  (`rest_api.rs:74-90`); caps: 32 clients, 256 tasks, 1024 URLs/task.
- Startup wiring (desktop + headless): `rest_api::start` called when enabled,
  failure exits the process with the diagnostic (`app/src/main.rs` API block,
  `app/src/bin/webprobe-headless.rs` imports `rest_api`).

### Browser-driven crawl (CDP + headless engines)

- Chrome DevTools Protocol over WebSocket (`tungstenite`, handshake only):
  navigation, request interception, DOM readback — 
  `/root/Documents/Craft Anything/burpsuite/app/core/src/crawl.rs:461-499,872-990`; binary from
  `WEBPROBE_CHROMIUM`/`WEBPROBE_BURP_BROWSER` (`app/README.md:56`).
- Headless-browser trait engines (Chromium `--dump-dom`, Lightpanda,
  Obscura) render **through the WebProbe proxy** so page requests land in
  history; stealth/tracker-blocking deliberately never enabled —
  `/root/Documents/Craft Anything/burpsuite/app/core/src/headless.rs:1-40`.
  These are external binaries the user installs; absence disables JS crawl.

## Local servers & ports

| Listener | Default | Override | Evidence |
|---|---|---|---|
| Proxy (intercepting HTTP/HTTPS/WS) | 127.0.0.1:**8080** | `WEBPROBE_PORT`; `--config-file` listener wins over env | `app/core/src/burp_config.rs:44-52`; `app/src/main.rs:1213-1231`; `app/README.md:25,38` |
| Proxy in QA rigs | 127.0.0.1:**6566** | `QA_PORT`, then explicit `WEBPROBE_PORT=` arg | `qa/qa.sh:84`; `qa/QA-RUNBOOK.md:19-22` (8080/8081 belong to other tools on this machine — never bind them in QA) |
| Local Collaborator HTTP capture | 127.0.0.1:**8090** | `WEBPROBE_COLLAB_PORT` | `app/core/src/collaborator.rs:31-32`; `app/src/main.rs:1265-1270` |
| Local Collaborator HTTP in QA | 127.0.0.1:**6567** | `QA_COLLAB_PORT` | `qa/qa.sh:84` |
| Local Collaborator DNS capture | UDP 127.0.0.1:**15353** | none found (constant) | `app/core/src/collaborator.rs:33-34,441-508` |
| REST API (when enabled) | 127.0.0.1:**1337** | `user_options.misc.api` address/port/listen_mode | `app/core/src/burp_config.rs:63-82`; `app/core/src/rest_api.rs:74-90` |
| Proxy setup/CA pages | same listener, paths `/`, `/webprobe-ca.pem`, `/webprobe-ca.der` | hostnames `webprobe`/`burpsuite` answered locally | `app/src/onboarding.rs:186`; `app/core/src/setup_page.rs` |
| egui-mcp IPC | Unix socket `$XDG_RUNTIME_DIR/egui-mcp.sock` | `EGUI_MCP_SOCKET` (per-instance) | `vendor/egui-mcp-client/src/lib.rs:78-82`; needs `--features mcp` build |
| egui-mcp-server | stdio MCP (`rmcp` transport-io) + AT-SPI/D-Bus to the app | `EGUI_MCP_APP_NAME=WebProbe`, `EGUI_MCP_IPC_TIMEOUT_MS` | `vendor/egui-mcp-server/Cargo.toml:55-60,86-93`; `qa/QA-RUNBOOK.md:69-72`. No TCP port |
| Private interactsh server (operator-run) | TCP 25/53/80/443, UDP 53 on a public host | `-http-port`/`-https-port`, `-token` | `app/docs/collaborator-private-server.md` §2 |

## Auth & config surfaces

- **Project files** (single file, `WEBPROBE PROJECT 2` + JSON): history,
  issues, settings subset, extension saved-data, scan config. Autosave every
  minute on a background thread when changed; atomic replace via same-dir
  temp file (`app/README.md:28-29`; `app/core/src/project.rs:1-15`).
  Recent-projects list: `$WEBPROBE_CONFIG_DIR/recent-projects.json`, else CA
  dir (`app/core/src/project_files.rs:10-16`).
- **User config dir**: `$XDG_CONFIG_HOME/webprobe` (~/.config/webprobe) —
  `app/support/src/paths.rs:106-108`; holds `extensions.json`
  (`ext_store.rs:21-24`), recent projects, and the optional
  `montoya-api.jar` drop-in. `WEBPROBE_CONFIG_DIR` overrides the folder for
  these JSON lists specifically.
- **Options import/export**: Burp-shaped JSON via UI (Project/User options
  save/load) and CLI flags (above). Unsupported keys are noted, not fatal;
  API keys are never logged (`burp_config` tests pin this — see
  `app/src/bin/webprobe-headless.rs:88-94` comment).
- **Upstream proxy credentials**: `UpstreamConfig{username,password}` fields
  exist in project/settings state (`upstream.rs:16-24`). Whether they are
  encrypted at rest was **not verified** — no encryption claim is made here.
- **REST API keys**: configured in `user_options.misc.api.keys`, travelled in
  the URL path unless `insecure_mode`; never logged or echoed
  (`rest_api.rs:1-12`, `burp_config.rs:54-82`).
- **CA trust**: per-user CA (not in project); export via proxy setup pages,
  install into NSS via the sibling `nss-trust` crate or OS trust stores.
- **External-resource env vars**: `WEBPROBE_BURP_RESOURCES`, `WEBPROBE_KB_DIR`,
  `WEBPROBE_WORDLIST_DIR`, `WEBPROBE_RETIREJS`, `WEBPROBE_JWT_SECRETS(_DIR)`,
  `WEBPROBE_BURP_JAR`, `WEBPROBE_BURP_HOME`, `WEBPROBE_BURP_APP_JAR`,
  `WEBPROBE_BURP_BUILTINS`, `WEBPROBE_JAVA`, `WEBPROBE_CHROMIUM`,
  `WEBPROBE_BURP_BROWSER`, `WEBPROBE_DATA_DIR`, `WEBPROBE_BODY_DIR`,
  `WEBPROBE_SCAN_CONFIGS_DIR` (full table: `app/README.md:48-57`,
  `app/support/src/paths.rs`).
- **Scripted-run switches**: `WEBPROBE_NO_AUTOSAVE=1`, `WEBPROBE_NO_EXTENSIONS=1`,
  `WEBPROBE_INTERCEPT=1`, `WEBPROBE_TAB=<tool>`, `WEBPROBE_SEED_HISTORY=N`
  (`app/README.md:38-41`, `app/src/main.rs:1220-1270`).

## Known integration limits

- **Local Collaborator is loopback-only by design.** DNS capture binds a
  non-privileged UDP port (15353) that a DNS client must be pointed at
  explicitly, and answers A queries with 127.0.0.1 only; HTTP capture is
  loopback TCP. Remote targets therefore cannot trigger it — use the
  interactsh client (public OAST or your own server)
  (`collaborator.rs:1-15,31-34`; `interactsh.rs:1-10`).
- **Egress assumptions for OAST:** control connections honour the configured
  upstream route and fail loudly rather than falling back to direct;
  a private OOB server needs a public IPv4, delegated NS records, and
  TCP 25/53/80/443 + UDP 53 reachable from targets, plus a Let's Encrypt
  cert the client trusts (system roots) (`interactsh.rs:21-30`;
  `app/docs/collaborator-private-server.md` §§1-3, Troubleshooting).
- **Montoya bridge is staged, not complete:** unbridged API surface throws
  `UnsupportedOperationException` once per extension error output; `ai()` is
  stubbed off (`app/sidecar/Bridge.java:1-8,80-85`). Java extensions also
  need an external JDK ≥ documented 22+ and a licensed PortSwigger API jar
  that is never redistributed — without them the feature reports what's
  missing instead of loading (`app/README.md:45-57`).
- **No Burp binary project import:** native format is WebProbe JSON with a
  magic header; Burp compatibility is at the options-JSON, scan-config,
  KnowledgeBase-resources and REST-API levels only (`project.rs:1-15`,
  `burp_config.rs:1-12`). A `.burp` filename does not imply PortSwigger format.
- **Listener changes need a restart:** options imports update stored
  settings but do not rebind a running proxy listener or restart a running
  REST server (`app/README.md:98-104`).
- **Scripting trust boundary:** Bambda and Java/process extensions run as
  trusted local code with the user's file/network access — timeouts/caps are
  responsiveness guards, not a sandbox (`bambda.rs:1-10`,
  `BambdaRunner.java:1-3`, `app/docs/extensions.md` isolation section).
  BCheck is the sandbox-free-but-Rust-native exception (no JVM, own
  interpreter in `app/core/src/bcheck/`).
- **MCP automation is opt-in:** the in-app client is behind `--features mcp`
  (not a default feature in this manifest), and a second instance on the
  default socket is refused rather than stealing it — set `EGUI_MCP_SOCKET`
  per instance (`app/Cargo.toml:41-46`; `vendor/egui-mcp-client/src/server.rs:26-32`).
- **Browser integrations are bring-your-own:** CDP crawl and the
  Chromium/Lightpanda/Obscura engines need external binaries found via
  `WEBPROBE_CHROMIUM`/`WEBPROBE_BURP_BROWSER`/PATH; absent binaries disable
  those paths (`app/core/src/crawl.rs:466-472`, `app/core/src/headless.rs:1-40`).
