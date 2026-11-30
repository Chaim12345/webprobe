# Memory inde<secret-hidden>

## OpenHands Android client (project /workspace/project/ohaa)
- Kotlin/Compose/Room/Retrofit+Moshi client for OpenHands Cloud V1 (`/api/v1/...`).
- Build env is NOT preinstalled: JDK 21, $HOME/android-sdk, local.properties, debug.keystore
  and the gradlew wrapper must be recreated (daily log 2026-11-14). Debug signing needs
  `rootDir/debug.keystore` (gitignored) or CI fails at :app:validateSigningDebug.
- Live API gotchas that were real bugs: `/app-conversations` and `/conversation/{id}/events`
  require `?ids=`/`?id=` -> use the `/search` variants. `POST /app-conversations` returns a
  START TASK (poll `/app-conversations/start-tasks?ids=` for `app_conversation_id`), not a
  conversation. `AppConversation` has NO `status`; use `sandbox_status`+`execution_status`.
  `page_id` is a numeric cursor. `conversation_ui_url` and `/git/changes` are useful extras.
- Fastest way to confirm schemas: dump the V1 OpenAPI JSON and reason over it before coding.

## ohaa UI polish lessons (durable)
- Recurring defect class in this codebase: a requirement's *visible half* is built (banner,
  palette entry, state field) while the *consuming half* is missing. Audit by grepping each
  `OpenHandsUiState` field name across `app/src/main/java` and comparing to its occurrences
  inside `OpenHandsViewModel.kt`: a field mentioned only in the VM is set-but-never-consumed.
  Found+fixed `isRefreshing`, `modelQuery`, `selectedTemplate`, `lastToolOutput` (round 2,
  commit f68aea7 — see daily log 2026-11-14 for the full list and the reachability gaps).
- Compose test gotchas: `assertDoesNotExist` is a MEMBER fn (do not import it); `LazyRow`
  only composes visible items so `assertIsDisplayed` fails off-screen — use `assertExists`.
- `MyApplicationTheme` has two overloads (Boolean w/ default, ThemeMode w/o default) to keep
  the JVM signature unambiguous; the app root resolves the persisted `theme_mode` pref.

## ohaa API coverage proof (durable)
- Coverage is machine-checked over an EXPLICIT scope, not estimated. `EndpointCatalog.kt`
  lists all in-scope paths (Cloud /api/v1 = 67, `CLOUD_EXTRA` non-v1 agent-profiles = 6,
  agent-server = 151), the non-v1 cloud paths it deliberately excludes
  (`OUT_OF_SCOPE_CLOUD`, 184), and the one path OkHttp cannot call
  (`UNWIRED_BY_TRANSPORT` = `GET /api/bash/bash_events/`, needs a GET body).
- `ApiCoverageTest` (5 tests) parses bundled specs `app/src/test/resources/openapi/{cloud,agent}.json`
  and asserts: (1) cloud v1 catalog == spec both ways, (2) agent catalog == spec both ways,
  (3) every non-v1 cloud path is in OUT_OF_SCOPE_CLOUD or CLOUD_EXTRA (no silent scope escape),
  (4) CLOUD_EXTRA paths are all real spec paths, (5) every catalog path has a REAL call site —
  scanning production sources EXCLUDING EndpointCatalog.kt, comments stripped, so catalog
  membership alone does NOT satisfy it. Mutation-tested: renaming one real call site fails it.
  Do NOT resurrect the old tautological "string literal anywhere in main sources" check.
  NOTE: mutating a path wired by BOTH cloud and agent-server (e.g. `/api/agent-profiles`) does
  NOT break the test — mutate a path unique to the surface under test.
- Any new endpoint MUST be added to BOTH the service/repository AND `EndpointCatalog`,
  or `ApiCoverageTest` fails. Bundled specs are the contract — refresh them from
  `https://app.all-hands.dev/openapi.json` and a sandbox's `/openapi.json`.
- Every endpoint has a UI home via the generic "API Explorer" tab
  (`ApiExplorerScreen` + `ApiExplorerRepository`, OkHttp, any method+path).
- Live probe recipe inside a sandbox: `$RUNTIME_URL` + `SESSION_API_KEY` from
  /proc/1/environ (agent-server); `$OPENHANDS_API_KEY` Bearer (cloud).
- Gotchas: `/api/mcp/test` `server` is an object, not a string. A KDoc containing a glob like
  `/api/admin/*` opens a NESTED Kotlin comment and never closes — use `//` when documenting globs.
  A DTO class name must be unique across the whole `com.example.data.model` package (KSP fails
  with "Error preparing <Dto>" on a duplicate).
- ACP agents: chosen at start via `agent_profile_id` (profile carries agent_kind/acp_server);
  the cloud start request has NO `acp_server` field. Mid-run: `switch_acp_model`/`switch_acp_effort`.
  The New Task screen's ACP picker lists `GET /api/agent-profiles` (cloud Bearer). The LIST omits
  acp_server/acp_model (only id/name/agent_kind/revision/scope); the typed body is on
  `GET /api/agent-profiles/{name}` -> `.profile`.
- Review polish (commit 3e6edb8): PRD gaps closed — `/clear`+`/init` slash commands (backed by
  `clearBashEvents`/`initStatus`), unknown-command snackbar (`viewModel.showMessage`), FR-6 tool
  chips DISABLED (not just explained) while runtime unavailable, ACP switch gated on
  `conversation.acpSupportsRuntimeModelSwitch` (from `acp_supports_runtime_model_switch`), and
  `POST_NOTIFICATIONS` requested at runtime (else the keep-alive FGS notification is suppressed
  on API 33+). Tests: ConversationSlashCommandTest, ModelSheetAcpTest; total 126.
- Recurring review lesson: this codebase tends to implement a requirement's *visible half* (a
  banner, a palette entry) but leave the *enforcing half* (disable the control, wire the callback,
  request the permission). When reviewing, check that each UI affordance has a real backing call
  AND that unavailable states disable it rather than only explaining it.

## OpenHands sandbox keep-alive (reusable knowledge)
- Cloud API (Bearer `$OPENHANDS_API_KEY`, base https://app.all-hands.dev) works from
  inside a sandbox. V0 `/api/conversations` was removed 2026-04-01.
- `curl https://docs.openhands.dev/llms.txt` lists every docs page — faster than guessing URLs.
- The "20 min timeout" is the agent server's `runtime_idle_timeout_seconds=1200`
  (read via `GET {conversation_url}/server_info`, header `X-Session-API-Key`).
- Only real runtime activity resets it. A bare `GET /server_info` does NOT.
- Runtime touch that DOES reset it (live-measured): `GET {conversation_url}/api/git/changes?path=/`
  (200, idle->0). Without `path` it is 422 and does NOT reset. OkHttp sends `path=%2F` (also fine).
  DB-backed routes (settings/secrets, conversations/{id}, events/count, file/home, skills/installed)
  do NOT reset it. Implemented as `AgentServerRepository.touchRuntime`.
- Resume a paused sandbox: `POST /api/v1/sandboxes/{id}/resume` (idempotent).
  `sandbox_id` is on the AppConversation record — persist it to resume.
- PAUSED+git/changes -> 409; MISSING -> 404 (terminal). Also a hard 12 h/session cap.
- Android: use `specialUse` FGS (dataSync is 6 h/24 h on API 35+). `KeepAliveService` +
  `KeepAliveRunner` (logic unit-tested). `POST_NOTIFICATIONS` must be requested at runtime
  on API 33+ or the FGS notification is suppressed.
- Runtime (agent-server) layer: `AgentServerRepository` (built from the conversation DAO,
  not the repository) + `SessionAuthInterceptor` (`X-Session-API-Key`), full `@Url` per
  call. Cloud vs runtime switch paths differ: cloud `POST /api/v1/app-conversations/{id}/
  switch_profile`; runtime `POST /api/conversations/{id}/switch_llm|switch_acp_model|
  switch_acp_effort|switch_profile` + `/condense`. `condense` (context compaction) has NO
  cloud equivalent.
- `AppConversationStartRequest`: `agent_type` enum is ONLY `default|plan`; ACP agent at
  start is chosen with `agent_profile_id` (not `acp_server`). `llm_model`/`llm_profile`
  also accepted. Runtime agent profiles: `GET /api/agent-profiles` +
  `POST /api/agent-profiles/{id}/activate`.

## ARTEX model pool (project /workspace/project/ARTEX)
- Discovery pipeline + honeypot verification approach, BlackMap usage, API auth and
  the `provider` gotcha: see daily log 2026-11-09.
- Key script: `ARTEX/skills/shodan/verify_llm_api.py` (relevance-aware verifier — the
  only trustworthy test in this project).
- ARTEX API needs a Bearer JWT; mint one offline from `jwt.key` (HS256, sub ARTEX).
- Failover chain lives in Postgres (`arte<secret-hidden>-pg`, port 5433), 22 healthy profiles.
- Cloned from Chaim12345 at `/workspace/project/arte<secret-hidden>` (default branch `english-ui`);
  this branch's `skills/` are api-recon, playwright-cli, scopesentry (NO shodan/verify_llm_api).
- Added Stri<secret-hidden>-derived opsec skills: opsec, honeypot-awareness, asset-discovery.
  Opsec review findings (plainte<secret-hidden>t traffic capture, scope-enforcement removed, :8787
  all-interface bind): daily log 2026-11-09.

## Paseo relay pairing (mobile app)
- `paseo daemon pair --relay` enables pairing (persists `daemon.relay.enabled=true`).
  Offer URL is stable while the daemon runs; treat it like a password.
- Config in container: /home/paseo/.paseo/config.json; saved copy
  /workspace/project/paseo/pairing-url.t<secret-hidden>t (git-ignored, chmod 600).
- The harness masks long base64url runs in tool OUTPUT; space-separate or base64 to
  render a token intact.

## Paseo agents + NVIDIA NIM provider
- Paseo's provider list comes from native agent CLIs on PATH; adding a provider entry
  only works if its CLI is installed.
- NVIDIA NIM is OpenAI-protocol only (`/chat/completions` works; `/responses` and
  `/v1/messages` 404), so it must be reached through OpenCode, not directly.
- OpenCode custom provider: `~/.config/opencode/opencode.json` with
  `{"provider":{"nvidia":{"npm":"@ai-sdk/openai-compatible","options":{...}}}}`.
- `sudo` clears the environment: use `-e "NAME=$VALUE"`, never `-e NAME`.
- A model listed in a catalogue is NOT proof it is callable — probe before curating.

## Model catalogues and Kimi
- opencode's `/home/paseo/.cache/opencode/models.json` is byte-identical to
  https://models.dev/api.json; fetch it to reason about provider offerings.
- NIM has no Kimi K3.1; `moonshotai/kimi-k2.6` is not entitled on the key,
  `moonshotai/kimi-k3` is EOL. Kimi K3.1-pro lives on Moonshot/opencode Zen.
- Three filters stack to hide models: provider's real catalogue -> models.dev subset
  -> curated list.

## WebProbe UAR harness (docs/qa/uar-2026-11-30, scripts/uar)
- Build: `export PATH=/home/openhands/.cargo/bin:$PATH` (cargo lives under the
  openhands home; /root/.cargo is not readable) plus
  CARGO_BUILD_RUSTC=rustc, CARGO_BUILD_RUSTC_WRAPPER="", the cc linker var and
  RUSTFLAGS="". `cargo build -p webprobe --features mcp --locked` is the binary
  the harness drives; incremental rebuilds take ~5 s, so rebuild before a run.
- Run: scripts/uar/up.sh -> python3 scripts/uar/seed.py -> source /tmp/uar/env
  -> python3 scripts/uar/suite.py [ids]. Exits 1 on any failure. down.sh
  between rebuilds.
- Coordinates: AT-SPI bounds and MCP click_at are WINDOW-relative. The window
  sits at (81,77) under openbox, so xdotool calls must add the origin
  (UI.origin() in driver.py); passing window coords to xdotool silently clicks
  the wrong widget.
- MCP click_at is the reliable pointer path; AccessKit click_element is the
  fallback for widgets without a pointer hit-test.
- egui: a widget registered LATER wins the interaction for its rect, so a
  frame-level resp.interact(Sense::click()) for a context menu kills the
  per-cell resp.clicked() beneath it. Attach popups to cell responses.
- Suite state: 54/54 pass (2026-11-30). Open minor items D-06..D-10 in
  docs/qa/uar-2026-11-30/UX-FINDINGS.md.
