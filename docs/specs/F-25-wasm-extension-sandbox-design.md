# F-25: native Rust/Wasm extension sandbox — design for review

Status: design candidate, docs only. Nothing here is implemented or approved for
implementation. Per the merge gates (`docs/management/cto-architecture-and-merge-gates.md`),
a docs-only PR does not grant approval to execute its plan, and any later source head resets
the gates that touched it.

Tracking: issue #1316. Roadmap row: `docs/ROADMAP-NEXT-2026-11-22.md` §7, F-25, lane
`ext-montoya`, effort XL, risk "New attack surface; design review first".

Written against `parity/2026-11-17` head `41b5921bb4bc8952f03f43f6aa43674ff7566f75`.

## 1. What F-25 asks

Roadmap scope: "Native Rust/Wasm extension sandbox beside the JVM sidecar, WASI
capability-limited."

Acceptance: "A sample Wasm extension registers a passive check with no filesystem or network
capability and cannot escape the sandbox in tests."

This document is the design review the roadmap row requires before build lanes start. It
invents no code; it fixes the shape, the threat model, the capability model, the acceptance
mapping and the decision points, so that an implementation lane has a bounded contract and a
reviewer has something checkable.

### Why this item exists at all

Today every third-party extension path has a cost F-25 wants to remove:

- The JVM sidecar (Path B below) needs a JDK and a user-supplied Montoya API jar, starts in
  seconds, and runs Java bytecode whose only kernel-level confinement is best-effort
  (Landlock where available, nothing elsewhere; `WEBPROBE_EXT_SANDBOX=0` disables even that).
- The process extension API (Path C) runs an arbitrary executable with full user privileges:
  no filesystem or network confinement at all. Its isolation is a crash/hang boundary, not a
  security boundary.
- Neither gives an extension author a Rust-native target or gives WebProbe a deny-by-default
  capability story.

A Wasm host gives WebProbe an extension format that is fast to start, embeddable without a
JDK, and — the point of this design — physically unable to touch the filesystem, network or
process state except through host functions WebProbe explicitly links in.

## 2. How third-party code runs today

Grounding for every claim in this section is the code named beside it on the base head.

**Path A — in-process Rust hooks.** `webprobe_support::ext::ProxyHooks`
(`app/support/src/ext.rs`) is the SDK vocabulary: request/response hooks with annotations,
scan lanes, context menus, editors, hotkeys. Built-in and test extensions implement it
directly and run in the app process with full trust. Extensions run in registration order;
the first Drop verdict stops the chain (`app/engine/src/ext_host.rs`, `ExtensionHost`).

**Path B — JVM sidecar (Montoya).** `JavaSidecar::spawn_opts` (`app/engine/src/ext_host.rs`)
starts `MontoyaBridge` on a JVM with the user-supplied Montoya API jar and speaks JSON lines
over stdin/stdout. Existing limits, all relevant to F-25:

- Per-call deadline `HOOK_TIMEOUT = 15 s`; consecutive timeouts per lane strike out
  (`MAX_TIMEOUTS`) and the sidecar is marked dead; the start-up ping has no second chance.
- Replies arriving after their caller left are logged as unmatched and dropped, never
  applied (the "late passive reply" tests around `tell_scan_received`).
- stderr is read with capped lines so a chatty extension cannot grow memory.
- Write confinement via Landlock (`webprobe_support::sandbox::confine_writes`,
  `app/support/src/sandbox.rs`): the extension may write the temp dir, `/dev` and the
  visible (non-dot) home folders — and nothing else. Dot directories (`.ssh`, `.config`),
  files directly in home (`.bashrc`) and WebProbe's CA stay unwritable. The ruleset uses
  Landlock ABI V3 (`AccessFs::from_write`: write, create, remove, rename, truncate) and
  confines writes only: reads and the network are not restricted by it. Best-effort:
  kernels without Landlock and non-Linux systems start unconfined, and
  `WEBPROBE_EXT_SANDBOX=0` turns it off.
- Preferences isolation (M5, ADR 0004): the sidecar reads its preferences file; WebProbe
  writes it. The preferences directory is not in the writable set above — the extension
  gets no write access to it.
- Passive checks from extensions join the engine in `passive_check_filtered`
  (`app/engine/src/scan/passive_entry.rs`): for each active hook with `passive_checks > 0`
  the host sends a `ScanMessage` (request bytes, optional response bytes, service) on the
  `scan-passive` lane and extends the issue list with the reply, bounded by the hook timeout.

**Path C — process extensions.** `webprobe_ext_process` (`app/ext_process/src/ext_process.rs`,
`app/docs/extensions.md`): an extension is any executable speaking extension API v1 (JSON lines,
base64 payloads). Every call has a deadline; a failing extension degrades to pass-through;
stderr and protocol errors are kept (bounded, 200 lines) for the Extensions tab. The
handshake has its own 20 s register timeout. No sandbox: the executable runs with the user's
full privileges.

**BChecks and Bambda.** Parsed/interpreted formats, stored off until the user enables them
(`scanner.bChecks().importBCheck` ignores `loadAnyway` on purpose, #561). BCheck scanner
execution stays disabled until transport enforces deadlines/cancellation (team decision
recorded in the workstream). They are data, not native code, and are the low end of the
trust ladder this design must not regress below.

**AR-10 registry pattern** (`docs/specs/ar10-extensibility-and-project-format.md`): every
seam is one static registry with one metadata record per entry. Extension hooks are the
`LoadedExtension` list; consumers read the registry. A new extension kind must register
through the existing seam, not grow a parallel list.

## 3. Requirements and non-goals

Requirements, each traceable to the acceptance line or a repo rule:

1. R1. A Wasm module can be installed, enabled and disabled from the same extension list and
   Extensions tab as today's extensions, desktop and headless (repo rule: every entry point).
2. R2. A sample Wasm extension registers one passive check and that check runs in the real
   passive path (`passive_check_filtered`), producing ordinary `ScanIssue`s with the
   exchange as evidence.
3. R3. Deny-by-default capabilities. With no grant, the module has no filesystem, no
   network, no environment, no clock-skew-sensitive randomness beyond what the host chooses,
   no process control. Phase 1 goes further than "WASI capability-limited": WASI is not
   linked at all; the only imports are WebProbe host functions.
4. R4. Resource exhaustion is bounded: fuel/epoch limits map to the existing 15 s hook
   timeout, memory is capped, module size and output size are capped, and a module that
   traps or times out degrades like a dead sidecar (pass-through, error in the Extensions
   tab, strike accounting) — it never takes the proxy or scanner with it.
5. R5. The acceptance escape tests (§7) pass, including the negative cases: a module that
   imports anything outside the granted set fails to instantiate.
6. R6. AR-10 compliance: no parallel registry; the Wasm host is another `LoadedExtension`
   source. Arch-gate compliance: no new fields on `net::Shared`/`App`; a new leaf crate
   (ADR 0002 style), wired through `register_runtime` if it needs a runtime seam.
7. R7. Supply-chain gates: the runtime dependency passes `cargo deny` (licences, sources)
   and `cargo audit` in CI; versions pinned in `Cargo.lock`; the build-time cost is measured
   and reported (compile time is a known project constraint).
8. R8. Untrusted artifacts are handled like the BApp registry handles jars: pinned hashes,
   never executed by the issue-filing or docs jobs.

Non-goals for F-25 (each needs its own later design):

- Full Montoya API compatibility for Wasm guests. Phase 1 exposes a deliberately small host
  surface (§6.5). Montoya parity stays with the JVM sidecar.
- Network or filesystem capability for Wasm guests. The capability model (§6.3) must leave
  room for declared grants later; granting either is out of scope here and, per §6.3, would
  force the helper-process shape (§5, alternative C).
- Active scan checks from Wasm guests. `ScanHelper.send` is a network capability; it stays
  out of phase 1.
- UI extensions, context menus, editors, hotkeys from Wasm guests.
- A guest SDK published for third parties, a package/registry format, signing infrastructure.
- Replacing or deprecating the JVM sidecar or process extensions.

## 4. Threat model

Attacker: author of a Wasm extension the user installs (or a supply-chain compromise of one).
The module's bytes are untrusted; the user may not have audited them. Also in scope: a
module that is honest but buggy (memory bombs, infinite loops).

Assets, in order of what an extension process could reach today without F-25:

1. The project file and everything in it: target hosts, session tokens, cookies, client
   certificates and their PEM private keys (stored cleartext, open question #571), REST API
   keys (already redacted from the extension boundary after #565).
2. WebProbe's CA private key and proxy credentials — minting trusted certificates or
   intercepting as the user.
3. The user's home directory: SSH keys, shell profiles, browser state.
4. The network: an extension that may `send` can probe internal infrastructure, exfiltrate
   findings, or attack third parties as the user.
5. Availability: the proxy pipeline, scanner and UI thread. Path A (in-process Rust) already
   accepts this risk for built-ins; F-25 must not extend it to untrusted code.

Attack surfaces the design creates or must close:

- **Runtime bugs.** The Wasm runtime itself is the sandbox; a miscompilation or bounds-check
  bug is an escape. Mitigations: pick a runtime with a public security process and fuzzing
  program (§5), pin and track advisories (`cargo audit` gate), keep the module-feature set
  minimal (fewer compiler paths), and hold the phase-2 option of moving the host into a
  confined helper process so a runtime escape still lands inside Landlock/seccomp.
- **Host-call surface abuse.** Every host function is a capability. A "passive check" host
  call that takes a URL and fetches it would be network access under another name; phase 1
  has no such call. Each host function's argument sizes and result sizes are capped, and
  its behavior is documented as a capability grant in §6.5.
- **Resource exhaustion.** Memory bomb (linear memory growth), CPU burn (tight loop), giant
  outputs (a "passive check" returning a 4 GB issue), slow instantiation (pathological
  module), table/global abuse. Bounded per §6.4.
- **Side channels.** Spectre-class leaks across the Wasm boundary are a known, accepted
  residual risk of in-process embedding; wasmtime documents mitigations for its sandbox but
  WebProbe holds session tokens and a CA key in the same address space. This is the honest
  argument for the helper-process phase 2, and it is recorded as a decision point (D2), not
  waved through.
- **Supply chain of the runtime.** wasmtime plus wasmparser, cranelift and friends is a
  large dependency tree — the biggest single dependency addition the project would have
  taken. Mitigations in §9: exact pins, `cargo deny`/`cargo audit` gates, advisory watch, and
  a measured build-time budget.
- **Guest toolchain traps.** A module compiled to expect WASI imports, or a component-model
  module, must fail closed at load with a clear Extensions-tab error, not partially
  instantiate.
- **Confused deputy via legitimate calls.** Logging and issue text are exfiltration
  channels by design — but only for data the module already sees. Phase 1 gives the module
  only the request/response bytes of exchanges it is asked to check, so the worst leak is of
  data it was given. That is the same exposure class as a JVM extension's passive check and
  is accepted; anything beyond it (project data, persistence) is out of scope.

## 5. Alternatives considered

**A. Status quo: JVM sidecar only.** Meets Montoya parity but not F-25's point: no
Rust-native target, JDK dependency, seconds of startup, and a sandbox that is best-effort
write-confinement with unrestricted reads and network. Rejected as the F-25 answer; it stays
as the Montoya lane regardless of this design.

**B. In-process wasmtime host (recommended for phase 1).** A `WasmExtension` wraps a
wasmtime instance and implements the same host-side traits the sidecar does, so
`ExtensionHost` and `passive_check_filtered` treat it as one more `LoadedExtension`.
Startup is milliseconds, no JDK, and with WASI unlinked the capability story is exact: the
module can do literally nothing but call the host functions it is given. The cost is that a
runtime escape lands in the app process (§4), and the dependency tree is large (§9).

**C. Helper-process Wasm host (recommended for phase 2; mandatory if fs/net is ever
granted).** The wasmtime host runs inside a small helper executable, one per extension,
speaking a protocol shaped like extension API v1 (Path C) over pipes. One honest limit of
today's primitives: `webprobe_support::sandbox` is write-confinement only (Landlock ABI V3,
write/create/remove/rename/truncate). It restricts neither reads nor the network, so a
runtime escape inside a helper confined by it alone would still read the user's files and
reach the network — stronger than in-process (crash boundary, cleared environment, bounded
writes) but not the empty box this design wants. Phase 2 therefore has a hard prerequisite:
read and network confinement for the helper, either with the bubblewrap profile the BApp
registry already runs jars under (empty `/home` and `/root`, cleared environment, no
network — `docs/BAPP-REGISTRY.md` and the `bapp-registry` workflow) or with Landlock ABI
V4 network scoping plus seccomp. Until that lands, C is not claimed as containment for an
escaped guest. The design splits the phases: B ships the acceptance criterion (the sample
extension has no fs/net to confine beyond what Wasm already denies); C, with the read/net
confinement prerequisite met, is the required shape before any capability grant beyond the
phase-1 host surface is designed.

**D. wasmer instead of wasmtime.** wasmer is MIT-licensed and embeds similarly; wasmtime
(Bytecode Alliance, Apache-2.0 / Apache-2.0 WITH LLVM-exception crate licence — both on the
project's `app/deny.toml` allow list) has the more developed public security process (disclosure
policy, security runbook, documented LTS releases supported 24 months, guarantee of security
backports to supported releases), a documented embedding-hardening story (fuel, epoch
interruption, store limits, memory protection keys), and is continuously fuzzed. The
dependency-size and MSRV questions apply to both and are checked at implementation time
(D1). Recommendation: wasmtime, unless the MSRV or build-time check fails, in which case
wasmer is re-evaluated before any larger concession.

**E. Extend the BCheck/Bambda interpreter instead.** Interpreted DSLs are the right tool for
user scripts, but they do not give Rust-native extension authors a compiled target and do
not exercise the sandbox properties F-25 exists to establish. Out of scope.

## 6. Recommended design

### 6.1 Crate and registration

New leaf crate `app/wasmext` (package `webprobe-wasmext`), beside `bcheck`/`bambda`/
`ext_process`, with `[lints] workspace = true`. It owns: module loading and validation,
engine configuration, instance lifecycle, the host-function implementations, and the
`WasmExtension` type implementing `webprobe_support::ext::ProxyHooks` plus the scan-lane
surface the host uses for `scan_passive`. `engine` depends on it; nothing in `wasmext`
depends on `engine`, `core` or the desktop crate (AR-10/runtime-seam direction; any
registration needs go through `webprobe_core::register_runtime`, idempotent).

The extension list records a Wasm extension as an `Installed` source
(`app/support/src/ext.rs`) with a new `Kind::Wasm` variant next to today's jar/process
kinds; extension lists saved before the variant existed never carry it and load unchanged,
and any new fields on the entry follow the repo rule (`#[serde(default)]` so older files
load). Auto-reload starts it the same way (`Launch`).

Downgrade behaviour (a design rule, fixing a hazard the review found): `Kind` is a closed
serde enum, and `load_ext_settings` currently maps any parse failure of
`extension-settings.json` to `unwrap_or_default()` — so a build that predates `Kind::Wasm`
reading a settings file that names one would silently reset the whole extension list to
empty, losing every installed extension, not just the Wasm one. Before `Kind::Wasm` ships,
the settings load must become per-entry tolerant: entries whose kind or fields a build does
not know are kept aside untouched (the `not_loaded` preservation pattern) and re-saved as
they were, with an event-log line per skipped entry — never dropped, never reset. This
tolerance is part of the F-25 implementation contract, not optional polish, and it also
fixes the pre-existing reset-on-unknown-content hazard for any future kind. Enable/disable, failure state and error
surfacing reuse the Extensions tab and headless reporting exactly as Path C does.

### 6.2 Phase-1 guest ABI: core modules, no WASI

Phase 1 accepts `wasm32` core modules only and links no WASI snapshot at all. A module
importing `wasi_snapshot_preview1.*` or `wasi:*` fails instantiation with an Extensions-tab
error naming the import. This is strictly stronger than "WASI capability-limited" and is the
simplest possible grant surface to audit: the import list is the whole capability list, and
§6.5 is the whole import list.

Component-model support (WIT interfaces, a typed guest SDK) is the natural phase 3 and is
deliberately deferred: phase 1 uses a small documented C-style ABI (ptr/len pairs in linear
memory) so the guest can be written in Rust with `no_std` plus a thin guest crate, and so
the host surface is reviewable in one table.

### 6.3 Capability model

Deny by default, declared grants, visible grants:

- Every capability a Wasm extension has is a host import it was linked. There is no ambient
  authority: no filesystem preopens, no sockets, no environment, no clocks beyond what a
  host function chooses to expose (phase 1 exposes none).
- Phase 2+ grants are declared in a manifest file next to the `.wasm`
  (`extension.toml`: name, version, module sha256, requested grants). The manifest is parsed
  strictly (unknown keys rejected), the hash is verified at every load, and the requested
  grants render in the Extensions tab like Android permissions. A grant not declared is not
  linked; a module whose imports exceed the declared set fails closed.
- Grants that involve the filesystem or network are not implementable under alternative B
  alone; requesting one forces the helper-process shape (alternative C). That rule is part
  of this design, not a TODO.

### 6.4 Resource limits

| Resource | Limit (phase-1 default) | Mechanism |
| --- | --- | --- |
| Wall time per hook call | existing `HOOK_TIMEOUT` 15 s | epoch interruption; the host bumps epochs on its own thread, matching the sidecar's per-call deadline |
| CPU | fuel metering enabled; fuel budget sized so exhaustion lands well inside the deadline | wasmtime fuel + epoch |
| Linear memory | 64 MiB per instance | `StoreLimitsBuilder`; growth failure traps |
| Module size | 32 MiB bytes on disk; reject larger before compile | load-time check |
| Elements/tables/globals | wasmtime instance allocator defaults with limits; no shared memory | engine config |
| Host-call arguments | request/response copies capped at 1 MiB each (the history-preview precedent, #171); larger messages skip the extension with an event-log line, not a trap | host function bounds |
| Host-call results | one check call returns at most 32 issues, each field capped (name 256 B, detail 16 KiB, evidence 1 MiB shared with the exchange) | decode-time checks |
| Instances | one store per extension; no instance pooling in phase 1; module compiled once per load. A store that traps on fuel or epoch exhaustion is discarded, never resumed: the next invocation instantiates a fresh store from the compiled module (phase-1 guests are stateless across exchanges, so this loses nothing) | host lifecycle |
| Start-up | compile + instantiate under the 20 s register-timeout equivalent; failure is a load error, not a hang | load path |

Fuel and epoch both, deliberately: fuel bounds work done, the epoch deadline bounds wall
time when the host itself is the thing being waited on.

### 6.5 Phase-1 host-call surface (the whole of it)

Four imports, module name `webprobe`, all versioned `v1`:

| Import | Capability it grants | Bounds |
| --- | --- | --- |
| `log(level, ptr, len) -> ()` | write a line to the extension's own Extensions-tab output and log | line capped (existing `MAX_STDERR_LINE` discipline); rate-limited; retained count capped (200, Path C precedent) |
| `register_passive_check(name_ptr, name_len, severity, confidence) -> check_id` | declare one passive check at load time; names land in the scan catalogue like any other entry | at most 64 checks per extension; name capped 128 B; duplicates rejected |
| `issue(check_id, detail_ptr, detail_len, severity, confidence) -> ()` | from inside a check invocation, emit one `ScanIssue` against the current exchange | per-call issue cap (32); detail cap 16 KiB; unknown `check_id` traps the call, not the engine |
| `exchange_len(which) -> len` / `exchange_read(which, offset, ptr, len) -> len` | read the current request/response bytes (the data the check is about) | 1 MiB cap per side as above; out-of-range reads trap the guest call |

The guest exports `check(check_id)`, called once per passive-check invocation per exchange.
No send, no http, no persistence, no project API, no scope, no UI — every one of those is a
documented phase-2+ grant with its own review.

Failure semantics mirror Path C: a trap or deadline in one call is logged and counted; three
strikes (existing `MAX_FAILURES`/`MAX_TIMEOUTS` discipline) and the extension is marked dead
and degrades to pass-through; a reply-after-timeout cannot happen because calls are
synchronous on the store. Late-enable during a running scan behaves as it does for sidecar
checks: the next exchange sees it.

### 6.6 Passive-check data flow

Reuses the existing seam: `passive_check_filtered` already iterates active hooks with
`passive_checks > 0` and sends a `ScanMessage`. `WasmExtension` presents the same shape, so
the engine, the scan configuration's issue selection (`filter_allows` on the issue name) and
the check library see Wasm-registered checks exactly like sidecar-registered ones — one
metadata record per check, derived, no new catalogue (AR-10 rules 1–4). Evidence is the
shared bounded exchange copy the engine already attaches; the guest never owns it.

### 6.7 Engine configuration hardening

The wasmtime `Config` for untrusted modules disables everything phase 1 does not use:
threads, relaxed SIMD, GC/function-references proposals, component model, async, module
linking, tail calls beyond the defaults wasmtime ships as stable — the list is fixed at
implementation time from the pinned version's `Config` surface and recorded in the code with
`#[expect]`-style reasoning per deviation from default. Module compilation cache: on, keyed
by content hash, in the config dir; `*.cwasm` artifacts are version-locked (wasmtime
guarantees they are tied to the exact patch release), so a runtime upgrade recompiles from
source bytes — the cache is a performance feature only, never a trust decision.

### 6.8 What the sample extension looks like (acceptance artifact)

A `no_std` Rust guest, `wasm32-unknown-unknown`, exporting `check` and importing the four
`webprobe.v1` functions. It registers one passive check ("Wasm sample: Server header
disclosure"-class), reads the response headers via `exchange_read`, and calls `issue` when
it fires. It is committed under `app/wasmext/examples/` (source plus build script, like
`app/sidecar/demo-ext/`), compiled in CI to bytes whose hash the test asserts, so the
acceptance test runs the exact artifact reviewed.

## 7. Acceptance mapping and escape tests

The roadmap acceptance, decomposed into the test list an implementation lane must run
(serial, like `ext_host::tests`):

Positive:
1. The sample module loads, registers one passive check, and the check appears in the scan
   catalogue/library metadata exactly once.
2. A proxied or fixture exchange with the triggering response yields one `ScanIssue` from
   the Wasm check through the real `passive_check_filtered` path, with the exchange as
   evidence, honoring the scan configuration's issue selection.
3. Same flow headless (`webprobe-headless`) and desktop — every entry point.

Negative (the "cannot escape" half — each is a separate test):
4. A module importing `wasi_snapshot_preview1.fd_write` (or any undeclared import) fails at
   load; the error names the import; nothing ran.
5. A module importing a `webprobe.v1` function with a wrong signature fails at link.
6. An infinite-loop module is cut by fuel/epoch within the hook deadline; the proxy path
   continues; the extension takes a strike and dies after three.
7. A memory-bomb module traps on growth past 64 MiB; the host process is unaffected.
8. A module whose `check` emits 10,000 issues has them capped at 32 with an event-log line;
   oversized detail is rejected, not truncated into a misleading issue.
9. A module larger than 32 MiB, a malformed module, and a component-model module each fail
   closed at load with distinct errors.
10. A module cannot observe exchanges it was not asked to check: with the passive check
    switched off in the scan configuration, the guest `check` export is never invoked
    (asserted via `log` side effects staying absent).
11. Tampered artifact: manifest sha256 mismatch refuses the load.

These map to the merge-gate rows: malformed/oversized-input tests for the new parser
(manifest), owned-loopback tests for the network-adjacent paths, feature on/off variants
(the optional dependency decision, D4), and the real-head full-suite requirement.

## 8. Test and CI plan

- Unit tests in `wasmext`: ABI encode/decode, cap enforcement, manifest parsing, engine
  config snapshot (so a dependency upgrade that changes a default fails loudly).
- Serial integration tests beside `ext_host::tests`: the §7 list, using the committed sample
  artifact.
- Headless entry-point test in `app/tests/` (the `headless_extensions.rs` pattern).
- Fuzz target (nightly, F-18's job): module bytes → load-and-run with a stub exchange;
  host-call sequence fuzzing with arbitrary ptr/len arguments.
- CI: the workspace gates from `AGENTS.md` (fmt, clippy `-D warnings`, arch-gate) plus
  `cargo deny check` and `cargo audit` on the new dependency tree; the sample module builds
  in CI with a pinned `wasm32-unknown-unknown` target and its hash is asserted.
- Build-time: the first implementation PR reports clean-build time delta against the
  compile-time baseline; wasmtime+cranelift is the largest dependency the project would
  carry and the cost must be measured, not assumed.

## 9. Dependency and supply-chain plan

- Runtime: `wasmtime`, pinned to a current LTS release at implementation time (LTS releases
  are supported 24 months and receive security backports; normal releases 2 months — pin LTS,
  not latest). Version and MSRV verified then: the project is on Rust 1.95 / edition 2024,
  and if the pinned wasmtime's MSRV exceeds the toolchain, that is a blocker reported back,
  not worked around.
- Licences: wasmtime crate licence is `Apache-2.0 WITH LLVM-exception` (verified against its
  manifest 2026-12-10); the project `app/deny.toml` allow list already covers both it and
  plain Apache-2.0. Any transitive licence outside the allow list fails `cargo deny` and
  comes back as a documented exception decision, per the merge gates.
- Advisories: `cargo audit` already runs in CI; the implementation PR adds a dated note to
  the dependency-review habit for wasmtime specifically (it is the security boundary).
- The `wasm32-unknown-unknown` guest target is a rustup component; CI pins it like the
  Montoya jar (checksum-verified cache precedent, F-23/#230).
- No Wasm modules are ever vendored from the network or executed in CI without a pinned
  hash; the BApp-registry discipline (jars run sandboxed; the filing job never runs a jar)
  applies to Wasm artifacts from day one.

## 10. Decision points for the CTO

- **D1. Runtime: wasmtime (recommended) vs wasmer**, gated on the implementation-time MSRV
  and build-time checks in §9/§8.
- **D2. Process model:** phase 1 in-process (alternative B) with phase 2 helper process
  (alternative C) mandatory before any fs/net grant — confirm, or require C from the start
  (costs the protocol work before the acceptance test can run).
- **D3. The phase-1 host surface in §6.5** is the capability contract; adding or removing an
  import is a design change, not an implementation detail.
- **D4. Feature flag:** wasmext as an optional cargo feature (default on) so minimal builds
  and the public CI mirror can skip the heavy tree, or unconditional. Recommendation:
  optional, default on, with both variants in CI (merge gate: feature on/off explicit).
- **D5. Grant UX:** manifest-declared grants shown in the Extensions tab (§6.3) — approve
  the shape now so phase 2 does not relitigate it.
- **D6. Owner-level question (roadmap §9 style):** Wasm extensions are a new distribution
  channel for third-party code. Confirm the project wants that channel at all before build
  lanes start; the roadmap already rates F-25 a "bet with owner sign-off".

## 11. Open questions

1. Should a Wasm passive check be allowed in *active* scans' passive stage, or proxy-live
   passive only, in phase 1? (Recommendation: both, since it is the same
   `passive_check_filtered` path either way; flagged because it widens where guest code
   runs.)
2. Fuel budget sizing needs one measurement pass on lab hardware at implementation time;
   the table in §6.4 fixes the wall-clock bound, not the fuel number.
3. Whether the guest SDK crate (thin `no_std` bindings) lives in this repo (recommended, as
   `app/wasmext/guest/`) or is expected from third parties later.
4. Component-model timing: watch the wasmtime component-model stability story; no project
   decision needed in F-25.

## 12. Non-authorization

This document is a design candidate for review. It approves no implementation, no dependency
addition, no execution of any module, and no merge of anything but itself. Build lanes start
only on the CTO's pin of this design (or an amended one) at an exact head, per the merge
gates.
