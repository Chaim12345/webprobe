# Headless extension loading (design note for #964)

Status: implemented for `--extension`, `--installed-extensions`,
`--disable-extensions` and `--extension-timeout` (`ext_store::HeadlessExtensions`
and `load_headless`; the `decode` subcommand is #985). Part of #625. Still to
run: the staged-jar headless scan test below, which needs a JDK (lane-run, see
`legacy-shim-lane-gate.md`).

## Problem

`webprobe-headless proxy` and `scan` never start the Java sidecar, so legacy and
Montoya scan checks, handlers and Bambda active checks never run there. The
desktop app does: `load_startup_extensions` in `src/main.rs` starts
`WEBPROBE_EXT_JAR`, then `ext_store::load_all` (the installed extensions) and
`bambda_active::load_enabled_in_background`. The AGENTS.md every-entry-point
rule and the CEO call on #964 (2026-12-08) say headless should load the
sidecar too, with the same opt-in and egress rules as #842, and a design note
first.

## Decisions

1. **Opt-in, default off.** A headless run starts no JVM unless asked. An
   extension is code that sends its own traffic (`Http.sendRequest`) and runs
   inside the user's account, so loading must be a visible choice, as the
   Collaborator restore is on #842.
2. **How the jar list is configured.**
   - `--extension PATH` (repeatable): a Montoya or legacy `.jar`, loaded
     through `JavaSidecar::spawn_opts` with `startup: true`. `WEBPROBE_EXT_JAR`
     keeps working and counts as one more `--extension`.
   - `--installed-extensions`: also load the extensions of the data
     directory's catalogue (`extensions.json`, the Extensions > Installed list),
     with their saved enabled flags, through `ext_store::load_all`.
   - `--disable-extensions` (Burp's flag, already accepted by the desktop
     app) wins over both and makes the run start nothing.
   - `--bambda-check` stays as it is; it needs the JVM for Bambdas, not the
     sidecar.
3. **Egress note.** When any extension is requested, print to stderr before the
   run starts: each extension path, that extension code can send requests of its
   own and open its own connections, and that WebProbe's scope and upstream
   proxy rules do not restrict what it sends (they are code in a JVM or a
   process, not calls into WebProbe's HTTP stack alone). No note and no JVM when nothing is requested.
4. **One loader for both front ends.** Move the body of `load_startup_extensions`
   into `webprobe_core::ext_store` (a `StartupExtensions` options struct: jar
   paths, installed on/off, disabled) and have `main.rs` and
   `webprobe-headless` both call it. The desktop keeps loading in the
   background; headless is a batch run, so it **waits** for the extensions it
   asked for (default 60 s, `--extension-timeout SECONDS`) before the proxy
   listens or the scan starts.
5. **Failure is loud.** A requested extension that does not load, a missing
   `java`, or a timeout exits non-zero with the reason on stderr, and nothing
   is scanned. Silently scanning without the checks the user asked for is the
   failure the issue describes.
6. **Scan checks need no new wiring.** The engine scan reads the host's
   registered checks, so once the host holds the sidecar the legacy
   (`IScannerCheck`) and Montoya (`ScanCheck`) checks run in the headless
   passive and active scans exactly as in the desktop app.

## MCP

The only MCP surface in this repository is `src/mcp_hook.rs`, the egui
UI-automation hook of the desktop app (feature `mcp`). The desktop already
runs the extension loader, so that path is covered. If an agent-facing scan
server is added, it must call the same loader (decision 4).

## Hex encode (#985)

`webprobe-headless` has no Decoder operation either. That is a separate gap
in the same rule: a `decode OP [--input TEXT | --file PATH]` subcommand over
`webprobe_codec`. Tracked as its own PR under #964; it does not need the
sidecar.

## Tests (for the implementation PR)

- A default `proxy` and `scan` run starts no JVM and prints no egress note.
- `--extension` with a staged Montoya jar that raises an issue: the headless
  `scan` output contains that issue; the same for a staged legacy
  `IScannerCheck`.
- `--disable-extensions` with `--extension`: nothing starts.
- `--installed-extensions` loads the catalogue and respects the enabled flag.
- A path that is not a jar, and a load that times out, exit non-zero before any
  traffic is sent.
- The egress note names every requested extension.
- Lane gate: the legacy-shim lane gate (`docs/specs/legacy-shim-lane-gate.md`)
  gains a headless row.

## Order of work

1. This note (review by the CEO).
2. Shared loader in `core`, desktop switched to it, no behaviour change.
3. Headless flags, wait and failure handling, tests above.
4. `decode` subcommand (#985).
