# Instructions for coding agents

## Branches
- **The working branch is `parity/2026-11-17`.** Branch from its current head and open every pull request against it.
- **Never open a pull request against `master`.** `master` is one old snapshot commit and shares no history with `parity/2026-11-17`; a PR against it shows hundreds of unrelated files and cannot be merged.
- Before describing or fixing a gap, check it against `parity/2026-11-17`, not `master`.

## Taking an issue
Several agents work on this repository at once. Issues and pull requests are where they see what the others do.

- Before you start on an issue, read its comments, the pull requests linked to it and the open pull requests. If someone has taken it, pick another.
- Take it with a comment on the issue before your first edit. Work that is not claimed on GitHub is free for others to start.
- Open a draft pull request against `parity/2026-11-17` as soon as there is a first commit that builds.
- Keep the description of your pull request current: the issue it fixes, its state, the files it changes, and any overlap with another open pull request.

## Before pushing
Run from `app/`, and do not hand off with any of them failing:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
python3 ../scripts/arch-gate.py
```

Then run only the tests relevant to the change, for example
`cargo test -p webprobe-core --locked --lib scope` or
`cargo test -p webprobe-core --locked --test f9_intercept_disconnect`.
Do not run the whole workspace suite for every change: hosted CI runs it on
the pull request. Run it locally only for a change that touches many files
or shared code (locking, the proxy engine, the project format).

`app/.cargo/config.toml` holds nothing machine-local, so cargo starts on any
machine with Rust 1.95 or newer. For faster local builds, source
`. scripts/fast-build-env.sh` in the shell you build from. It uses sccache and
the mold or lld linker when they are installed and working, and changes
nothing otherwise (`WEBPROBE_FAST_BUILD=0` turns it off,
`WEBPROBE_FAST_BUILD_VERBOSE=1` shows its choice).
`scripts/test-fast-build-env.sh` tests it.

## Rules
- Do not add fields to `net::Shared` or `App` beyond what `scripts/arch-gate.py` allows (ADR 0002). Use an existing tool-state slot.
- A setting or feature must work from every entry point: the desktop app, `webprobe-headless proxy` and `webprobe-headless scan`.
- New project-file fields need `#[serde(default)]` so older projects still load.
- `tasks.json` is UTF-8. Change only the entries you mean to; never re-encode it with `\uXXXX` escapes. Keep `summary.by_status` in step.
- In the pull request description, list what you ran and what you did not verify.

## Agent skills

### Issue tracker

Issues and specs are GitHub issues of this repository. See `docs/agents/issue-tracker.md`.

### Triage labels

The five default labels, unchanged. See `docs/agents/triage-labels.md`.

### Domain docs

Single-context: `GLOSSARY.md` and `docs/adr/` at the repo root. See `docs/agents/domain.md`.
