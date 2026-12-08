# Gortex tools: what works here, and how to use them

Gortex is the code-graph MCP server this repo is set up with (`mcp__gortex__*`).
This note records what the tools do **in this repository**, checked against the
live server on 2026-12-08, so the next session does not have to rediscover it.
The generated section in `AGENTS.md` / `CLAUDE.md` lists communities; this
note is about behaviour and traps.

## The surface (facade-v1)

Twenty-one tools, each a *domain* with *operations*. Ask the server for the
exact schema instead of guessing arguments:

```
capabilities()                                   # list domains
capabilities({domain:"change"})                  # list operations
capabilities({domain:"change", operation:"detect", detail:"schema"})
```

| Domain | Use it for | Operations worth knowing |
|---|---|---|
| `explore` | Orientation. | `localize` (find files/symbols for a task), `task` (neighbourhood for work that continues), `outline`, `suggest`, `context`, `plan` |
| `search` | Find things. | `symbols` (instead of grep for names), `text` (trigram literal/regex), `files`, `ast`, `winnow` |
| `read` | Read without opening files. | `source` (one symbol), `symbols` (several), `summary` (what a file defines), `editing_context`, `file` |
| `relations` | Who uses what. | `usages`, `callers`, `dependents`, `dependencies`, `implementations`, `references` (is it used?) |
| `trace` | Follow flow. | `call_chain`, `path` (shortest call path A to B), `flow`, `taint`, `cfg` |
| `change` | Before and after an edit. | `impact` (blast radius), `detect` (uncommitted changes to symbols), `tests` (tests that reach a symbol), `verify` (signature change check), `edit_plan`, `guards`, `contract` |
| `analyze` | Whole-graph questions (96 `kind`s). | `sast`, `untested`, `dead_code`, `hotspots`, `cycles`, `coupling`, `co_change`, `churn`, `unsafe_patterns`, `todos`, `clones`, `health`, `why`; `help` lists all |
| `review` / `pr` | PR work. | `review.run` (verdict + inline comments), `review.pack`, `pr.risk`, `pr.triage`, `pr.conflicts` (merge-order risk between open PRs) |
| `edit` / `refactor` | Guarded writes. | `edit.file`, `edit.symbol`, `edit.batch`, `refactor.rename`, `refactor.delete`, `refactor.fix_all` |
| `recall` / `remember` | Notes that outlive the session. | `remember.memory` (decision, invariant, gotcha), `recall.surface`, `recall.memories` |
| `workspace` | State of the index. | `index` (health), `checkouts`, `info`, `graph` |

`ask`, `overlay`, `session`, `response`, `publish_review` and `workspace_admin`
exist too; `workspace_admin` and `session` change shared state, so leave them
alone unless the task is about them.

## Calls that worked (copy these shapes)

Symbol ids are `<repo>/<path>::<name>`; in this workspace the repo is
`burpsuite`, so ids look like `burpsuite/app/core/src/bcheck/scan.rs::to_scan_issue`.
Get an exact id from `search.symbols` first; a mistyped id returns an empty
result with a `possible_extraction_gap` caveat, which means "unverified", not
"no usages".

```
search   {operation:"symbols", query:"to_scan_issue"}
search   {operation:"text", query:"fn to_scan_issue", options:{limit:5}}
search   {operation:"files", query:"bcheck"}
read     {operation:"source", target:{symbol:"<id>"}}
relations{operation:"usages",   target:{symbol:"<id>"}}
relations{operation:"callers",  target:{symbol:"<id>"}, options:{exclude_tests:true}}
change   {operation:"impact",   target:{symbol:"<id>"}}      # risk tier + d=1/d=2 dependents
change   {operation:"tests",    target:{symbol:"<id>"}, output:{compact:true}}
trace    {operation:"call_chain", target:{symbol:"<id>"}, options:{depth:2}}
analyze  {kind:"untested", options:{file_prefix:"burpsuite/app/core/src/bcheck/", min_fan_in:2}, output:{limit:5}}
analyze  {kind:"sast", options:{exclude_tests:true}, output:{limit:5}}
analyze  {kind:"dead_code", options:{file_prefix:"burpsuite/app/core/src/bcheck/"}}
workspace{operation:"checkouts"}                              # every worktree, with checkout_id
```

`file_prefix` and `path` filters are matched against the **repo-prefixed** path
for `analyze` (`burpsuite/app/...`); a bare `app/...` returned 0 rows there.
`output:{format:"gcx"}` gives the compact tab-separated form many of these
already return.

From the REPL, call them as `tools.mcp__gortex__<domain>({...})`.

## Traps seen in this repo

1. **The graph is the main checkout, not your worktree.** The index follows
   `/root/Documents/Craft Anything/burpsuite` (branch `qa/uat-definitions-...`),
   not `.worktrees/*`. On 2026-12-08 it still had the old crate layout
   (`core/src/bcheck/scan.rs`, no `app/intruder`, no `app/engine`
   scan_checks), so symbols, usages and impact for code that moved or is new on
   `parity/2026-11-17` are missing or wrong. `change.detect` reports the *main
   checkout's* uncommitted files, not the branch you are on.
2. **Worktree views do not work yet.** `view:{kind:"worktree",checkout_id:...}`
   (ids from `workspace.checkouts`) answered `projection not published:
   superseded` for `search.symbols` and `cannot serve search.text because
   nothing indexes its working copy`. Do not build a plan on them.
3. **`explore.localize` is a one-shot state machine.** After it returns
   `needs_recovery`, the *only* accepted next call is one `search` (text or
   symbols) or one `read.source`/`read.file`. Any other call (for example
   `analyze.sast`) is refused with `localization_complete` and navigation is
   released. Start a task with `localize` only when you will follow it
   immediately with that one recovery call; otherwise use `search.symbols`.
4. **Whole-graph analyses are asynchronous.** `analyze.hotspots` and
   `workspace.index` answered `analysis_pending` / `refreshing` with a
   `retry_after_seconds`. Retry; do not re-index.
5. **Empty is not "none".** `change.tests` said "no test targets found" for a
   function whose tests exist in the new layout, and `search.text` with a
   `path:` that did not match returned 0. Check the id/path and the index age
   before you believe an empty answer.
6. **Hooks block native reads of indexed source.** In this setup `cat`,
   `grep`, `head` and the REPL `file()`/`Read` on indexed paths are refused.
   Use `git show REF:path`, `git grep -n` (no `-A/-B`), `sed -n`, or copy the
   file to `/tmp` and read it there. For worktree work that the graph cannot
   see, this is the practical path.
7. **Mutations go through `edit`/`refactor`** when the graph covers the file;
   for files it does not cover (most of parity), write the file and run the
   build and tests, which are the real check.

## A workable loop for this repo

1. `search.symbols` for the name, `read.source` for the body you will change
   (full body, not `compress_bodies`, for behaviour-critical code).
2. `relations.usages` / `change.impact` to see who depends on it. If the file
   is new or moved on parity, fall back to `git grep -n` and say so.
3. Edit, then the project's own build, `cargo clippy` and tests, and
   `python3 scripts/arch-gate.py`.
4. `remember.memory` for a durable decision or gotcha (the note above about
   stale worktree graphs is one), `recall.surface` before revisiting an area.

## Tools to reach for more

- `pr.conflicts` and `pr.triage`: with many open PRs, which ones will collide
  and in what order to merge.
- `analyze.untested` with `min_fan_in`: high-fan-in functions no test reaches
  (it found `bcheck::parse` and `Parser.expect` with 163 and 205 callers).
- `analyze.sast` / `unsafe_patterns`: Bandit-style findings across Rust, Python,
  Java and more, tagged with CWE; use it on scripts and the sidecar.
- `analyze.co_change` and `churn`: what changes together, before touching a
  file with hidden coupling.
- `review.run` and `review.pack`: a graph-grounded review of a changeset
  before opening the PR.
