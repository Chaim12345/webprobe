---
name: gortex-core-src-2-dirs-attacktype
description: "Work in the core/src +2 dirs · AttackType area — 210 symbols across 10 files (72% cohesion)"
---

# core/src +2 dirs · AttackType

210 symbols | 10 files | 72% cohesion

## When to Use

Use this skill when working on files in:
- `core/src/ext_calls.rs`
- `core/src/ext_host.rs`
- `core/src/intruder.rs`
- `core/src/intruder_run.rs`
- `core/src/project.rs`
- `core/src/rt.rs`
- `core/tests/intruder_baseline.rs`
- `src/ext_menu.rs`
- `src/intruder_ui.rs`
- `src/tools.rs`

## Key Files

| File | Symbols |
|------|---------|
| `core/src/ext_calls.rs` | shared, specs, apply_extension_processors, fill_extension_payloads, processors, ... |
| `core/src/ext_host.rs` | process_payloads, active_hooks, shared, processor, base, ... |
| `core/src/intruder.rs` | position_values, template, kind, rules, template, ... |
| `core/src/intruder_run.rs` | running, progress, 0, RunState, is_running, ... |
| `core/src/project.rs` | id, port, request_b64, S, path, ... |
| `core/src/rt.rs` | engine |
| `core/tests/intruder_baseline.rs` | settings, stop_during_baseline_does_not_launch_payloads, request_zero_precedes_all_four_payload_matrices_and_is_exported, wait_finished, state, ... |
| `src/ext_menu.rs` | edited_request, shared |
| `src/intruder_ui.rs` | install_attack, request, app, effective_sources, app, ... |
| `src/tools.rs` | a, attack_name, name, attack_of |

## Entry Points

- `core/src/intruder_run.rs::runner_walks_recursive_grep_against_a_local_origin`

## Connected Communities

- **net +7 dirs** (27 cross-edges)
- **core/src +4 dirs · push** (19 cross-edges)
- **core/src +3 dirs · PayloadSource** (18 cross-edges)
- **core/src +5 dirs · lock** (18 cross-edges)
- **core/src +5 dirs · any** (13 cross-edges)
- **core/src +3 dirs · len** (11 cross-edges)
- **src +6 dirs** (6 cross-edges)
- **core/src +1 dirs · open** (5 cross-edges)
- **net +10 dirs** (3 cross-edges)
- **core/src +2 dirs · join** (3 cross-edges)
- **core/src · find** (2 cross-edges)
- **bcheck +3 dirs** (2 cross-edges)
- **net +3 dirs · log** (2 cross-edges)
- **core/src +4 dirs · filter** (2 cross-edges)
- **core/src +3 dirs · get_request** (2 cross-edges)
- **core/src · ProbePool** (1 cross-edges)
- **src · request_cap_and_depth_limit_bou…** (1 cross-edges)
- **core/src · auto_mark** (1 cross-edges)
- **core/src · run** (1 cross-edges)
- **core/src · process** (1 cross-edges)
- **core/src +2 dirs · new** (1 cross-edges)
- **src · matches** (1 cross-edges)
- **src +3 dirs** (1 cross-edges)

## How to Explore

```
analyze(operation:"communities", id:"community-56")
explore(operation:"context", task:"understand core/src +2 dirs · AttackType", format:"gcx")
relations(operation:"usages", target:{symbol:"core/src/intruder_run.rs::runner_walks_recursive_grep_against_a_local_origin"}, format:"gcx")
```

_`format: "gcx"` returns the [GCX1 compact wire format](../../docs/wire-format.md) — round-trippable, ~27% fewer tokens than JSON. Drop it for JSON output; agents using `@gortex/wire` or the Go `github.com/gortexhq/gcx-go` package decode either._
