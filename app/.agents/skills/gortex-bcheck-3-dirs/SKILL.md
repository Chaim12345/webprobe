---
name: gortex-bcheck-3-dirs
description: "Work in the bcheck +3 dirs area — 227 symbols across 8 files (81% cohesion)"
---

# bcheck +3 dirs

227 symbols | 8 files | 81% cohesion

## When to Use

Use this skill when working on files in:
- `core/src/bcheck/exec.rs`
- `core/src/bcheck/mod.rs`
- `core/src/bcheck/runner.rs`
- `core/src/parser_fuzz_tests.rs`
- `core/src/rt.rs`
- `src/onboarding.rs`
- `support/src/hash_list.rs`
- `support/src/tls.rs`

## Key Files

| File | Symbols |
|------|---------|
| `core/src/bcheck/exec.rs` | log4shell_example_mods_apply, resolve_value, apply_mod, exchange, cx, ... |
| `core/src/bcheck/mod.rs` | combined_insertion_point_kinds, RBrace, mode, pairs, tok, ... |
| `core/src/bcheck/runner.rs` | ip, needs_insertion_points, stmts, cx, exec_block, ... |
| `core/src/parser_fuzz_tests.rs` | ws_frame_round_trips_at_every_length_boundary, ws_declared_64_bit_length_does_not_allocate_or_overflow |
| `core/src/rt.rs` | started_engine_body_stops_cooperatively_before_its_deadline |
| `src/onboarding.rs` | setup_hosts_are_answered_locally |
| `support/src/hash_list.rs` | s, blake2_var, out_len, data |
| `support/src/tls.rs` | upstream_config |

## Connected Communities

- **scan +7 dirs** (9 cross-edges)
- **bcheck · eval_expr** (7 cross-edges)
- **bcheck · parse** (6 cross-edges)
- **core/src +5 dirs · any** (4 cross-edges)
- **core/src +3 dirs · get_request** (2 cross-edges)
- **core/src +4 dirs · IpKind** (2 cross-edges)
- **core/src +4 dirs · filter** (2 cross-edges)
- **core/src +1 dirs · Installed** (1 cross-edges)
- **core/src · spawn** (1 cross-edges)
- **core/src +2 dirs · AttackType** (1 cross-edges)
- **src +4 dirs** (1 cross-edges)
- **src +6 dirs** (1 cross-edges)

## How to Explore

```
analyze(operation:"communities", id:"community-7")
explore(operation:"context", task:"understand bcheck +3 dirs", format:"gcx")
```

_`format: "gcx"` returns the [GCX1 compact wire format](../../docs/wire-format.md) — round-trippable, ~27% fewer tokens than JSON. Drop it for JSON output; agents using `@gortex/wire` or the Go `github.com/gortexhq/gcx-go` package decode either._
