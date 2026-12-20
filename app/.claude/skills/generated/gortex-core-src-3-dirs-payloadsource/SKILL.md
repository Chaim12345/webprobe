---
name: gortex-core-src-3-dirs-payloadsource
description: "Work in the core/src +3 dirs · PayloadSource area — 221 symbols across 12 files (67% cohesion)"
---

# core/src +3 dirs · PayloadSource

221 symbols | 12 files | 67% cohesion

## When to Use

Use this skill when working on files in:
- `core/src/bambda.rs`
- `core/src/bambda_library.rs`
- `core/src/bcheck/scan.rs`
- `core/src/intruder.rs`
- `core/src/intruder_run.rs`
- `core/src/jwt_tests.rs`
- `core/src/net/sni.rs`
- `core/src/oob.rs`
- `core/src/scan_library.rs`
- `core/src/scan_run.rs`
- `src/bambda_ui.rs`
- `src/intruder_ui.rs`

## Key Files

| File | Symbols |
|------|---------|
| `core/src/bambda.rs` | run, cancelled, cmd, deadline |
| `core/src/bambda_library.rs` | label, validate |
| `core/src/bcheck/scan.rs` | generate_address |
| `core/src/intruder.rs` | base, separators, case_sensitive, from_position, latin1_string, ... |
| `core/src/intruder_run.rs` | drop |
| `core/src/jwt_tests.rs` | passive_private_key_needs_the_token_echoed_and_a_private_jwk |
| `core/src/net/sni.rs` | drop |
| `core/src/oob.rs` | wait, take, pool_len, n |
| `core/src/scan_library.rs` | read_capped_file, p |
| `core/src/scan_run.rs` | record_dom, record |
| `src/bambda_ui.rs` | Preview, error, label, label, poll, ... |
| `src/intruder_ui.rs` | generated_note, src |

## Connected Communities

- **core/src +3 dirs · len** (26 cross-edges)
- **core/src +4 dirs · push** (20 cross-edges)
- **core/src +2 dirs · AttackType** (12 cross-edges)
- **core/src +4 dirs · filter** (11 cross-edges)
- **core/src +5 dirs · lock** (7 cross-edges)
- **core/src +2 dirs · join** (3 cross-edges)
- **src +6 dirs** (3 cross-edges)
- **core/src +1 dirs · kill_process_tree** (3 cross-edges)
- **core/src · find** (3 cross-edges)
- **core/src +2 dirs · Repository** (2 cross-edges)
- **bcheck +3 dirs** (2 cross-edges)
- **core/src +1 dirs · parse** (2 cross-edges)
- **core/src +1 dirs · open** (2 cross-edges)
- **core/src +5 dirs · any** (1 cross-edges)
- **core/src · auto_mark** (1 cross-edges)
- **core/src +3 dirs · get_request** (1 cross-edges)
- **net +7 dirs** (1 cross-edges)
- **core/src · ok** (1 cross-edges)
- **core/src +4 dirs · Interaction** (1 cross-edges)
- **core/src +4 dirs · hostile_frames_close_the_connec…** (1 cross-edges)
- **core/src +2 dirs · ex** (1 cross-edges)

## How to Explore

```
analyze(operation:"communities", id:"community-54")
explore(operation:"context", task:"understand core/src +3 dirs · PayloadSource", format:"gcx")
```

_`format: "gcx"` returns the [GCX1 compact wire format](../../docs/wire-format.md) — round-trippable, ~27% fewer tokens than JSON. Drop it for JSON output; agents using `@gortex/wire` or the Go `github.com/gortexhq/gcx-go` package decode either._
