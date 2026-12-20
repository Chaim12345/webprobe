---
name: gortex-net-5-dirs-proxyhooks
description: "Work in the net +5 dirs · ProxyHooks area — 273 symbols across 12 files (85% cohesion)"
---

# net +5 dirs · ProxyHooks

273 symbols | 12 files | 85% cohesion

## When to Use

Use this skill when working on files in:
- `core/examples/extension_drop_probe.rs`
- `core/src/ext_host.rs`
- `core/src/ext_process.rs`
- `core/src/h2_server_tests.rs`
- `core/src/net/ext_source.rs`
- `core/src/net/hist.rs`
- `core/src/net/hist_tests.rs`
- `core/src/net/shared.rs`
- `core/src/net/tests.rs`
- `src/repeater_ops.rs`
- `src/ui/tests.rs`
- `support/src/ext.rs`

## Key Files

| File | Symbols |
|------|---------|
| `core/examples/extension_drop_probe.rs` | DropRequest, extension_name, handle_request_received |
| `core/src/ext_host.rs` | PanicExt, _p, extension_name, handle_response, request_drop_stops_before_later_hooks, ... |
| `core/src/ext_process.rs` | hook, method, handle_request_received, _svc, path, ... |
| `core/src/h2_server_tests.rs` | handle_request_received, extension_name, DropRequest |
| `core/src/net/ext_source.rs` | as_any_mut, NoExtHooks, active_hooks, ExtHookSource, active_hooks, ... |
| `core/src/net/hist.rs` | ann, e, annotate |
| `core/src/net/hist_tests.rs` | annotations_join_notes_and_set_highlight |
| `core/src/net/shared.rs` | path, ann, ext_handle_response, req, method, ... |
| `core/src/net/tests.rs` | DropRequest, handle_request_received, extension_name |
| `src/repeater_ops.rs` | tool, handle_http_request, Dropper, handle_request_received |
| `src/ui/tests.rs` | AddHeader, req, extension_name, handle_http_request |
| `support/src/ext.rs` | _tool, method, method, handle_request, _ann, ... |

## Connected Communities

- **core/src +5 dirs · lock** (7 cross-edges)
- **src +6 dirs** (4 cross-edges)
- **support/src · html_attributes** (4 cross-edges)
- **core/src +2 dirs · new** (4 cross-edges)
- **core/src +3 dirs · get_request** (3 cross-edges)
- **core/src +1 dirs · open** (3 cross-edges)
- **core/src +4 dirs · hostile_frames_close_the_connec…** (1 cross-edges)
- **core/src · ok** (1 cross-edges)
- **net +3 dirs · log** (1 cross-edges)
- **scan_checks +4 dirs** (1 cross-edges)
- **core/src +5 dirs · any** (1 cross-edges)
- **core/src +1 dirs · Installed** (1 cross-edges)
- **core/src +3 dirs · PayloadSource** (1 cross-edges)
- **net +10 dirs** (1 cross-edges)
- **net · derive_history_fields** (1 cross-edges)

## How to Explore

```
analyze(operation:"communities", id:"community-248")
explore(operation:"context", task:"understand net +5 dirs · ProxyHooks", format:"gcx")
```

_`format: "gcx"` returns the [GCX1 compact wire format](../../docs/wire-format.md) — round-trippable, ~27% fewer tokens than JSON. Drop it for JSON output; agents using `@gortex/wire` or the Go `github.com/gortexhq/gcx-go` package decode either._
