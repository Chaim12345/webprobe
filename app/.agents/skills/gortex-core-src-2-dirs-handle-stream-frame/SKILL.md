---
name: gortex-core-src-2-dirs-handle-stream-frame
description: "Work in the core/src +2 dirs · handle_stream_frame area — 167 symbols across 9 files (71% cohesion)"
---

# core/src +2 dirs · handle_stream_frame

167 symbols | 9 files | 71% cohesion

## When to Use

Use this skill when working on files in:
- `core/src/h2.rs`
- `core/src/h2_coverage_tests.rs`
- `core/src/h2_server.rs`
- `core/src/net/engine.rs`
- `core/src/net/tests.rs`
- `core/src/net/tool_log.rs`
- `core/src/net/ws.rs`
- `core/src/parser_fuzz_tests.rs`
- `support/src/streaming.rs`

## Key Files

| File | Symbols |
|------|---------|
| `core/src/h2.rs` | message, handle_stream_frame, head, Failed, head_frames, ... |
| `core/src/h2_coverage_tests.rs` | blocking_frame_reader_distinguishes_truncation_and_oversize, header_fragment_strips_padding_before_priority_fields |
| `core/src/h2_server.rs` | req_done, closed, body, pump_responses, id, ... |
| `core/src/net/engine.rs` | head, finish, note, stored, clean, ... |
| `core/src/net/tests.rs` | head, head |
| `core/src/net/tool_log.rs` | url, ToolSink, settings, payload, head, ... |
| `core/src/net/ws.rs` | reset, ws_inflate, z, data |
| `core/src/parser_fuzz_tests.rs` | h2_write_frame_rejects_a_payload_over_the_24_bit_field, ws_inflate_survives_random_input, ws_inflate_stops_a_decompression_bomb |
| `support/src/streaming.rs` | Stream, cancelled, wire, end, name, ... |

## Connected Communities

- **core/src +3 dirs · len** (11 cross-edges)
- **core/src +3 dirs · get_request** (9 cross-edges)
- **bcheck +3 dirs** (7 cross-edges)
- **core/src +4 dirs · push** (6 cross-edges)
- **core/src +2 dirs · join** (5 cross-edges)
- **support/src · len** (3 cross-edges)
- **core/src · err** (3 cross-edges)
- **core/src +5 dirs · any** (2 cross-edges)
- **core/src · ok** (2 cross-edges)
- **core/src +4 dirs · filter** (1 cross-edges)
- **net +7 dirs** (1 cross-edges)
- **core/src · feed_response** (1 cross-edges)
- **core/src · find** (1 cross-edges)
- **net +3 dirs · log** (1 cross-edges)
- **core/src +4 dirs · hostile_frames_close_the_connec…** (1 cross-edges)
- **support/src +2 dirs** (1 cross-edges)

## How to Explore

```
analyze(operation:"communities", id:"community-39")
explore(operation:"context", task:"understand core/src +2 dirs · handle_stream_frame", format:"gcx")
```

_`format: "gcx"` returns the [GCX1 compact wire format](../../docs/wire-format.md) — round-trippable, ~27% fewer tokens than JSON. Drop it for JSON output; agents using `@gortex/wire` or the Go `github.com/gortexhq/gcx-go` package decode either._
