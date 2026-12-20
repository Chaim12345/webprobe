---
name: gortex-src-3-dirs
description: "Work in the src +3 dirs area — 168 symbols across 11 files (77% cohesion)"
---

# src +3 dirs

168 symbols | 11 files | 77% cohesion

## When to Use

Use this skill when working on files in:
- `core/src/ai.rs`
- `src/bambda_ui.rs`
- `src/main.rs`
- `src/msgpane.rs`
- `src/repeater_ops.rs`
- `src/table.rs`
- `src/tool_state.rs`
- `src/ui/history.rs`
- `src/ui/target.rs`
- `src/ui/tests.rs`
- `support/src/analysis.rs`

## Key Files

| File | Symbols |
|------|---------|
| `core/src/ai.rs` | AiChat, model, busy, input, endpoint, ... |
| `src/bambda_ui.rs` | loaded, import_path, confirm_delete, cancelled, State, ... |
| `src/main.rs` | shared, new |
| `src/msgpane.rs` | sel, view, fingerprint, PaneState, jump, ... |
| `src/repeater_ops.rs` | ws_sel, intercept_options_menu, drag_from, h2_alpn_override, State, ... |
| `src/table.rs` | state, sort_rows_by_method_then_path, sort_col, chooser_open, sort_asc, ... |
| `src/tool_state.rs` | sel1, bits, SequencerState, input, default, ... |
| `src/ui/history.rs` | history, history_view, sort, keep |
| `src/ui/target.rs` | entries, selection_distinguishes_history_and_crawl_rows_with_the_same_id, find_site_entry, key, crawl_flags |
| `src/ui/tests.rs` | history_view_keeps_every_match_and_new_rows_go_on_top, host, history_sorts_by_method_before_limiting, entry, id, ... |
| `support/src/analysis.rs` | new |

## Connected Communities

- **src +6 dirs** (17 cross-edges)
- **net +10 dirs** (2 cross-edges)
- **core/src +4 dirs · hostile_frames_close_the_connec…** (2 cross-edges)
- **core/src +4 dirs · filter** (1 cross-edges)
- **core/src +5 dirs · any** (1 cross-edges)
- **scan +7 dirs** (1 cross-edges)
- **core/src · DnsCapture** (1 cross-edges)
- **src · IntruderExtra** (1 cross-edges)
- **src +2 dirs** (1 cross-edges)
- **src · key_events** (1 cross-edges)
- **src · matches** (1 cross-edges)
- **src · filter_selects_by_severity_conf…** (1 cross-edges)

## How to Explore

```
analyze(operation:"communities", id:"community-213")
explore(operation:"context", task:"understand src +3 dirs", format:"gcx")
```

_`format: "gcx"` returns the [GCX1 compact wire format](../../docs/wire-format.md) — round-trippable, ~27% fewer tokens than JSON. Drop it for JSON output; agents using `@gortex/wire` or the Go `github.com/gortexhq/gcx-go` package decode either._
