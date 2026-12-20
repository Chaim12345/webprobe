---
name: gortex-core-src-2-dirs-join
description: "Work in the core/src +2 dirs · join area — 180 symbols across 18 files (59% cohesion)"
---

# core/src +2 dirs · join

180 symbols | 18 files | 59% cohesion

## When to Use

Use this skill when working on files in:
- `core/src/bambda.rs`
- `core/src/collaborator.rs`
- `core/src/crawl.rs`
- `core/src/ext_store.rs`
- `core/src/headless.rs`
- `core/src/history.rs`
- `core/src/insertion.rs`
- `core/src/inspector.rs`
- `core/src/intruder.rs`
- `core/src/project.rs`
- `core/src/project_files.rs`
- `core/src/request_reader_tests.rs`
- `core/src/retirejs.rs`
- `core/src/scan_library.rs`
- `core/src/tasks.rs`
- `core/src/upstream.rs`
- `src/gl_env.rs`
- `support/src/tls.rs`

## Key Files

| File | Symbols |
|------|---------|
| `core/src/bambda.rs` | kind, compile_cancellable, 0, source, new, ... |
| `core/src/collaborator.rs` | latest_payload |
| `core/src/crawl.rs` | dom_proven_hit_survives_later_cancellation_against_live_browser, dom_pollution_and_xss_survive_later_cancellation_against_live_browser |
| `core/src/ext_store.rs` | store_file, list_round_trips_through_the_config_dir |
| `core/src/headless.rs` | ca, Obscura, names, url, screenshot, ... |
| `core/src/history.rs` | last |
| `core/src/insertion.rs` | the_cap_counts_accepted_points_after_the_vetoes |
| `core/src/inspector.rs` | removing_the_last_query_parameter_drops_the_question_mark, encode_param, q, first, apply, ... |
| `core/src/intruder.rs` | magnitude, name, render, temp_file, contents |
| `core/src/project.rs` | data, done, saver, busy, drop, ... |
| `core/src/project_files.rs` | check, path, check_summarises_good_files_and_rejects_damaged_ones, tmp, name, ... |
| `core/src/request_reader_tests.rs` | get, then_pipeline, close_header_reply, fragmented_writes_to_an_accepted_request_never_reset, crlf_requests_with_lf_bytes_in_the_body_are_unaffected, ... |
| `core/src/retirejs.rs` | v, t, summary, hits, repo, ... |
| `core/src/scan_library.rs` | cfg, dir, dir, to_burp_json, delete_from_dir, ... |
| `core/src/tasks.rs` | shared, id, remove |
| `core/src/upstream.rs` | port, host, stream, host, socks_negotiate, ... |
| `src/gl_env.rs` | unusable_render_node_gets_one_software_retry, explicit_user_choice_wins, env, pairs, software_retry, ... |
| `support/src/tls.rs` | default_ca_dir |

## Connected Communities

- **core/src +4 dirs · push** (36 cross-edges)
- **net +7 dirs** (24 cross-edges)
- **core/src +3 dirs · len** (18 cross-edges)
- **core/src +7 dirs** (17 cross-edges)
- **core/src +5 dirs · lock** (14 cross-edges)
- **src +6 dirs** (9 cross-edges)
- **core/src +1 dirs · split** (7 cross-edges)
- **bcheck +3 dirs** (5 cross-edges)
- **core/src +4 dirs · filter** (4 cross-edges)
- **core/src +1 dirs · open** (2 cross-edges)
- **core/src +1 dirs · kill_process_tree** (2 cross-edges)
- **core/src +1 dirs · lab_scan** (2 cross-edges)
- **core/src · find** (2 cross-edges)
- **core/src +3 dirs · get_request** (2 cross-edges)
- **core/src · ok** (2 cross-edges)
- **core/src +4 dirs · IpKind** (1 cross-edges)
- **core/src +1 dirs · Installed** (1 cross-edges)
- **core/src +5 dirs · any** (1 cross-edges)
- **core/src +2 dirs · WsEntry** (1 cross-edges)
- **core/src +3 dirs · PayloadSource** (1 cross-edges)
- **support/src +1 dirs · Body** (1 cross-edges)
- **core/src · version_order_follows_burp** (1 cross-edges)
- **core/src · save_to** (1 cross-edges)

## How to Explore

```
analyze(operation:"communities", id:"community-52")
explore(operation:"context", task:"understand core/src +2 dirs · join", format:"gcx")
```

_`format: "gcx"` returns the [GCX1 compact wire format](../../docs/wire-format.md) — round-trippable, ~27% fewer tokens than JSON. Drop it for JSON output; agents using `@gortex/wire` or the Go `github.com/gortexhq/gcx-go` package decode either._
