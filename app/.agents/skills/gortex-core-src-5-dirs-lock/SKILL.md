---
name: gortex-core-src-5-dirs-lock
description: "Work in the core/src +5 dirs · lock area — 419 symbols across 40 files (59% cohesion)"
---

# core/src +5 dirs · lock

419 symbols | 40 files | 59% cohesion

## When to Use

Use this skill when working on files in:
- `core/src/ai.rs`
- `core/src/bambda.rs`
- `core/src/bcheck/mod.rs`
- `core/src/collaborator.rs`
- `core/src/crawl.rs`
- `core/src/ext_calls.rs`
- `core/src/ext_host.rs`
- `core/src/ext_process.rs`
- `core/src/h2_group.rs`
- `core/src/h2_server.rs`
- `core/src/history.rs`
- `core/src/host_probe_state.rs`
- `core/src/insertion.rs`
- `core/src/intercept_release_tests.rs`
- `core/src/intruder_run.rs`
- `core/src/jwt_tests.rs`
- `core/src/net/shared.rs`
- `core/src/net/tests.rs`
- `core/src/net/types.rs`
- `core/src/net/wake_tests.rs`
- `core/src/net/ws.rs`
- `core/src/oob.rs`
- `core/src/passive_state.rs`
- `core/src/rest_api.rs`
- `core/src/scan_budget.rs`
- `core/src/scan_config.rs`
- `core/src/scan_library.rs`
- `core/src/scan_lifecycle.rs`
- `core/src/scan_run.rs`
- `core/src/send_group.rs`
- `core/src/send_group_regression_tests.rs`
- `core/src/sitemap_compare.rs`
- `core/src/ws_repeater_tests.rs`
- `report/src/report.rs`
- `src/discovery.rs`
- `src/ext_menu.rs`
- `support/src/ext.rs`
- `support/src/issues.rs`
- `support/src/scan_filter.rs`
- `support/src/util.rs`

## Key Files

| File | Symbols |
|------|---------|
| `core/src/ai.rs` | send, shared, live_model_explains_an_exchange, text |
| `core/src/bambda.rs` | present_value, D, deserializer |
| `core/src/bcheck/mod.rs` | Ident, 0, Str, Null, 0, ... |
| `core/src/collaborator.rs` | last_error, m, T, lock |
| `core/src/crawl.rs` | value, kind, crawl_honours_configured_limits, read_one, field, ... |
| `core/src/ext_calls.rs` | dispatch, interaction_json, k, extension, op, ... |
| `core/src/ext_host.rs` | extension_name, tell, name, line, spawn_with, ... |
| `core/src/ext_process.rs` | msg, msg, fetch_tab, kill, v, ... |
| `core/src/h2_group.rs` | parallel_single_packet_one_connection_all_at_once |
| `core/src/h2_server.rs` | Handler |
| `core/src/history.rs` | cursor, update_where, R, f, len, ... |
| `core/src/host_probe_state.rs` | simultaneous_claims_have_one_owner_and_capacity_fails_closed |
| `core/src/insertion.rs` | i, b, i, end, path, ... |
| `core/src/intercept_release_tests.rs` | turning_interception_on_releases_nothing, only_the_item_of_the_dead_connection_leaves_the_queue, always, release_all_releases_held_http_and_websocket_items, out_of, ... |
| `core/src/intruder_run.rs` | drain_rows |
| `core/src/jwt_tests.rs` | resp, req, entry |
| `core/src/net/shared.rs` | wake, wake_clock_ms |
| `core/src/net/tests.rs` | ws_intercept_off_relays_raw_bytes_and_control_frames_pass |
| `core/src/net/types.rs` | host, ts, id, tx, id, ... |
| `core/src/net/wake_tests.rs` | wakes_inside_the_coalescing_window_are_skipped |
| `core/src/net/ws.rs` | client_to_server, host, shared, st, build_ws_frame, ... |
| `core/src/oob.rs` | ids, observed_for, is_pending_empty |
| `core/src/passive_state.rs` | clear |
| `core/src/rest_api.rs` | state, body, shared, start_scan, stream |
| `core/src/scan_budget.rs` | retention_lost |
| `core/src/scan_config.rs` | c, speed, config_to_tree, accuracy |
| `core/src/scan_library.rs` | set_path, tree, speed, apply, with_settings, ... |
| `core/src/scan_lifecycle.rs` | owner, outcome, cleanup_outcome, body, mark_incomplete, ... |
| `core/src/scan_run.rs` | is_busy, claim |
| `core/src/send_group.rs` | parallel_last_byte_synchronizes_twenty_senders, run_parallel, cancel, on_item, items, ... |
| `core/src/send_group_regression_tests.rs` | source_http_proxy_uses_absolute_form_without_connect_for_both_h1_modes, source_error_path_runs_post_request_macro_once_and_logs_error, source_tls_h1_last_byte_waits_for_every_prefix |
| `core/src/sitemap_compare.rs` | body, mask_fields, o |
| `core/src/ws_repeater_tests.rs` | clone_copies_the_handshake_and_target_but_not_the_connection, pred, port, wait, what, ... |
| `report/src/report.rs` | link_list, v, parse_entry, text |
| `src/discovery.rs` | Sender |
| `src/ext_menu.rs` | ctx |
| `support/src/ext.rs` | request, service, id, MenuItem, invocation, ... |
| `support/src/issues.rs` | name, issue_type_id |
| `support/src/scan_filter.rs` | get_path, f, allows_type, IssueFilter, selected, ... |
| `support/src/util.rs` | now_secs, b64_decode, data, s, b64_encode |

## Entry Points

- `core/src/ext_host.rs::stage4_scan_checks_and_engine_calls`
- `core/src/h2_group.rs::parallel_single_packet_one_connection_all_at_once`

## Connected Communities

- **net +7 dirs** (55 cross-edges)
- **core/src +4 dirs · push** (40 cross-edges)
- **core/src · ok** (22 cross-edges)
- **core/src +3 dirs · len** (22 cross-edges)
- **core/src +2 dirs · join** (22 cross-edges)
- **core/src +5 dirs · any** (17 cross-edges)
- **core/src +4 dirs · filter** (17 cross-edges)
- **core/src +1 dirs · ws_server** (11 cross-edges)
- **core/src +3 dirs · get_request** (10 cross-edges)
- **core/src +3 dirs · PayloadSource** (10 cross-edges)
- **core/src · find** (8 cross-edges)
- **core/src +2 dirs · AttackType** (7 cross-edges)
- **src +6 dirs** (7 cross-edges)
- **bcheck +3 dirs** (6 cross-edges)
- **core/src +1 dirs · run_sequence** (6 cross-edges)
- **net +10 dirs** (6 cross-edges)
- **support/src +2 dirs** (6 cross-edges)
- **core/src +1 dirs · split** (5 cross-edges)
- **core/src · handle** (4 cross-edges)
- **net +3 dirs · log** (4 cross-edges)
- **net · pattern_matches** (4 cross-edges)
- **core/src +2 dirs · new** (4 cross-edges)
- **core/src +1 dirs · open** (3 cross-edges)
- **core/src +4 dirs · hostile_frames_close_the_connec…** (3 cross-edges)
- **net · wake_at** (3 cross-edges)
- **core/src +4 dirs · Interaction** (2 cross-edges)
- **core/src · resolve** (2 cross-edges)
- **core/src · allowed** (2 cross-edges)
- **core/src +1 dirs · reserve** (2 cross-edges)
- **core/src · complete** (2 cross-edges)
- **core/src +1 dirs · hmac_for** (2 cross-edges)
- **core/src +2 dirs · handle_stream_frame** (2 cross-edges)
- **support/src +1 dirs · Body** (2 cross-edges)
- **core/src +1 dirs · new** (2 cross-edges)
- **core/src · version_order_follows_burp** (2 cross-edges)
- **core/src +2 dirs · admission_overlap_rejection_sta…** (2 cross-edges)
- **core/src +1 dirs · parse** (1 cross-edges)
- **core/src +1 dirs · tokens_pair_once_and_never_with…** (1 cross-edges)
- **core/src · err** (1 cross-edges)
- **scan_checks +4 dirs** (1 cross-edges)
- **scan +7 dirs** (1 cross-edges)
- **core/src +1 dirs · compile** (1 cross-edges)
- **core/src · IssueDefinition** (1 cross-edges)
- **core/src +2 dirs · ex** (1 cross-edges)
- **core/src · AdmissionError** (1 cross-edges)
- **support/src · new_collection_is_named_and_not…** (1 cross-edges)
- **core/src · int** (1 cross-edges)
- **src +3 dirs** (1 cross-edges)
- **core/src · spawn** (1 cross-edges)
- **core/src +2 dirs · WsEntry** (1 cross-edges)
- **scan +1 dirs · issue_type_id** (1 cross-edges)
- **core/src +1 dirs · lab_scan** (1 cross-edges)
- **core/src · browser_crawl** (1 cross-edges)
- **scan +1 dirs · crawl_and_audit** (1 cross-edges)
- **core/src +1 dirs · pick** (1 cross-edges)

## How to Explore

```
analyze(operation:"communities", id:"community-35")
explore(operation:"context", task:"understand core/src +5 dirs · lock", format:"gcx")
relations(operation:"usages", target:{symbol:"core/src/ext_host.rs::stage4_scan_checks_and_engine_calls"}, format:"gcx")
```

_`format: "gcx"` returns the [GCX1 compact wire format](../../docs/wire-format.md) — round-trippable, ~27% fewer tokens than JSON. Drop it for JSON output; agents using `@gortex/wire` or the Go `github.com/gortexhq/gcx-go` package decode either._
