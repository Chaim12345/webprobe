---
name: gortex-net-7-dirs
description: "Work in the net +7 dirs area — 816 symbols across 66 files (68% cohesion)"
---

# net +7 dirs

816 symbols | 66 files | 68% cohesion

## When to Use

Use this skill when working on files in:
- `core/examples/extension_drop_probe.rs`
- `core/examples/loaded_proxy.rs`
- `core/examples/proxy_bench.rs`
- `core/src/bcheck/scan.rs`
- `core/src/crawl.rs`
- `core/src/ext_calls.rs`
- `core/src/ext_host.rs`
- `core/src/ext_process.rs`
- `core/src/ext_store.rs`
- `core/src/h2_server_tests.rs`
- `core/src/net/accept_wait.rs`
- `core/src/net/attack.rs`
- `core/src/net/conn_reuse.rs`
- `core/src/net/cookie_jar_tests.rs`
- `core/src/net/engine.rs`
- `core/src/net/hist.rs`
- `core/src/net/hist_tests.rs`
- `core/src/net/http_io.rs`
- `core/src/net/inherited_context_tests.rs`
- `core/src/net/intercept.rs`
- `core/src/net/intercept_all_tests.rs`
- `core/src/net/match_replace.rs`
- `core/src/net/read_request_tests.rs`
- `core/src/net/read_response_head_tests.rs`
- `core/src/net/replay_safety_tests.rs`
- `core/src/net/scanner_io.rs`
- `core/src/net/scope_rules.rs`
- `core/src/net/send.rs`
- `core/src/net/session.rs`
- `core/src/net/session_rule_tests.rs`
- `core/src/net/shared.rs`
- `core/src/net/sni.rs`
- `core/src/net/tests.rs`
- `core/src/net/tls_client.rs`
- `core/src/net/tool_log.rs`
- `core/src/net/tool_log_tests.rs`
- `core/src/net/tool_state.rs`
- `core/src/net/tool_state_tests.rs`
- `core/src/net/types.rs`
- `core/src/net/upstream_conn.rs`
- `core/src/net/url_scope_tests.rs`
- `core/src/net/ws.rs`
- `core/src/scan/engine.rs`
- `core/src/scan/request_builders.rs`
- `core/src/scan/tests.rs`
- `core/src/scan_budget.rs`
- `core/src/scan_lifecycle.rs`
- `core/src/send_group_regression_tests.rs`
- `core/src/sitemap_compare.rs`
- `core/src/tasks.rs`
- `core/src/ws_repeater_tests.rs`
- `core/src/ws_tests.rs`
- `core/tests/bambda.rs`
- `core/tests/hardening.rs`
- `core/tests/intruder_baseline.rs`
- `core/tests/pipeline_matrix.rs`
- `core/tests/session_contracts.rs`
- `src/intruder_ui.rs`
- `src/repeater_ops.rs`
- `src/scan_library_ui.rs`
- `src/theme.rs`
- `src/tools.rs`
- `support/src/streaming.rs`
- `support/src/sync.rs`
- `support/src/tls.rs`
- `support/src/util.rs`

## Key Files

| File | Symbols |
|------|---------|
| `core/examples/extension_drop_probe.rs` | main |
| `core/examples/loaded_proxy.rs` | main |
| `core/examples/proxy_bench.rs` | main |
| `core/src/bcheck/scan.rs` | BcheckDefsCache |
| `core/src/crawl.rs` | dom_denied_admission_never_submits_or_opens_target_connection, dom_cancellation_after_admitted_submission_prevents_navigation |
| `core/src/ext_calls.rs` | host_link, shared |
| `core/src/ext_host.rs` | LoadedExtension, opts, link, spawn_opts, ext_jar, ... |
| `core/src/ext_process.rs` | program, timeout, args, spawn |
| `core/src/ext_store.rs` | item, start, shared, startup |
| `core/src/h2_server_tests.rs` | new, ids, shared, lab, ca, ... |
| `core/src/net/accept_wait.rs` | new, idle_wait_times_out_and_can_rearm_for_later_clients, Readiness, poller, listener, ... |
| `core/src/net/attack.rs` | template, shared, https, sets, kind, ... |
| `core/src/net/conn_reuse.rs` | port, host, request, shared, request, ... |
| `core/src/net/cookie_jar_tests.rs` | body, jar_is_applied_to_covered_tools_and_fed_by_monitored_ones, up, origin |
| `core/src/net/engine.rs` | upstream, start_extra_listeners, upstream_target, client, stream, ... |
| `core/src/net/hist.rs` | path, browser_item_response, shared |
| `core/src/net/hist_tests.rs` | browser_item_routes_reject_bad_ids_and_missing_bodies, repeat_of_a_post_builds_an_escaped_auto_submitting_form |
| `core/src/net/http_io.rs` | read_request, stream, stream, read_response_head, R, ... |
| `core/src/net/inherited_context_tests.rs` | inherited_net_missing_and_wrong_shared_fail_closed_other_tools_unchanged, T, limits, inherited_net_macro_continuation_keeps_cancelled_owner_after_reset, t, ... |
| `core/src/net/intercept.rs` | intercept_release, drop, id, shared, edited, ... |
| `core/src/net/intercept_all_tests.rs` | matching_responses_are_held_and_forwarded_edited, response_rules_follow_burps_defaults, release_by_id_forwards_the_selected_message_with_its_edit |
| `core/src/net/match_replace.rs` | latest_cookie, shared, name |
| `core/src/net/read_request_tests.rs` | 1, head_terminator_split_across_reads_is_found, Trickle, a_header_flood_is_rejected_in_linear_time, 0 |
| `core/src/net/read_response_head_tests.rs` | a_large_response_head_is_scanned_in_linear_time, stops_at_the_boundary_without_reading_ahead, a_head_past_the_size_cap_still_stops, head_terminator_split_across_reads_is_found |
| `core/src/net/replay_safety_tests.rs` | intruder_worker_does_not_replay_a_committed_post_after_response_loss, counts, finish, h2c_post_effect_then_lost_response_is_never_replayed_plainly, drop, ... |
| `core/src/net/scanner_io.rs` | body, budgeted_h1_normalizes_absolute_form_and_until_eof_requires_clean_close, https, budgeted_h1_pause_consumes_same_absolute_deadline, shared, ... |
| `core/src/net/scope_rules.rs` | check_invalid_on_match, request, check, new, default, ... |
| `core/src/net/send.rs` | shared, shared, send_raw, port, sink, ... |
| `core/src/net/session.rs` | rule, host, set_request_cookie, state, wait, ... |
| `core/src/net/session_rule_tests.rs` | check_session_logs_in_once_and_only_for_tools_in_scope, body, tools, app, rule, ... |
| `core/src/net/shared.rs` | browsers, crawl_capture, scope, ws_history, cookie_jar, ... |
| `core/src/net/sni.rs` | custom_sni_uses_its_own_unpooled_connection |
| `core/src/net/tests.rs` | S, upgrade, complete, invisible_proxying_uses_host_header, connect_tunnel_incomplete_request_is_captured_on_client_close, ... |
| `core/src/net/tls_client.rs` | shared, tls_client_config, host |
| `core/src/net/tool_log.rs` | request, tool_scope, request, jar_response, last_protocol, ... |
| `core/src/net/tool_log_tests.rs` | tool_requests_are_logged_under_the_tool_name_and_untagged_ones_are_not, origin |
| `core/src/net/tool_state.rs` | ToolState, get, map, default, T, ... |
| `core/src/net/tool_state_tests.rs` | tool_scopes_nest_and_restore_on_drop, tool_log_ignores_untagged_threads_and_handles_missing_responses, resp, tool_sink_buffers_normal_responses_without_logging, jar_and_session_hooks_pass_through_without_a_tool, ... |
| `core/src/net/types.rs` | in_scope, default, content_type, rir_text, req, ... |
| `core/src/net/upstream_conn.rs` | error, new, Upstream, error, spec, ... |
| `core/src/net/url_scope_tests.rs` | read_request_collects_a_body_split_across_reads, read_request_returns_what_it_has_when_the_peer_closes_early, read_request_rejects_an_oversized_declared_body, read_response_head_stops_at_the_blank_line_and_leaves_the_body, read_request_leaves_the_next_request_when_a_read_ends_at_the_body_boundary, ... |
| `core/src/net/ws.rs` | secure, client_to_server, shared, buf, set_nonblocking, ... |
| `core/src/scan/engine.rs` | shared, new, limits |
| `core/src/scan/request_builders.rs` | host, shared, send_one, https, raw, ... |
| `core/src/scan/tests.rs` | live_send_timing |
| `core/src/scan_budget.rs` | evidence, http_attempts, decompressed, inputs, records, ... |
| `core/src/scan_lifecycle.rs` | mark_incomplete, ledger, coordinator, BudgetedExecution |
| `core/src/send_group_regression_tests.rs` | port, source_direct_wire_normalizes_absolute_uri_and_cleartext_h2_display, read_head, exchange_error_retires_group_socket_without_second_send_or_reconnect, trusted, ... |
| `core/src/sitemap_compare.rs` | done, items, shared, stop, rerequest |
| `core/src/tasks.rs` | shared, wait_while_paused |
| `core/src/ws_repeater_tests.rs` | proxy |
| `core/src/ws_tests.rs` | interception_edits_and_drops_in_both_directions |
| `core/tests/bambda.rs` | java_pid, child, drop, Cleanup, dir |
| `core/tests/hardening.rs` | hardening_support_reexport_is_the_same_mutex_type |
| `core/tests/intruder_baseline.rs` | count, fail_first, origin |
| `core/tests/pipeline_matrix.rs` | pipelined_gets, one_shot_upstream, reviewer_tls_pipeline_when_first_request_is_exactly_8192_bytes, shared, proxy, ... |
| `core/tests/session_contracts.rs` | unmatched_opening_brace_does_not_discard_suffix, repeated_adjacent_and_unknown_placeholders_are_independent, placeholders_without_a_response_remain_literal, placeholders_extract_form_fields_with_either_attribute_order, placeholder_cookie_value_takes_precedence_over_body_member, ... |
| `src/intruder_ui.rs` | app, stop |
| `src/repeater_ops.rs` | service, repeater_http_drop_stops_before_origin, req, send_once, cancelled, ... |
| `src/scan_library_ui.rs` | store, source, cfg, original |
| `src/theme.rs` | density, palette, set_appearance, font_scale |
| `src/tools.rs` | regex_token_uses_the_first_capture_group, extract_token, e, mode, seed_browser_prefs, ... |
| `support/src/streaming.rs` | into_response |
| `support/src/sync.rs` | T, fmt, 0, Mutex, f, ... |
| `support/src/tls.rs` | listener_config, ca_der, build_config, host, http2, ... |
| `support/src/util.rs` | R, cap, r, F, name, ... |

## Entry Points

- `core/src/net/tests.rs::tls_ws_messages_are_held_edited_and_forwarded_end_to_end`
- `core/src/net/tests.rs::goaway_after_a_completed_effect_retires_the_pooled_connection`
- `core/src/net/tests.rs::listener_redirect_and_non_proxy_style_requests`
- `src/repeater_ops.rs::repeater_montoya_http_handlers_reach_origin_and_response`
- `core/src/net/tests.rs::ws_messages_are_held_edited_and_forwarded_end_to_end`

## Connected Communities

- **net +10 dirs** (109 cross-edges)
- **src +6 dirs** (46 cross-edges)
- **net +3 dirs · log** (44 cross-edges)
- **bcheck +3 dirs** (35 cross-edges)
- **core/src +5 dirs · lock** (35 cross-edges)
- **core/src +3 dirs · get_request** (29 cross-edges)
- **core/src +1 dirs · reserve** (25 cross-edges)
- **core/src +3 dirs · len** (22 cross-edges)
- **core/src +4 dirs · push** (18 cross-edges)
- **net · send_tls_inner** (18 cross-edges)
- **core/src +2 dirs · join** (18 cross-edges)
- **scan +7 dirs** (14 cross-edges)
- **core/src +5 dirs · any** (12 cross-edges)
- **core/src +1 dirs · open** (11 cross-edges)
- **core/src +3 dirs · PayloadSource** (11 cross-edges)
- **core/src +4 dirs · filter** (9 cross-edges)
- **core/src · set_cookie** (9 cross-edges)
- **support/src · new_collection_is_named_and_not…** (8 cross-edges)
- **core/src · enter** (8 cross-edges)
- **net +5 dirs · get_header** (8 cross-edges)
- **core/src +2 dirs · Lookup** (7 cross-edges)
- **core/src +1 dirs · run_sequence** (6 cross-edges)
- **core/src +2 dirs · AttackType** (6 cross-edges)
- **core/src +2 dirs · handle_stream_frame** (6 cross-edges)
- **net · listener_validation** (6 cross-edges)
- **core/src +7 dirs** (5 cross-edges)
- **core/src +1 dirs · new** (4 cross-edges)
- **src +4 dirs** (3 cross-edges)
- **core/src · version_order_follows_burp** (2 cross-edges)
- **core/src +1 dirs · split** (2 cross-edges)
- **net · sni_names_follow_burps_rule** (2 cross-edges)
- **net +5 dirs · ProxyHooks** (2 cross-edges)
- **core/src +2 dirs · new** (2 cross-edges)
- **net · derive_history_fields** (2 cross-edges)
- **net · pattern_matches** (2 cross-edges)
- **net · budgeted_h1_expected_marker_bot…** (2 cross-edges)
- **core/src · resolve** (2 cross-edges)
- **core/src +4 dirs · hostile_frames_close_the_connec…** (1 cross-edges)
- **support/src · rows_combine_top_to_bottom_with…** (1 cross-edges)
- **core/src +1 dirs · lab_scan** (1 cross-edges)
- **net · NetError** (1 cross-edges)
- **core/src +2 dirs · WsEntry** (1 cross-edges)
- **support/src · LiveSink** (1 cross-edges)
- **support/src · build** (1 cross-edges)
- **core/src +2 dirs · admission_overlap_rejection_sta…** (1 cross-edges)
- **support/src · spend_probe** (1 cross-edges)
- **support/src · load_or_create** (1 cross-edges)
- **support/src +1 dirs · rule** (1 cross-edges)
- **core/src +2 dirs · Finish** (1 cross-edges)
- **core/src · substitute_param** (1 cross-edges)
- **core/src +2 dirs · load** (1 cross-edges)
- **scan_checks +4 dirs** (1 cross-edges)
- **support/src · get_ref** (1 cross-edges)
- **core/src +2 dirs · Repository** (1 cross-edges)
- **core/src +1 dirs · ws_server** (1 cross-edges)
- **core/src · server** (1 cross-edges)

## How to Explore

```
analyze(operation:"communities", id:"community-74")
explore(operation:"context", task:"understand net +7 dirs", format:"gcx")
relations(operation:"usages", target:{symbol:"core/src/net/tests.rs::tls_ws_messages_are_held_edited_and_forwarded_end_to_end"}, format:"gcx")
```

_`format: "gcx"` returns the [GCX1 compact wire format](../../docs/wire-format.md) — round-trippable, ~27% fewer tokens than JSON. Drop it for JSON output; agents using `@gortex/wire` or the Go `github.com/gortexhq/gcx-go` package decode either._
