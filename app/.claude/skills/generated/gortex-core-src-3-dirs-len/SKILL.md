---
name: gortex-core-src-3-dirs-len
description: "Work in the core/src +3 dirs · len area — 490 symbols across 39 files (67% cohesion)"
---

# core/src +3 dirs · len

490 symbols | 39 files | 67% cohesion

## When to Use

Use this skill when working on files in:
- `core/src/active_checks.rs`
- `core/src/bambda.rs`
- `core/src/codec.rs`
- `core/src/codec_coverage_tests.rs`
- `core/src/collaborator.rs`
- `core/src/crawl.rs`
- `core/src/csp.rs`
- `core/src/framing_fixtures_tests.rs`
- `core/src/framing_keepalive_tests.rs`
- `core/src/fuzz_tests.rs`
- `core/src/h2.rs`
- `core/src/h2_coverage_tests.rs`
- `core/src/h2_server.rs`
- `core/src/h2_server_tests.rs`
- `core/src/history.rs`
- `core/src/insertion.rs`
- `core/src/interactsh.rs`
- `core/src/intruder.rs`
- `core/src/macros.rs`
- `core/src/net/conn_reuse.rs`
- `core/src/net/scanner_io.rs`
- `core/src/net/tests.rs`
- `core/src/parser_fuzz_tests.rs`
- `core/src/passive_checks.rs`
- `core/src/passive_pack.rs`
- `core/src/repeater_run.rs`
- `core/src/request_reader_tests.rs`
- `core/src/scan_checks/dom.rs`
- `core/src/scan_checks/host_response.rs`
- `core/src/send_group_route_tests.rs`
- `core/src/sitemap_compare.rs`
- `core/src/stored.rs`
- `core/src/strict_chunked_tests.rs`
- `core/src/strict_request_tests.rs`
- `core/src/upstream.rs`
- `core/src/ws_rules.rs`
- `core/src/ws_tests.rs`
- `support/src/io_traits.rs`
- `support/src/util.rs`

## Key Files

| File | Symbols |
|------|---------|
| `core/src/active_checks.rs` | rnd_from, n, alphabet |
| `core/src/bambda.rs` | rows, deadline, rows, ChunkedResults, evaluate_chunked, ... |
| `core/src/codec.rs` | same_with_interrupts, data, response_kind_prefers_chunked_over_length, at, trailers, ... |
| `core/src/codec_coverage_tests.rs` | malformed_chunk_sizes_and_terminators_are_rejected, chunk_cursor_emits_each_chunk_once_at_every_split, normalize_request_leaves_incomplete_and_nonchunked_messages_unchanged, chunked_consumption_stops_before_next_message, response_framing_rejects_duplicate_lengths_as_pool_boundaries, ... |
| `core/src/collaborator.rs` | Incomplete, Malformed, qname, formatter, packet, ... |
| `core/src/crawl.rs` | status, dom_fulfilled_evidence, shared, kind, host, ... |
| `core/src/csp.rs` | java_split, s, sep, java_split_drops_trailing_empties_like_java |
| `core/src/framing_fixtures_tests.rs` | tolerant_path_behaviour_is_pinned, strict_path_behaviour_is_pinned, Case, strict_never_contradicts_a_tolerant_success, cases |
| `core/src/framing_keepalive_tests.rs` | write, tolerant_response_framing_where_strict_will_close, bodyless_statuses_and_head_keep_the_connection_and_leave_next_bytes, step, flush, ... |
| `core/src/fuzz_tests.rs` | seed, seeds, buf, flush, write, ... |
| `core/src/h2.rs` | write, max, b, buf, write, ... |
| `core/src/h2_coverage_tests.rs` | frame_parser_enforces_limit_before_waiting_for_payload, empty_frame_roundtrips_at_zero_payload_limit, raw_request_requires_authority_and_preserves_binary_payload, data_padding_covers_zero_full_and_invalid_lengths, write, ... |
| `core/src/h2_server.rs` | handler, write, serve, buf, S, ... |
| `core/src/h2_server_tests.rs` | release, next, shared, upstream |
| `core/src/history.rs` | is_empty |
| `core/src/insertion.rs` | ct_raw, body, body_kind, alphabet, base64_shape, ... |
| `core/src/interactsh.rs` | route, names, host, read_head, path, ... |
| `core/src/intruder.rs` | lists, usernames, separators, username_emit, username_advance, ... |
| `core/src/macros.rs` | step_text, derive, https, request, recorded_steps_round_trip_through_the_text_form |
| `core/src/net/conn_reuse.rs` | routed, stream, try_h2c_upgrade, S |
| `core/src/net/scanner_io.rs` | method, chunk_end, eof, assess, zero, ... |
| `core/src/net/tests.rs` | chunked_request_is_normalised_for_storage, malformed_messages_do_not_panic |
| `core/src/parser_fuzz_tests.rs` | 0, next, b, normalize_is_idempotent_on_valid_messages, bytes, ... |
| `core/src/passive_checks.rs` | needle, hay, words, cx, hay, ... |
| `core/src/passive_pack.rs` | b, s, n, code_blocks, at, ... |
| `core/src/repeater_run.rs` | generation, write, finish_partial |
| `core/src/request_reader_tests.rs` | FailingWriter, data, step, out, wire, ... |
| `core/src/scan_checks/dom.rs` | response, dom_submission_acknowledged, dom_submission_requires_complete_final_response_head |
| `core/src/scan_checks/host_response.rs` | status, content_type, body, Assessed, method, ... |
| `core/src/send_group_route_tests.rs` | source_tls_proxy_tunnels_then_sends_origin_form, source_socks_route_preserves_remote_target_and_origin_form |
| `core/src/sitemap_compare.rs` | path, origin_form |
| `core/src/stored.rs` | work, bytes, find_tokens_counted |
| `core/src/strict_chunked_tests.rs` | the_decoded_data_matches_the_tolerant_scanner_on_valid_input, random_input_is_bounded_and_consistent_with_the_tolerant_scanner |
| `core/src/strict_request_tests.rs` | tolerant_parser_is_unchanged_for_the_same_inputs, random_heads_never_panic_and_stay_in_bounds |
| `core/src/upstream.rs` | config, absolute_form_request, config, proxy_authorization, ipv6_targets_are_bracketed_for_http_proxies, ... |
| `core/src/ws_rules.rs` | needle, with, replace_bytes, hay |
| `core/src/ws_tests.rs` | both_directions_survive_random_and_mutated_streams |
| `support/src/io_traits.rs` | ms, set_read_timeout_ms, ResponseRead, set_open_ended_timeout |
| `support/src/util.rs` | raw, find_head_end |

## Connected Communities

- **core/src +4 dirs · push** (50 cross-edges)
- **core/src +5 dirs · lock** (17 cross-edges)
- **net +7 dirs** (15 cross-edges)
- **core/src +5 dirs · any** (14 cross-edges)
- **core/src +2 dirs · handle_stream_frame** (13 cross-edges)
- **core/src +3 dirs · PayloadSource** (10 cross-edges)
- **core/src +2 dirs · join** (10 cross-edges)
- **core/src +1 dirs · split** (10 cross-edges)
- **core/src · ok** (8 cross-edges)
- **net +5 dirs · get_header** (8 cross-edges)
- **core/src +4 dirs · hostile_frames_close_the_connec…** (7 cross-edges)
- **support/src +2 dirs** (6 cross-edges)
- **core/src +3 dirs · get_request** (6 cross-edges)
- **core/src · set_cookie** (5 cross-edges)
- **core/src · read_next** (5 cross-edges)
- **core/src · find** (5 cross-edges)
- **core/src +4 dirs · filter** (4 cross-edges)
- **net +10 dirs** (4 cross-edges)
- **core/src +4 dirs · IpKind** (4 cross-edges)
- **core/src +2 dirs · AttackType** (3 cross-edges)
- **net +3 dirs · log** (3 cross-edges)
- **core/src · dom_request_header_fits** (3 cross-edges)
- **bcheck +3 dirs** (3 cross-edges)
- **scan_checks +4 dirs** (2 cross-edges)
- **core/src · browser_crawl** (2 cross-edges)
- **scan_checks +1 dirs** (2 cross-edges)
- **core/src · res** (2 cross-edges)
- **core/src +1 dirs · compile** (2 cross-edges)
- **core/src +1 dirs · run_sequence** (2 cross-edges)
- **core/src · err** (2 cross-edges)
- **core/src · serialized_at** (2 cross-edges)
- **core/src · http_loop** (2 cross-edges)
- **scan · has** (1 cross-edges)
- **core/src · enter** (1 cross-edges)
- **core/src · decode_content** (1 cross-edges)
- **core/src +2 dirs · WsEntry** (1 cross-edges)
- **support/src · rows_combine_top_to_bottom_with…** (1 cross-edges)
- **core/src · parsed** (1 cross-edges)
- **src +6 dirs** (1 cross-edges)
- **core/src +1 dirs · new** (1 cross-edges)
- **core/src · substitute_param** (1 cross-edges)
- **core/src · dns_token** (1 cross-edges)
- **support/src +1 dirs · apply** (1 cross-edges)
- **scan +1 dirs · split** (1 cross-edges)
- **core/src · base64_run** (1 cross-edges)
- **core/src +1 dirs · register_with** (1 cross-edges)

## How to Explore

```
analyze(operation:"communities", id:"community-20")
explore(operation:"context", task:"understand core/src +3 dirs · len", format:"gcx")
```

_`format: "gcx"` returns the [GCX1 compact wire format](../../docs/wire-format.md) — round-trippable, ~27% fewer tokens than JSON. Drop it for JSON output; agents using `@gortex/wire` or the Go `github.com/gortexhq/gcx-go` package decode either._
