---
name: gortex-core-src-4-dirs-push
description: "Work in the core/src +4 dirs · push area — 624 symbols across 38 files (64% cohesion)"
---

# core/src +4 dirs · push

624 symbols | 38 files | 64% cohesion

## When to Use

Use this skill when working on files in:
- `core/src/active_checks.rs`
- `core/src/burp_checks.rs`
- `core/src/burp_config.rs`
- `core/src/codec.rs`
- `core/src/collaborator.rs`
- `core/src/crawl.rs`
- `core/src/csp.rs`
- `core/src/ext_host.rs`
- `core/src/ext_store.rs`
- `core/src/h2.rs`
- `core/src/h2_coverage_tests.rs`
- `core/src/h2_group.rs`
- `core/src/h2_server.rs`
- `core/src/headless.rs`
- `core/src/history.rs`
- `core/src/inspector.rs`
- `core/src/intruder.rs`
- `core/src/intruder_run.rs`
- `core/src/intruder_run_edge_tests.rs`
- `core/src/macros.rs`
- `core/src/passive_checks.rs`
- `core/src/passive_pack.rs`
- `core/src/project.rs`
- `core/src/retirejs.rs`
- `core/src/scan/hooks.rs`
- `core/src/scan/passive_library.rs`
- `core/src/scan/tests.rs`
- `core/src/scan_checks/dom.rs`
- `core/src/scan_library.rs`
- `core/src/send_group.rs`
- `core/src/sitemap_compare.rs`
- `core/src/stored.rs`
- `core/src/tls_cert.rs`
- `core/src/upstream.rs`
- `src/bin/webprobe-headless.rs`
- `support/src/ext.rs`
- `support/src/issues.rs`
- `support/src/util.rs`

## Key Files

| File | Symbols |
|------|---------|
| `core/src/active_checks.rs` | contains, hay, needle |
| `core/src/burp_checks.rs` | token, openapi_passive, trace_probe_and_detection_follow_zs6x, resp, path, ... |
| `core/src/burp_config.rs` | obj, ProxyListener, notes, import_ignores_unknown_and_scan_config_sections, key, ... |
| `core/src/codec.rs` | normalize_rewrites_chunked_and_encoding |
| `core/src/collaborator.rs` | query, build_dns_response |
| `core/src/crawl.rs` | resp, static_reference_corpus, body, e, o, ... |
| `core/src/csp.rs` | unsafe_kw, values, run_malformed, cx, cx, ... |
| `core/src/ext_host.rs` | stage2_http_handler_edits_annotates_and_sends |
| `core/src/ext_store.rs` | command_lines_split_like_a_shell, words, line, relative_script_paths_are_made_absolute, split_command, ... |
| `core/src/h2.rs` | base64url_matches_rfc7540_example, retryable, headers, encode_headers, check_burst_window, ... |
| `core/src/h2_coverage_tests.rs` | base64url_handles_short_tails_and_url_safe_alphabet |
| `core/src/h2_group.rs` | shared, run_parallel_single_packet, items, cancel, on_result |
| `core/src/h2_server.rs` | out, prefix, int, flags, v |
| `core/src/headless.rs` | js_crawl, last_run, shared, engine, start_url, ... |
| `core/src/history.rs` | e, push |
| `core/src/inspector.rs` | body_edits_restamp_content_length, sections, resp, decode_pairs, section, ... |
| `core/src/intruder.rs` | max_bytes, days, format_number, hex_permute, parse_markers, ... |
| `core/src/intruder_run.rs` | matches, error, col, row, unescape_expression, ... |
| `core/src/intruder_run_edge_tests.rs` | csv_field_quotes_only_when_needed, results_csv_with_sets_and_grep_columns_matches_header_width, sort_order_is_stable_for_ties_and_handles_missing_columns, grep_match_flags_without_items_or_with_empty_item, unescape_expression_handles_known_and_unknown_escapes |
| `core/src/macros.rs` | derive, text, https, parse, normalise, ... |
| `core/src/passive_checks.rs` | password_get, password, v, req, v, ... |
| `core/src/passive_pack.rs` | tag_end, cx, Url, out, name, ... |
| `core/src/project.rs` | to_issue |
| `core/src/retirejs.rs` | cx, repo, run, v, run_with, ... |
| `core/src/scan/hooks.rs` | passive_check_live, add_issues, shared, issues, path, ... |
| `core/src/scan/passive_library.rs` | id, CheckDef, confidence, name, sev |
| `core/src/scan/tests.rs` | crawl_links_resolve_same_origin_paths |
| `core/src/scan_checks/dom.rs` | run, issue, cx |
| `core/src/scan_library.rs` | out, setting_paths, prefix, configs, leaf_paths, ... |
| `core/src/send_group.rs` | order, groups, gather, group |
| `core/src/sitemap_compare.rs` | resp, resp, is_text, normalise, o |
| `core/src/stored.rs` | find_tokens_is_one_pass_over_large_bodies |
| `core/src/tls_cert.rs` | classify, host, pattern, Expired, capture, ... |
| `core/src/upstream.rs` | connect_tls_target, stream, cap, http_proxy_connect_tunnel_sends_connect_with_auth, config, ... |
| `src/bin/webprobe-headless.rs` | load_burp_configs, flags |
| `support/src/ext.rs` | scan_passive, _msg |
| `support/src/issues.rs` | id, ScanIssue, path, sev, ts, ... |
| `support/src/util.rs` | s, html_encode, s, html_decode |

## Entry Points

- `core/src/headless.rs::headless_engine_comparison`

## Connected Communities

- **core/src +3 dirs · len** (50 cross-edges)
- **core/src · find** (28 cross-edges)
- **core/src +1 dirs · split** (27 cross-edges)
- **core/src +5 dirs · any** (24 cross-edges)
- **core/src +4 dirs · filter** (23 cross-edges)
- **core/src +2 dirs · join** (18 cross-edges)
- **core/src +3 dirs · PayloadSource** (14 cross-edges)
- **core/src +5 dirs · lock** (14 cross-edges)
- **net +5 dirs · get_header** (10 cross-edges)
- **core/src +3 dirs · get_request** (9 cross-edges)
- **net +7 dirs** (9 cross-edges)
- **core/src +2 dirs · handle_stream_frame** (9 cross-edges)
- **scan_checks +4 dirs** (9 cross-edges)
- **support/src +2 dirs** (7 cross-edges)
- **net +10 dirs** (6 cross-edges)
- **core/src +4 dirs · hostile_frames_close_the_connec…** (5 cross-edges)
- **core/src +1 dirs · run_sequence** (5 cross-edges)
- **core/src · parsed** (5 cross-edges)
- **core/src +4 dirs · IpKind** (4 cross-edges)
- **core/src · ok** (4 cross-edges)
- **core/src · remembers_submitted_passwords_p…** (3 cross-edges)
- **core/src +1 dirs · parse** (3 cross-edges)
- **net · derive_history_fields** (3 cross-edges)
- **core/src +2 dirs · Repository** (2 cross-edges)
- **core/src +1 dirs · hmac_for** (2 cross-edges)
- **core/src · openapi_detection** (2 cross-edges)
- **core/src · browser_crawl** (2 cross-edges)
- **core/src +2 dirs · ex** (2 cross-edges)
- **core/src +2 dirs · new** (1 cross-edges)
- **scan +7 dirs** (1 cross-edges)
- **src +6 dirs** (1 cross-edges)
- **support/src · load_or_create** (1 cross-edges)
- **core/src +1 dirs · open** (1 cross-edges)
- **net +5 dirs · ProxyHooks** (1 cross-edges)
- **core/src · set_cookie** (1 cross-edges)
- **support/src +1 dirs · Body** (1 cross-edges)
- **core/src +1 dirs · filter_unsupported_selection** (1 cross-edges)
- **core/src +2 dirs · AttackType** (1 cross-edges)
- **core/src · Extractor** (1 cross-edges)
- **core/src · err** (1 cross-edges)
- **core/src +2 dirs · load** (1 cross-edges)
- **core/src · seen** (1 cross-edges)
- **core/src · extract_value** (1 cross-edges)

## How to Explore

```
analyze(operation:"communities", id:"community-49")
explore(operation:"context", task:"understand core/src +4 dirs · push", format:"gcx")
relations(operation:"usages", target:{symbol:"core/src/headless.rs::headless_engine_comparison"}, format:"gcx")
```

_`format: "gcx"` returns the [GCX1 compact wire format](../../docs/wire-format.md) — round-trippable, ~27% fewer tokens than JSON. Drop it for JSON output; agents using `@gortex/wire` or the Go `github.com/gortexhq/gcx-go` package decode either._
