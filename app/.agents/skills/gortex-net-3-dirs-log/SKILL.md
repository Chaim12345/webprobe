---
name: gortex-net-3-dirs-log
description: "Work in the net +3 dirs · log area — 345 symbols across 24 files (70% cohesion)"
---

# net +3 dirs · log

345 symbols | 24 files | 70% cohesion

## When to Use

Use this skill when working on files in:
- `core/src/h2_server.rs`
- `core/src/net/engine.rs`
- `core/src/net/hist.rs`
- `core/src/net/hist_tests.rs`
- `core/src/net/http_io.rs`
- `core/src/net/intercept.rs`
- `core/src/net/intercept_all_tests.rs`
- `core/src/net/read_request_tests.rs`
- `core/src/net/scan_hooks.rs`
- `core/src/net/scanner_io.rs`
- `core/src/net/send.rs`
- `core/src/net/session.rs`
- `core/src/net/shared.rs`
- `core/src/net/sni.rs`
- `core/src/net/tests.rs`
- `core/src/net/types.rs`
- `core/src/net/url_helpers.rs`
- `core/src/net/url_scope_tests.rs`
- `core/src/net/ws.rs`
- `core/src/request_reader_tests.rs`
- `src/main.rs`
- `support/src/ext.rs`
- `support/src/io_traits.rs`
- `support/src/rules.rs`

## Key Files

| File | Symbols |
|------|---------|
| `core/src/h2_server.rs` | tx, flush, ResponseWriter, closed, set_nonblocking_io, ... |
| `core/src/net/engine.rs` | pending, S, handle_connect, head, sock, ... |
| `core/src/net/hist.rs` | ann, resp, resp, ann, shared, ... |
| `core/src/net/hist_tests.rs` | record_stores_the_exchange_with_derived_fields_and_increasing_ids, history_host_omits_default_ports |
| `core/src/net/http_io.rs` | Eof, Malformed, Incomplete, 0, guard, ... |
| `core/src/net/intercept.rs` | st, url, host, default_port, shared, ... |
| `core/src/net/intercept_all_tests.rs` | unchanged_binary_messages_forward_exactly |
| `core/src/net/read_request_tests.rs` | read, buf |
| `core/src/net/scan_hooks.rs` | shared, scan_hooks, path, crawl_links, resp, ... |
| `core/src/net/scanner_io.rs` | flush |
| `core/src/net/send.rs` | https, request, port, request_url, host |
| `core/src/net/session.rs` | f, default_port, direction, https, host, ... |
| `core/src/net/shared.rs` | path, method, exts, svc, collect_ext_issues, ... |
| `core/src/net/sni.rs` | tls_sni_lab, SniLog, shared |
| `core/src/net/tests.rs` | read_request_pending_splits_at_exact_boundaries, hardening_host_header_takes_precedence_over_absolute_request_target, record_stamps_diff_count_against_previous_exchange, hardening_host_port_invalid_suffix_is_not_silently_removed |
| `core/src/net/types.rs` | e, diff_attrs |
| `core/src/net/url_helpers.rs` | default_port, default_port, parts, host_of, path_of, ... |
| `core/src/net/url_scope_tests.rs` | req, read_request_consumes_exactly_one_request_and_keeps_the_pipelined_next, split_host_port_uses_the_port_or_the_default, host_of_prefers_the_host_header_then_the_absolute_uri, path_of_converts_absolute_form_to_origin_form, ... |
| `core/src/net/ws.rs` | req_out, host, st, first, host, ... |
| `core/src/request_reader_tests.rs` | a_failed_early_frame_write_aborts_without_retrying_the_frame |
| `src/main.rs` | disable_extensions, load_startup_extensions, enabled_startup_can_load_example_hook, shared, env |
| `support/src/ext.rs` | SidecarOptions, startup, headless, prefs_dir, for_this_session, ... |
| `support/src/io_traits.rs` | peer_closed, pending, inner, peer_closed, set_nonblocking_io, ... |
| `support/src/rules.rs` | rules, bytes, apply_rules |

## Connected Communities

- **net +7 dirs** (47 cross-edges)
- **net +10 dirs** (33 cross-edges)
- **core/src +5 dirs · lock** (17 cross-edges)
- **core/src +3 dirs · len** (10 cross-edges)
- **net +5 dirs · get_header** (9 cross-edges)
- **src +6 dirs** (9 cross-edges)
- **core/src +2 dirs · join** (5 cross-edges)
- **core/src +2 dirs · new** (5 cross-edges)
- **net · pattern_matches** (5 cross-edges)
- **scan +7 dirs** (3 cross-edges)
- **core/src +5 dirs · any** (3 cross-edges)
- **net +5 dirs · ProxyHooks** (3 cross-edges)
- **core/src +4 dirs · hostile_frames_close_the_connec…** (3 cross-edges)
- **net · derive_history_fields** (2 cross-edges)
- **core/src +2 dirs · handle_stream_frame** (2 cross-edges)
- **core/src · set_cookie** (2 cross-edges)
- **support/src · rows_combine_top_to_bottom_with…** (2 cross-edges)
- **support/src +2 dirs** (2 cross-edges)
- **net · send_tls_inner** (2 cross-edges)
- **src +4 dirs** (2 cross-edges)
- **core/src +1 dirs · new** (2 cross-edges)
- **core/src · guard_refuses_only_the_ambiguou…** (2 cross-edges)
- **support/src · load_or_create** (1 cross-edges)
- **core/src +1 dirs · split** (1 cross-edges)
- **core/src +3 dirs · PayloadSource** (1 cross-edges)
- **core/src +4 dirs · filter** (1 cross-edges)
- **core/src +1 dirs · reserve** (1 cross-edges)
- **core/src +1 dirs · intercept_wait** (1 cross-edges)
- **support/src · html_attributes** (1 cross-edges)
- **core/src +3 dirs · get_request** (1 cross-edges)
- **core/src +7 dirs** (1 cross-edges)
- **core/src +4 dirs · push** (1 cross-edges)
- **scan_checks +4 dirs** (1 cross-edges)
- **net · ProxySink** (1 cross-edges)

## How to Explore

```
analyze(operation:"communities", id:"community-71")
explore(operation:"context", task:"understand net +3 dirs · log", format:"gcx")
```

_`format: "gcx"` returns the [GCX1 compact wire format](../../docs/wire-format.md) — round-trippable, ~27% fewer tokens than JSON. Drop it for JSON output; agents using `@gortex/wire` or the Go `github.com/gortexhq/gcx-go` package decode either._
