---
name: gortex-net-10-dirs
description: "Work in the net +10 dirs area — 476 symbols across 62 files (53% cohesion)"
---

# net +10 dirs

476 symbols | 62 files | 53% cohesion

## When to Use

Use this skill when working on files in:
- `core/src/active_checks.rs`
- `core/src/bcheck/mod.rs`
- `core/src/bcheck/scan.rs`
- `core/src/history.rs`
- `core/src/net/cookie_jar_tests.rs`
- `core/src/net/engine.rs`
- `core/src/net/hist.rs`
- `core/src/net/intercept.rs`
- `core/src/net/intercept_all_tests.rs`
- `core/src/net/scanner_io.rs`
- `core/src/net/session.rs`
- `core/src/net/session_rule_tests.rs`
- `core/src/net/shared.rs`
- `core/src/net/tests.rs`
- `core/src/net/tls_client.rs`
- `core/src/net/tool_state.rs`
- `core/src/net/types.rs`
- `core/src/net/ws.rs`
- `core/src/repeater_run.rs`
- `core/src/scan/checks_traversal.rs`
- `core/src/scan/detect_misc.rs`
- `core/src/scan/engine.rs`
- `core/src/scan/hooks.rs`
- `core/src/scan/passive_entry.rs`
- `core/src/scan/request_builders.rs`
- `core/src/scan/tests.rs`
- `core/src/scan_checks/cache_checks.rs`
- `core/src/scan_checks/collaborator_everywhere.rs`
- `core/src/scan_checks/context.rs`
- `core/src/scan_checks/dom.rs`
- `core/src/scan_checks/graphql.rs`
- `core/src/scan_checks/graphql_tests.rs`
- `core/src/scan_checks/host_response.rs`
- `core/src/scan_checks/interface.rs`
- `core/src/scan_checks/request_checks.rs`
- `core/src/scan_checks/stored_input.rs`
- `core/src/scan_checks/tests.rs`
- `core/src/scan_config.rs`
- `core/src/stored.rs`
- `core/src/tls_cert.rs`
- `core/tests/session_contracts.rs`
- `src/bin/webprobe-headless.rs`
- `src/ext_menu.rs`
- `src/intruder_ui.rs`
- `src/main.rs`
- `src/repeater_groups.rs`
- `src/repeater_ops.rs`
- `src/settings_dialog.rs`
- `src/sitemap_compare_ui.rs`
- `src/tools.rs`
- `src/ui/actions.rs`
- `src/ui/history.rs`
- `src/ui/proxy.rs`
- `src/ui/repeater.rs`
- `src/ui/tests.rs`
- `src/ui/views.rs`
- `support/src/dedup.rs`
- `support/src/hist.rs`
- `support/src/sync.rs`
- `support/src/tls.rs`
- `support/src/variations.rs`
- `support/tests/hardening.rs`

## Key Files

| File | Symbols |
|------|---------|
| `core/src/active_checks.rs` | os_cmd_payloads, speed, os_cmd_payloads_follow_zc99, domain_for |
| `core/src/bcheck/mod.rs` | drop |
| `core/src/bcheck/scan.rs` | scan_with_bchecks, shared, to_scan_issue, bcheck_passive_issues, reset_scan_state, ... |
| `core/src/history.rs` | snapshot |
| `core/src/net/cookie_jar_tests.rs` | proxied_responses_feed_the_jar_unless_proxy_monitoring_is_off |
| `core/src/net/engine.rs` | url, host, head, report_stream_skips, st, ... |
| `core/src/net/hist.rs` | authority, split_h_p, fallback |
| `core/src/net/intercept.rs` | shared, intercept_release_all, drop |
| `core/src/net/intercept_all_tests.rs` | release_all_forwards_or_drops_every_held_message, passive_audit_runs_for_in_scope_traffic |
| `core/src/net/scanner_io.rs` | host, sink, supported, shared |
| `core/src/net/session.rs` | pending |
| `core/src/net/session_rule_tests.rs` | browser_recovery_waits_for_the_login_and_uses_the_new_cookie, post_request_macros_do_not_change_the_outer_reusable_outcome |
| `core/src/net/shared.rs` | host, upstream_for |
| `core/src/net/tests.rs` | host_matching_exact_and_wildcard, h2_pool_key_covers_route_tls_and_protocol_choice, resolve_ip_uses_cache_and_handles_empty_host |
| `core/src/net/tls_client.rs` | host_pattern, host, capture, pattern, tls_client_config_base, ... |
| `core/src/net/tool_state.rs` | v, T, get_or_insert, insert, T |
| `core/src/net/types.rs` | resolve_ip, request, RepResponseSource, service, host, ... |
| `core/src/net/ws.rs` | tls, handshake, host, port, ws_client_connect, ... |
| `core/src/repeater_run.rs` | new_tab_id |
| `core/src/scan/checks_traversal.rs` | v, os, traversal_speed, configured, ScanSpeed, ... |
| `core/src/scan/detect_misc.rs` | type_id, register_type_checks, check_catalogue, checks_for_issue_type |
| `core/src/scan/engine.rs` | admitted, shared, drop, smtp, shared, ... |
| `core/src/scan/hooks.rs` | name, issue_type_id |
| `core/src/scan/passive_entry.rs` | e, shared, passive_check_live |
| `core/src/scan/request_builders.rs` | config, req_raw, shared, oob_slots, req_raw, ... |
| `core/src/scan/tests.rs` | active_scan_reports_traversal_against_a_vulnerable_server, pct_decode, characterisation_active_scan_issue_list, traversal_tables_match_burp_zscp, live_lab_scan, ... |
| `core/src/scan_checks/cache_checks.rs` | resp, cx, contains, WebCacheDeception, issue, ... |
| `core/src/scan_checks/collaborator_everywhere.rs` | cx, run_request_checks, points, run_point_checks, cx |
| `core/src/scan_checks/context.rs` | port, state, Settings, shared, host_scope, ... |
| `core/src/scan_checks/dom.rs` | dom_cancelled_dispatch_preserves_pollution_and_other_families_without_egress, dom_probe_tokens_are_distinct_and_substituted, id, dom_cancelled_dispatch_preserves_cross_family_cached_findings_without_egress, dom_family_sinks_are_wrapped |
| `core/src/scan_checks/graphql.rs` | backup_names, strip_auth_headers_drops_cookie_authorization_and_x_headers_only, reference, stem, count, ... |
| `core/src/scan_checks/graphql_tests.rs` | backup_names_add_jsp_variants_only_for_jsp_in_any_case, backup_names_cover_the_four_mutation_families, backup_names_without_an_extension_still_mutate_the_stem |
| `core/src/scan_checks/host_response.rs` | b, chunk_extensions, body, strict_chunk_prefix, bytes, ... |
| `core/src/scan_checks/interface.rs` | ip, check_applies, config, check |
| `core/src/scan_checks/request_checks.rs` | TlsAttempt, Done, key, nextjs_or_rsc_baseline, Retry, ... |
| `core/src/scan_checks/stored_input.rs` | shared, run_stored_stage, report, issues |
| `core/src/scan_checks/tests.rs` | r10_graphql_checks_against_a_live_lab, path, collaborator_everywhere_builds_burps_request_set, req_raw, dom_pollution_stored_exclusion_and_combined_budget_against_a_live_lab, ... |
| `core/src/scan_config.rs` | shared_config, ScanConfig, name, id, check_enabled, ... |
| `core/src/stored.rs` | pairs, in_batch |
| `core/src/tls_cert.rs` | capture, severity, leaf_summary, flags |
| `core/tests/session_contracts.rs` | set_cookie_expands_and_trims_while_preserving_equals_in_value, placeholder_reads_the_latest_macro_response_not_a_cached_value, set_header_expands_placeholders_and_preserves_colons_in_value |
| `src/bin/webprobe-headless.rs` | shared, apply_scan_configs, configs |
| `src/ext_menu.rs` | work, target, submenu, items, request, ... |
| `src/intruder_ui.rs` | label, intern |
| `src/main.rs` | SiteCache |
| `src/repeater_groups.rs` | close_group_tabs, group, app |
| `src/repeater_ops.rs` | load_redirect, Always, app, st, send_ws_to_repeater, ... |
| `src/settings_dialog.rs` | scan_configuration, app, ui |
| `src/sitemap_compare_ui.rs` | path, project_site_map |
| `src/tools.rs` | data, drop, data, content, apply_project, ... |
| `src/ui/actions.rs` | e, app, repeater_tab_to_new_tab, request_for_tools, r, ... |
| `src/ui/history.rs` | csrf_poc_html, e, from, keep, history_new_rows, ... |
| `src/ui/proxy.rs` | frac, ui, id, y, x, ... |
| `src/ui/repeater.rs` | app, req, repeater, repeater_send, ui, ... |
| `src/ui/tests.rs` | sh, logger_tool_row_sends_to_organizer_repeater_intruder, run, install_probe_header, mode, ... |
| `src/ui/views.rs` | app, dot, icon, rail_row, name, ... |
| `support/src/dedup.rs` | source_value, sink_value, reset_dom, page_url, sink, ... |
| `support/src/hist.rs` | path, audited, id, params, req_raw, ... |
| `support/src/sync.rs` | into_inner, lock, a_panic_while_holding_the_lock_does_not_poison_it |
| `support/src/tls.rs` | ca_fingerprint, common_name, client_certificate |
| `support/src/variations.rs` | v, from_u8 |
| `support/tests/hardening.rs` | hardening_repeated_poison_recovery_keeps_mutations_visible, hardening_default_and_into_inner_keep_non_copy_values, hardening_into_inner_recovers_owned_value_after_poison |

## Entry Points

- `core/src/scan_checks/tests.rs::dom_pollution_stored_exclusion_and_combined_budget_against_a_live_lab`
- `core/src/scan/tests.rs::characterisation_active_scan_issue_list`
- `core/src/scan/tests.rs::active_scan_finds_stored_xss_and_cookie_xss_on_a_local_server`
- `core/src/scan_checks/tests.rs::host_probe_claim_is_released_when_the_probe_transport_fails`
- `core/src/scan/tests.rs::live_smtp_injection_end_to_end`

## Connected Communities

- **net +7 dirs** (118 cross-edges)
- **src +6 dirs** (112 cross-edges)
- **core/src +4 dirs · filter** (29 cross-edges)
- **scan +7 dirs** (28 cross-edges)
- **scan_checks +4 dirs** (28 cross-edges)
- **core/src +5 dirs · any** (27 cross-edges)
- **core/src +1 dirs · lab_scan** (22 cross-edges)
- **net +3 dirs · log** (15 cross-edges)
- **core/src +5 dirs · lock** (13 cross-edges)
- **core/src +3 dirs · get_request** (13 cross-edges)
- **net +5 dirs · get_header** (11 cross-edges)
- **support/src · new_collection_is_named_and_not…** (10 cross-edges)
- **core/src +4 dirs · Interaction** (9 cross-edges)
- **scan +1 dirs · split** (9 cross-edges)
- **core/src +2 dirs · admission_overlap_rejection_sta…** (7 cross-edges)
- **scan · has** (6 cross-edges)
- **core/src +2 dirs · AttackType** (5 cross-edges)
- **core/src +4 dirs · push** (5 cross-edges)
- **tests · rule** (5 cross-edges)
- **core/src +3 dirs · len** (5 cross-edges)
- **core/src +2 dirs · WsEntry** (5 cross-edges)
- **bcheck · http** (4 cross-edges)
- **src +3 dirs** (4 cross-edges)
- **core/src +3 dirs · PayloadSource** (4 cross-edges)
- **ui +1 dirs** (4 cross-edges)
- **net +1 dirs** (4 cross-edges)
- **bcheck +3 dirs** (4 cross-edges)
- **core/src +2 dirs · generate_payload** (4 cross-edges)
- **core/src +1 dirs · tokens_pair_once_and_never_with…** (3 cross-edges)
- **core/src +4 dirs · IpKind** (3 cross-edges)
- **net · pattern_matches** (3 cross-edges)
- **core/src +1 dirs · register_with** (3 cross-edges)
- **scan_checks · everywhere_probes** (3 cross-edges)
- **core/src +2 dirs · new** (2 cross-edges)
- **core/src +1 dirs · split** (2 cross-edges)
- **net · budgeted_h1_expected_marker_bot…** (2 cross-edges)
- **scan_checks +2 dirs** (2 cross-edges)
- **core/src · set_cookie** (2 cross-edges)
- **core/src +7 dirs** (2 cross-edges)
- **support/src · client_auth_config** (2 cross-edges)
- **core/src · groups_gather_their_tabs_and_va…** (2 cross-edges)
- **bcheck · parse** (2 cross-edges)
- **scan_checks +1 dirs** (2 cross-edges)
- **core/src +2 dirs · ex** (2 cross-edges)
- **core/src · enter** (2 cross-edges)
- **scan_checks · with_query_param** (2 cross-edges)
- **src +2 dirs** (2 cross-edges)
- **src +4 dirs** (2 cross-edges)
- **core/src · spawn** (1 cross-edges)
- **support/src +2 dirs** (1 cross-edges)
- **core/src +1 dirs · open** (1 cross-edges)
- **net · listener_validation** (1 cross-edges)
- **scan +1 dirs · crawl_and_audit** (1 cross-edges)
- **core/src +2 dirs · join** (1 cross-edges)
- **core/src +3 dirs · tasks_run_in_order_and_can_be_p…** (1 cross-edges)
- **bcheck · run_bcheck_checks** (1 cross-edges)
- **core/src +2 dirs · load** (1 cross-edges)
- **scan · smtp_payload** (1 cross-edges)
- **src · http2_choice** (1 cross-edges)
- **core/src +1 dirs · ws_server** (1 cross-edges)
- **core/src · DnsCapture** (1 cross-edges)
- **core/src +1 dirs · reserve** (1 cross-edges)
- **support/src · digest_hex** (1 cross-edges)
- **core/src +2 dirs · guestbook_entry** (1 cross-edges)
- **core/src · ScanRun** (1 cross-edges)
- **net · send_tls_inner** (1 cross-edges)
- **scan · sql_boolean_payloads_match_burp…** (1 cross-edges)
- **src · item** (1 cross-edges)
- **core/src +4 dirs · hostile_frames_close_the_connec…** (1 cross-edges)
- **net +3 dirs · take_opt** (1 cross-edges)
- **net · derive_history_fields** (1 cross-edges)
- **src · c** (1 cross-edges)
- **core/src · ProjectScanner** (1 cross-edges)
- **bcheck · eval_expr** (1 cross-edges)

## How to Explore

```
analyze(operation:"communities", id:"community-277")
explore(operation:"context", task:"understand net +10 dirs", format:"gcx")
relations(operation:"usages", target:{symbol:"core/src/scan_checks/tests.rs::dom_pollution_stored_exclusion_and_combined_budget_against_a_live_lab"}, format:"gcx")
```

_`format: "gcx"` returns the [GCX1 compact wire format](../../docs/wire-format.md) — round-trippable, ~27% fewer tokens than JSON. Drop it for JSON output; agents using `@gortex/wire` or the Go `github.com/gortexhq/gcx-go` package decode either._
