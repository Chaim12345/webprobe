---
name: gortex-src-6-dirs
description: "Work in the src +6 dirs area — 1559 symbols across 71 files (82% cohesion)"
---

# src +6 dirs

1559 symbols | 71 files | 82% cohesion

## When to Use

Use this skill when working on files in:
- `core/src/ai.rs`
- `core/src/bambda.rs`
- `core/src/bambda_library.rs`
- `core/src/bcheck/exec.rs`
- `core/src/burp_checks.rs`
- `core/src/collaborator.rs`
- `core/src/ext_host.rs`
- `core/src/ext_store.rs`
- `core/src/h2.rs`
- `core/src/history.rs`
- `core/src/inspector.rs`
- `core/src/net/engine.rs`
- `core/src/net/session.rs`
- `core/src/net/shared.rs`
- `core/src/net/upstream_conn.rs`
- `core/src/scan_library.rs`
- `core/src/scan_lifecycle.rs`
- `core/src/send_group.rs`
- `core/src/upstream.rs`
- `core/src/ws_repeater.rs`
- `core/src/ws_rules.rs`
- `report/src/report.rs`
- `src/analysis_ui.rs`
- `src/bambda_ui.rs`
- `src/collaborator_ui.rs`
- `src/discovery.rs`
- `src/engagement.rs`
- `src/ext_menu.rs`
- `src/feedback.rs`
- `src/gl_env.rs`
- `src/history_filter.rs`
- `src/intruder_ui.rs`
- `src/issue_view.rs`
- `src/main.rs`
- `src/menus.rs`
- `src/msgpane.rs`
- `src/onboarding.rs`
- `src/project_start.rs`
- `src/proxy_settings.rs`
- `src/recovery.rs`
- `src/repeater_groups.rs`
- `src/repeater_ops.rs`
- `src/report.rs`
- `src/rules_ui.rs`
- `src/scan_library_ui.rs`
- `src/settings_dialog.rs`
- `src/shortcuts.rs`
- `src/site_map.rs`
- `src/sitemap_compare_ui.rs`
- `src/table.rs`
- `src/theme.rs`
- `src/tools.rs`
- `src/ui/actions.rs`
- `src/ui/decoder.rs`
- `src/ui/history.rs`
- `src/ui/intruder_tab.rs`
- `src/ui/mod.rs`
- `src/ui/proxy.rs`
- `src/ui/scanner.rs`
- `src/ui/target.rs`
- `src/ui/views.rs`
- `src/ui/widgets.rs`
- `src/ui/windows.rs`
- `support/src/analysis.rs`
- `support/src/body.rs`
- `support/src/diagnostics.rs`
- `support/src/ext.rs`
- `support/src/intercept_rules.rs`
- `support/src/notice.rs`
- `support/src/tasks.rs`
- `support/src/util.rs`

## Key Files

| File | Symbols |
|------|---------|
| `core/src/ai.rs` | configured |
| `core/src/bambda.rs` | Limit, serializer, Timeout, serialize_id, S, ... |
| `core/src/bambda_library.rs` | directory |
| `core/src/bcheck/exec.rs` | collaborator, insertion_point_base_value, Context, vars, exchanges, ... |
| `core/src/burp_checks.rs` | strong |
| `core/src/collaborator.rs` | background_registration_reports_failure_without_blocking, poll_now, remote_server, is_registering, payloads, ... |
| `core/src/ext_host.rs` | f, with_host, shared, R, as_any_mut |
| `core/src/ext_store.rs` | start_in_background, program, dir, dir, done, ... |
| `core/src/h2.rs` | Frame, payload, flags, stream, ty |
| `core/src/history.rs` | keep, retain |
| `core/src/inspector.rs` | can_add_remove |
| `core/src/net/engine.rs` | shared, listener_specs |
| `core/src/net/session.rs` | answer, ok |
| `core/src/net/shared.rs` | count_waiting |
| `core/src/net/upstream_conn.rs` | port, bind, http2, ListenerSpec |
| `core/src/scan_library.rs` | functions, tree, built_in, LibraryConfig, name |
| `core/src/scan_lifecycle.rs` | Installed, id, _thread_bound, drop |
| `core/src/send_group.rs` | groups, tab, remove_from_group |
| `core/src/upstream.rs` | UpstreamKind, Socks5, Http, None |
| `core/src/ws_repeater.rs` | Connecting, Connected, Closed, WsRepState, can_send_to_client, ... |
| `core/src/ws_rules.rs` | type_label |
| `report/src/report.rs` | rest_api_definitions, discover |
| `src/analysis_ui.rs` | export_path, show_bit_report, key, value, text, ... |
| `src/bambda_ui.rs` | app, ui, ctx, shared, select, ... |
| `src/collaborator_ui.rs` | ui, hint, bound, shared, protocol, ... |
| `src/discovery.rs` | cfg, add_new_to_site_map, app, variants, start_from_ui, ... |
| `src/engagement.rs` | e, app, script_blocks, prefix, origin_of, ... |
| `src/ext_menu.rs` | open_in_editors, shared, key, msg, tool, ... |
| `src/feedback.rs` | push, progress, toasts_expire_after_ttl, total, Toasts, ... |
| `src/gl_env.rs` | apply |
| `src/history_filter.rs` | settings_ui, burp_mime_of, shared, summary, total, ... |
| `src/intruder_ui.rs` | format_choice, t, t, ui, settings_panel, ... |
| `src/issue_view.rs` | app, grouped_list, issues, tab_target, title, ... |
| `src/main.rs` | hist_window_filter, issue_filter, req_pane, csrf_poc, org_search, ... |
| `src/menus.rs` | app, project_window, ctx, ui, off, ... |
| `src/msgpane.rs` | resp, kind, hex_editor, line, id, ... |
| `src/onboarding.rs` | ui, is_real, real_https_count, seeded_rows_do_not_count_as_traffic, panel, ... |
| `src/project_start.rs` | app, new_project, s, ctx, opening_empty_project_clears_previous_logger, ... |
| `src/proxy_settings.rs` | app, app, colour, ui, text, ... |
| `src/recovery.rs` | now, temporary_project_path, dir, backup_and_temporary_paths_never_hit_the_project_file, pid, ... |
| `src/repeater_groups.rs` | groups, ui, cancel, group, app, ... |
| `src/repeater_ops.rs` | process_cookies, origin, url, ActiveScan, after, ... |
| `src/report.rs` | xml, ui, ctx, mode, report_window, ... |
| `src/rules_ui.rs` | request_side, rules_editor, size, grey, text, ... |
| `src/scan_library_ui.rs` | import, current, source, library_page, source, ... |
| `src/settings_dialog.rs` | labels, salt, config, ui, Kind, ... |
| `src/shortcuts.rs` | ctx, format, shortcuts, ctx, ui, ... |
| `src/site_map.rs` | filter_matches_text_and_scope, in_scope, path, keeps, origin |
| `src/sitemap_compare_ui.rs` | ctx, c, source_picker, title, status_colour, ... |
| `src/table.rs` | row_height, R, idx, ui, width, ... |
| `src/theme.rs` | ctx, url_key, chrome_alt, subtle_bg, ink_hint, ... |
| `src/tools.rs` | app, app, app, close_launched_browsers, bcheck_ui_cache_summarizes_valid_and_invalid_sources, ... |
| `src/ui/actions.rs` | app, idx, ui, send_history_to_repeater, history_url, ... |
| `src/ui/decoder.rs` | app, ui, decoder |
| `src/ui/history.rs` | proxy_history, cmd, k, bulk_history_command, time_of_day, ... |
| `src/ui/intruder_tab.rs` | ui, intruder, app |
| `src/ui/mod.rs` | Extensions, Organizer, Decoder, Repeater, Dashboard, ... |
| `src/ui/proxy.rs` | split, proxy_match_replace, ui, proxy, app, ... |
| `src/ui/scanner.rs` | scan_sev_color, facts, ui, scanner, sev, ... |
| `src/ui/target.rs` | ui, ui, discover, target, draw, ... |
| `src/ui/views.rs` | logger_view, ui, app, ui, organizer_modals, ... |
| `src/ui/widgets.rs` | current, sub_tabs, ui, ui, text, ... |
| `src/ui/windows.rs` | Scope, search_window, ctx, Tasks, Network, ... |
| `support/src/analysis.rs` | samples, tool, tokens, analyze_sequence, body, ... |
| `support/src/body.rs` | Target |
| `support/src/diagnostics.rs` | fields, subscriber_receives_codes_levels_and_context_not_traffic, message, Error, Level, ... |
| `support/src/ext.rs` | show_window, origin |
| `support/src/intercept_rules.rs` | relationship, negate |
| `support/src/notice.rs` | take_queued, toast, Waker, text, level, ... |
| `support/src/tasks.rs` | issues_found, kind, name, created, done, ... |
| `support/src/util.rs` | hex_view, limit, data |

## Entry Points

- `src/main.rs::main`
- `src/bambda_ui.rs::show`
- `src/ui/intruder_tab.rs::intruder`

## Connected Communities

- **net +10 dirs** (198 cross-edges)
- **net +7 dirs** (164 cross-edges)
- **scan +7 dirs** (62 cross-edges)
- **core/src +3 dirs · get_request** (50 cross-edges)
- **net +3 dirs · log** (37 cross-edges)
- **core/src +3 dirs · PayloadSource** (35 cross-edges)
- **core/src +5 dirs · lock** (27 cross-edges)
- **core/src +5 dirs · any** (27 cross-edges)
- **core/src +7 dirs** (26 cross-edges)
- **core/src +4 dirs · push** (25 cross-edges)
- **core/src +4 dirs · filter** (24 cross-edges)
- **src +3 dirs** (19 cross-edges)
- **core/src +2 dirs · join** (19 cross-edges)
- **src · c** (17 cross-edges)
- **core/src +2 dirs · AttackType** (15 cross-edges)
- **core/src +2 dirs · Lookup** (14 cross-edges)
- **src +4 dirs** (13 cross-edges)
- **core/src · groups_gather_their_tabs_and_va…** (10 cross-edges)
- **net · pattern_matches** (10 cross-edges)
- **src · matches** (10 cross-edges)
- **src · entry** (10 cross-edges)
- **core/src +2 dirs · ex** (9 cross-edges)
- **core/src +3 dirs · tasks_run_in_order_and_can_be_p…** (9 cross-edges)
- **core/src +4 dirs · hostile_frames_close_the_connec…** (9 cross-edges)
- **core/src +4 dirs · Interaction** (9 cross-edges)
- **support/src +2 dirs** (8 cross-edges)
- **src · multi_select_follows_click_ctrl…** (5 cross-edges)
- **core/src +3 dirs · len** (5 cross-edges)
- **net +5 dirs · get_header** (5 cross-edges)
- **ui** (5 cross-edges)
- **core/src · CollaboratorState** (5 cross-edges)
- **support/src · load_or_create** (5 cross-edges)
- **core/src +2 dirs · generate_payload** (4 cross-edges)
- **core/src +1 dirs · register_with** (4 cross-edges)
- **core/src · recent_list_moves_to_front_dedu…** (4 cross-edges)
- **core/src +2 dirs · load** (4 cross-edges)
- **src · request_cap_and_depth_limit_bou…** (4 cross-edges)
- **report/src +1 dirs** (4 cross-edges)
- **support/src · compare** (3 cross-edges)
- **support/src · new_collection_is_named_and_not…** (3 cross-edges)
- **net +1 dirs** (3 cross-edges)
- **src · image_bodies_are_recognised_and…** (3 cross-edges)
- **core/src +2 dirs · handle_stream_frame** (3 cross-edges)
- **support/src · analyze** (3 cross-edges)
- **src · marker_path** (3 cross-edges)
- **src · item** (3 cross-edges)
- **src · http2_choice** (3 cross-edges)
- **src · IssueAction** (3 cross-edges)
- **core/src · interaction_rows_show_burp_time…** (3 cross-edges)
- **core/src +1 dirs · hmac_for** (2 cross-edges)
- **support/src · payload_list** (2 cross-edges)
- **core/src · ok** (2 cross-edges)
- **net · derive_history_fields** (2 cross-edges)
- **src · frame** (2 cross-edges)
- **core/src +2 dirs · WsEntry** (2 cross-edges)
- **core/src +2 dirs · Repository** (2 cross-edges)
- **support/src +1 dirs · Body** (2 cross-edges)
- **core/src +1 dirs · ws_server** (2 cross-edges)
- **core/src +1 dirs · kill_process_tree** (2 cross-edges)
- **core/src · find** (2 cross-edges)
- **net · listener_validation** (2 cross-edges)
- **core/src · auto_mark** (2 cross-edges)
- **core/src · allowed** (2 cross-edges)
- **src · from_egui** (2 cross-edges)
- **core/src · DnsCapture** (2 cross-edges)
- **core/src +1 dirs · run_sequence** (2 cross-edges)
- **support/src +1 dirs · apply** (2 cross-edges)
- **net +3 dirs · take_opt** (2 cross-edges)
- **core/src +1 dirs · open** (2 cross-edges)
- **src · redirect_detection_needs_3xx_an…** (2 cross-edges)
- **support/src +1 dirs · rule** (2 cross-edges)
- **bcheck +3 dirs** (2 cross-edges)
- **core/src · parsed** (1 cross-edges)
- **core/src +4 dirs · IpKind** (1 cross-edges)
- **src · worst_issue** (1 cross-edges)
- **src · detail_text** (1 cross-edges)
- **report/src · issue** (1 cross-edges)
- **core/src +1 dirs · Installed** (1 cross-edges)
- **support/src · digest_hex** (1 cross-edges)
- **net · send_tls_inner** (1 cross-edges)
- **support/src · search_records** (1 cross-edges)
- **support/src · acquire_browser** (1 cross-edges)
- **src +2 dirs** (1 cross-edges)
- **support/src · csv_field** (1 cross-edges)
- **core/src +2 dirs · new** (1 cross-edges)
- **net · NetError** (1 cross-edges)
- **support/src · html_attributes** (1 cross-edges)
- **core/src · branch_membership_and_option_li…** (1 cross-edges)
- **core/src +1 dirs · pick** (1 cross-edges)
- **scan +1 dirs · split** (1 cross-edges)
- **core/src · set_cookie** (1 cross-edges)
- **core/src +1 dirs · lab_scan** (1 cross-edges)
- **scan +1 dirs · issue_type_id** (1 cross-edges)
- **support/src · rows_combine_top_to_bottom_with…** (1 cross-edges)
- **core/src +1 dirs · xml_report** (1 cross-edges)
- **core/src · complete** (1 cross-edges)
- **core/src +1 dirs · new** (1 cross-edges)
- **src · startup_chooser_allowed** (1 cross-edges)

## How to Explore

```
analyze(operation:"communities", id:"community-205")
explore(operation:"context", task:"understand src +6 dirs", format:"gcx")
relations(operation:"usages", target:{symbol:"src/main.rs::main"}, format:"gcx")
```

_`format: "gcx"` returns the [GCX1 compact wire format](../../docs/wire-format.md) — round-trippable, ~27% fewer tokens than JSON. Drop it for JSON output; agents using `@gortex/wire` or the Go `github.com/gortexhq/gcx-go` package decode either._
