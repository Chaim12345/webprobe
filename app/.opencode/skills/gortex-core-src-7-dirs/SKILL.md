---
name: gortex-core-src-7-dirs
description: "Work in the core/src +7 dirs area — 989 symbols across 68 files (67% cohesion)"
---

# core/src +7 dirs

989 symbols | 68 files | 67% cohesion

## When to Use

Use this skill when working on files in:
- `core/src/ai.rs`
- `core/src/bambda.rs`
- `core/src/bambda_library.rs`
- `core/src/bcheck/mod.rs`
- `core/src/bcheck/runner.rs`
- `core/src/collaborator.rs`
- `core/src/crawl.rs`
- `core/src/ext_host.rs`
- `core/src/ext_store.rs`
- `core/src/framing_keepalive_tests.rs`
- `core/src/headless.rs`
- `core/src/host_probe_state.rs`
- `core/src/insertion.rs`
- `core/src/intruder.rs`
- `core/src/intruder_run.rs`
- `core/src/jwt_tests.rs`
- `core/src/net/scanner_io.rs`
- `core/src/net/session.rs`
- `core/src/net/shared.rs`
- `core/src/net/tool_log.rs`
- `core/src/net/types.rs`
- `core/src/oob.rs`
- `core/src/passive_state.rs`
- `core/src/project.rs`
- `core/src/project_files.rs`
- `core/src/rest_api.rs`
- `core/src/scan/engine.rs`
- `core/src/scan_config.rs`
- `core/src/scan_library.rs`
- `core/src/send_group.rs`
- `core/src/sitemap_compare.rs`
- `core/src/strict_chunked.rs`
- `core/src/strict_request.rs`
- `core/src/upstream.rs`
- `core/src/url_payloads.rs`
- `core/src/ws_repeater.rs`
- `report/src/report.rs`
- `src/analysis_ui.rs`
- `src/bin/webprobe-headless.rs`
- `src/discovery.rs`
- `src/engagement.rs`
- `src/ext_menu.rs`
- `src/gl_env.rs`
- `src/menus.rs`
- `src/msgpane.rs`
- `src/project_start.rs`
- `src/recovery.rs`
- `src/repeater_ops.rs`
- `src/report.rs`
- `src/scan_library_ui.rs`
- `src/settings_dialog.rs`
- `src/shortcuts.rs`
- `src/site_map.rs`
- `src/sitemap_compare_ui.rs`
- `src/theme.rs`
- `src/tools.rs`
- `support/src/analysis.rs`
- `support/src/compare.rs`
- `support/src/dedup.rs`
- `support/src/ext.rs`
- `support/src/hash_list.rs`
- `support/src/insertion.rs`
- `support/src/intercept_rules.rs`
- `support/src/notice.rs`
- `support/src/organizer.rs`
- `support/src/paths.rs`
- `support/src/seq_bits.rs`
- `support/src/streaming.rs`

## Key Files

| File | Symbols |
|------|---------|
| `core/src/ai.rs` | role, Eq, Debug, ChatMsg, Clone, ... |
| `core/src/bambda.rs` | Serialize, Exchange, secure, Deserialize, id, ... |
| `core/src/bambda_library.rs` | ViewFilter, id, Location, Default, new, ... |
| `core/src/bcheck/mod.rs` | VarDecl, severity, line, description, IssueFields, ... |
| `core/src/bcheck/runner.rs` | severity, detail, remediation, confidence, Issue, ... |
| `core/src/collaborator.rs` | retention_secs |
| `core/src/crawl.rs` | opts, kind, index, value, method, ... |
| `core/src/ext_host.rs` | binary, payload, stage, ws_message, to_server, ... |
| `core/src/ext_store.rs` | name, kind, description, CatalogueEntry, command, ... |
| `core/src/framing_keepalive_tests.rs` | connect_head_and_tunnel_bytes_are_not_framed_as_a_body, request_reader_chunked_with_trailing_pipelined_bytes_keeps_them |
| `core/src/headless.rs` | elapsed, peak_rss_kb, RunStats |
| `core/src/host_probe_state.rs` | batch, lease_overflow, 1, active, 0, ... |
| `core/src/insertion.rs` | Multipart, None, 0, Xml, Form, ... |
| `core/src/intruder.rs` | order_step, Keep, Rebuild, Append, old, ... |
| `core/src/intruder_run.rs` | default, pause_ms, exclude_headers, retries, default, ... |
| `core/src/jwt_tests.rs` | AcceptsNone, Unused, IgnoresSignature, Proper, App |
| `core/src/net/scanner_io.rs` | ExchangeStatus, Complete, Incomplete, ExpectedScanner |
| `core/src/net/session.rs` | RecoveryState, host, pending, RecoveryRequest, rule, ... |
| `core/src/net/shared.rs` | push_history, e |
| `core/src/net/tool_log.rs` | tool, port, ToolExchange, request, ts, ... |
| `core/src/net/types.rs` | edited, Request, https, status_not, content_type_on, ... |
| `core/src/oob.rs` | id, Pending, kind, issue, delivery |
| `core/src/passive_state.rs` | value, request, Submitted |
| `core/src/project.rs` | kind, result_line, interactions, enabled, timestamp, ... |
| `core/src/project_files.rs` | Summary, bytes, repeater_tabs, history, issues, ... |
| `core/src/rest_api.rs` | HistoryFull, TaskAdmissionError, ScanAlreadyRunning |
| `core/src/scan/engine.rs` | BatchOutcome, Incomplete, PendingFinalization |
| `core/src/scan_config.rs` | max_minutes, max_requests, max_depth, engine, ProjectLibraryConfig, ... |
| `core/src/scan_library.rs` | LoadReport, Kind, accuracy, Bool, Applied, ... |
| `core/src/send_group.rs` | SingleConnection, label, Parallel, GroupMode, Separate |
| `core/src/sitemap_compare.rs` | ignore, names_only, ParamMatch |
| `core/src/strict_chunked.rs` | total, StrictChunkCursor, cur, pos |
| `core/src/strict_request.rs` | HeadTooLarge, ObsFold, AmbiguousFraming, BareLineEnding, RequestFramingError, ... |
| `core/src/upstream.rs` | enabled, UpstreamRule, destination, config |
| `core/src/url_payloads.rs` | sep, path, userinfo, UrlParts, scheme, ... |
| `core/src/ws_repeater.rs` | to_server, WsRepMessage, sent, payload, ts, ... |
| `report/src/report.rs` | ReportFormat, type_index, redirected, background, Html, ... |
| `src/analysis_ui.rs` | report |
| `src/bin/webprobe-headless.rs` | BurpFlags, unpause_spider_and_scanner, user_config_files, shared, config_files, ... |
| `src/discovery.rs` | is_dir, CaseMode, length, default, case, ... |
| `src/engagement.rs` | State, sel, log_export_path, title, discovery, ... |
| `src/ext_menu.rs` | Slot |
| `src/gl_env.rs` | unset, set, Plan |
| `src/menus.rs` | IntruderPrefs, append, new_tab |
| `src/msgpane.rs` | edit, open, InspectorState |
| `src/project_start.rs` | at_start, checked, Chooser, path, open |
| `src/recovery.rs` | Prompt, project, previous |
| `src/repeater_ops.rs` | Left, Others, project_file_keeps_tab_order_names_and_contents, This, CloseWhich, ... |
| `src/report.rs` | ids, fmt, issue_ids, path, path, ... |
| `src/scan_library_ui.rs` | app, project_entries |
| `src/settings_dialog.rs` | app, snapshot |
| `src/shortcuts.rs` | hotkeys, Saved, EditorNative, Wired, Support, ... |
| `src/site_map.rs` | hide_unrequested, SiteFilter, in_scope_only, text |
| `src/sitemap_compare_ui.rs` | Branch, Items, Current, Project, InScope, ... |
| `src/theme.rs` | current_line, EditorColours, Compact, header_value, header_name, ... |
| `src/tools.rs` | kind, summaries, old_shared_counter_project_loads_with_per_list_counters, project_snapshot, sources, ... |
| `support/src/analysis.rs` | total, min, p_value, sample_count, record_id, ... |
| `support/src/compare.rs` | Del, right, differences, Same, Op, ... |
| `support/src/dedup.rs` | diagnostic, hits, reflected, cancelled, stored, ... |
| `support/src/ext.rs` | name, ws_message, ExtIssue, generators, target, ... |
| `support/src/hash_list.rs` | alg, label, HashSpec |
| `support/src/insertion.rs` | 0, Is, 0, RuleMatch, Contains |
| `support/src/intercept_rules.rs` | negate, extension, InterceptRule, operator, InScope, ... |
| `support/src/notice.rs` | Success, Level, Error, Warn, Info |
| `support/src/organizer.rs` | Collection, name, description, id |
| `support/src/paths.rs` | Dir, BurpResources, Jar, 0, 0 |
| `support/src/seq_bits.rs` | poker, long_runs, monobit, runs, position, ... |
| `support/src/streaming.rs` | store, Buffered, head, decide, strip_chunked, ... |

## Connected Communities

- **net +10 dirs** (28 cross-edges)
- **src +6 dirs** (24 cross-edges)
- **core/src +4 dirs · push** (12 cross-edges)
- **core/src +3 dirs · get_request** (9 cross-edges)
- **core/src +5 dirs · lock** (7 cross-edges)
- **core/src +2 dirs · join** (6 cross-edges)
- **core/src +5 dirs · any** (4 cross-edges)
- **net +7 dirs** (4 cross-edges)
- **core/src +4 dirs · filter** (3 cross-edges)
- **support/src +2 dirs** (3 cross-edges)
- **core/src · version_order_follows_burp** (2 cross-edges)
- **core/src · ProjectScanner** (2 cross-edges)
- **core/src +2 dirs · handle_stream_frame** (2 cross-edges)
- **core/src · HistoryIn** (1 cross-edges)
- **core/src · ok** (1 cross-edges)
- **core/src +1 dirs · parse** (1 cross-edges)
- **bcheck +3 dirs** (1 cross-edges)
- **scan_checks +4 dirs** (1 cross-edges)
- **core/src +2 dirs · AttackType** (1 cross-edges)
- **support/src · rows_combine_top_to_bottom_with…** (1 cross-edges)
- **core/src +3 dirs · len** (1 cross-edges)
- **core/src · groups_gather_their_tabs_and_va…** (1 cross-edges)
- **scan +7 dirs** (1 cross-edges)
- **net · derive_history_fields** (1 cross-edges)
- **core/src +1 dirs · open** (1 cross-edges)
- **support/src · incomplete_gamma_matches_known_…** (1 cross-edges)
- **core/src +4 dirs · Interaction** (1 cross-edges)
- **core/src +4 dirs · hostile_frames_close_the_connec…** (1 cross-edges)
- **core/src +1 dirs · new** (1 cross-edges)

## How to Explore

```
analyze(operation:"communities", id:"community-234")
explore(operation:"context", task:"understand core/src +7 dirs", format:"gcx")
```

_`format: "gcx"` returns the [GCX1 compact wire format](../../docs/wire-format.md) — round-trippable, ~27% fewer tokens than JSON. Drop it for JSON output; agents using `@gortex/wire` or the Go `github.com/gortexhq/gcx-go` package decode either._
