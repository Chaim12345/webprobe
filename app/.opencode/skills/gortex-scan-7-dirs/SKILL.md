---
name: gortex-scan-7-dirs
description: "Work in the scan +7 dirs area — 154 symbols across 23 files (62% cohesion)"
---

# scan +7 dirs

154 symbols | 23 files | 62% cohesion

## When to Use

Use this skill when working on files in:
- `core/src/bcheck/exec.rs`
- `core/src/bcheck/runner.rs`
- `core/src/bcheck/scan.rs`
- `core/src/net/engine.rs`
- `core/src/scan/checks_csrf.rs`
- `core/src/scan/checks_ldap_xml.rs`
- `core/src/scan/checks_xxe.rs`
- `core/src/scan/detect_misc.rs`
- `core/src/scan/engine.rs`
- `core/src/scan/request_builders.rs`
- `core/src/scan/tests.rs`
- `core/src/scan_checks/dom.rs`
- `core/src/scan_checks/graphql.rs`
- `core/src/scan_checks/point_checks.rs`
- `report/src/report.rs`
- `src/scan_library_ui.rs`
- `src/tools.rs`
- `src/ui/actions.rs`
- `src/ui/tests.rs`
- `support/src/hash_list.rs`
- `support/src/seq_bits.rs`
- `support/src/tls.rs`
- `support/src/xss.rs`

## Key Files

| File | Symbols |
|------|---------|
| `core/src/bcheck/exec.rs` | http_version, headers, raw_request_recomputes_content_length, url, method, ... |
| `core/src/bcheck/runner.rs` | value, value, base, set_query_param, set_header, ... |
| `core/src/bcheck/scan.rs` | https, req, derived_destination |
| `core/src/net/engine.rs` | port, listener_supports_http2, shared |
| `core/src/scan/checks_csrf.rs` | location_path, probe_location, probe_status, is_csrf_hit, path, ... |
| `core/src/scan/checks_ldap_xml.rs` | xml_markers_in, resp, send_base, value, run_xml_injection_check, ... |
| `core/src/scan/checks_xxe.rs` | xml_value_points, from, body, max |
| `core/src/scan/detect_misc.rs` | index, MultipartPart, multipart_boundary, filename, with_multipart_part, ... |
| `core/src/scan/engine.rs` | body, g11_body_context, pos |
| `core/src/scan/request_builders.rs` | body, with_body, req |
| `core/src/scan/tests.rs` | stored_echo_classifies_xss_dom_and_plain_input, redirect_path_comparison_separates_login_bounces, csrf_hit_needs_a_successful_replay, xml_injection_follows_zp7s, reflected_dom_requires_script_data_or_attribute_context |
| `core/src/scan_checks/dom.rs` | dom_sink_sets_match_the_instrumentation |
| `core/src/scan_checks/graphql.rs` | page_title, body, json_node_count_and_page_title_follow_the_equivalence_metric, body, json_node_count |
| `core/src/scan_checks/point_checks.rs` | body, has_tracecontent_span |
| `report/src/report.rs` | xml_without_base64_splits_cdata_and_maps_bytes |
| `src/scan_library_ui.rs` | user, name, status, LibraryState, path, ... |
| `src/tools.rs` | name, tab_name, t, tab_of |
| `src/ui/actions.rs` | links_in_response, e |
| `src/ui/tests.rs` | links_in_response_walks_every_link |
| `support/src/hash_list.rs` | label, by_label |
| `support/src/seq_bits.rs` | rating_uses_burps_thresholds |
| `support/src/tls.rs` | der_of, input |
| `support/src/xss.rs` | pos, gt, body, from, html, ... |

## Connected Communities

- **core/src +5 dirs · any** (7 cross-edges)
- **bcheck +3 dirs** (6 cross-edges)
- **core/src +4 dirs · filter** (5 cross-edges)
- **src +6 dirs** (3 cross-edges)
- **scan +1 dirs · split** (3 cross-edges)
- **core/src +1 dirs · xml_report** (2 cross-edges)
- **bcheck · parse** (2 cross-edges)
- **net +10 dirs** (2 cross-edges)
- **support/src +2 dirs** (1 cross-edges)
- **scan_checks +4 dirs** (1 cross-edges)
- **net +5 dirs · get_header** (1 cross-edges)
- **bcheck · eval_expr** (1 cross-edges)
- **support/src · analyze** (1 cross-edges)
- **core/src +3 dirs · get_request** (1 cross-edges)
- **support/src · html_attributes** (1 cross-edges)

## How to Explore

```
analyze(operation:"communities", id:"community-222")
explore(operation:"context", task:"understand scan +7 dirs", format:"gcx")
```

_`format: "gcx"` returns the [GCX1 compact wire format](../../docs/wire-format.md) — round-trippable, ~27% fewer tokens than JSON. Drop it for JSON output; agents using `@gortex/wire` or the Go `github.com/gortexhq/gcx-go` package decode either._
