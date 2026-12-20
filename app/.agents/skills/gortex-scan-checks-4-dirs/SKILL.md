---
name: gortex-scan-checks-4-dirs
description: "Work in the scan_checks +4 dirs area — 610 symbols across 23 files (85% cohesion)"
---

# scan_checks +4 dirs

610 symbols | 23 files | 85% cohesion

## When to Use

Use this skill when working on files in:
- `core/src/burp_checks.rs`
- `core/src/collaborator.rs`
- `core/src/oob.rs`
- `core/src/scan/checks_ldap_xml.rs`
- `core/src/scan/tests.rs`
- `core/src/scan_checks/cache_checks.rs`
- `core/src/scan_checks/collaborator_everywhere.rs`
- `core/src/scan_checks/context.rs`
- `core/src/scan_checks/dom.rs`
- `core/src/scan_checks/evidence.rs`
- `core/src/scan_checks/graphql.rs`
- `core/src/scan_checks/graphql_tests.rs`
- `core/src/scan_checks/interface.rs`
- `core/src/scan_checks/point_checks.rs`
- `core/src/scan_checks/request_checks.rs`
- `core/src/scan_checks/stored_input.rs`
- `core/src/scan_checks/tests.rs`
- `core/src/scan_run.rs`
- `report/tests/hardening.rs`
- `support/src/insertion.rs`
- `support/src/issues.rs`
- `support/src/util.rs`
- `support/src/variations.rs`

## Key Files

| File | Symbols |
|------|---------|
| `core/src/burp_checks.rs` | trace_probe, base_req, hrefs, openapi_paths, token, ... |
| `core/src/collaborator.rs` | token, inband_marker |
| `core/src/oob.rs` | delivery_sentence, point, lead, payload, tail |
| `core/src/scan/checks_ldap_xml.rs` | xml_injection_rounds, a |
| `core/src/scan/tests.rs` | hardening_evidence_distinguishes_missing_and_empty_response |
| `core/src/scan_checks/cache_checks.rs` | base_status, probe, reflected, known_overrides, deception_attempt, ... |
| `core/src/scan_checks/collaborator_everywhere.rs` | cx, cx, delivery, cx, run, ... |
| `core/src/scan_checks/context.rs` | send, host, stored_report, progress, smtp, ... |
| `core/src/scan_checks/dom.rs` | cx, consumes_cached_dom_after_stop, group, scope, dom_analysis_hits, ... |
| `core/src/scan_checks/evidence.rs` | last, raw, key, last_index, since_last, ... |
| `core/src/scan_checks/graphql.rs` | style, Json, pt, run, issue, ... |
| `core/src/scan_checks/graphql_tests.rs` | query_is_read_from_a_form_body, ct, introspection_needs_a_schema_object_with_a_known_field, only_an_exact_query_key_counts, query_is_read_from_a_json_body, ... |
| `core/src/scan_checks/interface.rs` | Host, id, group, Request, RequestCheck, ... |
| `core/src/scan_checks/point_checks.rs` | xpath_error_in, host_request, run, run, issue, ... |
| `core/src/scan_checks/request_checks.rs` | run, PathRelativeStyleSheet, scope, XmlEntityExpansion, body, ... |
| `core/src/scan_checks/stored_input.rs` | record_exchange, progress, stopped, raw, stored_input_issue, ... |
| `core/src/scan_checks/tests.rs` | hardening_recorder_missing_keys_have_no_implicit_evidence, hardening_evidence_filter_preserves_order_and_empty_responses, recorder_picks_probe_and_control, inband_oob_resource_load_uses_burps_text, react2shell_requires_the_specific_marker, ... |
| `core/src/scan_run.rs` | DomScanRecord, proven_hits, url, complete, diagnostic, ... |
| `report/tests/hardening.rs` | hardening_report_boundary_keeps_probe_order_and_missing_response, hardening_report_filter_preserves_order_and_shares_evidence_bytes |
| `support/src/insertion.rs` | bold, describe_short |
| `support/src/issues.rs` | request, response, evidence, response, request, ... |
| `support/src/util.rs` | value, replace_or_add_header, raw, name |
| `support/src/variations.rs` | 0, positive, own, a, Accuracy, ... |

## Connected Communities

- **net +10 dirs** (72 cross-edges)
- **core/src +4 dirs · push** (14 cross-edges)
- **net +5 dirs · get_header** (14 cross-edges)
- **core/src +4 dirs · IpKind** (12 cross-edges)
- **scan_checks +1 dirs** (12 cross-edges)
- **support/src · html_attributes** (11 cross-edges)
- **core/src +3 dirs · get_request** (8 cross-edges)
- **core/src +5 dirs · any** (8 cross-edges)
- **core/src +3 dirs · PayloadSource** (6 cross-edges)
- **core/src +1 dirs · parse** (5 cross-edges)
- **scan +7 dirs** (5 cross-edges)
- **core/src +3 dirs · len** (5 cross-edges)
- **core/src · enter** (4 cross-edges)
- **core/src +4 dirs · Interaction** (4 cross-edges)
- **core/src +4 dirs · filter** (3 cross-edges)
- **src +4 dirs** (3 cross-edges)
- **scan_checks · with_query_param** (3 cross-edges)
- **src +6 dirs** (2 cross-edges)
- **core/src · openapi_detection** (2 cross-edges)
- **net +7 dirs** (2 cross-edges)
- **support/src +2 dirs** (2 cross-edges)
- **core/src +1 dirs · tokens_pair_once_and_never_with…** (2 cross-edges)
- **core/src · php_markers_follow_zcub_and_zg1y** (2 cross-edges)
- **core/src · ok** (2 cross-edges)
- **core/src · run_csti_check** (2 cross-edges)
- **core/src +2 dirs · join** (1 cross-edges)
- **scan_checks · everywhere_probes** (1 cross-edges)
- **scan · resp** (1 cross-edges)
- **scan +1 dirs · issue_type_id** (1 cross-edges)
- **support/src · run_xss_check** (1 cross-edges)
- **core/src +1 dirs · crossdomain_findings** (1 cross-edges)
- **scan_checks · xpath_boolean_detection** (1 cross-edges)
- **core/src +2 dirs · new** (1 cross-edges)
- **core/src +1 dirs · split** (1 cross-edges)
- **bcheck +3 dirs** (1 cross-edges)
- **core/src · browser_crawl** (1 cross-edges)
- **core/src · payload** (1 cross-edges)
- **src +2 dirs** (1 cross-edges)
- **scan_checks · ua_variant** (1 cross-edges)
- **core/src +2 dirs · AttackType** (1 cross-edges)
- **core/src +2 dirs · ex** (1 cross-edges)
- **core/src +1 dirs · reserve** (1 cross-edges)

## How to Explore

```
analyze(operation:"communities", id:"community-144")
explore(operation:"context", task:"understand scan_checks +4 dirs", format:"gcx")
```

_`format: "gcx"` returns the [GCX1 compact wire format](../../docs/wire-format.md) — round-trippable, ~27% fewer tokens than JSON. Drop it for JSON output; agents using `@gortex/wire` or the Go `github.com/gortexhq/gcx-go` package decode either._
