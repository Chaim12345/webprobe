---
name: gortex-core-src-4-dirs-ipkind
description: "Work in the core/src +4 dirs · IpKind area — 326 symbols across 16 files (83% cohesion)"
---

# core/src +4 dirs · IpKind

326 symbols | 16 files | 83% cohesion

## When to Use

Use this skill when working on files in:
- `core/src/active_checks.rs`
- `core/src/bcheck/mod.rs`
- `core/src/bcheck/runner.rs`
- `core/src/bcheck/scan.rs`
- `core/src/collaborator.rs`
- `core/src/insertion.rs`
- `core/src/scan/issue_types.rs`
- `core/src/scan/request_builders.rs`
- `core/src/scan/tests.rs`
- `core/src/scan_checks/collaborator_everywhere.rs`
- `core/src/scan_checks/graphql.rs`
- `core/src/scan_checks/point_checks.rs`
- `core/src/scan_checks/tests.rs`
- `core/src/stored.rs`
- `core/src/ws_repeater.rs`
- `support/src/insertion.rs`

## Key Files

| File | Symbols |
|------|---------|
| `core/src/active_checks.rs` | tag, tag, xml_oob_payloads_follow_zsdg, kind, xml_oob_applies, ... |
| `core/src/bcheck/mod.rs` | Cookie, Any, Body, Query, InsertionPointKind, ... |
| `core/src/bcheck/runner.rs` | combined, InsertionPoint, ip, apply_payload, kind, ... |
| `core/src/bcheck/scan.rs` | to_bcheck_ip, ip |
| `core/src/collaborator.rs` | describe, i |
| `core/src/insertion.rs` | out, text, encode_url_param, Start, sink, ... |
| `core/src/scan/issue_types.rs` | e, mk_point, ip, confidence, detail, ... |
| `core/src/scan/request_builders.rs` | name, used, oob_slot, idx, oob, ... |
| `core/src/scan/tests.rs` | oob_slots_cover_every_point_and_xml_oob_where_it_applies, header_insertion_points, cookie_insertion_point |
| `core/src/scan_checks/collaborator_everywhere.rs` | v, v, is_bool_word, zibp_zu_value_ok |
| `core/src/scan_checks/graphql.rs` | ip, applies_to, ip, ip, applies_to, ... |
| `core/src/scan_checks/point_checks.rs` | ip, ext_variants, applies_to, applies_to, applies_to, ... |
| `core/src/scan_checks/tests.rs` | point_rules_follow_the_burp_check_classes, kind_applicability, check_issue_names_resolve_to_burp_types, registry_order_is_pinned |
| `core/src/stored.rs` | p, point_size, StoredPoint, depth |
| `core/src/ws_repeater.rs` | close, s |
| `support/src/insertion.rs` | p, kind, end, url, end, ... |

## Connected Communities

- **core/src +4 dirs · push** (36 cross-edges)
- **core/src · find** (13 cross-edges)
- **core/src +4 dirs · filter** (13 cross-edges)
- **core/src +3 dirs · len** (11 cross-edges)
- **core/src +1 dirs · split** (8 cross-edges)
- **core/src +5 dirs · any** (6 cross-edges)
- **scan_checks +4 dirs** (5 cross-edges)
- **core/src +3 dirs · get_request** (5 cross-edges)
- **scan +7 dirs** (5 cross-edges)
- **net +10 dirs** (5 cross-edges)
- **core/src +5 dirs · lock** (4 cross-edges)
- **net +5 dirs · get_header** (4 cross-edges)
- **core/src · set_cookie** (4 cross-edges)
- **core/src +3 dirs · PayloadSource** (3 cross-edges)
- **support/src +2 dirs** (2 cross-edges)
- **core/src · base64_decoded** (2 cross-edges)
- **core/src +2 dirs · join** (2 cross-edges)
- **core/src · ok** (2 cross-edges)
- **core/src +4 dirs · Interaction** (1 cross-edges)
- **core/src · run_csti_check** (1 cross-edges)
- **core/src +1 dirs · parse** (1 cross-edges)
- **bcheck +3 dirs** (1 cross-edges)
- **core/src · allowed** (1 cross-edges)
- **support/src · RuleParam** (1 cross-edges)
- **core/src · interaction_rows_show_burp_time…** (1 cross-edges)
- **scan · mk_burp** (1 cross-edges)
- **core/src +4 dirs · hostile_frames_close_the_connec…** (1 cross-edges)
- **core/src · email_and_url_shapes** (1 cross-edges)
- **support/src · html_attributes** (1 cross-edges)

## How to Explore

```
analyze(operation:"communities", id:"community-252")
explore(operation:"context", task:"understand core/src +4 dirs · IpKind", format:"gcx")
```

_`format: "gcx"` returns the [GCX1 compact wire format](../../docs/wire-format.md) — round-trippable, ~27% fewer tokens than JSON. Drop it for JSON output; agents using `@gortex/wire` or the Go `github.com/gortexhq/gcx-go` package decode either._
