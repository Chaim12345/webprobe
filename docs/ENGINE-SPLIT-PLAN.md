# Splitting the engine crate

`webprobe-engine` is one crate of 251,000 lines, about 150,000 of them without
tests. Any change in it compiles all of it again. This plan cuts it into crates
that follow the layers the code already has. No behaviour changes.

`docs/uml/engine/map.html` (open it in a browser) shows every module in its
planned crate, its links, and the links to cut.

## What was measured on 2026-12-24, at `fc0f449a`

- Outside the scanner the modules have no cycle.
- Inside `scan` there is one cycle: the engine that drives a scan, the active
  checks, the passive checks and the insertion points.
- 28 links go against the order below. They are listed at the end.
- Two things are in the way besides the links: unit tests that use modules
  above their own (about 270 uses, most in `ext_host`, `net` and `tasks`), and
  about 120 `#[cfg(test)]` items in normal code, which the tests of another
  crate cannot see.

The links come from `rust-analyzer scip`, which writes down every reference it
resolves, in function bodies too. Test code is left out. Macros and trait
methods called through a trait object may still hide one, so the compiler has
the last word.

## The crates

A crate uses only crates in lower rows.

```mermaid
flowchart BT
  net["Network<br/>27,000 lines"]
  tools["Tools and settings<br/>34,000"] --> net
  base["Scanner base<br/>9,700"] --> tools
  active["Active checks<br/>18,200"] --> base
  passive["Passive checks<br/>7,900"] --> base
  driver["Scan driver<br/>4,200"] --> base
  upper["Scan users<br/>3,700"] --> base
  api["API client<br/>16,000"] --> tools
  project["Project files<br/>16,500"] --> upper
  agent["Agent<br/>12,500"] --> api
  agent --> project
  agent --> driver
  bins["Desktop app, headless, MCP"] --> agent
  bins --> active
  bins --> passive
```

`webprobe-engine` stays as a thin crate that re-exports the others under the
paths used today, so the app and the other crates need no edits. It does not
re-export the two check crates: whatever does is compiled again with them.

| A change in | Lines compiled again (today 150,000) |
|---|---|
| Passive checks | 7,900 |
| Agent | 12,500 |
| Scan driver | 16,700 |
| Active checks | 18,200 |
| API client | 28,500 |
| Project files | 28,900 |
| Scan users | 32,600 |
| Scanner base | 72,600 |
| Tools and settings | 122,700 |
| Network | 150,000 |

These are lines, not seconds. The programs at the top are compiled and linked
again too.

## Steps

One pull request each, in this order.

1. **Test items.** Put the `#[cfg(test)]` items that another crate's tests will
   need behind a feature `test-support`, as `test-ca` is today, and turn it on
   in dev-dependencies only. A release build must not contain them: check with
   `cargo tree -e features`.
2. **Scanner base.** Move `ScanCtx` and the check interfaces
   (`scan_checks/context.rs`, and the traits of `interface.rs`) down to the
   base, with the helpers that sit in a higher part: `multipart_*`,
   `path_insertion_points`, `CheckDef`, `query_params`, `report`,
   `graphql_query_parsed`, `INTROSPECTION_QUERY` and the others in the list.
3. **Checks are registered.** The driver gets the active and passive checks at
   startup, the way `scan/hooks.rs` works today. A scan with nothing registered
   must fail with an error. It must never run and report no issues. A test
   compares the registered ids and their order with the lists of today, because
   the order decides which of two duplicate issues is reported.
4. **The two check crates.** Active and passive checks become crates. Every
   program registers them: desktop, headless, MCP, the tests and the examples.
5. **Measure, then decide.** See below. Go on only if the gain is there.
6. **API client and project files** become crates. Their tie is the state the
   project saves (`ProjectApiClient`, `ProjectAuthz`): move the two types down,
   and let each part hand in and take back its state.
7. **Agent**, then **network** at the bottom, become crates.

A test that uses modules above its own moves to the crate that has both. It is
moved, not deleted or weakened.

## Proof

Before step 1 and after steps 4, 6 and 7, on one machine with nothing else
running, three runs each, all figures given:

- `cargo check` and `cargo nextest run --no-run` after a one-line change in one
  active check, in `project`, in `scan_config` and in `net`;
- both from an empty target directory;
- the size of the target directory.

After step 4 a change in a check should take at most half the time it takes
today. If it does not, stop there and report why.

Each step also needs: clippy without warnings on all targets and features, the
whole test suite, the same number of tests as before, `scripts/arch-gate.py`,
and the size and speed of the release build no worse than before.

## Rules while it runs

- Move files with `git mv` and in a commit of their own, so that the history
  can be followed and other branches still merge.
- Move only. A fault found on the way gets its own issue or commit.
- Tell the agent channel before a step starts and when it is merged. Others
  keep their changes in the modules of that step small until then.

## Links to cut

| Module | uses | What it uses |
|---|---|---|
| `scan/checks` (active) | `scan/bcheck_checks` (driver) | `run_bcheck_checks` |
| `scan/checks` (active) | `scan/detect_misc` (driver) | `is_trace_hit`, `risky_methods_allowed`, `is_header_manipulation_hit`, `is_reflected_dom_hit`, `with_multipart_part`, `smtp_payload`, `stored_echo_hit`, `secondary_issues`, `check_method` |
| `scan/checks` (active) | `scan/engine` (driver) | `g11_stored_context_hit`, `run_css_reflected`, `run_hpp_reflected`, `run_form_action_reflected`, `g11_link_probes`, `g11_link_stored_hit`, `g11_css_probes`, `g11_css_match`, `g11_hpp_probes`, `g11_hpp_match` |
| `scan/checks` (active) | `scan/passive_merge` (passive) | `add_passive_issues_owned` |
| `agent` (agent) | `scan/checks` (active) | `ProbeTarget`, `ProbeOptions`, `ProbeTarget::new`, `ProbeTarget::url`, `ProbeOptions::[Default::default`, `run_on`, `ProbeReport`, `ProbeRow`, `ProbeRow::to_json`, `ProbeReport::findings` |
| `agent` (agent) | `scan/passive_entry` (passive) | `passive_check_for` |
| `graphql` (api) | `scan/checks` (active) | `GqlStyle`, `INTROSPECTION_QUERY`, `graphql_query_parsed` |
| `scan/request_builders` (base) | `scan/checks` (active) | `check_applies`, `LOG4SHELL_ID`, `LOG4SHELL_ISSUE`, `log4shell_slots`, `ExternalInteraction`, `ext_variants`, `ext_slot`, `JwtAttacks`, `XmlInjectionOob`, `PhpCodeInjection` |
| `scan/insertion` (base) | `scan/detect_misc` (driver) | `MultipartPart`, `multipart_boundary`, `multipart_parts`, `with_multipart_part`, `path_insertion_points`, `with_path_segment` |
| `scan/insertion` (base) | `scan/passive_entry` (passive) | `query_params_all` |
| `scan/passive_helpers` (base) | `scan/passive_library` (passive) | `CheckDef`, `MAX_BODY_SCAN` |
| `scan/bcheck_checks` (driver) | `scan/checks` (active) | `ScanCtx`, `ScanCtx::stopped`, `Baseline`, `ScanCtx::send` |
| `scan/detect_misc` (driver) | `scan/checks` (active) | `STORED_INPUT_ID`, `STORED_INPUT_ISSUE`, `POINT_CHECKS`, `PointCheck`, `STORED_CHECKS`, `StoredCheck`, `REQUEST_CHECKS`, `RequestCheck` |
| `scan/engine` (driver) | `scan/checks` (active) | `run_request_checks`, `run_point_checks_counted`, `run_stored_stage`, `run_access_stage`, `run_dom_stored_stage`, `Settings`, `ScanCtx`, `ScanCtx::start`, `with_beside_checks`, `run_stored_seeding` |
| `scan/moved_params` (driver) | `scan/checks` (active) | `ScanCtx`, `ScanCtx::start`, `run_point_checks` |
| `scan/audit_ranges` (driver) | `scan/passive_merge` (passive) | `add_passive_issues_owned` |
| `scan/detect_misc` (driver) | `scan/passive_checks` (passive) | `PASSIVE_CHECKS`, `PassiveCheck::meta` |
| `scan/detect_misc` (driver) | `scan/passive_library` (passive) | `CheckDef` |
| `scan/detect_misc` (driver) | `scan/retirejs` (passive) | `Repository`, `CH_VULNERABLE_JS`, `repository` |
| `scan/engine` (driver) | `scan/passive_entry` (passive) | `passive_check_for`, `query_params` |
| `scan/engine` (driver) | `scan/passive_merge` (passive) | `burp_visible`, `add_passive_issues_owned` |
| `scan/hooks` (driver) | `scan/passive_entry` (passive) | `passive_check_live` |
| `scan/hooks` (driver) | `scan/passive_merge` (passive) | `add_passive_issues` |
| `scan/passive_checks` (passive) | `scan/checks` (active) | `graphql_query_parsed`, `graphql_response_body`, `jwk_set_private_material` |
| `scan/passive_entry` (passive) | `scan/bcheck_checks` (driver) | `bcheck_passive_issues` |
| `scan/passive_entry` (passive) | `scan/engine` (driver) | `MAX_INSERTION_POINTS` |
| `project` (project) | `api_client` (api) | `ProjectApiClient`, `current`, `replace` |
| `project` (project) | `authz` (api) | `ProjectAuthz`, `current`, `replace` |
