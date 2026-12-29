# Native coverage of the 30 most popular BApps

Ledger task NX-1, GitHub issue #1752. Ranking: the BApp Store list of 2026-12-22 as recorded in
that issue.

**How this was checked.** By reading WebProbe's code at `c0b5f0df` and searching it. Nothing was
built or run, and no BApp was loaded. The tests named below exist in the tree; they were not run
for this document. "No" and "missing" mean a search of the code found nothing, not that a run
proved it.

**Rows 2 and 4 were checked again** for NX-3 and NX-4 against the code that added the user's key
store and JWE (`docs/JWT-EDITOR.md`). For these two the tests named were run. Rows 12, 13 and 14
were read against the code at `71a7978d` and are right as they stand. Rows 14 and 24 were checked
against the code at `53b5e897` by running the scanner's insertion points over seven shapes of
GraphQL request: row 14 is right, row 24 named nothing missing and now does.

**About the BApp descriptions.** They are written from general knowledge of each extension, not
copied from the BApp Store, and no store page was read for them. Where the knowledge is thin the
entry says so; check the store page before building against it.

**Verdicts.** "yes": the workflow can be done natively today. "partly": part of it can, and the
missing part is listed. "no": it cannot.

Paths are relative to `app/` unless they start with `qa/` or `docs/`.

## Summary

| # | BApp | Native | Task for the gap |
|--:|---|---|---|
| 1 | MCP Server | yes | |
| 2 | JWT Editor | yes | NX-3, NX-4 |
| 3 | JS Miner | partly | NX-11 |
| 4 | JSON Web Tokens | yes | NX-3 |
| 5 | Param Miner | partly | NX-8 |
| 6 | Autorize | partly | NX-5, NX-6 |
| 7 | Active Scan++ | partly | NX-12 |
| 8 | Retire.js | yes | |
| 9 | Turbo Intruder | partly | NX-18, NX-19 |
| 10 | HTTP Request Smuggler | partly | NX-13 |
| 11 | Logger++ | partly | NX-14, NX-15 |
| 12 | Content Type Converter | yes | NX-9 |
| 13 | Hackvertor | partly | NX-10 |
| 14 | InQL - GraphQL Scanner | partly | NX-16, NX-17 |
| 15 | Auth Analyzer | partly | NX-7 |
| 16 | JS Link Finder | yes | |
| 17 | Backslash Powered Scanner | partly | |
| 18 | 403 Bypasser | yes | |
| 19 | JWT Scanner | partly | |
| 20 | IIS Tilde Enumeration Scanner | yes | |
| 21 | Software Vulnerability Scanner | yes | |
| 22 | Sensitive Discoverer | yes | |
| 23 | Bypass Bot Detection | partly | |
| 24 | GraphQL Raider | partly | |
| 25 | Bypass WAF | partly | |
| 26 | Collaborator Everywhere | partly | |
| 27 | JSON Web Token Attacker | partly | |
| 28 | Server-Side Prototype Pollution Scanner | partly | |
| 29 | Java Deserialization Scanner | partly | |
| 30 | ViewState Editor | yes | |

11 yes, 19 partly, 0 no. In the top 15: 5 yes (MCP Server, JWT Editor, JSON Web Tokens, Retire.js, Content Type Converter)
and 10 partly, each with a task in `tasks.json`. Ranks 16 to 30 have no tasks; NX-1 asks for them only in the top 15.

## The top 15

### 1. MCP Server: yes

Lets an AI client drive Burp over the Model Context Protocol: read traffic and issues, send
requests, open Repeater and Intruder work, use Collaborator.

- **Native:** `webprobe-mcp` and `webprobe-headless mcp` serve the whole tool catalog
  (`core/src/mcp_server.rs` `serve_stdio`, `agent/src/agent/artex/catalog.rs` `call`): history,
  Repeater, Intruder, scanner, issues, Collaborator, decoder, scope and more. `mcp --api URL`
  drives a running desktop window over its REST API.
- **Evidence:** tests `tools_list_and_call_project_info` and
  `every_tool_schema_is_a_plain_object_a_code_client_can_type` in `core/src/mcp_server.rs`.
- **Differences:** stdio only (no SSE endpoint). Driving the desktop needs its REST API started,
  which has no on/off control in the window (ledger UG-15 on the 2026-12-22 roadmap).

### 2. JWT Editor: yes

A message editor tab that decodes a JWT, lets the tester edit header and claims, signs or
encrypts it with keys from a key store, and applies known attacks to the edited token.

- **Exists:** the "JSON Web Token" tab of a message pane (`src/jwt_tab.rs`, logic in
  `engine/src/jwt_editor.rs`): header and claims as JSON, signing with a secret or an RSA or EC
  key, verifying, a weak-secret run, and the attacks none, embedded JWK, algorithm confusion,
  `kid` injection, zero ECDSA signature, empty key and key URL (`jku`, `x5u`). Encrypted tokens
  (JWE) are decrypted, edited and encrypted again, and a signed token can be wrapped in one
  (`support/src/jwe.rs`). Keys are the user's: a file only the user can read, outside every
  project, with key generation (`engine/src/jwt_keys.rs`). The agent tools `jwt_decode`,
  `jwt_sign`, `jwt_attack`, `jwt_decrypt`, `jwt_encrypt`, `jwt_keys_list` and `jwt_keys_edit` do
  the same (`agent/src/agent/artex/jwt_ops.rs`). Described in `docs/JWT-EDITOR.md`.
- **Also:** the automatic attacks of the active scan (`engine/src/scan_checks/point_checks.rs`
  `JwtAttacks`) and the passive weak-secret check (`engine/src/passive_checks.rs`
  `jwt_weak_secret`).
- **Tests:** the RFC vectors in `support/src/jwe_tests.rs`
  (`the_cookbook_tokens_decrypt_and_are_made_again_byte_for_byte` and others),
  `an_encrypted_token_is_found_decrypted_and_put_back_encrypted_again` and
  `the_empty_key_and_key_url_attacks_make_their_tokens` (`engine/src/jwt_editor.rs`),
  `a_new_key_goes_to_the_users_file_and_not_into_the_project` (`engine/src/jwt_keys.rs`),
  `a_token_signed_by_the_tool_is_accepted_by_a_loopback_server`
  (`agent/src/agent/artex/jwt_ops.rs`), and in the tab
  `an_encrypted_token_is_decrypted_with_a_stored_key_and_encrypted_again` (`src/ui/tests.rs`).
- **Added (#1752):** P-521 keys (ES512, ECDH-ES), Ed25519 keys (EdDSA) and encrypted PEM files
  opened with their password (`support/src/jose.rs`, `support/src/pem_decrypt.rs`; tests against
  the examples of RFC 7515 A.4, RFC 8037 A, RFC 8410 and RFC 7914).
- **Not covered:** Ed448 and X25519 keys, the JSON serializations, and the
  certificate an `x5u` or `x5c` attack needs. No comparison with the BApp on one fixture was run.

### 3. JS Miner: partly

Reads the site's JavaScript passively for secrets, endpoints, subdomains, cloud storage URLs,
source maps and npm package names that could be claimed (dependency confusion), and reports them
as issues.

- **Exists:** "Find endpoints and secrets" on a site map host (`src/engagement.rs`), the
  `js_recon` agent tool and `webprobe-headless jsrecon`, all over
  `engine/src/js_recon.rs` `Collector`. Tests `endpoints_and_secrets_from_a_script` there and
  `js_recon_reads_captured_scripts` (`agent/src/agent/artex/tests.rs`). The extended crawl
  setting follows `sourceMappingURL` (`engine/src/crawl_extended.rs`).
- **Added (NX-11):** passive checks `passive.js-*` (`engine/src/scan/js_mining.rs`) report
  secrets (masked), source map files, npm package names, cloud storage and API addresses,
  subdomains and endpoints as issues while traffic arrives; endpoints also become unrequested
  site map items. Like other WebProbe-only checks they need "WebProbe extra checks".
- **Missing:** writing a source map's original files out; a source map is read only when it is in
  the traffic audited.

### 4. JSON Web Tokens: yes

Decodes JWTs in the message editor, checks a signature against a secret or key, and re-signs an
edited token.

- **Exists:** the "JSON Web Token" tab and the `jwt_*` tools, as for JWT Editor: decode, edit,
  verify and re-sign by hand. Tests `edited_claims_are_signed_kept_or_left_unsigned` and
  `a_secret_and_a_key_verify_what_they_signed` (`engine/src/jwt_editor.rs`), and
  `applying_from_the_tab_writes_the_token_back_and_leaves_an_unchanged_one` (`src/ui/tests.rs`).

### 5. Param Miner: partly

Guesses hidden parameters, headers and cookies, including unkeyed inputs behind web cache
poisoning.

- **Exists:** `engine/src/param_discovery.rs` (query, form, JSON, header and cookie names; cache
  buster; names mined from the page), "Guess parameters" on the site map and, with a choice of
  location and word list, on a request in Proxy history and Repeater (`src/param_guess_ui.rs`),
  findings recorded as issues (`engine/src/param_issues.rs`), `webprobe-headless params`, the
  `discover_params` agent tool and a crawl option. Cache poisoning is a scan check
  (`engine/src/scan_checks/cache_checks.rs`).
- **Missing:** running by itself on traffic as it arrives; issues from the site-map entry and from
  `webprobe-headless params`.

### 6. Autorize: partly

While the tester browses as a privileged user, repeats each request with a low-privileged
session and with none, and marks which ones are not enforced.

- **Native:** Target > Authorization (`api_client/src/authz/mod.rs`, `src/authz_view.rs`): each request
  again as up to 8 identities and with no credential, a verdict per identity, the lowest one that
  still gets the answer. For history items, a site map branch, or live as proxied traffic arrives
  (`api_client/src/authz/follow.rs`). `webprobe-headless authz` and the `authz_*` agent tools run it on
  items and prefixes, `webprobe-headless proxy --authz-live` and `authz_live` live. An expression
  says which requests live replay takes (`api_client/src/authz/live_filter.rs`); without one it
  leaves scripts, style sheets, fonts and pictures out. The matrix is exported as CSV and HTML
  (`api_client/src/authz/export.rs`). The user's own sign of a refusal is an expression over
  status, headers, body and length, for the whole matrix or one identity
  (`api_client/src/authz/refusal.rs`), as Autorize's enforcement detectors. An identity has match and
  replace rules of its own over URL, headers and body (`api_client/src/authz/replace.rs`).
- **Evidence:** `the_matrix_marks_public_per_user_and_admin_only_pages`,
  `following_is_off_until_switched_on_and_takes_only_what_comes_after`,
  `an_answer_the_rule_is_true_of_is_a_refusal_whatever_its_status_and_length`,
  `switching_on_lists_proxied_requests_with_verdicts_and_a_cell_opens_its_messages`,
  `the_refusal_rule_decides_the_verdict_and_is_kept_in_the_project`,
  `a_rule_alone_says_what_is_taken`, `a_headless_proxy_tests_what_it_sees_and_saves_the_rows`,
  `live_replay_is_switched_by_its_tool_and_keeps_to_the_origins`,
  `a_csv_has_a_group_of_columns_for_each_identity_and_no_formula`,
  `an_identity_replaces_in_its_own_replays_and_stays_in_scope`.
- **Missing:** nothing known of what its store page describes.
- **Not compared:** the BApp was not run on the same site.

### 7. Active Scan++: partly

Adds active and passive checks to the scanner: Host header attacks, Edge Side Includes, XML input
handling, suspicious input transformations, blind code injection and probes for specific
well-known vulnerabilities such as Shellshock, Log4Shell and Struts.

- **Exists:** host header injection (`engine/src/scan_checks/extra_checks.rs`, extra checks),
  password reset poisoning (`reset_flow_checks.rs`), ESI (`graphql.rs`, which also holds other
  checks), XInclude and XML checks (`engine/src/active_checks.rs`), suspicious input
  transformation (`engine/src/scan/checks_transform.rs`; test
  `suspicious_input_transformation_against_a_live_lab`), React2Shell
  (`request_checks.rs`). Log4Shell can be run as an imported BCheck
  (`engine/src/scan/bcheck_checks.rs`, test `burp_log4shell_example_reports_only_with_a_first_payload_interaction`).
- **Added (NX-12):** `active.shellshock`, `active.log4shell` (needs a Collaborator server) and
  `active.struts-content-type` (`engine/src/scan_checks/named_vuln_checks.rs`), run with
  "WebProbe extra checks" on.
- **Missing:** the other named CVE probes; Log4Shell payloads in body parameters.

### 8. Retire.js: yes

Passively reports JavaScript libraries with known vulnerabilities.

- **Native:** passive check "Vulnerable JavaScript dependency" (`engine/src/retirejs.rs` `run`,
  registered in `engine/src/passive_checks.rs`), with a retire.js repository built in
  (`engine/data/retirejs/`). It runs in the desktop, headless scans and the `scanner_passive`
  agent tool.
- **Evidence:** tests `the_embedded_repository_parses` (`retirejs.rs`) and
  `vulnerable_js_dependency_by_url_content_and_script_tag` (`passive_checks.rs`).
- **Limits:** the built-in list is as old as the build; extractors that use look-around or
  back-references are skipped and named in the check list.

### 9. Turbo Intruder: partly

Sends very large numbers of requests from a script that decides what to send next from the
responses, over reused or pipelined connections, and runs gated race-condition attacks.

- **Exists:** Intruder; Repeater "Send group" in parallel as a single-packet or last-byte attack
  (`core/src/send_group.rs`, `core/src/h2_group.rs`; tests
  `parallel_last_byte_synchronizes_twenty_senders`,
  `parallel_single_packet_one_connection_all_at_once`); keyword fuzzing
  (`engine/src/fuzz.rs`, headless and agent).
- **Added for NX-18 and NX-19:** Intruder > High-rate attack, `webprobe-headless fast` and the
  `fast_send_*` tools (`engine/src/fast_send/`): a word list or payload sets over reused
  connections, HTTP/1.1 pipelining, gates over HTTP/1 and HTTP/2, and WebAssembly scripts
  (`wasmext/src/attack.rs`). Tests in `engine/src/fast_send/tests.rs` and
  `core/src/fast_script/tests.rs`.
- **Limits:** scripts are WebAssembly text or modules, not Python; at most 500 requests a second;
  an HTTP/2 gate holds up to 30 requests. Throughput was not measured.

### 10. HTTP Request Smuggler: partly

Detects request smuggling and desync variants and helps confirm and exploit them from a chosen
request.

- **Exists:** scan checks for CL.TE, TE.CL and H2.TE with header obfuscations
  (`engine/src/scan/timing/smuggling.rs`), CL.0 (`cl0.rs`) and client-side desync including the
  pause-based pass (`client_desync.rs`). Tests `a_front_end_and_back_end_pair_is_found_and_consistent_ones_are_not`
  (`smuggling_tests.rs`), `h2_te_smuggling_is_found_on_a_downgrading_front_end`
  (`engine/src/scan_checks/tests.rs`). H2.CL, by timeout and then a differential request (in a
  scan only with the WebProbe extra checks on). "Smuggling probe" on one request in Proxy
  history, Repeater and the site map, `webprobe-headless smuggling` and the `smuggling_probe`
  agent tool (`engine/src/scan_checks/smuggling_probe.rs`), with the attack and follow-up
  exchanges of every technique. Test
  `h2_cl_is_found_on_a_front_end_that_trusts_the_clients_content_length`.
- **Missing:** a follow-up that shows the smuggled request poisoning another (a confirm or exploit
  helper). H2.CL is reported from timing alone on purpose: the poisoning form would leave a
  prefix for whoever uses the connection next.

### 11. Logger++: partly

Logs traffic from every tool with a filter expression language, highlight rules, extra columns
taken from messages, and export to files or a search server.

- **Exists:** the Logger (`support/src/logger.rs`, `src/ui/views.rs` `logger_view_of`): capture
  filter, view filter by text, tool, status class and MIME type, notes, CSV export, Bambda filter
  and column, `logger_rows` and `logger_control` agent tools. Tests
  `the_capture_filter_decides_what_becomes_a_row`, `annotations_are_set_by_id_and_exported`.
- **Exists, without Java (NX-14, NX-15):** one expression language (`engine/src/log_expr.rs`) over
  tool, method, host, path, URL, status, length, type, time, headers and bodies, with a regex
  match. The Logger tab's filter expression, its highlight rules, `logger_control` and the
  `filter` of `logger_rows` all read it, and an extra column shows a regex group of any of its
  fields. The rules are kept in the project. Continuous export to CSV or JSON Lines
  (`engine/src/logger_export.rs`): the Logger tab, `--logger-export` and `logger_export_set`.
- **Added:** an expression that reads messages is evaluated by a worker, and its rows join the
  table as they are answered for, so the window does not wait for the bodies of the whole log
  (`src/logger_rules_ui.rs`). Figures for 100,000 rows: `qa/logger-rules-2026-12-25`.
- **Missing:** export to a search server (Logger++ sends rows to Elasticsearch).

### 12. Content Type Converter: yes

Converts a request body between form, JSON and XML so the same input can be tried against other
parsers.

- **Exists:** "Change body encoding" swaps URL-encoded and multipart in Repeater
  (`src/repeater_ops.rs`), "Convert body" converts between URL-encoded, JSON and XML in Repeater
  and Intercept (`engine/src/body_convert.rs`), and the `request_convert_body` agent tool.
- **Added (NX-9):** XML attributes and namespaces. An attribute is a member whose name starts
  with `@`, the text of an element with attributes is `#text`, and prefixes and `xmlns`
  declarations stay as they are written, so SOAP, WebDAV and NETCONF bodies convert and come
  back. Tests `namespaces_of_the_rfc_examples_stay_as_prefixes_and_declarations` (the examples
  of RFC 4918 section 9.1.3 and RFC 6241 section 4.1),
  `attributes_text_and_repeated_elements_convert_both_ways` and
  `a_request_with_attributes_and_namespaces_converts_and_comes_back`
  (`engine/src/body_convert.rs`).
- **By design:** a conversion that would lose something is refused with the reason, where the
  BApp converts and drops it: comments, DOCTYPE, processing instructions, text mixed with
  elements, and an attribute written after an element's other members.

### 13. Hackvertor: partly

Tags written inside a request (encode, hash, encrypt, nested) that are expanded when the request
is sent, from any tool.

- **Exists:** Decoder with chained operations (`codec/src/decoder_ops.rs`; `decode` and `encode`
  agent tools), editor hotkeys that convert the selection (`src/msgpane.rs` `transform_text`;
  test `convert_selection_hotkeys_replace_only_the_selection`), Intruder payload processing.
- **Exists too:** conversion tags expanded when Repeater or Intruder sends, one for each Decoder
  operation (`engine/src/conversion_tags.rs`, `docs/CONVERSION-TAGS.md`, the `tags_expand` tool).
- **Added (NX-10):** tags with arguments: HMAC with a key, AES encryption and decryption (CBC,
  ECB, GCM), XOR, a signed JWT, and text operations (`codec/src/arg_ops.rs`); and
  tags the user defines from other tags, with arguments of their own, saved with the project
  (`conversion_tags::CustomTag`, "Conversion tags > My tags", the `conversion_tags_edit` tool,
  `misc.conversion_tags` in project options). Tests `keyed_hashes_match_the_rfc_test_cases`,
  `aes_matches_the_published_vectors`, `a_tag_is_defined_from_other_tags_with_its_text_and_arguments`
  and `tags_that_multiply_work_stop_at_the_limits` (`engine/src/conversion_tags_tests.rs`).
- **Added (#1752):** tags in the replacement of a match and replace rule for requests and in the
  value a session rule sets, each with a switch of its own, off by default. Session rules apply to
  the Scanner too, so a scan can send a parameter encoded or a request signed. A regex group, a
  value a macro read and a part of the request are filled in after the tags were read and are
  never read for tags (`engine/src/conversion_tags/rules.rs`; tests
  `a_regex_group_is_converted_by_the_rules_tags_and_never_read_for_tags`,
  `what_a_macro_read_from_a_target_is_converted_and_never_read_for_tags`,
  `the_proxy_expands_the_tags_of_a_request_rule_and_not_those_of_the_request`).
- **Missing:** most of Hackvertor's several hundred tags. A proxied or scanned message is not
  read for tags, on purpose: its text can come from a target. Hackvertor expands the tags of any
  request that passes; here a rule the user wrote does the converting. No session rule replaces
  a whole body, and rules for responses and WebSocket messages do not expand tags.
- **Not offered:** scripted tags (Hackvertor runs Python or JavaScript in a custom tag). A tag
  here is text, so a project from someone else cannot carry code.

### 14. InQL - GraphQL Scanner: partly

Turns a GraphQL schema into ready-made queries and mutations, shows queries and variables in the
editor, and attacks them.

- **Exists:** GraphQL scan checks: endpoint discovery, introspection, suggestions, content type,
  batching, depth and debug output (`engine/src/scan_checks/graphql.rs`,
  `graphql_extra_checks.rs`), and string arguments as insertion points
  (`engine/src/insertion.rs`; test `graphql_arguments_are_nested_points`).
- **Exists too:** a schema read from an introspection answer or JSON file into a list of queries
  and mutations, with a request for each to Repeater, Intruder, a scan, the site map or an API
  collection (`api_client/src/graphql`, Engagement tools > GraphQL operations, the tools
  `graphql_operations` and `graphql_build_request`), and a "GraphQL" tab in the message editor.
- **Added (NX-16, NX-17):** schema files in the schema definition language
  (`api_client/src/graphql/sdl.rs`; a file is told from JSON by its first character), subscriptions
  in the list and as built requests, with the WebSocket messages that start one
  (`graphql-transport-ws` and the older `graphql-ws`), and batched requests in the "GraphQL"
  tab: each operation of a JSON array is shown and edited in its place, and operations are
  added and removed (`api_client/src/graphql/message.rs`). Tests
  `every_schema_example_of_the_specification_is_read`,
  `a_schema_file_and_an_introspection_answer_of_one_schema_agree` and
  `subscriptions_are_listed_built_and_given_their_websocket_messages`
  (`api_client/src/graphql/sdl/tests.rs`), `operations_are_added_to_and_taken_out_of_a_batch`
  (`api_client/src/graphql/tests.rs`).
- **Added (#1752):** a subscription is opened from the operations window: "Subscribe" opens a
  WebSocket Repeater tab on the endpoint, with its headers and the protocol named, and the
  session sends the connection's first message, the subscription once the server accepts, and
  the answers to pings; events arrive as messages (`core/src/ws_repeater.rs` `subscription`,
  `graphql::WsProtocol::step`; tests `a_subscription_starts_by_itself_and_its_events_arrive`,
  `subscribe_opens_a_websocket_tab_that_starts_the_subscription`). For agents,
  `graphql_build_request` returns the arguments that make `websocket_send` open it. The
  connection's first message can carry a payload (a token), from a field of the window or the
  tool's `connection_init`; the window's is saved with no project.
- **Added (#1752):** InQL's two attacks. An alias batch: one request with one query or mutation
  many times under aliases, each with another value for one argument, 10 copies unless the user
  raises it and 1,000 at most, built in Repeater or returned by `graphql_build_request` and never
  sent by itself. And the cycles among a schema's types, listed in the operations window and by
  `graphql_operations` (`api_client/src/graphql/attacks.rs`; tests
  `one_operation_is_written_once_for_each_value_under_an_alias`,
  `the_cycles_of_a_schema_are_each_listed_once_shortest_first`).
- **Added (#1752):** a query that follows a cycle: in the operations window under "Type
  cycles", pick one, say how many times round, "Build in Repeater"; or `graphql_build_request`
  with `cycle`. It starts at the Query field that reaches the cycle soonest, is nested 400
  levels at most, and is never sent by itself (`Schema::cycle_query`; tests
  `a_query_follows_a_cycle_as_often_as_asked`,
  `a_cycle_query_gives_what_must_be_given_and_goes_through_a_union`, `a_cycle_query_has_its_limits`).
- **Added (#1752):** points of interest: the types, fields and arguments whose names point at
  credentials, tokens, roles, personal data, files, addresses, debug switches or deletes, under
  "Names worth a look" in the operations window and as `points_of_interest` of
  `graphql_operations`. By name only (`Schema::points_of_interest`; test
  `names_that_are_worth_a_look_are_listed_by_what_they_point_at`). These tests were run.
- **Missing:** InQL's own list of words was not read, so what it marks and WebProbe does not is
  not known.

### 15. Auth Analyzer: partly

Repeats traffic under several user sessions, taking each session's changing values (CSRF tokens,
cookies) from its own responses, and compares the results.

- **Native:** the identities of Target > Authorization (see Autorize) sign themselves in with a
  login request, sign in again when the session has expired, and take values from their own answers
  (cookie, header, regular expression, JSON pointer, form field) into a cookie, header, parameter or
  placeholder of their replays. An identity can also set a parameter to a fixed value and take
  parameters out, in the URL, a form and JSON (`api_client/src/authz/params.rs`; `api_client/src/authz/values.rs`, `src/authz_session_ui.rs`).
- **Evidence:** `two_identities_log_in_and_their_replays_carry_their_own_values`,
  `an_identity_that_signs_in_shows_nothing_secret_in_a_tool_answer`,
  `an_identity_sets_and_removes_parameters_of_its_replays`, `an_identity_can_have_a_rule_of_its_own`.
- **Missing:** setting and removing parameters in a multipart body.
- **Not compared:** the BApp was not run on the same site.

## Ranks 16 to 30

### 16. JS Link Finder: yes

Passively pulls endpoints out of JavaScript.

- **Native:** `engine/src/js_recon.rs` `Collector` and `from_history` (LinkFinder's kind of
  pattern), "Find endpoints and secrets" (`src/engagement.rs`), `js_recon`,
  `webprobe-headless jsrecon`.
- **Evidence:** `endpoints_and_secrets_from_a_script`, `js_recon_reads_captured_scripts`.
- **Difference:** run on demand per host, not automatically.

### 17. Backslash Powered Scanner: partly

Finds unknown kinds of server-side injection by comparing how responses change as syntax
characters are added.

- **Exists:** suspicious input transformation (`engine/src/scan/checks_transform.rs`) and the
  differential checks for known injection classes.
- **Missing:** the general probe that needs no known class. How close the two come was not
  compared.

### 18. 403 Bypasser: yes

Retries forbidden requests with path spellings, override headers and other methods.

- **Native:** `engine/src/forbidden_bypass.rs`; "Try 403 bypasses" on the site map,
  `webprobe-headless bypass`, `bypass_forbidden`.
- **Evidence:** `finds_the_bypasses_and_nothing_else`, `bypass_forbidden_finds_a_path_trick`.
- **Difference:** run on a chosen path, not on every 403 that passes by.

### 19. JWT Scanner: partly

Runs JWT attacks automatically against tokens in traffic.

Checked against the code at `7bb9265f` on 2026-12-25: the active check (`active.jwt`) had no
zero-signature probe and no `x5c` probe, so the row was right. Both are added since.

- **Exists:** the checks listed under JWT Editor, plus two WebProbe extras in
  `active_checks/src/checks/jwt_extra_checks.rs` (exposed credential, signature cut at a null
  byte). With WebProbe's own checks switched on, the active check also sends: an ECDSA
  signature of zeros (CVE-2022-21449) to a token signed with ES256, ES384 or ES512, reported
  only when another wrong signature of the same length is refused; a token signed with
  WebProbe's key that carries its self-signed certificate in `x5c`; and a token signed with
  HS256 under an empty key. Each can be switched off by its own id.
- **Evidence:** `active_jwt_zero_signature_is_found_where_only_zeros_pass`,
  `active_jwt_x5c_is_found_where_the_tokens_own_certificate_is_trusted`,
  `active_jwt_a_token_signed_with_an_empty_key_is_tried` and the tests beside them for
  applications that must not be reported (`check_tests/src/jwt_tests.rs`). The test
  applications are written for the tests; no Java version with the fault was run.
- **Also:** an operating system command in `kid` (`active_checks/src/checks/jwt_kid.rs`), shown by
  the delay of a ping of 127.0.0.1 or by a Collaborator lookup; tests in `jwt_kid_tests.rs`, and
  by hand against an application that hands `kid` to a shell.
- **Missing:** a comparison with the BApp itself; what it sends is known from memory only.

### 20. IIS Tilde Enumeration Scanner: yes

Uses the Windows 8.3 short name behaviour of IIS to enumerate file names.

Checked against the code at `71a7978d` on 2026-12-25: a search of the discovery, scan and
engagement code for "tilde", "short name" and "8.3" found nothing, so the row was right.

- **Exists:** `engine/src/iis_short_names.rs`: detection (a pattern that matches every short
  name against one that matches none, over four methods and eight URL endings) and
  listing of the names of one folder, with numbers after the tilde and extensions. From
  the site map (**Engagement tools > List IIS short names**, `src/short_names_ui.rs`),
  `webprobe-headless shortnames` and the agent tool `iis_short_names`
  (`docs/HEADLESS-API.md` "IIS short names"). A request cap, requests at once, a delay
  between requests, Pause, Resume and Stop; the scope is asked before each request.
- **Evidence:** tests `iis_short_names::tests` (a stand-in that shortens names as Windows
  does and answers as IIS does: the classic 404 and 400, only some methods and endings,
  pages that differ only in text, no one-character wildcard; a server without the
  behaviour; scope, cap, pause, stop, delay), `a_loopback_server_s_short_names_are_listed_within_the_task_s_scope`,
  `tests/headless_shortnames.rs`, `short_names_ui::tests`. Not run against a real IIS,
  and not compared with the BApp.
- **Not covered:** a name whose `~1` twin was deleted, and guessing the long name behind a
  short one. The run is not a Dashboard task and does not use the scan's resource pool,
  like the other engagement tools.

### 21. Software Vulnerability Scanner: yes

Takes software versions seen in responses and looks up their known vulnerabilities in an online
database (Vulners, which needs a network connection and, for more than a few requests, a key).

- **Exists:** technology and version identification (`engine/src/tech_detect.rs`, "Identify
  technologies", `identify_technologies`, `webprobe-headless tech`; test
  `identify_technologies_reads_captured_responses`), and known vulnerabilities for JavaScript
  libraries (Retire.js) and React2Shell.
- **Added (#2090):** the versions of 18 server products looked up in the CVE List, on this
  machine (`engine/src/cve_list/`). The user downloads the list or reads it from a file
  (`webprobe-headless cve-list`, **Settings > Tasks**); it shows in "Identify technologies",
  `tech`, `identify_technologies` and `known_vulnerabilities`, and as one Tentative issue for each
  host, product and version (`passive.known-vulnerabilities`, an extra check). Unlike the BApp,
  nothing about a target is sent. CISA's list of exploited CVEs, fetched the same way, marks
  those that are on it. `docs/HEADLESS-API.md` "Known vulnerabilities of software versions".
- **Evidence:** `cve_list::tests` (the version rules of the CVE schema, ranges in words, an archive
  cut or damaged at every byte), `known_cves::tests`, `tests/headless_cve_list.rs` (a scan of a
  server on 127.0.0.1). A real archive was read once: `qa/cve-list-2026-12-25`.
- **Not covered:** a third of the CVE records, most from before 2017 among them, name no
  product and are not looked at (the answers say how many; NVD has product data for these and
  could fill the gap). Products outside the table, Microsoft IIS and ASP.NET (their headers show
  no version the records can be compared with); sites of Drupal, Ghost and Joomla, which show too
  little of their version. Not compared with the BApp.

### 22. Sensitive Discoverer: yes

Searches collected traffic for sensitive data with a user-editable list of regular expressions.

Checked against the code at `71a7978d` on 2026-12-25: the secret patterns of `js_recon` were a
fixed table run only by "Find endpoints and secrets" and the recon tool, the passive
disclosure checks have fixed patterns, and the Search tool runs one expression at a time
and keeps none. So the row was right: no saved, editable list existed.

- **Exists:** `engine/src/sensitive/`: a rule list saved with the project (name, pattern,
  parts read, severity, hide in reports), starting as the `js_recon` patterns; a run over
  the history on demand; a follower that runs it over new traffic; finds listed, recorded
  as issues named `Sensitive data: <rule>`, and hidden in HTML, XML, SARIF and JUnit
  reports. From the site map (**Engagement tools > Find sensitive data**,
  `src/sensitive_ui.rs`), `--sensitive-rules FILE` on `webprobe-headless proxy` and
  `scan`, `webprobe-headless sensitive`, and the agent tools `sensitive_rules_get`,
  `sensitive_rules_set` and `sensitive_scan` (`docs/HEADLESS-API.md` "Sensitive data
  rules"). The BApp's own JSON list is read.
- **Slow or huge patterns:** refused past 4,096 characters or 1 MiB compiled; the engine
  does not backtrack; a rule slower than a second on one message is left out of the run;
  checking, running and following are on worker threads.
- **Evidence:** tests `sensitive::tests`, `sensitive_ops::tests`, `mask_tests` in
  `report/src/lib.rs` (no report format holds a find), `tests/headless_sensitive.rs` (a
  scan and a proxy against a server on 127.0.0.1), `sensitive_ui::tests`. Not compared
  with the BApp.
- **Not covered:** the BApp's per-rule section names in an imported list, and its default
  lists for file names. WebSocket messages are not read.

### 23. Bypass Bot Detection: partly

Changes the TLS handshake so that bot filters take Burp for a browser. Knowledge of this one is
limited.

- **Exists:** custom TLS protocols and ciphers in the settings (`src/tools.rs`,
  `support/src/tls.rs`; test `tls_negotiation_narrows_protocols_and_ciphers_only_when_custom`).
- **Missing:** no browser fingerprint profile or control over handshake order was found. Whether
  the cipher setting alone gets past any filter was not tested.

### 24. GraphQL Raider: partly

A message editor tab for GraphQL queries and variables, and scan insertion points inside them.

- **Exists:** the insertion points (see InQL): quoted string arguments, also inside input
  objects, in batched bodies and in a GET `query` parameter, and every value of `variables`.
- **Exists too:** the editor tab (NX-17).
- **Added (#1752):** a number written into a query is an insertion point (`user(id: 5)` had none
  inside the query), and so are the strings and numbers of a list (`tags: ["a", "b"]`), the first
  five of a long one, as for a JSON array. A payload
  that is a number takes a number's place as it is; any other goes in as a quoted string, which
  an `ID` and many scalars take, so the server can still read the query
  (`engine/src/insertion.rs` `graphql_value_args`, `graphql_written`; tests
  `a_number_in_a_graphql_query_is_a_point`,
  `the_items_of_a_list_are_points_of_the_argument_that_holds_it`,
  `a_long_list_gives_points_for_its_first_elements_only`,
  `what_a_server_takes_nothing_else_for_is_not_a_point`). These tests were run.
- **Added (#1752):** a query sent as the whole body with `Content-Type: application/graphql`
  has the same points inside it (test `a_query_sent_as_the_whole_body_has_its_points`, run).
- **Not points, by choice:** enum values and booleans. A server takes nothing else in their
  place.

### 25. Bypass WAF: partly

Adds headers that claim a request comes from a trusted address or host. Knowledge of this one is
limited.

- **Exists:** Match and replace rules can add the headers by hand
  (`engine/src/net/match_replace.rs`), 403 bypass and the scanner's spoofed client IP check try
  them.
- **Missing:** a one-step preset for all traffic.

### 26. Collaborator Everywhere: partly

Adds Collaborator addresses to headers of all in-scope traffic as it passes, to reveal hidden
back-end requests.

- **Exists:** the scan check of the same idea, once per host
  (`engine/src/scan_checks/collaborator_everywhere.rs`; tests
  `collaborator_everywhere_builds_burps_request_set`,
  `collaborator_everywhere_sends_the_sni_probe_to_a_tls_lab`).
- **Missing:** injection into proxied traffic without starting a scan.

### 27. JSON Web Token Attacker: partly

Applies a chosen JWT attack to a chosen token by hand, including key confusion and attacks on
encrypted tokens. Knowledge of this one is limited.

- **Exists:** the automatic checks, and choosing an attack for a token by hand in the "JSON Web
  Token" tab (see JWT Editor), which also decrypts and encrypts JWE.
- **Missing:** attacks on encrypted tokens themselves (padding and invalid-curve oracles).

### 28. Server-Side Prototype Pollution Scanner: partly

Detects server-side prototype pollution with several non-destructive techniques.

Checked against the code at `7bb9265f` on 2026-12-25: only the JSON indentation probe in a JSON
body's `__proto__` was there, so the row was right. The rest is added since.

- **Exists:** `active_checks/src/checks/proto_pollution_checks.rs` (`active.server-side-prototype-pollution`,
  one of WebProbe's own checks). Three techniques: JSON indentation, a name in the CORS
  `Access-Control-Expose-Headers` header, and HEAD missing from `Allow`. Each through `__proto__`
  and `constructor.prototype` in a JSON body, and through parameters of the query string or of a
  form body in four spellings.
  What was set is set back in the same run, also when the scan is stopped, and the issue says
  whether the effect is gone. A host that keeps a property is given no other one.
- **Evidence:** `each_technique_is_found_through_each_vector_and_put_back`,
  `a_stop_at_any_request_does_not_leave_a_property_behind`,
  `a_host_that_keeps_a_property_is_left_alone_until_it_is_restarted`; by hand against
  applications on Express 4.17.1 and 4.22.3.
- **Missing, on purpose:** the status technique (what is left of it makes `new Response()` throw
  in the server until it is restarted), the charset technique (`content-type`) and the ones that
  change how query strings are read (`parameterLimit`, `allowDots`). So a vulnerable application
  on current Express without the `cors` package is not found through a route that takes only POST.
- **Missing:** multipart bodies, and detection through a Collaborator.

### 29. Java Deserialization Scanner: partly

Sends known gadget chains, confirmed by delays or Collaborator callbacks, to show that a Java
deserialization point is exploitable.

- **Exists:** passive "Serialized object in HTTP message" (`engine/src/passive_pack.rs`; test
  `serialized_object_in_http_message`) and an extra check that names a class which cannot exist
  and reads the error (`engine/src/scan_checks/crypto_checks.rs` `DeserializationProbe`).
- **Missing:** gadget chains, delay and Collaborator confirmation, a way to try a chosen payload.

### 30. ViewState Editor: yes

Decodes ASP.NET ViewState in the message editor and lets the tester change it.

Checked against the code at `71a7978d` on 2026-12-25: before this, WebProbe read
ViewState only inside the passive "without MAC" check (`engine/src/passive_pack.rs`
`viewstate`), which answers one question and builds no tree. Nothing showed or edited it.

- **Exists:** a **ViewState** tab in the message editor (`src/viewstate_tab.rs`), offered
  when a request or page holds `__VIEWSTATE` or `__EVENTVALIDATION`. It shows the values
  as a tree, says whether the value has a MAC, has none or is encrypted, changes a value,
  and writes the result into the message with the MAC kept, removed or made again from
  the validation key. The same from `webprobe-headless viewstate` and the agent tools
  `viewstate_decode` and `viewstate_edit` (`engine/src/viewstate/`,
  `docs/HEADLESS-API.md` "ASP.NET ViewState"). Both formats are read:
  `ObjectStateFormatter` (ASP.NET 2.0 and later) and the `LosFormatter` text of 1.x.
- **Evidence:** tests `viewstate::tests` (every token read and written back, MACs against
  values from Python's `hmac`, hostile input), `a_page_s_state_is_changed_signed_and_accepted_by_its_server`
  (a loopback server that takes a post back only with the right MAC),
  `tests/headless_viewstate.rs`, and the tab's `viewstate_tab::tests`. Not compared with
  the BApp, and not run against a real ASP.NET server.
- **Not covered:** decrypting an encrypted value, the purpose-derived keys of ASP.NET 4.5
  (which encrypts whatever it protects), state split over several fields, and working
  out the generator of a page that does not send `__VIEWSTATEGENERATOR`.
- **One reader more than needed:** the passive check keeps its own reader, which follows
  Burp byte for byte. `viewstate::scanner_reports` asks it, so the tab says when the
  check reports the value. Making the check use the new reader waits for the move of
  the checks into their own crate (#2001).

## Software versions: sources of known vulnerabilities

Looked at on 2026-12-25 for row 21, to see whether a lookup can work without a network
connection and under a licence that allows it. The CVE List was then built on (#2090, row 21
above); this section is the research before it. What "read" means below: the
text was fetched and read that day; "not read" means the page could not be fetched from the
build machine, and what is said about it is from memory and has to be checked before anyone
relies on it.

| Source | What it holds | Offline | Licence |
|---|---|---|---|
| Vulners (the BApp's source) | CVEs by software and version | no: an online API with a key | not looked at |
| CVE List V5 (`CVEProject/cvelistV5`) | every CVE record; `affected` has vendor, product and version ranges | yes: a zip of all records each day (712 MB on 2026-12-25), and hourly changes (0.4 MB) | CVE Terms of Use, **read** on cve.org (in a browser, on 2026-12-25) and in the SPDX copy (`cve-tou`): free to copy, change and pass on, when MITRE's copyright designation and the licence go with each copy |
| NVD data feeds | CVE records with CPE names and version ranges | yes, as downloads | **not read** at the source (the site answered 403). Search results that quote it say: public domain; a program that uses the API is asked to show that NVD does not endorse it; changed data may not be called NVD's |
| CISA Known Exploited Vulnerabilities | about 1,500 CVEs that are exploited, with vendor and product names | yes: one small JSON file | CC0 1.0, **read** in `cisagov/kev-data` `LICENSE` |
| OSV | advisories for package ecosystems (npm, PyPI, Go, crates, Linux distributions) | yes: a zip for each ecosystem | by source, **read** in OSV's data page: CC-BY 4.0 for most, CC0 or MIT for some |

What follows from it:

- **KEV alone cannot do the job.** It has no version ranges, so it cannot say whether
  `nginx/1.25.3` is affected. It can add "exploited in the wild" to a CVE found another way.
- **OSV is the wrong data for this row.** It is about packages a build pulls in, not about
  the server software a response names. It would suit a lookup for JavaScript and other
  package names, which Retire.js already covers in part.
- **The CVE list or NVD could do it**, each as a file the user downloads (hundreds of
  megabytes), not as data shipped in WebProbe: shipped data is out of date by the next
  morning. WebProbe already treats the Retire.js repository this way: it is found on disk,
  not built in (`engine/src/retirejs.rs`).

**Decided (owner, 2026-12-25):** WebProbe may download and use the CVE List or NVD. The CVE
List is the one to build on: its licence was read, and it needs no key.

## What a tester still needs Java for

Today:

- **Any BApp or other Burp extension.** A Java extension runs in the JVM sidecar; a Python one
  needs Jython, which also runs on Java. That includes Autorize, JS Link Finder and 403 Bypasser
  as BApps, although the last two have native equivalents.
- **Bambdas** (table filters, custom columns, Bambda scan checks and actions). They are Java.
- **The workflows marked partly or no above**, when the missing part is what the job needs.

After NX-3 to NX-19, Java is still needed for:

- extensions outside this list, and a tester's or client's own Montoya extensions;
- Bambdas;
- the gaps in ranks 16 to 30, above all gadget-chain testing, ViewState editing, IIS short names
  and vulnerability lookup by version.

BChecks and WebProbe's Wasm extensions run without Java. Fetching a Java runtime on first use, so
that the remaining cases need no set-up, is issue #1753.
