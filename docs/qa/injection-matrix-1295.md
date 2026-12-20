# Injection families of #1295: true and false fixtures

Each family named in #1295, with a test where the check must report and a
test where it must not. All tests are in the `webprobe-engine` crate; run
them with `cargo test -p webprobe-engine --locked --lib -- <name>`.

| Issue type | True fixture (reported) | False fixture (not reported) |
|---|---|---|
| XPath injection | `r10_el_and_xpath_against_a_live_lab` (scan_checks/tests.rs: boolean differential and XPath error on a loopback lab); `xpath_boolean_detection_requires_a_repeated_true_false_difference` | `el_and_xpath_are_not_reported_on_a_page_that_only_echoes`; `url_encoded_echo_of_a_boolean_payload_is_not_xpath_injection` (scan/tests.rs) |
| SQL injection (second order) | `stage_a4_finds_second_order_sql_injection` (scan/tests.rs: a quote stored by POST /comment breaks GET /report) | same test: a retrieval page that only shows the input (GET /list) raises nothing |
| Code injection: Python, Perl | `real_delays_find_python_and_perl_and_a_safe_page_is_a_miss` (scan/timing/code_tests.rs: a loopback lab with real delays) | same test: the safe page is a miss |
| Code injection: Ruby, PHP | `real_delays_find_ruby_and_php` (code_tests.rs) | `real_delays_find_python_and_perl_and_a_safe_page_is_a_miss` (safe page); `php_echo_check_needs_evaluation` (active_checks.rs: an echo is not evaluation) |
| Code injection, unidentified language | `a_hit_no_variant_confirms_stays_unidentified` (code_tests.rs) | `an_unidentified_hit_is_narrowed_to_php_by_its_variant` (a confirming variant names the language instead) |
| Server-side JavaScript injection | `one_attack_then_two_and_twenty_two_second_pairs_with_a_new_canary_each` (scan/timing/ssjs_tests.rs) | `nothing_delays_nothing_is_reported` (ssjs_tests.rs) |
| Expression Language injection | `r10_el_and_xpath_against_a_live_lab` (EL evaluated on the lab, reported High, Certain) | `el_and_xpath_are_not_reported_on_a_page_that_only_echoes` |

Payload lists and sizes match Burp's: `the_lists_have_burps_sizes_and_order`
(code injection) and `the_normal_payloads_are_burps_byte_for_byte` (SSJS).

Not covered here: a measured false-positive rate on real applications,
which is #609.
