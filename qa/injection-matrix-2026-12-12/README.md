# Injection families: a true and a false test each (#1295), 2026-12-12

One row per family #1295 names. "True" is a test where a page that is
vulnerable gets the issue; "false" is the twin that is not vulnerable and
gets nothing. "Lab" means a real loopback server answers; "simulated" means
a test transport decides from the payload, with no socket.

| Family (Burp issue name) | True | False | Kind |
|---|---|---|---|
| XPath injection | `r10_el_and_xpath_against_a_live_lab` asserting ("XPath injection", "high", "Firm") | `el_and_xpath_are_not_reported_on_a_page_that_only_echoes` | lab |
| Expression Language injection | `r10_el_and_xpath_against_a_live_lab` asserting ("Expression Language injection", "high", "Certain") | `el_and_xpath_are_not_reported_on_a_page_that_only_echoes` | lab |
| SQL injection (second order) | `stage_a4_finds_second_order_sql_injection` and the stored-input test at `app/engine/src/scan/tests.rs:4581` | same tests: `/widget-safe` and `/list` give nothing | lab |
| Python code injection | `real_delays_find_python_and_perl_and_a_safe_page_is_a_miss` (`app/engine/src/scan/timing/code_tests.rs`) | same test, a page that evaluates nothing is a miss | lab (real delays) |
| Perl code injection | same test | same | lab (real delays) |
| Ruby code injection | `real_delays_find_ruby_and_php` (added 2026-12-12) | same test | lab (real delays) |
| PHP code injection | `real_delays_find_ruby_and_php`; `an_unidentified_hit_is_narrowed_to_php_by_its_variant` | same test | lab and simulated |
| Unidentified code injection | `a_hit_no_variant_confirms_stays_unidentified` | `real_delays_find_python_and_perl_and_a_safe_page_is_a_miss` (miss) | simulated |
| Server-side JavaScript code injection | `one_attack_then_two_and_twenty_two_second_pairs_with_a_new_canary_each` (`app/engine/src/scan/timing/ssjs_tests.rs`) | `nothing_delays_nothing_is_reported` | simulated |

Issue names and type ids come from the KnowledgeBase table; the
characterization test `code_injection_languages_have_the_time_based_check`
(`app/engine/src/scan/tests.rs`) pins that each code-injection language is
reported by the time-based check.

Not covered here: a Burp run of the same fixtures (needs Burp 2026.11.3),
and a real lab for Unidentified and server-side JavaScript (both are
simulated transports).
