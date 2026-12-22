#!/usr/bin/env python3
"""Unit checks for the JVM gate's fail-closed output validation."""
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location(
    "ci_jvm_tests", Path(__file__).with_name("ci-jvm-tests.py")
)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


NAMES = "".join(f"test {name} ... ok\n" for name in sorted(module.EXPECTED_TESTS))


class JvmGateTests(unittest.TestCase):
    def test_five_contracts(self):
        module.validate_log(NAMES + "test result: ok. 5 passed; 0 failed; 0 ignored;")

    def test_additional_contracts_allowed(self):
        module.validate_log(NAMES + "test result: ok. 6 passed; 0 failed; 0 ignored;")

    def test_same_count_wrong_names(self):
        renamed = NAMES.replace("stage4_scan_checks_and_engine_calls", "stage4_unrelated")
        with self.assertRaises(ValueError):
            module.validate_log(renamed + "test result: ok. 5 passed; 0 failed; 0 ignored;")

    def test_missing_name(self):
        with self.assertRaises(ValueError):
            module.validate_log("test result: ok. 5 passed; 0 failed; 0 ignored;")

    def test_nocapture_diagnostics_between_name_and_ok(self):
        output = NAMES.replace(" ... ok", " ... diagnostic\nok")
        module.validate_log(output + "test result: ok. 5 passed; 0 failed; 0 ignored;")

    def test_no_summary(self):
        with self.assertRaises(ValueError):
            module.validate_log("cargo succeeded without a test summary")

    def test_empty_filter(self):
        with self.assertRaises(ValueError):
            module.validate_log(NAMES + "test result: ok. 0 passed; 0 failed; 0 ignored;")

    def test_one_contract_removed(self):
        with self.assertRaises(ValueError):
            module.validate_log(NAMES + "test result: ok. 4 passed; 0 failed; 0 ignored;")

    def test_ignored(self):
        with self.assertRaises(ValueError):
            module.validate_log(NAMES + "test result: ok. 5 passed; 0 failed; 1 ignored;")

    def test_failure(self):
        with self.assertRaises(ValueError):
            module.validate_log(NAMES + "test result: FAILED. 5 passed; 1 failed; 0 ignored;")

    def test_prerequisite_skip(self):
        with self.assertRaises(ValueError):
            module.validate_log(
                NAMES + "skipping: no JDK or Montoya API jar\n"
                "test result: ok. 5 passed; 0 failed; 0 ignored;"
            )

    def test_multiple_summaries(self):
        with self.assertRaises(ValueError):
            module.validate_log(NAMES + "test result: ok. 5 passed; 0 failed; 0 ignored;\n" * 2)


LEGACY_NAMES = "".join(f"test {name} ... ok\n" for name in module.JAR_DEPENDENT_TESTS)
LEGACY_OK = LEGACY_NAMES + "test result: ok. 10 passed; 0 failed; 0 ignored;"


class LegacyGateTests(unittest.TestCase):
    def test_legacy_ok(self):
        module.validate_legacy_log(LEGACY_OK)

    def test_legacy_skip_rejected(self):
        with self.assertRaises(ValueError):
            module.validate_legacy_log(
                "skipping: no user-supplied Burp jar\n" + LEGACY_OK
            )

    def test_legacy_missing_name_rejected(self):
        with self.assertRaises(ValueError):
            module.validate_legacy_log(
                LEGACY_NAMES.split("\n", 1)[1] + "test result: ok. 10 passed; 0 failed; 0 ignored;"
            )

    def test_legacy_too_few_rejected(self):
        with self.assertRaises(ValueError):
            module.validate_legacy_log(
                LEGACY_NAMES + "test result: ok. 4 passed; 0 failed; 0 ignored;"
            )

    def test_legacy_failure_rejected(self):
        with self.assertRaises(ValueError):
            module.validate_legacy_log(
                LEGACY_NAMES + "test result: FAILED. 9 passed; 1 failed; 0 ignored;"
            )


DEMO_NAME = f"test {module.DEMO_TEST} ... ok\n"
DEMO_OK = DEMO_NAME + "test result: ok. 1 passed; 0 failed; 0 ignored;"


class DemoGateTests(unittest.TestCase):
    def test_demo_ok(self):
        module.validate_demo_log(DEMO_OK)

    def test_demo_skip_rejected(self):
        with self.assertRaises(ValueError):
            module.validate_demo_log(
                DEMO_NAME
                + "skipping: sidecar prerequisites missing\n"
                + "test result: ok. 1 passed; 0 failed; 0 ignored;"
            )

    def test_demo_absent(self):
        with self.assertRaises(ValueError):
            module.validate_demo_log("test result: ok. 1 passed; 0 failed; 0 ignored;")

    def test_demo_failure(self):
        with self.assertRaises(ValueError):
            module.validate_demo_log(
                DEMO_NAME + "test result: FAILED. 0 passed; 1 failed; 0 ignored;"
            )

    def test_demo_ignored(self):
        with self.assertRaises(ValueError):
            module.validate_demo_log(
                DEMO_NAME + "test result: ok. 0 passed; 0 failed; 1 ignored;"
            )

    def test_demo_extra_passing_test(self):
        with self.assertRaises(ValueError):
            module.validate_demo_log(
                DEMO_NAME
                + "test ext_host::tests::stage1_extension_loads_logs_and_unloads ... ok\n"
                + "test result: ok. 2 passed; 0 failed; 0 ignored;"
            )


CORPUS = {f"ext_host::tests::montoya_{i}" for i in range(module.CORPUS_MIN_TESTS)}
CORPUS_NAMES = "".join(f"test {name} ... ok\n" for name in sorted(CORPUS))
CORPUS_SUMMARY = f"test result: ok. {len(CORPUS)} passed; 0 failed; 0 ignored;"


class CorpusGateTests(unittest.TestCase):
    def rejected(self, text, expected=CORPUS):
        with self.assertRaises(ValueError):
            module.validate_corpus_log(text, expected)

    def test_corpus_ok(self):
        module.validate_corpus_log(CORPUS_NAMES + CORPUS_SUMMARY, CORPUS)

    def test_corpus_skip_rejected(self):
        self.rejected("skipping: no JDK\n" + CORPUS_NAMES + CORPUS_SUMMARY)

    def test_corpus_missing_test_rejected(self):
        self.rejected(CORPUS_NAMES.split("\n", 1)[1] + CORPUS_SUMMARY)

    def test_corpus_empty_filter_rejected(self):
        self.rejected("test result: ok. 0 passed; 0 failed; 0 ignored;", set())

    def test_corpus_failure_rejected(self):
        self.rejected(CORPUS_NAMES + CORPUS_SUMMARY.replace("ok.", "FAILED."))

    def test_corpus_names_come_from_the_source(self):
        source = (
            "#[test]\n    fn montoya_a() {}\n"
            '#[test]\n    #[ignore = "why"]\n    fn persist_b() {}\n'
            "fn montoya_helper() {}\n"
        )
        self.assertEqual(
            module.corpus_tests(source),
            {"ext_host::tests::montoya_a", "ext_host::tests::persist_b"},
        )

    def test_the_real_source_has_the_corpus(self):
        found = module.corpus_tests(module.CORPUS_SOURCE.read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(found), module.CORPUS_MIN_TESTS)
        self.assertIn("ext_host::tests::montoya_persistence_values_match_burp", found)
        self.assertIn("ext_host::tests::persist_deltas_rebuild_the_bridge_snapshot", found)


if __name__ == "__main__":
    unittest.main()
