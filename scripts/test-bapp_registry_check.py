#!/usr/bin/env python3
"""Unit checks for the BApp registry check's parsing and drift comparison."""
import base64
import hashlib
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location(
    "bapp_registry_check", Path(__file__).with_name("bapp_registry_check.py")
)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


# Verdicts arrive on the test runner's own "test ... ..." line (--nocapture).
LOADED = (
    "running 1 test\ntest ext_host::tests::bapp_compat_survey ... "
    "BAPP paramminer-39.bin | loaded, healthy=true | tabs=[] menus=2 "
    "editors=0/0 checks=0/0 generators=0 processors=0 ws=0 session=0 | "
    "unsupported={\"HttpService.host\"} | errors=[]\nok\n"
)
FAILED = (
    "test ext_host::tests::bapp_compat_survey ... "
    "BAPP reshaper-28.bin | LOAD FAILED | java.awt.HeadlessException / at burp.Zx12.<init>\nok\n"
)


def entry(status="loaded", unsupported=()):
    return {
        "key": "x",
        "name": "X",
        "uuid": "u",
        "serial": 1,
        "sha256": "0" * 64,
        "baseline": {"status": status, "unsupported": list(unsupported)},
    }


class ParseTests(unittest.TestCase):
    def test_loaded_line(self):
        out = module.parse_survey_line(LOADED, "/tmp/paramminer-39.bin")
        self.assertEqual(out["status"], "loaded")
        self.assertEqual(out["unsupported"], ["HttpService.host"])

    def test_load_failed_line(self):
        out = module.parse_survey_line(FAILED, "/tmp/reshaper-28.bin")
        self.assertEqual(out["status"], "load_failed")
        self.assertIn("HeadlessException", out["detail"])

    def test_other_bapps_line_is_ignored(self):
        self.assertIsNone(module.parse_survey_line(FAILED, "/tmp/stepper-10.bin"))

    def test_no_verdict(self):
        self.assertIsNone(module.parse_survey_line("thread panicked\n", "/tmp/x-1.bin"))

    def test_unhealthy(self):
        out = module.parse_survey_line(LOADED.replace("healthy=true", "healthy=false"), "/tmp/paramminer-39.bin")
        self.assertEqual(out["status"], "unhealthy")

    def test_empty_set_braces(self):
        out = module.parse_survey_line(LOADED.replace('unsupported={"HttpService.host"}', 'unsupported={}'), "/tmp/paramminer-39.bin")
        self.assertEqual(out["unsupported"], [])

    def test_verdict_on_the_runner_line(self):
        out = module.parse_survey_line(LOADED, "/tmp/paramminer-39.bin")
        self.assertIsNotNone(out)


class CompareTests(unittest.TestCase):
    def test_ok(self):
        verdict, _ = module.compare(
            entry(unsupported=["HttpService.host"]),
            module.parse_survey_line(LOADED, "/tmp/paramminer-39.bin"),
        )
        self.assertEqual(verdict, "ok")

    def test_regression_on_new_unsupported_call(self):
        verdict, detail = module.compare(
            entry(), module.parse_survey_line(LOADED, "/tmp/paramminer-39.bin")
        )
        self.assertEqual(verdict, "regression")
        self.assertIn("HttpService.host", detail)

    def test_regression_on_worse_status(self):
        verdict, _ = module.compare(
            entry(), module.parse_survey_line(FAILED, "/tmp/reshaper-28.bin")
        )
        self.assertEqual(verdict, "regression")

    def test_improved_status(self):
        verdict, _ = module.compare(
            entry(status="load_failed"),
            module.parse_survey_line(FAILED.replace("LOAD FAILED", "loaded, healthy=true | tabs=[] menus=0 editors=0/0 checks=0/0 generators=0 processors=0 ws=0 session=0 | unsupported=[] | errors=[]").replace(" | java.awt.HeadlessException / at burp.Zx12.<init>", ""), "/tmp/reshaper-28.bin"),
        )
        self.assertEqual(verdict, "improved")

    def test_improved_on_fewer_unsupported(self):
        verdict, _ = module.compare(
            entry(unsupported=["a", "b"]),
            {"status": "loaded", "unsupported": ["a"], "errors": []},
        )
        self.assertEqual(verdict, "improved")

    def test_harness_error(self):
        verdict, _ = module.compare(entry(), None)
        self.assertEqual(verdict, "harness_error")

    def test_a_signature_late_in_a_long_message_is_found(self):
        e = entry(status="load_failed")
        e["baseline"]["failure_signature"] = "HeadlessException"
        line = "BAPP reshaper-28.bin | LOAD FAILED | " + "x" * 2000 + " java.awt.HeadlessException\n"
        out = module.parse_survey_line(line, "/tmp/reshaper-28.bin")
        self.assertEqual(module.compare(e, out)[0], "ok")

    def test_load_failed_with_matching_signature_is_ok(self):
        e = entry(status="load_failed")
        e["baseline"]["failure_signature"] = "ReshaperComponent"
        verdict, _ = module.compare(
            e, {"status": "load_failed", "detail": "sidecar closed stdout; at synfron.reshaper.burp.ui.components.ReshaperComponent.initComponents"},
        )
        self.assertEqual(verdict, "ok")

    def test_load_failed_with_a_different_reason_is_drift(self):
        e = entry(status="load_failed")
        e["baseline"]["failure_signature"] = "ReshaperComponent"
        verdict, detail = module.compare(
            e, {"status": "load_failed", "detail": "a jar with the Montoya API not found"},
        )
        self.assertEqual(verdict, "regression")
        self.assertIn("differently", detail)


class BundleCacheTests(unittest.TestCase):
    PAYLOAD = b"pinned bundle fixture"
    DIGEST = __import__("hashlib").sha256(PAYLOAD).hexdigest()

    def setUp(self):
        self.folder = tempfile.mkdtemp()
        self.src = Path(self.folder) / "store.bin"
        self.src.write_bytes(self.PAYLOAD)
        self.url = "file://" + str(self.src)
        self.dest = str(Path(self.folder) / "cache" / "x-1.bin")

    def test_good_cache_hit_skips_the_download(self):
        os.makedirs(os.path.dirname(self.dest))
        with open(self.dest, "wb") as f:
            f.write(self.PAYLOAD)
        # A URL that fails if it is fetched proves the cache was trusted.
        self.assertFalse(module.ensure_bundle("file:///nonexistent", self.DIGEST, self.dest))

    def test_bad_cache_hit_is_refetched_once(self):
        os.makedirs(os.path.dirname(self.dest))
        with open(self.dest, "wb") as f:
            f.write(b"partial")
        self.assertTrue(module.ensure_bundle(self.url, self.DIGEST, self.dest))
        with open(self.dest, "rb") as f:
            self.assertEqual(f.read(), self.PAYLOAD)
        self.assertEqual(module.sha256_of(self.dest), self.DIGEST)

    def test_miss_downloads(self):
        self.assertTrue(module.ensure_bundle(self.url, self.DIGEST, self.dest))
        self.assertEqual(module.sha256_of(self.dest), self.DIGEST)

    def test_changed_upstream_leaves_the_new_bytes_for_the_caller_to_flag(self):
        self.src.write_bytes(b"new build")
        self.assertTrue(module.ensure_bundle(self.url, self.DIGEST, self.dest))
        self.assertNotEqual(module.sha256_of(self.dest), self.DIGEST)


class StoreListTests(unittest.TestCase):
    def test_currentlist_parse(self):
        rec = "Type: 1000\nVersion: 0\nUuid: abc123\nExtensionType: 1\nName: Param Miner\nSerialVersion: 39\nDownloadUrl: https://portswigger.net/bappstore/bapps/download/abc123/39\n"
        blob = base64.b64encode(rec.encode()).decode()
        with tempfile.NamedTemporaryFile("w", suffix=".list", delete=False) as f:
            f.write("Version: 0\n\n" + blob + "\n")
            path = f.name
        store = module.fetch_currentlist(path)
        self.assertIn("abc123", store)
        self.assertEqual(store["abc123"]["Name"], "Param Miner")
        self.assertEqual(store["abc123"]["SerialVersion"], "39")

    def test_multi_record_blob(self):
        recs = "Name: A\nUuid: u1\nSerialVersion: 1\n\nName: B\nUuid: u2\nSerialVersion: 2\n"
        blob = base64.b64encode(recs.encode()).decode()
        with tempfile.NamedTemporaryFile("w", suffix=".list", delete=False) as f:
            f.write("Version: 0\n\n" + blob + "\n")
            path = f.name
        store = module.fetch_currentlist(path)
        self.assertEqual({store["u1"]["Name"], store["u2"]["Name"]}, {"A", "B"})


if __name__ == "__main__":
    unittest.main()
