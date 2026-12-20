#!/usr/bin/env python3
"""Regression for #570: scripts/uar/mcp.py `key` and `type` must send the
field the server reads (`key`), as scripts/uar/driver.py does."""
import importlib.util
from pathlib import Path
import contextlib
import io
import unittest

UAR = Path(__file__).with_name("uar")


def load(name):
    spec = importlib.util.spec_from_file_location(name, UAR / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


mcp = load("mcp")


class FakeClient:
    calls = []

    def call(self, name, args):
        FakeClient.calls.append((name, args))
        return {"content": [{"type": "text", "text": "ok"}]}

    def close(self):
        pass


def run(argv):
    FakeClient.calls = []
    real = mcp.Client
    mcp.Client = FakeClient
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            rc = mcp.main(argv)
    finally:
        mcp.Client = real
    return rc, list(FakeClient.calls)


class UarMcpFields(unittest.TestCase):
    def test_key_sends_the_key_field(self):
        rc, calls = run(["key", "ctrl+k"])
        self.assertEqual(rc, 0)
        self.assertEqual(calls, [("keyboard_input", {"key": "ctrl+k"})])

    def test_type_sends_literal_text_in_the_key_field(self):
        rc, calls = run(["type", "hello world"])
        self.assertEqual(rc, 0)
        self.assertEqual(calls, [("keyboard_input", {"key": "text:hello world"})])

    def test_no_subcommand_sends_the_wrong_text_field(self):
        for argv in (["key", "Enter"], ["type", "x"]):
            _, calls = run(argv)
            for _, args in calls:
                self.assertNotIn("text", args)


if __name__ == "__main__":
    unittest.main()
