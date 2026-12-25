#!/usr/bin/env python3
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location("scope", Path(__file__).with_name("ci-change-scope.py"))
scope = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scope)


class ScopeTests(unittest.TestCase):
    def test_docs_and_config_only(self):
        self.assertFalse(scope.requires_ci(["README.md", "docs/design.md", "app/docs/guide.rst", ".coderabbit.yaml", ".deepsource.toml", "notes/f9.md"]))

    def test_every_unknown_or_executable_path_requires_ci(self):
        for path in ["app/src/main.rs", "app/Cargo.lock", "app/Cargo.toml", "app/build.rs", "scripts/test.py", ".github/workflows/ci.yml", "docs/example.py", "docs/fixture.json", "qa/craft/test.mjs", "scripts/issue-coverage-baseline.json", "requirements.txt", "app/tests/fixture.md", "notes/fixture.json", "qa/report.md", "app/.deepsource.toml"]:
            with self.subTest(path=path):
                self.assertTrue(scope.requires_ci(["README.md", path]))

    def test_empty_is_not_proven_docs_only(self):
        self.assertTrue(scope.requires_ci([]))

    def test_new_branch_fails_open(self):
        with self.assertRaises(ValueError):
            scope.changed_paths({"before": "0" * 40, "after": "a" * 40})

    def test_pr_uses_three_dot_and_rename_safe_nul_paths(self):
        calls = []
        def git(args):
            calls.append(args)
            return b"docs/a b.md\0app/src/main.rs\0"
        paths = scope.changed_paths({"pull_request": {"base": {"sha": "base"}, "head": {"sha": "head"}}}, git)
        self.assertEqual(paths, ["docs/a b.md", "app/src/main.rs"])
        self.assertIn("base...head", calls[0])
        self.assertIn("--no-renames", calls[0])
        self.assertTrue(scope.requires_ci(paths))

    def test_code_deletion_requires_ci(self):
        self.assertTrue(scope.requires_ci(["app/src/deleted.rs"]))

    def test_git_failure_is_not_a_docs_result(self):
        def fail(args):
            raise subprocess.CalledProcessError(128, args)
        with self.assertRaises(subprocess.CalledProcessError):
            scope.changed_paths({"before": "base", "after": "head"}, fail)

    def test_real_git_code_to_docs_rename_does_not_skip(self):
        with tempfile.TemporaryDirectory() as d:
            def git(*args):
                return subprocess.check_output(["git", "-C", d, *args], stderr=subprocess.STDOUT)
            git("init", "-q")
            git("config", "user.email", "fixture@example.invalid")
            git("config", "user.name", "CI scope fixture")
            Path(d, "source.rs").write_text("fixture")
            git("add", ".")
            git("commit", "-qm", "base")
            base = git("rev-parse", "HEAD").decode().strip()
            Path(d, "source.rs").rename(Path(d, "README.md"))
            git("add", "-A")
            git("commit", "-qm", "rename")
            head = git("rev-parse", "HEAD").decode().strip()
            paths = scope.changed_paths({"before": base, "after": head}, lambda args: git(*args[1:]))
            self.assertEqual(set(paths), {"source.rs", "README.md"})
            self.assertTrue(scope.requires_ci(paths))


class DraftTests(unittest.TestCase):
    def test_a_path_belongs_to_the_nearest_member(self):
        for path, crate in {
            "app/engine/src/net.rs": "webprobe-engine-base",
            "app/agent/src/agent/mod.rs": "webprobe-agent",
            "app/api_client/src/graphql/sdl.rs": "webprobe-api-client",
            "app/project/src/project/db.rs": "webprobe-project",
            "app/h3up/src/lib.rs": "webprobe-h3",
            "app/src/main.rs": "webprobe",
            "app/tests/fixture.md": "webprobe",
        }.items():
            with self.subTest(path=path):
                self.assertEqual(scope.crate_of(path), crate)

    def test_a_path_outside_the_crates_runs_every_test(self):
        for path in ["app/Cargo.lock", "app/Cargo.toml", "app/engine/Cargo.toml", "app/gone/src/lib.rs",
                     "app/.config/nextest.toml", "vendor/egui-pop-phosphor/src/lib.rs", "scripts/test.py",
                     ".github/workflows/ci.yml"]:
            with self.subTest(path=path):
                self.assertEqual(scope.test_filter(["app/src/main.rs", path]), "all()")
        self.assertEqual(scope.test_filter([]), "all()")

    def test_the_filter_names_each_changed_crate_once(self):
        self.assertEqual(
            scope.test_filter(["app/src/a.rs", "app/src/b.rs", "app/engine/src/net.rs", "docs/x.md"]),
            "package(=webprobe) or package(=webprobe-engine-base)")

    def outputs(self, event, paths):
        with tempfile.TemporaryDirectory() as d:
            files = {k: str(Path(d, k)) for k in ("GITHUB_EVENT_PATH", "GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY")}
            Path(files["GITHUB_EVENT_PATH"]).write_text(json.dumps(event))
            with mock.patch.dict(os.environ, files), mock.patch.object(scope, "changed_paths", side_effect=paths):
                scope.main()
            return dict(line.split("=", 1) for line in Path(files["GITHUB_OUTPUT"]).read_text().splitlines())

    def test_only_a_draft_leaves_out_the_full_suite(self):
        code, docs = [["app/engine/src/net.rs"]], [["README.md"]]
        engine = "package(=webprobe-engine-base)"
        for event, paths, want in [
            ({"pull_request": {"draft": True}}, code, ("true", "false", engine)),
            ({"pull_request": {"draft": False}}, code, ("true", "true", "all()")),
            ({"before": "a", "after": "b"}, code, ("true", "true", "all()")),
            ({"pull_request": {"draft": False}}, docs, ("false", "false", "all()")),
            ({"pull_request": {"draft": True}}, ValueError("no history"), ("true", "true", "all()")),
        ]:
            with self.subTest(event=event, paths=paths):
                got = self.outputs(event, paths)
                self.assertEqual((got["run_ci"], got["full"], got["tests"]), want)


if __name__ == "__main__":
    unittest.main()
