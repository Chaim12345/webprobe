#!/usr/bin/env python3
"""Tests for scripts/coverage-per-crate.py (roadmap F-17)."""

import importlib.util
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "coverage-per-crate.py")

spec = importlib.util.spec_from_file_location("coverage_per_crate", SCRIPT)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

MEMBERS = {"engine", "codec", "analysis", "ext_process", "intruder"}


def report(*files):
    return {
        "data": [
            {
                "files": [
                    {
                        "filename": name,
                        "summary": {
                            "lines": {"count": count, "covered": covered}
                        },
                    }
                    for name, covered, count in files
                ]
            }
        ]
    }


def main():
    failures = []

    def check(name, cond):
        if not cond:
            failures.append(name)

    # Crate mapping: member dirs, the root package's app/src, and files
    # outside app/ that are ignored.
    check(
        "member crate",
        mod.crate_of("/home/runner/work/w/w/app/engine/src/x.rs", MEMBERS)
        == "engine",
    )
    check(
        "root package",
        mod.crate_of("/home/runner/work/w/w/app/src/main.rs", MEMBERS)
        == "webprobe",
    )
    check(
        "outside app ignored",
        mod.crate_of("/home/runner/work/w/w/scripts/x.py", MEMBERS) is None,
    )
    check(
        "windows separators",
        mod.crate_of("D:\\a\\w\\app\\codec\\src\\lib.rs", MEMBERS) == "codec",
    )

    # Aggregation sums per crate across files and data sections.
    totals = mod.aggregate(
        report(
            ("app/engine/src/a.rs", 6, 10),
            ("app/engine/src/b.rs", 4, 10),
            ("app/codec/src/c.rs", 9, 10),
            ("app/intruder/src/d.rs", 0, 5),
            ("scripts/not-a-crate.py", 100, 100),
        ),
        MEMBERS,
    )
    check("sum per crate", totals["engine"] == [10, 20])
    check("zero coverage counted", totals["intruder"] == [0, 5])
    check("non-crate skipped", "not-a-crate" not in totals and "scripts" not in totals)

    # The table lists every crate with its percent.
    table = mod.render(totals)
    check("table rows", "| engine | 10 | 20 | 50.0% |" in table)
    check("table zero", "| intruder | 0 | 5 | 0.0% |" in table)

    # Required crates: present and measured passes; missing or uninstrumented
    # fails with the module named.
    ok = {crate: [1, 10] for crate in ("engine", "codec", "analysis", "ext_process")}
    check("required pass", mod.check_required(ok) is None)
    missing = mod.check_required({"engine": [1, 10]})
    check("required missing", missing is not None and missing[1] in ("codec", "analysis", "ext_process"))
    zero = dict(ok, engine=[0, 0])
    failing = mod.check_required(zero)
    check("required zero", failing == ("net", "engine", "no instrumented lines in the report"))

    # End to end through the CLI: a report missing a required crate exits 1.
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "cov.json")
        with open(path, "w") as fh:
            json.dump(report(("app/engine/src/a.rs", 5, 10)), fh)
        proc = subprocess.run(
            [sys.executable, SCRIPT, path],
            capture_output=True,
            text=True,
        )
        check("cli missing required fails", proc.returncode == 1)
        check("cli names the module", "required module" in proc.stderr)
        full = os.path.join(tmp, "full.json")
        with open(full, "w") as fh:
            json.dump(
                report(
                    ("app/engine/src/a.rs", 5, 10),
                    ("app/codec/src/c.rs", 8, 10),
                    ("app/analysis/src/s.rs", 3, 10),
                    ("app/ext_process/src/e.rs", 2, 10),
                ),
                fh,
            )
        summary = os.path.join(tmp, "summary.md")
        proc = subprocess.run(
            [sys.executable, SCRIPT, full, "--summary", summary],
            capture_output=True,
            text=True,
        )
        check("cli pass", proc.returncode == 0)
        with open(summary) as fh:
            check("summary written", "Per-crate line coverage" in fh.read())

    if failures:
        print("FAILED: " + ", ".join(failures), file=sys.stderr)
        return 1
    print("test-coverage-per-crate: all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
