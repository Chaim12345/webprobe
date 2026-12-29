#!/usr/bin/env python3
"""Run the engine stage contracts, rejecting silent prerequisite skips.

Run from app/. No API jar, JVM, log or compiled vendor artifact is committed.
"""
import os
from pathlib import Path
import re
import subprocess
import sys


EXPECTED_TESTS = {
    "ext_host::tests::stage1_extension_loads_logs_and_unloads",
    "ext_host::tests::stage2_http_handler_edits_annotates_and_sends",
    "ext_host::tests::stage3_ui_headless_menus_editors_and_utilities",
    "ext_host::tests::stage3_extension_data_round_trips_through_a_project_file",
    "ext_host::tests::stage4_scan_checks_and_engine_calls",
    "ext_host::tests::stage5_proxy_hook_does_not_wait_for_a_scan_check",
    "ext_host::tests::stage6_redirected_system_streams_do_not_loop",
    "ext_host::tests::stage7_legacy_entry_runs_before_initialize_with_a_stand_in",
    "ext_host::tests::stage7_failing_legacy_entry_does_not_stop_initialize_with_a_stand_in",
    "ext_host::tests::stage7_shim_entry_names_are_the_real_burp_names",
    "ext_host::tests::stage8_listener_interface_reports_the_listener_name",
    "ext_host::tests::stage9_insertion_points_and_issue_markers",
}

# The legacy burp.* shim contracts (#636, #659). They compile against
# PortSwigger's published legacy Extender API jar (burp-extender-api 2.3 on
# Maven Central, the same licence as the Montoya API jar CI already fetches),
# pinned by SHA-256 and named by WEBPROBE_BURP_LEGACY_JAR. Nothing of it is
# committed. They are a required, skip-rejecting run of their own.
LEGACY_FILTER = "ext_host::tests::legacy_"
LEGACY_MIN_PASSED = 10
JAR_DEPENDENT_TESTS = (
    "ext_host::tests::legacy_dual_entry_runs_callbacks_then_initialize",
    "ext_host::tests::legacy_entry_failure_does_not_stop_initialize",
    "ext_host::tests::legacy_scan_check_runs_in_real_passive_and_active_scans",
    "ext_host::tests::legacy_update_parameter_adds_a_missing_parameter",
)

# The committed demo-ext.jar sidecar check (issue #602). It does not match
# the stage filter, so it runs as its own invocation with its own summary.
DEMO_TEST = "ext_host::tests::java_sidecar_runs_a_real_montoya_extension"


# CI-4: the Montoya corpus and persistence tests that ci.yml's core job owns
# (`ci-jvm-tests.py corpus`). Their names come from the source, so a test that
# did not run is missed by name, and a filter that matches nothing cannot pass.
CORPUS_FILTERS = ("ext_host::tests::montoya_", "ext_host::tests::persist_")
CORPUS_MIN_TESTS = 50
APP = Path(__file__).resolve().parent.parent / "app"
# The extension host's tests: in the engine and, those that run real scan
# checks or call the agent's tools, in the crates above it. Every run covers
# all of them.
CORPUS_SOURCES = (
    APP / "engine/src/ext_host.rs",
    APP / "active_checks/src/ext_host/tests.rs",
    APP / "agent/src/ext_host/tests.rs",
)
PACKAGES = ("webprobe-engine-base", "webprobe-active-checks", "webprobe-agent")
SUMMARY = re.compile(r"test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored;")


def run_both(args, env):
    """`cargo test <args>` in each package; (exit status, one log) with the
    packages' results added up into a single summary line."""
    log, totals = [], [0, 0, 0]
    for package in PACKAGES:
        output = []
        # Line by line, so a job that times out still shows which test hung.
        with subprocess.Popen(
            ["cargo", "test", "-p", package, "--locked", "--lib", *args],
            env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        ) as process:
            for line in process.stdout:
                print(line, end="", flush=True)
                output.append(line)
        if process.returncode:
            return process.returncode, ""
        text = "".join(output)
        results = SUMMARY.findall(text)
        if len(results) != 1:
            raise ValueError(f"expected exactly one test result from {package}")
        totals = [total + int(n) for total, n in zip(totals, results[0])]
        log.append(SUMMARY.sub("", text))
    log.append(f"test result: ok. {totals[0]} passed; {totals[1]} failed; {totals[2]} ignored;\n")
    return 0, "".join(log)


def corpus_source():
    return "".join(p.read_text(encoding="utf-8") for p in CORPUS_SOURCES)


def corpus_tests(source):
    names = re.findall(
        r"#\[test\]\s*(?:#\[[^\]]*\]\s*)*fn ((?:montoya|persist)_\w+)", source
    )
    return {f"ext_host::tests::{name}" for name in names}


def validate_corpus_log(text, expected):
    if re.search(r"\bskipping\s*:", text, re.IGNORECASE):
        raise ValueError("a corpus test skipped its prerequisites")
    if len(expected) < CORPUS_MIN_TESTS:
        raise ValueError(f"only {len(expected)} corpus tests found in the source")
    executed = set(re.findall(r"^test (\S+) \.\.\.", text, re.MULTILINE))
    missing = expected - executed
    if missing:
        raise ValueError(f"corpus tests absent: {sorted(missing)}")
    results = re.findall(
        r"test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored;", text
    )
    if len(results) != 1:
        raise ValueError("expected exactly one corpus test result")
    passed, failed, ignored = map(int, results[0])
    if passed < len(expected) or failed or ignored:
        raise ValueError(f"expected {len(expected)} passing corpus tests, got {results[0]}")


def run_corpus():
    api = Path(os.environ.get("WEBPROBE_BURP_JAR", ""))
    if not api.is_file():
        raise ValueError("WEBPROBE_BURP_JAR must name the pinned Montoya API jar")
    status, text = run_both(
        ["--", "--test-threads=1", *CORPUS_FILTERS], dict(os.environ, WEBPROBE_REQUIRE_JAVA="1")
    )
    if status:
        return status
    validate_corpus_log(text, corpus_tests(corpus_source()))
    return 0


def validate_log(text):
    if re.search(r"\bskipping\s*:", text, re.IGNORECASE):
        raise ValueError("a required JVM test skipped its prerequisites")
    executed = set(re.findall(r"^test (\S+) \.\.\.", text, re.MULTILINE))
    missing = EXPECTED_TESTS - executed
    if missing:
        raise ValueError(f"required JVM contracts absent: {sorted(missing)}")
    results = re.findall(
        r"test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored;", text
    )
    if len(results) != 1:
        raise ValueError("expected exactly one lib-test result")
    passed, failed, ignored = map(int, results[0])
    if passed < 5 or failed or ignored:
        raise ValueError(f"expected at least 5 passing stage contracts, got {results[0]}")


def validate_demo_log(text):
    """The demo-ext invocation must run exactly the one test, for real."""
    if re.search(r"\bskipping\s*:", text, re.IGNORECASE):
        raise ValueError("the demo-ext sidecar test skipped its prerequisites")
    executed = set(re.findall(r"^test (\S+) \.\.\.", text, re.MULTILINE))
    if DEMO_TEST not in executed:
        raise ValueError(f"demo-ext sidecar test absent from output: {sorted(executed)}")
    results = re.findall(
        r"test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored;", text
    )
    if len(results) != 1:
        raise ValueError("expected exactly one demo-ext test result")
    passed, failed, ignored = map(int, results[0])
    if (passed, failed, ignored) != (1, 0, 0):
        raise ValueError(f"expected the demo-ext test to pass alone, got {results[0]}")


def validate_legacy_log(text):
    """The legacy shim run must execute every named contract, for real."""
    if re.search(r"\bskipping\s*:", text, re.IGNORECASE):
        raise ValueError("a legacy shim test skipped its prerequisites")
    executed = set(re.findall(r"^test (\S+) \.\.\.", text, re.MULTILINE))
    missing = set(JAR_DEPENDENT_TESTS) - executed
    if missing:
        raise ValueError(f"required legacy shim contracts absent: {sorted(missing)}")
    results = re.findall(
        r"test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored;", text
    )
    if len(results) != 1:
        raise ValueError("expected exactly one legacy shim test result")
    passed, failed, ignored = map(int, results[0])
    if passed < LEGACY_MIN_PASSED or failed or ignored:
        raise ValueError(
            f"expected at least {LEGACY_MIN_PASSED} passing legacy shim contracts, got {results[0]}"
        )


def main():
    if sys.argv[1:] == ["corpus"]:
        return run_corpus()
    if sys.argv[1:]:
        raise ValueError(f"unknown arguments: {sys.argv[1:]}")
    java_home = os.environ.get("JAVA_HOME")
    if not java_home:
        raise ValueError("JAVA_HOME must name a full JDK 21")
    for name in ("java", "javac"):
        tool = Path(java_home) / "bin" / name
        subprocess.run([str(tool), "-version"], check=True)
    api = Path(os.environ["WEBPROBE_BURP_JAR"])
    if not api.is_file():
        raise ValueError("the pinned Montoya API jar is missing")
    env = dict(os.environ, WEBPROBE_JAVA=str(Path(java_home) / "bin/java"))
    status, text = run_both(["ext_host::tests::stage", "--", "--test-threads=1", "--nocapture"], env)
    if status:
        return status
    validate_log(text)
    # Issue #602: the committed demo-ext.jar contract, separately invoked so
    # its single-test summary validates independently of the stage run.
    result = subprocess.run(
        ["cargo", "test", "-p", "webprobe-engine-base", "--locked", "--lib",
         DEMO_TEST, "--", "--nocapture"],
        env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    print(result.stdout, end="", flush=True)
    if result.returncode:
        return result.returncode
    validate_demo_log(result.stdout)
    legacy = Path(os.environ.get("WEBPROBE_BURP_LEGACY_JAR", ""))
    if not legacy.is_file():
        raise ValueError("WEBPROBE_BURP_LEGACY_JAR must name the pinned legacy Extender API jar")
    status, text = run_both([LEGACY_FILTER, "--", "--test-threads=1", "--nocapture"], env)
    if status:
        return status
    validate_legacy_log(text)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, KeyError, OSError, subprocess.CalledProcessError) as error:
        print(f"required JVM gate failed: {error}", file=sys.stderr)
        sys.exit(1)
