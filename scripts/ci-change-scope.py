#!/usr/bin/env python3
"""Classify CI changes conservatively. Unknown paths/history run full CI.

Job outputs:
  run_ci  false only when every changed path is documentation.
  full    false for documentation and for a draft pull request: a draft gets
          the lints and the tests of the crates it changes, and the whole
          suite once it is marked ready.
  tests   the nextest filter of the crates a draft changes.
"""
import json
import os
from pathlib import Path, PurePosixPath
import subprocess
import tomllib

ROOT = Path(__file__).resolve().parent.parent
ALL_TESTS = "all()"


def docs_only_path(path):
    """True for a path that no build, test or gate reads."""
    p = PurePosixPath(path)
    # Review-service configuration: read by the service, never by a build.
    if path in {".coderabbit.yaml", ".coderabbit.yml", ".deepsource.toml"}:
        return True
    if p.suffix.lower() not in {".md", ".rst"}:
        return False
    return len(p.parts) == 1 or path.startswith(("docs/", "app/docs/", "notes/"))


def requires_ci(paths):
    """True unless every changed path is proven docs-only."""
    # An empty/incomplete change set must never suppress acceptance.
    return not paths or not all(docs_only_path(p) for p in paths)


def crate_of(path, root=ROOT):
    """The workspace crate whose code or tests `path` is, else None."""
    p = PurePosixPath(path)
    if p.parts[0] != "app" or p.name == "Cargo.toml":
        return None
    app = root / "app"
    for parent in p.parents:
        manifest = root / parent / "Cargo.toml"
        if not manifest.is_file():
            continue
        name = tomllib.loads(manifest.read_text(encoding="utf-8")).get("package", {}).get("name")
        if parent == PurePosixPath("app"):
            # Beside the desktop crate's own code lies what every crate reads
            # (lock file, sidecar, configuration).
            return name if p.parts[1] in {"src", "tests"} else None
        members = tomllib.loads((app / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]["members"]
        return name if str(parent.relative_to("app")) in members else None
    return None


def test_filter(paths, root=ROOT):
    """The tests of the changed crates; every test when a path is in none."""
    crates = {crate_of(p, root) for p in paths if not docs_only_path(p)}
    if not crates or None in crates:
        return ALL_TESTS
    return " or ".join(f"package(={c})" for c in sorted(crates))


def changed_paths(event, git=subprocess.check_output):
    """Paths changed by the push or pull request described by `event`."""
    if "pull_request" in event:
        base = event["pull_request"]["base"]["sha"]
        head = event["pull_request"]["head"]["sha"]
        span = f"{base}...{head}"
    else:
        base, head = event["before"], event["after"]
        if not base.strip("0"):
            raise ValueError("new branch has no trustworthy before revision")
        span = f"{base}..{head}"
    # No rename detection: a code-to-doc rename still includes the code deletion.
    raw = git(["git", "diff", "--no-renames", "--name-only", "-z", span, "--"])
    return [p.decode("utf-8", errors="strict") for p in raw.split(b"\0") if p]


def main():
    """Write the job outputs; any doubt runs full CI."""
    try:
        with open(os.environ["GITHUB_EVENT_PATH"]) as f:
            event = json.load(f)
        paths = changed_paths(event)
        run = requires_ci(paths)
        draft = event.get("pull_request", {}).get("draft") is True
        full = run and not draft
        tests = test_filter(paths) if draft else ALL_TESTS
        print(f"Changed paths: {len(paths)}; expensive CI required: {run}; draft: {draft}")
    except (KeyError, ValueError, OSError, subprocess.CalledProcessError) as error:
        run, full, tests = True, True, ALL_TESTS
        print(f"Cannot prove docs-only change; run full CI: {type(error).__name__}")
    with open(os.environ["GITHUB_OUTPUT"], "a") as f:
        f.write(f"run_ci={str(run).lower()}\nfull={str(full).lower()}\ntests={tests}\n")
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
        if not run:
            f.write("Docs/CodeRabbit-only change: expensive Rust/JVM jobs skipped.\n")
        elif full:
            f.write("Full Rust/JVM CI required.\n")
        else:
            f.write(f"Draft: lints and the tests of `{tests}`. Mark it ready for the full suite.\n")


if __name__ == "__main__":
    main()
