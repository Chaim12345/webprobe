#!/usr/bin/env python3
"""Fail when the repository tracks an agent tool folder or a session dump.

These are local leftovers (#1688): a session dump can hold tokens and local
paths, and this repository is public. `.gitignore` keeps them out of
`git add -A`; this check catches one added by force or before the ignore.

Usage: check-stray-paths.py            checks `git ls-files`
       check-stray-paths.py --self-test
"""
import fnmatch
import subprocess
import sys

# A path is stray when any of its directories has one of these names...
DIRS = {
    ".agents", ".claude", ".config", ".cursor", ".gemini", ".kiro", ".omp",
    ".opencode", ".pi", ".planning", ".vscode",
}
# ...or its file name matches one of these.
FILES = ["session-*.json", "conversation-*.txt", "opencode.json", "webprobe-ca.pem"]
# Tracked on purpose: cargo-nextest reads its repository configuration only
# from <workspace>/.config/nextest.toml, and CI's test steps depend on it.
ALLOWED = {"app/.config/nextest.toml"}


def stray(path: str) -> bool:
    if path in ALLOWED:
        return False
    parts = path.split("/")
    if any(p in DIRS for p in parts[:-1]):
        return True
    return any(fnmatch.fnmatch(parts[-1], pat) for pat in FILES)


def self_test() -> int:
    bad = [
        ".claude/worktrees/agent-1", "app/.cursor/rules.md", "app/session-12.json",
        "app/conversation-3.txt", "app/opencode.json", "app/webprobe-ca.pem",
        ".vscode/settings.json",
    ]
    good = [
        "app/src/sessions_ui.rs", "docs/session-handling.md", "app/session/src/lib.rs",
        "qa/config/session.json", ".github/workflows/ci.yml", ".gitignore",
        "app/.config/nextest.toml",
    ]
    bad.append("app/.config/hakari.toml")
    wrong = [p for p in bad if not stray(p)] + [p for p in good if stray(p)]
    for p in wrong:
        print(f"self-test: wrong answer for {p}")
    return 1 if wrong else 0


def main() -> int:
    if "--self-test" in sys.argv:
        return self_test()
    out = subprocess.run(
        ["git", "ls-files", "-z"], check=True, capture_output=True
    ).stdout.decode("utf-8", "surrogateescape")
    found = sorted(p for p in out.split("\0") if p and stray(p))
    for p in found:
        print(f"stray path tracked: {p}")
    if found:
        print("Remove these from the commit (git rm --cached); see .gitignore.")
        return 1
    print("check-stray-paths: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
