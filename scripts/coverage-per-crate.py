#!/usr/bin/env python3
"""Per-crate line coverage from a cargo-llvm-cov JSON report (roadmap F-17).

Reads `cargo llvm-cov --workspace --json` output and prints a per-crate
markdown table (covered/instrumented lines and percent). The table is the
published number CI reports; the required-crates check keeps the report
honest: a crate that drops out of instrumentation fails the job instead of
silently vanishing from the table.

Required crates are the split-era successors of the roadmap's named modules
("net, codec, scan and ext_host", ROADMAP-NEXT-2026-11-22.md, written before
the crate split): engine (+ core, h2, upstream, rt) is net, analysis (+
scan_state and the check crates) is scan, ext_process is ext_host, codec is
codec. The check names the one crate each module maps to most directly;
the full table still covers every member.

Usage: coverage-per-crate.py coverage.json [--summary PATH] [--markdown PATH]
Exit 1 when a required crate is missing from the report or instruments no
lines.
"""

import argparse
import json
import sys

# Roadmap module -> workspace crate directory measured for it.
REQUIRED = {
    "net": "engine",
    "codec": "codec",
    "scan": "analysis",
    "ext_host": "ext_process",
}

# Crates are app/<member>/ directories; the root package's own sources are
# app/src and report as "webprobe".
ROOT_PACKAGE = "webprobe"


def crate_of(filename, members):
    """The workspace crate a covered file belongs to, or None."""
    parts = filename.replace("\\", "/").split("/")
    try:
        app = parts.index("app")
    except ValueError:
        return None
    if len(parts) <= app + 1:
        return None
    first = parts[app + 1]
    if first == "src":
        return ROOT_PACKAGE
    if first in members:
        return first
    return None


def aggregate(report, members):
    """crate -> [covered, count] line totals over the report's files."""
    totals = {}
    for data in report.get("data", []):
        for f in data.get("files", []):
            crate = crate_of(f.get("filename", ""), members)
            if crate is None:
                continue
            lines = f.get("summary", {}).get("lines", {})
            count = lines.get("count", 0)
            covered = lines.get("covered", 0)
            slot = totals.setdefault(crate, [0, 0])
            slot[0] += covered
            slot[1] += count
    return totals


def percent(covered, count):
    return 100.0 * covered / count if count else 0.0


def render(totals):
    """The markdown table, crates ordered by coverage ascending."""
    rows = ["| Crate | Lines covered | Lines instrumented | Coverage |",
            "|---|---:|---:|---:|"]
    for crate, (covered, count) in sorted(
        totals.items(), key=lambda kv: (percent(*kv[1]), kv[0])
    ):
        rows.append(f"| {crate} | {covered} | {count} | {percent(covered, count):.1f}% |")
    return "\n".join(rows) + "\n"


def check_required(totals):
    """The first failing (module, crate, reason), or None."""
    for module, crate in REQUIRED.items():
        covered, count = totals.get(crate, [0, 0])
        if count == 0:
            return (module, crate, "no instrumented lines in the report")
        if covered == 0:
            return (module, crate, "0 covered lines")
    return None


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("report", help="cargo llvm-cov --json output")
    p.add_argument("--summary", help="GitHub step summary file to append to")
    p.add_argument("--markdown", help="write the table to this file")
    p.add_argument(
        "--members",
        default=",".join(sorted({
            "agent", "analysis", "bambda", "bcheck", "browser", "codec", "collab",
            "core", "crawl", "engine", "ext_process", "glenv", "h2",
            "inspector", "intruder", "js_static", "primitives",
            "repeater_run", "report", "rt", "scan_state", "session",
            "setup_page", "stored", "support", "tls_cert", "upstream",
            "url_payloads", "variations", "xss",
        })),
        help="comma-separated workspace member directory names",
    )
    args = p.parse_args()
    members = set(args.members.split(","))
    with open(args.report) as fh:
        report = json.load(fh)
    totals = aggregate(report, members)
    table = render(totals)
    sys.stdout.write(table)
    if args.markdown:
        with open(args.markdown, "w") as fh:
            fh.write(table)
    if args.summary:
        with open(args.summary, "a") as fh:
            fh.write("## Per-crate line coverage (roadmap F-17)\n\n")
            fh.write(table)
    failing = check_required(totals)
    if failing:
        module, crate, reason = failing
        print(
            f"required module {module} (crate {crate}): {reason}",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
