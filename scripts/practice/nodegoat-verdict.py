#!/usr/bin/env python3
"""Judge one NodeGoat scan from the files nodegoat.sh leaves in a directory.

Prints a Markdown summary. Exit: 0 the required flaws are reported, 1 they are
not, 2 the run does not count (the target died or there is no report).
"""
import collections
import json
import pathlib
import re
import sys
import xml.etree.ElementTree as ET

# Id, flaw, issue name, path or location. The ids are those of the flaw list
# of 2026-12-25; the required ones were all reported by a full scan of
# 2026-12-27.
FLAWS = [
    ("N1", "Server-side JavaScript injection in contributions", r"JavaScript.*injection", r"^/contributions"),
    ("N2", "NoSQL injection in allocations", r"NoSQL|JavaScript.*injection", r"^/allocations"),
    ("N3", "NoSQL operator injection at login", r"NoSQL", r"(?i)^/login"),
    ("N4", "Reflected XSS at login", r"(?i)cross-site scripting", r"(?i)^/login"),
    ("N5", "Reflected XSS at sign-up", r"(?i)cross-site scripting", r"^/signup"),
    ("N6", "XSS in the profile", r"(?i)cross-site scripting", r"^/profile"),
    ("N7", "Stored XSS in memos", r"(?i)stored.*cross-site scripting|cross-site scripting.*stored", r"^/memos"),
    ("N10", "Cross-site request forgery", r"(?i)request forgery", r"^/(profile|contributions|memos|benefits)"),
    ("N11", "Open redirection", r"Open redirection", r"^/learn"),
    ("N12", "Server-side request forgery", r"(?i)external service|out-of-band", r"^/research"),
    ("N14", "User names told apart at login", r"Username enumeration", r"(?i)^/login"),
    ("N18", "JavaScript library with known flaws", r"(?i)vulnerable.*(javascript|librar|dependenc)", r""),
]
REQUIRED = ("N1", "N2", "N4", "N6")


def read(path):
    try:
        return path.read_text(errors="replace")
    except OSError:
        return ""


def issues(report):
    """(severity, name, path and location) of every issue of a Burp XML report."""
    out = []
    for issue in ET.parse(report).getroot().iter("issue"):
        where = f"{issue.findtext('path') or ''} {issue.findtext('location') or ''}"
        out.append((issue.findtext("severity") or "", issue.findtext("name") or "", where))
    return out


def times(directory):
    """Lines on where the time went, from the scan's own statistics."""
    try:
        stats = json.loads((directory / "stats.json").read_text())
    except (OSError, ValueError):
        return []
    parts = ", ".join(f"{p['phase']} {p['millis'] / 1000:.0f} s" for p in stats.get("phases", []))
    out = [f"- Phases: {parts}"] if parts else []
    first = [
        f"{kind} {millis / 1000:.0f} s"
        for kind in ("passive", "active")
        if (millis := stats.get(f"first_{kind}_millis")) is not None
    ]
    return out + ([f"- First finding after: {', '.join(first)}"] if first else [])


def judge(directory):
    directory = pathlib.Path(directory)
    app, scan = read(directory / "app.log"), read(directory / "scan.log")
    rc, seconds = (read(directory / "scan.rc").split() + ["?", "?"])[:2]
    alive = read(directory / "alive").strip()
    void = []
    if re.search(r"heap out of memory|FATAL ERROR", app):
        void.append("NodeGoat ran out of memory")
    if re.search(r"^EXIT ", app, re.M):
        void.append("NodeGoat tried to exit")
    if alive != "200":
        void.append(f"NodeGoat did not answer after the scan ({alive or 'no answer'})")
    try:
        found = issues(directory / "report.xml")
    except (OSError, ET.ParseError):
        found = []
        void.append("there is no readable report")

    hit = {
        flaw: any(re.search(name, n) and re.search(where, w) for _, n, w in found)
        for flaw, _, name, where in FLAWS
    }
    if void:
        code, word = 2, "Inconclusive: " + "; ".join(void)
    elif all(hit[flaw] for flaw in REQUIRED):
        code, word = 0, "Pass: the required flaws are reported"
    else:
        missed = ", ".join(flaw for flaw in REQUIRED if not hit[flaw])
        code, word = 1, f"Miss: {missed} not reported"

    peak = [int(k) for k in re.findall(r"scanner_kib=(\d+)", read(directory / "mem.log"))]
    lines = [
        "## NodeGoat scan",
        "",
        f"**{word}**",
        "",
        f"- Scanner exit {rc} after {seconds} s" + (" (time limit)" if rc == "124" else ""),
        f"- Browser crawl: {'started' if 'crawl.browser.started' in scan else 'did not start'}",
        f"- Scanner memory, highest sample: {max(peak) // 1024 if peak else '?'} MiB",
        *times(directory),
        "",
        "| Flaw | | Reported |",
        "|---|---|---|",
    ]
    lines += [f"| {flaw} | {title} | {'yes' if hit[flaw] else 'no'} |" for flaw, title, _, _ in FLAWS]
    counts = collections.Counter((severity, name) for severity, name, _ in found)
    order = {"High": 0, "Medium": 1, "Low": 2}
    lines += ["", f"### {len(found)} issues", "", "| Severity | Issue | Count |", "|---|---|---|"]
    lines += [
        f"| {severity} | {name} | {count} |"
        for (severity, name), count in sorted(counts.items(), key=lambda kv: (order.get(kv[0][0], 3), kv[0][1]))
    ]
    return code, "\n".join(lines)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    code, summary = judge(sys.argv[1])
    print(summary)
    sys.exit(code)
