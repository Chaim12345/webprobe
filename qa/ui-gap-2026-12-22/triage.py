#!/usr/bin/env python3
"""Put a verdict on every "Not found" and "In the source" row of a gap list.

    python3 triage.py GAPS.md triage.rules > TRIAGE.md

A rule is `verdict | area | text | note`, all of it by hand: `area` and
`text` are regular expressions for the whole area name and the whole text
Burp shows. The first rule that fits a row decides it. Verdicts: present,
missing (the note names the task), not planned (the note says why), not a
control (the note says what it is). Exits 1 and lists the rows when some have
no verdict; a rule that decides nothing is named on stderr.
"""
import re
import sys
from collections import Counter, OrderedDict

VERDICTS = ("present", "missing", "not planned", "not a control")


def rows(path):
    area = section = None
    for line in open(path, encoding="utf-8"):
        line = line.rstrip("\n")
        if line.startswith("## "):
            area, section = line[3:], None
        elif line.startswith("### "):
            section = line
        elif line.startswith("| ") and section and not line.startswith("| Kind"):
            if "Not found" in section or "source" in section:
                kind, text, where = line.strip("|").split(" | ")[:3]
                yield area, kind.strip(), text.strip(), where.strip()


def main():
    rules = []
    for n, line in enumerate(open(sys.argv[2], encoding="utf-8"), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        verdict, area, text, note = (p.strip() for p in line.split(" | ", 3))
        assert verdict in VERDICTS, f"line {n}: {verdict}"
        rules.append([verdict, re.compile(area), re.compile(text), note, 0, n])
    areas, open_rows, count = OrderedDict(), [], Counter()
    for area, kind, text, where in rows(sys.argv[1]):
        for r in rules:
            if r[1].fullmatch(area) and r[2].fullmatch(text):
                r[4] += 1
                count[r[0]] += 1
                areas.setdefault(area, []).append((r[0], kind, text, where, r[3]))
                break
        else:
            open_rows.append((area, kind, text, where))
    for r in rules:
        if not r[4]:
            print(f"rule on line {r[5]} decides nothing", file=sys.stderr)
    if open_rows:
        for r in open_rows:
            print(" | ".join(r), file=sys.stderr)
        print(f"{len(open_rows)} rows without a verdict, {sum(count.values())} with", file=sys.stderr)
        sys.exit(1)
    print("# UI gap triage\n")
    print("Written by triage.py from the gap list and the verdicts in triage.rules.\n")
    print("| Verdict | Rows |\n|---|---:|")
    for v in VERDICTS:
        print(f"| {v} | {count[v]} |")
    for area, found in areas.items():
        print(f"\n## {area}\n\n| Verdict | Kind | Burp shows | Where in Burp | Note |\n|---|---|---|---|---|")
        for v, kind, text, where, note in sorted(found, key=lambda f: VERDICTS.index(f[0])):
            print(f"| {v} | {kind} | {text} | {where} | {note} |")


if __name__ == "__main__":
    main()
