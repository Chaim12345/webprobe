#!/usr/bin/env python3
"""Generate app/core/src/js_static/tables.tsv from the decoded tables in
docs/specs/R-13-static-js-analysis.research.md (sections 2.2, 2.3, 2.5).

One line per declaration, as Burp declares them (one per receiver pattern):
  role  kind  member  receiver  arg  context  flag  type  display
role: source | sink | preserver. kind: property | call. receiver: empty
for "no receiver" (a bare identifier). arg: argument index, -1 for the
receiver (preservers), empty for a property. type: the sink's base issue
type. For a preserver, flag is 1 when it is a `true` preserver.

Run from the repository root; `--check` fails if the file is out of date.
"""
import re
import sys

DOC = "docs/specs/R-13-static-js-analysis.research.md"
OUT = "app/core/src/js_static/tables.tsv"
EXPECTED = {"source": 69, "sink": 290, "preserver": 51}


def cells(line):
    return [c.strip() for c in line.strip().strip("|").split("|")]


def ticks(cell):
    return re.findall(r"`([^`]*)`", cell)


def receivers(cell):
    out = []
    for part in cell.split(","):
        part = part.strip()
        if part == "(none)":
            out.append("")
        elif part:
            out.append(part.strip("`"))
    return out


def display_for(receiver, member, displays, index, total):
    if len(displays) == 1:
        return displays[0]
    if len(displays) == total:
        return displays[index]
    # More receivers than display strings: a `*.x` pattern shares the
    # string of its plain `x` counterpart.
    plain = receiver[2:] if receiver.startswith("*.") else receiver
    wanted = f"{plain}.{member}" if plain else member
    for d in displays:
        if d == wanted or d.startswith(wanted + "("):
            return d
    return displays[0]


def section(lines, heading):
    start = next(i for i, l in enumerate(lines) if l.startswith(heading))
    end = next(i for i in range(start + 1, len(lines)) if lines[i].startswith("##"))
    return [l for l in lines[start:end] if re.match(r"^\| \d+ \|", l)]


def main():
    lines = open(DOC, encoding="utf-8").read().split("\n")
    rows = []
    for line in section(lines, "### 2.2 Sources"):
        _, member, recv, disp, ctx, flag, _ = cells(line)
        member = member.strip("`")
        recvs, displays = receivers(recv), ticks(disp)
        for i, r in enumerate(recvs):
            d = display_for(r, member, displays, i, len(recvs))
            rows.append(("source", "property", member, r, "", ctx, flag, "", d))
    for line in section(lines, "### 2.3 Sinks"):
        _, family, kind, member, arg, recv, disp, ctx, flag, _ = cells(line)
        member = member.strip("`")
        issue = re.search(r" (\d{7}) ", family + " ").group(1)
        recvs, displays = receivers(recv), ticks(disp)
        for i, r in enumerate(recvs):
            d = display_for(r, member, displays, i, len(recvs))
            rows.append(("sink", kind, member, r, "" if arg == "-" else arg, ctx, flag, issue, d))
    for line in section(lines, "### 2.5 Preservers"):
        _, member, recv, sed, _ = cells(line)
        member = member.strip("`")
        args = [a.strip() for a in sed.strip("`").split(",")]
        arg, flag = ("-1", args[0]) if len(args) == 1 else (args[0], args[1])
        for r in receivers(recv):
            rows.append(("preserver", "call", member, r, arg, "NONE", "1" if flag == "true" else "0", "", ""))
    counts = {role: sum(1 for r in rows if r[0] == role) for role in EXPECTED}
    if counts != EXPECTED:
        sys.exit(f"table sizes {counts} differ from the research document's {EXPECTED}")
    text = "".join("\t".join(r) + "\n" for r in rows)
    if "--check" in sys.argv:
        if open(OUT, encoding="utf-8").read() != text:
            sys.exit(f"{OUT} is out of date: run scripts/gen-js-static-tables.py")
        return
    open(OUT, "w", encoding="utf-8").write(text)
    print(f"{OUT}: {counts}")


if __name__ == "__main__":
    main()
