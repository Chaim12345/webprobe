#!/usr/bin/env python3
"""Compare NodeGoat scans before a change with scans after it.

Usage: nodegoat-compare.py BEFORE... -- AFTER...   (directories nodegoat.sh leaves)

Counts of issues differ from run to run, so only what every run of a side has
is compared: the kinds of issue, and the kinds with the path they are on.
Exit: 0 nothing that every run before had is missing from every run after,
1 a kind of issue is lost, 2 wrong use.
"""
import importlib.util
import json
import pathlib
import statistics
import sys

HERE = pathlib.Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("verdict", HERE / "nodegoat-verdict.py")
verdict = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(verdict)


def of(directory):
    """The kinds of issue of one scan, the kinds with their paths, its times."""
    directory = pathlib.Path(directory)
    found = verdict.issues(directory / "report.xml")
    stats = json.loads((directory / "stats.json").read_text())
    times = {p["phase"]: p["millis"] for p in stats.get("phases", [])}
    times["whole scan"] = sum(times.values())
    for kind in ("passive", "active"):
        if stats.get(f"first_{kind}_millis") is not None:
            times[f"first {kind} finding"] = stats[f"first_{kind}_millis"]
    paths = {(name, where.split()[0].split("?")[0] if where.split() else "") for _, name, where in found}
    return {name for _, name, _ in found}, paths, times


def main(args):
    if args.count("--") != 1 or args[0] == "--" or args[-1] == "--":
        print(__doc__, file=sys.stderr)
        return 2
    cut = args.index("--")
    before, after = [of(d) for d in args[:cut]], [of(d) for d in args[cut + 1:]]
    print("| Time (median) | Before | After |\n|---|---|---|")
    names = dict.fromkeys(name for run in before + after for name in run[2])
    for name in names:
        cells = []
        for side in (before, after):
            values = [run[2][name] for run in side if name in run[2]]
            cells.append(f"{statistics.median(values) / 1000:.0f} s" if values else "")
        print(f"| {name} | {cells[0]} | {cells[1]} |")
    lost = 0
    for at, title in ((0, "Kinds of issue"), (1, "Kinds with their path")):
        always, still = (set.intersection(*(run[at] for run in side)) for side in (before, after))
        ever = set.union(*(run[at] for run in after))
        gone, shaky, new = sorted(always - ever), sorted((always & ever) - still), sorted(still - always)
        lost += len(gone) if at == 0 else 0
        print(f"\n### {title}: {len(always)} in every run before, {len(still)} in every run after\n")
        for word, some in (("In no run after", gone), ("Not in every run after", shaky), ("New in every run after", new)):
            for item in some:
                print(f"- {word}: {item if at == 0 else ' '.join(item)}")
    return 1 if lost else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
