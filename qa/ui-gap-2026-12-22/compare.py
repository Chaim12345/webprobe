#!/usr/bin/env python3
"""Compare the Burp and WebProbe UI inventories and write the gap list.

    python3 qa/ui-gap-2026-12-22/compare.py BURP.txt WEBPROBE.txt [app/src ...] > GAPS.md

With source directories given, a control the walk did not see is also looked
up among the string literals of the Rust sources: a hit means WebProbe has
the text somewhere the walk did not reach (a dialog, a state that needs a
running scan, a submenu), so it is not counted as missing.

Every control Burp shows (menu item, sub-tab, button, check box, radio, combo
option, table column, short label) is looked up in WebProbe: in the same area,
elsewhere, under a similar name, or not at all.
"""
import difflib
import re
import sys
from collections import OrderedDict, defaultdict

STOP = re.compile(r"\b(burp suite|burp's|burps|burp|webprobe's|webprobe|portswigger)\b")


def norm(s):
    s = s.lower()
    s = re.sub(r"\(tip: [^)]*\)", " ", s)
    s = re.sub(r"\((disabled|rows: \d+)\)|\[x\]|\[ \]|\(o\)|\( \)|\[on\]|\[off\]|\{[^}]*\}", " ", s)
    s = s.replace("…", " ").replace("...", " ").replace("&", "and")
    s = STOP.sub(" ", s)
    s = re.sub(r"[^a-z0-9§+ ]+", " ", s)
    s = re.sub(r"\b(behaviour)\b", "behavior", s)
    return re.sub(r"\s+", " ", s).strip()


def area_of(header):
    """The comparison area of a section header: its main tab, or Settings, or the menu bar."""
    h = header.strip("# ").strip()
    if h.startswith("Settings"):
        return "Settings"
    return h.split(" > ")[0].split(" [")[0].strip()


def items_of(kind, text):
    """Comparable items of one inventory line."""
    out = []
    if kind == "tabs":
        for t in text.split("|"):
            t = t.strip().lstrip("*")
            if t and not re.fullmatch(r"\d+( ×)?", t) and t not in ("+", "inv"):
                out.append(("tab", t))
    elif kind == "table":
        text = re.sub(r"\(rows: \d+\)", "", text)
        for t in text.split("|"):
            t = t.strip()
            if t and t != "null":
                out.append(("column", t))
    elif kind in ("combo", "list"):
        tip = re.search(r"\(tip: [^)]*\)", text)
        body = text.replace(tip.group(0), "") if tip else text
        opts = [o.strip().lstrip("*") for o in body.split("|") if o.strip()]
        if len(opts) <= 40:
            for o in opts:
                if len(o) < 80:
                    out.append(("option", o))
    elif kind == "menu":
        t = text.rstrip("> ").strip()
        if t and not t.endswith("----"):
            leaf = t.split(" > ")[-1]
            if not re.search(r"(^| )(to tab \d+|/tmp/|\.json|\.burp|\.wpdb)", leaf.lower()):
                out.append(("menu item", t))
    elif kind in ("button", "check", "radio", "toggle", "link", "item"):
        m = re.search(r"\(tip: ([^)]*)\)", text)
        label = re.sub(r"\(tip: [^)]*\)", "", text)
        label = re.sub(r"\((disabled)\)|\[x\]|\[ \]|\(o\)|\( \)|\[on\]|\[off\]", "", label).strip()
        if not label and m:
            label = m.group(1).strip()
        if label and not re.fullmatch(r"[\d.,:% ]+", label):
            out.append(("check box" if kind == "check" else kind, label))
    elif kind == "label":
        label = re.sub(r"\(tip: [^)]*\)", "", text).strip()
        words = label.split()
        if 1 <= len(words) <= 7 and not re.fullmatch(r"[\d.,:%/ KMGB-]+", label) and not label.endswith(":") or (label.endswith(":") and len(words) <= 5):
            if not re.search(r"\d{3,}|127\.0\.0\.1|localhost|http/", label.lower()):
                out.append(("label", label.rstrip(":")))
    return out


def parse(path):
    """area -> OrderedDict[(kind, normalised)] = (display text, section)"""
    areas = defaultdict(OrderedDict)
    area, section, ctx = "?", "?", None
    for raw in open(path, encoding="utf-8", errors="replace"):
        line = raw.rstrip("\n")
        if line.startswith("# "):
            area = "Menu bar" if "MENU BAR" in line else "Top bar" if "TOP BAR" in line else area
            section = line[2:]
            ctx = None
            continue
        if line.startswith("## "):
            section = line[3:]
            area = area_of(line[3:])
            ctx = None
            continue
        s = line.strip()
        if s.startswith("context menu on "):
            ctx = s[len("context menu on "):].rstrip(":")
            continue
        m = re.match(r"([a-z ]+): ?(.*)$", s)
        if not m:
            continue
        kind, text = m.group(1), m.group(2)
        in_ctx = line.startswith("    ") and ctx is not None
        if not in_ctx:
            ctx = None if not line.startswith("    ") else ctx
        for k, t in items_of(kind, text):
            if in_ctx and k == "menu item":
                k = "context menu item"
            key = (k, norm(t))
            if not key[1]:
                continue
            where = section + (" [menu on " + ctx + "]" if in_ctx else "")
            areas[area].setdefault(key, (t, where))
    return areas


def source_literals(dirs):
    """Normalised string literals of every .rs file under dirs."""
    import os
    lits = set()
    for d in dirs:
        for base, _, files in os.walk(d):
            for f in files:
                if not f.endswith(".rs"):
                    continue
                try:
                    text = open(os.path.join(base, f), encoding="utf-8", errors="replace").read()
                except OSError:
                    continue
                for m in re.finditer(r'"((?:[^"\\\n]|\\.){2,120})"', text):
                    n = norm(m.group(1).replace('\\"', '"'))
                    if n:
                        lits.add(n)
    return lits


def main():
    burp, wp = parse(sys.argv[1]), parse(sys.argv[2])
    literals = source_literals(sys.argv[3:]) if len(sys.argv) > 3 else set()
    wp_all = {}
    for a, d in wp.items():
        for (k, n), (t, where) in d.items():
            wp_all.setdefault(n, []).append((a, k, t, where))
    wp_norms = list(wp_all)
    order = ["Menu bar", "Top bar", "Dashboard", "Target", "Proxy", "Intruder", "Repeater", "Collaborator",
             "Sequencer", "Decoder", "Comparer", "Logger", "Organizer", "Extensions", "Academy", "Discover", "Settings"]
    areas = [a for a in order if a in burp] + [a for a in burp if a not in order]
    rows, summary = [], []
    for a in areas:
        same = moved = similar = insrc = missing = 0
        gaps = []
        for (k, n), (t, where) in burp[a].items():
            here = {nn for (kk, nn) in wp.get(a, {})}
            if n in here:
                same += 1
                continue
            if n in wp_all:
                moved += 1
                other = wp_all[n][0]
                gaps.append((k, t, where, "elsewhere", "%s (%s)" % (other[3], other[1])))
                continue
            close = difflib.get_close_matches(n, list(here), n=1, cutoff=0.84) or \
                difflib.get_close_matches(n, wp_norms, n=1, cutoff=0.9)
            if close:
                similar += 1
                o = wp_all[close[0]][0]
                gaps.append((k, t, where, "similar", "%s: \"%s\"" % (o[3], o[2])))
                continue
            leaf = norm(t.split(" > ")[-1])
            if literals and (n in literals or (leaf and len(leaf) > 3 and leaf in literals)):
                insrc += 1
                gaps.append((k, t, where, "in source", ""))
                continue
            missing += 1
            gaps.append((k, t, where, "missing", ""))
        total = same + moved + similar + insrc + missing
        summary.append((a, total, same, moved, similar, insrc, missing))
        rows.append((a, gaps))
    print("# UI gap list: Burp Suite Professional 2026.11.3 against WebProbe (parity/2026-11-17)\n")
    print("Generated by qa/ui-gap-2026-12-22/compare.py from the two text inventories in this folder.\n")
    print("| Area | Burp controls | Same place | Elsewhere in WebProbe | Similar name | In the source, not reached by the walk | Not found |")
    print("|---|---:|---:|---:|---:|---:|---:|")
    tot = [0] * 6
    for a, total, same, moved, similar, insrc, missing in summary:
        print("| %s | %d | %d | %d | %d | %d | %d |" % (a, total, same, moved, similar, insrc, missing))
        for i, v in enumerate((total, same, moved, similar, insrc, missing)):
            tot[i] += v
    print("| **Total** | **%d** | **%d** | **%d** | **%d** | **%d** | **%d** |\n" % tuple(tot))
    for a, gaps in rows:
        miss = [g for g in gaps if g[3] == "missing"]
        if not gaps:
            continue
        print("## %s\n" % a)
        if miss:
            print("### Not found in WebProbe (%d)\n" % len(miss))
            print("| Kind | Burp shows | Where in Burp |")
            print("|---|---|---|")
            for k, t, where, _, _ in miss:
                print("| %s | %s | %s |" % (k, t.replace("|", "/"), where.replace("|", "/")))
            print()
        src = [g for g in gaps if g[3] == "in source"]
        if src:
            print("### In WebProbe's source, not reached by the walk (%d)\n" % len(src))
            print("To check by hand: the text exists, the walk did not open the place it is shown.\n")
            print("| Kind | Burp shows | Where in Burp |")
            print("|---|---|---|")
            for k, t, where, _, _ in src:
                print("| %s | %s | %s |" % (k, t.replace("|", "/"), where.replace("|", "/")))
            print()
        other = [g for g in gaps if g[3] not in ("missing", "in source")]
        if other:
            print("### Found elsewhere or under a similar name (%d)\n" % len(other))
            print("| Kind | Burp shows | Where in Burp | WebProbe |")
            print("|---|---|---|---|")
            for k, t, where, how, note in other:
                print("| %s | %s | %s | %s: %s |" % (k, t.replace("|", "/"), where.replace("|", "/"), how, note.replace("|", "/")))
            print()
    # WebProbe-only areas, as counts.
    print("## Only in WebProbe (counts)\n")
    burp_norms = {n for d in burp.values() for (_, n) in d}
    print("| Area | Controls with no Burp counterpart |")
    print("|---|---:|")
    for a, d in wp.items():
        extra = sum(1 for (_, n) in d if n not in burp_norms)
        print("| %s | %d |" % (a, extra))


if __name__ == "__main__":
    main()
