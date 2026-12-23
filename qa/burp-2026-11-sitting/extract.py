#!/usr/bin/env python3
"""Tables from the saved output of the sitting. RUNS is $RV_ROOT/runs.

    extract.py summary RUNS                 totals of the reference run
    extract.py rv18 RUNS [WP_REPORT.xml]    did Burp find each GET-reachable miss
    extract.py rv24 RUNS                    issues and payloads on the 15 URLs
    extract.py issues FILE                  a REST or SitAudit issue list
    extract.py requests LOG.jsonl           requests per path of a fixtures log
"""
import base64, collections, json, os, re, sys, urllib.parse, xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))
sys.dont_write_bytecode = True


def plain(path):
    return path.split("?")[0].rstrip("/") or "/"


def segments(parts):
    return b"".join(base64.b64decode(p["data"]) for p in parts if "data" in p).decode("latin-1")


def sent(node):
    """Every request inside a REST evidence tree, as text."""
    if isinstance(node, dict):
        if isinstance(node.get("request"), list):
            yield segments(node["request"])
        for value in node.values():
            yield from sent(value)
    elif isinstance(node, list):
        for value in node:
            yield from sent(value)


def issues(file):
    """(name, path, severity, confidence, requests) from either format."""
    data = json.load(open(file))
    if "issue_events" in data:
        for event in data["issue_events"]:
            i = event.get("issue", {})
            yield (i.get("name", ""), plain(i.get("path", "/")), i.get("severity", ""),
                   i.get("confidence", ""), list(sent(i.get("evidence", []))))
    else:
        for i in data.get("issues", []):
            raw = [base64.b64decode(r).decode("latin-1") for r in i["requests"]]
            path = urllib.parse.urlsplit(i["url"]).path
            yield (i["name"], plain(path), i["severity"].lower(), i["confidence"].lower(), raw)


def target_of(request):
    parts = request.split("\r\n", 1)[0].split(" ")
    return parts[1] if len(parts) > 1 else "/"


def found(file):
    """Where each issue name was reported, counting the locations Burp folded
    into one issue (named in the evidence)."""
    direct, folded = set(), set()
    for name, path, _, _, raw in issues(file):
        direct.add((path, name))
        folded.update((plain(target_of(r)), name) for r in raw)
    return direct, folded


def summary(runs):
    data = json.load(open(f"{runs}/reference/burp-issues.json"))
    m = data["scan_metrics"]
    heads = sum(1 for _ in open(f"{runs}/reference/heads.log", "rb"))
    items = m.get("audit_queue_items_completed") or 0
    names = {n for n, *_ in issues(f"{runs}/reference/burp-issues.json")}
    print(f"status {data.get('scan_status')}, {m.get('total_elapsed_time')} s")
    print(f"audit items {items}, crawl requests {m.get('crawl_requests_made')}, "
          f"audit requests {m.get('audit_requests_made')}, network errors {m.get('audit_network_errors')}")
    print(f"relay saw {heads} requests" + (f", {heads / items:.0f} per audited item" if items else ""))
    dom = sorted(n for n in names if "DOM-based" in n)
    print("DOM analysis ran: " + (f"yes ({len(dom)} DOM-based issue types)" if dom else
          "NO DOM-based issue: Burp's browser probably did not start (see README)"))


def misses():
    """The GET-reachable rows of qa/baseline-2026-12-12/misses.md."""
    keep = False
    for line in open(os.path.join(HERE, "..", "baseline-2026-12-12", "misses.md")):
        if line.startswith("## "):
            keep = line.strip() == "## GET-reachable misses"
        elif keep:
            m = re.match(r"- (.+): `([^`]+)`", line)
            if m:
                yield m[1], plain(m[2])


def rv18(runs, report=None):
    direct, folded = found(f"{runs}/reference/burp-issues.json")
    wp = None
    if report:
        wp = {(plain((i.findtext("path") or "/").strip()), (i.findtext("name") or "").strip())
              for i in ET.parse(report).getroot().iter("issue")}
    rows, counts = [], collections.Counter()
    for name, path in misses():
        burp = "yes" if (path, name) in direct else "folded" if (path, name) in folded else "no"
        mine = "?" if wp is None else "yes" if (path, name) in wp else "no"
        counts[(burp != "no", mine)] += 1
        rows.append(f"| {name} | `{path}` | {burp} | {mine} |")
    print("| issue | path | Burp 2026.11.3 | WebProbe |\n|---|---|---|---|")
    print("\n".join(rows))
    print(f"\n{len(rows)} rows.\n")
    for (burp, mine), n in sorted(counts.items()):
        print(f"- Burp {'found' if burp else 'missed'}, WebProbe found: {mine}: {n}")


def rv24(runs):
    sys.path.insert(0, HERE)
    from make_jobs import RV22, RV23
    sources = [("reference", f"{runs}/reference/burp-issues.json", f"{runs}/reference/heads.log"),
               ("audit alone", f"{runs}/rv24/audit.json", f"{runs}/rv24/heads.log")]
    sources = [s for s in sources if os.path.exists(s[1])]
    loaded = []
    for label, result, heads in sources:
        targets = collections.defaultdict(dict)
        for line in open(heads, encoding="latin-1"):
            parts = line.split("\x1f", 1)[0].split(" ")
            if len(parts) > 2:
                targets[plain(parts[1])][urllib.parse.unquote_to_bytes(parts[1]).decode("latin-1")] = None
        loaded.append((label, list(issues(result)), targets))
    for url in RV22 + RV23:
        path = plain(url)
        print(f"\n## {url}")
        for label, listed, targets in loaded:
            print(f"\n{label}: {len(targets[path])} distinct request targets")
            for name, at, severity, confidence, raw in listed:
                if at == path:
                    print(f"- {name} ({severity}, {confidence})")
                    for r in raw[:4]:
                        print(f"    `{r.split(chr(13))[0]}`")
            for t in targets[path]:
                print(f"    sent {t!r}")


def requests(log):
    rows = collections.defaultdict(lambda: collections.Counter())
    for line in open(log):
        e = json.loads(line)
        if "line" not in e:
            rows["(half-sent)"]["all"] += 1
            continue
        parts = e["line"].split(" ")
        path = plain(parts[1] if len(parts) > 1 else "/")
        row = rows[path]
        row["all"] += 1
        row["dropped"] += e.get("action") == "dropped"
        row["same target as seed"] += len(parts) > 1 and parts[1].endswith("?q=seed")
    print("| path | requests | dropped | target unchanged |\n|---|---:|---:|---:|")
    for path, r in sorted(rows.items()):
        print(f"| {path} | {r['all']} | {r['dropped']} | {r['same target as seed']} |")


if __name__ == "__main__":
    a = sys.argv[1:]
    if len(a) == 2 and a[0] == "summary":
        summary(a[1])
    elif len(a) in (2, 3) and a[0] == "rv18":
        rv18(*a[1:])
    elif len(a) == 2 and a[0] == "rv24":
        rv24(a[1])
    elif len(a) == 2 and a[0] == "issues":
        for name, path, severity, confidence, _ in sorted(issues(a[1])):
            print(f"{severity}\t{confidence}\t{path}\t{name}")
    elif len(a) == 2 and a[0] == "requests":
        requests(a[1])
    else:
        raise SystemExit(__doc__)
