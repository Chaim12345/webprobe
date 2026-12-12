#!/usr/bin/env python3
"""Triage the BurpSy rows a WebProbe scan did not find (review RV-5 item 3).

Usage: triage.py manifest.json wp-report.xml app-dir > misses.md

Each VULNERABLE row (path, issue name) without a WebProbe issue of that name
on that path is put in one class:
  non-GET          the row's request is not a GET, so the GET seed list
                   never sends it (needs a POST/other-method seed);
  collaborator     the issue is raised only from an out-of-band interaction
                   (needs a reachable Collaborator server);
  retirejs         needs a RetireJS repository;
  https-only       raised only about HTTPS, and the target serves HTTP;
  dormant          the issue type is off in a default scan by decision;
  not-burp         BurpSy's own issue name, not one of Burp's issue types,
                   so not a parity gap;
  excluded         a Burp type WebProbe leaves out by decision
                   (scripts/issue-coverage-baseline.json);
  GET-reachable    a check exists and the row is a GET: a detection gap to
                   investigate.
"""
import collections, json, os, sys, xml.etree.ElementTree as ET

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "scripts"))
cov = __import__("issue-coverage")

def p(path):
    return path.split("?")[0].rstrip("/") or "/"

man = json.load(open(sys.argv[1]))
root = ET.parse(sys.argv[2]).getroot()
names, missing = cov.measure(sys.argv[3])
missing = set(missing)
found = {(p((i.findtext("path") or "/").strip()), (i.findtext("name") or "").strip()) for i in root.iter("issue")}

# Raised only on an HTTPS response (or about one); the target serves HTTP.
HTTPS_ONLY = {"Cacheable HTTPS response", "Mixed content", "Strict transport security not enforced",
              "TLS cookie without secure flag set", "Unencrypted communications"}
OOB = ("out-of-band", "External service interaction", "blind", "Out-of-band")
def klass(r):
    name = r["row"]
    if r["method"] != "GET":
        return "non-GET"
    if name == "Vulnerable JavaScript dependency":
        return "retirejs"
    if any(k.lower() in name.lower() for k in OOB):
        return "collaborator"
    if name in HTTPS_ONLY:
        return "https-only"
    if cov.dormant_reason(name):
        return "dormant"
    if name not in names:
        return "not-burp"
    if name in missing:
        return "excluded"
    return "GET-reachable"

rows = {}
for r in man:
    if r["kind"] == "VULNERABLE" and not r["listener"]:
        rows.setdefault((p(r["path"]), r["row"]), r)
miss = {k: r for k, r in rows.items() if k not in found}
by_class = collections.Counter(klass(r) for r in miss.values())
by_name = collections.defaultdict(lambda: [0, 0, collections.Counter()])
for k, r in rows.items():
    e = by_name[k[1]]
    e[0] += 1
    if k in miss:
        e[1] += 1
        e[2][klass(r)] += 1

out = ["# BurpSy rows WebProbe did not find", "",
       f"{len(rows)} vulnerable rows, {len(rows) - len(miss)} found, {len(miss)} missed.", "",
       "| class | missed rows |", "|---|---:|"]
out += [f"| {c} | {n} |" for c, n in by_class.most_common()]
out += ["", "## By issue type (types with a miss)", "",
        "| issue type | rows | missed | missed by class |", "|---|---:|---:|---|"]
for name, (tot, mis, cls) in sorted(by_name.items(), key=lambda x: (-x[1][1], x[0])):
    if mis:
        out.append(f"| {name} | {tot} | {mis} | " + ", ".join(f"{c} {n}" for c, n in cls.most_common()) + " |")
out += ["", "## GET-reachable misses", ""]
for (path, name), r in sorted(miss.items(), key=lambda x: (x[0][1], x[0][0])):
    if klass(r) == "GET-reachable":
        # The path only: some rows' query strings carry the target's demo
        # tokens and credentials, which are not committed.
        out.append(f"- {name}: `{path}`")
print("\n".join(out))
