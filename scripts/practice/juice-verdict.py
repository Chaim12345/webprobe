#!/usr/bin/env python3
"""Judge one Juice Shop scan from the files juice-shop.sh leaves in a directory.

Prints a Markdown summary. Exit: 0 both SQL injections are reported, 1 they are
not, 2 the run does not count (the target died or there is no report).
"""
import collections
import gzip
import json
import pathlib
import re
import sys
import xml.etree.ElementTree as ET

# Id, flaw, issue name, path or location. The ids are those of the flaw list
# written before the first scan (#2164). The first two decide the verdict.
FLAWS = [
    ("J1", "SQL injection in the product search", r"^SQL injection", r"/rest/products/search.*\[q\b"),
    ("J2", "SQL injection at login", r"^SQL injection", r"/rest/user/login.*\[email\b"),
    ("J3", "NoSQL injection in product reviews", r"NoSQL|JavaScript (code )?injection", r"/reviews"),
    ("J4", "NoSQL injection in order tracking", r"injection", r"/rest/track-order"),
    ("J6", "DOM XSS in the search", r"(?i)cross-site scripting.*DOM|DOM.*cross-site scripting", r"search"),
    ("J10", "Open redirection", r"Open redirection", r"/redirect"),
    ("J11", "Directory listing", r"Directory listing", r"/(ftp|encryptionkeys|support/logs)"),
    ("J14", "Metrics open to everyone", r"(?i)metric|sensitive|disclos", r"/metrics"),
    ("J15", "Stack trace in an error page", r"(?i)stack trace", r""),
    ("J16", "SSRF through the image address", r"(?i)request forgery|external service|out-of-band", r"/profile/image/url"),
    ("J17", "Template injection in the user name", r"(?i)template injection", r"/profile"),
    ("J18", "XML external entity at upload", r"(?i)XML external|XXE", r"/file-upload"),
    ("J20", "Forged JWT accepted", r"JWT", r""),
    ("J24", "Any origin trusted", r"(?i)cross-origin resource sharing|CORS", r""),
    ("J25", "JSONP gives user data away", r"(?i)JSONP", r""),
    ("J26", "JavaScript library with known flaws", r"(?i)vulnerable.*(javascript|librar|dependenc)", r""),
]
REQUIRED = ("J1", "J2")
# How many places of one issue the summary names.
PLACES = 30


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


def requests_to(directory, parts):
    """How many requests the scanner sent to each of the paths `parts`."""
    sent = dict.fromkeys(parts, 0)
    try:
        with gzip.open(directory / "log.jsonl.gz", "rt", errors="replace") as log:
            for line in log:
                entry = json.loads(line)
                if entry.get("tool") == "Scanner":
                    for part in parts:
                        sent[part] += part in entry.get("path", "")
    except (OSError, EOFError, ValueError):
        pass
    return sent


def path_of(where):
    """The path in a location pattern, "" for none."""
    found = re.match(r"/[\w/-]+", where)
    return found.group() if found else ""


def judge(directory):
    directory = pathlib.Path(directory)
    app, scan = read(directory / "app.log"), read(directory / "scan.log")
    rc, seconds = (read(directory / "scan.rc").split() + ["?", "?"])[:2]
    alive = read(directory / "alive").strip()
    void = []
    if re.search(r"heap out of memory|FATAL ERROR", app):
        void.append("Juice Shop ran out of memory")
    if re.search(r"^EXIT ", app, re.M):
        void.append("Juice Shop tried to exit")
    if alive != "200":
        void.append(f"Juice Shop did not answer after the scan ({alive or 'no answer'})")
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
        code, word = 0, "Pass: both SQL injections are reported"
    else:
        missed = ", ".join(flaw for flaw in REQUIRED if not hit[flaw])
        code, word = 1, f"Miss: {missed} not reported"

    peak = [int(k) for k in re.findall(r"scanner_kib=(\d+)", read(directory / "mem.log"))]
    lines = [
        "## Juice Shop scan",
        "",
        f"**{word}**",
        "",
        f"- Scanner exit {rc} after {seconds} s" + (" (time limit)" if rc == "124" else ""),
        f"- Browser crawl: {'started' if 'crawl.browser.started' in scan else 'did not start'}",
        f"- Scanner memory, highest sample: {max(peak) // 1024 if peak else '?'} MiB",
        "",
        "| Flaw | | Reported | Audit requests |",
        "|---|---|---|---|",
    ]
    sent = requests_to(directory, {path_of(where) for *_, where in FLAWS} - {""})
    lines += [
        f"| {flaw} | {title} | {'yes' if hit[flaw] else 'no'} | {sent.get(path_of(where), '')} |"
        for flaw, title, _, where in FLAWS
    ]
    # What the scanner warned of, such as a page it gave up.
    warned = collections.Counter(re.findall(r"(?:WARN|ERROR) webprobe: event_code=\"([\w.]+)", scan))
    lines += ["", "Warnings: " + (", ".join(f"{code} {n}" for code, n in warned.most_common()) or "none")]
    counts = collections.Counter((severity, name) for severity, name, _ in found)
    order = {"High": 0, "Medium": 1, "Low": 2}
    lines += ["", f"### {len(found)} issues", "", "| Severity | Issue | Count |", "|---|---|---|"]
    lines += [
        f"| {severity} | {name} | {count} |"
        for (severity, name), count in sorted(counts.items(), key=lambda kv: (order.get(kv[0][0], 3), kv[0][1]))
    ]
    # Where, so that a false alarm shows without the report file.
    places = collections.defaultdict(list)
    for severity, name, where in found:
        if severity in order:
            path, _, location = where.partition(" ")
            places[severity, name].append((location or path).replace("|", "\\|"))
    lines += ["", "### Where, High to Low", "", "| Issue | Places |", "|---|---|"]
    for (severity, name), at in sorted(places.items(), key=lambda kv: (order[kv[0][0]], kv[0][1])):
        more = f" and {len(at) - PLACES} more" if len(at) > PLACES else ""
        lines.append(f"| {severity}: {name} | {'<br>'.join(at[:PLACES])}{more} |")
    return code, "\n".join(lines)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    code, summary = judge(sys.argv[1])
    print(summary)
    sys.exit(code)
