#!/usr/bin/env python3
"""Score the Burp and WebProbe scans of BurpSy's demo-target against its manifest.

A manifest row is (kind, method, path, issue name). A scanner "finds" a
VULNERABLE row when it reports an issue of that name on that path (query
string ignored). An issue of a row's name on a path marked safe for that
name is a false positive. Output: compare.md and compare.json.
"""
import json, os, re, sys, collections, xml.etree.ElementTree as ET, urllib.parse as U

def p(path): return path.split('?')[0].rstrip('/') or '/'

man = json.load(open('manifest.json'))
vuln = {(p(r['path']), r['row']) for r in man if r['kind'] == 'VULNERABLE' and not r['listener']}
safe = {(p(r['path']), r['row']) for r in man if r['kind'] == 'safe' and not r['listener']}
get_only = {(p(r['path']), r['row']) for r in man if r['method'] == 'GET' and not r['listener']}

def burp():
    out = set()
    # A report that is missing or broken must not score as "found nothing".
    # ALLOW_MISSING=1 is for a look at one side while the other still runs.
    try: d = json.load(open('burp-issues.json'))
    except Exception:
        if os.environ.get('ALLOW_MISSING') != '1': raise
        return out, {}
    if d.get('scan_status') != 'succeeded' and os.environ.get('ALLOW_MISSING') != '1':
        raise SystemExit('burp-issues.json: scan_status is %r, not succeeded' % d.get('scan_status'))
    for e in d.get('issue_events', []):
        i = e.get('issue', {})
        out.add((p(i.get('path', '/')), i.get('name', '')))
    return out, d.get('scan_metrics', {})

def webprobe():
    out = set()
    try: root = ET.parse(os.environ.get('WP_REPORT', 'wp-report.xml')).getroot()
    except Exception:
        if os.environ.get('ALLOW_MISSING') != '1': raise
        return out
    for i in root.iter('issue'):
        name = (i.findtext('name') or '').strip()
        path = (i.findtext('path') or i.findtext('location') or '/').strip()
        out.add((p(path), name))
        # FOLDED=1: an issue folded by the pervasive rule (Burp's Zwgx:
        # one issue at the common path once a type turns up at 10
        # locations) also credits each location in its evidence.
        detail = i.findtext('issueDetail') or ''
        if os.environ.get('FOLDED') == '1' and 'found in multiple locations' in detail:
            for rr in i.iter('request'):
                raw = rr.text or ''
                if rr.get('base64') == 'true':
                    import base64
                    raw = base64.b64decode(raw).decode('latin-1')
                parts = raw.split(' ', 2)
                if len(parts) >= 2 and parts[1].startswith('/'):
                    out.add((p(parts[1]), name))
    return out

b, metrics = burp(); w = webprobe()
def score(found):
    tp = vuln & found; fp = safe & found
    return tp, fp
btp, bfp = score(b); wtp, wfp = score(w)
by = collections.defaultdict(lambda: [0, 0, 0, 0, 0])  # total, burp, wp, both, GET-seeded
for key in vuln:
    r = by[key[1]]; r[0] += 1
    r[1] += key in btp; r[2] += key in wtp; r[3] += key in btp and key in wtp; r[4] += key in get_only
res = {
  'rows_vulnerable': len(vuln), 'rows_safe': len(safe), 'rows_vulnerable_get_seeded': len(vuln & get_only),
  'burp': {'found': len(btp), 'false_positive': len(bfp), 'issues': len(b), 'metrics': metrics},
  'webprobe': {'found': len(wtp), 'false_positive': len(wfp), 'issues': len(w)},
  'burp_only': sorted(btp - wtp), 'webprobe_only': sorted(wtp - btp),
  'burp_false_positives': sorted(bfp), 'webprobe_false_positives': sorted(wfp),
}
json.dump(res, open(os.environ.get('OUT', 'compare') + '.json', 'w'), indent=1)
L = ['# Baseline 2026-12-07: Burp 52685 and WebProbe on BurpSy demo-target', '',
     f"Manifest: {len(vuln)} vulnerable rows ({len(vuln & get_only)} reachable from the GET seed list), {len(safe)} safe rows.", '',
     '| | found | false positives | issues reported (path, name) |', '|---|---|---|---|',
     f"| Burp | {len(btp)} | {len(bfp)} | {len(b)} |", f"| WebProbe | {len(wtp)} | {len(wfp)} | {len(w)} |", '',
     f"Found by both: {len(btp & wtp)}. Burp only: {len(btp - wtp)}. WebProbe only: {len(wtp - btp)}.", '',
     '## Per issue name (vulnerable rows)', '', '| issue | rows | GET-seeded | Burp | WebProbe | both |', '|---|---|---|---|---|---|']
for name, r in sorted(by.items(), key=lambda kv: (-(kv[1][1] - kv[1][2]), kv[0])):
    if r[1] or r[2]: L.append(f"| {name} | {r[0]} | {r[4]} | {r[1]} | {r[2]} | {r[3]} |")
L += ['', f"Issue names neither scanner found on any row: {sum(1 for r in by.values() if not r[1] and not r[2])} of {len(by)}.", '',
      '## Burp only (WebProbe misses)', ''] + [f"- {n}: {pa}" for pa, n in sorted(btp - wtp, key=lambda x: (x[1], x[0]))]
L += ['', '## WebProbe only', ''] + [f"- {n}: {pa}" for pa, n in sorted(wtp - btp, key=lambda x: (x[1], x[0]))]
L += ['', '## False positives (issue of the row\'s name on a path marked safe)', ''] + [f"- Burp: {n}: {pa}" for pa, n in sorted(bfp)] + [f"- WebProbe: {n}: {pa}" for pa, n in sorted(wfp)]
open(os.environ.get('OUT', 'compare') + '.md', 'w').write('\n'.join(L) + '\n')
print(json.dumps({k: res[k] for k in ('rows_vulnerable', 'burp', 'webprobe')})[:600])
