#!/usr/bin/env python3
"""Score Burp and WebProbe scans of BurpSy's demo-target against its manifest.

A manifest row is (kind, method, path, issue name). A scanner "finds" a
VULNERABLE row when it reports an issue of that name on that path (query
string ignored). An issue of a row's name on a path marked safe for that
name is a false positive. No folded-issue credit for either tool.

A missing or unreadable report is always an error. With --stopped the Burp
scan did not finish: its figures are lower bounds, and neither its misses nor
"WebProbe only" rows are printed or written.

The second tally applies one fixed alias to both tools: a row named
"X (reflected DOM-based)" is also met by "X (DOM-based)" on the same path.
"""
import argparse, base64, collections, json, re, xml.etree.ElementTree as ET

a = argparse.ArgumentParser(description=__doc__.split('\n')[0])
a.add_argument('--manifest', default='manifest.json')
a.add_argument('--burp', default='burp-issues.json', help="Burp REST scan result")
a.add_argument('--webprobe', default='wp-report.xml', help="WebProbe Burp-format XML report")
a.add_argument('--burp-issue-types', required=True, help="Burp's /v0.1/knowledge_base/issue_definitions answer")
a.add_argument('--stopped', action='store_true', help="the Burp scan was stopped before it finished")
a.add_argument('--title', required=True)
a.add_argument('--burp-build', required=True)
a.add_argument('--wp-build', required=True)
a.add_argument('--out', default='compare')
o = a.parse_args()

def p(path): return path.split('?')[0].rstrip('/') or '/'
def ctype(response):
    m = re.search(r'(?im)^content-type:[ \t]*([^;\r\n]+)', response.split('\r\n\r\n')[0])
    return m.group(1).strip().lower() if m else 'none'

man = [r for r in json.load(open(o.manifest)) if not r['listener']]
vuln = {(p(r['path']), r['row']) for r in man if r['kind'] == 'VULNERABLE'}
safe = {(p(r['path']), r['row']) for r in man if r['kind'] == 'safe'}
get = {(p(r['path']), r['row']) for r in man if r['kind'] == 'VULNERABLE' and r['method'] == 'GET'}
types = {d['name'] for d in json.load(open(o.burp_issue_types))}
typed = {k for k in vuln if k[1] in types}
denoms = [('all', vuln), ('Burp issue type', typed), ('Burp issue type, GET', typed & get)]

XSS = 'Cross-site scripting (reflected)'
safe_only = {k[0] for k in safe} - {k[0] for k in vuln}

def burp():
    d = json.load(open(o.burp))
    if d.get('scan_status') != 'succeeded' and not o.stopped:
        raise SystemExit('%s: scan_status is %r, not succeeded (use --stopped)' % (o.burp, d.get('scan_status')))
    found, types_seen = set(), {}
    for e in d['issue_events']:
        i = e.get('issue', {})
        k = (p(i.get('path', '/')), i.get('name', ''))
        found.add(k)
        if k[1] == XSS and k[0] in safe_only:
            for ev in i.get('evidence', []):
                resp = (ev.get('request_response') or {}).get('response') or []
                raw = b''.join(base64.b64decode(s['data']) for s in resp if 'data' in s)
                if raw:
                    types_seen[k[0]] = ctype(raw.decode('latin-1'))
                    break
            types_seen.setdefault(k[0], 'none')
    return found, types_seen, d.get('scan_metrics', {})

def webprobe():
    found, types_seen = set(), {}
    for i in ET.parse(o.webprobe).getroot().iter('issue'):
        k = (p((i.findtext('path') or i.findtext('location') or '/').strip()), (i.findtext('name') or '').strip())
        found.add(k)
        if k[1] == XSS and k[0] in safe_only:
            resp = ''
            for rr in i.iter('response'):
                resp = rr.text or ''
                if rr.get('base64') == 'true':
                    resp = base64.b64decode(resp).decode('latin-1')
                break
            types_seen[k[0]] = ctype(resp)
    return found, types_seen

b, bx, metrics = burp()
w, wx = webprobe()

def alias(found):
    out = set(found)
    for pa, n in vuln:
        if n.endswith('(reflected DOM-based)') and (pa, n.replace('(reflected DOM-based)', '(DOM-based)')) in found:
            out.add((pa, n))
    return out

res = {'title': o.title, 'burp_build': o.burp_build, 'webprobe_build': o.wp_build,
       'burp_scan_stopped': o.stopped, 'burp_metrics': metrics,
       'rows_vulnerable': len(vuln), 'rows_safe': len(safe), 'tallies': {}}
for tally, f in (('strict', lambda s: s), ('with DOM alias', alias)):
    bf, wf = f(b), f(w)
    res['tallies'][tally] = [{'denominator': n, 'rows': len(d), 'burp_found': len(d & bf), 'webprobe_found': len(d & wf),
                              'found_by_both': len(d & bf & wf)} for n, d in denoms]
res['burp_false_positives'] = sorted(safe & b)
res['webprobe_false_positives'] = sorted(safe & w)
res['reflected_xss_on_safe_only_paths'] = {
    tool: {'paths': len(x), 'labelled_false_positive': sum((pa, XSS) in safe for pa in x),
           'unlabelled_by_content_type': dict(sorted(collections.Counter(t for pa, t in x.items() if (pa, XSS) not in safe).items()))}
    for tool, x in (('burp', bx), ('webprobe', wx))}
res['burp_found_webprobe_not'] = sorted((vuln & b) - w)
if not o.stopped:
    res['webprobe_found_burp_not'] = sorted((vuln & w) - b)
    res['neither'] = sorted(vuln - b - w)
json.dump(res, open(o.out + '.json', 'w'), indent=1)

low = ' (lower bound)' if o.stopped else ''
L = ['# ' + o.title, '', 'Burp: %s. WebProbe: %s.' % (o.burp_build, o.wp_build), '']
if o.stopped:
    L += ['The Burp scan was stopped before it finished. Every Burp figure is a lower bound, and a row Burp did not report means nothing.', '']
for tally, rows in res['tallies'].items():
    L += ['## Rows found, %s tally' % tally, '', '| rows counted | of | Burp%s | WebProbe | both |' % low, '|---|---:|---:|---:|---:|']
    L += ['| %s | %d | %d | %d | %d |' % (r['denominator'], r['rows'], r['burp_found'], r['webprobe_found'], r['found_by_both']) for r in rows]
    L += ['']
L += ['## Rows Burp reported and WebProbe did not', ''] + (['- %s: %s' % (n, pa) for pa, n in res['burp_found_webprobe_not']] or ['None.']) + ['']
if not o.stopped:
    L += ['## Rows WebProbe reported and Burp did not', ''] + ['- %s: %s' % (n, pa) for pa, n in res['webprobe_found_burp_not']] + ['']
L += ['## Labelled false positives', ''] + ['- Burp%s: %s: %s' % (low, n, pa) for pa, n in res['burp_false_positives']]
L += ['- WebProbe: %s: %s' % (n, pa) for pa, n in res['webprobe_false_positives']]
L += ['', '## Reflected XSS reported on paths that have only safe rows', '',
      'Unlabelled reports are not adjudicated: they are neither false positives nor extra finds.' +
      (' The Burp scan was unfinished: do not compare the two counts.' if o.stopped else ''), '',
      '| | paths | labelled false positive | unlabelled, by content type |', '|---|---:|---:|---|']
for tool, x in res['reflected_xss_on_safe_only_paths'].items():
    L += ['| %s%s | %d | %d | %s |' % (tool, low if tool == 'burp' else '', x['paths'], x['labelled_false_positive'],
                                     ', '.join('%s %d' % kv for kv in x['unlabelled_by_content_type'].items()) or '-')]
open(o.out + '.md', 'w').write('\n'.join(L) + '\n')
print('\n'.join(L))
