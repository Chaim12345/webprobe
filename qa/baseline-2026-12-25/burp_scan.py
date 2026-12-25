#!/usr/bin/env python3
"""usage: burp_scan.py URLS_JSON OUTDIR -- start one REST scan and poll it to the end (up to 3 h)."""
import json, sys, time, urllib.request as R
op = R.build_opener(R.ProxyHandler({}))
base = 'http://127.0.0.1:6570/v0.1/scan'
urls, d = sys.argv[1], sys.argv[2]
body = open(urls, 'rb').read()
import subprocess
loc = None
for attempt in range(20):
    h = subprocess.run(['curl', '--noproxy', '*', '-s', '-m', '60', '-D', '-', '-o', '/dev/null', '-X', 'POST', base, '-H', 'Content-Type: application/json', '--data-binary', '@' + urls], capture_output=True, text=True).stdout
    loc = next((l.split()[1] for l in h.splitlines() if l.lower().startswith('location:')), None)
    if loc: break
    print('POST not accepted:', h.split('\n')[0], flush=True); time.sleep(20)
if not loc: sys.exit('scan not started')
print('task', loc, flush=True)
start = time.time()
open(d + '/burp-start.txt', 'w').write(time.strftime('%FT%T%z'))
while time.time() - start < 6 * 3600:
    time.sleep(15)
    try: r = json.load(op.open(base + '/' + loc, timeout=120))
    except Exception as e: print('poll', e, flush=True); continue
    json.dump(r, open(d + '/burp-issues.tmp', 'w')); __import__('os').replace(d + '/burp-issues.tmp', d + '/burp-issues.json')
    m = r.get('scan_metrics', {})
    print(time.strftime('%T'), r.get('scan_status'), m.get('crawl_and_audit_progress'), m.get('crawl_requests_made'), m.get('audit_requests_made'), len(r.get('issue_events', [])), flush=True)
    if r.get('scan_status') in ('succeeded', 'failed', 'cancelled'): break
open(d + '/burp-end.txt', 'w').write(time.strftime('%FT%T%z'))
