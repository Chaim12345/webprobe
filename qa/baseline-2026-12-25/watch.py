#!/usr/bin/env python3
"""usage: watch.py OUTDIR -- every 30 s: stop the trial or full Burp run on low memory, a process outside the netns,
or a Collaborator name in any byte sent to the target (checked every 60 s, incrementally)."""
import os, re, sys, glob, time, json, base64, signal
from urllib.parse import unquote_to_bytes as uq
D = sys.argv[1]
COLL = re.compile(rb'(?i)oastify\.com|burpcollaborator\.net|interact\.sh|(?<![a-z])oast\.(?:pro|live|site|online|fun|me)')
B64 = re.compile(rb'[A-Za-z0-9+/]{16,}={0,2}')
def hit(b):
    d = uq(b.replace(b'+', b' '))
    for v in (b, d, uq(d)):
        if COLL.search(v): return True
    for m in B64.findall(d):
        try:
            if COLL.search(base64.b64decode(m + b'=' * (-len(m) % 4))): return True
        except Exception: pass
    return False
def stop(why):
    open(D + '/stopped-by-watch', 'w').write(time.strftime('%FT%T%z ') + why + '\n')
    for sig in (signal.SIGTERM,):
        try: os.kill(int(open(os.environ['W'] + '/burp/java.pid').read()), sig)
        except (OSError, ValueError): pass
    try: os.kill(int(open(D + '/scanpoll.pid').read()), signal.SIGTERM)
    except (OSError, ValueError): pass
    sys.exit(0)
seen = {}; n = 0; low = 99.0; checks = 0
while True:
    avail = int(next(l for l in open('/proc/meminfo') if l.startswith('MemAvailable')).split()[1]) / 1048576
    low = min(low, avail)
    if avail < 2.7: stop('memory low: %.1f GB available' % avail)
    try:
        if json.load(open(D + '/mem.json'))['outside_netns']: stop('a Burp process outside the namespace')
    except (OSError, ValueError): pass
    if n % 2 == 1:
        for f in glob.glob(D + '/c2s/c2s-*.bin'):
            size = os.path.getsize(f)
            if size == seen.get(f, 0): continue
            with open(f, 'rb') as h:
                h.seek(max(0, seen.get(f, 0) - 4000)); b = h.read()
            seen[f] = size
            if hit(b): stop('Collaborator name in ' + f)
        checks += 1
        with open(D + '/watch.log', 'a') as h:
            h.write('%s connections=%d collaborator_names=0 avail_gb=%.1f lowest_gb=%.1f\n' % (time.strftime('%T'), len(seen), avail, low))
    n += 1; time.sleep(30)
