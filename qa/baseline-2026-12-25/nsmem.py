#!/usr/bin/env python3
"""usage: nsmem.py OUTDIR -- every 2 s: processes of netns parity that belong to Burp, their netns inode and memory. Runs until killed."""
import os, sys, time, subprocess, json
out = sys.argv[1]
want = os.stat('/var/run/netns/parity').st_ino
peak = {'rss_kb': 0, 'pss_kb': 0, 'procs': 0}; seen = {}; outside = {}
def kids(root):
    pp = {}
    for p in os.listdir('/proc'):
        if p.isdigit():
            try: pp[int(p)] = int(open('/proc/%s/stat' % p).read().rsplit(')', 1)[1].split()[1])
            except OSError: pass
    got = {root}; more = True
    while more:
        more = False
        for p, q in pp.items():
            if q in got and p not in got: got.add(p); more = True
    return got
while True:
    try: root = int(open(os.environ['W'] + '/burp/java.pid').read())
    except (OSError, ValueError): root = None
    tree = kids(root) if root and os.path.exists('/proc/%d' % root) else set()
    for p in os.listdir('/proc'):
        if not p.isdigit(): continue
        try:
            cmd = open('/proc/%s/cmdline' % p, 'rb').read().replace(b'\0', b' ').decode(errors='replace')
        except OSError: continue
        if '/burp/' in cmd and ('java' in cmd.split(' ')[0] or 'chrom' in cmd.split(' ')[0]): tree.add(int(p))
    rss = pss = cnt = 0
    for p in tree:
        try:
            ino = os.stat('/proc/%d/ns/net' % p).st_ino
            r = dict(l.split(':', 1) for l in open('/proc/%d/smaps_rollup' % p).read().splitlines()[1:] if ':' in l)
            name = open('/proc/%d/comm' % p).read().strip()
        except OSError: continue
        a = int(r.get('Rss', '0 kB').split()[0]); b = int(r.get('Pss', '0 kB').split()[0])
        rss += a; pss += b; cnt += 1
        seen[p] = (name, ino)
        if ino != want: outside[p] = (name, ino)
    peak['rss_kb'] = max(peak['rss_kb'], rss); peak['pss_kb'] = max(peak['pss_kb'], pss); peak['procs'] = max(peak['procs'], cnt)
    json.dump({'netns_inode': want, 'peak': peak, 'processes': {str(k): v for k, v in seen.items()}, 'outside_netns': outside}, open(out + '/mem.json', 'w'))
    time.sleep(2)
