#!/usr/bin/env python3
"""manifest.json, urls.json and urls.txt from the listing demo-target prints on start.

    ./demo-target -addr 127.0.0.1:3011 > target.log &
    python3 make_manifest.py target.log http://127.0.0.1:3011

The listing carries the target's own seed values (sample passwords, a sample JWT), so the
generated files are not kept in the repository.
"""
import json, re, sys

log, base = sys.argv[1], sys.argv[2].rstrip('/')
row = re.compile(r'^\s+(VULNERABLE|safe|support)\s+(\S+)\s+(\S+)\s*(.*?)(?:\s+\(on (http\S+)\))?$')
rows = []
for line in open(log):
    m = row.match(line.rstrip('\n'))
    if m:
        rows.append({'kind': m[1], 'method': m[2], 'path': m[3], 'row': m[4].strip(), 'listener': m[5] or ''})
json.dump(rows, open('manifest.json', 'w'), indent=1)
urls = list(dict.fromkeys(base + r['path'] for r in rows if r['method'] == 'GET' and not r['listener']))
json.dump({'urls': urls}, open('urls.json', 'w'))
open('urls.txt', 'w').write('\n'.join(urls) + '\n')
print(len(rows), 'rows,', len(urls), 'GET seed URLs')
