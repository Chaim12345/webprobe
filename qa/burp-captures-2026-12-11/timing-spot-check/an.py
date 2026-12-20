import json, sys
rows = [json.loads(l) for l in open(sys.argv[1])]
rows.sort(key=lambda r: r['t0'])
t = rows[0]['t0']
print('requests', len(rows))
for r in rows:
    low = r['raw'].lower()
    if 'sleep' in low or 'waitfor' in low or 'pg_sleep' in low or 'ping' in low:
        print(round(r['t0'] - t, 1), 'took', round(r['t1'] - r['t0'], 1), 'slept', r['slept'], '|', r['raw'][:150])
