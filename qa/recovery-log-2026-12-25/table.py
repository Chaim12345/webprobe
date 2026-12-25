"""Tables for README.md from the raw lines beside it."""
import json, collections, statistics as st, sys

def rows(name):
    return [json.loads(l) for l in open(name)]

def kills(name):
    by = collections.defaultdict(list)
    for r in rows(name):
        by[(r["clients"], r["body"])].append(r)
    for (clients, body), v in by.items():
        a = sorted(x["oldest_lost_ms"] for x in v)
        print(f"| {clients} | {body:,} | {len(v)} | {st.median(x['answered'] for x in v):.0f} | {st.median(x['lost'] for x in v):.0f} | {st.median(a):.1f} | {a[-1]:.1f} | {sum(x > 100 for x in a)} |")

def latency(name):
    by = collections.defaultdict(list)
    for r in rows(name):
        by[(r["clients"], r["body"], r["log"])].append(r)
    for (clients, body, log), v in by.items():
        m = lambda k: st.median(x[k] for x in v)
        lo = lambda k: min(x[k] for x in v)
        hi = lambda k: max(x[k] for x in v)
        s = [x["log_stats"] for x in v if x["log_stats"]]
        took = [x["exchanges"] / x["per_second"] for x in v]
        extra = ""
        if s:
            extra = f"{st.median(a['writes'] / t for a, t in zip(s, took)):.0f} | {max(a['longest_wait_ms'] for a in s):.1f}"
        else:
            extra = " | "
        print(f"| {clients} | {body:,} | {'on' if log else 'off'} | {len(v)} | {m('per_second'):.0f} | {m('p50_ms'):.2f} ({lo('p50_ms'):.2f} to {hi('p50_ms'):.2f}) | {m('p95_ms'):.2f} ({lo('p95_ms'):.2f} to {hi('p95_ms'):.2f}) | {m('p99_ms'):.2f} ({lo('p99_ms'):.2f} to {hi('p99_ms'):.2f}) | {extra} |")

for name in sys.argv[1:]:
    print(name)
    (kills if name.rsplit("/", 1)[-1].startswith("kill") else latency)(name)
