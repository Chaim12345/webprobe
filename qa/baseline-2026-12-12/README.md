# Request counts on the BurpSy baseline (review RV-5 / R-5, #763, #609)

WebProbe's crawl-and-audit of the same BurpSy `demo-target` seed list as the
2026-12-07 baseline (`../baseline-2026-12-07/`), with a counting relay in the
path, so its request total can stand beside Burp's.

## Setup

- Target: BurpSy `demo-target` on 127.0.0.1:3012, freshly started for the run.
- Relay: `count_relay.py 3011 3012 counts.json` between WebProbe and the
  target. It counts connections and HTTP/1 request lines; no HTTP/2 was seen.
- WebProbe: `webprobe-headless --data-dir <empty> scan <586 GET seeds on :3011>
  --crawl --report wp-report.xml`, release build of the commit in
  `wp-commit.txt`, default settings, no Collaborator, no RetireJS repository.
- Burp: not run again. Its figures are the 2026-12-07 run's (Burp Suite
  Professional 2026.7.3, default crawl-and-audit), from
  `../baseline-2026-12-07/compare.json`.
- The seed list and the manifest are not committed: they hold the target's
  demo credentials.

## Totals

| | Burp (2026-12-07) | WebProbe (this run) |
|---|---:|---:|
| Elapsed | 63 min | 77 min |
| Items audited | 637 | 648 audit runs |
| Crawl requests | 1,997 | 1,652 browser-crawl requests, plus the seed fetches |
| Requests in all | 119,467 (1,997 crawl + 117,470 audit) | 371,594 |
| Requests per audited item | about 184 | about 573 |
| Vulnerable rows found (of 324) | 78 | 93 |
| False positives (safe rows) | 3 | 4 |

WebProbe audits about as many items as Burp but sends about three times as
many requests per item.

## Findings against the 2026-12-07 baseline

From `compare.md` / `compare.json` (`compare.py` with `ALLOW_MISSING=1`, the
Burp side taken from the 2026-12-07 `compare.json`):

- Of the 13 rows only Burp found on 2026-12-07, WebProbe now finds 12. The one
  it still misses, the vulnerable jQuery 1.6.1 file, needs a RetireJS
  repository, which the empty data directory does not have (as on
  2026-12-07).
- All 15 rows only WebProbe found on 2026-12-07 are still found.
- False positives: Burp's three (`/ij/net/ping` SQL injection,
  `/safe/frag/img/inert` reflected XSS, `/wsip/safe/echo-headers` spoofable
  client IP) plus `/dm/safe/domdata` DOM data manipulation, which WebProbe
  already reported on 2026-12-07. `/safe/frag/img/inert` is new for WebProbe
  and matches Burp.

## Where the requests go

The relay counts only totals, so a sample of five seeds (`/search?q=seed`,
`/products?sort_col=seed`, `/greet?greeting=seed`, `/api/data`,
`/an/frameable`; 10 audit runs after the crawl) was scanned again through
`log_relay.py`, which records every request head. `breakdown.py` groups them
into check families by payload shape: these are inferred, not reported by
the scanner. Two runs of the sample sent exactly 4,547 requests each (about
455 per audit run). `sample-breakdown.md` has the table; the ten largest
families:

| requests | share | family |
|---:|---:|---|
| 754 | 16.6% | Backup and hidden file probes |
| 673 | 14.8% | Other: random-value reflection probes and random path segments |
| 531 | 11.7% | Header insertion point: User-Agent |
| 530 | 11.7% | Header insertion point: Referer |
| 348 | 7.7% | SQL injection (boolean and error) |
| 340 | 7.5% | Time-based SQL and code injection |
| 310 | 6.8% | Repeat of the base request |
| 227 | 5.0% | Template and expression injection |
| 160 | 3.5% | XPath injection |
| 146 | 3.2% | Path traversal and file read |

No single check explains the factor of three. The largest shares are the
backup-file probes (about 75 per audited item) and the whole active check set
run again on the User-Agent and Referer headers (about 53 requests each per
item).

## What this does not show

- Burp's own split by check: the 2026-12-07 run recorded only Burp's totals.
  A Burp run of the same five seeds through `log_relay.py` would give the
  comparison family by family; it needs a Burp installation (review RV-8 /
  RV-9).
- Whether the gap is in the number of insertion points or in requests per
  insertion point: Burp does not report its insertion point count.

## A stall this run found, and fixed

The first attempt stalled on `/wsip/safe/ratelimit`, a page that answers most
probes with 429. The resource pool's automatic back-off (then 1 s doubling to
32 s, pool-wide) slowed the whole scan to about one request every 30 seconds.
Burp documents the setting as automatic throttling that "adds a short delay
between requests", so it is now a fixed 1 second per matching answer
(`941e1213`). The run above used the fixed build.
