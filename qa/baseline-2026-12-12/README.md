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

The Burp column is not like for like: it is Burp 2026.7.3, run five days
earlier without DOM analysis or a Collaborator, against today's WebProbe. A
Burp 2026.11.3 run with the same settings would be needed to compare the
found and false-positive counts directly.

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
  already reported on 2026-12-07. `/safe/frag/img/inert` is new for WebProbe.
  The page reflects the parameter into `<template><img src=...>` in a
  `text/plain` response without `X-Content-Type-Options: nosniff`. Burp
  2026.7.3 reported the same issue there on 2026-12-07, and #762 keeps a
  sniffable `text/plain` reflection at High (the #1185 change lowers only a
  nosniff one). It is kept, as a match with Burp
  (docs/decisions/OWNER-DECISIONS-2026-12-11.md).

## The rows WebProbe misses

`triage.py` puts each of the 231 missed rows in a class (`misses.md`):

| class | missed rows |
|---|---:|
| GET-reachable: a check exists and the row is a GET | 101 |
| BurpSy's own issue name, not a Burp issue type | 56 |
| not a GET, so the GET seed list never sends it | 52 |
| stored DOM types, off by default by decision | 13 |
| raised only about HTTPS; the target serves HTTP | 5 |
| needs a Collaborator | 2 |
| excluded by decision | 1 |
| needs a RetireJS repository | 1 |

The classes are assigned by rule (`triage.py`), not by investigation; the
52 non-GET rows may include forms the crawler should have submitted. Per
issue type, WebProbe now finds at least as many rows as Burp 2026.7.3 did
on 2026-12-07 (run without DOM analysis or a Collaborator), except the
jQuery row. That does not make the 101 GET-reachable misses less of a gap:
each is a row with a check that did not fire (task RV-18). The 16 SQL
injection and reflected XSS rows among them are investigated one by one
in `investigated.md`: none is a logic bug in an existing check; eight
need payloads or error signatures the checks do not have, seven most likely need a
Collaborator, one is not a reflection in markup.

## Where the requests go

The 586 seeds were scanned a second time with the same build, through
`log_relay.py`, which records every request head: 371,576 requests and
508 issues, against 371,594 and 508 in the counted run. `breakdown.py`
groups them by the shape of the request (`full-breakdown.md`); the
families are inferred, not reported by the scanner. The ten largest:

| requests | share | family |
|---:|---:|---|
| 59,712 | 16.1% | Backup and hidden file probes |
| 38,425 | 10.3% | SQL injection (boolean and error) |
| 35,176 | 9.5% | Header insertion point: Referer |
| 34,486 | 9.3% | Header insertion point: User-Agent |
| 32,483 | 8.7% | Random value or path segment (reflection, discovery) |
| 31,204 | 8.4% | Time-based SQL and code injection |
| 24,226 | 6.5% | Template and expression injection |
| 20,037 | 5.4% | XPath injection |
| 17,278 | 4.6% | Path traversal and file read |
| 15,874 | 4.3% | Repeat of the base request |

Only 8,124 requests (2.2%) fit no rule. The largest families are the
backup-file probes (about 92 per audit run; the suffixes are Burp's own,
but whether Burp sends them for every audited path is not verified) and
the active checks run again on the Referer and User-Agent headers. The
five-seed sample below differs in detail (base repeats 6.8% there, 4.3%
here). About 14 of the base-request repeats per
GET item came from web cache deception re-confirming the base for each of
its eight paths; `fa888c4f` makes that two in all (task RV-17). The
Referer and User-Agent points were meant to be cut by the frequent
insertion point rule, which fired only 25 times in 648 items: any issue
anywhere in the scan counted as the point's own. `1ce6e1cd` fixes that.

### The five-seed sample

Before the full logged run, a sample of five seeds (`/search?q=seed`,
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

A sample of five seeds first gave the same picture at small scale (about
455 requests per audit run, deterministic across two runs).

## After the RV-17 fixes (measured before RV-21)

The 586 seeds once more (`full-breakdown-after.md`, `compare-after.md`), with
a build of `1ce6e1cd`. That build confirms web cache deception's base
response once, not per path, and counts only a point's own issues for the
frequent insertion point rule:

| | before (counted run) | after |
|---|---:|---:|
| Requests | 371,594 | 282,508 (-24%) |
| Requests per audited item | about 573 | about 436 |
| Issues reported | 508 | 508 |
| Distinct (path, issue) pairs | 490 | 490 |
| Lightweight audits of frequent points | 25 | 1,870 |
| Referer + User-Agent header point requests | 69,662 | 22,268 |
| Vulnerable rows found | 93 | 92 |
| False positives | 4 | 4 |

The one row lost is `/st/form` "Form action hijacking (stored)". It was found
instead as "Link manipulation (stored)" on the same path. Cause (task RV-19,
fixed in `75834462`): `/st/forms` lists every stored value as a form action,
and other checks store values with stray double quotes. WebProbe's context
parser opened a quoted value at any quote, so whether the newest form parsed
depended on how many stray quotes came before it, which depends on timing.
On the page captured from this run, the fixed parser finds the form action
and the link check reports nothing. The full run has not been repeated with
the fix.

Burp's figure is still about 184 per item (Burp 2026.7.3 without DOM
analysis or a Collaborator), so WebProbe sends roughly 2.4 times as many. The largest family is now the backup-file probes (21.6%), and the
whole-run split against Burp still needs a Burp run.

## Full run on `4a25ac60` (after RV-19, RV-20 and RV-21)

The same 586 seeds with crawling, 09:03 to 10:21 UTC on 2026-12-12
(`compare-run3.md`, `full-breakdown-run3.md`):

| | before RV-21 (`1ce6e1cd`) | `4a25ac60` |
|---|---:|---:|
| Requests | 282,508 | 251,581 (-11%) |
| Requests per audited item | about 436 | about 388 |
| Issues reported | 508 | 508 |
| Distinct (path, issue) pairs | 490 | 490 |
| Lightweight audits of frequent points | 1,870 | 1,867 |
| Vulnerable rows found | 92 | 93 |
| False positives | 4 | 4 |

`/st/form` "Form action hijacking (stored)" is found again (RV-19). The four
false positives are the same rows as before. Burp's figure is still about
184 per item, so WebProbe now sends about 2.1 times as many.

## What this does not show

- Burp's own split by check: the 2026-12-07 run recorded only Burp's totals.
  A Burp run of the same seeds through `log_relay.py` would give the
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

## Rows that need request headers or a body (RV-18, #1459)

190 BurpSy endpoints (89 vulnerable rows) need their own request headers
(for example a Bearer JWT) or a request body; the GET seed list never sent
them, so neither scanner could reach them. Scanning those 190 raw requests
(`webprobe-headless scan --request`, build `4a25ac60`) found 9 of the 89
rows (the GET run found 2 of them) with 1 false positive
(`/ij/safe/upload/preview`, reflected XSS). None of the JWT rows was found:
WebProbe did not make an `Authorization` header an insertion point, so its
JWT check never saw the token. Fixed afterwards: an `Authorization` header
that carries a JWT is now a header insertion point (test
`an_authorization_header_with_a_jwt_is_an_insertion_point`). Re-scan of the 42 `/jw/` requests with the
fix: `/jw/none` (none algorithm) and `/jw/anysig` (signature not verified)
are found; `/jw/nosig` is reported as "JWT none algorithm supported"
instead of the row's "signature not verified". The RS256 rows (`/jw/jwk`,
`/jw/confusion`) cannot be judged from this harness: their tokens came from
a separate process that generated its own RSA keys, so the target answers
"invalid token" to the original request, and an attack can only be reported
when the original is accepted (Burp's control logic too). With the target's
own sample token from `/jw/keyring` (signed by a key it accepts),
`/jw/jwk` "JWT self-signed JWK header supported" is found and its safe twin
`/jw/safe/rs` is not. The algorithm-confusion and expired-token rows
(`/jw/confusion`, `/jw/confusion/der`, `/jw/expired`, `/jw/expiry`) name
issue types Burp's knowledge base does not have (its JWT types are signature
not verified, none algorithm, self-signed JWK, jku, x5u, weak HMAC secret,
private key disclosed), so Burp cannot report them either; they are not
parity gaps. The request files hold demo
tokens and are not committed.

### What the header and body rows still miss

Of the 88 vulnerable header/body rows, 53 name issue types Burp's knowledge
base does not have (business-logic rows such as password reset, session
fixation, IDOR, account takeover), so neither scanner can report them. Of
the other 35, the non-JWT misses are:

- `/fr/xml/import` XXE: resolves only external parameter entities from a
  remote DTD, so it needs a Collaborator (this run had none).
- `/gql/api` SQL injection: the injectable value is a GraphQL argument
  inside the `query` string. WebProbe has no GraphQL-argument insertion
  point; whether Burp 2026.11.3 has one is not established (needs a Burp
  run, #1455).
- `/fu/upload` path traversal and stored XSS, and file upload
  functionality: the issue is in the multipart filename. WebProbe had no
  filename insertion point; Burp's Montoya API defines one
  (`PARAM_MULTIPART_ATTR`, "such as the name of an uploaded file"), so a
  file part's filename attribute is now a point (test
  `an_uploaded_files_name_is_an_insertion_point`). Re-scanning the 14
  `/fu/` requests now reports the filename copied into the response on
  four upload paths. The traversal row writes a file rather than reading
  one, and the stored XSS row is served from the stored location, so
  neither is found from the upload request alone.
- Broken access control on `/api/admin/*` and `/api/users/2`: those
  requests are POSTs, and WebProbe replays only GET for this check (POST
  could repeat side effects). Burp's method rule is not established.
- WebProbe also reports "Broken access control" (Information, Tentative)
  on safe rows of other types (`/safe/client-state/*`,
  `/deser/safe/activity`) whose cookie the endpoint does not need. That is
  Burp's rule as decompiled (remove cookie, Authorization and X-* headers,
  report when nothing changes); Burp's session-material gating (`Zbwz`) is
  not ported, so whether Burp reports these is part of #1455.

### Passive rows folded into pervasive issues

Several GET-reachable passive rows (for example `/an/no-charset` "HTML does
not specify charset") count as missed although WebProbe raises them: after
an issue type is found at 10 locations on a host, Burp's pervasive handling
(`burp.Zwgx`, ported in `passive_merge.rs`) folds them into one issue at the
locations' common path, here `/`. Burp folds the same way, so these are a
limit of the per-path scoring in `compare.py`, not parity gaps. Scanned
alone, `/an/no-charset` is reported at its own path.

### Rows only Burp found on 2026-12-07

Of the 13 rows Burp found and WebProbe did not in the 2026-12-07 baseline,
12 are found by the `4a25ac60` full run. The last,
`/nt/static/jquery-1.6.1.js` "Vulnerable JavaScript dependency", was missed
because WebProbe read its retire.js repository only from a Burp jar or a
user file. WebProbe now embeds the open-source retire.js repository
(Apache-2.0, `app/engine/data/retirejs/`) as its default, and no longer
reads Burp's copy from the jar. With no Burp jar configured, a scan of that
URL reports the vulnerable dependency.

## Full run with the header and body requests (run 4, build `a7318568`)

The 586 plain-GET URLs plus the 193 requests that need a method other
than GET, their own headers or a body (JWT rows use a token the target
accepts), in one `webprobe-headless scan`. 82 minutes,
333,812 requests on 333,452 connections. Scored with
`qa/baseline-2026-12-07/compare.py` against the same manifest as run 3.

| | Run 3 (GET only, `4a25ac60`) | Run 4 (with header/body requests) |
|---|---|---|
| Vulnerable rows found | 93 | 104 |
| False positives | 4 | 7 |

Rows found that run 3 did not: `/jw/none`, `/jw/anysig`, `/jw/jwk`,
`/rm/jwt`, `/rm/graphql` (endpoint found, introspection, content type
not validated), `/rm/reports` (SQL statement in request parameter),
`/xml/parse` (XXE), `/xml/expand` (entity expansion), and the upload
filename XSS on `/ij/upload/preview`. Nothing run 3 found was lost.

The three new false positives:
- `/rm/safe/jwt`, JWT none algorithm and self-signed JWK: a real bug,
  fixed in `bdbea7a7`. The safe endpoint answers a forged token with
  "unsupported algorithm" and the control with "signature mismatch";
  the check took that difference for acceptance. It now also requires
  the forged token to get the original's response. A re-scan of all 25
  JWT requests reports nothing on the safe twins and keeps all eight
  true positives.
- `/ij/safe/upload/preview`, reflected XSS: reported at Information,
  not High, because the response is `text/plain` with `nosniff` (the
  #1185 rule, which matches Burp's report on the same pattern). The
  scorer counts any issue on a safe row, whatever its severity.

This build predates the embedded retire.js repository (`06dd0e03`), so
the jQuery row is not in these numbers.

## Burp's finds against run 4 (2026-12-18)

Every vulnerable row Burp 2026.7.x found in the 2026-12-07 baseline (78 rows) is also found by WebProbe's run 4, except one: `Vulnerable JavaScript dependency` on `/nt/static/jquery-1.6.1.js`. Run 4's build (`a7318568`) predates `06dd0e03`, which embeds the retire.js repository. A scan of that URL with the current tree reports jquery 1.6.1 at Tentative, so WebProbe now finds a superset of Burp's rows on BurpSy. Rows matched on path without the query string.

## Run 5, extra checks on (2026-12-18)

Same 586 GET seeds and 193 other requests as run 4, plus `--crawl --extra-checks`. Build `be2d9ded`: it has the cookie-prefix and session-SameSite passive extras and the embedded retire.js repository. It predates the active extras merged later that day: weak crypto (#1532), Host header (#1533), NoSQL (#1534), spoofed-IP access (#1535), deserialization (#1536), username enumeration (#1538), parameter pollution (#1539), JWT handling (#1540) and client-IP headers (#1541). Those were each verified on their BurpSy rows on their own; see their pull requests.

- 84 minutes, 344,350 requests through the relay, 657 issues.
- 115 of 324 vulnerable rows found (run 4: 104). All 104 are still found. The 11 new ones are the seven cookie-prefix rows, the three session-SameSite rows and jQuery 1.6.1.
- False positives: 5 (run 4: 7). The two `/rm/safe/jwt` rows are gone (fixed in `bdbea7a7`). The five left are those listed above: `/dm/safe/domdata`, Burp's three (`/ij/net/ping`, `/safe/frag/img/inert`, `/wsip/safe/echo-headers`), and `/ij/safe/upload/preview` at Information.

## Run 8 (2026-12-18)

Build `9b094cc2` (after #1579 to #1589), the 586 GET seeds plus the 193 non-plain-GET requests,
`--crawl --extra-checks --stored-dom`, scored against every manifest row (`score.py MANIFEST REPORT '.*'`).

| run | wall time | requests | rows found | rows missed | false positives |
|---|---:|---:|---:|---:|---:|
| run 4 (2026-12-12) | 82 min | n/a | 104 | 225 | 7 |
| run 8 (2026-12-18) | 34.5 min | 479,712 | 235 | 94 | 4 |

The shorter wall time comes from the adaptive crawl settle (#1588) and from browser-crawling four start URLs
at a time (#1589). Extra checks and the stored DOM stage add requests, so this run's count is not comparable
with the per-item counts above; the family split is in `full-breakdown-run8.md`.

False positives:
- `/ij/net/ping` SQL injection, `/ij/safe/upload/preview` XSS and `/safe/frag/img/inert` XSS were already known.
- `/wsip/safe/echo-headers` (spoofable client IP) is new to this run, but Burp reports it too (`burp_false_positives` in `qa/baseline-2026-12-07/compare.json`).

Most of the 94 misses are rows that need HTTPS, a Collaborator server, or another request first (smuggling,
subdomain takeover, out-of-band loads, reset-token flows).

## Run 9 (2026-12-19, build `bfd14bbb`)

Same seeds and requests as run 8, plus `--reset-mailbox`, with the DOM
open-redirection fix (#1593), the stored DOM page cap fix (#1594) and the
Obscura crawl as the automatic engine. 33.7 min, 476,223 requests, 890 issues.

| Run | Found | Missed | False positives |
|---|---|---|---|
| 8 | 235 | 94 | 4 |
| 9 | 242 | 87 | 4 |

New finds: Open redirection (DOM-based) `/dom/redirect`; six password-reset
rows (poisoning, Referer leak x2, insufficient entropy, no expiry, reusable;
`--reset-mailbox`). Lost: Predictable session token `/session/counter/login`,
found when scanned alone (load-dependent; the request counts to the variant
are the same as in run 8).

The 13 `/sdm/*` stored DOM-based rows were still missed. The stage did load
the render pages, but the stored stage's own probes (stored input
transformation) run after it puts the tokens back, and each `/sdm/*` store
keeps only its last 20 values, so the tokens were gone again. The stored DOM
stage now sends each token's request once more before it loads pages: the
same `/sdm/*` URLs as crawl seeds with `--crawl --stored-dom` went from 0 to
13 of 13, 0 false positives.

## Runs 10 to 12 (2026-12-19)

The same run, with the `/desync/*` listener URLs added as seeds from run 10 on.

| Run | Build | Minutes | Requests | Issues | Found | Missed | False positives |
|---|---|---|---|---|---|---|---|
| 10 | replant before the stored DOM stage (#1595) | 37.9 | 534,034 | 901 | 242 | 87 | 4 |
| 11 | report origin per port, page ranking (#1597) | 36.0 | 481,703 | 902 | 243 | 86 | 4 |
| 12 | stored DOM budget, Juice Shop fixes (#1598) | 47.1 | 534,220 | 907 | 256 | 73 | 4 |
| 13 | desync at a page (#1601), loopback Collaborator | 46.5 | see note | 1267 | 261 | 68 | 4 |
| 14 | XSS nosniff variants, proto spellings, check stats (#1604-#1606) | 47.0 | 558,970 | 1272 | 263 | 66 | 4 |

- **Run 10:** desync and smuggling were detected on the five vulnerable listeners and not on the safe ones. Every issue was labelled with one listener's origin, though, because the report writer matched history on host and path without the port. Fixed in #1597. The issues are still scored as missed: the check runs once per host and reports at the first item it audited there (`/robots.txt`), not at the seed path the scorer matches.
- **Run 11:** the counter session row was found again.
- **Run 12:** all 13 stored DOM rows found. The stage now has its own browser allowance (see misses.md, 2026-12-19); in runs 10 and 11, 51 of its 60 page loads had failed on the spent run budget. The extra 10 minutes are mostly the rate-limited `/wsip/safe/ratelimit` endpoint at the end of the run (about 7 requests a second) and the stage's 60 page loads.
- **Run 13:** the first full run with a Collaborator: a loopback interactsh server (`oast.test`, resolved through a bind-mounted resolv.conf, its CA trusted through `WEBPROBE_EXTRA_CA`). New finds: the four `/desync/*` smuggling rows and `/desync/clientside`, now reported at their seed paths (#1601), and both out-of-band SSRF rows (`/ssrf/preview`, `/ssrf/thumbnail`). Two rows dropped out: predictable session token at `/session/encoded/login` and time-based SQL injection at `/ij/dialect/hsqldb/parts`. Run 12's own binary misses both too when the three requests are scanned on their own, so neither is a code change. The token check proves a prediction by opening a signed-in page, and the HSQLDB row is a timing check under load. Both are run-to-run variance. The request count was not recorded for this run.
- **Run 14** (commit 50795a27, loopback Collaborator, `--check-stats`): both rows run 13 lost are back (`/session/encoded/login` predictable token, `/ij/dialect/hsqldb/parts` time-based SQL injection), which confirms they were variance. No new misses, and the false positives are unchanged. Of the 558,970 requests, 27,412 (4.9%) are not tied to a check: crawling, baselines and the stored-DOM replant. The heaviest checks are time-based SQL injection (89,085 over 3,845 insertion points), OS command injection (55,781), backup files (40,575 over 867 items), SSTI (38,407), boolean SQL injection (37,136) and XPath injection (35,681).
- **Against Burp's own 2026-12-07 run** (`qa/baseline-2026-12-07/compare.json`): run 13 finds all 13 rows that only Burp found then. Of WebProbe's three false positives in that comparison, two (`/ij/net/ping` SQL injection, `/wsip/safe/echo-headers` spoofable client IP) are also Burp's, and the third, `/dm/safe/domdata`, is gone. The NUL-byte filename variant of reflected XSS on `/ij/safe/upload/preview` was the one WebProbe-only High left. It now drops to Information on a `text/plain` + `nosniff` response, as the plain reflection did and as Burp reports it (#1185). The rows run 13 still misses against the BurpSy manifest are ones Burp did not find either in that run.

## Full run on `bf068c4e` (2026-12-19, default settings)

The same 586 GET seeds, `--crawl`, default settings (no extra checks, no
Collaborator), through `log_relay.py`, release build. This is the
like-for-like follow-up to the `4a25ac60` run above; the run-8 to run-15
figures elsewhere used `--extra-checks` and more seeds, so they are not
comparable with Burp's.

| | `4a25ac60` (2026-12-12) | `bf068c4e` (2026-12-19) |
|---|---:|---:|
| Elapsed | 78 min | 20 min |
| Requests | 251,581 | 242,455 |
| Audit runs | 648 | 644 |
| Requests per audited item | about 388 | about 376 |
| Lightweight audits of frequent points | 1,867 | 1,702 |
| Vulnerable rows found | 93 | 101 |
| False positives | 4 | 3 |

Burp 2026.7.3 took 63 minutes at about 184 requests per item, so WebProbe
is now about three times faster end to end and sends about 2.0 times as
many requests per item.

Largest checks by requests (`--check-stats`; 17,805 requests are crawl,
seed fetches and other unattributed traffic):

| requests | share | check | per run |
|---:|---:|---|---:|
| 31,102 | 12.9% | backup-file | 48.3 per item |
| 23,207 | 9.6% | server-side template injection | 10.0 per point |
| 22,461 | 9.3% | XPath injection | 9.7 per point |
| 22,459 | 9.3% | SQL injection (boolean) | 9.7 per point |
| 20,529 | 8.5% | SQL injection (time) | 8.8 per point |
| 17,114 | 7.1% | file path traversal | 8.5 per point |
| 8,120 | 3.4% | LDAP injection | 3.5 per point |

Splitting Burp's 184 the same way needs a Burp 2026.11.3 run through the
relay.
