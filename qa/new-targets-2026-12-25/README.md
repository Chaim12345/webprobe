# Scans of three practice apps, 2026-12-25 (#2164): work in progress

**Stopped before it was finished.** Seven of nine runs count. The comparison
below was made from the reports, the saved traffic and the apps' source. No
finding was tried again by hand yet, and no issue was opened.

- Scanner: release build of `webprobe-headless`, parity `53b5e897`.
- Flaws known before the first scan: [`known-flaws.md`](known-flaws.md), pushed
  before any scan (`15943597`), not changed since.
- What each run reported: [`findings.csv`](findings.csv) (without the evidence).
- Scripts: [`scripts.md`](scripts.md).
- The apps and the scanner ran in one network namespace with only the loopback
  interface, on a machine with 4 cores. Every run began with a clean app.

## Runs

| Run | Options | Requests | Time | Issues | App at the end | Counts |
|---|---|---:|---:|---:|---|---|
| juice-1-default | default | 27,456 | 563 s | 195 | alive | yes |
| juice-2-all | everything on | 115,210 | 5,493 s | 123 | **gone** | **no** |
| juice-3-signed-in | everything on, signed in | | | | cut off after 13 min | **no** |
| vampi-1-default | default | 263 | 6 s | 2 | alive | yes |
| vampi-2-all | everything on | 1,212 | 20 s | 5 | alive | yes |
| vampi-3-signed-in-openapi | everything on, signed in, OpenAPI file | 10,881 | 76 s | 20 | alive | yes |
| goat-1-default | default | 11,273 | 98 s | 82 | alive | yes |
| goat-2-all | everything on | 35,021 | 242 s | 171 | alive | yes |
| goat-3-signed-in | everything on, signed in | 51,727 | 441 s | 266 | alive | yes |

juice-2-all was told to stop by a signal, most likely when the container it ran
in was shut down, and many insertion points were skipped after failed checks
from 17:56 UTC on. A first try of the same run was lost to a restart after 19
minutes: it was still crawling then, with 169 pages loaded and 352 waiting.
Whether that crawl has a sensible end is worth a look.

Juice Shop's newest release is still 20.5.0, the version of `qa/juice-2026-12-19`.

## Known flaws found

"Yes" means that a report names the flaw at its place. Reasons for a miss:
**not reached**, **ran and missed** (requests went to the place, no report),
**human** (what the data mean), **open** (not looked into yet).

### VAmPI: 0, 0 and 4 of 12

| Id | Default | Everything on | Signed in, OpenAPI | Reason for the miss in the third run |
|---|---|---|---|---|
| V1 SQL injection | not reached | not reached | yes | |
| V2 password of another user | not reached | not reached | no | human, or an authorization check with a second user |
| V3 another user's book | not reached | not reached | no | the same |
| V4 mass assignment | not reached | not reached | no | ran and missed: 759 requests to the registration |
| V5 passwords in `_debug` | not reached | not reached | yes, as "Sensitive fields in API response", low | |
| V6 user names told apart | not reached | not reached | no | ran and missed: 958 requests to the login |
| V7 slow regular expression | not reached | not reached | no | open |
| V8 no rate limit | not reached | not reached | yes | |
| V9 weak JWT key `random` | not reached | not reached | no | open: the token was put in by a session rule, so the check may not have seen it |
| V10 addresses open to everyone | not reached | not reached | yes, as "Email addresses disclosed" | |
| V11 database reset | not reached | not reached | no | human |
| V12 Flask's debugger | not reached | not reached | no | `/console` was never asked for; the error pages (500, titled "Werkzeug Debugger") came many times and were not reported |

**The scanner finds the description and does not use it.** In both runs without
the file it reported `/openapi.json` ("OpenAPI definition found") and did not
scan the operations in it. That alone is the difference between 0 and 4.

### NodeGoat

| Id | Default | Everything on | Signed in | Reason for the miss in the third run |
|---|---|---|---|---|
| N1 `eval` | not reached | not reached | yes, for `afterTax` | `preTax` and `roth` not named |
| N2 NoSQL injection | not reached | not reached | yes | |
| N3 operator injection at login | no | no | no | `POST /login` was not sent signed in; else ran and missed |
| N4 XSS at login | yes | yes | no | `POST /login` was not sent signed in |
| N5 XSS at sign-up | yes, both | yes, both | no | `POST /signup` was not sent signed in |
| N6 XSS in the profile | not reached | not reached | yes, 7 parameters | |
| N7 stored XSS in a memo | not reached | not reached | only as a probe ("stored DOM-based") | open |
| N8 another user's allocations | not reached | not reached | no | human, or a second user |
| N9 admin function | not reached | not reached | no | human |
| N10 CSRF | not reached | not reached | yes, 3 of 4 forms | `/benefits` not named |
| N11 open redirection | not reached | not reached | yes | |
| N12 SSRF | not reached | not reached | no | ran and missed: 1,990 requests to `/research`; the runs had no Collaborator |
| N13 slow regular expression | not reached | not reached | no | open |
| N14 user names told apart | no | no | no | as N3 |
| N15 session not renewed | no | no | no | open |
| N16 weak session secret | no | no | no | human |
| N17 no frame protection, headers | partly | yes | yes | |
| N18 old jQuery and Bootstrap | yes | yes | yes | |
| N19 error pages with details | not reached | not reached | no | ran and missed: 719 answers with 500 from `/allocations` |
| N20 personal data in clear text | not reached | not reached | no | open |
| N21 passwords in clear text in the database | no | no | no | human |
| N22 password over HTTP | yes | yes | yes | |

### Juice Shop, default run only

Found: J2 (login), J10 (redirection), J24 (CORS).

Ran and missed:

- **J1, SQL injection in the search.** Found on 2026-12-19, not now. More than
  50 probes of *other* checks (command, template, timing, file path) were
  answered with `SQLITE_ERROR` and status 500. The check for SQL errors sent a
  single quote only, which this query takes (it stands in two `LIKE '%...%'`),
  and nobody looks for a database error in the answers to other probes.
  The crawled value was empty (`q=`); the seeds of 2026-12-19 were given by
  hand, so that may be the difference.
- **J11, directory listing** of `/ftp`: crawled, not reported, as on 2026-12-19.
- J15, J25 and J29 were reached and not reported.

Not reached: J3 to J5, J14, J16 to J23, J28 and two of the folders of J11.
J6 to J9, J12, J13, J26 and J27 are open.

## False alarms, from the source only

Not tried by hand yet.

| Run | Report | Why it is probably false |
|---|---|---|
| vampi-3 | File path traversal, `POST /books/v1`, `secret` (High) | the handler stores the value and opens no file |
| vampi-3 | Active probe: DOM-based XSS, `book_title` (High) | the answer is `application/json` |
| goat-2 | Broken access control, `/vendor/theme/sb-admin.css` (High) | a style sheet; "admin" is in its name |
| goat-3 | Broken access control, 31 times (Information) | style sheets, scripts, the tutorial and the login, which need no login |
| goat-3 | Backup file, `/allocations/2_bak` | `parseInt("2_bak")` is 2: it is the same page |
| juice-2 | Source code disclosure, `/video/` | not looked into |

"Active probe: DOM-based cross-site scripting" stands beside the ordinary XSS
report for most parameters of NodeGoat: the same flaw twice.

## Left to do

1. Repeat the two Juice Shop runs that do not count.
2. Try each finding of the tables by hand; fill in the "open" reasons.
3. Search for existing issues, then open one for each scanner fault. Candidates:
   a found API description is not scanned; a database error in the answer to
   another check's probe is not reported (J1); Express' directory listing (J11);
   Werkzeug's debugger (V12) and error pages (N19); user names told apart at
   login (V6, N14); the false alarms above. A search for "openapi crawl",
   "database error" and "directory listing" found no open issue on 2026-12-25.
