# VAmPI and NodeGoat scanned again, 2026-12-29 (#2164)

"Before" is a release build of parity `5aa8bb4b`. "After" is the same with the
changes of this pull request and of #2337. The flaws are counted against
[`known-flaws.md`](known-flaws.md), written before any scan of these apps.

The apps and the scanner ran in one network namespace with only the loopback
interface, on 4 cores that also compiled at times, so the seconds are rough.
There was no Collaborator. "Everything on" is `--crawl --extended-crawl
--extra-checks --desync-checks --discover-params --discover-content --static-js
--stored-dom --speed thorough --scan-concurrency 100`. The signed-in runs of
VAmPI also had `--write-methods`, its OpenAPI file and a bearer token rule; those
of NodeGoat a session cookie, with `/logout` excluded.

## Runs

| Run | Build | Requests | Seconds | Issues | App at the end |
|---|---|---:|---:|---:|---|
| VAmPI, default | before | 8,850 | 50 | 12 | alive |
| VAmPI, everything on | before | 18,195 | 105 | 41 | alive |
| VAmPI, signed in | before | | | | **hung after a minute** |
| VAmPI, signed in | after | 41,901 | 210 | 114 | alive |
| VAmPI, signed in, `/createdb` excluded | after | 30,042 | 172 | 66 | alive |
| NodeGoat, default | before | 25,130 | 96 | 124 | alive |
| NodeGoat, everything on | before | 64,869 | 320 | 227 | alive |
| NodeGoat, signed in | before | 47,865 | 329 | 208 | alive |
| NodeGoat, signed in | after | 49,102 | 338 | 209 | alive |

VAmPI hung because an ordinary payload with a long word in it reached its slow
regular expression, which keeps its one process busy for good. The new check
finds that expression first and leaves the value alone afterwards.

`/createdb` empties VAmPI's database. The scan asks for it all the time, so
other checks saw accounts and books vanish. That is why several checks now try
again.

## VAmPI: 10 of 12

| Id | Flaw | Before, everything on | After, signed in |
|---|---|---|---|
| V1 | SQL injection | yes | yes |
| V2 | password of another user changed | no | no: a scan should not change passwords of others |
| V3 | another user's book and secret | no | **yes** (only with `/createdb` excluded) |
| V4 | mass assignment of `admin` | no | **yes** |
| V5 | all passwords shown | yes, low | yes, low |
| V6 | user names told apart at login | no | **yes** |
| V7 | slow regular expression | no | **yes** |
| V8 | no rate limit | yes | yes |
| V9 | weak JWT key | yes | yes |
| V10 | addresses open to everyone | yes, information | yes, information |
| V11 | database reset by anyone | no | no: needs a human |
| V12 | Flask's debugger | yes | yes |

## NodeGoat, signed in: 15 of 22

| Id | Before | After |
|---|---|---|
| N1 to N6, N10, N11, N14, N17, N18, N22 | yes | yes |
| N7 stored XSS through Markdown | only a probe of the DOM check | **yes** |
| N13 slow regular expression | no | **yes** |
| N19 error pages with details | yes, "MongoDB error message" | yes |
| N8 another user's allocations | no | no: the pages are HTML, the check reads JSON |
| N9 admin function open to every user | no | no: needs a human |
| N12 SSRF | no | no: needs a Collaborator, which the NodeGoat workflow has |
| N15 session not renewed at login | no | no: no check |
| N16 weak session secret | no | no |
| N20 personal data in clear text | no | no |
| N21 passwords in clear text in the database | no | no: cannot be seen from outside |

Before it was 13.

## False alarms

Found by reading the evidence of the high and medium reports.

| Report | Cause | Now |
|---|---|---|
| Authentication attempts not rate limited, on both sign-ups | a taken name looks like a refused password | not reported |
| Server-side parameter pollution, VAmPI login | database reset between two answers | asked for more often |
| Race condition, NodeGoat `/benefits` | another request changed a row of the same page | asked for more often |
| SQL injection from a general error, VAmPI | database reset | asked for more often; one was still reported in the run that did not exclude `/createdb` |

Left as they are: "Broken access control" (information, Tentative) on NodeGoat's
tutorial pages is a check of Burp's, and what it says is true.

## Still open

- An operation that is in the OpenAPI file given to the scan and is found by the
  crawl as well is audited twice, and its issues are listed twice.
- NodeGoat's `/login`, `/login/` and `/Login/` are three pages to the scan.
- A value with a slow regular expression gets no other checks, so the reflected
  XSS in NodeGoat's `bankRouting` is no longer listed.
