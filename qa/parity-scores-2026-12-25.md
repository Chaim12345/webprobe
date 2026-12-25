# WebProbe beside Burp Suite Professional 2026.11.3, 2026-12-25 (#1306)

WebProbe 68e59241bf461af5491a594a0331ace65bc663d0 (release build) and Burp Suite Professional 2026.11.3 (build 55239), on BurpSy's demo-target, in a network namespace that has only loopback. The method follows a plan from an independent review of the first results. There is no single parity number.

## Scanner

### What can be said

Every labelled row that Burp 2026.11.3 had reported when it was stopped, WebProbe also reported. Burp put that scan at 13 percent audited, with no audit item complete, so this says nothing about what a finished scan would find.

The Burp scan was stopped by the owner after about 40 minutes (accepted 15:30:53, paused 16:10:54). The crawl had finished; 654 audit items, none complete; 1,683 of 4,704 insertion points scanned; 52,487 audit requests. Its figures are lower bounds. A row it did not report is "not reported before the stop", not "missed". No time, request-count, issue-count or insertion-point comparison is made.

| Labelled rows found | of | Burp 2026.11.3, stopped (lower bound) | WebProbe 68e59241, default and --crawl | Burp 2026.7.3, finished, 2026-12-07 (older build) |
|---|---:|---:|---:|---:|
| All | 324 | 72 | 100 | 78 |
| Issue name is a Burp issue type | 234 | 72 | 100 | - |
| Burp issue type and GET | 214 | 71 | 98 | - |
| Labelled false positives (329 safe rows) | | 3 or more | 3 | 3 |

The 2026.7.3 column is a separate, dated run without DOM analysis or a Collaborator (`baseline-2026-12-07`). It is not this Burp.

With one fixed alias applied to both tools ("X (reflected DOM-based)" is met by "X (DOM-based)" on the same path): Burp 83 or more, WebProbe 112. This is a second tally; the strict one is the result.

The false positives: both report SQL injection on `/ij/net/ping` and reflected XSS on `/safe/frag/img/inert`; WebProbe alone reports a spoofable client IP address on `/wsip/safe/echo-headers`, Burp alone DOM data manipulation on `/dm/safe/domdata`.

Reflected XSS is also reported on paths that have only safe rows. These are unlabelled and not adjudicated: neither false positives nor extra finds. WebProbe: 29 paths, 1 the labelled false positive, of the other 28 there are 24 `text/plain` and 4 `text/html`. Burp: 5 paths so far (1 labelled; 2 `text/plain`, 1 `text/html`, 1 `application/json`). Its scan was unfinished, so the counts do not compare.

WebProbe's run finished: 100 of 324 and 3 false positives, one run. For description only: 32 minutes and 245,716 requests, with a high load at the start.

### WebProbe over time (same 586 GET seeds and default settings, different builds)

| Date | Build | Rows found of 324 | False positives |
|---|---|---:|---:|
| 2026-12-07 | see `baseline-2026-12-07` | 80 | 3 |
| 2026-12-12 | 4a25ac60 | 93 | 4 |
| 2026-12-19 | bf068c4e | 101 | 3 |
| 2026-12-25 | 68e59241 | 100 | 3 |

The one row between 101 and 100 is unexplained: the report of 2026-12-19 was not found. A repeat of today's run is planned, and until a row differs in both runs of one build this is not counted as a regression.

### Other runs

- WebProbe with every check on: pending. It is run separately (newest build, requests with headers and bodies, desync listeners, a loopback Collaborator, smuggling checks). It gets its own column with its own denominators (324 and 329) and is never set against Burp.
- Repeat of the default run: pending.
- Smuggling and client-side desync (5 vulnerable, 4 safe rows, own listeners): off by default in WebProbe by owner decision; not scored. Today's default run predates that change, so later default runs send somewhat fewer requests.

### What the target does and does not show

demo-target is the regression fixture of BurpSy, another scanner of the owner's: each row was written so that a BurpSy check fires, and WebProbe was then developed against it, miss by miss. Burp never was. It measures regression and coverage on this fixture, not accuracy in general. 90 rows use BurpSy's own issue names, which Burp cannot report. 54 rows are POST and the seeds are GET; many others need a header, a body or TLS. Neither tool signs in.

## Other areas

10 of 171 functions and 15 of 87 workflows are verified at parity or better; 19 and 5 differ; 142 and 67 are not checked. The two tables overlap; do not add them. Largely or wholly unchecked: crawler and audit (26 of 27 rows), requests and connections, Target, the Collaborator, extensions, automation, speed and size, platforms and accessibility; among the tabs Dashboard, Proxy, Collaborator, Logger, Discover. Scanner detection is the section above, not rows of area 3.

A match or better needs the behaviour run on both with the same input. A partial or gap may also be given when WebProbe lacks the function and Burp has it, or when it fails on its own. A percentage is shown only where at least 80% of the rows are checked; partial gets no credit.

### Functions by area

| Area | rows | match | better | partial | gap | not checked | match or better, of checked |
|---|---:|---:|---:|---:|---:|---:|---|
| 1 Proxy engine | 24 | 1 | 1 | 3 | 2 | 17 | - |
| 2 Requests and connections | 21 | 1 | 0 | 0 | 0 | 20 | - |
| 3 Crawler and audit | 27 | 0 | 0 | 1 | 0 | 26 | - |
| 4 Sessions | 11 | 2 | 0 | 3 | 0 | 6 | - |
| 5 Intruder, Sequencer, Decoder, Comparer | 17 | 4 | 1 | 2 | 0 | 10 | - |
| 6 Target | 14 | 0 | 0 | 1 | 0 | 13 | - |
| 7 Collaborator (private server) | 10 | 0 | 0 | 0 | 0 | 10 | - |
| 8 Extensions | 14 | 0 | 0 | 1 | 1 | 12 | - |
| 9 Project files and settings | 10 | 0 | 0 | 4 | 1 | 5 | - |
| 10 Automation | 8 | 0 | 0 | 0 | 0 | 8 | - |
| 11 Speed and size | 7 | 0 | 0 | 0 | 0 | 7 | - |
| 12 Platforms and accessibility | 8 | 0 | 0 | 0 | 0 | 8 | - |

### Workflows by tab

| Tab | rows | match | better | partial | gap | not checked | match or better, of checked |
|---|---:|---:|---:|---:|---:|---:|---|
| Dashboard | 7 | 0 | 0 | 0 | 0 | 7 | - |
| Target | 8 | 0 | 0 | 1 | 0 | 7 | - |
| Proxy | 8 | 0 | 0 | 0 | 0 | 8 | - |
| Intruder | 7 | 3 | 0 | 1 | 0 | 3 | - |
| Repeater | 7 | 3 | 0 | 0 | 0 | 4 | - |
| Collaborator | 5 | 0 | 0 | 0 | 0 | 5 | - |
| Sequencer | 5 | 2 | 0 | 0 | 0 | 3 | - |
| Decoder | 5 | 2 | 1 | 2 | 0 | 0 | 60% (3 of 5; partial 2) |
| Comparer | 5 | 2 | 0 | 0 | 0 | 3 | - |
| Logger | 6 | 0 | 0 | 0 | 0 | 6 | - |
| Organizer | 5 | 1 | 0 | 0 | 0 | 4 | - |
| Extensions | 7 | 0 | 0 | 0 | 1 | 6 | - |
| Discover | 5 | 0 | 0 | 0 | 0 | 5 | - |
| Settings | 7 | 1 | 0 | 0 | 0 | 6 | - |

The lists were written before WebProbe was run for them: `parity-workflows-2026-12-25/functions.md` and `workflows.md`. Verdicts and evidence: `functions-verdicts.md`, `tabs-verdicts.md`, `tabs-webprobe.md`. Everything that differs is in `gaps.md`.

The score of 2026-12-10 (12 tabs match, 1 partial) was an inventory of the controls each tab shows, not of behaviour. It does not compare with these counts and should not be quoted as current.

## Configuration differences

- JavaScript: Burp's default scan shows JavaScript analysis phases. WebProbe's default has `--static-js` and `--stored-dom` off.
- 429 back-off was switched off in Burp for this scan (a deviation from its default, because rate-limited pages stalled it). WebProbe's default has it on.
- Burp: `use_user_config` false with Collaborator type `none` at both levels; its browser was allowed to run without a sandbox (the scan ran as root). No Collaborator on either side.

## Run record

- A first Burp scan was discarded because of a wrong Collaborator setting. Nothing from it is scored.
- The load sampler of the WebProbe run started about a minute late (`sample.sh` was called without `bash`: "Permission denied"). No compiler appears in its samples.
- One load sample during the Burp scan (15:35:11) shows a compiler process.
- 7 Burp audit items skipped a phase with "unknown host" errors (the namespace has no DNS).

## Not checked

Proxy interception, Dashboard and most Logger, Organizer, Settings and Extensions workflows in Burp; speed and size (three runs each on a quiet machine are needed); a private Collaborator server; BApp Store install; Windows and macOS; a finished Burp scan.

## Not in this score

Burp AI, Burp AT, Academy and the public Collaborator server (owner's decision). What Burp 2026.12 added is listed with its issues in `gaps.md`.
