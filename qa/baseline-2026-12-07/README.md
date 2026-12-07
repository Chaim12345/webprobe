# Scanner baseline against a labelled target, 2026-12-07 (#609)

Burp Suite Professional 2026.7.3 (build 52685) and WebProbe (`parity/2026-11-17` at the commit in
`wp-commit.txt`) scanned the same deliberately vulnerable application, and both results were
scored against the application's own labels.

## Target

BurpSy's `demo-target` (`burpsy-go/cmd/demo-target`, one Go binary) on `127.0.0.1:3011`. On start
it prints, per endpoint, the Burp issue name it plants, or that the endpoint is the safe twin of
one. `make_manifest.py` turns that listing into `manifest.json` (324 vulnerable rows and 329 safe rows
on the main listener; 9 more rows are on separate listeners and are not scored) and `urls.txt`,
the 586 GET endpoints given to both scanners as seeds; 270 vulnerable rows are reachable from them
directly. The two files are not kept here: the listing carries the target's own sample passwords
and a sample JWT, which a secret scanner rightly flags.

## Runs

- **Burp**: a second, headless instance with a temporary project and the REST API switched on by
  `burp-user.json` (`run_burp.sh`, `poll_burp.sh`); one crawl and audit of the seed list with the
  default configuration. 63 minutes, 1,997 crawl requests, 613 unique locations, 637 audit items,
  117,470 audit requests, 9 network errors, 440 issue events.
- **WebProbe**: `webprobe-headless scan <seeds> --crawl` with an empty data directory
  (`run_webprobe.sh`). 83 minutes, 3,198 item audits, 478 issues. Requests were not counted.
  No Collaborator on either side. WebProbe had no RetireJS repository in that data directory.

## Scoring

`compare.py`: a scanner finds a vulnerable row when it reports an issue of the row's name on the
row's path (query ignored). An issue of a row's name on a path marked safe for that name is a
false positive. Output: `compare.md`, `compare.json`.
It stops on a report that is missing, unreadable or (for Burp) not from a scan that succeeded;
`ALLOW_MISSING=1` scores one side alone while the other still runs.

The scripts here were hardened after the run (they remove old reports first, stop when a scan does
not succeed, and record whether the measured checkout had uncommitted changes). The run itself used
their first versions; `run_burp.sh`'s scan was started by hand after a first attempt posted too
early, and the measured WebProbe checkout was a clean detached `parity` tip.

## Result

| | rows found (of 324) | false positives |
|---|---|---|
| Burp | 78 | 3 |
| WebProbe | 80 | 3 |

Found by both: 65. Burp only: 13. WebProbe only: 15 (13 of them DOM-based types, which this
headless Burp run did not report at all). 229 rows were found by neither.

### The 13 rows only Burp found, and what became of them

| row | cause in WebProbe | change |
|---|---|---|
| OS command injection, `/ping` | Burp's echo-based check was not ported | #740 |
| Cross-site scripting (reflected), `/ij/xss/decode/url` | the %xx payload variant left single-encoded | #739 |
| Backup file, `/rf/backup/notes.txt` | the appended-extension name list was missing | #748 |
| Input returned in response (stored), `/comment`, `/st/feedback`; Cross-site scripting (stored), `/st/note`; Link manipulation (stored), `/st/bookmark` | the page shows only its newest entries and the token was gone by the end of the batch | #755 |
| Client-side HTTP parameter pollution (stored), `/st/widget`; Form action hijacking (stored), `/st/form` | as above, and another family took the position first | #755, #756, #750 |
| Vulnerable JavaScript dependency, `/nt/static/jquery-1.6.1.js` | the RetireJS repository is only read from extracted files, not from the jar | #760 |
| Cross-site scripting (reflected), `/frag/img` | WebProbe does not report XSS on a `text/plain` response | decision, #510 |
| Cross-site scripting (stored), `/frag/comments`, `/nullbyte/comments` | the same rule, and a NUL-byte case not investigated | #762 |

With #755, #756 and #750 in one build, a scan of the 31 stored-input URLs (`run_stored.sh`) leaves
the two rows of #762 as the only stored rows Burp finds and WebProbe does not.

### False positives

Both scanners: SQL injection on `/ij/net/ping`, Spoofable client IP address on
`/wsip/safe/echo-headers` (possibly the target's labels). Burp only: reflected XSS on
`/safe/frag/img/inert`. WebProbe only: DOM data manipulation (DOM-based) on `/dm/safe/domdata`
(#761).

## What this does not show

- One target, written for another scanner's tests; its labels are not an independent truth.
- 229 rows found by neither scanner were not looked at. Some need POST requests, a login or
  out-of-band interaction, which this run did not have.
- The WebProbe-only rows were not checked one by one against the target's source.
- WebProbe audited about five times as many items as Burp for the same seeds (#763).
- Burp's raw result (`burp-issues.json`, with request and response evidence) and WebProbe's XML
  report are large and stay outside the repository.
