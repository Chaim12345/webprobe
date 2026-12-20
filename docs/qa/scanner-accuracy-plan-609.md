# Plan: scanner accuracy on deliberately vulnerable applications (#609)

Status: plan, not yet run. It builds on the labelled baseline in `qa/baseline-2026-12-07/` (one target,
BurpSy's `demo-target`, with the Burp build used in the baseline as the comparison). #609 asks for a second kind of evidence:
scans of well-known vulnerable applications that are not our own test target, with found, missed and
false-positive counts against the application's published list of flaws, and one issue per miss.

## What is already settled

- The baseline harness exists: `make_manifest.py` (label list to rows), `compare.py` (scoring), run scripts
  for the REST scan and for `webprobe-headless scan`. This plan reuses `compare.py`'s rule: a scanner
  finds a row when it reports an issue of the row's name on the row's path; an issue of that name on a
  path marked safe is a false positive. Rows are keyed by path (query string stripped) and issue
  name only, exactly as compare.py keys them; two findings that share a path and name but differ in
  method or parameter are one row.
- Not tested and not planned here: blind command injection and other Collaborator checks (no
  Collaborator in these runs), and timing-based checks (not planned, by decision).

## Targets, in order

1. **OWASP Juice Shop** (local container, loopback only). A single-page app with a REST API: it tests the
   browser crawl and JSON insertion points, which the demo-target mostly does not. Ground truth: its
   own challenge list (category, difficulty), which the app serves and its repository lists, as the
   published known-vulnerability list.
   Only challenges that are scanner-detectable count as rows; the rest (business logic, multi-step) are
   listed as "out of reach by design" and are not misses. The challenge list has vulnerable rows only,
   so the false-positive count needs safe rows written for the run (or another method); the row list
   says which.
2. **DVWA** (container, loopback), at security level "low" and then "medium". Server-rendered PHP
   with one module per flaw class (SQL injection, blind SQL injection, reflected, stored and DOM XSS,
   command injection, file inclusion, open redirect and others). Ground truth: the module list; "low"
   and "medium" are the vulnerable row sets, scored as two runs. Level "impossible" is the
   false-positive control: every issue reported on a module at that level counts as a false positive. "high" is
   not used as a safe twin. Needs a logged-in session and
   a database reset step before each run.
3. **WebGoat**: last, and only if the first two finish. Its lessons need a login and ordered steps, so
   most rows would be "out of reach"; decide after the Juice Shop run whether it adds enough.

I have not verified the exact challenge and module counts for the current versions of these images.
The first step of each target is to pin the image version and write the row list from that version.

## Method, per target

1. Pin the image digest. Start it on loopback with no outside network. Record the version, the
   `webprobe` commit (with a clean-tree check, as `wp-commit.txt` does) and the settings used.
2. Write the row list by hand from the project's own list (name of the matching Burp issue type, path,
   vulnerable or safe). Mark each row `scannable` or `out of reach` with a one-line reason. Rows
   are reviewed by a second person before the run, so the list is not tuned to the result.
3. Seed list: the app's own routes. For Juice Shop add the API paths the page calls; for DVWA the
   module pages after login. Authentication is set up through the scanner's session handling,
   and the setup is written down.
4. Run WebProbe headless with the same default configuration that ships, crawl and audit, once.
   DVWA gets a third run at security level "impossible", scored as the false-positive control: every
   issue reported on a module at that level counts as a false positive. Count requests with the logging
   proxy in the path (the baseline run lacked it). No Burp numbers
   are claimed or compared in these reports until the owner answers which Burp edition and box
   can be used; the results are measured against each application's published known-vulnerability
   list only. The scorer is extended to omit the Burp column for these runs, not to fill it with
   zeros (no ALLOW_MISSING shortcut).
5. Score with `compare.py` extended with an `out of reach` status that counts as neither found nor
   missed, and with the Burp column omitted (see step 4).
6. For each missed `scannable` row: reproduce by hand, then file an issue with the row,
   the requests, the responses and the check that should have fired. A stored miss needs both the
   store request and the fetch request that serves it. For each false positive: file an issue
   with the evidence. Session cookies and Authorization headers are redacted in any evidence
   attached to an issue. One issue per miss and per false positive, as #609 says.

## Output

- `qa/accuracy-<target>-<date>/` with the row list, the compare output and the README (same shape as the
  baseline). Secrets in the target (sample passwords, tokens, flags) are not committed: the baseline
  was rewritten once for that reason (#766 replaces #764).
- A table per target (for DVWA, per level): scannable rows, found, missed, false positives, requests,
  wall time. All challenge and module counts stay "unverified" until they are measured from the pinned
  version.
- The summary goes on #609. #609 closes when the Juice Shop and DVWA tables exist and every miss and
  every false positive has an issue.

## Owners and size

- Lane 1 (QA) runs the containers and the scans: they need Docker, a browser for the Juice Shop crawl,
  and more memory than the cargo box has.
- Lane 2 writes the row lists, extends `compare.py`, reproduces the misses and files the issues,
  and fixes the ones that are small.
- Each target is about one day of run time, plus reproduction. Fixes are separate PRs.

## Risks

- A single run per build is a point, not a rate. Scanner results vary with timing and crawl order; a
  second run of the same build is done and reported next to the counts.
- Juice Shop's SPA may need the browser crawl; its result then depends on the headless browser
  setup. Report that setting with the numbers.
- Labels from a vulnerable app's author describe intent, not what an automated scanner can see.
  Rows that no scanner (including Burp) finds are listed apart, as in the baseline's 229.
- Data in these apps is public sample data, but flags and credentials are not copied into the repo.

## Decisions

Settled by the CEO: Juice Shop first; DVWA second at "low" and "medium"; WebGoat optional and last;
loopback containers with pinned image versions; DVWA "impossible" is the false-positive control and
"high" is not used as a safe twin; no Burp numbers claimed for now. The three decisions this plan first
listed (order and scope, Burp run, DVWA "high") are all ruled. One question stays with the owner:
which Burp edition and box can run the new targets. Until it is answered the report is WebProbe
against the published lists only, with no Burp column.
