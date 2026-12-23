# The Burp 2026.11.3 sitting

One sitting with Burp Suite Professional 2026.11.3 (build 55239) that saves the
new reference scan and the captures for RV-8, RV-9, RV-15, RV-17, RV-18 and
RV-24. The owner's rule stands: this saved run is the reference until the Burp
build changes. Prepared 2026-12-23; **nothing here has been run against Burp
yet**. The Python helpers that only read and write files were tried on the
2026-12-07 saved output, `SitAudit.java` compiles against montoya-api 2026.4
and 2026.7, and the shell scripts pass `bash -n`.

Run from the repository root. Everything is written under
`/var/tmp/rv-sitting` (`RV_ROOT`). All traffic is on 127.0.0.1; the
Collaborator is off in every run. Burp itself may still contact PortSwigger
(licence, updates).

## Before

- No cargo build beside it (`preflight.sh` checks). Burp takes `-Xmx3g` plus
  its browser: have 5 GB of memory available.
- 15 GB free disk. The 2026-12-07 issue file was 2 MB; the relay log should be
  tens of MB; the size of the project file is not known.
- Target: the binary of the 2026-12-07 run,
  `/root/webprobe-parity/baseline-2026-12-07/demo-target`. The source in
  `/root/burpsy` builds a different, four-page demo: do not use it.
- Burp runs headed on a private Xvfb (:143) with a copy of
  `/root/.java/.userPrefs/burp/prefs.xml` for the licence.
- Ports: 3011 relay, 3012 target, 3031 fixtures, 3021 to 3026 pairs, 6572 REST
  API (no key, loopback), 6573 proxy.

**Burp's browser as root.** Chromium does not start sandboxed as root, and
without it there is no DOM analysis. `ALLOW_NO_SANDBOX=1` sets Burp's "run
without a sandbox" in the throwaway profile of this sitting. It is the owner's
call: the browser then renders only the local target, but unsandboxed, as root.
The 2026-12-07 reference had no DOM-based issues.

## Commands, in order

```sh
S=qa/burp-2026-11-sitting
$S/preflight.sh                              # ends with OK
$S/ref-scan.sh                               # the reference: about 63 min
python3 -I $S/extract.py summary /var/tmp/rv-sitting/runs     # check before going on

$S/audit-job.sh rv24                         # the 15 URLs alone
$S/audit-job.sh rv8 new
BURP_JAR=/opt/BurpSuite/burpsuite.jar $S/audit-job.sh rv8 old  # 2026.7.3, build 52685
for j in rv15-cl-te rv15-consistent rv15-te-cl rv15-burpsy; do $S/audit-job.sh $j; done
for j in rv9-freq rv9-flaky rv9-ineffective; do $S/audit-job.sh $j; done
$S/rv9-crawl.sh
$S/rv9-modify.sh

$S/wp-side.sh /path/to/release/webprobe-headless   # about 20 min, no Burp needed
$S/stop.sh
```

Each script starts its own servers, waits and stops them.

| step | "finished" means | duration |
|---|---|---|
| ref-scan.sh | REST `scan_status` is `succeeded` | 63 min measured on 2026.7.3 without the relay |
| audit-job.sh | the extension wrote `audit.json`: request count unchanged for 90 s with a finished status, or for 5 min | estimate 3 to 15 min each |
| rv9-crawl.sh | three REST scans `succeeded` | estimate 5 to 20 min |
| rv9-modify.sh | two fetches | 1 to 2 min |
| wp-side.sh | the scanner exits | 20 min measured (build `bf068c4e`) |

About 2.5 to 3 hours in all, by those estimates.

## What appears where (`/var/tmp/rv-sitting/runs/`)

- `reference/`: `burp-issues.json` (issues, evidence, metrics), `heads.log`
  (every request head, CRLF as 0x1f), `counts.json`, `project.burp`,
  `manifest.json`, `urls.txt`, `burp.log`, `start.txt`, `end.txt`,
  `inputs.sha256`.
- `rv24/`, `rv8-new/`, `rv8-old/`, `rv15-*/`, `rv9-*/`: `audit.json` (or
  `*-issues.json`), `requests.jsonl` (full requests) or `heads.log`,
  `project.burp`.
- `rv9-modify/`: `original.html`, `burp.html`, `modify.diff`.
- `webprobe/`: `wp-report.xml`, `heads.log`, `check-stats.txt`.

Keep `reference/` whole. Do not commit `manifest.json`, `urls.*`, `heads.log`,
`target.log`, `burp-issues.json` or `project.burp`: they carry the target's
demo passwords and tokens.

## Stopping and resuming

- `stop.sh` stops what the sitting started and removes the copied preferences.
- A finished run has a `DONE` file and is skipped. `FORCE=1` repeats it (the
  old directory is kept).
- `ref-scan.sh` run again while its Burp is still up continues polling.
- If Burp died, rerun the script: the half run is moved to `*.partial-TIME`
  and starts over. A REST task does not survive a Burp restart, so an
  interrupted reference scan costs the full hour again.
- No new requests for 20 minutes prints a warning: look at the display
  (`DISPLAY=:143 xwd -root` or `import -window root`) for a dialog or a paused
  task engine.

## Tables

```sh
R=/var/tmp/rv-sitting/runs; B=qa/baseline-2026-12-12
python3 -I $B/breakdown.py $R/reference/heads.log > rv17-burp.md
python3 -I $B/breakdown.py $R/webprobe/heads.log  > rv17-webprobe.md
python3 -I $S/extract.py rv18 $R $R/webprobe/wp-report.xml > rv18.md
python3 -I $S/extract.py rv24 $R > rv24.md
python3 -I $S/payload_diff.py $R/rv8-old/requests.jsonl $R/rv8-new/requests.jsonl > rv8.md
python3 -I $S/extract.py requests $R/rv9-freq/requests.jsonl      # also rv9-flaky, rv9-ineffective
python3 -I $S/extract.py issues $R/rv15-cl-te/audit.json          # each rv15-* directory
# The old scorer, found / missed / false positives against the manifest:
(cd $R/reference && cp ../webprobe/wp-report.xml . && python3 -I "$OLDPWD/qa/baseline-2026-12-07/compare.py")
```

`compare.py` writes a title naming the 2026-12-07 build: correct it in the
saved copy.

## Which task needs what

| task | artifact | produced by | closes it? | still needed |
|---|---|---|---|---|
| RV-8 | full requests of nine insertion point kinds from 2026.7.3 and 2026.11.3, and the differences | `audit-job.sh rv8 old` / `new`, `payload_diff.py` | the capture pair and the table: yes | A person marks each difference "ported (test)" or "not ported (reason)"; porting is code work. 2026.7.3 is `/opt/BurpSuite/burpsuite.jar`; `/root/burp-re/in/burpsuite.jar` is build 51467, older, not this. Only nine request shapes and active checks: not every payload Burp has. The 417 / 501 answers for #1446 part 2 are in the same log. |
| RV-9 | per behaviour, the requests and issues | see the next table | partly | Reading each capture, changing or recording WebProbe's constant, a WebProbe run against `fixtures.py` to compare. |
| RV-11 (Burp column) | issue list per app | `REQUESTS=dir audit-job.sh dvwa` (and `juice`) | no, not from this sitting as it stands | DVWA and Juice Shop must be running (see their READMEs; Juice Shop needs the keep-alive preload), and the request files with a session cookie must be written by hand: WebProbe's sets were not committed. Audit only, no crawl. |
| RV-14 | none | none | no | A person or agent drives each tab in both programs. `reference/project.burp` gives a populated Burp project to drive. |
| RV-15 | Burp's requests and issue on a CL.TE, a consistent and a TE.CL pair, and on BurpSy's desync listeners | `audit-job.sh rv15-*`, `extract.py issues` | the Burp capture: yes | Porting the follow-up, the fixture test, and the false-positive measure. |
| RV-16 | none | none | no | A login recorded by hand with Burp's recorder extension in Burp's browser, exported as JSON. |
| RV-17 | Burp's requests by family beside WebProbe's, and requests per audited item | `ref-scan.sh`, `wp-side.sh`, `breakdown.py`, `extract.py summary` | the "Burp split": yes | Families are inferred from payload shapes by rules written for WebProbe's payloads; check how much of Burp's lands in "Other". Changes to counts are code work. |
| RV-18 | Burp 2026.11.3's answer for each of the 101 GET-reachable misses | `ref-scan.sh`, `extract.py rv18` | only the rows Burp also misses | Rows Burp finds need a WebProbe fix and test. See the rewording below. |
| RV-24 | issues and distinct requests for the eight RV-22 and seven RV-23 URLs, in the full scan and audited alone | `audit-job.sh rv24`, `extract.py rv24` | yes, once the decisions are edited | Confirm or reopen each decision in `OWNER-DECISIONS-2026-12-11.md` and `investigated.md`. |

RV-9, behaviour by behaviour (from section 3.4 of the roadmap review):

| behaviour | capture | what it can show |
|---|---|---|
| frequent insertion points | `rv9-freq` (30 equal pages), and the reference `heads.log` | after how many pages header points get fewer requests, and what the light request is. Burp audits items in parallel, so the threshold may read a few high. |
| failed audit check | `rv9-flaky` (25, 50, 75, 100 percent dropped) | requests per page and whether a follow-up pass happens. Unchanged targets (header points) are never dropped. |
| skip ineffective checks | `rv9-ineffective` (reflect, encode, strip, fixed) | which families stop early; not a full character list. |
| maintain session | `rv9-crawl` | extra requests and re-logins around signed-in pages. |
| "more" against "most complete" | `rv9-crawl` | the pages each strategy requests on a small site; a larger site might separate them when this one does not. |
| modified parameter locations | none | needs a Collaborator, which is off. |
| response modification markup (#1455) | `rv9-modify` | Burp's rewritten page. |
| SSI `/esi`, `/include` (#1455) | reference | whether Burp reports them. |

`rv9-crawl` rests on two things not checked against 2026.11.3: the REST names
`Crawl strategy - more complete` / `most complete` (they are the built-in
file names in the jar) and `application_logins`. The embedded-browser and
Collaborator setting names are the ones WebProbe's importer reads.

## Acceptance that cannot be met as written

- **RV-15**, "The pair fixture yields Burp's stronger issue". The fixture in
  `smuggling_tests.rs` opens a new back-end connection for every request
  (`cl_front_end`), so smuggled bytes can never reach a later request and no
  confirming follow-up can succeed against it. Proposed: "A pair whose front-end
  reuses its back-end connection yields Burp's stronger issue; a consistent pair
  and a per-request-connection pair yield nothing more than the timing issue."
  `pair.py` is such a pair.
- **RV-18**, "Each GET-reachable miss ... is explained (Burp also misses it on a
  2026.11.3 run, or a WebProbe fix with a test)". The list of 101 is from build
  `4a25ac60`; run 14 misses 66 rows in all. A default run here has no
  Collaborator and no TLS, so "Burp also misses it" says nothing about rows that
  need either. Proposed: "Each GET-reachable row that the current build still
  misses is fixed with a test, or missed by Burp 2026.11.3 under the same setup,
  or recorded as needing a Collaborator, TLS or another request first."
- **RV-9**, "Per behaviour: a capture and WebProbe matched or the difference
  recorded". Modified parameter locations cannot be captured without a
  Collaborator. Proposed: add "or the reason no local capture can show it".
- **RV-17**, "the Burp split beside it". Burp reports no count per check, so the
  split can only be by payload shape. Proposed: "the same rule-based split
  (`breakdown.py`) of both scanners' relay logs on the same seeds".
