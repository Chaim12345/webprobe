# Headless CI scanning (roadmap F-20)

`webprobe-headless scan` audits a target without the desktop app and
prints each issue the run found as one JSON object per line. Three
additions make it a CI step: JUnit output, a severity-threshold exit
code, and a reusable GitHub Action.

## Flags

- `--report FILE.html|FILE.xml|FILE.sarif` — Burp's HTML report, Burp's
  XML issue export, or SARIF 2.1.0 for code-scanning dashboards, chosen
  by the file's extension.
- `--junit FILE` — the run's issues as JUnit XML. JUnit has no severity
  concept: an issue at or above the `--fail-on` severity (High when
  `--fail-on` is absent) fails its test case, milder issues pass, and an
  issue classified as a false positive shows as skipped.
- `--fail-on high|medium|low|info` — exit 4 when the run found an issue
  at or above that severity.
- `--check-stats FILE.json` — how many requests each scan check sent and
  how often it ran, heaviest first, with the run's total and the part no
  single check sent (crawl, stages, threads a check starts itself), and
  `millis`, the time spent in each check summed over its runs (parallel
  runs overlap). `phases` has the time of the crawl, the audit and the
  stored-input stage after it. `waits` says where requests waited, summed
  over all threads: `host_gate_millis` for a timed probe that had the host to
  itself, `host_gate_alone_millis` for such a probe's own turn, `pool_millis`
  for a place in the resource pool. `host_held_millis` is how long hosts were
  held, and `timed_beside`, `timed_alone` and `timed_again` count the timed
  probes sent beside others, alone, and a second time to be measured. For
  tuning scan load and scan time.

## Issue texts

HTML, XML and SARIF reports explain each issue type and how to fix it.
The texts are WebProbe's own and built in
(`app/report/data/issue_texts.txt`). To use your own, set
`WEBPROBE_KB_DIR` to a directory of JSON files, one for each issue; an
issue without a file keeps the built-in text:

```json
{
  "name": "SQL injection",
  "typeIndex": 1049088,
  "typicalSeverity": "HIGH",
  "description": "<p>Shown as the issue background.</p>",
  "remediation": "<p>Shown as the issue remediation.</p>",
  "references": [{"title": "Our guide", "url": "https://example.com/sql"}],
  "vulnerabilityClassifications": [{"title": "CWE-89", "url": "https://cwe.mitre.org/data/definitions/89.html"}]
}
```

The desktop app's reports, its Advisory tab and the REST API use the same
texts.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | The run completed; no issue at or above the threshold. |
| 1 | A run error (a config, request file or report path failed). |
| 2 | A usage error (an unknown or invalid flag, no URL). |
| 4 | The run completed and found an issue at or above `--fail-on`. |
| 5 | The run completed and an API test failed (`--api-fail-on-test`, or a collection run). |
| 6 | The run was to have an extension and ended without it: it did not load, or it stopped and did not come back. The result is incomplete. |
| 7 | No target of the scan gave a response, so nothing was tested: a wrong address, a service that did not start, or an upstream proxy that is down. |
| 8 | A collection run ended before its last request, at its limit of 10000 requests. The result is incomplete. |

An extension that stops is started again once in a run. When it then stays,
the run keeps its normal code, and standard error says what happened. Code 6
goes before 4 and 5, which say that the run completed; the messages about the
threshold and the tests are still printed. In a `scan` the reports and the
project file are written before the process ends with it. A run whose extension
does not load ends before it sends anything; earlier versions ended it with
code 1. An extension that unloads itself is not missing. One whose restart is
still under way at the end of the run is.

When only some targets gave no response, each is named on standard error
("nothing was tested at ...") and the code is that of the rest. Code 6 goes
before 7 too.

The extensions of a run have 60 seconds in all to load, or what
`--extension-timeout SECONDS` says. The first use of Java in a data directory
is not part of that: WebProbe compiles its bridge then, and downloads a JDK if
`WEBPROBE_FETCH_JAVA=1` allows it. That may take ten minutes.

Code 8 goes before 5 too: the failed tests of such a run are still printed, and
the JUnit file has a `collection run` suite whose one case is an error that
says why the run ended. A run that `--bail` stops at the first failure ends
with 5, and that case is skipped, not an error. A collection run takes at most
10000 iterations: a longer data file, or more `--iterations`, is refused with
code 1 before anything is sent.

The threshold check runs last, after the project file and every report
are written, so a breached run still uploads its artifacts.

## The reusable Action

`.github/actions/webprobe-scan` builds `webprobe-headless` from a
webprobe checkout, scans, uploads SARIF to GitHub code scanning, and
archives the JUnit file. A runnable demo lives in this repository:
`.github/workflows/demo-scan.yml` starts the seeded-vulnerable lab app
`demo/lab-app.py`, scans it with the action, and uploads the SARIF.
A workflow in any repository:

```yaml
name: scan
on:
  schedule:
    - cron: '41 4 * * *'
  workflow_dispatch:

permissions:
  security-events: write # SARIF upload to code scanning

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4 # the lab app's config, if any
      - name: Scan the lab app
        uses: Chaim12345/webprobe/.github/actions/webprobe-scan@parity/2026-11-17
        with:
          url: http://lab.internal:8080/
          config-file: scan-config.json
          fail-on: medium
          sarif: webprobe.sarif
          junit: webprobe-junit.xml
```

The step fails with exit code 4 when the scan finds an issue at or above
`fail-on`; the SARIF and JUnit artifacts are uploaded first.

A scan that gets Ctrl+C or SIGTERM (`docker stop`, a job's time limit) stops,
closes its browser, writes what it found so far to `--project` and the
reports, and exits with 128 plus the signal's number (130 or 143). A second
signal ends it at once.
