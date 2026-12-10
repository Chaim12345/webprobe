# Montoya scanner corpus (#635)

`ScanCorpus.java` exercises the scanner an extension reaches through
`MontoyaApi.scanner()`: registration of active and passive checks, insertion
point providers and audit issue handlers; passive and active audits started
with `startAudit`; which extension checks each audit calls and with what;
the insertion points of an active audit, payloads built into requests and
their highlights; consolidation of a check's issues; and the issues the
handlers and the site map see. The legacy `IScannerCheck` runs beside the
Montoya checks.

`burp-2026.7.1-scanner.txt` is its output inside Burp Suite Professional
2026.7.1 (build 51467): `ScanExt.java` loaded as an extension in an isolated
Burp (own home directory, Xvfb, fresh project file `s.burp`, `project.json`
as the project options), with `srv.py` serving 127.0.0.1:18779. The
insertion point count audits (`count.*` lines) use the origin
127.0.0.2:18779, where nothing listens and the corpus's checks report nothing,
so they add no issues and no consolidation calls to the other lines.

Two runs on 2026-12-10 matched line for line except
`scan.after.nested.provider`: the insertion point provider was called once in
one run and six times (also for the earlier `/scan` request) in the other.
That count depends on timing in Burp; the golden keeps the run that called it
once.

What the run shows about Burp:

- A null check, provider or handler throws `IllegalArgumentException` with
  one message each; a passive check registered `PER_INSERTION_POINT` throws
  "Scan check type must be PER_HOST or PER_REQUEST".
- `PER_HOST` checks, passive and active alike, run for a host's first
  audited item only.
- `Audit.statusMessage()` joins the items' states ("finished");
  `requestCount()` is the requests the audit sent, 0 for a passive audit;
  `insertionPointCount()` counts every candidate point, the moved-parameter
  points the default configuration vetoes included (`count.*` lines);
  `issues()` leaves out what extension checks reported and throws
  "Currently unsupported." when it has nothing.
- A check's new issue at the same URL path as one it already reported is
  passed to `consolidateIssues(new, existing)`; an issue's URL is kept
  without its query.
- URL path folders and the filename are named by their segment's position,
  from 1. A built-in point highlights the payload in the request it builds;
  a provided point highlights its own span, whatever the payload's length.

`FuExt.java` and `request-from-url.txt` record
`HttpRequest.httpRequestFromUrl` in the same Burp: the browser-like headers it
adds, and the service it derives from the URL.

WebProbe runs the same corpus in `montoya_scanner_matches_burp`
(engine/src/ext_host.rs), with `ScanCorpusExtension.java` in
`app/sidecar/stage-tests/` (the corpus, unchanged but for the class name) and
a server with the same responses.
