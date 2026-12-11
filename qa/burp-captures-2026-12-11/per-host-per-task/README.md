# #1428: does Burp run per-host checks once per task?

Burp Suite Professional 2026.7.1 (51467), headless on Xvfb, 2026-12-11.

**Setup:** `srv.py` answers every request after 20 ms and logs it. `ConcProbe.java` (here with 2 audits; run once more with 1) starts `LEGACY_ACTIVE_AUDIT_CHECKS` audits on `127.0.0.1:18783`, `/a1` and `/a2`, and reads their request counts 200 s later. All audits finished.

**Result (`result.txt`):**
- One audit: `/robots.txt`, `/favicon.ico`, `/sitemap.xml`, `/etc/passwd` and the `/../../…/etc/passwd` traversal were each requested once. The audit sent 330 requests.
- Two audits on the same host, run at once: each of those requests came twice. Each audit sent 332 requests.

**Reading:** the per-host requests are made once per task, not once per host across tasks. Two tasks on one host each run them. WebProbe's slice 3 gives each task its own host-probe attempt scope.

An earlier run with 1 s responses (`../concurrency` server) ended before the audits reached the per-host checks; its log is not kept.
