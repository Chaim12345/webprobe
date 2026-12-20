# #1428: does a later audit on the same host repeat the per-host requests?

Burp Suite Professional 2026.7.1 (51467), headless on Xvfb, 2026-12-11.

**Setup:** the same 20 ms server as `../per-host-per-task`. `ConcProbe.java` starts an active audit of `/a1?q=1`, waits until its status is `finished`, then starts one of `/a2?q=1` on the same host.

**Result (`result.txt`):**
- `/robots.txt`, `/favicon.ico`, `/sitemap.xml` and the `/etc/passwd` probes were requested once, all during a1. a2 did not repeat them.
- a1 sent 330 requests and a2 115. a2 also left out the attacks on the URL path (filename) insertion point that a1 sent against `/a1`.

**Reading, with `../per-host-per-task`:** Burp runs a per-host request once per host and remembers it once done. Two audits that overlap both run it, since neither has finished it when the other starts. WebProbe's host-probe session claims already remember completed probes. #1428 slice 3b-2 stops a probe that another task has started but not finished from suppressing this task's.

**Open:** why a2 skipped the path-filename attacks is not yet explained; it needs its own capture.
