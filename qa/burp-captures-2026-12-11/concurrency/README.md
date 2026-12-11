# #1428: how many scan tasks Burp runs at once

Burp Suite Professional 2026.7.1 (51467), headless on Xvfb, default project options (default resource pool), 2026-12-11.

**Setup:** `srv.py` answers every request after 1 s and logs its start and end. `ConcProbe.java` starts 8 `LEGACY_ACTIVE_AUDIT_CHECKS` audits together, one per path `/a1`..`/a8`, then reads each audit's `requestCount()` 150 s later.

**Result (`result.txt`):**
- All 8 audits ran side by side. The first five sent their first request at once, the other three 1 s later, when the first responses freed a slot.
- At most 10 requests were in flight at any moment, the default resource pool's limit. All 8 audits had a request in flight at the same time.
- After 150 s each audit had sent exactly 150 requests, so the slots were shared evenly.

**Reading:** Burp puts no cap of its own on how many tasks run. The resource pool limits concurrent requests across all tasks that use it, and the tasks share it evenly.
