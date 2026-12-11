# #1428: does pausing task execution hold audits that are already running?

Burp Suite Professional 2026.7.1 (51467), headless on Xvfb, 2026-12-11.

**Setup:** the same slow server as `../concurrency` (every response after 1 s). `PauseProbe.java` starts two active audits, sets the task execution engine to `PAUSED` after 20 s, back to `RUNNING` 30 s later, and reads the request counts 20 s after that.

**Result (`result.txt`):** 20 requests started in the 10 s before the pause, none in the 30 s of pause, and 20 in the 10 s after the resume. Each audit ended with 41 requests.

**Reading:** pausing task execution holds the audits that are running, not only tasks waiting to start. It does not cut requests already in flight short: they finish, and no new one starts until the resume.
