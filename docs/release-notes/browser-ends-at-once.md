# The browser crawl no longer waits where there is nothing to wait for

**Closing a browser.** After a browser was told to end, WebProbe waited until its
processes were gone. A process that has ended stays on the system's list until its
parent collects it, and WebProbe did that only after the wait, so the wait always
lasted its full two seconds. It now collects the browser as soon as it ends, which
takes a few milliseconds. A crawl with Obscura starts one for each start URL and gains
the most. A browser that needs time to end still has it.

**Pages without scripts.** The crawl waited at least 0.6 seconds on every page for what
its scripts might still ask for. A page with no script, frame, plug-in, event handler or
refresh is now left as soon as it has loaded and the network is quiet. All other pages
are waited for as before.

**Memory.** Signing up for an account at the start of a scan takes Chromium. It is now
closed after that when Obscura does the crawl.
