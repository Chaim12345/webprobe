# A crawl does not wait two seconds for each browser it closes

After a browser was told to end, WebProbe waited until its processes were gone. A
process that has ended stays on the system's list until its parent collects it, and
WebProbe did that only after the wait, so the wait always lasted its full two seconds.

It now collects the browser as soon as it ends, which takes a few milliseconds. A crawl
with Obscura starts one for each start URL and gains the most. A browser that needs
time to end still has it.
