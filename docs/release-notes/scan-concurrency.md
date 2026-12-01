# Scanner concurrency

An active scan audits up to ten insertion points of a request at once, and runs its request-level checks beside them. Ten is Burp's resource pool default. Before, every request waited for the one before it.

Set it in Scanner settings ("Concurrent requests"), in the project file, or with `--scan-concurrency N` for `webprobe-headless proxy` and `scan`. The range is 1 to 999. With 1 the scan is strictly sequential, as it used to be.

Ten concurrent requests is more load on the target than before, and one more request than the setting can be in flight (the request-level checks). Use 1 for fragile or rate-limited targets.

Not concurrent: the checks of one insertion point, the extension and BCheck phases, and the items of a task with several items. With insertion points running together, a repeated finding (the stored-input check) can be listed fewer times than in a sequential scan; the distinct issues are the same.
