# Scanner: stored values are put back once

At the end of a scan the scanner sends each value that a page may have stored once more and looks for it on all pages. On sites with many pages it did this twice: once for the pages it had audited and once for those it had left out as copies. It now does it once for both. On the practice target that is 3,700 requests less with the same issues.
