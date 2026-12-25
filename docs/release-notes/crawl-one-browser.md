# The crawl keeps its browser

The browser crawl started a browser for every start URL, and with short pages
most of its time went into that. It now starts one browser and uses it for all
of them. The crawl of 24 start URLs took 13 seconds instead of 24.

- **What a start URL leaves behind stays with it.** Each has a browser context
  of its own: the next one has none of its cookies, storage or cache.
- **The same limits hold.** Each start URL still has its own confining proxy,
  its own limits, and its own scope.
- **A browser that dies is replaced,** and the start URL it was at is crawled
  once more.
- **Obscura** is shared as well when its contexts keep cookies and storage
  apart and take a proxy each. WebProbe asks it once, with a page of its own.
  Otherwise each start URL gets an Obscura of its own, as before.
