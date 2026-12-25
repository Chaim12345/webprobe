# The crawl keeps its browser

The browser crawl started a browser for every start URL, and with short pages
most of its time went into that. It now starts one browser and uses it for all
of them. The crawl of 24 start URLs took 13 seconds instead of 24.

- **What a start URL leaves behind stays with it.** Each has a browser context
  of its own: the next one has none of its cookies, storage or cache.
- **The same limits hold.** Each start URL still has its own confining proxy,
  its own limits, and its own scope.
- **A browser that dies or answers no more** is replaced for the start URLs
  that follow. Those that were in it are crawled once more, each in a browser
  of its own, so a page that ends the browser costs the others nothing.
- **Obscura** is shared as well when its contexts keep cookies and storage
  apart and take a proxy each. WebProbe finds that out with a page of its
  own. Otherwise each start URL gets an Obscura of its own, as before.
- **The page is a little taller,** 1280 by 657 instead of 1280 by 600, since the
  new windows have no notice bar. Pictures of crawled pages are as well.
