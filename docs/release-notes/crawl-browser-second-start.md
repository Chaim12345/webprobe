# A crawl's browser that does not answer is started again

- Now and then another program takes the port that was meant for the crawl's
  browser. The browser then never answers, and the crawl went on without one. It is
  now started once more, on another port, as the DOM checks already did.
- When the scan cannot sign up for an account because its browser did not start, the
  event log says so. It used to crawl signed out without a word.
