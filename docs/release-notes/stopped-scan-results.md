# A stopped scan still reports what it has seen

A scan stopped, or out of its time limit, during the crawl used to report
nothing. The pages it had already fetched are now checked by the passive checks
before it ends, and so are the items a cut-off audit did not reach. Passive
checks send no requests. This catch-up takes at most 60 seconds.
