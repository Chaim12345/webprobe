# Scanner: each location is audited once per run

A crawl-and-audit run with several start URLs crawls each start URL on its own, then audits what that crawl brought. A location that an earlier start URL already brought is not audited again (#763, #774). This is what keeps a run over many start URLs of one site from auditing the same page once per start URL.

What counts as the same location (`first_seen_items` in `app/engine/src/scan/engine.rs`): the method, the scheme, the host, the port, and the crawl's location key of the path. The location key is the path plus the sorted query parameter names, so requests that differ only in parameter values are one location.

Two things follow from that key (#779):

- A POST body is not part of the key. Two POSTs to the same path with the same query parameter names are one location, and the first one that was seen is the one audited. This matches how the crawl de-duplicates within one start URL.
- Cookies are not part of the key either. If two start URLs lead to the same location with different cookies (for example two logged-in users), the item from the earlier start URL is audited and the later one is dropped, so the location is audited with the first start URL's cookies only. Run the start URLs as separate scans if each cookie set must be audited.

Not changed: each start URL is still crawled on its own, so the crawl requests repeat; only the audits are de-duplicated. Whether Burp keeps bodies or cookies in its own key is unconfirmed. If a real use needs either in the key, that is a separate change with a test.

## Start URLs that an earlier crawl already covered (#783, #786)

A start URL is not fetched when an earlier start URL of the same run already did what it would do, and a `crawl.seed.skipped` event says so. The check uses the same location text as the audit-once set (method, scheme, host in lower case, port, the location key of the path).

- Crawl and audit: the start URL is skipped only when an earlier crawl took the links of that page. A page that an earlier crawl only reached, at its depth limit or after a crawl limit ended it, was audited but its links were never followed, so a start URL on it is still crawled.
- Audit only: the start URL is skipped when its item was already audited, since nothing else would be done with it.

The skip does not look at cookies or POST bodies, as the audit-once key does not (see above). A second start URL meant for another session is skipped when it is a page the first start URL's crawl expanded. Run those start URLs as separate scans. The browser crawl of a skipped start URL does not run either, so client-side routes that only that page would have shown are not looked for from it.

A page counts as expanded once its links are processed, even if none can be queued. If a time limit or a request limit then ends the crawl before those links are fetched, a later start URL on the expanded page is still skipped, and the queued pages that were not fetched are not crawled from it in this run. A later start URL on one of those queued pages is not skipped, since that page was never expanded.
