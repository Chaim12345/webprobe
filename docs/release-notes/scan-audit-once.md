# Scanner: each location is audited once per run

A crawl-and-audit run with several start URLs crawls each start URL on its own, then audits what that crawl brought. A location that an earlier start URL already brought is not audited again (#763, #774). This is what keeps a run over many start URLs of one site from auditing the same page once per start URL.

What counts as the same location (`first_seen_items` in `app/engine/src/scan/engine.rs`): the method, the scheme, the host, the port, and the crawl's location key of the path. The location key is the path plus the sorted query parameter names, so requests that differ only in parameter values are one location.

Two things follow from that key (#779):

- A POST body is not part of the key. Two POSTs to the same path with the same query parameter names are one location, and the first one that was seen is the one audited. This matches how the crawl de-duplicates within one start URL.
- Cookies are not part of the key either. If two start URLs lead to the same location with different cookies (for example two logged-in users), the item from the earlier start URL is audited and the later one is dropped, so the location is audited with the first start URL's cookies only. Run the start URLs as separate scans if each cookie set must be audited.

Not changed: each start URL is still crawled on its own, so the crawl requests repeat; only the audits are de-duplicated. Whether Burp keeps bodies or cookies in its own key is unconfirmed. If a real use needs either in the key, that is a separate change with a test.
