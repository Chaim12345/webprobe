## The first issues while the crawl still runs

A crawl and audit used to check nothing before the whole crawl had ended, which can take more than two hours.

- Each page is now checked passively as soon as the crawl has it. These checks send no requests.
- "Check pages passively while the crawl goes on" under Audit optimization turns it off. It is on by default, and `parallel_crawl_and_audit` of an imported configuration sets it.
- The active checks still begin when the crawl has ended.
