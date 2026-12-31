## The crawl asks for what comments and scripts name

When a crawl has followed every link, it now also asks for the addresses that only an HTML comment or a script of the site names: an old admin page in a comment, an endpoint that a script calls after a click nobody made.

- What is found is crawled on like any other page and audited. What is not there, or repeats a page already seen, is dropped.
- Addresses that sign out or delete, and pictures, fonts and style sheets, are left out.
- "Maximum hidden links to follow" in the scan configuration is 1000; 0 turns the step off. Burp's `crawler.customization.request_speculative` and `maximum_speculative_links` in a configuration file set it.

Before, this needed "Extended link discovery", which still adds source maps, data attributes, JSON answers and well-known files.
