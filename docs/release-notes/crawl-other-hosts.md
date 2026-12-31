## Pages that need files from other hosts

The crawl's browser reached only the target host. A site whose scripts come from a CDN or an assets host could show an empty page, and the crawl found little there without saying why.

- Hosts in the target scope are now reached for what a page needs.
- "Load what pages need from other hosts" in the scan configuration, or `webprobe-headless scan --other-hosts`, allows any host. It is off by default, so a scan reaches no host it was not given.
- With it on, only `GET`, `HEAD` and `OPTIONS` requests go to such a host, and none of its pages is opened, crawled or audited.
- The dynamic DOM checks load scripts by the same rules, so a page that needs a library from a CDN runs in them too. Each script is asked for once in a scan, without the session's cookies.
- With it off, the event log names the hosts that were refused.
- Burp's `crawler.customization.allow_out_of_scope_resources` in a configuration file is applied. Burp has it on by default, so a full Burp export turns it on.
