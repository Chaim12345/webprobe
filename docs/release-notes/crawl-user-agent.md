## A User-Agent of your own for scans

A client may ask for a User-Agent that tells the test apart in the logs. Until now that took a session handling rule.

- Set "User-Agent" in the scan configuration, or use `webprobe-headless scan --user-agent "TEXT"`.
- Burp's `crawler.customization.customize_user_agent` and `user_agent` in a configuration file are applied. They were listed as not applied before.
- It is sent with every request of the crawl, the login and the sign-up, by the crawl's browser too, and the scripts of a page see it. The audit's requests are made from the crawled ones and carry it as well.
- A request you give as a file (`--request`) is sent as written.
- A session handling rule that sets the header goes first.
