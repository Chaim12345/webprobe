## The crawl can leave forms alone

A scan's crawl submits the forms it finds. That can now be turned off, for a site where a sent form orders, books or mails something.

- Turn off "Submit forms" in the scan configuration, or use `webprobe-headless scan --no-submit-forms`.
- Burp's `crawler.customization.submit_forms` in a configuration file is applied. It was listed as not applied before.
- With it off, the crawl still follows links and clicks buttons, but a click does not submit a form either. A form that a page submits by itself when it loads is still sent, because single sign-on needs it.
- Pages that only a form leads to are not found.
- A given login is still used. Signing up for an account is a setting of its own ("Sign up for an account when no login is given").
- The audit is not changed: it still tests the requests it is given.
