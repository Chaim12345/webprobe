# Fewer wrong findings in a scan

A comparison with Burp, page by page, showed these (#2183):

- **Cross-site scripting (reflected)** is no longer reported when `javascript:` comes back in the middle of a link, where it does not run, or in the body of a redirect, which no browser shows.
- **Cross-site scripting** is now found when the page shows the value in another letter case, such as a name in capitals.
- **SQL injection** is no longer reported for an XPath error. *XPath injection* is reported there.
- **Out-of-band resource load (HTTP)** is checked with a second request when the content of the Collaborator server seems to be in the answer: a page that reverses its input is not reported.
- **Cookie scoped to parent domain** is no longer reported for a cookie with an empty `Domain`.
