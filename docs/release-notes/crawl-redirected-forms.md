# Forms that redirect are scanned at their own address

With Obscura, the browser WebProbe crawls with when it is installed, a form whose
answer was a redirect was recorded at the wrong address: the form sent to
`/address` appeared as a POST to the page it led to, and `/address` itself was
never audited. The crawl now records every request on the way as it was sent.
Links that redirect are recorded too. Crawls with Chromium had this right.

This needs the WebProbe build of Obscura on HTTPS sites, where any other build
opens a tunnel that the crawl cannot see into.

With either browser, the page that a posted form redirects to now joins the crawl itself, so a
form that is only shown there, such as the next step of an order, is submitted
and audited as well.
