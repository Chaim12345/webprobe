# Crawls with Obscura keep the responses

Obscura, the browser WebProbe crawls with when it is installed, does not pass on
the raw responses it got. Requests that only the browser made, such as a posted
form or a script's request, were therefore listed without a response, and the
passive checks had nothing to read there. The crawl now keeps these responses as
they came from the server.

It keeps up to 64 MB for each start URL and leaves out pictures, fonts, sound and
video over 64 KB. The event `crawl.browser.answers_limit` tells when the limit was
reached. When a page first redirected and later answered with content, the content
is what the scan reads.

On HTTPS sites this needs the WebProbe build of Obscura.
