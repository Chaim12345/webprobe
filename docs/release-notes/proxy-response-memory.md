# The proxy needs less memory for large responses

While the proxy passed a response on, it was in memory up to four times: as the
server sent it, as the client would get it, and twice on its way into Proxy
history. The first two were equal unless a rule, an extension or interception
changed something.

A second copy is now made only when one of them can change the response, and the
received one is let go before history makes its own.
