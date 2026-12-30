# The proxy needs less memory for large responses

While the proxy passed a response on, it was in memory up to four times: as the
server sent it, as the client would get it, and twice on its way into Proxy
history. The first two were equal unless a rule, an extension or interception
changed something.

Now it is there twice: as it was received, and in the form that history keeps. A
further copy is made only when one of them can change the response, or when its
body has to be unpacked.
