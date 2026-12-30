# Header names of HTTP/2 requests

A browser that speaks HTTP/2 with the proxy sends header names in lower case, and
that is how history, Intercept and Repeater showed them. When the server only
speaks HTTP/1, it got them like that too, which no browser does over HTTP/1.

They are now written as in an HTTP/1 request: `User-Agent`, `Sec-Ch-Ua`. To an
HTTP/2 server they still go in lower case. Rules match as before: they never
looked at the case.
