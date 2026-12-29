# Repeater runs extensions after the cookie jar and the session rules

A single Repeater send ran the extension HTTP handlers first, and the cookie jar and session rules after them. Every other tool does it the other way round, and Repeater does now too: an extension sees the request with its cookies and session headers, and what it makes of the request is what is sent.

A redirection on the same site is made from that request, so it also keeps what a session rule added. Credentials from the platform authentication settings are not copied into it; each request gets them anew.

The cookie jar and the Logger get a streaming response as a whole, not only its head.
