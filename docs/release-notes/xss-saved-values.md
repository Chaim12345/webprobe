# Reflected XSS in forms that save the value

Some forms save what was sent and then print the saved value. When the
scanner sends several requests to such a form at once, an answer can show the
value of another request, and the scanner missed the flaw.

A cross-site scripting probe that its own answer does not show is now sent
again, up to three times. This is done only for requests that can save
something (not GET, HEAD or OPTIONS). The first probe is repeated only where
the page showed the original value, so other inputs cost no extra requests.
