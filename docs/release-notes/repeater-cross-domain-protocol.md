# Repeater: protocol choice on a cross-domain redirection

The Repeater setting "Enforce protocol choice on cross-domain redirections" is off by default. With it off, a followed redirection to another service no longer keeps the protocol that the tab forces (HTTP/1 or HTTP/2). The protocol is negotiated with the new server, and the Connection header is still stripped over HTTP/2 when "Strip Connection header over HTTP/2" is on. Before, the tab's forced protocol was kept on every hop. Turn the setting on to get that back. A redirection to the same service keeps the tab's choice either way.

This follows Burp's behaviour, as recorded in the R-12 research notes.
