# Interception rules look at more, and held responses can be left out

- Request and response interception rules also match by IP address, protocol, cookie name and value, parameter name and value and listener port. Response rules can look at the request's headers, body and cookies too, and at the MIME type and the page title. An address rule takes `10.0.0.0/8`, `192.168.1-5.0-255` or an IPv6 network. An address rule matches nothing when an upstream proxy looks the name up, because the address is not known then. Parameters are those of the URL and of a form, multipart or JSON body.
- These rules are taken over from a Burp options file and written to one. A condition that cannot be read is named on import, and shown in red in the settings.
- The menu of a held response has "Don't intercept responses": from this host or IP address, with this response code, or with this content type. A held request can be left out by IP address.
- In a condition, `.` now matches a line end as well, as in Burp.
