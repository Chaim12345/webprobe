# Target scope: an include and an exclude list, with Paste URL and Load

The Scope page showed one list with a small "include" or "exclude" switch on
every row. It now has Burp's two lists, "Include in scope" and "Exclude from
scope". Each has Add, Paste URL and Load, so a scope list from an engagement
goes in at once: one URL or host per line. The advanced scope control had
these already.

A line that names no protocol, such as `example.com` or `10.0.0.5:8080/app`,
adds two rules, one for `http://` and one for `https://`. They name that host
exactly: `10.0.0.5` does not admit `10.0.0.50`, nor `example.com` a URL that
only mentions it. With a port they hold for that port only. Without one, an
include holds for ports 80 and 443 and an exclude for every port.
