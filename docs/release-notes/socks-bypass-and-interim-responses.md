# SOCKS bypass list, and interim responses for the Proxy's client

**Hosts that bypass the SOCKS proxy.** Settings > Network > Connections has a
list of hosts beside the SOCKS5 proxy. They are reached directly. Separate them
with commas. Burp's `host_bypass_list` is read from a settings file and written
back.

**Wildcards.** In this list, and in the destination of an upstream proxy rule,
`*` stands for any text and `?` for any character but a dot, as in Burp. Before,
only `*` alone and `*.example.com` had a meaning. `*.example.com` is still also
`example.com`.

**Interim responses.** A `100 Continue` or `103 Early Hints` from the server is
now passed on to the Proxy's client when it comes. Switch "Keep interim
responses" off (Settings > Network > HTTP) to leave them out, as Burp's "Remove
100 Continue headers" does. An HTTP/1.0 client gets none.
