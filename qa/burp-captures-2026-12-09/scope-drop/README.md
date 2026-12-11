# Drop all out-of-scope requests and extension handlers (Burp Suite Professional 2026.7.1, build 51467)

`ScopeDropProbe.java` is a purpose-built Montoya extension, not a BApp. It starts an origin on 127.0.0.1:18781 that answers `200 ok`, and puts `http://127.0.0.1:18781/in` in scope. It registers a proxy request handler (both stages), a proxy response handler (both stages) and an HTTP handler, each of which logs what it sees. Then it sends `/in` and `/out` through the proxy listener, first with `project_options.connections.out_of_scope_requests.drop_all_out_of_scope` off and then on. Output: `burp-2026.7.1-scope-drop.txt`. A second run, which printed the whole answer for the dropped request, gave the same lines.

Observed in Burp, with the drop on, for the out-of-scope request (#1383):
- Both proxy request stages see it (`proxy.recv`, `proxy.send`).
- The HTTP handler does not see it. Nothing reaches the origin, and no response handler runs.
- The client gets `HTTP/1.1 200 OK`, `Connection: close` and Burp's error page with the message "No response received from remote server." (1531 bytes; the same page as for an extension drop, with another message).
- Proxy history keeps the request, without a response (`/out?true -1`).

With the drop off, or for the in-scope request, every handler sees the exchange in the usual order.

Run in an isolated Burp with `user.json` loading the jar and a project config whose proxy listener is on loopback.
