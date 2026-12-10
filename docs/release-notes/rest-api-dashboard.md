# Read-only web dashboard on the REST API

The REST API listener now serves a read-only web dashboard at `/{key}/v0.1/dashboard`: the scans and issues of the running app, readable from any device whose browser can reach the listener. The page refreshes itself while it is open, and an issue opens into a detail view that fits a phone, with the request and response that confirmed it (each message cut at 64 KiB; the full exchange is in the desktop app).

The listener still binds loopback with an API key by default, so from another device the way in is an SSH forward, for example `ssh -L 1337:127.0.0.1:1337 <desktop>`, then `http://127.0.0.1:1337/{key}/v0.1/dashboard` on the phone. `listen_mode: all_interfaces` reaches the LAN directly, but the listener is plain HTTP: the key in the URL and everything the dashboard shows, scan results and request/response evidence included, cross the network readable by anyone on it. The forward is the recommended path.

Whoever holds the key sees what the app sees. The detail view shows raw requests and responses, with whatever they carry: session cookies, Authorization headers, tokens. Treat the key, and any bookmark or history entry that contains it, like a session credential.

Two behavior notes for the listener:

- `user_options.misc.api` accepts a new `dashboard_only` flag (default off). With it set, the listener refuses every non-GET method: a pure read surface. It is WebProbe's own key; Burp options files do not carry it, and exports keep Burp's shape.
- Behavior change to the REST API: on a bind that is not loopback, mutation endpoints now require TLS, and this listener has no TLS yet, so `POST /v0.1/scan` there is refused (405) with a warning in the log, whatever `dashboard_only` says. A keyed all_interfaces listener could start scans before; it cannot until TLS lands. Loopback is unchanged.
