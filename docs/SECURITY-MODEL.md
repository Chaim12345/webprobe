# WebProbe security model: deliberate trust decisions

This page lists the places where WebProbe chooses not to check something, on purpose, so that it behaves as Burp Suite does. Each entry names the evidence for the Burp behaviour.

- **Extension-created wss:// connections are unauthenticated by design, for parity with Burp.** `websockets().createWebSocket` to a `wss://` service accepts any server certificate (self-signed, unknown issuer, wrong name), and it accepts a 101 answer whose `Sec-WebSocket-Accept` is wrong, over `ws://` and `wss://`. Burp 2026.7.1 does the same (golden `qa/burp-captures-2026-12-09/montoya-websocket/`, lines `ws.wss.*` and `ws.*badaccept.*`, #1382). Since MX-3 WebProbe makes these connections with the project's upstream TLS settings, which accept any certificate by default; a project set to enforce upstream trust now enforces it here too. An extension that needs an authenticated connection must check the peer itself.
