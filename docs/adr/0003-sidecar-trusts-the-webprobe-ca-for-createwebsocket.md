# ADR 0003: The sidecar trusts WebProbe's CA for `createWebSocket` over wss://

**Status:** Superseded 2026-12-10. Burp 2026.7.1 does not proxy an extension's WebSocket at all: it connects straight to the server, tool Extensions, absent from WebSockets history and from the proxy's handlers, and it does not check the server's certificate (golden `qa/burp-captures-2026-12-09/montoya-websocket/`, and an isolated Burp running `CreateWssWebSocketExtension` against a self-signed echo server). WebProbe now does the same, so neither the proxy route nor the CA trust below is used, and `ws.proxy-port` and `ws.proxy-ca` are gone.
Previously: Accepted 2026-12-09 (owner decision batch, #649: "Implement ... write the design note first").
**Relates to:** #649, #626, #632 (M3), #650, `docs/MONTOYA-COVERAGE.md` (websockets row).

## Context

`websockets().createWebSocket` runs in the extension sidecar (a JVM) with the JDK `HttpClient`. Since #648 a ws:// socket goes through WebProbe's proxy listener. That way it is listed in WebSockets history, its messages reach the Proxy WebSocket handlers, match and replace, and the intercept, and scope and upstream settings apply. A wss:// socket connected directly instead. Through the proxy, the TLS handshake meets WebProbe's interception certificate, and the sidecar's JDK does not trust the CA that signed it. So wss:// sockets were invisible to every proxy feature.

## Decision

For a wss:// `createWebSocket` through the proxy, the sidecar builds an `SSLContext` for that socket's client only:

1. The sidecar asks the host for WebProbe's CA certificate (`ws.proxy-ca`). The host answers with the public certificate PEM. The CA's private key never crosses to the JVM; a test asserts this.
2. The trust manager accepts a chain that WebProbe's CA signs. If that fails, it falls back to the JDK's default roots, which covers a host the proxy passes through without interception.
3. The JDK client's own hostname check still applies to the certificate the proxy presents.
4. If the CA cannot be fetched, the socket connects directly, as before. An error line in the extension log says so.
5. A `createWebSocket` from inside a handler, or from a thread it starts, still connects directly, for the reason in #667 and #996.

## Scope of the wider trust

- Only the `HttpClient` built for one proxied wss:// `createWebSocket` carries this context. No JVM-wide default changes. Neither `setDefault` nor a system property is touched, so extensions' own HTTPS clients, the Montoya HTTP API (which runs in the host) and other sidecar code see no change.
- The trusted CA is the one the user's browser already trusts for interception on this machine. Through the proxy, the connection's peer is WebProbe's listener on loopback, never the network.

## Consequences

- wss:// sockets an extension creates appear in WebSockets history. Handlers, the intercept, scope and upstream settings apply to them as they do for ws://.
- A sidecar running against an older host that lacks `ws.proxy-ca` falls back to the old direct connection.
- Test: `ext_host::tests::montoya_create_websocket_wss_goes_through_the_proxy` runs a TLS echo server with a self-signed certificate. A direct connection would fail its trust check, so the test passes only through the proxy, and it asserts the frames in history.
