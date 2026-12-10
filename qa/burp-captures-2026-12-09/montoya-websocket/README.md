# Montoya WebSocket golden (Burp Suite Professional 2026.7.1)

`WsCorpus.java` registers a `WebSocketCreatedHandler` (with a `MessageHandler` on every WebSocket) and a proxy `WebSocketCreationHandler` (with a `ProxyMessageHandler`), sends frames through the proxy listener with a raw client to `wssrv.py` on 127.0.0.1:18778 (it answers text with "echo:" + text and reverses binary), opens an extension WebSocket, deregisters, sends once more, then lists WebSocket history.
Run in an isolated Burp with `WsExt` loaded; output is `burp-2026.7.1-websocket.txt`. The two close steps list the set of handlers that heard the close: Burp calls them from more than one thread, so order and repeats vary.

Observed in Burp:
- Client to server: proxy received handler, proxy to-be-sent handler, then the WebSocket `MessageHandler`. Server to client: the `MessageHandler` first, then the proxy handlers.
- A proxy received `drop()` stops the message there (no later handler, not in history). A `MessageHandler` `drop()` keeps the message in history.
- History shows the message as the proxy handlers left it (`editedPayload()` null), not the `MessageHandler`'s edit; notes set by a proxy received handler reach history.
- The created handler sees proxy WebSockets (tool Proxy) and extension WebSockets (tool Extensions); an extension WebSocket's own handler gets only server-to-client messages.
