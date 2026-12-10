# Montoya HTTP handler golden (Burp Suite Professional 2026.7.1)

`HttpCorpus.java` registers one `HttpHandler` and sends four requests with `api.http().sendRequest` and four through the proxy listener to `srv.py` on 127.0.0.1:18777, deregisters, sends once more each way, then lists Proxy history.
Run in an isolated Burp (own user home, project file, loopback listener) with `HttpExt` loaded; output is `burp-2026.7.1-http-handlers.txt`.

Observed in Burp:
- The handler sees extension sends (tool Extensions) and proxy traffic (tool Proxy); the response handler gets the request handler's message id and annotations and the edited initiating request.
- Proxy history keeps the request as the client sent it (handler request edits not shown) and the response with the handler's edits (the original response too); handler notes and highlight reach history; `edited` stays false.
- After `deregister()` (and a pause) the handler is not called.
