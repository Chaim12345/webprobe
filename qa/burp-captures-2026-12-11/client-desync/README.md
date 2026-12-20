# Client-side desync on the wire, Burp Suite Professional 2026.7.1 (2026-12-11)

Part of #1419. This shows what Burp's client-side desync check (`Zhao`) sends, as evidence for the port in `app/engine/src/scan/timing/client_desync.rs`. No Burp output, images or code are copied here. The files are our own probe extension and server, plus the request lines the server logged.

## Setup

- `CsdProbe.java`: a Montoya extension. It sets the task engine to RUNNING, then starts a LEGACY_ACTIVE_AUDIT_CHECKS audit of `GET /x?q=1 HTTP/1.1` on 127.0.0.1:18782 (HTTP), then on 127.0.0.1:18781 (HTTPS). It waits 150 s for each. One variant runs a passive audit of the host first (`PASSIVE_FIRST`).
- `srv.py`: a logging server on both ports. It reads the declared body (it honours Content-Length) and logs the time, method, path, Content-Length and Connection of every request. It needs `cert.pem` and `key.pem` next to it, made by `openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem -days 2 -subj /CN=127.0.0.1`.

## What the server logged (relevant lines, times relative)

HTTP, 18782:
```
t+0.000  POST /x?q=1 HTTP/1.1  cl=46 conn=keep-alive
t+0.156  GET /robots.txt       cl=0  conn=keep-alive   (gadget lookups, shared with the smuggling check)
t+0.160  GET /favicon.ico      cl=0  conn=keep-alive
t+0.172  GET /sitemap.xml      cl=0  conn=keep-alive
t+1.992  POST /x?q=1 HTTP/1.1  cl=46 conn=keep-alive   (pause pass)
... about 62 s with no requests from this audit ...
```
HTTPS, 18781: the same pattern (`POST /x?q=1 cl=46 keep-alive`, then the same POST about 1 s later in that run).

46 is the exact length of the original request: `GET /x?q=1 HTTP/1.1\r\nHost: 127.0.0.1:18782\r\n\r\n`. No parameter was added. A passive audit of the host first did not change this.

## Reading

- Burp runs the check in a plain active audit, over both HTTP and HTTPS.
- Request 1 declares the original request's length and sends no body.
- When request 1 goes unanswered within 2 s, the 62 s pause pass follows.
- In the scanner corpus run, Burp started the extension's next audit while this pause was pending. WebProbe runs tasks one at a time, so #1428 must be done before the check is turned on.
