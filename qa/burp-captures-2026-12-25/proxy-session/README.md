# Burp's Proxy, 2026-12-25

Burp Suite Professional 2026.11.3, isolated (its own home, project and display), on 127.0.0.1. For #1455.

| File | What |
|---|---|
| `srv.py` | The server on port 18491: raw answers, chosen by the path |
| `drive.py`, `mod.py` | The client: raw requests through the proxy, one set of options after another |
| `Sit.java` | A Montoya extension that imports and exports options, writes the history and holds one request and one WebSocket message |
| `results.json` | What the client got, what the history holds, what the server got. Of Burp's error page only its text is kept |
| `pass-through.json` | The TLS pass through rules Burp exports: its defaults, two that were imported, three that were typed |

The `s` in a path names the set of options in force.

## What Burp does

**Interim responses**
- By default a `100 Continue` goes to the client and stays in front of the stored response, whose status is then 100.
- "Remove 100 Continue": the final response only, everywhere.
- A `103`, or a `100` with "understand" off, is taken for the final response. The client gets nothing until the server closes.

**HTTP/1.0**
- To the server: the request line changes on the wire and in the history.
- To the client: the body whole with a `Content-Length`, then the connection closes. The history has `HTTP/1.0`.

**Encodings**
- gzip is unpacked, chunked or not: no `Content-Encoding`, a new `Content-Length`.
- Of `gzip, deflate, br, zstd, compress, xz, identity;q=0.5` the server gets `gzip, deflate, br`.

**Errors**
- No answer, a refused connection and an unknown host give the client a page with status 200 and the reason. With "suppress" on the connection closes without a byte. The history has no response in all of them.

**Response modification**
- Match and replace comes first.
- What is removed is overwritten with spaces, so the length stays.
- The highlight is a red frame with "Hidden field [name]" around the field. On its own the option does nothing.
- `disabled` is removed from `input` only, and not at all when every option is on.
- `object` goes, `embed` and `applet` stay.

**Interception by an extension**
- A request or WebSocket message for which an extension returns `intercept()` is held also while interception is off.

**TLS pass through**
- A host is a regex, or an IP range as typed. A port is a regex; an empty one is left out. "Paste URL" also writes `file` and `protocol`, which the dialog does not show.

## What differs in WebProbe on purpose
- A `103` does not hold up the final response.
- An error has status 502 and plain text, so that a script sees it as one.
- `zstd` stays in `Accept-Encoding`: WebProbe can read it.
- What is removed from a page is gone and not blanked.
- With HTTP/1.0 to the server, the history keeps the request as the client sent it.
