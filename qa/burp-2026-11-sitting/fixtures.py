#!/usr/bin/env python3
"""One loopback server for RV-8 and RV-9 that records every request in full.

    fixtures.py PORT LOG.jsonl

Each line of the log is one request: time, request line, headers, body
(base64) and what the server did. It reads requests itself, so that odd or
half-sent ones are recorded too.

/freq/N       thirty equal pages for the frequent-insertion-point rule
/flaky/P      drops P percent of the requests whose target differs from
              ?q=seed, for the failed-check rule
/ineffective  reflect, encode, strip or ignore the value
/modify       a page for the proxy's response modifications
/app/         a small signed-in site (RV_USER and RV_PASS) for crawling
Expect: notright gets 417, Transfer-Encoding: x gets 501 (#1446).
"""
import base64, html, json, os, secrets, socketserver, sys, threading, time, urllib.parse

LOCK = threading.Lock()
SEEN = {}          # flaky path -> attack requests so far
SESSIONS = set()
LOG = None


def record(**entry):
    entry["t"] = round(time.time(), 3)
    with LOCK:
        LOG.write(json.dumps(entry) + "\n")
        LOG.flush()


def page(body, status="200 OK", extra=(), kind="text/html; charset=utf-8"):
    data = f"<!doctype html><html><head><title>t</title></head><body>{body}</body></html>".encode()
    head = [f"HTTP/1.1 {status}", f"Content-Type: {kind}", f"Content-Length: {len(data)}", *extra]
    return "\r\n".join(head).encode() + b"\r\n\r\n" + data


def dropped(path, percent):
    with LOCK:
        n = SEEN[path] = SEEN.get(path, 0) + 1
    return n * percent // 100 > (n - 1) * percent // 100


MODIFY = (
    '<script>function check(){return false}</script><script src="/modify/a.js"></script>'
    '<form action="/modify" method="post" onsubmit="return check()">'
    '<input type="hidden" name="token" value="abc"><input name="d" value="v" disabled>'
    '<input name="m" maxlength="3" required pattern="[a-z]+"><input type="submit"></form>'
    '<object data="/modify/o.swf"></object><a href="https://127.0.0.1/x" onclick="check()">x</a>'
)


def app(method, path, query, cookies, body):
    signed = cookies.get("session") in SESSIONS
    if path == "/app/login" and method == "POST":
        form = dict(urllib.parse.parse_qsl(body.decode("latin-1")))
        want = (os.environ.get("RV_USER"), os.environ.get("RV_PASS"))
        if all(want) and (form.get("username"), form.get("password")) == want:
            sid = secrets.token_hex(16)
            SESSIONS.add(sid)
            return page("ok", "302 Found", [f"Set-Cookie: session={sid}; Path=/; HttpOnly", "Location: /app/account?id=1"])
        return page("wrong")
    if path == "/app/login":
        return page('<form action="/app/login" method="post"><input name="username">'
                    '<input type="password" name="password"><button>Sign in</button></form>')
    if path.startswith("/app/step/"):
        last = path.rsplit("/", 1)[-1]
        n = int(last) if last.isdigit() else 1
        if n >= 5:
            return page('<p>done</p><a href="/app/">home</a>')
        return page(f'<form action="/app/step/{n + 1}" method="post"><input name="v{n}" value="a">'
                    '<select name="kind"><option>one</option><option>two</option></select>'
                    '<button>Next</button></form>', extra=[f"Set-Cookie: step={n}; Path=/app"])
    if path in ("/app/account", "/app/settings"):
        if not signed:
            return page("sign in", "302 Found", ["Location: /app/login"])
        if path == "/app/settings":
            return page('<form action="/app/settings" method="post"><input name="nick" value="n"><button>Save</button></form>')
        ident = html.escape(query.get("id", "1"))
        return page(f'<p>account {ident}</p><a href="/app/settings">settings</a><a href="/app/logout">sign out</a>')
    if path == "/app/logout":
        SESSIONS.discard(cookies.get("session"))
        return page("bye", extra=["Set-Cookie: session=; Path=/; Max-Age=0"])
    menu = "".join(f'<a href="/app/menu?item={i}">item {i}</a>' for i in range(1, 9))
    return page('<a href="/app/login">login</a><a href="/app/account?id=1">account</a>'
                f'<a href="/app/step/1">wizard</a>{menu}<button onclick="location=\'/app/menu?item=9\'">more</button>')


def answer(method, target, headers, body):
    """The reply for one request, or None to close without one."""
    if headers.get("expect", "").lower() == "notright":
        return page("no", "417 Expectation Failed")
    if headers.get("transfer-encoding", "").lower() == "x":
        return page("no", "501 Not Implemented", ["Connection: close"])
    url = urllib.parse.urlsplit(target)
    path, query = url.path, dict(urllib.parse.parse_qsl(url.query, keep_blank_values=True))
    q = query.get("q", "")
    if path.startswith("/flaky/"):
        percent = path.split("/")[2]
        if url.query != "q=seed" and percent.isdigit() and dropped(path, int(percent)):
            return None
        return page("steady")
    if path.startswith("/ineffective/"):
        how = path.rsplit("/", 1)[-1]
        shown = {"reflect": q, "encode": html.escape(q),
                 "strip": "".join(c for c in q if c.isalnum())}.get(how, "fixed")
        return page(f"<p>{shown}</p>")
    if path == "/modify":
        return page(MODIFY, extra=["Set-Cookie: m=1; Secure; Path=/"])
    if path.startswith("/app"):
        cookies = dict(c.strip().split("=", 1) for c in headers.get("cookie", "").split(";") if "=" in c)
        return app(method, path, query, cookies, body)
    return page("<p>ok</p>")


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(12)
        data = b""
        while True:
            try:
                while True:
                    parsed = parse(data)
                    if parsed:
                        break
                    more = self.request.recv(65536)
                    if not more:
                        raise OSError("closed")
                    data += more
            except OSError:
                if data:
                    record(partial=base64.b64encode(data[:65536]).decode())
                return
            line, headers, raw_headers, body, data = parsed
            parts = line.split(" ")
            reply = answer(parts[0], parts[1] if len(parts) > 1 else "/", headers, body)
            record(line=line, headers=raw_headers, body=base64.b64encode(body[:65536]).decode(),
                   action="dropped" if reply is None else reply.split(b"\r\n", 1)[0].decode())
            if reply is None:
                return
            try:
                self.request.sendall(reply)
            except OSError:
                return
            if b"Connection: close" in reply or headers.get("connection", "").lower() == "close":
                return


def parse(data):
    """(line, headers, header lines, body, rest) once a whole request is here."""
    head, sep, rest = data.partition(b"\r\n\r\n")
    if not sep:
        return None
    lines = head.decode("latin-1").split("\r\n")
    headers = {}
    for h in lines[1:]:
        name, colon, value = h.partition(":")
        if colon:
            headers[name.strip().lower()] = value.strip()
    if headers.get("transfer-encoding", "").lower() == "chunked":
        body, at = b"", 0
        while True:
            end = rest.find(b"\r\n", at)
            if end < 0:
                return None
            try:
                size = int(rest[at:end].split(b";")[0], 16)
            except ValueError:
                return lines[0], headers, lines[1:], rest, b""
            if len(rest) < end + 2 + size + 2:
                return None
            body += rest[end + 2:end + 2 + size]
            at = end + 2 + size + 2
            if size == 0:
                return lines[0], headers, lines[1:], body, rest[at:]
    length = headers.get("content-length", "0")
    length = int(length) if length.isdigit() else 0
    if len(rest) < length:
        return None
    return lines[0], headers, lines[1:], rest[:length], rest[length:]


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 256


if __name__ == "__main__":
    port, path = int(sys.argv[1]), sys.argv[2]
    LOG = open(path, "a")
    Server(("127.0.0.1", port), Handler).serve_forever()
