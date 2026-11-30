#!/usr/bin/env python3
"""Deterministic origin server for the UAR harness on 127.0.0.1:8008.

seed.py sends traffic through the WebProbe listener to these paths; the suite
then re-sends a request from Repeater and compares items in Comparer, so the
server has to outlive the seeding. up.sh starts it, down.sh stops it.
"""
import http.server
import os
import socketserver
import sys

PAGE = b"<!doctype html><title>lab</title><h1>UAR lab</h1>"
JSON = b'{"user":"alice","role":"admin"}'

ROUTES = {
    "/": (200, "text/html", PAGE),
    "/about.html": (200, "text/html", PAGE),
    "/app.js": (200, "application/javascript", b"console.log('lab');"),
    "/style.css": (200, "text/css", b"body{color:#eee}"),
    "/logo.png": (200, "image/png", b"\x89PNG\r\n\x1a\n" + b"\x00" * 32),
    "/api/user?name=alice": (200, "application/json", JSON),
    "/admin": (403, "text/html", b"<h1>Forbidden</h1>"),
    "/missing": (404, "text/html", b"<h1>Not found</h1>"),
    "/boom": (500, "text/html", b"<h1>Server error</h1>"),
    "/slow": (200, "text/plain", b"slow\n"),
}


SITE = "/tmp/uar/site"


def ensure_site():
    """Fixture files the Comparer test loads by path."""
    os.makedirs(SITE, exist_ok=True)
    pages = {
        "index.html": b"<html><body><h1>UAR Test Site</h1><a href='/about.html'>about</a></body></html>\n",
        "about.html": b"<html><body><h1>About</h1><p>Second page for the Comparer.</p></body></html>\n",
    }
    for name, body in pages.items():
        path = os.path.join(SITE, name)
        if not os.path.exists(path):
            with open(path, "wb") as f:
                f.write(body)


class Handler(http.server.BaseHTTPRequestHandler):
    # HTTP/1.0 + close: the app finalises a row when the response ends, which
    # is what the history table's Status and Length cells read.
    protocol_version = "HTTP/1.0"

    def log_message(self, fmt, *args):
        sys.stderr.write("%s %s\n" % (self.command, self.path))

    def _reply(self, code, ctype, body, extra=()):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        code, ctype, body = ROUTES.get(self.path, ROUTES["/missing"])
        self._reply(code, ctype, body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        if self.path == "/login":
            self._reply(302, "text/html", b"", [("Location", "/"),
                                                ("Set-Cookie", "sid=lab; Path=/")])
        else:
            self._reply(200, "text/plain", b"posted %d bytes\n" % len(body))


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main():
    ensure_site()
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8008
    with Server(("127.0.0.1", port), Handler) as srv:
        sys.stderr.write("lab backend on %d\n" % port)
        srv.serve_forever()


if __name__ == "__main__":
    main()
