#!/usr/bin/env python3
"""Deterministic origin server for the UAR harness on 127.0.0.1:8008.

seed.py sends traffic through the WebProbe listener to these paths, and the
suite re-sends a request from Repeater and compares two items in Comparer, so
the server has to outlive the seeding. up.sh starts it, down.sh stops it.
"""
from __future__ import annotations

import http.server
import os
import socketserver
import sys

PAGE = b"<!doctype html><title>lab</title><h1>UAR lab</h1>"
JSON = b'{"user":"alice","role":"admin"}'

#: path -> (status, content type, body)
ROUTES: dict[str, tuple[int, str, bytes]] = {
    "/": (200, "text/html", PAGE),
    "/about.html": (200, "text/html", PAGE),
    "/app.js": (200, "application/javascript", b"console.log('lab');"),
    "/style.css": (200, "text/css", b"body{color:#eee}"),
    "/logo.png": (200, "image/png", b"\x89PNG\r\n\x1a\n" + b"\x00" * 32),
    "/api/user?name=alice": (200, "application/json", JSON),
    "/admin": (403, "text/html", b"<h1>Forbidden</h1>"),
    "/missing": (404, "text/html", b"<h1>Not found</h1>"),
    "/boom": (500, "text/html", b"<h1>Server error</h1>"),
}

SITE = "/tmp/uar/site"
SITE_PAGES: dict[str, bytes] = {
    "index.html": b"<html><body><h1>UAR Test Site</h1>"
    b"<a href='/about.html'>about</a></body></html>\n",
    "about.html": b"<html><body><h1>About</h1>"
    b"<p>Second page for the Comparer.</p></body></html>\n",
}


def ensure_site(root: str = SITE) -> None:
    """Write the fixture pages the Comparer check loads by path."""
    os.makedirs(root, exist_ok=True)
    for name, body in SITE_PAGES.items():
        path = os.path.join(root, name)
        if not os.path.exists(path):
            with open(path, "wb") as handle:
                handle.write(body)


class Handler(http.server.BaseHTTPRequestHandler):
    """Answer every lab path with a fixed status, type and body."""

    # HTTP/1.0 + close: the app finalises a row when the response ends, which
    # is what the history table's Status and Length cells read.
    protocol_version = "HTTP/1.0"

    def log_message(self, fmt: str, *args: object) -> None:
        """Log one line per request, so the log shows what was seeded."""
        print(f"{self.command} {self.path}", file=sys.stderr)

    def _reply(
        self,
        code: int,
        ctype: str,
        body: bytes,
        extra: tuple[tuple[str, str], ...] = (),
    ) -> None:
        """Send one complete response."""
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for key, value in extra:
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        """Serve the routed path, or 404 when the path is not routed."""
        code, ctype, body = ROUTES.get(self.path, ROUTES["/missing"])
        self._reply(code, ctype, body)

    def do_POST(self) -> None:
        """Redirect /login, echo the body length for anything else."""
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        if self.path == "/login":
            self._reply(
                302,
                "text/html",
                b"",
                (("Location", "/"), ("Set-Cookie", "sid=lab; Path=/")),
            )
        else:
            self._reply(200, "text/plain", f"posted {len(body)} bytes\n".encode())


class Server(socketserver.ThreadingTCPServer):
    """Threaded so a keep-alive client cannot block the next request."""

    allow_reuse_address = True
    daemon_threads = True


def main(argv: list[str]) -> int:
    """Serve until killed."""
    ensure_site()
    port = int(argv[1]) if len(argv) > 1 else 8008
    with Server(("127.0.0.1", port), Handler) as srv:
        print(f"lab backend on {port}", file=sys.stderr)
        srv.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
