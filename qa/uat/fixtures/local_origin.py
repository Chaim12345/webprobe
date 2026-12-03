#!/usr/bin/env python3
"""Deterministic loopback-only HTTP origin for WebProbe desktop UAT."""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit


class LocalOrigin(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "WebProbeUAT/1.0"
    sys_version = ""

    def log_message(self, fmt: str, *args: object) -> None:
        peer = self.client_address[0]
        print(f"{peer} {fmt % args}", flush=True)

    def _send(self, status: int, content_type: str, body: bytes, extra_headers=()) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-UAT-Fixture", "webprobe-local-origin-v1")
        self.send_header("Connection", "close")
        for name, value in extra_headers:
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        self.close_connection = True

    def _loopback_only(self) -> bool:
        try:
            return ipaddress.ip_address(self.client_address[0]).is_loopback
        except ValueError:
            return False

    def _dispatch(self) -> None:
        if not self._loopback_only():
            self._send(403, "text/plain; charset=utf-8", b"loopback clients only\n")
            return

        parsed = urlsplit(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)

        if path == "/seed/plain":
            self._send(
                200,
                "text/plain; charset=utf-8",
                b"WebProbe UAT seed: plain GET\n",
                (("Cache-Control", "no-store"),),
            )
        elif path == "/seed/html":
            body = (
                "<!doctype html><html><head><title>WebProbe UAT fixture</title>"
                "</head><body><h1>Local UAT fixture</h1>"
                '<form action="/seed/echo" method="post">'
                '<input name="case" value="html-form"><button>Submit</button>'
                "</form><a href='/seed/plain'>plain response</a></body></html>\n"
            ).encode()
            self._send(200, "text/html; charset=utf-8", body)
        elif path == "/seed/json":
            body = json.dumps(
                {"fixture": "webprobe-local-origin-v1", "case": "json", "loopback": True},
                sort_keys=True,
            ).encode() + b"\n"
            self._send(200, "application/json; charset=utf-8", body)
        elif path == "/seed/redirect":
            self._send(
                302,
                "text/plain; charset=utf-8",
                b"local redirect\n",
                (("Location", "http://127.0.0.1:17666/seed/plain"),),
            )
        elif path == "/seed/slow":
            try:
                delay_ms = int(query.get("ms", ["250"])[0])
            except ValueError:
                delay_ms = 250
            time.sleep(max(0, min(delay_ms, 1500)) / 1000)
            self._send(200, "text/plain; charset=utf-8", b"local delayed response\n")
        elif path == "/seed/missing":
            self._send(404, "text/plain; charset=utf-8", b"local fixture: not found\n")
        elif path == "/robots.txt":
            self._send(
                200,
                "text/plain; charset=utf-8",
                b"User-agent: *\nDisallow:\nSitemap: http://127.0.0.1:17666/sitemap.xml\n",
            )
        elif path == "/sitemap.xml":
            body = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                "<url><loc>http://127.0.0.1:17666/seed/plain</loc></url>"
                "<url><loc>http://127.0.0.1:17666/seed/html</loc></url>"
                "</urlset>\n"
            ).encode()
            self._send(200, "application/xml; charset=utf-8", body)
        else:
            self._send(404, "text/plain; charset=utf-8", b"unknown local fixture path\n")

    def do_GET(self) -> None:
        self._dispatch()

    def do_HEAD(self) -> None:
        self._dispatch()

    def do_POST(self) -> None:
        if not self._loopback_only():
            self._send(403, "text/plain; charset=utf-8", b"loopback clients only\n")
            return
        parsed = urlsplit(self.path)
        if parsed.path != "/seed/echo":
            self._send(404, "text/plain; charset=utf-8", b"unknown local fixture path\n")
            return
        try:
            size = min(int(self.headers.get("Content-Length", "0")), 65536)
        except ValueError:
            size = 0
        body = self.rfile.read(max(size, 0))
        response = json.dumps(
            {
                "fixture": "webprobe-local-origin-v1",
                "method": "POST",
                "path": parsed.path,
                "content_type": self.headers.get("Content-Type", ""),
                "body_bytes": len(body),
                "body_sha256": hashlib.sha256(body).hexdigest(),
            },
            sort_keys=True,
        ).encode() + b"\n"
        self._send(200, "application/json; charset=utf-8", response)

    def do_OPTIONS(self) -> None:
        if not self._loopback_only():
            self._send(403, "text/plain; charset=utf-8", b"loopback clients only\n")
            return
        self._send(
            204,
            "text/plain; charset=utf-8",
            b"",
            (("Allow", "GET, HEAD, POST, OPTIONS"),),
        )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=17666)
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")
    server = LocalOrigin(("127.0.0.1", args.port), Handler)
    print(f"UAT origin listening only on http://127.0.0.1:{args.port}", flush=True)
    try:
        server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        print("UAT origin stopping", flush=True)
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
