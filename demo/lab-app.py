#!/usr/bin/env python3
"""Roadmap F-20 demo lab app: one page with a seeded reflected XSS.

A GET to `/?q=<script>alert(1)</script>` reflects `q` into the HTML
unescaped, so a crawl+audit of the app flags "Cross-site scripting
(reflected)". Standard library only; a CI fixture, never for production.
"""

import argparse
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

PAGE = (
    "<!doctype html><html><body><h1>lab app</h1>"
    '<form action="/" method="get"><input name="q"><button>go</button></form>'
    "<p>you said: __Q__</p></body></html>"
)


class Lab(BaseHTTPRequestHandler):
    def do_GET(self):
        q = parse_qs(urlparse(self.path).query).get("q", [""])[0]
        body = PAGE.replace("__Q__", q).encode()  # deliberate: q is not escaped
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args()
    HTTPServer(("127.0.0.1", args.port), Lab).serve_forever()
