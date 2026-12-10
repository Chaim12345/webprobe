import http.server, socketserver
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def out(self, code, reason, body, extra=()):
        b = body.encode()
        self.send_response_only(code, reason)
        for k, v in extra: self.send_header(k, v)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)
    def route(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode() if n else ""
        p = self.path
        if p.startswith("/hello"): self.out(200, "OK", "hello", [("Set-Cookie", "sid=abc; Path=/")])
        elif p.startswith("/echo"): self.out(200, "OK", self.command + " " + p + " " + body + " cookie=" + (self.headers.get("Cookie") or ""))
        elif p.startswith("/redir"): self.out(302, "Found", "", [("Location", "/hello")])
        elif p.startswith("/cookie2"): self.out(200, "OK", "c2", [("Set-Cookie", "pref=dark; Path=/app; Max-Age=3600")])
        else: self.out(404, "Not Found", "missing")
    do_GET = do_POST = do_PUT = do_HEAD = route
class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
    allow_reuse_address = True
    daemon_threads = True
S(("127.0.0.1", 18777), H).serve_forever()
